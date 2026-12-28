/* SPDX-License-Identifier: GPL-2.0-only */
/* run: see run.h. One thread, never waiting for one server alone: a handshake or a silent server of
 * one UPS does not delay the other's readings. (A name is looked up on a thread of its own.) */
#include "run.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "nut.h"

#define PEERS 2
#define ADDRS 4
#define FIRST_RETRY 10 /* seconds, doubled up to LAST_RETRY */
#define LAST_RETRY 300
#define EVERY 10
#define NAMES_MAX 64
#define CONFIG_MAX 4096

#define LATE "no answer in time"
#define BAD_LINE "the server's answer is no NUT server's"

/* Connecting, a handshake, each answer; a handshake is seconds of work for the IM4248. Tests: less. */
static long limit_ms = 30000, second_ms = 1000;

enum state { PAUSED, GATE, NAME, CONNECT, SHAKE, ANSWER, IDLE, OVER };

enum step { STARTTLS, USERNAME, PASSWORD, LOGIN, NAMES, STATUS, CHARGE, RUNTIME, MAKER, MODEL, LOWAT };

struct lookup {
	int to;
	char host[256], port[8];
};

struct found {
	int n;
	struct addr {
		int family;
		socklen_t len;
		struct sockaddr_storage a;
	} v[ADDRS];
};

struct peer {
	bool used;
	int n; /* the UPS's number for the service */
	char server[256], port[8], name[64], cert[97], user[64], password[129];
	bool tls, login, clear_password;

	enum state st;
	int64_t until; /* the end of a pause, or when an answer is late */
	bool plain;    /* without STARTTLS: the server offers it, and the setting says in clear */
	int fd, look;  /* look: the thread's answer */
	void *s;
	short wants;
	struct found found;
	int at;

	enum step step;
	char in[NUT_LINE + 1];
	size_t have;
	bool list, first, known, good;
	int names, wait, every;
	int apart;       /* the most seconds between two attempts */
	bool refused;    /* for its certificate or its encryption, in the last attempt */
	int64_t lost_at;
	int64_t read_at;
	char status[256];
	int charge, runtime;
	char maker[41], model[41];
};

static const struct ups_tls *tls;
static bool testing;
static struct peer peers[PEERS];

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* A line for the service. */
__attribute__((format(printf, 2, 3))) static void tell(char what, const char *fmt, ...)
{
	char b[1024];
	va_list ap;
	b[0] = what;
	va_start(ap, fmt);
	int n = vsnprintf(b + 1, sizeof b - 2, fmt, ap);
	va_end(ap);
	n = n < (int)sizeof b - 2 ? n : (int)sizeof b - 3;
	b[n + 1] = '\n';
	for (int at = 0; at < n + 2;) {
		ssize_t k = write(1, b + at, (size_t)(n + 2 - at));
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			_exit(1); /* nobody listens */
		at += (int)k;
	}
}

static void hang_up(struct peer *p)
{
	if (p->s != NULL)
		tls->end(p->s);
	p->s = NULL;
	if (p->fd >= 0)
		close(p->fd);
	if (p->look >= 0)
		close(p->look); /* the thread's answer finds nobody */
	p->fd = p->look = -1;
	p->have = 0;
	p->wants = 0;
}

static void lost(struct peer *p, const char *why)
{
	hang_up(p);
	tell('f', " %d %s", p->n, why);
	if (testing) {
		p->st = OVER;
		return;
	}
	if (p->good)
		p->wait = FIRST_RETRY;
	p->good = false;
	p->plain = false;
	p->st = PAUSED;
	p->lost_at = now_ms();
	/* A refused server's handshakes cost both sides seconds, and only an administrator ends that. */
	p->until = p->lost_at + (p->refused ? LAST_RETRY : p->wait < p->apart ? p->wait : p->apart) * second_ms;
	p->wait = p->wait * 2 < LAST_RETRY ? p->wait * 2 : LAST_RETRY;
}

/* ---- connecting ---- */

static void *look_up(void *arg)
{
	struct lookup *l = arg;
	struct addrinfo h = {.ai_socktype = SOCK_STREAM}, *all = NULL;
	struct found f = {0};
	if (getaddrinfo(l->host, l->port, &h, &all) == 0)
		for (const struct addrinfo *a = all; a != NULL && f.n < ADDRS; a = a->ai_next)
			if (a->ai_addrlen <= sizeof f.v[0].a) {
				f.v[f.n].family = a->ai_family;
				f.v[f.n].len = a->ai_addrlen;
				memcpy(&f.v[f.n++].a, a->ai_addr, a->ai_addrlen);
			}
	if (all != NULL)
		freeaddrinfo(all);
	ssize_t w = write(l->to, &f, sizeof f); /* less than a pipe takes whole */
	(void)w;
	close(l->to);
	free(l);
	return NULL;
}

static bool begin_lookup(struct peer *p)
{
	int fd[2];
	pthread_attr_t a;
	pthread_t t;
	struct lookup *l = calloc(1, sizeof *l);
	if (l == NULL || pipe2(fd, O_CLOEXEC) != 0) {
		free(l);
		return false;
	}
	l->to = fd[1];
	snprintf(l->host, sizeof l->host, "%s", p->server);
	snprintf(l->port, sizeof l->port, "%s", p->port);
	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&a, 128 * 1024);
	int e = pthread_create(&t, &a, look_up, l);
	pthread_attr_destroy(&a);
	if (e != 0) {
		close(fd[0]);
		close(fd[1]);
		free(l);
		return false;
	}
	p->look = fd[0];
	return true;
}

static const char *why_of(int e)
{
	switch (e) {
	case ECONNREFUSED:
		return "connection refused";
	case EHOSTUNREACH:
	case ENETUNREACH:
		return "no way to the server";
	case ETIMEDOUT:
		return LATE;
	case ECONNRESET:
	case EPIPE:
		return UPS_CLOSED;
	}
	return strerror(e);
}

static void send_line(struct peer *p, enum step step, const char *text);
static void begin_session(struct peer *p);

static void connected(struct peer *p)
{
	if (p->plain)
		begin_session(p);
	else
		send_line(p, STARTTLS, "STARTTLS");
}

/* The next address, e being why the one before is none. */
static void next_address(struct peer *p, int e)
{
	while (p->at < p->found.n) {
		const struct addr *a = &p->found.v[p->at++];
		if (p->fd >= 0)
			close(p->fd);
		p->fd = socket(a->family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
		if (p->fd < 0) {
			e = errno;
			continue;
		}
		p->st = CONNECT;
		p->wants = POLLOUT;
		p->until = now_ms() + limit_ms / p->found.n;
		if (connect(p->fd, (const struct sockaddr *)&a->a, a->len) == 0) {
			connected(p);
			return;
		}
		if (errno == EINPROGRESS)
			return;
		e = errno;
	}
	lost(p, why_of(e));
}

/* upsd stands still in a handshake and answers nobody else meanwhile: one at a time at a server. */
static bool in_the_way(const struct peer *p)
{
	for (int i = 0; i < PEERS; i++) {
		const struct peer *o = &peers[i];
		if (o != p && o->used && strcmp(o->server, p->server) == 0 && strcmp(o->port, p->port) == 0 &&
		    (o->st == NAME || o->st == CONNECT || o->st == SHAKE || (o->st == ANSWER && o->step == STARTTLS)))
			return true;
	}
	return false;
}

static void dial(struct peer *p)
{
	struct sockaddr_in *a4;
	struct sockaddr_in6 *a6;
	if (in_the_way(p)) {
		p->st = GATE;
		return;
	}
	p->found = (struct found){.n = 1};
	p->at = 0;
	a4 = (struct sockaddr_in *)&p->found.v[0].a;
	a6 = (struct sockaddr_in6 *)&p->found.v[0].a;
	if (inet_pton(AF_INET, p->server, &a4->sin_addr) == 1) {
		a4->sin_family = AF_INET;
		a4->sin_port = htons((uint16_t)atoi(p->port));
		p->found.v[0].family = AF_INET;
		p->found.v[0].len = sizeof *a4;
	} else if (inet_pton(AF_INET6, p->server, &a6->sin6_addr) == 1) {
		a6->sin6_family = AF_INET6;
		a6->sin6_port = htons((uint16_t)atoi(p->port));
		p->found.v[0].family = AF_INET6;
		p->found.v[0].len = sizeof *a6;
	} else {
		if (!begin_lookup(p)) {
			lost(p, "the unit is short of memory");
			return;
		}
		p->st = NAME;
		p->until = now_ms() + limit_ms;
		return;
	}
	next_address(p, 0);
}

static void looked_up(struct peer *p)
{
	ssize_t n = read(p->look, &p->found, sizeof p->found);
	close(p->look);
	p->look = -1;
	if (n != sizeof p->found || p->found.n == 0)
		lost(p, "the server's name cannot be resolved");
	else
		next_address(p, 0);
}

static void on_connect(struct peer *p)
{
	int e = 0;
	socklen_t n = sizeof e;
	if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &e, &n) != 0)
		e = errno;
	if (e != 0)
		next_address(p, e);
	else
		connected(p);
}

/* ---- the conversation ---- */

/* One question at a time: the socket has room for it, or the link is dead. */
static bool put_line(struct peer *p, const char *text, const char **why)
{
	char b[NUT_LINE];
	int n = snprintf(b, sizeof b, "%s\n", text);
	bool ok;
	*why = LATE;
	if (p->s != NULL) {
		ok = tls->write(p->s, b, (size_t)n, why) == UPS_TLS_OK;
	} else {
		ok = send(p->fd, b, (size_t)n, MSG_NOSIGNAL) == n;
		if (!ok)
			*why = why_of(errno == EAGAIN ? ETIMEDOUT : errno);
	}
	explicit_bzero(b, sizeof b);
	return ok;
}

static void send_line(struct peer *p, enum step step, const char *text)
{
	const char *why;
	p->step = step;
	p->st = ANSWER;
	p->wants = POLLIN;
	p->until = now_ms() + limit_ms;
	if (!put_line(p, text, &why))
		lost(p, why);
}

static void send_word(struct peer *p, enum step step, const char *command, const char *word, const char *more)
{
	char b[NUT_LINE - 2], q[2 * 128 + 3];
	if (!nut_quote(word, q, sizeof q) || snprintf(b, sizeof b, "%s %s%s", command, q, more) >= (int)sizeof b)
		lost(p, BAD_LINE); /* cannot be: the setting's rules */
	else
		send_line(p, step, b);
	explicit_bzero(b, sizeof b);
	explicit_bzero(q, sizeof q);
}

static void ask_reading(struct peer *p)
{
	send_word(p, STATUS, "GET VAR", p->name, " ups.status");
}

static void after_login(struct peer *p, const char *word)
{
	tell('l', " %d %s", p->n, word);
	if (testing) {
		p->list = false;
		p->names = 0;
		send_line(p, NAMES, "LIST UPS");
	} else {
		ask_reading(p);
	}
}

static void begin_session(struct peer *p)
{
	bool offers = p->plain;
	p->first = true;
	p->known = false;
	tell('o', " %d %d", p->n, offers);
	if (!p->login)
		after_login(p, "");
	else if (!p->tls && offers)
		after_login(p, "not logged in: the server offers encryption now, and the password is no longer sent in clear");
	else if (!p->tls && !p->clear_password)
		after_login(p, "not logged in: the password does not go over a link in clear");
	else
		send_word(p, USERNAME, "USERNAME", p->user, "");
}

/* The same server again, without STARTTLS. */
static void again_in_clear(struct peer *p)
{
	hang_up(p);
	p->plain = true;
	dial(p);
}

static void on_starttls(struct peer *p, const char *line, bool refused)
{
	if (refused && p->tls) {
		lost(p, "the server offers no encryption (STARTTLS)");
	} else if (refused) {
		begin_session(p);
	} else if (strncmp(line, "OK", 2) != 0) {
		lost(p, BAD_LINE);
	} else if (!p->tls && (!testing || tls == NULL)) {
		again_in_clear(p);
	} else if (p->have > 0) {
		lost(p, "the server sent something in clear before the encryption began");
	} else if (tls == NULL || (p->s = tls->start(p->fd, testing ? NULL : p->cert)) == NULL) {
		lost(p, "the unit is short of memory");
	} else {
		p->st = SHAKE;
		p->until = now_ms() + limit_ms;
		p->wants = POLLOUT; /* begin */
	}
}

static void on_shake(struct peer *p)
{
	const char *why = NULL;
	int r = tls->shake(p->s, &why);
	if (r == UPS_TLS_IN || r == UPS_TLS_OUT) {
		p->wants = r == UPS_TLS_IN ? POLLIN : POLLOUT;
		return;
	}
	if (r != UPS_TLS_OK) {
		p->refused = r == UPS_TLS_REFUSED;
		lost(p, why);
		return;
	}
	if (testing) {
		const struct ups_cert *c = tls->cert(p->s);
		tell('c', " %d %s %s\t%s\t%s", p->n, c->fingerprint, c->until, c->key, c->subject);
		if (!p->tls) {
			again_in_clear(p); /* only looked at: read on as it is set */
			return;
		}
		if (strcmp(p->cert, c->fingerprint) != 0) {
			lost(p, p->cert[0] == '\0' ? "the server's certificate has not been accepted yet" :
						     "the server has another certificate than the accepted one");
			return;
		}
		tell('s', " %d", p->n);
	}
	begin_session(p);
}

static void idle(struct peer *p, int every)
{
	p->st = IDLE;
	p->wants = 0;
	p->read_at = now_ms();
	p->until = p->read_at + every * second_ms;
}

/* The server answers, but tells nothing of this UPS. */
static void unread(struct peer *p, const char *why)
{
	if (testing) {
		lost(p, why);
		return;
	}
	tell('f', " %d %s", p->n, why);
	idle(p, EVERY);
}

static void on_reading(struct peer *p)
{
	tell('r', " %d %d %d %d %s", p->n, p->first, p->charge, p->runtime, p->status);
	p->first = false;
	p->good = true;
	if (testing) {
		const char *why;
		(void)put_line(p, "LOGOUT", &why); /* it is over in any case */
		hang_up(p);
		p->st = OVER;
		return;
	}
	idle(p, p->every);
}

/* An answer to GET VAR: v, "" if the server has none of that name. */
static void on_value(struct peer *p, const char *v)
{
	switch (p->step) {
	case STATUS:
		if (v[strspn(v, " ")] == '\0') {
			unread(p, "the server tells no state of this UPS");
			return;
		}
		nut_clean(v, p->status, sizeof p->status - 1);
		send_word(p, CHARGE, "GET VAR", p->name, " battery.charge");
		return;
	case CHARGE:
		p->charge = nut_number(v, 100);
		send_word(p, RUNTIME, "GET VAR", p->name, " battery.runtime");
		return;
	case RUNTIME:
		p->runtime = nut_number(v, 10000000);
		if (p->known)
			on_reading(p);
		else
			send_word(p, MAKER, "GET VAR", p->name, " ups.mfr");
		return;
	case MAKER:
		nut_clean(v, p->maker, sizeof p->maker - 1);
		send_word(p, MODEL, "GET VAR", p->name, " ups.model");
		return;
	case MODEL:
		nut_clean(v, p->model, sizeof p->model - 1);
		send_word(p, LOWAT, "GET VAR", p->name, " battery.charge.low");
		return;
	default:
		tell('a', " %d %d\t%s\t%s", p->n, nut_number(v, 100), p->maker, p->model);
		p->known = true;
		on_reading(p);
	}
}

static void on_names(struct peer *p, const char *line)
{
	char name[64];
	if (!p->list) {
		p->list = strcmp(line, "BEGIN LIST UPS") == 0;
		if (!p->list)
			lost(p, BAD_LINE);
	} else if (strcmp(line, "END LIST UPS") == 0) {
		ask_reading(p);
	} else if (p->names++ == NAMES_MAX || !nut_ups(line, name, sizeof name)) {
		lost(p, BAD_LINE);
	} else {
		tell('n', " %d %s", p->n, name);
	}
}

static void on_line(struct peer *p, char *line)
{
	static const char *const vars[] = {[STATUS] = "ups.status", [CHARGE] = "battery.charge", [RUNTIME] = "battery.runtime",
					   [MAKER] = "ups.mfr", [MODEL] = "ups.model", [LOWAT] = "battery.charge.low"};
	char why[NUT_WHY + 20], v[NUT_LINE];
	bool refused = strncmp(line, "ERR ", 4) == 0;
	if (refused) {
		line += 4;
		line[strcspn(line, " ")] = '\0';
		nut_said(line, why);
	}
	switch (p->step) {
	case STARTTLS:
		on_starttls(p, line, refused);
		return;
	case USERNAME:
	case PASSWORD:
	case LOGIN:
		if (refused) {
			char word[NUT_WHY + 40];
			snprintf(word, sizeof word, "not logged in: %s", why);
			after_login(p, word);
		} else if (p->step == USERNAME) {
			send_word(p, PASSWORD, "PASSWORD", p->password, "");
		} else if (p->step == PASSWORD) {
			send_word(p, LOGIN, "LOGIN", p->name, "");
		} else {
			after_login(p, "ok");
		}
		return;
	case NAMES:
		if (refused)
			lost(p, why);
		else
			on_names(p, line);
		return;
	default:
		if (refused && strcmp(line, "VAR-NOT-SUPPORTED") == 0)
			on_value(p, "");
		else if (refused)
			unread(p, why);
		else if (nut_value(line, p->name, vars[p->step], v, sizeof v))
			on_value(p, v);
		else
			lost(p, BAD_LINE);
	}
}

/* Take what the server sent, as long as an answer is waited for. */
static void pump(struct peer *p)
{
	while (p->st == ANSWER) {
		char *nl = memchr(p->in, '\n', p->have);
		if (nl != NULL) {
			char line[NUT_LINE + 1];
			size_t n = (size_t)(nl - p->in);
			memcpy(line, p->in, n);
			p->have -= n + 1;
			memmove(p->in, nl + 1, p->have);
			while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == '\n'))
				n--;
			line[n] = '\0';
			on_line(p, line);
			continue;
		}
		if (p->have == NUT_LINE) {
			lost(p, BAD_LINE);
			return;
		}
		size_t got = 0;
		const char *why = UPS_CLOSED;
		if (p->s != NULL) {
			int r = tls->read(p->s, p->in + p->have, NUT_LINE - p->have, &got, &why);
			if (r == UPS_TLS_IN || r == UPS_TLS_OUT) {
				p->wants = r == UPS_TLS_IN ? POLLIN : POLLOUT;
				return;
			}
			if (r != UPS_TLS_OK)
				got = 0;
		} else {
			ssize_t k = recv(p->fd, p->in + p->have, NUT_LINE - p->have, 0);
			if (k < 0 && errno == EINTR)
				continue;
			if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				return;
			if (k < 0)
				why = why_of(errno);
			got = k > 0 ? (size_t)k : 0;
		}
		if (got == 0) {
			lost(p, why);
			return;
		}
		p->have += got;
	}
}

static void on_time(struct peer *p)
{
	switch (p->st) {
	case PAUSED:
		p->refused = false;
		dial(p);
		break;
	case IDLE:
		ask_reading(p);
		break;
	case CONNECT:
		next_address(p, ETIMEDOUT);
		break;
	default:
		lost(p, LATE);
	}
}

/* ---- the service ---- */

static char input[CONFIG_MAX];
static size_t input_len;

/* The next line of standard input in out; false: none yet. It ends the program with its end. */
static bool input_line(char *out, size_t size, bool wait)
{
	for (;;) {
		char *nl = memchr(input, '\n', input_len);
		if (nl != NULL) {
			size_t n = (size_t)(nl - input);
			snprintf(out, size, "%.*s", (int)n, input);
			input_len -= n + 1;
			memmove(input, nl + 1, input_len);
			explicit_bzero(input + input_len, n + 1);
			return true;
		}
		struct pollfd f = {.fd = 0, .events = POLLIN};
		if (!wait && poll(&f, 1, 0) <= 0)
			return false;
		ssize_t k = read(0, input + input_len, sizeof input - input_len);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			_exit(0); /* the service has ended, or has done with this */
		input_len += (size_t)k;
	}
}

static bool read_config(void)
{
	char line[300];
	for (;;) {
		char link[8], flags[8];
		if (!input_line(line, sizeof line, true) || strcmp(line, "go") == 0)
			return peers[0].used || peers[1].used;
		int n = line[0] - '0';
		if (n < 0 || n >= PEERS || line[1] != '\0')
			return false;
		struct peer *p = &peers[n];
		*p = (struct peer){.used = true, .n = n, .fd = -1, .look = -1, .wait = FIRST_RETRY, .every = EVERY, .apart = LAST_RETRY, .st = PAUSED};
		input_line(p->server, sizeof p->server, true);
		input_line(p->port, sizeof p->port, true);
		input_line(p->name, sizeof p->name, true);
		input_line(link, sizeof link, true);
		input_line(p->cert, sizeof p->cert, true);
		input_line(p->user, sizeof p->user, true);
		input_line(p->password, sizeof p->password, true);
		input_line(flags, sizeof flags, true);
		p->tls = strcmp(link, "tls") == 0;
		p->login = flags[0] == '1';
		p->clear_password = flags[0] != '\0' && flags[1] == '1';
	}
}

static void on_input(void)
{
	char line[64];
	int n, every, apart;
	while (input_line(line, sizeof line, false))
		if (sscanf(line, "every %d %d %d", &n, &every, &apart) == 3 && n >= 0 && n < PEERS && every > 0 && apart > 0) {
			struct peer *p = &peers[n];
			if (p->st == IDLE && p->until == p->read_at + p->every * second_ms)
				p->until = p->read_at + every * second_ms;
			p->every = every;
			p->apart = apart;
			if (p->st == PAUSED && !p->refused && p->until > p->lost_at + apart * second_ms)
				p->until = p->lost_at + apart * second_ms;
		}
}

static long from_env(const char *name, long otherwise)
{
	const char *v = getenv(name);
	return v != NULL && atol(v) > 0 ? atol(v) : otherwise;
}

int ups_run(int argc, char **argv, const struct ups_tls *with)
{
	testing = argc == 2 && strcmp(argv[1], "test") == 0;
	if (!testing && (argc != 2 || strcmp(argv[1], "watch") != 0))
		return 2;
	/* The first to go when memory runs out. Said here: the service's own write fails once /proc/self
	 * is root's, which it is after the next line. */
	int oom = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (oom >= 0) {
		ssize_t w = write(oom, "1000", 4);
		(void)w;
		close(oom);
	}
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0); /* a password in its memory */
	setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
	signal(SIGPIPE, SIG_IGN);
	tls = with;
	limit_ms = from_env("CON_UPS_LIMIT_MS", limit_ms);
	second_ms = from_env("CON_UPS_SECOND_MS", second_ms);
	if (!read_config())
		return 2;
	if (!testing)
		on_input(); /* what came in one piece with the configuration */
	for (;;) {
		struct pollfd f[1 + PEERS] = {{.fd = 0, .events = POLLIN}};
		int64_t now = now_ms(), next = now + 60000;
		bool busy = false;
		for (int i = 0; i < PEERS; i++) {
			struct peer *p = &peers[i];
			f[1 + i] = (struct pollfd){.fd = -1};
			if (!p->used || p->st == OVER)
				continue;
			if (p->st != GATE && now >= p->until)
				on_time(p);
			else if (p->st == GATE)
				dial(p);
			pump(p); /* also what OpenSSL holds already */
			busy = busy || p->st != OVER;
		}
		if (!busy)
			_exit(0); /* a lookup left behind may still run */
		for (int i = 0; i < PEERS; i++) { /* (one may have made way for the other) */
			struct peer *p = &peers[i];
			if (!p->used || p->st == OVER)
				continue;
			if (p->st == GATE)
				next = in_the_way(p) ? next : now;
			else if (p->until < next)
				next = p->until;
			f[1 + i].fd = p->st == NAME ? p->look : p->st == CONNECT || p->st == SHAKE || p->st == ANSWER ? p->fd : -1;
			f[1 + i].events = p->st == NAME ? POLLIN : p->wants;
		}
		now = now_ms();
		if (poll(f, 1 + PEERS, next > now ? (int)(next - now) : 0) < 0 && errno != EINTR)
			return 1;
		if (f[0].revents != 0)
			on_input();
		for (int i = 0; i < PEERS; i++) {
			struct peer *p = &peers[i];
			if (f[1 + i].revents == 0)
				continue;
			if (p->st == NAME)
				looked_up(p);
			else if (p->st == CONNECT)
				on_connect(p);
			else if (p->st == SHAKE)
				on_shake(p);
			else
				pump(p);
		}
	}
}
