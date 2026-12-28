/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-proxyd: the front of the systems' ports: it listens while somebody has a system open, looks at
 * the address that connects, ends the user's TLS and passes the bytes to con-proxydial, unchanged and
 * not looked at (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md, B3 and B4).
 *
 *   con-proxyd -socket PATH -dial PATH -service-user NAME [-user NAME] [-max N] [-max-one N] [-max-person N] [-shakes N] [-data MiB]
 *
 * Started as root it runs as -user's account once it listens. The service alone speaks with it, on one
 * connection, in lines of JSON; when that ends, all ends:
 *
 *   {"op":"tls","cert":PEM,"key":PEM,"groups":"X25519MLKEM768:secp384r1","aes128":true,"tls12":false}   {"tls":true}
 *   {"op":"open","id":7,"n":103,"who":7,"port":3099,"addrs":["192.0.2.7"],"for_s":3600}    {"ok":7} once it listens; also
 *                                                                to change the addresses or the time; "who": the person,
 *                                                                whose places are counted over all that the person has open
 *   {"op":"close","id":7}
 *
 * A request may have a number, "req":12; its answer has it too: that is how the service knows which it is.
 *
 * and says: {"error":TEXT,"id":7}  {"refused":"198.51.100.9","n":103}  {"conn":7,"open":3,"all":9,"in":1234,"out":56789}
 *           {"failed":7,"code":"cert","why":TEXT,"sha384":...}  {"closed":7,"open":0,"all":9,"in":...,"out":...}
 */
#include "gate.h"
#include "pen.h"
#include "pump.h"
#include "unixsock.h"
#include "usertls.h"
#include "wire.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <syslog.h>
#include <unistd.h>

#define MOST 64
#define WAITING 24        /* taken, and waiting for a place */
#define CONNS (MOST + WAITING)
#define PORTS 32
#define PER_SOURCE 8      /* of one address, before its handshake is over */
#define PLACE_MS 10000    /* the wait for a place, here or at the dialler */
#define HELLO_MS 30000    /* until the first byte */
#define SHAKE_MS 30000
#define DIAL_MS 45000
#define SAY_MOST (64 * 1024) /* what the service has not read yet */

enum is { FREE, WAITS, SHAKES, ASKS, BUSY, UP };

struct conn {
	enum is is;
	int fd, ask, plain, id, port; /* id: the opening's */
	struct in6_addr from;
	SSL *ssl;
	bool again;
	short ev;
	int64_t since, end; /* since: it wants a place */
	struct pump p;
	uint64_t in, out; /* as counted in the opening */
};

static struct { int port, fd; } ports[PORTS];
static struct conn conns[CONNS];
static struct gate gate;
static SSL_CTX *ctx;
static int svc = -1, most = 32, most_one = 16, most_person = 12, shakes = 2;
static struct lines svc_lines = { .most = 64 * 1024 };
static struct buf to_say;
static bool svc_lost;
static int req; /* the number of the request that is being answered */
static uid_t service;
static const char *dial_path;
static struct { struct in6_addr a; int port; int64_t at; } told[16]; /* the refused addresses told lately */

/* --- what the service is told --- */

static void say_out(void)
{
	while (svc >= 0 && to_say.len) {
		ssize_t n = send(svc, to_say.p, to_say.len, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n < 0) {
			svc_lost |= errno != EAGAIN && errno != EINTR;
			return;
		}
		to_say.len -= (size_t)n;
		memmove(to_say.p, to_say.p + n, to_say.len);
	}
}

static void said(void)
{
	if (to_say.oom || to_say.len > SAY_MOST)
		svc_lost = true;
	say_out();
}

static void end_answer(void)
{
	if (req)
		buf_addf(&to_say, ",\"req\":%d", req);
	buf_adds(&to_say, "}\n");
	said();
}

static void say_error(const char *text, int id)
{
	buf_adds(&to_say, "{\"error\":");
	gj_quote(&to_say, text, strlen(text));
	buf_addf(&to_say, ",\"id\":%d", id);
	end_answer();
}

static void say_numbers(const char *what, const struct opening *o)
{
	buf_addf(&to_say, "{\"%s\":%d,\"open\":%d,\"all\":%llu,\"in\":%llu,\"out\":%llu}\n", what, o->id, o->open, (unsigned long long)o->all,
		 (unsigned long long)o->in, (unsigned long long)o->out);
	said();
}

static void say_failed(int id, const char *code, const char *why, const char *sha384)
{
	buf_addf(&to_say, "{\"failed\":%d", id);
	add_text(&to_say, "code", code);
	add_text(&to_say, "why", why);
	if (sha384 && sha384[0])
		add_text(&to_say, "sha384", sha384);
	buf_adds(&to_say, "}\n");
	said();
}

static void say_refused(const struct in6_addr *a, int port, int64_t now)
{
	int old = 0;
	char text[INET6_ADDRSTRLEN];
	for (int i = 0; i < 16; i++) {
		if (told[i].at && told[i].port == port && now - told[i].at < 5000 && memcmp(&told[i].a, a, sizeof *a) == 0)
			return;
		if (told[i].at < told[old].at)
			old = i;
	}
	if (told[old].at && now - told[old].at < 1000)
		return; /* sixteen others within a second: no more of this */
	told[old].a = *a;
	told[old].port = port;
	told[old].at = now;
	gate_text(a, text);
	buf_addf(&to_say, "{\"refused\":\"%s\",\"n\":%d}\n", text, gate_system(&gate, port));
	said();
}

/* --- connections --- */

static void count(struct conn *c)
{
	struct opening *o = gate_at(&gate, c->id);
	if (o && (c->p.from_net != c->in || c->p.from_plain != c->out)) {
		o->in += c->p.from_net - c->in;
		o->out += c->p.from_plain - c->out;
		o->said = false;
	}
	c->in = c->p.from_net;
	c->out = c->p.from_plain;
}

static void drop(struct conn *c)
{
	struct opening *o = gate_at(&gate, c->id);
	if (c->is == UP) {
		count(c);
		if (o) {
			o->open--;
			o->said = false;
		}
	}
	pump_free(&c->p);
	SSL_free(c->ssl);
	close(c->fd);
	if (c->plain >= 0)
		close(c->plain);
	if (c->ask >= 0)
		close(c->ask);
	*c = (struct conn){ .fd = -1, .ask = -1, .plain = -1 };
}

/* Whether there is a place for c: among all and at its port. One person gets more than most_person only while
 * a quarter of all places is free: a few pages of old devices take many, and somebody else has to get in too. */
static bool room_for(const struct conn *c)
{
	int all = 0, one = 0, person = 0;
	const struct opening *mine = gate_at(&gate, c->id);
	for (int i = 0; i < CONNS; i++) {
		if (conns[i].is < SHAKES)
			continue;
		const struct opening *o = gate_at(&gate, conns[i].id);
		all++;
		one += conns[i].port == c->port;
		person += o && mine && o->who == mine->who;
	}
	return all < (person < most_person ? most : most - most / 4) && one < most_one;
}

static int shaking(void)
{
	int k = 0;
	for (int i = 0; i < CONNS; i++)
		k += conns[i].is == SHAKES;
	return k;
}

/* Ask con-proxydial for the device. */
static bool ask(struct conn *c, int64_t now)
{
	struct sockaddr_un a = { .sun_family = AF_UNIX };
	char line[64];
	struct opening *o = gate_at(&gate, c->id);
	if (!o)
		return false;
	int n = snprintf(line, sizeof line, "{\"op\":\"connect\",\"n\":%d}\n", o->n);
	snprintf(a.sun_path, sizeof a.sun_path, "%s", dial_path);
	c->ask = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (c->ask < 0 || connect(c->ask, (struct sockaddr *)&a, sizeof a) || send_with(c->ask, line, (size_t)n, -1, -1)) {
		say_failed(c->id, "program", "The connection program is not there. It is started again in a moment.", NULL);
		return false;
	}
	c->is = ASKS;
	c->end = now + DIAL_MS;
	return true;
}

/* What it answers; false: the connection is over. */
static bool asked(struct conn *c, int64_t now)
{
	char part[1024], code[16] = "", text[256] = "", sha[97] = "", err[64];
	int fds[2];
	ssize_t r = recv_with(c->ask, part, sizeof part - 1, fds);
	struct gj *o = NULL;
	if (r < 0 && (errno == EAGAIN || errno == EINTR))
		return true;
	if (fds[1] >= 0)
		close(fds[1]);
	if (r <= 0 || part[r - 1] != '\n') { /* (one short line, sent as one) */
		if (fds[0] >= 0)
			close(fds[0]);
		say_failed(c->id, "program", "The connection program ended and is started again.", NULL);
		return false;
	}
	if (fds[0] >= 0) {
		struct opening *op = gate_at(&gate, c->id);
		c->plain = fds[0];
		(void)!fcntl(c->plain, F_SETFL, fcntl(c->plain, F_GETFL) | O_NONBLOCK);
		c->is = UP;
		c->again = true;
		pump_start(&c->p, c->ssl, c->fd, c->plain, now);
		if (op) {
			op->open++;
			op->all++;
			op->said = false;
		}
		return true;
	}
	if (gj_parse(part, (size_t)r, &o, err, sizeof err) || o->type != GJ_OBJECT || !text_of(o, "error", code, sizeof code) || !code[0] ||
	    !text_of(o, "text", text, sizeof text) || !text_of(o, "sha384", sha, sizeof sha))
		snprintf(code, sizeof code, "program");
	gj_free(o);
	if (strcmp(code, "busy") == 0 && now - c->since < PLACE_MS) {
		close(c->ask);
		c->ask = -1;
		c->is = BUSY;
		c->end = now + 500;
		return true;
	}
	say_failed(c->id, code, text, sha);
	return false;
}

static void work(struct conn *c, int64_t now)
{
	c->again = false;
	if (c->is == WAITS) {
		char b;
		ssize_t n = recv(c->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
		if (now >= c->end && c->since)
			say_failed(c->id, "busy", "all places are taken", NULL);
		if (now >= c->end || n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR)) {
			drop(c);
			return;
		}
		if (n < 0)
			return;
		if (!c->since) { /* it speaks: from now on it wants a place */
			c->since = now;
			c->end = now + PLACE_MS;
		}
		if (!ctx || shaking() >= shakes || !room_for(c))
			return;
		if (!(c->ssl = SSL_new(ctx)) || SSL_set_fd(c->ssl, c->fd) != 1) {
			drop(c);
			return;
		}
		SSL_set_accept_state(c->ssl);
		c->is = SHAKES;
		c->end = now + SHAKE_MS;
	}
	if (c->is == SHAKES) {
		ERR_clear_error();
		int r = SSL_do_handshake(c->ssl), e = r == 1 ? 0 : SSL_get_error(c->ssl, r);
		if (r != 1) {
			c->ev = e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN;
			if ((e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) || now >= c->end)
				drop(c);
			return;
		}
		c->since = now;
		if (!ask(c, now))
			drop(c);
	} else if (c->is == ASKS) {
		if (now >= c->end)
			say_failed(c->id, "device", "The device did not answer in time.", NULL);
		if (now >= c->end || !asked(c, now))
			drop(c);
	} else if (c->is == BUSY) {
		if (now >= c->end && !ask(c, now))
			drop(c);
	} else if (c->is == UP) {
		enum pump_state s = pump_run(&c->p, now);
		count(c);
		c->again = s == PUMP_MORE;
		if (s == PUMP_ENDED || s == PUMP_BROKEN)
			drop(c);
	}
}

/* --- ports --- */

static int listen_at(int port)
{
	const int yes = 1, no = 0;
	struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port) };
	struct sockaddr_in b = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
	int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	bool ok;
	if (fd >= 0) {
		ok = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) == 0 && setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof no) == 0 &&
		     bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && listen(fd, 16) == 0;
	} else { /* a kernel without IPv6 */
		if ((fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) < 0)
			return -1;
		ok = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes) == 0 && bind(fd, (struct sockaddr *)&b, sizeof b) == 0 && listen(fd, 16) == 0;
	}
	if (ok)
		return fd;
	int e = errno;
	close(fd);
	errno = e;
	return -1;
}

static bool port_ready(int port)
{
	int room = -1;
	for (int i = 0; i < PORTS; i++)
		if (!ports[i].port)
			room = i;
	errno = ENOSPC;
	int fd = room < 0 ? -1 : listen_at(port);
	if (fd < 0)
		return false;
	ports[room].port = port;
	ports[room].fd = fd;
	return true;
}

/* A port listens only while something is open there. */
static void port_done(int port)
{
	for (int i = 0; i < PORTS && !gate_system(&gate, port); i++)
		if (ports[i].port == port) {
			close(ports[i].fd);
			ports[i].port = 0;
		}
}

static void end_opening(struct opening *o)
{
	int id = o->id, port = o->port;
	for (int i = 0; i < CONNS; i++)
		if (conns[i].is != FREE && conns[i].id == id)
			drop(&conns[i]);
	say_numbers("closed", o);
	gate_close(&gate, id);
	port_done(port);
}

static void take(int port, int l, int64_t now)
{
	struct sockaddr_storage a = { 0 };
	socklen_t n = sizeof a;
	struct in6_addr from = { 0 };
	const int yes = 1, sixty = 60, small = PUMP_BUF;
	int fd = accept4(l, (struct sockaddr *)&a, &n, SOCK_CLOEXEC | SOCK_NONBLOCK), same = 0, waiting = 0;
	struct conn *c = NULL;
	if (fd < 0)
		return;
	if (a.ss_family == AF_INET6) {
		from = ((struct sockaddr_in6 *)&a)->sin6_addr;
	} else if (a.ss_family == AF_INET) {
		from.s6_addr[10] = from.s6_addr[11] = 0xff;
		memcpy(from.s6_addr + 12, &((struct sockaddr_in *)&a)->sin_addr, 4);
	}
	struct opening *o = gate_let(&gate, port, &from, now);
	if (!o) {
		close(fd);
		say_refused(&from, port, now);
		return;
	}
	for (int i = 0; i < CONNS; i++) {
		if (conns[i].is == FREE)
			c = c ? c : &conns[i];
		else if (conns[i].is <= SHAKES)
			same += memcmp(&conns[i].from, &from, sizeof from) == 0;
		waiting += conns[i].is == WAITS;
	}
	if (!c || same >= PER_SOURCE || waiting >= WAITING) {
		close(fd);
		return;
	}
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof yes);
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &sixty, sizeof sixty);
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof yes);
	*c = (struct conn){ .is = WAITS, .fd = fd, .ask = -1, .plain = -1, .id = o->id, .port = port, .from = from, .end = now + HELLO_MS };
}

/* --- the service --- */

static void op_tls(const struct gj *o)
{
	const struct gj *cert = member(o, "cert"), *key = member(o, "key"), *aes = member(o, "aes128"), *old = member(o, "tls12");
	char groups[256], err[128] = "not settings";
	SSL_CTX *c = NULL;
	if (cert && key && cert->type == GJ_STRING && key->type == GJ_STRING && text_of(o, "groups", groups, sizeof groups))
		c = usertls_new(cert->s, key->s, groups, aes && aes->type == GJ_TRUE, old && old->type == GJ_TRUE, err, sizeof err);
	if (!c) {
		say_error(err, 0);
		return;
	}
	SSL_CTX_free(ctx); /* those that are open keep what they have */
	ctx = c;
	buf_adds(&to_say, "{\"tls\":true");
	end_answer();
}

static void op_open(const struct gj *o, int64_t now)
{
	int id = 0, n = 0, port = 0, secs = 0, k = 0, who = 0;
	struct in6_addr a[GATE_ADDRS];
	const struct gj *l = member(o, "addrs");
	char text[96];
	bool good = number_of(o, "id", 1, 1 << 30, &id) && number_of(o, "n", 1, 9999, &n) && number_of(o, "port", 1024, 65535, &port) &&
		    number_of(o, "for_s", 1, 86400, &secs) && l && l->type == GJ_ARRAY;
	for (const struct gj *m = good ? l->child : NULL; m && good; m = m->next)
		good = k < GATE_ADDRS && m->type == GJ_STRING && gate_addr(m->s, &a[k++]);
	if (!good || !k) {
		say_error("not an opening", id);
		return;
	}
	if (!ctx) {
		say_error("the unit's certificate is not there yet", id);
		return;
	}
	if (!gate_at(&gate, id) && !gate_system(&gate, port) && !port_ready(port)) {
		snprintf(text, sizeof text, "TCP port %d cannot be opened: %s", port, strerror(errno));
		say_error(text, id);
		return;
	}
	struct opening *made = gate_open(&gate, id, n, port, a, k, now + (int64_t)secs * 1000);
	if (!made) {
		port_done(port);
		say_error("this cannot be opened now", id);
		return;
	}
	made->who = number_of(o, "who", 1, 1 << 30, &who) ? who : id;
	buf_addf(&to_say, "{\"ok\":%d", id);
	end_answer();
}

static void all_ends(void)
{
	for (int i = 0; i < CONNS; i++)
		if (conns[i].is != FREE)
			drop(&conns[i]);
	for (int i = 0; i < PORTS; i++)
		if (ports[i].port) {
			close(ports[i].fd);
			ports[i].port = 0;
		}
	memset(&gate, 0, sizeof gate);
	SSL_CTX_free(ctx);
	ctx = NULL;
	lines_free(&svc_lines);
	buf_free(&to_say);
	to_say = (struct buf){ 0 };
	close(svc);
	svc = -1;
	svc_lost = false;
}

static void heard(int64_t now)
{
	size_t n;
	char *line;
	int r = lines_read(&svc_lines, svc);
	if (r < 0)
		svc_lost = true;
	while (!svc_lost && (line = lines_next(&svc_lines, &n))) {
		struct gj *o = NULL;
		char err[64], op[16] = "";
		int id = 0;
		req = 0;
		if (gj_parse(line, n, &o, err, sizeof err) || o->type != GJ_OBJECT || !text_of(o, "op", op, sizeof op)) {
			say_error("not a request", 0);
		} else if (member(o, "req") && !number_of(o, "req", 1, INT32_MAX, &req)) {
			say_error("not a request", 0);
		} else if (strcmp(op, "tls") == 0) {
			op_tls(o);
		} else if (strcmp(op, "open") == 0) {
			op_open(o, now);
		} else if (strcmp(op, "close") == 0 && number_of(o, "id", 1, 1 << 30, &id)) {
			struct opening *x = gate_at(&gate, id);
			if (x)
				end_opening(x);
		} else {
			say_error("not a request", 0);
		}
		gj_wipe(o);
	}
}

static void greet(int l)
{
	int fd = accept4(l, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	uid_t who;
	if (fd < 0)
		return;
	if (unixsock_peer_uid(fd, &who) || who != service) {
		close(fd);
		return;
	}
	if (svc >= 0)
		all_ends(); /* the service was started again */
	svc = fd;
}

static int run(int l)
{
	int64_t numbers = 0;
	int turn = 0; /* the connection that is looked at first */
	signal(SIGPIPE, SIG_IGN);
	for (int i = 0; i < CONNS; i++)
		conns[i] = (struct conn){ .fd = -1, .ask = -1, .plain = -1 };
	for (;;) {
		enum { P = 2, C = P + PORTS, ALL = C + 2 * CONNS };
		static struct pollfd p[ALL];
		int64_t now = now_ms(), next;
		bool untold = false;
		struct opening *o;
		if (svc_lost)
			all_ends();
		while ((o = gate_over(&gate, now)))
			end_opening(o);
		next = gate_next(&gate);
		for (int i = 0; i < GATE_OPENINGS; i++)
			untold |= gate.o[i].id && !gate.o[i].said;
		if (untold && now >= numbers) {
			for (int i = 0; i < GATE_OPENINGS; i++)
				if (gate.o[i].id && !gate.o[i].said) {
					gate.o[i].said = true;
					say_numbers("conn", &gate.o[i]);
				}
			numbers = now + 1000;
		} else if (untold && (next < 0 || numbers < next)) {
			next = numbers;
		}
		if (svc_lost)
			continue;
		p[0] = (struct pollfd){ .fd = l, .events = POLLIN };
		p[1] = (struct pollfd){ .fd = svc, .events = (short)(POLLIN | (to_say.len ? POLLOUT : 0)) };
		for (int i = 0; i < PORTS; i++)
			p[P + i] = (struct pollfd){ .fd = ports[i].port ? ports[i].fd : -1, .events = POLLIN };
		for (int i = 0; i < CONNS; i++) {
			struct conn *c = &conns[i];
			struct pollfd *a = &p[C + 2 * i], *b = a + 1;
			int64_t end = c->end;
			short x = 0, y = 0;
			*a = *b = (struct pollfd){ .fd = -1 };
			if (c->is == FREE)
				continue;
			if (c->is == WAITS && c->since) {
				if (end > now + 100)
					end = now + 100; /* until a place is free */
			} else if (c->is == WAITS) {
				x = POLLIN;
			} else if (c->is == SHAKES) {
				x = c->ev;
			} else if (c->is == ASKS) {
				*b = (struct pollfd){ .fd = c->ask, .events = POLLIN };
			} else if (c->is == UP) {
				pump_events(&c->p, &x, &y);
				end = pump_deadline(&c->p);
			}
			if (x)
				*a = (struct pollfd){ .fd = c->fd, .events = x };
			if (y)
				*b = (struct pollfd){ .fd = c->plain, .events = y };
			if (c->again)
				end = now;
			if (next < 0 || end < next)
				next = end;
		}
		int64_t wait = next < 0 ? -1 : next > now ? next - now : 0;
		if (poll(p, ALL, wait > 3600000 ? 3600000 : (int)wait) < 0) {
			if (errno == EINTR)
				continue;
			return 1;
		}
		now = now_ms();
		if (p[1].revents) { /* first: it may close what the rest is about */
			if (p[1].revents & POLLOUT)
				say_out();
			if (p[1].revents & ~POLLOUT)
				heard(now);
			if (svc_lost)
				continue;
		}
		/* One step of one handshake in a round, which can take long on a small processor: then the
		 * service is heard again. The next round begins with the connection after that one. */
		bool stepped = false;
		for (int k = 0, first = turn; k < CONNS; k++) {
			int i = (first + k) % CONNS;
			struct conn *c = &conns[i];
			const struct pollfd *a = &p[C + 2 * i], *b = a + 1;
			if (c->is == FREE)
				continue;
			int64_t end = c->is == UP ? pump_deadline(&c->p) : c->end;
			if (c->again || (c->is == WAITS && c->since) || now >= end || (a->revents && a->fd == c->fd) || (b->revents && b->fd >= 0)) {
				if (c->is <= SHAKES && stepped) {
					c->again = true;
					continue;
				}
				bool shook = c->is == SHAKES;
				work(c, now);
				if (shook || c->is == SHAKES) {
					stepped = true;
					turn = (i + 1) % CONNS;
				}
			}
		}
		for (int i = 0; i < PORTS; i++)
			if (p[P + i].revents && ports[i].port && ports[i].fd == p[P + i].fd)
				take(ports[i].port, ports[i].fd, now);
		if (p[0].revents)
			greet(l);
	}
}

int main(int argc, char **argv)
{
	const char *path = NULL, *user = NULL, *mine = NULL;
	char err[256];
	size_t data = 24 << 20;
	struct passwd *pw, me;
	for (int i = 1; i + 1 < argc; i += 2) {
		const char *v = argv[i + 1];
		if (!strcmp(argv[i], "-socket"))
			path = v;
		else if (!strcmp(argv[i], "-dial"))
			dial_path = v;
		else if (!strcmp(argv[i], "-service-user"))
			user = v;
		else if (!strcmp(argv[i], "-user"))
			mine = v;
		else if (!strcmp(argv[i], "-max"))
			most = atoi(v);
		else if (!strcmp(argv[i], "-max-one"))
			most_one = atoi(v);
		else if (!strcmp(argv[i], "-max-person"))
			most_person = atoi(v);
		else if (!strcmp(argv[i], "-shakes"))
			shakes = atoi(v);
		else if (!strcmp(argv[i], "-data"))
			data = (size_t)atoi(v) << 20;
		else
			path = NULL, argc = 0;
	}
	if (!path || !dial_path || strlen(dial_path) > UNIXSOCK_PATH_MAX || !user || argc % 2 == 0 || most < 1 || most > MOST || most_one < 1 ||
	    most_one > most || most_person < 1 || shakes < 1 || data < 1 << 20) {
		fprintf(stderr, "usage: con-proxyd -socket PATH -dial PATH -service-user NAME [-user NAME] [-max N] [-max-one N] [-max-person N] [-shakes N] [-data MiB]\n");
		return 2;
	}
	if (!(pw = getpwnam(user))) {
		fprintf(stderr, "con-proxyd: there is no account %s\n", user);
		return 1;
	}
	service = pw->pw_uid;
	if (mine) {
		if (!(pw = getpwnam(mine)) || pw->pw_uid == 0 || pw->pw_uid == service || geteuid() != 0) {
			fprintf(stderr, "con-proxyd: -user needs root, and an account that is neither root's nor the service's\n");
			return 1;
		}
		me = *pw;
	}
	openlog("con-proxyd", LOG_PID, LOG_DAEMON);
	int l = unixsock_listen(path, 0666, err, sizeof err); /* who connects is looked at (greet) */
	if (l < 0) {
		fprintf(stderr, "con-proxyd: %s\n", err);
		return 1;
	}
	if ((mine && settle(&me, data, 4, 3 * CONNS + PORTS + 16)) || pen_private()) {
		fprintf(stderr, "con-proxyd: the account %s was not taken: %s\n", mine, strerror(errno));
		return 1;
	}
	return run(l);
}
