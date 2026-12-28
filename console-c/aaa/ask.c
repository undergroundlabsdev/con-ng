/* SPDX-License-Identifier: GPL-2.0-only */
/* ask: see ask.h. The model is console/internal/aaa: aaa.go's Check, radius.go's
 * radiusCheck and radsecCheck, tacacs.go's tacacsCheck, tacacsTLSCheck, tacacsExchange. */
#include "ask.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include "safefile.h"
#include "tacacs.h"

#define RADIUS_ODD_MAX 64

#define TOO_LONG "user name or password too long for %s: refused"

void ask_guard(void)
{
	int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		(void)!write(fd, "900", 3);
		close(fd);
	}
	/* after that: /proc/self is root's once this is said */
	prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
	signal(SIGPIPE, SIG_IGN);
}

long ask_input(void *buf, size_t cap)
{
	size_t n = 0;
	for (;;) {
		char over;
		ssize_t k = read(0, n < cap ? (char *)buf + n : &over, n < cap ? cap - n : 1);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 || (k > 0 && n == cap))
			return -1;
		if (k == 0)
			return (long)n;
		n += (size_t)k;
	}
}

int ask_output(const void *p, size_t n)
{
	size_t at = 0;
	while (at < n) {
		ssize_t k = write(1, (const char *)p + at, n - at);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return -1;
		at += (size_t)k;
	}
	return 0;
}

bool ask_parse(struct question *q, size_t n)
{
	struct wire_in w = {.p = q->raw, .len = n};
	char mode[8], transport[8], ma[2];
	wire_gets(&w, mode, sizeof mode - 1);
	wire_gets(&w, transport, sizeof transport - 1);
	size_t k;
	const uint8_t *s = wire_get(&w, AAA_SECRET_MAX, &k);
	memcpy(q->secret, s, k);
	q->secret_len = k;
	wire_gets(&w, q->server_name, AAA_NAME_MAX);
	wire_gets(&w, ma, 1);
	q->ma_optional = strcmp(ma, "1") == 0;
	q->timeout = (int64_t)wire_getn(&w, 10) * 1000;
	q->deadline = conn_now() + (int64_t)wire_getn(&w, 60000);
	conn_start(q->deadline - conn_now() + AAA_WORK_MS);
	q->nservers = (int)wire_getn(&w, AAA_MAX_SERVERS);
	for (int i = 0; i < q->nservers; i++)
		wire_gets(&w, q->server[i], AAA_SERVER_MAX);
	q->user.p = wire_get(&w, AAA_FIELD_MAX, &q->user.n);
	q->pw.p = wire_get(&w, AAA_FIELD_MAX, &q->pw.n);
	q->from.p = wire_get(&w, AAA_FIELD_MAX, &q->from.n);
	q->tacacs = strcmp(mode, "tacacs") == 0;
	q->tls = strcmp(transport, "tls") == 0;
	for (q->nfiles = 0; q->tls && !w.bad && w.at < n; q->nfiles++)
		if (q->nfiles == 2 || !aaafiles_get(q->raw, n, &w.at, &q->files[q->nfiles]))
			return false;
	return wire_end(&w) && (q->nfiles > 0) == q->tls && (q->tacacs || strcmp(mode, "radius") == 0) &&
	       (q->tls || transport[0] == '\0') && q->nservers > 0 && q->timeout > 0;
}

/* ---- one server ---- */

static void say(struct answer *a, const void *p, size_t n)
{
	a->len = n > AAA_TEXT_MAX ? AAA_TEXT_MAX : n;
	if (a->len > 0)
		memcpy(a->text, p, a->len);
	a->text[a->len] = '\0';
}

static void says(struct answer *a, const char *s)
{
	say(a, s, strlen(s));
}

__attribute__((format(printf, 2, 3))) static void sayf(struct answer *a, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(a->text, sizeof a->text, fmt, ap);
	va_end(ap);
	a->len = strlen(a->text);
}

/* The answer into a; false (with a text, perhaps) when it is not one to believe. */
static bool radius_take(const uint8_t *resp, size_t n, const uint8_t *req, struct bytes secret,
			bool need_ma, struct answer *a)
{
	struct bytes msg;
	enum radius_answer r = radius_answer(resp, n, req, secret, need_ma, &msg);
	if (r == RADIUS_NOT)
		return false;
	if (r == RADIUS_UNSIGNED) {
		says(a, "the server's answer has no Message-Authenticator: not believed (see the "
			"setting for servers that do not sign them)");
		return false;
	}
	a->reached = true;
	a->ok = r == RADIUS_YES;
	if (r == RADIUS_ODD)
		sayf(a, "unexpected RADIUS code %d", resp[0]);
	else
		say(a, msg.p, msg.n);
	return true;
}

/* The request; false when it is too long (then a says the final no). */
static bool radius_make(const struct question *q, struct bytes secret, uint8_t req[RADIUS_REQ_MAX],
			size_t *n, struct answer *a)
{
	uint8_t rnd[17];
	char host[HOST_NAME_MAX + 1] = "";
	conn_random(rnd, sizeof rnd);
	if (gethostname(host, sizeof host) != 0)
		host[0] = '\0';
	host[HOST_NAME_MAX] = '\0';
	*n = radius_request(req, secret, q->user, q->pw, q->from, (struct bytes){host, strlen(host)},
			    rnd, rnd[16]);
	if (*n > 0)
		return true;
	a->reached = true;
	sayf(a, TOO_LONG, "RADIUS");
	return false;
}

/* The three below: deadline is the end of this server's time, for all of it (aaa_share). */

/* UDP: sent twice at most, half the time each; what is not a believable answer is passed
 * over (someone else's packet must not end the wait). */
static void radius_udp(const struct question *q, int64_t deadline, struct answer *a)
{
	const struct bytes secret = {q->secret, q->secret_len};
	uint8_t req[RADIUS_REQ_MAX];
	uint8_t resp[RADIUS_RESP_MAX + 1];
	char err[CONN_ERR_MAX];
	size_t n;
	const int64_t wait = deadline - conn_now();
	if (!radius_make(q, secret, req, &n, a))
		return;
	int fd = conn_dial(a->server, SOCK_DGRAM, deadline, err);
	if (fd < 0) {
		says(a, err);
		return;
	}
	int odd = 0; /* packets that were not the answer */
	for (int tries = 0; tries < 2 && conn_now() < deadline; tries++) {
		ssize_t w;
		while ((w = send(fd, req, n, MSG_NOSIGNAL)) < 0 && errno == EINTR)
			;
		if (w < 0) {
			sayf(a, "write udp %s: %s", a->server, safefile_errstr(errno));
			goto out;
		}
		int64_t half = conn_now() + wait / 2;
		if (half > deadline)
			half = deadline;
		while (conn_wait(fd, POLLIN, half) == 0) {
			ssize_t k = recv(fd, resp, sizeof resp, 0);
			if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
				continue;
			if (k < 0)
				break; /* refused: the next try, or none */
			if (radius_take(resp, (size_t)k, req, secret, !q->ma_optional, a))
				goto out;
			if (++odd == RADIUS_ODD_MAX) {
				/* They cost time that no wait counts, and anyone can send them in
				 * the server's name: not its silence (conn.h). */
				conn_give_up();
				says(a, "many packets, none of them an answer that checks out");
				goto out;
			}
		}
	}
	if (a->len == 0)
		says(a, "no answer (down, or the shared secret is not the server's)");
out:
	close(fd);
	explicit_bzero(req, sizeof req);
}

static void radius_tls(const struct question *q, const struct ask_tls *tls, int64_t deadline,
		       struct answer *a)
{
	static const struct bytes secret = {RADSEC_SECRET, sizeof RADSEC_SECRET - 1};
	uint8_t req[RADIUS_REQ_MAX];
	uint8_t resp[RADIUS_RESP_MAX];
	char err[CONN_ERR_MAX];
	size_t n;
	struct conn c;
	if (!radius_make(q, secret, req, &n, a))
		return;
	int64_t before = conn_work();
	if (tls->dial(&c, q, a->server, deadline, err) != 0) {
		sayf(a, "TLS: %s", err);
		goto out;
	}
	a->shake = conn_work() - before;
	if (c.write(&c, req, n, deadline, err) != 0) {
		says(a, err);
	} else if (c.read(&c, resp, 4, deadline, err) != 0) {
		sayf(a, "no answer: %s", err);
	} else if ((n = (size_t)resp[2] << 8 | resp[3]) < 20 || n > sizeof resp) {
		says(a, "the server's answer does not make sense");
	} else if (c.read(&c, resp + 4, n - 4, deadline, err) != 0) {
		sayf(a, "no whole answer: %s", err);
	} else if (!radius_take(resp, n, req, secret, false, a)) {
		/* over TLS a Message-Authenticator is not required; one there must be right */
		says(a, "the server's answer does not check out");
	}
	c.close(&c);
out:
	explicit_bzero(req, sizeof req);
}

static void tacacs_ask(const struct question *q, const struct ask_tls *tls, int64_t deadline,
		       struct answer *a)
{
	const struct bytes key = {q->secret, q->tls ? 0 : q->secret_len};
	uint8_t start[TACACS_START_MAX], session[4], hdr[TACACS_HDR], *body = NULL;
	char err[CONN_ERR_MAX];
	struct conn c;
	conn_random(session, sizeof session);
	size_t n = tacacs_start(start, session, key, q->tls, q->user, q->pw, q->from);
	if (n == 0) {
		a->reached = true;
		sayf(a, TOO_LONG, "TACACS+");
		return;
	}
	int64_t before = conn_work();
	if (q->tls) {
		if (tls->dial(&c, q, a->server, deadline, err) != 0) {
			sayf(a, "TLS: %s", err);
			goto wipe;
		}
		a->shake = conn_work() - before;
	} else {
		int fd = conn_dial(a->server, SOCK_STREAM, deadline, err);
		if (fd < 0) {
			says(a, err);
			goto wipe;
		}
		conn_plain(&c, fd);
	}
	if (c.write(&c, start, n, deadline, err) != 0) {
		says(a, err);
		goto out;
	}
	if (c.read(&c, hdr, sizeof hdr, deadline, err) != 0) {
		sayf(a, "no answer: %s", err);
		goto out;
	}
	n = tacacs_reply_len(hdr, session);
	if (n == 0) {
		says(a, "the server's answer does not make sense");
		goto out;
	}
	body = malloc(n);
	if (body == NULL) {
		conn_give_up();
		says(a, safefile_errstr(ENOMEM));
		goto out;
	}
	if (c.read(&c, body, n, deadline, err) != 0) {
		sayf(a, "no whole answer: %s", err);
		goto out;
	}
	struct bytes msg;
	int status;
	switch (tacacs_reply(hdr, body, n, key, q->tls, &msg, &status)) {
	case TACACS_YES:
		a->ok = a->reached = true;
		say(a, msg.p, msg.n);
		break;
	case TACACS_NO:
		a->reached = true;
		say(a, msg.p, msg.n);
		break;
	case TACACS_MORE:
		a->reached = true;
		sayf(a, "the server asked for more (status %d): refused", status);
		break;
	case TACACS_ERROR:
		sayf(a, "the server had an error: %.*s", (int)(msg.n > 900 ? 900 : msg.n),
		     (const char *)msg.p);
		break;
	case TACACS_IN_TLS:
		says(a, "the server obfuscated its answer inside TLS (RFC 9887 forbids it): not believed");
		break;
	case TACACS_CLEAR:
		says(a, "the server answered without the shared key's obfuscation: not believed");
		break;
	case TACACS_NONSENSE:
		says(a, "the answer does not make sense: is the shared key the server's?");
		break;
	}
out:
	c.close(&c);
	free(body);
wipe:
	explicit_bzero(start, sizeof start);
}

/* The servers in order, until one answers. A further one is asked if the unit's own work for it
 * (as much as for the dearest so far: a TLS handshake) and a short wait still fit: one that is
 * up answers in milliseconds, and its no must be heard. If not even that fits, asking would end
 * every login as "no time", and with every server silent the unit's own password would never
 * be heard. */
void ask_check(const struct question *q, const struct ask_tls *tls, struct answer *a)
{
	int64_t most = 0, shake = 0;
	for (int i = 0; i < q->nservers; i++) {
		int64_t left = q->deadline - conn_now(), work = conn_work();
		if (i > 0 && (left <= 0 || !conn_fits(most))) {
			char text[AAA_TEXT_MAX + 1];
			snprintf(text, sizeof text, "%s", a->text);
			sayf(a, "%.900s; no time for the servers after it", text);
			return;
		}
		memset(a, 0, sizeof *a);
		a->server = q->server[i];
		int64_t deadline = conn_now() + aaa_share((long)left, (long)q->timeout, q->nservers - 1 - i);
		if (q->tls && tls == NULL)
			says(a, "TLS is set without its files");
		else if (q->tacacs)
			tacacs_ask(q, tls, deadline, a);
		else if (q->tls)
			radius_tls(q, tls, deadline, a);
		else
			radius_udp(q, deadline, a);
		if (a->shake < shake)
			a->shake = shake;
		shake = a->shake;
		if (a->reached)
			return;
		a->ok = false;
		work = conn_work() - work;
		if (work > most)
			most = work;
	}
}

static int answer(char kind, const char *server, const void *text, size_t n, int64_t shake,
		  const char *stale)
{
	uint8_t out[AAA_ANSWER_MAX];
	struct wire_out w = {.p = out, .cap = sizeof out, .len = 1};
	out[0] = (uint8_t)kind;
	wire_puts(&w, server);
	wire_put(&w, text, n);
	wire_putn(&w, (unsigned long)(shake < AAA_SHAKE_MAX ? shake : AAA_SHAKE_MAX));
	wire_puts(&w, stale);
	return w.bad || ask_output(out, w.len) != 0 ? 1 : 0;
}

int ask_main(const struct ask_tls *tls)
{
	const size_t cap = AAA_ASK_MAX + (tls != NULL ? 2 * AAAFILES_WIRE_MAX : 0);
	struct question *q = calloc(1, sizeof *q);
	struct answer *a = calloc(1, sizeof *a);
	if (q == NULL || a == NULL || (q->raw = malloc(cap)) == NULL)
		return answer('B', "", "no memory", 9, 0, ""); /* the unit's want, not the servers' silence */
	long n = ask_input(q->raw, cap);
	int rc = 1;
	if (n >= 0 && ask_parse(q, (size_t)n)) {
		char err[AAA_TEXT_MAX + 1] = "", e[AAA_TEXT_MAX + 1] = "";
		int bad = q->tls && tls != NULL ? tls->load(&q->files[0], err, sizeof err) : 0;
		if (bad != 0 && q->nfiles == 2 && tls->load(&q->files[1], e, sizeof e) == 0)
			bad = 0;
		if (bad != 0) {
			rc = answer(bad == -2 ? 'R' : 'E', "", err, strlen(err), 0, "");
		} else {
			ask_check(q, tls, a);
			rc = answer(a->reached ? (a->ok ? 'Y' : 'N') : conn_late() ? 'B' : 'U', a->server,
				    a->text, a->len, a->shake, err);
		}
	}
	explicit_bzero(q->raw, n > 0 ? (size_t)n : 0); /* not all of cap: that much RAM was never used */
	explicit_bzero(q, sizeof *q);
	return rc;
}
