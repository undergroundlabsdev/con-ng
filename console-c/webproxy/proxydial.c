/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-proxydial: connects the front (con-proxyd) to the devices behind the systems' ports
 * (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md, B4).
 *
 *   con-proxydial -socket PATH -service-user NAME -front-user NAME [-user NAME] [-max N] [-max-one N] [-data MiB]
 *   con-proxydial tls | look        its children (tlsdev.h); nobody types this
 *
 * Started as root it runs as -user's account once it listens. One line of JSON is a request:
 *
 *   from the service {"op":"systems","list":[{"n":103,"host":"192.0.2.31","port":443,"tls":"old","ver":"1.2","sha384":"..."}]}
 *                        the whole list, each time; good while this connection stays open. {"ok":true,"ssl3":true}
 *                    {"op":"probe","host":"192.0.2.31","port":443,"tls":"old"}   one look at a device
 *   from the front   {"op":"connect","n":103}   {"ok":true} with a socket: plain bytes to and from the device
 *
 * A request of the service may have a number, "req":12, which its answer has too.
 *
 * or {"error":CODE,"text":...}: busy, device (not reached), tls, cert (another one; "sha384" has it), request.
 * Whoever asked keeps the connection as long as the socket is used: that is what is counted.
 *
 * Only the service can name an address. This process never waits: names are looked up and connections
 * made in processes of their own, and TLS with a device is spoken in one for each system.
 */
#include "../proxy/dial.h"
#include "pen.h"
#include "pump.h"
#include "tlsdev.h"
#include "unixsock.h"
#include "wire.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#define MAX_SYSTEMS 32
#define MAX_ASKERS 80
#define CONNECT_MS 10000
#define ANSWER_MS 25000 /* a child's, for one handshake */
/* A child tells of every handshake within 20 s, also when the browser has gone meanwhile. One that says nothing
 * at all for this long hangs, and is ended. (Long: its good connections end with it, and a slow unit may work at
 * many handshakes at once.) */
#define HANG_MS 60000
#define LOOKS 2
#define ASK_MS 5000 /* for a new asker to say what it wants */

struct sys {
	int n, port;
	char host[254], sha384[97], ver[8], tls[5];
	pid_t child; /* the one that speaks TLS with it; 0 once it is reaped: a number that may be another's by then is never signalled */
	int ctl;     /* 0: there is none */
	int asked;   /* the handshakes that it has not told about yet */
	int64_t due; /* it has to say something by then; 0: it was asked nothing */
};

enum what { FREE, NEW, DIALS, SHAKES, HAS, LOOKING };

struct asker {
	enum what is;
	int fd, id, n;
	int req; /* the number of its request */
	bool service, listed; /* listed: it sent the list */
	pid_t helper; /* DIALS, LOOKING; 0 once it is reaped */
	int from;     /* the helper's socket */
	int plain;    /* SHAKES: the asker's end */
	int64_t end;
	struct lines l;
};

/* What a helper process says. */
struct dialled { bool ok; char text[200]; };

static struct sys systems[MAX_SYSTEMS];
static int nsystems, most = 32, most_one = 16;
static struct asker askers[MAX_ASKERS];
static uid_t service, front;
static size_t data = 24 << 20;
static int next_id;

static void send_answer(int fd, struct buf *b, int req)
{
	if (req)
		buf_addf(b, ",\"req\":%d", req);
	buf_adds(b, "}\n");
	if (!b->oom)
		(void)!send_with(fd, b->p, b->len, -1, -1);
	buf_free(b);
}

static void answer(int fd, const char *code, const char *text, const char *sha384, int req)
{
	struct buf b = { 0 };
	buf_addf(&b, "{\"error\":\"%s\"", code);
	add_text(&b, "text", text);
	if (sha384 && sha384[0])
		add_text(&b, "sha384", sha384);
	send_answer(fd, &b, req);
}

static bool hand_over(int fd, int sock)
{
	static const char ok[] = "{\"ok\":true}\n";
	return send_with(fd, ok, sizeof ok - 1, sock, -1) == 0;
}

/* --- the processes --- */

/* In a new process: nothing is open but 0 to 2 and keep's. */
static void close_others(const int *keep, int n)
{
	int max = 1024;
	struct rlimit r;
	if (getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_cur < 1024)
		max = (int)r.rlim_cur;
	for (int fd = 3; fd < max; fd++) {
		bool k = false;
		for (int i = 0; i < n; i++)
			k |= keep[i] == fd;
		if (!k)
			close(fd);
	}
}

static pid_t branch(void)
{
	pid_t p = fork();
	if (p == 0) {
		sigset_t none;
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		prctl(PR_SET_PDEATHSIG, SIGKILL);
	}
	return p;
}

/* Becomes "con-proxydial NAME" with a (and b) as 3 (and 4), a program of its own: the list is
 * not in its memory. */
static void become(const char *name, int a, int b)
{
	int x = fcntl(a, F_DUPFD, 10), y = b < 0 ? -1 : fcntl(b, F_DUPFD, 10), keep[2] = { 3, 4 };
	if (x < 0 || dup2(x, 3) < 0 || (b >= 0 && (y < 0 || dup2(y, 4) < 0)))
		_exit(1);
	close_others(keep, b < 0 ? 1 : 2);
	char *const argv[] = { "con-proxydial", (char *)(uintptr_t)name, NULL }, *const env[] = { NULL };
	execve("/proc/self/exe", argv, env);
	_exit(1);
}

static struct dev_set set_of(const struct sys *s)
{
	struct dev_set d = { .old = strcmp(s->tls, "old") == 0, .most = most_one };
	snprintf(d.host, sizeof d.host, "%s", s->host);
	snprintf(d.ver, sizeof d.ver, "%s", s->ver);
	snprintf(d.sha384, sizeof d.sha384, "%s", s->sha384);
	return d;
}

/* The helper of a connect: the device's socket, or why there is none. */
static void dials(int to, const struct sys *s)
{
	struct dialled d = { 0 };
	int fd = dial_device(s->host, s->port, CONNECT_MS, d.text, sizeof d.text);
	d.ok = fd >= 0;
	_exit(send_with(to, &d, sizeof d, fd, -1) ? 1 : 0);
}

/* The helper of a probe: a look, and for old SSL/TLS again with one old version alone if the device
 * breaks off. */
static void looks_at(int to, const struct sys *s)
{
	static const char *const tries[] = { "", "1.0", "ssl3" };
	struct dev_look l = { 0 }, first = { 0 };
	bool old = strcmp(s->tls, "old") == 0;
	for (int i = 0; i < (!old ? 1 : tlsdev_has_ssl3() ? 3 : 2); i++) {
		struct dev_set d = set_of(s);
		int pair[2], none[2], fd = dial_device(s->host, s->port, CONNECT_MS, l.text, sizeof l.text);
		snprintf(l.code, sizeof l.code, "device");
		snprintf(d.ver, sizeof d.ver, "%s", tries[i]);
		if (fd >= 0) {
			memset(&l, 0, sizeof l);
			if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
				_exit(1);
			pid_t p = branch();
			if (p == 0)
				become("look", pair[1], fd);
			close(pair[1]);
			close(fd);
			struct pollfd w = { .fd = pair[0], .events = POLLIN };
			if (p < 0 || send_with(pair[0], &d, sizeof d, -1, -1) || poll(&w, 1, ANSWER_MS) != 1 ||
			    recv_with(pair[0], &l, sizeof l, none) != (ssize_t)sizeof l) {
				memset(&l, 0, sizeof l);
				snprintf(l.code, sizeof l.code, "tls");
				snprintf(l.text, sizeof l.text, "The look at the device ended early.");
			}
			close(pair[0]);
			if (p > 0) {
				kill(p, SIGKILL);
				waitpid(p, NULL, 0);
			}
		}
		if (i == 0)
			first = l;
		if (strcmp(l.code, "tls") != 0)
			break;
	}
	if (l.code[0]) /* the first reason is for the versions that most devices have */
		l = first;
	_exit(send_with(to, &l, sizeof l, -1, -1) ? 1 : 0);
}

static bool help(struct asker *a, const struct sys *s, bool look)
{
	int pair[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
		return false;
	pid_t p = branch();
	if (p == 0) {
		close_others(&pair[1], 1);
		if (look)
			looks_at(pair[1], s);
		dials(pair[1], s);
	}
	close(pair[1]);
	if (p < 0) {
		close(pair[0]);
		return false;
	}
	a->helper = p;
	a->from = pair[0];
	a->is = look ? LOOKING : DIALS;
	a->end = now_ms() + (look ? 3 * (CONNECT_MS + ANSWER_MS) : CONNECT_MS + 5000);
	return true;
}

/* The child that speaks TLS with s's device, started if there is none. */
static bool child_of(struct sys *s)
{
	if (s->ctl)
		return true;
	int pair[2];
	struct dev_set d = set_of(s);
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
		return false;
	pid_t p = branch();
	if (p == 0)
		become("tls", pair[1], -1);
	close(pair[1]);
	if (p < 0) {
		close(pair[0]);
		return false;
	}
	(void)!send_with(pair[0], &d, sizeof d, -1, -1); /* (it has ended already: shaken sees that) */
	s->child = p;
	s->ctl = pair[0];
	return true;
}

static void end_child(struct sys *s)
{
	if (!s->ctl)
		return;
	if (s->child)
		kill(s->child, SIGKILL);
	close(s->ctl);
	s->child = 0;
	s->ctl = 0;
	s->asked = 0;
	s->due = 0;
}

/* --- askers --- */

static struct sys *system_at(int n)
{
	for (int i = 0; i < nsystems; i++)
		if (systems[i].n == n)
			return &systems[i];
	return NULL;
}

static void forget_all(void)
{
	for (int i = 0; i < nsystems; i++)
		end_child(&systems[i]);
	nsystems = 0;
}

static void leave(struct asker *a)
{
	if (a->listed)
		forget_all(); /* the service has gone: nothing is a listed device any more */
	if (a->helper)
		kill(a->helper, SIGKILL);
	if (a->from >= 0)
		close(a->from);
	if (a->plain >= 0)
		close(a->plain);
	lines_free(&a->l);
	close(a->fd);
	*a = (struct asker){ .fd = -1, .from = -1, .plain = -1 };
}

static void refuse(struct asker *a, const char *code, const char *text, const char *sha384)
{
	answer(a->fd, code, text, sha384, a->req);
	leave(a);
}

static bool take_systems(const struct gj *list)
{
	static struct sys next[MAX_SYSTEMS];
	int n = 0;
	if (!list || list->type != GJ_ARRAY)
		return false;
	memset(next, 0, sizeof next);
	for (const struct gj *o = list->child; o; o = o->next, n++) {
		struct sys *s = &next[n];
		if (n == MAX_SYSTEMS || o->type != GJ_OBJECT || !number_of(o, "n", 1, 9999, &s->n) || !number_of(o, "port", 1, 65535, &s->port) ||
		    !text_of(o, "host", s->host, sizeof s->host) || !s->host[0] || !text_of(o, "tls", s->tls, sizeof s->tls) ||
		    !text_of(o, "ver", s->ver, sizeof s->ver) || !text_of(o, "sha384", s->sha384, sizeof s->sha384))
			return false;
		if (strcmp(s->tls, "none") != 0 && ((strcmp(s->tls, "new") != 0 && strcmp(s->tls, "old") != 0) || strlen(s->sha384) != 96 || !s->ver[0]))
			return false; /* without an accepted certificate it is not to be listed */
	}
	for (int i = 0; i < nsystems; i++) {
		struct sys *was = &systems[i], *is = NULL;
		for (int j = 0; j < n; j++)
			if (next[j].n == was->n && next[j].port == was->port && !strcmp(next[j].host, was->host) && !strcmp(next[j].tls, was->tls) &&
			    !strcmp(next[j].ver, was->ver) && !strcmp(next[j].sha384, was->sha384))
				is = &next[j];
		if (is) {
			is->child = was->child;
			is->ctl = was->ctl;
			is->asked = was->asked;
			is->due = was->due;
		} else {
			end_child(was);
		}
	}
	memcpy(systems, next, sizeof systems);
	nsystems = n;
	return true;
}

static int places(int n)
{
	int k = 0;
	for (int i = 0; i < MAX_ASKERS; i++)
		k += (askers[i].is == DIALS || askers[i].is == SHAKES || askers[i].is == HAS) && (!n || askers[i].n == n);
	return k;
}

/* One request; the asker may be gone afterwards. */
static void request(struct asker *a, const char *line, size_t len)
{
	struct gj *o = NULL;
	char err[128], op[16] = "";
	if (gj_parse(line, len, &o, err, sizeof err) || o->type != GJ_OBJECT || !text_of(o, "op", op, sizeof op)) {
		refuse(a, "request", "not a request", NULL);
	} else if (a->service && member(o, "req") && !number_of(o, "req", 1, INT32_MAX, &a->req)) {
		refuse(a, "request", "not a request", NULL);
	} else if (a->service && strcmp(op, "systems") == 0) {
		if (!take_systems(member(o, "list"))) {
			refuse(a, "request", "not a list of systems", NULL);
		} else {
			a->listed = true;
			struct buf b = { 0 };
			buf_addf(&b, "{\"ok\":true,\"ssl3\":%s", tlsdev_has_ssl3() ? "true" : "false");
			send_answer(a->fd, &b, a->req); /* (if it has gone, that is heard) */
			a->req = 0;
		}
	} else if (a->service && strcmp(op, "probe") == 0) {
		static const char *const known[] = { "op", "req", "host", "port", "tls", NULL };
		struct sys s = { 0 };
		int looks = 0;
		for (int i = 0; i < MAX_ASKERS; i++)
			looks += askers[i].is == LOOKING;
		if (!only(o, known) || !text_of(o, "host", s.host, sizeof s.host) || !s.host[0] || !number_of(o, "port", 1, 65535, &s.port) ||
		    !text_of(o, "tls", s.tls, sizeof s.tls) || (strcmp(s.tls, "none") != 0 && strcmp(s.tls, "new") != 0 && strcmp(s.tls, "old") != 0))
			refuse(a, "request", "not a device to look at", NULL);
		else if (looks >= LOOKS)
			refuse(a, "busy", "con-ng looks at other devices already. Try again in a moment.", NULL);
		else if (!help(a, &s, strcmp(s.tls, "none") != 0))
			refuse(a, "device", "con-ng has too little memory.", NULL);
		else
			a->n = 0;
	} else if (strcmp(op, "connect") == 0) {
		static const char *const known[] = { "op", "n", NULL };
		int n = 0;
		struct sys *s = only(o, known) && number_of(o, "n", 1, 9999, &n) ? system_at(n) : NULL;
		if (!s)
			refuse(a, "request", "no such system", NULL);
		else if (places(0) >= most || places(n) >= most_one)
			refuse(a, "busy", "all places are taken", NULL);
		else if (!help(a, s, false))
			refuse(a, "device", "con-ng has too little memory.", NULL);
		else
			a->n = n;
	} else {
		refuse(a, "request", "not a request for this account", NULL);
	}
	gj_free(o);
}

static void heard(struct asker *a)
{
	int r = lines_read(&a->l, a->fd);
	size_t n;
	char *line;
	if (r == 0)
		return;
	if (r < 0 || a->is != NEW) { /* gone; or it says something while its socket is used */
		leave(a);
		return;
	}
	while (a->is == NEW && (line = lines_next(&a->l, &n)))
		request(a, line, n);
}

/* The helper of a connect has the device's socket, or not. */
static void dialled(struct asker *a)
{
	struct dialled d;
	int fds[2], pair[2];
	const int small = PUMP_BUF;
	ssize_t r = recv_with(a->from, &d, sizeof d, fds);
	if (r < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	close(a->from);
	a->from = -1; /* (it ends by itself now) */
	if (r != (ssize_t)sizeof d || !d.ok || fds[0] < 0) {
		refuse(a, "device", r == (ssize_t)sizeof d ? d.text : "The device's name was not found in time.", NULL);
		return;
	}
	struct sys *s = system_at(a->n);
	if (a->n == 0 || (s && strcmp(s->tls, "none") == 0)) {
		if (!a->n) { /* only a look: it answers */
			struct buf b = { 0 };
			buf_adds(&b, "{\"ok\":true");
			send_answer(a->fd, &b, a->req);
		}
		bool ok = a->n && hand_over(a->fd, fds[0]);
		close(fds[0]);
		if (ok)
			a->is = HAS;
		else
			leave(a);
		return;
	}
	if (!s || !child_of(s) || socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair)) {
		close(fds[0]);
		refuse(a, s ? "device" : "request", s ? "con-ng has too little memory." : "no such system", NULL);
		return;
	}
	for (int i = 0; i < 2; i++)
		setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
	struct dev_job j = { .id = a->id = ++next_id };
	a->plain = pair[0];
	a->is = SHAKES;
	a->end = now_ms() + ANSWER_MS;
	bool ok = send_with(s->ctl, &j, sizeof j, fds[0], pair[1]) == 0;
	if (ok && s->asked++ == 0)
		s->due = now_ms() + HANG_MS;
	close(fds[0]);
	close(pair[1]);
	if (!ok)
		refuse(a, "tls", "The program that speaks with the device has ended.", NULL);
}

static void looked(struct asker *a)
{
	struct dev_look l;
	int fds[2];
	ssize_t r = recv_with(a->from, &l, sizeof l, fds);
	if (r < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (r != (ssize_t)sizeof l) {
		refuse(a, "device", "The look at the device took too long.", NULL);
		return;
	}
	/* From a process that has read a device's bytes: each text has an end. */
	char *const t[] = { l.code, l.text, l.ver, l.cipher, l.sha384, l.subject, l.issuer, l.from, l.until, l.key };
	const size_t most_of[] = { sizeof l.code, sizeof l.text, sizeof l.ver, sizeof l.cipher, sizeof l.sha384, sizeof l.subject,
				   sizeof l.issuer, sizeof l.from, sizeof l.until, sizeof l.key };
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		t[i][most_of[i] - 1] = 0;
	if (l.code[0]) {
		refuse(a, strcmp(l.code, "device") == 0 ? "device" : "tls", l.text, NULL);
		return;
	}
	struct buf b = { 0 };
	buf_adds(&b, "{\"ok\":true");
	add_text(&b, "ver", l.ver);
	add_text(&b, "cipher", l.cipher);
	add_text(&b, "sha384", l.sha384);
	add_text(&b, "subject", l.subject);
	add_text(&b, "issuer", l.issuer);
	add_text(&b, "from", l.from);
	add_text(&b, "until", l.until);
	add_text(&b, "key", l.key);
	send_answer(a->fd, &b, a->req);
	leave(a);
}

/* A system's child is ended, if it has not yet, and whoever waits for it is told. */
static void child_gone(struct sys *s)
{
	end_child(s);
	for (int i = 0; i < MAX_ASKERS; i++)
		if (askers[i].is == SHAKES && askers[i].n == s->n)
			refuse(&askers[i], "tls", "The program that speaks with the device has ended.", NULL);
}

/* Returns when to look again, or -1. */
static int64_t end_hanging(int64_t now)
{
	int64_t next = -1;
	for (int i = 0; i < nsystems; i++) {
		struct sys *s = &systems[i];
		if (!s->ctl || !s->due)
			continue;
		if (now >= s->due) {
			struct pollfd p = { .fd = s->ctl, .events = POLLIN };
			if (poll(&p, 1, 0) == 0) {
				syslog(LOG_WARNING, "a system's child did not answer any more, and was ended");
				child_gone(s);
			}
		} else if (next < 0 || s->due < next) {
			next = s->due;
		}
	}
	return next;
}

/* A child says how a handshake went. */
static void shaken(struct sys *s)
{
	struct dev_answer w;
	int fds[2];
	ssize_t r = recv_with(s->ctl, &w, sizeof w, fds);
	if (r < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	for (int i = 0; i < 2; i++)
		if (fds[i] >= 0)
			close(fds[i]);
	if (r != (ssize_t)sizeof w) { /* it has ended, after its rest or otherwise */
		child_gone(s);
		return;
	}
	if (s->asked > 0)
		s->asked--;
	s->due = s->asked ? now_ms() + HANG_MS : 0;
	w.code[sizeof w.code - 1] = w.text[sizeof w.text - 1] = w.sha384[sizeof w.sha384 - 1] = 0;
	for (int i = 0; i < MAX_ASKERS; i++) {
		struct asker *a = &askers[i];
		if (a->is != SHAKES || a->id != w.id || a->n != s->n)
			continue;
		if (w.code[0]) {
			bool cert = strcmp(w.code, "cert") == 0;
			refuse(a, cert ? "cert" : strcmp(w.code, "busy") == 0 ? "busy" : "tls", w.text, cert ? w.sha384 : NULL);
		} else if (hand_over(a->fd, a->plain)) {
			close(a->plain);
			a->plain = -1;
			a->is = HAS;
		} else {
			leave(a);
		}
		return;
	}
}

static void take(int listener)
{
	int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	uid_t who;
	if (fd < 0)
		return;
	if (unixsock_peer_uid(fd, &who) || (who != service && who != front)) {
		answer(fd, "request", "not for this account", NULL, 0);
		close(fd);
		return;
	}
	for (int i = 0; i < MAX_ASKERS; i++)
		if (askers[i].is == FREE) {
			bool svc = who == service;
			askers[i] = (struct asker){ .is = NEW, .fd = fd, .from = -1, .plain = -1, .service = svc, .end = now_ms() + ASK_MS, .l = { .most = svc ? 32 * 1024 : 256 } };
			return;
		}
	answer(fd, "busy", "all places are taken", NULL, 0);
	close(fd);
}

/* It has a time by which something has to come. The service's connection with the list stays. */
static bool timed(const struct asker *a)
{
	return (a->is == NEW && !a->listed) || a->is == DIALS || a->is == SHAKES || a->is == LOOKING;
}

static void late(struct asker *a)
{
	if (a->is == NEW)
		leave(a);
	else if (a->is == DIALS)
		refuse(a, "device", "The device's name was not found in time.", NULL);
	else if (a->is == LOOKING)
		refuse(a, "device", "The look at the device took too long.", NULL);
	else
		refuse(a, "tls", "The device took the connection, and did not answer to TLS.", NULL);
}

static void reap(int sig)
{
	struct signalfd_siginfo si;
	int st;
	pid_t p;
	while (read(sig, &si, sizeof si) > 0)
		;
	while ((p = waitpid(-1, &st, WNOHANG)) > 0) {
		for (int i = 0; i < nsystems; i++)
			if (systems[i].child == p)
				systems[i].child = 0;
		for (int i = 0; i < MAX_ASKERS; i++)
			if (askers[i].helper == p)
				askers[i].helper = 0;
		if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS)
			syslog(LOG_WARNING, "a child asked for what it may not have, and was ended");
	}
}

static int run(int l)
{
	sigset_t set;
	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	sigprocmask(SIG_BLOCK, &set, NULL);
	signal(SIGPIPE, SIG_IGN);
	int sig = signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
	if (sig < 0)
		return 1;
	for (int i = 0; i < MAX_ASKERS; i++)
		askers[i] = (struct asker){ .fd = -1, .from = -1, .plain = -1 };
	for (;;) {
		enum { A = 2, F = A + MAX_ASKERS, S = F + MAX_ASKERS, ALL = S + MAX_SYSTEMS };
		static struct pollfd p[ALL];
		int n[MAX_SYSTEMS];
		int64_t now = now_ms(), next = end_hanging(now);
		p[0] = (struct pollfd){ .fd = l, .events = POLLIN };
		p[1] = (struct pollfd){ .fd = sig, .events = POLLIN };
		for (int i = 0; i < MAX_ASKERS; i++) {
			struct asker *a = &askers[i];
			if (timed(a) && now >= a->end)
				late(a);
			p[A + i] = (struct pollfd){ .fd = a->is == FREE ? -1 : a->fd, .events = POLLIN };
			p[F + i] = (struct pollfd){ .fd = a->from, .events = POLLIN };
			if (timed(a) && (next < 0 || a->end < next))
				next = a->end;
		}
		for (int i = 0; i < MAX_SYSTEMS; i++) {
			n[i] = i < nsystems && systems[i].ctl ? systems[i].n : 0;
			p[S + i] = (struct pollfd){ .fd = n[i] ? systems[i].ctl : -1, .events = POLLIN };
		}
		if (poll(p, ALL, next < 0 ? -1 : (int)(next - now)) < 0) {
			if (errno == EINTR)
				continue;
			return 1;
		}
		/* What a round before it changed is not acted on: the descriptors are compared. */
		for (int i = 0; i < MAX_SYSTEMS; i++) {
			struct sys *s = n[i] && p[S + i].revents ? system_at(n[i]) : NULL;
			if (s && s->ctl == p[S + i].fd)
				shaken(s);
		}
		for (int i = 0; i < MAX_ASKERS; i++) {
			struct asker *a = &askers[i];
			if (p[F + i].revents && a->from == p[F + i].fd) {
				if (a->is == DIALS)
					dialled(a);
				else if (a->is == LOOKING)
					looked(a);
			}
			if (p[A + i].revents && a->is != FREE && a->fd == p[A + i].fd)
				heard(a);
		}
		if (p[1].revents)
			reap(sig);
		if (p[0].revents)
			take(l);
	}
}

static uid_t account(const char *name, struct passwd *out)
{
	struct passwd *p = name ? getpwnam(name) : NULL;
	if (!p) {
		fprintf(stderr, "con-proxydial: there is no account %s\n", name ? name : "(none given)");
		exit(1);
	}
	if (out)
		*out = *p;
	return p->pw_uid;
}

int main(int argc, char **argv)
{
	const char *path = NULL, *svc = NULL, *frt = NULL, *mine = NULL;
	char err[256];
	struct passwd me;
	if (argc == 2 && (strcmp(argv[1], "tls") == 0 || strcmp(argv[1], "look") == 0)) {
		if (pen_private())
			return 1;
#ifdef __SANITIZE_ADDRESS__
		const bool pen = false; /* the sanitizer asks for more; the tests run without it too */
#else
		const bool pen = true;
#endif
		/* (not return: what a library does at a program's end is more than the pen allows) */
		_exit(argv[1][0] == 't' ? tlsdev_run(3, pen) : tlsdev_look(3, 4, pen));
	}
	for (int i = 1; i + 1 < argc; i += 2) {
		const char *v = argv[i + 1];
		if (!strcmp(argv[i], "-socket"))
			path = v;
		else if (!strcmp(argv[i], "-service-user"))
			svc = v;
		else if (!strcmp(argv[i], "-front-user"))
			frt = v;
		else if (!strcmp(argv[i], "-user"))
			mine = v;
		else if (!strcmp(argv[i], "-max"))
			most = atoi(v);
		else if (!strcmp(argv[i], "-max-one"))
			most_one = atoi(v);
		else if (!strcmp(argv[i], "-data"))
			data = (size_t)atoi(v) << 20;
		else
			path = NULL, argc = 0;
	}
	if (!path || !svc || !frt || argc % 2 == 0 || most < 1 || most > 64 || most_one < 1 || most_one > most || data < 1 << 20) {
		fprintf(stderr, "usage: con-proxydial -socket PATH -service-user NAME -front-user NAME [-user NAME] [-max N] [-max-one N] [-data MiB]\n");
		return 2;
	}
	service = account(svc, NULL);
	front = account(frt, NULL);
	openlog("con-proxydial", LOG_PID, LOG_DAEMON);
	if (mine && (account(mine, &me) == 0 || me.pw_uid == service || me.pw_uid == front || geteuid() != 0)) {
		fprintf(stderr, "con-proxydial: -user needs root, and an account that is neither root's, the service's nor the front's\n");
		return 1;
	}
	int l = unixsock_listen(path, 0666, err, sizeof err); /* who may ask is looked at for each connection */
	if (l < 0) {
		fprintf(stderr, "con-proxydial: %s\n", err);
		return 1;
	}
	if ((mine && settle(&me, data, 3 * MAX_SYSTEMS, 2 * MAX_ASKERS + 2 * MAX_SYSTEMS)) || pen_private()) {
		fprintf(stderr, "con-proxydial: the account %s was not taken: %s\n", mine, strerror(errno));
		return 1;
	}
	return run(l);
}
