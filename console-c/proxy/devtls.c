/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-devtls: connects to the listed devices and starts a child for each session, which reads what
 * the device says (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md, B4, and
 * 2026-12-25-screens-design.md, 2).
 *
 *   con-devtls -socket PATH -service-user NAME [-user NAME] [-max N]     the dialler; started as
 *                                                           root, it runs as -user's account once it listens
 *   con-devtls screen | look                                a child: 3 the service's connection, 4 the
 *                                                           device's, 5 its settings; nobody types this
 *
 * It listens on a unix socket. One request for each connection, a line of JSON, from the service's
 * account alone; "systems" may stand before another one:
 *
 *   {"op":"systems","list":[{"n":104,"kind":"vnc","host":"192.0.2.31","port":5900,"tls":"new","ver":"",
 *                            "sha384":"","sec":"vnc","view":false,"idle_s":3600}, ...]}    the whole list
 *   {"op":"screen","n":104,"access":"use"}    {"ok":true} with a socket to the child, or {"error":...}
 *   {"op":"probe","host":"192.0.2.31","port":5900,"kind":"vnc","tls":"new"}    what the device offers
 *
 * The asker keeps the connection while it uses the socket; when it ends, so does the child. A login
 * never comes here: the service writes it to the child's socket.
 *
 * What the dialler reads is the service's only. For each request it makes a process, which looks the
 * name up, connects, answers, and then becomes the child (a new program: nothing of the list is in its
 * memory). So the dialler itself never waits, and never sees a device's byte.
 */
#include "dial.h"
#include "gojson.h"
#include "sandbox.h"
#include "screen.h"
#include "unixsock.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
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
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define MAX_LINE (32 * 1024)
#define MAX_ASKERS 32
#define MAX_SYSTEMS 32
#define CONNECT_MS 10000
#define LAST_MS 10000  /* a child whose asker has gone is ended after this */
#define LOOK_MS 10000  /* one look at a device in this time: some shut out who looks too often */
#define ALL_MS 60000   /* a look, with all it can wait for */
#define DATA_MAX (8 << 20) /* bytes of memory for each process; a session needs less than 1 MB (docs: D 9) */

struct sys {
	int n, port, idle_s;
	char host[254], sha384[97], ver[8], tls[4], sec[16], kind[8];
	bool view;
};

struct asker {
	int fd;       /* -1: free */
	pid_t child;  /* 0: none yet */
	bool look, gone;
	int64_t kill_at;
	char *line;
	size_t have;
};

static struct sys systems[MAX_SYSTEMS];
static int nsystems, most = 4;
static struct asker askers[MAX_ASKERS];
static struct {
	char at[272];
	int64_t when;
} looks[16];
static uid_t service;

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void answer(int fd, const char *code, const char *text)
{
	struct buf b = { 0 };
	buf_addf(&b, "{\"error\":\"%s\",\"text\":", code);
	gj_quote(&b, text, strlen(text));
	buf_adds(&b, "}\n");
	if (!b.oom)
		(void)!send(fd, b.p, b.len, MSG_NOSIGNAL | MSG_DONTWAIT);
	buf_free(&b);
}

/* --- reading a request --- */

static const struct gj *member(const struct gj *o, const char *name)
{
	const struct gj *found = NULL;
	for (const struct gj *m = o->child; m; m = m->next)
		if (strcmp(m->key, name) == 0)
			found = m;
	return found;
}

static bool text_of(const struct gj *o, const char *name, char *out, size_t max)
{
	const struct gj *m = member(o, name);
	out[0] = 0;
	if (!m)
		return true;
	if (m->type != GJ_STRING || m->len >= max)
		return false;
	memcpy(out, m->s, m->len + 1);
	return true;
}

static bool number_of(const struct gj *o, const char *name, int low, int high, int *out)
{
	const struct gj *m = member(o, name);
	int64_t v;
	if (!m || m->type != GJ_NUMBER || gj_int(m, low, high, &v))
		return false;
	*out = (int)v;
	return true;
}

static bool device_of(const struct gj *o, struct sys *s)
{
	return text_of(o, "host", s->host, sizeof s->host) && s->host[0] && number_of(o, "port", 1, 65535, &s->port) &&
	       text_of(o, "tls", s->tls, sizeof s->tls) && text_of(o, "kind", s->kind, sizeof s->kind);
}

/* What this program can speak, and the login of it that was accepted. */
static bool kind_known(const char *kind)
{
	return strcmp(kind, "vnc") == 0 || strcmp(kind, "rdp") == 0;
}

static bool sec_known(const struct sys *s)
{
	return strcmp(s->kind, "vnc") == 0 ? vnc_sec_of(s->sec) >= 0 : strcmp(s->kind, "rdp") == 0 && rdp_sec_of(s->sec) >= 0;
}

/* o has none but these members: a login in a request, above all, is not taken in silence. */
static bool only(const struct gj *o, const char *const names[])
{
	for (const struct gj *m = o->child; m; m = m->next) {
		int i = 0;
		while (names[i] && strcmp(names[i], m->key) != 0)
			i++;
		if (!names[i])
			return false;
	}
	return true;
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
		const struct gj *view;
		if (n == MAX_SYSTEMS || o->type != GJ_OBJECT || !number_of(o, "n", 1, 9999, &s->n) || !device_of(o, s) ||
		    !text_of(o, "ver", s->ver, sizeof s->ver) || !text_of(o, "sha384", s->sha384, sizeof s->sha384) ||
		    !text_of(o, "sec", s->sec, sizeof s->sec) || !number_of(o, "idle_s", 0, 86400, &s->idle_s))
			return false;
		view = member(o, "view");
		s->view = view && view->type == GJ_TRUE;
	}
	memcpy(systems, next, sizeof systems);
	nsystems = n;
	return true;
}

/* --- the process for a request --- */

static int asker_fd; /* for the clock's handler */

static void too_late(int sig)
{
	static const char t[] = "{\"error\":\"device\",\"text\":\"The device's name was not found in time.\"}\n";
	(void)sig;
	(void)!send(asker_fd, t, sizeof t - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
	_exit(1);
}

static bool pass(int to, int fd)
{
	static const char ok[] = "{\"ok\":true}\n";
	struct iovec iov = { (void *)(uintptr_t)ok, sizeof ok - 1 };
	union {
		struct cmsghdr h;
		char room[CMSG_SPACE(sizeof(int))];
	} c;
	memset(&c, 0, sizeof c);
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = &c, .msg_controllen = sizeof c };
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(h), &fd, sizeof(int));
	return sendmsg(to, &m, MSG_NOSIGNAL) == (ssize_t)sizeof ok - 1;
}

/* Becomes "con-devtls NAME" with svc, dev and the settings as 3, 4 and 5. */
static void become(const char *name, int svc, int dev, const struct sys *s, const char *access)
{
	int set[2];
	if (pipe(set))
		_exit(1);
	struct { struct sys s; char access[8]; } all;
	memset(&all, 0, sizeof all);
	all.s = *s;
	snprintf(all.access, sizeof all.access, "%s", access);
	if (write(set[1], &all, sizeof all) != (ssize_t)sizeof all)
		_exit(1);
	/* out of the way of 3 to 5, then to their places */
	int a = fcntl(svc, F_DUPFD, 10), b = fcntl(dev, F_DUPFD, 10), c = fcntl(set[0], F_DUPFD, 10);
	if (a < 0 || b < 0 || c < 0 || dup2(a, 3) < 0 || dup2(b, 4) < 0 || dup2(c, 5) < 0)
		_exit(1);
	struct rlimit files;
	if (getrlimit(RLIMIT_NOFILE, &files) || files.rlim_cur > 65536)
		files.rlim_cur = 65536;
	for (int fd = 6; fd < (int)files.rlim_cur; fd++)
		close(fd);
	char *const argv[] = { "con-devtls", (char *)(uintptr_t)name, NULL }, *const env[] = { NULL };
	execve("/proc/self/exe", argv, env);
	_exit(1);
}

static void serve(int fd, const struct sys *s, bool look, const char *access)
{
	char err[200];
	prctl(PR_SET_PDEATHSIG, SIGTERM);
	asker_fd = fd;
	signal(SIGALRM, too_late);
	alarm(CONNECT_MS / 1000 + 5);
	int dev = dial_device(s->host, s->port, CONNECT_MS, err, sizeof err);
	alarm(0);
	if (dev < 0) {
		answer(fd, "device", err);
		_exit(1);
	}
	if (look)
		become("look", fd, dev, s, access);
	int pair[2];
	const int small = 16 * 1024;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair))
		_exit(1);
	for (int i = 0; i < 2; i++)
		setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
	if (!pass(fd, pair[0]))
		_exit(1);
	become("screen", pair[1], dev, s, access);
}

/* --- the dialler --- */

static void leave(struct asker *a)
{
	if (a->fd >= 0)
		close(a->fd);
	free(a->line);
	*a = (struct asker){ .fd = -1 };
}

static int places(bool look)
{
	int n = 0;
	for (int i = 0; i < MAX_ASKERS; i++)
		n += askers[i].child && askers[i].look == look;
	return n;
}

static bool looked_lately(const struct sys *s)
{
	char at[sizeof looks[0].at];
	int64_t now = now_ms();
	int oldest = 0;
	snprintf(at, sizeof at, "%s %d %s", s->host, s->port, s->tls);
	for (int i = 0; i < 16; i++) {
		if (looks[i].when && now - looks[i].when < LOOK_MS && strcmp(looks[i].at, at) == 0)
			return true;
		if (looks[i].when < looks[oldest].when)
			oldest = i;
	}
	snprintf(looks[oldest].at, sizeof looks[oldest].at, "%s", at);
	looks[oldest].when = now;
	return false;
}

static void start(struct asker *a, const struct sys *s, bool look, const char *access)
{
	pid_t p = fork();
	if (p == 0) {
		sigset_t none;
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		for (int i = 0; i < MAX_ASKERS; i++)
			if (&askers[i] != a && askers[i].fd >= 0)
				close(askers[i].fd); /* its end must be seen when its asker goes */
		serve(a->fd, s, look, access);
		_exit(1);
	}
	if (p < 0) {
		answer(a->fd, "device", "con-ng has too little memory.");
		return;
	}
	a->child = p;
	a->look = look;
	if (look)
		a->kill_at = now_ms() + ALL_MS;
}

/* One request; false: the asker is not to be heard any more. */
static bool request(struct asker *a, const char *line, size_t n)
{
	struct gj *o = NULL;
	char err[128], op[16] = "", access[8] = "";
	bool on = false;
	if (gj_parse(line, n, &o, err, sizeof err) || o->type != GJ_OBJECT || !text_of(o, "op", op, sizeof op)) {
		answer(a->fd, "request", "not a request");
	} else if (strcmp(op, "systems") == 0) {
		if (!(on = take_systems(member(o, "list"))))
			answer(a->fd, "request", "not a list of systems");
	} else if (strcmp(op, "screen") == 0) {
		static const char *const known[] = { "op", "n", "access", NULL };
		int num = 0;
		const struct sys *s = NULL;
		if (only(o, known) && number_of(o, "n", 1, 9999, &num))
			for (int i = 0; i < nsystems; i++)
				if (systems[i].n == num)
					s = &systems[i];
		if (!s || !sec_known(s))
			answer(a->fd, "request", "no such screen");
		else if (!text_of(o, "access", access, sizeof access) ||
			 (strcmp(access, "watch") != 0 && strcmp(access, "use") != 0 && strcmp(access, "manage") != 0))
			answer(a->fd, "request", "no such right");
		else if (strcmp(s->kind, "rdp") == 0 && (s->view || strcmp(access, "watch") == 0)) /* it could not be enforced */
			answer(a->fd, "request", "RDP cannot be only watched");
		else if (places(false) >= most)
			answer(a->fd, "busy", "all places are taken");
		else
			start(a, s, false, access);
		on = a->child;
	} else if (strcmp(op, "probe") == 0) {
		static const char *const known[] = { "op", "host", "port", "kind", "tls", NULL };
		struct sys s = { 0 };
		if (!only(o, known) || !device_of(o, &s) || !kind_known(s.kind) || (strcmp(s.tls, "new") != 0 && strcmp(s.tls, "old") != 0))
			answer(a->fd, "request", "not a device to look at");
		else if (places(true) >= 2 || looked_lately(&s))
			answer(a->fd, "busy", "con-ng has just looked at this device: some shut out who looks too often. Try again in 10 seconds.");
		else
			start(a, &s, true, "watch");
		on = a->child;
	} else {
		answer(a->fd, "request", "not a request");
	}
	gj_free(o);
	return on;
}

static void heard(struct asker *a)
{
	if (!a->line && !(a->line = malloc(MAX_LINE))) {
		leave(a);
		return;
	}
	ssize_t n = recv(a->fd, a->line + a->have, MAX_LINE - a->have, MSG_DONTWAIT);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n <= 0) {
		if (!a->child) {
			leave(a);
			return;
		}
		a->gone = true; /* its place counts until the child is gone */
		a->kill_at = now_ms() + (a->look ? 0 : LAST_MS);
		return;
	}
	a->have += (size_t)n;
	char *nl;
	while (!a->child && (nl = memchr(a->line, '\n', a->have))) {
		size_t len = (size_t)(nl - a->line);
		if (!request(a, a->line, len)) {
			leave(a);
			return;
		}
		a->have -= len + 1;
		memmove(a->line, nl + 1, a->have);
	}
	if (a->child ? a->have > 0 : a->have == MAX_LINE) { /* nothing is said after the request */
		if (a->child)
			kill(a->child, SIGKILL);
		else
			leave(a);
	}
}

static void take(int listener)
{
	int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
	uid_t who;
	if (fd < 0)
		return;
	if (unixsock_peer_uid(fd, &who) || who != service) {
		answer(fd, "request", "not for this account");
		close(fd);
		return;
	}
	for (int i = 0; i < MAX_ASKERS; i++)
		if (askers[i].fd < 0 && !askers[i].child) {
			askers[i] = (struct asker){ .fd = fd };
			return;
		}
	answer(fd, "busy", "all places are taken");
	close(fd);
}

static void reap(void)
{
	pid_t p;
	int st;
	while ((p = waitpid(-1, &st, WNOHANG)) > 0)
		for (int i = 0; i < MAX_ASKERS; i++)
			if (askers[i].child == p) {
				if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS)
					syslog(LOG_WARNING, "a child asked for what it may not have, and was ended");
				leave(&askers[i]);
			}
}

/* To the account pw, for good, with limits: a device's bytes are read by this program's children, and the
 * unit's serial ports need the memory more. Each limit is for one process, but the number of processes. */
static int settle(const struct passwd *pw)
{
	static const struct { int what; rlim_t most; } lim[] = {
		{ RLIMIT_DATA, DATA_MAX }, { RLIMIT_NPROC, 48 }, { RLIMIT_NOFILE, 64 } };
	for (size_t i = 0; i < sizeof lim / sizeof lim[0]; i++)
		if (setrlimit(lim[i].what, &(struct rlimit){ lim[i].most, lim[i].most }))
			return -1;
	int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (fd < 0 || write(fd, "600", 3) != 3) /* the first to go when the memory is out */
		syslog(LOG_WARNING, "oom_score_adj was not set: %m");
	if (fd >= 0)
		close(fd);
	if (chdir("/") || setgroups(0, NULL) || setgid(pw->pw_gid) || setuid(pw->pw_uid) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		return -1;
	if (setuid(0) == 0 || geteuid() != pw->pw_uid)
		return -1;
	/* Last: until here the reason of a failure goes to a file (devtls.log). */
	return setrlimit(RLIMIT_FSIZE, &(struct rlimit){ 0, 0 });
}

static int dialler(const char *path, const struct passwd *run_as)
{
	char err[256];
	sigset_t set;
	/* The service has another account: who may ask is looked at for each connection (take). */
	int l = unixsock_listen(path, 0666, err, sizeof err);
	if (l < 0) {
		fprintf(stderr, "con-devtls: %s\n", err);
		return 1;
	}
	if (run_as && settle(run_as)) {
		fprintf(stderr, "con-devtls: the account %s was not taken: %s\n", run_as->pw_name, strerror(errno));
		return 1;
	}
	if (sandbox_private()) /* (a change of account sets it anew) */
		return 1;
	sigemptyset(&set);
	sigaddset(&set, SIGCHLD);
	sigprocmask(SIG_BLOCK, &set, NULL);
	int sig = signalfd(-1, &set, SFD_CLOEXEC | SFD_NONBLOCK);
	if (sig < 0)
		return 1;
	for (int i = 0; i < MAX_ASKERS; i++)
		askers[i].fd = -1;
	for (;;) {
		struct pollfd p[MAX_ASKERS + 2] = { { .fd = l, .events = POLLIN }, { .fd = sig, .events = POLLIN } };
		int64_t now = now_ms(), next = -1;
		for (int i = 0; i < MAX_ASKERS; i++) {
			struct asker *a = &askers[i];
			p[i + 2] = (struct pollfd){ .fd = a->gone ? -1 : a->fd, .events = POLLIN };
			if (!a->child || !a->kill_at)
				continue;
			if (now >= a->kill_at) {
				kill(a->child, SIGKILL);
				a->kill_at = now + 1000;
			}
			if (next < 0 || a->kill_at < next)
				next = a->kill_at;
		}
		if (poll(p, MAX_ASKERS + 2, next < 0 ? -1 : (int)(next - now)) < 0) {
			if (errno == EINTR)
				continue;
			return 1;
		}
		for (int i = 0; i < MAX_ASKERS; i++)
			if (p[i + 2].revents && askers[i].fd == p[i + 2].fd)
				heard(&askers[i]);
		if (p[1].revents) {
			struct signalfd_siginfo si;
			while (read(sig, &si, sizeof si) > 0)
				;
			reap();
		}
		if (p[0].revents)
			take(l);
	}
}

static int child(bool look)
{
	struct { struct sys s; char access[8]; } all;
	if (sandbox_private())
		return 1;
#ifndef __SANITIZE_ADDRESS__
	const struct rlimit most = { DATA_MAX, DATA_MAX };
	if (setrlimit(RLIMIT_DATA, &most))
		return 1;
#endif
	signal(SIGPIPE, SIG_IGN);
	if (read(5, &all, sizeof all) != (ssize_t)sizeof all)
		return 1;
	close(5);
	for (int fd = 3; fd < 5; fd++)
		if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK))
			return 1;
	(void)!setpriority(PRIO_PROCESS, 0, 5); /* the serial ports go first */
	bool old = strcmp(all.s.tls, "old") == 0, rdp = strcmp(all.s.kind, "rdp") == 0;
	if (look)
		return screen_look(3, 4, rdp, old, true);
	if (!sec_known(&all.s))
		return 1;
	struct screen_set set = { .rdp = rdp, .view = all.s.view, .idle_s = all.s.idle_s, .tls = { .old = old } };
	if (rdp)
		set.rsec = (enum rdp_sec)rdp_sec_of(all.s.sec);
	else
		set.sec = (enum vnc_sec)vnc_sec_of(all.s.sec);
	set.access = strcmp(all.access, "manage") == 0 ? ACCESS_MANAGE : strcmp(all.access, "use") == 0 ? ACCESS_USE : ACCESS_WATCH;
	snprintf(set.tls.ver, sizeof set.tls.ver, "%s", all.s.ver);
	snprintf(set.tls.sha384, sizeof set.tls.sha384, "%s", all.s.sha384);
	return screen_run(3, 4, &set, true);
}

int main(int argc, char **argv)
{
	const char *path = NULL, *user = NULL, *mine = NULL;
	if (argc == 2 && (strcmp(argv[1], "screen") == 0 || strcmp(argv[1], "look") == 0))
		/* (not return: what OpenSSL does at a program's end is more than the sandbox allows) */
#ifdef __SANITIZE_ADDRESS__
		return child(argv[1][0] == 'l');
#else
		_exit(child(argv[1][0] == 'l'));
#endif
	for (int i = 1; i + 1 < argc; i += 2) {
		if (strcmp(argv[i], "-socket") == 0)
			path = argv[i + 1];
		else if (strcmp(argv[i], "-service-user") == 0)
			user = argv[i + 1];
		else if (strcmp(argv[i], "-user") == 0)
			mine = argv[i + 1];
		else if (strcmp(argv[i], "-max") == 0)
			most = atoi(argv[i + 1]);
	}
	struct passwd *pw = user ? getpwnam(user) : NULL;
	if (!path || !pw || argc % 2 == 0 || most < 1 || most > MAX_ASKERS / 2) {
		fprintf(stderr, "usage: con-devtls -socket PATH -service-user NAME [-user NAME] [-max N]\n");
		return 2;
	}
	service = pw->pw_uid;
	struct passwd *me = NULL, own;
	if (mine) { /* (getpwnam has one answer at a time) */
		if (!(me = getpwnam(mine)) || me->pw_uid == 0 || me->pw_uid == service || geteuid() != 0) {
			fprintf(stderr, "con-devtls: -user needs root, and an account that is neither root's nor the service's\n");
			return 1;
		}
		own = *me;
	}
	openlog("con-devtls", LOG_PID, LOG_DAEMON);
	if (sandbox_private())
		return 1;
	return dialler(path, me ? &own : NULL);
}
