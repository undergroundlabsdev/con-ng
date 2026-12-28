/* SPDX-License-Identifier: GPL-2.0-only */
/* attachd: see attachd.h. The model is console/internal/attach/attach.go: handle's
 * goroutines (the first line, device to person, person to device, the recheck ticker)
 * become one connection's state on the loop, and the hub client's Recv its notify
 * function and client_peek. */
#include "attachd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "gojson.h"
#include "portmgr.h"
#include "safefile.h"
#include "serial.h"
#include "syslabel.h"
#include "sysmgr.h"
#include "usbmgr.h"
#include "sysproc.h"
#include "systems.h"
#include "unixsock.h"

#define ACCEPT_REST_MS 1000 /* out of descriptors: the listener rests this long */
#define NAME_MAX_LEN 256

enum state {
	S_HELLO, /* reading the first line */
	S_SIGNAL, /* a break, SysRq or drop of DTR in hand: the answer comes when it is sent */
	S_LIVE,  /* attached: the session's bytes both ways */
	S_LAST,  /* writing a last line (msg), then closing */
};

/* What the first line asks for. */
enum request { R_BAD, R_ATTACH, R_BREAK, R_SYSRQ, R_DTR };

struct sess {
	struct attachd *srv;
	struct sess *prev, *next;
	int fd;
	enum state st;
	short events; /* what the loop watches */
	int64_t timer; /* S_HELLO: the first line's; S_SIGNAL: its next step; S_LIVE: the write stall's; S_LAST: the end */
	int64_t kick;  /* a send to try in the next round (output came), 0 if none */
	char line[ATTACH_LINE_MAX + 2];
	size_t linelen;
	char user[NAME_MAX_LEN];
	uid_t uid; /* the peer's, which the store's user must have */
	char pushed_id[PUSHED_ID_LEN + 1]; /* and that user's, as the session began (users_same) */
	int port;
	enum request what;  /* S_SIGNAL */
	bool command;       /* and it was given to an SSH login, from: */
	char from[INET6_ADDRSTRLEN];
	unsigned hub;       /* hub_id of its port's */
	char letter;        /* a SYSRQ's, until it is sent */
	int64_t held_until; /* and when it is given up (loop ms) */
	bool watching;
	struct client *c; /* S_LIVE: the hub's client (NULL once detached) */
	bool ended;       /* the hub ended the client: what it queued, then the reason */
	bool audited;     /* the start was recorded: the end is, when the connection closes */
	char msg[256];    /* the connection's own bytes, sent before the client's */
	size_t msg_off, msg_len;
	unsigned char in[ATTACH_CHUNK]; /* typing the device did not take yet */
	size_t in_len;
};

struct attachd {
	struct loop *l;
	struct attach_ctx *ctx;
	char *path;
	int fd;
	int64_t recheck_timer;
	int64_t rest_timer;
	struct sess *sessions;
	int nsessions;
	int nclients; /* sessions holding a hub's client: at most ATTACH_MAX_SESSIONS */
};

static void on_sess(struct loop *l, int fd, short revents, void *arg);
static void on_timer(struct loop *l, void *arg);
static void on_kick(struct loop *l, void *arg);

/* ---- naming the peer ---- */

int attach_uid_name(bool root_is_user, uid_t uid, char *name, size_t len)
{
	if (root_is_user && uid == 0) {
		if (len < 5)
			return -1;
		memcpy(name, "root", 5);
		return 0;
	}
	long sz = sysconf(_SC_GETPW_R_SIZE_MAX);
	size_t size = sz >= 1024 ? (size_t)sz : 1024;
	for (;;) {
		char *b = malloc(size);
		if (b == NULL)
			return -1;
		struct passwd pw, *res = NULL;
		int rc = getpwuid_r(uid, &pw, b, size, &res);
		if (rc == ERANGE && size < ((size_t)1 << 20)) {
			free(b);
			size *= 2;
			continue;
		}
		int ok = rc == 0 && res != NULL && strlen(pw.pw_name) < len;
		if (ok)
			memcpy(name, pw.pw_name, strlen(pw.pw_name) + 1);
		free(b);
		return ok ? 0 : -1;
	}
}

static int peer_name(struct attachd *srv, int fd, char *name, size_t len, uid_t *as)
{
	uid_t uid;
	if (unixsock_peer_uid(fd, &uid) != 0)
		return -1;
	struct attach_ctx *ctx = srv->ctx;
	if (ctx->uid_name != NULL)
		return ctx->uid_name(ctx->uid_arg, uid, name, len, as);
	*as = uid;
	return attach_uid_name(ctx->store->opts.root_is_user, uid, name, len);
}

/* The store's user name, if it is the peer's (the same uid; root's is 0), else NULL. */
static const struct user *user_of(struct store *st, const char *name, uid_t uid)
{
	const struct user *u = store_lookup(st, name);
	return u != NULL && u->uid == (unsigned)uid ? u : NULL;
}

/* The user of the session s, if it is still the same person, else NULL. */
static const struct user *still(struct store *st, const struct sess *s)
{
	const struct user *u = store_lookup(st, s->user);
	return u != NULL && users_same(u, (unsigned)s->uid, s->pushed_id) ? u : NULL;
}

/* ---- a connection ---- */

/* The session's client, if any, leaves its hub; its place among ATTACH_MAX_SESSIONS is
 * free. */
static void sess_drop_client(struct sess *s)
{
	if (s->c == NULL)
		return;
	hub_detach(s->c);
	s->c = NULL;
	s->srv->nclients--;
}

static void sess_free(struct sess *s)
{
	struct attachd *srv = s->srv;
	char called[SYSLABEL_LEN];
	if (s->prev != NULL)
		s->prev->next = s->next;
	else
		srv->sessions = s->next;
	if (s->next != NULL)
		s->next->prev = s->prev;
	srv->nsessions--;
	loop_timer_cancel(srv->l, s->timer);
	loop_timer_cancel(srv->l, s->kick);
	loop_del_fd(srv->l, s->fd);
	close(s->fd);
	sess_drop_client(s);
	if (s->audited)
		audit_port_safe(srv->ctx->audit, s->port, "", s->user, "", "ssh session on %s ended",
			   sys_called(s->port, called));
	free(s);
}

/* Whether output waits: the connection's own, the client's, or an ended client's end. */
static bool pending(struct sess *s)
{
	if (s->msg_off < s->msg_len)
		return true;
	if (s->st != S_LIVE || s->c == NULL)
		return false;
	const void *p;
	return s->ended || client_peek(s->c, &p) > 0;
}

/* Watch the socket for what the connection's state wants. (Also from the client's notify
 * function: it only looks at the client and changes what the loop watches.) */
static void sess_watch(struct sess *s)
{
	short ev = 0;
	switch (s->st) {
	case S_HELLO:
		ev = POLLIN;
		break;
	case S_SIGNAL:
		ev = POLLRDHUP;
		break;
	case S_LIVE:
		if (!s->ended && s->in_len == 0)
			ev |= POLLIN;
		if (pending(s))
			ev |= POLLOUT;
		else if (s->in_len > 0)
			ev |= POLLRDHUP; /* typing waits: only whether the person has gone */
		break;
	case S_LAST:
		ev = POLLOUT;
		break;
	}
	if (ev != s->events) {
		loop_mod_fd(s->srv->l, s->fd, ev);
		s->events = ev;
	}
}

static void set_timer(struct sess *s, long ms)
{
	loop_timer_cancel(s->srv->l, s->timer);
	s->timer = loop_timer(s->srv->l, ms, false, on_timer, s);
	if (s->timer < 0)
		s->timer = 0; /* no memory for it: the connection has no deadline */
}

static bool sess_flush(struct sess *s);

/* End the connection with a last line (an ERR, a recheck's): the client, if any, leaves
 * (Go's cl.Close), the line has ATTACH_LAST_MS to go out. false if the session is freed
 * already. */
static bool sess_last(struct sess *s, const char *text)
{
	sess_drop_client(s);
	s->st = S_LAST;
	s->in_len = 0;
	size_t n = strlen(text);
	if (n > sizeof s->msg)
		n = sizeof s->msg;
	memcpy(s->msg, text, n);
	s->msg_off = 0;
	s->msg_len = n;
	set_timer(s, ATTACH_LAST_MS);
	return sess_flush(s);
}

/* The ended client's queue is all sent: its reason, unless the hub's notice said it already
 * (Go: all but ErrClosed, ErrDisconnected and ErrIdle), then the end. */
static bool sess_finish(struct sess *s)
{
	enum client_end why = client_end(s->c);
	if (why == CLIENT_CLOSED || why == CLIENT_DISCONNECTED || why == CLIENT_IDLE) {
		sess_free(s);
		return false;
	}
	char line[160];
	snprintf(line, sizeof line, "\r\n[%s]\r\n", client_reason(s->c));
	return sess_last(s, line);
}

/* Send what waits, as much as the socket takes now: the connection's own bytes, then the
 * client's. false if the session is freed. */
static bool sess_flush(struct sess *s)
{
	bool progress = false;
	for (;;) {
		const void *p;
		size_t n;
		bool own = s->msg_off < s->msg_len;
		if (own) {
			p = s->msg + s->msg_off;
			n = s->msg_len - s->msg_off;
		} else if (s->st == S_LAST) {
			sess_free(s);
			return false;
		} else if (s->st == S_LIVE && s->c != NULL) {
			n = client_peek(s->c, &p);
			if (n == 0) {
				if (s->ended)
					return sess_finish(s);
				break;
			}
		} else {
			break;
		}
		ssize_t w = send(s->fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (w > 0) {
			progress = true;
			if (own)
				s->msg_off += (size_t)w;
			else
				client_consumed(s->c, (size_t)w);
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;
		sess_free(s); /* the person has gone */
		return false;
	}
	if (s->st == S_LIVE) {
		/* Go's 30 s write deadline: the clock runs while output waits and the socket
		 * takes nothing */
		if (!pending(s)) {
			loop_timer_cancel(s->srv->l, s->timer);
			s->timer = 0;
		} else if (progress || s->timer == 0) {
			set_timer(s, ATTACH_WRITE_MS);
		}
	}
	sess_watch(s);
	return true;
}

/* What the person typed: to the device, unless they only watch. */
static void sess_read(struct sess *s)
{
	ssize_t k = recv(s->fd, s->in, sizeof s->in, 0);
	if (k > 0) {
		if (!s->watching && hub_write(s->c, s->in, (size_t)k) == 0) {
			s->in_len = (size_t)k; /* the device is full: on CLIENT_ROOM */
			sess_watch(s);
		}
		/* -1: the client has ended; its notify function says so */
		return;
	}
	if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
		return;
	sess_free(s); /* the person has gone */
}

/* The hub's news about the client. Output, or the end: a send is tried in the next round,
 * without waiting for POLLOUT, which a Unix socket reports only once three quarters of its
 * buffer are free (Go writes first too, and waits only when the socket says EAGAIN). Here
 * the notify function only looks at the client and changes what the loop does. */
static void on_client(struct client *c, int what, void *arg)
{
	struct sess *s = arg;
	if (what & CLIENT_ENDED) {
		s->ended = true;
		s->in_len = 0;
	}
	if ((what & CLIENT_ROOM) && s->in_len > 0 && hub_write(c, s->in, s->in_len) != 0)
		s->in_len = 0; /* taken (or the client ended) */
	if ((what & (CLIENT_OUTPUT | CLIENT_ENDED)) && s->kick == 0) {
		s->kick = loop_timer(s->srv->l, 0, false, on_kick, s);
		if (s->kick < 0)
			s->kick = 0; /* no memory: POLLOUT will do */
	}
	sess_watch(s);
}

static void on_kick(struct loop *l, void *arg)
{
	(void)l;
	struct sess *s = arg;
	s->kick = 0;
	sess_flush(s);
}

/* Port n's hub, or NULL. */
static struct hub *port_hub(const struct attach_ctx *ctx, int n)
{
	return sys_is(n)   ? sysmgr_hub(ctx->systems, n)
	       : usb_is(n) ? usbmgr_hub(ctx->usb, n)
	       : n >= 1 && n <= ctx->nhubs ? ctx->hubs[n - 1] : NULL;
}

static void refuse(struct sess *s, const char *why)
{
	char line[256];
	snprintf(line, sizeof line, "ERR %.240s\n", why);
	sess_last(s, line);
}

/* The port's own name into out, or "". */
static void port_label(const struct attach_ctx *ctx, int n, char out[128])
{
	const struct sysdef *d = sys_is(n) ? systems_def(sysmgr_store(ctx->systems), n) : NULL;
	const struct usbdef *usb = usbmgr_def(ctx->usb, n);
	snprintf(out, 128, "%s", d != NULL ? d->name : usb != NULL ? usbdef_label(usb)
			   : ctx->ports != NULL && n >= 1 && n <= ctx->nhubs ? ctx->ports->cfg[n - 1].name : "");
}

static void signal_sent(struct sess *s)
{
	char label[128], line[160];
	port_label(s->srv->ctx, s->port, label);
	snprintf(line, sizeof line, "OK sent%s%s\n", label[0] != '\0' ? " " : "", label);
	sess_last(s, line);
}

/* It is on its way to the device: recorded, but for a break from within a session. */
static void signal_record(struct sess *s, char letter)
{
	struct audit *a = s->srv->ctx->audit;
	char called[SYSLABEL_LEN];
	sys_called(s->port, called);
	if (s->what == R_SYSRQ)
		audit_port_safe(a, s->port, "", s->user, s->from, "SysRq %c sent to %s by SSH", letter, called);
	else if (s->what == R_DTR)
		audit_port_safe(a, s->port, "", s->user, s->from, "DTR dropped on %s by SSH", called);
	else if (s->command)
		audit_port_safe(a, s->port, "", s->user, s->from, "break sent to %s by SSH", called);
}

/* Whether the other end has gone, also when the loop has not come to it yet (it may have been held
 * up longer than who asked had patience). */
static bool peer_gone(const struct sess *s)
{
	char b;
	ssize_t n = recv(s->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
	return n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR);
}

/* Why the person may not send to that port any more, or NULL (a wait is over). */
static const char *no_longer(const struct sess *s, const struct hub *h)
{
	const struct attach_ctx *ctx = s->srv->ctx;
	const struct user *u = still(ctx->store, s);
	if (u == NULL)
		return "not allowed";
	if (store_frozen(ctx->store))
		return STORE_FROZEN_TEXT;
	if (h == NULL || hub_id(h) != s->hub)
		return HUB_ERR_NOT_OPEN;
	enum level lv = user_access(u, s->port);
	return lv >= LEVEL_USE ? NULL : lv >= LEVEL_WATCH ? ATTACH_ERR_WATCHING : "not allowed on this port";
}

/* A step of the signal in hand: a SYSRQ not sent yet is tried again, one that has been sent is
 * answered. */
static void signal_step(struct sess *s)
{
	if (s->letter == '\0') {
		signal_sent(s);
		return;
	}
	struct hub *h = port_hub(s->srv->ctx, s->port); /* a system's or USB console's may have gone */
	const char *why = peer_gone(s) ? "no request" : no_longer(s, h);
	if (why != NULL) {
		refuse(s, why);
		return;
	}
	char err[300] = "";
	int rc = hub_sysrq(h, s->letter, s->user, err, sizeof err);
	if (rc < 0) {
		refuse(s, err);
	} else if (rc == 0) {
		signal_record(s, s->letter);
		s->letter = '\0';
		set_timer(s, SERIAL_BREAK_MS);
	} else if (loop_now_ms(s->srv->l) >= s->held_until) {
		refuse(s, HUB_ERR_HELD);
	} else {
		set_timer(s, ATTACH_RETRY_MS);
	}
}

/* Send what the first line asks for to port n, which the person name (uid) may use. */
static void signal_begin(struct sess *s, struct hub *h, int n, const char *name, uid_t uid)
{
	const struct attach_ctx *ctx = s->srv->ctx;
	const struct sysdef *d = sys_is(n) ? systems_def(sysmgr_store(ctx->systems), n) : NULL;
	struct hub_info info;
	char err[300];
	/* what the port never has is said even while it is not open */
	if (s->what == R_DTR && sys_is(n)) {
		refuse(s, HUB_ERR_NO_DTR);
		return;
	}
	if (s->what != R_DTR && d != NULL && !sysdef_telnet(d)) {
		refuse(s, HUB_ERR_NOT_SERIAL);
		return;
	}
	hub_info(h, &info);
	if (info.off) {
		refuse(s, HUB_ERR_OFF);
		return;
	}
	int inhand = 0;
	for (const struct sess *o = s->srv->sessions; o != NULL; o = o->next)
		inhand += o->st == S_SIGNAL && o->port == n;
	if (inhand >= ATTACH_SIGNALS) {
		refuse(s, ATTACH_ERR_SIGNALS);
		return;
	}
	s->port = n;
	s->hub = hub_id(h);
	snprintf(s->user, sizeof s->user, "%s", name);
	s->uid = uid;
	s->st = S_SIGNAL;
	sess_watch(s);
	if (s->what == R_SYSRQ) {
		s->held_until = loop_now_ms(s->srv->l) + ATTACH_HELD_MS;
		signal_step(s);
		return;
	}
	if (peer_gone(s)) {
		refuse(s, "no request");
		return;
	}
	if ((s->what == R_DTR ? hub_dtr(h, s->user, err, sizeof err) : hub_break(h, err, sizeof err)) != 0) {
		refuse(s, err);
		return;
	}
	signal_record(s, '\0');
	set_timer(s, s->what == R_DTR ? SERIAL_DTR_MS : SERIAL_BREAK_MS);
}

/* Reads the first line into *s, as Go's strings.Split(line, " ") would have it: what it asks for,
 * a SYSRQ's letter, a command's address; the port into *n. */
static enum request parse_request(struct sess *s, int *n)
{
	static const struct {
		const char *word;
		enum request what;
	} words[] = {{"ATTACH", R_ATTACH}, {"BREAK", R_BREAK}, {"SYSRQ", R_SYSRQ}, {"DTR", R_DTR}};
	if (memchr(s->line, '\0', s->linelen) != NULL)
		return R_BAD;
	char *f[5], *rest = s->line;
	int nf = 0;
	while (rest != NULL && nf < 5)
		f[nf++] = strsep(&rest, " ");
	enum request what = R_BAD;
	for (size_t i = 0; i < sizeof words / sizeof words[0]; i++)
		if (strcmp(f[0], words[i].word) == 0)
			what = words[i].what;
	int need = what == R_SYSRQ ? 3 : 2;
	if (what == R_BAD || rest != NULL || nf < need || nf > need + (what != R_ATTACH))
		return R_BAD;
	if (what == R_SYSRQ) {
		if (strlen(f[2]) != 1 || strchr(ATTACH_SYSRQ, f[2][0]) == NULL)
			return R_BAD;
		s->letter = f[2][0];
	}
	if (nf > need) {
		unsigned char a[16];
		const char *from = f[need];
		s->command = true;
		if (strcmp(from, "-") != 0) {
			if (strlen(from) >= sizeof s->from || (inet_pton(AF_INET, from, a) != 1 && inet_pton(AF_INET6, from, a) != 1))
				return R_BAD;
			strcpy(s->from, from);
		}
	}
	return go_atoi(f[1], n) == 0 ? what : R_BAD;
}

int attachd_people(const void *arg)
{
	const struct attach_ctx *ctx = arg;
	int people = ctx->openings != NULL ? ctx->openings(ctx->openings_arg) : 0;
	for (int n = 1; n <= USB_LAST; n++) {
		struct hub *h = port_hub(ctx, n);
		struct hub_presence who[HUB_MAX_CLIENTS];
		if (h != NULL)
			people += hub_list(h, who);
	}
	return people;
}

/* PEOPLE: how many are on the ports, however they came; root's question and this account's own. */
static void hello_people(struct sess *s)
{
	uid_t uid;
	if (unixsock_peer_uid(s->fd, &uid) != 0 || (uid != 0 && uid != geteuid())) {
		sess_last(s, "ERR not allowed\n");
		return;
	}
	char line[32];
	snprintf(line, sizeof line, "OK %d\n", attachd_people(s->srv->ctx));
	sess_last(s, line);
}

/* PORTS: what u may open, and nothing about the rest. */
static void hello_ports(struct sess *s, const struct user *u)
{
	const struct attach_ctx *ctx = s->srv->ctx;
	struct buf b = {0}, all = {0};
	int count = 0;
	for (int n = port_next(0, ctx->nhubs); n != 0; n = port_next(n, ctx->nhubs)) {
		struct hub *h = port_hub(ctx, n);
		enum level lv = user_access(u, n);
		const struct sysdef *d = sys_is(n) ? systems_def(sysmgr_store(ctx->systems), n) : NULL;
		char name[128];
		if (h == NULL || lv < LEVEL_WATCH || (d != NULL && (sysdef_screen(d) || sysdef_proxied(d))))
			continue;
		struct hub_info info;
		hub_info(h, &info);
		port_label(ctx, n, name);
		buf_addf(&b, "%d\t", n);
		for (size_t i = 0, len = strlen(name), w; i < len; i += w) /* on its line, and nothing a terminal obeys */
			if (go_is_print(go_utf8_rune((const unsigned char *)name + i, len - i, &w)))
				buf_add(&b, name + i, w);
			else
				buf_adds(&b, "?");
		buf_addf(&b, "\t%s%s\n", info.off ? "off" : "on", lv < LEVEL_USE ? "\twatch" : "");
		count++;
	}
	buf_addf(&all, "OK %d\n%s", count, buf_str(&b));
	/* (a few KB, and the socket's buffer is empty) */
	if (!b.oom && !all.oom)
		(void)send(s->fd, all.p, all.len, MSG_NOSIGNAL | MSG_DONTWAIT);
	buf_free(&b);
	buf_free(&all);
	sess_last(s, "");
}

/* The first line is in: answer it, in Go's order of checks. */
static void hello_line(struct sess *s)
{
	struct attachd *srv = s->srv;
	struct attach_ctx *ctx = srv->ctx;
	loop_timer_cancel(srv->l, s->timer);
	s->timer = 0;
	s->line[s->linelen] = '\0';
	if (s->linelen == 6 && memcmp(s->line, "PEOPLE", 6) == 0) {
		hello_people(s);
		return;
	}
	int n = 0;
	bool ports = s->linelen == 5 && memcmp(s->line, "PORTS", 5) == 0;
	s->what = ports ? R_ATTACH : parse_request(s, &n);
	if (s->what == R_BAD) {
		sess_last(s, "ERR bad request\n");
		return;
	}
	char name[NAME_MAX_LEN];
	uid_t uid;
	const struct user *u = NULL;
	if (peer_name(srv, s->fd, name, sizeof name, &uid) != 0 ||
	    (u = user_of(ctx->store, name, uid)) == NULL) {
		sess_last(s, "ERR not allowed\n");
		return;
	}
	memcpy(s->pushed_id, u->pushed_id, sizeof s->pushed_id);
	if (store_frozen(ctx->store)) {
		sess_last(s, "ERR " STORE_FROZEN_TEXT "\n");
		return;
	}
	if (ports) {
		hello_ports(s, u);
		return;
	}
	/* a system or USB console the user may not see is no such port: that it is there is not told */
	struct hub *h = port_hub(ctx, n);
	enum level lv = user_access(u, n);
	if (h == NULL || (port_own(n) && lv < LEVEL_WATCH)) {
		sess_last(s, "ERR no such port\n");
		return;
	}
	if (lv < LEVEL_WATCH) {
		sess_last(s, "ERR not allowed on this port\n");
		return;
	}
	if (s->what != R_ATTACH) {
		if (lv < LEVEL_USE)
			refuse(s, ATTACH_ERR_WATCHING);
		else
			signal_begin(s, h, n, name, uid);
		return;
	}
	if (srv->nclients >= ATTACH_MAX_SESSIONS) {
		sess_last(s, "ERR " ATTACH_ERR_FULL "\n");
		return;
	}
	if (!sysproc_session_room(u->role == ROLE_ADMIN)) {
		sess_last(s, "ERR " SYSPROC_NO_SESSION "\n");
		return;
	}
	bool watching = lv < LEVEL_USE;
	struct client *c;
	char err[300], called[SYSLABEL_LEN], via[64];
	if (hub_attach(h, name, users_via(u, watching ? "ssh, watching" : "ssh", via), watching, &c, err,
		       sizeof err) != 0) {
		char line[320];
		snprintf(line, sizeof line, "ERR %s\n", err);
		sess_last(s, line);
		return;
	}
	s->c = c;
	srv->nclients++;
	client_set_notify(c, on_client, s);
	memcpy(s->user, name, sizeof s->user);
	s->uid = uid;
	s->port = n;
	s->watching = watching;
	s->audited = true;
	audit_port_safe(ctx->audit, n, "", name, "", "ssh session on %s", sys_called(n, called));
	const struct sysdef *d = sys_is(n) ? systems_def(sysmgr_store(ctx->systems), n) : NULL;
	const struct usbdef *usb = usbmgr_def(ctx->usb, n);
	int k = snprintf(s->msg, sizeof s->msg, "OK %s\n%s",
			 d != NULL && d->name[0] != '\0' ? d->name : usb != NULL ? usbdef_label(usb) : hub_name(h),
			 watching ? ATTACH_WATCHING : "");
	s->msg_off = 0;
	s->msg_len = k > 0 && (size_t)k < sizeof s->msg ? (size_t)k : 0;
	s->st = S_LIVE;
	sess_flush(s);
}

/* The first line, a byte at a time: nothing after it may be taken, it is the session's. */
static void hello_read(struct sess *s)
{
	for (;;) {
		char ch;
		ssize_t k = recv(s->fd, &ch, 1, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (k <= 0) {
			sess_last(s, "ERR no request\n");
			return;
		}
		if (ch == '\n') {
			hello_line(s);
			return;
		}
		s->line[s->linelen++] = ch;
		if (s->linelen > ATTACH_LINE_MAX) {
			sess_last(s, "ERR bad request\n");
			return;
		}
	}
}

static void on_sess(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)fd;
	struct sess *s = arg;
	switch (s->st) {
	case S_HELLO:
		hello_read(s);
		return;
	case S_SIGNAL:
		sess_free(s); /* gone: a SYSRQ not sent yet is not sent */
		return;
	case S_LAST:
		sess_flush(s); /* a socket in error fails the send, and the session ends */
		return;
	case S_LIVE:
		if ((revents & (POLLOUT | POLLERR | POLLHUP)) && pending(s) && !sess_flush(s))
			return;
		if (s->st != S_LIVE)
			return;
		if (s->events & POLLIN) {
			if (revents & (POLLIN | POLLERR | POLLHUP))
				sess_read(s);
		} else if (revents & (POLLERR | POLLHUP | POLLRDHUP)) {
			sess_free(s); /* gone, while nothing was being sent or read */
		}
		return;
	}
}

static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	struct sess *s = arg;
	s->timer = 0;
	if (s->st == S_HELLO)
		sess_last(s, "ERR no request\n");
	else if (s->st == S_SIGNAL)
		signal_step(s);
	else
		sess_free(s); /* the write stall (Go closes, saying nothing), or the last line's end */
}

static void sess_new(struct attachd *srv, int fd)
{
	struct sess *s = calloc(1, sizeof *s);
	if (s == NULL) {
		close(fd);
		return;
	}
	s->srv = srv;
	s->fd = fd;
	s->st = S_HELLO;
	s->events = POLLIN;
	long hello = srv->ctx->hello_ms > 0 ? srv->ctx->hello_ms : ATTACH_HELLO_MS;
	if (loop_add_fd(srv->l, fd, POLLIN, on_sess, s) != 0) {
		close(fd);
		free(s);
		return;
	}
	s->timer = loop_timer(srv->l, hello, false, on_timer, s);
	if (s->timer < 0) {
		loop_del_fd(srv->l, fd);
		close(fd);
		free(s);
		return;
	}
	s->next = srv->sessions;
	if (s->next != NULL)
		s->next->prev = s;
	srv->sessions = s;
	srv->nsessions++;
}

/* ---- the server ---- */

static void on_listen(struct loop *l, int fd, short revents, void *arg);

static void rest_over(struct loop *l, void *arg)
{
	struct attachd *srv = arg;
	srv->rest_timer = 0;
	loop_mod_fd(l, srv->fd, POLLIN);
}

static void on_listen(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	struct attachd *srv = arg;
	for (int i = 0; i < 16; i++) {
		int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (c >= 0) {
			sess_new(srv, c);
			continue;
		}
		if (errno == EINTR || errno == ECONNABORTED)
			continue;
		if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
			/* not to be told again at once, for ever: rest a while */
			loop_mod_fd(l, fd, 0);
			srv->rest_timer = loop_timer(l, ACCEPT_REST_MS, false, rest_over, srv);
			if (srv->rest_timer < 0) {
				srv->rest_timer = 0;
				loop_mod_fd(l, fd, POLLIN);
			}
		}
		return;
	}
}

/* Every ATTACH_RECHECK_MS: a session whose user is gone, or may no longer do what the
 * session does, ends. */
static void recheck(struct loop *l, void *arg)
{
	(void)l;
	struct attachd *srv = arg;
	struct sess *next;
	for (struct sess *s = srv->sessions; s != NULL; s = next) {
		next = s->next;
		if (s->st != S_LIVE || s->c == NULL || s->ended)
			continue;
		const struct user *u = still(srv->ctx->store, s);
		const char *why = NULL;
		if (u == NULL) {
			why = "this user was removed";
		} else {
			enum level lv = user_access(u, s->port);
			if (lv < LEVEL_WATCH)
				why = "you may no longer use this port";
			else if (!s->watching && lv < LEVEL_USE)
				why = "you may now only watch this port: attach again";
		}
		if (why != NULL) {
			char line[96];
			snprintf(line, sizeof line, "\r\n[%s]\r\n", why);
			sess_last(s, line);
		}
	}
}

int attachd_listen(struct loop *l, const char *path, struct attach_ctx *ctx, char *err,
		   size_t errlen)
{
	int fd = unixsock_listen(path, ATTACH_MODE, err, errlen);
	if (fd < 0)
		return -1;
	struct attachd *srv = calloc(1, sizeof *srv);
	if (srv == NULL || (srv->path = strdup(path)) == NULL)
		goto oom;
	srv->l = l;
	srv->ctx = ctx;
	srv->fd = fd;
	long every = ctx->recheck_ms > 0 ? ctx->recheck_ms : ATTACH_RECHECK_MS;
	if (loop_add_fd(l, fd, POLLIN, on_listen, srv) != 0)
		goto oom;
	srv->recheck_timer = loop_timer(l, every, true, recheck, srv);
	if (srv->recheck_timer < 0) {
		loop_del_fd(l, fd);
		goto oom;
	}
	ctx->srv = srv;
	return 0;
oom:
	if (srv != NULL)
		free(srv->path);
	free(srv);
	unixsock_close(fd, path);
	if (err != NULL && errlen > 0)
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	return -1;
}

void attachd_close(struct attach_ctx *ctx)
{
	struct attachd *srv = ctx->srv;
	if (srv == NULL)
		return;
	while (srv->sessions != NULL)
		sess_free(srv->sessions);
	loop_timer_cancel(srv->l, srv->recheck_timer);
	loop_timer_cancel(srv->l, srv->rest_timer);
	loop_del_fd(srv->l, srv->fd);
	unixsock_close(srv->fd, srv->path);
	free(srv->path);
	free(srv);
	ctx->srv = NULL;
}

int attachd_sessions(const struct attach_ctx *ctx)
{
	return ctx->srv != NULL ? ctx->srv->nsessions : 0;
}
