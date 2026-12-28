/* SPDX-License-Identifier: GPL-2.0-only */
/* msockd: see msockd.h. The model is console/internal/msock/msock.go; a connection's state
 * machine is attachd.c's, with frames around the session's bytes. */
#include "msockd.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "alerts.h"
#include "fwhelper.h"
#include "gjdecode.h"
#include "hubspeed.h"
#include "mpolicy.h"
#include "msetting.h"
#include "refusal.h"
#include "sysmgr.h"
#include "systems.h"
#include "usbmgr.h"
#include "usbmid.h"
#include "safefile.h"
#include "sshkey.h"
#include "unixsock.h"
#include "users.h"
#include "web_alerts.h"
#include "web_ports.h"

#define ACCEPT_REST_MS 1000
#define VIA " via mothership"
#define LEFT "this unit has not joined a mothership"
#define NO_PORTS "the unit's policy offers mothership none of its ports"
#define NO_SYSTEMS "the unit's policy offers mothership none of its systems"
#define WATCHING "\r\n[watching only: what you type is not sent]\r\n"
#define LOWERED                                                                                    \
	"\r\n[the unit's policy now lets mothership only watch this port: what you type is not sent]\r\n"
#define LOWERED_SYSTEM                                                                             \
	"\r\n[the unit's policy now lets mothership only watch this system: what you type is not sent]\r\n"
#define LINK_EVERY_MS 60000
#define NO_RESTART "this unit's setting does not let mothership restart it"
#define NO_ADMIN "the unit's policy does not let mothership administer it"
#define RESTART_BY_ONLY "only an administrator may restart the unit"
#define RESTART "restart of the unit"
#define RESTART_LOOK_MS 500 /* how often con-power's answer is looked for */
#define NO_MANAGE "the unit's policy does not let mothership manage its ports"
#define SEARCH "find speed of %s"
/* The one answer to a request without a USB console's id, with an old one, and for one that is not plugged in or not
 * open; and why a session on one ends. mothership's page asks again on these two. */
#define NOT_THERE "this USB console is not there"
#define UNPLUGGED "unplugged"
#define NOT_SHOWN "the unit does not show its USB consoles on mothership any more"
#define USB_TAKEN "its name or its TCP port is in use on the unit" /* for a refusal that names another port */
#define EVENTS_ROOM 16384 /* events put in the output at once */

enum { F_DATA, F_BREAK, F_END };

enum state {
	S_HELLO,  /* reading the request line */
	S_USERS,  /* reading the line with a list of users */
	S_REPLY,  /* writing the last bytes, then closing */
	S_LIVE,   /* a session, framed */
	S_EVENTS, /* the events stream */
	S_IMAGE,  /* an image of an update comes: root's helper reads the connection */
	S_WORK,   /* its answer is being made: settings written, a speed found, a restart asked for */
};

struct conn {
	struct msockd *srv;
	struct conn *prev, *next;
	int fd;
	enum state st;
	short events;
	int64_t timer; /* S_HELLO: the line's; else the write stall's */
	int64_t kick;  /* a flush in the next round */
	int64_t port_timer; /* S_LIVE: looks whether the port takes the typing that waits */
	struct buf line; /* S_HELLO, S_USERS */
	struct buf out;  /* what is being sent, from off */
	size_t off;
	/* S_EVENTS: the next event, whether the mothership knows systems, and how far it may see them:
	 * looked at again every recheck_ms */
	uint64_t pos;
	bool systems, looked;
	bool usb_ok, usb_seen; /* the same of the USB consoles */
	enum level seen;
	int64_t seen_at;
	/* S_LIVE */
	struct client *c;
	int port;
	char usb[USB_MID_LEN]; /* S_LIVE, S_WORK: the USB console's id, "" for any other port */
	enum level asked;
	bool watching, ended;
	char user[64]; /* the person */
	char why[256];          /* why the session ended ("": by mothership) */
	unsigned char head[3];  /* the frame being read: its header, then left bytes */
	int nhead;
	size_t left;
	struct buf reason; /* an end frame's */
	unsigned char in[MSOCK_CHUNK]; /* typing the port did not take yet */
	size_t in_len;
	int64_t moved_ms;  /* when the port last took something, while typing waits */
	uint64_t taken;
	/* S_WORK */
	struct set *set;
	struct hubspeed *search; /* on port nsearch */
	int nsearch;
	int64_t restart; /* the timer that looks for con-power's answer to power_id */
	char power_id[17];
	bool list; /* S_WORK: pushkeep has its list */
};

/* New settings for a port, on their way to the flash. */
struct set {
	struct saver_job job;
	struct msockd *srv;
	struct set **at;   /* what points at it: srv->sets or another's next */
	struct set *next;
	struct conn *c;    /* NULL: con-uplink has gone */
	struct portmgr_change *ch;
	struct usbchange *uch; /* a USB console's, in ch's place */
	char usb[USB_MID_LEN];
	int port;
	int ssh_at;        /* the TCP port its SSH is to be on, 0 for off */
	bool valid;        /* a USB console's: they are by themselves */
	bool begun;        /* usbchange_end is owed */
	bool tried, trying; /* its adapter may have the new line, not kept yet; its answer is awaited */
	bool taken;        /* refused: a defined system has ssh_at */
	char user[64];
};

struct link_text {
	char *text;
	int64_t at_ms;
};

struct msockd {
	struct loop *l;
	struct msock_ctx *ctx;
	char *path;
	int fd;
	int64_t rest_timer, recheck_timer;
	struct conn *conns;
	struct set *sets; /* those not over yet */
	int nconns, nsearches, nsets, nlists; /* nlists: lists of users being read */
	struct refusal refusals;
	struct link_text links[MSOCK_LINK_TEXTS];
	int nlinks;
};

struct request {
	char op[32], user[64], run[40], kind[32];
	const char *level, *text; /* into the parsed document */
	int port, seen;
	bool systems; /* the mothership knows defined systems */
	bool usb_ok;  /* and USB consoles */
	bool on_usb;  /* port is a USB console's, and the mothership is shown them */
	char usb[USB_MID_LEN]; /* the id of the one that port is to be */
	uint64_t id, from;
	const char *settings; /* the member's bytes in the line */
	size_t settings_len;
	const struct gj *update; /* into the parsed document */
	bool bare; /* nothing but op, user, level, kind and update was given */
};

static void on_conn(struct loop *l, int fd, short revents, void *arg);
static void on_timer(struct loop *l, void *arg);
static void on_kick(struct loop *l, void *arg);
static bool flush(struct conn *c);

static enum level systems_level(struct msockd *s);
static enum level policy_level(struct msockd *s);
static bool shows_usb(const struct msockd *s);

static long recheck_ms(const struct msockd *s)
{
	return s->ctx->recheck_ms > 0 ? s->ctx->recheck_ms : MSOCK_RECHECK_MS;
}

/* Port n's session: a serial port's, or a defined system's. NULL: there is none. */
static struct hub *hub_at(const struct msockd *s, int n)
{
	if (n >= 1 && n <= s->ctx->nhubs)
		return s->ctx->hubs[n - 1];
	if (usb_is(n))
		return usbmgr_hub(s->ctx->usb, n);
	return sys_is(n) ? sysmgr_hub(s->ctx->systems, n) : NULL;
}

static long stall_ms(const struct msockd *s)
{
	return s->ctx->stall_ms > 0 ? s->ctx->stall_ms : MSOCK_STALL_MS;
}

/* ---- the activity log ---- */

/* port: what one with a right to it does again and again there (audit_port); 0: any other line. Later
 * lines may push them all out, as Go's Event. safe, for a line about a system: it without what only an
 * administrator sees (a reason in a client's words); NULL: the line holds nothing of that. */
__attribute__((format(printf, 5, 6)))
static void record_safe(struct msockd *s, int port, const char *user, const char *safe, const char *fmt, ...)
{
	struct buf b = {0}, sb = {0};
	char t[1024];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(t, sizeof t, fmt, ap);
	va_end(ap);
	buf_addf(&b, "%s" VIA, user);
	if (safe != NULL)
		buf_addf(&sb, "%s" VIA ": %s", user, safe);
	if (port != 0)
		audit_port_safe(s->ctx->audit, port, safe == NULL ? "" : sb.oom ? NULL : buf_str(&sb), buf_str(&b), "",
				"%s" VIA ": %s", user, t);
	else
		audit_event(s->ctx->audit, buf_str(&b), "", "%s" VIA ": %s", user, t);
	buf_free(&b);
	buf_free(&sb);
}
#define record(s, port, user, ...) record_safe(s, port, user, NULL, __VA_ARGS__)

/* port: the one it is about; 0: none. */
static void refused(struct msockd *s, int port, const char *user, const char *what, const char *reason)
{
	char more[48], clip[REFUSAL_MOST + 1];
	if (!refusal_let(&s->refusals, loop_now_ms(s->l), more, sizeof more))
		return;
	struct buf by = {0}, safe = {0};
	buf_addf(&by, "%s" VIA, user);
	refusal_clip(reason, clip);
	if (sys_is(port)) { /* the reason may be the SSH client's words */
		buf_addf(&safe, "%s" VIA ": refused: %s%s", user, what, more);
		audit_about(s->ctx->audit, AUDIT_EVENT, port, safe.oom ? NULL : buf_str(&safe), buf_str(&by), "",
			    "%s" VIA ": refused: %s: %s%s", user, what, clip, more);
	} else if (usb_is(port)) {
		audit_only(s->ctx->audit, AUDIT_EVENT, buf_str(&by), "", "%s" VIA ": refused: %s: %s%s", user, what, clip, more);
	} else {
		audit_event(s->ctx->audit, buf_str(&by), "", "%s" VIA ": refused: %s: %s%s", user, what, clip, more);
	}
	buf_free(&by);
	buf_free(&safe);
}

/* refused for a reason that names a defined system: mothership's event has plain in its place. */
static void refused_plain(struct msockd *s, const char *user, const char *what, const char *reason,
			  const char *plain)
{
	char more[48], clip[REFUSAL_MOST + 1];
	if (!refusal_let(&s->refusals, loop_now_ms(s->l), more, sizeof more))
		return;
	struct buf by = {0}, told = {0};
	buf_addf(&by, "%s" VIA, user);
	buf_addf(&told, "%s" VIA ": refused: %s: %s%s", user, what, plain, more);
	audit_told(s->ctx->audit, AUDIT_EVENT, told.oom ? "refused" : buf_str(&told), buf_str(&by), "",
		   "%s" VIA ": refused: %s: %s%s", user, what, refusal_clip(reason, clip), more);
	buf_free(&by);
	buf_free(&told);
}

/* ---- a connection ---- */

static void drop_client(struct conn *c)
{
	if (c->c != NULL)
		hub_detach(c->c);
	c->c = NULL;
	loop_timer_cancel(c->srv->l, c->port_timer);
	c->port_timer = 0;
	c->in_len = 0;
}

static void search_over(struct conn *c)
{
	c->search = NULL;
	c->srv->nsearches--;
}

static void conn_free(struct conn *c)
{
	struct msockd *s = c->srv;
	if (c->set != NULL)
		c->set->c = NULL;
	if (c->srv->ctx->updates != NULL)
		mupdate_forget(c->srv->ctx->updates, c);
	if (c->search != NULL) {
		hubspeed_cancel(c->search);
		search_over(c);
	}
	if (c->st == S_USERS)
		s->nlists--;
	if (c->list)
		pushkeep_drop(s->ctx->pushed, c);
	if (c->prev != NULL)
		c->prev->next = c->next;
	else
		s->conns = c->next;
	if (c->next != NULL)
		c->next->prev = c->prev;
	s->nconns--;
	loop_timer_cancel(s->l, c->timer);
	loop_timer_cancel(s->l, c->kick);
	loop_timer_cancel(s->l, c->restart);
	loop_del_fd(s->l, c->fd);
	close(c->fd);
	drop_client(c);
	if (c->port != 0) {
		char called[SYSLABEL_LEN], safe[64];
		snprintf(safe, sizeof safe, "terminal on %s ended", sys_called(c->port, called));
		record_safe(s, c->port, c->user, safe, "%s: %s", safe, c->why[0] != '\0' ? c->why : "closed by mothership");
	}
	buf_free(&c->line);
	buf_free(&c->out);
	buf_free(&c->reason);
	free(c);
}

static void set_timer(struct conn *c, long ms)
{
	loop_timer_cancel(c->srv->l, c->timer);
	c->timer = loop_timer(c->srv->l, ms, false, on_timer, c);
	if (c->timer < 0)
		c->timer = 0;
}

static bool pending(struct conn *c)
{
	const void *p;
	if (c->off < c->out.len)
		return true;
	return c->st == S_LIVE && c->c != NULL && (c->ended || client_peek(c->c, &p) > 0);
}

static void watch(struct conn *c)
{
	short ev = 0;
	switch (c->st) {
	case S_HELLO:
	case S_USERS:
	case S_EVENTS:
		ev = POLLIN;
		break;
	case S_LIVE:
		ev = c->in_len == 0 && !c->ended ? POLLIN : POLLRDHUP;
		break;
	case S_REPLY:
		break;
	case S_IMAGE: /* (its bytes are the helper's to read) */
	case S_WORK:
		ev = POLLRDHUP;
		break;
	}
	if (pending(c))
		ev |= POLLOUT;
	if (ev != c->events) {
		loop_mod_fd(c->srv->l, c->fd, ev);
		c->events = ev;
	}
}

static void kick(struct conn *c)
{
	if (c->kick != 0)
		return;
	c->kick = loop_timer(c->srv->l, 0, false, on_kick, c);
	if (c->kick < 0)
		c->kick = 0;
}

static void frame(struct buf *out, int kind, const void *data, size_t n)
{
	const unsigned char h[3] = {(unsigned char)kind, (unsigned char)(n >> 8), (unsigned char)n};
	buf_add(out, h, 3);
	buf_add(out, data, n);
}

/* The answer, sent, then the connection ends. */
static void answer(struct conn *c, struct buf *json)
{
	c->st = S_REPLY;
	buf_add(json, "\n", 1);
	buf_free(&c->out);
	c->out = *json;
	c->off = 0;
	*json = (struct buf){0};
	if (c->out.oom) {
		conn_free(c);
		return;
	}
	set_timer(c, stall_ms(c->srv));
	flush(c);
}

static void refuse(struct conn *c, const char *reason)
{
	struct buf b = {0};
	buf_adds(&b, "{\"ok\":false,\"error\":");
	gj_quote(&b, reason, strlen(reason));
	buf_adds(&b, "}");
	answer(c, &b);
}

/* End the session for why (the first reason given counts): with tell the person has it in
 * an end frame, after what was begun. Does not free. */
static void session_end(struct conn *c, const char *why, bool tell)
{
	if (c->st != S_LIVE)
		return;
	snprintf(c->why, sizeof c->why, "%s", why);
	drop_client(c);
	c->st = S_REPLY;
	if (tell)
		frame(&c->out, F_END, why, strlen(why));
	set_timer(c, MSOCK_LAST_MS);
	kick(c);
	watch(c);
}

/* How far the mothership of an events stream may see the unit's systems now; usb_seen: the USB consoles. */
static enum level seen_now(struct conn *c)
{
	struct msockd *s = c->srv;
	int64_t now = loop_now_ms(s->l);
	if (!c->systems && !c->usb_ok)
		return LEVEL_NONE;
	if (!c->looked || now - c->seen_at >= recheck_ms(s)) {
		c->seen = c->systems ? systems_level(s) : LEVEL_NONE;
		c->usb_seen = c->usb_ok && shows_usb(s) && policy_level(s) != LEVEL_NONE;
		c->seen_at = now;
		c->looked = true;
	}
	return c->seen;
}

/* More output, once out is all sent: the port's as one frame, or its end; events. false when
 * there is none (or the connection is freed: *gone). */
static bool refill(struct conn *c, bool *gone)
{
	*gone = false;
	if (c->out.oom) {
		conn_free(c);
		*gone = true;
		return false;
	}
	c->out.len = c->off = 0;
	if (c->st == S_LIVE && c->c != NULL) {
		const void *p;
		size_t n = client_peek(c->c, &p);
		if (n > 0) {
			if (n > MSOCK_CHUNK)
				n = MSOCK_CHUNK;
			frame(&c->out, F_DATA, p, n);
			client_consumed(c->c, n);
			return true;
		}
		if (c->ended) {
			char why[160];
			snprintf(why, sizeof why, "%s", client_reason(c->c));
			session_end(c, why, client_end(c->c) != CLIENT_CLOSED);
			return c->out.len > 0;
		}
	} else if (c->st == S_EVENTS) {
		while (c->out.len < EVENTS_ROOM) {
			enum level seen = seen_now(c);
			int rc = evring_next(c->srv->ctx->events, &c->pos, &c->out, seen, c->usb_seen);
			if (rc < 0) { /* it fell behind the ring */
				conn_free(c);
				*gone = true;
				return false;
			}
			if (rc == 0)
				break;
		}
		return c->out.len > 0;
	}
	return false;
}

/* Send what waits, as much as the socket takes now. false if the connection is freed. */
static bool flush(struct conn *c)
{
	bool progress = false;
	for (;;) {
		if (c->off == c->out.len) {
			if (c->st == S_REPLY) {
				conn_free(c);
				return false;
			}
			bool gone;
			if (!refill(c, &gone)) {
				if (gone)
					return false;
				if (c->st == S_REPLY)
					continue;
				break;
			}
			if (c->out.oom) {
				conn_free(c);
				return false;
			}
		}
		ssize_t w = send(c->fd, c->out.p + c->off, c->out.len - c->off,
				 MSG_NOSIGNAL | MSG_DONTWAIT);
		if (w > 0) {
			c->off += (size_t)w;
			progress = true;
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			break;
		if (c->st == S_LIVE)
			snprintf(c->why, sizeof c->why, "writing to mothership: %s", safefile_errstr(errno));
		conn_free(c);
		return false;
	}
	if (c->st == S_LIVE || c->st == S_EVENTS) {
		if (!pending(c)) {
			loop_timer_cancel(c->srv->l, c->timer);
			c->timer = 0;
		} else if (progress || c->timer == 0) {
			set_timer(c, stall_ms(c->srv));
		}
	} else if (progress) {
		set_timer(c, c->port != 0 ? MSOCK_LAST_MS : stall_ms(c->srv));
	}
	watch(c);
	return true;
}

static void on_kick(struct loop *l, void *arg)
{
	(void)l;
	struct conn *c = arg;
	c->kick = 0;
	flush(c);
}

static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	struct conn *c = arg;
	c->timer = 0;
	if (c->st == S_HELLO) {
		refuse(c, "no request");
		return;
	}
	if (c->st == S_USERS) {
		c->srv->nlists--;
		refuse(c, "no list");
		return;
	}
	if (c->st == S_LIVE) {
		char d[40];
		go_duration((int64_t)stall_ms(c->srv) * 1000000, d);
		snprintf(c->why, sizeof c->why, "mothership took nothing for %s: the link is stalled", d);
	}
	conn_free(c);
}

/* ---- the session ---- */

/* The port takes nothing of the typing that waits: looked at ten times in the time allowed. */
static void port_look(struct loop *l, void *arg)
{
	struct conn *c = arg;
	struct hub_info i;
	struct hub *h = hub_at(c->srv, c->port);
	if (h == NULL)
		return; /* the system was removed: the session's end is on its way */
	hub_info(h, &i);
	int64_t now = loop_now_ms(l);
	if (i.bytes_out != c->taken) {
		c->taken = i.bytes_out;
		c->moved_ms = now;
	} else if (now - c->moved_ms >= stall_ms(c->srv)) {
		char d[40], why[100];
		go_duration((int64_t)stall_ms(c->srv) * 1000000, d);
		snprintf(why, sizeof why, "the port took nothing of what was typed for %s", d);
		session_end(c, why, true);
	}
}

/* c->in (n bytes) to the port; what it does not take now waits. */
static void to_port(struct conn *c, size_t n)
{
	struct hub *h = hub_at(c->srv, c->port);
	if (c->watching || h == NULL || hub_write(c->c, c->in, n) != 0)
		return; /* taken, thrown away, or the client has ended (its notify says so) */
	struct hub_info i;
	hub_info(h, &i);
	c->in_len = n;
	c->taken = i.bytes_out;
	c->moved_ms = loop_now_ms(c->srv->l);
	long every = stall_ms(c->srv) / 10;
	c->port_timer = loop_timer(c->srv->l, every < 1 ? 1 : every > 1000 ? 1000 : every, true,
				   port_look, c);
	if (c->port_timer < 0)
		c->port_timer = 0;
}

static void on_client(struct client *cl, int what, void *arg)
{
	struct conn *c = arg;
	if (what & CLIENT_ENDED) {
		c->ended = true;
		c->in_len = 0;
	}
	if ((what & CLIENT_ROOM) && c->in_len > 0 && hub_write(cl, c->in, c->in_len) != 0)
		c->in_len = 0;
	if (c->in_len == 0 && c->port_timer != 0) {
		loop_timer_cancel(c->srv->l, c->port_timer);
		c->port_timer = 0;
	}
	if (what & (CLIENT_OUTPUT | CLIENT_ENDED))
		kick(c);
	watch(c);
}

/* Mothership's end frame: its reason, at most 200 bytes of it. */
static void end_frame(struct conn *c)
{
	char why[256] = "closed by mothership";
	if (c->reason.len > 0 && !c->reason.oom) {
		size_t n = c->reason.len > 200 ? 200 : c->reason.len, w = 0;
		const unsigned char *p = (const unsigned char *)c->reason.p;
		for (size_t i = 0, k; i < n; i += k) { /* strings.ToValidUTF8 */
			int32_t r = go_utf8_rune(p + i, n - i, &k);
			if (r == 0xfffd && k == 1 && c->reason.len > 200)
				continue;
			memcpy(why + w, p + i, k);
			w += k;
		}
		memcpy(why + w, c->reason.len > 200 ? "..." : "", c->reason.len > 200 ? 4 : 1);
	}
	session_end(c, why, false);
}

/* A break. A system reached by SSH has none: its reason is told, and the session goes on. */
static void send_break(struct conn *c)
{
	char err[256];
	struct hub *h = hub_at(c->srv, c->port);
	if (h == NULL || hub_break(h, err, sizeof err) == 0 || !sys_is(c->port))
		return;
	const struct sysdef *d = systems_def(sysmgr_store(c->srv->ctx->systems), c->port);
	const char *why = strcmp(err, HUB_ERR_NOT_OPEN) == 0 && (d == NULL || !sysdef_telnet(d)) ? HUB_ERR_NOT_SERIAL : err;
	char told[300];
	int n = snprintf(told, sizeof told, "\r\n[%s]\r\n", why);
	frame(&c->out, F_DATA, told, (size_t)n);
	kick(c);
	watch(c);
}

/* The bytes of frames that came: at most one chunk of typing is taken at a time, and nothing
 * is read while one waits for the port. */
static void session_read(struct conn *c)
{
	for (int turns = 0; turns < 16 && c->st == S_LIVE && c->in_len == 0 && !c->ended; turns++) {
		bool head = c->nhead < 3;
		void *to = head ? (void *)(c->head + c->nhead) : (void *)c->in;
		size_t want = head ? (size_t)(3 - c->nhead) : c->left < sizeof c->in ? c->left : sizeof c->in;
		ssize_t k = 0;
		if (want > 0) {
			k = recv(c->fd, to, want, MSG_DONTWAIT);
			if (k < 0 && errno == EINTR)
				continue;
			if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				return;
			if (k <= 0) { /* closed by mothership */
				conn_free(c);
				return;
			}
		}
		if (head) {
			c->nhead += (int)k;
			if (c->nhead < 3)
				continue;
			c->left = (size_t)c->head[1] << 8 | c->head[2];
			char why[96];
			if (c->left > MSOCK_FRAME_MAX) {
				snprintf(why, sizeof why, "a bad frame: link: frame of %zu bytes (at most %d)",
					 c->left, MSOCK_FRAME_MAX);
				session_end(c, why, true);
				return;
			}
			if (c->head[0] > F_END) {
				snprintf(why, sizeof why, "a frame of unknown kind %d", c->head[0]);
				session_end(c, why, true);
				return;
			}
			if (c->left > 0)
				continue;
		} else {
			c->left -= (size_t)k;
			if (c->head[0] == F_DATA)
				to_port(c, (size_t)k);
			else if (c->head[0] == F_END && c->reason.len <= 200)
				buf_add(&c->reason, c->in, (size_t)k);
		}
		if (c->left == 0) { /* the frame is whole */
			c->nhead = 0;
			if (c->head[0] == F_BREAK && !c->watching)
				send_break(c);
			else if (c->head[0] == F_END)
				end_frame(c);
		}
	}
}

/* ---- the requests ---- */

/* The bytes of the top-level member name in the object text (a document gj_parse took):
 * the last one of that name; -1 if none. */
static int raw_member(const char *s, size_t n, const char *name, const char **v, size_t *vlen)
{
	int depth = 0, rc = -1;
	size_t key = 0, keylen = 0, val = 0;
	bool in_val = false;
	for (size_t i = 0; i < n; i++) {
		char ch = s[i];
		if (ch == '"') {
			size_t from = ++i;
			while (i < n && s[i] != '"')
				i += s[i] == '\\' ? 2 : 1;
			if (depth == 1 && !in_val) {
				key = from;
				keylen = i - from;
			}
			continue;
		}
		if (ch == '{' || ch == '[') {
			depth++;
			continue;
		}
		if (depth == 1 && ch == ':' && !in_val) {
			in_val = true;
			val = i + 1;
			continue;
		}
		bool close = ch == '}' || ch == ']';
		if (depth == 1 && in_val && (ch == ',' || close)) {
			in_val = false;
			if (keylen == strlen(name) && strncasecmp(s + key, name, keylen) == 0) {
				while (val < i && strchr(" \t\r\n", s[val]) != NULL)
					val++;
				*v = s + val;
				*vlen = i - val;
				rc = 0;
			}
		}
		if (close)
			depth--;
	}
	return rc;
}

static int take_str(const struct gj *m, char *out, size_t outlen, const char *name, char *err,
		    size_t errlen)
{
	if (m->type == GJ_NULL)
		return 0;
	if (m->type != GJ_STRING) {
		gj_type_error(err, errlen, m, false, "Request", name, false, "string");
		return -1;
	}
	snprintf(out, outlen, "%s", m->s); /* one that does not fit is no value known */
	return 0;
}

static int take_u64(const struct gj *m, uint64_t *out, const char *name, char *err, size_t errlen)
{
	if (m->type == GJ_NULL)
		return 0;
	char *end = NULL;
	errno = 0;
	unsigned long long v = 0;
	if (m->type == GJ_NUMBER && strspn(m->s, "0123456789") == m->len) {
		v = strtoull(m->s, &end, 10);
		if (errno == 0) {
			*out = v;
			return 0;
		}
	}
	gj_type_error(err, errlen, m, m->type == GJ_NUMBER, "Request", name, false, "uint64");
	return -1;
}

/* The request on the line: 0 and *r (*doc holds its strings), or -1 with Go's text. */
static int parse_request(const char *line, size_t len, struct request *r, struct gj **doc,
			 char *err, size_t errlen)
{
	char e[512] = "";
	size_t used = 0;
	memset(r, 0, sizeof *r);
	r->level = r->text = "";
	if (gj_parse_first(line, len, doc, &used, e, sizeof e) != 0)
		goto bad;
	const struct gj *d = *doc;
	if (d->type != GJ_OBJECT && d->type != GJ_NULL) {
		gj_type_error(e, sizeof e, d, false, NULL, NULL, false, "msock.Request");
		goto bad;
	}
	for (const struct gj *m = d->type == GJ_OBJECT ? d->child : NULL; m != NULL; m = m->next) {
		int rc = 0;
		int64_t v;
		if (gj_field(m, "op")) {
			rc = take_str(m, r->op, sizeof r->op, "op", e, sizeof e);
		} else if (gj_field(m, "user")) {
			rc = take_str(m, r->user, sizeof r->user, "user", e, sizeof e);
		} else if (gj_field(m, "run")) {
			rc = take_str(m, r->run, sizeof r->run, "run", e, sizeof e);
		} else if (gj_field(m, "kind")) {
			rc = take_str(m, r->kind, sizeof r->kind, "kind", e, sizeof e);
		} else if (gj_field(m, "level") || gj_field(m, "text")) {
			bool lv = gj_field(m, "level");
			char x[1];
			rc = take_str(m, x, sizeof x, lv ? "level" : "text", e, sizeof e);
			if (rc == 0 && m->type == GJ_STRING)
				*(lv ? &r->level : &r->text) = m->s;
		} else if (gj_field(m, "id")) {
			rc = take_u64(m, &r->id, "id", e, sizeof e);
		} else if (gj_field(m, "from")) {
			rc = take_u64(m, &r->from, "from", e, sizeof e);
		} else if (gj_field(m, "port") || gj_field(m, "seen")) {
			bool port = gj_field(m, "port");
			if (m->type != GJ_NULL && (m->type != GJ_NUMBER || gj_int(m, INT32_MIN, INT32_MAX, &v) != 0)) {
				gj_type_error(e, sizeof e, m, m->type == GJ_NUMBER, "Request", port ? "port" : "seen",
					      false, "int");
				rc = -1;
			} else if (m->type == GJ_NUMBER) {
				*(port ? &r->port : &r->seen) = (int)v;
			}
		} else if (gj_field(m, "usb")) {
			char id[USB_MID_LEN + 1] = ""; /* one of another length is no port's */
			rc = take_str(m, id, sizeof id, "usb", e, sizeof e);
			if (strlen(id) == sizeof r->usb - 1)
				memcpy(r->usb, id, sizeof r->usb);
		} else if (gj_field(m, "systems") || gj_field(m, "usb_ok")) {
			bool sys = gj_field(m, "systems");
			if (m->type != GJ_TRUE && m->type != GJ_FALSE && m->type != GJ_NULL) {
				gj_type_error(e, sizeof e, m, false, "Request", sys ? "systems" : "usb_ok", false, "bool");
				rc = -1;
			} else if (m->type != GJ_NULL) {
				*(sys ? &r->systems : &r->usb_ok) = m->type == GJ_TRUE;
			}
		} else if (gj_field(m, "update")) {
			r->update = m->type == GJ_NULL ? NULL : m;
		} else if (!gj_field(m, "settings")) {
			struct buf q = {0};
			go_quote(&q, m->key, m->keylen);
			snprintf(e, sizeof e, "json: unknown field %s", buf_str(&q));
			buf_free(&q);
			rc = -1;
		}
		if (rc != 0)
			goto bad;
	}
	for (size_t i = used; i < len; i++) {
		if (strchr(" \t\r\n", line[i]) != NULL && line[i] != '\0')
			continue;
		if (line[i] == ']' || line[i] == '}')
			break;
		snprintf(err, errlen, "not a request: more after it");
		return -1;
	}
	if (d->type == GJ_OBJECT)
		raw_member(line, used, "settings", &r->settings, &r->settings_len);
	r->bare = r->run[0] == '\0' && r->text[0] == '\0' && r->port == 0 && r->seen == 0 && !r->systems && !r->usb_ok && r->usb[0] == '\0' && r->id == 0 &&
		  r->from == 0 && r->settings_len == 0;
	return 0;
bad:
	snprintf(err, errlen, "not a request: %s", e);
	return -1;
}

/* Whether there is a link to serve (msockd.h). */
static bool enrolled(const struct msockd *s)
{
	struct stat st;
	return (s->ctx->leaving == NULL || (lstat(s->ctx->leaving, &st) != 0 && errno == ENOENT)) &&
	       (s->ctx->enrolled == NULL || lstat(s->ctx->enrolled, &st) == 0);
}

static enum level policy_level(struct msockd *s)
{
	struct mpolicy p;
	mpolicy_now(s->ctx->policy, s->ctx->held, &p, NULL, 0); /* a damaged file gives the closed policy */
	return mpolicy_ports(&p);
}

/* The most the setting systems lets mothership do on the defined systems, now: none without a store
 * that could be loaded. */
static bool offers_systems(const struct msockd *s)
{
	return s->ctx->systems != NULL && s->ctx->settings != NULL && systems_err(sysmgr_store(s->ctx->systems)) == NULL;
}

static enum level systems_level(struct msockd *s)
{
	return offers_systems(s) ? msetting_systems(s->ctx->settings) : LEVEL_NONE;
}

/* Whether the unit's mothership is shown its USB consoles. */
static bool shows_usb(const struct msockd *s)
{
	return s->ctx->usb != NULL && usbmgr_err(s->ctx->usb) == NULL && s->ctx->settings != NULL &&
	       msetting_on(s->ctx->settings, MSET_USB);
}

/* USB console n as a port of the list: its name (or "USB-1") and its id, nothing of what its adapter is. */
static void usb_json(struct msockd *s, struct buf *b, int n, enum level access)
{
	struct hub *h = usbmgr_hub(s->ctx->usb, n);
	const struct usbdef *d = usbmgr_def(s->ctx->usb, n);
	struct hub_presence who[HUB_MAX_CLIENTS];
	struct hub_info info;
	struct alerts_pending alert;
	struct web_port p = {.n = n, .cfg = &d->cfg, .usb = d, .info = &info, .who = who, .mothership = true,
			     .alert = &alert, .access = level_name(access)};
	p.nwho = hub_list(h, who);
	hub_info(h, &info);
	alerts_get(s->ctx->ports->alerts, n, &alert);
	loop_wall(s->l, &p.now);
	web_port_json(b, &p);
}

static void port_json(struct msockd *s, struct buf *b, int n, enum level access)
{
	if (usb_is(n)) {
		usb_json(s, b, n, access);
		return;
	}
	struct hub *h = s->ctx->hubs[n - 1];
	struct hub_presence who[HUB_MAX_CLIENTS];
	struct hub_info info;
	struct web_port p = {.n = n, .cfg = &s->ctx->ports->cfg[n - 1], .info = &info, .who = who,
			     .access = level_name(access)};
	p.nwho = hub_list(h, who);
	hub_info(h, &info);
	loop_wall(s->l, &p.now);
	web_port_json(b, &p);
}

/* Defined system n as a port of the list: its name, its id, its protocol, its host only at manage
 * (granted: the lower of what mothership asks for the person and the setting systems), never its user
 * name nor anything of its credentials or key. */
static void system_json(struct msockd *s, struct buf *b, int n, struct hub *h, const struct sysdef *d,
			enum level granted)
{
	struct hub_presence who[HUB_MAX_CLIENTS];
	struct hub_info info;
	struct web_port p = {.n = n, .def = d, .info = &info, .who = who, .mothership = true,
			     .host = granted >= LEVEL_MANAGE,
			     .access = level_name(granted < LEVEL_USE ? granted : LEVEL_USE)}; /* at most opened */
	p.nwho = hub_list(h, who);
	hub_info(h, &info);
	loop_wall(s->l, &p.now);
	web_port_json(b, &p);
}

/* The serial ports at level, then, for a mothership that knows systems, these at the lower of asked
 * and the setting systems. */
static void ports(struct conn *c, enum level level, enum level asked, bool with_systems, bool with_usb)
{
	struct msockd *s = c->srv;
	struct buf b = {0};
	buf_adds(&b, "{\"ok\":true,\"ports\":[");
	for (int n = 1; level != LEVEL_NONE && n <= c->srv->ctx->nhubs; n++) {
		if (n > 1)
			buf_adds(&b, ",");
		port_json(c->srv, &b, n, level);
	}
	enum level sys = with_systems ? systems_level(s) : LEVEL_NONE;
	if (sys > asked)
		sys = asked;
	for (int n = SYS_FIRST; sys != LEVEL_NONE && n <= SYS_LAST; n++) {
		struct hub *h = hub_at(s, n);
		const struct sysdef *d = h != NULL ? systems_def(sysmgr_store(s->ctx->systems), n) : NULL;
		if (d == NULL)
			continue;
		if (b.len > 0 && b.p[b.len - 1] != '[')
			buf_adds(&b, ",");
		system_json(s, &b, n, h, d, sys);
	}
	int k = 0;
	with_usb = with_usb && level != LEVEL_NONE && shows_usb(s);
	const struct usbdef *u = with_usb ? usbmgr_defs(s->ctx->usb, &k) : NULL;
	for (int i = 0; i < k; i++) {
		if (!usbmgr_reach(s->ctx->usb, u[i].n, u[i].mid))
			continue;
		if (b.len > 0 && b.p[b.len - 1] != '[')
			buf_adds(&b, ",");
		usb_json(s, &b, u[i].n, level);
	}
	buf_adds(&b, "]");
	if (with_usb && !s->ctx->usb_unsure) {
		buf_adds(&b, ",\"usb_known\":[");
		for (int i = 0; i < k; i++)
			buf_addf(&b, "%s\"%s\"", i > 0 ? "," : "", u[i].mid);
		buf_adds(&b, "]");
	}
	buf_adds(&b, "}");
	answer(c, &b);
}

/* json.Marshal of portcfg.Config. */
static void settings_json(struct buf *b, const struct portcfg *c)
{
	const char parity[2] = {c->line.parity, '\0'};
	buf_adds(b, "{");
	if (c->name[0] != '\0') {
		buf_adds(b, "\"name\":");
		gj_quote(b, c->name, strlen(c->name));
		buf_adds(b, ",");
	}
	if (c->off)
		buf_adds(b, "\"off\":true,");
	buf_addf(b, "\"line\":{\"baud\":%d,\"data_bits\":%d,\"parity\":", c->line.baud, c->line.data_bits);
	gj_quote(b, parity, strlen(parity));
	buf_addf(b, ",\"stop_bits\":%d,\"rtscts\":%s}", c->line.stop_bits,
		 c->line.rtscts ? "true" : "false");
	if (c->ssh_off)
		buf_adds(b, ",\"ssh_off\":true");
	if (c->ssh_port != 0)
		buf_addf(b, ",\"ssh_port\":%d", c->ssh_port);
	if (c->log_off)
		buf_adds(b, ",\"log_off\":true");
	for (int i = 0; i < c->nalerts; i++) {
		buf_adds(b, i == 0 ? ",\"alerts\":[" : ",");
		gj_quote(b, c->alerts[i], strlen(c->alerts[i]));
	}
	if (c->nalerts > 0)
		buf_adds(b, "]");
	if (c->idle_min != 0)
		buf_addf(b, ",\"idle_min\":%d", c->idle_min);
	if (c->device[0] != '\0') {
		buf_adds(b, ",\"device\":");
		gj_quote(b, c->device, strlen(c->device));
	}
	buf_adds(b, "}");
}

/* Why mothership may not manage the ports now, nor (usb: the id) that USB console n; NULL: it may. */
static const char *not_managing(struct msockd *s, int n, const char *usb)
{
	if (!enrolled(s))
		return LEFT;
	enum level policy = policy_level(s);
	return policy == LEVEL_NONE ? NO_PORTS : policy < LEVEL_MANAGE ? NO_MANAGE
	       : usb[0] != '\0' && (!shows_usb(s) || !usbmgr_reach(s->ctx->usb, n, usb)) ? NOT_THERE : NULL;
}

static void port_answer(struct conn *c, int port, bool settings)
{
	struct msockd *s = c->srv;
	struct buf b = {0};
	buf_adds(&b, "{\"ok\":true,\"port\":");
	port_json(s, &b, port, LEVEL_MANAGE);
	if (settings) {
		buf_adds(&b, ",\"settings\":");
		settings_json(&b, usb_is(port) ? &usbmgr_def(s->ctx->usb, port)->cfg : &s->ctx->ports->cfg[port - 1]);
	}
	buf_adds(&b, "}");
	answer(c, &b);
}

/* ---- set ---- */

static int set_begin(void *arg, char *err, size_t errlen)
{
	struct set *t = arg;
	const char *why = not_managing(t->srv, t->port, t->usb); /* it may have been lowered while others were saved */
	if (why != NULL) {
		snprintf(err, errlen, "%s", why);
		return -1;
	}
	const struct msock_ctx *m = t->srv->ctx;
	int k;
	if (t->uch != NULL) {
		int status;
		t->begun = true;
		/* the name or the TCP port is another's: the text names that one, for the unit's own record alone */
		int rc = usbchange_begin(t->uch, &status, err, errlen);
		t->taken = rc != 0 && status == 400 && t->valid;
		return rc;
	}
	const struct usbdef *u = usbmgr_defs(m->usb, &k);
	if (usbdefs_ssh_clash(u, k, t->port, t->ssh_at, err, errlen) != 0) {
		snprintf(err, errlen, "TCP port %d is in use on the unit", t->ssh_at); /* (a USB console is not mothership's to see) */
		return -1;
	}
	if ((m->systems != NULL || m->state_dir != NULL) &&
	    systems_ssh_clash(m->systems != NULL ? sysmgr_store(m->systems) : NULL, m->state_dir, t->port, t->ssh_at, err,
			      errlen) != 0) {
		t->taken = true; /* the text names the system: for the unit's own record alone */
		return -1;
	}
	return portmgr_change_begin(t->ch, err, errlen);
}

static int set_write(void *arg, char *err, size_t errlen)
{
	struct set *t = arg;
	return t->uch != NULL ? usbchange_write(t->uch, err, errlen) : portmgr_change_write(t->ch, err, errlen);
}

/* The adapter has its own line again, unless the new one is kept. */
static void line_back(struct set *t)
{
	struct hub *h = t->tried ? usbmgr_hub(t->srv->ctx->usb, t->port) : NULL;
	if (h != NULL)
		hub_usb_line_back(h);
	t->tried = t->trying = false;
}

static void set_free(struct set *t)
{
	line_back(t);
	t->srv->nsets--;
	*t->at = t->next;
	if (t->next != NULL)
		t->next->at = t->at;
	portmgr_change_free(t->ch);
	usbchange_free(t->uch);
	free(t);
}

static void set_done(void *arg, int rc, const char *text)
{
	struct set *t = arg;
	struct msockd *s = t->srv;
	struct conn *c = t->c;
	char err[SAVER_ERR];
	snprintf(err, sizeof err, "%s", text);
	struct buf none = {0};
	if (t->uch != NULL && t->begun)
		usbchange_end(t->uch, rc, &none, err, sizeof err);
	else if (t->uch == NULL)
		portmgr_change_end(t->ch, rc, err, sizeof err);
	buf_free(&none);
	line_back(t);
	const struct usbdef *d = usbmgr_def(s->ctx->usb, t->port);
	if (rc == 0 && (t->uch == NULL || d != NULL)) {
		struct buf what = {0};
		portmgr_record(&what, t->port, d != NULL ? &d->cfg : &s->ctx->ports->cfg[t->port - 1]);
		struct buf by = {0}; /* mothership does not say who is an administrator: limited */
		buf_addf(&by, "%s" VIA, t->user);
		audit_change(s->ctx->audit, false, t->port, buf_str(&by), "", "%s: %s", buf_str(&by), buf_str(&what));
		buf_free(&by);
		buf_free(&what);
	} else {
		char w[64];
		char called[SYSLABEL_LEN];
		snprintf(w, sizeof w, "settings of %s", sys_called(t->port, called));
		if (t->taken && t->uch != NULL) {
			refused(s, t->port, t->user, w, err);
			snprintf(err, sizeof err, "%s", USB_TAKEN);
		} else if (t->taken) {
			char plain[64];
			snprintf(plain, sizeof plain, "TCP port %d is in use on the unit", t->ssh_at);
			refused_plain(s, t->user, w, err, plain);
			snprintf(err, sizeof err, "%s", plain);
		} else {
			refused(s, t->port, t->user, w, err);
		}
	}
	if (c != NULL) {
		c->set = NULL;
		if (rc == 0 && t->uch != NULL && !usbmgr_reach(s->ctx->usb, t->port, t->usb))
			refuse(c, NOT_THERE); /* gone while it was written */
		else if (rc == 0)
			port_answer(c, t->port, false);
		else
			refuse(c, err);
	}
	set_free(t);
}

static void set_put(struct set *t)
{
	t->job = (struct saver_job){.begin = set_begin, .write = set_write, .done = set_done, .arg = t};
	saver_put(t->srv->ctx->saver, &t->job);
}

/* The adapter has the new line (err NULL), or refused it. */
static void on_line(void *arg, const char *err)
{
	struct set *t = arg;
	char text[SAVER_ERR];
	t->trying = false;
	if (err == NULL && saver_has_room(t->srv->ctx->saver)) {
		set_put(t);
		return;
	}
	if (err == NULL)
		snprintf(text, sizeof text, "%s", WEBD_BUSY_TEXT);
	else if (!usbmgr_reach(t->srv->ctx->usb, t->port, t->usb))
		snprintf(text, sizeof text, "%s", NOT_THERE);
	else
		snprintf(text, sizeof text, "the port refused the settings: %.700s", err);
	set_done(t, -1, text);
}

/* A USB console's: the adapter is asked first whether it takes the line (web_usb.c). 1: refused, and answered (the
 * connection may be freed). */
static int set_usb(struct set *t, const struct portcfg *cfg)
{
	char err[600] = "";
	struct hub *h = usbmgr_hub(t->srv->ctx->usb, t->port);
	int rc = set_begin(t, err, sizeof err);
	if (rc == 0 && !cfg->off && !usbchange_same(t->uch)) {
		rc = hub_usb_line(h, &cfg->line, on_line, t, err, sizeof err);
		if (rc == 0) {
			t->tried = t->trying = true;
			return 0;
		}
	}
	t->begun = false;
	if (rc < 0) {
		set_done(t, -1, err);
		return 1;
	}
	set_put(t);
	return 0;
}

/* New settings for port n: 0, the answer comes when they are kept; 1: it is answered; or -1 with the reason. */
static int set(struct conn *c, const struct request *r, const char *by, char *err, size_t errlen)
{
	struct msockd *s = c->srv;
	struct portcfg cfg;
	char e[512] = "";
	if (r->settings_len > WEB_SETTINGS_MAX) {
		snprintf(err, errlen, "the settings are too large");
		return -1;
	}
	if (s->nsets >= MSOCK_SETS || !saver_has_room(s->ctx->saver)) {
		snprintf(err, errlen, "%s", WEBD_BUSY_TEXT);
		return -1;
	}
	int rc = portcfg_decode(r->settings != NULL ? r->settings : "", r->settings_len, &cfg, e, sizeof e);
	if (rc != 0) {
		snprintf(err, errlen, "%s%s", rc == PORTCFG_DECODE_BAD ? "not port settings: " : "", e);
		return -1;
	}
	const struct usbdef *d = r->on_usb ? usbmgr_def(s->ctx->usb, r->port) : NULL;
	if (d != NULL) { /* the unit's own matter, whatever is sent */
		cfg.ssh_off = d->cfg.ssh_off;
		cfg.ssh_port = d->cfg.ssh_port;
	}
	struct set *t = calloc(1, sizeof *t);
	if (t != NULL && d != NULL) {
		t->uch = usbchange_new(s->ctx->usb, USB_SET, r->port, NULL, NULL, &cfg, by);
		t->valid = portcfg_validate(&cfg, e, sizeof e) == 0;
		memcpy(t->usb, r->usb, sizeof t->usb);
	} else if (t != NULL)
		t->ch = portmgr_change_new(s->ctx->ports, r->port, &cfg, by);
	int at = cfg.ssh_off ? 0 : ssh_at(&cfg, r->port);
	if (t == NULL || (t->ch == NULL && t->uch == NULL)) {
		free(t);
		portcfg_free(&cfg, 1);
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	t->srv = s;
	t->c = c;
	t->port = r->port;
	t->ssh_at = at;
	snprintf(t->user, sizeof t->user, "%s", r->user);
	t->at = &s->sets;
	t->next = s->sets;
	if (t->next != NULL)
		t->next->at = &t->next;
	s->sets = t;
	s->nsets++;
	c->set = t;
	c->st = S_WORK;
	watch(c);
	rc = 0;
	if (d != NULL)
		rc = set_usb(t, &cfg);
	else
		set_put(t);
	portcfg_free(&cfg, 1);
	return rc;
}

/* ---- findspeed ---- */

static void search_refused(struct conn *c, const char *why)
{
	char what[64], called[SYSLABEL_LEN];
	snprintf(what, sizeof what, SEARCH, sys_called(c->nsearch, called));
	refused(c->srv, c->nsearch, c->user, what, why);
	refuse(c, why);
}

static void found(void *arg, const struct speed_found *f, const char *err)
{
	struct conn *c = arg;
	search_over(c);
	if (f == NULL) {
		search_refused(c, err);
		return;
	}
	if (c->usb[0] != '\0' && !usbmgr_reach(c->srv->ctx->usb, c->nsearch, c->usb)) {
		search_refused(c, NOT_THERE);
		return;
	}
	char called[SYSLABEL_LEN];
	sys_called(c->nsearch, called);
	if (c->usb[0] != '\0') { /* no session: for the unit alone */
		char by[64 + sizeof VIA];
		snprintf(by, sizeof by, "%s" VIA, c->user);
		audit_port_only(c->srv->ctx->audit, c->nsearch, by, "", "%s: found %s's speed: %d (0: none)", by, called, f->best);
	} else {
		record(c->srv, c->nsearch, c->user, "found %s's speed: %d (0: none)", called, f->best);
	}
	struct buf b = {0};
	buf_adds(&b, "{\"ok\":true,\"found\":");
	web_found_json(&b, f);
	buf_adds(&b, "}");
	answer(c, &b);
}

static bool rechecked(struct msockd *s);

static int findspeed(struct conn *c, const struct request *r, const char *by, char *err, size_t errlen)
{
	struct msockd *s = c->srv;
	const struct hubspeed_opts o = {.arg = c, .done = found, .wait_ms = s->ctx->speed_wait_ms};
	if (s->nsearches >= MSOCK_SEARCHES) {
		snprintf(err, errlen, "the speed of %d ports is being found for mothership already, the most at once: try again in a few seconds", MSOCK_SEARCHES);
		return -1;
	}
	if (!rechecked(s)) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	c->search = hubspeed_start(s->l, hub_at(s, r->port), by, &o, err, errlen);
	if (c->search == NULL)
		return -1;
	s->nsearches++;
	c->nsearch = r->port;
	if (r->on_usb)
		memcpy(c->usb, r->usb, sizeof c->usb);
	snprintf(c->user, sizeof c->user, "%s", r->user);
	c->st = S_WORK;
	watch(c);
	return 0;
}

static int disconnect(struct msockd *s, const struct request *r, const char *by, char *err,
		      size_t errlen)
{
	struct hub *h = hub_at(s, r->port);
	struct hub_presence who[HUB_MAX_CLIENTS];
	int n = hub_list(h, who);
	char called[SYSLABEL_LEN], user[64] = "", via[64] = "";
	for (int k = 0; k < n; k++)
		if (who[k].id == r->id) {
			snprintf(user, sizeof user, "%s", who[k].user);
			snprintf(via, sizeof via, "%s", who[k].via);
		}
	if (r->id > UINT_MAX || hub_disconnect(h, (unsigned)r->id, by) != 0) {
		snprintf(err, errlen, HUB_ERR_NO_SESSION);
		return -1;
	}
	audit_ended(s->ctx->audit, r->port, by, "", user, "%s: disconnected %s (%s) from %s", by, user, via, sys_called(r->port, called));
	return 0;
}

static void manage(struct conn *c, const struct request *r, enum level asked, enum level policy)
{
	struct msockd *s = c->srv;
	const char *op = r->op, *thing = "settings";
	if (strcmp(op, "disconnect") == 0)
		thing = "disconnect";
	else if (strcmp(op, "findspeed") == 0)
		thing = "find speed";
	else if (strcmp(op, "ack") == 0)
		thing = "alerts";
	char what[64], err[600] = "", by[64 + sizeof VIA], called[SYSLABEL_LEN];
	if (r->on_usb)
		snprintf(what, sizeof what, "%s of %s", thing, sys_label(r->port, called));
	else
		snprintf(what, sizeof what, "%s of port %d", thing, r->port);
	snprintf(by, sizeof by, "%s" VIA, r->user);
	int rc = -1;
	if (policy == LEVEL_NONE)
		snprintf(err, sizeof err, NO_PORTS);
	else if (policy < LEVEL_MANAGE)
		snprintf(err, sizeof err, NO_MANAGE);
	else if (asked < LEVEL_MANAGE)
		snprintf(err, sizeof err, "only someone who manages the port may do that");
	else if (r->on_usb && !usbmgr_reach(s->ctx->usb, r->port, r->usb))
		snprintf(err, sizeof err, NOT_THERE);
	else if (!r->on_usb && (r->port < 1 || r->port > s->ctx->nhubs))
		snprintf(err, sizeof err, "no such port");
	else if (strcmp(op, "findspeed") == 0)
		rc = findspeed(c, r, by, err, sizeof err);
	else if (strcmp(op, "set") == 0)
		rc = set(c, r, by, err, sizeof err);
	else if (strcmp(op, "disconnect") == 0)
		rc = disconnect(s, r, by, err, sizeof err);
	else
		rc = 0;
	if (rc > 0)
		return;
	if (rc != 0) {
		refused(s, r->port, r->user, what, err);
		refuse(c, err);
		return;
	}
	if (c->st == S_WORK)
		return;
	if (strcmp(op, "ack") == 0) {
		int k = alerts_ack(s->ctx->ports->alerts, r->port, by, r->seen);
		if (k > 0) /* mothership has an event of its own for it (evring_ack) */
			audit_port_only(s->ctx->audit, r->port, by, "", "%s: acknowledged %d alerts on %s", by, k, sys_called(r->port, called));
	}
	port_answer(c, r->port, strcmp(op, "settings") == 0);
}

static void recheck(struct loop *l, void *arg)
{
	(void)l;
	struct msockd *s = arg;
	enum level ports_lv = LEVEL_MANAGE, systems_lv = LEVEL_MANAGE;
	bool read = false, read_systems = false, on = enrolled(s), any = false;
	for (struct conn *c = s->conns, *next; c != NULL; c = next) {
		next = c->next;
		if (c->st == S_EVENTS && !on) {
			conn_free(c);
			continue;
		}
		any = any || c->st == S_EVENTS || c->st == S_LIVE || c->search != NULL;
		const char *why = c->search != NULL ? not_managing(s, c->nsearch, c->usb) : NULL;
		if (why != NULL) {
			hubspeed_cancel(c->search);
			search_over(c);
			search_refused(c, why);
			continue;
		}
		if (c->st != S_LIVE || c->ended)
			continue;
		if (!on) {
			session_end(c, LEFT, true);
			continue;
		}
		if (c->usb[0] != '\0' && !shows_usb(s)) {
			session_end(c, NOT_SHOWN, true);
			continue;
		}
		if (c->usb[0] != '\0' && !usbmgr_reach(s->ctx->usb, c->port, c->usb)) { /* a port error, turned off */
			session_end(c, UNPLUGGED, true);
			continue;
		}
		bool sys = sys_is(c->port);
		if (sys && !read_systems)
			systems_lv = systems_level(s);
		else if (!sys && !read)
			ports_lv = policy_level(s);
		*(sys ? &read_systems : &read) = true;
		enum level lv = sys ? systems_lv : ports_lv;
		const char *lowered = sys ? LOWERED_SYSTEM : LOWERED;
		char called[SYSLABEL_LEN];
		if (lv == LEVEL_NONE) {
			session_end(c, sys ? NO_SYSTEMS : NO_PORTS, true);
		} else if (lv < LEVEL_USE && !c->watching) {
			c->watching = true;
			c->in_len = 0; /* what waited is not sent either */
			loop_timer_cancel(s->l, c->port_timer);
			c->port_timer = 0;
			record(s, c->port, c->user, "terminal on %s: watching only from now on (the unit's policy)",
			       sys_called(c->port, called));
			frame(&c->out, F_DATA, lowered, strlen(lowered));
			kick(c);
			watch(c);
		}
	}
	if (!any) { /* no session, no events: no more looks until the next one */
		loop_timer_cancel(s->l, s->recheck_timer);
		s->recheck_timer = 0;
	}
}

/* The adapter of USB console n goes: what is under way there for mothership ends. */
static void on_left(void *arg, int n)
{
	struct msockd *s = arg;
	for (struct conn *c = s->conns, *next; c != NULL; c = next) {
		next = c->next;
		if (c->search != NULL && c->nsearch == n) {
			hubspeed_cancel(c->search);
			search_over(c);
			search_refused(c, NOT_THERE);
		} else if (c->st == S_LIVE && c->port == n) {
			session_end(c, UNPLUGGED, true);
		}
	}
}

static bool rechecked(struct msockd *s)
{
	if (s->recheck_timer == 0)
		s->recheck_timer = loop_timer(s->l, recheck_ms(s), true, recheck, s);
	if (s->recheck_timer < 0)
		s->recheck_timer = 0;
	return s->recheck_timer != 0;
}

/* level: the policy's; a system's, for a mothership that knows them, is the setting systems'. */
static void attach(struct conn *c, const struct request *r, enum level asked, enum level level)
{
	struct msockd *s = c->srv;
	char what[48], err[128], called[SYSLABEL_LEN];
	int n = r->port;
	bool sys = r->systems && sys_is(n);
	if (sys) {
		level = systems_level(s);
		level = level > asked ? asked : level;
	}
	bool there = r->on_usb && usbmgr_reach(s->ctx->usb, n, r->usb);
	struct hub *h = sys || there || (!sys_is(n) && !usb_is(n)) ? hub_at(s, n) : NULL;
	const struct sysdef *d = sys && h != NULL ? systems_def(sysmgr_store(s->ctx->systems), n) : NULL;
	if (sys || r->on_usb)
		snprintf(what, sizeof what, "terminal on %s", sys_called(n, called));
	else
		snprintf(what, sizeof what, "terminal on port %d", n);
	const char *why = NULL;
	bool watching = level < LEVEL_USE;
	struct client *cl = NULL;
	if (level == LEVEL_NONE)
		why = sys ? NO_SYSTEMS : NO_PORTS;
	else if (r->on_usb && !there)
		why = NOT_THERE;
	else if (h == NULL || (sys && d == NULL))
		why = "no such port";
	else if (hub_attach(h, r->user, watching ? HUB_VIA_MOTHERSHIP ", watching" : HUB_VIA_MOTHERSHIP,
			    watching, &cl, err, sizeof err) != 0)
		why = err;
	if (why != NULL) {
		refused(s, n, r->user, what, why);
		refuse(c, why);
		return;
	}
	if (!rechecked(s)) { /* no session without its policy being looked at */
		hub_detach(cl);
		refuse(c, safefile_errstr(ENOMEM));
		return;
	}
	c->c = cl;
	c->port = n;
	if (there)
		memcpy(c->usb, r->usb, sizeof c->usb);
	c->asked = asked;
	c->watching = watching;
	snprintf(c->user, sizeof c->user, "%s", r->user);
	client_set_notify(cl, on_client, c);
	char label[48];
	const char *name = d != NULL ? d->name : there ? usbmgr_def(s->ctx->usb, n)->cfg.name : s->ctx->ports->cfg[n - 1].name;
	if (d == NULL && name[0] == '\0') {
		snprintf(label, sizeof label, "%s", sys_called(n, called));
		name = label;
	}
	buf_adds(&c->out, "{\"ok\":true,\"name\":");
	gj_quote(&c->out, name, strlen(name));
	buf_addf(&c->out, ",\"access\":\"%s\"}\n", watching ? "watch" : "use");
	if (watching)
		frame(&c->out, F_DATA, WATCHING, strlen(WATCHING));
	c->st = S_LIVE;
	record(s, n, r->user, "%s (%s)", what, watching ? "watch" : "use");
	flush(c);
}

static void events(struct conn *c, const struct request *r)
{
	struct evring *ring = c->srv->ctx->events;
	if (ring == NULL) {
		refuse(c, "this service keeps no events");
		return;
	}
	if (!rechecked(c->srv)) {
		refuse(c, safefile_errstr(ENOMEM));
		return;
	}
	uint64_t first, next;
	c->systems = r->systems;
	c->usb_ok = r->usb_ok;
	c->pos = evring_follow(ring, r->run, r->from, &first, &next);
	buf_addf(&c->out, "{\"ok\":true}\n{\"run\":\"%s\",\"first\":%llu,\"next\":%llu}\n", evring_run(ring),
		 (unsigned long long)first, (unsigned long long)next);
	c->st = S_EVENTS;
	flush(c);
}

/* Whether the link event text may be added now; else why not. */
static const char *link_event(struct msockd *s, const struct request *r)
{
	if (s->ctx->events == NULL)
		return "this service keeps no events";
	if (strcmp(r->kind, "link") != 0)
		return "only link events are taken here";
	if (r->text[0] == '\0')
		return "an event has a text";
	int64_t now = loop_now_ms(s->l);
	int k = 0;
	for (int i = 0; i < s->nlinks; i++) { /* those over a minute old are forgotten */
		if (now - s->links[i].at_ms >= LINK_EVERY_MS)
			free(s->links[i].text);
		else
			s->links[k++] = s->links[i];
	}
	s->nlinks = k;
	for (int i = 0; i < k; i++)
		if (strcmp(s->links[i].text, r->text) == 0)
			return "the same event was given less than a minute ago";
	if (k == MSOCK_LINK_TEXTS)
		return "too many different events in a minute";
	char *t = strdup(r->text);
	if (t == NULL)
		return safefile_errstr(ENOMEM);
	s->links[s->nlinks++] = (struct link_text){t, now};
	evring_add(s->ctx->events, 0, "link", 0, NULL, NULL, r->text);
	return NULL;
}

static void tell_policy(struct conn *c)
{
	struct mpolicy p;
	struct buf b = {0};
	char err[600];
	int rc = mpolicy_now(c->srv->ctx->policy, c->srv->ctx->held, &p, err, sizeof err);
	buf_adds(&b, "{\"ok\":true");
	if (rc < 0) {
		buf_adds(&b, ",\"error\":");
		gj_quote(&b, err, strlen(err));
	}
	buf_adds(&b, ",\"policy\":");
	mpolicy_json(&b, &p, false);
	const struct msetting_at *at = c->srv->ctx->settings;
	char v[MSET_VALUE];
	if (at != NULL) {
		rc = msetting_now(at, MSET_SYSTEMS, v, err, sizeof err);
		if (v[0] != '\0')
			buf_addf(&b, ",\"systems_set\":\"%s\"", v);
		if (rc < 0) {
			buf_adds(&b, ",\"systems_error\":");
			gj_quote(&b, err, strlen(err));
		}
		if (c->srv->ctx->power != NULL && msetting_on(at, MSET_RESTART))
			buf_adds(&b, ",\"restart\":true");
		if (shows_usb(c->srv))
			buf_adds(&b, ",\"usb\":true");
	}
	if (c->srv->ctx->updates != NULL) {
		struct buf at_ = {0};
		buf_adds(&b, ",\"takes\":\"" MUPDATE_FAMILY "\"");
		if (mupdate_allowed(c->srv->ctx->updates))
			buf_adds(&b, ",\"take_updates\":true");
		if (mupdate_said(c->srv->ctx->updates, NULL, &at_)) {
			buf_adds(&b, ",\"update\":");
			buf_adds(&b, buf_str(&at_));
		}
		buf_free(&at_);
	}
	if (c->srv->ctx->pushed != NULL) {
		char mark[PUSHKEEP_MARK];
		pushkeep_told(c->srv->ctx->pushed, NULL, mark);
		buf_addf(&b, ",\"users_mark\":\"%s\"", mark);
	}
	buf_adds(&b, "}");
	answer(c, &b);
}

/* ---- the users that mothership gives ---- */

static void users_state(struct conn *c)
{
	struct buf b = {0}, m = {0};
	char mark[PUSHKEEP_MARK];
	pushkeep_told(c->srv->ctx->pushed, &m, mark);
	buf_addf(&b, "{\"ok\":true,\"users_mark\":\"%s\",\"users_key\":", mark);
	buf_add(&b, m.p, m.len);
	b.oom |= m.oom;
	buf_free(&m);
	buf_adds(&b, "}");
	answer(c, &b);
}

static void users_taken(void *arg, const char *err)
{
	struct conn *c = arg;
	struct buf b = {0};
	c->list = false;
	if (err != NULL) {
		refuse(c, err);
		return;
	}
	buf_adds(&b, "{\"ok\":true}");
	answer(c, &b);
}

/* The line is whole: the block in it is con-uplink's word, checked by who takes it. */
static void users_line(struct conn *c)
{
	static const char before[] = "{\"users\":\"", after[] = "\"}\n";
	const size_t nb = sizeof before - 1, na = sizeof after - 1;
	char *p = c->line.p;
	size_t n = c->line.len;
	long k = -1;
	c->st = S_WORK;
	c->srv->nlists--;
	watch(c);
	if (n >= nb + na && memcmp(p, before, nb) == 0 && memcmp(p + n - na, after, na) == 0) {
		memmove(p, p + nb, n - nb - na);
		k = sshkey_b64_decode(p, n - nb - na, (unsigned char *)p, n);
	}
	if (k < 0) {
		refuse(c, PUSHED_NOT_THIS);
	} else if (pushkeep_take(c->srv->ctx->pushed, (unsigned char *)p, (size_t)k, users_taken, c)) {
		c->line = (struct buf){0};
		c->list = true;
	} else {
		refuse(c, PUSHKEEP_BUSY);
	}
}

static void users_read(struct conn *c)
{
	char b[8192];
	for (;;) {
		ssize_t k = recv(c->fd, b, sizeof b, MSG_DONTWAIT);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (k <= 0) {
			conn_free(c);
			return;
		}
		const char *nl = memchr(b, '\n', (size_t)k);
		buf_add(&c->line, b, nl != NULL ? (size_t)(nl - b) + 1 : (size_t)k);
		if (c->line.oom) {
			conn_free(c);
			return;
		}
		if (c->line.len > MSOCK_USERS_LINE) {
			c->srv->nlists--;
			refuse(c, PUSHED_LENGTH);
			return;
		}
		if (nl != NULL) {
			loop_timer_cancel(c->srv->l, c->timer);
			c->timer = 0;
			users_line(c);
			return;
		}
	}
}

/* There is room for one list at work and one that waits: a further one is told so before a byte of it is
 * read. */
static void users(struct conn *c)
{
	struct msockd *s = c->srv;
	if (!pushkeep_room(s->ctx->pushed, s->nlists)) {
		refuse(c, PUSHKEEP_BUSY);
		return;
	}
	buf_free(&c->line);
	c->st = S_USERS;
	s->nlists++;
	set_timer(c, s->ctx->users_ms > 0 ? s->ctx->users_ms : MSOCK_USERS_MS);
	users_read(c);
}

/* ---- restart ---- */

struct asked_by {
	struct msockd *s;
	const char *user;
};
static void on_restart_asked(void *arg)
{
	const struct asked_by *a = arg;
	record(a->s, 0, a->user, "%s asked", RESTART);
}

static void restart_refused(struct conn *c, const char *user, const char *why)
{
	refused(c->srv, 0, user, RESTART, why);
	refuse(c, why);
}

/* con-power's answer, when it is there. What was asked for stays asked for when con-uplink has gone. */
static void restart_look(struct loop *l, void *arg)
{
	struct conn *c = arg;
	char err[600];
	int rc = power_look(c->srv->ctx->power, c->power_id, err, sizeof err);
	if (rc == 0)
		return;
	loop_timer_cancel(l, c->restart);
	c->restart = 0;
	if (rc < 0) {
		restart_refused(c, c->user, err);
		return;
	}
	struct buf b = {0};
	buf_adds(&b, "{\"ok\":true}");
	answer(c, &b);
}

/* A mothership's restart of the unit: the switch and the policy's admin are read anew, and both must
 * be on. There is no other action: a request says no more than that. */
static void restart(struct conn *c, const struct request *r, enum level asked)
{
	struct msockd *s = c->srv;
	struct mpolicy p;
	char err[600];
	if (!r->bare || r->kind[0] != '\0' || r->update != NULL) {
		refuse(c, "a restart has no other fields");
		return;
	}
	const char *why = NULL;
	if (s->ctx->power == NULL || s->ctx->settings == NULL || !msetting_on(s->ctx->settings, MSET_RESTART)) {
		why = NO_RESTART;
	} else if (mpolicy_now(s->ctx->policy, s->ctx->held, &p, NULL, 0) < 0 ||
		   strcmp(p.v[MPOLICY_ADMIN], "on") != 0) {
		why = NO_ADMIN;
	} else if (asked < LEVEL_MANAGE) {
		why = RESTART_BY_ONLY;
	} else if ((c->restart = loop_timer(s->l, RESTART_LOOK_MS, true, restart_look, c)) < 0) {
		c->restart = 0;
		why = safefile_errstr(ENOMEM);
	} else {
		struct asked_by a = {s, r->user};
		if (power_from_mothership(s->ctx->power, r->user, on_restart_asked, &a, c->power_id, err, sizeof err) != 0) {
			loop_timer_cancel(s->l, c->restart);
			c->restart = 0;
			why = err;
		}
	}
	if (why != NULL) {
		restart_refused(c, r->user, why);
		return;
	}
	snprintf(c->user, sizeof c->user, "%s", r->user);
	c->st = S_WORK;
	watch(c);
}

/* ---- a mothership's update ---- */

struct update {
	struct gjd_str job, label, step, state, why;
	struct gjd_bool idle;
	char kind[32], sha[80];
	long long size;
	int nparts;
	bool parts;
};

/* The member update, strictly. 0, or -1. */
static int take_update(const struct gj *v, struct update *up)
{
	char err[300];
	memset(up, 0, sizeof *up);
	up->job.s = up->label.s = up->step.s = up->state.s = up->why.s = "";
	const struct gj *parts = NULL;
	if (v == NULL || v->type != GJ_OBJECT)
		return -1;
	for (const struct gj *m = v->child; m != NULL; m = m->next) {
		struct gjd_str *s = gj_field(m, "job") ? &up->job : gj_field(m, "label") ? &up->label : gj_field(m, "step") ? &up->step
				    : gj_field(m, "state") ? &up->state : gj_field(m, "why") ? &up->why : NULL;
		if (s != NULL && m->type == GJ_STRING && strlen(m->s) == m->len)
			s->s = m->s;
		else if (gj_field(m, "idle") && (m->type == GJ_TRUE || m->type == GJ_FALSE))
			up->idle.v = m->type == GJ_TRUE;
		else if (gj_field(m, "parts") && m->type == GJ_ARRAY)
			parts = m;
		else if (s != NULL || gj_field(m, "idle") || gj_field(m, "parts"))
			return -1; /* (a member not known here is a newer mothership's: passed over, as Go's con-uplink does) */
	}
	up->parts = parts != NULL;
	for (const struct gj *p = parts != NULL ? parts->child : NULL; p != NULL; p = p->next) {
		if (p->type != GJ_OBJECT || up->nparts++ > 0)
			continue; /* (more than one is refused by its number) */
		for (const struct gj *m = p->child; m != NULL; m = m->next) {
			int64_t n = 0;
			if (!gj_field(m, "kind") && !gj_field(m, "sha256") && !gj_field(m, "size"))
				continue;
			if (gj_field(m, "kind") ? take_str(m, up->kind, sizeof up->kind, "kind", err, sizeof err) != 0
			    : gj_field(m, "sha256") ? take_str(m, up->sha, sizeof up->sha, "sha256", err, sizeof err) != 0
			    : !gj_field(m, "size") || m->type != GJ_NUMBER || gj_int(m, 0, INT64_MAX, &n) != 0)
				return -1;
			if (gj_field(m, "size"))
				up->size = n;
		}
	}
	return 0;
}

#define NO_UPDATE "not a request about an update of this unit"

static const char *update_called(const char *op)
{
	return strcmp(op, "update") == 0 ? "an update of the unit"
	       : strcmp(op, "update-start") == 0 ? "the restart into an update" : "dropping an update";
}

static void updated(void *arg, const char *err, const char *said)
{
	struct conn *c = arg;
	struct buf b = {0};
	if (err != NULL) {
		refused(c->srv, 0, c->user, c->why, err);
		c->why[0] = '\0';
		refuse(c, err);
		return;
	}
	buf_adds(&b, "{\"ok\":true");
	if (said[0] != '\0')
		buf_addf(&b, ",\"update\":%s", said);
	buf_adds(&b, "}");
	answer(c, &b);
}

static void image_ended(void *arg, const char *err, const char *said)
{
	struct conn *c = arg;
	(void)said;
	if (err != NULL)
		frame(&c->out, FW_F_END, err, strlen(err));
	else
		frame(&c->out, FW_F_DONE, "", 0);
	c->st = S_REPLY;
	set_timer(c, MSOCK_LAST_MS);
	flush(c);
}

/* update-ask and update-image name no person; false: another op. */
static bool update_job(struct conn *c, const struct request *r)
{
	struct mupdate *u = c->srv->ctx->updates;
	struct update up;
	const bool image = strcmp(r->op, "update-image") == 0;
	char err[600];
	if (!image && strcmp(r->op, "update-ask") != 0)
		return false;
	if (u == NULL || !r->bare || r->user[0] != '\0' || r->level[0] != '\0' || (!image && r->kind[0] != '\0') ||
	    take_update(r->update, &up) != 0 || up.label.s[0] != '\0' || up.step.s[0] != '\0' || up.state.s[0] != '\0' ||
	    up.why.s[0] != '\0' || up.idle.v || up.parts) {
		refuse(c, NO_UPDATE);
		return true;
	}
	struct buf b = {0};
	if (!image) {
		buf_adds(&b, "{\"ok\":true,\"update\":");
		if (!mupdate_said(u, up.job.s, &b)) {
			buf_free(&b);
			refuse(c, MUPDATE_NO_JOB);
			return true;
		}
		buf_adds(&b, "}");
		answer(c, &b);
		return true;
	}
	if (mupdate_take(u, up.job.s, r->kind, c->fd, image_ended, c, err, sizeof err) != 0) {
		refuse(c, err);
		return true;
	}
	/* (the first bytes on a socket that nothing has been written to: they fit) */
	static const char ok[] = "{\"ok\":true}\n";
	c->st = S_IMAGE;
	watch(c);
	if (send(c->fd, ok, sizeof ok - 1, MSG_DONTWAIT | MSG_NOSIGNAL) != (ssize_t)sizeof ok - 1)
		conn_free(c);
	return true;
}

/* A person's. */
static void update(struct conn *c, const struct request *r, enum level asked)
{
	struct mupdate *u = c->srv->ctx->updates;
	struct update up;
	const char *why = NULL;
	const bool take = strcmp(r->op, "update") == 0, step = strcmp(r->op, "update-start") == 0;
	if (u == NULL)
		why = "this unit is not updated from mothership";
	else if (asked < LEVEL_MANAGE)
		why = "only an administrator may update the unit";
	else if (!r->bare || r->kind[0] != '\0' || take_update(r->update, &up) != 0)
		why = NO_UPDATE;
	else if (take && (up.step.s[0] != '\0' || up.idle.v || up.state.s[0] != '\0' || up.why.s[0] != '\0'))
		why = "an offer has no other fields";
	else if (step && (up.label.s[0] != '\0' || up.parts || up.state.s[0] != '\0' || up.why.s[0] != '\0'))
		why = "a step has no other fields";
	snprintf(c->user, sizeof c->user, "%s", r->user);
	if (why == NULL) {
		const struct mupdate_req q = {.op = take ? MUP_OFFER : step ? MUP_START : MUP_DROP, .user = r->user,
			.job = up.job.s, .label = up.label.s, .kind = up.kind, .sha = up.sha, .step = up.step.s,
			.size = up.size, .nparts = up.nparts, .idle = up.idle.v};
		snprintf(c->why, sizeof c->why, "%s", update_called(r->op));
		if (mupdate_request(u, &q, updated, c) == 0) {
			c->st = S_WORK;
			watch(c);
			return;
		}
		c->why[0] = '\0';
		why = "the unit is busy with other requests about its update";
	}
	refused(c->srv, 0, r->user, update_called(r->op), why);
	refuse(c, why);
}

static void request(struct conn *c)
{
	struct request r;
	struct gj *doc = NULL;
	char err[600];
	if (parse_request(c->line.p, c->line.len, &r, &doc, err, sizeof err) != 0) {
		refuse(c, err);
		goto out;
	}
	if (!enrolled(c->srv)) {
		refuse(c, LEFT);
		goto out;
	}
	if (store_frozen(c->srv->ctx->store)) {
		refuse(c, STORE_FROZEN_TEXT);
		goto out;
	}
	if (strcmp(r.op, "events") == 0) {
		events(c, &r);
		goto out;
	}
	if (strcmp(r.op, "policy") == 0) {
		tell_policy(c);
		goto out;
	}
	if (strcmp(r.op, "users-state") == 0 || strcmp(r.op, "users") == 0) {
		if (c->srv->ctx->pushed == NULL)
			refuse(c, PUSHKEEP_OFF);
		else if (strcmp(r.op, "users") == 0)
			users(c); /* (r is not used any more: the line is gone) */
		else
			users_state(c);
		goto out;
	}
	if (update_job(c, &r))
		goto out;
	bool event = strcmp(r.op, "event") == 0;
	if (event || strcmp(r.op, "offers") == 0) {
		const char *why = event ? link_event(c->srv, &r) : NULL;
		struct buf b = {0};
		buf_adds(&b, !event && offers_systems(c->srv) ? "{\"ok\":true,\"systems\":true}" : "{\"ok\":true}");
		if (why != NULL) {
			buf_free(&b);
			refuse(c, why);
		} else {
			answer(c, &b);
		}
		goto out;
	}
	enum level asked = LEVEL_NONE;
	for (enum level lv = LEVEL_WATCH; lv <= LEVEL_MANAGE; lv++)
		if (strcmp(r.level, level_name(lv)) == 0)
			asked = lv;
	if (asked == LEVEL_NONE) {
		refuse(c, "the level is watch, use or manage");
		goto out;
	}
	if (!users_valid_name(r.user)) {
		refuse(c, "the user is not a name mothership gives");
		goto out;
	}
	r.on_usb = r.usb_ok && usb_is(r.port) && shows_usb(c->srv);
	enum level policy = policy_level(c->srv), level = asked < policy ? asked : policy;
	static const char *const managing[] = {"settings", "set", "disconnect", "findspeed", "ack"};
	if (strcmp(r.op, "ports") == 0) {
		ports(c, level, asked, r.systems, r.usb_ok);
		goto out;
	}
	if (strcmp(r.op, "attach") == 0) {
		attach(c, &r, asked, level);
		goto out;
	}
	if (strcmp(r.op, "restart") == 0) {
		restart(c, &r, asked);
		goto out;
	}
	if (strcmp(r.op, "update") == 0 || strcmp(r.op, "update-start") == 0 || strcmp(r.op, "update-drop") == 0) {
		update(c, &r, asked);
		goto out;
	}
	for (size_t i = 0; i < sizeof managing / sizeof managing[0]; i++)
		if (strcmp(r.op, managing[i]) == 0) {
			manage(c, &r, asked, policy);
			goto out;
		}
	char q[200];
	snprintf(err, sizeof err, "unknown op %s", go_quotes(r.op, q, sizeof q));
	refuse(c, err);
out:
	gj_free(doc);
}

/* The request line; what follows it is left in the socket, the session's. */
static void hello_read(struct conn *c)
{
	for (;;) {
		char b[2048];
		ssize_t k = recv(c->fd, b, sizeof b, MSG_PEEK | MSG_DONTWAIT);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (k <= 0) {
			refuse(c, "no request");
			return;
		}
		const char *nl = memchr(b, '\n', (size_t)k);
		size_t n = nl != NULL ? (size_t)(nl - b) + 1 : (size_t)k;
		if (recv(c->fd, b, n, MSG_DONTWAIT) != (ssize_t)n) {
			conn_free(c);
			return;
		}
		buf_add(&c->line, b, n);
		if (c->line.len > MSOCK_LINE_MAX) {
			refuse(c, "request too long");
			return;
		}
		if (c->line.oom) {
			conn_free(c);
			return;
		}
		if (nl != NULL) {
			loop_timer_cancel(c->srv->l, c->timer);
			c->timer = 0;
			request(c); /* may free c */
			return;
		}
	}
}

/* What con-uplink sends on an events stream is nothing: read to see its end. */
static void events_read(struct conn *c)
{
	char b[512];
	ssize_t k = recv(c->fd, b, sizeof b, MSG_DONTWAIT);
	if (k == 0 || (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
		conn_free(c);
}

static void on_conn(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)fd;
	struct conn *c = arg;
	if (c->st == S_HELLO) {
		hello_read(c);
		return;
	}
	if (c->st == S_USERS) {
		users_read(c);
		return;
	}
	if ((revents & (POLLOUT | POLLERR)) && pending(c) && !flush(c))
		return;
	if (c->st == S_LIVE) {
		if (c->events & POLLIN) {
			if (revents & (POLLIN | POLLERR | POLLHUP))
				session_read(c);
			else
				watch(c);
			return;
		}
		if (revents & (POLLERR | POLLHUP | POLLRDHUP))
			conn_free(c); /* gone while its typing waited */
	} else if (c->st == S_EVENTS && (revents & (POLLIN | POLLERR | POLLHUP))) {
		events_read(c);
	} else if ((c->st == S_REPLY && (revents & (POLLERR | POLLHUP))) ||
		   ((c->st == S_WORK || c->st == S_IMAGE) && (revents & (POLLERR | POLLHUP | POLLRDHUP)))) {
		conn_free(c);
	}
}

/* ---- the server ---- */

static void conn_new(struct msockd *s, int fd)
{
	uid_t uid;
	struct conn *c = NULL;
	if (unixsock_peer_uid(fd, &uid) != 0 || uid != (s->ctx->peer_set ? s->ctx->peer : geteuid()) ||
	    s->nconns >= MSOCK_MAX_CONNS ||
	    (c = calloc(1, sizeof *c)) == NULL || loop_add_fd(s->l, fd, POLLIN, on_conn, c) != 0) {
		close(fd);
		free(c);
		return;
	}
	c->srv = s;
	c->fd = fd;
	c->events = POLLIN;
	c->next = s->conns;
	if (c->next != NULL)
		c->next->prev = c;
	s->conns = c;
	s->nconns++;
	set_timer(c, s->ctx->hello_ms > 0 ? s->ctx->hello_ms : MSOCK_HELLO_MS);
}

static void rest_over(struct loop *l, void *arg)
{
	struct msockd *s = arg;
	s->rest_timer = 0;
	loop_mod_fd(l, s->fd, POLLIN);
}

static void on_listen(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	struct msockd *s = arg;
	for (int i = 0; i < 16; i++) {
		int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (c >= 0) {
			conn_new(s, c);
			continue;
		}
		if (errno == EINTR || errno == ECONNABORTED)
			continue;
		if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
			loop_mod_fd(l, fd, 0);
			s->rest_timer = loop_timer(l, ACCEPT_REST_MS, false, rest_over, s);
			if (s->rest_timer < 0) {
				s->rest_timer = 0;
				loop_mod_fd(l, fd, POLLIN);
			}
		}
		return;
	}
}

/* An event came (maybe from another thread): the streams have more to send. */
static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	struct msockd *s = arg;
	for (struct conn *c = s->conns, *next; c != NULL; c = next) {
		next = c->next;
		if (c->st == S_EVENTS && c->off == c->out.len)
			flush(c);
	}
}

static void wake(void *arg)
{
	loop_wake(arg);
}

int msockd_listen(struct loop *l, const char *path, struct msock_ctx *ctx, char *err, size_t errlen)
{
	int fd = unixsock_listen(path, ctx->peer_set ? MSOCK_MODE_PEER : MSOCK_MODE, err, errlen);
	if (fd < 0)
		return -1;
	struct msockd *s = calloc(1, sizeof *s);
	if (s == NULL || (s->path = strdup(path)) == NULL || loop_on_wake(l, on_wake, s) != 0)
		goto fail;
	s->l = l;
	s->ctx = ctx;
	s->fd = fd;
	if (loop_add_fd(l, fd, POLLIN, on_listen, s) != 0) {
		loop_off_wake(l, on_wake, s);
		goto fail;
	}
	if (ctx->events != NULL)
		evring_on_add(ctx->events, wake, l);
	usbmgr_on_left(ctx->usb, on_left, s);
	ctx->srv = s;
	return 0;
fail:
	snprintf(err, errlen, "%s", safefile_errstr(errno != 0 ? errno : ENOMEM));
	if (s != NULL)
		free(s->path);
	free(s);
	unixsock_close(fd, path);
	return -1;
}

void msockd_close(struct msock_ctx *ctx)
{
	struct msockd *s = ctx->srv;
	if (s == NULL)
		return;
	while (s->conns != NULL)
		conn_free(s->conns);
	for (struct set *t = s->sets, *next; t != NULL; t = next) {
		next = t->next;
		if (t->trying) /* nothing is changed */
			set_free(t);
	}
	if (s->sets != NULL)
		saver_drain(ctx->saver); /* the settings in hand are kept all the same */
	usbmgr_on_left(ctx->usb, NULL, NULL);
	if (ctx->events != NULL)
		evring_on_add(ctx->events, NULL, NULL);
	loop_off_wake(s->l, on_wake, s);
	loop_timer_cancel(s->l, s->recheck_timer);
	loop_timer_cancel(s->l, s->rest_timer);
	loop_del_fd(s->l, s->fd);
	unixsock_close(s->fd, s->path);
	for (int i = 0; i < s->nlinks; i++)
		free(s->links[i].text);
	free(s->path);
	free(s);
	ctx->srv = NULL;
}

int msockd_conns(const struct msock_ctx *ctx)
{
	return ctx->srv != NULL ? ctx->srv->nconns : 0;
}
