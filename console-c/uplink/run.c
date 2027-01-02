/* SPDX-License-Identifier: GPL-2.0-only */
/* run: see run.h. The model is console/internal/mship/uplink/uplink.go. */
#include "run.h"

#include <errno.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "asks.h"
#include "enrol.h"
#include "msetting.h"
#include "msgs.h"
#include "net.h"
#include "pushsw.h"
#include "refusal.h"
#include "safefile.h"
#include "svc.h"
#include "yamux.h"

#define POLL_MS 10000
#define HEALTH_MS 60000
#define BACKOFF_MIN_MS 5000
#define BACKOFF_MAX_MS 300000
#define DIAL_MS 30000        /* the connection and the handshake */
#define CONTROL_MS 30000     /* for mothership to open the control stream */
#define HEADER_MS 10000      /* for a stream's opening line */
#define STALL_MS 30000       /* mothership takes nothing of what is sent on a stream */
#define ATTACH_MS 8000
#define REQUEST_MS 60000
#define STEP_MS 270000        /* for an update's step: root's helper reads the image and writes the flash */
#define UPDATE_MAX 4096       /* where the unit is with an update, as the console service says it */
#define EVENT_MS 3000
#define END_MS 2000          /* for each end frame con-uplink sends itself */
#define REPLACED_MS 2500     /* for a person's older stream on a port to end */
#define TICK_MS 5000
#define COPY_MS 300000        /* a renewed certificate not in the settings' copy for so long is said */
#define DRIVE_MS 120000       /* after the start, for con-usb to say whether there is a drive */
#define PRESENT_LEFT (14 * 86400) /* s: a certificate with less left is not held on to (presentLeft) */
#define MAX_PORT_STREAMS 16  /* on the unit, over all links */
#define MAX_REQUESTS 16      /* of one link, awaiting the console service */
#define POLICY_MS 5000        /* for the console service to tell the policy */
#define OFFERS_MS 5000        /* for it to say whether it offers its systems */
#define ASK_MS 5000           /* for the primary to answer the console service's request */
#define DB_LINE_LIMIT 1414488 /* link.MaxDBLine: no line of a db stream is longer */
#define DB_LINE_1MIB (1398104 + 6200) /* that of a database of 1 MiB, with its signature */
#define USERS_LINE_MAX ((size_t)192 << 10) /* of a list of users: this unit's longest is some 183 KB */
#define USERS_MS 120000      /* for the console service to take one, which may wait for the one before it */
#define USERS_LENGTH "not a list of users: its length" /* pushed.h's */
#define EVENT_QUEUE 8
#define OUT_MAX ((size_t)256 << 10)  /* waiting for the socket: past it nothing more is read */
#define CTL_MAX ((size_t)64 << 10)   /* waiting for the control stream: the same */
#define READS 16             /* TLS records taken in one round, so that no link holds the loop */
#define ANOTHER_TAB "opened in another tab"
#define UNREACHABLE "mothership cannot be reached"
#define NOT_ANSWERING "the console service is not answering"
#define REMOVED "removed by mothership, or its certificate withdrawn: join again with a new join code"

struct link;

/* ---- a name's lookup, on a thread of its own ---- */

struct lookup {
	struct link *link; /* NULL: nobody waits for it any more */
	struct run *run;   /* NULL once the run has ended; under look_mu */
	struct lookup *next;
	char name[LNK_ADDR_MAX];
	struct net_addrs a;
	char err[400];
	int rc;
	bool done;
};
static pthread_mutex_t look_mu = PTHREAD_MUTEX_INITIALIZER;

/* ---- a stream mothership opened ---- */

enum kind {
	S_HEAD,    /* its opening line awaited */
	S_CONTROL,
	S_WAIT,    /* a port stream: the person's older one is ending */
	S_ASK,     /* a port or events stream: the console service asked */
	S_PORT,
	S_EVENTS,
	S_IMAGE,   /* an image of an update: mothership's bytes to the service, the service's back */
	S_DB,      /* a database is coming, into in */
	S_USERS,   /* a list of users is coming, into in, which this program cannot read */
	S_ENDING,  /* a port stream: an end frame going both ways */
	S_LAST,    /* what is in out is written, then the stream closed */
};

struct strm {
	struct link *l;
	struct strm *next; /* of the run's */
	struct ymx_stream *st;
	enum kind kind;
	bool port, events, image; /* what it was opened as */
	bool replaced, counted, broken; /* broken: the service takes no more */
	bool eof_fd;
	bool waits;        /* S_IMAGE: the service takes no more for now */
	char user[64], access[8], usb[64];
	int nport;
	struct strm *older;
	struct svc *ask;
	int fd;            /* the console service's connection, -1 */
	struct buf in;     /* from the service, for mothership */
	size_t in_off;
	struct buf out;    /* for the service */
	size_t out_off;
	struct buf say;    /* for mothership, before anything else */
	int64_t timer;     /* a limit on the state; or how long mothership takes nothing */
	bool told_fd, told_st; /* S_ENDING */
	bool tags;         /* S_DB: the tag database */
	bool users;        /* it brings a list of users */
	size_t came;       /* S_DB: bytes of its line, those not kept too */
};

struct request {
	struct link *l;
	struct svc *ask;
	int id;
	char op[24], user[64];
};

enum state { L_IDLE, L_LOOKUP, L_CONNECT, L_HANDSHAKE, L_CONTROL, L_UP };

struct link {
	struct run *r;
	struct link *next;
	struct mothership m; /* its address: the link's name */
	enum state state;
	bool connected;
	char error[600];
	time_t since;

	struct lookup *look;
	struct net_addrs addrs;
	int ai;
	int fd;
	SSL *ssl;
	struct tlsx_peer peer;
	char host[LNK_ADDR_MAX], pinned[TLSX_ID_MAX];
	struct ymx *y;
	struct strm *control;
	struct buf ctl; /* lines waiting for the control stream */
	size_t ctl_off;
	bool pumping;

	int64_t limit;  /* of the state; when up: of the control stream's stall */
	int64_t tick, health, retry, ending, again;
	bool failed, removed, renewed, showed_last;
	char why[600];
	long nominal;
	int64_t up_ms;

	bool knows;           /* its mothership knows systems (LNK_CAN_SYSTEMS) */
	bool knows_usb;       /* and USB consoles (LNK_CAN_USB) */
	bool knows_users;     /* and gives units their users (LNK_CAN_USERS) */
	struct svc *users;    /* the service, asked what it says of them */
	bool users_due;       /* it is to be asked again; a list was answered: mothership waits to hear */
	char users_told[32];  /* the mark of what mothership was told */
	bool tells;           /* and the console service offers them: it is told the setting */
	struct svc *offers;   /* being asked; the control stream waits for it */
	struct mpolicy told;  /* what mothership has: the hello's, then the last sent */
	char told_systems[MSET_VALUE];
	unsigned told_words;
	unsigned told_update; /* the number of it (run's updates) */
	int renew_id, last_id;
	struct request *req[MAX_REQUESTS];
	bool events;
	struct refusal refusals;
};

struct run {
	struct loop *l;
	struct run_cfg c;
	SSL_CTX *ctx;
	struct enrolment *en;
	struct link *links;
	struct strm *strms;
	int nports;
	struct mpolicy set, policy; /* as the console service gave it, and with the defaults in */
	bool have_policy;           /* it was asked once: links are made after that */
	char systems[MSET_VALUE];   /* the setting systems in force, for motherships that know it */
	unsigned words;             /* CAN_: the switches that are on */
	char takes[16];             /* the images that a mothership may bring; "": none */
	char users[32];             /* the mark of what the service says of mothership's users; "": it knows none */
	struct buf update;          /* where the unit is with one, JSON; empty: none */
	unsigned updates;           /* counts its changes */
	struct strm *image;         /* the stream one is coming on: one at a time, over all links */
	struct svc *ask;
	int64_t last_renew; /* by the loop's clock; -1: none yet */
	int64_t started, waits; /* likewise: this program; the renewed certificate, for its copy */
	bool told_wait;
	char load_err[600], policy_err[600], systems_err[600], status_err[300];
	struct buf status;
	int64_t poll, soon;
	struct lookup *looks;
	char *events[EVENT_QUEUE];
	int nevents;
	struct svc *event;
	struct strm *list;          /* the one that brings a list of users: one at a time, over all links */
	struct strm *db;            /* the stream a database is coming on: one at a time */
	struct asks *asks;
	struct link *asked;         /* the primary asked for the console service, and its limit */
	int ask_id;
	int64_t ask_timer;
	char ask_what[100];
};

/* ---- the log ---- */

__attribute__((format(printf, 2, 3))) static void logf_(struct run *r, const char *fmt, ...)
{
	char b[1200];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	r->c.log(b);
}

static void events_next(struct run *r);

static void event_done(struct svc *s, const char *err, const struct js *v, void *arg)
{
	(void)s, (void)err, (void)v;
	struct run *r = arg;
	r->event = NULL;
	events_next(r);
}

static void events_next(struct run *r)
{
	while (r->event == NULL && r->nevents > 0) {
		struct buf b = {0};
		msg_request(&b, &(struct msg_request){.op = "event", .kind = "link", .text = r->events[0]});
		free(r->events[0]);
		memmove(r->events, r->events + 1, (size_t)--r->nevents * sizeof r->events[0]);
		r->event = svc_ask(r->l, r->c.socket, &b, EVENT_MS, event_done, r);
	}
}

/* Log a link event, and give it to the console service's events: best effort. */
__attribute__((format(printf, 2, 3))) static void notify(struct run *r, const char *fmt, ...)
{
	char b[1200];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	r->c.log(b);
	if (r->c.socket[0] == '\0' || r->nevents == EVENT_QUEUE)
		return;
	r->events[r->nevents] = strdup(b);
	if (r->events[r->nevents] != NULL)
		r->nevents++;
	events_next(r);
}

/* A refusal of what mothership asked: at most a line in a few seconds. */
__attribute__((format(printf, 2, 3))) static void refused(struct link *l, const char *fmt, ...)
{
	char b[900], more[60];
	if (!refusal_let(&l->refusals, loop_now_ms(l->r->l), more, sizeof more))
		return;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(b, sizeof b, fmt, ap);
	va_end(ap);
	logf_(l->r, "%s%s", b, more);
}

/* What mothership sent, for a line of the log: clipped, in quotes. */
static const char *clipped(const char *s, char out[300])
{
	char c[REFUSAL_MOST + 1];
	return go_quotes(refusal_clip(s, c), out, 300);
}

/* A link lives by its timers: without one it could be dead for good and nobody the wiser. So
 * the program ends when it cannot have one, and S70console starts it again. */
static int64_t timer_new(struct run *r, long ms, bool repeat, loop_timer_fn fn, void *arg)
{
	int64_t t = loop_timer(r->l, ms, repeat, fn, arg);
	if (t > 0)
		return t;
	r->c.log("no memory for a timer: con-uplink ends, to be started again");
	_exit(1);
}

static void timer_set(struct run *r, int64_t *t, long ms, loop_timer_fn fn, void *arg)
{
	loop_timer_cancel(r->l, *t);
	*t = timer_new(r, ms, false, fn, arg);
}

static void timer_off(struct run *r, int64_t *t)
{
	loop_timer_cancel(r->l, *t);
	*t = 0;
}

/* ---- the status ---- */

static int by_name(const void *a, const void *b)
{
	const struct link_state *x = a, *y = b;
	int c = strcmp(x->mothership, y->mothership);
	return c != 0 ? c : strcmp(x->address, y->address);
}

/* The links' states but self's. */
static int states(const struct run *r, const struct link *self, struct link_state *s, int max)
{
	int n = 0;
	for (const struct link *l = r->links; l != NULL && n < max; l = l->next)
		if (l != self)
			s[n++] = (struct link_state){l->m.name, l->m.address, l->error, l->connected, l->since};
	return n;
}

static void write_status(struct run *r)
{
	struct link_state ls[ENROL_MOTHERSHIPS + 1];
	char fp[80] = "", err[300] = "";
	struct status s = {.name = "", .id = "", .fingerprint = fp, .db_hash = "", .expires = LNK_NO_TIME, .links = ls};
	struct buf b = {0};
	if (r->en != NULL) {
		s.configured = true;
		s.name = r->en->joined.name;
		s.internet = r->en->joined.internet;
		s.id = r->en->joined.id;
		tlsx_fingerprint(r->en->ca, fp);
		s.expires = tlsx_until(r->en->leaf);
		if (r->en->db != NULL) {
			s.db_version = r->en->db->version;
			s.db_generation = r->en->db->generation;
			s.db_hash = r->en->db->hash;
		}
		if (r->en->tags != NULL) {
			s.tags_version = r->en->tags->version;
			s.tags_hash = r->en->tags->hash;
		}
		s.nlinks = states(r, NULL, ls, ENROL_MOTHERSHIPS + 1);
		qsort(ls, (size_t)s.nlinks, sizeof ls[0], by_name);
	}
	msg_status(&b, &s);
	buf_adds(&b, "\n");
	if (!b.oom && b.len == r->status.len && memcmp(b.p, r->status.p, b.len) == 0) {
		buf_free(&b);
		return;
	}
	if (b.oom)
		snprintf(err, sizeof err, "%s", safefile_errstr(ENOMEM));
	else if (safefile_write(r->c.status, b.p, b.len, 0644, 0, err, sizeof err) == 0)
		err[0] = '\0';
	if (err[0] == '\0') {
		buf_free(&r->status);
		r->status = b;
	} else {
		buf_free(&b);
	}
	if (strcmp(err, r->status_err) != 0) {
		snprintf(r->status_err, sizeof r->status_err, "%s", err);
		if (err[0] != '\0')
			logf_(r, "the status file: %s", err);
	}
}

static void set_state(struct link *l, bool up, const char *msg)
{
	if (l->connected == up && strcmp(l->error, msg) == 0)
		return;
	if (l->connected != up)
		l->since = time(NULL);
	l->connected = up;
	snprintf(l->error, sizeof l->error, "%s", msg);
	if (up)
		notify(l->r, "link to %s (%s) up", l->m.name, l->m.address);
	else
		notify(l->r, "link to %s (%s) down: %s", l->m.name, l->m.address, msg);
	write_status(l->r);
}

/* ---- the link's bytes ---- */

static void link_failed(struct loop *lp, void *arg);
static void link_io(struct link *l);

/* The link ends, in the next round: whatever is under way may still touch it. */
__attribute__((format(printf, 2, 3))) static void link_fail(struct link *l, const char *fmt, ...)
{
	if (l->failed)
		return;
	l->failed = true;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(l->why, sizeof l->why, fmt, ap);
	va_end(ap);
	timer_set(l->r, &l->ending, 0, link_failed, l);
}

static void link_refused(struct link *l, int alert, const char *why);

/* An SSL call that failed for good: rc what it gave, e its errno. */
static void link_broken(struct link *l, int rc, int e, bool writing)
{
	int alert;
	char why[600];
	if (writing) {
		/* mothership's reason may have come before its end */
		char b[512];
		ERR_clear_error();
		errno = 0;
		int n = SSL_read(l->ssl, b, sizeof b), kind = SSL_get_error(l->ssl, n);
		if (n <= 0 && kind != SSL_ERROR_WANT_READ && kind != SSL_ERROR_WANT_WRITE) {
			rc = n;
			e = errno;
		}
	}
	tlsx_why(l->ssl, rc, e, &l->peer, &alert, why, sizeof why);
	link_refused(l, alert, why);
}

/* Whether the copy of the settings on the internal drive has the unit's certificate, or no copies
 * are kept: without a drive nothing waits for one. */
static bool in_copy(struct run *r)
{
	char p[PATH_MAX], *b = NULL, err[600];
	size_t n = 0;
	if (r->c.copies == NULL)
		return true;
	safefile_join(p, sizeof p, r->c.copies, "uplink-copied");
	if (safefile_read(p, 200, &b, &n, err, sizeof err) == 0) {
		bool in = n >= 64 && enrol_cert_is(r->c.dir, b);
		free(b);
		return in;
	}
	if (errno != ENOENT)
		return false;
	safefile_join(p, sizeof p, r->c.copies, "usb-state");
	return access(p, F_OK) == 0 || loop_now_ms(r->l) - r->started >= DRIVE_MS;
}

static void hold(struct run *r)
{
	r->en->wait = true;
	r->waits = loop_now_ms(r->l);
	r->told_wait = false;
}

/* The renewed certificate is presented once the settings' copy has it: mothership then forgets
 * the one before, and the second system, which may have to start from that copy, could not link
 * with it any more. A copy that does not come (a full drive, one that hangs) is waited for as
 * long as the one before is good for (uplink.go's present). */
static void present(struct run *r)
{
	struct enrolment *en = r->en;
	if (en == NULL || !en->wait)
		return;
	bool in = in_copy(r);
	if (!in && tlsx_until(en->last) - time(NULL) >= PRESENT_LEFT) {
		if (!r->told_wait && loop_now_ms(r->l) - r->waits >= r->c.copy_ms) {
			r->told_wait = true;
			notify(r, "ALERT: the renewed certificate is not presented yet: the settings' copy on the internal USB drive, which the second system would need, does not have it (con-usb status). The one before it is used, until 14 days before its end");
		}
		return;
	}
	en->wait = false;
	if (!in)
		notify(r, "ALERT: the renewed certificate is presented though the settings' copy on the internal USB drive does not have it: the one before it ends soon. The second system could not link with that copy any more");
	for (struct link *l = r->links; l != NULL; l = l->next)
		if (l->m.primary && l->ssl != NULL && l->showed_last && !l->failed) {
			l->renewed = true;
			link_fail(l, "ended to present the renewed certificate");
		}
}

static void before_drop(struct run *r)
{
	char err[600];
	X509_free(r->en->last);
	r->en->last = NULL;
	r->en->back = r->en->wait = false;
	if (enrol_before_drop(r->c.dir, err, sizeof err) != 0)
		logf_(r, "the certificate before the renewed one is not removed: %s", err);
}

/* The primary has refused the certificate l presented: whether another is to be tried. Refused
 * as removed, the renewed one makes room for the one before it, while there is one; refused too,
 * for whatever reason, that one is given up for good, so this ends (uplink.go's refused). The one
 * before a renewed one that waits for its copy is given up likewise, and the renewed one is next. */
static bool another(struct link *l, bool removed)
{
	struct run *r = l->r;
	if (l->failed || r->en == NULL || !l->m.primary || r->en->last == NULL || l->showed_last != enrol_shows_last(r->en))
		return false;
	if (r->en->wait) {
		before_drop(r);
		notify(r, "ALERT: mothership does not take the certificate before the renewed one: the renewed one is presented. The second system could not link with an older copy of the settings any more");
		return true;
	}
	if (r->en->back) {
		before_drop(r);
		return false;
	}
	if (!removed)
		return false;
	r->en->back = true;
	notify(r, "ALERT: mothership does not take the renewed certificate: the one before it is presented again");
	return true;
}

/* mothership takes the certificate l presented: the one before a renewed one is done with, or is
 * the unit's again (uplink.go's taken). */
static void taken(struct link *l)
{
	struct run *r = l->r;
	struct enrolment *en = r->en;
	char err[600], t[40];
	if (!l->m.primary || en->last == NULL || en->wait || l->showed_last != en->back || !enrol_current(r->c.dir, en))
		return;
	if (en->back) {
		if (enrol_cert_store(r->c.dir, en->last, err, sizeof err) != 0)
			return logf_(r, "the certificate before the renewed one, in use again, is not stored: %s", err);
		X509_free(en->leaf);
		en->leaf = en->last;
		en->last = NULL;
		r->last_renew = -1; /* it is due for a renewal still */
		logf_(r, "the certificate before the renewed one is the unit's again, valid until %s", lnk_time(tlsx_until(en->leaf), t));
		write_status(r);
	}
	before_drop(r);
}

/* The link's end in the words of its status: mothership's alert (-1: none), or why. */
static void link_refused(struct link *l, int alert, const char *why)
{
	char t[40];
	time_t until = l->r->en != NULL ? tlsx_until(enrol_shown(l->r->en)) : 0;
	if (alert >= 0 && !tlsx_proved(l->ssl)) /* anybody's: it says nothing of the certificate */
		return link_fail(l, "refused before mothership had proved who it is: %s", SSL_alert_desc_string_long(alert));
	if (alert == 42 || alert == 45)
		alert = another(l, alert == 42) ? -42 : alert;
	switch (alert) {
	case -42:
		link_fail(l, REMOVED);
		break;
	case 42:
		l->removed = !l->failed;
		link_fail(l, REMOVED);
		break;
	case 45:
		if (time(NULL) > until)
			link_fail(l, "certificate expired on %s: join again, with a new join code from mothership", lnk_time(until, t));
		else
			link_fail(l, "clock: mothership finds this unit's certificate out of date: the unit's clock or mothership's is wrong");
		break;
	case 48:
		link_fail(l, "refused by mothership: it does not know this unit's certificate authority");
		break;
	default:
		link_fail(l, "%s", why);
	}
}

static void again(struct loop *lp, void *arg)
{
	(void)lp;
	struct link *l = arg;
	l->again = 0;
	link_io(l);
}

/* Read what came, send what waits. Called whenever either may have become possible. */
static void link_io(struct link *l)
{
	char b[16384]; /* not static: one link's callbacks may come here for another */
	if (l->y == NULL || l->failed || l->pumping)
		return;
	l->pumping = true;
	size_t n;
	bool more = true, blocked = false;
	for (int i = 0; more && !l->failed; i++) {
		const char *p;
		while (!l->failed && !blocked && (p = ymx_out(l->y, &n)) != NULL) {
			ERR_clear_error();
			errno = 0;
			int k = SSL_write(l->ssl, p, n < sizeof b ? (int)n : (int)sizeof b), e = errno;
			if (k > 0) {
				ymx_sent(l->y, (size_t)k);
				continue;
			}
			int kind = SSL_get_error(l->ssl, k);
			if (kind == SSL_ERROR_WANT_WRITE || kind == SSL_ERROR_WANT_READ)
				blocked = true;
			else
				link_broken(l, k, e, true);
		}
		if (l->failed)
			break;
		ymx_out(l->y, &n);
		if (n > OUT_MAX || i == READS)
			break;
		ERR_clear_error();
		errno = 0;
		int k = SSL_read(l->ssl, b, sizeof b), e = errno;
		if (k > 0) {
			if (ymx_input(l->y, b, (size_t)k, loop_now_ms(l->r->l)) != 0)
				link_fail(l, "%s", ymx_error(l->y));
			continue;
		}
		int kind = SSL_get_error(l->ssl, k);
		more = false;
		if (kind != SSL_ERROR_WANT_READ && kind != SSL_ERROR_WANT_WRITE)
			link_broken(l, k, e, false);
	}
	l->pumping = false;
	if (l->failed) {
		loop_mod_fd(l->r->l, l->fd, 0);
		return;
	}
	ymx_out(l->y, &n);
	loop_mod_fd(l->r->l, l->fd, (short)((n > OUT_MAX ? 0 : POLLIN) | (blocked ? POLLOUT : 0)));
	/* left with something to do that the socket will not tell of: records OpenSSL holds
	 * already, or bytes written since */
	if (((more && n <= OUT_MAX) || (n > 0 && !blocked)) && l->again == 0)
		timer_set(l->r, &l->again, 0, again, l);
}

/* ---- lines on the control stream ---- */

static void ctl_stalled(struct loop *lp, void *arg)
{
	(void)lp;
	struct link *l = arg;
	l->limit = 0;
	link_fail(l, "mothership takes nothing on the control stream: i/o timeout");
}

static void control_read(struct strm *s);

static void ctl_flush(struct link *l)
{
	if (l->control == NULL || l->failed)
		return;
	bool some = false;
	while (l->ctl_off < l->ctl.len) {
		size_t n = l->ctl.len - l->ctl_off, room = ymx_room(l->control->st);
		if (room == 0) {
			ymx_write(l->control->st, "", 1); /* to be told when there is */
			break;
		}
		if (n > room)
			n = room;
		if (n > LNK_FRAME_MAX)
			n = LNK_FRAME_MAX;
		ymx_write(l->control->st, l->ctl.p + l->ctl_off, n);
		l->ctl_off += n;
		some = true;
	}
	if (l->ctl_off == l->ctl.len) {
		buf_free(&l->ctl);
		memset(&l->ctl, 0, sizeof l->ctl);
		l->ctl_off = 0;
		timer_off(l->r, &l->limit);
	} else if (some || l->limit == 0) {
		timer_set(l->r, &l->limit, l->r->c.stall_ms, ctl_stalled, l);
	}
	link_io(l);
}

/* b as a line to mothership; b is emptied. */
static void send_line(struct link *l, struct buf *b)
{
	if (l->ctl_off > 0) {
		memmove(l->ctl.p, l->ctl.p + l->ctl_off, l->ctl.len - l->ctl_off);
		l->ctl.len -= l->ctl_off;
		l->ctl_off = 0;
	}
	buf_adds(b, "\n");
	buf_add(&l->ctl, b->p, b->len);
	if (b->oom || l->ctl.oom)
		link_fail(l, "%s", safefile_errstr(ENOMEM));
	buf_free(b);
	memset(b, 0, sizeof *b);
	ctl_flush(l);
}

/* ---- port requests ---- */

static const struct {
	const char *op, *service;
} socket_ops[] = {{"ports", "ports"},	      {"port-settings", "settings"}, {"port-set", "set"},
		  {"disconnect", "disconnect"}, {"findspeed", "findspeed"},	 {"ack", "ack"},
		  {"restart", "restart"},     {"update", "update"},	 {"update-start", "update-start"},
		  {"update-drop", "update-drop"}, {"update-ask", "update-ask"}};

static void answer_error(struct link *l, int id, const char *op, const char *why)
{
	struct buf b = {0};
	msg_error(&b, id, op, why);
	send_line(l, &b);
}

static void request_free(struct request *q)
{
	for (int i = 0; i < MAX_REQUESTS; i++)
		if (q->l->req[i] == q)
			q->l->req[i] = NULL;
	free(q);
}

static void request_done(struct svc *s, const char *err, const struct js *v, void *arg)
{
	(void)s;
	struct request *q = arg;
	struct link *l = q->l;
	char why[1000];
	struct buf b = {0};
	if (err != NULL) {
		refused(l, "a %s request for %s refused: %s", q->op, q->user, err);
		answer_error(l, q->id, q->op, NOT_ANSWERING);
	} else if (!svc_ok(v, why, sizeof why)) {
		answer_error(l, q->id, q->op, why);
	} else {
		msg_answer(&b, q->id, q->op,
			   &(struct msg_answer){.ports = v[SVC_PORTS], .port = v[SVC_PORT], .settings = v[SVC_SETTINGS], .found = v[SVC_FOUND],
					.usb_known = strcmp(q->op, "ports") == 0 && v[SVC_USB_KNOWN].s != NULL && v[SVC_USB_KNOWN].s[0] == '[' ? v[SVC_USB_KNOWN] : (struct js){0}, .update = v[SVC_UPDATE]});
		if (b.len >= LNK_LINE_MAX) { /* one the link cannot carry would end it */
			buf_free(&b);
			answer_error(l, q->id, q->op, "the answer is too long for the link");
		} else {
			send_line(l, &b);
		}
	}
	request_free(q);
}

enum { M_ID, M_OP, M_ERROR, M_DB, M_CERT, M_USER, M_LEVEL, M_PORT, M_SESSION, M_SEEN, M_SETTINGS, M_OK, M_USB, M_UPDATE, M_N };

static void port_request(struct link *l, int id, const char *op, const char *service, const struct js *v)
{
	char user[LNK_HEADER_MAX], level[LNK_HEADER_MAX], usb[64], q1[300], q2[300];
	struct msg_request r = {.op = service, .user = user, .level = level, .settings = v[M_SETTINGS], .usb_ok = l->knows_usb, .usb = usb};
	usb[0] = user[0] = level[0] = '\0';
	int slot = 0;
	while (slot < MAX_REQUESTS && l->req[slot] != NULL)
		slot++;
	if (js_str(v[M_USER], user, sizeof user) != 0)
		strcpy(user, "?");
	if (js_str(v[M_LEVEL], level, sizeof level) != 0)
		strcpy(level, "?");
	if (js_str(v[M_USB], usb, sizeof usb) != 0)
		strcpy(usb, "?"); /* no console's */
	if (slot == MAX_REQUESTS) {
		refused(l, "a %s request for %s refused: %d awaiting the console service already", op, clipped(user, q1), MAX_REQUESTS);
		return answer_error(l, id, op, "too many requests at once");
	}
	const bool asks = strcmp(op, "update-ask") == 0; /* which nobody asks for */
	const char *why = asks ? NULL : lnk_bad_person(user, level);
	if (why != NULL) {
		refused(l, "a %s request for %s (level %s) refused: %s", op, clipped(user, q1), clipped(level, q2), why);
		return answer_error(l, id, op, why);
	}
	if (js_int(v[M_PORT], &r.port) != 0 || js_u64(v[M_SESSION], &r.id) != 0 || js_int(v[M_SEEN], &r.seen) != 0)
		return link_fail(l, "link: bad message: a number of another type");
	if (strcmp(op, "restart") == 0) /* whatever else mothership put in it */
		r = (struct msg_request){.op = service, .user = user, .level = level};
	if (strncmp(op, "update", 6) == 0)
		r = (struct msg_request){.op = service, .user = asks ? "" : user, .level = asks ? "" : level, .update = v[M_UPDATE]};
	r.systems = l->knows && strcmp(op, "ports") == 0;
	struct request *q = calloc(1, sizeof *q);
	struct buf b = {0};
	if (q != NULL) {
		q->l = l;
		q->id = id;
		snprintf(q->op, sizeof q->op, "%s", op);
		snprintf(q->user, sizeof q->user, "%.60s", user);
		msg_request(&b, &r);
		q->ask = svc_ask(l->r->l, l->r->c.socket, &b, strcmp(op, "update-start") == 0 ? STEP_MS : REQUEST_MS, request_done, q);
	}
	if (q == NULL || q->ask == NULL) {
		free(q);
		return answer_error(l, id, op, NOT_ANSWERING);
	}
	l->req[slot] = q;
}

/* ---- the databases and the certificate ---- */

static void check(struct loop *lp, void *arg);
static void new_roles(struct run *r);

/* Whether the database of generation and version, with hash, is one to take: 0; 1 when it is
 * the one held (at the same version with another hash it is taken); -1 with the reason. what: "database" or "tag database". */
static int is_newer(struct link *l, const char *what, uint64_t gen, uint64_t ver, const char *hash, uint64_t cgen, uint64_t cver,
		    const char *chash, char *why, size_t whylen)
{
	if (gen == cgen && ver == cver && strcmp(hash, chash) == 0)
		return 1;
	if (gen > cgen || (gen == cgen && ver >= cver))
		return 0;
	logf_(l->r, "older %s (generation %llu, version %llu) from %s ignored: this unit holds generation %llu, version %llu", what,
	      (unsigned long long)gen, (unsigned long long)ver, l->m.name, (unsigned long long)cgen, (unsigned long long)cver);
	snprintf(why, whylen, "older %s (generation %llu, version %llu) than the one held (generation %llu, version %llu)", what,
		 (unsigned long long)gen, (unsigned long long)ver, (unsigned long long)cgen, (unsigned long long)cver);
	return -1;
}

/* The unit's database, taken when it is good and newer than the one held: 0 (also for the one
 * held), or -1 with the reason. */
static int offer_db(struct link *l, struct js s, char *why, size_t whylen)
{
	struct run *r = l->r;
	struct unitdb *db = calloc(1, sizeof *db);
	const struct unitdb *cur = r->en->db;
	char err[700], device[TLSX_ID_MAX];
	int rc;
	if (db == NULL || s.s == NULL) {
		snprintf(why, whylen, "%s", s.s == NULL ? "no database" : safefile_errstr(ENOMEM));
		free(db);
		return -1;
	}
	tlsx_unit_id(r->en->leaf, device);
	if (enrol_db(r->en->ca, device, s.s, s.n, db, err, sizeof err) != 0) {
		logf_(r, "database from %s ignored: %s", l->m.name, err);
		snprintf(why, whylen, "%s", err);
		rc = -1;
	} else if (cur != NULL && (rc = is_newer(l, "database", db->generation, db->version, db->hash, cur->generation, cur->version,
						 cur->hash, why, whylen)) != 0) {
		rc = rc > 0 ? 0 : -1;
	} else if (!enrol_current(r->c.dir, r->en)) {
		snprintf(why, whylen, "this unit's enrolment has changed");
		rc = -1;
	} else if (enrol_db_store(r->c.dir, s.s, s.n, r->c.db_mode, err, sizeof err) != 0) {
		logf_(r, "database from %s could not be stored: %s", l->m.name, err);
		snprintf(why, whylen, "the database could not be stored");
		rc = -1;
	} else {
		free(r->en->db);
		r->en->db = db;
		logf_(r, "database generation %llu, version %llu accepted from %s", (unsigned long long)db->generation,
		      (unsigned long long)db->version, l->m.name);
		if (db->listed > db->n)
			logf_(r, "it lists %d motherships: this unit links to the first %d", db->listed, db->n);
		new_roles(r);
		timer_set(r, &r->soon, 0, check, r);
		write_status(r);
		return 0;
	}
	free(db);
	return rc;
}

/* The tag database, likewise. */
static int offer_tags(struct link *l, struct js s, char *why, size_t whylen)
{
	struct run *r = l->r;
	struct tagsdb t;
	const struct tagsdb *cur = r->en->tags;
	char err[700];
	int rc;
	if (enrol_tags(r->en->ca, s.s, s.n, &t, err, sizeof err) != 0) {
		logf_(r, "tag database from %s ignored: %s", l->m.name, err);
		snprintf(why, whylen, "%s", err);
		return -1;
	}
	if (cur != NULL && (rc = is_newer(l, "tag database", t.generation, t.version, t.hash, cur->generation, cur->version, cur->hash,
					  why, whylen)) != 0)
		return rc > 0 ? 0 : -1;
	if (!enrol_current(r->c.dir, r->en)) {
		snprintf(why, whylen, "this unit's enrolment has changed");
		return -1;
	}
	struct tagsdb *held = r->en->tags != NULL ? r->en->tags : malloc(sizeof *held);
	if (held == NULL || enrol_tags_store(r->c.dir, s.s, s.n, r->c.db_mode, err, sizeof err) != 0) {
		logf_(r, "tag database from %s could not be stored: %s", l->m.name, held == NULL ? safefile_errstr(ENOMEM) : err);
		snprintf(why, whylen, "the tag database could not be stored");
		if (r->en->tags == NULL)
			free(held);
		return -1;
	}
	*held = t;
	r->en->tags = held;
	logf_(r, "tag database generation %llu, version %llu accepted from %s", (unsigned long long)t.generation,
	      (unsigned long long)t.version, l->m.name);
	write_status(r);
	return 0;
}

/* Ask for a new certificate when it is time: asked by mothership, or past half its life. */
static void renew(struct link *l, bool asked)
{
	struct run *r = l->r;
	time_t from = tlsx_from(r->en->leaf), until = tlsx_until(r->en->leaf);
	if (l->renew_id != 0 || !l->m.primary || r->en->wait) /* (mothership keeps one beside the last) */
		return;
	if (!asked && !enrol_renew_due(time(NULL), from, until, loop_now_ms(r->l), r->last_renew))
		return;
	char cn[ENROL_NAME_MAX], t[40];
	struct buf csr = {0}, b = {0};
	r->last_renew = loop_now_ms(r->l);
	tlsx_cn(r->en->leaf, cn, sizeof cn);
	if (tlsx_csr(r->en->key, cn, &csr) != 0) {
		logf_(r, "certificate renewal: the request could not be made");
		buf_free(&csr);
		return;
	}
	logf_(r, "certificate valid until %s: renewal asked of %s%s", lnk_time(until, t), l->m.name, asked ? " at its request" : "");
	l->renew_id = ++l->last_id;
	msg_renew(&b, l->renew_id, &csr);
	buf_free(&csr);
	send_line(l, &b);
}

/* mothership's answer to a renewal; the link is then made again with the new certificate. */
static void renewed(struct link *l, const struct js *v)
{
	struct run *r = l->r;
	char why[600] = "it is not a certificate", said[300] = "", c1[REFUSAL_MOST + 1], id[TLSX_ID_MAX], was[TLSX_ID_MAX], t[40];
	unsigned char *der = NULL;
	size_t n = 0;
	if (v[M_ERROR].s != NULL && js_str(v[M_ERROR], said, sizeof said) != 0)
		strcpy(said, "a reason that cannot be shown");
	if (said[0] != '\0')
		return notify(r, "certificate renewal refused by %s: %s", l->m.name, refusal_clip(said, c1));
	X509 *c = js_base64(v[M_CERT], &der, &n) == 0 ? tlsx_cert_der(der, n) : NULL;
	free(der);
	bool good = c != NULL && tlsx_issued(c, r->en->ca, r->en->key, why, sizeof why) == 0;
	if (good) {
		tlsx_unit_id(c, id);
		tlsx_unit_id(r->en->leaf, was);
		good = strcmp(id, was) == 0;
		if (!good)
			strcpy(why, "the certificate is for another unit");
	}
	if (!good) {
		notify(r, "certificate renewal from %s refused: %s", l->m.name, why);
	} else if (!enrol_current(r->c.dir, r->en)) {
		logf_(r, "renewed certificate from %s dropped: the unit's enrolment has changed", l->m.name);
	} else if (enrol_cert_renew(r->c.dir, c, enrol_shown(r->en), why, sizeof why) != 0) {
		logf_(r, "RENEWED CERTIFICATE NOT STORED, the old one is kept (valid until %s): %s", lnk_time(tlsx_until(enrol_shown(r->en)), t), why);
	} else {
		notify(r, "certificate renewed by %s, valid until %s", l->m.name, lnk_time(tlsx_until(c), t));
		if (enrol_shows_last(r->en)) { /* (it could not be stored as the unit's) */
			X509_free(r->en->leaf);
		} else {
			X509_free(r->en->last);
			r->en->last = r->en->leaf;
		}
		r->en->back = false;
		r->en->leaf = c;
		c = NULL;
		write_status(r);
		if (in_copy(r)) {
			l->renewed = true;
			link_fail(l, "ended to present the renewed certificate");
		} else {
			hold(r);
			for (struct link *o = r->links; o != NULL; o = o->next)
				o->showed_last = true; /* what was the unit's until now */
			logf_(r, "the renewed certificate is presented once the settings' copy on the internal USB drive has it");
		}
	}
	X509_free(c);
}

/* ---- the console service's requests to the primary ---- */

/* why is for the log; the person who asked is told what it means to them. */
static void ask_failed(struct run *r, const char *why)
{
	timer_off(r, &r->ask_timer);
	r->asked = NULL;
	logf_(r, "%s: " UNREACHABLE " (%s)", r->ask_what, why);
	if (r->asks != NULL)
		asks_answer(r->asks, UNREACHABLE);
}

static void ask_late(struct loop *lp, void *arg)
{
	(void)lp;
	struct run *r = arg;
	char why[60];
	long ms = r->c.ask_ms;
	r->ask_timer = 0;
	snprintf(why, sizeof why, ms % 1000 == 0 ? "no answer within %lds" : "no answer within %ldms", ms % 1000 == 0 ? ms / 1000 : ms);
	ask_failed(r, why); /* one that comes later is of no request known */
}

static void ask_primary(void *arg, const struct ask_tags *t)
{
	struct run *r = arg;
	struct link *to = NULL;
	struct buf b = {0};
	snprintf(r->ask_what, sizeof r->ask_what, "the tags of port %d asked for %s", t->port, t->user);
	for (struct link *l = r->links; l != NULL; l = l->next)
		if (l->m.primary && l->state == L_UP && !l->failed && (to == NULL || strcmp(l->m.address, to->m.address) < 0))
			to = l;
	if (to == NULL)
		return ask_failed(r, "no primary is linked");
	r->asked = to;
	r->ask_id = ++to->last_id;
	timer_set(r, &r->ask_timer, r->c.ask_ms + 1, ask_late, r); /* the loop counts whole ms: never early */
	msg_set_tags(&b, r->ask_id, t->user, t->port, t->tags, t->n);
	send_line(to, &b);
}

static void tags_answered(struct link *l, const struct js *v)
{
	struct run *r = l->r;
	char said[400] = "", c[REFUSAL_MOST + 1];
	bool ok = false;
	if (v[M_ERROR].s != NULL && js_str(v[M_ERROR], said, sizeof said) != 0)
		strcpy(said, "a reason that cannot be shown");
	if (said[0] == '\0' && (js_bool(v[M_OK], &ok) != 0 || !ok)) {
		logf_(r, "%s: refused without a reason", r->ask_what);
		strcpy(said, "mothership did not take the change");
	} else if (said[0] != '\0') {
		logf_(r, "%s: refused: %s", r->ask_what, refusal_clip(said, c));
	} else {
		logf_(r, "%s: taken", r->ask_what);
	}
	timer_off(r, &r->ask_timer);
	r->asked = NULL;
	if (r->asks != NULL)
		asks_answer(r->asks, said[0] != '\0' ? said : NULL);
}

/* ---- the control stream ---- */

static void message(struct link *l, const char *line, size_t n)
{
	static const char *const names[M_N] = {"id", "op", "error", "db", "cert", "user", "level", "port", "session", "seen", "settings", "ok", "usb", "update"};
	struct js v[M_N];
	int id = 0;
	char op[32] = "";
	if (js_object(line, n, names, v, M_N) != 0 || js_int(v[M_ID], &id) != 0 || (v[M_OP].s != NULL && v[M_OP].s[0] != '"'))
		return link_fail(l, "link: bad message");
	if (js_str(v[M_OP], op, sizeof op) != 0)
		return; /* longer than any this knows */
	for (size_t i = 0; i < sizeof socket_ops / sizeof socket_ops[0]; i++)
		if (strcmp(op, socket_ops[i].op) == 0)
			return port_request(l, id, op, socket_ops[i].service, v);
	if (strcmp(op, "db") == 0) {
		char why[700];
		offer_db(l, v[M_DB], why, sizeof why);
	} else if (strcmp(op, "set-port-tags") == 0) {
		if (l->r->asked == l && id == l->r->ask_id)
			tags_answered(l, v);
	} else if (strcmp(op, "renew-now") == 0) {
		renew(l, true);
	} else if (strcmp(op, "cert") == 0 && l->renew_id != 0 && id == l->renew_id) {
		l->renew_id = 0;
		renewed(l, v);
	}
}

static void control_read(struct strm *s)
{
	struct link *l = s->l;
	size_t n;
	bool eof;
	while (!l->failed && l->ctl.len - l->ctl_off < CTL_MAX) {
		const char *p = ymx_peek(s->st, &n, &eof), *nl = memchr(p, '\n', n);
		size_t len = nl != NULL ? (size_t)(nl - p) + 1 : n;
		if (len > LNK_LINE_MAX)
			return link_fail(l, "link: message line over 64 KiB");
		if (nl == NULL) {
			if (eof)
				link_fail(l, "mothership closed the link");
			return;
		}
		message(l, p, len); /* consumes nothing of this stream itself */
		ymx_consume(s->st, len);
	}
}

static void send_health(struct link *l)
{
	struct link_state ls[ENROL_MOTHERSHIPS + 1];
	struct health h;
	struct buf b = {0};
	unit_health(l->r->c.root, &h);
	msg_health(&b, &h, ls, states(l->r, l, ls, ENROL_MOTHERSHIPS + 1));
	send_line(l, &b);
}

static void health_due(struct loop *lp, void *arg)
{
	(void)lp;
	struct link *l = arg;
	send_health(l);
	renew(l, false);
}

/* Where the unit is with an update, once for each change; an older mothership ignores it. */
static void tell_update(struct link *l)
{
	struct run *r = l->r;
	struct buf b = {0};
	if (l->failed || r->update.len == 0 || l->told_update == r->updates)
		return;
	l->told_update = r->updates;
	msg_update_state(&b, buf_str(&r->update));
	send_line(l, &b);
}

/* ---- the users that mothership gives (Go's uplink/users.go) ---- */

static void users_tell(struct link *l);

static void users_said(struct svc *s, const char *err, const struct js *v, void *arg)
{
	static const char *const names[] = {"op"};
	struct link *l = arg;
	struct buf b = {0};
	struct js op[1];
	char why[600], mark[sizeof l->users_told] = "", word[20] = "";
	(void)s;
	l->users = NULL;
	if (err != NULL || l->failed) {
		l->users_due = true; /* the service is being started again, most likely: with the next look */
		return;
	}
	const bool answered = l->users_due;
	l->users_due = false;
	const struct js k = v[SVC_USERS_KEY];
	if (!svc_ok(v, why, sizeof why) || k.s == NULL || js_object(k.s, k.n, names, op, 1) != 0 || op[0].s == NULL ||
	    js_str(op[0], word, sizeof word) != 0 || strcmp(word, "users-key") != 0 || js_str(v[SVC_USERS_MARK], mark, sizeof mark) != 0)
		return;
	if (!answered && strcmp(mark, l->users_told) == 0)
		return;
	strcpy(l->users_told, mark);
	buf_add(&b, k.s, k.n);
	send_line(l, &b);
}

/* Tells mothership what the service says of its key and its list, if that has changed since or a list was
 * answered meanwhile. */
static void users_tell(struct link *l)
{
	struct buf b = {0};
	if (!l->knows_users || l->state != L_UP || l->failed || l->users != NULL)
		return;
	msg_request(&b, &(struct msg_request){.op = "users-state"});
	l->users = svc_ask(l->r->l, l->r->c.socket, &b, OFFERS_MS, users_said, l);
}

static void users_tell_all(struct run *r)
{
	for (struct link *l = r->links; l != NULL; l = l->next)
		if (l->users_due || strcmp(l->users_told, r->users) != 0)
			users_tell(l);
}

static void link_up(struct link *l)
{
	struct run *r = l->r;
	struct unit u;
	struct buf b = {0};
	timer_off(r, &l->limit);
	l->state = L_UP;
	taken(l);
	unit_info(r->c.root, r->c.ports(r->c.arg), &u);
	l->told = r->policy;
	strcpy(l->told_systems, r->systems);
	l->told_words = r->words;
	msg_hello(&b, &u, &l->told, r->en->joined.internet, r->en->db != NULL ? r->en->db->hash : "",
		  r->en->tags != NULL ? r->en->tags->hash : "", l->told_words, l->tells ? l->told_systems : NULL, r->takes);
	send_line(l, &b);
	l->told_update = 0;
	tell_update(l);
	if (l->failed)
		return;
	set_state(l, true, "");
	l->up_ms = loop_now_ms(r->l);
	loop_timer_cancel(r->l, l->health);
	l->health = timer_new(r, r->c.health_ms, true, health_due, l);
	renew(l, false);
	l->users_due = true;
	l->users_told[0] = '\0';
	users_tell(l);
}

static void tell_policy(struct run *r)
{
	for (struct link *l = r->links; l != NULL; l = l->next) {
		if (l->state != L_UP || l->failed)
			continue;
		struct buf b = {0};
		if (!mpolicy_equal(&l->told, &r->policy) || (l->tells && strcmp(l->told_systems, r->systems) != 0)) {
			l->told = r->policy;
			strcpy(l->told_systems, r->systems);
			msg_policy(&b, &l->told, l->tells ? l->told_systems : NULL);
			send_line(l, &b);
		}
		if (!l->failed && l->told_words != r->words) { /* an older mothership ignores it */
			l->told_words = r->words;
			msg_can(&b, l->told_words);
			send_line(l, &b);
		}
		tell_update(l);
	}
}

/* ---- the streams ---- */

static void on_stream(struct ymx_stream *st, int what, void *arg);
static void on_service(struct loop *lp, int fd, short ev, void *arg);
static void port_ask(struct strm *s);
static void to_mothership(struct strm *s);

static void strm_free(struct strm *s)
{
	struct run *r = s->l->r;
	for (struct strm **p = &r->strms; *p != NULL; p = &(*p)->next)
		if (*p == s) {
			*p = s->next;
			break;
		}
	timer_off(r, &s->timer);
	svc_cancel(s->ask);
	if (s->fd >= 0) {
		loop_del_fd(r->l, s->fd);
		close(s->fd);
	}
	if (s->counted)
		r->nports--;
	if (s->events)
		s->l->events = false;
	if (r->db == s)
		r->db = NULL;
	if (r->image == s)
		r->image = NULL;
	if (r->list == s)
		r->list = NULL;
	if (s->l->control == s)
		s->l->control = NULL;
	if (s->st != NULL)
		ymx_close(s->st);
	buf_free(&s->in);
	buf_free(&s->out);
	buf_free(&s->say);
	/* the newer stream of the same person waits for this one */
	for (struct strm *w = r->strms; w != NULL; w = w->next)
		if (w->older == s) {
			w->older = NULL;
			port_ask(w);
			break;
		}
	free(s);
}

/* s is done with, its last words to mothership (say) written first. */
static void strm_last(struct strm *s);

static void last_late(struct loop *lp, void *arg)
{
	(void)lp;
	struct strm *s = arg;
	struct link *l = s->l;
	s->timer = 0;
	strm_free(s);
	link_io(l);
}

/* Write say, whole or not at all: true when nothing is left of it. */
static bool said(struct strm *s)
{
	if (s->say.len == 0)
		return true;
	if (ymx_write(s->st, s->say.p, s->say.len) != 0)
		return false;
	s->say.len = 0;
	return true;
}

static void strm_last(struct strm *s)
{
	struct link *l = s->l;
	if (said(s)) {
		strm_free(s);
	} else if (s->kind != S_LAST) {
		s->kind = S_LAST;
		timer_set(l->r, &s->timer, END_MS, last_late, s);
	}
	link_io(l);
}

/* Refuse the stream with a reason, and close it. */
static void strm_refuse(struct strm *s, const char *why)
{
	s->say.len = 0;
	buf_adds(&s->say, "refused: ");
	size_t at = s->say.len;
	buf_adds(&s->say, why);
	for (; at < s->say.len; at++)
		if (s->say.p[at] == '\n' || s->say.p[at] == '\r')
			s->say.p[at] = ' ';
	buf_adds(&s->say, "\n");
	strm_last(s);
}

/* ---- port streams ---- */

static void end_frame(struct buf *b, const char *why)
{
	size_t n = strlen(why);
	const char h[3] = {LNK_END, (char)(n >> 8), (char)n};
	buf_add(b, h, 3);
	buf_add(b, why, n);
}

/* Bytes for the service: what the socket takes now. false when it takes no more, ever. */
static bool to_service(struct strm *s)
{
	while (s->out_off < s->out.len) {
		ssize_t n = send(s->fd, s->out.p + s->out_off, s->out.len - s->out_off, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			return errno == EAGAIN;
		s->out_off += (size_t)n;
	}
	s->out.len = s->out_off = 0;
	return true;
}

/* What is watched for on the service's connection. */
static void watch(struct strm *s)
{
	short ev = 0;
	if (s->fd < 0)
		return;
	if ((s->out_off < s->out.len || s->waits) && !s->broken)
		ev |= POLLOUT;
	/* its bytes are read once those before have gone to mothership */
	if (s->kind != S_ENDING && !s->eof_fd && s->in.len - s->in_off < 3 + LNK_FRAME_MAX)
		ev |= POLLIN;
	loop_mod_fd(s->l->r->l, s->fd, ev);
}

static void ending_go(struct strm *s)
{
	if (!s->told_st)
		s->told_st = said(s);
	if (!s->told_fd)
		s->told_fd = s->fd < 0 || s->broken || !to_service(s) || s->out.len == 0;
	if (s->told_st && s->told_fd)
		return strm_free(s);
	watch(s);
}

/* con-uplink ends the session itself: an end frame with the reason goes both ways. */
static void port_end(struct strm *s, const char *why)
{
	struct link *l = s->l;
	logf_(l->r, "%s's port stream on port %d ended: %s", s->user, s->nport, why);
	s->kind = S_ENDING;
	end_frame(&s->say, why);
	/* a frame begun on the service's side is finished before the end frame */
	end_frame(&s->out, why);
	timer_set(l->r, &s->timer, END_MS, last_late, s);
	ending_go(s);
	link_io(l);
}

static void stalled(struct loop *lp, void *arg)
{
	(void)lp;
	struct strm *s = arg;
	struct link *l = s->l;
	s->timer = 0;
	if (s->broken || s->kind == S_EVENTS || s->kind == S_IMAGE) {
		strm_free(s);
		link_io(l);
	} else {
		port_end(s, "mothership did not keep up with the port's output");
	}
}

/* The service's bytes to mothership: whole frames of a port, any bytes of events. */
static void to_mothership(struct strm *s)
{
	struct link *l = s->l;
	bool some = said(s), blocked = !some;
	some = false;
	while (!blocked && s->in_off < s->in.len) {
		const unsigned char *p = (const unsigned char *)s->in.p + s->in_off;
		size_t n = s->in.len - s->in_off;
		if (s->kind == S_PORT) {
			size_t len = n >= 3 ? 3 + ((size_t)p[1] << 8 | p[2]) : 3;
			if (len > 3 + LNK_FRAME_MAX) {
				char why[100];
				snprintf(why, sizeof why, "a bad frame: frame too long: %zu bytes (at most %d)", len - 3, LNK_FRAME_MAX);
				return port_end(s, why);
			}
			if (n < len)
				break;
			n = len;
		} else if (n > 4096) {
			n = 4096;
		}
		blocked = ymx_write(s->st, p, n) != 0;
		if (!blocked) {
			s->in_off += n;
			some = true;
		}
	}
	if (s->in_off == s->in.len) {
		s->in.len = s->in_off = 0;
	} else if (s->in_off > 0) {
		memmove(s->in.p, s->in.p + s->in_off, s->in.len - s->in_off);
		s->in.len -= s->in_off;
		s->in_off = 0;
	}
	if (s->eof_fd && !blocked) { /* the service's last words have gone */
		strm_free(s);
		return link_io(l);
	}
	if (!s->broken) {
		if (!blocked)
			timer_off(l->r, &s->timer);
		else if (some || s->timer == 0)
			timer_set(l->r, &s->timer, l->r->c.stall_ms, stalled, s);
	}
	watch(s);
	link_io(l);
}

/* What is typed, to the service: a whole frame at a time, the next once it has taken it. */
static void typed(struct strm *s)
{
	struct link *l = s->l;
	for (;;) {
		size_t n;
		bool eof;
		const unsigned char *p = (const unsigned char *)ymx_peek(s->st, &n, &eof);
		if (s->broken) {
			ymx_consume(s->st, n);
			return;
		}
		if (s->out.len > 0)
			return;
		size_t len = n >= 3 ? 3 + ((size_t)p[1] << 8 | p[2]) : 3;
		if (len > 3 + LNK_FRAME_MAX) {
			char why[100];
			snprintf(why, sizeof why, "a bad frame: frame too long: %zu bytes (at most %d)", len - 3, LNK_FRAME_MAX);
			return port_end(s, why);
		}
		if (n < len) {
			if (eof) {
				strm_free(s);
				link_io(l);
			}
			return;
		}
		buf_add(&s->out, p, len);
		ymx_consume(s->st, len);
		if (s->out.oom || !to_service(s)) {
			/* The service has ended the session: its last words, the end frame with the
			 * reason, are still to be read, for a short while. */
			s->broken = true;
			s->out.len = s->out_off = 0;
			timer_set(l->r, &s->timer, END_MS, stalled, s);
		}
		watch(s);
	}
}

/* An image's bytes to the service from the stream's own window, of which mothership fills at most
 * 64 KiB: none is kept here. false: s has gone. */
static bool image_on(struct strm *s)
{
	struct link *l = s->l;
	size_t n;
	bool eof;
	s->waits = false;
	for (;;) {
		const char *p = ymx_peek(s->st, &n, &eof);
		if (s->broken) {
			ymx_consume(s->st, n);
			break;
		}
		if (n == 0) {
			if (!eof)
				break;
			strm_free(s); /* mothership has gone: the service gives the image up */
			return false;
		}
		ssize_t k = send(s->fd, p, n, MSG_NOSIGNAL);
		if (k > 0) {
			ymx_consume(s->st, (size_t)k);
		} else if (errno == EAGAIN) {
			s->waits = true;
			break;
		} else if (errno != EINTR) { /* it has ended it: its last words are still to be read */
			s->broken = true;
			timer_set(l->r, &s->timer, END_MS, stalled, s);
		}
	}
	watch(s);
	return true;
}

static void on_service(struct loop *lp, int fd, short ev, void *arg)
{
	struct strm *s = arg;
	struct link *l = s->l;
	(void)lp;
	if (s->kind == S_ENDING) {
		ending_go(s);
		return link_io(l);
	}
	if ((ev & POLLOUT) && s->waits) {
		if (!image_on(s) || !(ev & (POLLIN | POLLHUP | POLLERR)))
			return link_io(l);
	}
	if ((ev & POLLOUT) && s->out_off < s->out.len) {
		if (!to_service(s)) {
			s->broken = true;
			s->out.len = s->out_off = 0;
			timer_set(l->r, &s->timer, END_MS, stalled, s);
		}
		if (s->out.len == 0) {
			watch(s);
			typed(s); /* may free s */
			return link_io(l);
		}
	}
	if (ev & (POLLIN | POLLHUP | POLLERR)) {
		char *p = buf_room(&s->in, 4096);
		ssize_t n = p != NULL ? recv(fd, p, 4096, 0) : -1;
		if (n > 0)
			buf_commit(&s->in, (size_t)n);
		else if (n == 0 || p == NULL || (errno != EAGAIN && errno != EINTR))
			s->eof_fd = true;
		return to_mothership(s);
	}
	watch(s);
}

/* The console service's answer to an attach or an events request. */
static void attached(struct svc *a, const char *err, const struct js *v, void *arg)
{
	struct strm *s = arg;
	struct link *l = s->l;
	char why[1000];
	s->ask = NULL;
	if (err != NULL) {
		if (s->port)
			refused(l, "a port stream for %s (port %d) refused: %s", s->user, s->nport, err);
		else
			refused(l, s->image ? "an image refused: %s" : "an events stream refused: %s", err);
		return strm_refuse(s, NOT_ANSWERING);
	}
	if (!svc_ok(v, why, sizeof why))
		return strm_refuse(s, why);
	s->fd = svc_take(a, &s->in);
	if (loop_add_fd(l->r->l, s->fd, POLLIN, on_service, s) != 0) {
		close(s->fd);
		s->fd = -1;
		return strm_refuse(s, NOT_ANSWERING);
	}
	s->kind = s->port ? S_PORT : s->image ? S_IMAGE : S_EVENTS;
	buf_adds(&s->say, "ok\n");
	to_mothership(s);
	/* what was typed before the answer (s may be gone) */
	for (struct strm *t = l->r->strms; t != NULL; t = t->next)
		if (t == s) {
			on_stream(s->st, YMX_READ, s);
			break;
		}
}

static void strm_ask(struct strm *s, const struct msg_request *q)
{
	struct buf b = {0};
	msg_request(&b, q);
	s->kind = S_ASK;
	s->ask = svc_ask(s->l->r->l, s->l->r->c.socket, &b, ATTACH_MS, attached, s);
	if (s->ask == NULL)
		strm_refuse(s, NOT_ANSWERING);
}

/* The person's older stream on the port has ended (or had its time): the new one's turn. */
static void port_ask(struct strm *s)
{
	struct run *r = s->l->r;
	timer_off(r, &s->timer);
	if (r->nports >= MAX_PORT_STREAMS) {
		char why[100];
		refused(s->l, "a port stream for %s refused: %d open already", s->user, MAX_PORT_STREAMS);
		snprintf(why, sizeof why, "this unit has %d terminals open through mothership already", MAX_PORT_STREAMS);
		return strm_refuse(s, why);
	}
	r->nports++;
	s->counted = true;
	strm_ask(s, &(struct msg_request){.op = "attach", .user = s->user, .level = s->access, .port = s->nport, .systems = s->l->knows,
				      .usb_ok = s->l->knows_usb, .usb = s->usb});
}

static void older_late(struct loop *lp, void *arg)
{
	(void)lp;
	struct strm *s = arg;
	s->timer = 0;
	s->older = NULL;
	port_ask(s);
}

static void port_open(struct strm *s, const struct lnk_header *h)
{
	struct run *r = s->l->r;
	const char *why = lnk_bad_person(h->user, h->access);
	char q1[300], q2[300];
	if (why != NULL) {
		refused(s->l, "a port stream for %s (port %d, access %s) refused: %s", clipped(h->user, q1), h->port, clipped(h->access, q2), why);
		return strm_refuse(s, why);
	}
	snprintf(s->user, sizeof s->user, "%.60s", h->user);
	snprintf(s->access, sizeof s->access, "%.7s", h->access);
	strcpy(s->usb, h->usb);
	s->nport = h->port;
	/* A person has one stream on a port, over all links: a newer one ends the older. */
	struct strm *o = r->strms;
	while (o != NULL && (o == s || !o->port || o->replaced || o->nport != s->nport || strcmp(o->user, s->user) != 0))
		o = o->next;
	s->port = true;
	if (o == NULL)
		return port_ask(s);
	o->replaced = true;
	s->older = o;
	s->kind = S_WAIT;
	timer_set(r, &s->timer, REPLACED_MS, older_late, s);
	switch (o->kind) {
	case S_PORT:
		port_end(o, ANOTHER_TAB);
		break;
	case S_WAIT:
		/* the one it waited for, this one waits for */
		s->older = o->older;
		o->older = NULL;
		strm_refuse(o, ANOTHER_TAB);
		if (s->older == NULL)
			port_ask(s);
		break;
	case S_ASK:
		svc_cancel(o->ask);
		o->ask = NULL;
		strm_refuse(o, ANOTHER_TAB);
		break;
	default:
		break; /* ending already */
	}
}

/* ---- a database's stream ---- */

/* The line in s->in[0..n) is whole, or over says it was too long to be kept: taken or refused. */
static void db_stalled(struct loop *lp, void *arg);

static void db_whole(struct strm *s, size_t n, bool over)
{
	struct link *l = s->l;
	char why[700] = "";
	int rc = -1;
	if (over && s->came > DB_LINE_1MIB)
		snprintf(why, sizeof why, "the database is over 1 MiB");
	else if (over) /* "unreadable": mothership does not send it again until it has changed */
		snprintf(why, sizeof why, "unreadable by this unit, which has room for %d KiB: it is longer; the one held stays",
			 (s->tags ? ENROL_TAGS_MAX : ENROL_DB_MAX) / 1024);
	else if (s->in.oom)
		snprintf(why, sizeof why, "%s", safefile_errstr(ENOMEM));
	else
		rc = s->tags ? offer_tags(l, (struct js){s->in.p, n}, why, sizeof why) : offer_db(l, (struct js){s->in.p, n}, why, sizeof why);
	if (over || s->in.oom)
		logf_(l->r, "%s from %s refused: %s", s->tags ? "tag database" : "database", l->m.name, why);
	l->r->db = NULL; /* before the answer: the next may come at once */
	buf_free(&s->in);
	memset(&s->in, 0, sizeof s->in);
	timer_off(l->r, &s->timer);
	if (rc != 0)
		return strm_refuse(s, why);
	buf_adds(&s->say, "ok\n");
	strm_last(s);
}

/* The list is answered, why NULL for taken; mothership then waits to hear what the unit has. */
static void users_over(struct strm *s, const char *why)
{
	struct link *l = s->l;
	struct run *r = l->r;
	r->list = NULL; /* before the answer: the next may come at once */
	buf_free(&s->in);
	memset(&s->in, 0, sizeof s->in);
	timer_off(r, &s->timer);
	if (why != NULL)
		logf_(r, "a list of users from %s refused: %s", l->m.name, why);
	else
		logf_(r, "a list of users from %s taken", l->m.name);
	l->users_due = true;
	svc_cancel(l->users); /* what it says now may be of before the list */
	l->users = NULL;
	if (why != NULL) {
		strm_refuse(s, why);
	} else {
		buf_adds(&s->say, "ok\n");
		strm_last(s);
	}
	users_tell(l);
}

static void users_answered(struct svc *a, const char *err, const struct js *v, void *arg)
{
	struct strm *s = arg;
	char why[600], clip[REFUSAL_MOST + 1];
	(void)a;
	s->ask = NULL;
	if (err != NULL) {
		logf_(s->l->r, "a list of users cannot be given to the console service: %s", err);
		users_over(s, "not checked"); /* mothership sends it again */
	} else if (!svc_ok(v, why, sizeof why)) {
		users_over(s, refusal_clip(why, clip));
	} else {
		users_over(s, NULL);
	}
}

/* What came of the line, which this program does not look into. */
static void users_read(struct strm *s)
{
	size_t n;
	bool eof;
	const char *p = ymx_peek(s->st, &n, &eof), *nl = memchr(p, '\n', n);
	size_t len = nl != NULL ? (size_t)(nl - p) : n;
	struct run *r = s->l->r;
	if (n == 0 && !eof)
		return;
	buf_add(&s->in, p, len);
	ymx_consume(s->st, nl != NULL ? len + 1 : len);
	if (s->in.oom)
		return users_over(s, safefile_errstr(ENOMEM));
	if (s->in.len > USERS_LINE_MAX)
		return users_over(s, USERS_LENGTH);
	if (nl == NULL && eof)
		return strm_free(s); /* nobody waits for the answer */
	if (nl == NULL)
		return timer_set(r, &s->timer, r->c.stall_ms, db_stalled, s);
	timer_off(r, &s->timer);
	struct buf b = {0};
	msg_request(&b, &(struct msg_request){.op = "users"});
	buf_adds(&b, "\n");
	buf_add(&b, s->in.p, s->in.len);
	buf_free(&s->in);
	memset(&s->in, 0, sizeof s->in);
	s->kind = S_ASK;
	s->ask = svc_ask(r->l, r->c.socket, &b, USERS_MS, users_answered, s);
	if (s->ask == NULL)
		users_over(s, "not checked");
}

static void db_stalled(struct loop *lp, void *arg)
{
	(void)lp;
	struct strm *s = arg;
	if (s->users)
		return users_over(s, "unreadable list of users");
	struct link *l = s->l;
	char why[100];
	long ms = l->r->c.stall_ms;
	s->timer = 0;
	snprintf(why, sizeof why, ms % 1000 == 0 ? "none of it came for %lds" : "none of it came for %ldms", ms % 1000 == 0 ? ms / 1000 : ms);
	logf_(l->r, "%s from %s refused: i/o timeout", s->tags ? "tag database" : "database", l->m.name);
	strm_refuse(s, why);
}

/* What came of the line. One longer than this unit keeps is read to its end all the same, so
 * that mothership has sent it all when it reads the answer. */
static void db_read(struct strm *s)
{
	size_t n, max = s->tags ? ENROL_TAGS_MAX : ENROL_DB_MAX;
	bool eof;
	const char *p = ymx_peek(s->st, &n, &eof), *nl = memchr(p, '\n', n);
	size_t len = nl != NULL ? (size_t)(nl - p) : n;
	if (n == 0 && !eof)
		return;
	s->came += len;
	if (s->came <= max)
		buf_add(&s->in, p, len);
	else
		buf_free(&s->in);
	ymx_consume(s->st, nl != NULL ? len + 1 : len);
	if (nl != NULL || s->came > DB_LINE_LIMIT)
		return db_whole(s, s->in.len, s->came > max);
	if (eof)
		return strm_free(s); /* nobody waits for the answer */
	timer_set(s->l->r, &s->timer, s->l->r->c.stall_ms, db_stalled, s);
}

/* ---- a stream's opening ---- */

/* The control stream is there, and what the console service offers known: the link is up. */
static void control_open(struct link *l)
{
	struct strm *s = l->control;
	buf_adds(&l->ctl, "ok\n");
	link_up(l);
	control_read(s);
}

/* Whether the console service offers its systems to a mothership at all; if it does not say so
 * (an older one, or none), the setting is told to none. */
static void offered(struct svc *a, const char *err, const struct js *v, void *arg)
{
	(void)a;
	struct link *l = arg;
	char why[100];
	bool on = false;
	l->offers = NULL;
	l->tells = err == NULL && svc_ok(v, why, sizeof why) && js_bool(v[SVC_SYSTEMS], &on) == 0 && on;
	if (!l->failed)
		control_open(l);
}

static void opened(struct strm *s)
{
	struct link *l = s->l;
	size_t n;
	bool eof;
	struct lnk_header h;
	const char *p = ymx_peek(s->st, &n, &eof), *nl = memchr(p, '\n', n);
	size_t len = nl != NULL ? (size_t)(nl - p) : n;
	if (nl == NULL && !eof && len < LNK_HEADER_MAX)
		return;
	if (nl == NULL || lnk_header(p, len, &h) != 0) {
		strm_free(s);
		return;
	}
	ymx_consume(s->st, len + 1);
	timer_off(l->r, &s->timer);
	if (strcmp(h.type, "control") == 0 && l->control == NULL && l->state == L_CONTROL) {
		s->kind = S_CONTROL;
		l->control = s;
		l->knows = lnk_can(h.can, LNK_CAN_SYSTEMS);
		l->knows_usb = lnk_can(h.can, LNK_CAN_USB);
		l->knows_users = lnk_can(h.can, LNK_CAN_USERS);
		if (l->knows) {
			struct buf b = {0};
			msg_request(&b, &(struct msg_request){.op = "offers"});
			l->offers = svc_ask(l->r->l, l->r->c.socket, &b, OFFERS_MS, offered, l);
		}
		if (l->offers == NULL)
			control_open(l);
	} else if (strcmp(h.type, "port") == 0) {
		port_open(s, &h);
	} else if (strcmp(h.type, "events") == 0) {
		if (l->events)
			return strm_refuse(s, "busy");
		l->events = s->events = true;
		strm_ask(s, &(struct msg_request){.op = "events", .run = h.run, .from = h.from, .systems = l->knows, .usb_ok = l->knows_usb});
	} else if (strcmp(h.type, "image") == 0) {
		if (l->r->image != NULL)
			return strm_refuse(s, "busy");
		l->r->image = s;
		s->image = true;
		struct buf b = {0};
		buf_adds(&b, "{\"job\":");
		gj_quote(&b, h.job, strlen(h.job));
		buf_adds(&b, "}");
		if (b.oom)
			strm_refuse(s, NOT_ANSWERING);
		else
			strm_ask(s, &(struct msg_request){.op = "update-image", .kind = h.kind, .update = {.s = b.p, .n = b.len}});
		buf_free(&b);
	} else if (strcmp(h.type, "db") == 0 && strcmp(h.kind, "users") == 0 && l->knows_users) {
		if (l->r->list != NULL || l->state != L_UP)
			return strm_refuse(s, "busy");
		l->r->list = s;
		s->users = true;
		s->kind = S_USERS;
		buf_adds(&s->say, "ok\n");
		if (!said(s))
			return strm_free(s);
		timer_set(l->r, &s->timer, l->r->c.stall_ms, db_stalled, s);
		users_read(s);
		link_io(l);
	} else if (strcmp(h.type, "db") == 0) {
		s->tags = strcmp(h.kind, "tags") == 0;
		if (!s->tags && h.kind[0] != '\0' && strcmp(h.kind, "unit") != 0)
			return strm_refuse(s, "unknown database kind");
		if (l->r->db != NULL || l->state != L_UP)
			return strm_refuse(s, "busy");
		l->r->db = s;
		s->kind = S_DB;
		buf_adds(&s->say, "ok\n");
		if (!said(s))
			return strm_free(s);
		timer_set(l->r, &s->timer, l->r->c.stall_ms, db_stalled, s);
		db_read(s);
		link_io(l);
	} else {
		strm_refuse(s, "unknown stream type");
	}
}

static void on_stream(struct ymx_stream *st, int what, void *arg)
{
	struct strm *s = arg;
	struct link *l = s->l;
	size_t n;
	bool eof;
	(void)st;
	if (what & YMX_GONE) {
		if (s->kind == S_CONTROL)
			link_fail(l, "mothership closed the link");
		strm_free(s);
		return;
	}
	switch (s->kind) {
	case S_HEAD:
		opened(s);
		break;
	case S_CONTROL:
		if (l->offers != NULL)
			break; /* control_open reads what waits */
		if (what & YMX_WRITE)
			ctl_flush(l);
		control_read(s);
		break;
	case S_PORT:
		if (what & YMX_WRITE)
			to_mothership(s); /* may end s: then there is nothing to read */
		else
			typed(s);
		break;
	case S_EVENTS:
		if (what & YMX_WRITE) {
			to_mothership(s);
			break;
		}
		ymx_peek(s->st, &n, &eof);
		ymx_consume(s->st, n);
		if (eof)
			strm_free(s);
		break;
	case S_IMAGE:
		if (what & YMX_WRITE)
			to_mothership(s);
		else
			image_on(s);
		break;
	case S_DB:
		db_read(s);
		break;
	case S_USERS:
		users_read(s);
		break;
	case S_ENDING:
		ymx_peek(s->st, &n, &eof);
		ymx_consume(s->st, n);
		ending_go(s);
		break;
	case S_LAST:
		strm_last(s);
		break;
	case S_WAIT:
	case S_ASK: /* its window holds what is typed meanwhile */
		ymx_peek(s->st, &n, &eof);
		if (eof && n == 0)
			strm_free(s);
		break;
	}
}

static void header_late(struct loop *lp, void *arg)
{
	(void)lp;
	struct strm *s = arg;
	struct link *l = s->l;
	s->timer = 0;
	strm_free(s);
	link_io(l);
}

static void accepted(struct ymx_stream *st, void *arg)
{
	struct link *l = arg;
	struct strm *s = calloc(1, sizeof *s);
	if (s == NULL) {
		ymx_close(st);
		return;
	}
	s->l = l;
	s->st = st;
	s->fd = -1;
	s->next = l->r->strms;
	l->r->strms = s;
	s->timer = timer_new(l->r, HEADER_MS, false, header_late, s);
	ymx_owner(st, on_stream, s);
}

/* ---- making a link ---- */

static void link_start(struct link *l);

static void retry(struct loop *lp, void *arg)
{
	(void)lp;
	struct link *l = arg;
	l->retry = 0;
	link_start(l);
}

/* Everything of the connection ends; the link itself stays. */
static void link_close(struct link *l)
{
	struct run *r = l->r;
	if (r->asked == l)
		ask_failed(r, "the link ended before the answer");
	l->failed = true; /* nothing is written any more */
	timer_off(r, &l->limit);
	timer_off(r, &l->tick);
	timer_off(r, &l->health);
	timer_off(r, &l->retry);
	timer_off(r, &l->ending);
	timer_off(r, &l->again);
	if (l->look != NULL) {
		l->look->link = NULL;
		l->look = NULL;
	}
	svc_cancel(l->offers);
	l->offers = NULL;
	svc_cancel(l->users);
	l->users = NULL;
	l->knows = l->knows_usb = l->knows_users = l->tells = false;
	for (int i = 0; i < MAX_REQUESTS; i++)
		if (l->req[i] != NULL) {
			svc_cancel(l->req[i]->ask);
			request_free(l->req[i]);
		}
	/* a stream waiting for one of this link's is not to be asked for by this link */
	for (struct strm *s = r->strms, *next; s != NULL; s = next) {
		next = s->next;
		if (s->l == l && s->kind == S_WAIT) {
			strm_free(s);
			next = r->strms;
		}
	}
	if (l->y != NULL)
		ymx_free(l->y); /* tells each stream */
	l->y = NULL;
	buf_free(&l->ctl);
	memset(&l->ctl, 0, sizeof l->ctl);
	l->ctl_off = 0;
	if (l->ssl != NULL && l->state >= L_CONTROL) {
		ERR_clear_error();
		SSL_shutdown(l->ssl);
		ERR_clear_error();
	}
	SSL_free(l->ssl);
	l->ssl = NULL;
	if (l->fd >= 0) {
		loop_del_fd(r->l, l->fd);
		close(l->fd);
	}
	l->fd = -1;
	l->state = L_IDLE;
	l->events = false;
	l->renew_id = 0;
}

static long jitter(long ms)
{
	uint32_t v = 0;
	RAND_bytes((unsigned char *)&v, sizeof v);
	return (long)((double)ms * (0.8 + 0.4 * ((double)v / UINT32_MAX)));
}

/* The connection has ended (link_fail): again after a while. */
static void link_failed(struct loop *lp, void *arg)
{
	struct link *l = arg;
	struct run *r = l->r;
	(void)lp;
	l->ending = 0;
	bool stable = l->state == L_UP && loop_now_ms(r->l) - l->up_ms >= r->c.stable_ms;
	bool fresh = l->renewed;
	link_close(l);
	if (fresh) {
		logf_(r, "link to %s (%s): made again with the renewed certificate", l->m.name, l->m.address);
		return link_start(l);
	}
	set_state(l, false, l->why);
	if (l->removed)
		l->nominal = r->c.backoff_max_ms;
	else if (stable)
		l->nominal = r->c.backoff_min_ms;
	long wait = jitter(l->nominal);
	if (r->c.waits != NULL)
		wait = r->c.waits(r->c.arg, wait);
	timer_set(r, &l->retry, wait, retry, l);
	l->nominal = l->nominal > r->c.backoff_max_ms / 2 ? r->c.backoff_max_ms : 2 * l->nominal;
}

static void ticked(struct loop *lp, void *arg)
{
	(void)lp;
	struct link *l = arg;
	if (l->failed)
		return;
	if (ymx_tick(l->y, loop_now_ms(l->r->l)) != 0)
		link_fail(l, "%s", ymx_error(l->y));
	link_io(l);
}

static void no_control(struct loop *lp, void *arg)
{
	(void)lp;
	struct link *l = arg;
	l->limit = 0;
	link_fail(l, "mothership opened no control stream");
}

static void link_ready(struct loop *lp, int fd, short ev, void *arg)
{
	(void)lp, (void)fd, (void)ev;
	link_io(arg);
}

/* The handshake is done, and mothership known: pin its ID if none was. */
static bool pin(struct link *l)
{
	struct run *r = l->r;
	struct joined *j = &r->en->joined;
	const char *id = l->peer.id;
	char why[600];
	if (l->pinned[0] != '\0' || id[0] == '\0' || strcmp(j->id, id) == 0)
		return true;
	if (j->id[0] != '\0') {
		link_fail(l, "mothership's certificate names mothership %s; this unit joined %s", id, j->id);
		return false;
	}
	if (!enrol_current(r->c.dir, r->en)) {
		link_fail(l, "this unit's enrolment has changed");
		return false;
	}
	switch (enrol_pin(r->c.dir, id, why, sizeof why)) {
	case 0:
		strcpy(j->id, id);
		logf_(r, "mothership's ID pinned: %s", id);
		write_status(r);
		return true;
	case 1:
		logf_(r, "mothership's ID %s could not be pinned (%s): the next link tries again", id, why);
		return true;
	}
	link_fail(l, "%s", why);
	return false;
}

static void handshake(struct loop *lp, int fd, short ev, void *arg)
{
	struct link *l = arg;
	char why[400];
	(void)ev;
	if (l->failed)
		return;
	ERR_clear_error();
	errno = 0;
	int rc = SSL_do_handshake(l->ssl), e = errno;
	if (rc != 1) {
		int kind = SSL_get_error(l->ssl, rc);
		if (kind == SSL_ERROR_WANT_READ || kind == SSL_ERROR_WANT_WRITE)
			loop_mod_fd(lp, fd, kind == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT);
		else if (e == EPIPE || e == ECONNRESET) {
			/* A removed unit is refused as soon as its certificate is read, and it may
			 * still be sending: that write fails. (By errno: OpenSSL 3.6 calls it an
			 * unexpected end while reading.) */
			int alert;
			char said[600];
			tlsx_why(l->ssl, rc, e, &l->peer, &alert, said, sizeof said);
			if (alert < 0 && (alert = tlsx_refusal(l->ssl)) >= 0)
				snprintf(said, sizeof said, "refused by mothership: %s", SSL_alert_desc_string_long(alert));
			link_refused(l, alert, said);
		} else
			link_broken(l, rc, e, false);
		return;
	}
	if (tlsx_agreed(l->ssl, &l->peer, why, sizeof why) != 0)
		return link_fail(l, "%s", why);
	if (!pin(l))
		return;
	loop_del_fd(lp, fd);
	l->y = ymx_new(accepted, l);
	if (l->y == NULL || loop_add_fd(lp, fd, POLLIN, link_ready, l) != 0)
		return link_fail(l, "%s", safefile_errstr(ENOMEM));
	l->state = L_CONTROL;
	timer_set(l->r, &l->limit, CONTROL_MS, no_control, l);
	l->tick = timer_new(l->r, TICK_MS, true, ticked, l);
	link_io(l);
}

static void connect_next(struct link *l);
static void connect_late(struct loop *lp, void *arg);

static void connected(struct loop *lp, int fd, short ev, void *arg)
{
	struct link *l = arg;
	struct run *r = l->r;
	char why[400];
	(void)ev;
	loop_del_fd(lp, fd);
	if (net_done(fd, &l->addrs, l->ai, l->why, sizeof l->why) != 0) {
		close(fd);
		l->fd = -1;
		l->ai++;
		return connect_next(l);
	}
	l->state = L_HANDSHAKE;
	timer_set(r, &l->limit, DIAL_MS, connect_late, l);
	tlsx_peer_free(&l->peer);
	/* The one pinned at the joined address; at another, the ID its entry in the signed database
	 * gives (an entry without one: the one pinned). */
	const struct joined *j = &r->en->joined;
	bool other = j->id[0] != '\0' && l->m.id[0] != '\0' && strcmp(l->m.address, j->address) != 0;
	snprintf(l->pinned, sizeof l->pinned, "%s", other ? l->m.id : j->id);
	l->peer = (struct tlsx_peer){.ca = r->en->ca, .host = l->host, .pinned = l->pinned};
	l->showed_last = enrol_shows_last(r->en);
	l->ssl = tlsx_new(r->ctx, fd, &l->peer, enrol_shown(r->en), r->en->key, why, sizeof why);
	if (l->ssl == NULL || loop_add_fd(lp, fd, POLLIN, handshake, l) != 0)
		return link_fail(l, "%s", l->ssl == NULL ? why : safefile_errstr(ENOMEM));
	handshake(lp, fd, 0, l);
}

/* A connection to the next address; one that is not answered leaves its turn to the next
 * after its part of the time. */
static void connect_late(struct loop *lp, void *arg)
{
	struct link *l = arg;
	l->limit = 0;
	if (l->state == L_CONNECT && l->ai + 1 < l->addrs.n) {
		loop_del_fd(lp, l->fd);
		close(l->fd);
		l->fd = -1;
		l->ai++;
		return connect_next(l);
	}
	if (l->state == L_CONNECT)
		net_timeout(&l->addrs, l->ai, l->why, sizeof l->why);
	else
		snprintf(l->why, sizeof l->why, l->state == L_LOOKUP ? "dial tcp: lookup %s: i/o timeout" : "the handshake with %s: i/o timeout", l->host);
	char why[600];
	snprintf(why, sizeof why, "%s", l->why);
	link_fail(l, "%s", why);
}

static void connect_next(struct link *l)
{
	struct run *r = l->r;
	l->state = L_CONNECT;
	for (; l->ai < l->addrs.n; l->ai++) {
		l->fd = net_start(&l->addrs, l->ai, l->why, sizeof l->why);
		if (l->fd < 0)
			continue;
		if (loop_add_fd(r->l, l->fd, POLLOUT, connected, l) == 0) {
			timer_set(r, &l->limit, DIAL_MS / l->addrs.n, connect_late, l);
			return;
		}
		close(l->fd);
		l->fd = -1;
	}
	char why[600];
	snprintf(why, sizeof why, "%s", l->why);
	link_fail(l, "%s", why);
}

static void *look(void *arg)
{
	struct lookup *k = arg;
	int rc = net_resolve(k->name, false, &k->a, k->err, sizeof k->err);
	pthread_mutex_lock(&look_mu);
	k->rc = rc;
	k->done = true;
	bool alone = k->run == NULL;
	if (!alone)
		loop_wake(k->run->l);
	pthread_mutex_unlock(&look_mu);
	if (alone)
		free(k);
	return NULL;
}

static void looked(struct loop *lp, void *arg)
{
	(void)lp;
	struct run *r = arg;
	for (struct lookup **p = &r->looks; *p != NULL;) {
		struct lookup *k = *p;
		pthread_mutex_lock(&look_mu);
		bool done = k->done;
		pthread_mutex_unlock(&look_mu);
		if (!done) {
			p = &k->next;
			continue;
		}
		*p = k->next;
		struct link *l = k->link;
		if (l != NULL) {
			l->look = NULL;
			l->addrs = k->a;
			if (k->rc == 0)
				connect_next(l);
			else
				link_fail(l, "%s", k->err);
		}
		free(k);
	}
}

static void link_start(struct link *l)
{
	struct run *r = l->r;
	l->failed = l->removed = l->renewed = false;
	l->why[0] = '\0';
	l->ai = 0;
	l->peer.err[0] = '\0';
	lnk_host(l->m.address, l->host, sizeof l->host);
	int rc = net_resolve(l->m.address, true, &l->addrs, l->why, sizeof l->why);
	if (rc <= 0)
		return connect_next(l);
	l->state = L_LOOKUP;
	timer_set(r, &l->limit, DIAL_MS, connect_late, l);
	struct lookup *k = calloc(1, sizeof *k);
	pthread_attr_t at;
	pthread_t t;
	pthread_attr_init(&at);
	pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
	pthread_attr_setstacksize(&at, 128 << 10);
	if (k != NULL) {
		k->run = r;
		k->link = l;
		strcpy(k->name, l->m.address);
	}
	if (k == NULL || pthread_create(&t, &at, look, k) != 0) {
		free(k);
		link_fail(l, "dial tcp: lookup %s: no thread for it", l->host);
	} else {
		k->next = r->looks;
		r->looks = k;
		l->look = k;
	}
	pthread_attr_destroy(&at);
}

static void link_free(struct link *l)
{
	struct run *r = l->r;
	link_close(l);
	for (struct link **p = &r->links; *p != NULL; p = &(*p)->next)
		if (*p == l) {
			*p = l->next;
			break;
		}
	tlsx_peer_free(&l->peer);
	free(l);
}

static void stop_links(struct run *r)
{
	while (r->links != NULL)
		link_free(r->links);
}

/* ---- following the enrolment ---- */

/* Whether two texts are both addresses, and different ones. */
static bool other_ip(const char *name, const char *host)
{
	struct net_addrs a, b;
	char n[LNK_ADDR_MAX + 10], h[LNK_ADDR_MAX + 10], err[400];
	snprintf(n, sizeof n, strchr(name, ':') != NULL ? "[%.300s]:1" : "%.300s:1", name);
	snprintf(h, sizeof h, strchr(host, ':') != NULL ? "[%.300s]:1" : "%.300s:1", host);
	if (net_resolve(n, true, &a, err, sizeof err) != 0)
		return false;
	return net_resolve(h, true, &b, err, sizeof err) != 0 || a.len[0] != b.len[0] || memcmp(&a.a[0], &b.a[0], a.len[0]) != 0;
}

/* The motherships to link to: the database's, else the one joined. The one pinned is where
 * this unit was told it is, whatever address the database gives it. With none pinned, the
 * joined address alone: the ID seen there is pinned, not that of whichever answers first; the
 * others follow once it is. */
static int targets(const struct run *r, struct mothership *t)
{
	const struct unitdb *db = r->en->db;
	const struct joined *j = &r->en->joined;
	const bool pinned = j->id[0] != '\0', sole = db != NULL && db->listed == 1;
	char host[LNK_ADDR_MAX];
	int n = 0;
	for (int i = 0; db != NULL && i < db->n; i++) {
		struct mothership m = db->m[i];
		if (m.address[0] == '\0' || lnk_with_port(db->m[i].address, m.address, sizeof m.address) != 0)
			continue;
		if (!pinned && !sole && strcmp(m.address, j->address) != 0)
			continue;
		if ((sole && (!pinned || m.id[0] == '\0')) || (pinned && strcmp(m.id, j->id) == 0)) {
			strcpy(m.address, j->address);
			lnk_host(m.address, host, sizeof host);
			if (m.name[0] != '\0' && other_ip(m.name, host))
				snprintf(m.name, sizeof m.name, "%.255s", host);
		}
		if (m.name[0] == '\0')
			snprintf(m.name, sizeof m.name, "%.255s", m.address);
		int k = 0;
		while (k < n && strcmp(t[k].address, m.address) != 0)
			k++;
		if (k == n)
			t[n++] = m;
	}
	if (n == 0) {
		memset(&t[0], 0, sizeof t[0]);
		strcpy(t[0].address, j->address);
		snprintf(t[0].name, sizeof t[0].name, "%.255s", j->address);
		t[0].primary = true;
		n = 1;
	}
	return n;
}

/* The links that stay have the new database's roles and names at once, not only when reconcile
 * comes to it: what the same mothership sends next, in the same read even, is judged by them. No
 * link is made or freed here: the caller is in the middle of one. */
static void new_roles(struct run *r)
{
	struct mothership *t = calloc(ENROL_MOTHERSHIPS + 1, sizeof *t);
	if (t == NULL)
		return; /* reconcile does it */
	int n = targets(r, t);
	for (struct link *l = r->links; l != NULL; l = l->next)
		for (int k = 0; k < n; k++)
			if (strcmp(t[k].address, l->m.address) == 0) {
				l->m = t[k];
				break;
			}
	free(t);
}

static void reconcile(struct run *r)
{
	struct mothership *t = calloc(ENROL_MOTHERSHIPS + 1, sizeof *t);
	if (t == NULL)
		return;
	int n = targets(r, t);
	for (struct link *l = r->links, *next; l != NULL; l = next) {
		next = l->next;
		int k = 0;
		while (k < n && strcmp(t[k].address, l->m.address) != 0)
			k++;
		if (k < n)
			continue;
		logf_(r, "link to %s (%s): no longer listed, closed", l->m.name, l->m.address);
		link_free(l);
	}
	for (int k = 0; k < n; k++) {
		struct link *l = r->links;
		while (l != NULL && strcmp(l->m.address, t[k].address) != 0)
			l = l->next;
		if (l != NULL) {
			l->m = t[k];
			continue;
		}
		l = calloc(1, sizeof *l);
		if (l == NULL)
			break;
		l->r = r;
		l->m = t[k];
		l->fd = -1;
		l->since = time(NULL);
		l->nominal = r->c.backoff_min_ms;
		l->next = r->links;
		r->links = l;
		link_start(l);
	}
	free(t);
	write_status(r);
}

/* The policy given, with the defaults for this enrolment: whether what is in force changed. */
static bool take_policy(struct run *r)
{
	struct mpolicy m = mpolicy_effective(&r->set, r->en->joined.internet);
	if (mpolicy_equal(&m, &r->policy))
		return false;
	r->policy = m;
	return true;
}

static const char *policy_text(const struct mpolicy *p, char out[160])
{
	size_t n = 0;
	out[0] = '\0';
	for (int i = 0; i < MPOLICY_KEYS; i++)
		n += (size_t)snprintf(out + n, 160 - n, "%s%s %s", i > 0 ? ", " : "", mpolicy_keys[i], p->v[i]);
	return out;
}

/* A value of the setting systems (msetting.h, whose code is the service's); "": not set. */
static bool known_systems(const char *v)
{
	static const char *const known[] = {"", "none", "watch", "use", "manage"};
	for (size_t i = 0; i < sizeof known / sizeof known[0]; i++)
		if (strcmp(v, known[i]) == 0)
			return true;
	return false;
}

/* The console service's answer. It alone holds the policy, and decides by it; what is told to
 * mothership is only what to show and to offer. Without an answer nothing changes. */
static void take_answer(struct run *r, const struct js *v, const struct mpolicy *m, const char *systems)
{
	char why[600] = "";
	bool on = false;
	if (v[SVC_ERROR].s != NULL && js_str(v[SVC_ERROR], why, sizeof why) != 0)
		strcpy(why, "damaged");
	if (strcmp(why, r->policy_err) != 0) {
		memcpy(r->policy_err, why, sizeof why);
		if (why[0] != '\0')
			logf_(r, "the policy for mothership cannot be read (%s): nothing is allowed until it is set again", why);
	}
	r->set = *m;
	why[0] = '\0';
	if (v[SVC_SYSTEMS_ERROR].s != NULL && js_str(v[SVC_SYSTEMS_ERROR], why, sizeof why) != 0)
		strcpy(why, "damaged");
	if (strcmp(why, r->systems_err) != 0) {
		memcpy(r->systems_err, why, sizeof why);
		if (why[0] != '\0')
			logf_(r, "the setting systems for mothership cannot be read (%s): no system is offered until it is set again", why);
	}
	strcpy(r->systems, why[0] != '\0' || systems[0] == '\0' ? "none" : systems);
	r->words = js_bool(v[SVC_RESTART], &on) == 0 && on ? CAN_RESTART : 0;
	if (js_bool(v[SVC_USB], &on) == 0 && v[SVC_USB].s != NULL && on)
		r->words |= CAN_USB;
	if (v[SVC_USERS_MARK].s == NULL || js_str(v[SVC_USERS_MARK], r->users, sizeof r->users) != 0)
		r->users[0] = '\0';
	if (r->users[0] != '\0')
		r->words |= CAN_USERS;
	on = false; /* (js_bool leaves it for a member that is not there) */
	if (js_bool(v[SVC_TAKE_UPDATES], &on) == 0 && on)
		r->words |= CAN_UPDATE;
	if (v[SVC_TAKES].s == NULL || js_str(v[SVC_TAKES], r->takes, sizeof r->takes) != 0)
		r->takes[0] = '\0';
	const struct js *u = &v[SVC_UPDATE];
	const size_t n = u->s != NULL && u->s[0] == '{' && u->n <= UPDATE_MAX ? u->n : 0;
	if (n != r->update.len || (n > 0 && memcmp(u->s, r->update.p, n) != 0)) {
		buf_free(&r->update);
		if (n > 0)
			buf_add(&r->update, u->s, n);
		if (r->update.oom)
			buf_free(&r->update);
		r->updates++;
	}
}

static void policy_told(struct svc *s, const char *err, const struct js *v, void *arg)
{
	(void)s;
	struct run *r = arg;
	char t[160], e[300], sys[MSET_VALUE] = "", was[MSET_VALUE];
	unsigned words = r->words, updates = r->updates;
	struct mpolicy m;
	r->ask = NULL;
	strcpy(was, r->systems);
	if (r->en == NULL)
		return;
	if (err == NULL && svc_ok(v, e, sizeof e) && v[SVC_POLICY].s != NULL &&
	    mpolicy_parse(v[SVC_POLICY].s, v[SVC_POLICY].n, &m, e, sizeof e) == 0 && js_str(v[SVC_SYSTEMS_SET], sys, sizeof sys) == 0 &&
	    known_systems(sys))
		take_answer(r, v, &m, sys);
	bool changed = take_policy(r), other = strcmp(was, r->systems) != 0;
	if (!r->have_policy) {
		r->have_policy = true;
		logf_(r, "policy for mothership: %s", policy_text(&r->policy, t));
		reconcile(r);
		return;
	}
	if (changed)
		logf_(r, "policy for mothership: %s: sent to mothership", policy_text(&r->policy, t));
	if (other)
		logf_(r, "setting systems for mothership: %s: sent to the motherships that know systems", r->systems);
	if (changed || other || words != r->words || updates != r->updates)
		tell_policy(r);
	users_tell_all(r);
}

static void ask_policy(struct run *r)
{
	struct buf b = {0};
	if (r->ask != NULL)
		return;
	msg_request(&b, &(struct msg_request){.op = "policy"});
	r->ask = svc_ask(r->l, r->c.socket, &b, POLICY_MS, policy_told, r);
}

/* The CA's certificate beside the status, for the console service, which cannot read this program's folder
 * (pushsw.h): a person compares its fingerprint before it counts for anything. */
static void show_ca(struct run *r)
{
	char path[4200], err[300] = "", *had = NULL;
	unsigned char *der = NULL;
	size_t n = 0;
	int len = i2d_X509(r->en->ca, &der);
	safefile_join(path, sizeof path, r->c.status, "../" PUSHSW_CA);
	if (len <= 0)
		snprintf(err, sizeof err, "%s", safefile_errstr(ENOMEM));
	else if (safefile_read_alone(path, PUSHSW_CA_MAX, &had, &n, err, sizeof err) == 0 && n == (size_t)len && memcmp(had, der, n) == 0)
		err[0] = '\0';
	else if (safefile_write(path, der, (size_t)len, 0644, 0, err, sizeof err) == 0)
		err[0] = '\0';
	if (err[0] != '\0')
		logf_(r, "the mothership's CA for the console service: %s", err);
	free(had);
	OPENSSL_free(der);
}

static void set_enrolment(struct run *r, struct enrolment *en)
{
	stop_links(r);
	enrol_free(r->en);
	r->en = en;
	r->last_renew = -1;
	write_status(r);
	if (en != NULL)
		show_ca(r);
}

static void check(struct loop *lp, void *arg)
{
	(void)lp;
	struct run *r = arg;
	unsigned char ident[ENROL_IDENT];
	struct joined j;
	char err[600], t[160], fp[80], until[40];
	struct enrolment *en = NULL;
	timer_off(r, &r->soon);
	int rc = enrol_ident(r->c.dir, ident, &j, err, sizeof err);
	if (rc == 0 && r->en != NULL && memcmp(ident, r->en->ident, ENROL_IDENT) == 0) {
		bool internet = j.internet != r->en->joined.internet;
		r->en->joined.internet = j.internet;
		bool changed = take_policy(r);
		if (internet) {
			logf_(r, "over the Internet: %s: links made again", j.internet ? "on" : "off");
			if (changed)
				logf_(r, "policy for mothership: %s: links made again", policy_text(&r->policy, t));
			stop_links(r);
		}
		present(r);
		ask_policy(r);
		if (r->have_policy)
			reconcile(r);
		return;
	}
	if (rc == 0)
		rc = enrol_load(r->c.dir, &en, err, sizeof err);
	if (rc > 0) {
		if (r->en != NULL) {
			logf_(r, "the unit left mothership: links closed");
			set_enrolment(r, NULL);
		}
		return;
	}
	if (rc < 0) {
		if (strcmp(err, r->load_err) != 0) {
			snprintf(r->load_err, sizeof r->load_err, "%s", err);
			logf_(r, "the enrolment cannot be read: %s", err);
		}
		if (r->en != NULL) {
			logf_(r, "links of the enrolment no longer on file closed");
			set_enrolment(r, NULL);
		}
		return;
	}
	r->load_err[0] = '\0';
	tlsx_fingerprint(en->ca, fp);
	logf_(r, "joined to mothership at %s as %s (CA %s, certificate valid until %s)", en->joined.address, en->joined.name, fp,
	      lnk_time(tlsx_until(en->leaf), until));
	set_enrolment(r, en);
	if (en->last != NULL && !in_copy(r))
		hold(r);
	r->have_policy = false; /* links are made once it is known */
	ask_policy(r);
}

struct run *run_new(struct loop *l, const struct run_cfg *cfg, char *err, size_t errlen)
{
	struct run *r = calloc(1, sizeof *r);
	if (r == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return NULL;
	}
	r->l = l;
	r->c = *cfg;
	r->last_renew = -1;
	r->started = loop_now_ms(l);
	r->set = r->policy = mpolicy_closed();
	strcpy(r->systems, "none");
#define DEFAULT(f, v) r->c.f = r->c.f != 0 ? r->c.f : (v)
	DEFAULT(poll_ms, POLL_MS);
	DEFAULT(health_ms, HEALTH_MS);
	DEFAULT(backoff_min_ms, BACKOFF_MIN_MS);
	DEFAULT(backoff_max_ms, BACKOFF_MAX_MS);
	DEFAULT(stable_ms, HEALTH_MS);
	DEFAULT(stall_ms, STALL_MS);
	DEFAULT(ask_ms, ASK_MS);
	DEFAULT(copy_ms, COPY_MS);
	DEFAULT(asks_mode, 0600);
	DEFAULT(db_mode, 0600);
#undef DEFAULT
	r->ctx = tlsx_ctx(err, errlen);
	if (r->ctx == NULL || loop_on_wake(l, looked, r) != 0) {
		if (r->ctx != NULL)
			snprintf(err, errlen, "%s", safefile_errstr(errno));
		SSL_CTX_free(r->ctx);
		free(r);
		return NULL;
	}
	write_status(r);
	r->poll = loop_timer(l, r->c.poll_ms, true, check, r);
	r->soon = loop_timer(l, 0, false, check, r);
	if (r->poll <= 0 || r->soon <= 0) {
		run_free(r);
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return NULL;
	}
	char why[400];
	if (r->c.asks != NULL && r->c.asks[0] != '\0' &&
	    (r->asks = asks_new(l, r->c.asks, r->c.asks_mode, r->c.socket, ask_primary, r, r->c.log, why, sizeof why)) == NULL)
		logf_(r, "the uplink socket: %s: tag changes made on the unit cannot reach mothership", why);
	return r;
}

void run_free(struct run *r)
{
	if (r == NULL)
		return;
	timer_off(r, &r->poll);
	timer_off(r, &r->soon);
	asks_free(r->asks);
	r->asks = NULL;
	stop_links(r);
	/* the unit may have left since the last look */
	if (r->en != NULL && !enrol_current(r->c.dir, r->en)) {
		enrol_free(r->en);
		r->en = NULL;
	}
	write_status(r);
	loop_off_wake(r->l, looked, r);
	while (r->looks != NULL) {
		struct lookup *k = r->looks;
		r->looks = k->next;
		pthread_mutex_lock(&look_mu);
		bool done = k->done;
		k->run = NULL;
		pthread_mutex_unlock(&look_mu);
		if (done)
			free(k);
	}
	svc_cancel(r->event);
	svc_cancel(r->ask);
	for (int i = 0; i < r->nevents; i++)
		free(r->events[i]);
	enrol_free(r->en);
	SSL_CTX_free(r->ctx);
	buf_free(&r->status);
	buf_free(&r->update);
	free(r);
}
