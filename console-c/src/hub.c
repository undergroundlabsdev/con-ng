/* SPDX-License-Identifier: GPL-2.0-only */
/* hub: see hub.h. The model is console/internal/hub/hub.go: Run's open, read and reopen
 * become loop callbacks and timers (the read loop's goroutine, the reaper's ticker and the
 * reopen's sleep), the clients' condition variables become notify functions, and a write
 * that Go would block on (flow control) waits in the hub's device queue instead. */
#include "hub.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "safefile.h"
#include "serial.h"
#include "syslabel.h"
#include "ttyline.h"

/* A queue of bytes: p[head..tail) waits. It grows as it fills (never past what the limit
 * needs) and is freed when it empties after growing large. */
struct queue {
	unsigned char *p;
	size_t cap, head, tail;
};

#define QUEUE_FIRST 4096
#define QUEUE_KEEP 16384 /* a queue this big or smaller is kept when it empties */
#define QUEUE_TOP (HUB_QUEUE_MAX + 4096) /* the limit, and room for the reason's notice */
#define READ_SIZE 32768                  /* Go's read buffer */
#define TEXT_MAX 1024

struct client {
	struct hub *hub; /* NULL once ended: out of the hub */
	unsigned id;
	char *user, *via;
	bool watching;
	time_t since;
	int64_t typed; /* loop ms: the last typing, or the attach */
	struct queue q;
	enum client_end end;
	client_notify_fn notify;
	void *notify_arg;
	bool told_away; /* that the adapter is unplugged (hub_usb_seen) */
	bool free_after_notify; /* detached by its own notify function: freed when it returns */
};

struct hub {
	struct loop *l;
	unsigned id; /* hub_id */
	int n;
	char name[16];
	char *dev;
	struct hub_hooks hooks;
	struct line line; /* given to the port at every open */
	bool off;
	int idle_min;
	int fd;      /* -1 while the port is not open */
	bool failed; /* a failure was told and its recovery not yet */
	char state[TEXT_MAX];
	int64_t open_timer;  /* the next open, 0 if none */
	int64_t reap_timer;
	int64_t break_timer; /* a break is on, 0 if not; on demand: hub_sysrq's letter waits */
	int64_t dtr_timer;   /* DTR is down, 0 if not */
	int64_t ready_timer; /* what is typed waits for the device (hub_device.ready), 0 if not */
	int64_t signal_end;  /* loop ms: when the last break or drop of DTR ends */
	int64_t room_timer;  /* CLIENT_ROOM to be told, 0 if not */
	bool in_room;    /* telling CLIENT_ROOM: hub_free of this hub aborts */
	struct serial_closing *closing; /* the last device's close, still running */
	bool open_after_close;          /* an open waits for that close */
	struct queue devq; /* typing the device has not taken yet */
	bool room_wanted;  /* hub_write said 0 since devq last emptied */
	unsigned char *sb; /* the scrollback: a ring of HUB_SCROLLBACK, made at the first byte */
	size_t sb_len, sb_next;
	bool former; /* it takes nothing until the port is opened (hub_forget_output) */
	struct {
		uint64_t from, to;
	} gaps[HUB_GAPS]; /* hub_span; the last one goes on: to is UINT64_MAX */
	int ngaps;
	uint64_t opened_at; /* bytes_in when the port was opened last */
	struct client *clients[HUB_MAX_CLIENTS]; /* attached, in the order they came */
	int nclients;
	unsigned next_id;
	uint64_t bytes_in, bytes_out;
	struct timespec last_in;
	unsigned opens;         /* how often the port was opened: which open port this is */
	bool probing;           /* speeds are being tried (hub_probe_begin) ... */
	unsigned probe_open;    /* ... on the port of this open */
	struct hub_probe probe;
	/* on demand (hub_new_demand): the device is its owner's */
	bool demand;
	struct hub_device device;
	long close_idle_ms, retry_ms;
	bool want;              /* someone wants the device open */
	char *want_by;          /* who did last: "USER (VIA)" */
	bool resting;           /* open_timer is the wait after an end or a failure */
	bool ending;            /* the device ended: its owner is to say why (hub_device_ended) */
	unsigned end_id;        /* the last client's id when it ended: later ones want the next device */
	int64_t idle_timer, empty_since; /* while it is open; loop ms, -1 while someone is attached */
	struct usb *usb; /* a USB console's (hub_new_usb) */
};

struct usb {
	struct ttyline *tty; /* NULL: not open, not being opened */
	bool open;
	struct ttyline *old; /* being closed: no other open before its end */
	enum hub_usb seen;
	char *sys, *key;     /* the adapter's, for ttyline_open */
	bool looked;         /* there was a look: "back" is right */
	int64_t since;       /* loop ms: when it was plugged in */
	bool back;           /* "plugged in again" is owed at the next open */
	char *why;           /* a failure not told yet (hub_usb_seen) ... */
	int64_t why_at;      /* ... and when it came */
	int64_t tick;        /* a timer, while there is a tty or a failure to tell */
	struct line line;    /* what the open adapter has */
	bool setting;        /* it was given asked, and has not answered */
	struct line asked;
	bool trial;          /* it may have another line than the hub's (hub_usb_line) */
	hub_line_fn done;    /* who waits for the answer (NULL: nobody, or the probe) */
	void *done_arg;
	bool probe_waits;
};

#define USB_TICK_MS 1000
#define READY_LOOK_MS 20

static struct hub *hub_alloc(void)
{
	static unsigned last;
	struct hub *h = calloc(1, sizeof *h);
	if (h != NULL) {
		h->id = ++last;
		h->gaps[h->ngaps++].to = UINT64_MAX; /* not logged */
	}
	return h;
}

unsigned hub_id(const struct hub *h)
{
	return h->id;
}

/* One loop thread: every hub reads into this. */
static unsigned char read_buf[READ_SIZE];

/* The notify functions running (one loop thread: no lock), and the innermost one's
 * client. While one runs, the hub may be in the middle of its list of clients: what it may
 * do is limited (hub.h), and the rest aborts. */
static int notify_depth;
static struct client *notify_current;

static void not_in_notify(const char *fn)
{
	if (notify_depth > 0) {
		fprintf(stderr, "hub: %s called from a client's notify function\n", fn);
		abort();
	}
}

/* ---- queues ---- */

static size_t q_len(const struct queue *q)
{
	return q->tail - q->head;
}

static void q_free(struct queue *q)
{
	free(q->p);
	*q = (struct queue){0};
}

/* Append n bytes: 0, or -1 if memory runs out (nothing appended). */
static int q_add(struct queue *q, const void *data, size_t n)
{
	if (n == 0)
		return 0;
	if (q->tail + n > q->cap) {
		size_t len = q_len(q);
		if (q->head > 0) {
			memmove(q->p, q->p + q->head, len);
			q->head = 0;
			q->tail = len;
		}
		if (len + n > q->cap) {
			size_t ncap = q->cap ? q->cap : QUEUE_FIRST;
			while (ncap < len + n)
				ncap *= 2;
			if (ncap > QUEUE_TOP && len + n <= QUEUE_TOP)
				ncap = QUEUE_TOP;
			unsigned char *p = realloc(q->p, ncap);
			if (p == NULL)
				return -1;
			q->p = p;
			q->cap = ncap;
		}
	}
	memcpy(q->p + q->tail, data, n);
	q->tail += n;
	return 0;
}

static void q_consumed(struct queue *q, size_t n)
{
	if (n > q_len(q))
		n = q_len(q);
	q->head += n;
	if (q->head == q->tail) {
		q->head = q->tail = 0;
		if (q->cap > QUEUE_KEEP)
			q_free(q);
	}
}

/* ---- Go's Duration.String ---- */

/* fmtFrac: the fraction of v / 10^prec into the end of buf (w is where it ends), leaving
 * out trailing zeros; returns the new w, and v / 10^prec in *v. */
static int fmt_frac(char *buf, int w, uint64_t *v, int prec)
{
	bool print = false;
	for (int i = 0; i < prec; i++) {
		int digit = (int)(*v % 10);
		print = print || digit != 0;
		if (print)
			buf[--w] = (char)('0' + digit);
		*v /= 10;
	}
	if (print)
		buf[--w] = '.';
	return w;
}

static int fmt_int(char *buf, int w, uint64_t v)
{
	if (v == 0)
		buf[--w] = '0';
	while (v > 0) {
		buf[--w] = (char)('0' + v % 10);
		v /= 10;
	}
	return w;
}

void go_duration(int64_t ns, char out[40])
{
	char buf[32];
	int w = (int)sizeof buf;
	uint64_t u = (uint64_t)ns;
	bool neg = ns < 0;
	if (neg)
		u = -u;
	if (u < 1000000000ULL) {
		int prec = 0;
		buf[--w] = 's';
		w--;
		if (u == 0) {
			buf[w] = '0';
			goto done;
		} else if (u < 1000ULL) {
			prec = 0;
			buf[w] = 'n';
		} else if (u < 1000000ULL) {
			prec = 3;
			w--; /* U+00B5, two bytes */
			buf[w] = (char)0xC2;
			buf[w + 1] = (char)0xB5;
		} else {
			prec = 6;
			buf[w] = 'm';
		}
		w = fmt_frac(buf, w, &u, prec);
		w = fmt_int(buf, w, u);
	} else {
		buf[--w] = 's';
		w = fmt_frac(buf, w, &u, 9);
		w = fmt_int(buf, w, u % 60);
		u /= 60;
		if (u > 0) {
			buf[--w] = 'm';
			w = fmt_int(buf, w, u % 60);
			u /= 60;
			if (u > 0) {
				buf[--w] = 'h';
				w = fmt_int(buf, w, u);
			}
		}
	}
done:
	if (neg)
		buf[--w] = '-';
	memcpy(out, buf + w, sizeof buf - (size_t)w);
	out[sizeof buf - (size_t)w] = '\0';
}

static bool line_eq(const struct line *a, const struct line *b)
{
	return a->baud == b->baud && a->data_bits == b->data_bits && a->parity == b->parity &&
	       a->stop_bits == b->stop_bits && a->rtscts == b->rtscts;
}

static int fail(char *err, size_t errlen, const char *text)
{
	if (err != NULL && errlen > 0)
		snprintf(err, errlen, "%s", text);
	return -1;
}

/* ---- telling ---- */

static void client_free(struct client *c);

/* Tell c's owner what (restricted: see hub.h). Returns true if the owner detached c,
 * which is then freed: the caller must not use c again. */
static bool notify(struct client *c, int what)
{
	if (c->notify == NULL)
		return false;
	struct client *outer = notify_current;
	notify_depth++;
	notify_current = c;
	c->notify(c, what, c->notify_arg);
	notify_current = outer;
	notify_depth--;
	if (!c->free_after_notify)
		return false;
	client_free(c);
	return true;
}

__attribute__((format(printf, 2, 3)))
static void eventf(struct hub *h, const char *fmt, ...)
{
	if (h->hooks.event == NULL)
		return;
	char text[TEXT_MAX];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	h->hooks.event(h->hooks.arg, h->n, text);
}

/* End the client for why, after queueing text for it (NULL: nothing); what its owner is
 * to be told. The caller has taken it out of the hub's list, and notifies. */
static int end_mark(struct client *c, enum client_end why, const char *text)
{
	if (c->end != CLIENT_LIVE)
		return 0;
	int what = CLIENT_ENDED;
	if (text != NULL) {
		char line[TEXT_MAX + 8];
		int k = snprintf(line, sizeof line, "\r\n[%s]\r\n", text);
		if (k > (int)sizeof line - 1)
			k = (int)sizeof line - 1;
		if (q_len(&c->q) == 0)
			what |= CLIENT_OUTPUT;
		(void)q_add(&c->q, line, (size_t)k); /* out of memory: ended all the same */
	}
	c->end = why;
	c->hub = NULL;
	return what;
}

/* End the clients gone[0..n) (out of the hub's list) for why, after text, then tell their
 * owners, one by one (each may detach its own). */
static void end_clients(struct client **gone, int n, enum client_end why, const char *text)
{
	int what[HUB_MAX_CLIENTS];
	for (int i = 0; i < n; i++)
		what[i] = end_mark(gone[i], why, text);
	for (int i = 0; i < n; i++)
		if (what[i] != 0)
			notify(gone[i], what[i]);
}

/* Remove c from the hub's list; whether it was there. */
static bool unlist(struct hub *h, struct client *c)
{
	for (int i = 0; i < h->nclients; i++) {
		if (h->clients[i] == c) {
			memmove(&h->clients[i], &h->clients[i + 1],
				(size_t)(h->nclients - i - 1) * sizeof h->clients[0]);
			h->nclients--;
			return true;
		}
	}
	return false;
}

static void sb_add(struct hub *h, const unsigned char *d, size_t n)
{
	if (h->sb == NULL && (h->sb = malloc(HUB_SCROLLBACK)) == NULL)
		return; /* no memory: no scrollback, the session goes on */
	if (n >= HUB_SCROLLBACK) {
		memcpy(h->sb, d + n - HUB_SCROLLBACK, HUB_SCROLLBACK);
		h->sb_next = 0;
		h->sb_len = HUB_SCROLLBACK;
		return;
	}
	size_t first = HUB_SCROLLBACK - h->sb_next;
	if (first > n)
		first = n;
	memcpy(h->sb + h->sb_next, d, first);
	memcpy(h->sb, d + first, n - first);
	h->sb_next = (h->sb_next + n) % HUB_SCROLLBACK;
	h->sb_len = h->sb_len + n > HUB_SCROLLBACK ? HUB_SCROLLBACK : h->sb_len + n;
}

static void opened(struct hub *h)
{
	h->opens++;
	h->former = false;
	h->opened_at = h->bytes_in;
	if (h->hooks.opened != NULL)
		h->hooks.opened(h->hooks.arg, h->n);
}

static void add_gap(struct hub *h, uint64_t from, uint64_t to)
{
	if (h->ngaps == HUB_GAPS) { /* the two oldest become one with what was between them */
		h->gaps[1].from = h->gaps[0].from;
		memmove(h->gaps, h->gaps + 1, (HUB_GAPS - 1) * sizeof h->gaps[0]);
		h->ngaps--;
	}
	h->gaps[h->ngaps].from = from;
	h->gaps[h->ngaps++].to = to;
}

void hub_forget_output(struct hub *h)
{
	h->sb_len = h->sb_next = 0;
	h->former = true;
	if (h->ngaps == 0 || h->gaps[h->ngaps - 1].to != UINT64_MAX)
		add_gap(h, h->bytes_in, h->bytes_in);
}

void hub_logged(struct hub *h, bool on)
{
	bool off = h->ngaps > 0 && h->gaps[h->ngaps - 1].to == UINT64_MAX;
	if (on && off)
		h->gaps[h->ngaps - 1].to = h->bytes_in;
	else if (!on && !off)
		add_gap(h, h->bytes_in, UINT64_MAX);
}

uint64_t hub_pos(const struct hub *h)
{
	return h->bytes_in;
}

void hub_span(const struct hub *h, uint64_t at, struct hub_span *s)
{
	*s = (struct hub_span){.kept = true, .to = h->bytes_in, .off = h->off, .open = hub_is_open(h), .opened_at = h->opened_at};
	for (int i = 0; i < h->ngaps; i++) {
		if (h->gaps[i].to <= at) {
			s->from = h->gaps[i].to;
		} else if (h->gaps[i].from <= at) {
			s->kept = false;
			return;
		} else {
			s->to = h->gaps[i].from;
			s->over = true;
			return;
		}
	}
}

size_t hub_read_at(const struct hub *h, void *out, size_t max, uint64_t at, uint64_t *lost)
{
	*lost = 0;
	if (at >= h->bytes_in)
		return 0;
	uint64_t first = h->bytes_in - h->sb_len;
	if (at < first) {
		*lost = first - at;
		at = first;
	}
	size_t skip = (size_t)(at - first), n = h->sb_len - skip;
	if (n > max)
		n = max;
	if (n == 0)
		return 0;
	size_t from = (h->sb_next + HUB_SCROLLBACK - h->sb_len + skip) % HUB_SCROLLBACK;
	size_t one = HUB_SCROLLBACK - from < n ? HUB_SCROLLBACK - from : n;
	memcpy(out, h->sb + from, one);
	memcpy((char *)out + one, h->sb, n - one);
	return n;
}

/* Give bytes to every client, and to the scrollback and the log if they are the
 * device's (Go's deliver). A client they would take past HUB_QUEUE_MAX is dropped. */
static void deliver(struct hub *h, const void *data, size_t len, bool keep)
{
	if (keep && h->probing) { /* a trial speed's bytes: shown, not kept, not logged */
		h->probe.data(h->probe.arg, data, len);
		keep = false;
	}
	if (keep) {
		if (h->hooks.data != NULL)
			h->hooks.data(h->hooks.arg, h->n, data, len);
		h->bytes_in += len;
		loop_wall(h->l, &h->last_in);
		if (!h->former)
			sb_add(h, data, len);
	}
	/* First every queue, and the list made whole again; then the owners, from a copy:
	 * what a notify function does cannot touch the list being walked. */
	struct client *told[HUB_MAX_CLIENTS];
	int what[HUB_MAX_CLIENTS], ntold = 0, k = 0;
	for (int i = 0; i < h->nclients; i++) {
		struct client *c = h->clients[i];
		bool empty = q_len(&c->q) == 0;
		if (q_len(&c->q) + len > HUB_QUEUE_MAX || q_add(&c->q, data, len) != 0) {
			told[ntold] = c;
			what[ntold++] = end_mark(c, CLIENT_TOO_SLOW, NULL);
			continue;
		}
		h->clients[k++] = c;
		if (empty && len > 0) {
			told[ntold] = c;
			what[ntold++] = CLIENT_OUTPUT;
		}
	}
	h->nclients = k;
	for (int i = 0; i < ntold; i++)
		notify(told[i], what[i]);
}

/* Tell the people attached something about the port itself: logged, not kept in the
 * scrollback. */
void hub_notice(struct hub *h, const char *text)
{
	eventf(h, "%s", text);
	char line[TEXT_MAX + 8];
	int k = snprintf(line, sizeof line, "\r\n[%s]\r\n", text);
	if (k > (int)sizeof line - 1)
		k = (int)sizeof line - 1;
	deliver(h, line, (size_t)k, false);
}

/* CLIENT_ROOM, from a loop timer: outside every walk of the list, so that the owners may
 * write there. Each client is looked up by its number as its turn comes (one told before
 * may have detached, or ended, another). */
static void room_fire(struct loop *l, void *arg)
{
	(void)l;
	struct hub *h = arg;
	h->room_timer = 0;
	unsigned ids[HUB_MAX_CLIENTS];
	int n = h->nclients;
	for (int i = 0; i < n; i++)
		ids[i] = h->clients[i]->id;
	h->in_room = true;
	for (int i = 0; i < n; i++) {
		for (int k = 0; k < h->nclients; k++) {
			struct client *c = h->clients[k];
			if (c->id == ids[i]) {
				if (c->notify != NULL)
					c->notify(c, CLIENT_ROOM, c->notify_arg);
				break;
			}
		}
	}
	h->in_room = false;
}

static void room_for_all(struct hub *h)
{
	if (!h->room_wanted)
		return;
	h->room_wanted = false;
	if (h->room_timer == 0) {
		h->room_timer = loop_timer(h->l, 0, false, room_fire, h);
		if (h->room_timer < 0) /* no memory: wanted still, told at the next drain */
			h->room_timer = 0, h->room_wanted = true;
	}
}

/* ---- the port ---- */

static void open_port(struct loop *l, void *arg);
static void flush_devq(struct hub *h);
static void reap(struct loop *l, void *arg);

/* On demand: user, via wants the device open (Go's wanted). */
static void want(struct hub *h, const char *user, const char *via)
{
	if (!h->demand || h->fd >= 0 || h->off)
		return;
	char *by = NULL;
	if (asprintf(&by, "%s (%s)", user, via) >= 0) {
		free(h->want_by);
		h->want_by = by;
	}
	if (h->ending)
		return; /* for the next one: hub_device_ended hands the wish on */
	h->want = true;
	if (h->open_timer == 0 && (h->open_timer = loop_timer(h->l, 0, false, open_port, h)) < 0)
		h->open_timer = 0; /* no memory: the next key typed asks again */
}

/* The wait after a device's end or its failure to open is over. */
static void rested(struct loop *l, void *arg)
{
	struct hub *h = arg;
	h->open_timer = 0;
	h->resting = false;
	if (h->want)
		open_port(l, h);
}

/* Take the open device from the hub and give it back to its owner. */
static void device_back(struct hub *h, bool ended)
{
	int fd = h->fd;
	if (fd < 0)
		return;
	loop_del_fd(h->l, fd);
	loop_timer_cancel(h->l, h->idle_timer);
	h->idle_timer = 0;
	loop_timer_cancel(h->l, h->break_timer);
	h->break_timer = 0;
	loop_timer_cancel(h->l, h->ready_timer);
	h->ready_timer = 0;
	h->fd = -1;
	h->want = false;
	h->ending = ended;
	h->end_id = h->next_id;
	q_free(&h->devq);
	room_for_all(h);
	h->device.close(h->device.arg, fd, ended);
}

/* The device did not open, or ended, for text: the people are told it as it is, and nothing
 * is tried for a while. */
static void device_failed(struct hub *h, const char *text)
{
	snprintf(h->state, sizeof h->state, "error: %.900s", text);
	h->want = false;
	loop_timer_cancel(h->l, h->open_timer);
	h->open_timer = loop_timer(h->l, h->retry_ms, false, rested, h);
	h->resting = h->open_timer > 0;
	if (!h->resting)
		h->open_timer = 0;
	hub_notice(h, text);
}

void hub_device_ended(struct hub *h, const char *text)
{
	not_in_notify("hub_device_ended");
	if (!h->ending)
		return; /* turned off since: they were told that */
	h->ending = false;
	device_failed(h, text);
	/* Whoever attached meanwhile, and is still there, wanted the next one: after the rest. */
	for (int i = 0; i < h->nclients; i++)
		if (h->clients[i]->id > h->end_id)
			h->want = true;
	if (h->want && h->open_timer == 0) /* no memory for the rest's timer */
		h->want = false;
}

/* Close the device once nobody has been attached for the hub's time (Go's closeWhenIdle). */
static void idle_tick(struct loop *l, void *arg)
{
	struct hub *h = arg;
	int64_t now = loop_now_ms(l);
	if (h->nclients > 0) {
		h->empty_since = -1;
	} else if (h->empty_since < 0) {
		h->empty_since = now;
	} else if (now - h->empty_since >= h->close_idle_ms) {
		char d[40];
		go_duration((int64_t)h->close_idle_ms * 1000000, d);
		snprintf(h->state, sizeof h->state, "not connected");
		eventf(h, "closed: nobody attached for %s", d);
		device_back(h, false);
	}
}

static void on_device(struct loop *l, int fd, short revents, void *arg);

/* Before the greeting: CAN ends an escape sequence that the device of the session before left
 * unfinished, and ESC[0m its colours and hidden text; neither can hide it (Go's greetingStart). */
#define GREETING_START "\x18\x1b[0m\r\n["

/* What the open device has to tell the people, NULL for nothing. */
static const char *greeting_of(const struct hub *h)
{
	return h->demand && h->fd >= 0 && h->device.greeting != NULL ? h->device.greeting(h->device.arg) : NULL;
}

/* Open the device on demand: somebody wants it. */
static void open_device(struct hub *h)
{
	char err[TEXT_MAX] = "";
	if (!h->want || h->ending)
		return;
	h->want = false;
	int fd = h->device.open(h->device.arg, err, sizeof err);
	if (fd < 0) {
		device_failed(h, err);
		return;
	}
	long tick = h->close_idle_ms / 4 < 1000 ? h->close_idle_ms / 4 : 1000;
	h->empty_since = -1;
	h->idle_timer = loop_timer(h->l, tick > 10 ? tick : 10, true, idle_tick, h);
	if (h->idle_timer < 0 || loop_add_fd(h->l, fd, POLLIN, on_device, h) != 0) {
		loop_timer_cancel(h->l, h->idle_timer);
		h->idle_timer = 0;
		h->device.close(h->device.arg, fd, false);
		device_failed(h, safefile_errstr(ENOMEM));
		return;
	}
	h->fd = fd;
	opened(h);
	snprintf(h->state, sizeof h->state, "open");
	const char *greeting = greeting_of(h);
	if (greeting != NULL) {
		deliver(h, GREETING_START, sizeof GREETING_START - 1, false);
		deliver(h, greeting, strlen(greeting), false);
		deliver(h, "]\r\n", 3, false);
	}
}

/* ---- a USB console's port ---- */

bool hub_is_open(const struct hub *h)
{
	return h->fd >= 0 || (h->usb != NULL && h->usb->open);
}

/* Write to the open port, as write(2). */
static ssize_t put(struct hub *h, const void *data, size_t len)
{
	if (h->usb == NULL)
		return write(h->fd, data, len);
	size_t w = ttyline_write(h->usb->tty, data, len);
	if (w == 0 && len > 0) {
		errno = EAGAIN; /* TTYLINE_ROOM comes */
		return -1;
	}
	return (ssize_t)w;
}

static void usb_said(struct hub *h, bool back, char out[TEXT_MAX])
{
	char s[SYSLABEL_LEN];
	snprintf(out, TEXT_MAX, back ? "%s is plugged in again"
				     : "%s is unplugged: this goes on when it is plugged in again",
		 sys_label(h->n, s));
}

static void usb_tick(struct loop *l, void *arg);

/* The tick runs while there is something to watch. */
static void usb_watch(struct hub *h)
{
	struct usb *u = h->usb;
	bool need = u->tty != NULL || u->old != NULL || u->why != NULL;
	if (need && u->tick == 0 && (u->tick = loop_timer(h->l, USB_TICK_MS, true, usb_tick, h)) < 0)
		u->tick = 0; /* no memory: only a call that never ends goes unseen */
	if (!need) {
		loop_timer_cancel(h->l, u->tick);
		u->tick = 0;
	}
}

/* The answer to a line that was asked for: NULL, taken. */
static void usb_answer(struct hub *h, const char *err)
{
	struct usb *u = h->usb;
	hub_line_fn done = u->done;
	bool probe = u->probe_waits;
	u->setting = u->probe_waits = false;
	u->done = NULL;
	if (probe && h->probing)
		h->probe.line(h->probe.arg, err);
	else if (done != NULL)
		done(u->done_arg, err);
}

/* The tty is closed on its thread, and not waited for. A line still asked for is taken, for the
 * next open, unless the adapter was given up for want of an answer (refused): it may never take it. */
static void usb_close(struct hub *h, const char *refused)
{
	struct usb *u = h->usb;
	if (u->tty == NULL)
		return;
	ttyline_close(u->tty);
	if (u->old != NULL) /* cannot be: no open before its end */
		ttyline_abandon(u->old);
	u->old = u->tty;
	u->tty = NULL;
	u->open = u->trial = false;
	if (ttyline_closed(u->old))
		u->old = NULL;
	usb_watch(h);
	q_free(&h->devq);
	room_for_all(h);
	if (u->setting)
		usb_answer(h, refused);
}

static void usb_next_open(struct hub *h, long ms)
{
	loop_timer_cancel(h->l, h->open_timer);
	h->open_timer = loop_timer(h->l, ms, false, open_port, h);
	if (h->open_timer < 0)
		h->open_timer = 0; /* no memory: the next look asks again */
}

/* [text] for a client alone; false: no room. */
static bool client_told(struct client *c, const char *text)
{
	char line[TEXT_MAX + 8];
	int k = snprintf(line, sizeof line, "\r\n[%.900s]\r\n", text);
	return q_len(&c->q) + (size_t)k <= HUB_QUEUE_MAX && q_add(&c->q, line, (size_t)k) == 0;
}

/* The adapter is unplugged. again: that was said, and it was back but never open: news only for who
 * came meanwhile (whose queue may be full, or memory short: it hears nothing, and the next look or
 * the end of the wait says the rest). */
static void usb_away(struct hub *h, bool again)
{
	char text[TEXT_MAX];
	struct client *told[HUB_MAX_CLIENTS];
	int n = 0;
	usb_said(h, false, text);
	for (int i = 0; i < h->nclients; i++) {
		struct client *c = h->clients[i];
		bool empty = q_len(&c->q) == 0;
		if (again && !c->told_away && client_told(c, text) && empty)
			told[n++] = c;
		c->told_away = true;
	}
	if (!again)
		hub_notice(h, text);
	for (int i = 0; i < n; i++)
		notify(told[i], CLIENT_OUTPUT);
}

/* It failed for why: told when the adapter is seen to be there still. refused: usb_close. */
static void usb_failed(struct hub *h, const char *why, int errnum, const char *refused)
{
	struct usb *u = h->usb;
	bool opened = u->open;
	usb_close(h, refused);
	if (h->off || u->seen != HUB_USB_HERE)
		return;
	if (opened)
		snprintf(h->state, sizeof h->state, "not open yet"); /* until it is known why */
	if (!opened && (errnum == ENOENT || errnum == EACCES) &&
	    loop_now_ms(h->l) - u->since < HUB_USB_QUIET_MS) {
		usb_next_open(h, HUB_USB_NODE_MS); /* root's half is on its way */
		return;
	}
	if (u->why == NULL)
		u->why = strdup(why);
	u->why_at = loop_now_ms(h->l);
	usb_watch(h);
	if (u->why == NULL)
		usb_next_open(h, HUB_RETRY_MS);
}

/* The failure is one: the adapter is there. */
static void usb_tell(struct hub *h)
{
	struct usb *u = h->usb;
	char state[TEXT_MAX], text[TEXT_MAX];
	snprintf(state, sizeof state, "error: %.900s", u->why);
	snprintf(text, sizeof text, "port error: %.900s", u->why);
	free(u->why);
	u->why = NULL;
	usb_watch(h);
	bool news = !h->failed || strcmp(state, h->state) != 0;
	snprintf(h->state, sizeof h->state, "%s", state);
	h->failed = true;
	u->back = false;
	usb_next_open(h, HUB_RETRY_MS);
	if (news)
		hub_notice(h, text);
}

static void usb_tick(struct loop *l, void *arg)
{
	struct hub *h = arg;
	struct usb *u = h->usb;
	if (u->old != NULL)
		ttyline_hurry(u->old);
	if (u->tty != NULL && ttyline_stuck(u->tty))
		usb_failed(h, TTYLINE_NO_ANSWER, 0, TTYLINE_NO_ANSWER);
	if (u->why != NULL && loop_now_ms(l) - u->why_at >= HUB_USB_DOUBT_MS)
		usb_tell(h);
	usb_watch(h);
}

/* Give the open adapter the hub's line, if it has another and nobody is trying one. */
static void usb_settle(struct hub *h)
{
	struct usb *u = h->usb;
	if (!u->open || u->setting || u->trial || h->probing || line_eq(&u->line, &h->line))
		return;
	u->asked = h->line;
	u->setting = ttyline_set(u->tty, &u->asked);
}

static void usb_event(struct hub *h, enum ttyline_event ev, const char *err, int errnum)
{
	struct usb *u = h->usb;
	switch (ev) {
	case TTYLINE_OPENED:
		u->open = true;
		opened(h);
		snprintf(h->state, sizeof h->state, "open");
		if (u->back) {
			char text[TEXT_MAX];
			usb_said(h, true, text);
			for (int i = 0; i < h->nclients; i++)
				h->clients[i]->told_away = false;
			hub_notice(h, text);
		} else if (h->failed) {
			hub_notice(h, "port reopened");
		}
		h->failed = u->back = false;
		usb_settle(h); /* changed while it was being opened */
		return;
	case TTYLINE_SET: {
		bool ours = u->done == NULL && !u->probe_waits;
		if (err[0] == '\0')
			u->line = u->asked;
		if (err[0] != '\0' && ours && !h->probing && line_eq(&u->asked, &h->line)) {
			u->setting = false;
			usb_failed(h, err, errnum, NULL); /* it does not take its own back */
			return;
		}
		usb_answer(h, err[0] != '\0' ? err : NULL);
		usb_settle(h);
		return;
	}
	case TTYLINE_ROOM:
		flush_devq(h);
		return;
	case TTYLINE_FAILED:
		usb_failed(h, err, errnum, NULL);
		return;
	case TTYLINE_BROKE: /* as Go: how a break ended is told to nobody */
	case TTYLINE_NONE:
		return;
	}
}

/* A wake-up of the loop: the tty's thread may have something. */
static void usb_wake(struct loop *l, void *arg)
{
	struct hub *h = arg;
	struct usb *u = h->usb;
	if (u->old != NULL && ttyline_closed(u->old)) {
		u->old = NULL;
		usb_watch(h);
		if (h->open_after_close) {
			h->open_after_close = false;
			open_port(l, h);
		}
	}
	for (int turn = 0; turn < 8 && u->tty != NULL; turn++) {
		char err[TEXT_MAX];
		int errnum;
		enum ttyline_event ev = ttyline_next(u->tty, err, sizeof err, &errnum);
		if (ev != TTYLINE_NONE) {
			usb_event(h, ev, err, errnum);
			continue;
		}
		size_t n = ttyline_take(u->tty, read_buf, sizeof read_buf);
		if (n == 0)
			return;
		deliver(h, read_buf, n, true);
	}
	if (u->tty != NULL)
		loop_wake(l); /* the others' turn first */
}

static void usb_open(struct hub *h)
{
	struct usb *u = h->usb;
	if (u->seen != HUB_USB_HERE || u->tty != NULL || u->why != NULL)
		return;
	if (u->old != NULL) {
		h->open_after_close = true; /* usb_wake opens it */
		return;
	}
	u->line = h->line;
	u->tty = ttyline_open(h->l, h->dev, &h->line, u->sys, u->key);
	if (u->tty == NULL)
		usb_failed(h, safefile_errstr(errno), 0, NULL);
	usb_watch(h);
}

static bool usb_same(const struct hub *h, const struct hub_adapter *a)
{
	const struct usb *u = h->usb;
	return strcmp(a->dev, h->dev) == 0 && (a->key == NULL) == (u->key == NULL) &&
	       (a->key == NULL || strcmp(a->key, u->key) == 0);
}

/* From now on it is adapter a. */
static bool usb_take(struct hub *h, const struct hub_adapter *a)
{
	struct usb *u = h->usb;
	char *dev = strdup(a->dev), *sys = NULL, *key = NULL;
	if (dev == NULL || (a->key != NULL && ((sys = strdup(a->sys)) == NULL || (key = strdup(a->key)) == NULL))) {
		free(dev);
		free(sys);
		return false;
	}
	usb_close(h, NULL);
	free(h->dev);
	free(u->sys);
	free(u->key);
	h->dev = dev;
	u->sys = sys;
	u->key = key;
	return true;
}

void hub_usb_seen(struct hub *h, enum hub_usb what, const struct hub_adapter *a, int64_t look_ms)
{
	struct usb *u = h->usb;
	not_in_notify("hub_usb_seen");
	if (what == HUB_USB_HERE && !usb_same(h, a) && !usb_take(h, a))
		return; /* no memory: the next look */
	enum hub_usb was = u->seen;
	u->seen = what;
	if (!u->looked) {
		u->looked = true;
		u->back = what == HUB_USB_AWAY; /* told to whoever attaches meanwhile */
	}
	if (was == HUB_USB_AWAY && what != HUB_USB_AWAY)
		u->since = loop_now_ms(h->l);
	if (what != HUB_USB_HERE) {
		if (was == what)
			return;
		loop_timer_cancel(h->l, h->open_timer);
		h->open_timer = 0;
		h->open_after_close = false;
		free(u->why);
		u->why = NULL;
		usb_close(h, NULL);
		usb_watch(h);
		if (h->off)
			return;
		snprintf(h->state, sizeof h->state, "%s", what == HUB_USB_AWAY ? "unplugged" : "unsteady");
		if (what == HUB_USB_AWAY) {
			bool again = u->back;
			h->failed = false;
			u->back = true;
			usb_away(h, again);
		}
		return;
	}
	if (h->off)
		return;
	if (u->why != NULL && look_ms - u->why_at >= HUB_USB_THERE_MS)
		usb_tell(h);
	if (was != what)
		snprintf(h->state, sizeof h->state, "not open yet");
	if (u->tty == NULL && u->why == NULL && h->open_timer == 0 && !h->open_after_close)
		usb_next_open(h, 0);
}

struct hub *hub_new_usb(struct loop *l, int n, const char *name, const struct portcfg *cfg,
			const struct hub_hooks *hooks)
{
	struct hub *h = hub_alloc();
	if (h == NULL)
		return NULL;
	h->l = l;
	h->n = n;
	snprintf(h->name, sizeof h->name, "%s", name);
	if (hooks != NULL)
		h->hooks = *hooks;
	h->line = cfg->line;
	h->off = cfg->off;
	h->idle_min = cfg->idle_min;
	h->fd = -1;
	snprintf(h->state, sizeof h->state, "%s", h->off ? "off" : "unplugged");
	h->dev = strdup("");
	h->usb = calloc(1, sizeof *h->usb);
	h->reap_timer = loop_timer(l, HUB_REAP_MS, true, reap, h);
	if (h->dev == NULL || h->usb == NULL || h->reap_timer < 0 || loop_on_wake(l, usb_wake, h) != 0) {
		loop_timer_cancel(l, h->reap_timer);
		free(h->usb);
		free(h->dev);
		free(h);
		return NULL;
	}
	return h;
}

static int line_busy(const struct hub *h, char *err, size_t errlen)
{
	char l[SYSLABEL_LEN], text[TEXT_MAX];
	snprintf(text, sizeof text, HUB_ERR_LINE_BUSY, sys_label(h->n, l));
	return fail(err, errlen, text);
}

int hub_usb_line(struct hub *h, const struct line *line, hub_line_fn done, void *arg, char *err,
		 size_t errlen)
{
	struct usb *u = h->usb;
	if (!u->open || h->off)
		return 1;
	if (u->setting || u->trial)
		return line_busy(h, err, errlen);
	if (line_eq(line, &u->line))
		return 1;
	u->asked = *line;
	if (!ttyline_set(u->tty, line))
		return line_busy(h, err, errlen);
	u->setting = u->trial = true;
	u->done = done;
	u->done_arg = arg;
	return 0;
}

bool hub_usb_trying(const struct hub *h)
{
	return h->usb != NULL && h->usb->trial;
}

void hub_usb_line_back(struct hub *h)
{
	if (h->usb == NULL)
		return;
	h->usb->trial = false;
	h->usb->done = NULL;
	usb_settle(h);
}

/* ---- the serial port ---- */

static void ready_tick(struct loop *l, void *arg);

/* A break is on, or DTR down, or the device is not ready for it: typing waits. */
static bool line_held(struct hub *h)
{
	if (h->break_timer != 0 || h->dtr_timer != 0)
		return true;
	if (h->fd < 0 || !h->demand || h->device.ready == NULL || h->device.ready(h->device.arg))
		return false;
	if (h->ready_timer == 0 && (h->ready_timer = loop_timer(h->l, READY_LOOK_MS, true, ready_tick, h)) < 0)
		h->ready_timer = 0; /* no memory: looked at again when it writes, or at the next key */
	return true;
}

static void watch(struct hub *h, bool out)
{
	if (h->usb != NULL)
		return; /* TTYLINE_ROOM */
	out = (out || q_len(&h->devq) > 0) && !line_held(h);
	loop_mod_fd(h->l, h->fd, (short)(POLLIN | (out ? POLLOUT : 0)));
}

/* What was typed while the device was not ready goes to it once it is. */
static void ready_tick(struct loop *l, void *arg)
{
	struct hub *h = arg;
	if (h->fd >= 0 && !h->device.ready(h->device.arg))
		return;
	loop_timer_cancel(l, h->ready_timer);
	h->ready_timer = 0;
	if (h->fd >= 0)
		watch(h, h->room_wanted);
}

static void close_port(struct hub *h)
{
	if (h->usb != NULL)
		usb_close(h, NULL);
	if (h->fd < 0)
		return;
	if (h->demand) {
		device_back(h, false);
		return;
	}
	if (h->break_timer != 0) {
		loop_timer_cancel(h->l, h->break_timer);
		h->break_timer = 0;
		(void)serial_break(h->fd, false);
	}
	loop_timer_cancel(h->l, h->dtr_timer); /* the close leaves DTR down, the next open raises it */
	h->dtr_timer = 0;
	if (h->probing && h->opens == h->probe_open) /* not left at a trial speed */
		(void)serial_apply(h->fd, h->dev, &h->line, NULL, 0);
	loop_del_fd(h->l, h->fd);
	/* Not waited for (Go's `go p.Close()`): a close can wait up to 30 s for the output
	 * to drain. The port is opened again only once it is done. */
	h->closing = serial_close_bg(h->fd, h->l);
	h->fd = -1;
	q_free(&h->devq);
	room_for_all(h); /* typing is ignored now: nobody need wait */
}

/* The open port failed: closed, told, and opened again in HUB_RETRY_MS. */
static void port_failed(struct hub *h, const char *why)
{
	if (h->demand) { /* the client's end: its owner says why, once it knows */
		device_back(h, true);
		return;
	}
	if (h->usb != NULL) {
		usb_failed(h, why, 0, NULL);
		return;
	}
	close_port(h);
	snprintf(h->state, sizeof h->state, "error: %s", why);
	char text[TEXT_MAX];
	snprintf(text, sizeof text, "port error: %s", why);
	hub_notice(h, text);
	h->failed = true;
	loop_timer_cancel(h->l, h->open_timer);
	h->open_timer = loop_timer(h->l, HUB_RETRY_MS, false, open_port, h);
}

/* Send what waits for the device, as much as it takes now. */
static void flush_devq(struct hub *h)
{
	if (line_held(h)) {
		watch(h, false);
		return;
	}
	while (q_len(&h->devq) > 0) {
		ssize_t w = put(h, h->devq.p + h->devq.head, q_len(&h->devq));
		if (w > 0) {
			h->bytes_out += (uint64_t)w;
			q_consumed(&h->devq, (size_t)w);
			continue;
		}
		if (w < 0 && (errno == EAGAIN || errno == EINTR))
			break;
		char why[TEXT_MAX];
		snprintf(why, sizeof why, "write %s: %s", h->dev,
			 safefile_errstr(w < 0 ? errno : EIO));
		port_failed(h, why);
		return;
	}
	watch(h, false);
	if (q_len(&h->devq) == 0)
		room_for_all(h);
}

static void on_device(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)fd;
	struct hub *h = arg;
	if (revents & POLLOUT) {
		flush_devq(h);
		if (h->fd < 0)
			return;
	}
	if (!(revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)))
		return;
	ssize_t n = read(h->fd, read_buf, sizeof read_buf);
	if (n > 0) {
		if (h->demand && h->device.data != NULL)
			h->device.data(h->device.arg);
		if (h->demand && q_len(&h->devq) > 0)
			watch(h, false); /* (it may be ready now) */
		deliver(h, read_buf, (size_t)n, true);
		return;
	}
	char why[TEXT_MAX];
	if (n == 0) {
		snprintf(why, sizeof why, "EOF"); /* Go's io.EOF */
	} else if (errno == EAGAIN || errno == EINTR) {
		if (!(revents & (POLLERR | POLLHUP | POLLNVAL)))
			return;
		/* told of a failure that read does not show: not to be polled for ever */
		snprintf(why, sizeof why, "read %s: %s", h->dev, safefile_errstr(EIO));
	} else {
		snprintf(why, sizeof why, "read %s: %s", h->dev, safefile_errstr(errno));
	}
	port_failed(h, why);
}

/* Go's Run, one attempt: open at the default line, as port.OpenSerial(dev, port.Default),
 * then give it the hub's settings if they differ. */
static void open_port(struct loop *l, void *arg)
{
	(void)l;
	struct hub *h = arg;
	h->open_timer = 0;
	if (h->off || h->fd >= 0)
		return;
	if (h->usb != NULL) {
		usb_open(h);
		return;
	}
	if (h->demand) {
		open_device(h);
		return;
	}
	if (h->closing != NULL) {
		if (!serial_closed(h->closing)) {
			h->open_after_close = true; /* on_wake opens it */
			return;
		}
		h->closing = NULL;
	}
	/* The error texts are short (a device path and strerror): "%.900s" keeps every snprintf
	 * below provably within its buffer, which GCC's format-truncation check wants at every
	 * optimisation level (-Werror). */
	char err[TEXT_MAX] = "";
	int fd = serial_open(h->dev, &line_default, err, sizeof err);
	if (fd >= 0 && !line_eq(&h->line, &line_default)) {
		char e2[TEXT_MAX] = "", s[32];
		if (serial_apply(fd, h->dev, &h->line, e2, sizeof e2) != 0) {
			serial_close(fd);
			fd = -1;
			line_short(&h->line, s);
			snprintf(err, sizeof err, "settings %s: %.900s", s, e2);
		}
	}
	if (fd >= 0 && loop_add_fd(h->l, fd, POLLIN, on_device, h) != 0) {
		serial_close(fd);
		fd = -1;
		snprintf(err, sizeof err, "%s", safefile_errstr(ENOMEM));
	}
	if (fd < 0) {
		snprintf(h->state, sizeof h->state, "error: %.900s", err);
		if (!h->failed) {
			char text[TEXT_MAX];
			snprintf(text, sizeof text, "port error: %.900s", err);
			hub_notice(h, text);
			h->failed = true;
		}
		h->open_timer = loop_timer(h->l, HUB_RETRY_MS, false, open_port, h);
		return;
	}
	h->fd = fd;
	opened(h);
	snprintf(h->state, sizeof h->state, "open");
	if (h->failed) {
		hub_notice(h, "port reopened");
		h->failed = false;
	}
}

/* A wake-up: the device's close may have finished, and an open may wait for it. */
static void on_wake(struct loop *l, void *arg)
{
	struct hub *h = arg;
	if (h->closing == NULL || !serial_closed(h->closing))
		return;
	h->closing = NULL;
	if (h->open_after_close) {
		h->open_after_close = false;
		open_port(l, h);
	}
}

/* Go's Reap: the sessions nobody typed in for the port's idle time end. */
static void reap(struct loop *l, void *arg)
{
	struct hub *h = arg;
	if (h->idle_min <= 0)
		return;
	int64_t idle = (int64_t)h->idle_min * 60000, now = loop_now_ms(l);
	char d[40];
	go_duration(idle * 1000000, d);
	struct client *gone[HUB_MAX_CLIENTS];
	int ngone = 0, k = 0;
	for (int i = 0; i < h->nclients; i++) {
		struct client *c = h->clients[i];
		if (now - c->typed >= idle) {
			gone[ngone++] = c;
			eventf(h, "idle: %s (%s), no typing for %s", c->user, c->via, d);
			continue;
		}
		h->clients[k++] = c;
	}
	h->nclients = k;
	char text[96];
	snprintf(text, sizeof text, "disconnected: no typing for %s", d);
	end_clients(gone, ngone, CLIENT_IDLE, text);
}

static void break_end(struct loop *l, void *arg)
{
	(void)l;
	struct hub *h = arg;
	h->break_timer = 0;
	if (h->fd < 0)
		return;
	if (!h->demand)
		(void)serial_break(h->fd, false);
	/* POLLOUT again if a CLIENT_ROOM is owed (hub_write ran out of memory during the
	 * break): the next drain tells it */
	watch(h, h->room_wanted);
}

/* ---- the API ---- */

struct hub *hub_new(struct loop *l, int n, const char *dev, const struct portcfg *cfg,
		    const struct hub_hooks *hooks)
{
	struct hub *h = hub_alloc();
	if (h == NULL)
		return NULL;
	h->dev = strdup(dev);
	if (h->dev == NULL) {
		free(h);
		return NULL;
	}
	h->l = l;
	h->n = n;
	snprintf(h->name, sizeof h->name, "port-%02d", n);
	if (hooks != NULL)
		h->hooks = *hooks;
	h->line = cfg->line;
	h->off = cfg->off;
	h->idle_min = cfg->idle_min;
	h->fd = -1;
	snprintf(h->state, sizeof h->state, "%s", h->off ? "off" : "not open yet");
	h->reap_timer = loop_timer(l, HUB_REAP_MS, true, reap, h);
	if (!h->off)
		h->open_timer = loop_timer(l, 0, false, open_port, h);
	if (h->reap_timer < 0 || h->open_timer < 0 || loop_on_wake(l, on_wake, h) != 0) {
		loop_timer_cancel(l, h->reap_timer);
		loop_timer_cancel(l, h->open_timer);
		free(h->dev);
		free(h);
		return NULL;
	}
	return h;
}

struct hub *hub_new_demand(struct loop *l, int n, const char *name, const struct hub_device *device,
			   long close_idle_ms, long retry_ms, const struct hub_hooks *hooks)
{
	struct hub *h = hub_alloc();
	if (h == NULL)
		return NULL;
	h->l = l;
	h->n = n;
	snprintf(h->name, sizeof h->name, "%s", name);
	if (hooks != NULL)
		h->hooks = *hooks;
	h->line = line_default;
	h->fd = -1;
	h->demand = true;
	h->device = *device;
	h->close_idle_ms = close_idle_ms;
	h->retry_ms = retry_ms;
	snprintf(h->state, sizeof h->state, "not connected");
	h->dev = strdup(name);
	h->reap_timer = loop_timer(l, HUB_REAP_MS, true, reap, h);
	if (h->dev == NULL || h->reap_timer < 0) {
		loop_timer_cancel(l, h->reap_timer);
		free(h->dev);
		free(h);
		return NULL;
	}
	return h;
}

static atomic_int sessions; /* the clients handed out and not yet freed */

int hub_sessions(void)
{
	return atomic_load(&sessions);
}

static void client_free(struct client *c)
{
	if (c->id != 0)
		atomic_fetch_sub(&sessions, 1);
	q_free(&c->q);
	free(c->user);
	free(c->via);
	free(c);
}

void hub_free(struct hub *h)
{
	if (h == NULL)
		return;
	not_in_notify("hub_free");
	if (h->in_room) {
		fprintf(stderr, "hub: hub_free called from a CLIENT_ROOM notification of its hub\n");
		abort();
	}
	if (h->probing)
		h->probe.closing(h->probe.arg);
	loop_timer_cancel(h->l, h->open_timer);
	loop_timer_cancel(h->l, h->reap_timer);
	loop_timer_cancel(h->l, h->room_timer);
	if (h->usb != NULL)
		loop_off_wake(h->l, usb_wake, h);
	else if (!h->demand)
		loop_off_wake(h->l, on_wake, h);
	h->room_wanted = false;
	close_port(h);
	if (h->usb != NULL) {
		loop_timer_cancel(h->l, h->usb->tick);
		ttyline_abandon(h->usb->old);
		free(h->usb->why);
		free(h->usb->sys);
		free(h->usb->key);
		free(h->usb);
		h->usb = NULL;
	}
	serial_close_abandon(h->closing);
	/* The clients still attached end (CLIENT_CLOSED), out of the hub, and their owners are
	 * told; then they are the owners', as every ended client, for hub_detach (there, or
	 * after). */
	struct client *gone[HUB_MAX_CLIENTS];
	int n = h->nclients;
	memcpy(gone, h->clients, sizeof gone);
	h->nclients = 0;
	end_clients(gone, n, CLIENT_CLOSED, NULL);
	free(h->sb);
	free(h->dev);
	free(h->want_by);
	free(h);
}

void hub_set_hooks(struct hub *h, const struct hub_hooks *hooks)
{
	if (hooks != NULL)
		h->hooks = *hooks;
	else
		h->hooks = (struct hub_hooks){0};
}

const char *hub_name(const struct hub *h)
{
	return h->name;
}

int hub_attach(struct hub *h, const char *user, const char *via, bool watching,
	       struct client **out, char *err, size_t errlen)
{
	*out = NULL;
	not_in_notify("hub_attach");
	if (h->off)
		return fail(err, errlen, HUB_ERR_OFF);
	if (h->nclients >= HUB_MAX_CLIENTS)
		return fail(err, errlen, HUB_ERR_FULL);
	struct client *c = calloc(1, sizeof *c);
	if (c == NULL || (c->user = strdup(user)) == NULL || (c->via = strdup(via)) == NULL)
		goto oom;
	/* the scrollback, oldest first */
	if (h->sb_len > 0) {
		size_t start = (h->sb_next + HUB_SCROLLBACK - h->sb_len) % HUB_SCROLLBACK;
		size_t first = HUB_SCROLLBACK - start;
		if (first > h->sb_len)
			first = h->sb_len;
		if (q_add(&c->q, h->sb + start, first) != 0 ||
		    q_add(&c->q, h->sb, h->sb_len - first) != 0)
			goto oom;
	}
	const char *greeting = greeting_of(h);
	if (greeting != NULL && (q_add(&c->q, (const unsigned char *)GREETING_START, sizeof GREETING_START - 1) != 0 ||
				 q_add(&c->q, (const unsigned char *)greeting, strlen(greeting)) != 0 ||
				 q_add(&c->q, (const unsigned char *)"]\r\n", 3) != 0))
		goto oom;
	c->hub = h;
	c->id = ++h->next_id;
	atomic_fetch_add(&sessions, 1);
	c->watching = watching;
	struct timespec ts;
	loop_wall(h->l, &ts);
	c->since = ts.tv_sec;
	c->typed = loop_now_ms(h->l);
	h->clients[h->nclients++] = c;
	eventf(h, "attached: %s (%s)", user, via);
	want(h, user, via);
	if (h->usb != NULL && h->usb->seen == HUB_USB_AWAY) {
		char text[TEXT_MAX];
		usb_said(h, false, text);
		c->told_away = client_told(c, text);
	}
	*out = c;
	return 0;
oom:
	if (c != NULL)
		client_free(c);
	errno = ENOMEM;
	return fail(err, errlen, safefile_errstr(ENOMEM));
}

void hub_detach(struct client *c)
{
	if (c == NULL)
		return;
	if (notify_depth > 0 && c != notify_current)
		not_in_notify("hub_detach (of a client other than the one told)");
	struct hub *h = c->hub;
	if (h != NULL && unlist(h, c))
		eventf(h, "left: %s (%s)", c->user, c->via);
	c->hub = NULL;
	if (notify_depth > 0) { /* its own notify function: freed when that returns */
		c->free_after_notify = true;
		return;
	}
	client_free(c);
}

/* Send len bytes to the open port, whole: hub_write's returns. */
static long device_write(struct hub *h, const void *data, size_t len)
{
	size_t waiting = q_len(&h->devq);
	if (waiting > 0 && waiting + len > HUB_DEVQ_MAX) {
		h->room_wanted = true;
		return 0;
	}
	const unsigned char *d = data;
	size_t sent = 0;
	if (waiting == 0 && !line_held(h)) {
		ssize_t w = put(h, d, len);
		if (w > 0) {
			sent = (size_t)w;
			h->bytes_out += (uint64_t)w;
		} else if (w < 0 && errno != EAGAIN && errno != EINTR) {
			char why[TEXT_MAX];
			snprintf(why, sizeof why, "write %s: %s", h->dev, safefile_errstr(errno));
			port_failed(h, why);
			return (long)len; /* the port is not open now: ignored */
		}
	}
	if (sent < len) {
		if (q_add(&h->devq, d + sent, len - sent) != 0) {
			if (sent > 0)
				return (long)len; /* cannot happen whole: as a device that lost it */
			/* no memory now: CLIENT_ROOM after the next POLLOUT */
			h->room_wanted = true;
			watch(h, true);
			return 0;
		}
		watch(h, false);
	}
	return (long)len;
}

long hub_write(struct client *c, const void *data, size_t len)
{
	not_in_notify("hub_write");
	if (c->end != CLIENT_LIVE || c->hub == NULL)
		return -1;
	struct hub *h = c->hub;
	if (c->watching)
		return (long)len;
	c->typed = loop_now_ms(h->l);
	if (h->fd < 0)
		want(h, c->user, c->via); /* on demand: opened again, what was typed not sent */
	if (!hub_is_open(h) || len == 0 || h->probing) /* probing: it would go out as garbage */
		return (long)len;
	if (h->hooks.typed != NULL)
		h->hooks.typed(h->hooks.arg, h->n, data, len);
	return device_write(h, data, len);
}

/* ---- trying speeds ---- */

static bool probe_port(const struct hub *h)
{
	return h->probing && hub_is_open(h) && h->opens == h->probe_open;
}

int hub_probe_begin(struct hub *h, const struct hub_probe *p, char *err, size_t errlen)
{
	if (!hub_is_open(h))
		return fail(err, errlen, HUB_ERR_NOT_OPEN);
	if (h->probing)
		return fail(err, errlen, HUB_ERR_BUSY);
	if (h->usb != NULL && (h->usb->setting || h->usb->trial))
		return line_busy(h, err, errlen);
	h->probing = true;
	h->probe_open = h->opens;
	h->probe = *p;
	return 0;
}

int hub_probe_line(struct hub *h, const struct line *l, char *err, size_t errlen)
{
	if (!probe_port(h))
		return fail(err, errlen, HUB_ERR_NOT_OPEN);
	if (h->usb != NULL) {
		if (!ttyline_set(h->usb->tty, l))
			return line_busy(h, err, errlen);
		h->usb->asked = *l;
		h->usb->setting = h->usb->probe_waits = true;
		return 1;
	}
	return serial_apply(h->fd, h->dev, l, err, errlen);
}

int hub_probe_send(struct hub *h, const void *data, size_t len)
{
	not_in_notify("hub_probe_send");
	if (!probe_port(h))
		return -1;
	long r = device_write(h, data, len);
	return !probe_port(h) ? -1 : r > 0;
}

int hub_probe_sent(struct hub *h)
{
	return !probe_port(h) ? -1 : q_len(&h->devq) == 0 && (h->usb == NULL || ttyline_sent(h->usb->tty));
}

int hub_probe_end(struct hub *h, char *err, size_t errlen)
{
	bool open = probe_port(h);
	h->probing = false;
	if (h->usb != NULL) {
		h->usb->probe_waits = false;
		usb_settle(h);
		return 0;
	}
	return open ? serial_apply(h->fd, h->dev, &h->line, err, errlen) : 0;
}

int hub_disconnect(struct hub *h, unsigned id, const char *by)
{
	not_in_notify("hub_disconnect");
	struct client *c = NULL;
	for (int i = 0; i < h->nclients; i++)
		if (h->clients[i]->id == id)
			c = h->clients[i];
	if (c == NULL)
		return -1;
	unlist(h, c);
	eventf(h, "disconnected: %s (%s), by %s", c->user, c->via, by);
	char text[TEXT_MAX];
	snprintf(text, sizeof text, "disconnected by %s", by);
	end_clients(&c, 1, CLIENT_DISCONNECTED, text);
	return 0;
}

/* The port is off from now on: closed, every session on it ended after text ("": none). */
static void turn_off(struct hub *h, const char *text)
{
	struct client *gone[HUB_MAX_CLIENTS];
	int ngone = h->nclients;
	h->off = true;
	memcpy(gone, h->clients, sizeof gone);
	h->nclients = 0;
	close_port(h); /* not waited for */
	loop_timer_cancel(h->l, h->open_timer);
	h->open_timer = 0;
	h->open_after_close = false;
	h->want = h->ending = h->resting = false;
	if (h->usb != NULL) {
		free(h->usb->why);
		h->usb->why = NULL;
		h->usb->back = false;
		h->failed = false;
		usb_watch(h);
	}
	snprintf(h->state, sizeof h->state, "off");
	if (text[0] != '\0')
		eventf(h, "%s", text);
	for (int i = 0; i < ngone; i++)
		eventf(h, "left: %s (%s)", gone[i]->user, gone[i]->via);
	end_clients(gone, ngone, CLIENT_OFF, text[0] != '\0' ? text : NULL);
}

void hub_remove(struct hub *h, const char *text)
{
	not_in_notify("hub_remove");
	if (!h->off)
		turn_off(h, text);
}

void hub_set_idle(struct hub *h, int idle_min)
{
	h->idle_min = idle_min;
}

const char *hub_wanted_by(const struct hub *h)
{
	return h->want_by != NULL ? h->want_by : "";
}

bool hub_mothership(const struct hub *h)
{
	for (int i = 0; i < h->nclients; i++)
		if (strncmp(h->clients[i]->via, HUB_VIA_MOTHERSHIP, sizeof HUB_VIA_MOTHERSHIP - 1) != 0)
			return false;
	return h->nclients > 0 || strstr(hub_wanted_by(h), " (" HUB_VIA_MOTHERSHIP) != NULL;
}

int hub_configure(struct hub *h, const struct portcfg *cfg, const char *by, char *err,
		  size_t errlen)
{
	not_in_notify("hub_configure");
	if (line_validate(&cfg->line, err, errlen) != 0)
		return -1;
	bool was_off = h->off, off = cfg->off;
	char text[TEXT_MAX] = "";
	if (by != NULL) {
		if (off && !was_off) {
			snprintf(text, sizeof text, "port turned off by %s", by);
		} else if (!off && !line_eq(&cfg->line, &h->line)) {
			char s[32];
			line_short(&cfg->line, s);
			snprintf(text, sizeof text, "port settings: %s, by %s", s, by);
		}
	}
	if (!off && h->fd >= 0 && !line_eq(&cfg->line, &h->line) &&
	    serial_apply(h->fd, h->dev, &cfg->line, err, errlen) != 0)
		return -1;
	h->line = cfg->line;
	h->off = off;
	h->idle_min = cfg->idle_min;
	if (off && !was_off) {
		turn_off(h, text);
		return 0;
	}
	if (h->usb != NULL) {
		h->usb->trial = false;
		usb_settle(h); /* nothing to do after hub_usb_line */
	}
	if (!off && was_off && h->usb != NULL) {
		static const char *const states[] = {"unplugged", "unsteady", "not open yet"};
		snprintf(h->state, sizeof h->state, "%s", states[h->usb->seen]);
		h->usb->back = h->usb->seen == HUB_USB_AWAY;
		if (h->usb->seen == HUB_USB_HERE)
			usb_next_open(h, 0);
	} else if (!off && was_off) {
		snprintf(h->state, sizeof h->state, "not open yet");
		loop_timer_cancel(h->l, h->open_timer);
		h->open_timer = loop_timer(h->l, 0, false, open_port, h);
	}
	if (text[0] != '\0' && !off)
		hub_notice(h, text);
	return 0;
}

/* The line's own break, or the device's. */
static int send_break(struct hub *h, char *err, size_t errlen)
{
	if (!hub_is_open(h))
		return fail(err, errlen, HUB_ERR_NOT_OPEN);
	if (h->demand)
		return h->device.brk != NULL ? h->device.brk(h->device.arg, err, errlen) : fail(err, errlen, HUB_ERR_NOT_SERIAL);
	if (h->usb != NULL) {
		ttyline_break(h->usb->tty);
		return 0;
	}
	if (h->break_timer == 0) {
		if (serial_break(h->fd, true) != 0)
			return fail(err, errlen, safefile_errstr(errno));
	} else {
		loop_timer_cancel(h->l, h->break_timer);
	}
	h->break_timer = loop_timer(h->l, SERIAL_BREAK_MS, false, break_end, h);
	if (h->break_timer < 0) { /* no memory for the timer: end the break now */
		h->break_timer = 0;
		(void)serial_break(h->fd, false);
		return fail(err, errlen, safefile_errstr(ENOMEM));
	}
	watch(h, false); /* typing waits */
	return 0;
}

static void signal_on(struct hub *h, int64_t ms)
{
	if (loop_now_ms(h->l) + ms > h->signal_end)
		h->signal_end = loop_now_ms(h->l) + ms;
}

bool hub_signalling(const struct hub *h)
{
	return loop_now_ms(h->l) < h->signal_end;
}

int hub_break(struct hub *h, char *err, size_t errlen)
{
	not_in_notify("hub_break");
	int rc = send_break(h, err, errlen);
	if (rc == 0)
		signal_on(h, SERIAL_BREAK_MS);
	return rc;
}

static void dtr_end(struct loop *l, void *arg)
{
	(void)l;
	struct hub *h = arg;
	h->dtr_timer = 0;
	if (h->fd < 0)
		return;
	(void)serial_dtr(h->fd, true);
	watch(h, h->room_wanted); /* as break_end */
}

int hub_dtr(struct hub *h, const char *by, char *err, size_t errlen)
{
	not_in_notify("hub_dtr");
	if (!hub_is_open(h))
		return fail(err, errlen, HUB_ERR_NOT_OPEN);
	if (h->demand || !serial_has_dtr(h->dev))
		return fail(err, errlen, HUB_ERR_NO_DTR);
	if (h->usb != NULL) {
		ttyline_dtr(h->usb->tty);
	} else {
		if (h->dtr_timer == 0 && serial_dtr(h->fd, false) != 0)
			return fail(err, errlen, safefile_errstr(errno));
		loop_timer_cancel(h->l, h->dtr_timer);
		h->dtr_timer = loop_timer(h->l, SERIAL_DTR_MS, false, dtr_end, h);
		if (h->dtr_timer < 0) {
			h->dtr_timer = 0;
			(void)serial_dtr(h->fd, true);
			return fail(err, errlen, safefile_errstr(ENOMEM));
		}
		watch(h, false);
	}
	signal_on(h, SERIAL_DTR_MS);
	if (by != NULL) {
		char text[TEXT_MAX];
		snprintf(text, sizeof text, "DTR dropped by %.900s", by);
		hub_notice(h, text);
	}
	return 0;
}

int hub_sysrq(struct hub *h, char letter, const char *by, char *err, size_t errlen)
{
	not_in_notify("hub_sysrq");
	if (!hub_is_open(h))
		return fail(err, errlen, HUB_ERR_NOT_OPEN);
	if (h->probing) /* it would go out at a trial speed */
		return fail(err, errlen, HUB_ERR_BUSY);
	if (hub_signalling(h) || line_held(h) || q_len(&h->devq) > 0 ||
	    (h->usb != NULL ? !ttyline_quiet(h->usb->tty) : !h->demand && serial_sending(h->fd)))
		return 1;
	if (hub_break(h, err, errlen) != 0)
		return -1;
	if (h->demand) { /* the client is to send its break before it reads the letter */
		h->break_timer = loop_timer(h->l, SERIAL_BREAK_MS, false, break_end, h);
		if (h->break_timer < 0)
			h->break_timer = 0;
	}
	/* the first in the queue: what is typed from now on comes after it */
	if (device_write(h, &letter, 1) != 1)
		return fail(err, errlen, safefile_errstr(ENOMEM));
	if (by != NULL) {
		char text[TEXT_MAX];
		snprintf(text, sizeof text, "SysRq %c sent by %.900s", letter, by);
		hub_notice(h, text);
	}
	return 0;
}

int hub_list(struct hub *h, struct hub_presence out[HUB_MAX_CLIENTS])
{
	int64_t now = loop_now_ms(h->l);
	for (int i = 0; i < h->nclients; i++) {
		struct client *c = h->clients[i];
		out[i] = (struct hub_presence){.id = c->id, .user = c->user, .via = c->via,
					       .since = c->since,
					       .idle_s = (long long)((now - c->typed) / 1000)};
	}
	return h->nclients;
}

void hub_info(struct hub *h, struct hub_info *out)
{
	*out = (struct hub_info){.state = h->state, .off = h->off, .line = h->line,
				 .bytes_in = h->bytes_in, .bytes_out = h->bytes_out,
				 .last_in = h->last_in, .attached = h->nclients,
				 .closing = h->closing != NULL || (h->usb != NULL && h->usb->old != NULL)};
	if (h->usb != NULL) {
		if (h->usb->open)
			ttyline_modem(h->usb->tty, &out->cts, &out->dsr);
		return;
	}
	if (h->demand)
		out->cts = out->dsr = h->fd >= 0;
	else if (h->fd >= 0)
		(void)serial_modem(h->fd, &out->cts, &out->dsr);
}

int hub_device_fd(const struct hub *h)
{
	return h->fd;
}

void client_set_notify(struct client *c, client_notify_fn fn, void *arg)
{
	c->notify = fn;
	c->notify_arg = arg;
}

size_t client_peek(struct client *c, const void **data)
{
	*data = c->q.p != NULL ? c->q.p + c->q.head : (const void *)"";
	return q_len(&c->q);
}

void client_consumed(struct client *c, size_t n)
{
	q_consumed(&c->q, n);
}

enum client_end client_end(const struct client *c)
{
	return c->end;
}

const char *client_reason(const struct client *c)
{
	switch (c->end) {
	case CLIENT_TOO_SLOW: return HUB_ERR_TOO_SLOW;
	case CLIENT_OFF: return HUB_ERR_OFF;
	case CLIENT_DISCONNECTED: return HUB_ERR_DISCONNECTED;
	case CLIENT_IDLE: return HUB_ERR_IDLE;
	case CLIENT_CLOSED: return HUB_ERR_CLOSED;
	case CLIENT_LIVE: break;
	}
	return "";
}

unsigned client_id(const struct client *c)
{
	return c->id;
}
