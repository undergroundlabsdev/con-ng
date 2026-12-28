/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portlog: see portlog.h. Go's portlog.Log (one goroutine and one channel a port) becomes
 * one writer thread and a queue a port, all under one lock that is held only to put an item
 * in or take one out, never during file I/O:
 *
 *   - a queue is a ring of item records and a ring of bytes. The caller copies an item's
 *     bytes into the free part of the byte ring; the writer reads the bytes of the item at
 *     the head in place, without the lock (the caller never writes there until the writer
 *     gives the space back), and then gives them back;
 *   - each port has an epoch, moved on by portlog_set_off(true): items carry the epoch they
 *     were queued in, and the writer ends the port's log (Go's Close) when it meets an item
 *     of a newer epoch, or when the port is off and its queue empty;
 *   - the writer's own state for each port (file, day, line in progress, failure time) is
 *     touched by the writer only.
 */
#include "portlog.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include "safefile.h"
#include "syslabel.h"
#include "sysproc.h"

#define TMPFS_ID 0x01021994 /* statfs: linux/magic.h */
#define DAY_LEN 40 /* "YYYY-MM-DD", and room for any int the calendar gives */

enum { ITEM_DATA, ITEM_EVENT };

struct item {
	unsigned char kind;
	unsigned epoch;
	int64_t at_ms; /* CLOCK_REALTIME */
	size_t len;    /* its bytes, from the byte ring's head */
};

/* Shared between the callers and the writer, under pl->mu. */
struct queue {
	struct item items[PORTLOG_QUEUE_ITEMS];
	int ihead, icount;
	unsigned char *bytes; /* PORTLOG_QUEUE_BYTES */
	size_t bhead, bused;
	bool off;
	unsigned epoch;
	unsigned ended;                    /* the epoch the writer is at */
	unsigned long long dropped;        /* this epoch's, not yet told */
	unsigned long long closing_dropped; /* the ended epochs', for their end */
	bool stopped, untold;               /* a system's: for the day of stop_ms; not yet asked for */
	int64_t stop_ms;
	int stop_mib;
};

/* The writer's own. */
struct pw {
	int fd; /* -1: no file open */
	char day[DAY_LEN];
	off_t size;  /* the file's, and what it may be (0: any) */
	off_t limit;
	off_t most;    /* what may be written in this day (0: any), and what was */
	off_t written;
	bool ended_nl; /* the last byte written ended a line */
	bool stopped;  /* that was reached: nothing more today */
	off_t events;  /* but events, this much of them so far */
	bool few;      /* one of those is being written */
	bool line_start;
	bool broken;
	int64_t broken_ms;
	int why;    /* errno of that; 0: no log storage there */
	bool dirty; /* the buffer has something of the device's */
	atomic_int lost; /* errno: the last of what the device sent is not in the file; 0: it is */
	unsigned epoch;
};

struct onelog {
	struct queue q;
	struct pw w;
	/* at the service's end (portlog_ending) */
	int unsaved;      /* w.lost; under mu */
	int kept;         /* the file written last, to be written through (-1: none); the writer's */
	atomic_bool open; /* there is a file, w.fd or kept */
	atomic_bool busy; /* the writer has something of it in hand */
};

struct portlog {
	char *dir;
	int nports;  /* the logs: the serial ports', the systems' (SYS_MAX), the USB consoles' */
	int nbase;   /* without the USB consoles' */
	int nserial;
	int64_t max_bytes;
	struct portlog_opts o;
	pthread_t th;
	pthread_mutex_t mu;
	pthread_cond_t work;   /* the writer waits on it */
	pthread_cond_t synced; /* portlog_sync waits on it */
	pthread_cond_t ended;  /* portlog_end waits on it */
	bool stopping, over;   /* over: the writer has come to its end */
	atomic_bool ending, left; /* left: nobody waits for the writer any more, nor is to be told anything */
	unsigned long long sync_req, sync_done;
	void (*on_stop)(void *arg);
	void *on_stop_arg;
	struct onelog *logs; /* [nbase] */
	/* a USB console's, made when its log is first turned on, and there until the end */
	_Atomic(struct onelog *) usb[USB_MAX];

	/* the writer's */
	int64_t next_trim_ms; /* CLOCK_MONOTONIC */
	int cuts, calm;       /* in RAM: how often the limits are cut; rounds with room again */
	int64_t low_ms;       /* since when every look found too little (CLOCK_MONOTONIC), 0 not */
	int64_t kept;         /* what all logs took after the last trim */
	bool given;           /* in RAM: today's files brought down for people's sessions */
	int given_calm;       /* rounds with room to take that back */
	int64_t wanted_ms;    /* since when every look found too little for them, 0 not */
	char day[DAY_LEN];    /* the newest day a file was opened for */
	int64_t next_look_ms; /* CLOCK_MONOTONIC: the storage looked at again */
	bool have_storage;
	dev_t sdev; /* the storage folder as last seen */
	ino_t sino;
	int64_t storage_max; /* its own limit in bytes; 0: max_bytes */
	unsigned char buf[PORTLOG_BUF];
	size_t blen;
};

#define LOST_SLOW (-1) /* in place of an errno: not known to be written */
#define DROPPED_FMT "the log could not keep up: %llu bytes dropped"

/* ---- the clock ---- */

static int64_t now_ms(const struct portlog *pl, clockid_t id)
{
	struct timespec ts = {0, 0};
	if (pl->o.clock != NULL && pl->o.clock->now != NULL)
		pl->o.clock->now(pl->o.clock->arg, id, &ts);
	else
		clock_gettime(id, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void utc(int64_t ms, struct tm *tm)
{
	int64_t s = ms / 1000;
	if (ms % 1000 < 0)
		s--;
	time_t t = (time_t)s;
	if (gmtime_r(&t, tm) == NULL)
		memset(tm, 0, sizeof *tm); /* a time past the calendar's: 1900-01-00 */
}

static void day_name(int64_t ms, char out[DAY_LEN])
{
	struct tm tm;
	utc(ms, &tm);
	if (snprintf(out, DAY_LEN, "%04d-%02d-%02d", tm.tm_year + 1900, tm.tm_mon + 1,
		     tm.tm_mday) >= DAY_LEN)
		out[0] = '\0';
}

/* The number of the port whose log is p. */
static int port_of(const struct portlog *pl, int p)
{
	return sys_slot_port(p, pl->nserial);
}

/* Log p; NULL for a USB console's that was never on. */
static struct onelog *log_of(const struct portlog *pl, int p)
{
	return p < pl->nbase ? &pl->logs[p] : atomic_load(&((struct portlog *)pl)->usb[p - pl->nbase]);
}

static bool is_system(const struct portlog *pl, int p)
{
	return p >= pl->nserial && p < pl->nbase;
}

/* ---- the callers' side ---- */

static struct queue *queue_of(struct portlog *pl, int port)
{
	if (pl == NULL || port < 1 || (port > pl->nserial && !sys_is(port) && !usb_is(port)))
		return NULL;
	struct onelog *o = log_of(pl, sys_slot(port, pl->nserial));
	return o != NULL ? &o->q : NULL;
}

/* Put an item of len bytes from data in port's queue (pl->mu held); false if it does not
 * fit. */
static bool put_item(struct portlog *pl, struct queue *q, int kind, const void *data,
		     size_t len, int64_t at_ms)
{
	if (q->icount == PORTLOG_QUEUE_ITEMS || PORTLOG_QUEUE_BYTES - q->bused < len)
		return false;
	size_t tail = (q->bhead + q->bused) % PORTLOG_QUEUE_BYTES;
	size_t first = PORTLOG_QUEUE_BYTES - tail;
	if (first > len)
		first = len;
	memcpy(q->bytes + tail, data, first);
	memcpy(q->bytes, (const unsigned char *)data + first, len - first);
	q->bused += len;
	struct item *it = &q->items[(q->ihead + q->icount) % PORTLOG_QUEUE_ITEMS];
	*it = (struct item){.kind = (unsigned char)kind, .epoch = q->epoch, .at_ms = at_ms,
			    .len = len};
	q->icount++;
	pthread_cond_signal(&pl->work);
	return true;
}

void portlog_data(struct portlog *pl, int port, const void *data, size_t len)
{
	struct queue *q = queue_of(pl, port);
	if (q == NULL || len == 0)
		return;
	int64_t at = now_ms(pl, CLOCK_REALTIME);
	pthread_mutex_lock(&pl->mu);
	if (!q->off && !put_item(pl, q, ITEM_DATA, data, len, at))
		q->dropped += len;
	pthread_mutex_unlock(&pl->mu);
}

void portlog_event(struct portlog *pl, int port, const char *text)
{
	struct queue *q = queue_of(pl, port);
	if (q == NULL || text == NULL || text[0] == '\0')
		return;
	size_t len = strnlen(text, PORTLOG_EVENT_MAX);
	int64_t at = now_ms(pl, CLOCK_REALTIME);
	pthread_mutex_lock(&pl->mu);
	if (!q->off)
		(void)put_item(pl, q, ITEM_EVENT, text, len, at); /* dropped silently, as Go's */
	pthread_mutex_unlock(&pl->mu);
}

static void init_log(struct onelog *o, bool off)
{
	o->w.fd = o->kept = -1;
	o->w.line_start = true;
	o->q.off = off;
}

int portlog_set_off(struct portlog *pl, int port, bool off)
{
	struct queue *q = queue_of(pl, port);
	if (q == NULL && pl != NULL && usb_is(port) && !off) {
		struct onelog *o = calloc(1, sizeof *o);
		if (o == NULL || (o->q.bytes = malloc(PORTLOG_QUEUE_BYTES)) == NULL) {
			free(o);
			return -1;
		}
		init_log(o, true);
		atomic_store(&pl->usb[port - USB_FIRST], o);
		q = &o->q;
	}
	if (q == NULL)
		return 0;
	pthread_mutex_lock(&pl->mu);
	if (off && !q->off) {
		q->off = true;
		q->closing_dropped += q->dropped;
		q->dropped = 0;
		q->epoch++;
		pthread_cond_signal(&pl->work);
	} else if (!off) {
		q->off = false;
	}
	pthread_mutex_unlock(&pl->mu);
	return 0;
}

bool portlog_idle(struct portlog *pl, int port)
{
	struct queue *q = queue_of(pl, port);
	if (q == NULL)
		return true;
	pthread_mutex_lock(&pl->mu);
	bool idle = q->icount == 0 && q->ended == q->epoch;
	pthread_mutex_unlock(&pl->mu);
	return idle;
}

/* ---- a system's log that stopped for its day ---- */

bool portlog_stopped(struct portlog *pl, int port, char out[PORTLOG_STOP_LEN])
{
	struct queue *q = queue_of(pl, port);
	out[0] = '\0';
	if (q == NULL)
		return false;
	pthread_mutex_lock(&pl->mu);
	bool stopped = q->stopped && !q->off;
	int64_t at = q->stop_ms;
	int mib = q->stop_mib;
	pthread_mutex_unlock(&pl->mu);
	char day[DAY_LEN], today[DAY_LEN];
	day_name(at, day);
	day_name(now_ms(pl, CLOCK_REALTIME), today);
	if (!stopped || strcmp(day, today) != 0)
		return false;
	struct tm tm;
	utc(at, &tm);
	snprintf(out, PORTLOG_STOP_LEN, "for today at %02d:%02d UTC: more than %d MiB came", tm.tm_hour, tm.tm_min, mib);
	return true;
}

void portlog_on_stop(struct portlog *pl, void (*f)(void *arg), void *arg)
{
	if (pl == NULL)
		return;
	pthread_mutex_lock(&pl->mu);
	pl->on_stop = f;
	pl->on_stop_arg = arg;
	pthread_mutex_unlock(&pl->mu);
}

int portlog_next_stop(struct portlog *pl)
{
	int port = 0;
	if (pl == NULL)
		return 0;
	pthread_mutex_lock(&pl->mu);
	for (int p = pl->nserial; p < pl->nbase && port == 0; p++)
		if (log_of(pl, p)->q.untold) {
			log_of(pl, p)->q.untold = false;
			port = port_of(pl, p);
		}
	pthread_mutex_unlock(&pl->mu);
	return port;
}

/* The writer's: port p's log stopped at at_ms (true), or a new one begins. */
static void set_stopped(struct portlog *pl, int p, bool stopped, int64_t at_ms)
{
	struct queue *q = &log_of(pl, p)->q;
	pthread_mutex_lock(&pl->mu);
	q->stopped = stopped;
	if (stopped) {
		q->untold = true;
		q->stop_ms = at_ms;
		q->stop_mib = (int)(log_of(pl, p)->w.most >> 20);
		if (pl->on_stop != NULL)
			pl->on_stop(pl->on_stop_arg);
	}
	pthread_mutex_unlock(&pl->mu);
}

void portlog_hook_data(void *pl, int port, const void *data, size_t len)
{
	portlog_data(pl, port, data, len);
}

void portlog_hook_event(void *pl, int port, const char *text)
{
	portlog_event(pl, port, text);
}

void portlog_hub_hooks(struct portlog *pl, struct hub_hooks *out)
{
	*out = (struct hub_hooks){.arg = pl, .data = portlog_hook_data,
				  .event = portlog_hook_event};
}

/* ---- the writer: files ---- */

static ssize_t do_write(struct portlog *pl, int fd, const void *b, size_t n)
{
	if (pl->o.write != NULL)
		return pl->o.write(pl->o.write_arg, fd, b, n);
	return write(fd, b, n);
}

/* Let port p's file go (what is buffered is not written). */
static void let_go(struct portlog *pl, int p)
{
	struct pw *w = &log_of(pl, p)->w;
	if (w->fd >= 0)
		close(w->fd);
	w->fd = -1;
	atomic_store(&log_of(pl, p)->open, log_of(pl, p)->kept >= 0);
	pl->blen = 0;
}

/* "HH:MM:SS " (9 bytes) into out. */
static void stamp(int64_t at_ms, char out[40])
{
	struct tm tm;
	utc(at_ms, &tm);
	if (snprintf(out, 40, "%02d:%02d:%02d ", tm.tm_hour, tm.tm_min, tm.tm_sec) != 9)
		memcpy(out, "00:00:00 ", 10);
}

static bool is_ram(const struct portlog *pl, int fd)
{
	struct statfs fs;
	return pl->o.in_ram > 0 ||
	       (pl->o.in_ram == 0 && fstatfs(fd, &fs) == 0 && fs.f_type == TMPFS_ID);
}

/* What one day's file of port p in its storage may take; 0: as much as it likes. */
static off_t day_limit(const struct portlog *pl, int p, bool ram)
{
	if (p < pl->nserial)
		return ram ? PORTLOG_RAM_PORTS / pl->nserial : 0;
	if (p >= pl->nbase)
		return ram ? PORTLOG_RAM_USB : 0;
	int64_t max = pl->storage_max > 0 ? pl->storage_max : pl->max_bytes;
	off_t share = (off_t)(max / 4 / SYS_MAX), least = PORTLOG_RAM_SYSTEMS / SYS_MAX;
	return ram || share < least ? least : share < PORTLOG_SYSTEM_DAY ? share : PORTLOG_SYSTEM_DAY;
}

static int file_cuts(const struct portlog *pl)
{
	return pl->cuts > 1 ? pl->cuts - 1 : 0;
}

/* The USB consoles whose log is on. */
static int usb_on(struct portlog *pl)
{
	int n = 0;
	pthread_mutex_lock(&pl->mu);
	for (int p = pl->nbase; p < pl->nports; p++)
		n += log_of(pl, p) != NULL && !log_of(pl, p)->q.off;
	pthread_mutex_unlock(&pl->mu);
	return n;
}

/* What today's files may take in RAM, all together. */
static int64_t full_size(struct portlog *pl)
{
	return PORTLOG_RAM_PORTS + PORTLOG_RAM_SYSTEMS + (int64_t)usb_on(pl) * PORTLOG_RAM_USB;
}

/* Port p's share of PORTLOG_RAM_GIVEN, in whole KiB. */
static off_t given_share(struct portlog *pl, int p)
{
	return (off_t)(day_limit(pl, p, true) * (int64_t)PORTLOG_RAM_GIVEN / full_size(pl)) & ~(off_t)1023;
}

/* What today's file of port p may take in RAM now. */
static off_t ram_limit(struct portlog *pl, int p)
{
	off_t cut = day_limit(pl, p, true) >> file_cuts(pl);
	off_t share = pl->given ? given_share(pl, p) : cut;
	return share < cut ? share : cut;
}

/* O_APPEND of an open file on or off. */
static bool set_append(int fd, bool on)
{
	int fl = fcntl(fd, F_GETFL);
	return fl >= 0 && fcntl(fd, F_SETFL, on ? fl | O_APPEND : fl & ~O_APPEND) == 0;
}

#define KEPT_LINE 512 /* more than the line a cut file begins with */

/* Port p's file keeps its end, about keep bytes, from a whole line, under a line that says so. Whoever
 * else appends to the file (con-usb does, once, when a drive comes) is not written over: what
 * they add while the end is moved down is moved too. Only what they add between the last look
 * at the size and the cut right after it goes with the cut. (O_APPEND is off for the move:
 * with it pwrite(2) writes at the end.) No caller asks to keep nearly all of a file, a quarter of its
 * limit or KEPT_LINE goes at least. If one did, the file stays as it is: an end that began within
 * the new first line would be read again as it is written, and grow for ever. */
static bool shorten(struct portlog *pl, int p, off_t keep, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	char b[4096], st[40];
	off_t from = w->size - keep, to;
	if (from < KEPT_LINE)
		return true;
	ssize_t k = pread(w->fd, b, sizeof b, from);
	char *nl = k > 0 ? memchr(b, '\n', (size_t)k) : NULL;
	if (nl != NULL)
		from += nl - b + 1;
	stamp(at_ms, st);
	to = snprintf(b, sizeof b, "%s[only the end of this day's log is kept: %lld KiB at most%s]\n", st,
		      (long long)(w->limit >> 10), pl->cuts > 1 ? ", as the unit is short of memory" :
		      pl->given ? ", as open sessions need the memory" : "");
	if (pwrite(w->fd, b, (size_t)to, 0) != to)
		return false;
	/* down the same file: what is written has always been read already */
	while ((k = pread(w->fd, b, sizeof b, from)) > 0) {
		if (pwrite(w->fd, b, (size_t)k, to) != k)
			return false;
		from += k;
		to += k;
	}
	if (k < 0 || ftruncate(w->fd, to) != 0)
		return false;
	w->size = to;
	return true;
}

static bool keep_end(struct portlog *pl, int p, off_t keep, int64_t at_ms)
{
	int fd = log_of(pl, p)->w.fd;
	return set_append(fd, false) && shorten(pl, p, keep, at_ms) && set_append(fd, true);
}

/* Write out the buffer to port p's file. A failure lets the file go and writing is tried
 * again PORTLOG_RETRY_MS after at_ms (Go's flush). */
static bool is_full(const struct pw *w)
{
	return w->most > 0 && w->written >= w->most;
}

/* Nothing can be written to port p's file: it is let go, tried again PORTLOG_RETRY_MS later. */
static void fails(struct portlog *pl, int p, int why, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	let_go(pl, p);
	w->broken = true;
	w->broken_ms = at_ms;
	w->why = why;
	if (w->dirty)
		w->lost = why;
	w->dirty = false;
}

static void flush(struct portlog *pl, int p, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	size_t off = 0;
	struct stat st;
	if (w->fd >= 0 && is_full(w) && !w->few) {
		if (!w->stopped) {
			char t[40];
			stamp(at_ms, t);
			w->stopped = true;
			pl->blen = (size_t)snprintf((char *)pl->buf, sizeof pl->buf,
				"%s%s[more than %lld MiB came today: this log stops here until tomorrow (UTC)]\n",
				w->ended_nl ? "" : "\n", t, (long long)(w->most >> 20));
			set_stopped(pl, p, true, at_ms);
		} else {
			pl->blen = 0;
		}
		w->dirty = false; /* not kept: its day's amount has come */
	}
	if (w->fd >= 0 && w->limit > 0 && fstat(w->fd, &st) == 0)
		w->size = st.st_size; /* others may have added to it */
	if (w->fd >= 0 && w->limit > 0 && w->size + (off_t)pl->blen > w->limit &&
	    !keep_end(pl, p, w->limit / 2, at_ms))
		fails(pl, p, errno != 0 ? errno : EIO, at_ms);
	while (w->fd >= 0 && off < pl->blen) {
		ssize_t k = do_write(pl, w->fd, pl->buf + off, pl->blen - off);
		if (k > 0) {
			off += (size_t)k;
			w->size += k;
			w->written += k;
			w->ended_nl = pl->buf[off - 1] == '\n';
		} else if (k < 0 && errno == EINTR) {
			continue;
		} else {
			fails(pl, p, k < 0 ? errno : EIO, at_ms);
		}
	}
	if (w->dirty)
		w->lost = 0;
	w->dirty = false;
	pl->blen = 0;
}

static void put_bytes(struct portlog *pl, int p, const void *b, size_t n, int64_t at_ms)
{
	const unsigned char *s = b;
	while (n > 0 && log_of(pl, p)->w.fd >= 0) {
		/* a quarter of a small limit: what a cut file keeps and this stay under it */
		off_t most = log_of(pl, p)->w.limit / 4;
		size_t room = most > 0 && most < PORTLOG_BUF ? (size_t)most : PORTLOG_BUF;
		if (pl->blen >= room) {
			struct pw *w = &log_of(pl, p)->w;
			bool dirty = w->dirty; /* so may be what comes after */
			flush(pl, p, at_ms);
			w->dirty = dirty && w->fd >= 0;
			if (w->fd < 0)
				return;
		}
		size_t k = room - pl->blen;
		if (k > n)
			k = n;
		memcpy(pl->buf + pl->blen, s, k);
		pl->blen += k;
		s += k;
		n -= k;
	}
}

/* End port p's file: the line in progress ended, written out, closed. */
static void close_file(struct portlog *pl, int p, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	if (w->fd < 0)
		return;
	if (!w->line_start) {
		put_bytes(pl, p, "\n", 1, at_ms);
		w->line_start = true;
	}
	flush(pl, p, at_ms);
	if (atomic_load(&pl->ending) && w->fd >= 0) { /* write_through closes it */
		struct onelog *o = log_of(pl, p);
		if (o->kept >= 0) /* of the day before */
			close(o->kept);
		o->kept = w->fd;
		w->fd = -1;
	}
	let_go(pl, p);
}

/* Make sure the file of at_ms's day is port p's open file; false if it cannot be (Go's
 * open). */
static bool open_day(struct portlog *pl, int p, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	char day[DAY_LEN];
	day_name(at_ms, day);
	if (w->fd >= 0 && strcmp(day, w->day) == 0)
		return true;
	close_file(pl, p, at_ms); /* a new day: the line in progress ends in the old file */
	/* (a clock set back since then: tried at once, not when it is that time again) */
	if (w->broken && llabs((long long)(at_ms - w->broken_ms)) < PORTLOG_RETRY_MS)
		return false;
	char sub[PATH_MAX], path[PATH_MAX];
	struct stat st;
	int fd = -1, why = ENOTDIR;
	if (stat(pl->dir, &st) != 0) {
		why = errno == ENOENT ? 0 : errno; /* the storage is not there */
		goto broken;
	}
	/* both fit (checked at the start) */
	if (snprintf(sub, sizeof sub, "%s/port-%02d", pl->dir, port_of(pl, p)) >= (int)sizeof sub)
		goto broken;
	if (mkdir(sub, 0750) != 0 && errno != EEXIST) {
		why = errno;
		goto broken;
	}
	if (lstat(sub, &st) != 0 || !S_ISDIR(st.st_mode)) /* a link is never written through */
		goto broken;
	if (snprintf(path, sizeof path, "%s/%s.log", sub, day) >= (int)sizeof path)
		goto broken;
	fd = open(path, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
		  0640);
	if (fd < 0)
		why = errno;
	if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
		goto broken;
	w->fd = fd;
	atomic_store(&log_of(pl, p)->open, true);
	w->size = st.st_size;
	bool ram = is_ram(pl, fd);
	w->limit = ram ? ram_limit(pl, p) : day_limit(pl, p, false);
	w->most = ram || !is_system(pl, p) ? 0 : w->limit * PORTLOG_SYSTEM_TIMES;
	if (strcmp(w->day, day) != 0) {
		w->written = w->events = 0;
		w->stopped = false;
	}
	char last = '\n';
	if (w->size > 0 && pread(fd, &last, 1, w->size - 1) != 1)
		last = '\0';
	w->ended_nl = last == '\n';
	memcpy(w->day, day, sizeof day);
	if (strcmp(day, pl->day) != 0) { /* another day: the one before counts as earlier now */
		if (pl->day[0] != '\0')
			pl->next_trim_ms = now_ms(pl, CLOCK_MONOTONIC);
		memcpy(pl->day, day, sizeof day);
	}
	w->broken = false;
	if (is_system(pl, p) && !w->ended_nl) /* an error, or a service that was killed */
		put_bytes(pl, p, "\n", 1, at_ms);
	return true;
broken:
	if (fd >= 0)
		close(fd);
	w->broken = true;
	w->broken_ms = at_ms;
	w->why = why;
	return false;
}

/* The item's bytes: the ring's from off, len of them, as at most two pieces. */
struct span {
	const unsigned char *p[2];
	size_t n[2];
};

static struct span spans(const struct queue *q, size_t off, size_t len)
{
	size_t first = PORTLOG_QUEUE_BYTES - off;
	if (first > len)
		first = len;
	return (struct span){{q->bytes + off, q->bytes}, {first, len - first}};
}

/* own: the log's own, not kept once it is stopped. */
static void put_event(struct portlog *pl, int p, const struct span *sp, bool own, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	if (!open_day(pl, p, at_ms))
		return;
	char st[40];
	stamp(at_ms, st);
	if (w->most > 0) { /* what came before is written: whether the log is stopped is known */
		flush(pl, p, at_ms);
		if (is_full(w)) {
			flush(pl, p, at_ms); /* the line that says so */
			w->line_start = true;
			if (own || w->events >= PORTLOG_EVENTS_AFTER)
				return;
			w->few = true;
		}
	}
	if (w->few ? !w->ended_nl : !w->line_start)
		put_bytes(pl, p, "\n", 1, at_ms);
	put_bytes(pl, p, st, 9, at_ms);
	put_bytes(pl, p, "[", 1, at_ms);
	put_bytes(pl, p, sp->p[0], sp->n[0], at_ms);
	put_bytes(pl, p, sp->p[1], sp->n[1], at_ms);
	put_bytes(pl, p, "]\n", 2, at_ms);
	w->line_start = true;
	if (w->few) { /* (all of it is in the buffer: an event is shorter) */
		static const char end[] = "[no more of these lines today: the activity record has them]\n";
		w->events += (off_t)pl->blen;
		if (w->events >= PORTLOG_EVENTS_AFTER) {
			put_bytes(pl, p, st, 9, at_ms);
			put_bytes(pl, p, end, sizeof end - 1, at_ms);
		}
		flush(pl, p, at_ms);
		w->few = false;
	}
}

static void put_text_event(struct portlog *pl, int p, const char *text, int64_t at_ms)
{
	struct span sp = {{(const unsigned char *)text, NULL}, {strlen(text), 0}};
	put_event(pl, p, &sp, true, at_ms);
}

static void put_dropped(struct portlog *pl, int p, unsigned long long n, int64_t at_ms)
{
	char text[96];
	snprintf(text, sizeof text, DROPPED_FMT, n);
	put_text_event(pl, p, text, at_ms);
}

static void put_data(struct portlog *pl, int p, const struct span *sp, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	if (!open_day(pl, p, at_ms)) {
		if (w->why != 0)
			w->lost = w->why;
		return;
	}
	if (is_full(w)) {
		flush(pl, p, at_ms); /* the line that says so */
		w->line_start = true;
		return;
	}
	char st[40];
	stamp(at_ms, st);
	for (int k = 0; k < 2; k++) {
		const unsigned char *s = sp->p[k], *end = s + sp->n[k];
		while (s < end && w->fd >= 0) {
			if (*s == '\r') {
				s++;
				continue;
			}
			if (w->line_start) {
				put_bytes(pl, p, st, 9, at_ms);
				w->line_start = false;
			}
			/* the run up to the next '\r' or '\n' (the '\n' included) */
			const unsigned char *e = s;
			while (e < end && *e != '\r' && *e != '\n')
				e++;
			if (e < end && *e == '\n') {
				e++;
				w->line_start = true;
			}
			w->dirty = true;
			put_bytes(pl, p, s, (size_t)(e - s), at_ms);
			s = e;
		}
	}
}

/* End port p's log (Go's Close): the dropped count of the ended epochs told, the line in
 * progress ended, the file closed; the next log starts afresh. */
static void end_log(struct portlog *pl, int p, unsigned long long dropped)
{
	struct pw *w = &log_of(pl, p)->w;
	int64_t at = now_ms(pl, CLOCK_REALTIME);
	if (dropped > 0)
		put_dropped(pl, p, dropped, at);
	close_file(pl, p, at);
	pthread_mutex_lock(&pl->mu);
	if (atomic_load(&pl->ending) && w->lost != 0)
		log_of(pl, p)->unsaved = w->lost;
	pthread_mutex_unlock(&pl->mu);
	w->lost = 0;
	w->line_start = true;
	w->broken = false;
	w->day[0] = '\0'; /* a new log's day has its amount anew */
	set_stopped(pl, p, false, at);
}

/* ---- the writer: its rounds ---- */

/* Port p's turn: the items its queue held when the turn began, then the buffer written out.
 * Called without the lock. */
static void turn(struct portlog *pl, int p)
{
	struct queue *q = &log_of(pl, p)->q;
	struct pw *w = &log_of(pl, p)->w;
	pthread_mutex_lock(&pl->mu);
	int n = q->icount;
	atomic_store(&log_of(pl, p)->busy, n > 0);
	pthread_mutex_unlock(&pl->mu);
	int64_t last = 0;
	for (int i = 0; i < n; i++) {
		pthread_mutex_lock(&pl->mu);
		struct item it = q->items[q->ihead];
		size_t off = q->bhead;
		unsigned long long dropped = 0, closing = 0;
		if (it.epoch == q->epoch) {
			dropped = q->dropped;
			q->dropped = 0;
		}
		if (it.epoch != w->epoch) {
			closing = q->closing_dropped;
			q->closing_dropped = 0;
		}
		pthread_mutex_unlock(&pl->mu);

		if (it.epoch != w->epoch) {
			end_log(pl, p, closing);
			w->epoch = it.epoch;
		}
		if (dropped > 0)
			put_dropped(pl, p, dropped, it.at_ms);
		struct span sp = spans(q, off, it.len);
		if (it.kind == ITEM_EVENT)
			put_event(pl, p, &sp, false, it.at_ms);
		else
			put_data(pl, p, &sp, it.at_ms);
		last = it.at_ms;

		pthread_mutex_lock(&pl->mu);
		q->ihead = (q->ihead + 1) % PORTLOG_QUEUE_ITEMS;
		q->icount--;
		q->bhead = (q->bhead + it.len) % PORTLOG_QUEUE_BYTES;
		q->bused -= it.len;
		if (q->bused == 0) /* from the start again: a system's ring stays small */
			q->bhead = 0;
		pthread_mutex_unlock(&pl->mu);
	}
	flush(pl, p, last);
	atomic_store(&log_of(pl, p)->busy, false);

	/* off (or off and on again), and nothing of the old log left: it ends */
	pthread_mutex_lock(&pl->mu);
	bool end = q->icount == 0 && q->epoch != w->epoch;
	unsigned epoch = q->epoch;
	unsigned long long closing = 0;
	if (end) {
		closing = q->closing_dropped;
		q->closing_dropped = 0;
	}
	pthread_mutex_unlock(&pl->mu);
	if (end) {
		end_log(pl, p, closing);
		w->epoch = epoch;
		pthread_mutex_lock(&pl->mu);
		q->ended = epoch;
		pthread_mutex_unlock(&pl->mu);
	}
}

static int trim_days(const char *dir, int64_t max_bytes, time_t now, bool ram, int64_t *left);

/* In RAM what a USB console's file of today may take comes out of the room of the days before:
 * all of it together stays what it was. */
static int64_t less_usb(struct portlog *pl, int64_t max)
{
	max -= (int64_t)usb_on(pl) * PORTLOG_RAM_USB;
	return max > 0 ? max : 0;
}

/* ---- in RAM: the logs give way to a unit short of memory (portlog.h) ---- */

/* Port p's file of today brought under limit, if it is over it: to its end, about keep bytes;
 * opened for that if the log has it not open. */
static void bring_down(struct portlog *pl, int p, const char *today, off_t limit, off_t keep, int64_t at_ms)
{
	struct pw *w = &log_of(pl, p)->w;
	struct stat st;
	bool mine = w->fd < 0;
	if (mine) {
		char path[PATH_MAX];
		snprintf(path, sizeof path, "%s/port-%02d", pl->dir, port_of(pl, p));
		if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode))
			return;
		snprintf(path, sizeof path, "%s/port-%02d/%s.log", pl->dir, port_of(pl, p), today);
		w->fd = open(path, O_RDWR | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (w->fd < 0)
			return;
	}
	w->limit = limit;
	if (fstat(w->fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > limit) {
		w->size = st.st_size;
		if (!keep_end(pl, p, keep, at_ms) && !mine)
			fails(pl, p, errno != 0 ? errno : EIO, at_ms);
	}
	if (mine)
		let_go(pl, p);
}

static void apply_cuts(struct portlog *pl, const char *today, int64_t at_ms)
{
	if (pl->cuts > 0)
		trim_days(pl->dir, less_usb(pl, pl->max_bytes) >> pl->cuts, (time_t)(at_ms / 1000), true, &pl->kept);
	for (int p = 0; p < pl->nports; p++) {
		if (log_of(pl, p) == NULL)
			continue;
		off_t limit = ram_limit(pl, p);
		/* for people's sessions: as much as the share allows, no less */
		bring_down(pl, p, today, limit, pl->given && file_cuts(pl) == 0 && limit > 2 * KEPT_LINE ? limit - KEPT_LINE : limit / 2, at_ms);
	}
}

static long available_kb(const struct portlog *pl)
{
	return pl->o.available != NULL ? pl->o.available(pl->o.available_arg) : sysproc_available_kb();
}

/* What today's files take, all together. */
static int64_t todays(const struct portlog *pl, const char *today)
{
	int64_t sum = 0;
	for (int p = 0; p < pl->nports; p++) {
		char path[PATH_MAX];
		struct stat st;
		if (log_of(pl, p) == NULL)
			continue;
		snprintf(path, sizeof path, "%s/port-%02d/%s.log", pl->dir, port_of(pl, p), today);
		if (lstat(path, &st) == 0 && S_ISREG(st.st_mode))
			sum += st.st_size;
	}
	return sum;
}

/* What is available in kB (kb: read a moment ago), and what connections that have not logged in
 * hold besides, at least and at most (-1: cannot be told, and none at least). One of them may have
 * ended before it was counted: what is available is read again after the count. */
static long with_strangers(const struct portlog *pl, long kb, long *least, long *most)
{
	*least = 0;
	*most = pl->o.strangers != NULL ? pl->o.strangers(pl->o.people_arg, least) : sysproc_strangers_kb(least);
	long now = available_kb(pl);
	return now > kb ? now : kb;
}

/* Whether it is people's sessions that leave too little for the next: somebody has one, and
 * without what the connections hold that have not logged in there would be too little as well.
 * And there is something to cut. */
static bool people_short(const struct portlog *pl, const char *today, long kb)
{
	if (kb < 0 || kb >= PORTLOG_RAM_SESSION_KB ||
	    (pl->o.sessions != NULL ? pl->o.sessions(pl->o.people_arg) : hub_sessions()) <= 0 ||
	    todays(pl, today) <= PORTLOG_RAM_GIVEN)
		return false;
	long least, most;
	kb = with_strangers(pl, kb, &least, &most);
	return most >= 0 && kb + most < PORTLOG_RAM_SESSION_KB;
}

/* Whether there would be room for sessions with the logs at their full size again, and without
 * the connections that have not logged in. */
static bool people_spare(struct portlog *pl, long kb)
{
	long want = PORTLOG_RAM_SPARE_KB + (long)((full_size(pl) - pl->kept) / 1024), least, most;
	if (kb < 0)
		return false;
	if (kb >= want)
		return true;
	kb = with_strangers(pl, kb, &least, &most);
	return kb + least >= want;
}

/* Whether the unit is short of memory, kb of it available: for the harder steps. Not while it
 * is only what strangers hold that is missing; but below the hard mark whoever takes it. */
static bool unit_short(const struct portlog *pl, long kb)
{
	if (kb < 0 || kb >= PORTLOG_RAM_LOW_KB)
		return false;
	if (kb < PORTLOG_RAM_HARD_KB)
		return true;
	long least, most;
	kb = with_strangers(pl, kb, &least, &most);
	return kb + least < PORTLOG_RAM_LOW_KB; /* (none at least when it cannot be told) */
}

/* The logs give way to people's sessions, or have their room back. */
static void give_people(struct portlog *pl, const char *today, int64_t at_ms)
{
	long kb = available_kb(pl);
	if (pl->given) {
		pl->given_calm = people_spare(pl, kb) ? pl->given_calm + 1 : 0;
		if (pl->given_calm < PORTLOG_RAM_CALM) {
			apply_cuts(pl, today, at_ms);
			return;
		}
		pl->given = false;
		pl->given_calm = 0;
		apply_cuts(pl, today, at_ms);
		if (pl->o.say != NULL && !atomic_load(&pl->left))
			pl->o.say(pl->o.say_arg, pl->cuts == 0 ?
				  "port logs: there is memory for sessions again: as much of them is kept as before" :
				  "port logs: there is memory for sessions again, but the unit is still short of it");
		return;
	}
	int64_t now = now_ms(pl, CLOCK_MONOTONIC);
	if (!people_short(pl, today, kb)) {
		if (kb >= 0)
			pl->wanted_ms = 0;
		return;
	}
	if (pl->wanted_ms == 0)
		pl->wanted_ms = now;
	if (now - pl->wanted_ms < PORTLOG_RAM_ROUND_MS)
		return;
	if (pl->o.spare != NULL && pl->o.spare(pl->o.spare_arg)) {
		pl->wanted_ms = now;
		return;
	}
	pl->given = true;
	pl->given_calm = 0;
	pl->wanted_ms = 0;
	apply_cuts(pl, today, at_ms);
	if (pl->o.gave != NULL && !atomic_load(&pl->left)) {
		char line[160];
		bool mb = PORTLOG_RAM_GIVEN % (1 << 20) == 0;
		snprintf(line, sizeof line, "the port logs in RAM were shortened to today's newest %d %s, as open sessions need the memory: older lines are gone",
			 PORTLOG_RAM_GIVEN >> (mb ? 20 : 10), mb ? "MB" : "KB");
		pl->o.gave(pl->o.gave_arg, line);
	}
}

static void give_way(struct portlog *pl)
{
	int64_t at = now_ms(pl, CLOCK_REALTIME);
	char today[DAY_LEN];
	int was = pl->cuts;
	day_name(at, today);
	/* a day that is over: its file may be gone, but takes memory while it is open */
	for (int p = 0; p < pl->nports; p++)
		if (log_of(pl, p) != NULL && log_of(pl, p)->w.fd >= 0 && strcmp(log_of(pl, p)->w.day, today) != 0)
			close_file(pl, p, at);
	give_people(pl, today, at);
	long kb = available_kb(pl);
	if (kb >= PORTLOG_RAM_HIGH_KB && pl->cuts > 0)
		pl->calm++;
	else if (kb >= 0)
		pl->calm = 0;
	if (pl->calm == PORTLOG_RAM_CALM) {
		pl->calm = 0;
		pl->cuts--;
	}
	if (was > 0)
		apply_cuts(pl, today, at);
	/* the first cut only when two looks in a row, a round apart (a new file brings one
	 * between), found too little; the others at once */
	int64_t now = now_ms(pl, CLOCK_MONOTONIC);
	bool low = unit_short(pl, kb);
	if (!low && kb >= 0)
		pl->low_ms = 0;
	else if (low && pl->low_ms == 0)
		pl->low_ms = now;
	bool cut = pl->cuts > 0 || (pl->low_ms != 0 && now - pl->low_ms >= PORTLOG_RAM_ROUND_MS);
	if (cut && low && pl->cuts == 0 && pl->o.spare != NULL && pl->o.spare(pl->o.spare_arg)) {
		pl->low_ms = now;
		cut = false;
	}
	while (cut && low && pl->cuts < PORTLOG_RAM_CUTS) {
		pl->cuts++;
		apply_cuts(pl, today, at);
		low = unit_short(pl, available_kb(pl));
	}
	if (pl->o.say != NULL && !atomic_load(&pl->left) && (was == 0) != (pl->cuts == 0))
		pl->o.say(pl->o.say_arg, was == 0 ?
			  "port logs: the unit is short of memory: less of them is kept until there is more" :
			  pl->given ?
			  "port logs: there is memory again: they are kept as short as open sessions need, no shorter" :
			  "port logs: there is memory again: as much of them is kept as before");
}

static void trim(struct portlog *pl)
{
	int64_t max = pl->storage_max > 0 ? pl->storage_max : pl->max_bytes;
	int dfd = open(pl->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	bool ram = dfd >= 0 && is_ram(pl, dfd);
	if (dfd >= 0)
		close(dfd);
	if (!ram)
		max -= pl->o.aside < max / 2 ? pl->o.aside : max / 2;
	int n = trim_days(pl->dir, ram ? less_usb(pl, max) : max, (time_t)(now_ms(pl, CLOCK_REALTIME) / 1000), ram, &pl->kept);
	if (n > 0 && pl->o.say != NULL && !atomic_load(&pl->left)) {
		char line[160];
		snprintf(line, sizeof line,
			 "port logs: removed the %d oldest day files to stay under %lld MB", n,
			 (long long)(max >> 20));
		pl->o.say(pl->o.say_arg, line);
	}
	if (ram) {
		give_way(pl);
	} else {
		pl->cuts = pl->calm = 0;
		pl->low_ms = pl->wanted_ms = 0;
		pl->given = false;
		pl->given_calm = 0;
	}
	pl->next_trim_ms = now_ms(pl, CLOCK_MONOTONIC) + (ram ? PORTLOG_RAM_ROUND_MS : PORTLOG_TRIM_MS);
}

/* The storage's own limit: DIR/.logs-max, a number of MB (1 to 1000000); 0 without one. */
static int64_t own_limit(const struct portlog *pl)
{
	char path[PATH_MAX], text[16] = "";
	if (snprintf(path, sizeof path, "%s/.logs-max", pl->dir) >= (int)sizeof path)
		return 0;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0)
		return 0;
	struct stat st;
	ssize_t n = -1;
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
		n = read(fd, text, sizeof text - 1);
	close(fd);
	if (n <= 0)
		return 0;
	size_t k = strspn(text, "0123456789");
	if (k == 0 || k > 7 || (text[k] != '\0' && text[k] != '\n'))
		return 0;
	long mb = strtol(text, NULL, 10);
	return mb > 0 && mb <= 1000000 ? (int64_t)mb << 20 : 0;
}

/* The storage folder looked at: another one than before (a drive mounted over it, or taken
 * away) has every open file let go, so that the log goes on in the new one, at once even if
 * the old one had failed, within the new one's own limit. */
static void look(struct portlog *pl)
{
	struct stat st;
	pl->next_look_ms = now_ms(pl, CLOCK_MONOTONIC) + PORTLOG_STORAGE_MS;
	if (stat(pl->dir, &st) != 0 ||
	    (pl->have_storage && st.st_dev == pl->sdev && st.st_ino == pl->sino))
		return;
	int64_t at = now_ms(pl, CLOCK_REALTIME);
	for (int p = 0; pl->have_storage && p < pl->nports; p++) {
		if (log_of(pl, p) == NULL)
			continue;
		close_file(pl, p, at);
		log_of(pl, p)->w.line_start = true;
		log_of(pl, p)->w.broken = false;
		log_of(pl, p)->w.day[0] = '\0'; /* what was written today counts from here again */
		set_stopped(pl, p, false, at);
	}
	pl->have_storage = true;
	pl->sdev = st.st_dev;
	pl->sino = st.st_ino;
	pl->storage_max = own_limit(pl);
	trim(pl);
}

/* Whether port p has work for the writer (pl->mu held). */
static bool has_work(const struct portlog *pl, int p)
{
	return log_of(pl, p) != NULL && (log_of(pl, p)->q.icount > 0 || log_of(pl, p)->q.epoch != log_of(pl, p)->w.epoch);
}

static int do_sync(struct portlog *pl, int fd, bool all)
{
	if (pl->o.sync != NULL)
		return pl->o.sync(pl->o.write_arg, fd, all);
	return all ? syncfs(fd) : fsync(fd);
}

/* The service's end: the logs through to their drive. All of it in one go first: file by file, each would
 * be a commit of its own. Then each file's own, which only says how that went: a drive that fails says
 * so only now, as a write goes to memory first. */
static void write_through(struct portlog *pl)
{
	bool all = false;
	for (int p = 0; p < pl->nports; p++) {
		struct onelog *o = log_of(pl, p);
		if (o == NULL || o->kept < 0)
			continue;
		if (!all)
			(void)do_sync(pl, o->kept, true);
		all = true;
		int e = do_sync(pl, o->kept, false) != 0 && errno != EINVAL ? errno : 0;
		close(o->kept);
		o->kept = -1;
		pthread_mutex_lock(&pl->mu);
		if (o->unsaved == 0)
			o->unsaved = e;
		atomic_store(&o->open, false);
		pthread_mutex_unlock(&pl->mu);
	}
}

static void *writer(void *arg)
{
	struct portlog *pl = arg;
	look(pl);
	if (!pl->have_storage)
		trim(pl); /* nothing to trim: only the next one's time */
	pthread_mutex_lock(&pl->mu);
	for (;;) {
		int64_t to_look = pl->next_look_ms - now_ms(pl, CLOCK_MONOTONIC);
		if (to_look <= 0) {
			pthread_mutex_unlock(&pl->mu);
			look(pl);
			pthread_mutex_lock(&pl->mu);
			continue;
		}
		bool any = false;
		for (int p = 0; p < pl->nports; p++) {
			if (!has_work(pl, p))
				continue;
			any = true;
			pthread_mutex_unlock(&pl->mu);
			turn(pl, p);
			pthread_mutex_lock(&pl->mu);
		}
		if (pl->stopping && !any)
			break;
		int64_t wait = pl->next_trim_ms - now_ms(pl, CLOCK_MONOTONIC);
		if (any && wait > 0) /* a port that never stops talking does not put the trim off */
			continue;
		if (wait <= 0) {
			pthread_mutex_unlock(&pl->mu);
			trim(pl);
			pthread_mutex_lock(&pl->mu);
			continue;
		}
		if (to_look > 0 && to_look < wait)
			wait = to_look;
		/* idle: everything queued is written, no trim is due */
		if (pl->sync_done != pl->sync_req) {
			pl->sync_done = pl->sync_req;
			pthread_cond_broadcast(&pl->synced);
		}
		struct timespec dl;
		clock_gettime(CLOCK_MONOTONIC, &dl);
		dl.tv_sec += (time_t)(wait / 1000);
		dl.tv_nsec += (long)(wait % 1000) * 1000000;
		if (dl.tv_nsec >= 1000000000) {
			dl.tv_sec++;
			dl.tv_nsec -= 1000000000;
		}
		pthread_cond_timedwait(&pl->work, &pl->mu, &dl);
	}
	pthread_mutex_unlock(&pl->mu);
	/* every port's log ends */
	for (int p = 0; p < pl->nports; p++) {
		if (log_of(pl, p) == NULL)
			continue;
		pthread_mutex_lock(&pl->mu);
		unsigned long long d = log_of(pl, p)->q.closing_dropped + log_of(pl, p)->q.dropped;
		log_of(pl, p)->q.closing_dropped = log_of(pl, p)->q.dropped = 0;
		pthread_mutex_unlock(&pl->mu);
		end_log(pl, p, d);
	}
	write_through(pl);
	pthread_mutex_lock(&pl->mu);
	pl->over = true;
	pthread_cond_signal(&pl->ended);
	pthread_mutex_unlock(&pl->mu);
	return NULL;
}

/* ---- start, stop ---- */

static void free_pl(struct portlog *pl)
{
	for (int p = 0; p < pl->nbase && pl->logs != NULL; p++)
		free(pl->logs[p].q.bytes);
	for (int i = 0; i < USB_MAX; i++) {
		struct onelog *o = atomic_load(&pl->usb[i]);
		if (o != NULL)
			free(o->q.bytes);
		free(o);
	}
	free(pl->logs);
	free(pl->dir);
	free(pl);
}

struct portlog *portlog_start(const char *dir, int nports, long max_mb)
{
	return portlog_start_opts(dir, nports, max_mb, NULL);
}

struct portlog *portlog_start_opts(const char *dir, int nports, long max_mb,
				   const struct portlog_opts *opts)
{
	/* the longest path: DIR/port-NN/YYYY-MM-DD.log */
	if (dir == NULL || nports < 1 || nports > 99 ||
	    strlen(dir) + sizeof "/port-NNN/YYYY-MM-DD.log" > PATH_MAX)
		return NULL;
	struct portlog *pl = calloc(1, sizeof *pl);
	if (pl == NULL)
		return NULL;
	if (opts != NULL)
		pl->o = *opts;
	pl->nserial = nports;
	pl->nbase = nports += SYS_MAX;
	pl->nports = pl->nbase + USB_MAX;
	pl->max_bytes = (int64_t)(max_mb > 0 ? max_mb : PORTLOG_MAX_MB) << 20;
	pl->dir = strdup(dir);
	pl->logs = calloc((size_t)nports, sizeof *pl->logs);
	if (pl->dir == NULL || pl->logs == NULL)
		goto fail;
	for (int p = 0; p < nports; p++) {
		if ((pl->logs[p].q.bytes = malloc(PORTLOG_QUEUE_BYTES)) == NULL)
			goto fail;
		init_log(&pl->logs[p], p >= pl->nserial);
	}
	pthread_condattr_t ca;
	if (pthread_condattr_init(&ca) != 0)
		goto fail;
	int r = pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	if (r == 0 && (r = pthread_cond_init(&pl->work, &ca)) == 0 &&
	    (r = pthread_cond_init(&pl->synced, NULL)) != 0)
		pthread_cond_destroy(&pl->work);
	if (r == 0 && (r = pthread_cond_init(&pl->ended, &ca)) != 0) {
		pthread_cond_destroy(&pl->work);
		pthread_cond_destroy(&pl->synced);
	}
	pthread_condattr_destroy(&ca);
	if (r != 0)
		goto fail;
	if (pthread_mutex_init(&pl->mu, NULL) != 0)
		goto fail_cond;
	/* The writer takes no signal: the loop's thread has them all. */
	sigset_t all, old;
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	r = pthread_create(&pl->th, NULL, writer, pl);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (r != 0)
		goto fail_mu;
	return pl;
fail_mu:
	pthread_mutex_destroy(&pl->mu);
fail_cond:
	pthread_cond_destroy(&pl->work);
	pthread_cond_destroy(&pl->ended);
	pthread_cond_destroy(&pl->synced);
fail:
	free_pl(pl);
	return NULL;
}

void portlog_sync(struct portlog *pl)
{
	if (pl == NULL)
		return;
	pthread_mutex_lock(&pl->mu);
	unsigned long long req = ++pl->sync_req;
	pthread_cond_signal(&pl->work);
	while (pl->sync_done < req)
		pthread_cond_wait(&pl->synced, &pl->mu);
	pthread_mutex_unlock(&pl->mu);
}

void portlog_ending(struct portlog *pl)
{
	if (pl != NULL)
		atomic_store(&pl->ending, true);
}

/* Which logs miss their last lines, or may. Under pl->mu. */
static void tell_lost(struct portlog *pl, struct portlog_lost *lost)
{
	for (int p = 0; p < pl->nports; p++) {
		struct onelog *o = log_of(pl, p);
		int e = o != NULL ? o->unsaved : 0;
		if (o != NULL && e == 0) /* its log has not ended yet, and will not in time */
			e = atomic_load(&o->w.lost);
		if (o != NULL && e == 0 && !pl->over && (atomic_load(&o->open) || atomic_load(&o->busy) || o->q.icount > 0))
			e = LOST_SLOW;
		if (e == 0)
			continue;
		if (lost->n < PORTLOG_LOST_NAMED)
			lost->port[lost->n] = port_of(pl, p);
		lost->n++;
		lost->full += e == ENOSPC;
		lost->slow += e == LOST_SLOW;
	}
}

void portlog_unsaved(char out[PORTLOG_UNSAVED_LEN], const struct portlog_lost *lost, bool record, bool usb)
{
	bool own = record || usb, slow = lost->n > 0 && lost->slow == lost->n;
	size_t at = 0;
	out[0] = '\0';
	if (own)
		at = (size_t)snprintf(out, PORTLOG_UNSAVED_LEN, "the last lines of %s%s%s could not be written",
				      record ? "the activity record" : "", record && usb ? " and of " : "",
				      usb ? "the USB consoles file" : "");
	if (lost->n == 0)
		return;
	at += (size_t)snprintf(out + at, PORTLOG_UNSAVED_LEN - at, "%s these port logs%s, as the log storage %s: ",
			       !own ? "the last lines of" : lost->slow > 0 ? ", and those of" : ", nor those of",
			       slow ? " may not be saved" : lost->slow > 0 ? " could not be written or may not be saved" :
			       own ? "" : " could not be written",
			       slow ? "is too slow" : lost->slow > 0 ? "reported an error or is too slow" :
			       lost->full == lost->n ? "is full" : "reported an error");
	for (int i = 0; i < lost->n; i++) {
		char name[SYSLABEL_LEN + 4] = "", more[32], l[SYSLABEL_LEN];
		int k = snprintf(more, sizeof more, " and %d more", lost->n - i);
		if (i < PORTLOG_LOST_NAMED)
			k += snprintf(name, sizeof name, "%s%s", i > 0 ? ", " : "", sys_label(lost->port[i], l));
		bool fits = i < PORTLOG_LOST_NAMED && at + (size_t)k < PORTLOG_UNSAVED_LEN;
		at += (size_t)snprintf(out + at, PORTLOG_UNSAVED_LEN - at, "%s", fits ? name : more);
		if (!fits)
			return;
	}
}

void portlog_stop(struct portlog *pl)
{
	struct portlog_lost lost;
	portlog_end(pl, -1, &lost);
}

void portlog_end(struct portlog *pl, long limit_ms, struct portlog_lost *lost)
{
	*lost = (struct portlog_lost){0};
	if (pl == NULL)
		return;
	struct timespec dl;
	clock_gettime(CLOCK_MONOTONIC, &dl);
	dl.tv_sec += limit_ms / 1000;
	dl.tv_nsec += limit_ms % 1000 * 1000000;
	if (dl.tv_nsec >= 1000000000) {
		dl.tv_sec++;
		dl.tv_nsec -= 1000000000;
	}
	pthread_mutex_lock(&pl->mu);
	pl->stopping = true;
	pthread_cond_signal(&pl->work);
	int r = 0;
	while (!pl->over && r == 0)
		r = limit_ms < 0 ? pthread_cond_wait(&pl->ended, &pl->mu) : pthread_cond_timedwait(&pl->ended, &pl->mu, &dl);
	tell_lost(pl, lost);
	bool over = pl->over;
	if (!over) { /* the storage hangs: left to it, with all it uses; the program ends */
		atomic_store(&pl->left, true);
		pl->on_stop = NULL;
		pthread_detach(pl->th);
	}
	pthread_mutex_unlock(&pl->mu);
	if (!over) {
		static struct portlog *volatile hung;
		hung = pl;
		(void)hung;
		return;
	}
	pthread_join(pl->th, NULL);
	pthread_mutex_destroy(&pl->mu);
	pthread_cond_destroy(&pl->work);
	pthread_cond_destroy(&pl->synced);
	pthread_cond_destroy(&pl->ended);
	free_pl(pl);
}

/* ---- trim ---- */

struct dayfile {
	char day[11];
	int sub; /* in the sorted list of port folders */
	int64_t size;
};

static bool is_day_file(const char *name)
{
	static const char form[] = "dddd-dd-dd.log";
	if (strlen(name) != sizeof form - 1)
		return false;
	for (size_t i = 0; form[i] != '\0'; i++) {
		if (form[i] == 'd' ? (name[i] < '0' || name[i] > '9') : name[i] != form[i])
			return false;
	}
	return true;
}

/* "port-101" to "port-116": a defined system's folder; "port-101.removed-...": a removed
 * one's (sysmgr.c), which counts as the systems' too. */
static bool is_system_dir(const char *name)
{
	return strspn(name + 5, "0123456789") == 3 && (name[8] == '\0' || name[8] == '.') && sys_is(atoi(name + 5));
}

static int cmp_str(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static int cmp_dayfile(const void *a, const void *b)
{
	const struct dayfile *x = a, *y = b;
	int c = strcmp(x->day, y->day);
	return c != 0 ? c : (x->sub > y->sub) - (x->sub < y->sub);
}

int portlog_trim(const char *dir, int64_t max_bytes, time_t now)
{
	return trim_days(dir, max_bytes, now, false, NULL);
}

/* In RAM (ram) every day but today's is an earlier one, a later date too: the clock was set
 * back, and what is there came since the start. On a drive a later date is kept: the clock
 * may be the one that is wrong. What is left goes to *left (NULL: not asked for). */
static int trim_days(const char *dir, int64_t max_bytes, time_t now, bool ram, int64_t *left)
{
	int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (dfd < 0)
		return -1;
	DIR *d = fdopendir(dfd);
	if (d == NULL) {
		int e = errno;
		close(dfd);
		errno = e;
		return -1;
	}
	char **subs = NULL;
	size_t nsubs = 0, capsubs = 0;
	struct dayfile *files = NULL;
	size_t nfiles = 0, capfiles = 0;
	int64_t total = 0, systems = 0;
	int removed = 0;
	struct dirent *e;
	struct stat st;
	/* the port folders (real folders), sorted by name as Go's os.ReadDir */
	while ((e = readdir(d)) != NULL) {
		if (strncmp(e->d_name, "port-", 5) != 0 ||
		    fstatat(dfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISDIR(st.st_mode))
			continue;
		if (nsubs == capsubs) {
			size_t c = capsubs ? capsubs * 2 : 64;
			char **n = realloc(subs, c * sizeof *n);
			if (n == NULL)
				goto out;
			subs = n;
			capsubs = c;
		}
		if ((subs[nsubs] = strdup(e->d_name)) == NULL)
			goto out;
		nsubs++;
	}
	if (nsubs > 1)
		qsort(subs, nsubs, sizeof *subs, cmp_str);
	for (size_t s = 0; s < nsubs; s++) {
		int sfd = openat(dfd, subs[s], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (sfd < 0)
			continue;
		DIR *sd = fdopendir(sfd);
		if (sd == NULL) {
			close(sfd);
			continue;
		}
		while ((e = readdir(sd)) != NULL) {
			if (!is_day_file(e->d_name) ||
			    fstatat(sfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
			    !S_ISREG(st.st_mode))
				continue;
			if (nfiles == capfiles) {
				size_t c = capfiles ? capfiles * 2 : 256;
				struct dayfile *n = realloc(files, c * sizeof *n);
				if (n == NULL) {
					closedir(sd);
					goto out;
				}
				files = n;
				capfiles = c;
			}
			struct dayfile *f = &files[nfiles++];
			memcpy(f->day, e->d_name, 10);
			f->day[10] = '\0';
			f->sub = (int)s;
			f->size = (int64_t)st.st_size;
			total += f->size;
			if (is_system_dir(subs[s]))
				systems += f->size;
		}
		closedir(sd);
	}
	if (nfiles > 1)
		qsort(files, nfiles, sizeof *files, cmp_dayfile);
	char today[DAY_LEN];
	day_name((int64_t)now * 1000, today);
	/* First the systems' own, down to their quarter; then the oldest of them all. */
	for (size_t i = 0, all = 0; all < 2; i++) {
		if (i == nfiles ||
		    (all ? total <= max_bytes : systems <= max_bytes / 4)) {
			all++;
			i = (size_t)-1;
			continue;
		}
		struct dayfile *f = &files[i];
		bool system = is_system_dir(subs[f->sub]);
		int when = strcmp(f->day, today);
		if (f->size < 0 || when == 0 || (when > 0 && !ram) || (!all && !system))
			continue;
		int sfd = openat(dfd, subs[f->sub], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (sfd < 0)
			continue;
		char name[16];
		snprintf(name, sizeof name, "%s.log", f->day);
		if (unlinkat(sfd, name, 0) == 0) {
			total -= f->size;
			if (system)
				systems -= f->size;
			f->size = -1; /* gone */
			removed++;
		}
		close(sfd);
	}
	if (left != NULL)
		*left = total;
out:
	for (size_t s = 0; s < nsubs; s++)
		free(subs[s]);
	free(subs);
	free(files);
	closedir(d);
	return removed;
}

/* ---- reading (the web's) ---- */

/* Go's fmt.Errorf into err; -1. */
static int read_fail(char *err, size_t errlen, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static int read_fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* The port's folder, DIR/port-NN, opened as a real folder (not through a link), or -1 (errno;
 * the path in path). */
static int open_port_dir(const char *dir, int port, char *path, size_t pathlen)
{
	char sub[16];
	snprintf(sub, sizeof sub, "port-%02d", port);
	safefile_join(path, pathlen, dir, sub);
	return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static int cmp_day_newest(const void *a, const void *b)
{
	return -strcmp(((const struct portlog_day *)a)->day, ((const struct portlog_day *)b)->day);
}

int portlog_days(const char *dir, int port, struct portlog_day *out, int max, char *err,
		 size_t errlen)
{
	char path[PATH_MAX];
	int dfd = open_port_dir(dir, port, path, sizeof path);
	if (dfd < 0) {
		/* missing, or a link or not a folder (Go's realDir): no days */
		if (errno == ENOENT || errno == ENOTDIR || errno == ELOOP)
			return 0;
		return read_fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
	}
	DIR *d = fdopendir(dfd);
	if (d == NULL) {
		int e = errno;
		close(dfd);
		return read_fail(err, errlen, "open %s: %s", path, safefile_errstr(e));
	}
	struct portlog_day *all = NULL;
	size_t n = 0, cap = 0;
	int rc = 0;
	struct dirent *e;
	struct stat st;
	errno = 0;
	while ((e = readdir(d)) != NULL) {
		if (!is_day_file(e->d_name) || fstatat(dfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
		    !S_ISREG(st.st_mode)) {
			errno = 0;
			continue;
		}
		if (n == cap) {
			size_t c = cap ? cap * 2 : 64;
			struct portlog_day *nv = realloc(all, c * sizeof *nv);
			if (nv == NULL) {
				rc = read_fail(err, errlen, "%s", safefile_errstr(ENOMEM));
				goto out;
			}
			all = nv;
			cap = c;
		}
		memcpy(all[n].day, e->d_name, 10);
		all[n].day[10] = '\0';
		all[n].bytes = (long long)st.st_size;
		n++;
		errno = 0;
	}
	if (errno != 0) {
		rc = read_fail(err, errlen, "readdirent %s: %s", path, safefile_errstr(errno));
		goto out;
	}
	if (n > 1)
		qsort(all, n, sizeof *all, cmp_day_newest);
	for (size_t i = 0; i < n && (int)i < max; i++)
		out[i] = all[i];
	rc = n > INT_MAX ? INT_MAX : (int)n;
out:
	free(all);
	closedir(d);
	return rc;
}

/* Go's dayName: ^\d{4}-\d{2}-\d{2}$ (ASCII digits). */
static bool is_day(const char *day)
{
	static const char form[] = "dddd-dd-dd";
	if (strlen(day) != sizeof form - 1)
		return false;
	for (size_t i = 0; form[i] != '\0'; i++)
		if (form[i] == 'd' ? (day[i] < '0' || day[i] > '9') : day[i] != form[i])
			return false;
	return true;
}

static void ascii_lower(char *s, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (s[i] >= 'A' && s[i] <= 'Z')
			s[i] = (char)(s[i] - 'A' + 'a');
}

/* The search (Go's Read with q): fd read from its start through a buffer of PORTLOG_PIECE
 * bytes, a piece being a line with its newline or, for a longer one, a full buffer (Go's
 * bufio.Reader.ReadSlice). A read error ends the search with what was found, as Go's. */
static int search(int fd, const char *q, struct buf *out, char *err, size_t errlen)
{
	size_t qn = strlen(q);
	char *lq = malloc(qn + 1);
	char *b = malloc(PORTLOG_PIECE), *low = malloc(PORTLOG_PIECE);
	if (lq == NULL || b == NULL || low == NULL) {
		free(lq);
		free(b);
		free(low);
		return read_fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	memcpy(lq, q, qn + 1);
	ascii_lower(lq, qn);
	size_t r = 0, w = 0, given = out->len;
	bool eof = false;
	int matches = 0;
	while (matches < PORTLOG_MATCHES_MAX && out->len - given < PORTLOG_READ_MAX) {
		/* the next piece: b[r .. r + plen) */
		size_t plen = 0;
		for (;;) {
			char *nl = memchr(b + r, '\n', w - r);
			if (nl != NULL) {
				plen = (size_t)(nl - (b + r)) + 1;
				break;
			}
			if (w - r == PORTLOG_PIECE || eof) {
				plen = w - r;
				break;
			}
			memmove(b, b + r, w - r);
			w -= r;
			r = 0;
			ssize_t k;
			do
				k = read(fd, b + w, PORTLOG_PIECE - w);
			while (k < 0 && errno == EINTR);
			if (k <= 0)
				eof = true; /* the end, or an error: Go stops at either */
			else
				w += (size_t)k;
		}
		if (plen == 0)
			break;
		const char *piece = b + r;
		r += plen;
		memcpy(low, piece, plen);
		ascii_lower(low, plen);
		if (memmem(low, plen, lq, qn) != NULL) {
			size_t ln = plen;
			if (ln > 0 && piece[ln - 1] == '\n')
				ln--;
			if (ln > PORTLOG_MATCH_LINE) {
				buf_add(out, piece, PORTLOG_MATCH_LINE);
				buf_adds(out, "...\n");
			} else {
				buf_add(out, piece, ln);
				buf_adds(out, "\n");
			}
			matches++;
		}
		if (eof && r == w)
			break;
	}
	free(lq);
	free(b);
	free(low);
	return 0;
}

int portlog_read(const char *dir, int port, const char *day, const char *q, struct buf *out,
		 char *err, size_t errlen)
{
	if (!is_day(day)) {
		char quoted[256];
		return read_fail(err, errlen, "%s is not a day (YYYY-MM-DD)",
				 go_quotes(day, quoted, sizeof quoted));
	}
	char dpath[PATH_MAX], path[PATH_MAX], name[16], called[SYSLABEL_LEN];
	int dfd = open_port_dir(dir, port, dpath, sizeof dpath);
	if (dfd < 0)
		return read_fail(err, errlen, "no log of %s on %s", sys_called(port, called), day);
	snprintf(name, sizeof name, "%s.log", day);
	safefile_join(path, sizeof path, dpath, name);
	int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	close(dfd);
	struct stat st;
	if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		if (fd >= 0)
			close(fd);
		return read_fail(err, errlen, "no log of %s on %s", sys_called(port, called), day);
	}
	int rc = 0;
	if (q != NULL && q[0] != '\0') {
		rc = search(fd, q, out, err, errlen);
		close(fd);
		return rc;
	}
	/* the last PORTLOG_READ_MAX bytes, from a whole line, read straight into out (ruling
	 * C-31: the answer is the one buffer of up to 1 MiB, never a second one beside it) */
	off_t from = st.st_size > (off_t)PORTLOG_READ_MAX ? st.st_size - (off_t)PORTLOG_READ_MAX : 0;
	char *data = buf_room(out, PORTLOG_READ_MAX);
	if (data == NULL) {
		close(fd);
		return read_fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	size_t got = 0;
	while (got < PORTLOG_READ_MAX) {
		ssize_t k = pread(fd, data + got, PORTLOG_READ_MAX - got, from + (off_t)got);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0) {
			rc = read_fail(err, errlen, "read %s: %s", path, safefile_errstr(errno));
			break;
		}
		if (k == 0)
			break;
		got += (size_t)k;
	}
	close(fd);
	if (rc == 0) {
		size_t at = 0;
		if (from > 0) {
			char *nl = memchr(data, '\n', got);
			if (nl != NULL)
				at = (size_t)(nl - data) + 1;
		}
		memmove(data, data + at, got - at);
		buf_commit(out, got - at);
	} else {
		data[0] = '\0'; /* out as it was */
	}
	return rc;
}
