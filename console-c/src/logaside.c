/* SPDX-License-Identifier: GPL-2.0-only */
/* logaside: see logaside.h. */
#include "logaside.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gjdecode.h"
#include "safefile.h"
#include "syslabel.h"

#define ASIDE_MS 50     /* looking whether a port's log is all written */
#define ASIDE_TRIES 200 /* 10 s of that */
#define MOST 16
#define ALL ((1u << MOST) - 1)

struct logaside {
	struct logaside_opts o;
	bool held[MOST];
	struct saver_job job; /* their file, on its way to the flash */
	unsigned bits; /* what is being written */
	bool saving, again;
	int waits[MOST]; /* a log to be set aside: looks left, 0 for none */
	int64_t timer;
};

__attribute__((format(printf, 2, 3)))
static void logf_(const struct logaside *a, const char *fmt, ...)
{
	char *t = NULL;
	va_list ap;
	if (a->o.log == NULL)
		return;
	va_start(ap, fmt);
	if (vasprintf(&t, fmt, ap) >= 0)
		a->o.log(t);
	va_end(ap);
	free(t);
}

__attribute__((format(printf, 3, 4)))
static void eventf(const struct logaside *a, int n, const char *fmt, ...)
{
	char *t = NULL;
	va_list ap;
	va_start(ap, fmt);
	if (vasprintf(&t, fmt, ap) >= 0 && a->o.event != NULL)
		a->o.event(a->o.arg, n, t);
	va_end(ap);
	free(t);
}

static bool usb(const struct logaside *a)
{
	return usb_is(a->o.first);
}

static const char *whose(const struct logaside *a)
{
	return usb(a) ? "USB consoles'" : "systems'";
}

static bool mine(const struct logaside *a, int n)
{
	return a != NULL && n >= a->o.first && n < a->o.first + a->o.count;
}

static bool has_files(const char *dir, int n)
{
	char path[4096];
	struct stat st;
	snprintf(path, sizeof path, "%.4000s/port-%02d", dir, n);
	if (lstat(path, &st) != 0)
		return errno != ENOENT;
	DIR *d = S_ISDIR(st.st_mode) ? opendir(path) : NULL;
	if (d == NULL)
		return true;
	struct dirent *e;
	bool any = false;
	while (!any && (e = readdir(d)) != NULL)
		any = strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
	closedir(d);
	return any;
}

/* Rename number n's folder in dir to port-NN.removed-YYYYMMDD-HHMMSS ("-2", "-3" ... after it
 * when that name is taken), a name no port's route reads. 0 and the name ("" when there was
 * nothing: an empty folder is removed), or -1 with errno: the folder is where it was. */
static int set_aside(const char *dir, int n, time_t now, char name[64])
{
	char path[4096], to[4200], base[48];
	struct stat st;
	struct tm tm;
	name[0] = '\0';
	snprintf(path, sizeof path, "%.4000s/port-%02d", dir, n);
	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : -1;
	if (S_ISDIR(st.st_mode) && rmdir(path) == 0)
		return 0;
	gmtime_r(&now, &tm);
	char stamp[24] = "";
	strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", &tm);
	snprintf(base, sizeof base, "port-%02d.removed-%s", n, stamp);
	for (int i = 1; i < 100; i++) {
		if (i == 1)
			snprintf(name, 64, "%s", base);
		else
			snprintf(name, 64, "%s-%d", base, i);
		snprintf(to, sizeof to, "%.4000s/%s", dir, name);
		if (lstat(to, &st) == 0 || errno != ENOENT)
			continue;
		return rename(path, to);
	}
	errno = EEXIST;
	return -1;
}

/* The numbers a held file has, as bits (its first number's is 0). 0; -1 with the text (errno as
 * safefile_read left it: ENOENT for no file, which holds none). One that is damaged holds them all:
 * which were in it nobody knows, and a former device's log is never to be shown for a doubt. */
static int read_held(const char *path, int first, unsigned *bits, char *err, size_t errlen)
{
	char *data = NULL;
	size_t len = 0;
	struct gjd_ints held = {0};
	struct gj *doc = NULL;
	const struct gjd_field f[] = {{"held", GJD_PINTS, &held}};
	*bits = ALL;
	if (safefile_read(path, 0, &data, &len, err, errlen) != 0) {
		if (errno == ENOENT)
			*bits = 0;
		return -1;
	}
	int rc = gjd_unmarshal(data, len, f, 1, usb_is(first) ? "usbport.heldFile" : "sysport.heldFile", "heldFile",
			       &doc, err, errlen);
	unsigned got = 0;
	if (rc == 0 && !held.set) {
		snprintf(err, errlen, "it has no list");
		rc = -1;
	}
	for (int i = 0; rc == 0 && i < held.n; i++) {
		if (held.v[i] >= first && held.v[i] < first + MOST) {
			got |= 1u << (held.v[i] - first);
			continue;
		}
		snprintf(err, errlen, "%d is no number of this list", held.v[i]);
		rc = -1;
	}
	if (rc == 0)
		*bits = got;
	gjd_free(f, 1);
	gj_free(doc);
	free(data);
	errno = 0;
	return rc == 0 ? 0 : -1;
}

static int write_held(const char *path, int first, unsigned bits, char *err, size_t errlen)
{
	struct buf b = {0};
	const char *sep = "";
	buf_adds(&b, "{\"held\":[");
	for (int i = 0; i < MOST; i++)
		if ((bits & 1u << i) != 0) {
			buf_addf(&b, "%s%d", sep, first + i);
			sep = ",";
		}
	buf_adds(&b, "]}\n");
	int rc = -1;
	if (b.oom)
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	else
		rc = safefile_write(path, buf_str(&b), b.len, 0600, 1, err, errlen);
	buf_free(&b);
	return rc;
}

int logaside_hold_file(const char *path, int first, unsigned more, char *err, size_t errlen)
{
	unsigned bits;
	char why[300];
	(void)read_held(path, first, &bits, why, sizeof why);
	return (more & ~bits) == 0 ? 0 : write_held(path, first, bits | more, err, errlen);
}

static int held_begin(void *arg, char *err, size_t errlen)
{
	struct logaside *a = arg;
	(void)err;
	(void)errlen;
	a->again = false;
	a->bits = 0;
	for (int i = 0; i < a->o.count; i++)
		a->bits |= a->held[i] ? 1u << i : 0;
	return 0;
}

static int held_write(void *arg, char *err, size_t errlen)
{
	struct logaside *a = arg;
	if (saver_sealed(a->o.saver)) /* a restore has its own numbers there */
		return logaside_hold_file(a->o.held_path, a->o.first, a->bits, err, errlen);
	return write_held(a->o.held_path, a->o.first, a->bits, err, errlen);
}

static void save_held(struct logaside *a);

static void held_done(void *arg, int rc, const char *err)
{
	struct logaside *a = arg;
	if (rc != 0)
		logf_(a, "the %s held logs (%s) could not be written: %s", whose(a), a->o.held_path, err);
	a->saving = false;
	if (a->again)
		save_held(a);
}

/* The numbers held, written as they are when the saver comes to it (at once without one). */
static void save_held(struct logaside *a)
{
	if (a->saving) {
		a->again = true;
		return;
	}
	a->saving = true;
	a->job = (struct saver_job){
		.begin = held_begin, .write = held_write, .done = held_done, .arg = a, .always = true};
	if (a->o.saver != NULL) {
		saver_put(a->o.saver, &a->job);
		return;
	}
	held_begin(a, NULL, 0);
	int rc = held_write(a, a->job.err, sizeof a->job.err);
	held_done(a, rc, a->job.err);
}

/* Hold number n's log or let it go; the file is written when that changed. */
static void hold(struct logaside *a, int n, bool on)
{
	if (a->held[n - a->o.first] == on)
		return;
	a->held[n - a->o.first] = on;
	if (a->o.held_path == NULL)
		return;
	save_held(a);
}

/* Why a folder is set aside. */
enum why { GONE, NEW_PORT, STARTED };

static const char *what(const struct logaside *a, int n, enum why w, char out[96])
{
	char l[SYSLABEL_LEN];
	sys_label(n, l);
	if (usb(a))
		snprintf(out, 96, "%s: %s", l, w == GONE ? "its log" : "a former log at its number");
	else if (w == GONE)
		snprintf(out, 96, "system %s removed: its log", l);
	else
		snprintf(out, 96, "system %s%s: a former system's log at its number", l, w == NEW_PORT ? " defined" : "");
	return out;
}

/* Set number n's folder aside, said in the activity record; one that cannot be holds the number. */
static void put_aside(struct logaside *a, int n, enum why w)
{
	char name[64], l[SYSLABEL_LEN], t[96];
	struct timespec ts;
	if (a->o.dir == NULL) {
		if (w == GONE) /* the storage may come back with its folder */
			hold(a, n, true);
		return;
	}
	loop_wall(a->o.l, &ts);
	sys_label(n, l);
	if (set_aside(a->o.dir, n, ts.tv_sec, name) != 0) {
		logf_(a, "%s%s: the log folder port-%02d could not be set aside: %s", usb(a) ? "" : "system ", l, n,
		      safefile_errstr(errno));
		hold(a, n, true);
		eventf(a, n, "%s could not be set aside: it is not shown%s%s until an administrator moves or deletes the folder port-%02d in the log storage",
		       what(a, n, w, t), usb(a) ? "" : " at ", usb(a) ? "" : l, n);
		return;
	}
	hold(a, n, false);
	if (name[0] != '\0')
		eventf(a, n, "%s is kept aside as %s", what(a, n, w, t), name);
}

/* A port's log is set aside once the log's writer has put away what was queued: looked at from a
 * timer, so that a slow storage holds nothing up. */
static void on_timer(struct loop *l, void *arg)
{
	struct logaside *a = arg;
	bool more = false;
	(void)l;
	for (int i = 0; i < a->o.count; i++) {
		if (a->waits[i] == 0)
			continue;
		if (--a->waits[i] > 0 && !portlog_idle(a->o.pl, a->o.first + i)) {
			more = true;
			continue;
		}
		a->waits[i] = 0;
		put_aside(a, a->o.first + i, GONE);
		a->o.relog(a->o.arg, a->o.first + i); /* a new port at the number: logged from now on */
	}
	if (!more) {
		loop_timer_cancel(a->o.l, a->timer);
		a->timer = 0;
	}
}

bool logaside_blocked(const struct logaside *a, int n)
{
	return mine(a, n) && (a->held[n - a->o.first] || a->waits[n - a->o.first] > 0);
}

static void load(struct logaside *a)
{
	unsigned bits;
	char err[300];
	if (a->o.held_path == NULL)
		return;
	bool damaged = read_held(a->o.held_path, a->o.first, &bits, err, sizeof err) != 0 && errno != ENOENT;
	/* of a damaged list's numbers those that have a log (all of them without a storage) */
	for (int i = 0; i < a->o.count; i++)
		a->held[i] = (bits & 1u << i) != 0 && (!damaged || a->o.dir == NULL || has_files(a->o.dir, a->o.first + i));
	if (damaged) {
		logf_(a, "the %s held logs (%s): %s", whose(a), a->o.held_path, err);
		eventf(a, 0, "the list of the %s held logs is damaged: every log kept at a %s number is taken for a former %s, set aside and not shown there",
		       whose(a), usb(a) ? "USB console's" : "system's", usb(a) ? "one's" : "system's");
		save_held(a); /* made anew */
	}
	for (int i = 0; a->o.dir != NULL && i < a->o.count; i++)
		if (a->held[i])
			put_aside(a, a->o.first + i, STARTED);
}

bool logaside_held(struct logaside *a, int n)
{
	if (!logaside_blocked(a, n))
		return false;
	if (a->o.dir == NULL || a->waits[n - a->o.first] > 0 || has_files(a->o.dir, n))
		return true;
	hold(a, n, false); /* an administrator has moved or deleted the folder */
	a->o.relog(a->o.arg, n);
	return false;
}

void logaside_new_port(struct logaside *a, int n)
{
	if (a->waits[n - a->o.first] == 0)
		put_aside(a, n, NEW_PORT);
}

void logaside_gone(struct logaside *a, int n)
{
	int i = n - a->o.first;
	if (a->o.pl != NULL && a->o.dir != NULL) {
		a->waits[i] = ASIDE_TRIES;
		if (a->timer == 0 && (a->timer = loop_timer(a->o.l, ASIDE_MS, true, on_timer, a)) < 0) {
			a->timer = 0;
			a->waits[i] = 0;
		}
	}
	if (a->waits[i] == 0)
		put_aside(a, n, GONE);
}

struct logaside *logaside_new(const struct logaside_opts *o)
{
	struct logaside *a = calloc(1, sizeof *a);
	if (a == NULL)
		return NULL;
	a->o = *o;
	a->o.dir = o->dir != NULL ? strdup(o->dir) : NULL;
	a->o.held_path = o->held_path != NULL ? strdup(o->held_path) : NULL;
	if ((o->dir != NULL && a->o.dir == NULL) || (o->held_path != NULL && a->o.held_path == NULL)) {
		free((char *)a->o.dir);
		free((char *)a->o.held_path);
		free(a);
		return NULL;
	}
	load(a);
	return a;
}

void logaside_free(struct logaside *a)
{
	if (a == NULL)
		return;
	if (a->saving) /* (its job is of a) */
		saver_drain(a->o.saver);
	loop_timer_cancel(a->o.l, a->timer);
	free((char *)a->o.dir);
	free((char *)a->o.held_path);
	free(a);
}
