/* SPDX-License-Identifier: GPL-2.0-only */
/* snapshot: see snapshot.h. The model is console/internal/snapshot (keeper.go, poll.go, writer.go). */
#include "snapshot.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>

#include "safefile.h"
#include "syslabel.h"
#include "sysproc.h"

#define FOLDER "snapshots"
#define MACHINE "con-ng-snapshot 1 "
#define CUT_SHORT "\n[cut short: the console service ended]\n"
#define TMPFS_ID 0x01021994 /* statfs: linux/magic.h */

#define HOUR_MS 3600000
#define BAD_MS 60000        /* a storage that failed is not tried again for */
#define MANY_HOUR 24        /* so many begun on the unit in the hour: no port gets a second one of its own */
#define SILENCE_MS 60000    /* the "latest" is written once the port has been silent for this */
#define LATE_MS 600000      /* or this long after the one before */
#define MAX_NOTES 32
#define MAX_STAMPS 64
#define TEXT_MOST 240
#define NOTE_MOST 80
#define HEAD_MOST 1024      /* a file's first bytes read for its first line */
#define ENTRIES_MOST 1024   /* files listed: more are not ours */
#define COUNTED 9999999999  /* a file's number above this does not move the next one: somebody put it there, and an id has no room for more */

#define LOG_OFF "the port's log is off"
#define NO_MEMORY "there is too little memory for it"

/* A place's, in bytes, but for how many are recorded at once. */
struct limits {
	int before, tail, one, spare, at_once;
	int64_t all;
};
static const struct limits on_storage = {30 << 10, 8 << 10, 256 << 10, 4 << 10, 1 << 10, SNAPSHOT_STORAGE};
/* At once in memory: with the most each may have, half of all, so that what runs never pushes out the first
 * ones of an outage. The others wait in the scrollbacks meanwhile. */
static const struct limits in_memory = {14 << 10, 8 << 10, 32 << 10, 2 << 10, 4, SNAPSHOT_MEMORY};

/* One on a storage. */
struct entry {
	struct entry *next; /* the highest number first */
	uint64_t num;
	int64_t at, head, size; /* head: the machine's line */
	int port;               /* 0: not a file of ours, nobody's */
	struct snapshot_owner owner;
	char random[9];
	bool part, running, memory;
	char alert[];
};

struct stamp { /* when the output from a position on came */
	uint64_t pos;
	int64_t at;
};

struct note { /* another alert while a recording runs */
	uint64_t pos, heard;
	int64_t at;
	char *text;
};

struct port;
struct place;

/* A recording: one alert's, noted and perhaps not begun. Its first part is guarded by k->mu. */
struct rec {
	struct rec *next; /* in its place's list */
	struct port *p;   /* NULL: its port is gone, or the writer in memory has it: it is removed */
	struct snapshot_owner owner; /* the port's at the alert (an adoption changes it), */
	char *label;      /* and its label then */
	bool late;        /* it is the port's "latest", and replaces the one before it */
	struct snapcfg conf;
	uint64_t at;      /* where the alert's line begins */
	uint64_t heard;   /* what had come before the piece the alert was found in */
	char *text;
	int64_t when, began;

	bool asked;    /* the hub was asked: */
	uint64_t from; /* nothing before this position is taken */
	char *people;
	uint64_t to;   /* how far the device has come */
	bool ended;    /* to is the end, */
	char why[96];  /* for this */
	struct stamp stamps[MAX_STAMPS];
	int nstamps;
	struct note notes[MAX_NOTES];
	int nnotes, mnotes; /* mnotes: with those dropped, whose texts go with the recording */
	int more;           /* notes past MAX_NOTES */
	struct entry *entry;

	/* The writer's own. */
	uint64_t pos;
	int left;  /* of the first part */
	bool full; /* it is: nothing more until the end */
	bool mid;  /* in the middle of a line */
	int noted; /* notes written */
};

struct port {
	int n; /* 0: no such port */
	struct hub *hub;
	char *label;
	struct snapshot_owner owner;
	struct rec *run, *wait; /* being recorded, and the next one */
	/* The last alert's: why there is none, or its recording, or its id. */
	const char *none;
	struct rec *shown;
	char id[SNAPSHOT_ID_LEN];
	uint64_t latest; /* the number of the last "latest"; 0: none */
	int64_t late_at; /* when it began (0: none) */
	int64_t hour_from;
	int in_hour;
	int64_t moved; /* when the port last sent something, as the look saw */
	uint64_t seen;
};

struct read {
	struct read *next;
	int n;
	char id[SNAPSHOT_ID_LEN];
	snapshot_done_fn done;
	void *arg;
	struct buf text;
	int64_t at, size; /* size < 0: not looked at yet */
	int64_t moved;    /* when the storage last answered */
	enum snapshot_err e;
	bool over;        /* the writer has done with it */
	bool told;        /* nobody waits for it: the writer frees it */
};

enum job_op { JOB_REMOVE, JOB_READ, JOB_ADOPT, JOB_REMOVE_OWNED, JOB_TRIM, JOB_SPARE };

struct job {
	struct job *next;
	enum job_op op;
	int port;
	struct snapshot_owner owner, old;
	char name[SNAPSHOT_ID_LEN + 8];
	struct read *rd;
};

/* A folder of snapshots and its writer: alone it touches the folder. */
struct place {
	struct snapshots *k;
	const char *dir;
	bool memory;
	const struct limits *l;
	pthread_t thread;
	bool runs;
	pthread_cond_t wake;

	/* Under k->mu. */
	struct job *jobs, **jobs_end;
	struct rec *recs, **recs_end;
	int nrecs;
	bool looked, there; /* the log storage: whether there is one, not in RAM */
	bool scanned;       /* its list is made */
	bool calls;         /* it is in a call, */
	int64_t call_at;    /* since */
	int64_t bad_to;     /* it failed: not tried again before */
	bool last;          /* the writer ends when there is nothing left to do */
	bool nudged;
	/* What the writer asks the loop for: at most max bytes of r's port from at on, in raw. */
	struct rec *ask;
	uint64_t ask_at, lost;
	size_t ask_max, got;

	/* The writer's own. */
	bool dirty, said;
	int64_t synced, look_at;
	dev_t dev;
	ino_t ino;
	unsigned char *raw; /* SNAPSHOT_PIECE */
	struct buf buf;
};

struct snapshots {
	struct snapshot_opts o;
	char *run, *logs;
	pthread_mutex_t mu; /* everything below; never held for a storage */
	pthread_cond_t end; /* snapshot_end waits */
	struct snapcfg cfg;
	struct place mem, disk;
	struct entry *entries;
	uint64_t num; /* the highest */
	int64_t hour_from;
	int in_hour;
	bool started, ending;
	bool over; /* snapshot_end has come back */
	bool freed; /* snapshot_free was called */
	bool left; /* left: the writers were left to their storage */
	int threads;
	bool kicked;     /* the loop is to look now */
	struct read *reads;
	int readers;
	int64_t timer, soon;
	int nslots;
	struct port port[]; /* by sys_slot */
};

static void get_clock(const struct snapshots *k, clockid_t id, struct timespec *ts)
{
	if (k->o.clock != NULL)
		(void)k->o.clock->now(k->o.clock->arg, id, ts);
	else
		clock_gettime(id, ts);
}

static int64_t now_ms(const struct snapshots *k)
{
	struct timespec ts;
	get_clock(k, CLOCK_MONOTONIC, &ts); /* not the loop's, which a writer may outlive */
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + HOUR_MS; /* never 0 */
}

static int64_t wall(const struct snapshots *k)
{
	struct timespec ts;
	get_clock(k, CLOCK_REALTIME, &ts);
	return ts.tv_sec;
}

static struct port *port_of(const struct snapshots *k, int n)
{
	int i = k != NULL && !k->over ? sys_slot(n, k->o.nports) : -1;
	return i >= 0 && k->port[i].n != 0 ? (struct port *)&k->port[i] : NULL;
}

/* ---- the loop is told, and a writer ---- */

static void kick(struct snapshots *k) /* k->mu held; from any thread */
{
	k->kicked = true;
	if (!k->ending)
		(void)loop_wake(k->o.l);
	pthread_cond_signal(&k->end);
}

static void nudge(struct place *pl) /* k->mu held */
{
	pl->nudged = true;
	pthread_cond_signal(&pl->wake);
}

/* k->mu held. */
static struct job *do_job(struct place *pl, enum job_op op)
{
	struct job *j = calloc(1, sizeof *j);
	if (j == NULL)
		return NULL;
	j->op = op;
	*pl->jobs_end = j;
	pl->jobs_end = &j->next;
	nudge(pl);
	return j;
}

static bool slow(const struct place *pl) /* k->mu held */
{
	return pl->calls && now_ms(pl->k) - pl->call_at >= SNAPSHOT_SLOW_MS;
}

/* ---- entries ---- */

static void name_of(const struct entry *e, bool part, char out[SNAPSHOT_ID_LEN + 8])
{
	snprintf(out, SNAPSHOT_ID_LEN + 8, "%06llu-%s.%s", (unsigned long long)e->num, e->random, part ? "part" : "txt");
}

static void id_of(const struct entry *e, char out[SNAPSHOT_ID_LEN])
{
	snprintf(out, SNAPSHOT_ID_LEN, "%06llu-%s", (unsigned long long)e->num, e->random);
}

/* Go's fileName and ID: 6 to 11 digits, "-", 8 hex digits, then after. The number, or -1. */
static int64_t parse_name(const char *s, const char *after)
{
	size_t d = strspn(s, "0123456789");
	if (d < 6 || d > 11 || s[d] != '-' || strspn(s + d + 1, "0123456789abcdef") != 8 || strcmp(s + d + 9, after) != 0)
		return -1;
	return strtoll(s, NULL, 10);
}

bool snapshot_id_ok(const char *id)
{
	return parse_name(id, "") >= 0;
}

/* The highest number first. */
static void insert(struct snapshots *k, struct entry *e)
{
	struct entry **at = &k->entries;
	while (*at != NULL && (*at)->num > e->num)
		at = &(*at)->next;
	e->next = *at;
	*at = e;
}

static bool same(const struct snapshot_owner *a, const struct snapshot_owner *b)
{
	return memcmp(a, b, sizeof *a) == 0;
}

static bool visible(const struct snapshots *k, const struct entry *e)
{
	const struct port *p = port_of(k, e->port);
	return p != NULL && same(&p->owner, &e->owner);
}

static struct entry *by_id(const struct snapshots *k, const char *id)
{
	char x[SNAPSHOT_ID_LEN];
	for (struct entry *e = k->entries; e != NULL; e = e->next) {
		id_of(e, x);
		if (strcmp(x, id) == 0)
			return e;
	}
	return NULL;
}

/* e is on the list no more, and gone. */
static void forget(struct snapshots *k, struct entry *e)
{
	struct entry **at = &k->entries;
	while (*at != e)
		at = &(*at)->next;
	*at = e->next;
	struct port *p = port_of(k, e->port);
	if (p != NULL && p->latest == e->num)
		p->latest = 0;
	free(e);
}

/* ---- the texts ---- */

/* An alert's text fit for one line: what is no UTF-8 "?", control bytes spaces. Malloc'd. */
static char *clean(const char *s, size_t len, size_t most, const char *after)
{
	struct buf b = {0};
	bool bad = false;
	for (size_t i = 0, w; i < len; i += w) {
		int32_t r = go_decode_rune((const unsigned char *)s + i, len - i, &w);
		bool wrong = r == 0xfffd && w == 1;
		if (b.len + (wrong ? 1 : w) > most) {
			buf_adds(&b, after);
			break;
		}
		if (!wrong)
			buf_add(&b, r < 0x20 || r == 0x7f ? " " : s + i, w);
		else if (!bad)
			buf_adds(&b, "?");
		bad = wrong;
	}
	if (buf_str(&b) == NULL || b.oom) {
		buf_free(&b);
		return NULL;
	}
	return b.p;
}

static void add_time(struct buf *b, int64_t at)
{
	struct tm tm;
	time_t t = (time_t)at;
	gmtime_r(&t, &tm);
	buf_addf(b, "%02d:%02d:%02d ", tm.tm_hour, tm.tm_min, tm.tm_sec);
}

static void add_day(struct buf *b, int64_t at, const char *fmt)
{
	struct tm tm;
	time_t t = (time_t)at;
	char s[40];
	gmtime_r(&t, &tm);
	strftime(s, sizeof s, fmt, &tm);
	buf_adds(b, s);
}

static void add_thousands(struct buf *b, uint64_t n)
{
	if (n >= 1000) {
		add_thousands(b, n / 1000);
		buf_addf(b, ",%03u", (unsigned)(n % 1000));
	} else {
		buf_addf(b, "%u", (unsigned)n);
	}
}

static void add_overwritten(struct buf *b, uint64_t n)
{
	buf_adds(b, "[");
	add_thousands(b, n);
	buf_adds(b, " bytes were overwritten before they could be saved]\n");
}

const char *snapshot_err_text(enum snapshot_err e)
{
	static const char *const t[] = {"", "no such snapshot", "the storage does not answer", "it is still being recorded",
					"the storage did not give it", "the unit is stopping"};
	return t[e];
}

/* ---- owners ---- */

const struct snapshot_owner *snapshot_owner_of(struct snapshot_owner *out, const char *const *facts, int n)
{
	struct sha384 h;
	sha384_start(&h);
	for (int i = 0; i < n; i++)
		sha384_add(&h, facts[i], strlen(facts[i]) + 1);
	sha384_end(&h, out->mark);
	return out;
}

static const struct snapshot_owner serial; /* all 0: "-" in a file */

static void owner_text(const struct snapshot_owner *o, char out[2 * SHA384_LEN + 1])
{
	if (memcmp(o, &serial, sizeof serial) == 0) {
		strcpy(out, "-");
		return;
	}
	for (int i = 0; i < SHA384_LEN; i++)
		snprintf(out + 2 * i, 3, "%02x", o->mark[i]);
}

static int hex(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool owner_parse(const char *s, size_t len, struct snapshot_owner *o)
{
	*o = serial;
	if (len == 1 && s[0] == '-')
		return true;
	if (len != 2 * SHA384_LEN)
		return false;
	for (int i = 0; i < SHA384_LEN; i++) {
		int a = hex(s[2 * i]), b = hex(s[2 * i + 1]);
		if (a < 0 || b < 0)
			return false;
		o->mark[i] = (unsigned char)(a << 4 | b);
	}
	return true;
}

/* ---- the folder ---- */

/* Every use of the folder: how long it takes is seen. */
static int begin_call(struct place *pl, const char *op)
{
	struct snapshots *k = pl->k;
	pthread_mutex_lock(&k->mu);
	pl->calls = true;
	pl->call_at = now_ms(k);
	pthread_mutex_unlock(&k->mu);
	int e = k->o.step != NULL ? k->o.step(k->o.arg, pl->memory, op) : 0;
	errno = e;
	return e != 0 ? -1 : 0;
}

static int end_call(struct place *pl, int rc)
{
	int e = errno;
	pthread_mutex_lock(&pl->k->mu);
	pl->calls = false;
	pthread_mutex_unlock(&pl->k->mu);
	errno = e;
	return rc;
}

/* The folder itself, made if create: the storage's own is never made, nor is anything in what stands in
 * its place once the drive was taken away: RAM. */
static int folder(struct place *pl, bool create)
{
	int top = open(pl->dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (top < 0)
		return -1;
	struct stat st;
	if (create && !pl->memory && (fstat(top, &st) != 0 || st.st_dev != pl->dev || st.st_ino != pl->ino)) {
		close(top);
		pl->look_at = 0; /* the writer looks at once */
		errno = ENODEV;
		return -1;
	}
	if (create && mkdirat(top, FOLDER, 0700) != 0 && errno != EEXIST) {
		int e = errno;
		close(top);
		errno = e;
		return -1;
	}
	int fd = openat(top, FOLDER, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC), e = errno;
	close(top);
	errno = e;
	return fd;
}

/* A plain file in it. */
static int file(struct place *pl, const char *name, int flags)
{
	int top = folder(pl, (flags & O_CREAT) != 0);
	if (top < 0)
		return -1;
	int fd = openat(top, name, flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600), e = errno;
	close(top);
	struct stat st;
	if (fd >= 0 && (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))) {
		close(fd);
		fd = -1;
		e = EINVAL;
	}
	errno = e;
	return fd;
}

/* All n bytes at at (< 0: at the end), and the file closed. */
static int put_all(int fd, const char *b, size_t n, off_t at)
{
	if (fd < 0)
		return -1;
	int rc = 0;
	while (n > 0 && rc == 0) {
		ssize_t w = at < 0 ? write(fd, b, n) : pwrite(fd, b, n, at);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			if (w == 0)
				errno = EIO;
			rc = -1;
			break;
		}
		b += w;
		n -= (size_t)w;
		if (at >= 0)
			at += w;
	}
	int e = errno;
	if (close(fd) != 0 && rc == 0)
		return -1;
	errno = e;
	return rc;
}

static int f_make(struct place *pl, const char *name)
{
	int fd = begin_call(pl, "make") == 0 ? file(pl, name, O_WRONLY | O_CREAT | O_EXCL) : -1;
	return end_call(pl, fd >= 0 ? close(fd) : -1);
}

static int f_append(struct place *pl, const char *name, const char *b, size_t n)
{
	return end_call(pl, begin_call(pl, "append") == 0 ? put_all(file(pl, name, O_WRONLY | O_APPEND), b, n, -1) : -1);
}

static int f_patch(struct place *pl, const char *name, const char *b, size_t n, off_t at)
{
	return end_call(pl, begin_call(pl, "patch") == 0 ? put_all(file(pl, name, O_WRONLY), b, n, at) : -1);
}

static ssize_t f_read(struct place *pl, const char *name, void *b, size_t n, int64_t at)
{
	ssize_t got = -1;
	if (begin_call(pl, "read") == 0) {
		int fd = file(pl, name, O_RDONLY);
		if (fd >= 0) {
			got = pread(fd, b, n, (off_t)at);
			int e = errno;
			close(fd);
			errno = e;
		}
	}
	return end_call(pl, 0) == 0 ? got : -1;
}

static int64_t f_size(struct place *pl, const char *name)
{
	struct stat st;
	int64_t size = -1;
	if (begin_call(pl, "size") == 0) {
		int fd = file(pl, name, O_RDONLY);
		if (fd >= 0) {
			size = fstat(fd, &st) == 0 ? (int64_t)st.st_size : -1;
			close(fd);
		}
	}
	(void)end_call(pl, 0);
	return size;
}

static int f_rename(struct place *pl, const char *from, const char *to)
{
	int rc = -1;
	if (begin_call(pl, "rename") == 0) {
		int fd = folder(pl, false);
		if (fd >= 0) {
			rc = renameat(fd, from, fd, to);
			int e = errno;
			close(fd);
			errno = e;
		}
	}
	return end_call(pl, rc);
}

static int f_remove(struct place *pl, const char *name)
{
	int rc = -1;
	if (begin_call(pl, "remove") == 0) {
		int fd = folder(pl, false);
		if (fd >= 0) {
			rc = unlinkat(fd, name, 0) == 0 || errno == ENOENT ? 0 : -1;
			int e = errno;
			close(fd);
			errno = e;
		}
	}
	return end_call(pl, rc);
}

/* The names too: a file made or renamed is there after a power cut. */
static int f_sync(struct place *pl)
{
	if (pl->memory)
		return 0;
	int rc = -1;
	if (begin_call(pl, "sync") == 0) {
		int fd = folder(pl, false);
		if (fd >= 0) {
			rc = syncfs(fd);
			int e = errno;
			close(fd);
			errno = e;
		}
	}
	return end_call(pl, rc);
}

/* Said once that the folder cannot be used, until it can again. */
static void failed(struct place *pl)
{
	int e = errno;
	if (pl->said)
		return;
	pl->said = true;
	char line[200];
	snprintf(line, sizeof line, "alert snapshots: %s: %s", pl->memory ? "in memory" : "the log storage", safefile_errstr(e));
	if (pl->k->o.say != NULL && !pl->k->left)
		pl->k->o.say(pl->k->o.say_arg, line);
}

static void remove_file(struct place *pl, const char *name)
{
	if (f_remove(pl, name) != 0)
		failed(pl);
	pl->dirty = true;
}

/* ---- recordings ---- */

static void rec_free(struct rec *r)
{
	if (r == NULL)
		return;
	for (int i = 0; i < r->mnotes; i++)
		free(r->notes[i].text);
	free(r->text);
	free(r->people);
	free(r->label);
	free(r);
}

static void take_out(struct place *pl, struct rec *r) /* k->mu held */
{
	struct rec **at = &pl->recs;
	while (*at != r)
		at = &(*at)->next;
	*at = r->next;
	if (pl->recs_end == &r->next)
		pl->recs_end = at;
	r->next = NULL;
	pl->nrecs--;
	if (r->p != NULL && r->p->run == r)
		r->p->run = NULL;
	kick(pl->k);
}

/* A recording's end; why: there is no snapshot of it (NULL: there is one). k->mu held. */
static void let_go(struct place *pl, struct rec *r, const char *why)
{
	take_out(pl, r);
	if (r->p != NULL && r->p->shown == r) {
		r->p->shown = NULL;
		r->p->none = why;
	}
	rec_free(r);
}

static void drop(struct place *pl, struct rec *r, const char *why)
{
	pthread_mutex_lock(&pl->k->mu);
	let_go(pl, r, why);
	pthread_mutex_unlock(&pl->k->mu);
}

/* What r's port sent from at on, in pl->raw: the loop is asked, as the hubs are its own. */
static size_t hub_bytes(struct place *pl, struct rec *r, uint64_t at, size_t max, uint64_t *lost)
{
	struct snapshots *k = pl->k;
	*lost = 0;
	if (pl->raw == NULL && (pl->raw = malloc(SNAPSHOT_PIECE)) == NULL)
		return 0;
	pthread_mutex_lock(&k->mu);
	pl->ask = r;
	pl->ask_at = at;
	pl->ask_max = max < SNAPSHOT_PIECE ? max : SNAPSHOT_PIECE;
	pl->got = 0;
	pl->lost = 0;
	if (!k->ending) /* (no kick: a look at everything would have the writer go round without a pause) */
		(void)loop_wake(k->o.l);
	pthread_cond_signal(&k->end);
	while (pl->ask != NULL && !k->left)
		pthread_cond_wait(&pl->wake, &k->mu);
	size_t got = k->left ? 0 : pl->got;
	*lost = pl->lost;
	pthread_mutex_unlock(&k->mu);
	return got;
}

/* The loop's half. k->mu held. */
static void answer(struct place *pl)
{
	struct rec *r = pl->ask;
	if (r == NULL)
		return;
	if (r->p != NULL && r->p->hub != NULL)
		pl->got = hub_read_at(r->p->hub, pl->raw, pl->ask_max, pl->ask_at, &pl->lost);
	pl->ask = NULL;
	pthread_cond_signal(&pl->wake);
}

/* ---- room ---- */

static bool fits(struct place *pl, int more)
{
	struct snapshots *k = pl->k;
	int n = more;
	int64_t bytes = (int64_t)more * pl->l->one;
	pthread_mutex_lock(&k->mu);
	for (const struct entry *e = k->entries; e != NULL; e = e->next)
		if (e->memory == pl->memory) {
			bytes += e->running ? pl->l->one : e->size;
			n++;
		}
	bool ok = n <= k->cfg.keep && bytes <= pl->l->all;
	pthread_mutex_unlock(&k->mu);
	return ok;
}

/* Who goes first: the oldest of those that nobody has any more, then the oldest of the port that has
 * the most (so that a device that keeps shouting pushes out its own, not the first of an outage). NULL:
 * all are being recorded. k->mu held. */
static struct entry *first_to_go(const struct place *pl)
{
	const struct snapshots *k = pl->k;
	struct entry *out = NULL;
	int most = 0;
	for (struct entry *e = k->entries; e != NULL; e = e->next) {
		if (e->memory != pl->memory || e->running)
			continue;
		int has = INT_MAX;
		if (visible(k, e)) {
			has = 0;
			for (const struct entry *x = k->entries; x != NULL; x = x->next)
				has += x->memory == pl->memory && x->port == e->port && visible(k, x);
		}
		if (out == NULL || has >= most) { /* (the older ones come later) */
			out = e;
			most = has;
		}
	}
	return out;
}

/* Remove e. k->mu held, and let go of meanwhile. */
static void remove_entry(struct place *pl, struct entry *e)
{
	char name[SNAPSHOT_ID_LEN + 8];
	name_of(e, e->part, name);
	forget(pl->k, e);
	pthread_mutex_unlock(&pl->k->mu);
	remove_file(pl, name);
	pthread_mutex_lock(&pl->k->mu);
}

static bool room(struct place *pl, int more)
{
	struct snapshots *k = pl->k;
	while (!fits(pl, more)) {
		pthread_mutex_lock(&k->mu);
		struct entry *e = first_to_go(pl);
		if (e != NULL)
			remove_entry(pl, e);
		pthread_mutex_unlock(&k->mu);
		if (e == NULL)
			return false;
	}
	return true;
}

/* ---- the list ---- */

/* A file's first line. The entry (its number and name the caller's), and where the owner stands. */
static struct entry *parse_machine(const char *b, size_t len, off_t *owner_at)
{
	const char *nl = memchr(b, '\n', len);
	int64_t port = 0, at = 0;
	const char *owner = "", *alert = "";
	size_t olen = 0, alen = 0;
	struct snapshot_owner o = serial;
	if (nl != NULL && len > sizeof MACHINE && memcmp(b, MACHINE, sizeof MACHINE - 1) == 0) {
		char *e;
		port = strtoll(b + sizeof MACHINE - 1, &e, 10);
		owner = *e == ' ' ? e + 1 : e;
		olen = strcspn(owner, " \n");
		at = strtoll(owner + olen, &e, 10);
		alert = *e == ' ' ? e + 1 : e;
		alen = alert <= nl ? (size_t)(nl - alert) : 0;
		if (port < 1 || port > INT_MAX || *e != ' ' || !owner_parse(owner, olen, &o))
			port = 0;
	}
	struct entry *e = calloc(1, sizeof *e + (port != 0 ? alen : 0) + 1);
	if (e == NULL || port == 0)
		return e;
	e->port = (int)port;
	e->owner = o;
	e->at = at;
	e->head = nl + 1 - b;
	memcpy(e->alert, alert, alen);
	if (owner_at != NULL)
		*owner_at = owner - b;
	return e;
}

static int list(struct place *pl, char ***out)
{
	int n = -1;
	char **v = NULL;
	if (begin_call(pl, "list") == 0) {
		int fd = folder(pl, false);
		struct stat st;
		if (fd < 0 && errno == ENOENT && stat(pl->dir, &st) == 0)
			n = 0;
		DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
		if (d != NULL) {
			n = 0;
			v = malloc(ENTRIES_MOST * sizeof *v);
			for (struct dirent *e; v != NULL && n < ENTRIES_MOST && (e = readdir(d)) != NULL;)
				if ((parse_name(e->d_name, ".txt") >= 0 || parse_name(e->d_name, ".part") >= 0) &&
				    (v[n] = strdup(e->d_name)) != NULL)
					n++;
			closedir(d);
		} else if (fd >= 0) {
			close(fd);
		}
	}
	*out = v;
	return end_call(pl, n);
}

/* Make the list, and end what the service's end cut short. */
static void scan(struct place *pl)
{
	struct snapshots *k = pl->k;
	char **names, head[HEAD_MOST + 1], id[SNAPSHOT_ID_LEN + 8];
	int n = list(pl, &names);
	if (n < 0)
		failed(pl);
	for (int i = 0; i < n; i++) {
		char *name = names[i];
		size_t len = strlen(name);
		bool part = strcmp(name + len - 5, ".part") == 0;
		ssize_t got = f_read(pl, name, head, HEAD_MOST, 0);
		struct entry *e = NULL;
		if (got >= 0) {
			head[got] = '\0';
			e = parse_machine(head, (size_t)got, NULL);
		}
		if (e == NULL) {
			failed(pl);
			free(name);
			continue;
		}
		e->num = strtoull(name, NULL, 10);
		e->memory = pl->memory;
		e->part = part;
		memcpy(e->random, strchr(name, '-') + 1, 8);
		if (part) {
			(void)f_append(pl, name, CUT_SHORT, sizeof CUT_SHORT - 1);
			name_of(e, false, id);
			if (f_rename(pl, name, id) == 0)
				e->part = false;
			pl->dirty = true;
		}
		name_of(e, e->part, id);
		e->size = f_size(pl, id);
		pthread_mutex_lock(&k->mu);
		if (e->num > k->num && e->num <= COUNTED)
			k->num = e->num;
		if (e->size >= 0) {
			insert(k, e);
			e = NULL;
		}
		pthread_mutex_unlock(&k->mu);
		free(e);
		free(name);
	}
	free(names);
	pthread_mutex_lock(&k->mu);
	pl->scanned = true;
	pthread_mutex_unlock(&k->mu);
	(void)room(pl, 0);
}

/* The log storage looked at: another one than before begins anew. */
static void look(struct place *pl)
{
	struct snapshots *k = pl->k;
	struct stat st = {0};
	struct statfs fs;
	pl->look_at = now_ms(k) + SNAPSHOT_LOOK_MS;
	bool there = begin_call(pl, "stat") == 0 && stat(pl->dir, &st) == 0 && S_ISDIR(st.st_mode);
	if (there && k->o.in_ram >= 0)
		there = k->o.in_ram == 0 && statfs(pl->dir, &fs) == 0 && fs.f_type != TMPFS_ID;
	(void)end_call(pl, 0);
	pthread_mutex_lock(&k->mu);
	pl->looked = true;
	if (there == pl->there && (!there || (st.st_dev == pl->dev && st.st_ino == pl->ino))) {
		pthread_mutex_unlock(&k->mu);
		return;
	}
	for (struct rec *r; (r = pl->recs) != NULL;)
		let_go(pl, r, "the storage was changed");
	for (struct entry *e = k->entries, *next; e != NULL; e = next) {
		next = e->next;
		if (!e->memory)
			forget(k, e);
	}
	pl->there = there;
	pl->dev = st.st_dev;
	pl->ino = st.st_ino;
	pl->scanned = false;
	pl->bad_to = 0;
	pl->said = pl->dirty = false;
	pthread_mutex_unlock(&k->mu);
	if (there)
		scan(pl);
}

/* ---- writing ---- */

/* The lines before the alert: malloc'd, *len of them from *from on. */
static char *before(struct place *pl, struct rec *r, uint64_t from, int lines, size_t *start, size_t *len, int *count, uint64_t *gone)
{
	uint64_t most = (uint64_t)pl->l->before, at = r->at > most && r->at - most > from ? r->at - most : from;
	bool cut = at > from; /* it begins within a line */
	char *all = malloc(r->at > at ? (size_t)(r->at - at) : 1);
	size_t n = 0;
	*gone = 0;
	while (all != NULL && at < r->at) {
		uint64_t lost, want = r->at - at;
		size_t got = hub_bytes(pl, r, at, want < SNAPSHOT_PIECE ? (size_t)want : SNAPSHOT_PIECE, &lost);
		if (lost > 0) {
			n = 0;
			cut = true;
			if (lost >= want) {
				*gone += want;
				break;
			}
			*gone += lost;
			at += lost;
			if (got > want - lost)
				got = (size_t)(want - lost);
		}
		if (got == 0)
			break;
		memcpy(all + n, pl->raw, got);
		n += got;
		at += got;
	}
	size_t s = 0;
	int have = 0;
	for (size_t i = n; i > 0; i--)
		if (all[i - 1] == '\n' && have++ == lines) {
			s = i;
			cut = false;
			break;
		}
	const char *nl = cut && n > 0 ? memchr(all, '\n', n) : NULL;
	if (nl != NULL)
		s = (size_t)(nl + 1 - all);
	*count = 0;
	for (size_t i = s; i < n; i++)
		*count += all[i] == '\n';
	*start = s;
	*len = n - s;
	return all;
}

/* Whether a recording may begin in memory now: the IM4248 has little. */
static bool enough(const struct snapshots *k)
{
	long kb = k->o.available != NULL ? k->o.available(k->o.arg) : sysproc_available_kb();
	return kb < 0 || kb >= SNAPSHOT_LOW_KB;
}

/* Begin a recording: its file, with the lines before the alert. false: there is none. */
static bool begin_file(struct place *pl, struct rec *r)
{
	struct snapshots *k = pl->k;
	if (pl->memory && !enough(k)) {
		drop(pl, r, NO_MEMORY);
		return false;
	}
	if (r->late && !fits(pl, 1)) { /* the one it replaces goes now */
		pthread_mutex_lock(&k->mu);
		struct entry *old = k->entries;
		while (old != NULL && (r->p == NULL || old->num != r->p->latest))
			old = old->next;
		if (old != NULL && old->memory == pl->memory && !old->running)
			remove_entry(pl, old);
		pthread_mutex_unlock(&k->mu);
	}
	if (!room(pl, 1)) {
		drop(pl, r, "there is no room");
		return false;
	}
	unsigned char rnd[4] = {0};
	int ur = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (ur >= 0) {
		if (read(ur, rnd, sizeof rnd) != (ssize_t)sizeof rnd)
			memset(rnd, 0, sizeof rnd);
		close(ur);
	}
	struct entry *e = calloc(1, sizeof *e + strlen(r->text) + 1);
	struct buf head = {0};
	char owner[2 * SHA384_LEN + 1], id[SNAPSHOT_ID_LEN], name[SNAPSHOT_ID_LEN + 8];
	pthread_mutex_lock(&k->mu);
	if (e == NULL || r->p == NULL) {
		let_go(pl, r, NO_MEMORY);
		pthread_mutex_unlock(&k->mu);
		free(e);
		return false;
	}
	uint64_t from = r->from, gone;
	e->num = ++k->num;
	e->port = r->p->n;
	e->owner = r->owner;
	e->at = r->when;
	e->part = e->running = true;
	e->memory = pl->memory;
	strcpy(e->alert, r->text);
	snprintf(e->random, sizeof e->random, "%02x%02x%02x%02x", rnd[0], rnd[1], rnd[2], rnd[3]);
	id_of(e, id);
	name_of(e, true, name);
	owner_text(&e->owner, owner);
	buf_addf(&head, MACHINE "%d %s %lld %s\n", e->port, owner, (long long)e->at, e->alert);
	e->head = (int64_t)head.len;
	buf_addf(&head, "con-ng snapshot %s\nport:      %s\nalert:     ", id, r->label);
	pthread_mutex_unlock(&k->mu);

	size_t start, len;
	int lines;
	char *all = before(pl, r, from, r->conf.lines, &start, &len, &lines, &gone);
	add_day(&head, r->when, "%Y-%m-%d %H:%M:%S UTC  ");
	buf_addf(&head, "%s\nconnected: %s\nkept:      %d lines before, up to %d s after\n\n--- before (no times are known for these lines) ---\n",
		 r->text, r->people != NULL ? r->people : "nobody", lines, r->conf.seconds);
	if (gone > 0)
		add_overwritten(&head, gone);
	static const char after[] = "\n--- the alert, and what came after it ---\n";
	size_t skip = len == 0 || all[start + len - 1] == '\n';
	int64_t size = (int64_t)(head.len + len + sizeof after - 1 - skip);
	errno = ENOMEM;
	bool made = all != NULL && !head.oom && f_make(pl, name) == 0;
	int rc = made && f_append(pl, name, head.p, head.len) == 0 && (len == 0 || f_append(pl, name, all + start, len) == 0) &&
		 f_append(pl, name, after + skip, sizeof after - 1 - skip) == 0 ? 0 : -1;
	int err = errno;
	free(all);
	buf_free(&head);
	if (rc != 0) {
		if (made)
			(void)f_remove(pl, name);
		free(e);
		errno = err;
		failed(pl);
		pthread_mutex_lock(&k->mu);
		struct port *p = r->p;
		pl->bad_to = now_ms(k) + BAD_MS;
		if (!pl->memory && p != NULL && p->wait == NULL && same(&r->owner, &p->owner)) { /* to the one in memory, by the loop */
			take_out(pl, r);
			p->wait = r;
		} else {
			let_go(pl, r, pl->memory ? "the memory for it could not be had" : "the storage is full, or fails");
		}
		pthread_mutex_unlock(&k->mu);
		return false;
	}
	pl->said = false;
	pl->dirty = true;
	r->pos = r->at;
	r->left = pl->l->one - (int)(size - e->head) - pl->l->tail - pl->l->spare;
	pthread_mutex_lock(&k->mu);
	if (r->p == NULL) { /* gone meanwhile */
		let_go(pl, r, NULL);
		pthread_mutex_unlock(&k->mu);
		remove_file(pl, name);
		free(e);
		return false;
	}
	e->size = size;
	e->owner = r->owner; /* (adopted meanwhile: the file is marked by adopt, which comes after this) */
	r->entry = e;
	insert(k, e);
	if (r->p->shown == r)
		strcpy(r->p->id, id);
	pthread_mutex_unlock(&k->mu);
	return true;
}

/* What the writer needs of a recording's shared part. */
struct view {
	uint64_t to;
	bool ended;
	struct stamp stamps[MAX_STAMPS];
	int nstamps, nnotes, more;
	char why[sizeof ((struct rec *)0)->why];
};

/* Write what is ready. false: the storage took it not, and the recording is over, with what was written
 * until then. */
static bool put(struct place *pl, struct rec *r)
{
	struct snapshots *k = pl->k;
	char name[SNAPSHOT_ID_LEN + 8];
	if (pl->buf.len == 0 && !pl->buf.oom)
		return true;
	name_of(r->entry, true, name);
	errno = ENOMEM;
	int rc = pl->buf.oom ? -1 : f_append(pl, name, pl->buf.p, pl->buf.len);
	if (rc != 0)
		failed(pl);
	pthread_mutex_lock(&k->mu);
	if (rc != 0) {
		pl->bad_to = now_ms(k) + BAD_MS;
		r->entry->running = false;
		let_go(pl, r, NULL);
		pthread_mutex_unlock(&k->mu);
		buf_free(&pl->buf);
		return false;
	}
	r->entry->size += (int64_t)pl->buf.len;
	pthread_mutex_unlock(&k->mu);
	pl->buf.len = 0;
	pl->dirty = true;
	return true;
}

static void add_note(struct buf *b, const struct note *n)
{
	add_time(b, n->at);
	buf_addf(b, "[another alert: %s]\n", n->text);
}

/* What was overwritten in the scrollback before it was read. */
static void skipped(struct place *pl, struct rec *r, const struct view *v, uint64_t lost)
{
	if (lost > v->to - r->pos)
		lost = v->to - r->pos;
	if (lost == 0)
		return;
	if (r->mid)
		buf_adds(&pl->buf, "\n");
	add_overwritten(&pl->buf, lost);
	r->pos += lost;
	r->mid = true; /* what follows is the middle of a line */
}

/* Add raw, which stands at r->pos, with the time before each line and the other alerts where they were;
 * at most most bytes more or less. How much of raw it took. */
static size_t format(struct place *pl, struct rec *r, const struct view *v, size_t len, size_t most)
{
	size_t from = pl->buf.len, i;
	int s = 0;
	for (i = 0; i < len && pl->buf.len - from < most && !pl->buf.oom; i++) {
		if (!r->mid) {
			uint64_t at = r->pos + i;
			for (; r->noted < v->nnotes && r->notes[r->noted].pos <= at; r->noted++)
				add_note(&pl->buf, &r->notes[r->noted]);
			while (s + 1 < v->nstamps && v->stamps[s + 1].pos <= at)
				s++;
			add_time(&pl->buf, v->stamps[s].at);
			r->mid = true;
		}
		size_t end = i;
		while (end < len && pl->raw[end] != '\n' && end - i < 256)
			end++;
		if (end < len && pl->raw[end] == '\n') {
			end++;
			r->mid = false;
		}
		buf_add(&pl->buf, pl->raw + i, end - i);
		i = end - 1;
	}
	r->pos += i;
	return i;
}

/* The last of what the device sent: a crash's end is always there. */
static void tail(struct place *pl, struct rec *r, const struct view *v)
{
	size_t had = pl->buf.len, most = (size_t)pl->l->tail + 200;
	uint64_t pos = r->pos;
	bool mid = r->mid;
	int noted = r->noted;
	for (uint64_t keep = (uint64_t)pl->l->tail;; keep = keep * 3 / 4) { /* the times make it longer */
		uint64_t left = v->to - r->pos;
		if (left > keep) {
			if (r->mid)
				buf_adds(&pl->buf, "\n");
			buf_adds(&pl->buf, "[");
			add_thousands(&pl->buf, left - keep);
			buf_adds(&pl->buf, " bytes left out]\n");
			r->pos += left - keep;
			r->mid = true;
		}
		size_t from = pl->buf.len;
		bool last = keep < 512;
		while (r->pos < v->to && (last || pl->buf.len - from <= most)) {
			uint64_t lost, want = v->to - r->pos;
			size_t n = hub_bytes(pl, r, r->pos, want < SNAPSHOT_PIECE ? (size_t)want : SNAPSHOT_PIECE, &lost);
			skipped(pl, r, v, lost);
			if (n > v->to - r->pos)
				n = (size_t)(v->to - r->pos);
			if (n == 0) {
				r->pos = v->to;
				break;
			}
			format(pl, r, v, n, last ? SIZE_MAX : most + 1);
			if (pl->buf.oom)
				return;
		}
		if (last || (r->pos >= v->to && pl->buf.len - from <= most))
			return;
		pl->buf.len = had;
		r->pos = pos;
		r->mid = mid;
		r->noted = noted;
	}
}

/* Give a recording that is whole its name. */
static void finish(struct place *pl, struct rec *r)
{
	char part[SNAPSHOT_ID_LEN + 8], whole[SNAPSHOT_ID_LEN + 8];
	name_of(r->entry, true, part);
	name_of(r->entry, false, whole);
	int rc = f_rename(pl, part, whole);
	if (rc != 0)
		failed(pl);
	pthread_mutex_lock(&pl->k->mu);
	if (rc == 0)
		r->entry->part = false;
	r->entry->running = false;
	pl->dirty = true;
	let_go(pl, r, NULL);
	pthread_mutex_unlock(&pl->k->mu);
}

/* Write what has come since the last time, and the end. */
static void more(struct place *pl, struct rec *r)
{
	struct snapshots *k = pl->k;
	struct view v;
	pthread_mutex_lock(&k->mu);
	if (r->p == NULL) { /* its port is gone, and it with it */
		struct entry *e = r->entry;
		let_go(pl, r, NULL);
		if (e != NULL)
			remove_entry(pl, e);
		pthread_mutex_unlock(&k->mu);
		return;
	}
	if (r->entry == NULL) {
		pthread_mutex_unlock(&k->mu);
		return;
	}
	v.to = r->to;
	v.ended = r->ended;
	memcpy(v.stamps, r->stamps, sizeof v.stamps);
	v.nstamps = r->nstamps;
	v.more = r->more;
	memcpy(v.why, r->why, sizeof v.why);
	/* Not yet those of which it is not known that they came with the log on. */
	for (v.nnotes = 0; v.nnotes < r->nnotes && (r->ended || r->notes[v.nnotes].heard < r->to);)
		v.nnotes++;
	pthread_mutex_unlock(&k->mu);

	pl->buf.len = 0;
	while (!r->full && r->pos < v.to) {
		uint64_t lost, want = v.to - r->pos;
		size_t n = hub_bytes(pl, r, r->pos, want < SNAPSHOT_PIECE ? (size_t)want : SNAPSHOT_PIECE, &lost), used = 0;
		skipped(pl, r, &v, lost);
		if (n > v.to - r->pos)
			n = (size_t)(v.to - r->pos);
		if (n == 0)
			break;
		while (used < n && !r->full) { /* (one byte may be ten in the text) */
			size_t had = pl->buf.len, took;
			took = format(pl, r, &v, n - used, r->left < SNAPSHOT_PIECE ? (size_t)r->left : SNAPSHOT_PIECE);
			used += took;
			memmove(pl->raw, pl->raw + took, n - used);
			r->left -= (int)(pl->buf.len - had);
			if (r->left <= 0 || pl->buf.oom)
				r->full = true;
			if (pl->buf.len >= SNAPSHOT_PIECE && !put(pl, r))
				return;
		}
	}
	if (!v.ended) {
		(void)put(pl, r);
		return;
	}
	if (r->pos < v.to)
		tail(pl, r, &v);
	if (r->mid)
		buf_adds(&pl->buf, "\n");
	for (; r->noted < v.nnotes; r->noted++)
		add_note(&pl->buf, &r->notes[r->noted]);
	if (v.more > 0)
		buf_addf(&pl->buf, "[%d more alerts]\n", v.more);
	buf_addf(&pl->buf, "[end: %s]\n", v.why);
	if (put(pl, r))
		finish(pl, r);
}

/* The "latest" of the port that number num, whose first lines are on the storage, takes the place of. */
static void replace(struct snapshots *k, uint64_t num)
{
	pthread_mutex_lock(&k->mu);
	struct entry *e = k->entries, *old = k->entries;
	while (e != NULL && e->num != num)
		e = e->next;
	struct port *p = e != NULL && visible(k, e) ? port_of(k, e->port) : NULL;
	if (p != NULL) {
		while (old != NULL && old->num != p->latest)
			old = old->next;
		struct job *j = old != NULL && old != e && !old->running ? do_job(old->memory ? &k->mem : &k->disk, JOB_REMOVE) : NULL;
		if (j != NULL) {
			name_of(old, old->part, j->name);
			forget(k, old);
		}
		p->latest = num;
	}
	pthread_mutex_unlock(&k->mu);
}

/* ---- from memory to a drive ---- */

static int copy(struct place *pl, const char *id)
{
	struct snapshots *k = pl->k;
	char from[SNAPSHOT_ID_LEN + 8], part[SNAPSHOT_ID_LEN + 8];
	snprintf(from, sizeof from, "%s.txt", id);
	snprintf(part, sizeof part, "%s.part", id);
	if (f_make(pl, part) != 0) {
		int e = errno;
		if (e == EEXIST)
			(void)f_remove(pl, part);
		errno = e;
		return -1;
	}
	char *b = malloc(SNAPSHOT_PIECE);
	int rc = -1;
	errno = ENOMEM;
	for (off_t at = 0; b != NULL;) {
		int fd = file(&k->mem, from, O_RDONLY); /* memory: it answers */
		ssize_t n = fd >= 0 ? pread(fd, b, SNAPSHOT_PIECE, at) : -1;
		int e = errno;
		if (fd >= 0)
			close(fd);
		errno = e;
		if (n <= 0) {
			rc = (int)n;
			break;
		}
		if (f_append(pl, part, b, (size_t)n) != 0)
			break;
		at += n;
	}
	free(b);
	if (rc != 0 || f_rename(pl, part, from) != 0) {
		int e = errno;
		(void)f_remove(pl, part);
		errno = e;
		return -1;
	}
	pthread_mutex_lock(&k->mu);
	struct entry *e = by_id(k, id);
	if (e != NULL)
		e->memory = false;
	pthread_mutex_unlock(&k->mu);
	if (e == NULL) { /* removed meanwhile */
		remove_file(pl, from);
		return 0;
	}
	int fd = folder(&k->mem, false);
	if (fd >= 0) {
		(void)unlinkat(fd, from, 0);
		close(fd);
	}
	return 0;
}

/* Copy what is whole in memory to the drive, and remove it there. */
static bool take_over(struct place *pl)
{
	struct snapshots *k = pl->k;
	bool moved = false;
	if (pl->memory || !pl->there)
		return false;
	for (;;) {
		char id[SNAPSHOT_ID_LEN] = "";
		pthread_mutex_lock(&k->mu);
		if (now_ms(k) >= pl->bad_to && k->mem.scanned)
			for (const struct entry *e = k->entries; e != NULL; e = e->next) /* the oldest is the last */
				if (e->memory && !e->running && !e->part)
					id_of(e, id);
		pthread_mutex_unlock(&k->mu);
		if (id[0] == '\0')
			return moved;
		errno = ENOSPC;
		if (room(pl, 1) && copy(pl, id) == 0) {
			moved = pl->dirty = true;
			continue;
		}
		failed(pl);
		pthread_mutex_lock(&k->mu);
		pl->bad_to = now_ms(k) + BAD_MS;
		pthread_mutex_unlock(&k->mu);
	}
}

/* ---- the writer ---- */

static void free_all(struct snapshots *k);

static void give(struct snapshots *k, struct read *rd, enum snapshot_err e) /* k->mu held */
{
	rd->e = e;
	rd->over = true;
	kick(k);
}

/* One step of a read; whether there are more. */
static bool read_step(struct place *pl, struct read *rd)
{
	struct snapshots *k = pl->k;
	char name[SNAPSHOT_ID_LEN + 8];
	pthread_mutex_lock(&k->mu);
	if (rd->told) {
		pthread_mutex_unlock(&k->mu);
		buf_free(&rd->text);
		free(rd);
		return false;
	}
	struct entry *e = by_id(k, rd->id);
	if (e == NULL || !visible(k, e)) {
		give(k, rd, SNAPSHOT_NONE);
		pthread_mutex_unlock(&k->mu);
		return false;
	}
	if (rd->size < 0)
		rd->size = e->size - e->head;
	int64_t at = e->head + rd->at, left = rd->size - rd->at;
	size_t want = left < 2 * SNAPSHOT_PIECE ? (size_t)left : 2 * SNAPSHOT_PIECE;
	struct job *on = NULL;
	if (e->memory != pl->memory && (on = do_job(e->memory ? &k->mem : &k->disk, JOB_READ)) != NULL)
		on->rd = rd; /* it was moved to the drive meanwhile */
	name_of(e, e->part, name);
	pthread_mutex_unlock(&k->mu);
	if (on != NULL)
		return false;
	char *b = rd->at == 0 ? buf_room(&rd->text, (size_t)rd->size) : rd->text.p + rd->at;
	ssize_t n = b == NULL ? -1 : want == 0 ? 0 : f_read(pl, name, b, want, at);
	if (n > 0) {
		buf_commit(&rd->text, (size_t)n);
		rd->at += n;
	}
	bool over = n <= 0 || rd->at >= rd->size;
	pthread_mutex_lock(&k->mu);
	rd->moved = now_ms(k);
	if (over && rd->told) { /* (the next look at it frees it) */
		over = false;
	} else if (over) {
		give(k, rd, n < 0 ? SNAPSHOT_FAILED : SNAPSHOT_OK);
	}
	pthread_mutex_unlock(&k->mu);
	return !over;
}

static void adopt(struct place *pl, const struct job *j)
{
	struct snapshots *k = pl->k;
	char head[HEAD_MOST + 1], old[2 * SHA384_LEN + 1], owner[2 * SHA384_LEN + 1], name[SNAPSHOT_ID_LEN + 8];
	owner_text(&j->old, old);
	owner_text(&j->owner, owner);
	for (uint64_t below = UINT64_MAX;;) {
		pthread_mutex_lock(&k->mu);
		struct entry *e = k->entries;
		while (e != NULL && (e->num >= below || e->memory != pl->memory || e->port != j->port ||
				     memcmp(&e->owner, &j->owner, sizeof e->owner) != 0))
			e = e->next;
		if (e != NULL) {
			below = e->num;
			name_of(e, e->part, name);
		}
		pthread_mutex_unlock(&k->mu);
		if (e == NULL)
			return;
		off_t at = 0;
		ssize_t n = f_read(pl, name, head, HEAD_MOST, 0);
		if (n <= 0)
			continue;
		head[n] = '\0';
		struct entry *m = parse_machine(head, (size_t)n, &at);
		if (m != NULL && m->port == j->port && memcmp(&m->owner, &j->old, sizeof m->owner) == 0 && strlen(old) == strlen(owner)) {
			if (f_patch(pl, name, owner, strlen(owner), at) != 0)
				failed(pl);
			pl->dirty = true;
		}
		free(m);
	}
}

static void remove_owned(struct place *pl, const struct job *j)
{
	struct snapshots *k = pl->k;
	pthread_mutex_lock(&k->mu);
	for (struct entry *e = k->entries; e != NULL;) {
		if (e->memory == pl->memory && e->port == j->port && !e->running && memcmp(&e->owner, &j->owner, sizeof e->owner) == 0) {
			remove_entry(pl, e);
			e = k->entries;
		} else {
			e = e->next;
		}
	}
	pthread_mutex_unlock(&k->mu);
}

/* The oldest whole ones in memory, past the newest; whether there are any (k->mu held). */
static struct entry *to_spare(const struct snapshots *k)
{
	struct entry *out = NULL;
	int n = 0;
	for (struct entry *e = k->entries; e != NULL; e = e->next)
		if (e->memory && ++n > SNAPSHOT_NEWEST && !e->running)
			out = e;
	return out;
}

static void run_job(struct place *pl, struct job *j)
{
	struct snapshots *k = pl->k;
	switch (j->op) {
	case JOB_REMOVE:
		remove_file(pl, j->name);
		break;
	case JOB_READ:
		if (read_step(pl, j->rd)) {
			pthread_mutex_lock(&k->mu); /* the recordings between two steps */
			j->next = NULL;
			*pl->jobs_end = j;
			pl->jobs_end = &j->next;
			pthread_mutex_unlock(&k->mu);
			return;
		}
		break;
	case JOB_ADOPT:
		adopt(pl, j);
		break;
	case JOB_REMOVE_OWNED:
		remove_owned(pl, j);
		break;
	case JOB_TRIM:
		(void)room(pl, 0);
		break;
	case JOB_SPARE:
		pthread_mutex_lock(&k->mu);
		for (struct entry *e; (e = to_spare(k)) != NULL;)
			remove_entry(pl, e);
		pthread_mutex_unlock(&k->mu);
		break;
	}
	free(j);
}

static struct rec *next_of(struct place *pl, struct rec *r)
{
	pthread_mutex_lock(&pl->k->mu);
	r = r != NULL ? r->next : pl->recs;
	pthread_mutex_unlock(&pl->k->mu);
	return r;
}

/* Every recording's new bytes. */
static void all_more(struct place *pl)
{
	for (struct rec *r = next_of(pl, NULL), *next; r != NULL; r = next) {
		next = next_of(pl, r);
		more(pl, r);
	}
}

static void *writer(void *arg)
{
	struct place *pl = arg;
	struct snapshots *k = pl->k;
	uint64_t made[8];
	if (pl->memory)
		scan(pl);
	for (;;) {
		if (!pl->memory && now_ms(k) >= pl->look_at)
			look(pl);
		pthread_mutex_lock(&k->mu);
		struct job *jobs = pl->jobs;
		pl->jobs = NULL;
		pl->jobs_end = &pl->jobs;
		pthread_mutex_unlock(&k->mu);
		for (struct job *j = jobs, *next; j != NULL; j = next) {
			next = j->next;
			run_job(pl, j);
		}
		size_t nmade = 0;
		bool any = false;
		for (struct rec *r = next_of(pl, NULL), *next; r != NULL; r = next) { /* the lines before are what may be lost first */
			next = next_of(pl, r);
			if (r->entry != NULL || r->p == NULL)
				continue;
			bool late = r->late;
			if (nmade == sizeof made / sizeof made[0])
				break;
			if (begin_file(pl, r)) {
				any = true;
				if (late)
					made[nmade++] = r->entry->num;
			}
		}
		all_more(pl);
		bool moved = take_over(pl);
		pthread_mutex_lock(&k->mu);
		bool none = pl->recs == NULL;
		pthread_mutex_unlock(&k->mu);
		if (pl->dirty && (any || moved || none || now_ms(k) - pl->synced >= SNAPSHOT_SYNC_MS)) {
			all_more(pl); /* it may take seconds */
			if (f_sync(pl) != 0)
				failed(pl);
			pl->dirty = false;
			pl->synced = now_ms(k);
		}
		for (size_t i = 0; i < nmade; i++)
			replace(k, made[i]);

		pthread_mutex_lock(&k->mu);
		bool idle = pl->jobs == NULL && pl->recs == NULL;
		if (idle && ((!pl->dirty && pl->last) || k->left))
			break;
		if (idle && !pl->dirty && !pl->nudged) {
			buf_free(&pl->buf);
			free(pl->raw);
			pl->raw = NULL;
		}
		if (pl->jobs == NULL && !(pl->dirty && idle) && !pl->nudged) {
			if (idle && pl->memory) {
				pthread_cond_wait(&pl->wake, &k->mu);
			} else {
				long ms = idle ? SNAPSHOT_LOOK_MS : k->o.every_ms;
				struct timespec ts;
				clock_gettime(CLOCK_MONOTONIC, &ts);
				ts.tv_nsec += ms % 1000 * 1000000;
				ts.tv_sec += ms / 1000 + ts.tv_nsec / 1000000000;
				ts.tv_nsec %= 1000000000;
				pthread_cond_timedwait(&pl->wake, &k->mu, &ts);
			}
		}
		pl->nudged = false;
		pthread_mutex_unlock(&k->mu);
	}
	buf_free(&pl->buf);
	free(pl->raw);
	pl->raw = NULL;
	bool last = --k->threads == 0 && k->freed;
	pthread_cond_signal(&k->end);
	pthread_mutex_unlock(&k->mu);
	if (last)
		free_all(k);
	return NULL;
}

/* ---- the loop's looks ---- */

static void end_at(struct rec *r, const struct hub_span *s, uint64_t at, const char *why)
{
	struct port *p = r->p;
	r->ended = true;
	r->to = at > r->at ? at : r->at;
	snprintf(r->why, sizeof r->why, "%s", why);
	if (!s->over)
		return;
	/* A note's text is the device's too: none of what came with the log off. */
	if (r->nnotes > 0 && r->notes[r->nnotes - 1].heard >= s->to && p->shown == r) {
		p->shown = NULL;
		p->id[0] = '\0';
		p->none = LOG_OFF;
	}
	while (r->nnotes > 0 && r->notes[r->nnotes - 1].heard >= s->to)
		r->nnotes--;
}

/* How a recording stands. k->mu held. false: it was not to be, and is gone. */
static bool see(struct snapshots *k, struct rec *r, int64_t at, int64_t now)
{
	struct port *p = r->p;
	struct hub_span s;
	hub_span(p->hub, r->at, &s);
	if (!r->asked) {
		if (!s.kept || (s.over && r->heard >= s.to)) { /* its text would tell what came with the log off */
			if (p->shown == r) {
				p->shown = NULL;
				p->none = LOG_OFF;
			}
			p->wait = NULL;
			rec_free(r);
			return false;
		}
		r->asked = true;
		r->from = s.from;
		struct hub_presence who[HUB_MAX_CLIENTS];
		int n = hub_list(p->hub, who);
		struct buf b = {0};
		for (int i = 0; i < n; i++)
			buf_addf(&b, "%s%s (%s)", i > 0 ? ", " : "", who[i].user, who[i].via);
		if (b.oom)
			buf_free(&b);
		r->people = b.p;
	}
	if (!s.kept) { /* more changes of the log than the hub remembers: it ends where it was seen last */
		s.over = true;
		s.to = r->to;
	}
	if (s.to > p->seen) {
		p->seen = s.to;
		p->moved = now;
	}
	if (r->ended)
		return true;
	if (s.to > r->to) {
		if (at != r->stamps[r->nstamps - 1].at) {
			if (r->nstamps == MAX_STAMPS) /* the oldest give way */
				memmove(r->stamps, r->stamps + 1, (size_t)--r->nstamps * sizeof r->stamps[0]);
			r->stamps[r->nstamps++] = (struct stamp){r->to, at};
		}
		r->to = s.to;
	}
	char secs[24];
	snprintf(secs, sizeof secs, "%d s", r->conf.seconds);
	bool sys = sys_is(p->n);
	if (s.over)
		end_at(r, &s, s.to, "the port's log was turned off, or the port became another device's");
	else if (sys && s.opened_at > r->at)
		end_at(r, &s, s.opened_at, "the connection ended");
	else if (s.off)
		end_at(r, &s, s.to, "the port was turned off");
	else if (sys && !s.open)
		end_at(r, &s, s.to, "the connection ended");
	else if (!k->cfg.on)
		end_at(r, &s, s.to, "the snapshots were turned off");
	else if (now - r->began >= (int64_t)r->conf.seconds * 1000)
		end_at(r, &s, s.to, secs);
	else if (k->ending)
		end_at(r, &s, s.to, "the console service ended");
	return true;
}

static void show(struct port *p, struct rec *r)
{
	p->shown = r;
	p->none = NULL;
	p->id[0] = '\0';
	if (r != NULL && r->entry != NULL)
		id_of(r->entry, p->id);
}

static void give_to(struct place *pl, struct rec *r) /* k->mu held */
{
	*pl->recs_end = r;
	pl->recs_end = &r->next;
	pl->nrecs++;
}

/* Give the recording that waits on p to a writer, if its time has come. k->mu held. */
static void begin(struct snapshots *k, struct port *p, int64_t now)
{
	struct rec *r = p->wait;
	if (p->run != NULL || !r->asked)
		return;
	if (r->late && !k->ending && p->late_at != 0 && now - p->late_at < LATE_MS && now - p->moved < SILENCE_MS)
		return;
	struct place *pl = &k->mem;
	if (k->disk.runs && k->disk.there && !slow(&k->disk) && now >= k->disk.bad_to)
		pl = &k->disk;
	if (!pl->runs) { /* there was no memory for its writer: unless the storage is to be had soon, that is all */
		if (k->disk.runs && (k->disk.there || !k->disk.looked) && !k->ending)
			return;
		if (p->shown == r) {
			show(p, NULL);
			p->none = NO_MEMORY;
		}
		p->wait = NULL;
		rec_free(r);
		return;
	}
	if (pl->nrecs >= pl->l->at_once || pl->nrecs >= k->cfg.keep)
		return;
	if (r->late)
		p->late_at = now;
	p->wait = NULL;
	p->run = r;
	give_to(pl, r);
}

/* The recordings that have no file yet are taken back from a storage that does not answer, the oldest
 * alert first, and given to the writer in memory. The storage's may be at work on r: that one is over, and
 * it removes it. k->mu held. */
static void to_memory(struct snapshots *k)
{
	if (!slow(&k->disk) || !k->mem.runs)
		return;
	for (struct rec *r = k->disk.recs; r != NULL; r = r->next) {
		if (r->p == NULL || r->entry != NULL)
			continue;
		if (k->mem.nrecs >= k->mem.l->at_once || k->mem.nrecs >= k->cfg.keep || !enough(k))
			return;
		struct rec *c = malloc(sizeof *c);
		if (c == NULL)
			return;
		*c = *r;
		c->next = NULL;
		c->text = strdup(r->text);
		c->label = strdup(r->label);
		c->people = r->people != NULL ? strdup(r->people) : NULL;
		if (c->text == NULL || c->label == NULL || (r->people != NULL && c->people == NULL)) {
			c->mnotes = 0; /* they are r's */
			rec_free(c);
			return;
		}
		r->nnotes = r->mnotes = 0;
		r->p = NULL;
		c->p->run = c;
		if (c->p->shown == r)
			c->p->shown = c;
		give_to(&k->mem, c);
	}
}

static void on_tick(struct loop *l, void *arg);
static void on_soon(struct loop *l, void *arg);

/* One look at everything. k->mu held. Whether there will be more to see. */
static bool poll_all(struct snapshots *k)
{
	int64_t now = now_ms(k), at = wall(k);
	bool busy = false;
	k->kicked = false;
	for (int i = 0; i < k->nslots; i++) {
		struct port *p = &k->port[i];
		if (p->run != NULL)
			(void)see(k, p->run, at, now);
		if (p->wait != NULL)
			(void)see(k, p->wait, at, now);
	}
	to_memory(k);
	for (int64_t last = 0;;) { /* the oldest alert first */
		struct port *next = NULL;
		int64_t t = INT64_MAX;
		for (int i = 0; i < k->nslots; i++) {
			struct port *p = &k->port[i];
			busy |= p->run != NULL || p->wait != NULL;
			if (p->wait != NULL && p->wait->began > last && p->wait->began < t) {
				t = p->wait->began;
				next = p;
			}
		}
		if (next == NULL)
			break;
		for (int i = 0; i < k->nslots; i++)
			if (k->port[i].wait != NULL && k->port[i].wait->began == t)
				begin(k, &k->port[i], now);
		last = t;
	}
	if (k->mem.recs != NULL)
		nudge(&k->mem);
	if (k->disk.recs != NULL)
		nudge(&k->disk);
	return busy;
}

static void look_now(struct snapshots *k)
{
	pthread_mutex_lock(&k->mu);
	bool busy = k->started && poll_all(k);
	busy |= k->reads != NULL;
	pthread_mutex_unlock(&k->mu);
	if (busy && k->timer == 0) {
		int64_t t = loop_timer(k->o.l, k->o.every_ms, true, on_tick, k);
		k->timer = t > 0 ? t : 0;
	} else if (!busy && k->timer != 0) {
		loop_timer_cancel(k->o.l, k->timer);
		k->timer = 0;
	}
}

/* Look in the loop's next round: what the hub gives just now is in its scrollback then. */
static void look_soon(struct snapshots *k)
{
	if (k->soon != 0)
		return;
	int64_t t = loop_timer(k->o.l, 0, false, on_soon, k);
	if (t > 0)
		k->soon = t;
	else
		(void)loop_wake(k->o.l); /* no memory: with the next wake-up (kicked) */
}

/* The reads that are over, or that the storage does not answer. */
static void reads_done(struct snapshots *k)
{
	for (;;) {
		pthread_mutex_lock(&k->mu);
		struct read **at = &k->reads;
		while (*at != NULL && !(*at)->over && now_ms(k) - (*at)->moved < SNAPSHOT_SLOW_MS)
			at = &(*at)->next;
		struct read *rd = *at;
		if (rd == NULL) {
			pthread_mutex_unlock(&k->mu);
			return;
		}
		*at = rd->next;
		bool over = rd->over;
		enum snapshot_err e = over ? rd->e : SNAPSHOT_SLOW;
		snapshot_done_fn done = rd->done;
		void *arg = rd->arg;
		struct buf text = over ? rd->text : (struct buf){0};
		rd->told = true; /* from here on the writer's, unless it is over */
		if (over)
			free(rd);
		pthread_mutex_unlock(&k->mu);
		done(arg, e, &text);
		buf_free(&text);
	}
}

static void on_tick(struct loop *l, void *arg)
{
	(void)l;
	reads_done(arg);
	look_now(arg);
}

static void on_soon(struct loop *l, void *arg)
{
	(void)l;
	((struct snapshots *)arg)->soon = 0;
	look_now(arg);
}

static void on_wake(struct loop *l, void *arg)
{
	struct snapshots *k = arg;
	(void)l;
	pthread_mutex_lock(&k->mu);
	answer(&k->mem);
	answer(&k->disk);
	bool kicked = k->kicked;
	k->kicked = false;
	bool read = k->reads != NULL;
	pthread_mutex_unlock(&k->mu);
	if (read)
		reads_done(k);
	if (kicked)
		look_now(k);
}

/* ---- alerts ---- */

static struct rec *rec_new(struct snapshots *k, struct port *p, uint64_t line, uint64_t heard, const char *text, size_t len, int64_t now)
{
	struct rec *r = calloc(1, sizeof *r);
	if (r == NULL || (r->text = clean(text, len, TEXT_MOST, "")) == NULL || (r->label = strdup(p->label)) == NULL) {
		rec_free(r);
		return NULL;
	}
	r->p = p;
	r->owner = p->owner;
	r->conf = k->cfg;
	r->at = r->to = line;
	r->heard = heard;
	r->when = wall(k);
	r->began = now;
	r->stamps[0] = (struct stamp){line, r->when};
	r->nstamps = 1;
	return r;
}

static void add_to(struct rec *r, uint64_t line, uint64_t heard, const char *text, size_t len, int64_t at)
{
	char *t = r->nnotes < MAX_NOTES && r->nnotes == r->mnotes ? clean(text, len, NOTE_MOST, "...") : NULL;
	if (t == NULL) {
		r->more++;
		return;
	}
	r->notes[r->nnotes] = (struct note){line, heard, at, t};
	r->mnotes = ++r->nnotes;
}

void snapshot_alert(struct snapshots *k, int n, uint64_t line, const char *text, size_t len)
{
	struct port *p = port_of(k, n);
	if (p == NULL)
		return;
	pthread_mutex_lock(&k->mu);
	if (k->ending)
		goto out;
	int64_t now = now_ms(k), at = wall(k);
	uint64_t heard = hub_pos(p->hub);
	if (!k->cfg.on) {
		show(p, NULL);
		p->none = "the snapshots are turned off";
		goto out;
	}
	if (p->run != NULL && !p->run->ended && same(&p->run->owner, &p->owner)) {
		add_to(p->run, line, heard, text, len, at);
		if (now - p->run->began <= (int64_t)p->run->conf.seconds * 500) {
			show(p, p->run);
			goto out;
		}
	}
	if (p->wait != NULL && !p->wait->late) {
		add_to(p->wait, line, heard, text, len, at);
		show(p, p->wait);
		goto out;
	}
	struct rec *r = rec_new(k, p, line, heard, text, len, now);
	show(p, r);
	if (r == NULL) {
		p->none = NO_MEMORY;
		goto out;
	}
	if (now - p->hour_from >= HOUR_MS || p->in_hour == 0) {
		p->hour_from = now;
		p->in_hour = 0;
	}
	if (now - k->hour_from >= HOUR_MS || k->in_hour == 0) {
		k->hour_from = now;
		k->in_hour = 0;
	}
	if (++p->in_hour > 2 || (p->in_hour == 2 && k->in_hour >= MANY_HOUR))
		r->late = true;
	else
		k->in_hour++;
	rec_free(p->wait);
	p->wait = r;
	p->moved = now;
	k->kicked = true;
	look_soon(k);
out:
	pthread_mutex_unlock(&k->mu);
}

void snapshot_seen(struct snapshots *k, int n)
{
	struct port *p = port_of(k, n);
	if (p == NULL)
		return;
	pthread_mutex_lock(&k->mu);
	show(p, NULL);
	pthread_mutex_unlock(&k->mu);
}

const char *snapshot_of(struct snapshots *k, int n, char id[SNAPSHOT_ID_LEN])
{
	const struct port *p = port_of(k, n);
	const char *why = "";
	id[0] = '\0';
	if (p == NULL)
		return why;
	pthread_mutex_lock(&k->mu);
	if (p->none != NULL) {
		why = p->none;
	} else if (p->id[0] != '\0') {
		if (by_id(k, p->id) != NULL)
			strcpy(id, p->id);
		else
			why = "it has been removed";
	} else if (p->shown != NULL) {
		why = slow(&k->disk) ? snapshot_err_text(SNAPSHOT_SLOW) :
		      p->shown->late ? "it is written once the port has been silent for a minute, or ten minutes after the last one" :
				       "it is not written yet";
	}
	pthread_mutex_unlock(&k->mu);
	return why;
}

/* ---- ports ---- */

const struct hub *snapshot_hub(const struct snapshots *k, int n)
{
	const struct port *p = port_of(k, n);
	return p != NULL ? p->hub : NULL;
}

/* What is recorded on p ends, and nobody will see it. k->mu held. */
static void leave(struct port *p)
{
	if (p->run != NULL)
		p->run->p = NULL; /* its writer removes it */
	rec_free(p->wait);
	p->run = p->wait = p->shown = NULL;
	p->id[0] = '\0';
	p->none = NULL;
}

void snapshot_port(struct snapshots *k, int n, struct hub *h, const char *name, const char *line, const struct snapshot_owner *owner)
{
	int i = k != NULL && !k->over ? sys_slot(n, k->o.nports) : -1;
	if (i < 0)
		return;
	struct buf b = {0};
	char called[SYSLABEL_LEN];
	buf_adds(&b, sys_called(n, called));
	if (name[0] != '\0')
		buf_addf(&b, " (%s)", name);
	if (line[0] != '\0')
		buf_addf(&b, ", %s", line);
	if (b.oom) {
		buf_free(&b);
		return;
	}
	if (owner == NULL)
		owner = &serial;
	struct port *p = &k->port[i];
	pthread_mutex_lock(&k->mu);
	if (p->n != 0 && p->hub != h)
		leave(p);
	if (p->n != 0 && !same(&p->owner, owner)) { /* what waits was the former one's */
		rec_free(p->wait);
		p->wait = NULL;
		p->latest = 0;
		show(p, NULL);
	}
	free(p->label);
	p->label = b.p;
	p->n = n;
	p->hub = h;
	p->owner = *owner;
	pthread_mutex_unlock(&k->mu);
}

void snapshot_adopt(struct snapshots *k, int n, const struct snapshot_owner *owner)
{
	struct port *p = port_of(k, n);
	if (p == NULL || memcmp(&p->owner, owner, sizeof *owner) == 0)
		return;
	pthread_mutex_lock(&k->mu);
	for (struct entry *e = k->entries; e != NULL; e = e->next)
		if (e->port == n && same(&e->owner, &p->owner))
			e->owner = *owner;
	struct rec *recs[] = {p->run, p->wait};
	for (int i = 0; i < 2; i++)
		if (recs[i] != NULL && same(&recs[i]->owner, &p->owner))
			recs[i]->owner = *owner;
	for (int i = 0; i < 2; i++) {
		struct place *pl = i == 0 ? &k->mem : &k->disk;
		struct job *j = pl->runs ? do_job(pl, JOB_ADOPT) : NULL;
		if (j != NULL) {
			j->port = n;
			j->old = p->owner;
			j->owner = *owner;
		}
	}
	p->owner = *owner;
	pthread_mutex_unlock(&k->mu);
}

void snapshot_remove(struct snapshots *k, int n)
{
	struct port *p = port_of(k, n);
	if (p == NULL)
		return;
	pthread_mutex_lock(&k->mu);
	leave(p);
	for (int i = 0; i < 2; i++) {
		struct place *pl = i == 0 ? &k->mem : &k->disk;
		struct job *j = pl->runs ? do_job(pl, JOB_REMOVE_OWNED) : NULL;
		if (j != NULL) {
			j->port = n;
			j->owner = p->owner;
		}
	}
	free(p->label);
	memset(p, 0, sizeof *p);
	pthread_mutex_unlock(&k->mu);
}

/* ---- the setting, the list ---- */

void snapshot_config(struct snapshots *k, struct snapcfg *out)
{
	pthread_mutex_lock(&k->mu);
	*out = k->cfg;
	pthread_mutex_unlock(&k->mu);
}

void snapshot_set(struct snapshots *k, const struct snapcfg *c)
{
	pthread_mutex_lock(&k->mu);
	k->cfg = *c;
	if (k->mem.runs)
		(void)do_job(&k->mem, JOB_TRIM);
	if (k->disk.runs)
		(void)do_job(&k->disk, JOB_TRIM);
	k->kicked = true;
	pthread_mutex_unlock(&k->mu);
	look_soon(k);
}

static const char *jbool(bool b)
{
	return b ? "true" : "false";
}

/* Whether the log storage's list is still being made. k->mu held. */
static bool reading(const struct snapshots *k)
{
	return k->logs != NULL && (!k->disk.looked || (k->disk.there && !k->disk.scanned));
}

void snapshot_status_json(struct snapshots *k, struct buf *out)
{
	pthread_mutex_lock(&k->mu);
	const struct limits *l = k->disk.there ? k->disk.l : k->mem.l;
	int n = 0;
	int64_t bytes = 0;
	for (const struct entry *e = k->entries; e != NULL; e = e->next) {
		n++;
		bytes += e->size;
	}
	buf_addf(out, "{\"on\":%s,\"lines\":%d,\"seconds\":%d,\"keep\":%d,\"where\":\"%s\",\"reading\":%s,\"slow\":%s,\"count\":%d,\"bytes\":%lld,\"most\":%lld,\"after\":%d}",
		 jbool(k->cfg.on), k->cfg.lines, k->cfg.seconds, k->cfg.keep, k->disk.there ? "storage" : "memory",
		 jbool(reading(k)), jbool(slow(&k->disk)), n, (long long)bytes, (long long)l->all, l->one - l->before - l->tail - l->spare);
	pthread_mutex_unlock(&k->mu);
}

void snapshot_list_json(struct snapshots *k, struct buf *out, bool (*may)(void *arg, int port), void *arg)
{
	pthread_mutex_lock(&k->mu);
	buf_addf(out, "{\"reading\":%s,\"slow\":%s,\"snapshots\":[", jbool(reading(k)), jbool(slow(&k->disk)));
	const char *sep = "";
	for (const struct entry *e = k->entries; e != NULL; e = e->next) {
		char id[SNAPSHOT_ID_LEN];
		if (!visible(k, e) || !may(arg, e->port))
			continue;
		id_of(e, id);
		buf_addf(out, "%s{\"id\":\"%s\",\"port\":%d,\"at\":\"", sep, id, e->port);
		add_day(out, e->at, "%Y-%m-%dT%H:%M:%SZ");
		buf_adds(out, "\",\"alert\":");
		gj_quote(out, e->alert, strlen(e->alert));
		buf_addf(out, ",\"bytes\":%lld%s%s}", (long long)(e->size > e->head ? e->size - e->head : 0),
			 e->running ? ",\"running\":true" : "", e->memory ? ",\"memory\":true" : "");
		sep = ",";
	}
	buf_adds(out, "]}");
	pthread_mutex_unlock(&k->mu);
}

/* Port n's snapshot id. k->mu held. */
static enum snapshot_err find(struct snapshots *k, int n, const char *id, struct entry **out)
{
	struct entry *e = by_id(k, id);
	*out = e;
	if (e != NULL && e->port == n && visible(k, e))
		return SNAPSHOT_OK;
	return reading(k) ? SNAPSHOT_SLOW : SNAPSHOT_NONE;
}

enum snapshot_err snapshot_read(struct snapshots *k, int n, const char *id, snapshot_done_fn done, void *arg)
{
	struct entry *e;
	struct read *rd = calloc(1, sizeof *rd);
	if (rd == NULL)
		return SNAPSHOT_FAILED;
	pthread_mutex_lock(&k->mu);
	enum snapshot_err rc = find(k, n, id, &e);
	if (rc == SNAPSHOT_OK && k->readers >= SNAPSHOT_READERS)
		rc = SNAPSHOT_SLOW;
	struct job *j = NULL;
	if (rc == SNAPSHOT_OK && (j = do_job(e->memory ? &k->mem : &k->disk, JOB_READ)) == NULL)
		rc = SNAPSHOT_FAILED;
	if (rc != SNAPSHOT_OK) {
		pthread_mutex_unlock(&k->mu);
		free(rd);
		return rc;
	}
	rd->n = n;
	snprintf(rd->id, sizeof rd->id, "%s", id);
	rd->done = done;
	rd->arg = arg;
	rd->size = -1;
	rd->moved = now_ms(k);
	rd->next = k->reads;
	k->reads = rd;
	k->readers++;
	j->rd = rd;
	pthread_mutex_unlock(&k->mu);
	look_now(k); /* the ticks */
	return SNAPSHOT_OK;
}

void snapshot_release(struct snapshots *k)
{
	if (k != NULL)
		k->readers--;
}

enum snapshot_err snapshot_delete(struct snapshots *k, int n, const char *id)
{
	struct entry *e;
	pthread_mutex_lock(&k->mu);
	enum snapshot_err rc = find(k, n, id, &e);
	if (rc == SNAPSHOT_OK && e->running)
		rc = SNAPSHOT_RUNNING;
	if (rc == SNAPSHOT_OK) {
		struct job *j = do_job(e->memory ? &k->mem : &k->disk, JOB_REMOVE);
		if (j != NULL) {
			name_of(e, e->part, j->name);
			forget(k, e);
		} else {
			rc = SNAPSHOT_FAILED;
		}
	}
	pthread_mutex_unlock(&k->mu);
	return rc;
}

bool snapshot_spare(struct snapshots *k)
{
	if (k == NULL)
		return false;
	pthread_mutex_lock(&k->mu);
	bool any = k->mem.runs && !k->ending && to_spare(k) != NULL && do_job(&k->mem, JOB_SPARE) != NULL;
	pthread_mutex_unlock(&k->mu);
	return any;
}

/* ---- the beginning and the end ---- */

static void place_init(struct place *pl, struct snapshots *k, const char *dir, bool memory)
{
	pthread_condattr_t ca;
	pthread_condattr_init(&ca);
	pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	pthread_cond_init(&pl->wake, &ca);
	pthread_condattr_destroy(&ca);
	pl->k = k;
	pl->dir = dir;
	pl->memory = memory;
	pl->l = memory ? &in_memory : &on_storage;
	pl->jobs_end = &pl->jobs;
	pl->recs_end = &pl->recs;
}

static void free_all(struct snapshots *k)
{
	for (int i = 0; i < k->nslots; i++) {
		rec_free(k->port[i].wait);
		free(k->port[i].label);
	}
	while (k->entries != NULL) {
		struct entry *e = k->entries;
		k->entries = e->next;
		free(e);
	}
	pthread_cond_destroy(&k->mem.wake);
	pthread_cond_destroy(&k->disk.wake);
	pthread_cond_destroy(&k->end);
	pthread_mutex_destroy(&k->mu);
	free(k->run);
	free(k->logs);
	free(k);
}

struct snapshots *snapshot_new(const struct snapshot_opts *o)
{
	struct snapshots *k = calloc(1, sizeof *k + (size_t)(o->nports + PORT_EXTRA) * sizeof k->port[0]);
	if (k == NULL)
		return NULL;
	k->o = *o;
	if (k->o.every_ms <= 0)
		k->o.every_ms = SNAPSHOT_EVERY_MS;
	k->cfg = o->cfg;
	k->nslots = o->nports + PORT_EXTRA;
	k->run = strdup(o->run);
	k->logs = o->logs != NULL ? strdup(o->logs) : NULL;
	pthread_mutex_init(&k->mu, NULL);
	pthread_condattr_t ca;
	pthread_condattr_init(&ca);
	pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	pthread_cond_init(&k->end, &ca);
	pthread_condattr_destroy(&ca);
	place_init(&k->mem, k, k->run, true);
	place_init(&k->disk, k, k->logs, false);
	if (k->run == NULL || (o->logs != NULL && k->logs == NULL) || loop_on_wake(o->l, on_wake, k) != 0) {
		int e = k->run == NULL || (o->logs != NULL && k->logs == NULL) ? ENOMEM : errno;
		free_all(k);
		errno = e;
		return NULL;
	}
	return k;
}

static void start_place(struct place *pl)
{
	struct snapshots *k = pl->k;
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	(void)pthread_attr_setstacksize(&attr, 64 * 1024);
	pthread_mutex_lock(&k->mu);
	pl->runs = (k->o.step == NULL || k->o.step(k->o.arg, pl->memory, "start") == 0) && pthread_create(&pl->thread, &attr, writer, pl) == 0;
	k->threads += pl->runs;
	pthread_mutex_unlock(&k->mu);
	pthread_attr_destroy(&attr);
}

void snapshot_start(struct snapshots *k)
{
	if (k == NULL)
		return;
	k->started = true;
	start_place(&k->mem);
	if (k->logs != NULL)
		start_place(&k->disk);
	look_now(k);
}

void snapshot_end(struct snapshots *k, long limit_ms)
{
	if (k == NULL)
		return;
	struct timespec until, ts;
	clock_gettime(CLOCK_MONOTONIC, &until);
	until.tv_nsec += limit_ms % 1000 * 1000000;
	until.tv_sec += limit_ms / 1000 + until.tv_nsec / 1000000000;
	until.tv_nsec %= 1000000000;
	loop_off_wake(k->o.l, on_wake, k);
	loop_timer_cancel(k->o.l, k->timer);
	loop_timer_cancel(k->o.l, k->soon);
	for (struct read *rd; (rd = k->reads) != NULL;) {
		struct buf none = {0};
		pthread_mutex_lock(&k->mu);
		k->reads = rd->next;
		bool over = rd->over;
		snapshot_done_fn done = rd->done;
		void *arg = rd->arg;
		rd->told = true;
		pthread_mutex_unlock(&k->mu);
		if (over) {
			buf_free(&rd->text);
			free(rd);
		}
		done(arg, SNAPSHOT_STOPPING, &none);
	}
	pthread_mutex_lock(&k->mu);
	k->ending = true;
	while (k->threads > 0) {
		answer(&k->mem);
		answer(&k->disk);
		if (!poll_all(k)) {
			k->mem.last = k->disk.last = true;
			nudge(&k->mem);
			nudge(&k->disk);
		}
		clock_gettime(CLOCK_MONOTONIC, &ts);
		if (ts.tv_sec > until.tv_sec || (ts.tv_sec == until.tv_sec && ts.tv_nsec >= until.tv_nsec))
			break;
		while (k->threads > 0 && !k->kicked && k->mem.ask == NULL && k->disk.ask == NULL)
			if (pthread_cond_timedwait(&k->end, &k->mu, &until) != 0)
				break;
	}
	bool left = k->left = k->threads > 0;
	if (left) { /* what is in a call never comes back, or too late: nothing of the loop's is asked for */
		for (int i = 0; i < k->nslots; i++)
			k->port[i].hub = NULL;
		pthread_cond_broadcast(&k->mem.wake);
		pthread_cond_broadcast(&k->disk.wake);
	}
	pthread_mutex_unlock(&k->mu);
	if (k->mem.runs)
		left ? pthread_detach(k->mem.thread) : pthread_join(k->mem.thread, NULL);
	if (k->disk.runs)
		left ? pthread_detach(k->disk.thread) : pthread_join(k->disk.thread, NULL);
	k->over = true;
}

void snapshot_free(struct snapshots *k)
{
	if (k == NULL)
		return;
	pthread_mutex_lock(&k->mu);
	bool now = k->threads == 0;
	k->freed = true; /* else the last writer does it, if its storage ever answers */
	pthread_mutex_unlock(&k->mu);
	if (now)
		free_all(k);
}
