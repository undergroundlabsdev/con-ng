/* SPDX-License-Identifier: GPL-2.0-only */
/* audit: see audit.h. The model is console/internal/audit/audit.go's record. */
#include "audit.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "safefile.h"
#include "saver.h"
#include "srckey.h"
#include "syslabel.h"

/* A file of the log, and its older half (PATH.1). */
struct half {
	char *path, *path1;
	size_t cap;
};

static const struct audit_rule rules[AUDIT_KINDS] = {
	[AUDIT_OTHER] = {.name = "other lines", .bytes = AUDIT_OTHER_DAY, .each = AUDIT_OTHER_EACH, .slots = 64},
	[AUDIT_OWN_PASSWORD] = {.name = "changes of the own password", .bytes = AUDIT_OWN_DAY,
				.each = AUDIT_OWN_EACH, .slots = 64},
	[AUDIT_ADMIN] = {.free = "an administrator can do more than push lines out"},
	[AUDIT_RESET] = {.free = "a factory reset removes the record itself; one of the users, from the front "
				 "panel, takes somebody standing there for each line"},
	[AUDIT_RESTORE] = {.free = "only an administrator restores, and the service starts again"},
	[AUDIT_EVENT] = {.never = true},
	[AUDIT_REFUSED] = {.name = "refused logins", .bytes = AUDIT_REFUSED_DAY, .slots = 16},
	[AUDIT_CHANGE] = {.name = "changes of ports", .bytes = AUDIT_CHANGES_DAY,
			  .each = AUDIT_CHANGES_EACH, .slots = 64},
	[AUDIT_LOGIN] = {.name = "logins", .bytes = AUDIT_LOGINS_DAY, .each = AUDIT_LOGINS_EACH,
			 .any = AUDIT_LOGINS_ANY, .slots = 64},
	[AUDIT_ADMIN_LOGIN] = {.name = "administrators' logins", .bytes = AUDIT_ADMINS_DAY,
			       .each = AUDIT_LOGINS_EACH, .any = AUDIT_LOGINS_ANY, .slots = 64},
	[AUDIT_LOG_STOP] = {.name = "logs that stopped", .bytes = AUDIT_STOPS_DAY,
			    .each = AUDIT_STOPS_EACH, .slots = 16},
};

const struct audit_rule *audit_rule(enum audit_kind k)
{
	return &rules[k];
}

/* What one kind of line took of the kept file today (Go's limit). */
#define LABEL_MAX 96 /* a user, and a source with its interface */
struct counted {
	char label[LABEL_MAX + 1];
	unsigned kept, left;
	unsigned nfrom;
	uint64_t from[AUDIT_LOGINS_EACH]; /* the sources of the kept ones: a hash of each */
};
struct limit {
	const struct audit_rule *r;
	bool open;
	int64_t since;
	size_t spent;
	unsigned n, other; /* labels in use; lines counted for want of a slot */
	struct counted *by; /* r->slots of them */
	char **users;       /* who had a line today */
	size_t nusers, cap;
	unsigned left, told;      /* left out in all; how many of them were told so far */
	char last[LABEL_MAX + 1]; /* the last of them */
	int64_t next, gap;        /* when the next are told, if there are more */
};

/* Lines that wait, or are only counted, of one user on one port; of one who ends another's
 * sessions there if whom is not "". */
struct pair {
	char who[64], whom[64];
	int port;
	unsigned waiting, left;
};

struct audit {
	struct half log, keep;
	time_t (*now)(void *arg);
	void *now_arg;
	pthread_mutex_t mu; /* what waits: never held over a file's call */
	struct saver *saver;
	int64_t (*ticks)(void *arg);
	void *ticks_arg;
	struct buf wait, kwait; /* for the log; those of them for the kept file too */
	unsigned lost;
	size_t refwait;        /* the bytes of refused logins in wait */
	unsigned refleft;      /* those only counted */
	bool closing;          /* every count is to be told */
	struct limit lim[AUDIT_KINDS];
	size_t ports;  /* the bytes of audit_port's lines in wait */
	unsigned npairs, others; /* pairs in use; the lines counted for want of a pair */
	struct pair pair[AUDIT_PORT_PAIRS];
	unsigned nends;
	struct pair end[AUDIT_ENDED_PAIRS];
	pthread_mutex_t file; /* the file: one writer at a time (taken before mu) */
	bool unsaved;         /* the last lines could not be written (under file) */
	audit_tap_fn tap;
	void *tap_arg;
	bool (*pushed)(void *arg, const char *who); /* asked on pushed_on alone */
	void *pushed_arg;
	pthread_t pushed_on;
};

static int half_init(struct half *h, const char *path, const char *more, size_t cap)
{
	size_t n = strlen(path) + strlen(more) + 3;
	h->path = malloc(n);
	h->path1 = malloc(n);
	h->cap = cap;
	if (h->path == NULL || h->path1 == NULL)
		return -1;
	snprintf(h->path, n, "%s%s", path, more);
	snprintf(h->path1, n, "%s%s.1", path, more);
	return 0;
}

static void limit_forget(struct limit *l)
{
	for (size_t i = 0; i < l->nusers; i++)
		free(l->users[i]);
	free(l->users);
	l->users = NULL;
	l->nusers = l->cap = 0;
}

static void audit_free(struct audit *a)
{
	free(a->log.path);
	free(a->log.path1);
	free(a->keep.path);
	free(a->keep.path1);
	for (int k = 0; k < AUDIT_KINDS; k++) {
		limit_forget(&a->lim[k]);
		free(a->lim[k].by);
	}
	free(a);
}

struct audit *audit_open(const char *path, size_t cap)
{
	struct audit *a = calloc(1, sizeof *a);
	if (a == NULL)
		return NULL;
	if (half_init(&a->log, path, "", cap) != 0 || half_init(&a->keep, path, AUDIT_KEEP, cap) != 0 ||
	    pthread_mutex_init(&a->mu, NULL) != 0) {
		audit_free(a);
		return NULL;
	}
	pthread_mutex_init(&a->file, NULL); /* (cannot fail with the default attributes) */
	for (int k = 0; k < AUDIT_KINDS; k++) {
		a->lim[k].r = &rules[k];
		if (rules[k].slots > 0 && (a->lim[k].by = calloc(rules[k].slots, sizeof *a->lim[k].by)) == NULL) {
			audit_free(a);
			return NULL;
		}
	}
	return a;
}

bool audit_close(struct audit *a)
{
	if (a == NULL)
		return false;
	a->closing = true; /* nobody else records any more */
	audit_set_saver(a, NULL);
	bool unsaved = a->unsaved || a->lost > 0;
	pthread_mutex_destroy(&a->file);
	pthread_mutex_destroy(&a->mu);
	audit_free(a);
	return unsaved;
}

const char *audit_file(const struct audit *a)
{
	return a->log.path;
}

void audit_set_clock(struct audit *a, time_t (*now)(void *arg), void *arg)
{
	a->now = now;
	a->now_arg = arg;
}

void audit_set_ticks(struct audit *a, int64_t (*ticks)(void *arg), void *arg)
{
	a->ticks = ticks;
	a->ticks_arg = arg;
}

void audit_set_tap(struct audit *a, audit_tap_fn tap, void *arg)
{
	a->tap = tap;
	a->tap_arg = arg;
}

void audit_set_pushed(struct audit *a, bool (*mark)(void *arg, const char *who), void *arg)
{
	a->pushed_on = pthread_self();
	a->pushed_arg = arg;
	a->pushed = mark;
}

static int64_t ticks(struct audit *a)
{
	if (a->ticks != NULL)
		return a->ticks(a->ticks_arg);
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Go's clean: strings.Map (controls to spaces; an invalid byte is U+FFFD), then
 * strings.Join(strings.Fields(s), " "). */
void audit_clean(struct buf *out, const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t n = strlen(s);
	bool word = false, any = false;
	while (n > 0) {
		size_t w;
		int32_t r = go_utf8_rune(p, n, &w);
		if (r < 0x20 || r == 0x7f)
			r = ' ';
		if (go_is_space(r)) {
			word = false;
		} else {
			if (!word && any)
				buf_add(out, " ", 1);
			go_put_rune(out, r);
			word = any = true;
		}
		p += w;
		n -= w;
	}
}

/* The field s of a line: cleaned, at most max bytes of it (cut between characters, "..." at
 * the end), "-" if nothing is left and dash. */
static void put_field(struct buf *line, const char *s, size_t max, bool dash)
{
	struct buf b = {0};
	audit_clean(&b, s != NULL ? s : "");
	size_t n = b.len;
	if (n > max) {
		n = max - 3;
		while (n > 0 && ((unsigned char)b.p[n] & 0xC0) == 0x80)
			n--;
	}
	if (b.oom)
		line->oom = true;
	else if (n > 0)
		buf_add(line, b.p, n);
	else if (dash)
		buf_add(line, "-", 1);
	if (n < b.len)
		buf_adds(line, "...");
	buf_free(&b);
}

/* False: not all of it (dropped, as Go's: the event happened). */
static bool write_all(int fd, const char *s, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, s, n);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return false;
		s += w;
		n -= (size_t)w;
	}
	return true;
}

/* The log, opened to append: a plain file, not through a link; -1 if it cannot be. */
static int open_log(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
		      0600);
	if (fd < 0)
		return -1;
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return -1;
	}
	return fd;
}

/* Append the lines in p (whole lines) to h, each kept within the cap as if it were
 * written alone; lines that go to the same file go in one write. Under a->file. False: the last of
 * them could not be written. */
static bool write_lines(const struct half *h, const char *p, size_t n)
{
	int fd = open_log(h->path);
	struct stat st;
	uint64_t size = fd >= 0 && fstat(fd, &st) == 0 ? (uint64_t)st.st_size : 0;
	size_t from = 0, at = 0;
	while (at < n) {
		const char *nl = memchr(p + at, '\n', n - at);
		size_t len = nl != NULL ? (size_t)(nl + 1 - (p + at)) : n - at;
		if (fd >= 0 && size + (at - from) + len > h->cap) {
			(void)write_all(fd, p + from, at - from);
			from = at;
			size = 0;
			close(fd);
			(void)rename(h->path, h->path1);
			fd = open_log(h->path);
		}
		at += len;
	}
	if (fd < 0)
		return false;
	bool ok = write_all(fd, p + from, n - from);
	return close(fd) == 0 && ok;
}

/* The stamp of a line, and the space after it. */
static void put_stamp(struct audit *a, struct buf *line)
{
	time_t t = a->now != NULL ? a->now(a->now_arg) : time(NULL);
	struct tm tm;
	char stamp[32] = "0000-00-00 00:00:00";
	if (gmtime_r(&t, &tm) != NULL)
		strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm);
	buf_adds(line, stamp);
	buf_add(line, " ", 1);
}

/* A line of what was left out, "WHO - TEXT were not recorded ...", added whole or not at all:
 * false if memory ran out. */
__attribute__((format(printf, 4, 5)))
static bool put_left(struct audit *a, struct buf *b, const char *who, const char *text, ...)
{
	struct buf line = {0};
	char t[200];
	va_list ap;
	va_start(ap, text);
	vsnprintf(t, sizeof t, text, ap);
	va_end(ap);
	put_stamp(a, &line);
	put_field(&line, who, AUDIT_WHO_MAX, true);
	buf_addf(&line, " - %s were not recorded one by one: the storage was too slow\n", t);
	bool ok = !line.oom;
	if (ok) {
		buf_add(b, line.p, line.len);
		ok = !b->oom;
		b->oom = false; /* what it had is still there (gojson.h) */
	}
	buf_free(&line);
	return ok;
}

#define THE_LIKE "(terminals, SSH sessions and the like)"

/* The counts of the pairs in v (*n of them), added to b, and v begun afresh; what could not be
 * added for want of memory stays, for the next time. Under a->mu. */
static void take_pairs(struct audit *a, struct buf *b, struct pair *v, unsigned *n)
{
	unsigned kept = 0;
	for (unsigned i = 0; i < *n; i++) {
		struct pair *p = &v[i];
		char on[SYSLABEL_LEN];
		sys_called(p->port, on);
		if (p->left == 0 ||
		    (p->whom[0] != '\0' ? put_left(a, b, p->who, "ended %u more sessions of %s on %s, which",
						   p->left, p->whom, on)
					: put_left(a, b, p->who, "%u more lines about %s " THE_LIKE, p->left, on)))
			continue;
		p->waiting = 0;
		if (kept != i)
			v[kept] = *p;
		kept++;
	}
	*n = kept;
}

/* What was only counted while the lines waited, added to b. Under a->mu. */
static void take_left(struct audit *a, struct buf *b)
{
	take_pairs(a, b, a->pair, &a->npairs);
	if (a->others > 0 && put_left(a, b, "", "%u more lines about other users and ports " THE_LIKE, a->others))
		a->others = 0;
	take_pairs(a, b, a->end, &a->nends);
	if (a->refleft > 0 && put_left(a, b, "", "%u more refused logins", a->refleft))
		a->refleft = 0;
	a->ports = a->refwait = 0;
}

/* Whether who's first line of the day is still to come; it is this one then. */
static bool limit_first(struct limit *l, const char *who)
{
	for (size_t i = 0; i < l->nusers; i++)
		if (strcmp(l->users[i], who) == 0)
			return false;
	if (l->nusers == l->cap) {
		size_t c = l->cap ? l->cap * 2 : 8;
		char **v = realloc(l->users, c * sizeof *v);
		if (v == NULL)
			return false;
		l->users = v;
		l->cap = c;
	}
	char *u = strdup(who);
	if (u == NULL)
		return false;
	l->users[l->nusers++] = u;
	return true;
}

/* text, cleaned and cut to a label. */
static void label_of(char out[LABEL_MAX + 1], const char *text)
{
	struct buf b = {0};
	put_field(&b, text, LABEL_MAX, false);
	snprintf(out, LABEL_MAX + 1, "%s", b.len > 0 && !b.oom ? buf_str(&b) : "");
	buf_free(&b);
}

static uint64_t source_hash(const char *s)
{
	uint64_t h = 14695981039346656037u;
	for (; *s != '\0'; s++)
		h = (h ^ (unsigned char)*s) * 1099511628211u;
	return h;
}

/* Whether a line of label by who, from source, n bytes long, may be kept today; one that may not
 * is counted, and so is one with !may (Go's let). Under a->mu. */
static bool limit_let(struct audit *a, struct limit *l, const char *who, const char *label, const char *source,
		      size_t n, bool may)
{
	const struct audit_rule *r = l->r;
	if (!l->open) {
		l->open = true;
		l->since = l->next = ticks(a);
		l->gap = AUDIT_TOLD_MS;
	}
	char lb[LABEL_MAX + 1];
	label_of(lb, label);
	bool first = may && limit_first(l, who);
	struct counted *c = NULL;
	for (unsigned i = 0; i < l->n && c == NULL; i++)
		if (strcmp(l->by[i].label, lb) == 0)
			c = &l->by[i];
	if (c == NULL && l->n < r->slots) {
		c = &l->by[l->n++];
		memcpy(c->label, lb, sizeof lb);
		c->kept = c->left = c->nfrom = 0;
	}
	uint64_t from = r->any > 0 ? source_hash(source) : 0;
	bool known = false; /* the source, by a line that was kept */
	for (unsigned i = 0; c != NULL && i < c->nfrom; i++)
		known = known || c->from[i] == from;
	bool keep = may && l->spent + n <= (first ? r->bytes : r->bytes - r->bytes / 4);
	if (c == NULL)
		keep = keep && first;
	else if (!first)
		keep = keep && (r->each == 0 || c->kept < r->each) && (r->any == 0 || c->kept < r->any || !known);
	if (keep) {
		l->spent += n;
		if (c != NULL) {
			c->kept++;
			if (r->any > 0 && !known && c->nfrom < AUDIT_LOGINS_EACH)
				c->from[c->nfrom++] = from;
		}
		return true;
	}
	if (c != NULL)
		c->left++;
	else
		l->other++;
	l->left++;
	if (r->any > 0 && source[0] != '\0') {
		char t[AUDIT_WHO_MAX + 128];
		snprintf(t, sizeof t, "%s from %s", lb, source);
		label_of(l->last, t);
	} else {
		memcpy(l->last, lb, sizeof lb);
	}
	return false;
}

/* The line added to both b and kb, or to neither: false if memory ran out. */
static bool put_both(struct buf *b, struct buf *kb, const struct buf *line)
{
	bool ok = !line->oom && buf_room(b, line->len) != NULL && buf_room(kb, line->len) != NULL;
	if (ok) {
		buf_add(b, line->p, line->len);
		buf_add(kb, line->p, line->len);
	}
	b->oom = kb->oom = false; /* what they had is still there (gojson.h) */
	return ok;
}

/* The day of l ended if it is over, or all are: its count, a line added to both b and kb; or the
 * count so far, if it is time for it (Go's end). What cannot be added for want of memory is told the
 * next time. Under a->mu. */
static void limit_end(struct audit *a, struct limit *l, struct buf *b, struct buf *kb)
{
	if (!l->open)
		return;
	int64_t now = ticks(a), took = now - l->since;
	long long hours = (long long)((took + 3599999) / 3600000);
	if (hours < 1)
		hours = 1;
	struct buf line = {0};
	put_stamp(a, &line);
	if (!a->closing && took < AUDIT_DAY_MS) {
		buf_addf(&line, "- - %s not kept one by one so far, in %lld h: %u, the last %s\n", l->r->name, hours,
			 l->left, l->last);
		if (l->left != l->told && now >= l->next && put_both(b, kb, &line)) {
			l->told = l->left;
			l->next = now + l->gap;
			l->gap *= 2;
		}
		buf_free(&line);
		return;
	}
	buf_addf(&line, "- - %s not kept one by one in the last %lld h:", l->r->name, hours);
	size_t head = line.len;
	unsigned other = l->other;
	for (unsigned i = 0; i < l->n; i++) {
		const struct counted *c = &l->by[i];
		if (c->left > 0 && line.len > head + AUDIT_COUNT_MAX)
			other += c->left;
		else if (c->left > 0)
			buf_addf(&line, "%s %u %s", line.len > head ? "," : "", c->left, c->label);
	}
	if (other > 0)
		buf_addf(&line, "%s %u others", line.len > head ? "," : "", other);
	bool none = l->left == 0;
	buf_add(&line, "\n", 1);
	if (none || put_both(b, kb, &line)) {
		l->open = false;
		l->n = l->other = l->left = l->told = 0;
		limit_forget(l);
		l->spent = 0;
	}
	buf_free(&line);
}

void audit_sync(struct audit *a)
{
	pthread_mutex_lock(&a->file);
	pthread_mutex_lock(&a->mu);
	struct buf b = a->wait, kb = a->kwait;
	a->wait = a->kwait = (struct buf){0};
	if (a->lost > 0) {
		struct buf line = {0};
		put_stamp(a, &line);
		buf_addf(&line, "- - %u activity lines were lost: the storage was too slow\n", a->lost);
		if (!line.oom) {
			buf_add(&b, line.p, line.len);
			buf_add(&kb, line.p, line.len);
		}
		if (!line.oom && !b.oom)
			a->lost = 0;
		b.oom = kb.oom = false;
		buf_free(&line);
	}
	take_left(a, &b);
	for (int k = 0; k < AUDIT_KINDS; k++)
		limit_end(a, &a->lim[k], &b, &kb);
	pthread_mutex_unlock(&a->mu);
	/* The whole log first: a line only it has is still shown in its place. */
	if (b.len > 0) {
		safefile_step("audit", a->log.path);
		a->unsaved = !write_lines(&a->log, b.p, b.len);
	}
	if (kb.len > 0 && !write_lines(&a->keep, kb.p, kb.len))
		a->unsaved = true;
	pthread_mutex_unlock(&a->file);
	buf_free(&b);
	buf_free(&kb);
}

static void poked(void *arg)
{
	audit_sync(arg);
}

void audit_set_saver(struct audit *a, struct saver *s)
{
	pthread_mutex_lock(&a->mu);
	struct saver *old = a->saver;
	a->saver = s;
	pthread_mutex_unlock(&a->mu);
	if (old != NULL && old != s)
		saver_on_poke(old, NULL, NULL);
	if (s != NULL)
		saver_on_poke(s, poked, a);
	audit_sync(a);
}

/* Put the line with those waiting, if there is room for it below room. Under a->mu. */
static bool put_waiting(struct audit *a, const struct buf *line, size_t room)
{
	if (a->lost > 0 || a->wait.len + line->len > room)
		return false;
	buf_add(&a->wait, line->p, line->len);
	if (a->wait.oom) { /* what waited is still there (gojson.h) */
		a->wait.oom = false;
		return false;
	}
	return true;
}

/* The pair of who, whom and port in v (*n of them, max at most), made if there is none; NULL if
 * there is no place for it. */
static struct pair *pair_of(struct pair *v, unsigned *n, unsigned max, const char *who, const char *whom,
			    int port)
{
	for (unsigned i = 0; i < *n; i++)
		if (v[i].port == port && strncmp(v[i].who, who, sizeof v[i].who - 1) == 0 &&
		    strncmp(v[i].whom, whom, sizeof v[i].whom - 1) == 0)
			return &v[i];
	if (*n == max)
		return NULL;
	struct pair *p = &v[(*n)++];
	*p = (struct pair){.port = port};
	snprintf(p->who, sizeof p->who, "%s", who);
	snprintf(p->whom, sizeof p->whom, "%s", whom);
	return p;
}

/* audit_port's line: with those waiting (true), or counted (then so are the pair's later ones, until
 * the count is told). Under a->mu. */
static bool put_port(struct audit *a, const struct buf *line, const char *who, int port)
{
	struct pair *p = pair_of(a->pair, &a->npairs, AUDIT_PORT_PAIRS, who, "", port);
	if (p == NULL) {
		a->others++;
		return false;
	}
	if (p->left == 0 && p->waiting < AUDIT_PORT_LINES && a->ports + line->len <= AUDIT_PORTS_WAITING &&
	    put_waiting(a, line, AUDIT_WAITING_LOW)) {
		p->waiting++;
		a->ports += line->len;
		return true;
	}
	p->left++;
	return false;
}

/* audit_ended's line: with those waiting (true); counted (*counted), and then so are the later
 * ones of the same two on the port; or, with no place to count it, lost. Under a->mu. */
static bool put_ended(struct audit *a, const struct buf *line, const char *who, const char *whom, int port,
		      bool *counted)
{
	struct pair *p = pair_of(a->end, &a->nends, AUDIT_ENDED_PAIRS, who, whom, port);
	if (p == NULL)
		return put_waiting(a, line, AUDIT_WAITING);
	if (p->left == 0 && p->waiting < AUDIT_ENDED_LINES && put_waiting(a, line, AUDIT_WAITING_LOW)) {
		p->waiting++;
		return true;
	}
	p->left++;
	*counted = true;
	return false;
}

/* audit_refused's line: with those waiting (true), or counted. Under a->mu. */
static bool put_refused(struct audit *a, const struct buf *line)
{
	if (a->refleft == 0 && a->refwait + line->len <= AUDIT_REFUSED_WAITING &&
	    put_waiting(a, line, AUDIT_WAITING - AUDIT_REFUSED_WAITING)) {
		a->refwait += line->len;
		return true;
	}
	a->refleft++;
	return false;
}

/* How a line waits. */
enum kind {
	K_LINE,    /* with room, else lost: audit_record, audit_event, audit_login, audit_change */
	K_LOW,     /* audit_low */
	K_ENDED,   /* audit_ended */
	K_PORT,    /* audit_port, audit_tags */
	K_REFUSED, /* audit_refused */
};

/* What a line is about, for its limits. */
struct about {
	enum kind kind;
	enum audit_kind lim;
	const char *who;
	int port;
	const char *other; /* a login's source; K_ENDED: whom */
	bool quiet;        /* the tap does not hear of it */
	const char *safe, *plain; /* its mark's (audit.h) */
};

/* Record a line: written now, or left to the saver. False: a K_LOW line that did not fit.
 * *counted: it is only one of a number. */
static bool keep_line(struct audit *a, const struct buf *line, const struct about *ab, bool *counted)
{
	enum kind kind = ab->kind;
	bool in, ok = true, ended = false;
	pthread_mutex_lock(&a->mu);
	struct saver *s = a->saver;
	if (s == NULL) /* it waits for nothing: no limit */
		in = put_waiting(a, line, SIZE_MAX);
	else if (kind == K_PORT)
		in = put_port(a, line, ab->who, ab->port);
	else if (kind == K_LOW)
		in = ok = put_waiting(a, line, AUDIT_WAITING_LOW);
	else if (kind == K_REFUSED)
		in = put_refused(a, line);
	else if (kind == K_ENDED)
		in = put_ended(a, line, ab->who, ab->other, ab->port, &ended);
	else
		in = put_waiting(a, line, AUDIT_WAITING);
	bool lost = !in && (s == NULL || kind == K_LINE || (kind == K_ENDED && !ended));
	*counted = !in && !lost;
	if (lost)
		a->lost++; /* those after it too, until it is told: never out of order */

	const struct audit_rule *r = &rules[ab->lim];
	bool keep = in && r->free != NULL;
	if (!r->never && r->free == NULL && !lost) {
		char label[AUDIT_WHO_MAX + 128], src[64];
		const char *from = ab->other != NULL ? srckey_of(ab->other, src, sizeof src) : "";
		if (ab->lim == AUDIT_REFUSED)
			snprintf(label, sizeof label, "from %s", from);
		else if (ab->lim == AUDIT_CHANGE)
			snprintf(label, sizeof label, "by %s on %s", ab->who, sys_called(ab->port, src));
		else if (ab->lim == AUDIT_LOG_STOP)
			snprintf(label, sizeof label, "of %s", sys_label(ab->port, src));
		else
			snprintf(label, sizeof label, "by %s", ab->who[0] != '\0' ? ab->who : "-");
		/* each system's first stop is one, as each user's line */
		const char *by = ab->lim == AUDIT_LOG_STOP ? label : ab->who;
		keep = limit_let(a, &a->lim[ab->lim], by, label, from, line->len, in);
	}
	if (keep) {
		buf_add(&a->kwait, line->p, line->len);
		a->kwait.oom = false; /* the log has it, and the page shows that */
	}
	if (s != NULL)
		saver_poke(s);
	pthread_mutex_unlock(&a->mu);
	if (s == NULL)
		audit_sync(a);
	return ok;
}

/* A field for the tap: as the line has it, but "-" is "". */
static const char *tapped(struct buf *out, const char *s, size_t max)
{
	put_field(out, s, max, false);
	const char *t = buf_str(out);
	return t == NULL || strcmp(t, "-") == 0 ? "" : t;
}

/* The line's fields to the tap. */
static void tell(struct audit *a, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	struct buf w = {0}, f = {0}, t = {0};
	const char *tw = tapped(&w, who, AUDIT_WHO_MAX), *tf = tapped(&f, from, AUDIT_FROM_MAX);
	put_field(&t, what, AUDIT_WHAT_MAX, false);
	if (!t.oom)
		a->tap(a->tap_arg, tw, tf, t.len > 0 ? buf_str(&t) : "", m);
	buf_free(&w);
	buf_free(&f);
	buf_free(&t);
}

/* The tap has the line too, whatever the kept file's limits say, unless it is quiet, about a
 * USB console and not marked safe, or only counted. */
__attribute__((format(printf, 4, 0)))
static bool record(struct audit *a, struct about ab, const char *from, const char *fmt, va_list ap)
{
	struct buf what = {0}, line = {0};
	bool ok = ab.kind != K_LOW; /* if memory runs out: only audit_low's caller can count it */
	char small[512];
	va_list ap2;
	va_copy(ap2, ap);
	int k = vsnprintf(small, sizeof small, fmt, ap);
	if (k >= 0 && (size_t)k < sizeof small) {
		buf_add(&what, small, (size_t)k);
	} else if (k >= 0) {
		char *big = malloc((size_t)k + 1);
		if (big != NULL) {
			vsnprintf(big, (size_t)k + 1, fmt, ap2);
			buf_add(&what, big, (size_t)k);
			free(big);
		} else {
			what.oom = true;
		}
	}
	va_end(ap2);

	if (ab.who == NULL)
		ab.who = "";
	put_stamp(a, &line);
	put_field(&line, ab.who, AUDIT_WHO_MAX, true);
	if (a->pushed != NULL && pthread_equal(a->pushed_on, pthread_self()) && a->pushed(a->pushed_arg, ab.who))
		buf_adds(&line, AUDIT_PUSHED_MARK);
	buf_add(&line, " ", 1);
	put_field(&line, from, AUDIT_FROM_MAX, true);
	buf_add(&line, " ", 1);
	put_field(&line, buf_str(&what), AUDIT_WHAT_MAX, false);
	buf_add(&line, "\n", 1);
	bool counted = false;
	if (!what.oom && !line.oom)
		ok = keep_line(a, &line, &ab, &counted);
	if (a->tap != NULL && !ab.quiet && (!usb_is(ab.port) || ab.safe != NULL) && !counted && !what.oom) {
		const struct audit_mark m = {sys_is(ab.port) ? ab.port : 0, ab.safe, ab.plain, usb_is(ab.port) ? ab.port : 0};
		tell(a, ab.who, from, buf_str(&what), &m);
	}
	buf_free(&what);
	buf_free(&line);
	return ok;
}

void audit_record(struct audit *a, enum audit_kind k, const char *who, const char *from, const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, k, who, 0, NULL, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_told(struct audit *a, enum audit_kind k, const char *told, const char *who, const char *from,
		const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, k, who, 0, NULL, false, NULL, told}, from, fmt, ap);
	va_end(ap);
}

void audit_about(struct audit *a, enum audit_kind k, int n, const char *safe, const char *who, const char *from,
		 const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, k, who, n, NULL, n == 0, safe, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_only(struct audit *a, enum audit_kind k, const char *who, const char *from, const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, k, who, 0, NULL, true, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_port_only(struct audit *a, int port, const char *who, const char *from, const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_PORT, AUDIT_EVENT, who, port, NULL, true, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_event(struct audit *a, const char *who, const char *from, const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, AUDIT_EVENT, who, 0, NULL, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

bool audit_low(struct audit *a, const char *who, const char *from, const char *fmt, ...)
{
	if (a == NULL)
		return true;
	va_list ap;
	va_start(ap, fmt);
	bool ok = record(a, (struct about){K_LOW, AUDIT_EVENT, who, 0, NULL, true, NULL, NULL}, from, fmt, ap);
	va_end(ap);
	return ok;
}

void audit_port(struct audit *a, int port, const char *who, const char *from, const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_PORT, AUDIT_EVENT, who, port, NULL, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_port_safe(struct audit *a, int port, const char *safe, const char *who, const char *from,
		     const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_PORT, AUDIT_EVENT, who, port, NULL, false, safe, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_login(struct audit *a, bool admin, const char *who, const char *from, const char *source,
		 const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, admin ? AUDIT_ADMIN_LOGIN : AUDIT_LOGIN, who, 0, source, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_refused(struct audit *a, const char *who, const char *from, const char *source,
		   const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_REFUSED, AUDIT_REFUSED, who, 0, source, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_log_stop(struct audit *a, int n, const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, AUDIT_LOG_STOP, NULL, n, NULL, false, NULL, NULL}, "", fmt, ap);
	va_end(ap);
}

void audit_change(struct audit *a, bool admin, int port, const char *who, const char *from,
		  const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_LINE, admin ? AUDIT_ADMIN : AUDIT_CHANGE, who, port, NULL, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_tags(struct audit *a, bool admin, int port, const char *who, const char *from,
		const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	(void)record(a, (struct about){K_PORT, admin ? AUDIT_ADMIN : AUDIT_CHANGE, who, port, NULL, false, NULL, NULL}, from, fmt, ap);
	va_end(ap);
}

void audit_ended(struct audit *a, int port, const char *who, const char *from, const char *whom,
		 const char *fmt, ...)
{
	if (a == NULL)
		return;
	va_list ap;
	va_start(ap, fmt);
	bool own = whom[0] == '\0' || (who != NULL && strcmp(who, whom) == 0);
	(void)record(a, (struct about){own ? K_PORT : K_ENDED, AUDIT_EVENT, who, port, whom, false, "", NULL}, from, fmt, ap);
	va_end(ap);
}

/* ---- reading ---- */

#define SCAN_MAX 65536 /* bufio.MaxScanTokenSize: a line this long stops the file */

struct line {
	const char *s;
	size_t n;
};

static void fold(char *s, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (s[i] >= 'A' && s[i] <= 'Z')
			s[i] = (char)(s[i] - 'A' + 'a');
}

struct lines {
	struct line *v;
	size_t n, cap;
	char *data[2];
};

static bool lines_add(struct lines *l, struct line x)
{
	if (l->n == l->cap) {
		size_t c = l->cap ? l->cap * 2 : 256;
		struct line *nv = realloc(l->v, c * sizeof *nv);
		if (nv == NULL)
			return false;
		l->v = nv;
		l->cap = c;
	}
	l->v[l->n++] = x;
	return true;
}

static void lines_free(struct lines *l)
{
	free(l->v);
	free(l->data[0]);
	free(l->data[1]);
}

/* The lines of the file at PATH MORE, those of its older half first; -1 when memory runs
 * out. A file that cannot be read has none. */
static int lines_read(struct lines *l, const char *path, const char *more)
{
	size_t n = strlen(path) + strlen(more) + 3;
	char *p = malloc(n);
	if (p == NULL)
		return -1;
	int rc = 0;
	for (int i = 0; i < 2 && rc == 0; i++) {
		size_t len;
		snprintf(p, n, "%s%s%s", path, more, i == 0 ? ".1" : "");
		if (safefile_read(p, 0, &l->data[i], &len, NULL, 0) != 0) {
			l->data[i] = NULL;
			continue;
		}
		const char *data = l->data[i];
		for (size_t at = 0; at < len && rc == 0;) {
			const char *nl = memchr(data + at, '\n', len - at);
			size_t ln = nl != NULL ? (size_t)(nl - (data + at)) : len - at;
			if (ln >= SCAN_MAX)
				break; /* bufio.ErrTooLong: the rest of the file is not read */
			struct line x = {data + at, ln};
			at += ln + (nl != NULL);
			if (x.n > 0 && x.s[x.n - 1] == '\r')
				x.n--;
			if (!lines_add(l, x))
				rc = -1;
		}
	}
	free(p);
	return rc;
}

static uint32_t line_hash(const struct line *x)
{
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < x->n; i++) {
		h ^= (unsigned char)x->s[i];
		h *= 16777619u;
	}
	return h ^ h >> 15;
}

/* The kept lines that log does not have, put in their places in out (Go's together): both are
 * in the order written, whatever the clock said then, and log has every line since its first.
 * So a kept line it does not have is older than all of it, or (its writing failed) comes after
 * the kept line before it. -1 when memory runs out. */
static int together(const struct lines *log, const struct lines *keep, struct lines *out)
{
	/* where log has each kept line: from the last back, so that of lines alike the newest are
	 * taken as the same. head has the last line of log with each hash, next the one before a
	 * line with the same one (one past them; 0: none), so that each line is looked at once and
	 * not once for each kept line. */
	size_t size = 1;
	while (size < log->n)
		size *= 2;
	size_t *in = malloc((keep->n + 1) * sizeof *in);
	uint32_t *head = calloc(size, sizeof *head), *next = malloc((log->n + 1) * sizeof *next);
	if (in == NULL || head == NULL || next == NULL) {
		free(in);
		free(head);
		free(next);
		return -1;
	}
	for (size_t i = 0; i < log->n; i++) {
		uint32_t *h = &head[line_hash(&log->v[i]) & (size - 1)];
		next[i] = *h;
		*h = (uint32_t)i + 1;
	}
	size_t end = log->n;
	for (size_t k = keep->n; k-- > 0;) {
		const struct line *x = &keep->v[k];
		uint32_t *h = &head[line_hash(x) & (size - 1)], i = *h;
		while (i > 0 && (i > end || !(log->v[i - 1].n == x->n && memcmp(log->v[i - 1].s, x->s, x->n) == 0))) {
			if (i > end)
				*h = next[i - 1]; /* no kept line before this one can be there */
			i = next[i - 1];
		}
		in[k] = i; /* one past it; 0: log does not have it */
		if (i > 0)
			end = i - 1;
	}
	free(head);
	free(next);
	bool ok = true;
	size_t from = 0;
	for (size_t k = 0; k < keep->n && ok; k++) {
		if (in[k] == 0)
			ok = lines_add(out, keep->v[k]);
		for (; from < in[k] && ok; from++)
			ok = lines_add(out, log->v[from]);
	}
	for (; from < log->n && ok; from++)
		ok = lines_add(out, log->v[from]);
	free(in);
	return ok ? 0 : -1;
}

void audit_tail(const char *path, int n, const char *q, struct buf *out)
{
	char *lq = strdup(q != NULL ? q : ""), *low = malloc(SCAN_MAX);
	struct lines log = {0}, keep = {0}, all = {0};
	if (lq == NULL || low == NULL || lines_read(&log, path, "") != 0 ||
	    lines_read(&keep, path, AUDIT_KEEP) != 0 || together(&log, &keep, &all) != 0) {
		out->oom = true;
		goto out;
	}
	free(log.v); /* before the answer takes memory (logread.h's bound) */
	free(keep.v);
	log.v = keep.v = NULL;
	size_t qn = strlen(lq), m = 0;
	fold(lq, qn);
	for (size_t i = 0; i < all.n; i++) {
		if (qn > 0) {
			memcpy(low, all.v[i].s, all.v[i].n);
			fold(low, all.v[i].n);
			if (memmem(low, all.v[i].n, lq, qn) == NULL)
				continue;
		}
		all.v[m++] = all.v[i];
	}
	for (size_t i = m > (size_t)n ? m - (size_t)n : 0; n > 0 && i < m; i++) {
		buf_add(out, all.v[i].s, all.v[i].n);
		buf_add(out, "\n", 1);
	}
out:
	lines_free(&log);
	lines_free(&keep);
	free(all.v);
	free(lq);
	free(low);
}

void audit_view(struct audit *a, int n, const char *q, struct buf *out)
{
	audit_sync(a);
	pthread_mutex_lock(&a->file);
	audit_tail(a->log.path, n, q, out);
	pthread_mutex_unlock(&a->file);
}
