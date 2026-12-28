/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapd: see ldapd.h. The functions have the names they have in Go (ldapround.go, ldapdown.go). */
#include "ldapd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "aaa.h"
#include "safefile.h"
#include "sha256.h"
#include "sysproc.h"

#define STACK (96 * 1024)
#define SECOND 1000LL
#define MINUTE (60 * SECOND)
#define ROUND_EVERY (15 * MINUTE)
#define AGAIN_SOON MINUTE           /* after a question that could not be put */
#define TIGHT_FOR (30 * MINUTE)     /* without room until there is an alert */
#define BATCH_MOST 20               /* people in one search (the helper's LDAP_BATCH) */
#define ASK_MOST 12                 /* questions in one go of a round */
#define ROOM_AGAIN (15 * SECOND)
#define GONE_EVERY (5 * MINUTE)     /* rounds because a login found somebody gone */
#define FETCH_EVERY (10 * SECOND)
#define HANGS_FOR (60 * MINUTE)     /* without an answer about somebody, or anybody, until it is said */
#define NOBODY_FOR (20 * MINUTE)    /* longer than a round: it is not one person's search */
#define REST_LEAST (5 * SECOND)     /* after a search that did not end: as long as it took, or this */
#define QUICK_MOST 120              /* such searches in a row, then one a minute */
#define ANSWER_MAX (1024 * 1024)
#define ASK_FOR_MS (LDAPW_ROUND_MS + 30000)

enum alert { A_DOWN, A_REFUSED, A_DOUBT, A_ENDING, A_BUSY, A_LATE, A_HANGS, A_NOBODY, A_N };

struct down {
	bool on, said /* in the record */;
	int tries;
	int64_t next, since;
	bool back; /* was silent a short time ago, until end: its tries go on where they were */
	int back_tries;
	int64_t end;
};

/* One of the unit's users, with all that Go keeps in maps by his ID. */
struct mate {
	struct ldap_who who;
	bool left; /* no room for him, or a name that cannot be */
	bool asked /* with an answer under this setting */, huge /* his entry cannot be used: last in a round */;
	enum ldap_word word;
	int nope; /* keys that were refused */
	/* His part of the round under way, and an answer owed to the next one: what matters of it is the word,
	 * and whether there were keys, as ldapkept has had the rest. */
	enum ldap_word part, owed;
	int part_keys, owed_keys;
	/* He was being searched for when a server fell silent: asked for between the rounds, with how many at
	 * most (0: not slow). hangs: no answer when asked for alone either. */
	int slow;
	bool hangs, said;
	int tries;
	int64_t since, last;
};

struct event {
	struct event *next;
	bool alert;
	char text[];
};

struct ldapd {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	pthread_t th;
	bool threaded, stop, woken;
	int stopfd;
	struct ldapd_env env;
	struct ldapkept kept;
	bool had_files; /* of an earlier start: to be looked at even if LDAP is off */
	struct event *events, **last_event;

	struct ldap_who *fresh; /* the users as they are now, until the background takes them */
	int nfresh;
	bool have_fresh, open;
	struct mate *mates; /* the table changes in the background's thread alone: in ldap_who_before's order */
	int nmates;
	bool stepping; /* a go of the background is under way: the table stays */

	bool have;   /* a setting was given */
	bool broken; /* it is damaged */
	struct aaacfg cfg;
	char *ca;
	size_t calen;
	char mark[80]; /* the setting taken last; "": none, or off */
	uint64_t turn; /* moves on with each setting taken: an answer counts only for its own */
	bool quiet;    /* the keys changed with the setting: no line for each person */
	bool started, running, checked;
	bool unsure; /* the setting's search password is there, but could not be read */

	struct down downs[AAA_MAX_SERVERS];
	bool has_refused;
	struct kept_refusal refused;
	int64_t tls_next, round_next, not_before, new_next, tight, gone_last;
	int cuts, new_cuts;
	bool is_tight, gone_once;
	bool began; /* a whole round was made under this setting: who has no answer now is new */
	int64_t round_at;
	bool parting; /* a round is under way */
	int64_t part_end, slow_next;
	int slow_cuts, slow_errs;
	bool none, none_said;
	int64_t none_since;
	char none_why[4 * LDAPW_TEXT];

	bool fetch, fetch_once;
	char fetch_name[33];
	int64_t fetch_last;

	char late[3][LDAPW_USER_MAX + 1]; /* different people in a row whose password got no answer */
	int nlate, failed;
	char why[4 * LDAPW_TEXT];

	char *alerts[A_N];
	struct ldapfile_person *out; /* published last */
	int nout;
	bool published, told, save_said, pub_said;
};

static int64_t run_ms(const struct ldapd *d)
{
	return d->env.running();
}

static int64_t max64(int64_t a, int64_t b)
{
	return a > b ? a : b;
}

static int64_t min64(int64_t a, int64_t b)
{
	return a < b ? a : b;
}

/* ---- what is to be said ---- */

static void event(struct ldapd *d, bool alert, const char *text)
{
	size_t n = strlen(text) + 1;
	struct event *e = malloc(sizeof *e + n);
	if (e == NULL)
		return;
	e->next = NULL;
	e->alert = alert;
	memcpy(e->text, text, n);
	*d->last_event = e;
	d->last_event = &e->next;
	if (d->env.news != NULL)
		d->env.news(d->env.arg);
}

__attribute__((format(printf, 2, 3))) static void note(struct ldapd *d, const char *fmt, ...)
{
	char *text;
	va_list ap;
	va_start(ap, fmt);
	int n = vasprintf(&text, fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	event(d, false, text);
	free(text);
}

void ldapd_events(struct ldapd *d, void (*say)(void *arg, bool alert, const char *text), void *arg)
{
	pthread_mutex_lock(&d->mu);
	struct event *e = d->events;
	d->events = NULL;
	d->last_event = &d->events;
	pthread_mutex_unlock(&d->mu);
	while (e != NULL) {
		struct event *next = e->next;
		say(arg, e->alert, e->text);
		free(e);
		e = next;
	}
}

static void utc(int64_t t, char out[32])
{
	time_t s = (time_t)t;
	struct tm tm;
	gmtime_r(&s, &tm);
	strftime(out, 32, "%Y-%m-%d %H:%M", &tm);
}

static void clean_copy(char *out, size_t outlen, const char *s)
{
	struct buf b = {0};
	aaacfg_clean(&b, s);
	snprintf(out, outlen, "%s", buf_str(&b));
	buf_free(&b);
}

/* ---- the setting ---- */

/* false: no memory. */
static bool mark_of(const struct aaacfg *c, const char *ca, size_t calen, bool without_password, char out[80])
{
	struct buf b = {.secret = true};
	struct sha256 h;
	buf_room(&b, 4096);
	ldapwire_setting(&b, c, (1u << c->nservers) - 1, 0, false, without_password);
	sha256_start(&h);
	sha256_add(&h, buf_str(&b), b.len);
	sha256_add(&h, ca, calen);
	sha256_end(&h, out);
	snprintf(out + 64, 16, " %d", c->ldap.keep_hours);
	const bool ok = !b.oom;
	buf_free(&b);
	return ok;
}

void ldapd_login_mark(const struct aaacfg *c, const char *ca, size_t calen, char out[80])
{
	struct aaacfg k = *c;
	k.ldap.keys = false;
	k.ldap.keep_hours = k.timeout_s = 0;
	(void)mark_of(&k, ca, calen, false, out);
	aaacfg_wipe(&k);
}

static void no_part(struct ldapd *d)
{
	for (int i = 0; i < d->nmates; i++)
		d->mates[i].part = LW_NONE;
	d->parting = false;
}

static void no_slow(struct ldapd *d)
{
	for (int i = 0; i < d->nmates; i++) {
		d->mates[i].slow = 0;
		d->mates[i].hangs = false;
	}
}

static void reset(struct ldapd *d)
{
	d->turn++;
	memset(d->downs, 0, sizeof d->downs);
	d->has_refused = d->none = d->none_said = d->gone_once = d->began = d->parting = false;
	d->not_before = d->new_next = d->slow_next = 0;
	d->cuts = d->new_cuts = d->slow_cuts = d->slow_errs = d->nlate = d->failed = 0;
	for (int i = 0; i < d->nmates; i++)
		d->mates[i] = (struct mate){.who = d->mates[i].who, .left = d->mates[i].left};
}

/* Keys went with a setting, and not one by one. */
static void dropped(struct ldapd *d, int n, const char *why)
{
	d->quiet = true;
	if (n != 0)
		note(d, "LDAP: %s: the kept keys of %d people are gone", why, n);
}

/* Between from and to times t, by chance, so that units do not go together. */
static int64_t part_of(struct ldapd *d, int64_t t, double from, double to)
{
	return (int64_t)((double)t * (from + d->env.chance() * (to - from)) + 0.5);
}

static int64_t spread(struct ldapd *d)
{
	return part_of(d, ROUND_EVERY, 0.8, 1);
}

static bool look(const struct ldapd *d)
{
	return d->have && !d->broken && d->mark[0] != '\0';
}

static void start_thread(struct ldapd *d);

static void wake(struct ldapd *d)
{
	d->woken = true;
	pthread_cond_signal(&d->cv);
}

static bool take(struct ldapd *d, const struct aaacfg *c, const char *ca, size_t calen)
{
	d->have = true;
	if (d->broken != (c == NULL)) {
		d->broken = !d->broken;
		d->quiet = true;
		d->turn++; /* what is asked now belongs to neither */
		if (!d->broken) {
			no_part(d);
			d->round_next = run_ms(d);
		}
		wake(d);
	}
	if (d->broken)
		return true;
	if (c->mode != AAA_LDAP) {
		if (d->mark[0] != '\0' || !d->started) {
			reset(d);
			d->mark[0] = '\0';
			aaacfg_wipe(&d->cfg);
			dropped(d, ldapkept_would_drop(&d->kept, NULL), "switched off");
			ldapkept_off(&d->kept); /* the background removes the file */
			wake(d);
		}
		d->started = true;
		return true;
	}
	/* All that takes memory comes before anything is changed. */
	char mark[80], bare[80];
	char *own = malloc(calen + 1);
	int n = -1;
	if (own != NULL && mark_of(c, ca, calen, false, mark) && mark_of(c, "", 0, true, bare)) {
		if (strcmp(mark, d->mark) == 0) {
			free(own);
			return true;
		}
		n = ldapkept_setting(&d->kept, c);
	}
	if (n < 0) { /* what is asked now belongs to the one before; the next look tries again */
		free(own);
		d->turn++;
		return false;
	}
	memcpy(own, ca, calen);
	reset(d);
	free(d->ca);
	d->ca = own;
	d->calen = calen;
	aaacfg_wipe(&d->cfg);
	d->cfg = *c;
	strcpy(d->mark, mark);
	if (n != 0)
		dropped(d, n, "the setting means other people or keys");
	const int64_t now = run_ms(d);
	d->round_next = now;
	if (!d->started) /* after a power cut all units start together */
		d->round_next += part_of(d, 2 * MINUTE, 0, 1);
	else
		d->checked = true; /* the round looks */
	d->started = true;
	const struct kept_refusal *r = ldapkept_refused(&d->kept, bare);
	if (r != NULL && (!d->running || d->unsure)) { /* (its time is on the running clock already: ldapkept_open) */
		d->refused = *r;
		d->has_refused = d->checked = true;
		d->tls_next = now;
	}
	d->running = true;
	d->unsure = c->secret[0] == '\0' && c->sealed[0] != '\0' &&
		    (c->lost == SEALING_FAILED || (c->lost == SEALING_NO_KEY && sealing_unsure()));
	if (c->secret[0] == '\0') {
		d->refused = (struct kept_refusal){.word = SW_MISSING};
		d->has_refused = true;
		d->tls_next = now;
	}
	wake(d);
	return true;
}

int ldapd_setting(struct ldapd *d, const struct aaacfg *c, const char *ca, size_t calen)
{
	pthread_mutex_lock(&d->mu);
	const bool ok = take(d, c, ca, calen);
	if (!d->threaded && d->env.ask == NULL && (d->mark[0] != '\0' || d->had_files))
		start_thread(d);
	pthread_mutex_unlock(&d->mu);
	return ok ? 0 : -1;
}

void ldapd_people(struct ldapd *d, const struct ldap_who *who, int n, bool open)
{
	struct ldap_who *own = malloc(((size_t)n + 1) * sizeof *own);
	if (own == NULL)
		return;
	memcpy(own, who, (size_t)n * sizeof *own);
	pthread_mutex_lock(&d->mu);
	bool same = d->have_fresh && d->nfresh == n && d->open == open;
	for (int i = 0; same && i < n; i++)
		same = ldap_id_same(&own[i].id, &d->fresh[i].id) && own[i].admin == d->fresh[i].admin && strcmp(own[i].name, d->fresh[i].name) == 0;
	if (same) {
		pthread_mutex_unlock(&d->mu);
		free(own);
		return;
	}
	free(d->fresh);
	d->fresh = own;
	d->nfresh = n;
	d->have_fresh = true;
	d->open = open;
	wake(d);
	pthread_mutex_unlock(&d->mu);
}

void ldapd_wake(struct ldapd *d)
{
	pthread_mutex_lock(&d->mu);
	wake(d);
	pthread_mutex_unlock(&d->mu);
}

/* ---- the people ---- */

static struct mate *mate_named(const struct ldapd *d, const char *name)
{
	for (int i = 0; i < d->nmates; i++)
		if (strcmp(d->mates[i].who.name, name) == 0)
			return &d->mates[i];
	return NULL;
}

static struct mate *mate_of(const struct ldapd *d, const struct ldap_who *q)
{
	struct mate *m = mate_named(d, q->name);
	return m != NULL && ldap_id_same(&m->who.id, &q->id) ? m : NULL;
}

static struct mate *mate_by(const struct ldapd *d, const struct ldap_id *id)
{
	for (int i = 0; i < d->nmates; i++)
		if (ldap_id_same(&d->mates[i].who.id, id))
			return &d->mates[i];
	return NULL;
}

static int by_rank(const void *x, const void *y)
{
	const struct mate *a = x, *b = y;
	if (a->left != b->left)
		return a->left ? 1 : -1;
	return ldap_who_before(&a->who, &b->who);
}

/* The users as they are now, in the table; what is known of those who stay goes on. Whoever has another name
 * now is asked for as a new user is (Go's forgetOthers): a uid of the unit can come to another person, and of
 * mothership's people the directory was asked by the old name. */
static void fit(struct ldapd *d)
{
	if (!d->have_fresh)
		return;
	struct mate *all = calloc((size_t)d->nfresh + 1, sizeof *all);
	if (all == NULL)
		return; /* at the next go */
	int n = 0;
	for (int i = 0; i < d->nfresh; i++) {
		const struct mate *was = mate_by(d, &d->fresh[i].id);
		if (was != NULL && strcmp(was->who.name, d->fresh[i].name) == 0)
			all[n] = *was;
		else if (was != NULL && !was->left)
			all[n].word = LW_RENAMED;
		all[n].who = d->fresh[i];
		all[n++].left = !ldapfile_name_ok(d->fresh[i].name);
	}
	qsort(all, (size_t)n, sizeof *all, by_rank);
	for (int i = LDAPW_PEOPLE_MAX; i < n; i++)
		all[i] = (struct mate){.who = all[i].who, .left = true};
	ldapkept_people(&d->kept, d->fresh, d->nfresh, d->open);
	free(d->mates);
	free(d->fresh);
	d->mates = all;
	d->nmates = n;
	d->fresh = NULL;
	d->have_fresh = false;
}

/* ---- the servers ---- */

static const int64_t down_after[] = {5 * SECOND, 15 * SECOND, 30 * SECOND, MINUTE};
#define DOWN_LAST 3

/* The time to the next try of a refused password. */
static int64_t refusal_wait(struct ldapd *d)
{
	const struct kept_refusal *r = &d->refused;
	int64_t t = 360 * MINUTE;
	if (r->word == SW_LOCKED || (r->word != SW_WRONG && r->tries == 0))
		t = 15 * MINUTE; /* a locked one ends by itself */
	else if (r->word != SW_WRONG && r->tries == 1)
		t = 60 * MINUTE;
	return part_of(d, t, 0.75, 1.25);
}

static unsigned up(const struct ldapd *d)
{
	unsigned s = 0;
	for (int i = 0; i < d->cfg.nservers; i++)
		if (!d->downs[i].on)
			s |= 1u << i;
	return s;
}

/* No server is to be asked by a login or a round. */
static bool away(const struct ldapd *d)
{
	return d->has_refused || up(d) == 0;
}

/* What the record says of the keys once no server is left to ask. */
static void go_on(struct ldapd *d, struct buf *b)
{
	int64_t last;
	char at[32];
	const int n = ldapkept_newest(&d->kept, d->cfg.ldap.keep_hours, true, &last);
	if (n == 0)
		return;
	buf_adds(b, "; the SSH keys received");
	if (last >= LDAPKEPT_CLOCK_SET) {
		utc(last, at);
		buf_addf(b, " at %s UTC", at);
	}
	buf_addf(b, " go on working (people: %d)", n);
}

/* What became of the servers of a question. background: it was the background's own, the only one that moves
 * the times of the next tries on. */
static void heard(struct ldapd *d, const struct ldap_heard *rows, int n, bool tls_alone, bool background)
{
	const int64_t now = run_ms(d);
	const bool was = away(d);
	struct buf news = {0};
	for (int i = 0; i < n; i++) {
		const struct ldap_heard *row = &rows[i];
		const char *name = d->cfg.server[row->server];
		struct down *w = &d->downs[row->server];
		if (row->word == SW_SILENT || row->word == SW_ERROR) {
			bool say = false;
			if (!w->on) {
				const bool again = w->back && now - w->end < ROUND_EVERY;
				w->on = true;
				w->since = now;
				w->said = say = !again;
				w->tries = again ? (int)min64(w->back_tries + 1, DOWN_LAST) : 0;
				w->next = now + down_after[w->tries];
			} else if (background) {
				w->tries = (int)min64(w->tries + 1, DOWN_LAST);
				w->next = now + down_after[w->tries];
				if (!w->said && now - w->since >= GONE_EVERY)
					w->said = say = true;
			}
			if (say)
				buf_addf(&news, "LDAP: %s does not answer: %s", name, row->text);
			continue;
		}
		if (w->on) {
			*w = (struct down){.back = true, .back_tries = w->tries, .end = now, .said = w->said};
			if (w->said)
				note(d, "LDAP: %s answers again", name);
		}
		if (tls_alone)
			continue;
		if (row->word == SW_OK) {
			if (d->has_refused)
				note(d, "LDAP: the search account is accepted again");
			d->has_refused = false;
		} else if (!d->has_refused) {
			d->refused = (struct kept_refusal){.word = row->word};
			strcpy(d->refused.text, row->text);
			d->has_refused = true;
			d->refused.next = now + refusal_wait(d);
			d->tls_next = now + spread(d);
			buf_addf(&news, "LDAP: %s refuses the search account: %s", name, row->text);
		} else if (background) {
			d->refused.word = row->word;
			strcpy(d->refused.text, row->text);
			d->refused.tries++;
			d->refused.next = now + refusal_wait(d);
		}
	}
	if (news.len != 0) {
		if (away(d))
			go_on(d, &news);
		note(d, "%s", buf_str(&news));
	}
	buf_free(&news);
	if (was && !away(d))
		d->round_next = max64(now + part_of(d, MINUTE, 0, 1), d->not_before);
}

static void down_text(const struct ldapd *d, struct buf *b)
{
	int n = 0;
	for (int i = 0; i < d->cfg.nservers; i++)
		if (d->downs[i].on)
			buf_addf(b, "%s%s", n++ == 0 ? "LDAP: no answer from " : ", ", d->cfg.server[i]);
	if (n == 0)
		return;
	if (n == d->cfg.nservers)
		buf_adds(b, ": the unit's own passwords count, and the SSH keys received go on working for the time set");
	if (d->env.now() < LDAPKEPT_CLOCK_SET)
		buf_adds(b, " (the unit's clock is not set, so no certificate can be checked)");
}

static void refused_text(const struct ldapd *d, struct buf *b)
{
	if (d->has_refused && d->refused.word == SW_MISSING)
		buf_adds(b, "LDAP: the search account's password is missing: enter it again; until then the unit's own passwords count");
	else if (d->has_refused)
		buf_addf(b, "LDAP: the search account is refused (%s): the unit's own passwords count; it is tried again seldom, or at once with Test",
			 d->refused.text);
}

/* ---- the alerts, the keys for sshd, the file ---- */

static void raise_alert(struct ldapd *d, enum alert a, const char *text)
{
	const char *was = d->alerts[a] != NULL ? d->alerts[a] : "";
	if (strcmp(was, text) == 0)
		return;
	char *own = text[0] != '\0' ? strdup(text) : NULL;
	free(d->alerts[a]);
	d->alerts[a] = own;
	if (own != NULL)
		event(d, true, text);
}

static void people_free(struct ldapfile_person *p, int n)
{
	for (int i = 0; i < n; i++)
		free(p[i].keys);
	free(p);
}

static bool same_people(const struct ldapfile_person *a, int na, const struct ldapfile_person *b, int nb)
{
	bool same = na == nb;
	for (int i = 0; same && i < na; i++)
		same = ldap_id_same(&a[i].id, &b[i].id) && a[i].nkeys == b[i].nkeys && strcmp(a[i].name, b[i].name) == 0 &&
		       memcmp(a[i].keys, b[i].keys, (size_t)a[i].nkeys * sizeof *a[i].keys) == 0;
	return same;
}

/* The keys in force; NULL: no memory. */
static struct ldapfile_person *in_force(const struct ldapd *d, int *n)
{
	int all = 0;
	*n = 0;
	for (const struct kept_person *p = d->kept.people; p != NULL; p = p->next)
		all++;
	struct ldapfile_person *out = calloc((size_t)all + 1, sizeof *out);
	for (const struct kept_person *p = d->kept.people; look(d) && out != NULL && p != NULL; p = p->next) {
		if (!ldapkept_in_force(&d->kept, p, d->cfg.ldap.keep_hours, away(d)))
			continue;
		struct ldapfile_person *o = &out[*n];
		if ((o->keys = malloc((size_t)p->nkeys * sizeof *o->keys)) == NULL) {
			people_free(out, *n);
			return NULL;
		}
		memcpy(o->keys, p->keys, (size_t)p->nkeys * sizeof *o->keys);
		strcpy(o->name, p->who.name);
		o->id = p->who.id;
		o->nkeys = p->nkeys;
		++*n;
	}
	return out;
}

/* Whose keys changed, in the record. */
static void record(struct ldapd *d, const struct ldapfile_person *is, int n)
{
	for (int i = 0; i < n; i++) {
		const struct ldapfile_person *was = NULL;
		for (int k = 0; k < d->nout; k++)
			if (ldap_id_same(&d->out[k].id, &is[i].id))
				was = &d->out[k];
		if (was != NULL && same_people(was, 1, &is[i], 1))
			continue;
		int added = 0;
		for (int j = 0; j < is[i].nkeys; j++) {
			bool had = false;
			for (int k = 0; was != NULL && k < was->nkeys; k++)
				had |= strcmp(was->keys[k], is[i].keys[j]) == 0;
			added += !had;
		}
		note(d, "SSH keys from LDAP: %s %d, %d new", is[i].name, is[i].nkeys, added);
	}
	for (int k = 0; k < d->nout; k++) {
		const struct ldapfile_person *was = &d->out[k];
		bool still = false;
		for (int i = 0; i < n; i++)
			still |= ldap_id_same(&is[i].id, &was->id);
		if (still)
			continue;
		const struct kept_person *p = ldapkept_by(&d->kept, &was->id);
		const struct mate *m = mate_by(d, &was->id);
		const char *why = ldap_word_why(m != NULL ? m->word : LW_NONE);
		if (p == NULL)
			why = m != NULL && strcmp(m->who.name, was->name) == 0 ? "they were taken away on the unit" : "the user is gone from the unit";
		else if (p->over)
			why = "there is no room for so many people's keys";
		else if (p->nkeys != 0 && (d->failed != 0 || d->is_tight))
			why = "the time set is over, and the unit could not ask";
		else if (p->nkeys != 0 && away(d))
			why = "the time set is over, and no server has confirmed them";
		else if (p->nkeys != 0)
			why = "the time set is over without an answer about this person";
		else if (why == NULL)
			why = "they were taken away on the unit";
		note(d, "SSH keys from LDAP: none any more for %s: %s", was->name, why);
	}
}

static void publish(struct ldapd *d)
{
	int n;
	struct ldapfile_person *keys = in_force(d, &n);
	if (keys == NULL || (d->published && same_people(keys, n, d->out, d->nout))) {
		people_free(keys, keys != NULL ? n : 0);
		return;
	}
	char path[PATH_MAX], err[1200];
	safefile_join(path, sizeof path, d->env.run, LDAPFILE_NAME);
	if (ldapfile_write(path, keys, n, err, sizeof err) != 0) {
		if (!d->pub_said)
			note(d, "LDAP: the SSH keys could not be handed to sshd: %s", err);
		d->pub_said = true;
		d->published = false;
		people_free(keys, n);
		return;
	}
	if (!d->quiet && look(d) && d->told)
		record(d, keys, n);
	people_free(d->out, d->nout);
	d->out = keys;
	d->nout = n;
	d->told = d->published = true;
	d->pub_said = false;
}

static bool nobody(const struct ldapd *d)
{
	return d->none && run_ms(d) - d->none_since >= NOBODY_FOR;
}

/* What there is to say when searches for people do not end: about those people, or, if there is no answer
 * about anybody, about the directory. The record has one line each time. */
static void unanswered(struct ldapd *d)
{
	const int64_t now = run_ms(d);
	if (!look(d) || away(d)) { /* that has its own alerts */
		if (look(d))
			d->none = d->none_said = false;
		else
			raise_alert(d, A_HANGS, "");
		raise_alert(d, A_NOBODY, "");
		return;
	}
	if (nobody(d)) {
		if (now - d->none_since < HANGS_FOR) {
			raise_alert(d, A_NOBODY, "");
			return;
		}
		if (!d->none_said) {
			char text[1200];
			snprintf(text, sizeof text, "LDAP: a server answers, but for an hour every search for people has failed: the SSH keys are not confirmed. The last one: %s", d->none_why);
			d->none_said = true;
			note(d, "%s", text);
			raise_alert(d, A_NOBODY, text);
		}
		raise_alert(d, A_HANGS, "");
		return;
	}
	raise_alert(d, A_NOBODY, "");
	struct buf names = {0}, fresh = {0};
	const char *v[LDAPW_PEOPLE_MAX], *vf[LDAPW_PEOPLE_MAX];
	int n = 0, nf = 0;
	for (int i = 0; i < d->nmates && n < LDAPW_PEOPLE_MAX; i++) {
		struct mate *m = &d->mates[i];
		if (!m->hangs || now - m->since < HANGS_FOR)
			continue;
		v[n++] = m->who.name;
		if (!m->said)
			vf[nf++] = m->who.name;
		m->said = true;
	}
	ldap_names(&names, v, n, 10);
	ldap_names(&fresh, vf, nf, 10);
	if (nf != 0)
		note(d, "LDAP: no answer about %s: the search does not end", buf_str(&fresh));
	if (n == 0) {
		raise_alert(d, A_HANGS, "");
	} else if (nf != 0 || d->alerts[A_HANGS] == NULL) { /* not a new one because there is one fewer */
		struct buf b = {0};
		buf_addf(&b, "LDAP: for an hour or more the search for these people has not ended, so their SSH keys are not confirmed: %s", buf_str(&names));
		raise_alert(d, A_HANGS, buf_str(&b));
		buf_free(&b);
	}
	buf_free(&names);
	buf_free(&fresh);
}

/* Publishes the keys in force and raises or ends the alerts, where something changed. */
static void show(struct ldapd *d)
{
	const bool on = look(d);
	publish(d);
	if (on && d->published)
		d->quiet = false;
	if (d->broken)
		return; /* the setting's own alert says it */
	struct buf b[A_N] = {{0}};
	if (on) {
		down_text(d, &b[A_DOWN]);
		refused_text(d, &b[A_REFUSED]);
	}
	if (d->is_tight && run_ms(d) - d->tight >= TIGHT_FOR)
		buf_adds(&b[A_BUSY], "LDAP: the unit has had no memory for the background's questions for half an hour or more: the SSH keys are not confirmed");
	if (on) {
		struct buf names = {0};
		int64_t first = 0;
		char at[32];
		int n = ldapkept_doubted(&d->kept, &names);
		if (n != 0)
			buf_addf(&b[A_DOUBT], "LDAP: %d people are suddenly gone from the directory, or without keys: %s. Their SSH keys stay until \"They are really gone\" is pressed, or until every round has said so for 24 hours", n, buf_str(&names));
		buf_free(&names);
		n = ldapkept_ending(&d->kept, d->cfg.ldap.keep_hours, &first);
		utc(first, at);
		if (n != 0)
			buf_addf(&b[A_ENDING], "LDAP: the SSH keys of %d people end soon, the first at %s UTC: no server has confirmed them", n, at);
		if (d->failed >= 3) {
			b[A_BUSY].len = 0;
			buf_addf(&b[A_BUSY], "LDAP: the directory could not be asked three times in a row, so logins are refused: %s", d->why);
		}
		if (d->nlate >= 3)
			buf_addf(&b[A_LATE], "LDAP: the directory finds people but does not check their passwords: nobody can log in with one (%s, %s, %s)", d->late[0], d->late[1], d->late[2]);
	}
	for (int i = 0; i < A_HANGS; i++) {
		raise_alert(d, i, buf_str(&b[i]));
		buf_free(&b[i]);
	}
	unanswered(d);
}

static void save(struct ldapd *d)
{
	char err[1024], still[65];
	size_t len = 0;
	char *text = NULL;
	bool remove = d->kept.gone;
	if (d->mark[0] != '\0') {
		if (!d->broken) {
			(void)mark_of(&d->cfg, "", 0, true, d->refused.mark);
			ldapkept_refuse(&d->kept, d->has_refused ? &d->refused : NULL);
		}
		remove = false;
		text = ldapkept_due(&d->kept, &len, still);
	}
	if (!remove && text == NULL)
		return;
	const uint64_t turn = d->turn;
	d->kept.gone = false;
	pthread_mutex_unlock(&d->mu); /* a flash chip is slow, and logins do not wait for it */
	int rc = 0;
	if (text != NULL) {
		rc = safefile_write(d->kept.path, text, len, 0600, 1, err, sizeof err);
	} else if (unlink(d->kept.path) != 0 && errno != ENOENT) {
		snprintf(err, sizeof err, "remove %s: %s", d->kept.path, safefile_errstr(errno));
		rc = -1;
	}
	free(text);
	pthread_mutex_lock(&d->mu);
	if (rc == 0 && !remove)
		ldapkept_wrote(&d->kept, still);
	if (remove && d->turn == turn)
		d->kept.gone = rc != 0; /* tried again */
	if (rc == 0)
		d->save_said = false;
	else if (!d->save_said)
		note(d, remove ? "LDAP: what was kept could not be removed: %s" : "LDAP: what is kept for an outage could not be written: %s", err);
	d->save_said = rc != 0;
}

/* ---- questions ---- */

/* The number of questions in a row that could not be put. err NULL: one could. */
static void count(struct ldapd *d, const char *err)
{
	d->failed = err != NULL ? (int)min64(d->failed + 1, 3) : 0;
	if (err != NULL)
		clean_copy(d->why, sizeof d->why, err);
}

/* A helper's answer as a question of ours can use it. -1: it is none (err), and never silence; people whom a
 * round answered for before the unit ran short are in *a all the same. */
static int judge(struct ldap_answer *a, const void *p, size_t len, int n, const struct aaacfg *c, unsigned servers, char *err, size_t errlen)
{
	int ok = 0;
	if (ldapwire_answer(a, p, len, n, c, servers) != 0) {
		snprintf(err, errlen, "%s", LDAPWIRE_BAD);
		return -1;
	}
	if (a->kind == 'B' || a->kind == 'E') {
		snprintf(err, errlen, "%s", a->text[0] != '\0' ? a->text : "the unit was too busy");
		return -1;
	}
	for (int i = 0; i < a->nservers; i++)
		ok += a->heard[i].word == SW_OK;
	if (a->nservers != 0 && (a->kind != 'U' || ok == 0))
		return 0;
	ldap_answer_free(a);
	snprintf(err, errlen, "%s", LDAPWIRE_BAD);
	return -1;
}

static void took(struct mate *m, const struct ldap_person *a)
{
	m->asked = true;
	m->huge = a->word == LW_ENTRY;
	m->word = a->word;
	m->nope = a->nrefused;
	m->slow = 0;
	m->hangs = false;
}

/* An answer about one person, from a login or a question about a few. If it makes a round necessary, that
 * comes at most every 5 minutes; at_once: whenever. */
static void learn(struct ldapd *d, struct mate *m, const struct ldap_person *a, bool at_once)
{
	if (a->word == LW_LATE || a->word == LW_UNKNOWN)
		return;
	took(m, a);
	m->owed = LW_NONE;
	if (d->parting) {
		m->part = a->word == LW_PASSWORD || a->word == LW_UNTESTED ? LW_OK : a->word; /* the account is in order */
		m->part_keys = a->nkeys;
	}
	const int64_t now = run_ms(d);
	if (!ldapkept_login(&d->kept, &m->who, a) || (!at_once && d->gone_once && d->gone_last > now))
		return; /* (one is to come already) */
	int64_t at = now;
	if (d->gone_once && !at_once)
		at = max64(at, max64(d->gone_last + GONE_EVERY, d->not_before));
	d->gone_last = at;
	d->gone_once = true;
	d->round_next = min64(d->round_next, at);
}

/* ---- logins ---- */

static enum ldap_word shut_out(const struct ldapd *d, bool known, const struct ldap_who *q)
{
	const struct kept_person *p = known ? ldapkept_by(&d->kept, &q->id) : NULL;
	return p != NULL && (q->id.pushed || strcmp(p->who.name, q->name) == 0) ? p->out : LW_NONE;
}

static void verdict(struct ldapd_verdict *v, enum ldapd_kind kind, const char *before, const char *text)
{
	*v = (struct ldapd_verdict){.kind = kind};
	snprintf(v->text, sizeof v->text, "%s%s", before, text);
}

bool ldapd_login_begin(struct ldapd *d, struct ldapd_login *l, const char *user, const struct ldap_who *q, const char *pw,
		       struct buf *question, struct ldapd_verdict *v)
{
	char err[256];
	bool asked = false;
	*l = (struct ldapd_login){.known = q != NULL};
	if (user[0] == '\0' || strlen(user) > LDAPW_USER_MAX || pw[0] == '\0' || strlen(pw) > LDAPW_PASS_MAX) {
		verdict(v, LDAPD_NO, "", "the name or the password is empty or too long");
		return false;
	}
	strcpy(l->user, user);
	if (q != NULL)
		l->who = *q;
	pthread_mutex_lock(&d->mu);
	if (!d->stepping)
		fit(d);
	if (q != NULL)
		(void)ldapkept_of(&d->kept, q);
	if (!look(d)) {
		verdict(v, LDAPD_BUSY, "", "the LDAP setting is damaged or off");
	} else if (away(d)) {
		verdict(v, LDAPD_SILENT, "", "no LDAP server to ask");
		v->out = shut_out(d, q != NULL, &l->who);
	} else {
		l->turn = d->turn;
		l->servers = up(d);
		asked = ldapwire_login(question, &d->cfg, l->servers, user, pw, q != NULL, false, d->ca, d->calen, err, sizeof err) == 0;
		if (!asked) {
			verdict(v, LDAPD_BUSY, "the directory could not be asked: ", err);
			count(d, err);
			show(d);
			wake(d);
		}
	}
	pthread_mutex_unlock(&d->mu);
	return asked;
}

/* q, who is not in the table, is new: he comes into it at the next go, or was made outside the web pages since
 * the last look. Not somebody who has another name by now. (Were he gone, the next look takes him out.) */
static bool is_new(const struct ldapd *d, const struct ldap_who *q)
{
	for (int i = 0; d->have_fresh && i < d->nfresh; i++)
		if (ldap_id_same(&d->fresh[i].id, &q->id))
			return strcmp(d->fresh[i].name, q->name) == 0;
	return mate_by(d, &q->id) == NULL;
}

void ldapd_login_end(struct ldapd *d, const struct ldapd_login *l, const void *answer, size_t len, const char *failed,
		     struct ldapd_verdict *v)
{
	struct ldap_answer a = {0};
	char err[1024];
	pthread_mutex_lock(&d->mu);
	if (!look(d) || d->turn != l->turn) {
		verdict(v, LDAPD_BUSY, "", "the LDAP setting was changed meanwhile");
		goto out;
	}
	snprintf(err, sizeof err, "%s", failed != NULL ? failed : "");
	if (failed != NULL || judge(&a, answer, len, -1, &d->cfg, l->servers, err, sizeof err) != 0) {
		count(d, err);
		verdict(v, LDAPD_BUSY, "the directory could not be asked: ", err);
		goto out;
	}
	count(d, NULL);
	heard(d, a.heard, a.nservers, false, false);
	verdict(v, LDAPD_NO, "", a.text);
	v->shake = a.shake;
	if (a.kind == 'U') {
		v->kind = LDAPD_SILENT;
		v->out = shut_out(d, l->known, &l->who);
		goto out;
	}
	strcpy(v->server, a.server);
	v->word = a.person->word;
	if (a.kind == 'Y' && l->known)
		v->kind = LDAPD_YES;
	struct mate *m = l->known ? mate_of(d, &l->who) : NULL;
	if (m != NULL)
		learn(d, m, a.person, false);
	else if (l->known && is_new(d, &l->who))
		(void)ldapkept_login(&d->kept, &l->who, a.person);
	if (l->known && (v->word == LW_OK || v->word == LW_PASSWORD)) {
		d->nlate = 0;
	} else if (l->known && v->word == LW_LATE && d->nlate < 3) {
		int i = 0;
		while (i < d->nlate && strcmp(d->late[i], l->user) != 0)
			i++;
		if (i == d->nlate)
			strcpy(d->late[d->nlate++], l->user);
	}
out:
	show(d); /* (sshd's file is in memory) */
	wake(d); /* what is to be written to the flash or asked now is the background's work */
	pthread_mutex_unlock(&d->mu);
	ldap_answer_free(&a);
}

/* ---- the background's questions ---- */

#define NO_ANSWER "no LDAP server answered for everybody"
#define CHANGED "the setting was changed meanwhile"

static int ask_helper(struct ldapd *d, const struct buf *question, struct buf *out, char *err, size_t errlen);
static bool background(struct ldapd *d, unsigned servers, bool tls_alone);

/* A question had an answer about these people. If for long there was none about anybody and now one about
 * somebody who had none when asked for alone, it was not these people's searches. */
static void something(struct ldapd *d, struct mate *const *group, const struct ldap_answer *a)
{
	bool back = false;
	for (int i = 0; i < a->npeople; i++)
		back |= group[a->person[i].who]->hangs;
	if (back && nobody(d)) {
		no_slow(d);
		d->round_next = min64(d->round_next, run_ms(d));
		d->not_before = 0;
		d->cuts = 0;
	}
	d->none = d->none_said = false;
}

static bool fell_silent(const struct ldap_answer *a)
{
	for (int i = 0; i < a->nservers; i++)
		if (a->heard[i].word == SW_SILENT || a->heard[i].word == SW_ERROR)
			return true;
	return false;
}

/* Puts a question of the background; the lock is open meanwhile. *same false: the setting has changed, and
 * the answer is nobody's. -1: no answer, why in a->text; people whom it was answered for are in *a. A server
 * that falls silent at a question about people is looked at without any before it is marked: the search for
 * one of them may be the reason. The caller frees *a. */
static int ask(struct ldapd *d, unsigned servers, struct mate *const *group, int n, bool tls_alone, struct ldap_answer *a, bool *same)
{
	char err[1024] = "";
	struct buf q = {0}, out = {0};
	const uint64_t turn = d->turn;
	*a = (struct ldap_answer){0};
	*same = true;
	const struct ldap_who **who = calloc((size_t)n + 1, sizeof *who);
	bool *seen = calloc((size_t)n + 1, sizeof *seen);
	int rc = who == NULL || seen == NULL ? -1 : 0;
	for (int i = 0; rc == 0 && i < n; i++) {
		const struct kept_person *p = ldapkept_by(&d->kept, &group[i]->who.id);
		who[i] = &group[i]->who;
		seen[i] = !group[i]->asked || (p != NULL && p->seen);
	}
	if (rc != 0)
		snprintf(err, sizeof err, "%s", safefile_errstr(ENOMEM));
	else
		rc = ldapwire_round(&q, &d->cfg, servers, who, seen, n, tls_alone, d->ca, d->calen, err, sizeof err);
	free(who);
	free(seen);
	if (rc == 0) {
		pthread_mutex_unlock(&d->mu);
		rc = d->env.ask != NULL ? d->env.ask(d->env.arg, &q, &out, err, sizeof err) : ask_helper(d, &q, &out, err, sizeof err);
		pthread_mutex_lock(&d->mu);
		if (!look(d) || d->turn != turn || d->stop) {
			*same = false;
			snprintf(err, sizeof err, "%s", CHANGED);
			rc = -1;
			goto out;
		}
		if (rc == 0)
			rc = judge(a, buf_str(&out), out.len, n, &d->cfg, servers, err, sizeof err);
	}
	if (a->npeople != 0) {
		something(d, group, a);
		count(d, NULL); /* the time was over, no more than that */
	} else {
		count(d, rc != 0 ? err : NULL);
	}
	if (rc != 0)
		goto out;
	struct ldap_heard fine[AAA_MAX_SERVERS];
	unsigned silent = 0;
	int nf = 0;
	for (int i = 0; i < a->nservers; i++)
		if (n != 0 && (a->heard[i].word == SW_SILENT || a->heard[i].word == SW_ERROR))
			silent |= 1u << a->heard[i].server;
		else
			fine[nf++] = a->heard[i];
	heard(d, fine, nf, tls_alone, true);
	for (int i = 0; i < AAA_MAX_SERVERS; i++)
		if ((silent >> i & 1) && !background(d, 1u << i, d->has_refused)) {
			*same = false;
			snprintf(err, sizeof err, "%s", CHANGED);
			rc = -1;
			break;
		}
out:
	if (rc != 0)
		clean_copy(a->text, sizeof a->text, err);
	buf_free(&q);
	buf_free(&out);
	return rc;
}

/* Looks whether servers work: by the whole way, or by TLS alone. False: the setting has changed. */
static bool background(struct ldapd *d, unsigned servers, bool tls_alone)
{
	struct ldap_answer a;
	bool same;
	if (ask(d, servers, NULL, 0, tls_alone, &a, &same) != 0 && same) { /* the unit's own trouble: neither a mark nor the end of one */
		for (int i = 0; i < d->cfg.nservers; i++)
			if ((servers >> i & 1) && d->downs[i].on)
				d->downs[i].next = run_ms(d) + AGAIN_SOON;
		if (d->has_refused && !tls_alone)
			d->refused.next = run_ms(d) + refusal_wait(d); /* the password may have been sent */
	}
	ldap_answer_free(&a);
	return same;
}

/* How long to wait after questions in a row that brought nothing. */
static int64_t back_off(int *row)
{
	static const int64_t t[] = {MINUTE, 2 * MINUTE, 5 * MINUTE, ROUND_EVERY};
	const int64_t w = t[min64(*row, 3)];
	*row = (int)min64(*row + 1, 3);
	return w;
}

/* Marks those who were being searched for when a server that works fell silent. */
static void blame(struct ldapd *d, struct mate *const *asked, int n, const struct ldap_answer *a)
{
	struct mate *without[BATCH_MOST];
	int k = 0;
	if (a->npeople == 0) { /* a question about people had no answer about any, although a server works */
		if (!d->none)
			d->none_since = run_ms(d);
		d->none = true;
		snprintf(d->none_why, sizeof d->none_why, "%s", a->text);
	}
	for (int i = 0; i < n && k < BATCH_MOST; i++) {
		int j = 0;
		while (j < a->npeople && a->person[j].who != i)
			j++;
		if (j == a->npeople)
			without[k++] = asked[i];
	}
	for (int i = 0; i < k; i++) {
		struct mate *m = without[i];
		m->slow = (k + 1) / 2;
		if (n > 1)
			continue;
		if (!m->hangs) {
			m->hangs = true;
			m->said = false;
			m->tries = 0;
			m->since = run_ms(d);
		}
		m->last = run_ms(d);
		m->tries++;
	}
}

/* Some of the table's people, those with a too large entry last; pass 0 and 1. */
#define EACH(d, m) (struct mate *m = (d)->mates; m < (d)->mates + (d)->nmates; m++)

static struct mate **list(const struct ldapd *d)
{
	return calloc((size_t)d->nmates + 1, sizeof(struct mate *));
}

/* Those a round asks for now: all without an answer but the slow ones. */
static int next_ones(const struct ldapd *d, struct mate **out)
{
	int n = 0;
	for (int huge = 0; huge < 2; huge++)
		for EACH (d, m)
			if (!m->left && m->huge == huge && m->part == LW_NONE && m->slow == 0)
				out[n++] = m;
	return n;
}

/* The slow ones to be asked for next: a group of the largest limit, and when all have been asked for alone,
 * the one whose turn it is. out NULL: only whether there is one, and *one. */
static int next_slow(const struct ldapd *d, struct mate **out, struct mate **one)
{
	int most = 0, n = 0;
	*one = NULL;
	for EACH (d, m)
		if (m->slow != 0 && !m->hangs)
			most = m->slow > most ? m->slow : most;
		else if (m->hangs && (*one == NULL || m->last < (*one)->last))
			*one = m;
	if (most == 0) {
		if (*one != NULL && out != NULL)
			out[0] = *one;
		return *one != NULL;
	}
	*one = NULL;
	for (int huge = 0; huge < 2; huge++)
		for EACH (d, m)
			if (m->slow == most && !m->hangs && m->huge == huge && n < most) {
				if (out != NULL)
					out[n] = m;
				n++;
			}
	return n;
}

/* A few people: new ones, or the one of a fetch. */
static int some(struct ldapd *d, struct mate *const *group, int n, bool at_once)
{
	struct ldap_answer a;
	bool same;
	if (n == 0)
		return 0;
	int rc = ask(d, up(d), group, n, false, &a, &same);
	if (same) {
		for (int i = 0; i < a.npeople; i++)
			learn(d, group[a.person[i].who], &a.person[i], at_once);
		if (rc == 0 && a.kind != 'D') {
			if (!away(d) && fell_silent(&a))
				blame(d, group, n, &a);
			rc = -1;
		}
	}
	ldap_answer_free(&a);
	return rc;
}

/* A question about people could not be put twice in a row, but one without any can. So the reason is
 * somebody's entry, not the unit. */
static bool fine_without(struct ldapd *d, bool *same)
{
	struct ldap_answer a;
	const int rc = ask(d, up(d), NULL, 0, false, &a, same);
	ldap_answer_free(&a);
	return rc == 0 && !away(d);
}

/* How long to leave the server in peace after a search that did not end. */
static int64_t rest(struct ldapd *d, int64_t start)
{
	return ++d->slow_cuts > QUICK_MOST ? MINUTE : max64(REST_LEAST, run_ms(d) - start);
}

/* The time until the next of those who have no answer alone either: each about once an hour, but sooner after
 * his first times, and seldom if there is an answer about nobody. */
static int64_t turn_of(const struct ldapd *d, const struct mate *one)
{
	int n = one->tries - 1, all = 0;
	if (nobody(d))
		return ROUND_EVERY;
	for EACH (d, m)
		all += m->hangs;
	return min64(back_off(&n), max64(60 * MINUTE / (all > 0 ? all : 1), MINUTE));
}

/* One group of the slow ones. */
static void slowly(struct ldapd *d)
{
	struct mate **group = list(d), *one;
	const int n = group != NULL ? next_slow(d, group, &one) : 0;
	struct ldap_answer a = {0};
	bool same;
	if (n == 0)
		goto out;
	const int64_t start = run_ms(d);
	const bool back = group[0]->hangs;
	int rc = ask(d, up(d), group, n, false, &a, &same);
	if (!same)
		goto out;
	for (int i = 0; i < a.npeople; i++) {
		const struct ldap_person *p = &a.person[i];
		struct mate *m = group[p->who];
		learn(d, m, p, false);
		if ((p->word != LW_OK || p->nkeys == 0) && p->word != LW_LATE && p->word != LW_UNKNOWN) {
			m->owed = p->word;
			m->owed_keys = p->nkeys;
		}
	}
	if (a.npeople != 0)
		d->slow_cuts = 0;
	d->slow_next = run_ms(d);
	bool theirs = rc == 0 && fell_silent(&a);
	if (rc != 0) {
		if (a.npeople == 0 && d->slow_errs != 0) {
			theirs = fine_without(d, &same);
			if (!same)
				goto out;
		}
		if (!theirs) {
			d->slow_next = run_ms(d) + back_off(&d->slow_errs);
			goto out;
		}
	} else {
		d->slow_errs = 0;
	}
	if (theirs && !away(d))
		blame(d, group, n, &a);
	if (rc != 0 || a.kind != 'D')
		d->slow_next = run_ms(d) + rest(d, start);
	else if (back)
		goto out; /* the others may be back, too */
	if (next_slow(d, NULL, &one) != 0 && one != NULL)
		d->slow_next = run_ms(d) + turn_of(d, one);
out:
	ldap_answer_free(&a);
	free(group);
}

static void round_over(struct ldapd *d)
{
	struct ldap_who *who = calloc((size_t)d->nmates + 1, sizeof *who);
	struct ldap_person *all = calloc((size_t)d->nmates + 1, sizeof *all);
	const struct ldap_person **had = calloc((size_t)d->nmates + 1, sizeof *had);
	struct buf believed = {0};
	int n = 0;
	for EACH (d, m) {
		if (m->left || who == NULL || all == NULL || had == NULL)
			continue;
		who[n] = m->who;
		all[n] = (struct ldap_person){.word = m->part, .nkeys = m->part_keys, .told = true};
		had[n] = m->part != LW_NONE ? &all[n] : NULL;
		n++;
	}
	no_part(d);
	d->began = true;
	d->round_at = run_ms(d);
	d->round_next = d->round_at + spread(d);
	if (n != 0)
		(void)ldapkept_round(&d->kept, who, had, n, d->cfg.ldap.keep_hours, &believed);
	if (believed.len != 0)
		note(d, "LDAP: gone from the directory for 24 hours, so believed: %s", buf_str(&believed));
	buf_free(&believed);
	free(who);
	free(all);
	free(had);
}

/* Asks for all, or goes on with a round that was cut off. */
static int whole_round(struct ldapd *d)
{
	struct mate **asked = list(d);
	int rc = asked == NULL ? -1 : 0;
	if (!d->parting || run_ms(d) >= d->part_end) {
		for EACH (d, m) {
			m->part = m->owed;
			m->part_keys = m->owed_keys;
			m->owed = LW_NONE;
		}
		d->parting = true;
		d->part_end = run_ms(d) + 2 * ROUND_EVERY;
	}
	const uint64_t turn = d->turn;
	for (int k = 0; rc == 0; k++) {
		const int n = next_ones(d, asked);
		struct ldap_answer a;
		bool same, more;
		if (n == 0) {
			round_over(d);
			break;
		}
		const int64_t start = run_ms(d);
		d->round_next = start + AGAIN_SOON;
		if (k == ASK_MOST) {
			rc = -1;
			break;
		}
		rc = ask(d, up(d), asked, n, false, &a, &same);
		if (!same || d->turn != turn) {
			ldap_answer_free(&a);
			rc = -1;
			break;
		}
		for (int i = 0; i < a.npeople; i++) {
			const struct ldap_person *p = &a.person[i];
			struct mate *m = asked[p->who];
			if (m->part != LW_NONE)
				continue; /* from a login while the question was out: that is newer */
			/* Good and shut out hold at once; who is gone, or suddenly without keys, waits for the whole
			 * round. */
			took(m, p);
			if (p->word == LW_OK || ldap_shuts_out(p->word))
				(void)ldapkept_login(&d->kept, &m->who, p);
			m->part = p->word;
			m->part_keys = p->nkeys;
		}
		if (a.npeople != 0) {
			d->cuts = d->slow_cuts = 0;
			d->not_before = 0;
			d->part_end = run_ms(d) + 2 * ROUND_EVERY;
		}
		more = rc == 0 && a.kind == 'D';
		if (!more) {
			bool theirs = rc == 0 && !away(d) && fell_silent(&a);
			if (rc != 0 && a.npeople == 0 && d->cuts != 0)
				theirs = fine_without(d, &same);
			if (same && theirs) { /* each time up to 20 fewer are left, so this ends */
				blame(d, asked, n, &a);
				d->part_end = run_ms(d) + 2 * ROUND_EVERY;
				d->round_next = run_ms(d) + rest(d, start);
			} else if (same && a.npeople != 0) {
				d->round_next = run_ms(d) + part_of(d, AGAIN_SOON, 0.2, 1);
			} else if (same) {
				d->not_before = run_ms(d) + back_off(&d->cuts);
				d->round_next = d->not_before;
			}
			rc = -1;
		}
		ldap_answer_free(&a);
	}
	free(asked);
	return rc;
}

/* A fetch: at once, for all or for one. */
static void fetch(struct ldapd *d)
{
	struct mate *one = d->fetch_name[0] != '\0' ? mate_named(d, d->fetch_name) : NULL;
	if (one != NULL) {
		(void)some(d, &one, one->left ? 0 : 1, true);
	} else if (d->fetch_name[0] == '\0') {
		const uint64_t turn = d->turn;
		no_part(d);
		for EACH (d, m)
			m->owed = LW_NONE;
		if (whole_round(d) == 0 && next_slow(d, NULL, &one) != 0) {
			slowly(d);
			if (d->turn == turn && next_slow(d, NULL, &one) == 0)
				(void)whole_round(d);
		}
	}
	d->fetch = false;
}

static int fresh_ones(const struct ldapd *d, struct mate **out)
{
	int n = 0;
	for EACH (d, m)
		if (!m->left && !m->asked && m->slow == 0)
			out[n++] = m;
	return n;
}

/* What is due, and how long until something is again. */
static int64_t due(struct ldapd *d)
{
	const uint64_t turn = d->turn;
	if (!d->env.room()) {
		if (!d->is_tight)
			d->tight = run_ms(d);
		d->is_tight = true;
		d->fetch = false;
		return ROOM_AGAIN;
	}
	d->is_tight = false;
	if (!d->checked) {
		d->checked = true;
		if (!background(d, up(d), d->has_refused))
			return SECOND;
	}
	for (int i = 0; i < d->cfg.nservers; i++)
		if (d->downs[i].on && run_ms(d) >= d->downs[i].next && !background(d, 1u << i, d->has_refused))
			return SECOND;
	if (d->has_refused && up(d) != 0) {
		if (d->refused.word != SW_MISSING && (run_ms(d) >= d->refused.next || d->fetch)) {
			if (!background(d, up(d), false))
				return SECOND;
		} else if (run_ms(d) >= d->tls_next) {
			d->tls_next = run_ms(d) + spread(d);
			if (!background(d, up(d), true))
				return SECOND;
		}
	}
	if (away(d))
		d->fetch = false;
	if (d->fetch)
		fetch(d);
	if (d->turn == turn && !away(d)) {
		struct mate **fresh = list(d);
		const int n = fresh != NULL ? fresh_ones(d, fresh) : 0;
		if (run_ms(d) >= d->round_next) {
			(void)whole_round(d);
		} else if (n != 0 && d->began && !d->parting && run_ms(d) >= d->new_next) {
			if (some(d, fresh, n, false) == 0) {
				d->new_next = 0;
				d->new_cuts = 0;
			} else {
				if (fresh_ones(d, fresh) < n)
					d->new_cuts = 0;
				d->new_next = run_ms(d) + back_off(&d->new_cuts);
			}
		} else if (!d->parting && run_ms(d) >= d->slow_next) {
			slowly(d);
		}
		free(fresh);
	}
	if (d->turn != turn)
		return SECOND;

	const int64_t now = run_ms(d);
	int64_t at = now + MINUTE; /* users, ages and the file are looked at every minute */
	struct mate *one;
	for (int i = 0; i < d->cfg.nservers; i++)
		if (d->downs[i].on)
			at = min64(at, d->downs[i].next);
	if (!away(d)) {
		at = min64(at, d->round_next);
		if (next_slow(d, NULL, &one) != 0)
			at = min64(at, d->slow_next);
	} else if (d->has_refused && up(d) != 0) {
		at = min64(at, d->tls_next);
		if (d->refused.word != SW_MISSING)
			at = min64(at, d->refused.next);
	}
	return max64(at - now, SECOND);
}

static int64_t one_go(struct ldapd *d)
{
	if (!d->have)
		return MINUTE;
	show(d); /* the kept keys first: a question can take minutes */
	if (!d->broken)
		save(d); /* and what logins learned, before a power cut */
	if (!look(d)) {
		d->fetch = false;
		return MINUTE;
	}
	const int64_t wait = due(d);
	show(d);
	save(d);
	return wait;
}

/* With the lock held. */
static int64_t step(struct ldapd *d)
{
	fit(d);
	d->stepping = true;
	const int64_t wait = one_go(d);
	d->stepping = false;
	return wait;
}

int64_t ldapd_step(struct ldapd *d)
{
	pthread_mutex_lock(&d->mu);
	const int64_t wait = step(d);
	pthread_mutex_unlock(&d->mu);
	return wait;
}

/* ---- the thread and its helper ---- */

static void *background_thread(void *arg)
{
	struct ldapd *d = arg;
	pthread_mutex_lock(&d->mu);
	while (!d->stop) {
		d->woken = false;
		const int64_t wait = step(d);
		struct timespec until;
		clock_gettime(CLOCK_MONOTONIC, &until);
		until.tv_sec += wait / 1000;
		until.tv_nsec += wait % 1000 * 1000000;
		if (until.tv_nsec >= 1000000000) {
			until.tv_sec++;
			until.tv_nsec -= 1000000000;
		}
		while (!d->stop && !d->woken && pthread_cond_timedwait(&d->cv, &d->mu, &until) == 0)
			;
	}
	pthread_mutex_unlock(&d->mu);
	return NULL;
}

/* Without one nothing is asked in the background; the next setting tries again. */
static void start_thread(struct ldapd *d)
{
	pthread_attr_t attr;
	sigset_t all, old;
	if (pthread_attr_init(&attr) != 0)
		return;
	(void)pthread_attr_setstacksize(&attr, STACK);
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	d->threaded = pthread_create(&d->th, &attr, background_thread, d) == 0;
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);
}

static int64_t mono_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

/* The question sent and the answer read until the helper closes its end. NULL, or why not. */
static const char *talk(const struct ldapd *d, int fd, const struct buf *q, struct buf *out)
{
	const int64_t until = mono_ms() + ASK_FOR_MS;
	size_t at = 0;
	bool sent = false;
	for (;;) {
		struct pollfd p[2] = {{.fd = fd, .events = POLLIN | (sent ? 0 : POLLOUT)}, {.fd = d->stopfd, .events = POLLIN}};
		const int64_t left = until - mono_ms();
		if (left <= 0)
			return "no answer in time";
		if (poll(p, 2, (int)left) < 0 && errno != EINTR)
			return safefile_errstr(errno);
		if (p[1].revents != 0)
			return "the service is stopping";
		if (p[0].revents & POLLOUT) {
			ssize_t k = send(fd, q->p + at, q->len - at, MSG_NOSIGNAL | MSG_DONTWAIT);
			at += k > 0 ? (size_t)k : 0;
			if (at == q->len || (k < 0 && errno != EAGAIN && errno != EINTR)) { /* (or it is gone: its end is read next) */
				sent = true;
				shutdown(fd, SHUT_WR);
			}
		}
		if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			char *room = buf_room(out, 4096);
			ssize_t k = room != NULL ? recv(fd, room, 4096, MSG_DONTWAIT) : 0;
			if (out->oom || out->len > ANSWER_MAX)
				return "the check's own program says too much";
			if (k == 0)
				return NULL;
			if (k > 0)
				buf_commit(out, (size_t)k);
			else if (errno != EAGAIN && errno != EINTR)
				return safefile_errstr(errno);
		}
	}
}

/* The helper is asked, and waited for; the lock is open. An answer counts only if it ended well. */
static int ask_helper(struct ldapd *d, const struct buf *q, struct buf *out, char *err, size_t errlen)
{
	char prog[PATH_MAX];
	int sv[2] = {-1, -1}, status = 0;
	pid_t pid = -1;
	const char *why = NULL;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	aaa_tls_helper(prog, sizeof prog, d->env.helpers);
	if (posix_spawn_file_actions_init(&fa) != 0 || posix_spawnattr_init(&at) != 0 || /* (musl's cannot fail) */
	    socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
		snprintf(err, errlen, "%s", safefile_errstr(errno));
		return -1;
	}
	sigset_t none, all;
	sigemptyset(&none);
	sigfillset(&all);
	posix_spawnattr_setsigmask(&at, &none);
	posix_spawnattr_setsigdefault(&at, &all);
	posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
	char name[] = "con-aaa-tls", what[] = "ldap-round";
	char *argv[] = {name, what, NULL}, *envp[] = {NULL};
	int e = posix_spawn_file_actions_adddup2(&fa, sv[1], 0);
	e = e != 0 ? e : posix_spawn_file_actions_adddup2(&fa, sv[1], 1);
	e = e != 0 ? e : posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
	e = e != 0 ? e : posix_spawn(&pid, prog, &fa, &at, argv, envp);
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&at);
	close(sv[1]);
	if (e != 0) {
		snprintf(err, errlen, "the check cannot be started: %s", safefile_errstr(e));
		close(sv[0]);
		return -1;
	}
	sysproc_ordinary(pid);
	fcntl(sv[0], F_SETFL, O_NONBLOCK);
	why = talk(d, sv[0], q, out);
	close(sv[0]);
	/* One that has said all ends at once; one second, and then it does not matter how. */
	pid_t got = 0;
	for (int i = 0; why == NULL && i < 100 && (got = waitpid(pid, &status, WNOHANG)) == 0; i++)
		usleep(10000);
	if (got != pid) {
		kill(pid, SIGKILL); /* (not waited for yet, so it is still this one) */
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
	}
	if (why == NULL && status != 0)
		why = "the check's own program failed";
	if (why == NULL)
		return 0;
	snprintf(err, errlen, "%s", why);
	return -1;
}

/* ---- the page ---- */

static void ints(struct buf *b, const char *name, int64_t v)
{
	buf_addf(b, ",\"%s\":%lld", name, (long long)v);
}

static void quoted(struct buf *b, const char *s)
{
	gj_quote(b, s, strlen(s));
}

void ldapd_state(struct ldapd *d, struct buf *b)
{
	pthread_mutex_lock(&d->mu);
	const bool on = look(d);
	const int64_t now = run_ms(d);
	int n = 0;
	buf_addf(b, "{\"on\":%s,\"servers\":[", on ? "true" : "false");
	for (int i = 0; on && i < d->cfg.nservers; i++) {
		buf_adds(b, i > 0 ? ",{\"server\":" : "{\"server\":");
		quoted(b, d->cfg.server[i]);
		buf_addf(b, ",\"down\":%s", d->downs[i].on ? "true" : "false");
		ints(b, "down_s", d->downs[i].on ? (now - d->downs[i].since) / 1000 : 0);
		buf_adds(b, "}");
	}
	struct buf refused = {0};
	if (on)
		refused_text(d, &refused);
	buf_adds(b, "],\"refused\":");
	quoted(b, buf_str(&refused));
	buf_free(&refused);
	ints(b, "round_ago_s", on && d->began ? (now - d->round_at) / 1000 : -1);
	ints(b, "round_in_s", on && !away(d) ? max64(d->round_next - now, 0) / 1000 : -1);
	buf_addf(b, ",\"fetching\":%s,\"in_doubt\":[", on && d->fetch ? "true" : "false");
	for (const struct kept_person *p = d->kept.people; on && p != NULL; p = p->next)
		if (p->doubt != LW_NONE)
			buf_addf(b, "%s\"%s\"", n++ > 0 ? "," : "", p->who.name);
	buf_adds(b, "],\"left_out\":[");
	n = 0;
	for EACH (d, m) {
		const struct kept_person *p = ldapkept_by(&d->kept, &m->who.id);
		if (on && (m->left || (p != NULL && p->over))) {
			buf_adds(b, n++ > 0 ? "," : "");
			quoted(b, m->who.name);
		}
	}
	buf_adds(b, "],\"people\":[");
	n = 0;
	for EACH (d, m) {
		if (!on)
			break;
		const struct kept_person *p = ldapkept_by(&d->kept, &m->who.id);
		const enum ldap_word out = shut_out(d, true, &m->who);
		buf_adds(b, n++ > 0 ? ",{\"name\":" : "{\"name\":");
		quoted(b, m->who.name);
		buf_adds(b, ",\"keys\":[");
		const bool keys = p != NULL && ldapkept_in_force(&d->kept, p, d->cfg.ldap.keep_hours, away(d));
		for (int i = 0; keys && i < p->nkeys; i++) {
			buf_adds(b, i > 0 ? ",\"" : "\"");
			ldap_key_text(b, p->keys[i]);
			buf_adds(b, "\"");
		}
		const char *why = m->word != LW_OK ? ldap_word_why(m->word) : NULL;
		if (why == NULL && out != LW_NONE)
			why = ldap_word_why(out);
		buf_addf(b, "],\"refused\":%d,\"why\":\"%s\",\"out\":%s,\"doubt\":%s}", m->nope, why != NULL ? why : "",
			 out != LW_NONE ? "true" : "false", p != NULL && p->doubt != LW_NONE ? "true" : "false");
	}
	buf_adds(b, "]}");
	pthread_mutex_unlock(&d->mu);
}

static int no(char *err, size_t errlen, const char *fmt, const char *name)
{
	char clean[4 * LDAPW_TEXT];
	clean_copy(clean, sizeof clean, name);
	struct buf q = {0};
	go_quote(&q, clean, strlen(clean));
	snprintf(err, errlen, fmt, buf_str(&q));
	buf_free(&q);
	return -1;
}

/* Whether he is one of the unit's users, in the table or on his way to it. */
/* The user of this name as he is now, whether or not the background has him in its table yet; NULL: none. */
static const struct ldap_who *user_named(const struct ldapd *d, const char *name)
{
	if (!d->have_fresh) {
		const struct mate *m = mate_named(d, name);
		return m != NULL ? &m->who : NULL;
	}
	for (int i = 0; i < d->nfresh; i++)
		if (strcmp(d->fresh[i].name, name) == 0)
			return &d->fresh[i];
	return NULL;
}

int ldapd_fetch(struct ldapd *d, const char *name, char *err, size_t errlen)
{
	const char *why = NULL;
	pthread_mutex_lock(&d->mu);
	if (name[0] != '\0' && user_named(d, name) == NULL) {
		pthread_mutex_unlock(&d->mu);
		return no(err, errlen, "no user %s whose keys come from LDAP", name);
	}
	if (!look(d))
		why = "LDAP is off, or its setting is damaged";
	else if (d->fetch)
		why = "keys are being fetched already";
	else if (d->fetch_once && run_ms(d) - d->fetch_last < FETCH_EVERY)
		why = "keys were fetched a moment ago: wait 10 seconds";
	else if (d->has_refused && d->refused.word == SW_MISSING)
		why = "the search account's password is missing";
	else if (up(d) == 0)
		why = "no LDAP server answers";
	if (why == NULL) {
		d->fetch = d->fetch_once = true;
		snprintf(d->fetch_name, sizeof d->fetch_name, "%s", name);
		d->fetch_last = run_ms(d);
		wake(d);
	} else {
		snprintf(err, errlen, "%s", why);
	}
	pthread_mutex_unlock(&d->mu);
	return why == NULL ? 0 : -1;
}

int ldapd_gone(struct ldapd *d, const char *const *only, int n, struct buf *names)
{
	pthread_mutex_lock(&d->mu);
	const int k = ldapkept_gone(&d->kept, only, n, names);
	show(d);
	wake(d);
	pthread_mutex_unlock(&d->mu);
	return k;
}

int ldapd_forget(struct ldapd *d, const char *name, char *err, size_t errlen)
{
	pthread_mutex_lock(&d->mu);
	const struct ldap_who *q = user_named(d, name);
	const bool there = q != NULL;
	if (there) {
		struct mate *m = mate_of(d, q);
		ldapkept_forget(&d->kept, &q->id);
		if (m != NULL) { /* he is asked for as a new user is */
			m->asked = m->huge = false;
			m->word = LW_NONE;
			m->nope = 0;
			m->slow = m->tries = 0;
			m->hangs = m->said = false;
		}
		show(d);
		wake(d);
	}
	pthread_mutex_unlock(&d->mu);
	return there ? 0 : no(err, errlen, "no user %s whom the directory is asked about", name);
}

void ldapd_retry(struct ldapd *d)
{
	pthread_mutex_lock(&d->mu);
	if (!d->has_refused || d->refused.word != SW_MISSING) {
		d->not_before = d->slow_next = 0;
		d->cuts = 0;
		d->has_refused = false;
		for (int i = 0; i < AAA_MAX_SERVERS; i++) /* (when it was back last is still known) */
			if (d->downs[i].on)
				d->downs[i] = (struct down){.back = d->downs[i].back, .back_tries = d->downs[i].back_tries, .end = d->downs[i].end};
		d->round_next = run_ms(d);
		wake(d);
	}
	pthread_mutex_unlock(&d->mu);
}

int ldapd_would_drop(struct ldapd *d, const struct aaacfg *c)
{
	pthread_mutex_lock(&d->mu);
	const int n = ldapkept_would_drop(&d->kept, c);
	pthread_mutex_unlock(&d->mu);
	return n;
}

/* ---- beginning and end ---- */

static int64_t real_now(void)
{
	return time(NULL);
}

static int64_t real_running(void)
{
	struct timespec t;
	clock_gettime(CLOCK_BOOTTIME, &t);
	return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

static double real_chance(void)
{
	uint32_t v = 0;
	(void)!getrandom(&v, sizeof v, GRND_NONBLOCK);
	return v / 4294967296.0;
}

static bool real_room(void)
{
	return sysproc_available_kb() >= LDAPD_ROOM_KB;
}

struct ldapd *ldapd_new(const struct ldapd_env *env)
{
	struct ldapd *d = calloc(1, sizeof *d);
	if (d == NULL)
		return NULL;
	char path[PATH_MAX], err[1200];
	struct stat st;
	pthread_condattr_t ca;
	pthread_condattr_init(&ca);
	pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	pthread_cond_init(&d->cv, &ca);
	pthread_condattr_destroy(&ca);
	pthread_mutex_init(&d->mu, NULL);
	d->env = *env;
	d->env.now = env->now != NULL ? env->now : real_now;
	d->env.running = env->running != NULL ? env->running : real_running;
	d->env.chance = env->chance != NULL ? env->chance : real_chance;
	d->env.room = env->room != NULL ? env->room : real_room;
	d->env.state = strdup(env->state);
	d->env.run = strdup(env->run);
	d->env.helpers = env->helpers != NULL ? strdup(env->helpers) : NULL;
	d->last_event = &d->events;
	d->stopfd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	safefile_join(path, sizeof path, env->run, LDAPFILE_NAME);
	d->had_files = lstat(path, &st) == 0;
	safefile_join(path, sizeof path, env->state, LDAPKEPT_FILE);
	d->had_files |= lstat(path, &st) == 0;
	if (ldapkept_open(&d->kept, path, d->env.now, d->env.running, err, sizeof err) != 0) {
		char text[1400];
		snprintf(text, sizeof text, "the SSH keys kept from LDAP cannot be read: they are fetched again when a server answers\n%s", err);
		event(d, true, text);
	}
	if (d->stopfd >= 0 && d->kept.path != NULL && d->env.state != NULL && d->env.run != NULL)
		return d;
	ldapd_free(d);
	errno = ENOMEM;
	return NULL;
}

void ldapd_free(struct ldapd *d)
{
	if (d == NULL)
		return;
	pthread_mutex_lock(&d->mu);
	d->stop = true;
	wake(d);
	pthread_mutex_unlock(&d->mu);
	(void)!write(d->stopfd, &(uint64_t){1}, 8);
	if (d->threaded)
		pthread_join(d->th, NULL);
	if (d->stopfd >= 0)
		close(d->stopfd);
	while (d->events != NULL) {
		struct event *e = d->events;
		d->events = e->next;
		free(e);
	}
	for (int i = 0; i < A_N; i++)
		free(d->alerts[i]);
	people_free(d->out, d->nout);
	free(d->mates);
	free(d->fresh);
	free(d->ca);
	aaacfg_wipe(&d->cfg);
	ldapkept_free(&d->kept);
	free((char *)(uintptr_t)d->env.state);
	free((char *)(uintptr_t)d->env.run);
	free((char *)(uintptr_t)d->env.helpers);
	pthread_cond_destroy(&d->cv);
	pthread_mutex_destroy(&d->mu);
	free(d);
}
