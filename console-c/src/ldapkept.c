/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapkept: see ldapkept.h. The model is console/internal/aaa/keptkeys.go. */
#include "ldapkept.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "gjdecode.h"
#include "safefile.h"
#include "sha256.h"

#define DOUBT_S 86400           /* of running time until many who are gone are believed to be */
#define DOUBT_FROM 3            /* fewer than so many are judged one by one */
#define SAVE_EVERY_MS 3600000   /* confirmations alone are not written more often: flash wears out */
#define KEYS_SOON_S (45 * 60)   /* with 0 hours a key holds until a round or two should have confirmed it */
#define LONG_S ((int64_t)1 << 40)

static int64_t secs(int64_t ms)
{
	return ms / 1000;
}

static void set_keys(struct kept_person *p, const ldap_key *keys, int n)
{
	ldap_key *own = n > 0 && !ldap_id_root(&p->who.id) ? malloc((size_t)n * sizeof *own) : NULL;
	if (own != NULL)
		memcpy(own, keys, (size_t)n * sizeof *own);
	free(p->keys);
	p->keys = own;
	p->nkeys = own != NULL ? n : 0;
}

static void drop(struct kept_person **at)
{
	struct kept_person *p = *at;
	*at = p->next;
	free(p->keys);
	free(p);
}

/* ---- the file ---- */


static const struct gj *member(const struct gj *v, const char *name, enum gj_type type)
{
	const struct gj *found = NULL;
	for (const struct gj *m = v->child; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0 && m->type == type)
			found = m;
	return found;
}

static const char *text(const struct gj *v, const char *name)
{
	const struct gj *m = member(v, name, GJ_STRING);
	return m != NULL ? m->s : "";
}

/* A number from 0 to most; false when it is none. A missing one is 0. */
static bool number(const struct gj *v, const char *name, int64_t most, int64_t *out)
{
	const struct gj *m = member(v, name, GJ_NUMBER);
	*out = 0;
	return m == NULL || gj_int(m, 0, most, out) == 0;
}

static const char *read_person(struct ldapkept *k, const struct gj *v, struct kept_person *p)
{
	const char *name = text(v, "name");
	int64_t ran, dran;
	if (v->type != GJ_OBJECT || name[0] == '\0' || strlen(name) >= sizeof p->who.name || !ldap_id_of(text(v, "id"), &p->who.id) ||
	    ldapkept_by(k, &p->who.id) != NULL)
		return "a person twice, or without a name";
	strcpy(p->who.name, name);
	if (!number(v, "confirmed", LONG_S, &p->confirmed) || !number(v, "ran", LONG_S, &ran))
		return "a person's times or keys";
	p->from = k->at - ran * 1000;
	p->seen = member(v, "seen", GJ_TRUE) != NULL;
	const struct gj *keys = member(v, "keys", GJ_ARRAY);
	ldap_key all[LDAPW_KEYS_MAX];
	int n = 0;
	for (const struct gj *m = keys != NULL ? keys->child : NULL; m != NULL; m = m->next) {
		if (n == LDAPW_KEYS_MAX)
			return "a person's times or keys";
		if (m->type != GJ_STRING || !ldap_key_ok(m->s))
			return "something that is no key";
		strcpy(all[n++], m->s);
	}
	set_keys(p, all, n);
	const char *out = text(v, "out");
	p->out = ldap_word_of(out, LW_ROUND_END);
	if (out[0] != '\0' && !ldap_shuts_out(p->out) && !ldap_goes(p->out))
		return "an unknown word";
	const struct gj *q = member(v, "doubt", GJ_OBJECT);
	if (q != NULL) {
		p->doubt = ldap_word_of(text(q, "word"), LW_END);
		if (!number(q, "ran", LONG_S, &dran) || (!ldap_goes(p->doubt) && p->doubt != LW_NOKEYS))
			return "an unknown doubt";
		p->doubt_from = k->at - dran * 1000;
	}
	return NULL;
}

static const char *read_refusal(struct ldapkept *k, const struct gj *v)
{
	struct kept_refusal *r = &k->refusal;
	const char *word = text(v, "word"), *why = text(v, "text");
	int64_t tries, wait;
	r->word = SW_REFUSED;
	while (r->word < SW_END && strcmp(ldap_server_word_name(r->word), word) != 0)
		r->word++;
	if (r->word == SW_END || strlen(why) >= sizeof r->text || !number(v, "tries", 1 << 30, &tries) || !number(v, "wait", 86400, &wait))
		return "an unknown refusal";
	snprintf(r->mark, sizeof r->mark, "%s", text(v, "mark"));
	strcpy(r->text, why);
	r->tries = (int)tries;
	r->next = k->at + wait * 1000;
	k->has_refusal = true;
	return NULL;
}

static const char *read_all(struct ldapkept *k, const struct gj *doc)
{
	if (doc->type != GJ_OBJECT)
		return "no object";
	snprintf(k->setting, sizeof k->setting, "%s", text(doc, "setting"));
	const struct gj *v = member(doc, "refused", GJ_OBJECT);
	const char *why = v != NULL ? read_refusal(k, v) : NULL;
	int n = 0;
	v = member(doc, "people", GJ_ARRAY);
	struct kept_person **end = &k->people;
	for (const struct gj *m = v != NULL ? v->child : NULL; m != NULL && why == NULL; m = m->next) {
		if (++n > k->max_people)
			return "too many people";
		struct kept_person *p = calloc(1, sizeof *p);
		if (p == NULL)
			return "cannot allocate memory";
		why = read_person(k, m, p);
		*end = p;
		end = &p->next;
	}
	return why;
}

static void empty(struct ldapkept *k)
{
	while (k->people != NULL)
		drop(&k->people);
	k->has_refusal = false;
	k->setting[0] = k->written[0] = '\0';
}

static void encode(const struct ldapkept *k, struct buf *b, bool times);
static void in_order(struct ldapkept *k);

static void still_of(const struct ldapkept *k, char out[65])
{
	struct buf b = {0};
	encode(k, &b, false);
	sha256_hex(buf_str(&b), b.len, out);
	buf_free(&b);
}

int ldapkept_open(struct ldapkept *k, const char *path, int64_t (*now)(void), int64_t (*run)(void), char *err, size_t errlen)
{
	memset(k, 0, sizeof *k);
	k->path = strdup(path);
	k->now = now;
	k->run = run;
	k->max_people = LDAPW_PEOPLE_MAX;
	k->max_bytes = LDAPKEPT_BYTES;
	k->at = run();
	char *data = NULL, why[1024] = "";
	size_t len;
	struct stat st;
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	if (safefile_read(path, LDAPKEPT_BYTES, &data, &len, err, errlen) != 0)
		return -1;
	struct gj *doc = NULL;
	const char *bad = gj_parse(data, len, &doc, why, sizeof why) != 0 ? why : read_all(k, doc);
	gj_free(doc);
	free(data);
	if (bad != NULL) {
		empty(k);
		snprintf(err, errlen, "%s: %s", path, bad);
		return -1;
	}
	in_order(k); /* who is an administrator is not known yet: that alone is no reason to write */
	still_of(k, k->written);
	return 0;
}

void ldapkept_free(struct ldapkept *k)
{
	empty(k);
	free(k->path);
	k->path = NULL;
}

/* The file, or the same without the times. */
static void encode(const struct ldapkept *k, struct buf *b, bool times)
{
	const int64_t run = k->run();
	buf_adds(b, "{\"setting\":");
	gj_quote(b, k->setting, strlen(k->setting));
	buf_adds(b, ",\"people\":[");
	for (const struct kept_person *p = k->people; p != NULL; p = p->next) {
		const int n = p->over ? 0 : p->nkeys;
		char id[LDAP_ID_TEXT];
		ldap_id_text(&p->who.id, id);
		buf_addf(b, "%s{\"name\":\"%s\",\"id\":\"%s\"", p != k->people ? "," : "", p->who.name, id);
		for (int i = 0; i < n; i++)
			buf_addf(b, "%s\"%s\"%s", i == 0 ? ",\"keys\":[" : ",", p->keys[i], i == n - 1 ? "]" : "");
		if (times && n > 0 && p->confirmed != 0)
			buf_addf(b, ",\"confirmed\":%lld", (long long)p->confirmed);
		if (times && n > 0 && secs(run - p->from) != 0)
			buf_addf(b, ",\"ran\":%lld", (long long)secs(run - p->from));
		if (p->seen)
			buf_adds(b, ",\"seen\":true");
		if (p->out != LW_NONE)
			buf_addf(b, ",\"out\":\"%s\"", ldap_word_name(p->out));
		if (p->doubt != LW_NONE)
			buf_addf(b, ",\"doubt\":{\"word\":\"%s\",\"ran\":%lld}", ldap_word_name(p->doubt),
				 times ? (long long)secs(run - p->doubt_from) : 0);
		buf_adds(b, "}");
	}
	buf_adds(b, "]");
	if (k->has_refusal) {
		const struct kept_refusal *r = &k->refusal;
		int64_t wait = secs(r->next - run);
		buf_addf(b, ",\"refused\":{\"mark\":\"%s\",\"word\":\"%s\",\"text\":", r->mark, ldap_server_word_name(r->word));
		gj_quote(b, r->text, strlen(r->text));
		buf_addf(b, ",\"tries\":%d,\"wait\":%lld}", r->tries, times && wait > 0 ? (long long)wait : 0);
	}
	buf_adds(b, "}\n");
}

char *ldapkept_due(struct ldapkept *k, size_t *len, char still[65])
{
	still_of(k, still);
	if (strcmp(still, k->written) == 0 && (k->run() - k->at < SAVE_EVERY_MS || (k->people == NULL && !k->has_refusal)))
		return NULL;
	struct buf b = {0};
	encode(k, &b, true);
	if (b.oom) {
		buf_free(&b);
		return NULL;
	}
	*len = b.len;
	return b.p;
}

void ldapkept_wrote(struct ldapkept *k, const char *still)
{
	strcpy(k->written, still);
	k->at = k->run();
}

/* ---- how old ---- */

int64_t ldapkept_age(int64_t confirmed, int64_t ran, int64_t now, int hours, bool *good)
{
	int64_t age = ran > 0 ? ran : 0;
	if (confirmed >= LDAPKEPT_CLOCK_SET && now >= LDAPKEPT_CLOCK_SET && now - confirmed > age)
		age = now - confirmed;
	*good = age < (int64_t)hours * 3600;
	return age;
}

static int64_t age_of(const struct ldapkept *k, const struct kept_person *p, int hours, bool *good)
{
	return ldapkept_age(p->confirmed, secs(k->run() - p->from), k->now(), hours, good);
}

bool ldapkept_in_force(const struct ldapkept *k, const struct kept_person *p, int hours, bool down)
{
	bool good;
	if (p->nkeys == 0 || p->over)
		return false;
	if (hours == 0)
		return p->fresh && !down && secs(k->run() - p->from) < KEYS_SOON_S;
	(void)age_of(k, p, hours, &good);
	return good;
}

int ldapkept_newest(const struct ldapkept *k, int hours, bool down, int64_t *at)
{
	int n = 0;
	*at = 0;
	for (const struct kept_person *p = k->people; p != NULL; p = p->next)
		if (ldapkept_in_force(k, p, hours, down)) {
			n++;
			if (p->confirmed > *at)
				*at = p->confirmed;
		}
	return n;
}

int ldapkept_ending(const struct ldapkept *k, int hours, int64_t *first)
{
	const int64_t all = (int64_t)hours * 3600;
	int n = 0;
	for (const struct kept_person *p = k->people; p != NULL; p = p->next) {
		bool good;
		int64_t age = age_of(k, p, hours, &good), end = k->now() + all - age;
		if (p->nkeys == 0 || p->over || !good || 6 * age < 5 * all)
			continue;
		if (n++ == 0 || end < *first)
			*first = end;
	}
	return n;
}

/* ---- the setting ---- */

/* Which people and keys the setting means: with another one the kept keys are nobody's. The servers, their
 * encryption and the search account are not in it. */
static bool setting_mark(const struct aaacfg *c, char out[65])
{
	out[0] = '\0';
	if (c == NULL || c->mode != AAA_LDAP)
		return true;
	const struct aaaldap *l = &c->ldap;
	const char *f[] = {l->kind, l->base, l->filter, l->group, l->keys ? l->key_field : ""};
	struct buf b = {0};
	for (int i = 0; i < 5; i++)
		ldapwire_put(&b, f[i], strlen(f[i]));
	const bool ok = !b.oom;
	sha256_hex(buf_str(&b), b.len, out);
	buf_free(&b);
	return ok; /* false: no memory */
}

int ldapkept_would_drop(const struct ldapkept *k, const struct aaacfg *c)
{
	char mark[65];
	int n = 0;
	(void)setting_mark(c, mark);
	if (strcmp(mark, k->setting) != 0)
		for (const struct kept_person *p = k->people; p != NULL; p = p->next)
			n += p->nkeys > 0;
	return n;
}

int ldapkept_setting(struct ldapkept *k, const struct aaacfg *c)
{
	const int n = ldapkept_would_drop(k, c);
	char mark[65];
	if (!setting_mark(c, mark))
		return -1;
	if (strcmp(mark, k->setting) != 0) {
		strcpy(k->setting, mark);
		for (struct kept_person *p = k->people; p != NULL; p = p->next) {
			set_keys(p, NULL, 0);
			p->doubt = LW_NONE;
		}
	}
	k->gone = false;
	return n;
}

void ldapkept_off(struct ldapkept *k)
{
	empty(k);
	k->gone = true;
}

void ldapkept_refuse(struct ldapkept *k, const struct kept_refusal *r)
{
	/* (without the password nobody can know better: the refusal still holds once it is there again) */
	if (r != NULL && r->word == SW_MISSING && k->has_refusal && strcmp(k->refusal.mark, r->mark) == 0)
		return;
	k->has_refusal = r != NULL && r->word != SW_MISSING;
	if (k->has_refusal)
		k->refusal = *r;
}

const struct kept_refusal *ldapkept_refused(const struct ldapkept *k, const char *mark)
{
	return k->has_refusal && strcmp(k->refusal.mark, mark) == 0 ? &k->refusal : NULL;
}

/* ---- the people ---- */

/* In ldap_who_before's order. */
static void in_order(struct ldapkept *k)
{
	struct kept_person *all = k->people, *p;
	k->people = NULL;
	while ((p = all) != NULL) {
		all = p->next;
		struct kept_person **at = &k->people;
		while (*at != NULL && ldap_who_before(&(*at)->who, &p->who) <= 0)
			at = &(*at)->next;
		p->next = *at;
		*at = p;
	}
}

/* What the limits leave no room for is at the end. */
static void fit(struct ldapkept *k)
{
	in_order(k);
	int n = 0;
	long room = k->max_bytes - 128;
	for (struct kept_person **at = &k->people; *at != NULL;) {
		if (n == k->max_people) {
			drop(at);
			continue;
		}
		n++;
		room -= 170 + (long)strlen((*at)->who.name) + ((*at)->who.id.pushed ? LDAP_ID_TEXT : 14); /* at most what there is but the keys */
		at = &(*at)->next;
	}
	for (struct kept_person *p = k->people; p != NULL; p = p->next) {
		long need = 12 + p->nkeys * (LDAPW_KEY_LEN + 3L);
		p->over = p->nkeys != 0 && need > room;
		room = p->over ? 0 : room - need; /* nobody behind him comes before him */
	}
}

const struct kept_person *ldapkept_by(const struct ldapkept *k, const struct ldap_id *id)
{
	const struct kept_person *p = k->people;
	while (p != NULL && !ldap_id_same(&p->who.id, id))
		p = p->next;
	return p;
}

/* q's name for p, who was kept under another: false if p is another person, and to be dropped. */
static bool renamed(struct kept_person *p, const struct ldap_who *q)
{
	if (strcmp(p->who.name, q->name) == 0)
		return true;
	if (!q->id.pushed)
		return false;
	strcpy(p->who.name, q->name);
	p->doubt = LW_NONE;
	set_keys(p, NULL, 0);
	return true;
}

struct kept_person *ldapkept_of(struct ldapkept *k, const struct ldap_who *q)
{
	struct kept_person **at = &k->people;
	while (*at != NULL && !ldap_id_same(&(*at)->who.id, &q->id))
		at = &(*at)->next;
	if (*at == NULL || renamed(*at, q))
		return *at;
	drop(at);
	return NULL;
}

void ldapkept_people(struct ldapkept *k, const struct ldap_who *all, int n, bool open)
{
	for (struct kept_person **at = &k->people; *at != NULL;) {
		struct kept_person *p = *at;
		int i = 0;
		while (i < n && !ldap_id_same(&all[i].id, &p->who.id))
			i++;
		if (i == n ? open || !p->who.id.pushed : !renamed(p, &all[i])) {
			drop(at);
			continue;
		}
		if (i < n)
			p->who.admin = all[i].admin;
		at = &p->next;
	}
	fit(k);
}

void ldapkept_forget(struct ldapkept *k, const struct ldap_id *id)
{
	for (struct kept_person **at = &k->people; *at != NULL; at = &(*at)->next)
		if (ldap_id_same(&(*at)->who.id, id)) {
			drop(at);
			return;
		}
}

/* NULL: no memory, and so nothing is remembered. */
static struct kept_person *record(struct ldapkept *k, const struct ldap_who *q)
{
	struct kept_person *p = ldapkept_of(k, q);
	if (p == NULL && (p = calloc(1, sizeof *p)) != NULL) {
		p->next = k->people;
		k->people = p;
	}
	if (p != NULL)
		p->who = *q;
	return p;
}

/* An answer in which the person's account is in order. */
static void good(struct ldapkept *k, struct kept_person *p, const struct ldap_person *a)
{
	const int64_t now = k->now();
	p->seen = p->fresh = true;
	p->out = p->doubt = LW_NONE;
	set_keys(p, (const ldap_key *)a->keys, a->nkeys);
	p->from = k->run();
	p->confirmed = now >= LDAPKEPT_CLOCK_SET ? now : 0;
}

static void shut(struct kept_person *p, enum ldap_word w)
{
	p->seen = true;
	p->out = w;
	p->doubt = LW_NONE;
	set_keys(p, NULL, 0);
}

/* What was in doubt is so. */
static void believe(struct kept_person *p)
{
	if (ldap_goes(p->doubt))
		p->out = p->doubt;
	p->doubt = LW_NONE;
	set_keys(p, NULL, 0);
}

bool ldapkept_login(struct ldapkept *k, const struct ldap_who *q, const struct ldap_person *a)
{
	struct kept_person *p;
	if (a->word == LW_OK || a->word == LW_PASSWORD || a->word == LW_UNTESTED) {
		if ((p = record(k, q)) == NULL)
			return false;
		if (a->nkeys == 0 && p->nkeys != 0) {
			p->seen = true;
			p->out = LW_NONE;
			return p->doubt == LW_NONE;
		}
		good(k, p, a);
	} else if (ldap_shuts_out(a->word)) {
		if ((p = record(k, q)) != NULL)
			shut(p, a->word);
	} else if (ldap_goes(a->word)) {
		p = ldapkept_of(k, q);
		return p != NULL && p->seen && p->out == LW_NONE;
	}
	fit(k);
	return false;
}

/* Those who are suddenly gone (w as said), or suddenly without keys: n out of of. */
static int judge(struct ldapkept *k, struct kept_person **those, const enum ldap_word *words, int n, int of, int hours)
{
	const bool many = n >= DOUBT_FROM && 2 * n > of;
	for (int i = 0; i < n; i++) {
		struct kept_person *p = those[i];
		p->doubt = words != NULL ? words[i] : LW_NOKEYS;
		p->doubt_from = k->run();
		if (!many)
			believe(p);
		else if (hours == 0)
			set_keys(p, NULL, 0);
	}
	return many ? n : 0;
}

int ldapkept_round(struct ldapkept *k, const struct ldap_who *people, const struct ldap_person *const *answers, int n, int hours, struct buf *believed)
{
	struct kept_person **gone = calloc((size_t)n + 1, 2 * sizeof *gone), **lost = gone + n;
	enum ldap_word *words = calloc((size_t)n + 1, sizeof *words);
	const char *gone_for_good[LDAPW_PEOPLE_MAX];
	int ngone = 0, nlost = 0, seen = 0, keyed = 0, nb = 0, doubt = 0;
	/* (Who is in doubt already is in neither number.) */
	for (int i = 0; gone != NULL && words != NULL && i < n; i++) {
		const struct ldap_who *q = &people[i];
		const struct ldap_person *a = answers[i];
		if (a == NULL)
			continue;
		struct kept_person *p = ldapkept_of(k, q);
		if (p == NULL) {
			if (a->word != LW_OK && !ldap_shuts_out(a->word))
				continue; /* never seen, and nothing to remember */
			if ((p = record(k, q)) == NULL)
				continue;
		}
		p->who = *q;
		const bool goes = ldap_goes(a->word), without = !goes && p->nkeys != 0 && (a->word != LW_OK || a->nkeys == 0);
		bool still = true; /* the answer says what the doubt says */
		if (p->doubt != LW_NONE) {
			/* Only an answer in order ends it; one trouble in place of another does not start its time
			 * anew. */
			if (goes)
				p->doubt = a->word;
			else if (without)
				p->doubt = LW_NOKEYS;
			else if (a->word == LW_OK)
				p->doubt = LW_NONE;
			else
				still = false;
		}
		if (p->doubt == LW_NONE) {
			seen += p->seen && p->out == LW_NONE;
			keyed += p->nkeys != 0;
		}
		if (ldap_shuts_out(a->word) || (goes && p->out != LW_NONE)) {
			shut(p, a->word);
		} else if (p->doubt != LW_NONE) {
			if (hours == 0)
				set_keys(p, NULL, 0);
			if (still && secs(k->run() - p->doubt_from) >= DOUBT_S) {
				believe(p);
				gone_for_good[nb++] = p->who.name;
			}
		} else if (goes && p->seen) {
			words[ngone] = a->word;
			gone[ngone++] = p;
		} else if (without) {
			lost[nlost++] = p;
			if (a->word == LW_OK) {
				p->seen = true;
				p->out = LW_NONE;
			}
		} else if (a->word == LW_OK && !a->told) {
			good(k, p, a);
		}
	}
	ldap_names(believed, gone_for_good, nb, 10);
	if (gone != NULL && words != NULL) {
		doubt = judge(k, gone, words, ngone, seen, hours);
		doubt += judge(k, lost, NULL, nlost, keyed, hours);
	}
	free(gone);
	free(words);
	fit(k);
	return doubt;
}

int ldapkept_gone(struct ldapkept *k, const char *const *only, int n, struct buf *names)
{
	const char *v[LDAPW_PEOPLE_MAX];
	int found = 0;
	for (struct kept_person *p = k->people; p != NULL; p = p->next) {
		int i = 0;
		while (i < n && strcmp(only[i], p->who.name) != 0)
			i++;
		if (p->doubt == LW_NONE || (n >= 0 && i == n))
			continue;
		believe(p);
		if (found < LDAPW_PEOPLE_MAX)
			v[found++] = p->who.name;
	}
	ldap_names(names, v, found, LDAPW_PEOPLE_MAX);
	return found;
}

int ldapkept_doubted(const struct ldapkept *k, struct buf *names)
{
	const char *v[LDAPW_PEOPLE_MAX];
	int n = 0;
	for (const struct kept_person *p = k->people; p != NULL; p = p->next)
		if (p->doubt != LW_NONE && n < LDAPW_PEOPLE_MAX)
			v[n++] = p->who.name;
	ldap_names(names, v, n, 10);
	return n;
}

static int by_name(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

void ldap_names(struct buf *b, const char **v, int n, int most)
{
	qsort(v, (size_t)n, sizeof *v, by_name);
	for (int i = 0; i < n && i < most; i++)
		buf_addf(b, "%s%s", i > 0 ? ", " : "", v[i]);
	if (n > most)
		buf_addf(b, " and %d more", n - most);
}
