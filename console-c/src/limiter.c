/* SPDX-License-Identifier: GPL-2.0-only */
/* limiter: see limiter.h. The model is console/internal/auth/session.go's Limiter. Go's map
 * becomes an array searched from end to end (at most 4096 entries, a hash of each key
 * compared first): a few tens of microseconds on the unit, for a password check that takes
 * a second. */
#include "limiter.h"
#include "srckey.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct entry {
	uint32_t hash;
	size_t len;
	char *key;
	time_t fails[LIMITER_FAILS]; /* within the window, oldest first */
	int nfails;
	time_t locked; /* until */
};

struct limiter {
	struct entry *e;
	int n, cap;
};

/* A key being looked for: its bytes (with the NUL between address and name), its hash. */
struct key {
	char *s;
	size_t len;
	uint32_t hash;
};

static uint32_t fnv1a(const char *s, size_t n)
{
	uint32_t h = 2166136261u;
	for (size_t i = 0; i < n; i++) {
		h ^= (unsigned char)s[i];
		h *= 16777619u;
	}
	return h;
}

/* Go's keys(name, addr): "p:" + source + "\x00" + name and "a:" + source. 0, or -1 if memory
 * runs out (k[0].s and k[1].s are then NULL). */
static int make_keys(const char *name, const char *addr, struct key k[2])
{
	char buf[512]; /* a zone may be as long as a field of the PAM request (400) */
	addr = srckey_of(addr, buf, sizeof buf);
	size_t ln = strlen(name), la = strlen(addr);
	k[0].len = 2 + la + 1 + ln;
	k[1].len = 2 + la;
	k[0].s = malloc(k[0].len);
	k[1].s = malloc(k[1].len);
	if (k[0].s == NULL || k[1].s == NULL) {
		free(k[0].s);
		free(k[1].s);
		k[0].s = k[1].s = NULL;
		return -1;
	}
	memcpy(k[0].s, "p:", 2);
	memcpy(k[0].s + 2, addr, la);
	k[0].s[2 + la] = '\0';
	memcpy(k[0].s + 3 + la, name, ln);
	memcpy(k[1].s, "a:", 2);
	memcpy(k[1].s + 2, addr, la);
	for (int i = 0; i < 2; i++)
		k[i].hash = fnv1a(k[i].s, k[i].len);
	return 0;
}

static void free_keys(struct key k[2])
{
	free(k[0].s);
	free(k[1].s);
}

static bool same(const struct entry *e, const struct key *k)
{
	return e->hash == k->hash && e->len == k->len && memcmp(e->key, k->s, k->len) == 0;
}

static struct entry *find(struct limiter *l, const struct key *k)
{
	for (int i = 0; i < l->n; i++)
		if (same(&l->e[i], k))
			return &l->e[i];
	return NULL;
}

/* Remove entry i (the last takes its place). */
static void drop(struct limiter *l, int i)
{
	free(l->e[i].key);
	l->e[i] = l->e[--l->n];
}

/* Go's prune: drop the entries that no longer matter (not locked, no failure within the
 * window); if that is not enough, every entry not locked now. Then, if every entry is
 * locked, the one whose lock ends first (Go's map would grow instead). keep (the other key
 * of the failure being recorded, or NULL) is never dropped: Go's second pass can drop the
 * name's key a moment after recording it, and here, with the limiter full of locked keys,
 * a newcomer's two keys would push each other out at every try and never be counted. */
static void prune(struct limiter *l, time_t now, const struct key *keep)
{
	for (int i = l->n - 1; i >= 0; i--) {
		const struct entry *e = &l->e[i];
		if (now > e->locked &&
		    (e->nfails == 0 || now - e->fails[e->nfails - 1] >= LIMITER_WINDOW_S) &&
		    (keep == NULL || !same(e, keep)))
			drop(l, i);
	}
	if (l->n >= LIMITER_KEYS)
		for (int i = l->n - 1; i >= 0; i--)
			if (now > l->e[i].locked && (keep == NULL || !same(&l->e[i], keep)))
				drop(l, i);
	if (l->n >= LIMITER_KEYS) {
		int first = -1;
		for (int i = 0; i < l->n; i++)
			if ((keep == NULL || !same(&l->e[i], keep)) &&
			    (first < 0 || l->e[i].locked < l->e[first].locked))
				first = i;
		if (first >= 0)
			drop(l, first);
	}
}

/* A new entry for k (its bytes copied), room made if the limiter is full (never by dropping
 * keep); NULL if memory runs out. */
static struct entry *add(struct limiter *l, const struct key *k, const struct key *keep,
			 time_t now)
{
	if (l->n >= LIMITER_KEYS)
		prune(l, now, keep);
	if (l->n >= LIMITER_KEYS)
		return NULL; /* cannot happen: prune always makes room */
	if (l->n == l->cap) {
		int cap = l->cap == 0 ? 16 : l->cap * 2;
		if (cap > LIMITER_KEYS)
			cap = LIMITER_KEYS;
		struct entry *e = realloc(l->e, (size_t)cap * sizeof *e);
		if (e == NULL)
			return NULL;
		l->e = e;
		l->cap = cap;
	}
	char *s = malloc(k->len > 0 ? k->len : 1);
	if (s == NULL)
		return NULL;
	memcpy(s, k->s, k->len);
	struct entry *e = &l->e[l->n++];
	*e = (struct entry){.hash = k->hash, .len = k->len, .key = s};
	return e;
}

struct limiter *limiter_new(void)
{
	return calloc(1, sizeof(struct limiter));
}

void limiter_free(struct limiter *l)
{
	if (l == NULL)
		return;
	for (int i = 0; i < l->n; i++)
		free(l->e[i].key);
	free(l->e);
	free(l);
}

bool limiter_allow(struct limiter *l, const char *name, const char *addr, time_t now)
{
	struct key k[2];
	if (make_keys(name, addr, k) != 0)
		return true; /* nothing can be counted without memory either */
	bool ok = true;
	for (int i = 0; i < 2 && ok; i++) {
		const struct entry *e = find(l, &k[i]);
		if (e != NULL && now < e->locked)
			ok = false;
	}
	free_keys(k);
	return ok;
}

void limiter_fail(struct limiter *l, const char *name, const char *addr, time_t now)
{
	struct key k[2];
	if (make_keys(name, addr, k) != 0)
		return;
	for (int i = 0; i < 2; i++) {
		struct entry *e = find(l, &k[i]);
		if (e == NULL && (e = add(l, &k[i], &k[1 - i], now)) == NULL)
			continue;
		int kept = 0;
		for (int j = 0; j < e->nfails; j++)
			if (now - e->fails[j] < LIMITER_WINDOW_S)
				e->fails[kept++] = e->fails[j];
		e->fails[kept++] = now; /* kept < LIMITER_FAILS: a fifth locks and clears */
		e->nfails = kept;
		if (e->nfails >= LIMITER_FAILS) {
			e->locked = now + LIMITER_LOCK_S;
			e->nfails = 0;
		}
	}
	free_keys(k);
}

bool limiter_try(struct limiter *l, const char *name, const char *addr, time_t now)
{
	if (!limiter_allow(l, name, addr, now))
		return false;
	limiter_fail(l, name, addr, now);
	return true;
}

void limiter_success(struct limiter *l, const char *name, const char *addr)
{
	struct key k[2];
	if (make_keys(name, addr, k) != 0)
		return;
	for (int i = 0; i < 2; i++) {
		struct entry *e = find(l, &k[i]);
		if (e != NULL)
			drop(l, (int)(e - l->e));
	}
	free_keys(k);
}

int limiter_size(const struct limiter *l)
{
	return l->n;
}
