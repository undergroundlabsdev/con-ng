/* SPDX-License-Identifier: GPL-2.0-only */
#include "record.h"

#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

static const unsigned char MARK[16] = "con-ng was here";
static const unsigned char KEY_MARK[8] = { 'C', 'O', 'N', 'N', 'G', 'K', 'E', 'Y' };
#define TRIES 3                   /* slots tried in a place that does not take a record */

const char *const kr_state_name[] = { "ok", "weak", "none", "lost", "unusable" };

/* Adds "place N: text" to err, "; " between. */
static void add_err(char *err, size_t errlen, int place, const char *text)
{
	size_t n = strlen(err);
	if (n < errlen)
		snprintf(err + n, errlen - n, "%splace %d: %s", n ? "; " : "", place + 1, text);
}

void kr_encode_identity(const struct kr_identity *id, unsigned char b[KR_IDENTITY])
{
	memset(b, 0, KR_IDENTITY);
	memcpy(b, MARK, sizeof MARK);
	b[16] = 1;
	b[17] = id->make;
	memcpy(b + 24, id->uuid, 16);
	for (int i = 0; i < 8; i++)
		b[40 + i] = (unsigned char)(id->born >> (56 - 8 * i));
	memcpy(b + 48, id->version, strnlen(id->version, 32));
	memcpy(b + 80, id->model, strnlen(id->model, 32));
	memcpy(b + 112, id->mac, 12);
	SHA384(b, 208, b + 208);
}

static void shown(char out[33], const unsigned char *b)
{
	memcpy(out, b, 32);
	out[32] = '\0';
	for (char *p = out; *p; p++)
		if (*p < 0x20 || *p > 0x7e)
			*p = '?';
}

bool kr_decode_identity(const unsigned char b[KR_IDENTITY], struct kr_identity *id)
{
	unsigned char sum[48];
	SHA384(b, 208, sum);
	if (memcmp(b, MARK, sizeof MARK) != 0 || b[16] != 1 || memcmp(sum, b + 208, 48) != 0)
		return false;
	id->make = b[17];
	memcpy(id->uuid, b + 24, 16);
	id->born = 0;
	for (int i = 0; i < 8; i++)
		id->born = id->born << 8 | b[40 + i];
	shown(id->version, b + 48);
	shown(id->model, b + 80);
	memcpy(id->mac, b + 112, 12);
	return true;
}

void kr_encode_key(const struct key *k, unsigned char b[KR_KEY])
{
	memcpy(b, KEY_MARK, 8);
	memcpy(b + 8, k->number, 8);
	memcpy(b + 16, k->secret, 32);
	SHA384(b, 48, b + 48);
}

bool kr_decode_key(const unsigned char b[KR_KEY], struct key *k)
{
	unsigned char sum[48];
	SHA384(b, 48, sum);
	if (memcmp(b, KEY_MARK, 8) != 0 || memcmp(sum, b + 48, 48) != 0)
		return false;
	memcpy(k->number, b + 8, 8);
	memcpy(k->secret, b + 16, 32);
	return true;
}

static bool all(const unsigned char *b, size_t n, unsigned char v)
{
	for (size_t i = 0; i < n; i++)
		if (b[i] != v)
			return false;
	return true;
}

bool kr_ours(const unsigned char *b, size_t n)
{
	for (size_t i = 0; i < sizeof MARK; i++)
		if ((b[i] & MARK[i]) != MARK[i])
			return false;
	return memcmp(b, MARK, sizeof MARK) == 0 || all(b + sizeof MARK, n - sizeof MARK, 0xff);
}

static unsigned generation(const struct key *k)
{
	return (unsigned)k->number[0] << 8 | k->number[1];
}

static bool same_key(const struct key *a, const struct key *b)
{
	return memcmp(a->number, b->number, 8) == 0 &&
	       CRYPTO_memcmp(a->secret, b->secret, 32) == 0;
}

/* The key's place in keys[], added if it is new: by generation, then in the order found.
 * -1 when there is no room (the lowest generation goes). */
static int add_key(struct kr *r, const struct key *k)
{
	size_t at = r->nkeys;
	for (size_t i = 0; i < r->nkeys; i++) {
		if (same_key(&r->keys[i], k))
			return (int)i;
		if (at == r->nkeys && generation(k) > generation(&r->keys[i]))
			at = i;
	}
	if (at == KR_MAX_KEYS)
		return -1;
	size_t last = r->nkeys < KR_MAX_KEYS ? r->nkeys : KR_MAX_KEYS - 1;
	for (size_t i = last; i > at; i--) {
		r->keys[i] = r->keys[i - 1];
		for (int p = 0; p < KR_PLACES; p++)
			r->place[p].whole[i] = r->place[p].whole[i - 1];
	}
	r->keys[at] = *k;
	for (int p = 0; p < KR_PLACES; p++)
		r->place[p].whole[at] = false;
	r->nkeys = last + 1;
	return (int)at;
}

int kr_read(struct kr *r, const struct kr_flash *f)
{
	memset(r, 0, sizeof *r);
	unsigned char *again = malloc(KR_AREA);
	for (int i = 0; i < KR_PLACES; i++)
		r->place[i].data = malloc(KR_AREA);
	if (again == NULL || r->place[0].data == NULL || r->place[1].data == NULL) {
		free(again);
		kr_free(r);
		return -1;
	}
	for (int i = 0; i < KR_PLACES; i++) {
		struct kr_place *p = &r->place[i];
		if (f->read(f->ctx, i, 0, p->data, KR_AREA, p->err, sizeof p->err) != 0 ||
		    f->read(f->ctx, i, 0, again, KR_AREA, p->err, sizeof p->err) != 0) {
			p->unread = true;
			memset(p->data, 0xff, KR_AREA);
			continue;
		}
		p->foreign = !kr_ours(p->data, KR_AREA);
		for (int s = 0; s < KR_SLOTS; s++) {
			const unsigned char *b = p->data + (size_t)s * KR_SLOT;
			bool same = memcmp(b, again + (size_t)s * KR_SLOT, KR_SLOT) == 0;
			if (same && all(b, KR_SLOT, 0xff))
				continue;
			p->next = s + 1;
			if (!same) {
				p->unstable = true;
				continue;
			}
			struct kr_identity id;
			struct key k1, k2;
			bool idok = kr_decode_identity(b, &id);
			bool ok1 = kr_decode_key(b + KR_IDENTITY, &k1);
			bool ok2 = kr_decode_key(b + KR_IDENTITY + KR_KEY, &k2);
			int at = ok1 ? add_key(r, &k1) : -1;
			if (ok2)
				add_key(r, &k2);
			if (idok && !r->has_id) {
				r->has_id = true;
				r->id = id;
				memcpy(r->id_raw, b, KR_IDENTITY);
			}
			if (idok && ok1 && ok2 && at >= 0 && same_key(&k1, &k2))
				p->whole[at] = true;
			OPENSSL_cleanse(&k1, sizeof k1);
			OPENSSL_cleanse(&k2, sizeof k2);
		}
	}
	OPENSSL_cleanse(again, KR_AREA);
	free(again);
	return 0;
}

void kr_free(struct kr *r)
{
	for (int i = 0; i < KR_PLACES; i++) {
		if (r->place[i].data != NULL)
			OPENSSL_cleanse(r->place[i].data, KR_AREA);
		free(r->place[i].data);
	}
	OPENSSL_cleanse(r, sizeof *r);
}

/* What keeps a place from being written, NULL for nothing. */
static const char *fault(const struct kr_place *p)
{
	return p->unread ? p->err : p->foreign ? "it holds something that is not con-ng's" :
	       p->unstable ? "it reads differently each time" : NULL;
}

enum kr_state kr_state(const struct kr *r, bool sealed, char *why, size_t whylen)
{
	why[0] = '\0';
	for (int i = 0; i < KR_PLACES; i++)
		if (fault(&r->place[i]) != NULL)
			add_err(why, whylen, i, fault(&r->place[i]));
	if (r->nkeys > 0) {
		for (int i = 0; i < KR_PLACES; i++) {
			if (r->place[i].whole[0])
				continue;
			if (why[0] == '\0')
				add_err(why, whylen, i, "it has no whole copy");
			return KR_WEAK;
		}
		return KR_OK;
	}
	/* (a place that could not be read, or not twice the same, may have one) */
	const bool known = !r->place[0].unread && !r->place[0].unstable && !r->place[1].unread && !r->place[1].unstable;
	return sealed && known ? KR_LOST : why[0] ? KR_UNUSABLE : KR_NONE;
}

/* A whole record of keys[ki] into the place's next erased slot, read back. */
static int write_record(struct kr *r, const struct kr_flash *f, int place, int ki, int leave,
			char *err, size_t errlen)
{
	struct kr_place *p = &r->place[place];
	unsigned char rec[KR_RECORD], again[KR_RECORD];
	if (fault(p) != NULL) {
		snprintf(err, errlen, "%s", fault(p));
		return -1;
	}
	/* The mark first, by itself: the chip writes 32 bytes at once, and may be cut off with the bytes
	 * after it done and the mark not: the place would then not be known as ours. One that was cut off
	 * is completed. */
	if (memcmp(p->data, MARK, sizeof MARK) != 0) {
		if (f->program(f->ctx, place, 0, MARK, sizeof MARK, err, errlen) != 0)
			return -1;
		memcpy(p->data, MARK, sizeof MARK);
	}
	memcpy(rec, r->id_raw, KR_IDENTITY);
	kr_encode_key(&r->keys[ki], rec + KR_IDENTITY);
	memcpy(rec + KR_IDENTITY + KR_KEY, rec + KR_IDENTITY, KR_KEY);
	int rc = -1;
	snprintf(err, errlen, "no erased place is left");
	for (int try = 0; rc != 0 && try < TRIES && p->next + leave < KR_SLOTS; try++) {
		size_t at = (size_t)p->next++ * KR_SLOT;
		size_t skip = at == 0 ? sizeof MARK : 0;
		if (f->program(f->ctx, place, at + skip, rec + skip, sizeof rec - skip, err, errlen) != 0 ||
		    f->read(f->ctx, place, at, p->data + at, sizeof rec, err, errlen) != 0 ||
		    f->read(f->ctx, place, at, again, sizeof rec, err, errlen) != 0)
			continue;
		if (memcmp(p->data + at, rec, sizeof rec) != 0 || memcmp(again, rec, sizeof rec) != 0) {
			snprintf(err, errlen, "the chip did not take the record");
			continue;
		}
		p->whole[ki] = true;
		rc = 0;
	}
	OPENSSL_cleanse(rec, sizeof rec);
	OPENSSL_cleanse(again, sizeof again);
	return rc;
}

/* Into each place that has no whole record of keys[0] yet. */
static int write_places(struct kr *r, const struct kr_flash *f, int leave, bool *done, char *err,
			size_t errlen)
{
	int rc = 0;
	err[0] = '\0';
	for (int i = 0; i < KR_PLACES; i++) {
		char e[128];
		if (r->place[i].whole[0])
			continue;
		if (write_record(r, f, i, 0, leave, e, sizeof e) == 0) {
			*done = true;
			continue;
		}
		add_err(err, errlen, i, e);
		rc = -1;
	}
	return rc;
}

/* Waits until the kernel's generator is ready. */
static int randomly(void *b, size_t n)
{
	return getrandom(b, n, 0) == (ssize_t)n ? 0 : -1;
}

/* A new key of this generation in front of keys[], and into both places. When neither takes
 * it, it is forgotten. */
static int new_key(struct kr *r, const struct kr_flash *f, unsigned gen, char *err, size_t errlen)
{
	struct key k;
	bool done = false;
	if (randomly(&k, sizeof k) != 0) {
		snprintf(err, errlen, "no random numbers");
		return -1;
	}
	k.number[0] = (unsigned char)(gen >> 8);
	k.number[1] = (unsigned char)gen;
	add_key(r, &k); /* the highest generation: in front */
	OPENSSL_cleanse(&k, sizeof k);
	int rc = write_places(r, f, 0, &done, err, errlen);
	if (!done) {
		r->nkeys--;
		memmove(r->keys, r->keys + 1, r->nkeys * sizeof r->keys[0]);
		for (int p = 0; p < KR_PLACES; p++)
			memmove(r->place[p].whole, r->place[p].whole + 1, (KR_MAX_KEYS - 1) * sizeof(bool));
	}
	return rc;
}

int kr_create(struct kr *r, const struct kr_flash *f, struct kr_identity *id, char *err, size_t errlen)
{
	if (r->nkeys > 0) {
		snprintf(err, errlen, "the unit has a master key");
		return -1;
	}
	if (kr_state(r, false, err, errlen) != KR_NONE)
		return -1;
	if (!r->has_id) {
		if (all(id->uuid, sizeof id->uuid, 0)) {
			if (randomly(id->uuid, sizeof id->uuid) != 0) {
				snprintf(err, errlen, "no random numbers");
				return -1;
			}
			id->uuid[6] = (id->uuid[6] & 0x0f) | 0x40; /* a random UUID's version */
			id->uuid[8] = (id->uuid[8] & 0x3f) | 0x80;
		}
		r->id = *id;
		kr_encode_identity(id, r->id_raw);
		r->has_id = true;
	}
	return new_key(r, f, 1, err, errlen);
}

static int no_identity(const struct kr *r, char *err, size_t errlen)
{
	if (r->has_id)
		return 0;
	snprintf(err, errlen, "no copy of the unit's identity can be read");
	return -1;
}

int kr_repair(struct kr *r, const struct kr_flash *f, bool *done, char *err, size_t errlen)
{
	*done = false;
	err[0] = '\0';
	if (r->nkeys == 0)
		return 0;
	if (no_identity(r, err, errlen) != 0)
		return -1;
	return write_places(r, f, KR_KEEP_FREE, done, err, errlen);
}

int kr_renew(struct kr *r, const struct kr_flash *f, char *err, size_t errlen)
{
	if (r->nkeys == 0) {
		snprintf(err, errlen, "the unit has no master key");
		return -1;
	}
	if (no_identity(r, err, errlen) != 0)
		return -1;
	unsigned gen = generation(&r->keys[0]);
	if (gen == 0xffff) {
		snprintf(err, errlen, "no key number is left");
		return -1;
	}
	int rc = new_key(r, f, gen + 1, err, errlen);
	if (generation(&r->keys[0]) == gen)
		return -1;
	char e[160];
	if (kr_zero_old(r, f, NULL, 0, e, sizeof e) != 0) {
		size_t n = strlen(err);
		if (n < errlen)
			snprintf(err + n, errlen - n, "%s%s", n ? "; " : "", e);
		rc = -1;
	}
	return rc;
}

int kr_zero_old(struct kr *r, const struct kr_flash *f, const unsigned char (*named)[8],
		size_t nnamed, char *err, size_t errlen)
{
	static const unsigned char zero[2 * KR_KEY];
	int rc = 0;
	err[0] = '\0';
	if (r->nkeys == 0 || (!r->place[0].whole[0] && !r->place[1].whole[0]))
		return 0;
	for (size_t i = 0; i < nnamed; i++)
		if (memcmp(named[i], r->keys[0].number, 8) != 0)
			return 0;
	for (int i = 0; i < KR_PLACES; i++) {
		struct kr_place *p = &r->place[i];
		if (fault(p) != NULL)
			continue;
		for (int s = 0; s < p->next; s++) {
			size_t at = (size_t)s * KR_SLOT + KR_IDENTITY;
			unsigned char *b = p->data + at;
			struct key k;
			bool use = (kr_decode_key(b, &k) && same_key(&k, &r->keys[0])) ||
				   (kr_decode_key(b + KR_KEY, &k) && same_key(&k, &r->keys[0]));
			OPENSSL_cleanse(&k, sizeof k);
			if (use || all(b, sizeof zero, 0xff) || all(b, sizeof zero, 0))
				continue;
			char e[128] = "the chip did not take the zeros";
			if (f->program(f->ctx, i, at, zero, sizeof zero, e, sizeof e) != 0 ||
			    f->read(f->ctx, i, at, b, sizeof zero, e, sizeof e) != 0 ||
			    !all(b, sizeof zero, 0)) {
				char text[192];
				snprintf(text, sizeof text, "an old key is not removed: %s", e);
				add_err(err, errlen, i, text);
				rc = -1;
				break;
			}
		}
	}
	if (rc == 0 && r->nkeys > 1) {
		OPENSSL_cleanse(r->keys + 1, (r->nkeys - 1) * sizeof r->keys[0]);
		r->nkeys = 1;
	}
	return rc;
}
