/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * record: the master key's records in the board flash, as the SLC's
 * console/internal/masterkey (record.go): two places, in each a list of records 512 bytes
 * apart. Nothing is erased to write, change or repair a key; an old one is zeroed. A record
 * is 448 bytes: the unit's identity (256), then the key twice (96 each), each with its SHA-384.
 */
#ifndef CON_KEY_RECORD_H
#define CON_KEY_RECORD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "sealed.h"

#define KR_PLACES 2
#define KR_AREA 0x10000           /* what is used of a place */
#define KR_SLOT 512
#define KR_SLOTS (KR_AREA / KR_SLOT)
#define KR_IDENTITY 256
#define KR_KEY 96
#define KR_RECORD (KR_IDENTITY + 2 * KR_KEY)
#define KR_KEEP_FREE 16           /* slots a repair leaves for factory resets */

/* The flash. program clears bits and never sets one. 0, or -1 with err. */
struct kr_flash {
	int (*read)(void *ctx, int place, size_t at, void *b, size_t n, char *err, size_t errlen);
	int (*program)(void *ctx, int place, size_t at, const void *b, size_t n, char *err,
		       size_t errlen);
	void *ctx;
};

struct kr_identity {
	unsigned char make;       /* 1 Lantronix SLC, 2 Opengear */
	unsigned char uuid[16];
	uint64_t born;            /* seconds since 1970; 0: the clock was not set */
	char version[33], model[33];
	unsigned char mac[2][6];
};

#define KR_MAX_KEYS 8             /* far more than can come about: a reset leaves one */

struct kr {
	struct kr_place {
		bool foreign, unstable, unread;
		char err[128];
		unsigned char *data;
		int next;                 /* the first slot after the last used one */
		bool whole[KR_MAX_KEYS];  /* of keys[]: a whole record is here */
	} place[KR_PLACES];
	struct key keys[KR_MAX_KEYS]; /* the one in use first */
	size_t nkeys;
	bool has_id;
	struct kr_identity id;
	unsigned char id_raw[KR_IDENTITY];
};

enum kr_state { KR_OK, KR_WEAK, KR_NONE, KR_LOST, KR_UNUSABLE };
extern const char *const kr_state_name[];

void kr_encode_identity(const struct kr_identity *id, unsigned char out[KR_IDENTITY]);
bool kr_decode_identity(const unsigned char b[KR_IDENTITY], struct kr_identity *id);
void kr_encode_key(const struct key *k, unsigned char out[KR_KEY]);
bool kr_decode_key(const unsigned char b[KR_KEY], struct key *k);

/* Whether a place (its first n bytes) may be written: con-ng's mark, or nothing but a part
 * of it. */
bool kr_ours(const unsigned char *b, size_t n);

/* Both places, each read twice. -1 only without memory. kr_free wipes the keys. */
int kr_read(struct kr *r, const struct kr_flash *f);
void kr_free(struct kr *r);

/* sealed: whether anything is stored that was sealed. why ("" where that is plain). */
enum kr_state kr_state(const struct kr *r, bool sealed, char *why, size_t whylen);

/* Each: 0, or -1 with err. After -1 the unit may still have a key (nkeys, kr_state). */
int kr_create(struct kr *r, const struct kr_flash *f, struct kr_identity *id, char *err, size_t errlen);
int kr_repair(struct kr *r, const struct kr_flash *f, bool *done, char *err, size_t errlen);
int kr_renew(struct kr *r, const struct kr_flash *f, char *err, size_t errlen);
/* Every key but the one in use zeroed, unless named says that one of them is still needed. */
int kr_zero_old(struct kr *r, const struct kr_flash *f, const unsigned char (*named)[8],
		size_t nnamed, char *err, size_t errlen);

#endif
