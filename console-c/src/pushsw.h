/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pushsw: the unit's switch "people from mothership may log in on this unit", and the last list of
 * them as it came, encrypted (console/internal/mpolicy/users.go, with its texts; sections 4, 7 and 8 of
 * docs/superpowers/specs/2026-12-25-pushed-users-design.md). No file is off. The file has more than the
 * switch: the certificate of the mothership's CA, as an administrator compared it when he turned it on, by
 * which alone each list is checked (what con-uplink's account can write is not trusted for that), and the
 * unit's key pair for the lists, whose private half is sealed as soon as the unit has a master key
 * (sealing.h).
 *
 * What changes a file holds the state folder (safefile_lock), and everything here may wait for the flash or
 * for con-key: never on the event loop.
 */
#ifndef CONSOLE_C_PUSHSW_H
#define CONSOLE_C_PUSHSW_H

#include <stdbool.h>
#include <stddef.h>

#include "pushed.h"
#include "sealing.h"

#define PUSHSW_FILE "mothership-users.json"
#define PUSHSW_BOX "pushed-users.box" /* the last list, encrypted, as it came */
/* The CA's certificate (DER) of the mothership the unit has joined, as con-uplink leaves it beside its status
 * (RUN/uplink): for people to compare, and to see that it has changed. */
#define PUSHSW_CA "mothership-ca.der"
#define PUSHSW_CA_MAX ((size_t)32 << 10)
#define PUSHSW_SEED 64
#define PUSHSW_PUBLIC 1568
#define PUSHSW_WHICH "say off, ordinary or administrators"
#define PUSHSW_LOCK_MS 20000

enum pushsw_level { PUSHSW_OFF, PUSHSW_ORDINARY, PUSHSW_ADMINS };
/* "off", "ordinary", "administrators"; and the level of a word: -1 for none. */
const char *pushsw_word(enum pushsw_level l);
int pushsw_level(const char *word);

struct pushsw { /* the switch, on */
	enum pushsw_level level;
	unsigned char *ca; /* DER */
	size_t ca_len;
	unsigned char *pub; /* PUSHSW_PUBLIC bytes */
	char *seed;         /* base64, or sealed */
};
void pushsw_free(struct pushsw *s);

/* 1 and *s; 0: off; -1 with the text: it cannot be read now; PUSHSW_DAMAGED with the text: as good as off. */
#define PUSHSW_DAMAGED (-2)
int pushsw_load(const char *dir, struct pushsw *s, char *err, size_t errlen);
/* The switch at level with the pair (seed, then the public half), for that CA. 0, or -1: no memory. */
int pushsw_make(struct pushsw *s, enum pushsw_level level, const unsigned char *ca, size_t ca_len,
		const unsigned char pair[PUSHSW_SEED + PUSHSW_PUBLIC]);

bool pushsw_same(const struct pushsw *a, const struct pushsw *b); /* one key */
bool pushsw_sealed(const struct pushsw *s);
/* The SHA-384 of the public key; and as people compare it: its first 32 digits in groups of four. */
#define PUSHSW_SHORT 40
void pushsw_key(const struct pushsw *s, char out[PUSHED_HASH_LEN + 1]);
void pushsw_short(const struct pushsw *s, char out[PUSHSW_SHORT]);
/* The private half. SEALING_FAILED: it cannot be said now whether it can be read; anything else but
 * SEALING_OK: never again. */
enum sealing_why pushsw_seed(const struct pushsw *s, unsigned char out[PUSHSW_SEED]);

/* Turned on: a list left for an earlier key goes first. */
int pushsw_save(const char *dir, struct pushsw *s, char *err, size_t errlen);
/* Changes of the switch that is on, if its key is still that of was: 1; 0: it is not; -1 with the text. */
int pushsw_set_level(const char *dir, const struct pushsw *was, enum pushsw_level level, char *err, size_t errlen);
int pushsw_replace(const char *dir, const struct pushsw *was, struct pushsw *now, char *err, size_t errlen);
int pushsw_store(const char *dir, const struct pushsw *was, const unsigned char *block, size_t len, char *err, size_t errlen);
/* Encrypts the private half if there is a master key and it is in clear. 0, or -1 with the text. */
int pushsw_seal(const char *dir, char *err, size_t errlen);
/* Off: the pair first, without which the list is worth nothing. held: the caller holds the folder. */
int pushsw_forget(const char *dir, bool held, char *err, size_t errlen);
/* For a restore that holds the folder: at most at this level. */
int pushsw_lower(const char *dir, enum pushsw_level level, char *err, size_t errlen);

/* Whether the unit has joined a mothership; one that cannot be told counts as yes. */
bool pushsw_joined(const char *dir);
/* PUSHSW_CA in con-uplink's folder: malloc'd, NULL for none. */
unsigned char *pushsw_ca(const char *path, size_t *len);
/* A CA's fingerprint as mothership shows it, and whether a person's is that one: case, colons and spaces do
 * not matter. */
#define PUSHSW_PRINT 80
void pushsw_ca_print(const unsigned char *der, size_t len, char out[PUSHSW_PRINT]);
bool pushsw_same_print(const unsigned char *der, size_t len, const char *typed);

#endif
