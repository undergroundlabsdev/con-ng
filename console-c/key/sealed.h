/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sealed: the key derived from the master key, and the values sealed with it, as the SLC's
 * console/internal/masterkey (sealed.go), against the same vectors
 * (tests/fixtures/sealed/v1.json). The design is
 * docs/superpowers/specs/2026-12-24-master-key-design.md. OpenSSL's libcrypto: linked into
 * con-key, never into con-consoled.
 */
#ifndef CON_KEY_SEALED_H
#define CON_KEY_SEALED_H

#include <stddef.h>
#include <stdint.h>

struct key {                      /* a master key, or the settings key derived from one */
	unsigned char number[8];  /* 2 bytes generation, 6 random; no secret */
	unsigned char secret[32];
};

#define KEY_NUMBER_TEXT 17        /* 16 hex digits and a NUL */
void key_number_text(const unsigned char number[8], char out[KEY_NUMBER_TEXT]);

/* The console service's key from the master key. 0, or -1. */
int key_settings(const struct key *master, struct key *out);

enum { SEALED_OK = 0, SEALED_DAMAGED = -1, SEALED_OTHER_KEY = -2, SEALED_FAILED = -3 };

/* The sealed text (malloc'd), or NULL. kind and the bind texts say what it is and where it
 * belongs; opening asks for the same. nonce: 12 bytes, tests only; else NULL (random). */
char *sealed_seal(const struct key *k, const char *kind, const char *const *bind, size_t nbind,
		  const void *plain, size_t len, const unsigned char *nonce);

/* The first of keys with the text's number opens it. *plain is malloc'd, with a NUL after
 * *len bytes. */
int sealed_open(const struct key *keys, size_t nkeys, const char *kind, const char *const *bind,
		size_t nbind, const char *sealed, unsigned char **plain, size_t *len);

/* The next key number that a sealed value in b names, from *pos on: 1, or 0 at the end. */
int sealed_named(const char *b, size_t len, size_t *pos, unsigned char number[8]);

#endif
