/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * aaafile: the bytes of the two files that TLS to an AAA server needs (aaacfg.h's AAA_CA_FILE
 * and AAA_CLIENT_FILE), as con-consoled reads them for each login, keeps the ones that worked
 * last (aaa.h), and gives them to con-aaa-tls after the question (aaawire.h). The second holds
 * the unit's key: every copy is wiped when it is let go.
 */
#ifndef CONSOLE_C_AAAFILE_H
#define CONSOLE_C_AAAFILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AAAFILE_MAX ((size_t)256 * 1024) /* bytes of one: more cannot be read (an upload has 160 KiB) */

struct aaafile {
	char state; /* '+': there, p its bytes; '-': there is none; '!': it cannot be read, p why */
	char *p;    /* NULL: none */
	size_t n;
};

struct aaafiles {
	struct aaafile ca, client;
};

/* Both files of dir (a state for each, whatever happens). */
void aaafiles_read(const char *dir, struct aaafiles *f);
/* Wiped and freed: all zero, which is no files at all. */
void aaafiles_free(struct aaafiles *f);
bool aaafiles_there(const struct aaafiles *f); /* both '+' */
bool aaafiles_same(const struct aaafiles *a, const struct aaafiles *b);

/* On the wire: for each, its state, four bytes of length (big-endian), its bytes. */
#define AAAFILES_WIRE_MAX (2 * (5 + AAAFILE_MAX))
size_t aaafiles_size(const struct aaafiles *f);
void aaafiles_put(uint8_t *out, const struct aaafiles *f);
/* The files that start at *at of the len bytes in, pointing into them (not to be freed);
 * false when malformed. */
bool aaafiles_get(uint8_t *in, size_t len, size_t *at, struct aaafiles *f);

#endif
