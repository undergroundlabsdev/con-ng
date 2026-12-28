/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pushbox: the block in which the users that mothership gives the unit travel, encrypted for this
 * unit and signed by mothership's CA (console/internal/pushed/block.go and helper.go, with their
 * texts; section 4 of docs/superpowers/specs/2026-12-25-pushed-users-design.md). con-uplink runs it
 * as a helper of the console service, which has no OpenSSL: "pushed-new" makes the unit's key pair,
 * "pushed-open" checks and decrypts one block. The list itself is the service's to read
 * (src/pushed.h).
 */
#ifndef CON_UPLINK_PUSHBOX_H
#define CON_UPLINK_PUSHBOX_H

#include <openssl/x509.h>
#include <stddef.h>

#define PUSHBOX_SEED 64      /* the private half of the unit's key */
#define PUSHBOX_PUBLIC 1568  /* the public half: ML-KEM-1024 */
#define PUSHBOX_PLACE 40     /* where a list stands: generation, epoch, run, position */
#define PUSHBOX_OVERHEAD 6327
#define PUSHBOX_LIST_MAX (512 << 10) /* any unit's; the service has the unit's own limit */

/* A new key pair. 0, or -1. */
int pushbox_new(unsigned char seed[PUSHBOX_SEED], unsigned char public[PUSHBOX_PUBLIC]);

/* Check and decrypt a block, in place: *list and *listlen are the list, inside block. place is
 * where the list in use stands, NULL for the unit's own stored block at a start. In this order:
 * length, form, the key it is for, newer than the list in use, the signature, and only then what
 * is inside. NULL, or why it is refused; the block is then of no use. */
const char *pushbox_open(X509 *ca, const unsigned char *seed, size_t seedlen, unsigned char *block, size_t n,
			 const unsigned char *place, unsigned char **list, size_t *listlen);

/* The two helpers: a question from fd in, the answer to fd out. 0, or -1 with the text (then
 * nothing was answered, or not all). */
int pushbox_help_new(int out, char *err, size_t errlen);
int pushbox_help_open(int in, int out, char *err, size_t errlen);

#endif
