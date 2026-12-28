/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sshkey: SSH keys as the defined systems' store needs them, without any cryptography but
 * SHA-256 (con-consoled links no libcrypto): base64, SSH's wire form (RFC 4253, RFC 5656),
 * OpenSSH's fingerprints, and the outer checks of a pasted private key (PEM), with the texts
 * of the Go service's console/internal/systems/keys.go.
 *
 * What needs mathematics (the public half of a private key, whether the key is whole and its
 * point on its curve) is the image's own ssh-keygen's, run by systems.c.
 */
#ifndef CONSOLE_C_SSHKEY_H
#define CONSOLE_C_SSHKEY_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

#define SSHKEY_FP_LEN 52    /* "SHA256:" and 43 characters, and the NUL */
#define SSHKEY_TYPE_LEN 24  /* the longest type kept, "ecdsa-sha2-nistp521" */
#define SSHKEY_MAX_PEM 16384 /* Go's MaxKey */
#define SSHKEY_BLOB_MAX 8192 /* of a public half; RSA 16384 is 2071 bytes */

#define SSHKEY_ERR_PASSPHRASE "a key with a passphrase cannot be used: the unit logs in unattended"
#define SSHKEY_ERR_UNREADABLE "the key could not be read: it is damaged, or not of a kind the unit's client uses (RSA, ECDSA P-256, P-384 or P-521, or Ed25519)"
#define SSHKEY_ERR_KIND "the key is not of a kind the unit's client uses: RSA, ECDSA P-256, P-384 or P-521, or Ed25519"

void sshkey_sha256(const void *data, size_t len, unsigned char out[32]);

/* Go's base64.StdEncoding.DecodeString of n characters (line breaks are not taken): the
 * length, or -1 (not base64, or over cap bytes). */
long sshkey_b64_decode(const char *s, size_t n, unsigned char *out, size_t cap);
/* data as base64 at b's end, with its '=' (pad) or without (Go's RawStdEncoding). */
void sshkey_b64_encode(struct buf *b, const unsigned char *data, size_t len, bool pad);

/* OpenSSH's fingerprint of a public key in SSH's wire form. */
void sshkey_fingerprint(const unsigned char *blob, size_t len, char out[SSHKEY_FP_LEN]);

/* Check a public key in SSH's wire form (Go's blobType, but for whether an ECDSA point is on
 * its curve: only that it is an uncompressed one of the curve's length) and give its type.
 * 0, or -1 with the text in err. */
int sshkey_blob_type(const unsigned char *blob, size_t len, char type[SSHKEY_TYPE_LEN], char *err,
		     size_t errlen);

/* The bits of an RSA public key's modulus, 0 if blob is no RSA key. */
int sshkey_rsa_bits(const unsigned char *blob, size_t len);

/* "TYPE BASE64" (one space between) into its blob, checked as sshkey_blob_type does when
 * known, else only that the blob starts with TYPE (Go's cleanHostKey). The length, or -1. */
long sshkey_line_blob(const char *line, bool known, unsigned char *out, size_t cap);

/* A pasted private key's outer checks (Go's parsePrivate up to the key itself): one PEM
 * block and nothing else, unencrypted, of a form the client reads. *blob is the public half
 * a key in OpenSSH's own form carries, checked against its private section, *bloblen its
 * length (0: another form, whose public half ssh-keygen must say). 0, or -1 with Go's text
 * in err, which never quotes the key. text may hold any bytes. */
int sshkey_private(const char *text, size_t len, unsigned char *blob, size_t cap, size_t *bloblen,
		   char *err, size_t errlen);

/* The key as it is kept (Go's keyText): from its BEGIN line on, one line break at its end.
 * malloc'd, NULL if memory runs out. */
char *sshkey_text(const char *text, size_t len);

#endif
