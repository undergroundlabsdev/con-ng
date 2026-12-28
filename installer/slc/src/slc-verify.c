/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * slc-verify PUBKEY-HEX FILE SIG-FILE
 *
 * Checks an Ed25519 signature (RFC 8032, as OpenSSL makes it with `pkeyutl -sign -rawin`)
 * of FILE: SIG-FILE holds the 64-byte signature in hex (128 characters, white space at the
 * end allowed), PUBKEY-HEX the 32-byte public key in hex (64 characters). Exit 0 if the
 * signature is good, 1 if it is not (one line on stderr), 2 on wrong use.
 *
 * The installer checks a release's manifest with it before it changes anything on the card;
 * the manifest then gives each image's SHA-256.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monocypher-ed25519.h"

#define MAX_FILE (1u << 20)	/* a manifest is a few hundred bytes */

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* Exactly n bytes of hex from s (then only white space): 0, or -1. */
static int unhex(const char *s, size_t len, uint8_t *out, size_t n)
{
	size_t i;

	while (len && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t'))
		len--;
	if (len != 2 * n)
		return -1;
	for (i = 0; i < n; i++) {
		int hi = hexval((unsigned char)s[2 * i]), lo = hexval((unsigned char)s[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (uint8_t)(hi << 4 | lo);
	}
	return 0;
}

static uint8_t *slurp(const char *path, size_t *len)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;
	size_t n;

	if (!f)
		return NULL;
	buf = malloc(MAX_FILE + 1);
	if (!buf) {
		fclose(f);
		return NULL;
	}
	n = fread(buf, 1, MAX_FILE + 1, f);
	fclose(f);
	if (n > MAX_FILE) {
		free(buf);
		errno = EFBIG;
		return NULL;
	}
	*len = n;
	return buf;
}

int main(int argc, char **argv)
{
	uint8_t pub[32], sig[64], *msg, *sigtext;
	size_t msg_len, sig_len;
	int ok;

	if (argc != 4) {
		fprintf(stderr, "usage: slc-verify PUBKEY-HEX FILE SIG-FILE\n");
		return 2;
	}
	if (unhex(argv[1], strlen(argv[1]), pub, sizeof(pub))) {
		fprintf(stderr, "slc-verify: the public key is not 64 hex digits\n");
		return 2;
	}
	msg = slurp(argv[2], &msg_len);
	if (!msg) {
		fprintf(stderr, "slc-verify: cannot read %s\n", argv[2]);
		return 1;
	}
	sigtext = slurp(argv[3], &sig_len);
	if (!sigtext || unhex((const char *)sigtext, sig_len, sig, sizeof(sig))) {
		fprintf(stderr, "slc-verify: %s is not a signature (128 hex digits)\n", argv[3]);
		free(msg);
		free(sigtext);
		return 1;
	}
	ok = crypto_ed25519_check(sig, pub, msg, msg_len) == 0;
	free(msg);
	free(sigtext);
	if (!ok) {
		fprintf(stderr, "slc-verify: the signature of %s is not good\n", argv[2]);
		return 1;
	}
	return 0;
}
