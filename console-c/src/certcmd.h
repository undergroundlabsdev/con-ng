/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * certcmd: the web UI's certificate (con-cert show, con-cert install), as the Go service's
 * console/cmd/con-consoled/cert.go, with its texts. The pair is tls-key.pem and tls-cert.pem
 * in the state; the one before the last install is kept beside it (.prev). lighttpd takes a
 * new pair from S60lighttpd, which console-sync has look at it (see there), so what an
 * install says of the time is this unit's.
 *
 * What differs from Go: the key may be ECDSA P-384 or RSA of 3072 bits or more (the SLC also
 * takes P-256 and RSA 2048: the project's rule for new certificates is P-384 or its equal;
 * P-521 is refused by both, as the common browsers do not take it), and every certificate of
 * the chain must be one (lighttpd would refuse the whole file).
 *
 * The certificate is parsed here (DER, bounded, nothing allocated from a length it names);
 * that it is sound and that the key is its own is openssl's to say ("x509 -pubkey" and "pkey
 * -pubout" on the blocks, given on stdin: the key is on no disk before it is accepted).
 */
#ifndef CONSOLE_C_CERTCMD_H
#define CONSOLE_C_CERTCMD_H

#include <stdio.h>
#include <time.h>

#define CERT_INPUT_MAX (64 << 10) /* what an install reads */

/* The pair on the descriptor in made the web UI's. openssl NULL: SETTINGS_OPENSSL. 0, and what
 * was installed on msg; -1 with the text in err, nothing changed. */
int cert_install(const char *state, int in, time_t now, const char *openssl, FILE *msg, char *err,
		 size_t errlen);

/* What the certificate is and when it ends, on msg. 0, or -1 with the text in err. */
int cert_show(const char *state, time_t now, FILE *msg, char *err, size_t errlen);

/* A certificate's facts (tests: any bytes may be given). */
enum cert_key { CERT_KEY_OTHER, CERT_KEY_RSA, CERT_KEY_EC };
struct cert_info {
	time_t not_before, not_after;
	char issuer[128];  /* the last commonName, anything but printable ASCII as "?" */
	char names[512];   /* the DNS names and addresses, or the subject's; as issuer */
	enum cert_key key;
	const char *curve; /* "P-384"; "" for one not known */
	int bits;          /* RSA */
};
/* 0, or -1 for bytes that are not a certificate. */
int cert_parse(const unsigned char *der, size_t len, struct cert_info *c);

#endif
