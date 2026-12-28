/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tlsx: what con-uplink does with OpenSSL: the link's TLS profile, this unit's key and
 * certificates, the checks of mothership's (console/internal/mship/ca, tlsprofile and
 * uplink.go's checkServer, checkMothership and checkIssued, with their texts; an X.509
 * error's own words are OpenSSL's where Go's differ).
 *
 * The profile: TLS 1.3, SecP384r1MLKEM1024, TLS_AES_256_GCM_SHA384, ML-DSA-87 signatures and
 * certificates, no session tickets. The checks of mothership's certificate are made in the
 * handshake (OpenSSL's certificate callback), before the unit sends anything of its own.
 */
#ifndef CON_UPLINK_TLSX_H
#define CON_UPLINK_TLSX_H

#include <openssl/ssl.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#include "gojson.h"

#define TLSX_ID_MAX 128     /* an ID (mothership's, a unit's) with its NUL */
#define TLSX_DB_CONTEXT "con-ng unit-db v1"
#define TLSX_TAGS_CONTEXT "con-ng tag-db v1"

/* What to check of the server, and what was found. One a connection, for its whole life. */
struct tlsx_peer {
	/* given */
	X509 *ca;           /* the CA joined; NULL (a join): the one in the chain with this: */
	const char *fingerprint; /* 64 hex digits */
	const char *host;   /* the host called */
	const char *pinned; /* mothership's ID, "" for none known */
	time_t now;         /* 0: the clock */
	/* found */
	bool ok;
	char id[TLSX_ID_MAX]; /* the ID in the certificate, "" for none */
	X509 *found_ca;       /* join: the CA (tlsx_peer_free) */
	char err[512];        /* why not */
};
void tlsx_peer_free(struct tlsx_peer *p);

/* The client's context; NULL with the text. */
SSL_CTX *tlsx_ctx(char *err, size_t errlen);

/* A connection over fd, the peer checked as p says; cert and key (NULL: none) are this
 * unit's. NULL with the text. */
SSL *tlsx_new(SSL_CTX *ctx, int fd, struct tlsx_peer *p, X509 *cert, EVP_PKEY *key, char *err,
	      size_t errlen);

/* After the handshake: what was agreed is the profile, and the peer was checked. */
int tlsx_agreed(SSL *ssl, const struct tlsx_peer *p, char *err, size_t errlen);

/* Mothership's half of the handshake is done: what is read from now on is its own. An alert
 * before that needs no key, so anybody on the path can send it; its refusal of this unit's
 * certificate always comes after (uplink.go's unproved). */
bool tlsx_proved(SSL *ssl);

/* The handshake could not go on sending: mothership may have refused the unit and closed
 * before it had read everything. The alert it sent before that, or -1. The connection is of
 * no use after it. */
int tlsx_refusal(SSL *ssl);

/* Why an SSL call failed: p's own reason if the check refused, mothership's alert as its
 * number in *alert (else -1), or the error. rc is what the call gave, e its errno. Clears
 * OpenSSL's error queue. */
void tlsx_why(SSL *ssl, int rc, int e, const struct tlsx_peer *p, int *alert, char *err, size_t errlen);

/* checkMothership: leaf for host, signed by ca, at now; *id its mothership ID. */
int tlsx_check(X509 *leaf, X509 *ca, const char *host, const char *pinned, time_t now,
	       char id[TLSX_ID_MAX], char *err, size_t errlen);

/* checkIssued: a certificate for this unit's key, with a unit ID, signed by ca. */
int tlsx_issued(X509 *c, X509 *ca, EVP_PKEY *key, char *err, size_t errlen);

/* The unit's ID in c's name ("con-ng:unit:ID"), "" for none. */
void tlsx_unit_id(X509 *c, char id[TLSX_ID_MAX]);

void tlsx_fingerprint(X509 *c, char out[80]); /* "ab12:..." of 4 digits, as Go writes it */
time_t tlsx_until(X509 *c);
time_t tlsx_from(X509 *c);

EVP_PKEY *tlsx_key(void); /* a new ML-DSA-87 key */
bool tlsx_key_ok(EVP_PKEY *k);
int tlsx_key_pem(EVP_PKEY *k, struct buf *out);
EVP_PKEY *tlsx_key_read(const char *pem, size_t n, char *err, size_t errlen);
int tlsx_cert_pem(X509 *c, struct buf *out);
X509 *tlsx_cert_read(const char *pem, size_t n, char *err, size_t errlen);
X509 *tlsx_cert_der(const unsigned char *der, size_t n);

/* A request for a certificate, CN name, as DER appended to out. */
int tlsx_csr(EVP_PKEY *key, const char *name, struct buf *out);
/* The CN of c, "" when it has none that fits. */
void tlsx_cn(X509 *c, char *out, size_t outlen);

/* Whether sig is ca's on data, with the context string of its kind (TLSX_..._CONTEXT). */
bool tlsx_db_signed(X509 *ca, const char *context, const unsigned char *data, size_t n, const unsigned char *sig, size_t siglen);

#endif
