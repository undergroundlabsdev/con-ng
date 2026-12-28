/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * files: the TLS transports' files beside the setting, as the Go service's
 * console/internal/aaa/tlsfiles.go (aaacfg.h has their names): the CA (or CAs) the servers'
 * certificates must come from; the unit's certificate, its chain and its key in one file, so
 * that they change together; the key made for a request, until its certificate comes.
 *
 * The unit's key must be of the project's level: P-384 or P-521, ML-DSA-87, or RSA of 2048
 * bits or more. (Go takes P-256 and Ed25519 too: this helper's TLS would not sign with
 * them, so they are refused where they are given, with a text that says so.)
 *
 * Every function that fails gives Go's text, or its own where Go's comes from a parser, in
 * err (errlen bytes).
 */
#ifndef CON_AAA_FILES_H
#define CON_AAA_FILES_H

#include <openssl/x509.h>
#include <stddef.h>

#include "aaafile.h"
#include "gojson.h"

struct pair {
	X509 *leaf;
	STACK_OF(X509) *chain; /* the certificates after the leaf */
	EVP_PKEY *key;
};
void pair_free(struct pair *p);

/* Whether k is of that level. */
bool files_strong(EVP_PKEY *k);

/* Go's tls.X509KeyPair: the certificates of cert, the key of key, which must be its. */
int files_pair(const char *cert, size_t clen, const char *key, size_t klen, struct pair *p,
	       char *err, size_t errlen);

/* Go's loadTLS, its part without TLS: the CAs (at least one) and the unit's pair. -1: they cannot
 * be used; -2: one is there and cannot be read. */
int files_load(const struct aaafiles *f, X509_STORE *cas, struct pair *p, char *err, size_t errlen);

/* The CAs alone (at least one certificate), for servers that need none from the unit. */
int files_load_ca(const char *pem, size_t len, X509_STORE *cas, char *err, size_t errlen);

/* Whether TLS takes the unit's pair, as at a login (tls.h's tls_takes): 0, or -1 with why. What
 * is given to be kept is tried like this first: a login would find it out too late. */
typedef int (*files_try)(const struct pair *p, char *err, size_t errlen);

/* The CA file in dir holds a certificate; the unit's own file holds a pair. */
int files_check_ca(const char *dir, char *err, size_t errlen);
int files_check_client(const char *dir, files_try takes, char *err, size_t errlen);

/* con-consoled reform (sealing.h): the unit's key and a pending one in the form wanted, if they are not in
 * it. *lost: the unit's cannot be opened, and is left as it is. */
int files_reform(const char *dir, bool *lost, char *err, size_t errlen);

/* Go's TLSInfo of the files, as JSON. */
void files_info(const char *dir, struct buf *b);
/* The same with another CA, which must have a certificate in it. */
int files_look_ca(const char *dir, const char *pem, size_t len, struct buf *b, char *err, size_t errlen);

/* Go's MakeRequest: a new P-384 key, kept as pending; its certificate request (PEM) appended
 * to csr. ips: n addresses as text. */
int files_request(const char *dir, const char *host, const char *const *ips, int n,
		  struct buf *csr, char *err, size_t errlen);

/* Go's SetCert: key NULL for one of the unit's own. The warnings as a JSON list. The file is tried
 * whole, as it will be, before it is written. */
int files_set_cert(const char *dir, const char *cert, size_t clen, const char *key, size_t klen,
		   files_try takes, struct buf *warnings, char *err, size_t errlen);

/* Go's SetCA. */
int files_set_ca(const char *dir, const char *pem, size_t len, char *err, size_t errlen);

#endif
