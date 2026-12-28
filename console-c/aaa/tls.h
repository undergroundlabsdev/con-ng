/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tls: RadSec's and TACACS+'s TLS, at the project's level: AES-256-GCM alone; the key
 * exchanges SecP384r1MLKEM1024, P-384 and P-521; signatures of ECDSA P-384 and P-521,
 * ML-DSA-87 and RSA with SHA-384 or SHA-512. TACACS+ takes TLS 1.3 only (RFC 9887), RadSec
 * TLS 1.2 or later (with the Extended Master Secret, no renegotiation). (The SLC's Go also
 * takes AES-128, P-256 and the ML-KEM-768 hybrids there.)
 *
 * The server's certificate must come from the CA file's certificates (each a trust anchor of
 * its own, as Go's pool), be for servers, in its time, and hold the name asked for in its
 * SAN (an address as an address; the CN is never looked at). The unit always shows its own
 * certificate when asked, whatever CAs the server names.
 */
#ifndef CON_AAA_TLS_H
#define CON_AAA_TLS_H

#include "ask.h"
#include "files.h"

extern const struct ask_tls ask_tls;

/* The same TLS for LDAP (ldap.h), which shows no certificate of the unit's: the CAs, once... */
int tls_load_ca(const char *pem, size_t len, char *err, size_t errlen);
/* ... then TLS over fd, already connected, to a server whose certificate must hold name:
 * 0, or -1 with err (fd is closed). */
int tls_over(struct conn *c, int fd, const char *name, bool only13, int64_t deadline,
	     char err[CONN_ERR_MAX]);

/* files_try: whether a login's TLS takes the pair. */
int tls_takes(const struct pair *p, char *err, size_t errlen);

#endif
