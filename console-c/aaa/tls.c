/* SPDX-License-Identifier: GPL-2.0-only */
/* tls: see tls.h. */
#include "tls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "files.h"
#include "safefile.h"

#define SUITES13 "TLS_AES_256_GCM_SHA384"
#define SUITES12 "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
#define GROUPS "SecP384r1MLKEM1024:secp384r1:secp521r1"
#define SIGS "mldsa87:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384:" \
	     "rsa_pss_rsae_sha512:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pkcs1_sha384:" \
	     "rsa_pkcs1_sha512"

static SSL_CTX *ctx;

static const char *reason(void)
{
	unsigned long e = ERR_peek_error();
	const char *s = e == 0 ? NULL : ERR_reason_error_string(e);
	return s != NULL ? s : "failed";
}

/* A context with all but the files, or NULL with err. */
static SSL_CTX *context(char *err, size_t errlen)
{
	SSL_CTX *c = SSL_CTX_new(TLS_client_method());
	if (c == NULL || SSL_CTX_set_ciphersuites(c, SUITES13) != 1 ||
	    SSL_CTX_set_cipher_list(c, SUITES12) != 1 || SSL_CTX_set1_groups_list(c, GROUPS) != 1 ||
	    SSL_CTX_set1_sigalgs_list(c, SIGS) != 1 ||
	    SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) != 1) {
		snprintf(err, errlen, "TLS: %s", reason());
		SSL_CTX_free(c);
		return NULL;
	}
	SSL_CTX_set_security_level(c, 2); /* chains: RSA of 2048 bits or more, no SHA-1 */
	SSL_CTX_set_options(c, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
	SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
	/* each certificate of the CA file is an anchor, an intermediate's too (Go's pool) */
	X509_VERIFY_PARAM_set_flags(SSL_CTX_get0_param(c), X509_V_FLAG_PARTIAL_CHAIN);
	return c;
}

static int take(SSL_CTX *c, const struct pair *p, char *err, size_t errlen)
{
	ERR_clear_error();
	int ok = SSL_CTX_use_cert_and_key(c, p->leaf, p->key, p->chain, 1);
	if (ok != 1)
		snprintf(err, errlen, "%s", reason());
	ERR_clear_error();
	return ok == 1 ? 0 : -1;
}

int tls_takes(const struct pair *p, char *err, size_t errlen)
{
	SSL_CTX *c = context(err, errlen);
	int rc = c != NULL ? take(c, p, err, errlen) : -1;
	SSL_CTX_free(c);
	return rc;
}

static int load(const struct aaafiles *f, char *err, size_t errlen)
{
	struct pair p = {0};
	char e[256];
	SSL_CTX_free(ctx);
	ctx = context(err, errlen);
	if (ctx == NULL)
		return -1;
	int rc = files_load(f, SSL_CTX_get_cert_store(ctx), &p, err, errlen);
	if (rc != 0)
		return rc;
	rc = take(ctx, &p, e, sizeof e);
	pair_free(&p);
	if (rc != 0)
		snprintf(err, errlen, "the unit's certificate: %s", e);
	return rc;
}

int tls_load_ca(const char *pem, size_t len, char *err, size_t errlen)
{
	SSL_CTX_free(ctx);
	ctx = context(err, errlen);
	return ctx == NULL ? -1 : files_load_ca(pem, len, SSL_CTX_get_cert_store(ctx), err, errlen);
}

/* After an SSL call that returned r: 0 to try it again, or -1 with err. */
static int again(SSL *s, int fd, int r, int64_t deadline, char err[CONN_ERR_MAX])
{
	int e = errno;
	switch (SSL_get_error(s, r)) {
	case SSL_ERROR_WANT_READ:
		if (conn_wait(fd, POLLIN, deadline) == 0)
			return 0;
		snprintf(err, CONN_ERR_MAX, "i/o timeout");
		return -1;
	case SSL_ERROR_WANT_WRITE:
		if (conn_wait(fd, POLLOUT, deadline) == 0)
			return 0;
		snprintf(err, CONN_ERR_MAX, "i/o timeout");
		return -1;
	case SSL_ERROR_ZERO_RETURN:
		snprintf(err, CONN_ERR_MAX, "EOF");
		return -1;
	case SSL_ERROR_SYSCALL:
		snprintf(err, CONN_ERR_MAX, "%s", e != 0 ? safefile_errstr(e) : "EOF");
		return -1;
	}
	snprintf(err, CONN_ERR_MAX, "tls: %s", reason());
	return -1;
}

static int tls_read(struct conn *c, void *buf, size_t n, int64_t deadline, char err[CONN_ERR_MAX])
{
	size_t at = 0;
	while (at < n) {
		size_t k = 0;
		ERR_clear_error();
		errno = 0;
		int r = SSL_read_ex(c->tls, (char *)buf + at, n - at, &k);
		if (r == 1)
			at += k;
		else if (again(c->tls, c->fd, r, deadline, err) != 0)
			return -1;
	}
	return 0;
}

static int tls_write(struct conn *c, const void *buf, size_t n, int64_t deadline,
		     char err[CONN_ERR_MAX])
{
	for (;;) { /* no partial writes: the whole or nothing */
		size_t k = 0;
		ERR_clear_error();
		errno = 0;
		int r = SSL_write_ex(c->tls, buf, n, &k);
		if (r == 1)
			return 0;
		if (again(c->tls, c->fd, r, deadline, err) != 0)
			return -1;
	}
}

static void tls_close(struct conn *c)
{
	SSL_shutdown(c->tls);
	SSL_free(c->tls);
	close(c->fd);
	ERR_clear_error();
}

/* The name the certificate must hold: an address in the SAN's addresses, else a DNS name in
 * its names (never the CN), asked for by SNI. */
static bool set_name(SSL *s, const char *name)
{
	unsigned char ip[16];
	SSL_set_hostflags(s, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
	if (inet_pton(AF_INET, name, ip) == 1 || inet_pton(AF_INET6, name, ip) == 1)
		return X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s), name) == 1;
	/* to OpenSSL a dot in front means any name below; to Go it is no name */
	return name[0] != '\0' && name[0] != '.' && SSL_set1_host(s, name) == 1 && SSL_set_tlsext_host_name(s, name) == 1;
}

int tls_over(struct conn *c, int fd, const char *name, bool only13, int64_t deadline,
	     char err[CONN_ERR_MAX])
{
	SSL *s = SSL_new(ctx);
	if (s == NULL)
		conn_give_up(); /* memory */
	if (s == NULL || SSL_set_fd(s, fd) != 1 || !set_name(s, name) ||
	    (only13 && SSL_set_min_proto_version(s, TLS1_3_VERSION) != 1)) {
		snprintf(err, CONN_ERR_MAX, "tls: the server's name cannot be checked");
		goto fail;
	}
	for (;;) {
		ERR_clear_error();
		errno = 0;
		int r = SSL_connect(s);
		if (r == 1)
			break;
		long v = SSL_get_verify_result(s);
		if (v != X509_V_OK) {
			snprintf(err, CONN_ERR_MAX, "tls: failed to verify certificate: x509: %s",
				 X509_verify_cert_error_string(v));
			goto fail;
		}
		if (again(s, fd, r, deadline, err) != 0)
			goto fail;
	}
	/* said again here, so that nothing above can be lost without a login failing for it */
	if (SSL_get_verify_result(s) != X509_V_OK || SSL_get0_peer_certificate(s) == NULL) {
		snprintf(err, CONN_ERR_MAX, "tls: the server's certificate was not checked");
		goto fail;
	}
	/* every key of the chain at the project's level, the CA's too: nothing is sent before */
	STACK_OF(X509) *chain = SSL_get0_verified_chain(s);
	for (int i = 0; i < sk_X509_num(chain) || i == 0; i++) {
		X509 *x = chain != NULL ? sk_X509_value(chain, i) : NULL;
		if (x == NULL || !files_strong(X509_get0_pubkey(x))) {
			snprintf(err, CONN_ERR_MAX, "tls: the server's certificate, or a CA above it, has a "
				 "key weaker than the unit uses (P-384 or P-521, ML-DSA-87, or RSA of 2048 "
				 "bits or more)");
			goto fail;
		}
	}
	if (SSL_version(s) != TLS1_3_VERSION && (only13 || SSL_get_extms_support(s) != 1)) {
		snprintf(err, CONN_ERR_MAX, "tls: the server does not offer the Extended Master Secret");
		goto fail;
	}
	*c = (struct conn){.fd = fd, .tls = s, .read = tls_read, .write = tls_write, .close = tls_close};
	return 0;
fail:
	SSL_free(s);
	close(fd);
	ERR_clear_error();
	return -1;
}

static int dial(struct conn *c, const struct question *q, const char *server, int64_t deadline,
		char err[CONN_ERR_MAX])
{
	char host[AAA_SERVER_MAX + 1];
	const char *port;
	if (!aaa_split(server, host, &port))
		host[0] = '\0';
	int fd = conn_dial(server, SOCK_STREAM, deadline, err);
	return fd < 0 ? -1 : tls_over(c, fd, q->server_name[0] != '\0' ? q->server_name : host, q->tacacs,
				      deadline, err);
}

const struct ask_tls ask_tls = {load, dial};
