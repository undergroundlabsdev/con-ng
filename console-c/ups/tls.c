/* SPDX-License-Identifier: GPL-2.0-only */
/* tls: con-ups-tls's OpenSSL. The certificate is the server's own, seldom from an authority, and was
 * accepted by a person: its SHA-384 is compared within the handshake, and nothing else of it
 * counts. It may have a weaker key than this unit's own rule; the exchange of keys may not. */
#include <errno.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "nut.h"
#include "run.h"

#define SUITES13 "TLS_AES_256_GCM_SHA384"
#define SUITES12 "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"
#define GROUPS "SecP384r1MLKEM1024:secp384r1:secp521r1"

#define WEAK                                                                                                                     \
	"the server does not agree on encryption as strong as this unit uses (TLS 1.2 or later, AES-256-GCM, P-384 or stronger)"
#define OTHER_CERT "the server has another certificate than the accepted one"

struct session {
	SSL *ssl;
	const char *want;
	bool refused;
	struct ups_cert cert;
};

static SSL_CTX *ctx;

static void describe(X509 *x, struct ups_cert *c)
{
	unsigned char *der = NULL, sum[EVP_MAX_MD_SIZE];
	unsigned int n = 0;
	int len = i2d_X509(x, &der);
	*c = (struct ups_cert){.key = "unknown"};
	if (len > 0 && EVP_Digest(der, (size_t)len, sum, &n, EVP_sha384(), NULL) == 1 && n == 48)
		for (unsigned i = 0; i < n; i++)
			snprintf(c->fingerprint + 2 * i, 3, "%02x", sum[i]);
	OPENSSL_free(der);

	const X509_NAME *name = X509_get_subject_name(x);
	for (int i = -1; (i = X509_NAME_get_index_by_NID(name, NID_commonName, i)) >= 0;) {
		unsigned char *u = NULL;
		if (ASN1_STRING_to_UTF8(&u, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, i))) >= 0)
			nut_clean((char *)u, c->subject, sizeof c->subject - 1);
		OPENSSL_free(u);
	}
	struct tm t;
	if (ASN1_TIME_to_tm(X509_get0_notAfter(x), &t) == 1)
		strftime(c->until, sizeof c->until, "%Y-%m-%d", &t);
	EVP_PKEY *k = X509_get0_pubkey(x);
	char group[32];
	size_t gl = 0;
	if (k == NULL)
		return;
	if (EVP_PKEY_is_a(k, "RSA"))
		snprintf(c->key, sizeof c->key, "RSA %d", EVP_PKEY_get_bits(k));
	else if (EVP_PKEY_is_a(k, "EC") && EVP_PKEY_get_group_name(k, group, sizeof group, &gl) == 1)
		snprintf(c->key, sizeof c->key, "ECDSA %.12s", strcmp(group, "prime256v1") == 0 ? "P-256" : strcmp(group, "secp384r1") == 0 ? "P-384"
			 : strcmp(group, "secp521r1") == 0 ? "P-521" : group);
	else if (EVP_PKEY_is_a(k, "ED25519"))
		snprintf(c->key, sizeof c->key, "Ed25519");
}

static int check(X509_STORE_CTX *x, void *arg)
{
	SSL *ssl = X509_STORE_CTX_get_ex_data(x, SSL_get_ex_data_X509_STORE_CTX_idx());
	struct session *s = SSL_get_app_data(ssl);
	X509 *leaf = X509_STORE_CTX_get0_cert(x);
	(void)arg;
	s->refused = true;
	if (leaf != NULL) {
		describe(leaf, &s->cert);
		s->refused = s->cert.fingerprint[0] == '\0' || (s->want != NULL && strcmp(s->want, s->cert.fingerprint) != 0);
	}
	X509_STORE_CTX_set_error(x, s->refused ? X509_V_ERR_APPLICATION_VERIFICATION : X509_V_OK);
	return !s->refused;
}

static bool context(void)
{
	if (ctx != NULL)
		return true;
	SSL_CTX *c = SSL_CTX_new(TLS_client_method());
	if (c == NULL || SSL_CTX_set_ciphersuites(c, SUITES13) != 1 || SSL_CTX_set_cipher_list(c, SUITES12) != 1 ||
	    SSL_CTX_set1_groups_list(c, GROUPS) != 1 || SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) != 1) {
		SSL_CTX_free(c);
		return false;
	}
	SSL_CTX_set_security_level(c, 1); /* (the server's certificate; the lists above say the rest) */
	SSL_CTX_set_options(c, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
	SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_mode(c, SSL_MODE_RELEASE_BUFFERS);
	SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_cert_verify_callback(c, check, NULL);
	ctx = c;
	return true;
}

static void end(void *arg)
{
	struct session *s = arg;
	if (s == NULL)
		return;
	SSL_free(s->ssl);
	free(s);
	ERR_clear_error();
}

static void *start(int fd, const char *cert)
{
	struct session *s = calloc(1, sizeof *s);
	if (s == NULL || !context() || (s->ssl = SSL_new(ctx)) == NULL || SSL_set_fd(s->ssl, fd) != 1) {
		end(s);
		return NULL;
	}
	s->want = cert;
	SSL_set_app_data(s->ssl, s);
	return s;
}

/* After an SSL call that returned r. other: what a failure of TLS itself is. */
static int how(struct session *s, int r, int e, const char *other, const char **why)
{
	switch (SSL_get_error(s->ssl, r)) {
	case SSL_ERROR_WANT_READ:
		return UPS_TLS_IN;
	case SSL_ERROR_WANT_WRITE:
		return UPS_TLS_OUT;
	case SSL_ERROR_SSL:
		*why = ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING ? UPS_CLOSED : other;
		return UPS_TLS_FAILED;
	case SSL_ERROR_SYSCALL:
		*why = e == EHOSTUNREACH || e == ENETUNREACH ? "no way to the server" : UPS_CLOSED;
		return UPS_TLS_FAILED;
	}
	*why = UPS_CLOSED;
	return UPS_TLS_FAILED;
}

static int shake(void *arg, const char **why)
{
	struct session *s = arg;
	ERR_clear_error();
	errno = 0;
	int r = SSL_connect(s->ssl);
	if (r != 1) {
		r = how(s, r, errno, WEAK, why);
		if (r == UPS_TLS_FAILED && s->refused)
			*why = OTHER_CERT;
		return r == UPS_TLS_FAILED && (s->refused || strcmp(*why, WEAK) == 0) ? UPS_TLS_REFUSED : r;
	}
	/* said again here, so that nothing above can be lost without a word */
	const char *group = SSL_get0_group_name(s->ssl), *suite = SSL_get_cipher_name(s->ssl);
	if (s->refused || s->cert.fingerprint[0] == '\0') {
		*why = OTHER_CERT;
		return UPS_TLS_REFUSED;
	}
	if (SSL_version(s->ssl) < TLS1_2_VERSION || group == NULL || strcasestr(":" GROUPS ":", group) == NULL ||
	    (strcmp(suite, SUITES13) != 0 && strstr(SUITES12, suite) == NULL)) {
		*why = WEAK;
		return UPS_TLS_REFUSED;
	}
	return UPS_TLS_OK;
}

static const struct ups_cert *cert_of(void *arg)
{
	return &((struct session *)arg)->cert;
}

static int read_some(void *arg, char *b, size_t n, size_t *got, const char **why)
{
	struct session *s = arg;
	ERR_clear_error();
	errno = 0;
	int r = SSL_read_ex(s->ssl, b, n, got);
	return r == 1 ? UPS_TLS_OK : how(s, r, errno, UPS_CLOSED, why);
}

static int write_all(void *arg, const char *b, size_t n, const char **why)
{
	struct session *s = arg;
	size_t k = 0;
	ERR_clear_error();
	errno = 0;
	int r = SSL_write_ex(s->ssl, b, n, &k);
	return r == 1 ? UPS_TLS_OK : how(s, r, errno, UPS_CLOSED, why);
}

const struct ups_tls ups_tls = {start, shake, cert_of, read_some, write_all, end};
