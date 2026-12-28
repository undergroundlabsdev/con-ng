/* SPDX-License-Identifier: GPL-2.0-only */
/* tlsx: see tlsx.h. */
#include "tlsx.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>

#include "lnk.h"
#include "safefile.h"

#define KEY_TYPE "ML-DSA-87"
#define GROUP "SecP384r1MLKEM1024"
#define SUITE "TLS_AES_256_GCM_SHA384"

/* OpenSSL's last error in a few words. */
static const char *said(void)
{
	unsigned long e = ERR_peek_last_error();
	const char *s = e != 0 ? ERR_reason_error_string(e) : NULL;
	return s != NULL ? s : "an OpenSSL error";
}

static int fail(char *err, size_t errlen, const char *text)
{
	snprintf(err, errlen, "%s", text);
	ERR_clear_error();
	return -1;
}

/* ---- names in a certificate ---- */

/* c's URIs "con-ng:KIND:ID": how many, the last one's ID in id (empty when it does not fit
 * or holds a NUL). */
static int ids(X509 *c, const char *kind, char id[TLSX_ID_MAX])
{
	char prefix[32];
	size_t pn = (size_t)snprintf(prefix, sizeof prefix, "con-ng:%s:", kind);
	GENERAL_NAMES *all = X509_get_ext_d2i(c, NID_subject_alt_name, NULL, NULL);
	int n = 0;
	id[0] = '\0';
	for (int i = 0; i < sk_GENERAL_NAME_num(all); i++) {
		const GENERAL_NAME *g = sk_GENERAL_NAME_value(all, i);
		if (g->type != GEN_URI)
			continue;
		const unsigned char *s = ASN1_STRING_get0_data(g->d.uniformResourceIdentifier);
		size_t len = (size_t)ASN1_STRING_length(g->d.uniformResourceIdentifier);
		if (len < pn || strncasecmp((const char *)s, prefix, 7) != 0 || memcmp(s + 7, prefix + 7, pn - 7) != 0)
			continue;
		n++;
		s += pn;
		len -= pn;
		id[0] = '\0';
		if (len < TLSX_ID_MAX && memchr(s, '\0', len) == NULL) {
			memcpy(id, s, len);
			id[len] = '\0';
		}
	}
	GENERAL_NAMES_free(all);
	return n;
}

void tlsx_unit_id(X509 *c, char id[TLSX_ID_MAX])
{
	ids(c, "unit", id);
}

static time_t when(const ASN1_TIME *t)
{
	struct tm tm;
	return t != NULL && ASN1_TIME_to_tm(t, &tm) == 1 ? timegm(&tm) : 0;
}

time_t tlsx_until(X509 *c)
{
	return when(X509_get0_notAfter(c));
}

time_t tlsx_from(X509 *c)
{
	return when(X509_get0_notBefore(c));
}

static void digest(X509 *c, char out[65])
{
	unsigned char d[EVP_MAX_MD_SIZE];
	unsigned n = 0;
	out[0] = '\0';
	if (X509_digest(c, EVP_sha256(), d, &n) != 1 || n != 32)
		return;
	for (unsigned i = 0; i < 32; i++)
		snprintf(out + 2 * i, 3, "%02x", d[i]);
}

void tlsx_fingerprint(X509 *c, char out[80])
{
	char h[65];
	digest(c, h);
	size_t w = 0;
	for (size_t i = 0; h[i] != '\0'; i++) {
		if (i > 0 && i % 4 == 0)
			out[w++] = ':';
		out[w++] = h[i];
	}
	out[w] = '\0';
}

/* ---- checking a certificate ---- */

static void host_error(X509 *leaf, const char *host, char *err, size_t errlen)
{
	struct buf b = {0};
	struct in6_addr a;
	bool ip = inet_pton(AF_INET, host, &a) == 1 || inet_pton(AF_INET6, host, &a) == 1;
	GENERAL_NAMES *all = X509_get_ext_d2i(leaf, NID_subject_alt_name, NULL, NULL);
	for (int i = 0; i < sk_GENERAL_NAME_num(all); i++) {
		const GENERAL_NAME *g = sk_GENERAL_NAME_value(all, i);
		char t[INET6_ADDRSTRLEN] = "";
		if (ip && g->type == GEN_IPADD) {
			int n = ASN1_STRING_length(g->d.iPAddress);
			if (n == 4 || n == 16)
				inet_ntop(n == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(g->d.iPAddress), t, sizeof t);
			buf_addf(&b, "%s%s", b.len > 0 ? ", " : "", t);
		} else if (!ip && g->type == GEN_DNS) {
			buf_addf(&b, "%s%.*s", b.len > 0 ? ", " : "", ASN1_STRING_length(g->d.dNSName),
				 (const char *)ASN1_STRING_get0_data(g->d.dNSName));
		}
	}
	GENERAL_NAMES_free(all);
	if (b.len == 0)
		snprintf(err, errlen, "mothership's certificate: x509: certificate is not valid for any names, but wanted to match %s", host);
	else
		snprintf(err, errlen, "mothership's certificate: x509: certificate is valid for %s, not %s", buf_str(&b), host);
	buf_free(&b);
}

/* leaf signed by ca, for purpose, at the time at. 0, or X509_V_ERR_... */
static int chain(X509 *leaf, X509 *ca, int purpose, time_t at)
{
	int rc = X509_V_ERR_OUT_OF_MEM;
	X509_STORE *store = X509_STORE_new();
	X509_STORE_CTX *c = X509_STORE_CTX_new();
	if (store != NULL && c != NULL && X509_STORE_add_cert(store, ca) == 1 &&
	    X509_STORE_CTX_init(c, store, leaf, NULL) == 1) {
		X509_VERIFY_PARAM *p = X509_STORE_CTX_get0_param(c);
		X509_VERIFY_PARAM_set_time(p, at);
		X509_VERIFY_PARAM_set_purpose(p, purpose);
		X509_VERIFY_PARAM_set_depth(p, 1);
		rc = X509_verify_cert(c) == 1 ? X509_V_OK : X509_STORE_CTX_get_error(c);
		if (rc == X509_V_OK && X509_STORE_CTX_get_num_untrusted(c) != 1)
			rc = X509_V_ERR_CERT_UNTRUSTED; /* leaf is the CA itself */
	}
	X509_STORE_CTX_free(c);
	X509_STORE_free(store);
	ERR_clear_error();
	return rc;
}

static const char *chain_said(int rc)
{
	switch (rc) {
	case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
	case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
	case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
	case X509_V_ERR_CERT_SIGNATURE_FAILURE:
	case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
	case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
	case X509_V_ERR_CERT_UNTRUSTED:
		return "certificate signed by unknown authority";
	}
	return X509_verify_cert_error_string(rc);
}

static bool for_server(X509 *leaf)
{
	EXTENDED_KEY_USAGE *u = X509_get_ext_d2i(leaf, NID_ext_key_usage, NULL, NULL);
	bool yes = false;
	for (int i = 0; i < sk_ASN1_OBJECT_num(u); i++)
		yes = yes || OBJ_obj2nid(sk_ASN1_OBJECT_value(u, i)) == NID_server_auth;
	EXTENDED_KEY_USAGE_free(u);
	return yes;
}

int tlsx_check(X509 *leaf, X509 *ca, const char *host, const char *pinned, time_t now,
	       char id[TLSX_ID_MAX], char *err, size_t errlen)
{
	id[0] = '\0';
	if (!for_server(leaf))
		return fail(err, errlen, "mothership's certificate is not for a server");
	char found[TLSX_ID_MAX];
	int n = ids(leaf, "mothership", found);
	if (n > 1 || (n == 1 && found[0] == '\0'))
		return fail(err, errlen, "mothership's certificate names more than one mothership, or an empty ID");
	int rc = chain(leaf, ca, X509_PURPOSE_SSL_SERVER, now);
	if (rc == X509_V_ERR_CERT_HAS_EXPIRED || rc == X509_V_ERR_CERT_NOT_YET_VALID) {
		char a[40], b[40];
		bool after = rc == X509_V_ERR_CERT_HAS_EXPIRED;
		snprintf(err, errlen, "clock: mothership's certificate is not valid at this unit's time (current time "
				      "%s is %s %s): set the unit's clock", lnk_time(now, a), after ? "after" : "before",
			 lnk_time(after ? tlsx_until(leaf) : tlsx_from(leaf), b));
		return -1;
	}
	if (rc != X509_V_OK) {
		snprintf(err, errlen, "mothership's certificate: x509: %s", chain_said(rc));
		return -1;
	}
	if (pinned[0] == '\0' && n == 0) {
		struct in6_addr a;
		bool ip = inet_pton(AF_INET, host, &a) == 1 || inet_pton(AF_INET6, host, &a) == 1;
		int ok = ip ? X509_check_ip_asc(leaf, host, 0)
			    : X509_check_host(leaf, host, strlen(host),
					      X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS, NULL);
		if (ok != 1 || host[0] == '\0') {
			host_error(leaf, host, err, errlen);
			return -1;
		}
	}
	if (pinned[0] != '\0' && strcmp(pinned, found) != 0) {
		if (n == 0)
			snprintf(err, errlen, "mothership's certificate names no mothership; this unit joined %s", pinned);
		else
			snprintf(err, errlen, "mothership's certificate names mothership %s; this unit joined %s", found, pinned);
		return -1;
	}
	strcpy(id, found);
	return 0;
}

int tlsx_issued(X509 *c, X509 *ca, EVP_PKEY *key, char *err, size_t errlen)
{
	char id[TLSX_ID_MAX];
	EVP_PKEY *pub = X509_get0_pubkey(c);
	if (pub == NULL || EVP_PKEY_eq(pub, key) != 1)
		return fail(err, errlen, "the certificate is not for this unit's key");
	tlsx_unit_id(c, id);
	if (id[0] == '\0')
		return fail(err, errlen, "the certificate has no unit id");
	time_t from = tlsx_from(c), until = tlsx_until(c);
	int rc = chain(c, ca, X509_PURPOSE_SSL_CLIENT, from + (until - from) / 2);
	if (rc == X509_V_OK)
		return 0;
	snprintf(err, errlen, "x509: %s", chain_said(rc));
	return -1;
}

/* ---- the connection ---- */

/* checkServer's part before checkMothership: the CA in the chain with the fingerprint. */
static X509 *chosen_ca(STACK_OF(X509) *sent, const char *want, char *err, size_t errlen)
{
	X509 *ca = NULL;
	for (int i = 1; i < sk_X509_num(sent) && ca == NULL; i++) {
		char h[65];
		digest(sk_X509_value(sent, i), h);
		if (h[0] != '\0' && strcmp(h, want) == 0)
			ca = sk_X509_value(sent, i);
	}
	if (ca == NULL) {
		fail(err, errlen, "mothership's CA does not have the fingerprint given: not joined "
				  "(check the fingerprint; if it is right, something stands between this unit and mothership)");
		return NULL;
	}
	if (X509_check_ca(ca) != 1 || !tlsx_key_ok(X509_get0_pubkey(ca))) {
		fail(err, errlen, "the certificate with that fingerprint is not an ML-DSA-87 CA");
		return NULL;
	}
	return ca;
}

/* In place of OpenSSL's own check of the chain: 1 lets the handshake go on. */
static int verify(X509_STORE_CTX *c, void *arg)
{
	(void)arg;
	SSL *ssl = X509_STORE_CTX_get_ex_data(c, SSL_get_ex_data_X509_STORE_CTX_idx());
	struct tlsx_peer *p = ssl != NULL ? SSL_get_app_data(ssl) : NULL;
	STACK_OF(X509) *sent = X509_STORE_CTX_get0_untrusted(c);
	X509 *leaf = X509_STORE_CTX_get0_cert(c);
	X509_STORE_CTX_set_error(c, X509_V_ERR_APPLICATION_VERIFICATION);
	if (p == NULL)
		return 0;
	p->ok = false;
	if (leaf == NULL) {
		fail(p->err, sizeof p->err, "mothership sent no certificate");
		return 0;
	}
	X509 *ca = p->ca;
	if (ca == NULL) {
		ca = chosen_ca(sent, p->fingerprint, p->err, sizeof p->err);
		if (ca == NULL)
			return 0;
	}
	if (tlsx_check(leaf, ca, p->host, p->pinned, p->now != 0 ? p->now : time(NULL), p->id, p->err,
		       sizeof p->err) != 0)
		return 0;
	if (p->ca == NULL) {
		X509_free(p->found_ca);
		X509_up_ref(ca);
		p->found_ca = ca;
	}
	p->ok = true;
	X509_STORE_CTX_set_error(c, X509_V_OK);
	return 1;
}

void tlsx_peer_free(struct tlsx_peer *p)
{
	X509_free(p->found_ca);
	p->found_ca = NULL;
}

SSL_CTX *tlsx_ctx(char *err, size_t errlen)
{
	SSL_CTX *c = SSL_CTX_new(TLS_client_method());
	if (c == NULL || SSL_CTX_set_min_proto_version(c, TLS1_3_VERSION) != 1 ||
	    SSL_CTX_set_max_proto_version(c, TLS1_3_VERSION) != 1 ||
	    SSL_CTX_set_ciphersuites(c, SUITE) != 1 || SSL_CTX_set1_groups_list(c, GROUP) != 1 ||
	    SSL_CTX_set1_sigalgs_list(c, "mldsa87") != 1) {
		snprintf(err, errlen, "TLS: %s", said());
		ERR_clear_error();
		SSL_CTX_free(c);
		return NULL;
	}
	SSL_CTX_set_options(c, SSL_OP_NO_TICKET | SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
	SSL_CTX_set_session_cache_mode(c, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
				    SSL_MODE_RELEASE_BUFFERS | SSL_MODE_AUTO_RETRY);
	SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_cert_verify_callback(c, verify, NULL);
	SSL_CTX_set_max_cert_list(c, 64 << 10);
	return c;
}

/* Go's CertificateRequest lists the algorithms a certificate may be signed with
 * (signature_algorithms_cert) without ML-DSA, though mothership's CA signs with nothing else.
 * Go's own client does not look at that list; OpenSSL does, and would send no certificate,
 * so the unit would not be known. No call turns this off. So that extension's type is made
 * one OpenSSL does not know, and passes over, before the message is taken apart. The
 * transcript has the message as it came by then: were that ever to change, the handshake
 * would fail, not go on. mothership judges the certificate itself.
 * tests/uplink/test_up_certreq.c fails if an update of OpenSSL breaks this. */
static void cert_request(int sent, int version, int type, const void *data, size_t n, SSL *ssl, void *arg)
{
	(void)version;
	(void)ssl;
	(void)arg;
	unsigned char *b = (unsigned char *)(uintptr_t)data;
	if (sent || type != SSL3_RT_HANDSHAKE || n < 5 || b[0] != SSL3_MT_CERTIFICATE_REQUEST)
		return;
	size_t at = 5 + (size_t)b[4] + 2; /* the header, the context, the extensions' length */
	while (at <= n && n - at >= 4) {
		if (b[at] == 0 && b[at + 1] == TLSEXT_TYPE_signature_algorithms_cert) {
			b[at] = 0xff; /* 0xff32: private use */
			return;
		}
		at += 4 + ((size_t)b[at + 2] << 8 | b[at + 3]);
	}
}

SSL *tlsx_new(SSL_CTX *ctx, int fd, struct tlsx_peer *p, X509 *cert, EVP_PKEY *key, char *err,
	      size_t errlen)
{
	struct in6_addr a;
	SSL *s = SSL_new(ctx);
	bool name = p->host[0] != '\0' && strpbrk(p->host, ":%") == NULL && inet_pton(AF_INET, p->host, &a) != 1;
	if (s == NULL || SSL_set_fd(s, fd) != 1 || SSL_set_app_data(s, p) != 1 ||
	    (name && SSL_set_tlsext_host_name(s, p->host) != 1) ||
	    (cert != NULL && (SSL_use_certificate(s, cert) != 1 || SSL_use_PrivateKey(s, key) != 1))) {
		snprintf(err, errlen, "TLS: %s", said());
		ERR_clear_error();
		SSL_free(s);
		return NULL;
	}
	SSL_set_msg_callback(s, cert_request);
	SSL_set_connect_state(s);
	return s;
}

int tlsx_agreed(SSL *ssl, const struct tlsx_peer *p, char *err, size_t errlen)
{
	const char *suite = SSL_get_cipher_name(ssl), *group = SSL_get0_group_name(ssl);
	X509 *leaf = SSL_get0_peer_certificate(ssl);
	if (SSL_version(ssl) != TLS1_3_VERSION)
		return fail(err, errlen, "link is not TLS 1.3");
	if (strcmp(suite, SUITE) != 0)
		return fail(err, errlen, "link suite is not " SUITE);
	if (group == NULL || strcasecmp(group, GROUP) != 0)
		return fail(err, errlen, "link key exchange group is not " GROUP);
	if (leaf == NULL || !tlsx_key_ok(X509_get0_pubkey(leaf)))
		return fail(err, errlen, "peer certificate key is not ML-DSA-87");
	if (!p->ok)
		return fail(err, errlen, "mothership's certificate was not verified");
	int nid;
	if (SSL_get_certificate(ssl) != NULL && SSL_get_signature_type_nid(ssl, &nid) != 1)
		return fail(err, errlen, "this unit's certificate was not sent: its OpenSSL found no use for it in mothership's request (a fault of this unit's software)");
	return 0;
}

bool tlsx_proved(SSL *ssl)
{
	char b[1];
	return SSL_get_peer_finished(ssl, b, sizeof b) > 0;
}

int tlsx_refusal(SSL *ssl)
{
	int alert = -1;
	char b[256];
	/* OpenSSL reads nothing of what comes after the handshake before its own part is sent:
	 * the rest of that goes nowhere */
	BIO *nowhere = BIO_new(BIO_s_null());
	ERR_clear_error();
	if (nowhere == NULL)
		return -1;
	SSL_set0_wbio(ssl, nowhere);
	if (SSL_do_handshake(ssl) == 1 && SSL_read(ssl, b, sizeof b) <= 0) {
		unsigned long last = ERR_peek_last_error();
		int reason = ERR_GET_LIB(last) == ERR_LIB_SSL ? ERR_GET_REASON(last) : 0;
		if (reason > SSL_AD_REASON_OFFSET && reason < SSL_AD_REASON_OFFSET + 256)
			alert = reason - SSL_AD_REASON_OFFSET;
	}
	ERR_clear_error();
	return alert;
}

void tlsx_why(SSL *ssl, int rc, int e, const struct tlsx_peer *p, int *alert, char *err, size_t errlen)
{
	int kind = SSL_get_error(ssl, rc);
	unsigned long last = ERR_peek_last_error();
	int reason = ERR_GET_LIB(last) == ERR_LIB_SSL ? ERR_GET_REASON(last) : 0;
	*alert = -1;
	if (p->err[0] != '\0' && !p->ok) {
		snprintf(err, errlen, "%s", p->err);
	} else if (reason > SSL_AD_REASON_OFFSET && reason < SSL_AD_REASON_OFFSET + 256) {
		*alert = reason - SSL_AD_REASON_OFFSET;
		snprintf(err, errlen, "refused by mothership: %s", SSL_alert_desc_string_long(*alert));
	} else if (kind == SSL_ERROR_ZERO_RETURN || reason == SSL_R_UNEXPECTED_EOF_WHILE_READING ||
		   (kind == SSL_ERROR_SYSCALL && e == 0)) {
		snprintf(err, errlen, "mothership closed the link");
	} else if (kind == SSL_ERROR_SYSCALL) {
		snprintf(err, errlen, "%s", safefile_errstr(e));
	} else {
		snprintf(err, errlen, "tls: %s", said());
	}
	ERR_clear_error();
}

/* ---- keys and certificates ---- */

EVP_PKEY *tlsx_key(void)
{
	return EVP_PKEY_Q_keygen(NULL, NULL, KEY_TYPE);
}

bool tlsx_key_ok(EVP_PKEY *k)
{
	return k != NULL && EVP_PKEY_is_a(k, KEY_TYPE) == 1;
}

static int taken(BIO *b, int ok, struct buf *out)
{
	char *p;
	long n = b != NULL && ok == 1 ? BIO_get_mem_data(b, &p) : 0;
	if (n > 0)
		buf_add(out, p, (size_t)n);
	BIO_free(b);
	ERR_clear_error();
	return n > 0 && !out->oom ? 0 : -1;
}

int tlsx_key_pem(EVP_PKEY *k, struct buf *out)
{
	BIO *b = BIO_new(BIO_s_secmem()); /* wiped when freed; the caller wipes out */
	return taken(b, b != NULL && PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL), out);
}

int tlsx_cert_pem(X509 *c, struct buf *out)
{
	BIO *b = BIO_new(BIO_s_mem());
	return taken(b, b != NULL && PEM_write_bio_X509(b, c), out);
}

static int no_passphrase(char *b, int n, int rw, void *arg)
{
	(void)b, (void)n, (void)rw, (void)arg;
	return -1;
}

EVP_PKEY *tlsx_key_read(const char *pem, size_t n, char *err, size_t errlen)
{
	BIO *b = BIO_new_mem_buf(pem, (int)n);
	EVP_PKEY *k = b != NULL ? PEM_read_bio_PrivateKey(b, NULL, no_passphrase, NULL) : NULL;
	BIO_free(b);
	if (k == NULL) {
		fail(err, errlen, "no PRIVATE KEY block");
	} else if (!tlsx_key_ok(k)) {
		EVP_PKEY_free(k);
		k = NULL;
		fail(err, errlen, "the key is not ML-DSA-87");
	}
	return k;
}

X509 *tlsx_cert_read(const char *pem, size_t n, char *err, size_t errlen)
{
	BIO *b = BIO_new_mem_buf(pem, (int)n);
	X509 *c = b != NULL ? PEM_read_bio_X509(b, NULL, no_passphrase, NULL) : NULL;
	BIO_free(b);
	if (c == NULL)
		fail(err, errlen, "no CERTIFICATE block");
	return c;
}

X509 *tlsx_cert_der(const unsigned char *der, size_t n)
{
	const unsigned char *p = der;
	X509 *c = der != NULL ? d2i_X509(NULL, &p, (long)n) : NULL;
	if (c != NULL && p != der + n) {
		X509_free(c);
		c = NULL;
	}
	ERR_clear_error();
	return c;
}

int tlsx_csr(EVP_PKEY *key, const char *name, struct buf *out)
{
	int rc = -1;
	unsigned char *der = NULL;
	X509_REQ *r = X509_REQ_new();
	X509_NAME *n = X509_NAME_new();
	if (r != NULL && n != NULL && X509_REQ_set_version(r, 0) == 1 &&
	    X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_UTF8, (const unsigned char *)name, -1, -1, 0) == 1 &&
	    X509_REQ_set_subject_name(r, n) == 1 && X509_REQ_set_pubkey(r, key) == 1 &&
	    X509_REQ_sign(r, key, NULL) > 0) {
		int len = i2d_X509_REQ(r, &der);
		if (len > 0) {
			buf_add(out, der, (size_t)len);
			rc = out->oom ? -1 : 0;
		}
	}
	OPENSSL_free(der);
	X509_NAME_free(n);
	X509_REQ_free(r);
	ERR_clear_error();
	return rc;
}

void tlsx_cn(X509 *c, char *out, size_t outlen)
{
	X509_NAME *n = X509_get_subject_name(c);
	unsigned char *s = NULL;
	int i = X509_NAME_get_index_by_NID(n, NID_commonName, -1), len = -1;
	out[0] = '\0';
	if (i >= 0)
		len = ASN1_STRING_to_UTF8(&s, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(n, i)));
	if (len >= 0 && (size_t)len < outlen && memchr(s, '\0', (size_t)len) == NULL) {
		memcpy(out, s, (size_t)len);
		out[len] = '\0';
	}
	if (len >= 0)
		OPENSSL_free(s);
	ERR_clear_error();
}

bool tlsx_db_signed(X509 *ca, const char *context, const unsigned char *data, size_t n, const unsigned char *sig, size_t siglen)
{
	EVP_PKEY *k = X509_get0_pubkey(ca);
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	const OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)(uintptr_t)context,
								  strlen(context)),
				OSSL_PARAM_construct_end()};
	bool ok = c != NULL && data != NULL && sig != NULL && tlsx_key_ok(k) &&
		  EVP_DigestVerifyInit_ex(c, NULL, NULL, NULL, NULL, k, p) == 1 &&
		  EVP_DigestVerify(c, sig, siglen, data, n) == 1;
	EVP_MD_CTX_free(c);
	ERR_clear_error();
	return ok;
}
