/* SPDX-License-Identifier: GPL-2.0-only */
#include "devssl.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct devssl {
	struct devssl_set set;
	SSL_CTX *ctx;
	SSL *ssl;
	BIO *in, *out;
	bool up;
	unsigned after;           /* the device's messages of TLS itself since it is up */
	time_t up_at;
	const char *code;
	char why[200];
	uint8_t *der;
	size_t derlen;
};

#define NEW_CIPHERS "ECDHE+AESGCM:DHE+AESGCM:ECDHE+AES:DHE+AES:AESGCM:AES:!aNULL:!eNULL:!PSK:!SRP:!CAMELLIA:!ARIA:!AESCCM"
#define OLD_CIPHERS "ALL:!aNULL:!eNULL:!EXPORT:!PSK:!SRP:!CHACHA20:!CAMELLIA:!ARIA:!AESCCM"
/* GnuTLS (most VNC servers) has the ones with SHA-1 only for elliptic curves. */
#define ANON_CIPHERS "ADH-AES256-GCM-SHA384:ADH-AES128-GCM-SHA256:ADH-AES256-SHA256:ADH-AES128-SHA256:" \
	"AECDH-AES256-SHA:AECDH-AES128-SHA:ADH-AES256-SHA:ADH-AES128-SHA"

static void failed(struct devssl *d, const char *code, const char *why)
{
	if (d->code) /* the first reason is the one */
		return;
	d->code = code;
	snprintf(d->why, sizeof d->why, "%s", why);
}

/* Once TLS is up a device has little to say in it: a ticket or two, and new keys now and then. Each
 * costs new keys here and an answer, so it may not go on without end. */
#define AFTER_MAX 1000

static time_t seconds(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec;
}

static void message(int write_p, int version, int type, const void *p, size_t n, SSL *ssl, void *arg)
{
	struct devssl *d = arg;
	(void)version, (void)p, (void)n, (void)ssl;
	if (d->up && !write_p && type == SSL3_RT_HANDSHAKE)
		d->after++;
}

static int check(X509_STORE_CTX *store, void *arg)
{
	struct devssl *d = arg;
	X509 *x = X509_STORE_CTX_get0_cert(store);
	unsigned char *der = NULL;
	int n = x ? i2d_X509(x, &der) : -1;
	if (n <= 0) {
		failed(d, "cert", "The device shows no certificate that can be read.");
		return 0;
	}
	if (d->set.look) {
		if (n <= 32 * 1024 && !d->der && (d->der = malloc((size_t)n))) {
			memcpy(d->der, der, (size_t)n);
			d->derlen = (size_t)n;
		} else {
			failed(d, "cert", "The device's certificate is too large.");
		}
		OPENSSL_free(der);
		return d->set.on && d->der; /* else that was all of the look */
	}
	unsigned char h[48];
	unsigned int hn = 0;
	char hex[97] = "";
	if (EVP_Digest(der, (size_t)n, h, &hn, EVP_sha384(), NULL) == 1 && hn == sizeof h)
		for (int i = 0; i < 48; i++)
			snprintf(hex + 2 * i, 3, "%02x", h[i]);
	OPENSSL_free(der);
	if (strlen(d->set.sha384) == 96 && strcmp(hex, d->set.sha384) == 0)
		return 1;
	char why[120];
	snprintf(why, sizeof why, "The device shows another certificate than the accepted one: SHA-384 %.32s...", hex);
	failed(d, "cert", why);
	return 0;
}

static int version_of(const char *v)
{
	static const struct { const char *name; int v; } t[] = {
		{ "ssl3", SSL3_VERSION }, { "1.0", TLS1_VERSION }, { "1.1", TLS1_1_VERSION }, { "1.2", TLS1_2_VERSION },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		if (strcmp(t[i].name, v) == 0)
			return t[i].v;
	return 0;
}

struct devssl *devssl_new(const struct devssl_set *s, char *err, size_t errlen)
{
	unsigned char r[1];
	struct devssl *d = calloc(1, sizeof *d);
	if (!d)
		goto bad;
	d->set = *s;
	OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
	if (RAND_bytes(r, 1) != 1 || !(d->ctx = SSL_CTX_new(TLS_client_method())))
		goto bad;
	int low = s->old ? TLS1_VERSION : TLS1_2_VERSION, high = s->old || s->anon ? TLS1_2_VERSION : TLS1_3_VERSION;
	if (s->old && s->ver[0] && !(low = high = version_of(s->ver)))
		goto bad;
	SSL_CTX_set_security_level(d->ctx, s->old || s->anon ? 0 : 2);
	if (SSL_CTX_set_min_proto_version(d->ctx, low) != 1 || SSL_CTX_set_max_proto_version(d->ctx, high) != 1 ||
	    SSL_CTX_set_cipher_list(d->ctx, s->anon ? ANON_CIPHERS : s->old ? OLD_CIPHERS : NEW_CIPHERS) != 1 ||
	    SSL_CTX_set_ciphersuites(d->ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256") != 1)
		goto bad;
	SSL_CTX_set_options(d->ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET | (s->old ? SSL_OP_LEGACY_SERVER_CONNECT : 0));
	SSL_CTX_set_mode(d->ctx, SSL_MODE_RELEASE_BUFFERS);
	SSL_CTX_set_verify(d->ctx, s->anon ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_cert_verify_callback(d->ctx, check, d);
	if (!(d->ssl = SSL_new(d->ctx)) || !(d->in = BIO_new(BIO_s_mem())) || !(d->out = BIO_new(BIO_s_mem())))
		goto bad;
	BIO_set_mem_eof_return(d->in, -1);
	SSL_set_bio(d->ssl, d->in, d->out);
	SSL_set_connect_state(d->ssl);
	SSL_set_msg_callback(d->ssl, message);
	SSL_set_msg_callback_arg(d->ssl, d);
	return d;
bad:
	snprintf(err, errlen, "con-ng could not make its TLS ready");
	devssl_free(d);
	return NULL;
}

void devssl_free(struct devssl *d)
{
	if (!d)
		return;
	SSL_free(d->ssl);
	SSL_CTX_free(d->ctx);
	free(d->der);
	free(d);
}

int devssl_in(struct devssl *d, const void *p, size_t n)
{
	return BIO_write(d->in, p, (int)n) == (int)n ? 0 : -1;
}

/* An anonymous way is really one, and its key exchange is large enough: at the level that has
 * these ciphers OpenSSL does not look at that any more. */
static bool exchange_ok(struct devssl *d)
{
	const SSL_CIPHER *c = SSL_get_current_cipher(d->ssl);
	if (!c || (d->set.anon ? SSL_CIPHER_get_auth_nid(c) != NID_auth_null || SSL_get0_peer_certificate(d->ssl)
			       : SSL_CIPHER_get_auth_nid(c) == NID_auth_null)) {
		failed(d, "tls", "The device's TLS is not of the accepted kind.");
		return false;
	}
	EVP_PKEY *k = NULL;
	if (SSL_version(d->ssl) == TLS1_3_VERSION || SSL_get_peer_tmp_key(d->ssl, &k) != 1)
		return !d->set.anon || (failed(d, "tls", "The device's TLS is not of the accepted kind."), false);
	int bits = EVP_PKEY_get_bits(k), kind = EVP_PKEY_get_base_id(k);
	EVP_PKEY_free(k);
	bool ok = kind == EVP_PKEY_DH ? bits >= (d->set.old ? 1024 : 2048) : bits >= 253; /* X25519 says 253 */
	if (!ok)
		failed(d, "tls", kind == EVP_PKEY_DH && !d->set.old ? "The device's key exchange is too weak. \"Old encryption\" may allow it."
								    : "The device's key exchange is too weak.");
	return ok;
}

int devssl_shake(struct devssl *d)
{
	if (d->up)
		return 1;
	ERR_clear_error();
	int r = SSL_do_handshake(d->ssl);
	if (r == 1)
		return exchange_ok(d) ? (d->up_at = seconds(), d->up = true, 1) : -1;
	if (d->set.look && !d->set.on && d->der)
		return 1;
	int e = SSL_get_error(d->ssl, r);
	if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
		return 0;
	char why[160];
	const char *reason = ERR_reason_error_string(ERR_peek_last_error());
	snprintf(why, sizeof why, "The device's TLS and con-ng's do not fit (%s).%s", reason ? reason : "broken off",
		 d->set.old ? "" : " \"Old encryption\" may.");
	failed(d, "tls", why);
	return -1;
}

ssize_t devssl_read(struct devssl *d, void *p, size_t n)
{
	ERR_clear_error();
	int r = SSL_read(d->ssl, p, (int)n);
	if (d->after > AFTER_MAX && d->after - AFTER_MAX > (unsigned)(seconds() - d->up_at)) { /* one a second beyond that */
		failed(d, "device", "The device asks for new keys again and again.");
		return -2;
	}
	if (r > 0)
		return r;
	int e = SSL_get_error(d->ssl, r);
	return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : e == SSL_ERROR_ZERO_RETURN ? -1 : -2;
}

int devssl_write(struct devssl *d, const void *p, size_t n)
{
	ERR_clear_error();
	return !n || SSL_write(d->ssl, p, (int)n) == (int)n ? 0 : -1;
}

void devssl_close(struct devssl *d)
{
	if (d->up)
		SSL_shutdown(d->ssl);
}

size_t devssl_out(struct devssl *d, void *p, size_t n)
{
	int r = BIO_read(d->out, p, (int)n);
	return r > 0 ? (size_t)r : 0;
}

size_t devssl_waiting(const struct devssl *d)
{
	return BIO_ctrl_pending(d->out);
}

const char *devssl_version(const struct devssl *d)
{
	switch (SSL_version(d->ssl)) {
	case SSL3_VERSION: return "ssl3";
	case TLS1_VERSION: return "1.0";
	case TLS1_1_VERSION: return "1.1";
	case TLS1_2_VERSION: return "1.2";
	case TLS1_3_VERSION: return "1.3";
	}
	return "";
}

const char *devssl_code(const struct devssl *d)
{
	return d->code ? d->code : "tls";
}

const char *devssl_why(const struct devssl *d)
{
	return d->why;
}

size_t devssl_key(const struct devssl *d, uint8_t *p, size_t max)
{
	X509 *x = SSL_get0_peer_certificate(d->ssl);
	const ASN1_BIT_STRING *k = x ? X509_get0_pubkey_bitstr(x) : NULL;
	int n = k ? ASN1_STRING_length(k) : 0;
	if (n <= 0 || (size_t)n > max)
		return 0;
	memcpy(p, ASN1_STRING_get0_data(k), (size_t)n);
	return (size_t)n;
}

const uint8_t *devssl_cert(const struct devssl *d, size_t *len)
{
	*len = d->derlen;
	return d->der;
}
