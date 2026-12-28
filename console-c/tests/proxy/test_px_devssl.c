/* SPDX-License-Identifier: GPL-2.0-only */
/* TLS with a device that this test plays, all in memory. */
#include "t.h"
#include "devssl.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

static EVP_PKEY *key;
static X509 *cert;
static char sha[97];

static void make_cert(int rsa_bits)
{
	key = rsa_bits ? EVP_RSA_gen((unsigned)rsa_bits) : EVP_EC_gen("P-384");
	cert = X509_new();
	ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
	X509_gmtime_adj(X509_getm_notBefore(cert), -100000); /* and it has ended: nobody looks at that */
	X509_gmtime_adj(X509_getm_notAfter(cert), -1000);
	X509_set_pubkey(cert, key);
	X509_sign(cert, key, rsa_bits && rsa_bits < 2048 ? EVP_sha1() : EVP_sha384());
	unsigned char *der = NULL, h[48];
	int n = i2d_X509(cert, &der);
	EVP_Digest(der, (size_t)n, h, NULL, EVP_sha384(), NULL);
	for (int i = 0; i < 48; i++)
		snprintf(sha + 2 * i, 3, "%02x", h[i]);
	OPENSSL_free(der);
}

struct side {
	SSL *ssl;
	BIO *in, *out;
	uint8_t first[600]; /* con-ng's first message */
	size_t firstlen;
};

/* A device: its ciphers, versions and DH size (0: elliptic curves only). */
static struct side device(const char *ciphers, int low, int high, int dh, bool with_cert)
{
	SSL_CTX *c = SSL_CTX_new(TLS_server_method());
	struct side s = { 0 };
	SSL_CTX_set_security_level(c, 0);
	SSL_CTX_set_min_proto_version(c, low);
	SSL_CTX_set_max_proto_version(c, high);
	CHECK_INT(SSL_CTX_set_cipher_list(c, ciphers), 1);
	if (with_cert) {
		CHECK_INT(SSL_CTX_use_certificate(c, cert), 1);
		CHECK_INT(SSL_CTX_use_PrivateKey(c, key), 1);
	}
	if (dh) {
		/* (known primes: to look for one of 1024 bits takes an emulated ARM up to minutes) */
		EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
		EVP_PKEY *p = NULL;
		if (dh == 2048) {
			EVP_PKEY_keygen_init(g);
			EVP_PKEY_CTX_set_group_name(g, "ffdhe2048");
			CHECK_INT(EVP_PKEY_generate(g, &p), 1);
		} else {
			BIGNUM *prime = BN_get_rfc2409_prime_1024(NULL), *two = BN_new();
			OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
			CHECK_INT(dh, 1024);
			BN_set_word(two, 2);
			OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_P, prime);
			OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_FFC_G, two);
			OSSL_PARAM *of = OSSL_PARAM_BLD_to_param(b);
			EVP_PKEY_fromdata_init(g);
			CHECK_INT(EVP_PKEY_fromdata(g, &p, EVP_PKEY_KEY_PARAMETERS, of), 1);
			OSSL_PARAM_free(of);
			OSSL_PARAM_BLD_free(b);
			BN_free(prime);
			BN_free(two);
		}
		if (SSL_CTX_set0_tmp_dh_pkey(c, p) != 1) {
			ERR_print_errors_fp(stdout);
			CHECK(!"the device's DH");
		}
		EVP_PKEY_CTX_free(g);
	}
	s.ssl = SSL_new(c);
	SSL_CTX_free(c);
	SSL_set_bio(s.ssl, s.in = BIO_new(BIO_s_mem()), s.out = BIO_new(BIO_s_mem()));
	SSL_set_accept_state(s.ssl);
	return s;
}

/* Bytes to and fro until one side is done or has failed: con-ng's result. */
static int shake(struct devssl *d, struct side *s)
{
	uint8_t b[4096];
	int r = 0;
	for (int i = 0; i < 20 && r == 0; i++) {
		r = devssl_shake(d);
		size_t n;
		while ((n = devssl_out(d, b, sizeof b)) > 0) {
			if (!s->firstlen)
				memcpy(s->first, b, s->firstlen = n < sizeof s->first ? n : sizeof s->first);
			BIO_write(s->in, b, (int)n);
		}
		SSL_do_handshake(s->ssl);
		int k;
		while ((k = BIO_read(s->out, b, sizeof b)) > 0)
			devssl_in(d, b, (size_t)k);
	}
	return r;
}

/* The ciphers in a first message: an anonymous one, another one. */
static void look_at(const struct side *s, bool *anon, bool *others)
{
	const uint8_t *p = s->first + 5 + 4 + 2 + 32;
	p += 1 + *p;
	size_t n = (size_t)p[0] << 8 | p[1];
	*anon = *others = false;
	for (size_t i = 0; i < n; i += 2) {
		unsigned c = (unsigned)p[2 + i] << 8 | p[3 + i];
		if (c == 0xff) /* a sign, no cipher */
			continue;
		CHECK(c != 0xcca8 && c != 0xcca9 && c != 0xccaa && c != 0x1303); /* ChaCha20 */
		bool a = c == 0x34 || c == 0x3a || c == 0x6c || c == 0x6d || c == 0xa6 || c == 0xa7 || (c >= 0xc015 && c <= 0xc019) || c == 0x18 || c == 0x1b;
		*anon |= a;
		*others |= !a;
	}
}

static struct devssl *ours(struct devssl_set set)
{
	char err[100];
	struct devssl *d = devssl_new(&set, err, sizeof err);
	CHECK(d != NULL);
	return d;
}

static struct devssl_set with_sha(bool old, const char *ver)
{
	struct devssl_set s = { .old = old };
	snprintf(s.ver, sizeof s.ver, "%s", ver);
	memcpy(s.sha384, sha, sizeof sha);
	return s;
}

TEST(the_accepted_certificate)
{
	make_cert(0);
	struct devssl *d = ours(with_sha(false, ""));
	struct side s = device("ALL", TLS1_2_VERSION, TLS1_3_VERSION, 0, true);
	CHECK_INT(shake(d, &s), 1);
	CHECK_STR(devssl_version(d), "1.3");
	bool anon, others;
	look_at(&s, &anon, &others);
	CHECK(!anon && others);
	/* bytes both ways, and the end of it */
	uint8_t b[4096];
	CHECK_INT(devssl_write(d, "login", 5), 0);
	size_t n = devssl_out(d, b, sizeof b);
	BIO_write(s.in, b, (int)n);
	CHECK_INT(SSL_read(s.ssl, b, sizeof b), 5);
	SSL_write(s.ssl, "picture", 7);
	int k = BIO_read(s.out, b, sizeof b);
	devssl_in(d, b, (size_t)k);
	CHECK_INT(devssl_read(d, b, sizeof b), 7);
	CHECK_INT(devssl_read(d, b, sizeof b), 0);
	SSL_shutdown(s.ssl);
	k = BIO_read(s.out, b, sizeof b);
	devssl_in(d, b, (size_t)k);
	CHECK_INT(devssl_read(d, b, sizeof b), -1);
	SSL_free(s.ssl);
	devssl_free(d);
}

TEST(another_certificate)
{
	make_cert(0);
	struct devssl_set set = with_sha(false, "");
	set.sha384[5] ^= 1;
	for (int v = TLS1_2_VERSION; v <= TLS1_3_VERSION; v++) {
		struct devssl *d = ours(set);
		struct side s = device("ALL", v, v, 0, true);
		CHECK_INT(shake(d, &s), -1);
		CHECK_STR(devssl_code(d), "cert");
		char why[120];
		set.sha384[5] ^= 1;
		snprintf(why, sizeof why, "The device shows another certificate than the accepted one: SHA-384 %.32s...", set.sha384);
		set.sha384[5] ^= 1;
		CHECK_STR(devssl_why(d), why);
		CHECK(devssl_write(d, "x", 1) < 0);
		SSL_free(s.ssl);
		devssl_free(d);
	}
	set.sha384[0] = 0; /* nothing accepted is not everything accepted */
	struct devssl *d = ours(set);
	struct side s = device("ALL", TLS1_3_VERSION, TLS1_3_VERSION, 0, true);
	CHECK_INT(shake(d, &s), -1);
	SSL_free(s.ssl);
	devssl_free(d);
}

TEST(the_look_keeps_the_certificate)
{
	make_cert(0);
	struct devssl *d = ours((struct devssl_set){ .look = true });
	struct side s = device("ALL", TLS1_2_VERSION, TLS1_3_VERSION, 0, true);
	CHECK_INT(shake(d, &s), 1);
	size_t n;
	const uint8_t *der = devssl_cert(d, &n);
	X509 *x = d2i_X509(NULL, &der, (long)n);
	CHECK(x && X509_cmp(x, cert) == 0);
	X509_free(x);
	CHECK_STR(devssl_version(d), "1.3");
	bool anon, others;
	look_at(&s, &anon, &others);
	CHECK(!anon);
	SSL_free(s.ssl);
	devssl_free(d);
}

TEST(anonymous)
{
	static const struct { const char *ciphers; int dh; bool old; int want; } t[] = {
		{ "ADH:AECDH", 2048, false, 1 }, { "AECDH", 0, false, 1 }, { "ADH", 1024, false, -1 }, { "ADH", 1024, true, 1 },
	};
	make_cert(0);
	for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
		struct devssl *d = ours((struct devssl_set){ .anon = true, .old = t[i].old });
		struct side s = device(t[i].ciphers, TLS1_VERSION, TLS1_3_VERSION, t[i].dh, false);
		CHECK_INT(shake(d, &s), t[i].want);
		if (t[i].want < 0)
			CHECK_STR(devssl_code(d), "tls");
		else
			CHECK_STR(devssl_version(d), "1.2");
		bool anon, others;
		look_at(&s, &anon, &others);
		CHECK(anon && !others);
		SSL_free(s.ssl);
		devssl_free(d);
	}
	/* (768 bits: OpenSSL makes no such device; the rule is exchange_ok's) */
	/* a device with a certificate where none was accepted, and the other way round */
	struct devssl *d = ours((struct devssl_set){ .anon = true });
	struct side s = device("ALL:!aNULL", TLS1_2_VERSION, TLS1_3_VERSION, 0, true);
	CHECK(shake(d, &s) != 1);
	SSL_free(s.ssl);
	devssl_free(d);
	d = ours(with_sha(true, ""));
	s = device("ADH:AECDH", TLS1_2_VERSION, TLS1_2_VERSION, 2048, false);
	CHECK(shake(d, &s) != 1);
	SSL_free(s.ssl);
	devssl_free(d);
}

TEST(old_ones)
{
	make_cert(1024);
	/* 1024 bits and TLS 1.0: only as "old", and then only by the accepted version */
	struct devssl *d = ours(with_sha(false, ""));
	struct side s = device("ALL", TLS1_VERSION, TLS1_VERSION, 0, true);
	CHECK(shake(d, &s) != 1);
	SSL_free(s.ssl);
	devssl_free(d);
	d = ours(with_sha(true, "1.0"));
	s = device("ALL", TLS1_VERSION, TLS1_2_VERSION, 0, true);
	CHECK_INT(shake(d, &s), 1);
	CHECK_STR(devssl_version(d), "1.0");
	SSL_free(s.ssl);
	devssl_free(d);
	d = ours(with_sha(true, "1.2"));
	s = device("ALL", TLS1_VERSION, TLS1_1_VERSION, 0, true);
	CHECK(shake(d, &s) != 1);
	SSL_free(s.ssl);
	devssl_free(d);
}
