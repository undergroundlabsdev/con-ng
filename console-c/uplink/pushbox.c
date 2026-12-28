/* SPDX-License-Identifier: GPL-2.0-only */
/* pushbox: see pushbox.h. */
#include "pushbox.h"

#include <errno.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "safefile.h"
#include "tlsx.h"

#define CONTEXT "con-ng users-db v1"
#define KEM "ML-KEM-1024"

/* The block, numbers big-endian. */
enum {
	KEY_AT = 16,
	GEN_AT = 64,
	EPOCH_AT = 72,
	RUN_AT = 80,
	POS_AT = 96,
	KEM_AT = 104,
	KEM_LEN = 1568,
	NONCE_AT = KEM_AT + KEM_LEN,
	NONCE = 12,
	BOX_AT = NONCE_AT + NONCE,
	TAG = 16,
	SIG = 4627,
	SECRET = 32,
	CERT_MAX = 32 << 10,
};
_Static_assert(BOX_AT + TAG + SIG == PUSHBOX_OVERHEAD, "the block's overhead");
_Static_assert(KEM_AT - GEN_AT == PUSHBOX_PLACE, "a list's place");

static const unsigned char magic[KEY_AT] = "con-ng users 1\0";

/* The key pair of a seed. */
static EVP_PKEY *pair(const unsigned char *seed)
{
	EVP_PKEY *k = NULL;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, KEM, NULL);
	OSSL_PARAM p[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)(uintptr_t)seed, PUSHBOX_SEED),
			  OSSL_PARAM_construct_end()};
	if (c == NULL || EVP_PKEY_fromdata_init(c) != 1 || EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) != 1)
		k = NULL;
	EVP_PKEY_CTX_free(c);
	return k;
}

static int public_of(EVP_PKEY *k, unsigned char public[PUSHBOX_PUBLIC])
{
	size_t n = 0;
	return EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, public, PUSHBOX_PUBLIC, &n) == 1 && n == PUSHBOX_PUBLIC ? 0 : -1;
}

int pushbox_new(unsigned char seed[PUSHBOX_SEED], unsigned char public[PUSHBOX_PUBLIC])
{
	EVP_PKEY *k = RAND_priv_bytes(seed, PUSHBOX_SEED) == 1 ? pair(seed) : NULL;
	int rc = k != NULL ? public_of(k, public) : -1;
	EVP_PKEY_free(k);
	ERR_clear_error();
	return rc;
}

/* The generation, the epoch, then the position; the run has no order. Big-endian numbers compare as
 * their bytes do. */
static bool newer(const unsigned char *a, const unsigned char *b)
{
	int d = memcmp(a, b, RUN_AT - GEN_AT);
	return d != 0 ? d > 0 : memcmp(a + (POS_AT - GEN_AT), b + (POS_AT - GEN_AT), 8) > 0;
}

/* The box's key: from the KEM's secret, bound to all that stands before the nonce. */
static int box_key(const unsigned char *secret, const unsigned char *block, unsigned char key[32])
{
	EVP_KDF *f = EVP_KDF_fetch(NULL, "HKDF", NULL);
	EVP_KDF_CTX *c = f != NULL ? EVP_KDF_CTX_new(f) : NULL;
	char hash[] = "SHA384", salt[] = CONTEXT;
	OSSL_PARAM p[] = {OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, hash, 0),
			  OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)(uintptr_t)secret, SECRET),
			  OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof salt - 1),
			  OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)(uintptr_t)block, NONCE_AT),
			  OSSL_PARAM_construct_end()};
	int rc = c != NULL && EVP_KDF_derive(c, key, 32, p) == 1 ? 0 : -1;
	EVP_KDF_CTX_free(c);
	EVP_KDF_free(f);
	return rc;
}

/* The box of len bytes at BOX_AT, decrypted where it stands; its tag follows it. */
static int unbox(const unsigned char *key, unsigned char *block, int len)
{
	unsigned char rest[16];
	int n = 0, last = 0, aad = 0;
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int ok = c != NULL && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, block + NONCE_AT) == 1 &&
		 EVP_DecryptUpdate(c, NULL, &aad, block, NONCE_AT) == 1 &&
		 (len == 0 || EVP_DecryptUpdate(c, block + BOX_AT, &n, block + BOX_AT, len) == 1) && n == len &&
		 EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, TAG, block + BOX_AT + len) == 1 &&
		 EVP_DecryptFinal_ex(c, rest, &last) == 1 && last == 0;
	EVP_CIPHER_CTX_free(c);
	return ok ? 0 : -1;
}

static const char *open_with(X509 *ca, EVP_PKEY *k, unsigned char *block, size_t n, const unsigned char *place)
{
	unsigned char public[PUSHBOX_PUBLIC], hash[48], secret[SECRET], key[32];
	size_t secretlen = sizeof secret;
	if (public_of(k, public) != 0 || EVP_Digest(public, sizeof public, hash, NULL, EVP_sha384(), NULL) != 1)
		return "the unit's key: an OpenSSL error";
	if (memcmp(hash, block + KEY_AT, sizeof hash) != 0)
		return "made for another key";
	if (place != NULL && !newer(block + GEN_AT, place))
		return "older than the list in use";
	if (!tlsx_db_signed(ca, CONTEXT, block, n - SIG, block + n - SIG, SIG))
		return "bad signature";
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
	bool ok = c != NULL && EVP_PKEY_decapsulate_init(c, NULL) == 1 &&
		  EVP_PKEY_decapsulate(c, secret, &secretlen, block + KEM_AT, KEM_LEN) == 1 && secretlen == SECRET &&
		  box_key(secret, block, key) == 0 && unbox(key, block, (int)(n - PUSHBOX_OVERHEAD)) == 0;
	EVP_PKEY_CTX_free(c);
	OPENSSL_cleanse(secret, sizeof secret);
	OPENSSL_cleanse(key, sizeof key);
	return ok ? NULL : "cannot be decrypted";
}

const char *pushbox_open(X509 *ca, const unsigned char *seed, size_t seedlen, unsigned char *block, size_t n,
			 const unsigned char *place, unsigned char **list, size_t *listlen)
{
	if (n < PUSHBOX_OVERHEAD || n > PUSHBOX_LIST_MAX + PUSHBOX_OVERHEAD)
		return "not a list of users: its length";
	if (memcmp(block, magic, sizeof magic) != 0)
		return "not a list of users that this version knows";
	if (seedlen != PUSHBOX_SEED)
		return "the unit's key: mlkem: invalid seed length";
	EVP_PKEY *k = pair(seed);
	const char *why = k != NULL ? open_with(ca, k, block, n, place) : "the unit's key: an OpenSSL error";
	EVP_PKEY_free(k);
	ERR_clear_error();
	if (why == NULL) {
		*list = block + BOX_AT;
		*listlen = n - PUSHBOX_OVERHEAD;
	}
	return why;
}

/* ---- the helpers ---- */

static int fail(char *err, size_t errlen, const char *text)
{
	snprintf(err, errlen, "%s", text);
	return -1;
}

static int put(int fd, const void *data, size_t n, char *err, size_t errlen)
{
	for (const unsigned char *p = data; n > 0;) {
		ssize_t w = write(fd, p, n);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return fail(err, errlen, w < 0 ? safefile_errstr(errno) : "nothing written");
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

static int get(int fd, unsigned char *p, size_t n, char *err, size_t errlen)
{
	while (n > 0) {
		ssize_t r = read(fd, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			snprintf(err, errlen, "the question ends early: %s", r < 0 ? safefile_errstr(errno) : "EOF");
			return -1;
		}
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

struct part {
	unsigned char *p;
	size_t n;
};

/* One part of the question: its length in four bytes, then so many. */
static int get_part(int fd, size_t most, struct part *part, char *err, size_t errlen)
{
	unsigned char b[4];
	if (get(fd, b, sizeof b, err, errlen) != 0)
		return -1;
	size_t n = (size_t)b[0] << 24 | (size_t)b[1] << 16 | (size_t)b[2] << 8 | b[3];
	if (n > most) {
		snprintf(err, errlen, "a part of %zu bytes, at most %zu", n, most);
		return -1;
	}
	if ((part->p = malloc(n + 1)) == NULL)
		return fail(err, errlen, "out of memory");
	part->n = n;
	return get(fd, part->p, n, err, errlen);
}

int pushbox_help_new(int out, char *err, size_t errlen)
{
	unsigned char pair[PUSHBOX_SEED + PUSHBOX_PUBLIC];
	int rc = pushbox_new(pair, pair + PUSHBOX_SEED) == 0 ? put(out, pair, sizeof pair, err, errlen)
							       : fail(err, errlen, "no key could be made");
	OPENSSL_cleanse(pair, sizeof pair);
	return rc;
}

static int answer(struct part q[4], int out, char *err, size_t errlen)
{
	const unsigned char *der = q[0].p;
	X509 *ca = d2i_X509(NULL, &der, (long)q[0].n);
	ERR_clear_error();
	if (ca == NULL || der != q[0].p + q[0].n) {
		X509_free(ca);
		return fail(err, errlen, "the CA's certificate cannot be read");
	}
	if (q[2].n != 0 && q[2].n != PUSHBOX_PLACE) {
		X509_free(ca);
		snprintf(err, errlen, "a place of %zu bytes", q[2].n);
		return -1;
	}
	unsigned char *list = NULL;
	size_t n = 0;
	const char *why = pushbox_open(ca, q[1].p, q[1].n, q[3].p, q[3].n, q[2].n != 0 ? q[2].p : NULL, &list, &n);
	X509_free(ca);
	if (why != NULL) {
		char line[120];
		int len = snprintf(line, sizeof line, "refused: %s\n", why);
		return put(out, line, (size_t)len, err, errlen);
	}
	return put(out, "ok\n", 3, err, errlen) != 0 ? -1 : put(out, list, n, err, errlen);
}

int pushbox_help_open(int in, int out, char *err, size_t errlen)
{
	static const size_t most[4] = {CERT_MAX, PUSHBOX_SEED, PUSHBOX_PLACE, PUSHBOX_LIST_MAX + PUSHBOX_OVERHEAD};
	struct part q[4] = {{0}};
	int rc = 0;
	for (int i = 0; i < 4 && rc == 0; i++)
		rc = get_part(in, most[i], &q[i], err, errlen);
	if (rc == 0)
		rc = answer(q, out, err, errlen);
	for (int i = 0; i < 4; i++) { /* the seed and the list, wherever they were */
		if (q[i].p != NULL)
			OPENSSL_cleanse(q[i].p, q[i].n);
		free(q[i].p);
	}
	return rc;
}
