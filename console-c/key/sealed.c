/* SPDX-License-Identifier: GPL-2.0-only */
#include "sealed.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PREFIX "con-ng:1:"
#define NONCE 12
#define TAG 16
#define MAX_LEN (8u << 20)        /* no stored value comes near it; sums below stay small */

void key_number_text(const unsigned char number[8], char out[KEY_NUMBER_TEXT])
{
	for (int i = 0; i < 8; i++)
		snprintf(out + 2 * i, 3, "%02x", number[i]);
}

int key_settings(const struct key *master, struct key *out)
{
	static const unsigned char salt[] = "con-ng master key 1";
	char num[KEY_NUMBER_TEXT], info[64];
	key_number_text(master->number, num);
	int n = snprintf(info, sizeof info, "console settings %s", num);
	memcpy(out->number, master->number, 8);
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
	size_t len = sizeof out->secret;
	int ok = c != NULL && EVP_PKEY_derive_init(c) > 0 &&
		 EVP_PKEY_CTX_set_hkdf_md(c, EVP_sha384()) > 0 &&
		 EVP_PKEY_CTX_set1_hkdf_salt(c, salt, sizeof salt - 1) > 0 &&
		 EVP_PKEY_CTX_set1_hkdf_key(c, master->secret, sizeof master->secret) > 0 &&
		 EVP_PKEY_CTX_add1_hkdf_info(c, (unsigned char *)info, n) > 0 &&
		 EVP_PKEY_derive(c, out->secret, &len) > 0 && len == sizeof out->secret;
	EVP_PKEY_CTX_free(c);
	return ok ? 0 : -1;
}

/* One text of the additional data, its length first. */
static int bound_text(EVP_CIPHER_CTX *c, const char *t)
{
	size_t n = strlen(t);
	if (n > MAX_LEN)
		return 0;
	unsigned char len[4] = { (unsigned char)(n >> 24), (unsigned char)(n >> 16),
				 (unsigned char)(n >> 8), (unsigned char)n };
	int out;
	return EVP_CipherUpdate(c, NULL, &out, len, 4) &&
	       (n == 0 || EVP_CipherUpdate(c, NULL, &out, (const unsigned char *)t, (int)n));
}

static EVP_CIPHER_CTX *begin(const struct key *k, int enc, const unsigned char *nonce,
			     const char *kind, const char *const *bind, size_t nbind)
{
	char num[KEY_NUMBER_TEXT];
	key_number_text(k->number, num);
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int ok = c != NULL && EVP_CipherInit_ex(c, EVP_aes_256_gcm(), NULL, k->secret, nonce, enc) &&
		 bound_text(c, "con-ng sealed 1") && bound_text(c, num) &&
		 bound_text(c, kind);
	for (size_t i = 0; ok && i < nbind; i++)
		ok = bound_text(c, bind[i]);
	if (ok)
		return c;
	EVP_CIPHER_CTX_free(c);
	return NULL;
}

char *sealed_seal(const struct key *k, const char *kind, const char *const *bind, size_t nbind,
		  const void *plain, size_t len, const unsigned char *nonce)
{
	if (len > MAX_LEN)
		return NULL;
	size_t raw = NONCE + len + TAG, text = sizeof PREFIX - 1 + 17;
	unsigned char *b = malloc(raw);
	char *out = malloc(text + (raw + 2) / 3 * 4 + 1);
	EVP_CIPHER_CTX *c = NULL;
	int n = 0, m = 0, ok = 0;
	if (b != NULL && out != NULL) {
		if (nonce != NULL)
			memcpy(b, nonce, NONCE);
		if (nonce != NULL || RAND_bytes(b, NONCE) == 1)
			c = begin(k, 1, b, kind, bind, nbind);
	}
	if (c != NULL)
		ok = (len == 0 || EVP_CipherUpdate(c, b + NONCE, &n, plain, (int)len)) &&
		     EVP_CipherFinal_ex(c, b + NONCE + n, &m) && (size_t)(n + m) == len &&
		     EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, TAG, b + NONCE + len);
	EVP_CIPHER_CTX_free(c);
	if (ok) {
		char num[KEY_NUMBER_TEXT];
		key_number_text(k->number, num);
		snprintf(out, text + 1, PREFIX "%s:", num);
		EVP_EncodeBlock((unsigned char *)out + text, b, (int)raw);
	} else {
		free(out);
		out = NULL;
	}
	free(b);
	return out;
}

static int hexval(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* "con-ng:1:" and 16 lower-case hex digits and ":" at s (n bytes). */
static int head(const char *s, size_t n, unsigned char number[8])
{
	size_t p = sizeof PREFIX - 1;
	if (n < p + 17 || memcmp(s, PREFIX, p) != 0 || s[p + 16] != ':')
		return 0;
	for (int i = 0; i < 8; i++) {
		int a = hexval(s[p + 2 * i]), b = hexval(s[p + 2 * i + 1]);
		if (a < 0 || b < 0)
			return 0;
		number[i] = (unsigned char)(a << 4 | b);
	}
	return 1;
}

static int b64val(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* Strict: padded, nothing else in it, the unused bits 0 (EVP_DecodeBlock takes more). */
static long b64_strict(const char *s, size_t n, unsigned char *out)
{
	size_t pad = 0, o = 0;
	if (n % 4 != 0)
		return -1;
	while (pad < 2 && pad < n && s[n - 1 - pad] == '=')
		pad++;
	uint32_t acc = 0;
	for (size_t i = 0; i < n; i++) {
		int v = i >= n - pad ? 0 : b64val(s[i]);
		if (v < 0)
			return -1;
		acc = acc << 6 | (uint32_t)v;
		if (i % 4 != 3)
			continue;
		size_t take = i == n - 1 ? 3 - pad : 3;
		if ((take < 3 && (acc & 0xff) != 0) || (take < 2 && (acc & 0xff00) != 0))
			return -1;
		for (size_t j = 0; j < take; j++)
			out[o++] = (unsigned char)(acc >> (16 - 8 * j));
		acc = 0;
	}
	return (long)o;
}

int sealed_open(const struct key *keys, size_t nkeys, const char *kind, const char *const *bind,
		size_t nbind, const char *sealed, unsigned char **plain, size_t *len)
{
	unsigned char number[8];
	size_t n = strlen(sealed), at = sizeof PREFIX - 1 + 17;
	const struct key *k = NULL;
	*plain = NULL;
	*len = 0;
	if (n > 2 * (size_t)MAX_LEN || !head(sealed, n, number))
		return SEALED_DAMAGED;
	unsigned char *b = malloc((n - at) / 4 * 3 + 3);
	if (b == NULL)
		return SEALED_FAILED;
	long raw = b64_strict(sealed + at, n - at, b);
	int rc = SEALED_DAMAGED;
	if (raw < NONCE + TAG)
		goto out;
	for (size_t i = 0; i < nkeys && k == NULL; i++)
		if (memcmp(keys[i].number, number, 8) == 0)
			k = &keys[i];
	if (k == NULL) {
		rc = SEALED_OTHER_KEY;
		goto out;
	}
	size_t body = (size_t)raw - NONCE - TAG;
	unsigned char *p = malloc(body + 1);
	EVP_CIPHER_CTX *c = begin(k, 0, b, kind, bind, nbind);
	int o = 0, m = 0;
	if (p == NULL || c == NULL)
		rc = SEALED_FAILED;
	else if ((body == 0 || EVP_CipherUpdate(c, p, &o, b + NONCE, (int)body)) &&
		 EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, TAG, b + NONCE + body) &&
		 EVP_CipherFinal_ex(c, p + o, &m) > 0 && (size_t)(o + m) == body)
		rc = SEALED_OK;
	EVP_CIPHER_CTX_free(c);
	if (rc == SEALED_OK) {
		p[body] = '\0';
		*plain = p;
		*len = body;
	} else if (p != NULL) {
		OPENSSL_cleanse(p, body + 1); /* what did not prove itself is never given out */
		free(p);
	}
out:
	free(b);
	return rc;
}

int sealed_named(const char *b, size_t len, size_t *pos, unsigned char number[8])
{
	while (*pos < len) {
		const char *p = memmem(b + *pos, len - *pos, PREFIX, sizeof PREFIX - 1);
		if (p == NULL)
			break;
		*pos = (size_t)(p - b) + 1;
		if (head(p, len - (size_t)(p - b), number))
			return 1;
	}
	*pos = len;
	return 0;
}
