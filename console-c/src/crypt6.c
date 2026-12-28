/* SPDX-License-Identifier: GPL-2.0-only */
/* crypt6: see crypt6.h. The model is console/internal/auth/crypt.go. */
#include "crypt6.h"

#include <crypt.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

static const char alphabet[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

#define MAX_SALT 16
#define DIGEST_LEN 86

/* crypt_r of pw under setting into out (outlen bytes): 0, or -1 if the C library refused. */
static int do_crypt(const char *pw, const char *setting, char *out, size_t outlen)
{
	/* glibc's (libxcrypt's) struct crypt_data is 32 KiB: not on the stack. */
	struct crypt_data *cd = calloc(1, sizeof *cd);
	if (cd == NULL)
		return -1;
	const char *h = crypt_r(pw, setting, cd);
	int rc = -1;
	/* A failure is NULL, or (libxcrypt) a string starting with '*'. */
	if (h != NULL && strncmp(h, "$6$", 3) == 0 && strlen(h) < outlen) {
		memcpy(out, h, strlen(h) + 1);
		rc = 0;
	} else if (errno == 0) {
		errno = EINVAL;
	}
	explicit_bzero(cd, sizeof *cd);
	free(cd);
	return rc;
}

int crypt6_hash(const char *pw, char out[128])
{
	if (pw == NULL || pw[0] == '\0' || strlen(pw) > CRYPT6_MAX_PASSWORD) {
		errno = EINVAL;
		return -1;
	}
	unsigned char raw[MAX_SALT];
	size_t got = 0;
	while (got < sizeof raw) {
		ssize_t n = getrandom(raw + got, sizeof raw - got, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		got += (size_t)n;
	}
	char setting[64];
	int n = snprintf(setting, sizeof setting, "$6$rounds=%d$", CRYPT6_ROUNDS);
	for (size_t i = 0; i < MAX_SALT; i++)
		setting[n++] = alphabet[raw[i] & 63];
	setting[n] = '\0';
	errno = 0;
	if (do_crypt(pw, setting, out, 128) != 0)
		return -1;
	/* What Go would have made: the setting, '$', the digest. */
	if (strncmp(out, setting, (size_t)n) != 0 || out[n] != '$' ||
	    strlen(out + n + 1) != DIGEST_LEN) {
		explicit_bzero(out, 128);
		errno = EINVAL;
		return -1;
	}
	return 0;
}

/* Go's VerifyPassword and crypt512's checks of the setting. */
static int well_formed(const char *hash)
{
	/* "", "6", [rounds=N,] salt, digest */
	int parts = 1;
	for (const char *p = hash; *p; p++)
		parts += *p == '$';
	if (parts < 4 || parts > 5 || strncmp(hash, "$6$", 3) != 0)
		return 0;
	const char *last = strrchr(hash, '$');
	if (strlen(last + 1) != DIGEST_LEN)
		return 0;
	const char *rest = hash + 3;
	if (strncmp(rest, "rounds=", 7) == 0) {
		/* strconv.Atoi, then n >= 0: an optional sign, digits. The C library writes the
		 * number back as it reads it ("rounds=N$"), so a hash whose number is written
		 * otherwise cannot match. The number itself is bounded here (R12): above
		 * CRYPT6_MAX_ROUNDS nothing is computed. */
		const char *p = rest + 7, *end = strchr(rest, '$');
		if (end == last && parts == 4)
			return 0; /* "$6$rounds=N$digest": no salt */
		if (*p == '+' || *p == '-') {
			if (*p == '-' && p[1] != '0')
				return 0;
			p++;
		}
		if (p == end)
			return 0;
		long rounds = 0;
		for (; p < end; p++) {
			if (*p < '0' || *p > '9')
				return 0;
			rounds = rounds * 10 + (*p - '0');
			if (rounds > CRYPT6_MAX_ROUNDS)
				return 0;
		}
		rest = end + 1;
	}
	size_t salt = strcspn(rest, "$");
	if (salt > MAX_SALT)
		salt = MAX_SALT;
	if (salt == 0)
		return 0;
	for (size_t i = 0; i < salt; i++)
		if (strchr(alphabet, rest[i]) == NULL || rest[i] == '\0')
			return 0;
	return 1;
}

int crypt6_check(const char *pw, const char *hash)
{
	return crypt6_try(pw, hash) == 1;
}

int crypt6_try(const char *pw, const char *hash)
{
	if (pw == NULL || hash == NULL || pw[0] == '\0' || strlen(pw) > CRYPT6_MAX_PASSWORD)
		return 0;
	if (!well_formed(hash))
		return -1;
	size_t hlen = strlen(hash);
	size_t setlen = (size_t)(strrchr(hash, '$') - hash);
	char setting[128];
	if (setlen >= sizeof setting)
		return -1;
	memcpy(setting, hash, setlen);
	setting[setlen] = '\0';
	char got[160];
	int saved = errno;
	if (do_crypt(pw, setting, got, sizeof got) != 0) {
		errno = saved;
		return -1;
	}
	errno = saved;
	/* subtle.ConstantTimeCompare: unequal lengths differ at once; equal ones are compared
	 * whole. */
	size_t glen = strlen(got);
	unsigned char diff = glen != hlen;
	if (!diff)
		for (size_t i = 0; i < hlen; i++)
			diff |= (unsigned char)(got[i] ^ hash[i]);
	explicit_bzero(got, sizeof got);
	return diff == 0;
}
