/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ntlm: the login at Windows as con-ng makes it, inside CredSSP inside TLS: NTLMv2 with 128-bit
 * keys, a key of the session's own and the check over all three messages (MIC). Nothing weaker is
 * taken. By Microsoft's paper MS-NLMP. Pure: what has to be random is given.
 */
#ifndef CON_NG_PROXY_NTLM_H
#define CON_NG_PROXY_NTLM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rc4.h"
#include "secret.h"

#define NTLM_NAME 256   /* UTF-16 units of a user's name, a domain or a password at most */
#define NTLM_INFO 1500  /* bytes of the server's names */
#define NTLM_HELLO 40   /* the first message's length */

struct ntlm {
	uint8_t hello[NTLM_HELLO];
	uint8_t sign_out[16], sign_in[16];
	struct rc4 out, in;
	uint32_t seq_out, seq_in;
};

/* The first message into n->hello: it names nobody. */
void ntlm_hello(struct ntlm *n);

/* The answer to the server's challenge c. challenge and key are random. Its length in out (max
 * bytes), or 0: *why says it in words. Then n can seal and open. */
size_t ntlm_answer(struct ntlm *n, const uint8_t *c, size_t len, const struct login *l, const uint8_t challenge[8],
		   const uint8_t key[16], uint8_t *out, size_t max, const char **why);

/* out gets n + 16 bytes. */
void ntlm_seal(struct ntlm *n, const uint8_t *in, size_t len, uint8_t *out);
/* out gets len - 16 bytes; false: it is not from who knows the key. */
bool ntlm_open(struct ntlm *n, const uint8_t *in, size_t len, uint8_t *out);

/* UTF-8 as UTF-16, low byte first; upper: in capitals, as Windows makes them. The bytes, or -1: not
 * UTF-8, or more than max. */
int ntlm_utf16(const char *s, size_t n, bool upper, uint8_t *out, size_t max);

/* The parts, for the published examples. */
bool ntlm_owf(const struct login *l, uint8_t out[16]);
void ntlm_proof(const uint8_t owf[16], const uint8_t server[8], const uint8_t *temp, size_t n, uint8_t proof[16], uint8_t base[16]);
void ntlm_keys(struct ntlm *n, const uint8_t exported[16], bool server); /* server: the other side's (tests) */

#endif
