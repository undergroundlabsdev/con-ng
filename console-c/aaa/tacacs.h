/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tacacs: the packets of a TACACS+ PAP login (RFC 8907; inside TLS 1.3, RFC 9887), as the
 * Go service's console/internal/aaa/tacacs.go makes and believes them: one authentication
 * START, one REPLY. Nothing here touches the network.
 */
#ifndef CON_AAA_TACACS_H
#define CON_AAA_TACACS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "radius.h" /* struct bytes */

#define TACACS_HDR 12
#define TACACS_START_MAX (TACACS_HDR + 8 + 255 + 3 + 255 + 255)
#define TACACS_BODY_MAX 65536

/* The START into out: its length, or 0 when the user, the password or the address is over
 * 255 bytes. in_tls: in the clear, with the flag that says so; else obfuscated with key. */
size_t tacacs_start(uint8_t out[TACACS_START_MAX], const uint8_t session[4], struct bytes key,
		    bool in_tls, struct bytes user, struct bytes pw, struct bytes from);

/* RFC 8907 4.5: body (n bytes) XORed with the pad of session, key, version and seq. */
void tacacs_pad(uint8_t *body, size_t n, const uint8_t session[4], struct bytes key,
		uint8_t version, uint8_t seq);

/* The length of the REPLY's body (6 to TACACS_BODY_MAX) from its header, or 0 when it is
 * not a reply to this session. */
size_t tacacs_reply_len(const uint8_t hdr[TACACS_HDR], const uint8_t session[4]);

enum tacacs_answer {
	TACACS_YES,
	TACACS_NO,
	TACACS_MORE,      /* the server asks for more: a no; *status says what */
	TACACS_ERROR,     /* the server had an error: not an answer */
	TACACS_IN_TLS,    /* obfuscated inside TLS: not believed */
	TACACS_CLEAR,     /* not obfuscated outside TLS: not believed */
	TACACS_NONSENSE,  /* the lengths do not add up: another key? */
};

/* What the REPLY says; body (n bytes, tacacs_reply_len's) is made clear in place, *msg the
 * server's message in it. */
enum tacacs_answer tacacs_reply(const uint8_t hdr[TACACS_HDR], uint8_t *body, size_t n,
				struct bytes key, bool in_tls, struct bytes *msg, int *status);

#endif
