/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * radius: the packets of a RADIUS login (RFC 2865, RFC 3579), as the Go service's
 * console/internal/aaa/radius.go makes and believes them. Nothing here touches the network.
 */
#ifndef CON_AAA_RADIUS_H
#define CON_AAA_RADIUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RADIUS_REQ_MAX 1024  /* no request is longer (radius_request) */
#define RADIUS_RESP_MAX 4096 /* nor any answer (RFC 2865) */
#define RADSEC_SECRET "radsec" /* the shared secret over TLS (RFC 6614) */

struct bytes {
	const void *p;
	size_t n;
};

/* An Access-Request with a Message-Authenticator into out: its length, or 0 when the
 * password (128 bytes), the user or the address (253) is too long for RADIUS. ra and id are
 * random; host is the NAS-Identifier (at most 253 bytes of it; none when empty, where Go
 * sends an attribute without a value, which RFC 2865 forbids). */
size_t radius_request(uint8_t out[RADIUS_REQ_MAX], struct bytes secret, struct bytes user,
		      struct bytes pw, struct bytes from, struct bytes host, const uint8_t ra[16],
		      uint8_t id);

/* RFC 2865 5.2: out has room for n rounded up to 16 (at least 16); its length. */
size_t radius_hide(uint8_t *out, struct bytes pw, struct bytes secret, const uint8_t ra[16]);

enum radius_answer {
	RADIUS_NOT,    /* not an answer to the request, or not the server's */
	RADIUS_UNSIGNED, /* the server's, but with no Message-Authenticator where one is needed */
	RADIUS_YES,
	RADIUS_NO,     /* Access-Reject, Access-Challenge */
	RADIUS_ODD,    /* the server's, with another code: a no */
};

/* What the answer resp (n bytes) to req says: believed only when its identifier and length
 * are right, its Response Authenticator is, its attributes add up, and its
 * Message-Authenticator is right (one must be there if need_ma). *msg: the last
 * Reply-Message (into resp). */
enum radius_answer radius_answer(const uint8_t *resp, size_t n, const uint8_t *req,
				 struct bytes secret, bool need_ma, struct bytes *msg);

#endif
