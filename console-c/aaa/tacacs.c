/* SPDX-License-Identifier: GPL-2.0-only */
/* tacacs: see tacacs.h. */
#include "tacacs.h"

#include <string.h>

#include "md5.h"

enum {
	VERSION_PAP = 0xc1, /* major 0xc, minor 1 */
	AUTHEN = 1,
	UNENCRYPTED = 0x01, /* the header's flag */

	ST_PASS = 1,
	ST_FAIL = 2,
	ST_ERROR = 7,
};

void tacacs_pad(uint8_t *body, size_t n, const uint8_t session[4], struct bytes key,
		uint8_t version, uint8_t seq)
{
	uint8_t h[16];
	const uint8_t vs[2] = {version, seq};
	for (size_t i = 0; i < n; i += 16) {
		struct md5 m;
		md5_init(&m);
		md5_add(&m, session, 4);
		md5_add(&m, key.p, key.n);
		md5_add(&m, vs, 2);
		if (i > 0)
			md5_add(&m, h, 16);
		md5_end(&m, h);
		for (size_t j = 0; j < 16 && i + j < n; j++)
			body[i + j] ^= h[j];
	}
	explicit_bzero(h, sizeof h);
}

size_t tacacs_start(uint8_t out[TACACS_START_MAX], const uint8_t session[4], struct bytes key,
		    bool in_tls, struct bytes user, struct bytes pw, struct bytes from)
{
	static const struct bytes port = {"ssh", 3};
	if (user.n > 255 || pw.n > 255 || from.n > 255)
		return 0;
	uint8_t *b = out + TACACS_HDR;
	/* log in, privilege 1 (user), PAP, service login */
	const uint8_t head[8] = {1, 1, 2, 1, (uint8_t)user.n, (uint8_t)port.n, (uint8_t)from.n,
				 (uint8_t)pw.n};
	memcpy(b, head, sizeof head);
	size_t n = sizeof head;
	const struct bytes parts[] = {user, port, from, pw};
	for (int i = 0; i < 4; i++) {
		if (parts[i].n > 0)
			memcpy(b + n, parts[i].p, parts[i].n);
		n += parts[i].n;
	}
	const uint8_t hdr[TACACS_HDR] = {VERSION_PAP, AUTHEN, 1, in_tls ? UNENCRYPTED : 0,
					 session[0], session[1], session[2], session[3],
					 0, 0, (uint8_t)(n >> 8), (uint8_t)n};
	memcpy(out, hdr, sizeof hdr);
	if (!in_tls)
		tacacs_pad(b, n, session, key, VERSION_PAP, 1);
	return TACACS_HDR + n;
}

size_t tacacs_reply_len(const uint8_t h[TACACS_HDR], const uint8_t session[4])
{
	uint32_t n = (uint32_t)h[8] << 24 | (uint32_t)h[9] << 16 | (uint32_t)h[10] << 8 | h[11];
	if (h[0] >> 4 != 0xc || h[1] != AUTHEN || h[2] != 2 || memcmp(h + 4, session, 4) != 0 ||
	    n < 6 || n > TACACS_BODY_MAX)
		return 0;
	return n;
}

enum tacacs_answer tacacs_reply(const uint8_t hdr[TACACS_HDR], uint8_t *body, size_t n,
				struct bytes key, bool in_tls, struct bytes *msg, int *status)
{
	*msg = (struct bytes){"", 0};
	*status = 0;
	bool clear = (hdr[3] & UNENCRYPTED) != 0;
	if (in_tls && !clear)
		return TACACS_IN_TLS;
	if (!in_tls && clear)
		return TACACS_CLEAR;
	if (n < 6)
		return TACACS_NONSENSE;
	if (!in_tls)
		tacacs_pad(body, n, hdr + 4, key, hdr[0], hdr[2]);
	size_t ml = (size_t)body[2] << 8 | body[3], dl = (size_t)body[4] << 8 | body[5];
	if (6 + ml + dl != n)
		return TACACS_NONSENSE;
	*msg = (struct bytes){body + 6, ml};
	*status = body[0];
	switch (body[0]) {
	case ST_PASS:
		return TACACS_YES;
	case ST_FAIL:
		return TACACS_NO;
	case ST_ERROR:
		return TACACS_ERROR;
	}
	return TACACS_MORE; /* GETDATA, GETUSER, GETPASS, RESTART, FOLLOW: not for a PAP login */
}
