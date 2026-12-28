/* SPDX-License-Identifier: GPL-2.0-only */
/* radius: see radius.h. */
#include "radius.h"

#include <string.h>

#include "md5.h"

enum {
	ACCESS_REQUEST = 1,
	ACCESS_ACCEPT = 2,
	ACCESS_REJECT = 3,
	ACCESS_CHALLENGE = 11,

	USER_NAME = 1,
	USER_PASSWORD = 2,
	REPLY_MESSAGE = 18,
	CALLING_STATION = 31,
	NAS_IDENTIFIER = 32,
	MESSAGE_AUTH = 80,
};

size_t radius_hide(uint8_t *out, struct bytes pw, struct bytes secret, const uint8_t ra[16])
{
	size_t n = pw.n == 0 ? 16 : (pw.n + 15) / 16 * 16;
	const uint8_t *prev = ra;
	for (size_t i = 0; i < n; i += 16) {
		uint8_t h[16];
		struct md5 m;
		md5_init(&m);
		md5_add(&m, secret.p, secret.n);
		md5_add(&m, prev, 16);
		md5_end(&m, h);
		for (size_t j = 0; j < 16; j++)
			out[i + j] = h[j] ^ (i + j < pw.n ? ((const uint8_t *)pw.p)[i + j] : 0);
		explicit_bzero(h, sizeof h);
		prev = out + i;
	}
	return n;
}

static size_t attr(uint8_t *out, uint8_t type, struct bytes v)
{
	out[0] = type;
	out[1] = (uint8_t)(v.n + 2);
	if (v.n > 0)
		memcpy(out + 2, v.p, v.n);
	return v.n + 2;
}

size_t radius_request(uint8_t out[RADIUS_REQ_MAX], struct bytes secret, struct bytes user,
		      struct bytes pw, struct bytes from, struct bytes host, const uint8_t ra[16],
		      uint8_t id)
{
	if (pw.n > 128 || user.n > 253 || from.n > 253)
		return 0;
	if (host.n > 253)
		host.n = 253;
	/* at most 20 + 255 + 130 + 255 + 255 + 18 = 933 bytes */
	size_t n = 20;
	memset(out, 0, RADIUS_REQ_MAX);
	out[0] = ACCESS_REQUEST;
	out[1] = id;
	memcpy(out + 4, ra, 16);
	n += attr(out + n, USER_NAME, user);
	size_t h = radius_hide(out + n + 2, pw, secret, ra);
	out[n] = USER_PASSWORD;
	out[n + 1] = (uint8_t)(h + 2);
	n += h + 2;
	if (host.n > 0)
		n += attr(out + n, NAS_IDENTIFIER, host);
	if (from.n > 0)
		n += attr(out + n, CALLING_STATION, from);
	size_t ma = n + 2;
	out[n] = MESSAGE_AUTH;
	out[n + 1] = 18;
	n += 18;
	out[2] = (uint8_t)(n >> 8);
	out[3] = (uint8_t)n;
	struct hmac_md5 hm;
	uint8_t sum[16];
	hmac_md5_init(&hm, secret.p, secret.n);
	hmac_md5_add(&hm, out, n); /* itself zero */
	hmac_md5_end(&hm, sum);
	memcpy(out + ma, sum, 16);
	return n;
}

enum radius_answer radius_answer(const uint8_t *resp, size_t n, const uint8_t *req,
				 struct bytes secret, bool need_ma, struct bytes *msg)
{
	*msg = (struct bytes){"", 0};
	if (n < 20 || n > RADIUS_RESP_MAX || resp[1] != req[1] ||
	    ((size_t)resp[2] << 8 | resp[3]) != n)
		return RADIUS_NOT;
	/* Response Authenticator: MD5(code, id, length, the request's authenticator, the
	 * attributes, the secret) */
	uint8_t sum[16];
	struct md5 m;
	md5_init(&m);
	md5_add(&m, resp, 4);
	md5_add(&m, req + 4, 16);
	md5_add(&m, resp + 20, n - 20);
	md5_add(&m, secret.p, secret.n);
	md5_end(&m, sum);
	if (!equal16(sum, resp + 4))
		return RADIUS_NOT;
	size_t ma = 0;
	struct bytes said = {"", 0};
	for (size_t i = 20; i + 2 <= n;) {
		size_t l = resp[i + 1];
		if (l < 2 || i + l > n)
			return RADIUS_NOT;
		if (resp[i] == MESSAGE_AUTH) {
			if (l != 18)
				return RADIUS_NOT;
			ma = i + 2;
		} else if (resp[i] == REPLY_MESSAGE) {
			said = (struct bytes){resp + i + 2, l - 2};
		}
		i += l;
	}
	if (ma == 0 && need_ma)
		return RADIUS_UNSIGNED;
	if (ma != 0) {
		/* HMAC-MD5 over the answer with the request's authenticator in place and
		 * itself zero */
		static const uint8_t zero[16];
		struct hmac_md5 h;
		hmac_md5_init(&h, secret.p, secret.n);
		hmac_md5_add(&h, resp, 4);
		hmac_md5_add(&h, req + 4, 16);
		hmac_md5_add(&h, resp + 20, ma - 20);
		hmac_md5_add(&h, zero, 16);
		hmac_md5_add(&h, resp + ma + 16, n - ma - 16);
		hmac_md5_end(&h, sum);
		if (!equal16(sum, resp + ma))
			return RADIUS_NOT;
	}
	*msg = said;
	switch (resp[0]) {
	case ACCESS_ACCEPT:
		return RADIUS_YES;
	case ACCESS_REJECT:
	case ACCESS_CHALLENGE:
		return RADIUS_NO;
	}
	return RADIUS_ODD;
}
