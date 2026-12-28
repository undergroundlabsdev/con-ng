/* SPDX-License-Identifier: GPL-2.0-only */
/* wsproto: see wsproto.h. The model is coder/websocket v1.8.15 (read.go, frame.go, close.go,
 * accept.go) as the Go service uses it. */
#include "wsproto.h"

#include <stdlib.h>
#include <string.h>

/* ---- SHA-1 ---- */

static uint32_t rol(uint32_t x, int n)
{
	return (x << n) | (x >> (32 - n));
}

static void sha1_block(uint32_t h[5], const unsigned char *p)
{
	uint32_t w[80];
	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 |
		       (uint32_t)p[4 * i + 2] << 8 | (uint32_t)p[4 * i + 3];
	for (int i = 16; i < 80; i++)
		w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
	for (int i = 0; i < 80; i++) {
		uint32_t f, k;
		if (i < 20) {
			f = (b & c) | (~b & d);
			k = 0x5A827999;
		} else if (i < 40) {
			f = b ^ c ^ d;
			k = 0x6ED9EBA1;
		} else if (i < 60) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8F1BBCDC;
		} else {
			f = b ^ c ^ d;
			k = 0xCA62C1D6;
		}
		uint32_t t = rol(a, 5) + f + e + k + w[i];
		e = d;
		d = c;
		c = rol(b, 30);
		b = a;
		a = t;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	h[4] += e;
}

void sha1(const void *data, size_t len, unsigned char out[20])
{
	uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
	const unsigned char *p = data;
	size_t n = len;
	while (n >= 64) {
		sha1_block(h, p);
		p += 64;
		n -= 64;
	}
	unsigned char last[128] = {0};
	memcpy(last, p, n);
	last[n] = 0x80;
	size_t total = n + 9 <= 64 ? 64 : 128;
	uint64_t bits = (uint64_t)len * 8;
	for (int i = 0; i < 8; i++)
		last[total - 1 - i] = (unsigned char)(bits >> (8 * i));
	sha1_block(h, last);
	if (total == 128)
		sha1_block(h, last + 64);
	for (int i = 0; i < 5; i++) {
		out[4 * i] = (unsigned char)(h[i] >> 24);
		out[4 * i + 1] = (unsigned char)(h[i] >> 16);
		out[4 * i + 2] = (unsigned char)(h[i] >> 8);
		out[4 * i + 3] = (unsigned char)h[i];
	}
}

/* ---- base64 and the accept key ---- */

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_encode(const unsigned char *in, size_t len, char *out, size_t outlen)
{
	size_t need = (len + 2) / 3 * 4;
	if (outlen == 0)
		return 0;
	if (need >= outlen) {
		out[0] = '\0';
		return 0;
	}
	char *o = out;
	size_t i = 0;
	for (; i + 3 <= len; i += 3) {
		uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
		*o++ = b64[v >> 18];
		*o++ = b64[(v >> 12) & 63];
		*o++ = b64[(v >> 6) & 63];
		*o++ = b64[v & 63];
	}
	if (i < len) {
		uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < len ? (uint32_t)in[i + 1] << 8 : 0);
		*o++ = b64[v >> 18];
		*o++ = b64[(v >> 12) & 63];
		*o++ = i + 1 < len ? b64[(v >> 6) & 63] : '=';
		*o++ = '=';
	}
	*o = '\0';
	return need;
}

static bool is_b64(char ch)
{
	return ch != '\0' && strchr(b64, ch) != NULL;
}

int ws_accept(const char *key, char out[29])
{
	static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
	out[0] = '\0';
	/* 16 bytes are 22 characters and "==" (StdEncoding is not strict: the last
	 * character's unused bits may be set) */
	if (strlen(key) != 24 || key[22] != '=' || key[23] != '=')
		return -1;
	for (int i = 0; i < 22; i++)
		if (!is_b64(key[i]))
			return -1;
	char cat[24 + sizeof guid];
	memcpy(cat, key, 24);
	memcpy(cat + 24, guid, sizeof guid - 1);
	unsigned char sum[20];
	sha1(cat, 24 + sizeof guid - 1, sum);
	return base64_encode(sum, sizeof sum, out, 29) == 28 ? 0 : -1;
}

/* ---- the frame reader ---- */

static int rx_fail(struct ws_rx *rx, int code, const char *reason, struct ws_msg *msg)
{
	rx->err_code = code;
	rx->err_reason = reason;
	memset(msg, 0, sizeof *msg);
	msg->code = code;
	msg->reason = reason;
	msg->reason_len = strlen(reason);
	return -1;
}

/* Go's validWireCloseCode. */
static bool close_code_ok(unsigned code)
{
	if (code == 1004 || code == 1005 || code == 1006 || code == 1015)
		return false;
	return (code >= 1000 && code <= 1014) || (code >= 3000 && code <= 4999);
}

/* The head's length once its first two bytes are in. */
static size_t head_len(const unsigned char *h)
{
	size_t n = 2 + 4; /* every client frame is masked (checked before this matters) */
	unsigned l7 = h[1] & 0x7F;
	if (l7 == 126)
		n += 2;
	else if (l7 == 127)
		n += 8;
	return n;
}

/* The first two bytes: what can be refused at once. 0, or -1 (failed). */
static int check_start(struct ws_rx *rx, struct ws_msg *msg)
{
	unsigned b0 = rx->hdr[0], b1 = rx->hdr[1];
	int op = (int)(b0 & 0x0F);
	if (b0 & 0x70)
		return rx_fail(rx, WS_PROTOCOL, "received header with unexpected rsv bits set", msg);
	if (!(b1 & 0x80))
		return rx_fail(rx, WS_PROTOCOL, "received unmasked frame from client", msg);
	switch (op) {
	case WS_CLOSE:
	case WS_PING:
	case WS_PONG:
		if ((b1 & 0x7F) > WS_CONTROL_MAX)
			return rx_fail(rx, WS_PROTOCOL,
				       "received control frame payload with invalid length", msg);
		if (!(b0 & 0x80))
			return rx_fail(rx, WS_PROTOCOL, "received fragmented control frame", msg);
		return 0;
	case WS_CONT:
		if (rx->msg_op == 0)
			return rx_fail(rx, WS_PROTOCOL,
				       "received continuation frame without text or binary frame",
				       msg);
		return 0;
	case WS_TEXT:
	case WS_BINARY:
		if (rx->msg_op != 0)
			return rx_fail(rx, WS_PROTOCOL,
				       "received new data message without finishing the previous "
				       "message",
				       msg);
		return 0;
	default:
		return rx_fail(rx, WS_PROTOCOL, "received unknown opcode", msg);
	}
}

/* The head is whole: its length and mask taken, the message's room made. 0, or -1. */
static int head_done(struct ws_rx *rx, struct ws_msg *msg)
{
	const unsigned char *h = rx->hdr;
	unsigned l7 = h[1] & 0x7F;
	uint64_t len = l7;
	size_t at = 2;
	if (l7 == 126) {
		len = (uint64_t)h[2] << 8 | h[3];
		at = 4;
	} else if (l7 == 127) {
		len = 0;
		for (int i = 0; i < 8; i++)
			len = len << 8 | h[2 + i];
		at = 10;
		if (len >> 63)
			return rx_fail(rx, WS_PROTOCOL, "received frame with invalid length", msg);
	}
	memcpy(rx->mask, h + at, 4);
	rx->moff = 0;
	rx->op = (int)(h[0] & 0x0F);
	rx->fin = (h[0] & 0x80) != 0;
	rx->left = len;
	rx->in_frame = true;
	if (rx->op >= WS_CLOSE) {
		rx->ctl_len = 0;
		return 0;
	}
	if (len > (uint64_t)(WS_READ_MAX - rx->msg_len))
		return rx_fail(rx, WS_TOO_BIG, WS_LIMIT_TEXT, msg);
	if (rx->op != WS_CONT)
		rx->msg_op = rx->op;
	size_t need = rx->msg_len + (size_t)len;
	if (need > rx->msg_cap) {
		size_t cap = rx->msg_cap > 0 ? rx->msg_cap : 256;
		while (cap < need)
			cap *= 2;
		if (cap > WS_READ_MAX)
			cap = WS_READ_MAX;
		unsigned char *p = malloc(cap);
		if (p == NULL)
			return rx_fail(rx, WS_INTERNAL, "", msg);
		if (rx->msg != NULL) {
			memcpy(p, rx->msg, rx->msg_len);
			explicit_bzero(rx->msg, rx->msg_cap);
			free(rx->msg);
		}
		rx->msg = p;
		rx->msg_cap = cap;
	}
	return 0;
}

/* The frame's payload is all in: a message to give (1), or not yet (0), or -1. */
static int frame_done(struct ws_rx *rx, struct ws_msg *msg)
{
	rx->in_frame = false;
	rx->hlen = 0;
	memset(msg, 0, sizeof *msg);
	if (rx->op >= WS_CLOSE) {
		msg->opcode = rx->op;
		msg->data = rx->ctl;
		msg->len = rx->ctl_len;
		if (rx->op == WS_CLOSE) {
			if (rx->ctl_len == 1)
				return rx_fail(rx, WS_PROTOCOL, "received invalid close payload", msg);
			if (rx->ctl_len == 0) {
				msg->code = WS_NO_STATUS;
			} else {
				msg->code = rx->ctl[0] << 8 | rx->ctl[1];
				if (!close_code_ok((unsigned)msg->code))
					return rx_fail(rx, WS_PROTOCOL,
						       "received invalid close payload", msg);
				msg->reason = (const char *)rx->ctl + 2;
				msg->reason_len = rx->ctl_len - 2;
			}
		}
		return 1;
	}
	if (!rx->fin)
		return 0;
	msg->opcode = rx->msg_op;
	msg->data = rx->msg != NULL ? rx->msg : (const unsigned char *)"";
	msg->len = rx->msg_len;
	rx->msg_done = true;
	return 1;
}

int ws_read(struct ws_rx *rx, const unsigned char *in, size_t len, size_t *used,
	    struct ws_msg *msg)
{
	*used = 0;
	if (rx->err_code != 0)
		return rx_fail(rx, rx->err_code, rx->err_reason, msg);
	if (rx->msg_done) {
		/* the message given is done with: its room kept only if small */
		rx->msg_done = false;
		rx->msg_op = 0;
		if (rx->msg_cap > 4096) {
			explicit_bzero(rx->msg, rx->msg_cap);
			free(rx->msg);
			rx->msg = NULL;
			rx->msg_cap = 0;
		} else if (rx->msg != NULL) {
			explicit_bzero(rx->msg, rx->msg_len);
		}
		rx->msg_len = 0;
	}
	size_t i = 0;
	for (;;) {
		if (!rx->in_frame) {
			if (i == len) {
				*used = i;
				return 0;
			}
			rx->hdr[rx->hlen++] = in[i++];
			if (rx->hlen == 2 && check_start(rx, msg) != 0)
				return -1;
			if (rx->hlen < 2 || rx->hlen < head_len(rx->hdr))
				continue;
			if (head_done(rx, msg) != 0)
				return -1;
		}
		size_t n = len - i;
		if ((uint64_t)n > rx->left)
			n = (size_t)rx->left;
		if (n > 0) {
			/* (a data frame's room was made by head_done: msg is not NULL here) */
			unsigned char *to = rx->op >= WS_CLOSE ? rx->ctl + rx->ctl_len
							       : rx->msg + rx->msg_len;
			for (size_t k = 0; k < n; k++) {
				to[k] = in[i + k] ^ rx->mask[rx->moff];
				rx->moff = (rx->moff + 1) & 3;
			}
		}
		if (rx->op >= WS_CLOSE)
			rx->ctl_len += n;
		else
			rx->msg_len += n;
		i += n;
		rx->left -= n;
		if (rx->left > 0) {
			*used = i;
			return 0;
		}
		int rc = frame_done(rx, msg);
		if (rc != 0) {
			*used = i;
			return rc;
		}
	}
}

void ws_rx_free(struct ws_rx *rx)
{
	if (rx->msg != NULL) {
		explicit_bzero(rx->msg, rx->msg_cap);
		free(rx->msg);
	}
	explicit_bzero(rx, sizeof *rx);
}

/* ---- the server's frames ---- */

size_t ws_frame_head(unsigned char out[10], int opcode, uint64_t len)
{
	out[0] = (unsigned char)(0x80 | (opcode & 0x0F));
	if (len < 126) {
		out[1] = (unsigned char)len;
		return 2;
	}
	if (len <= 0xFFFF) {
		out[1] = 126;
		out[2] = (unsigned char)(len >> 8);
		out[3] = (unsigned char)len;
		return 4;
	}
	out[1] = 127;
	for (int i = 0; i < 8; i++)
		out[2 + i] = (unsigned char)(len >> (56 - 8 * i));
	return 10;
}

void ws_frame(struct buf *b, int opcode, const void *data, size_t len)
{
	unsigned char h[10];
	buf_add(b, h, ws_frame_head(h, opcode, len));
	if (len > 0)
		buf_add(b, data, len);
}

void ws_close_frame(struct buf *b, int code, const char *reason)
{
	if (code == WS_NO_STATUS) {
		ws_frame(b, WS_CLOSE, "", 0);
		return;
	}
	size_t rl = reason != NULL ? strlen(reason) : 0;
	if (rl > WS_REASON_MAX || !close_code_ok((unsigned)code)) {
		code = WS_INTERNAL;
		rl = 0;
	}
	unsigned char p[2 + WS_REASON_MAX];
	p[0] = (unsigned char)(code >> 8);
	p[1] = (unsigned char)code;
	if (rl > 0)
		memcpy(p + 2, reason, rl);
	ws_frame(b, WS_CLOSE, p, 2 + rl);
}
