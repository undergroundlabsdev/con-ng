/* SPDX-License-Identifier: GPL-2.0-only */
/* wsproto: SHA-1 (FIPS 180-2's examples), base64, the RFC 6455 accept key, and the frame
 * reader's rules (coder/websocket v1.8.15's, W §4.2-§4.3): masking, fragments, control
 * frames, the 64 KiB read limit; and the server's frames. */
#include "t.h"

#include <stdint.h>

#include "gojson.h"
#include "wsproto.h"

static const char *hex(const unsigned char *p, size_t n)
{
	static char out[4][256];
	static int next;
	char *o = out[next++ % 4];
	for (size_t i = 0; i < n && i < 127; i++)
		snprintf(o + 2 * i, 3, "%02x", p[i]);
	if (n == 0)
		o[0] = '\0';
	return o;
}

static const char *sha1_hex(const void *p, size_t n)
{
	unsigned char d[20];
	sha1(p, n, d);
	return hex(d, 20);
}

/* A client frame: FIN as given, masked with key, appended to b. */
static void cframe(struct buf *b, bool fin, int op, const void *data, size_t len,
		   const unsigned char key[4])
{
	unsigned char h[14];
	size_t n = 0;
	h[n++] = (unsigned char)((fin ? 0x80 : 0) | op);
	if (len < 126) {
		h[n++] = (unsigned char)(0x80 | len);
	} else if (len <= 0xFFFF) {
		h[n++] = 0x80 | 126;
		h[n++] = (unsigned char)(len >> 8);
		h[n++] = (unsigned char)len;
	} else {
		h[n++] = 0x80 | 127;
		for (int i = 0; i < 8; i++)
			h[n++] = (unsigned char)((uint64_t)len >> (56 - 8 * i));
	}
	memcpy(h + n, key, 4);
	n += 4;
	buf_add(b, h, n);
	const unsigned char *d = data;
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = d[i] ^ key[i & 3];
		buf_add(b, &ch, 1);
	}
}

static const unsigned char K[4] = {0x37, 0xfa, 0x21, 0x3d};

/* Feed all of in, byte by byte if slow; the messages into got (opcode, then len, then
 * bytes, per message); the result of the last call. */
static int feed(struct ws_rx *rx, const struct buf *in, bool slow, struct buf *got,
		struct ws_msg *last)
{
	size_t off = 0;
	int rc = 0;
	while (off < in->len) {
		size_t n = slow ? 1 : in->len - off, used;
		struct ws_msg m;
		rc = ws_read(rx, (const unsigned char *)in->p + off, n, &used, &m);
		off += used;
		if (rc < 0) {
			*last = m;
			return rc;
		}
		if (rc == 1) {
			buf_addf(got, "[%d:%zu]", m.opcode, m.len);
			buf_add(got, m.data, m.len);
			*last = m;
		} else if (used != n) {
			return -2; /* 0 must take everything */
		}
	}
	return rc;
}

TEST(sha1_vectors)
{
	CHECK_STR(sha1_hex("abc", 3), "a9993e364706816aba3e25717850c26c9cd0d89d");
	CHECK_STR(sha1_hex("", 0), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
	static const char two[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
	CHECK_STR(sha1_hex(two, sizeof two - 1), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
	enum { M = 1000000 };
	char *a = malloc(M);
	REQUIRE(a != NULL);
	memset(a, 'a', M);
	CHECK_STR(sha1_hex(a, M), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
	/* the lengths around a block's end (55, 56, 63, 64 bytes): the padding's two cases */
	CHECK_STR(sha1_hex(a, 55), "c1c8bbdc22796e28c0e15163d20899b65621d65a");
	CHECK_STR(sha1_hex(a, 56), "c2db330f6083854c99d4b5bfb6e8f29f201be699");
	CHECK_STR(sha1_hex(a, 64), "0098ba824b5c16427bd7a1122a5a442a25ec644d");
	free(a);
}

TEST(base64)
{
	char out[16];
	CHECK_INT(base64_encode((const unsigned char *)"", 0, out, sizeof out), 0);
	CHECK_STR(out, "");
	CHECK_INT(base64_encode((const unsigned char *)"f", 1, out, sizeof out), 4);
	CHECK_STR(out, "Zg==");
	CHECK_INT(base64_encode((const unsigned char *)"fo", 2, out, sizeof out), 4);
	CHECK_STR(out, "Zm8=");
	CHECK_INT(base64_encode((const unsigned char *)"foo", 3, out, sizeof out), 4);
	CHECK_STR(out, "Zm9v");
	CHECK_INT(base64_encode((const unsigned char *)"foobar", 6, out, sizeof out), 8);
	CHECK_STR(out, "Zm9vYmFy");
	/* no room for it and the NUL */
	CHECK_INT(base64_encode((const unsigned char *)"foobar", 6, out, 8), 0);
	CHECK_STR(out, "");
}

TEST(accept_rfc6455)
{
	char out[29];
	CHECK_INT(ws_accept("dGhlIHNhbXBsZSBub25jZQ==", out), 0);
	CHECK_STR(out, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
	/* StdEncoding is not strict: the last character's spare bits may be set */
	CHECK_INT(ws_accept("dGhlIHNhbXBsZSBub25jZR==", out), 0);
	/* not 16 bytes of base64 */
	static const char *bad[] = {"", "dGhlIHNhbXBsZSBub25jZQ", "dGhlIHNhbXBsZSBub25jZQ=",
				    "dGhlIHNhbXBsZSBub25jZQ===", "dGhlIHNhbXBsZSBub25j",
				    "dGhlIHNhbXBsZSBub25jZQ=x", "dGhlIHNhbXBsZSBub25j*Q==",
				    "dGhlIHNhbXBsZSBub25jZ-==", "AAAAAAAAAAAAAAAAAAAAAAAA"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		CHECK_INT(ws_accept(bad[i], out), -1);
		CHECK_STR(out, "");
	}
}

TEST(masked_required)
{
	struct ws_rx rx = {0};
	struct ws_msg m;
	size_t used;
	static const unsigned char unmasked[] = {0x82, 0x03, 'a', 'b', 'c'};
	CHECK_INT(ws_read(&rx, unmasked, sizeof unmasked, &used, &m), -1);
	CHECK_INT(m.code, WS_PROTOCOL);
	CHECK_STR(m.reason, "received unmasked frame from client");
	/* and the reader stays failed */
	struct buf b = {0};
	cframe(&b, true, WS_BINARY, "x", 1, K);
	CHECK_INT(ws_read(&rx, (const unsigned char *)b.p, b.len, &used, &m), -1);
	CHECK_INT(m.code, WS_PROTOCOL);
	ws_rx_free(&rx);
	buf_free(&b);

	/* a masked frame is unmasked */
	struct ws_rx rx2 = {0};
	struct buf in = {0}, got = {0};
	cframe(&in, true, WS_BINARY, "hello", 5, K);
	cframe(&in, true, WS_TEXT, "break", 5, K);
	CHECK_INT(feed(&rx2, &in, false, &got, &m), 1);
	CHECK_STR(buf_str(&got), "[2:5]hello[1:5]break");
	buf_free(&got);
	ws_rx_free(&rx2);
	struct ws_rx rx3 = {0};
	CHECK_INT(feed(&rx3, &in, true, &got, &m), 1);
	CHECK_STR(buf_str(&got), "[2:5]hello[1:5]break");
	ws_rx_free(&rx3);
	buf_free(&in);
	buf_free(&got);
}

TEST(bad_frames_1002)
{
	static const struct {
		unsigned char b[8];
		size_t n;
		const char *reason;
	} cases[] = {
		{{0xC2, 0x80, 1, 2, 3, 4}, 6, "received header with unexpected rsv bits set"},
		{{0x92, 0x80, 1, 2, 3, 4}, 6, "received header with unexpected rsv bits set"},
		{{0x83, 0x80, 1, 2, 3, 4}, 6, "received unknown opcode"},
		{{0x8B, 0x80, 1, 2, 3, 4}, 6, "received unknown opcode"},
		{{0x80, 0x80, 1, 2, 3, 4}, 6,
		 "received continuation frame without text or binary frame"},
		{{0x09, 0x80, 1, 2, 3, 4}, 6, "received fragmented control frame"},
		{{0x89, 0xFE, 0, 126, 1, 2}, 6, "received control frame payload with invalid length"},
		{{0x88, 0x81, 0, 0, 0, 0, 3}, 7, "received invalid close payload"},
		/* 999 and 1005 are not codes to be sent */
		{{0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE7}, 8, "received invalid close payload"},
		{{0x88, 0x82, 0, 0, 0, 0, 0x03, 0xED}, 8, "received invalid close payload"},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct ws_rx rx = {0};
		struct ws_msg m;
		size_t used;
		int rc = ws_read(&rx, cases[i].b, cases[i].n, &used, &m);
		if (!CHECK_INT(rc, -1))
			fprintf(stderr, "  case %zu\n", i);
		CHECK_INT(m.code, WS_PROTOCOL);
		CHECK_STR(m.reason, cases[i].reason);
		ws_rx_free(&rx);
	}
	/* a 64-bit length with its top bit set */
	struct ws_rx rx = {0};
	struct ws_msg m;
	size_t used;
	static const unsigned char huge[] = {0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4};
	CHECK_INT(ws_read(&rx, huge, sizeof huge, &used, &m), -1);
	CHECK_INT(m.code, WS_PROTOCOL);
	ws_rx_free(&rx);
	/* a new data frame before the message's last fragment */
	struct ws_rx rx2 = {0};
	struct buf in = {0}, got = {0};
	cframe(&in, false, WS_BINARY, "ab", 2, K);
	cframe(&in, true, WS_TEXT, "cd", 2, K);
	CHECK_INT(feed(&rx2, &in, false, &got, &m), -1);
	CHECK_INT(m.code, WS_PROTOCOL);
	CHECK_STR(m.reason, "received new data message without finishing the previous message");
	CHECK_INT(got.len, 0);
	ws_rx_free(&rx2);
	buf_free(&in);
	buf_free(&got);
}

TEST(fragments_joined)
{
	struct buf in = {0}, got = {0};
	cframe(&in, false, WS_BINARY, "hel", 3, K);
	cframe(&in, false, WS_CONT, "", 0, K);
	/* control frames may come between the fragments */
	cframe(&in, true, WS_PING, "p1", 2, K);
	cframe(&in, false, WS_CONT, "lo ", 3, K);
	cframe(&in, true, WS_PONG, "", 0, K);
	cframe(&in, true, WS_CONT, "world", 5, K);
	cframe(&in, true, WS_TEXT, "", 0, K);
	cframe(&in, false, WS_TEXT, "bre", 3, K);
	cframe(&in, true, WS_CONT, "ak", 2, K);
	static const unsigned char close[] = {0x03, 0xE8, 'b', 'y', 'e'};
	cframe(&in, true, WS_CLOSE, close, sizeof close, K);
	cframe(&in, true, WS_CLOSE, "", 0, K);
	static const char want[] = "[9:2]p1[10:0][2:11]hello world[1:0][1:5]break[8:5]\x03\xe8"
				   "bye[8:0]";
	for (int slow = 0; slow < 2; slow++) {
		struct ws_rx rx = {0};
		struct ws_msg m;
		buf_free(&got);
		CHECK_INT(feed(&rx, &in, slow, &got, &m), 1);
		CHECK(got.len == sizeof want - 1 && memcmp(got.p, want, got.len) == 0);
		CHECK_INT(m.opcode, WS_CLOSE);
		CHECK_INT(m.code, WS_NO_STATUS);
		ws_rx_free(&rx);
	}
	/* a close frame's code and reason */
	struct ws_rx rx = {0};
	struct buf one = {0};
	cframe(&one, true, WS_CLOSE, close, sizeof close, K);
	struct ws_msg m;
	size_t used;
	CHECK_INT(ws_read(&rx, (const unsigned char *)one.p, one.len, &used, &m), 1);
	CHECK_INT(used, one.len);
	CHECK_INT(m.code, 1000);
	CHECK(m.reason_len == 3 && memcmp(m.reason, "bye", 3) == 0);
	ws_rx_free(&rx);
	/* a message's end: the rest of the input is not taken */
	struct ws_rx rx2 = {0};
	CHECK_INT(ws_read(&rx2, (const unsigned char *)in.p, in.len, &used, &m), 1);
	CHECK_INT(m.opcode, WS_PING);
	CHECK(used < in.len);
	ws_rx_free(&rx2);
	buf_free(&one);
	buf_free(&in);
	buf_free(&got);
}

TEST(limit_65536_ok_65537_1009)
{
	enum { L = WS_READ_MAX };
	unsigned char *data = malloc(L + 1);
	REQUIRE(data != NULL);
	for (size_t i = 0; i <= L; i++)
		data[i] = (unsigned char)(i * 7 + (i >> 9));
	/* 65536 in one frame, and in fragments */
	struct buf in = {0}, got = {0};
	cframe(&in, true, WS_BINARY, data, L, K);
	cframe(&in, false, WS_BINARY, data, 1000, K);
	cframe(&in, false, WS_CONT, data + 1000, 40000, K);
	cframe(&in, true, WS_CONT, data + 41000, L - 41000, K);
	struct ws_rx rx = {0};
	struct ws_msg m;
	size_t off = 0, used;
	for (int k = 0; k < 2; k++) {
		int rc = 0;
		while (rc == 0 && off < in.len) {
			rc = ws_read(&rx, (const unsigned char *)in.p + off, in.len - off, &used, &m);
			off += used;
		}
		CHECK_INT(rc, 1);
		CHECK_INT(m.opcode, WS_BINARY);
		CHECK(m.len == L && memcmp(m.data, data, L) == 0);
	}
	ws_rx_free(&rx);
	buf_free(&in);
	/* 65537 in one frame: refused at its head */
	struct ws_rx rx2 = {0};
	cframe(&in, true, WS_BINARY, data, L + 1, K);
	CHECK_INT(ws_read(&rx2, (const unsigned char *)in.p, 14, &used, &m), -1);
	CHECK_INT(m.code, WS_TOO_BIG);
	CHECK_STR(m.reason, "read limited at 65537 bytes");
	ws_rx_free(&rx2);
	buf_free(&in);
	/* 65537 in fragments: refused at the fragment that passes it */
	struct ws_rx rx3 = {0};
	cframe(&in, false, WS_TEXT, data, L, K);
	cframe(&in, true, WS_CONT, data, 1, K);
	CHECK_INT(feed(&rx3, &in, false, &got, &m), -1);
	CHECK_INT(m.code, WS_TOO_BIG);
	CHECK_STR(m.reason, "read limited at 65537 bytes");
	CHECK_INT(got.len, 0);
	ws_rx_free(&rx3);
	buf_free(&in);
	/* a 64-bit length far over the limit: nothing kept for it */
	struct ws_rx rx4 = {0};
	static const unsigned char big[] = {0x82, 0xFF, 0, 0, 1, 0, 0, 0, 0, 0, 1, 2, 3, 4};
	CHECK_INT(ws_read(&rx4, big, sizeof big, &used, &m), -1);
	CHECK_INT(m.code, WS_TOO_BIG);
	CHECK(rx4.msg == NULL);
	ws_rx_free(&rx4);
	buf_free(&got);
	free(data);
}

TEST(server_frames)
{
	struct buf b = {0};
	ws_frame(&b, WS_BINARY, "abc", 3);
	CHECK_STR(hex((const unsigned char *)b.p, b.len), "8203616263");
	buf_free(&b);
	ws_frame(&b, WS_PING, "", 0);
	CHECK_STR(hex((const unsigned char *)b.p, b.len), "8900");
	buf_free(&b);
	unsigned char h[10];
	CHECK_INT(ws_frame_head(h, WS_BINARY, 125), 2);
	CHECK_STR(hex(h, 2), "827d");
	CHECK_INT(ws_frame_head(h, WS_BINARY, 126), 4);
	CHECK_STR(hex(h, 4), "827e007e");
	CHECK_INT(ws_frame_head(h, WS_BINARY, 65535), 4);
	CHECK_STR(hex(h, 4), "827effff");
	CHECK_INT(ws_frame_head(h, WS_BINARY, 65536), 10);
	CHECK_STR(hex(h, 10), "827f0000000000010000");
	ws_close_frame(&b, WS_POLICY, "logged out");
	CHECK_STR(hex((const unsigned char *)b.p, b.len), "880c03f06c6f67676564206f7574");
	buf_free(&b);
	ws_close_frame(&b, WS_NO_STATUS, NULL);
	CHECK_STR(hex((const unsigned char *)b.p, b.len), "8800");
	buf_free(&b);
	/* a reason over 123 bytes: 1011 alone (Go's bytesErr) */
	char r[125];
	memset(r, 'x', 124);
	r[124] = '\0';
	ws_close_frame(&b, WS_POLICY, r);
	CHECK_STR(hex((const unsigned char *)b.p, b.len), "880203f3");
	buf_free(&b);
	r[123] = '\0';
	ws_close_frame(&b, WS_POLICY, r);
	CHECK_INT(b.len, 2 + 2 + 123);
	buf_free(&b);
}
