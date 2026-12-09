// SPDX-License-Identifier: GPL-2.0-only
/* See jam.h. */
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>

#include "jam.h"
#include "sha256.h"

const uint8_t jam_known_sha256[32] = {
	0x03, 0xdc, 0x85, 0xe3, 0x58, 0x30, 0xea, 0x71, 0x0a, 0xd6, 0xd3, 0xbb, 0x68, 0xf5, 0x06, 0x26,
	0xbe, 0x62, 0xdc, 0xb2, 0x33, 0x8a, 0xe5, 0x3c, 0xf3, 0x49, 0x30, 0x3a, 0x08, 0x4c, 0x23, 0xfd,
};

static int char_value(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'A' && c <= 'Z')
		return c - 'A' + 10;
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 36;
	if (c == '_')
		return 62;
	if (c == '@')
		return 63;
	return -1;
}

int jam_text_to_bytes(const char *text, size_t n, uint8_t *out, size_t out_cap, size_t *out_len)
{
	unsigned acc = 0, have = 0;
	size_t i, o = 0;

	for (i = 0; i < n; i++) {
		char c = text[i];
		int v;

		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;
		v = char_value(c);
		if (v < 0)
			return -1;
		acc |= (unsigned)v << have;
		have += 6;
		if (have >= 8) {
			if (o >= out_cap)
				return -1;
			out[o++] = (uint8_t)acc;
			acc >>= 8;
			have -= 8;
		}
	}
	*out_len = o;
	return 0;
}

struct bits {
	const uint8_t *p;
	size_t nbits, pos;
	int bad;	/* set once a read went past the end */
};

/* Up to 32 bits, low bit first. Past the end the result is 0 and b->bad is set. */
static uint32_t get(struct bits *b, unsigned n)
{
	uint32_t v = 0;
	unsigned i;

	if (n > b->nbits - b->pos) {
		b->bad = 1;
		b->pos = b->nbits;
		return 0;
	}
	for (i = 0; i < n; i++, b->pos++)
		v |= (uint32_t)(b->p[b->pos >> 3] >> (b->pos & 7) & 1) << i;
	return v;
}

/* Bits needed for an offset when n bytes are behind us: the position of n's highest set bit. */
static unsigned offset_bits(size_t n)
{
	unsigned r = 1;

	if (n > 8191)
		n = 8191;
	while (n >>= 1)
		r++;
	return r;
}

int jam_unpack(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
	struct bits b = { in, in_len * 8, 0, 0 };
	size_t len, i = 0;
	unsigned j;

	len = get(&b, 32);
	if (b.bad || len > out_cap)
		return -1;
	while (i < len) {
		if (get(&b, 1) == 0) {
			for (j = 0; j < 3 && i < len; j++)
				out[i++] = (uint8_t)get(&b, 8);
		} else {
			size_t offset = get(&b, offset_bits(i));
			unsigned count = get(&b, 8);

			if (offset == 0 || offset > i)
				return -1;
			for (j = 0; j < count && i < len; j++, i++)
				out[i] = out[i - offset];
		}
		if (b.bad)
			return -1;
	}
	*out_len = len;
	return 0;
}

int jam_extract_design(const uint8_t *file, size_t file_len, uint8_t **design, const char **err)
{
	static const char start[] = "BOOLEAN A42[2323096] = @";
	const uint8_t *p, *end;
	uint8_t *packed = NULL, *out = NULL;
	size_t text_len, packed_len, out_len;

	*design = NULL;
	p = memmem(file, file_len, start, sizeof(start) - 1);
	if (!p) {
		*err = "no design array in the file";
		return -1;
	}
	p += sizeof(start) - 1;
	end = memchr(p, ';', file_len - (size_t)(p - file));
	if (!end) {
		*err = "the design array has no end";
		return -1;
	}
	text_len = (size_t)(end - p);
	packed = malloc(text_len ? text_len : 1);	/* 6 bits a character: always enough */
	out = malloc(JAM_DESIGN_BYTES);
	if (!packed || !out) {
		*err = "out of memory";
		goto fail;
	}
	if (jam_text_to_bytes((const char *)p, text_len, packed, text_len, &packed_len)) {
		*err = "the design array has a character that does not belong";
		goto fail;
	}
	if (jam_unpack(packed, packed_len, out, JAM_DESIGN_BYTES, &out_len)) {
		*err = "the design array does not unpack";
		goto fail;
	}
	if (out_len != JAM_DESIGN_BYTES) {
		*err = "the design has the wrong length";
		goto fail;
	}
	free(packed);
	*design = out;
	return 0;
fail:
	free(packed);
	free(out);
	return -1;
}

int jam_load_design(const uint8_t *file, size_t file_len, uint8_t **design, const char **err)
{
	uint8_t h[32];

	*design = NULL;
	sha256(file, file_len, h);
	if (memcmp(h, jam_known_sha256, 32)) {
		*err = "not the known design file (SHA-256 differs)";
		return -1;
	}
	return jam_extract_design(file, file_len, design, err);
}
