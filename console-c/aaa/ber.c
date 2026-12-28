/* SPDX-License-Identifier: GPL-2.0-only */
/* ber: see ber.h. */
#include "ber.h"

#include <string.h>

bool ber_next(struct bytes *in, uint8_t *tag, struct bytes *val)
{
	const uint8_t *p = in->p;
	size_t left = in->n;
	if (left < 2 || (p[0] & 0x1f) == 0x1f)
		return false;
	*tag = p[0];
	size_t n = p[1];
	p += 2;
	left -= 2;
	if (n >= 0x80) {
		size_t k = n & 0x7f;
		if (k == 0 || k > 4 || k > left)
			return false;
		n = 0;
		for (size_t i = 0; i < k; i++)
			n = n << 8 | p[i];
		p += k;
		left -= k;
	}
	if (n > left)
		return false;
	*val = (struct bytes){p, n};
	*in = (struct bytes){p + n, left - n};
	return true;
}

bool ber_want(struct bytes *in, uint8_t tag, struct bytes *val)
{
	uint8_t t;
	return ber_next(in, &t, val) && t == tag;
}

bool ber_number(struct bytes *in, uint8_t tag, int32_t *out)
{
	struct bytes v;
	if (!ber_want(in, tag, &v) || v.n < 1 || v.n > 4)
		return false;
	const uint8_t *p = v.p;
	if (p[0] & 0x80)
		return false;
	int32_t n = 0;
	for (size_t i = 0; i < v.n; i++)
		n = n << 8 | p[i];
	*out = n;
	return true;
}

void ber_raw(struct ber_out *o, const void *data, size_t n)
{
	if (o->bad || n > o->cap - o->len) {
		o->bad = true;
		return;
	}
	if (n > 0)
		memcpy(o->p + o->len, data, n);
	o->len += n;
}

/* The bytes of a length of n: how many, into out. */
static size_t length(size_t n, uint8_t out[5])
{
	if (n < 0x80) {
		out[0] = (uint8_t)n;
		return 1;
	}
	size_t k = 1;
	while (k < 4 && n >> (8 * k) != 0)
		k++;
	out[0] = (uint8_t)(0x80 | k);
	for (size_t i = 0; i < k; i++)
		out[1 + i] = (uint8_t)(n >> (8 * (k - 1 - i)));
	return 1 + k;
}

void ber_put(struct ber_out *o, uint8_t tag, const void *data, size_t n)
{
	uint8_t l[5];
	ber_raw(o, &tag, 1);
	ber_raw(o, l, length(n, l));
	ber_raw(o, data, n);
}

void ber_puts(struct ber_out *o, uint8_t tag, const char *s)
{
	ber_put(o, tag, s, strlen(s));
}

void ber_putn(struct ber_out *o, uint8_t tag, int32_t n)
{
	uint8_t v[4] = {(uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n};
	size_t from = 0;
	while (from < 3 && v[from] == 0 && !(v[from + 1] & 0x80))
		from++;
	ber_put(o, tag, v + from, 4 - from);
}

size_t ber_open(struct ber_out *o, uint8_t tag)
{
	ber_raw(o, &tag, 1);
	return o->len;
}

void ber_close(struct ber_out *o, size_t at)
{
	uint8_t l[5];
	if (o->bad)
		return;
	size_t n = o->len - at, k = length(n, l);
	if (k > o->cap - o->len) {
		o->bad = true;
		return;
	}
	memmove(o->p + at + k, o->p + at, n);
	memcpy(o->p + at, l, k);
	o->len += k;
}
