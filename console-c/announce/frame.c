/* SPDX-License-Identifier: GPL-2.0-only */
/* frame: see frame.h. */
#include "frame.h"

#include <string.h>

#define SOFTWARE "con-ng"

/* A frame as it grows. What would not fit is left out: it cannot happen with the texts cut. */
struct out {
	uint8_t *p;
	size_t n;
};

static void add(struct out *o, const void *p, size_t n)
{
	if (n <= FRAME_MAX - o->n) {
		memcpy(o->p + o->n, p, n);
		o->n += n;
	}
}

static void add16(struct out *o, unsigned v)
{
	add(o, (const uint8_t[]){(uint8_t)(v >> 8), (uint8_t)v}, 2);
}

static void put16(struct out *o, size_t at, unsigned v)
{
	o->p[at] = (uint8_t)(v >> 8);
	o->p[at + 1] = (uint8_t)v;
}

/* Go's Clean, over the texts one after the other: printable ASCII stays, blanks and line ends in
 * a row are one space, a run of anything else is one '?'; at most max characters. */
static void text(struct out *o, size_t max, const char *const *parts, int nparts)
{
	char t[256];
	size_t n = 0;
	for (int i = 0; i < nparts; i++) {
		for (const char *p = parts[i] != NULL ? parts[i] : ""; *p != '\0'; p++) {
			char c = *p;
			if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
				c = ' ';
				if (n == 0 || t[n - 1] == ' ')
					continue;
			} else if (c < ' ' || c > '~') {
				c = '?';
				if (n > 0 && t[n - 1] == '?')
					continue;
			}
			if (n == max)
				goto full;
			t[n++] = c;
		}
	}
full:
	while (n > 0 && t[n - 1] == ' ')
		n--;
	add(o, t, n);
}

static void one(struct out *o, size_t max, const char *s)
{
	text(o, max, &s, 1);
}

/* The software's name, with the version if that is said; after the model, if model. */
static void software(struct out *o, size_t max, const struct self *s, bool model)
{
	bool m = model && s->model != NULL && s->model[0] != '\0';
	bool v = s->version != NULL && s->version[0] != '\0';
	const char *parts[] = {m ? s->model : "", m ? ", " : "", SOFTWARE, v ? " " : "", v ? s->version : ""};
	text(o, max, parts, 5);
}

/* As long as Ethernet's shortest frame (60 bytes, without its CRC). */
static size_t padded(struct out *o)
{
	static const uint8_t none[60];
	if (o->n < sizeof none)
		add(o, none, sizeof none - o->n);
	return o->n;
}

/* An LLDP field: begun, and once its value is there, its length put in. */
static size_t lldp_tlv(struct out *o, unsigned kind)
{
	add16(o, kind << 9);
	return o->n;
}

static void lldp_end(struct out *o, size_t at)
{
	size_t n = o->n - at;
	o->p[at - 2] |= (uint8_t)(n >> 8);
	o->p[at - 1] = (uint8_t)n;
}

static void lldp_addr(struct out *o, unsigned family, const uint8_t *a, size_t n)
{
	size_t at = lldp_tlv(o, 8);
	add(o, (const uint8_t[]){(uint8_t)(1 + n), (uint8_t)family}, 2);
	add(o, a, n);
	add(o, "\x01\0\0\0\0\0", 6); /* interface numbering unknown; no object id */
	lldp_end(o, at);
}

size_t lldp_frame(uint8_t out[FRAME_MAX], const struct self *s, unsigned hold, bool bye)
{
	struct out o = {out, 0};
	size_t at;
	add(&o, "\x01\x80\xc2\0\0\x0e", 6);
	add(&o, s->mac, 6);
	add16(&o, 0x88cc);
	at = lldp_tlv(&o, 1); /* the chassis: a MAC address */
	add(&o, "\x04", 1);
	add(&o, s->mac, 6);
	lldp_end(&o, at);
	at = lldp_tlv(&o, 2); /* the port: the interface's name */
	add(&o, "\x05", 1);
	one(&o, 32, s->port);
	lldp_end(&o, at);
	at = lldp_tlv(&o, 3);
	add16(&o, bye ? 0 : hold);
	lldp_end(&o, at);
	if (!bye) {
		at = lldp_tlv(&o, 4);
		one(&o, 32, s->port);
		lldp_end(&o, at);
		at = lldp_tlv(&o, 5);
		one(&o, 253, s->name);
		lldp_end(&o, at);
		at = lldp_tlv(&o, 6);
		software(&o, 200, s, true);
		lldp_end(&o, at);
		at = lldp_tlv(&o, 7); /* station only, able and enabled */
		add(&o, "\0\x80\0\x80", 4);
		lldp_end(&o, at);
		if (s->has6 && s->six_first)
			lldp_addr(&o, 2, s->v6, 16);
		if (s->has4)
			lldp_addr(&o, 1, s->v4, 4);
		if (s->has6 && !s->six_first)
			lldp_addr(&o, 2, s->v6, 16);
	}
	lldp_tlv(&o, 0);
	return padded(&o);
}

static size_t cdp_tlv(struct out *o, unsigned kind)
{
	size_t at = o->n;
	add16(o, kind);
	add16(o, 0);
	return at;
}

static void cdp_end(struct out *o, size_t at)
{
	put16(o, at + 2, (unsigned)(o->n - at));
}

static void cdp_addr4(struct out *o, const struct self *s)
{
	add(o, "\x01\x01\xcc\0\x04", 5);
	add(o, s->v4, 4);
}

static void cdp_addr6(struct out *o, const struct self *s)
{
	add(o, "\x02\x08\xaa\xaa\x03\0\0\0\x86\xdd\0\x10", 12);
	add(o, s->v6, 16);
}

size_t cdp_frame(uint8_t out[FRAME_MAX], const struct self *s, bool bye)
{
	enum { ETHER = 14, BODY = ETHER + 8 };
	struct out o = {out, 0};
	size_t at;
	add(&o, "\x01\0\x0c\xcc\xcc\xcc", 6);
	add(&o, s->mac, 6);
	add16(&o, 0); /* the length, below */
	add(&o, "\xaa\xaa\x03\0\0\x0c\x20\0", 8);
	add(&o, (const uint8_t[]){2, bye ? 0 : CDP_HOLD, 0, 0}, 4); /* version 2, TTL, the checksum, below */
	at = cdp_tlv(&o, 1);
	one(&o, 253, s->name);
	cdp_end(&o, at);
	if (s->has4 || s->has6) {
		at = cdp_tlv(&o, 2);
		add16(&o, 0);
		add16(&o, (unsigned)s->has4 + s->has6);
		if (s->has6 && s->six_first)
			cdp_addr6(&o, s);
		if (s->has4)
			cdp_addr4(&o, s);
		if (s->has6 && !s->six_first)
			cdp_addr6(&o, s);
		cdp_end(&o, at);
	}
	at = cdp_tlv(&o, 3);
	one(&o, 32, s->port);
	cdp_end(&o, at);
	at = cdp_tlv(&o, 4); /* a host */
	add(&o, "\0\0\0\x10", 4);
	cdp_end(&o, at);
	at = cdp_tlv(&o, 5);
	software(&o, 200, s, false);
	cdp_end(&o, at);
	at = cdp_tlv(&o, 6);
	one(&o, 100, s->model);
	if (o.n == at + 4)
		add(&o, SOFTWARE, sizeof SOFTWARE - 1);
	/* An even number of bytes in all: devices do not agree on the checksum of an odd one. */
	if ((o.n - BODY) % 2 != 0)
		add(&o, " ", 1);
	cdp_end(&o, at);
	put16(&o, 12, (unsigned)(o.n - ETHER));
	unsigned long sum = 0;
	for (size_t i = BODY; i + 1 < o.n; i += 2)
		sum += (unsigned)out[i] << 8 | out[i + 1];
	while (sum > 0xffff)
		sum = (sum >> 16) + (sum & 0xffff);
	put16(&o, BODY + 2, (unsigned)~sum & 0xffff);
	return padded(&o);
}
