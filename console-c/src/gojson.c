/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gojson: see gojson.h. The models are Go 1.27's encoding/json (v1 on jsontext:
 * internal/jsonwire's ConsumeString, ConsumeNumber, ConsumeLiteral, AppendUnquote and
 * InvalidTextError; jsontext's consumeObject and consumeArray; v2_scanner.go's
 * transformSyntacticError, which turns the v2 texts into the v1 ones) and strconv.Quote.
 */
#include "gojson.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "goprint.h"

/* ---- buf ---- */

/* b's bytes moved to an allocation of cap; false, and b as it was, without memory. realloc would
 * leave a secret's old bytes in the heap. */
static bool buf_move(struct buf *b, size_t cap)
{
	char *p = b->secret ? malloc(cap) : realloc(b->p, cap);
	if (p == NULL)
		return false;
	if (b->secret && b->p != NULL) {
		memcpy(p, b->p, b->len + 1 < b->cap ? b->len + 1 : b->cap);
		explicit_bzero(b->p, b->cap);
		free(b->p);
	}
	b->p = p;
	b->cap = cap;
	return true;
}

static bool buf_grow(struct buf *b, size_t extra)
{
	if (b->oom)
		return false;
	if (extra < SIZE_MAX - b->len - 1 && b->len + extra + 1 <= b->cap)
		return true;
	if (extra >= SIZE_MAX / 2 - b->len) {
		b->oom = true;
		return false;
	}
	size_t ncap = b->cap ? b->cap : 64;
	while (ncap < b->len + extra + 1)
		ncap *= 2;
	if (!buf_move(b, ncap))
		b->oom = true;
	return !b->oom;
}

char *buf_room(struct buf *b, size_t n)
{
	if (b->oom)
		return NULL;
	if (n >= SIZE_MAX - b->len - 1) {
		b->oom = true;
		return NULL;
	}
	if (b->len + n + 1 > b->cap && !buf_move(b, b->len + n + 1)) {
		b->oom = true;
		return NULL;
	}
	b->p[b->len] = '\0';
	return b->p + b->len;
}

void buf_commit(struct buf *b, size_t n)
{
	if (b->oom || b->p == NULL || n >= b->cap - b->len)
		return;
	b->len += n;
	b->p[b->len] = '\0';
}

void buf_add(struct buf *b, const void *data, size_t n)
{
	if (!buf_grow(b, n))
		return;
	if (n > 0)
		memcpy(b->p + b->len, data, n);
	b->len += n;
	b->p[b->len] = '\0';
}

void buf_adds(struct buf *b, const char *s)
{
	buf_add(b, s, strlen(s));
}

void buf_addf(struct buf *b, const char *fmt, ...)
{
	char small[256];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(small, sizeof small, fmt, ap);
	va_end(ap);
	if (n < 0) {
		b->oom = true;
		return;
	}
	if ((size_t)n < sizeof small) {
		buf_add(b, small, (size_t)n);
		return;
	}
	if (!buf_grow(b, (size_t)n))
		return;
	va_start(ap, fmt);
	vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap);
	va_end(ap);
	b->len += (size_t)n;
}

const char *buf_str(struct buf *b)
{
	return b->p != NULL && !b->oom ? b->p : "";
}

void buf_free(struct buf *b)
{
	if (b->secret && b->p != NULL)
		explicit_bzero(b->p, b->cap);
	free(b->p);
	b->p = NULL;
	b->len = b->cap = 0;
	b->oom = false;
}

/* ---- runes ---- */

#define RUNE_ERROR 0xFFFD

/* Go's utf8.DecodeRune (n > 0). */
static int32_t decode_rune(const unsigned char *s, size_t n, size_t *size)
{
	unsigned c = s[0];
	unsigned lo = 0x80, hi = 0xBF;
	if (c < 0x80) {
		*size = 1;
		return (int32_t)c;
	}
	if (c < 0xC2 || c > 0xF4)
		goto bad;
	if (c < 0xE0) {
		if (n < 2 || (s[1] & 0xC0) != 0x80)
			goto bad;
		*size = 2;
		return (int32_t)((c & 0x1F) << 6 | (s[1] & 0x3F));
	}
	if (c < 0xF0) {
		if (c == 0xE0)
			lo = 0xA0;
		else if (c == 0xED)
			hi = 0x9F;
		if (n < 3 || s[1] < lo || s[1] > hi || (s[2] & 0xC0) != 0x80)
			goto bad;
		*size = 3;
		return (int32_t)((c & 0x0F) << 12 | (s[1] & 0x3Fu) << 6 | (s[2] & 0x3F));
	}
	if (c == 0xF0)
		lo = 0x90;
	else if (c == 0xF4)
		hi = 0x8F;
	if (n < 4 || s[1] < lo || s[1] > hi || (s[2] & 0xC0) != 0x80 || (s[3] & 0xC0) != 0x80)
		goto bad;
	*size = 4;
	return (int32_t)((c & 0x07) << 18 | (s[1] & 0x3Fu) << 12 | (s[2] & 0x3Fu) << 6 | (s[3] & 0x3F));
bad:
	*size = 1;
	return RUNE_ERROR;
}

int32_t go_decode_rune(const unsigned char *s, size_t n, size_t *size)
{
	if (n >= 2 && s[0] == 0xC0 && s[1] == 0x80) {
		*size = 2;
		return 0;
	}
	return decode_rune(s, n, size);
}

static void put_rune(struct buf *b, int32_t r)
{
	unsigned char o[4];
	uint32_t u = (uint32_t)r;
	if (u == 0) {
		buf_add(b, "\xc0\x80", 2);
	} else if (u < 0x80) {
		o[0] = (unsigned char)u;
		buf_add(b, o, 1);
	} else if (u < 0x800) {
		o[0] = (unsigned char)(0xC0 | u >> 6);
		o[1] = (unsigned char)(0x80 | (u & 0x3F));
		buf_add(b, o, 2);
	} else if (u < 0x10000) {
		o[0] = (unsigned char)(0xE0 | u >> 12);
		o[1] = (unsigned char)(0x80 | (u >> 6 & 0x3F));
		o[2] = (unsigned char)(0x80 | (u & 0x3F));
		buf_add(b, o, 3);
	} else {
		o[0] = (unsigned char)(0xF0 | u >> 18);
		o[1] = (unsigned char)(0x80 | (u >> 12 & 0x3F));
		o[2] = (unsigned char)(0x80 | (u >> 6 & 0x3F));
		o[3] = (unsigned char)(0x80 | (u & 0x3F));
		buf_add(b, o, 4);
	}
}

bool go_is_print(int32_t r)
{
	if (r < 0x80)
		return r >= 0x20 && r < 0x7F;
	size_t lo = 0, hi = sizeof goprint_ranges / sizeof goprint_ranges[0];
	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;
		if ((uint32_t)r < goprint_ranges[mid][0])
			hi = mid;
		else if ((uint32_t)r > goprint_ranges[mid][1])
			lo = mid + 1;
		else
			return true;
	}
	return false;
}

bool go_is_space(int32_t r)
{
	switch (r) {
	case '\t': case '\n': case '\v': case '\f': case '\r': case ' ': case 0x85: case 0xA0:
	case 0x1680: case 0x2028: case 0x2029: case 0x202F: case 0x205F: case 0x3000:
		return true;
	}
	return r >= 0x2000 && r <= 0x200A;
}

/* ---- strconv.Quote ---- */

static const char lowerhex[] = "0123456789abcdef";

/* strconv's appendEscapedRune. */
static void escaped_rune(struct buf *b, int32_t r, char quote)
{
	char t[12];
	if (r == quote || r == '\\') {
		t[0] = '\\';
		t[1] = (char)r;
		buf_add(b, t, 2);
		return;
	}
	if (go_is_print(r)) {
		put_rune(b, r);
		return;
	}
	switch (r) {
	case '\a': buf_adds(b, "\\a"); return;
	case '\b': buf_adds(b, "\\b"); return;
	case '\f': buf_adds(b, "\\f"); return;
	case '\n': buf_adds(b, "\\n"); return;
	case '\r': buf_adds(b, "\\r"); return;
	case '\t': buf_adds(b, "\\t"); return;
	case '\v': buf_adds(b, "\\v"); return;
	}
	if (r < ' ' || r == 0x7F) {
		buf_addf(b, "\\x%c%c", lowerhex[r >> 4 & 0xF], lowerhex[r & 0xF]);
	} else {
		if (r > 0x10FFFF || (r >= 0xD800 && r <= 0xDFFF))
			r = RUNE_ERROR;
		if (r < 0x10000)
			buf_addf(b, "\\u%04x", (unsigned)r);
		else
			buf_addf(b, "\\U%08x", (unsigned)r);
	}
}

/* strconv.Quote; marker: the bytes C0 80 are U+0000 (gj_parse's strings). */
static void quote_with(struct buf *b, const char *s, size_t len, bool marker)
{
	const unsigned char *p = (const unsigned char *)s;
	buf_add(b, "\"", 1);
	while (len > 0) {
		size_t w;
		int32_t r = marker ? go_decode_rune(p, len, &w) : decode_rune(p, len, &w);
		if (w == 1 && r == RUNE_ERROR) {
			buf_addf(b, "\\x%c%c", lowerhex[p[0] >> 4], lowerhex[p[0] & 0xF]);
		} else {
			escaped_rune(b, r, '"');
		}
		p += w;
		len -= w;
	}
	buf_add(b, "\"", 1);
}

void go_quote(struct buf *b, const char *s, size_t len)
{
	quote_with(b, s, len, true);
}

void go_quote_bytes(struct buf *b, const char *s, size_t len)
{
	quote_with(b, s, len, false);
}

int32_t go_utf8_rune(const unsigned char *s, size_t n, size_t *size)
{
	return decode_rune(s, n, size);
}

void go_put_rune(struct buf *b, int32_t r)
{
	if (r == 0)
		buf_add(b, "", 1);
	else
		put_rune(b, r);
}

/* strconv.Atoi: ParseInt(s, 10, 32) on the SLC (Go's int is 32 bits there). */
int go_atoi(const char *s, int *out)
{
	const char *p = s;
	bool neg = false;
	if (*p == '+' || *p == '-')
		neg = *p++ == '-';
	if (*p == '\0')
		return -1;
	int64_t v = 0;
	for (; *p != '\0'; p++) {
		if (*p < '0' || *p > '9')
			return -1;
		v = v * 10 + (*p - '0');
		if (v > (int64_t)INT32_MAX + 1)
			return -1;
	}
	if (neg)
		v = -v;
	if (v > INT32_MAX || v < INT32_MIN)
		return -1;
	*out = (int)v;
	return 0;
}

const char *go_quotes(const char *s, char *out, size_t outlen)
{
	struct buf b = {0};
	go_quote(&b, s, strlen(s));
	if (outlen > 0)
		snprintf(out, outlen, "%s", b.oom ? "\"?\"" : buf_str(&b));
	buf_free(&b);
	return out;
}

/* jsonwire.QuoteRune: the first rune of s, quoted as a Go rune literal. */
static void quote_first_rune(struct buf *b, const unsigned char *s, size_t n)
{
	size_t w;
	int32_t r = decode_rune(s, n, &w);
	if (r == RUNE_ERROR && w == 1) {
		buf_addf(b, "'\\x%x'", s[0]);
		return;
	}
	buf_add(b, "'", 1);
	escaped_rune(b, r, '\'');
	buf_add(b, "'", 1);
}

/* ---- encoding ---- */

void gj_quote(struct buf *b, const char *s, size_t len)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t i = 0, start = 0;
	buf_add(b, "\"", 1);
	while (i < len) {
		unsigned c = p[i];
		if (c < 0x80) {
			if (c >= 0x20 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&') {
				i++;
				continue;
			}
			buf_add(b, s + start, i - start);
			switch (c) {
			case '"': buf_adds(b, "\\\""); break;
			case '\\': buf_adds(b, "\\\\"); break;
			case '\b': buf_adds(b, "\\b"); break;
			case '\f': buf_adds(b, "\\f"); break;
			case '\n': buf_adds(b, "\\n"); break;
			case '\r': buf_adds(b, "\\r"); break;
			case '\t': buf_adds(b, "\\t"); break;
			default: buf_addf(b, "\\u00%c%c", lowerhex[c >> 4], lowerhex[c & 0xF]);
			}
			start = ++i;
			continue;
		}
		size_t w;
		int32_t r = go_decode_rune(p + i, len - i, &w);
		if (r == 0 || (r == RUNE_ERROR && w == 1) || r == 0x2028 || r == 0x2029) {
			buf_add(b, s + start, i - start);
			if (r == 0)
				buf_adds(b, "\\u0000");
			else if (r == RUNE_ERROR)
				buf_adds(b, "\xef\xbf\xbd");
			else
				buf_addf(b, "\\u%04x", (unsigned)r);
			start = i + w;
		}
		i += w;
	}
	buf_add(b, s + start, len - start);
	buf_add(b, "\"", 1);
}

char *gj_utf8_clean(const char *s, size_t len, size_t *outlen)
{
	struct buf b = {0};
	const unsigned char *p = (const unsigned char *)s;
	buf_grow(&b, len);
	while (len > 0) {
		size_t w;
		int32_t r = decode_rune(p, len, &w);
		if (r == 0)
			buf_add(&b, "\xc0\x80", 2);
		else if (r == RUNE_ERROR && w == 1)
			buf_add(&b, "\xef\xbf\xbd", 3);
		else
			buf_add(&b, p, w);
		p += w;
		len -= w;
	}
	if (b.oom) {
		buf_free(&b);
		return NULL;
	}
	if (b.p == NULL) {
		b.p = calloc(1, 1);
		if (b.p == NULL)
			return NULL;
	}
	b.p[b.len] = '\0'; /* (nothing added: buf_grow leaves it as it was) */
	*outlen = b.len;
	return b.p;
}

/* ---- parsing ---- */

#define MAX_DEPTH 10000

struct parser {
	const unsigned char *d;
	size_t len, pos;
	char *err;
	size_t errlen;
	bool failed;
	bool first; /* json.Decoder's reading of one value (gj_parse_first) */
};

static void set_err(struct parser *p, const char *msg)
{
	if (p->err != NULL && p->errlen > 0)
		snprintf(p->err, p->errlen, "%s", msg);
	p->failed = true;
}

static void eof_err(struct parser *p)
{
	/* json.Decoder: io.ErrUnexpectedEOF for a value cut short */
	set_err(p, p->first ? "unexpected EOF" : "unexpected end of JSON input");
}

static void oom_err(struct parser *p)
{
	set_err(p, "cannot allocate memory");
}

/* InvalidTextError: "invalid LABEL WHAT WHERE". what: wn bytes of the input. */
static void text_err(struct parser *p, const char *label, const unsigned char *what, size_t wn,
		     const char *where)
{
	struct buf b = {0};
	size_t runes = 0, i = 0;
	bool need_escape = false;
	while (i < wn) {
		size_t w;
		int32_t r = decode_rune(what + i, wn - i, &w);
		runes++;
		if (r == '`' || r == RUNE_ERROR || go_is_space(r) || !go_is_print(r))
			need_escape = true;
		i += w;
	}
	buf_adds(&b, "invalid ");
	buf_adds(&b, label);
	buf_add(&b, " ", 1);
	if (runes == 1) {
		quote_first_rune(&b, what, wn);
	} else if (need_escape) {
		quote_with(&b, (const char *)what, wn, false);
	} else {
		buf_add(&b, "`", 1);
		buf_add(&b, what, wn);
		buf_add(&b, "`", 1);
	}
	buf_add(&b, " ", 1);
	buf_adds(&b, where);
	if (b.oom)
		oom_err(p);
	else
		set_err(p, buf_str(&b));
	buf_free(&b);
}

/* An invalid character at pos (its first rune), where: the v1 text of the place. */
static void char_err(struct parser *p, size_t pos, const char *where)
{
	size_t w;
	decode_rune(p->d + pos, p->len - pos, &w);
	text_err(p, "character", p->d + pos, w, where);
}

static void skip_ws(struct parser *p)
{
	while (p->pos < p->len) {
		unsigned char c = p->d[p->pos];
		if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
			break;
		p->pos++;
	}
}

static int hexval(unsigned char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int hex4(const unsigned char *s)
{
	int v = 0;
	for (int i = 0; i < 4; i++) {
		int h = hexval(s[i]);
		if (h < 0)
			return -1;
		v = v << 4 | h;
	}
	return v;
}

/* jsonwire's hasEscapedUTF16Prefix: whether b may be the start of a \uXXXX cut short. */
static bool escaped_utf16_prefix(const unsigned char *b, size_t n, bool low)
{
	for (size_t i = 0; i < n; i++) {
		unsigned char c = b[i];
		if (i == 0 && c != '\\')
			return false;
		if (i == 1 && c != 'u')
			return false;
		if (i == 2 && low && c != 'd' && c != 'D')
			return false;
		if (i == 3 && low && !(c >= 'c' && c <= 'f') && !(c >= 'C' && c <= 'F'))
			return false;
		if (i >= 2 && i < 6 && hexval(c) < 0)
			return false;
	}
	return true;
}

/* The string at pos (a '"'): checked as ConsumeString (invalid UTF-8 allowed), decoded as
 * AppendUnquote. Its text, malloc'd, in *out and *outlen. */
static int parse_string(struct parser *p, char **out, size_t *outlen)
{
	struct buf b = {.secret = true}; /* (a password or a hash as any other: nobody says which) */
	const unsigned char *d = p->d;
	size_t n = p->pos + 1, len = p->len;
	for (;;) {
		size_t start = n;
		while (n < len && d[n] >= 0x20 && d[n] < 0x80 && d[n] != '\\' && d[n] != '"')
			n++;
		buf_add(&b, d + start, n - start);
		if (n >= len) {
			eof_err(p);
			goto fail;
		}
		unsigned char c = d[n];
		if (c == '"') {
			n++;
			break;
		}
		if (c < 0x20) {
			char_err(p, n, "in string");
			goto fail;
		}
		if (c != '\\') {
			size_t w;
			int32_t r = decode_rune(d + n, len - n, &w);
			if (r == RUNE_ERROR && w == 1)
				buf_add(&b, "\xef\xbf\xbd", 3);
			else
				buf_add(&b, d + n, w);
			n += w;
			continue;
		}
		if (n + 2 > len) {
			eof_err(p);
			goto fail;
		}
		switch (d[n + 1]) {
		case '"': case '\\': case '/':
			buf_add(&b, d + n + 1, 1);
			n += 2;
			continue;
		case 'b': buf_add(&b, "\b", 1); n += 2; continue;
		case 'f': buf_add(&b, "\f", 1); n += 2; continue;
		case 'n': buf_add(&b, "\n", 1); n += 2; continue;
		case 'r': buf_add(&b, "\r", 1); n += 2; continue;
		case 't': buf_add(&b, "\t", 1); n += 2; continue;
		case 'u':
			break;
		default:
			text_err(p, "escape sequence", d + n, 2, "in string");
			goto fail;
		}
		if (n + 6 > len) {
			if (escaped_utf16_prefix(d + n, len - n, false))
				eof_err(p);
			else
				text_err(p, "escape sequence", d + n, len - n, "in string");
			goto fail;
		}
		int v1 = hex4(d + n + 2);
		if (v1 < 0) {
			text_err(p, "escape sequence", d + n, 6, "in string");
			goto fail;
		}
		n += 6;
		int32_t r = v1;
		if (v1 >= 0xD800 && v1 <= 0xDFFF) {
			/* A surrogate half: with the low half that follows, one rune; else U+FFFD and
			 * whatever follows is read on its own. */
			r = RUNE_ERROR;
			if (v1 < 0xDC00 && n + 6 <= len && d[n] == '\\' && d[n + 1] == 'u') {
				int v2 = hex4(d + n + 2);
				if (v2 >= 0xDC00 && v2 <= 0xDFFF) {
					r = 0x10000 + ((v1 - 0xD800) << 10) + (v2 - 0xDC00);
					n += 6;
				}
			}
		}
		put_rune(&b, r);
	}
	if (b.oom) {
		oom_err(p);
		goto fail;
	}
	if (b.p == NULL && (b.p = calloc(1, 1)) == NULL) {
		oom_err(p);
		goto fail;
	}
	*out = b.p;
	*outlen = b.len;
	p->pos = n;
	return 0;
fail:
	buf_free(&b);
	return -1;
}

/* ConsumeNumber at pos; the literal's length in *n. */
static int parse_number(struct parser *p, size_t *n)
{
	const unsigned char *d = p->d;
	size_t i = p->pos, len = p->len;
	if (d[i] == '-')
		i++;
	if (i >= len) {
		eof_err(p);
		return -1;
	}
	if (d[i] == '0') {
		i++;
	} else if (d[i] >= '1' && d[i] <= '9') {
		while (i < len && d[i] >= '0' && d[i] <= '9')
			i++;
	} else {
		char_err(p, i, "in numeric literal");
		return -1;
	}
	if (i < len && d[i] == '.') {
		i++;
		if (i >= len) {
			eof_err(p);
			return -1;
		}
		if (d[i] < '0' || d[i] > '9') {
			char_err(p, i, "in numeric literal");
			return -1;
		}
		while (i < len && d[i] >= '0' && d[i] <= '9')
			i++;
	}
	if (i < len && (d[i] == 'e' || d[i] == 'E')) {
		i++;
		if (i < len && (d[i] == '-' || d[i] == '+'))
			i++;
		if (i >= len) {
			eof_err(p);
			return -1;
		}
		if (d[i] < '0' || d[i] > '9') {
			char_err(p, i, "in numeric literal");
			return -1;
		}
		while (i < len && d[i] >= '0' && d[i] <= '9')
			i++;
	}
	*n = i - p->pos;
	return 0;
}

/* ConsumeLiteral at pos. */
static int parse_literal(struct parser *p, const char *lit)
{
	size_t ll = strlen(lit);
	for (size_t i = 0; i < ll; i++) {
		if (p->pos + i >= p->len) {
			eof_err(p);
			return -1;
		}
		if (p->d[p->pos + i] != (unsigned char)lit[i]) {
			char where[64];
			snprintf(where, sizeof where, "in literal %s (expecting '%c')", lit, lit[i]);
			char_err(p, p->pos + i, where);
			return -1;
		}
	}
	p->pos += ll;
	return 0;
}

struct frame {
	struct gj *node, *last;
	char *key;      /* an object's member name read, waiting for its value */
	size_t keylen;
};

/* gj_parse, or (first) gj_parse_first with the end of the value in *used. */
static int parse(const char *data, size_t len, bool first, struct gj **out, size_t *used,
		 char *err, size_t errlen)
{
	struct parser p = {(const unsigned char *)data, len, 0, err, errlen, false, first};
	struct frame *stack = NULL;
	size_t depth = 0, cap = 0;
	struct gj *root = NULL;
	*out = NULL;
	if (err != NULL && errlen > 0)
		err[0] = '\0';

	skip_ws(&p);
	if (p.pos >= len) {
		if (first)
			set_err(&p, "EOF"); /* io.EOF: no value at all */
		else
			eof_err(&p);
		goto fail;
	}
	for (;;) {
		/* A value at p.pos (no white space before it). */
		if (p.pos >= len) {
			eof_err(&p);
			goto fail;
		}
		unsigned char c = p.d[p.pos];
		struct gj *v = calloc(1, sizeof *v);
		if (v == NULL) {
			oom_err(&p);
			goto fail;
		}
		/* Put it in place first, so that a failure frees it with the rest. */
		if (depth == 0) {
			root = v;
		} else {
			struct frame *f = &stack[depth - 1];
			if (f->last)
				f->last->next = v;
			else
				f->node->child = v;
			f->last = v;
			if (f->node->type == GJ_OBJECT) {
				v->key = f->key;
				v->keylen = f->keylen;
				f->key = NULL;
			}
		}
		bool open = false;
		switch (c) {
		case '{':
		case '[':
			v->type = c == '{' ? GJ_OBJECT : GJ_ARRAY;
			if (depth + 1 == MAX_DEPTH + 1) {
				set_err(&p, "exceeded max depth");
				goto fail;
			}
			if (depth == cap) {
				size_t ncap = cap ? cap * 2 : 16;
				struct frame *ns = realloc(stack, ncap * sizeof *ns);
				if (ns == NULL) {
					oom_err(&p);
					goto fail;
				}
				stack = ns;
				cap = ncap;
			}
			stack[depth++] = (struct frame){v, NULL, NULL, 0};
			p.pos++;
			open = true;
			break;
		case '"':
			v->type = GJ_STRING;
			if (parse_string(&p, &v->s, &v->len) != 0)
				goto fail;
			break;
		case 't':
		case 'f':
		case 'n':
			v->type = c == 't' ? GJ_TRUE : c == 'f' ? GJ_FALSE : GJ_NULL;
			if (parse_literal(&p, c == 't' ? "true" : c == 'f' ? "false" : "null") != 0)
				goto fail;
			break;
		default:
			if (c == '-' || (c >= '0' && c <= '9')) {
				size_t n;
				v->type = GJ_NUMBER;
				if (parse_number(&p, &n) != 0)
					goto fail;
				v->s = malloc(n + 1);
				if (v->s == NULL) {
					oom_err(&p);
					goto fail;
				}
				memcpy(v->s, p.d + p.pos, n);
				v->s[n] = '\0';
				v->len = n;
				p.pos += n;
				break;
			}
			char_err(&p, p.pos, "looking for beginning of value");
			goto fail;
		}

		/* After a value, or just inside a container's opening. */
		bool need_value = false;
		while (!need_value) {
			if (depth == 0) {
				if (first) { /* what follows is the next Decode's */
					*used = p.pos;
					free(stack);
					*out = root;
					return 0;
				}
				skip_ws(&p);
				if (p.pos < len) {
					char_err(&p, p.pos, "after top-level value");
					goto fail;
				}
				free(stack);
				*out = root;
				return 0;
			}
			struct frame *f = &stack[depth - 1];
			bool is_obj = f->node->type == GJ_OBJECT;
			skip_ws(&p);
			if (p.pos >= len) {
				eof_err(&p);
				goto fail;
			}
			c = p.d[p.pos];
			if (open) {
				open = false;
				if (c == (is_obj ? '}' : ']')) {
					p.pos++;
					depth--;
					continue;
				}
			} else if (c == ',') {
				p.pos++;
				skip_ws(&p);
				if (p.pos >= len) {
					eof_err(&p);
					goto fail;
				}
			} else if (c == (is_obj ? '}' : ']')) {
				p.pos++;
				depth--;
				continue;
			} else {
				char_err(&p, p.pos, is_obj ? "after object key:value pair" : "after array element");
				goto fail;
			}
			if (is_obj) {
				/* A member's name, then ':'. */
				if (p.d[p.pos] != '"') {
					char_err(&p, p.pos, "looking for beginning of object key string");
					goto fail;
				}
				if (parse_string(&p, &f->key, &f->keylen) != 0)
					goto fail;
				skip_ws(&p);
				if (p.pos >= len) {
					eof_err(&p);
					goto fail;
				}
				if (p.d[p.pos] != ':') {
					char_err(&p, p.pos, "after object key");
					goto fail;
				}
				p.pos++;
				skip_ws(&p);
			}
			need_value = true;
		}
	}
fail:
	for (size_t i = 0; i < depth; i++)
		free(stack[i].key);
	free(stack);
	gj_free(root);
	if (!p.failed)
		oom_err(&p);
	errno = EINVAL;
	return -1;
}

int gj_parse(const char *data, size_t len, struct gj **out, char *err, size_t errlen)
{
	size_t used;
	return parse(data, len, false, out, &used, err, errlen);
}

int gj_parse_first(const char *data, size_t len, struct gj **out, size_t *used, char *err,
		   size_t errlen)
{
	return parse(data, len, true, out, used, err, errlen);
}

void gj_free(struct gj *v)
{
	/* Without recursion: each node's members go into the list before its next. */
	while (v != NULL) {
		if (v->child != NULL) {
			struct gj *last = v->child;
			while (last->next != NULL)
				last = last->next;
			last->next = v->next;
			v->next = v->child;
			v->child = NULL;
		}
		struct gj *n = v->next;
		if (v->s != NULL && v->type == GJ_STRING)
			explicit_bzero(v->s, v->len);
		free(v->s);
		free(v->key);
		free(v);
		v = n;
	}
}

/* ---- decoding helpers ---- */

bool gj_field(const struct gj *m, const char *field)
{
	const unsigned char *k = (const unsigned char *)m->key;
	size_t n = m->keylen, i = 0;
	if (k == NULL)
		return false;
	for (; *field; field++) {
		if (i >= n)
			return false;
		size_t w;
		int32_t r = go_decode_rune(k + i, n - i, &w);
		int f = *field >= 'A' && *field <= 'Z' ? *field + 32 : *field;
		if (r < 0x80) {
			int l = r >= 'A' && r <= 'Z' ? r + 32 : r;
			if (l != f)
				return false;
		} else if (!(r == 0x212A && f == 'k') && !(r == 0x17F && f == 's')) {
			return false;
		}
		i += w;
	}
	return i == n;
}

const char *gj_kind(const struct gj *v)
{
	switch (v->type) {
	case GJ_NULL: return "null";
	case GJ_FALSE:
	case GJ_TRUE: return "bool";
	case GJ_NUMBER: return "number";
	case GJ_STRING: return "string";
	case GJ_ARRAY: return "array";
	case GJ_OBJECT: return "object";
	}
	return "?";
}

int gj_int(const struct gj *v, int64_t min, int64_t max, int64_t *out)
{
	if (v->type != GJ_NUMBER)
		return -1;
	const char *s = v->s;
	bool neg = *s == '-';
	if (neg)
		s++;
	if (*s == '\0')
		return -1;
	uint64_t mag = 0;
	for (; *s; s++) {
		if (*s < '0' || *s > '9')
			return -1;
		unsigned dgt = (unsigned)(*s - '0');
		if (mag > (UINT64_MAX - dgt) / 10)
			return -1;
		mag = mag * 10 + dgt;
	}
	int64_t val;
	if (neg) {
		if (mag > (uint64_t)INT64_MAX + 1)
			return -1;
		val = mag == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)mag;
	} else {
		if (mag > (uint64_t)INT64_MAX)
			return -1;
		val = (int64_t)mag;
	}
	if (val < min || val > max)
		return -1;
	*out = val;
	return 0;
}

void gj_type_error(char *err, size_t errlen, const struct gj *v, bool with_literal,
		   const char *root, const char *path, bool in_array, const char *gotype)
{
	char kind[96];
	if (with_literal && v->type == GJ_NUMBER)
		snprintf(kind, sizeof kind, "number %s", v->s);
	else
		snprintf(kind, sizeof kind, "%s", gj_kind(v));
	if (err == NULL || errlen == 0)
		return;
	if (path == NULL)
		snprintf(err, errlen, "json: cannot unmarshal %s into Go value of type %s", kind, gotype);
	else
		snprintf(err, errlen, "json: cannot unmarshal %s into %s%s.%s of type %s", kind,
			 in_array ? "" : "Go struct field ", root, path, gotype);
}
