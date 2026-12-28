/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gojson: JSON read and written as the Go service's encoding/json (Go 1.27, the v1 API) does,
 * for the files the C service shares with it (users.json, ports.json), and Go's texts.
 *
 *   gj_parse    the syntax and its error texts ("invalid character 'x' after object key",
 *               "unexpected end of JSON input", "exceeded max depth" past 10000 levels), and
 *               the values as Go decodes them: a string's invalid UTF-8 bytes and lone
 *               surrogate escapes become U+FFFD; a number keeps its literal, so that the
 *               reader can refuse "1e3" or "5.5" for an int as Go does (gj_int).
 *   gj_field    Go's match of an object member to a struct field (exact or strings.EqualFold).
 *   gj_type_error  Go's UnmarshalTypeError texts.
 *   gj_quote    a string as Go's encoder writes it (HTML-safe escapes, U+2028/2029 escaped,
 *               \b \f \n \r \t, other controls as \u00XX, invalid UTF-8 as U+FFFD).
 *   go_quote    strconv.Quote, for the %q of Go's error texts.
 *
 * A decoded string never holds a NUL byte: U+0000 (\u0000 in the file) is kept as the bytes
 * C0 80 (as Java's modified UTF-8), which no decoded string otherwise holds, since invalid
 * UTF-8 became U+FFFD; gj_quote writes them as \u0000 and go_quote as \x00. Text that does
 * not come from gj_parse may hold any bytes: gj_utf8_clean makes it what Go's encoder would
 * write.
 *
 * The parser keeps no recursion: a file of 10000 nested arrays does not use the C stack.
 */
#ifndef CONSOLE_C_GOJSON_H
#define CONSOLE_C_GOJSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A growing text. On allocation failure it records the failure (oom) and keeps what it had;
 * every later append is ignored. */
struct buf {
	char *p;     /* NUL-terminated when len > 0 or after buf_str */
	size_t len, cap;
	bool oom;
	bool secret; /* set at the start: what it held is wiped as it grows and when it is freed */
};

void buf_add(struct buf *b, const void *data, size_t n);
void buf_adds(struct buf *b, const char *s);
__attribute__((format(printf, 2, 3))) void buf_addf(struct buf *b, const char *fmt, ...);
/* Room for n more bytes at the end (and the NUL after them), for the caller to write into
 * (a read straight into the buffer); when it must grow, it is allocated to exactly that size
 * (a 1 MiB read is one allocation of 1 MiB + 1, not a doubling to 2 MiB). NULL, and oom,
 * if memory runs out. The text is unchanged until buf_commit. */
char *buf_room(struct buf *b, size_t n);
/* n bytes written in buf_room's room are part of the text (n at most what was asked). */
void buf_commit(struct buf *b, size_t n);
/* The text so far ("" when empty; never NULL unless oom). */
const char *buf_str(struct buf *b);
void buf_free(struct buf *b);

enum gj_type { GJ_NULL, GJ_FALSE, GJ_TRUE, GJ_NUMBER, GJ_STRING, GJ_ARRAY, GJ_OBJECT };

struct gj {
	enum gj_type type;
	char *s;          /* STRING: the decoded text; NUMBER: the literal; NUL-terminated */
	size_t len;
	char *key;        /* a member of an OBJECT: its decoded name */
	size_t keylen;
	struct gj *child; /* ARRAY, OBJECT: the first member, in the file's order */
	struct gj *next;  /* the parent's next member */
};

/* Parse a whole document. On success *out is the top value (gj_free it); on failure -1, with
 * Go's text in err (no path: Go's caller adds "PATH: "). An allocation failure is
 * "cannot allocate memory". */
int gj_parse(const char *data, size_t len, struct gj **out, char *err, size_t errlen);
void gj_free(struct gj *v);

/* The first value of data, as Go's json.Decoder.Decode reads it (a request's body): white
 * space, then one value, whose syntax is checked as gj_parse's; nothing after it is looked
 * at (its first byte: *used). Errors: "EOF" when there is only white space, "unexpected EOF"
 * when the value is cut short, gj_parse's texts otherwise. */
int gj_parse_first(const char *data, size_t len, struct gj **out, size_t *used, char *err,
		   size_t errlen);

/* Whether an object member's name selects the struct field whose JSON name is field (ASCII):
 * as Go's v1 decoder, an exact match or strings.EqualFold (so "USERS", and the Kelvin sign
 * for k and the long s for s). The last matching member wins: callers walk them all. */
bool gj_field(const struct gj *member, const char *field);

/* The kind Go names in a type error: "number", "string", "bool", "array", "object". */
const char *gj_kind(const struct gj *v);

/* A NUMBER as Go decodes it into an int: an integer literal within [min, max] (Go's
 * strconv.ParseInt and the int's size: callers pass INT32_MIN, INT32_MAX for Go's int on the
 * SLC's 32-bit ARM). 0 and *v, or -1 (a type error). */
int gj_int(const struct gj *v, int64_t min, int64_t max, int64_t *out);

/* Go's UnmarshalTypeError text, in err:
 *   "json: cannot unmarshal KIND into Go value of type GOTYPE"            path NULL
 *   "json: cannot unmarshal KIND into Go struct field ROOT.PATH of type GOTYPE"  field
 *   "json: cannot unmarshal KIND into ROOT.PATH of type GOTYPE"           array element
 * KIND is gj_kind(v), or for a NUMBER refused as an int (with_literal) "number LITERAL".
 * PATH is the dotted path of the file's own member names and indexes ("users.0.name").
 * root names the top struct ("storeFile"); in_array: the value is an array element. */
void gj_type_error(char *err, size_t errlen, const struct gj *v, bool with_literal,
		   const char *root, const char *path, bool in_array, const char *gotype);

/* Append s (len bytes) as a JSON string, quotes included, as Go's encoder writes it. */
void gj_quote(struct buf *b, const char *s, size_t len);

/* Append s (len bytes) as Go's strconv.Quote writes it ("%q"). */
void go_quote(struct buf *b, const char *s, size_t len);

/* go_quote of a NUL-terminated string into out (outlen bytes, NUL-terminated, cut if need
 * be); returns out. For error texts. */
const char *go_quotes(const char *s, char *out, size_t outlen);

/* A malloc'd copy of s (len bytes) whose invalid UTF-8 bytes are each U+FFFD and whose NUL
 * bytes are C0 80: what Go's encoder would write of s, in gj_parse's form. NULL on
 * allocation failure; *outlen its length. */
char *gj_utf8_clean(const char *s, size_t len, size_t *outlen);

/* Go's utf8.DecodeRune: the rune at s (n > 0 bytes) and its size; an invalid byte is
 * U+FFFD with size 1. The pair C0 80 (gj_parse's NUL) is U+0000, size 2. */
int32_t go_decode_rune(const unsigned char *s, size_t n, size_t *size);

/* Go's unicode.IsSpace. */
bool go_is_space(int32_t r);

/* Go's utf8.DecodeRune of bytes that are not gj_parse's (C0 80 is two invalid bytes): the
 * rune at s (n > 0 bytes) and its size; an invalid byte is U+FFFD with size 1. */
int32_t go_utf8_rune(const unsigned char *s, size_t n, size_t *size);

/* Append the rune r as UTF-8 (U+0000 as the byte 0). */
void go_put_rune(struct buf *b, int32_t r);

/* strconv.IsPrint (unicode.IsPrint is the same). */
bool go_is_print(int32_t r);
/* strconv.Quote of bytes that are not gj_parse's (any text from outside: the environment, a
 * socket), so that C0 80 is "\xc0\x80" as Go writes it. */
void go_quote_bytes(struct buf *b, const char *s, size_t len);

/* strconv.Atoi with the SLC's Go int (32 bits): an optional sign and decimal digits, in
 * range. 0 and *out, or -1. */
int go_atoi(const char *s, int *out);

#endif
