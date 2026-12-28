/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * http: the pure parts of the web server (webd): a request's head read as Go's net/http reads
 * it (Go 1.27), Go's ServeMux path cleaning, form values as url.ParseQuery decodes them, and
 * the head of a response with the headers every response carries (contracts W §2.6).
 *
 * Requests come from lighttpd over a Unix socket (W §10): one HTTP/1.1 request per
 * connection, a cleaned path, a lower-case Host, a body only with Content-Length. Anything
 * else is still parsed as Go would, or refused:
 *
 *   400  a request line that is not METHOD SP TARGET SP HTTP/M.N, a method that is not a
 *        token (or longer than 15 bytes), a target that does not start with "/" or holds a
 *        control byte, a bad %-escape in the path, a path that decodes to a NUL byte (Go
 *        would keep it; C strings cannot), a header line without a colon, with a name that
 *        is not a token, a value with a control byte, a folded line, no Host in HTTP/1.1,
 *        more than one Host
 *   431  a head over HTTP_HEADER_MAX bytes, or more than HTTP_MAX_HEADERS header lines
 *   505  a version that is not 1.x ("PRI * HTTP/2.0", HTTP/2's preface, among them)
 *
 * Lines may end in CRLF or LF alone (as Go's textproto). The request line is checked as soon
 * as it is whole, so a wrong version or a malformed line is answered before the rest comes.
 */
#ifndef CONSOLE_C_HTTP_H
#define CONSOLE_C_HTTP_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

#define HTTP_HEADER_MAX 8192   /* the request line and headers, the blank line included */
#define HTTP_HEADER_MS 10000   /* for the whole request, from the connection's start */
#define HTTP_MAX_HEADERS 64

struct http_hdr {
	const char *name, *value; /* the value without its leading and trailing blanks */
};

/* A request's head: pointers into the caller's buffer (NUL-terminated in place), but for
 * path, which is kept in path_store (Go's URL.Path: decoded once; never longer than the
 * target, so it always fits). body and body_len are the caller's (webd's) to fill. */
struct http_req {
	char method[16];
	char *target;  /* the request-target as sent ("/a%20b?x=1") */
	char *path;    /* the target's path decoded ("/a b"), in path_store */
	char *query;   /* the raw query after the first "?" ("x=1"), "" if none */
	struct http_hdr hdr[HTTP_MAX_HEADERS];
	int nhdr;
	int minor;     /* HTTP/1.minor */
	const char *body;
	size_t body_len;
	char path_store[HTTP_HEADER_MAX];
};

/* Parse the head at the start of buf (len bytes so far). 0: complete, *r filled, *head_len
 * the head's length (the blank line included; what follows is the body), and buf changed in
 * place (call it no more on this buffer); 1: more is needed (buf unchanged); else the status
 * to answer: 400, 431 or 505 (above). */
int http_parse_head(char *buf, size_t len, struct http_req *r, size_t *head_len);

/* The first header named name (case-insensitively), or NULL. */
const char *http_get(const struct http_req *r, const char *name);

/* Go's cleanPath as ServeMux applies it to a request's (escaped) path: "/" first if missing,
 * path.Clean, the trailing slash kept. out must have room for strlen(path) + 2 bytes (else it
 * is "" and the answer true). true when out differs from path. */
bool http_clean(const char *path, char *out, size_t outlen);

/* The first value of key in an application/x-www-form-urlencoded body, as Go's
 * url.ParseQuery decodes it: pairs split on "&", a pair holding ";" or a bad %-escape (in
 * its key or value) skipped, "+" a space. The value goes into out (NUL-terminated, cut to
 * outlen - 1 bytes). Returns its whole length (as snprintf: more than outlen - 1 when it was
 * cut), or -1 when key is not there (out ""). */
int http_form(const char *body, size_t len, const char *key, char *out, size_t outlen);

/* What keeps the pages of the other ports of this name out of ours (Go's guard.Headers). */
#define HTTP_GUARD_HEADERS                              \
	"X-Frame-Options: DENY\r\n"                     \
	"Cross-Origin-Opener-Policy: same-origin\r\n"   \
	"Cross-Origin-Resource-Policy: same-origin\r\n" \
	"Origin-Agent-Cluster: ?1\r\n"

/* A response's head into out: the status line ("HTTP/1.1 404 Not Found", Go's texts), the
 * headers of W §2.6 (Cache-Control: no-store unless path, the decoded path, starts with
 * "/static/"; NULL is no path), Content-Type when ctype is not NULL, Content-Length: len
 * (not for 204 and 304, which have no body),
 * Connection: close, extra (whole lines with their CRLF; NULL for none), the blank line. */
void http_head(struct buf *out, int status, const char *path, const char *ctype, size_t len,
	       const char *extra);

/* Go's http.StatusText ("" for a code it does not know). */
const char *http_status_text(int status);

/* The value of the last header of that name (any case), or NULL. */
const char *http_header_last(const struct http_req *r, const char *name);

/* The client's address as lighttpd saw it (ruling R3): the last element of the last
 * X-Forwarded-For header, without blanks; "::ffff:a.b.c.d" written "a.b.c.d"; "-" when there
 * is none, it is empty, it is not an IPv4 or IPv6 address, or it does not fit in outlen. */
void http_forwarded_for(const struct http_req *r, char *out, size_t outlen);

/* The value of the first valid cookie named name in the Cookie headers, as Go's r.Cookie
 * (quotes taken off; a value with a byte Go refuses is skipped). true and out (NUL-terminated)
 * when there is one that fits in outlen - 1 bytes; false otherwise. */
bool http_cookie(const struct http_req *r, const char *name, char *out, size_t outlen);

/* Go's URL.EscapedPath of a request whose raw path (the target up to "?") is raw, len bytes,
 * and decoded path is path: raw itself when it is a valid encoding (validEncoded), else path
 * escaped as Go escapes a path (url.PathEscape's rules, "/" kept). Appended to out. */
void http_escaped_path(struct buf *out, const char *raw, size_t len, const char *path);

/* Go's url.PathUnescape of s (len bytes) into out (room for len + 1 bytes): %XX decoded, "+"
 * kept. 0, or -1 for a bad escape (out then holds s unchanged, as Go's firstSegment keeps
 * a segment it cannot unescape). */
int http_path_unescape(const char *s, size_t len, char *out);

#endif
