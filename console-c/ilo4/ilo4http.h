/* SPDX-License-Identifier: GPL-2.0-only
 * Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
 *
 * HTTP/1.1 for the iLO's requests (appendix section 1) and the WebSocket's handshake. Header cap
 * 8 KB, body cap 16 KB; a body ends by Content-Length, by chunks or with the connection.
 */
#ifndef ILO4_ILO4HTTP_H
#define ILO4_ILO4HTTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"

#define ILO4HTTP_HDR_MAX 8192
#define ILO4HTTP_BODY_MAX 16384

typedef struct ilo4http_req {
    const char *path;
    const char *host; /* a name or an address, IPv6 without brackets */
    int port;
    const char *token;
    const char *cookie;
    const char *body; /* JSON, sent by POST; NULL: GET */
    int close_after;
    const char *ws_key; /* not NULL: the WebSocket's handshake */
    const char *origin;
    const char *protocol;
} ilo4http_req;

/* Bytes written, or 0 if the buffer is too small. An empty string is as good as NULL. */
size_t ilo4http_build(uint8_t *dst, size_t cap, const ilo4http_req *req);

typedef struct ilo4http_parser {
    int st;
    int error;
    int done;   /* the answer is whole */
    int status; /* not 0: the headers are whole */
    int close;  /* the iLO says that it closes the connection */
    uint8_t hdr[ILO4HTTP_HDR_MAX];
    size_t hdr_len;
    uint8_t body[ILO4HTTP_BODY_MAX];
    size_t body_len;
    char line[32];
    size_t line_len;
    size_t left;
} ilo4http_parser;

void ilo4http_init(ilo4http_parser *p);

/* Bytes consumed. Stops at the end of one response, on error, or when input ends: what comes
 * after a 101 is the caller's. */
size_t ilo4http_feed(ilo4http_parser *p, const uint8_t *data, size_t n);

/* The connection has ended: completes an answer without a length. */
void ilo4http_eof(ilo4http_parser *p);

/* Copy a header value. 1 found, 0 absent, -1 too long or with unprintable bytes. */
int ilo4http_header(const ilo4http_parser *p, const char *name, char *dst, size_t cap);

/* The value of the cookie sessionKey, from the Set-Cookie headers; as ilo4http_header. */
int ilo4http_cookie(const ilo4http_parser *p, char *dst, size_t cap);

/* The body as one JSON object (gj_free it), or NULL. */
struct gj *ilo4http_json(const ilo4http_parser *p);

/* The object's member of just this name; NULL: none. *twice is set if there are two. */
const struct gj *ilo4_member(const struct gj *o, const char *name, bool *twice);

#endif
