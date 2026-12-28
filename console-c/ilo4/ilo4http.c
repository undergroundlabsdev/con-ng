/* SPDX-License-Identifier: GPL-2.0-only
 * Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
 * Appendix section 1: login, rc_info, logout.
 */
#include "ilo4http.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

/* ---- requests ---- */

struct out {
    uint8_t *p;
    size_t cap, n;
    bool full;
};

static void put(struct out *o, const char *s) {
    size_t n = strlen(s);
    if (n > o->cap - o->n) {
        o->full = true;
        return;
    }
    memcpy(o->p + o->n, s, n);
    o->n += n;
}

static void put_header(struct out *o, const char *name, const char *value) {
    if (!value || !value[0]) return;
    put(o, name);
    put(o, value);
    put(o, "\r\n");
}

size_t ilo4http_build(uint8_t *dst, size_t cap, const ilo4http_req *req) {
    struct out o = {dst, cap, 0, false};
    bool v6 = strchr(req->host, ':') != NULL;
    char num[24];
    put(&o, req->body ? "POST " : "GET ");
    put(&o, req->path);
    put(&o, v6 ? " HTTP/1.1\r\nHost: [" : " HTTP/1.1\r\nHost: ");
    put(&o, req->host);
    if (v6) put(&o, "]");
    if (req->port != 443) {
        snprintf(num, sizeof num, ":%d", req->port);
        put(&o, num);
    }
    put(&o, "\r\nOData-Version: 4.0\r\n");
    put_header(&o, "X-Auth-Token: ", req->token);
    put_header(&o, "Cookie: sessionKey=", req->cookie);
    if (req->ws_key) {
        put(&o, "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
        put_header(&o, "Sec-WebSocket-Key: ", req->ws_key);
        put_header(&o, "Origin: ", req->origin);
        put_header(&o, "Sec-WebSocket-Protocol: ", req->protocol);
    } else {
        put(&o, req->close_after ? "Connection: close\r\n" : "Connection: keep-alive\r\n");
    }
    if (req->body) {
        snprintf(num, sizeof num, "%zu", strlen(req->body));
        put(&o, "Content-Type: application/json\r\n");
        put_header(&o, "Content-Length: ", num);
    }
    put(&o, "\r\n");
    if (req->body) put(&o, req->body);
    return o.full ? 0 : o.n;
}

/* ---- answers ---- */

enum { ST_HEAD, ST_LENGTH, ST_CHUNK_SIZE, ST_CHUNK, ST_CHUNK_END, ST_TRAILER, ST_TO_THE_END };

void ilo4http_init(ilo4http_parser *p) {
    explicit_bzero(p, sizeof *p);
}

struct header {
    const char *name, *val;
    size_t name_n, val_n;
};

/* The header after the line at *at, which moves on: 1, 0 at the end, -1 if it is none. */
static int next_header(const ilo4http_parser *p, size_t *at, struct header *h) {
    const char *s = (const char *)p->hdr + *at;
    const char *end = (const char *)p->hdr + p->hdr_len;
    const char *eol = memmem(s, (size_t)(end - s), "\r\n", 2);
    const char *colon;
    if (!eol || eol == s) return 0;
    colon = memchr(s, ':', (size_t)(eol - s));
    if (!colon || colon == s) return -1;
    h->name = s;
    h->name_n = (size_t)(colon - s);
    for (colon++; colon < eol && (*colon == ' ' || *colon == '\t'); colon++);
    h->val = colon;
    h->val_n = (size_t)(eol - colon);
    while (h->val_n && (h->val[h->val_n - 1] == ' ' || h->val[h->val_n - 1] == '\t')) h->val_n--;
    *at = (size_t)(eol + 2 - (const char *)p->hdr);
    return 1;
}

static bool is_name(const struct header *h, const char *name) {
    return h->name_n == strlen(name) && strncasecmp(h->name, name, h->name_n) == 0;
}

static bool has_word(const struct header *h, const char *word) {
    size_t n = strlen(word);
    for (size_t i = 0; i + n <= h->val_n; i++)
        if (strncasecmp(h->val + i, word, n) == 0) return true;
    return false;
}

static size_t first_header(const ilo4http_parser *p) {
    const uint8_t *eol = memmem(p->hdr, p->hdr_len, "\r\n", 2);
    return eol ? (size_t)(eol - p->hdr) + 2 : p->hdr_len;
}

static bool digit(int c) {
    return c >= '0' && c <= '9';
}

/* The status and how the body ends: false if this cannot be read. */
static bool read_head(ilo4http_parser *p) {
    const uint8_t *h = p->hdr;
    size_t at = first_header(p);
    struct header x;
    bool has_len = false, chunked = false;
    int r;
    /* "HTTP/1.1 200" */
    if (at < 14 || memcmp(h, "HTTP/1.", 7) != 0 || h[8] != ' ' || !digit(h[9]) || !digit(h[10]) || !digit(h[11]))
        return false;
    p->close = h[7] == '0';
    while ((r = next_header(p, &at, &x)) > 0) {
        if (is_name(&x, "Content-Length")) {
            size_t v = 0;
            if (x.val_n == 0) return false;
            for (size_t k = 0; k < x.val_n; k++) {
                if (!digit((unsigned char)x.val[k])) return false;
                v = v * 10 + (size_t)(x.val[k] - '0');
                if (v > ILO4HTTP_BODY_MAX) return false;
            }
            if (has_len && v != p->left) return false;
            has_len = true;
            p->left = v;
        } else if (is_name(&x, "Transfer-Encoding")) {
            if (x.val_n != 7 || !has_word(&x, "chunked")) return false;
            chunked = true;
        } else if (is_name(&x, "Connection") && has_word(&x, "close")) {
            p->close = 1;
        }
    }
    if (r < 0 || (has_len && chunked)) return false;
    p->status = (h[9] - '0') * 100 + (h[10] - '0') * 10 + (h[11] - '0');
    if (p->status == 101 || p->status == 204 || (has_len && p->left == 0)) p->done = 1;
    else if (chunked) p->st = ST_CHUNK_SIZE;
    else if (has_len) p->st = ST_LENGTH;
    else {
        p->st = ST_TO_THE_END;
        p->close = 1;
    }
    return p->status >= 101;
}

/* One line of the chunks, without its end. */
static bool chunk_line(ilo4http_parser *p) {
    size_t v = 0;
    size_t k;
    if (p->st == ST_CHUNK_END) {
        p->st = ST_CHUNK_SIZE;
        return p->line_len == 0;
    }
    if (p->st == ST_TRAILER) {
        p->done = p->line_len == 0;
        return true;
    }
    for (k = 0; k < p->line_len && p->line[k] != ';' && p->line[k] != ' '; k++) {
        const char *hex = "0123456789abcdef0123456789ABCDEF";
        const char *d = p->line[k] ? strchr(hex, p->line[k]) : NULL;
        if (!d) return false;
        v = v * 16 + (size_t)(d - hex) % 16;
        if (v > ILO4HTTP_BODY_MAX) return false;
    }
    p->left = v;
    p->st = v ? ST_CHUNK : ST_TRAILER;
    return k > 0;
}

size_t ilo4http_feed(ilo4http_parser *p, const uint8_t *data, size_t n) {
    size_t i = 0;
    while (i < n && !p->done && !p->error) {
        if (p->st == ST_HEAD) {
            p->hdr[p->hdr_len++] = data[i++];
            if (p->hdr_len >= 4 && memcmp(p->hdr + p->hdr_len - 4, "\r\n\r\n", 4) == 0) p->error = !read_head(p);
            else if (p->hdr_len == ILO4HTTP_HDR_MAX) p->error = 1;
        } else if (p->st == ST_LENGTH || p->st == ST_CHUNK || p->st == ST_TO_THE_END) {
            size_t take = n - i;
            if (p->st != ST_TO_THE_END && take > p->left) take = p->left;
            if (take > ILO4HTTP_BODY_MAX - p->body_len) {
                p->error = 1;
                break;
            }
            memcpy(p->body + p->body_len, data + i, take);
            p->body_len += take;
            i += take;
            if (p->st == ST_TO_THE_END) break;
            p->left -= take;
            if (p->left == 0) {
                if (p->st == ST_LENGTH) p->done = 1;
                else p->st = ST_CHUNK_END;
            }
        } else {
            /* A line of the chunks; a longer one is kept only by its length. */
            char c = (char)data[i++];
            size_t len = p->line_len++;
            if (len < sizeof p->line) p->line[len] = c;
            if (c != '\n') {
                if (len >= (p->st == ST_TRAILER ? 200 : sizeof p->line)) p->error = 1;
                continue;
            }
            if (len == 0 || (len <= sizeof p->line && p->line[len - 1] != '\r')) p->error = 1;
            p->line_len = len ? len - 1 : 0;
            if (!p->error && !chunk_line(p)) p->error = 1;
            p->line_len = 0;
        }
    }
    return i;
}

void ilo4http_eof(ilo4http_parser *p) {
    if (p->st == ST_TO_THE_END && !p->error) p->done = 1;
}

/* n bytes that may stand in a header: 1, or -1 and nothing. */
static int take(char *dst, size_t cap, const char *s, size_t n) {
    dst[0] = 0;
    if (n >= cap) return -1;
    for (size_t i = 0; i < n; i++)
        if (s[i] < 0x20 || s[i] > 0x7e) return -1;
    memcpy(dst, s, n);
    dst[n] = 0;
    return 1;
}

int ilo4http_header(const ilo4http_parser *p, const char *name, char *dst, size_t cap) {
    size_t at = first_header(p);
    struct header h;
    dst[0] = 0;
    while (next_header(p, &at, &h) > 0)
        if (is_name(&h, name)) return take(dst, cap, h.val, h.val_n);
    return 0;
}

int ilo4http_cookie(const ilo4http_parser *p, char *dst, size_t cap) {
    static const char key[] = "sessionKey=";
    size_t at = first_header(p);
    struct header h;
    dst[0] = 0;
    while (next_header(p, &at, &h) > 0) {
        size_t n = sizeof key - 1;
        size_t end;
        if (!is_name(&h, "Set-Cookie") || h.val_n < n || memcmp(h.val, key, n) != 0) continue;
        for (end = n; end < h.val_n && h.val[end] != ';' && h.val[end] != ' '; end++);
        if (end > n) return take(dst, cap, h.val + n, end - n);
    }
    return 0;
}

struct gj *ilo4http_json(const ilo4http_parser *p) {
    struct gj *v = NULL;
    char err[200];
    if (gj_parse((const char *)p->body, p->body_len, &v, err, sizeof err) != 0) return NULL;
    if (v->type == GJ_OBJECT) return v;
    gj_free(v);
    return NULL;
}

const struct gj *ilo4_member(const struct gj *o, const char *name, bool *twice) {
    const struct gj *found = NULL;
    for (const struct gj *m = o->child; m; m = m->next) {
        if (strcmp(m->key, name) != 0) continue;
        if (found) *twice = true;
        found = m;
    }
    return found;
}
