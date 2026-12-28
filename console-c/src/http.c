/* SPDX-License-Identifier: GPL-2.0-only */
/* http: see http.h. The models are Go 1.27's net/http (readRequest, parseRequestLine,
 * ParseHTTPVersion, textproto's readMIMEHeader), net/url (ParseRequestURI, unescape,
 * validEncoded, escape, ParseQuery), ServeMux's cleanPath and path.Clean. */
#include "http.h"

#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* ---- bytes ---- */

/* RFC 7230's tchar (Go's httpguts.IsTokenRune for ASCII). */
static bool is_tchar(unsigned char c)
{
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
		return true;
	return c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

/* textproto's validHeaderValueByte: no control byte but HTAB. */
static bool value_byte(unsigned char c)
{
	return c >= 0x80 || (c >= 0x20 && c != 0x7f) || c == '\t';
}

static bool is_blank(char c)
{
	return c == ' ' || c == '\t';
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

/* Go's unescape: %XX decoded (a bad escape is -1), "+" a space when plus. out has room for
 * len + 1 bytes; it may be s itself. Returns the decoded length. */
static long unescape(const char *s, size_t len, char *out, bool plus)
{
	size_t o = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c == '%') {
			if (i + 2 >= len)
				return -1;
			int h = hexval((unsigned char)s[i + 1]), l = hexval((unsigned char)s[i + 2]);
			if (h < 0 || l < 0)
				return -1;
			out[o++] = (char)(h << 4 | l);
			i += 2;
		} else if (c == '+' && plus) {
			out[o++] = ' ';
		} else {
			out[o++] = (char)c;
		}
	}
	out[o] = '\0';
	return (long)o;
}

int http_path_unescape(const char *s, size_t len, char *out)
{
	if (unescape(s, len, out, false) < 0) {
		memcpy(out, s, len);
		out[len] = '\0';
		return -1;
	}
	return 0;
}

/* Go's shouldEscape(c, encodePath). */
static bool path_escapes(unsigned char c)
{
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
		return false;
	switch (c) {
	case '-': case '_': case '.': case '~':
	case '$': case '&': case '+': case ',': case '/': case ':': case ';': case '=': case '@':
		return false;
	default:
		return true;
	}
}

/* Go's validEncoded(s, encodePath). */
static bool valid_encoded(const char *s, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c != '\0' && strchr("!$&'()*+,;=:@[]%", c) != NULL)
			continue;
		if (path_escapes(c))
			return false;
	}
	return true;
}

void http_escaped_path(struct buf *out, const char *raw, size_t len, const char *path)
{
	if (valid_encoded(raw, len)) {
		buf_add(out, raw, len);
		return;
	}
	static const char hex[] = "0123456789ABCDEF";
	for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; p++) {
		if (path_escapes(*p)) {
			char e[3] = {'%', hex[*p >> 4], hex[*p & 15]};
			buf_add(out, e, 3);
		} else {
			buf_add(out, p, 1);
		}
	}
}

/* ---- the head ---- */

/* The request line [s, s + n): 0 if it is good (*r's method, minor, target bounds filled),
 * else 400 or 505. */
static int request_line(const char *s, size_t n, struct http_req *r, size_t *t_off,
			size_t *t_len)
{
	const char *sp1 = memchr(s, ' ', n);
	if (sp1 == NULL)
		return 400;
	const char *rest = sp1 + 1;
	size_t rn = n - (size_t)(rest - s);
	const char *sp2 = memchr(rest, ' ', rn);
	if (sp2 == NULL)
		return 400;
	size_t mlen = (size_t)(sp1 - s);
	if (mlen == 0 || mlen >= sizeof r->method)
		return 400;
	for (size_t i = 0; i < mlen; i++)
		if (!is_tchar((unsigned char)s[i]))
			return 400;
	const char *vers = sp2 + 1;
	size_t vlen = n - (size_t)(vers - s);
	/* ParseHTTPVersion */
	if (vlen != 8 || memcmp(vers, "HTTP/", 5) != 0 || vers[6] != '.' ||
	    vers[5] < '0' || vers[5] > '9' || vers[7] < '0' || vers[7] > '9')
		return 400;
	if (vers[5] != '1')
		return 505;
	size_t tlen = (size_t)(sp2 - rest);
	if (tlen == 0 || rest[0] != '/')
		return 400;
	for (size_t i = 0; i < tlen; i++) {
		unsigned char c = (unsigned char)rest[i];
		if (c < 0x20 || c == 0x7f)
			return 400;
	}
	memcpy(r->method, s, mlen);
	r->method[mlen] = '\0';
	r->minor = vers[7] - '0';
	*t_off = (size_t)(rest - s);
	*t_len = tlen;
	return 0;
}

/* The line starting at buf[i]: its end (before CR LF or LF) in *end and the start of the
 * next in *next; false if it has no LF within len. */
static bool line_at(const char *buf, size_t len, size_t i, size_t *end, size_t *next)
{
	const char *nl = memchr(buf + i, '\n', len - i);
	if (nl == NULL)
		return false;
	size_t e = (size_t)(nl - buf);
	*next = e + 1;
	if (e > i && buf[e - 1] == '\r')
		e--;
	*end = e;
	return true;
}

int http_parse_head(char *buf, size_t len, struct http_req *r, size_t *head_len)
{
	size_t end, next;
	if (!line_at(buf, len, 0, &end, &next))
		return len >= HTTP_HEADER_MAX ? 431 : 1;
	if (next > HTTP_HEADER_MAX)
		return 431;
	memset(r, 0, offsetof(struct http_req, path_store));
	size_t t_off, t_len;
	int rc = request_line(buf, end, r, &t_off, &t_len);
	if (rc != 0)
		return rc;

	/* the head's end: an empty line */
	size_t first_hdr = next, i = next, hend = 0;
	int nlines = 0;
	for (;;) {
		size_t e, nx;
		if (!line_at(buf, len, i, &e, &nx))
			return len >= HTTP_HEADER_MAX ? 431 : 1;
		if (nx > HTTP_HEADER_MAX)
			return 431;
		if (e == i) {
			hend = nx;
			break;
		}
		if (++nlines > HTTP_MAX_HEADERS)
			return 431;
		i = nx;
	}

	/* the header lines, checked before anything is changed */
	int hosts = 0;
	for (i = first_hdr; i < hend;) {
		size_t e = i, nx = hend;
		if (!line_at(buf, len, i, &e, &nx) || e == i)
			break; /* (the lines were found above: never short) */
		const char *colon = memchr(buf + i, ':', e - i);
		if (colon == NULL || colon == buf + i)
			return 400;
		for (const char *p = buf + i; p < colon; p++)
			if (!is_tchar((unsigned char)*p))
				return 400;
		for (const char *p = colon + 1; p < buf + e; p++)
			if (!value_byte((unsigned char)*p))
				return 400;
		if (colon - (buf + i) == 4 && strncasecmp(buf + i, "host", 4) == 0)
			hosts++;
		i = nx;
	}
	if (hosts > 1 || (hosts == 0 && r->minor >= 1))
		return 400;

	/* the target: the path decoded into path_store (a NUL in it refused) */
	const char *tgt = buf + t_off;
	const char *q = memchr(tgt, '?', t_len);
	size_t plen = q != NULL ? (size_t)(q - tgt) : t_len;
	long dl = unescape(tgt, plen, r->path_store, false);
	if (dl < 0 || strlen(r->path_store) != (size_t)dl)
		return 400;

	/* complete: NUL-terminate in place */
	buf[t_off + t_len] = '\0';
	r->target = buf + t_off;
	r->path = r->path_store;
	r->query = q != NULL ? buf + t_off + plen + 1 : buf + t_off + t_len;
	for (i = first_hdr; i < hend;) {
		size_t e = i, nx = hend;
		if (!line_at(buf, len, i, &e, &nx) || e == i)
			break; /* (the lines were found above: never short) */
		char *colon = memchr(buf + i, ':', e - i);
		*colon = '\0';
		char *v = colon + 1;
		char *ve = buf + e;
		while (v < ve && is_blank(*v))
			v++;
		while (ve > v && is_blank(ve[-1]))
			ve--;
		*ve = '\0';
		r->hdr[r->nhdr].name = buf + i;
		r->hdr[r->nhdr].value = v;
		r->nhdr++;
		i = nx;
	}
	*head_len = hend;
	return 0;
}

const char *http_get(const struct http_req *r, const char *name)
{
	for (int i = 0; i < r->nhdr; i++)
		if (strcasecmp(r->hdr[i].name, name) == 0)
			return r->hdr[i].value;
	return NULL;
}

/* ---- paths ---- */

/* Go's path.Clean of a rooted path p (n bytes) into out (room for n + 1). */
static size_t path_clean(const char *p, size_t n, char *out)
{
	size_t w = 1, r = 1, dotdot = 1;
	out[0] = '/';
	while (r < n) {
		if (p[r] == '/') {
			r++;
		} else if (p[r] == '.' && (r + 1 == n || p[r + 1] == '/')) {
			r++;
		} else if (p[r] == '.' && p[r + 1] == '.' && (r + 2 == n || p[r + 2] == '/')) {
			r += 2;
			if (w > dotdot) {
				w--;
				while (w > dotdot && out[w] != '/')
					w--;
			}
		} else {
			if (w != 1)
				out[w++] = '/';
			for (; r < n && p[r] != '/'; r++)
				out[w++] = p[r];
		}
	}
	out[w] = '\0';
	return w;
}

bool http_clean(const char *path, char *out, size_t outlen)
{
	size_t n = strlen(path);
	if (outlen < n + 2) {
		if (outlen > 0)
			out[0] = '\0';
		return true;
	}
	/* "/" first if missing: cleaned from a copy with it */
	char tmp[HTTP_HEADER_MAX + 2];
	const char *p = path;
	size_t pn = n;
	if (n == 0 || path[0] != '/') {
		if (n + 1 > sizeof tmp - 1) {
			out[0] = '\0';
			return true;
		}
		tmp[0] = '/';
		memcpy(tmp + 1, path, n + 1);
		p = tmp;
		pn = n + 1;
	} else if (n + 1 > sizeof tmp) {
		out[0] = '\0';
		return true;
	}
	size_t w = path_clean(p, pn, out);
	if (p[pn - 1] == '/' && !(w == 1 && out[0] == '/')) {
		out[w++] = '/';
		out[w] = '\0';
	}
	return strcmp(out, path) != 0;
}

/* ---- forms ---- */

int http_form(const char *body, size_t len, const char *key, char *out, size_t outlen)
{
	if (outlen > 0)
		out[0] = '\0';
	size_t klen = strlen(key);
	size_t i = 0;
	while (i < len) {
		const char *amp = memchr(body + i, '&', len - i);
		size_t pe = amp != NULL ? (size_t)(amp - body) : len;
		const char *pair = body + i;
		size_t pn = pe - i;
		i = amp != NULL ? pe + 1 : len;
		if (pn == 0 || memchr(pair, ';', pn) != NULL)
			continue;
		const char *eq = memchr(pair, '=', pn);
		size_t kn = eq != NULL ? (size_t)(eq - pair) : pn;
		const char *val = eq != NULL ? eq + 1 : pair + pn;
		size_t vn = pn - (size_t)(val - pair);
		/* the key, unescaped, must be key (a bad escape skips the pair) */
		char kbuf[256];
		if (kn >= sizeof kbuf)
			continue; /* longer than any key a route asks for: unescaped, too */
		long kl = unescape(pair, kn, kbuf, true);
		if (kl < 0 || (size_t)kl != klen || memcmp(kbuf, key, klen) != 0)
			continue;
		/* the value: checked whole, then put in out */
		long vl = 0;
		for (size_t k = 0; k < vn; k++) {
			if (val[k] == '%') {
				if (k + 2 >= vn || hexval((unsigned char)val[k + 1]) < 0 ||
				    hexval((unsigned char)val[k + 2]) < 0) {
					vl = -1;
					break;
				}
				k += 2;
			}
			vl++;
		}
		if (vl < 0)
			continue;
		size_t o = 0;
		for (size_t k = 0; k < vn; k++) {
			char c = val[k];
			if (c == '%') {
				c = (char)(hexval((unsigned char)val[k + 1]) << 4 |
					   hexval((unsigned char)val[k + 2]));
				k += 2;
			} else if (c == '+') {
				c = ' ';
			}
			if (o + 1 < outlen)
				out[o++] = c;
		}
		if (outlen > 0)
			out[o] = '\0';
		return (int)vl;
	}
	return -1;
}

/* ---- responses ---- */

const char *http_status_text(int status)
{
	switch (status) {
	case 100: return "Continue";
	case 101: return "Switching Protocols";
	case 102: return "Processing";
	case 103: return "Early Hints";
	case 200: return "OK";
	case 201: return "Created";
	case 202: return "Accepted";
	case 203: return "Non-Authoritative Information";
	case 204: return "No Content";
	case 205: return "Reset Content";
	case 206: return "Partial Content";
	case 207: return "Multi-Status";
	case 208: return "Already Reported";
	case 226: return "IM Used";
	case 300: return "Multiple Choices";
	case 301: return "Moved Permanently";
	case 302: return "Found";
	case 303: return "See Other";
	case 304: return "Not Modified";
	case 305: return "Use Proxy";
	case 307: return "Temporary Redirect";
	case 308: return "Permanent Redirect";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 402: return "Payment Required";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 405: return "Method Not Allowed";
	case 406: return "Not Acceptable";
	case 407: return "Proxy Authentication Required";
	case 408: return "Request Timeout";
	case 409: return "Conflict";
	case 410: return "Gone";
	case 411: return "Length Required";
	case 412: return "Precondition Failed";
	case 413: return "Request Entity Too Large";
	case 414: return "Request URI Too Long";
	case 415: return "Unsupported Media Type";
	case 416: return "Requested Range Not Satisfiable";
	case 417: return "Expectation Failed";
	case 418: return "I'm a teapot";
	case 421: return "Misdirected Request";
	case 422: return "Unprocessable Entity";
	case 423: return "Locked";
	case 424: return "Failed Dependency";
	case 425: return "Too Early";
	case 426: return "Upgrade Required";
	case 428: return "Precondition Required";
	case 429: return "Too Many Requests";
	case 431: return "Request Header Fields Too Large";
	case 451: return "Unavailable For Legal Reasons";
	case 500: return "Internal Server Error";
	case 501: return "Not Implemented";
	case 502: return "Bad Gateway";
	case 503: return "Service Unavailable";
	case 504: return "Gateway Timeout";
	case 505: return "HTTP Version Not Supported";
	case 506: return "Variant Also Negotiates";
	case 507: return "Insufficient Storage";
	case 508: return "Loop Detected";
	case 510: return "Not Extended";
	case 511: return "Network Authentication Required";
	default: return "";
	}
}

void http_head(struct buf *out, int status, const char *path, const char *ctype, size_t len,
	       const char *extra)
{
	buf_addf(out, "HTTP/1.1 %d %s\r\n", status, http_status_text(status));
	buf_adds(out, "Content-Security-Policy: default-src 'self'; style-src 'self' "
		      "'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; "
		      "form-action 'self'\r\n"
		      "X-Content-Type-Options: nosniff\r\n"
		      "Referrer-Policy: same-origin\r\n" HTTP_GUARD_HEADERS);
	if (path == NULL || strncmp(path, "/static/", 8) != 0)
		buf_adds(out, "Cache-Control: no-store\r\n");
	if (ctype != NULL)
		buf_addf(out, "Content-Type: %s\r\n", ctype);
	if (status != 204 && status != 304) /* no body, so no length (Go's bodyAllowedForStatus) */
		buf_addf(out, "Content-Length: %zu\r\n", len);
	buf_adds(out, "Connection: close\r\n");
	if (extra != NULL)
		buf_adds(out, extra);
	buf_adds(out, "\r\n");
}

/* ---- what lighttpd tells ---- */

const char *http_header_last(const struct http_req *r, const char *name)
{
	const char *v = NULL;
	for (int i = 0; i < r->nhdr; i++)
		if (strcasecmp(r->hdr[i].name, name) == 0)
			v = r->hdr[i].value;
	return v;
}

void http_forwarded_for(const struct http_req *r, char *out, size_t outlen)
{
	const char *v = http_header_last(r, "X-Forwarded-For");
	if (outlen == 0)
		return;
	snprintf(out, outlen, "-");
	if (v == NULL)
		return;
	const char *last = strrchr(v, ',');
	last = last != NULL ? last + 1 : v;
	while (is_blank(*last))
		last++;
	size_t n = strlen(last);
	while (n > 0 && is_blank(last[n - 1]))
		n--;
	if (n >= 7 && strncasecmp(last, "::ffff:", 7) == 0 && memchr(last + 7, ':', n - 7) == NULL) {
		last += 7;
		n -= 7;
	}
	char a[64];
	if (n == 0 || n >= sizeof a || n >= outlen)
		return;
	memcpy(a, last, n);
	a[n] = '\0';
	unsigned char bin[16];
	char *zone = strchr(a, '%');
	bool ok;
	if (zone != NULL) {
		*zone = '\0';
		ok = zone[1] != '\0' && inet_pton(AF_INET6, a, bin) == 1;
		*zone = '%';
	} else {
		ok = inet_pton(AF_INET, a, bin) == 1 || inet_pton(AF_INET6, a, bin) == 1;
	}
	if (ok)
		memcpy(out, a, n + 1);
}

/* Go's validCookieValueByte. */
static bool cookie_byte(unsigned char c)
{
	return c >= 0x20 && c < 0x7f && c != '"' && c != ';' && c != '\\';
}

bool http_cookie(const struct http_req *r, const char *name, char *out, size_t outlen)
{
	size_t nlen = strlen(name);
	for (int h = 0; h < r->nhdr; h++) {
		if (strcasecmp(r->hdr[h].name, "Cookie") != 0)
			continue;
		const char *s = r->hdr[h].value;
		while (*s != '\0') {
			const char *semi = strchr(s, ';');
			const char *pe = semi != NULL ? semi : s + strlen(s);
			const char *p = s;
			s = semi != NULL ? semi + 1 : pe;
			while (p < pe && is_blank(*p))
				p++;
			const char *e = pe;
			while (e > p && is_blank(e[-1]))
				e--;
			if (e <= p)
				continue;
			const char *eq = NULL;
			for (const char *k = p; k < e && eq == NULL; k++)
				if (*k == '=')
					eq = k;
			const char *ne = eq != NULL ? eq : e;
			while (ne > p && is_blank(ne[-1]))
				ne--;
			if ((size_t)(ne - p) != nlen || memcmp(p, name, nlen) != 0)
				continue;
			const char *v = eq != NULL ? eq + 1 : e;
			size_t vn = (size_t)(e - v);
			if (vn > 1 && v[0] == '"' && v[vn - 1] == '"') {
				v++;
				vn -= 2;
			}
			bool ok = true;
			for (size_t k = 0; k < vn; k++)
				ok = ok && cookie_byte((unsigned char)v[k]);
			if (!ok)
				continue;
			if (vn >= outlen)
				return false;
			memcpy(out, v, vn);
			out[vn] = '\0';
			return true;
		}
	}
	return false;
}
