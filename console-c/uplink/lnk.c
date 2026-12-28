/* SPDX-License-Identifier: GPL-2.0-only */
/* lnk: see lnk.h. */
#include "lnk.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "jskim.h"

int lnk_fingerprint(const char *fp, char out[65], char *err, size_t errlen)
{
	size_t n = 0;
	bool hex = true;
	for (; *fp != '\0'; fp++) {
		if (*fp == ':' || *fp == ' ')
			continue;
		if (n < 64)
			out[n] = (char)tolower((unsigned char)*fp);
		hex = hex && isxdigit((unsigned char)*fp);
		n++;
	}
	out[n < 64 ? n : 64] = '\0';
	if (n != 64)
		snprintf(err, errlen, "the fingerprint has %zu hex digits, not 64", n);
	else if (!hex)
		snprintf(err, errlen, "the fingerprint is not hex digits");
	return n == 64 && hex ? 0 : -1;
}

int lnk_split(const char *addr, char *host, size_t hostlen, char *port, size_t portlen)
{
	const char *colon = strrchr(addr, ':'), *from = addr, *to = colon;
	if (colon == NULL)
		return -1;
	if (addr[0] == '[') {
		const char *close = strchr(addr, ']');
		if (close == NULL || close + 1 != colon || strchr(addr + 1, '[') != NULL ||
		    strchr(close + 1, ']') != NULL)
			return -1;
		from = addr + 1;
		to = close;
	} else if (memchr(addr, ':', (size_t)(colon - addr)) != NULL || strpbrk(addr, "[]") != NULL) {
		return -1;
	}
	if ((size_t)(to - from) >= hostlen || strlen(colon + 1) >= portlen)
		return -1;
	memmove(host, from, (size_t)(to - from));
	host[to - from] = '\0';
	strcpy(port, colon + 1);
	return 0;
}

static int join(const char *host, const char *port, char *out, size_t outlen)
{
	bool v6 = strchr(host, ':') != NULL || strchr(host, '%') != NULL;
	int n = snprintf(out, outlen, v6 ? "[%s]:%s" : "%s:%s", host, port);
	return n > 0 && (size_t)n < outlen ? 0 : -1;
}

/* s without the '[' and ']' around it (strings.Trim). */
static int trimmed(const char *s, char *out, size_t outlen)
{
	s += strspn(s, "[]");
	size_t n = strlen(s);
	while (n > 0 && (s[n - 1] == '[' || s[n - 1] == ']'))
		n--;
	if (n >= outlen)
		return -1;
	memcpy(out, s, n);
	out[n] = '\0';
	return 0;
}

int lnk_with_port(const char *addr, char *out, size_t outlen)
{
	char h[LNK_ADDR_MAX], p[LNK_ADDR_MAX];
	if (strlen(addr) >= LNK_ADDR_MAX - 8)
		return -1;
	if (lnk_split(addr, h, sizeof h, p, sizeof p) == 0) {
		int n = snprintf(out, outlen, "%s", addr);
		return (size_t)n < outlen ? 0 : -1;
	}
	return trimmed(addr, h, sizeof h) == 0 ? join(h, LNK_PORT, out, outlen) : -1;
}

void lnk_host(const char *addr, char *out, size_t outlen)
{
	char p[LNK_ADDR_MAX];
	if (lnk_split(addr, out, outlen, p, sizeof p) != 0)
		snprintf(out, outlen, "%s", addr);
}

/* An IPv6 address, with a zone perhaps. */
static bool is_v6(const char *s)
{
	char b[LNK_ADDR_MAX];
	struct in6_addr a;
	snprintf(b, sizeof b, "%s", s);
	char *zone = strchr(b, '%');
	if (zone != NULL) {
		if (zone[1] == '\0')
			return false;
		*zone = '\0';
	}
	return inet_pton(AF_INET6, b, &a) == 1;
}

static int count(const char *s, char c)
{
	int n = 0;
	for (; *s != '\0'; s++)
		n += *s == c;
	return n;
}

int lnk_address(const char *in, char *out, size_t outlen, char *err, size_t errlen)
{
	char a[LNK_ADDR_MAX], host[LNK_ADDR_MAX], port[LNK_ADDR_MAX] = LNK_PORT, q[2 * LNK_ADDR_MAX];
	const char *why = "is not an address";
	in += strspn(in, " \t\r\n");
	size_t n = strlen(in);
	while (n > 0 && strchr(" \t\r\n", in[n - 1]) != NULL)
		n--;
	if (n >= sizeof a) {
		snprintf(err, errlen, "the address is too long");
		return -1;
	}
	memcpy(a, in, n);
	a[n] = '\0';
	snprintf(host, sizeof host, "%s", a);
	if (a[0] == '[') {
		if (lnk_split(a, host, sizeof host, port, sizeof port) != 0) {
			snprintf(port, sizeof port, LNK_PORT);
			trimmed(a, host, sizeof host);
			if (a[n - 1] != ']' || count(a, '[') != 1 || count(a, ']') != 1)
				goto bad;
		}
		if (!is_v6(host)) {
			why = "is not an address: brackets are for an IPv6 address";
			goto bad;
		}
	} else if (count(a, ':') > 1) {
		if (!is_v6(a)) {
			why = "is not an address (an IPv6 address with a port needs brackets)";
			goto bad;
		}
	} else if (count(a, ':') == 1 && lnk_split(a, host, sizeof host, port, sizeof port) != 0) {
		goto bad;
	}
	if (host[0] == '\0' || strpbrk(host, " \t/@[]") != NULL)
		goto bad;
	int p;
	if (go_atoi(port, &p) != 0 || p < 1 || p > 65535) {
		snprintf(err, errlen, "%s: the port is not 1 to 65535", go_quotes(a, q, sizeof q));
		return -1;
	}
	if (join(host, port, out, outlen) == 0)
		return 0;
bad:
	snprintf(err, errlen, "%s %s", go_quotes(a, q, sizeof q), why);
	return -1;
}

/* A short name: one too long is none this knows. */
static int name(struct js v, char *out, size_t outlen)
{
	if (v.s != NULL && v.s[0] != '"')
		return -1;
	if (js_str(v, out, outlen) != 0)
		snprintf(out, outlen, "?");
	return 0;
}

int lnk_header(const char *line, size_t n, struct lnk_header *h)
{
	static const char *const names[] = {"type", "kind", "run", "from", "can", "port", "user", "access", "usb", "job"};
	struct js v[sizeof names / sizeof names[0]];
	memset(h, 0, sizeof *h);
	if (n >= LNK_HEADER_MAX || js_object(line, n, names, v, sizeof v / sizeof v[0]) < 0)
		return -1;
	if (name(v[0], h->type, sizeof h->type) != 0 || name(v[1], h->kind, sizeof h->kind) != 0 ||
	    name(v[2], h->run, sizeof h->run) != 0 || name(v[4], h->can, sizeof h->can) != 0 ||
	    name(v[6], h->user, sizeof h->user) != 0 || name(v[7], h->access, sizeof h->access) != 0 ||
	    name(v[8], h->usb, sizeof h->usb) != 0 || name(v[9], h->job, sizeof h->job) != 0)
		return -1;
	return js_u64(v[3], &h->from) != 0 || js_int(v[5], &h->port) != 0 ? -1 : 0;
}

bool lnk_can(const char *can, const char *word)
{
	size_t n = strlen(word);
	for (const char *p = can;; p += strcspn(p, " \t\n\v\f\r")) {
		p += strspn(p, " \t\n\v\f\r");
		if (*p == '\0')
			return false;
		if (strcspn(p, " \t\n\v\f\r") == n && memcmp(p, word, n) == 0)
			return true;
	}
}

const char *lnk_bad_person(const char *user, const char *level)
{
	if (strcmp(level, "watch") != 0 && strcmp(level, "use") != 0 && strcmp(level, "manage") != 0)
		return "the access is watch, use or manage";
	size_t n = strlen(user);
	bool ok = n >= 1 && n <= 32 && ((user[0] >= 'a' && user[0] <= 'z') || user[0] == '_') &&
		  strspn(user, "abcdefghijklmnopqrstuvwxyz0123456789_-") == n;
	return ok ? NULL : "the user is not a name mothership gives";
}

void lnk_base64(struct buf *out, const unsigned char *p, size_t n)
{
	static const char d[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	for (size_t i = 0; i < n; i += 3) {
		unsigned v = (unsigned)p[i] << 16 | (i + 1 < n ? (unsigned)p[i + 1] << 8 : 0) |
			     (i + 2 < n ? p[i + 2] : 0);
		char q[4] = {d[v >> 18], d[v >> 12 & 63], i + 1 < n ? d[v >> 6 & 63] : '=',
			     i + 2 < n ? d[v & 63] : '='};
		buf_add(out, q, 4);
	}
}

const char *lnk_time(time_t t, char out[40])
{
	struct tm tm;
	if (t == LNK_NO_TIME || gmtime_r(&t, &tm) == NULL)
		return strcpy(out, "0001-01-01T00:00:00Z");
	strftime(out, 40, "%Y-%m-%dT%H:%M:%SZ", &tm);
	return out;
}
