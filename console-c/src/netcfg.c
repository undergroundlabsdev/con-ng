/* SPDX-License-Identifier: GPL-2.0-only */
/* netcfg: see netcfg.h. The models are console/internal/netcfg/netcfg.go, networkFiles in
 * console/cmd/con-consoled/network.go, and from Go's library net/netip (ParseAddr,
 * ParsePrefix, Addr.String, Prefix.Contains, Prefix.Overlaps), net (SplitHostPort,
 * JoinHostPort) and encoding/json's v1 decoder (decode.go: object, array, literalStore). */
#include "netcfg.h"

#include <errno.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "safefile.h"

/* A text of the settings: NULL is "". */
static const char *S(const char *s)
{
	return s != NULL ? s : "";
}

/* ---- errors ---- */

/* fmt with %s (a text), %q (a text as Go's %q) and %d (an int), into err. Always -1. */
static int failf(char *err, size_t errlen, const char *fmt, ...)
{
	struct buf b = {0};
	va_list ap;
	va_start(ap, fmt);
	for (const char *p = fmt; *p != '\0'; p++) {
		if (*p != '%' || p[1] == '\0') {
			buf_add(&b, p, 1);
			continue;
		}
		switch (*++p) {
		case 's':
			buf_adds(&b, va_arg(ap, const char *));
			break;
		case 'q': {
			const char *s = va_arg(ap, const char *);
			go_quote(&b, s, strlen(s));
			break;
		}
		case 'd':
			buf_addf(&b, "%d", va_arg(ap, int));
			break;
		default:
			buf_add(&b, p, 1);
		}
	}
	va_end(ap);
	if (err != NULL && errlen > 0)
		snprintf(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
	buf_free(&b);
	return -1;
}

static int fail_oom(char *err, size_t errlen)
{
	errno = ENOMEM;
	return failf(err, errlen, "cannot allocate memory");
}

/* ---- IP addresses, as Go's net/netip ---- */

/* An address: IPv4 (4 bytes in b) or IPv6 (16), and an IPv6 zone (the text after '%', never
 * empty; NULL: none). */
struct ip {
	int fam; /* 4 or 6 */
	uint8_t b[16];
	const char *zone;
	size_t zlen;
};

/* The longest address text ip_str writes ("ffff:...:ffff", or "::ffff:" and an IPv4). */
#define IP_STR 48
/* ... and a prefix's ("ADDR/BITS"). */
#define NET_STR (IP_STR + 16)

/* parseIPv4Fields: four decimal fields 0-255, no leading zero, nothing else. */
static bool v4_fields(const char *s, size_t len, uint8_t out[4])
{
	int val = 0, pos = 0, dig = 0;
	for (size_t i = 0; i < len; i++) {
		char c = s[i];
		if (c >= '0' && c <= '9') {
			if (dig == 1 && val == 0)
				return false;
			val = val * 10 + (c - '0');
			dig++;
			if (val > 255)
				return false;
		} else if (c == '.') {
			if (i == 0 || i == len - 1 || s[i - 1] == '.' || pos == 3)
				return false;
			out[pos++] = (uint8_t)val;
			val = 0;
			dig = 0;
		} else {
			return false;
		}
	}
	if (pos < 3)
		return false;
	out[3] = (uint8_t)val;
	return true;
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/* parseIPv6: groups of 1-4 hex digits, one "::", an IPv4 in the last 32 bits, a zone. */
static bool parse_v6(const char *in, size_t inlen, struct ip *a)
{
	const char *s = in;
	size_t n = inlen;
	a->zone = NULL;
	a->zlen = 0;
	const char *pct = memchr(in, '%', inlen);
	if (pct != NULL) {
		n = (size_t)(pct - in);
		a->zone = pct + 1;
		a->zlen = inlen - n - 1;
		if (a->zlen == 0)
			return false;
	}
	uint8_t ip[16] = {0};
	int ellipsis = -1;
	if (n >= 2 && s[0] == ':' && s[1] == ':') {
		ellipsis = 0;
		s += 2;
		n -= 2;
		if (n == 0) {
			a->fam = 6;
			memset(a->b, 0, sizeof a->b);
			return true;
		}
	}
	int i = 0;
	while (i < 16) {
		size_t off = 0;
		uint32_t acc = 0;
		for (; off < n; off++) {
			int v = hexval(s[off]);
			if (v < 0)
				break;
			acc = (acc << 4) + (uint32_t)v;
			if (off > 3 || acc > 0xffff)
				return false;
		}
		if (off == 0)
			return false;
		if (off < n && s[off] == '.') {
			if ((ellipsis < 0 && i != 12) || i + 4 > 16)
				return false;
			if (!v4_fields(s, n, ip + i))
				return false;
			n = 0;
			i += 4;
			break;
		}
		ip[i] = (uint8_t)(acc >> 8);
		ip[i + 1] = (uint8_t)acc;
		i += 2;
		s += off;
		n -= off;
		if (n == 0)
			break;
		if (s[0] != ':' || n == 1)
			return false;
		s++;
		n--;
		if (s[0] == ':') {
			if (ellipsis >= 0)
				return false;
			ellipsis = i;
			s++;
			n--;
			if (n == 0)
				break;
		}
	}
	if (n != 0)
		return false;
	if (i < 16) {
		if (ellipsis < 0)
			return false;
		int k = 16 - i;
		for (int j = i - 1; j >= ellipsis; j--)
			ip[j + k] = ip[j];
		memset(ip + ellipsis, 0, (size_t)k);
	} else if (ellipsis >= 0) {
		return false;
	}
	a->fam = 6;
	memcpy(a->b, ip, sizeof ip);
	return true;
}

/* ParseAddr of s's first len bytes: the first '.', ':' or '%' says which form it is. */
static bool parse_addr_n(const char *s, size_t len, struct ip *a)
{
	for (size_t i = 0; i < len; i++) {
		switch (s[i]) {
		case '.':
			memset(a, 0, sizeof *a);
			a->fam = 4;
			return v4_fields(s, len, a->b);
		case ':':
			return parse_v6(s, len, a);
		case '%':
			return false;
		}
	}
	return false;
}

static bool parse_addr(const char *s, struct ip *a)
{
	return parse_addr_n(s, strlen(s), a);
}

/* ParsePrefix: ADDR/BITS split at the last '/', no zone, BITS decimal without sign or
 * leading zero, at most 32 (IPv4) or 128. */
static bool parse_prefix(const char *s, struct ip *a, int *bits)
{
	const char *slash = strrchr(s, '/');
	if (slash == NULL || !parse_addr_n(s, (size_t)(slash - s), a))
		return false;
	if (a->fam == 6 && a->zone != NULL)
		return false;
	const char *bs = slash + 1;
	if (strlen(bs) > 1 && (bs[0] < '1' || bs[0] > '9'))
		return false;
	int v;
	if (go_atoi(bs, &v) != 0 || v < 0 || v > (a->fam == 4 ? 32 : 128))
		return false;
	*bits = v;
	return true;
}

static bool is4in6(const struct ip *a)
{
	static const uint8_t pre[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
	return a->fam == 6 && memcmp(a->b, pre, sizeof pre) == 0;
}

/* The IPv6 tests, for an IPv6 address that is not IPv4-mapped. */
static bool link_local6(const struct ip *a)
{
	return a->b[0] == 0xfe && (a->b[1] & 0xc0) == 0x80;
}

static bool multicast6(const struct ip *a)
{
	return a->b[0] == 0xff;
}

static bool loopback6(const struct ip *a)
{
	static const uint8_t one[16] = {[15] = 1};
	return memcmp(a->b, one, sizeof one) == 0;
}

/* Addr ==: the same family, bytes and zone. */
static bool ip_eq(const struct ip *a, const struct ip *b)
{
	if (a->fam != b->fam || memcmp(a->b, b->b, a->fam == 4 ? 4 : 16) != 0)
		return false;
	if ((a->zone == NULL) != (b->zone == NULL))
		return false;
	return a->zone == NULL || (a->zlen == b->zlen && memcmp(a->zone, b->zone, a->zlen) == 0);
}

/* Addr.Less of two IPv4 addresses (the only ones compared). */
static bool ip4_less(const struct ip *a, const struct ip *b)
{
	return memcmp(a->b, b->b, 4) < 0;
}

static uint32_t ip4_u32(const struct ip *a)
{
	return (uint32_t)a->b[0] << 24 | (uint32_t)a->b[1] << 16 | (uint32_t)a->b[2] << 8 | a->b[3];
}

static void ip4_set(struct ip *a, uint32_t v)
{
	memset(a, 0, sizeof *a);
	a->fam = 4;
	a->b[0] = (uint8_t)(v >> 24);
	a->b[1] = (uint8_t)(v >> 16);
	a->b[2] = (uint8_t)(v >> 8);
	a->b[3] = (uint8_t)v;
}

/* Whether a's and b's first bits bits are the same. */
static bool same_bits(const uint8_t *a, const uint8_t *b, int bits)
{
	int full = bits / 8, rest = bits % 8;
	if (memcmp(a, b, (size_t)full) != 0)
		return false;
	if (rest == 0)
		return true;
	uint8_t m = (uint8_t)(0xff << (8 - rest));
	return (a[full] & m) == (b[full] & m);
}

/* Prefix.Masked: the address with all but its first bits bits zero. */
static struct ip masked(const struct ip *a, int bits)
{
	struct ip m = *a;
	m.zone = NULL;
	m.zlen = 0;
	int len = a->fam == 4 ? 4 : 16;
	for (int i = 0; i < len; i++) {
		int keep = bits - 8 * i;
		if (keep <= 0)
			m.b[i] = 0;
		else if (keep < 8)
			m.b[i] &= (uint8_t)(0xff << (8 - keep));
	}
	return m;
}

/* Prefix.Contains: x is of p's family (an IPv4-mapped address is IPv6), has no zone, and
 * its first bits bits are p's. */
static bool contains(const struct ip *p, int bits, const struct ip *x)
{
	return x->zone == NULL && x->fam == p->fam && same_bits(p->b, x->b, bits);
}

/* Addr.String, the zone left out (no address written has one: the checks refuse them). */
static const char *ip_str(const struct ip *a, char out[IP_STR])
{
	if (a->fam == 4 || is4in6(a)) {
		const uint8_t *v = a->fam == 4 ? a->b : a->b + 12;
		snprintf(out, IP_STR, "%s%u.%u.%u.%u", a->fam == 4 ? "" : "::ffff:", v[0], v[1], v[2],
			 v[3]);
		return out;
	}
	unsigned w[8];
	for (int i = 0; i < 8; i++)
		w[i] = (unsigned)a->b[2 * i] << 8 | a->b[2 * i + 1];
	/* the longest run of two or more zero groups, the first of equals: "::" */
	int zs = -1, ze = -1;
	for (int i = 0; i < 8; i++) {
		int j = i;
		while (j < 8 && w[j] == 0)
			j++;
		if (j - i >= 2 && j - i > ze - zs) {
			zs = i;
			ze = j;
		}
	}
	size_t n = 0;
	out[0] = '\0';
	for (int i = 0; i < 8; i++) {
		if (i == zs) {
			n += (size_t)snprintf(out + n, IP_STR - n, "::");
			i = ze;
			if (i >= 8)
				break;
		} else if (i > 0) {
			n += (size_t)snprintf(out + n, IP_STR - n, ":");
		}
		n += (size_t)snprintf(out + n, IP_STR - n, "%x", w[i]);
	}
	return out;
}

void netcfg_ip_text(int family, const unsigned char *b, char out[NETCFG_IP_TEXT])
{
	struct ip a = {.fam = family == AF_INET ? 4 : 6};
	memcpy(a.b, b, a.fam == 4 ? 4 : 16);
	if (a.fam == 6 && is4in6(&a)) { /* net.IP's String: an IPv4-mapped address is dotted */
		snprintf(out, NETCFG_IP_TEXT, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
		return;
	}
	char s[IP_STR];
	snprintf(out, NETCFG_IP_TEXT, "%s", ip_str(&a, s));
}

/* Prefix.String of the masked prefix: "ADDR/BITS". */
static const char *net_str(const struct ip *a, int bits, char out[NET_STR])
{
	char s[IP_STR];
	struct ip m = masked(a, bits);
	snprintf(out, NET_STR, "%s/%d", ip_str(&m, s), bits);
	return out;
}

/* address4or6: an IPv4 or IPv6 address (not IPv4-mapped), no zone. */
static bool address4or6(const char *s)
{
	struct ip a;
	return parse_addr(s, &a) && a.zone == NULL && (a.fam == 4 || !is4in6(&a));
}

/* canon: an address re-made from its parsed form; anything else (a checked host name) as
 * it is. */
static void canon(struct buf *b, const char *s)
{
	struct ip a;
	char t[IP_STR];
	buf_adds(b, parse_addr(s, &a) ? ip_str(&a, t) : s);
}

/* ---- host names, syslog ---- */

/* validHost: 1 to 253 bytes, labels joined by '.', each ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}
 * [A-Za-z0-9])?$. */
static bool alnum(char c)
{
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

static bool valid_host(const char *h)
{
	size_t len = strlen(h);
	if (len == 0 || len > 253)
		return false;
	for (const char *l = h;;) {
		size_t n = strcspn(l, ".");
		if (n == 0 || n > 63 || !alnum(l[0]) || !alnum(l[n - 1]))
			return false;
		for (size_t i = 1; i + 1 < n; i++)
			if (!alnum(l[i]) && l[i] != '-')
				return false;
		if (l[n] == '\0')
			return true;
		l += n + 1;
	}
}

/* net.SplitHostPort: whether hp splits, and where its host (at *ho, *hl bytes) and its port
 * (from *po to the end) are; nothing is set when it does not. */
static bool split_host_port(const char *hp, size_t *ho, size_t *hl, size_t *po)
{
	const char *last = strrchr(hp, ':');
	if (last == NULL)
		return false;
	size_t i = (size_t)(last - hp), host = 0, hostlen = i, j = 0, k = 0;
	if (hp[0] == '[') {
		const char *e = strchr(hp, ']');
		if (e == NULL)
			return false;
		size_t end = (size_t)(e - hp);
		if (end + 1 != i) /* at the end of hp, or not just before the last ':' */
			return false;
		host = 1;
		hostlen = end - 1;
		j = 1;
		k = end + 1;
	} else if (memchr(hp, ':', i) != NULL) {
		return false;
	}
	if (strchr(hp + j, '[') != NULL || strchr(hp + k, ']') != NULL)
		return false;
	*ho = host;
	*hl = hostlen;
	*po = i + 1;
	return true;
}

/* syslogTarget: the server as "host:port" ("[v6]:port") into out, or -1 with Go's text. */
static int syslog_target(const char *s, struct buf *out, char *err, size_t errlen)
{
	size_t ho = 0, hl = strlen(s), po = 0;
	const char *port = "514";
	if (split_host_port(s, &ho, &hl, &po))
		port = s + po;
	else if (s[0] == '[')
		return failf(err, errlen,
			     "the syslog server %q: an IPv6 address with a port is [address]:port", s);
	int n;
	if (go_atoi(port, &n) != 0 || n < 1 || n > 65535)
		return failf(err, errlen, "the syslog server %q: the port is 1 to 65535", s);
	char *host = strndup(s + ho, hl);
	if (host == NULL)
		return fail_oom(err, errlen);
	int rc = 0;
	if (!address4or6(host) && !valid_host(host)) {
		rc = failf(err, errlen, "the syslog server %q is not an address or a host name", s);
	} else if (out != NULL) {
		struct buf h = {0};
		canon(&h, host);
		const char *t = buf_str(&h);
		bool v6 = t != NULL && strchr(t, ':') != NULL;
		buf_addf(out, "%s%s%s:%d", v6 ? "[" : "", t ? t : "", v6 ? "]" : "", n);
		if (h.oom)
			out->oom = true;
		buf_free(&h);
	}
	free(host);
	return rc;
}

/* ---- the checks (Go's ValidateFor) ---- */

/* Whether the offers (words split by spaces) hold word. */
bool netcfg_offered(const char *offers, const char *word)
{
	size_t wl = strlen(word);
	for (const char *s = S(offers); *s != '\0';) {
		s += strspn(s, " ");
		size_t n = strcspn(s, " ");
		if (n == wl && n > 0 && memcmp(s, word, n) == 0)
			return true;
		s += n;
	}
	return false;
}

/* A socket's IPv6 mode, "" resolved. */
static const char *v6_mode(const struct netcfg_iface *i)
{
	if (S(i->v6)[0] != '\0')
		return i->v6;
	return strcmp(S(i->mode), "off") == 0 ? "off" : "auto";
}

static bool iface_on(const struct netcfg_iface *i)
{
	return strcmp(S(i->mode), "off") != 0 || strcmp(v6_mode(i), "off") != 0;
}

static bool takes_dhcp(const struct netcfg_iface *i)
{
	return strcmp(S(i->mode), "dhcp") == 0 || strcmp(S(i->mode), "both") == 0;
}

/* v6prefix: a fixed IPv6 address and its gateway. */
static int v6prefix(const char *name, const struct netcfg_iface *i, char *err, size_t errlen)
{
	struct ip a;
	int bits;
	if (!parse_prefix(S(i->v6_address), &a, &bits) || a.fam != 6 || is4in6(&a) || bits < 1)
		return failf(err, errlen,
			     "%s: the IPv6 address %q is not an IPv6 address with its prefix, such as 2001:db8::10/64",
			     name, S(i->v6_address));
	char t[IP_STR], nw[NET_STR];
	if (link_local6(&a) || multicast6(&a) || loopback6(&a))
		return failf(err, errlen,
			     "%s: %s cannot be a fixed address (link-local, multicast or loopback)", name,
			     ip_str(&a, t));
	if (S(i->v6_gateway)[0] != '\0') {
		struct ip g;
		struct ip m = masked(&a, bits);
		if (!parse_addr(i->v6_gateway, &g) || g.zone != NULL || g.fam != 6 || is4in6(&g) ||
		    (!link_local6(&g) && !contains(&m, bits, &g)) || ip_eq(&g, &a))
			return failf(err, errlen,
				     "%s: the IPv6 gateway %q is neither link-local nor another address in %s",
				     name, i->v6_gateway, net_str(&a, bits, nw));
	}
	return 0;
}

/* prefix: a fixed-address socket's address: IPv4, /8 to /30, neither the network's own
 * address nor its broadcast. */
static int prefix(const char *name, const struct netcfg_iface *i, struct ip *a, int *bits,
		  char *err, size_t errlen)
{
	if (!parse_prefix(S(i->address), a, bits))
		return failf(err, errlen,
			     "%s: the address %q is not an address with its prefix, such as 192.0.2.10/24",
			     name, S(i->address));
	if (a->fam != 4)
		return failf(err, errlen, "%s: only IPv4 addresses", name);
	if (*bits < 8 || *bits > 30)
		return failf(err, errlen, "%s: a prefix from /8 to /30", name);
	uint32_t host = ip4_u32(a), base = host & ~(UINT32_MAX >> *bits);
	uint32_t last = base | (UINT32_MAX >> *bits);
	char t[IP_STR];
	if (host == base || host == last)
		return failf(err, errlen, "%s: %s is the network's own address or its broadcast", name,
			     ip_str(a, t));
	return 0;
}

/* dhcpRange: a socket's DHCP server's range against its prefix and address. */
static int dhcp_range(const char *name, const struct netcfg_iface *i, const struct ip *p,
		      int bits, char *err, size_t errlen)
{
	struct ip from, to, base, last;
	base = masked(p, bits);
	ip4_set(&last, ip4_u32(&base) | (UINT32_MAX >> bits));
	bool ok1 = parse_addr(S(i->dhcp_from), &from), ok2 = parse_addr(S(i->dhcp_to), &to);
#define INSIDE(a) ((a).fam == 4 && contains(&base, bits, &(a)) && !ip_eq(&(a), &base) && !ip_eq(&(a), &last))
	if (!ok1 || !ok2 || !INSIDE(from) || !INSIDE(to)) {
		char nw[NET_STR];
		return failf(err, errlen, "%s: the DHCP server's addresses must be inside %s", name,
			     net_str(p, bits, nw));
	}
#undef INSIDE
	if (ip4_less(&to, &from))
		return failf(err, errlen, "%s: the DHCP server's range is the wrong way round", name);
	if (!ip4_less(p, &from) && !ip4_less(&to, p))
		return failf(err, errlen, "%s: the DHCP server's range holds the socket's own address",
			     name);
	if (ip4_u32(&to) - ip4_u32(&from) >= 254)
		return failf(err, errlen, "%s: the DHCP server's range holds more than 254 addresses",
			     name);
	return 0;
}

/* Whether socket k takes router advertisements: the setting; with none, yes where IPv6 is
 * said to be "auto" (a file from before the setting keeps working), else eth0 does, eth1
 * does not. */
static bool takes_ra(int k, const struct netcfg_iface *i)
{
	return i->ra_set ? i->accept_ra : k == 0 || strcmp(S(i->v6), "auto") == 0;
}

/* ---- static routes (Go's routes.go) ---- */

/* fixed: the socket's fixed address in a family, if it has one. */
static bool fixed(const struct netcfg_iface *i, bool v4, struct ip *a, int *bits)
{
	const char *mode = S(i->mode);
	if (v4 ? strcmp(mode, "static") != 0 && strcmp(mode, "both") != 0 : strcmp(S(i->v6), "static") != 0)
		return false;
	return parse_prefix(S(v4 ? i->address : i->v6_address), a, bits);
}

/* reaches: whether the route's gateway can be one on this socket (Go's reaches); net is the
 * route's network for the texts. */
static int reaches(const struct netcfg_iface *i, const struct netcfg_route *r, bool v4,
		   const char *net, char *err, size_t errlen)
{
	static const uint8_t zero[16];
	struct ip g, own;
	int bits;
	char gt[IP_STR], nw[NET_STR];
	const char *family = v4 ? "IPv4" : "IPv6";
	if (!parse_addr(S(r->via), &g) || g.zone != NULL || (g.fam == 4) != v4 || is4in6(&g) ||
	    memcmp(g.b, zero, v4 ? 4 : 16) == 0 ||
	    (v4 ? (g.b[0] & 0xf0) == 0xe0 || g.b[0] == 127 : multicast6(&g) || loopback6(&g)))
		return failf(err, errlen, "the route to %s: the gateway %q is not an %s address", net,
			     S(r->via), family);
	if (strcmp(v4 ? S(i->mode) : v6_mode(i), "off") == 0)
		return failf(err, errlen, "the route to %s: %s has no %s", net, r->dev, family);
	if (!fixed(i, v4, &own, &bits))
		return 0;
	struct ip m = masked(&own, bits);
	bool in = contains(&m, bits, &g), self = ip_eq(&g, &own);
	ip_str(&g, gt);
	if (v4 && strcmp(i->mode, "both") == 0) { /* or a gateway in the lease's network */
		if (self)
			return failf(err, errlen, "the route to %s: the gateway %s is %s's own address", net, gt,
				     r->dev);
	} else if (v4 && (!in || self)) {
		return failf(err, errlen, "the route to %s: the gateway %s is not another address in %s", net,
			     gt, net_str(&own, bits, nw));
	} else if (!v4 && ((!link_local6(&g) && !in) || self)) {
		return failf(err, errlen,
			     "the route to %s: the gateway %s is neither link-local nor another address in %s",
			     net, gt, net_str(&own, bits, nw));
	}
	return 0;
}

/* validRoutes: the routes against the sockets, which are checked already. */
static int valid_routes(const struct netcfg *c, char *err, size_t errlen)
{
	if (c->routes.n > NETCFG_ROUTES)
		return failf(err, errlen, "at most %d static routes", NETCFG_ROUTES);
	struct ip seen[NETCFG_ROUTES];
	int sbits[NETCFG_ROUTES];
	for (int k = 0; k < c->routes.n; k++) {
		const struct netcfg_route *r = &c->routes.v[k];
		struct ip to;
		int bits;
		if (!parse_prefix(S(r->to), &to, &bits) || is4in6(&to))
			return failf(err, errlen,
				     "the route to %q: not a network with its prefix, such as 198.51.100.0/24 or 2001:db8:1::/48",
				     S(r->to));
		bool v4 = to.fam == 4;
		struct ip net = masked(&to, bits);
		char t[IP_STR], text[NET_STR], nw[NET_STR];
		snprintf(text, sizeof text, "%s/%d", ip_str(&to, t), bits);
		if (bits == 0)
			return failf(err, errlen, "the route to %s: the default route is the socket's gateway",
				     text);
		if (!ip_eq(&to, &net))
			return failf(err, errlen, "the route to %s: that is an address in the network %s", text,
				     net_str(&to, bits, nw));
		if (v4 ? to.b[0] == 127 || (to.b[0] == 169 && to.b[1] == 254) || (to.b[0] & 0xf0) == 0xe0
		       : loopback6(&to) || link_local6(&to) || multicast6(&to))
			return failf(err, errlen,
				     "the route to %s: not to a loopback, link-local or multicast network", text);
		int s = strcmp(S(r->dev), "eth0") == 0 ? 0 : strcmp(S(r->dev), "eth1") == 0 ? 1 : -1;
		if (s < 0)
			return failf(err, errlen, "the route to %s: the socket %q is not eth0 or eth1", text,
				     S(r->dev));
		if (s == 1 && S(c->joined)[0] != '\0')
			return failf(err, errlen, "the route to %s: eth1 is bonded with eth0", text);
		if (reaches(&c->eth[s], r, v4, text, err, errlen) != 0)
			return -1;
		for (int e = 0; e < 2; e++) {
			struct ip own;
			int obits;
			if (!fixed(&c->eth[e], v4, &own, &obits) || bits < obits || !same_bits(own.b, to.b, obits))
				continue;
			return failf(err, errlen, "the route to %s: it is in %s's own network %s", text,
				     e == 0 ? "eth0" : "eth1", net_str(&own, obits, nw));
		}
		for (int o = 0; o < k; o++)
			if (sbits[o] == bits && ip_eq(&seen[o], &to))
				return failf(err, errlen, "the route to %s is there twice", text);
		seen[k] = to;
		sbits[k] = bits;
	}
	return 0;
}

/* canonNet: a network re-made from its parsed form; anything else as it is. */
static void canon_net(struct buf *b, const char *s)
{
	struct ip a;
	int bits;
	char t[IP_STR];
	if (parse_prefix(s, &a, &bits))
		buf_addf(b, "%s/%d", ip_str(&a, t), bits);
	else
		buf_adds(b, s);
}

void netcfg_routes_text(struct buf *b, const struct netcfg_routes *r)
{
	if (r->n == 0)
		buf_adds(b, "none");
	for (int k = 0; k < r->n && k < NETCFG_ROUTES; k++) {
		buf_adds(b, k > 0 ? ", " : "");
		canon_net(b, S(r->v[k].to));
		buf_adds(b, " via ");
		canon(b, S(r->v[k].via));
		buf_adds(b, " ");
		buf_adds(b, S(r->v[k].dev));
	}
}

/* validJoined: the two sockets used as one. */
static int valid_joined(const struct netcfg *c, const char *offers, char *err, size_t errlen)
{
	const char *how = S(c->joined);
	if (how[0] == '\0')
		return 0;
	if (strcmp(how, "failover") != 0 && strcmp(how, "lacp") != 0)
		return failf(err, errlen, "the bond: %q is not failover or lacp", how);
	if (!netcfg_offered(offers, NETCFG_OFFER_JOINED))
		return failf(err, errlen, "this unit does not bond its sockets");
	if (!iface_on(&c->eth[0]))
		return failf(err, errlen, "eth0 is off: a bond takes its addresses from it");
	return 0;
}

int netcfg_validate(const struct netcfg *c, const char *offers, char *err, size_t errlen)
{
	if (!valid_host(S(c->hostname)))
		return failf(err, errlen,
			     "the host name %q: letters, digits and '-' (not first or last), in parts joined by '.'",
			     S(c->hostname));
	int m = c->rollback_minutes;
	if (m != 0 && (m < 2 || m > 10 || m % 2 != 0))
		return failf(err, errlen, "the rollback time %d minutes: 2, 4, 6, 8 or 10", m);
	struct ip nets[2];
	int nbits[2], nnets = 0, gateways = 0, on = 0;
	for (int k = 0; k < 2; k++) {
		const char *name = k == 0 ? "eth0" : "eth1";
		const struct netcfg_iface *i = &c->eth[k];
		const char *v6 = S(i->v6), *mode = S(i->mode);
		if (strcmp(v6, "static") == 0) {
			if (v6prefix(name, i, err, errlen) != 0)
				return -1;
		} else if (v6[0] != '\0' && strcmp(v6, "auto") != 0 && strcmp(v6, "off") != 0) {
			return failf(err, errlen, "%s: IPv6 %q is not auto, static or off", name, v6);
		}
		if (i->ra_set && !netcfg_offered(offers, NETCFG_OFFER_ACCEPT_RA))
			return failf(err, errlen, "%s: this unit has no router advertisement setting",
				     name);
		if (netcfg_offered(offers, NETCFG_OFFER_ACCEPT_RA) && strcmp(v6, "auto") == 0 && !takes_ra(k, i))
			return failf(err, errlen,
				     "IPv6 auto needs router advertisements: turn them on, or choose static or off");
		if (iface_on(i))
			on++;
		if (i->dhcp_server) {
			if (!netcfg_offered(offers, NETCFG_OFFER_DHCP_SERVER))
				return failf(err, errlen, "%s: this unit has no DHCP server", name);
			if (strcmp(mode, "static") != 0)
				return failf(err, errlen,
					     "%s: a DHCP server only on a socket with a fixed address", name);
		}
		bool both = strcmp(mode, "both") == 0;
		if (strcmp(mode, "off") == 0 || strcmp(mode, "dhcp") == 0)
			continue;
		if ((both && !netcfg_offered(offers, NETCFG_OFFER_BOTH)) ||
		    (!both && strcmp(mode, "static") != 0))
			return failf(err, errlen, "%s: %q is not dhcp, static or off", name, mode);
		struct ip p;
		int bits;
		if (prefix(name, i, &p, &bits, err, errlen) != 0)
			return -1;
		for (int o = 0; o < nnets; o++) {
			/* Prefix.Overlaps of two IPv4 prefixes: the same first min(bits) bits */
			if (same_bits(nets[o].b, p.b, bits < nbits[o] ? bits : nbits[o])) {
				char nw[NET_STR];
				return failf(err, errlen, "%s: %s overlaps the other socket's network", name,
					     net_str(&p, bits, nw));
			}
		}
		nets[nnets] = p;
		nbits[nnets++] = bits;
		if (both && S(i->gateway)[0] != '\0')
			return failf(err, errlen,
				     "%s: DHCP and a fixed address take no gateway (DHCP gives the route)",
				     name);
		if (i->dhcp_server && dhcp_range(name, i, &p, bits, err, errlen) != 0)
			return -1;
		if (S(i->gateway)[0] != '\0') {
			struct ip g, mp = masked(&p, bits);
			if (!parse_addr(i->gateway, &g) || g.fam != 4 || !contains(&mp, bits, &g) ||
			    ip_eq(&g, &p)) {
				char nw[NET_STR];
				return failf(err, errlen, "%s: the gateway %q is not another address in %s",
					     name, i->gateway, net_str(&p, bits, nw));
			}
			gateways++;
		}
	}
	if (on == 0)
		return failf(err, errlen,
			     "at least one socket must be on: with both off nobody could reach the unit");
	if (gateways > 1)
		return failf(err, errlen, "one gateway at most");
	if (valid_joined(c, offers, err, errlen) != 0)
		return -1;
	if (c->ndns > NETCFG_LIST)
		return failf(err, errlen, "at most 3 DNS servers");
	for (int k = 0; k < c->ndns; k++)
		if (!address4or6(S(c->dns[k])))
			return failf(err, errlen, "the DNS server %q is not an IPv4 or IPv6 address",
				     S(c->dns[k]));
	if (S(c->syslog)[0] != '\0' && syslog_target(c->syslog, NULL, err, errlen) != 0)
		return -1;
	if (c->nntp > NETCFG_LIST)
		return failf(err, errlen, "at most 3 time servers");
	for (int k = 0; k < c->nntp; k++)
		if (!address4or6(S(c->ntp[k])) && !valid_host(S(c->ntp[k])))
			return failf(err, errlen, "the time server %q is not an address or a host name",
				     S(c->ntp[k]));
	return valid_routes(c, err, errlen);
}

int netcfg_rollback(const struct netcfg *c)
{
	return c->rollback_minutes == 0 ? NETCFG_DEFAULT_ROLLBACK : c->rollback_minutes;
}

/* ---- the settings' memory ---- */

void netcfg_iface_free(struct netcfg_iface *i)
{
	free(i->mode);
	free(i->address);
	free(i->gateway);
	free(i->v6);
	free(i->v6_address);
	free(i->v6_gateway);
	free(i->dhcp_from);
	free(i->dhcp_to);
	memset(i, 0, sizeof *i);
}

static void route_free(struct netcfg_route *r)
{
	free(r->to);
	free(r->via);
	free(r->dev);
	memset(r, 0, sizeof *r);
}

void netcfg_routes_free(void *p)
{
	struct netcfg_routes *r = p;
	for (int k = 0; k < NETCFG_ROUTES; k++)
		route_free(&r->v[k]);
	memset(r, 0, sizeof *r);
}

void netcfg_free(struct netcfg *c)
{
	free(c->hostname);
	for (int k = 0; k < 2; k++)
		netcfg_iface_free(&c->eth[k]);
	for (int k = 0; k < NETCFG_LIST; k++) {
		free(c->dns[k]);
		free(c->ntp[k]);
	}
	free(c->syslog);
	netcfg_routes_free(&c->routes);
	free(c->trial);
	free(c->joined);
	memset(c, 0, sizeof *c);
}

/* A copy of s (NULL stays NULL); *ok false if memory runs out. */
static char *dup_or(const char *s, bool *ok)
{
	if (s == NULL)
		return NULL;
	char *d = strdup(s);
	if (d == NULL)
		*ok = false;
	return d;
}

int netcfg_routes_copy(struct netcfg_routes *dst, const struct netcfg_routes *src)
{
	bool ok = true;
	memset(dst, 0, sizeof *dst);
	dst->set = src->set;
	dst->n = src->n;
	for (int k = 0; k < NETCFG_ROUTES; k++) {
		dst->v[k].to = dup_or(src->v[k].to, &ok);
		dst->v[k].via = dup_or(src->v[k].via, &ok);
		dst->v[k].dev = dup_or(src->v[k].dev, &ok);
	}
	if (!ok)
		netcfg_routes_free(dst);
	return ok ? 0 : -1;
}

/* One socket of netcfg_on_link: whether the route goes to a network it is on, or into one. */
static bool on_link(struct buf *b, const struct netcfg_iface *i, const char *dev, const struct ip *to, int bits,
		    const struct ifaddrs *all)
{
	struct ip own;
	int obits;
	bool v4 = to->fam == 4;
	if (fixed(i, v4, &own, &obits) && strcmp(S(i->mode), "both") != 0)
		return false;
	for (; all != NULL; all = all->ifa_next) {
		if (all->ifa_addr == NULL || all->ifa_netmask == NULL || all->ifa_name == NULL ||
		    strcmp(all->ifa_name, dev) != 0 || all->ifa_addr->sa_family != (v4 ? AF_INET : AF_INET6))
			continue;
		const uint8_t *a, *m;
		if (v4) {
			a = (const uint8_t *)&((const struct sockaddr_in *)all->ifa_addr)->sin_addr;
			m = (const uint8_t *)&((const struct sockaddr_in *)all->ifa_netmask)->sin_addr;
		} else {
			a = ((const struct sockaddr_in6 *)all->ifa_addr)->sin6_addr.s6_addr;
			m = ((const struct sockaddr_in6 *)all->ifa_netmask)->sin6_addr.s6_addr;
		}
		own = (struct ip){.fam = to->fam};
		memcpy(own.b, a, v4 ? 4 : 16);
		obits = 0;
		while (obits < (v4 ? 32 : 128) && (m[obits / 8] >> (7 - obits % 8) & 1) != 0)
			obits++;
		if (bits < obits || !same_bits(own.b, to->b, obits))
			continue;
		char t[IP_STR], o[IP_STR];
		buf_addf(b, "%sthe route to %s/%d is not set while %s is on that network itself (%s/%d)",
			 buf_str(b)[0] != '\0' ? "; " : "", ip_str(to, t), bits, dev, ip_str(&own, o), obits);
		return true;
	}
	return false;
}

void netcfg_on_link(struct buf *b, const struct netcfg *c, const struct ifaddrs *all)
{
	for (int k = 0; k < c->routes.n && k < NETCFG_ROUTES; k++) {
		struct ip to;
		int bits;
		if (parse_prefix(S(c->routes.v[k].to), &to, &bits) && !on_link(b, &c->eth[0], "eth0", &to, bits, all))
			on_link(b, &c->eth[1], "eth1", &to, bits, all);
	}
}

bool netcfg_drop_route(struct netcfg_routes *r, const char *to)
{
	struct buf want = {0}, have = {0};
	bool found = false;
	canon_net(&want, to);
	for (int k = 0; k < r->n && k < NETCFG_ROUTES && !found; k++) {
		buf_free(&have);
		canon_net(&have, S(r->v[k].to));
		if (strcmp(buf_str(&have), buf_str(&want)) != 0)
			continue;
		found = true;
		route_free(&r->v[k]);
		memmove(&r->v[k], &r->v[k + 1], (size_t)(NETCFG_ROUTES - 1 - k) * sizeof r->v[0]);
		memset(&r->v[NETCFG_ROUTES - 1], 0, sizeof r->v[0]);
		r->n--;
	}
	buf_free(&have);
	buf_free(&want);
	return found;
}

int netcfg_set_route(struct netcfg_routes *r, const char *to, const char *via, const char *dev)
{
	bool ok = true;
	netcfg_drop_route(r, to);
	if (r->n >= NETCFG_ROUTES)
		return -1;
	struct netcfg_route n = {dup_or(to, &ok), dup_or(via, &ok), dup_or(dev, &ok)};
	if (!ok) {
		route_free(&n);
		return -1;
	}
	route_free(&r->v[r->n]); /* (what a shorter list left there) */
	r->v[r->n++] = n;
	r->set = true;
	return 0;
}

int netcfg_copy(struct netcfg *dst, const struct netcfg *src)
{
	bool ok = true;
	memset(dst, 0, sizeof *dst);
	dst->hostname = dup_or(src->hostname, &ok);
	for (int k = 0; k < 2; k++) {
		const struct netcfg_iface *s = &src->eth[k];
		struct netcfg_iface *d = &dst->eth[k];
		d->mode = dup_or(s->mode, &ok);
		d->address = dup_or(s->address, &ok);
		d->gateway = dup_or(s->gateway, &ok);
		d->v6 = dup_or(s->v6, &ok);
		d->v6_address = dup_or(s->v6_address, &ok);
		d->v6_gateway = dup_or(s->v6_gateway, &ok);
		d->ra_set = s->ra_set;
		d->accept_ra = s->accept_ra;
		d->dhcp_server = s->dhcp_server;
		d->dhcp_from = dup_or(s->dhcp_from, &ok);
		d->dhcp_to = dup_or(s->dhcp_to, &ok);
	}
	for (int k = 0; k < NETCFG_LIST; k++) {
		dst->dns[k] = dup_or(src->dns[k], &ok);
		dst->ntp[k] = dup_or(src->ntp[k], &ok);
	}
	dst->ndns = src->ndns;
	dst->nntp = src->nntp;
	dst->syslog = dup_or(src->syslog, &ok);
	dst->neigh_set = src->neigh_set;
	dst->neigh = src->neigh;
	dst->rollback_minutes = src->rollback_minutes;
	dst->trial = dup_or(src->trial, &ok);
	dst->joined = dup_or(src->joined, &ok);
	if (netcfg_routes_copy(&dst->routes, &src->routes) != 0)
		ok = false;
	if (!ok) {
		netcfg_free(dst);
		return -1;
	}
	return 0;
}

int netcfg_default(struct netcfg *c)
{
	bool ok = true;
	memset(c, 0, sizeof *c);
	c->hostname = dup_or("con-ng", &ok);
	c->eth[0].mode = dup_or("both", &ok);
	c->eth[0].address = dup_or("192.168.0.1/24", &ok);
	c->eth[1].mode = dup_or("static", &ok);
	c->eth[1].address = dup_or("192.168.250.1/24", &ok);
	if (!ok) {
		netcfg_free(c);
		return -1;
	}
	return 0;
}

/* ---- reading network.json, as Go's encoding/json (v1) decodes it into a Config ---- */

/* The decoder's state: the error text's place, and the type errors' root ("Config"). */
struct dec {
	char *err;
	size_t errlen;
};

static const char dec_root[] = "Config";

/* path.key (the file's own member name), or key at the top (path NULL); cut if very long. */
static void sub_path(char *out, size_t outlen, const char *path, const char *key)
{
	if (snprintf(out, outlen, "%s%s%s", S(path), path != NULL ? "." : "", key) < 0)
		out[0] = '\0';
}

/* Go's UnmarshalTypeError; a number's literal is named only for an int ("number 2.5"). */
static int type_error(struct dec *d, const struct gj *v, const char *path, bool in_array,
		      const char *gotype)
{
	gj_type_error(d->err, d->errlen, v, strcmp(gotype, "int") == 0, dec_root, path, in_array,
		      gotype);
	return -1;
}

/* Replace *dst with the string v (gj_parse's text holds no NUL byte). */
static int set_str(struct dec *d, char **dst, const struct gj *v)
{
	char *n = malloc(v->len + 1);
	if (n == NULL)
		return fail_oom(d->err, d->errlen);
	memcpy(n, v->s, v->len);
	n[v->len] = '\0';
	free(*dst);
	*dst = n;
	return 0;
}

/* A string field: null keeps it. */
static int dec_str(struct dec *d, const struct gj *v, char **dst, const char *path, bool in_array)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_STRING)
		return type_error(d, v, path, in_array, "string");
	return set_str(d, dst, v);
}

/* Go's int (32 bits on the Opengear's ARM, as on the SLC's): null keeps it. */
static int dec_int(struct dec *d, const struct gj *v, int *dst, const char *path)
{
	if (v->type == GJ_NULL)
		return 0;
	int64_t n;
	if (v->type != GJ_NUMBER || gj_int(v, INT32_MIN, INT32_MAX, &n) != 0)
		return type_error(d, v, path, false, "int");
	*dst = (int)n;
	return 0;
}

/* A []string, as the v1 decoder fills a slice: null and [] make it empty (and drop what it
 * held); an array is decoded over the elements there (an element's null keeps it), the
 * slice then cut to the array's length. Past a shorter array's end the elements stay in the
 * slice's memory, and a later, longer array shows them again (decode.go: SetLen within the
 * capacity): kept here as the entries past *n. Entries past NETCFG_LIST are checked, not kept:
 * so many are refused anyway. */
static int dec_list(struct dec *d, const struct gj *v, char **list, int *n, const char *path)
{
	if (v->type != GJ_NULL && v->type != GJ_ARRAY)
		return type_error(d, v, path, false, "[]string");
	if (v->type == GJ_NULL || v->child == NULL) {
		for (int k = 0; k < NETCFG_LIST; k++) {
			free(list[k]);
			list[k] = NULL;
		}
		*n = 0;
		return 0;
	}
	int i = 0;
	for (const struct gj *e = v->child; e; e = e->next, i++) {
		char p[1024];
		if (snprintf(p, sizeof p, "%s.%d", path, i) < 0)
			p[0] = '\0';
		if (e->type == GJ_NULL)
			continue;
		if (e->type != GJ_STRING)
			return type_error(d, e, p, true, "string");
		if (i < NETCFG_LIST && set_str(d, &list[i], e) != 0)
			return -1;
	}
	*n = i;
	return 0;
}

/* *DHCPRange: null makes it nil; an object fills the one there, or a new zero one. */
static int dec_range(struct dec *d, const struct gj *v, struct netcfg_iface *i, const char *path)
{
	if (v->type == GJ_NULL) {
		i->dhcp_server = false;
		free(i->dhcp_from);
		free(i->dhcp_to);
		i->dhcp_from = i->dhcp_to = NULL;
		return 0;
	}
	if (v->type != GJ_OBJECT)
		return type_error(d, v, path, false, "netcfg.DHCPRange");
	if (!i->dhcp_server) {
		free(i->dhcp_from);
		free(i->dhcp_to);
		i->dhcp_from = i->dhcp_to = NULL;
		i->dhcp_server = true;
	}
	for (const struct gj *m = v->child; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		int rc = 0;
		if (gj_field(m, "from"))
			rc = dec_str(d, m, &i->dhcp_from, p, false);
		else if (gj_field(m, "to"))
			rc = dec_str(d, m, &i->dhcp_to, p, false);
		if (rc != 0)
			return -1;
	}
	return 0;
}

/* A []Route, as dec_list a []string: an element there is filled again, one past a shorter
 * array's end is kept for a later, longer one. */
int netcfg_routes_dec(void *p, const struct gj *v, const char *root, const char *path, bool strict,
		      char *err, size_t errlen)
{
	struct netcfg_routes *r = p;
	if (v->type != GJ_NULL && v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, root, path, false, "[]netcfg.Route");
		return -1;
	}
	if (v->type == GJ_NULL || v->child == NULL) {
		netcfg_routes_free(r);
		r->set = v->type == GJ_ARRAY;
		return 0;
	}
	struct dec d = {err, errlen};
	struct netcfg_route rest = {0}; /* those past NETCFG_ROUTES: checked, not kept */
	int i = 0, rc = 0;
	for (const struct gj *e = v->child; e != NULL && rc == 0; e = e->next, i++) {
		char ep[1024], fp[1024];
		if (snprintf(ep, sizeof ep, "%s.%d", path, i) < 0)
			ep[0] = '\0';
		if (e->type == GJ_NULL)
			continue;
		if (e->type != GJ_OBJECT) {
			gj_type_error(err, errlen, e, false, root, ep, true, "netcfg.Route");
			rc = -1;
			break;
		}
		struct netcfg_route *o = i < NETCFG_ROUTES ? &r->v[i] : &rest;
		for (const struct gj *m = e->child; m != NULL && rc == 0; m = m->next) {
			sub_path(fp, sizeof fp, ep, m->key);
			char **dst = gj_field(m, "to") ? &o->to : gj_field(m, "via") ? &o->via :
				     gj_field(m, "dev") ? &o->dev : NULL;
			if (dst != NULL)
				rc = dec_str(&d, m, dst, fp, false);
			else if (strict)
				rc = failf(err, errlen, "json: unknown field %q", m->key);
		}
	}
	route_free(&rest);
	r->n = i;
	r->set = true;
	return rc;
}

/* Iface: null keeps it; an object's members are decoded into it (unknown ones ignored). */
static int dec_iface(struct dec *d, const struct gj *v, struct netcfg_iface *i, const char *path)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT)
		return type_error(d, v, path, false, "netcfg.Iface");
	for (const struct gj *m = v->child; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		int rc = 0;
		if (gj_field(m, "mode"))
			rc = dec_str(d, m, &i->mode, p, false);
		else if (gj_field(m, "address"))
			rc = dec_str(d, m, &i->address, p, false);
		else if (gj_field(m, "gateway"))
			rc = dec_str(d, m, &i->gateway, p, false);
		else if (gj_field(m, "v6"))
			rc = dec_str(d, m, &i->v6, p, false);
		else if (gj_field(m, "v6_address"))
			rc = dec_str(d, m, &i->v6_address, p, false);
		else if (gj_field(m, "v6_gateway"))
			rc = dec_str(d, m, &i->v6_gateway, p, false);
		else if (gj_field(m, "accept_ra")) {
			if (m->type != GJ_NULL && m->type != GJ_TRUE && m->type != GJ_FALSE)
				rc = type_error(d, m, p, false, "bool");
			else {
				i->ra_set = m->type != GJ_NULL;
				i->accept_ra = m->type == GJ_TRUE;
			}
		} else if (gj_field(m, "dhcp_server"))
			rc = dec_range(d, m, i, p);
		if (rc != 0)
			return -1;
	}
	return 0;
}

/* A bool field: null keeps it. */
static int dec_bool(struct dec *d, const struct gj *v, bool *dst, const char *path)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_TRUE && v->type != GJ_FALSE)
		return type_error(d, v, path, false, "bool");
	*dst = v->type == GJ_TRUE;
	return 0;
}

/* *Neighbours: null makes it nil; an object fills the one there, or a new zero one. */
static int dec_neighbours(struct dec *d, const struct gj *v, struct netcfg *c, const char *path)
{
	if (v->type != GJ_NULL && v->type != GJ_OBJECT)
		return type_error(d, v, path, false, "netcfg.Neighbours");
	if (v->type == GJ_NULL || !c->neigh_set)
		memset(&c->neigh, 0, sizeof c->neigh);
	c->neigh_set = v->type == GJ_OBJECT;
	for (const struct gj *m = c->neigh_set ? v->child : NULL; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		if (gj_field(m, "send_version")) {
			if (dec_bool(d, m, &c->neigh.version, p) != 0)
				return -1;
			continue;
		}
		int k = gj_field(m, "eth0") ? 0 : gj_field(m, "eth1") ? 1 : -1;
		if (k < 0 || m->type == GJ_NULL)
			continue;
		if (m->type != GJ_OBJECT)
			return type_error(d, m, p, false, "netcfg.NeighbourPort");
		for (const struct gj *e = m->child; e; e = e->next) {
			char q[1024];
			int rc = 0;
			sub_path(q, sizeof q, p, e->key);
			if (gj_field(e, "off"))
				rc = dec_bool(d, e, &c->neigh.eth[k].off, q);
			else if (gj_field(e, "send_lldp"))
				rc = dec_bool(d, e, &c->neigh.eth[k].lldp, q);
			else if (gj_field(e, "send_cdp"))
				rc = dec_bool(d, e, &c->neigh.eth[k].cdp, q);
			if (rc != 0)
				return -1;
		}
	}
	return 0;
}

static int dec_config(struct dec *d, const struct gj *v, struct netcfg *c)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT)
		return type_error(d, v, NULL, false, "netcfg.Config");
	for (const struct gj *m = v->child; m; m = m->next) {
		const char *p = m->key;
		int rc = 0;
		if (gj_field(m, "hostname"))
			rc = dec_str(d, m, &c->hostname, p, false);
		else if (gj_field(m, "eth0"))
			rc = dec_iface(d, m, &c->eth[0], p);
		else if (gj_field(m, "eth1"))
			rc = dec_iface(d, m, &c->eth[1], p);
		else if (gj_field(m, "joined"))
			rc = dec_str(d, m, &c->joined, p, false);
		else if (gj_field(m, "dns"))
			rc = dec_list(d, m, c->dns, &c->ndns, p);
		else if (gj_field(m, "ntp"))
			rc = dec_list(d, m, c->ntp, &c->nntp, p);
		else if (gj_field(m, "syslog"))
			rc = dec_str(d, m, &c->syslog, p, false);
		else if (gj_field(m, "routes"))
			rc = netcfg_routes_dec(&c->routes, m, dec_root, p, false, d->err, d->errlen);
		else if (gj_field(m, "neighbours"))
			rc = dec_neighbours(d, m, c, p);
		else if (gj_field(m, "rollback_minutes"))
			rc = dec_int(d, m, &c->rollback_minutes, p);
		else if (gj_field(m, "trial"))
			rc = dec_str(d, m, &c->trial, p, false);
		if (rc != 0)
			return -1;
	}
	return 0;
}

/* The DHCP servers' ranges a file holds at the top, "dhcp_servers" (Go's serversFrom), taken
 * into the sockets once the rest is decoded: one there wins over one in its socket; null, or
 * none for a socket, leaves the socket's. */
static int dec_servers(struct dec *d, const struct gj *v, struct netcfg *c)
{
	struct netcfg_iface top[2];
	memset(top, 0, sizeof top);
	int rc = 0;
	for (const struct gj *m = v->type == GJ_OBJECT ? v->child : NULL; m && rc == 0; m = m->next) {
		if (!gj_field(m, "dhcp_servers") || m->type == GJ_NULL)
			continue;
		if (m->type != GJ_OBJECT) {
			rc = type_error(d, m, m->key, false, "netcfg.dhcpServers");
			break;
		}
		for (const struct gj *e = m->child; e && rc == 0; e = e->next) {
			char p[1024];
			sub_path(p, sizeof p, m->key, e->key);
			if (gj_field(e, "eth0"))
				rc = dec_range(d, e, &top[0], p);
			else if (gj_field(e, "eth1"))
				rc = dec_range(d, e, &top[1], p);
		}
	}
	for (int k = 0; k < 2; k++) {
		if (rc == 0 && top[k].dhcp_server) {
			struct netcfg_iface *i = &c->eth[k];
			free(i->dhcp_from);
			free(i->dhcp_to);
			i->dhcp_server = true;
			i->dhcp_from = top[k].dhcp_from;
			i->dhcp_to = top[k].dhcp_to;
		} else {
			free(top[k].dhcp_from);
			free(top[k].dhcp_to);
		}
	}
	return rc;
}

int netcfg_load_for(const char *path, const char *offers, struct netcfg *c, char *err,
		    size_t errlen)
{
	memset(c, 0, sizeof *c);
	char *data = NULL;
	size_t len = 0;
	if (safefile_read(path, NETCFG_READ_MAX, &data, &len, err, errlen) != 0) {
		if (errno != ENOENT)
			return -1;
		if (netcfg_default(c) != 0)
			return fail_oom(err, errlen);
		return 0;
	}
	struct gj *doc = NULL;
	char msg[2048];
	struct dec d = {msg, sizeof msg};
	int rc = -1;
	bool ok = gj_parse(data, len, &doc, msg, sizeof msg) == 0 && dec_config(&d, doc, c) == 0 &&
		  dec_servers(&d, doc, c) == 0;
	if (ok && !netcfg_offered(offers, NETCFG_OFFER_JOINED)) { /* as a version without it reads it */
		free(c->joined);
		c->joined = NULL;
	}
	if (ok && netcfg_validate(c, offers, msg, sizeof msg) == 0)
		rc = 0;
	else
		failf(err, errlen, "%s: %s", path, msg);
	gj_free(doc);
	free(data);
	if (rc != 0)
		netcfg_free(c);
	return rc;
}

int netcfg_load(const char *path, struct netcfg *c, char *err, size_t errlen)
{
	return netcfg_load_for(path, NETCFG_OFFERS_OPENGEAR, c, err, errlen);
}

/* ---- writing: json.Marshal and MarshalIndent ---- */

/* A JSON writer: compact, or indented by two spaces as MarshalIndent(v, "", "  "). */
struct jw {
	struct buf *b;
	bool indent;
	int depth;
	bool first[8]; /* at each depth: nothing written in it yet */
};

static void jw_nl(struct jw *w)
{
	if (!w->indent)
		return;
	buf_adds(w->b, "\n");
	for (int i = 0; i < w->depth; i++)
		buf_adds(w->b, "  ");
}

static void jw_next(struct jw *w)
{
	if (!w->first[w->depth])
		buf_adds(w->b, ",");
	w->first[w->depth] = false;
	jw_nl(w);
}

static void jw_key(struct jw *w, const char *k)
{
	jw_next(w);
	gj_quote(w->b, k, strlen(k));
	buf_adds(w->b, w->indent ? ": " : ":");
}

static void jw_open(struct jw *w, const char *c)
{
	buf_adds(w->b, c);
	w->first[++w->depth] = true;
}

static void jw_close(struct jw *w, const char *c)
{
	bool empty = w->first[w->depth--];
	if (!empty)
		jw_nl(w);
	buf_adds(w->b, c);
}

static void jw_str(struct jw *w, const char *s)
{
	gj_quote(w->b, S(s), strlen(S(s)));
}

/* A string member; omitempty: none when "". */
static void jw_member(struct jw *w, const char *k, const char *s, bool omitempty)
{
	if (omitempty && S(s)[0] == '\0')
		return;
	jw_key(w, k);
	jw_str(w, s);
}

static void jw_list(struct jw *w, const char *k, char *const *list, int n)
{
	if (n == 0)
		return;
	jw_key(w, k);
	jw_open(w, "[");
	for (int i = 0; i < n && i < NETCFG_LIST; i++) {
		jw_next(w);
		jw_str(w, list[i]);
	}
	jw_close(w, "]");
}

static void range_member(struct jw *w, const char *k, const struct netcfg_iface *i)
{
	jw_key(w, k);
	jw_open(w, "{");
	jw_member(w, "from", i->dhcp_from, false);
	jw_member(w, "to", i->dhcp_to, false);
	jw_close(w, "}");
}

/* A bool member that is there only when true (omitempty). */
static void jw_true(struct jw *w, const char *k, bool v)
{
	if (v) {
		jw_key(w, k);
		buf_adds(w->b, "true");
	}
}

static void neigh_member(struct jw *w, const struct netcfg_neigh *n)
{
	jw_key(w, "neighbours");
	jw_open(w, "{");
	for (int k = 0; k < 2; k++) {
		if (!n->eth[k].off && !n->eth[k].lldp && !n->eth[k].cdp)
			continue;
		jw_key(w, k == 0 ? "eth0" : "eth1");
		jw_open(w, "{");
		jw_true(w, "off", n->eth[k].off);
		jw_true(w, "send_lldp", n->eth[k].lldp);
		jw_true(w, "send_cdp", n->eth[k].cdp);
		jw_close(w, "}");
	}
	jw_true(w, "send_version", n->version);
	jw_close(w, "}");
}

/* The settings as the web API's JSON (compact), or as every file of them holds them (Go's
 * FileJSON, indented): there the DHCP servers' ranges are at the top, "dhcp_servers", never in
 * a socket. An SLC's con-ng of before its DHCP server refuses a whole file over a socket's
 * "dhcp_server", and ignores a name at the top that it does not know. */
static void marshal(struct buf *b, const struct netcfg *c, bool file)
{
	struct jw w = {.b = b, .indent = file};
	jw_open(&w, "{");
	jw_member(&w, "hostname", c->hostname, false);
	for (int k = 0; k < 2; k++) {
		const struct netcfg_iface *i = &c->eth[k];
		jw_key(&w, k == 0 ? "eth0" : "eth1");
		jw_open(&w, "{");
		jw_member(&w, "mode", i->mode, false);
		jw_member(&w, "address", i->address, true);
		jw_member(&w, "gateway", i->gateway, true);
		jw_member(&w, "v6", i->v6, true);
		jw_member(&w, "v6_address", i->v6_address, true);
		jw_member(&w, "v6_gateway", i->v6_gateway, true);
		if (i->ra_set) {
			jw_key(&w, "accept_ra");
			buf_adds(b, i->accept_ra ? "true" : "false");
		}
		if (i->dhcp_server && !file)
			range_member(&w, "dhcp_server", i);
		jw_close(&w, "}");
	}
	jw_member(&w, "joined", c->joined, true);
	jw_list(&w, "dns", c->dns, c->ndns);
	jw_list(&w, "ntp", c->ntp, c->nntp);
	jw_member(&w, "syslog", c->syslog, true);
	if (c->neigh_set)
		neigh_member(&w, &c->neigh);
	if (c->routes.n > 0) {
		jw_key(&w, "routes");
		jw_open(&w, "[");
		for (int k = 0; k < c->routes.n && k < NETCFG_ROUTES; k++) {
			jw_next(&w);
			jw_open(&w, "{");
			jw_member(&w, "to", c->routes.v[k].to, false);
			jw_member(&w, "via", c->routes.v[k].via, false);
			jw_member(&w, "dev", c->routes.v[k].dev, false);
			jw_close(&w, "}");
		}
		jw_close(&w, "]");
	}
	if (c->rollback_minutes != 0) {
		jw_key(&w, "rollback_minutes");
		buf_addf(b, "%d", c->rollback_minutes);
	}
	jw_member(&w, "trial", c->trial, true);
	if (file && (c->eth[0].dhcp_server || c->eth[1].dhcp_server)) {
		jw_key(&w, "dhcp_servers");
		jw_open(&w, "{");
		for (int k = 0; k < 2; k++)
			if (c->eth[k].dhcp_server)
				range_member(&w, k == 0 ? "eth0" : "eth1", &c->eth[k]);
		jw_close(&w, "}");
	}
	jw_close(&w, "}");
}

void netcfg_json(struct buf *b, const struct netcfg *c)
{
	marshal(b, c, false);
}

bool netcfg_takes_ra(int k, const struct netcfg_iface *i)
{
	return takes_ra(k, i);
}

/* What is to be compared: all but the trial's id and, unless all, what can cut nobody off. */
static void comparable(struct buf *b, const struct netcfg *from, bool all)
{
	struct netcfg c = *from; /* (the texts are the settings' own) */
	c.trial = NULL;
	if (!all) {
		c.hostname = c.syslog = NULL;
		c.nntp = c.rollback_minutes = 0;
		c.neigh.version = false;
	}
	for (int k = 0; k < 2; k++) {
		if (!all)
			c.neigh.eth[k].lldp = c.neigh.eth[k].cdp = false;
		/* the page always says it, a file may leave it to the default */
		c.eth[k].accept_ra = takes_ra(k, &c.eth[k]);
		c.eth[k].ra_set = true;
	}
	c.neigh_set = c.neigh.eth[0].off || c.neigh.eth[1].off || c.neigh.version || netcfg_neigh_sends(&c.neigh);
	marshal(b, &c, false);
}

static bool alike(const struct netcfg *was, const struct netcfg *now, bool all)
{
	struct buf a = {0}, b = {0};
	comparable(&a, was, all);
	comparable(&b, now, all);
	bool same = !a.oom && !b.oom && strcmp(buf_str(&a), buf_str(&b)) == 0;
	buf_free(&a);
	buf_free(&b);
	return same;
}

bool netcfg_kept_at_once(const struct netcfg *was, const struct netcfg *now)
{
	return alike(was, now, false);
}

bool netcfg_same(const struct netcfg *a, const struct netcfg *b)
{
	return alike(a, b, true);
}

int netcfg_save(const char *path, const struct netcfg *c, char *err, size_t errlen)
{
	struct buf b = {0};
	marshal(&b, c, true);
	buf_adds(&b, "\n");
	int rc = b.oom ? fail_oom(err, errlen)
		       : safefile_replace(path, ".network-", b.p, b.len, 0600,
					  SAFEFILE_CHMOD_FIRST | SAFEFILE_SYNC_DIR | SAFEFILE_DIR_OWNER, err, errlen);
	buf_free(&b);
	return rc;
}

/* ---- LLDP and CDP: what is sent ---- */

/* The ports LLDP (or CDP) is sent on, joined by sep; "" for none. */
static const char *neigh_ports(const struct netcfg_neigh *n, bool cdp, const char *sep, char out[16])
{
	bool on[2] = {cdp ? n->eth[0].cdp : n->eth[0].lldp, cdp ? n->eth[1].cdp : n->eth[1].lldp};
	snprintf(out, 16, "%s%s%s", on[0] ? "eth0" : "", on[0] && on[1] ? sep : "", on[1] ? "eth1" : "");
	return out;
}

bool netcfg_neigh_sends(const struct netcfg_neigh *n)
{
	return n->eth[0].lldp || n->eth[0].cdp || n->eth[1].lldp || n->eth[1].cdp;
}

void netcfg_neigh_text(struct buf *b, const struct netcfg_neigh *n)
{
	char t[16];
	for (int cdp = 0; cdp < 2; cdp++) {
		neigh_ports(n, cdp, " and ", t);
		buf_addf(b, "%s sent on %s", cdp ? ", CDP" : "LLDP", t[0] != '\0' ? t : "no port");
	}
	if (n->version)
		buf_adds(b, ", with the exact version");
}

/* con-announce's options (Go's Args, less its listening). A port in mode both has its fixed
 * address beside the one DHCP gives, on many units the same: a spare one, told only while the port has
 * no other. */
static void neigh_file(struct buf *b, const struct netcfg *c)
{
	const struct netcfg_neigh *n = &c->neigh;
	const char *how = " -spare ";
	char t[16];
	for (int cdp = 0; cdp < 2; cdp++)
		if (neigh_ports(n, cdp, ",", t)[0] != '\0')
			buf_addf(b, "%s%s %s", b->len > 0 ? " " : "", cdp ? "-cdp" : "-lldp", t);
	for (int k = 0; k < 2; k++) {
		const char *a = S(c->eth[k].address);
		if ((!n->eth[k].lldp && !n->eth[k].cdp) || strcmp(S(c->eth[k].mode), "both") != 0)
			continue;
		buf_addf(b, "%s%.*s", how, (int)strcspn(a, "/"), a);
		how = ",";
	}
	buf_adds(b, n->version ? "\nversion\n" : "\n");
}

/* ---- network-files ---- */

/* Go's writeWhole: outdir/name whole, mode 0644 (temporary ".new-*", write, chmod, sync,
 * rename, the directory flushed). */
static int write_file(const char *outdir, const char *name, struct buf *b, char *err,
		      size_t errlen)
{
	if (b->oom)
		return fail_oom(err, errlen);
	char path[4096];
	safefile_join(path, sizeof path, outdir, name);
	return safefile_replace(path, ".new-", b->len ? b->p : "", b->len, 0644, SAFEFILE_SYNC_DIR,
				err, errlen);
}

/* outdir/name gone (it may not be there). */
static int remove_file(const char *outdir, const char *name, char *err, size_t errlen)
{
	char path[4096];
	safefile_join(path, sizeof path, outdir, name);
	if (unlink(path) != 0 && errno != ENOENT)
		return failf(err, errlen, "remove %s: %s", path, safefile_errstr(errno));
	return 0;
}

/* A socket's key=value file (netcfg.h), from the checked settings' parsed forms. */
static void iface_file(struct buf *b, int k, const struct netcfg_iface *i)
{
	const char *mode = S(i->mode);
	char t[IP_STR];
	buf_addf(b, "mode=%s\n", mode);
	if (strcmp(mode, "static") == 0 || strcmp(mode, "both") == 0) {
		struct ip p;
		int bits;
		if (parse_prefix(S(i->address), &p, &bits))
			buf_addf(b, "address=%s/%d\n", ip_str(&p, t), bits);
		if (strcmp(mode, "static") == 0 && S(i->gateway)[0] != '\0') {
			buf_adds(b, "gateway=");
			canon(b, i->gateway);
			buf_adds(b, "\n");
		}
	}
	const char *v6 = v6_mode(i);
	buf_addf(b, "v6=%s\n", v6);
	if (strcmp(v6, "static") == 0) {
		struct ip p;
		int bits;
		if (parse_prefix(S(i->v6_address), &p, &bits))
			buf_addf(b, "v6_address=%s/%d\n", ip_str(&p, t), bits);
		if (S(i->v6_gateway)[0] != '\0') {
			buf_adds(b, "v6_gateway=");
			canon(b, i->v6_gateway);
			buf_adds(b, "\n");
		}
	}
	buf_addf(b, "accept_ra=%s\n", takes_ra(k, i) ? "yes" : "no");
	if (strcmp(mode, "static") == 0 && i->dhcp_server) {
		buf_adds(b, "dhcp_from=");
		canon(b, i->dhcp_from);
		buf_adds(b, "\ndhcp_to=");
		canon(b, i->dhcp_to);
		buf_adds(b, "\n");
	}
}

/* BusyBox udhcpd's configuration for socket name's DHCP server (ruling R2): the range, as
 * many leases as it holds, the netmask, an hour's lease; no router, no DNS. */
static void udhcpd_file(struct buf *b, const char *name, const struct netcfg_iface *i)
{
	struct ip p, from, to, mask;
	int bits = 24;
	char t[IP_STR];
	if (!parse_prefix(S(i->address), &p, &bits) || !parse_addr(S(i->dhcp_from), &from) ||
	    !parse_addr(S(i->dhcp_to), &to))
		return; /* checked: cannot happen */
	ip4_set(&mask, ~(UINT32_MAX >> bits));
	buf_addf(b, "# Made by con-consoled network-files from the network settings: %s's DHCP server.\n",
		 name);
	buf_addf(b, "interface %s\n", name);
	buf_addf(b, "start %s\n", ip_str(&from, t));
	buf_addf(b, "end %s\n", ip_str(&to, t));
	buf_addf(b, "max_leases %u\n", (unsigned)(ip4_u32(&to) - ip4_u32(&from) + 1));
	buf_addf(b, "lease_file /run/con-ng/udhcpd-%s.leases\n", name);
	buf_addf(b, "pidfile /run/con-ng/udhcpd-%s.pid\n", name);
	buf_addf(b, "option subnet %s\n", ip_str(&mask, t));
	buf_adds(b, "option lease 3600\n");
}

int netcfg_files(const char *src, const char *outdir, char *err, size_t errlen)
{
	struct netcfg c;
	if (netcfg_load(src, &c, err, errlen) != 0)
		return -1;
	int rc = -1;
	struct buf b = {0};
	for (int k = 0; k < 2; k++) {
		const char *name = k == 0 ? "eth0" : "eth1";
		char conf[32];
		snprintf(conf, sizeof conf, "udhcpd-%s.conf", name);
		iface_file(&b, k, &c.eth[k]);
		if (write_file(outdir, name, &b, err, errlen) != 0)
			goto out;
		buf_free(&b);
		if (c.eth[k].dhcp_server) {
			udhcpd_file(&b, name, &c.eth[k]);
			if (write_file(outdir, conf, &b, err, errlen) != 0)
				goto out;
			buf_free(&b);
		} else if (remove_file(outdir, conf, err, errlen) != 0) {
			goto out;
		}
	}
	for (int k = 0; k < c.routes.n; k++) { /* (16 at most: checked) */
		buf_addf(&b, "%s ", c.routes.v[k].dev);
		canon_net(&b, c.routes.v[k].to);
		buf_adds(&b, " ");
		canon(&b, c.routes.v[k].via);
		buf_adds(&b, "\n");
	}
	if ((c.routes.n > 0 ? write_file(outdir, "routes", &b, err, errlen)
			    : remove_file(outdir, "routes", err, errlen)) != 0)
		goto out;
	buf_free(&b);
	/* resolv.conf only when no socket takes DHCP (the DHCP client writes it then); with
	 * no servers set it is made empty, so that old ones do not stay */
	if (takes_dhcp(&c.eth[0]) || takes_dhcp(&c.eth[1])) {
		if (remove_file(outdir, "resolv.conf", err, errlen) != 0)
			goto out;
	} else {
		for (int k = 0; k < c.ndns; k++) {
			buf_adds(&b, "nameserver ");
			canon(&b, c.dns[k]);
			buf_adds(&b, "\n");
		}
		if (write_file(outdir, "resolv.conf", &b, err, errlen) != 0)
			goto out;
		buf_free(&b);
	}
	buf_addf(&b, "%s\n", S(c.hostname));
	if (write_file(outdir, "hostname", &b, err, errlen) != 0)
		goto out;
	buf_free(&b);
	for (int k = 0; k < c.nntp; k++) {
		canon(&b, c.ntp[k]);
		buf_adds(&b, "\n");
	}
	if (write_file(outdir, "ntp", &b, err, errlen) != 0)
		goto out;
	buf_free(&b);
	if (S(c.syslog)[0] != '\0' && syslog_target(c.syslog, &b, err, errlen) != 0)
		goto out;
	if (write_file(outdir, "syslog", &b, err, errlen) != 0)
		goto out;
	buf_free(&b);
	if (netcfg_neigh_sends(&c.neigh)) {
		neigh_file(&b, &c);
		if (write_file(outdir, "neighbours", &b, err, errlen) != 0)
			goto out;
		buf_free(&b);
	} else if (remove_file(outdir, "neighbours", err, errlen) != 0) {
		goto out;
	}
	/* the settings as they were checked and applied: what a confirmation keeps */
	marshal(&b, &c, true);
	buf_adds(&b, "\n");
	if (write_file(outdir, "settings.json", &b, err, errlen) != 0)
		goto out;
	rc = 0;
out:
	buf_free(&b);
	netcfg_free(&c);
	return rc;
}
