/* SPDX-License-Identifier: GPL-2.0-only */
/* guard: see guard.h. The model is console/internal/guard/guard.go. */
#include "guard.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>

#include "sha384.h"

#define ID (GUARD_TICKET_LEN / 2)
#define SHORT 16 /* of a hash that only counts whose tickets there are */
#define TICKET "ticket="

struct slot {
	unsigned char id[ID];
	unsigned char what[ID];     /* the session, the method and the address */
	unsigned char who[SHORT];   /* the session alone; only for the room, as the next */
	unsigned char user[SHORT];
	int64_t until;              /* 0: none */
};

struct guard {
	unsigned char secret[GUARD_SECRET];
	struct slot t[GUARD_TICKETS];
};

static int random_bytes(unsigned char *p, size_t n)
{
	while (n > 0) {
		ssize_t k = getrandom(p, n, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0)
			return -1;
		p += k;
		n -= (size_t)k;
	}
	return 0;
}

struct guard *guard_with(const unsigned char secret[GUARD_SECRET])
{
	struct guard *g = calloc(1, sizeof *g);
	if (g != NULL)
		memcpy(g->secret, secret, GUARD_SECRET);
	return g;
}

struct guard *guard_new(void)
{
	unsigned char s[GUARD_SECRET];
	struct guard *g = random_bytes(s, sizeof s) == 0 ? guard_with(s) : NULL;
	explicit_bzero(s, sizeof s);
	return g;
}

void guard_free(struct guard *g)
{
	if (g == NULL)
		return;
	explicit_bzero(g, sizeof *g);
	free(g);
}

static bool same(const unsigned char *a, const unsigned char *b, size_t n)
{
	unsigned char d = 0;
	for (size_t i = 0; i < n; i++)
		d |= (unsigned char)(a[i] ^ b[i]);
	return d == 0;
}

/* The first len bytes of the parts' hash. */
static void mac(const struct guard *g, const char *const part[], int n, unsigned char *out, size_t len)
{
	unsigned char h[SHA384_LEN];
	hmac_sha384(g->secret, part, n, h);
	memcpy(out, h, len);
	explicit_bzero(h, sizeof h);
}

static void to_hex(const unsigned char *in, size_t n, char *out)
{
	static const char hex[] = "0123456789abcdef";
	for (size_t i = 0; i < n; i++) {
		out[2 * i] = hex[in[i] >> 4];
		out[2 * i + 1] = hex[in[i] & 15];
	}
	out[2 * n] = '\0';
}

static int digit(char c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

void guard_key(const struct guard *g, const char *token, char key[GUARD_KEY_LEN + 1])
{
	_Static_assert(GUARD_KEY_LEN == 2 * SHA384_LEN && GUARD_SECRET == SHA384_LEN, "the hash's lengths");
	unsigned char k[SHA384_LEN];
	mac(g, (const char *const[]){"key", token}, 2, k, sizeof k);
	to_hex(k, sizeof k, key);
	explicit_bzero(k, sizeof k);
}

static int any_digit(char c)
{
	return c >= 'A' && c <= 'F' ? c - 'A' + 10 : digit(c);
}

/* An address with its escapes (%XX) taken out, by which a ticket's address is compared: lighttpd
 * writes some signs another way than the browser did. An escaped NUL stays. "", which is no
 * address, for one longer than a ticket is given for. */
static const char *plain(const char *target, char out[GUARD_TARGET_MAX + 1])
{
	size_t n = 0;
	for (const char *s = target; *s != '\0'; s++) {
		if (n == GUARD_TARGET_MAX)
			return "";
		int hi = *s == '%' ? any_digit(s[1]) : -1, lo = hi >= 0 ? any_digit(s[2]) : -1;
		if (lo >= 0 && (hi | lo) != 0) {
			out[n++] = (char)(hi << 4 | lo);
			s += 2;
		} else {
			out[n++] = *s;
		}
	}
	out[n] = '\0';
	return out;
}

/* The oldest ticket of the user who has most, in a full table; the one who asks has one more on
 * the way. (Counted anew for each: 64 times 64 short looks, and only when it is full.) */
static struct slot *most(struct guard *g, const unsigned char asks[SHORT])
{
	struct slot *at = NULL;
	int m = 0;
	for (int i = 0; i < GUARD_TICKETS; i++) {
		struct slot *t = &g->t[i];
		int n = same(t->user, asks, SHORT) ? 1 : 0;
		for (int k = 0; k < GUARD_TICKETS; k++)
			n += same(t->user, g->t[k].user, SHORT) ? 1 : 0;
		if (at == NULL || n > m || (n == m && t->until < at->until)) {
			at = t;
			m = n;
		}
	}
	return at;
}

int guard_ticket(struct guard *g, const char *token, const char *user, const char *method,
		 const char *target, int64_t now, char ticket[GUARD_TICKET_LEN + 1])
{
	if ((strcmp(method, "GET") != 0 && strcmp(method, "POST") != 0) || target[0] != '/')
		return -1;
	size_t n = 0;
	for (const unsigned char *p = (const unsigned char *)target; *p != '\0'; p++)
		if (++n > GUARD_TARGET_MAX || *p <= ' ' || *p == 0x7f || *p == '#')
			return -1;
	struct slot new = {.until = now + GUARD_TICKET_MS};
	if (random_bytes(new.id, sizeof new.id) != 0)
		return -1;
	char bare[GUARD_TARGET_MAX + 1];
	mac(g, (const char *const[]){"ticket", token, method, plain(target, bare)}, 4,
	    new.what, sizeof new.what);
	mac(g, (const char *const[]){"who", token}, 2, new.who, sizeof new.who);
	mac(g, (const char *const[]){"user", user}, 2, new.user, sizeof new.user);
	struct slot *empty = NULL, *own = NULL;
	int mine = 0;
	for (int i = 0; i < GUARD_TICKETS; i++) {
		struct slot *t = &g->t[i];
		if (t->until <= now) {
			explicit_bzero(t, sizeof *t);
			empty = t;
			continue;
		}
		if (same(t->who, new.who, SHORT)) {
			mine++;
			if (own == NULL || t->until < own->until)
				own = t;
		}
	}
	struct slot *at = mine >= GUARD_PER_SESSION ? own : empty != NULL ? empty : most(g, new.user);
	*at = new;
	to_hex(new.id, sizeof new.id, ticket);
	explicit_bzero(&new, sizeof new);
	return 0;
}

int guard_ask(struct guard *g, const char *token, const char *user, const char *body, size_t len,
	      int64_t now, char ticket[GUARD_TICKET_LEN + 1])
{
	struct gj *v;
	size_t used;
	char err[128];
	const char *method = "", *target = "";
	if (gj_parse_first(body, len, &v, &used, err, sizeof err) != 0)
		return -1;
	if (v->type == GJ_OBJECT) {
		for (const struct gj *m = v->child; m != NULL; m = m->next) {
			if (m->type == GJ_STRING && gj_field(m, "method"))
				method = m->s;
			else if (m->type == GJ_STRING && gj_field(m, "target"))
				target = m->s;
		}
	}
	int rc = guard_ticket(g, token, user, method, target, now, ticket);
	gj_free(v);
	return rc;
}

/* Use a ticket up, and say whether it was good for this request. */
static bool use(struct guard *g, const char *id, const char *token, const char *method,
		const char *target, int64_t now)
{
	unsigned char want[ID], what[ID];
	char bare[GUARD_TARGET_MAX + 1];
	for (int i = 0; i < ID; i++)
		want[i] = (unsigned char)(digit(id[2 * i]) << 4 | digit(id[2 * i + 1]));
	mac(g, (const char *const[]){"ticket", token != NULL ? token : "", method, plain(target, bare)}, 4,
	    what, sizeof what);
	bool good = false;
	for (int i = 0; i < GUARD_TICKETS; i++) {
		struct slot *t = &g->t[i];
		if (t->until == 0 || !same(t->id, want, ID))
			continue;
		good = token != NULL && now < t->until && same(t->what, what, ID);
		explicit_bzero(t, sizeof *t);
	}
	return good;
}

/* The key the request came with, or NULL: the header's, else the subprotocols'. *n: its length. */
static const char *given(const struct http_req *r, size_t *n)
{
	const char *k = http_get(r, GUARD_KEY_HEADER);
	if (k != NULL && k[0] != '\0') {
		*n = strlen(k);
		return k;
	}
	for (int i = 0; i < r->nhdr; i++) {
		if (strcasecmp(r->hdr[i].name, "Sec-WebSocket-Protocol") != 0)
			continue;
		for (const char *s = r->hdr[i].value;; s++) {
			s += strspn(s, " \t");
			size_t len = strcspn(s, ",");
			*n = len;
			while (*n > 0 && (s[*n - 1] == ' ' || s[*n - 1] == '\t'))
				(*n)--;
			if (*n > 4 && memcmp(s, "key.", 4) == 0) {
				*n -= 4;
				return s + 4;
			}
			s += len;
			if (*s == '\0')
				break;
		}
	}
	return NULL;
}

bool guard_look(struct guard *g, struct http_req *r, const char *token, int64_t now)
{
	bool proved = false;
	size_t n = 0;
	const char *k = given(r, &n);
	if (token != NULL && token[0] == '\0')
		token = NULL;
	if (k != NULL && token != NULL && n == GUARD_KEY_LEN) {
		char want[GUARD_KEY_LEN + 1];
		guard_key(g, token, want);
		proved = same((const unsigned char *)k, (const unsigned char *)want, GUARD_KEY_LEN);
		explicit_bzero(want, sizeof want);
	}
	/* a ticket: the query's last parameter */
	size_t ql = strlen(r->query), tl = sizeof TICKET - 1 + GUARD_TICKET_LEN;
	if (ql < tl)
		return proved;
	char *t = r->query + (ql - tl);
	if (memcmp(t, TICKET, sizeof TICKET - 1) != 0 || (t > r->query && t[-1] != '&'))
		return proved;
	char id[GUARD_TICKET_LEN + 1];
	memcpy(id, t + sizeof TICKET - 1, sizeof id);
	for (int i = 0; i < GUARD_TICKET_LEN; i++)
		if (digit(id[i]) < 0)
			return proved;
	t[-1] = '\0'; /* the "&", or the "?" before the query: both are in the target */
	if (t == r->query)
		r->query = t + tl; /* "" */
	return use(g, id, token, r->method, r->target, now) || proved;
}

/* ---- the pages: loader.html as Go renders it, compared by the test ---- */

static void page(struct buf *b, const char *assets, const char *guard)
{
	buf_addf(b,
		 "<!doctype html>\n"
		 "<html lang=\"en\">\n"
		 "<head>\n"
		 "<meta charset=\"utf-8\">\n"
		 "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
		 "<meta name=\"color-scheme\" content=\"light dark\">\n"
		 "<title>con-ng</title>\n"
		 "<link rel=\"icon\" href=\"/static/favicon.svg?v=%s\" type=\"image/svg+xml\">\n"
		 "<style>#guard{animation:late 0s 1s both}@keyframes late{from{visibility:hidden}}</style>\n"
		 "</head>\n"
		 "<body>\n"
		 "<p id=\"guard\">Opening. If nothing happens, load this page again.</p>\n"
		 "<noscript><p>con-ng needs JavaScript.</p></noscript>\n"
		 "<script src=\"/static/term/guard.js?v=%s\" data-store=\"con-ng.key\" %s></script>\n"
		 "</body>\n"
		 "</html>\n",
		 assets, assets, guard);
}

void guard_loader(struct buf *b, const char *assets)
{
	page(b, assets, "data-guard=\"load\"");
}

void guard_hand(struct buf *b, const char *assets, const char *key, const char *next)
{
	char g[200];
	snprintf(g, sizeof g, "data-guard=\"take\" data-key=\"%s\" data-next=\"%s\"", key, next);
	page(b, assets, g);
	explicit_bzero(g, sizeof g);
}
