/* SPDX-License-Identifier: GPL-2.0-only */
/* sysdef: see sysdef.h. The models are console/internal/systems/systems.go and catalogue.go. */
#include "sysdef.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>

#include "portcfg.h"
#include "sshkey.h"
#include "sysid.h"

const char *const sys_list_names[SYS_LISTS] = {"kex", "ciphers", "macs", "hostkeys"};

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* "BEFORE\"s\"AFTER", s as Go's %q. */
static int failq(char *err, size_t errlen, const char *before, const char *s, const char *after)
{
	struct buf b = {0};
	go_quote(&b, s, strlen(s));
	fail(err, errlen, "%s%s%s", before, b.oom ? "\"\"" : buf_str(&b), after);
	buf_free(&b);
	return -1;
}

/* ---- lists and texts ---- */

void syslist_free(struct syslist *l)
{
	for (int i = 0; i < l->n; i++)
		free(l->v[i]);
	free(l->v);
	*l = (struct syslist){0};
}

int syslist_add(struct syslist *l, const char *s, size_t len)
{
	char **v = realloc(l->v, (size_t)(l->n + 1) * sizeof *v);
	if (v == NULL)
		return -1;
	l->v = v;
	if ((v[l->n] = strndup(s, len)) == NULL)
		return -1;
	l->n++;
	return 0;
}

int syslist_copy(struct syslist *to, const struct syslist *from)
{
	*to = (struct syslist){0};
	for (int i = 0; i < from->n; i++)
		if (syslist_add(to, from->v[i], strlen(from->v[i])) != 0) {
			syslist_free(to);
			return -1;
		}
	return 0;
}

bool syslist_has(const struct syslist *l, const char *s)
{
	for (int i = 0; i < l->n; i++)
		if (strcmp(l->v[i], s) == 0)
			return true;
	return false;
}

bool syslist_same(const struct syslist *a, const struct syslist *b)
{
	if (a->n != b->n)
		return false;
	for (int i = 0; i < a->n; i++)
		if (strcmp(a->v[i], b->v[i]) != 0)
			return false;
	return true;
}

int sysdef_text(char **field, const char *s)
{
	char *c = strdup(s != NULL ? s : "");
	if (c == NULL)
		return -1;
	free(*field);
	*field = c;
	return 0;
}

void syscert_free(struct syscert *c)
{
	if (c == NULL)
		return;
	free(c->sha384);
	free(c->tls);
	free(c->at);
	free(c->until);
	free(c->via);
	free(c);
}

struct syscert *syscert_copy(const struct syscert *c)
{
	struct syscert *n = calloc(1, sizeof *n);
	if (n == NULL)
		return NULL;
	if (sysdef_text(&n->sha384, c->sha384) | sysdef_text(&n->tls, c->tls) | sysdef_text(&n->at, c->at) |
	    sysdef_text(&n->until, c->until) | sysdef_text(&n->via, c->via)) {
		syscert_free(n);
		return NULL;
	}
	return n;
}

bool syscert_same(const struct syscert *a, const struct syscert *b)
{
	if (a == NULL || b == NULL)
		return a == b;
	return strcmp(a->sha384, b->sha384) == 0 && strcmp(a->tls, b->tls) == 0 && strcmp(a->at, b->at) == 0 &&
	       strcmp(a->until, b->until) == 0 && strcmp(a->via, b->via) == 0;
}

static void extra_free(struct sysextra *x)
{
	for (int i = 0; x != NULL && i < SYS_TEXTS; i++)
		free(x->t[i]);
	free(x);
}

/* A new one with the texts t (NULL: all empty); NULL: no memory. */
static struct sysextra *extra_new(char *const *t, bool view_only)
{
	struct sysextra *x = calloc(1, sizeof *x);
	int bad = x == NULL;
	for (int i = 0; !bad && i < SYS_TEXTS; i++)
		bad = sysdef_text(&x->t[i], t != NULL ? t[i] : "") != 0;
	if (bad) {
		extra_free(x);
		return NULL;
	}
	x->view_only = view_only;
	return x;
}

static int extra_copy(struct sysextra **to, const struct sysextra *from)
{
	*to = from != NULL ? extra_new(from->t, from->view_only) : NULL;
	return from != NULL && *to == NULL ? -1 : 0;
}

static bool extra_same(const struct sysextra *a, const struct sysextra *b)
{
	if (a == NULL || b == NULL)
		return a == b;
	for (int i = 0; i < SYS_TEXTS; i++)
		if (strcmp(a->t[i], b->t[i]) != 0)
			return false;
	return a->view_only == b->view_only;
}

int sysdef_init(struct sysdef *d)
{
	*d = (struct sysdef){0};
	if (sysdef_text(&d->name, "") != 0 || sysdef_text(&d->host, "") != 0 ||
	    sysdef_text(&d->username, "") != 0 || sysdef_text(&d->host_key, "") != 0 ||
	    sysdef_text(&d->key, "") != 0 || sysdef_text(&d->protocol, "") != 0 ||
	    sysdef_text(&d->present, "") != 0) {
		sysdef_free(d);
		return -1;
	}
	return 0;
}

void sysdef_free(struct sysdef *d)
{
	free(d->name);
	free(d->host);
	free(d->username);
	free(d->host_key);
	free(d->key);
	free(d->protocol);
	free(d->present);
	syscert_free(d->cert);
	extra_free(d->screen);
	syslist_free(&d->alerts);
	for (int i = 0; i < SYS_LISTS; i++)
		syslist_free(&d->alg[i]);
	*d = (struct sysdef){0};
}

int sysdef_copy(struct sysdef *to, const struct sysdef *from)
{
	struct sysdef d = *from;
	d.name = d.host = d.username = d.host_key = d.key = d.protocol = d.present = NULL;
	d.cert = NULL;
	d.screen = NULL;
	d.alerts = (struct syslist){0};
	memset(d.alg, 0, sizeof d.alg);
	int bad = sysdef_text(&d.name, from->name) | sysdef_text(&d.host, from->host) |
		  sysdef_text(&d.username, from->username) | sysdef_text(&d.host_key, from->host_key) |
		  sysdef_text(&d.key, from->key) | sysdef_text(&d.protocol, from->protocol) |
		  sysdef_text(&d.present, from->present) | extra_copy(&d.screen, from->screen) |
		  syslist_copy(&d.alerts, &from->alerts);
	if (from->cert != NULL)
		bad |= (d.cert = syscert_copy(from->cert)) == NULL;
	for (int i = 0; i < SYS_LISTS; i++)
		bad |= syslist_copy(&d.alg[i], &from->alg[i]);
	if (bad) {
		sysdef_free(&d);
		*to = d;
		return -1;
	}
	*to = d;
	return 0;
}

bool sysdef_same(const struct sysdef *a, const struct sysdef *b)
{
	for (int i = 0; i < SYS_LISTS; i++)
		if (!syslist_same(&a->alg[i], &b->alg[i]))
			return false;
	return a->n == b->n && strcmp(a->name, b->name) == 0 && strcmp(a->host, b->host) == 0 &&
	       strcmp(a->username, b->username) == 0 && a->tcp_port == b->tcp_port &&
	       a->ssh_off == b->ssh_off && a->ssh_port == b->ssh_port && a->log_off == b->log_off &&
	       a->idle_min == b->idle_min && syslist_same(&a->alerts, &b->alerts) &&
	       strcmp(a->host_key, b->host_key) == 0 && strcmp(a->key, b->key) == 0 &&
	       strcmp(a->protocol, b->protocol) == 0 && strcmp(a->present, b->present) == 0 &&
	       a->open_min == b->open_min && syscert_same(a->cert, b->cert) &&
	       extra_same(a->screen, b->screen);
}

/* ---- the protocol ---- */

/* The systems reached through a TCP port of this unit. */
static const struct proxied {
	const char *protocol, *how, *tls;
	bool web;
	int port; /* 0: it must be given */
} proxied[] = {
	{"web-tls", "by a web page over TLS", "new", true, 443},
	{"web-oldtls", "by a web page over old SSL/TLS (insecure)", "old", true, 443},
	{"web-tcp", "by a web page (not encrypted)", "none", true, 80},
	{"tls", "by a port, TLS", "new", false, 443},
	{"oldtls", "by a port, old SSL/TLS (insecure)", "old", false, 443},
	{"tcp", "by a port, TCP (not encrypted)", "none", false, 0},
};
#define NPROXIED (sizeof proxied / sizeof proxied[0])

static const struct proxied *proxied_as(const char *protocol)
{
	for (size_t i = 0; i < NPROXIED; i++)
		if (strcmp(proxied[i].protocol, protocol) == 0)
			return &proxied[i];
	return NULL;
}

/* The protocols that are neither SSH nor a port of this unit (proxied, above): the port, and the user name that marks one in the file. */
static const struct {
	const char *name, *mark, *shown; /* shown: a screen's name, NULL for a terminal */
	int port;
} protocols[] = {
	{SYS_TELNET, SYS_TELNET SYS_MARK, NULL, 23},
	{SYS_VNC, SYS_VNC SYS_MARK, "VNC", 5900},
	{SYS_RDP, SYS_RDP SYS_MARK, "RDP", 3389},
	{SYS_ILO4, SYS_ILO4 SYS_MARK, "iLO 4", 443},
};
#define NPROTOCOLS ((int)(sizeof protocols / sizeof protocols[0]))

/* The protocol whose mark a user name is, NULL for none. */
static const char *marked(const char *username)
{
	size_t n = strlen(username), k = sizeof SYS_MARK - 1;
	if (n <= k || strcmp(username + n - k, SYS_MARK) != 0)
		return NULL;
	n -= k;
	for (int i = 0; i < NPROTOCOLS; i++)
		if (strcmp(username, protocols[i].mark) == 0)
			return protocols[i].name;
	for (size_t i = 0; i < NPROXIED; i++)
		if (strlen(proxied[i].protocol) == n && strncmp(username, proxied[i].protocol, n) == 0)
			return proxied[i].protocol;
	return NULL;
}

const char *sysdef_proto(const struct sysdef *d)
{
	return d->protocol[0] != '\0' ? d->protocol : SYS_SSH;
}

bool sysdef_telnet(const struct sysdef *d)
{
	return strcmp(d->protocol, SYS_TELNET) == 0;
}

/* Its place in the table, -1 for SSH and a newer con-ng's. */
static int protocol_at(const struct sysdef *d)
{
	for (int i = 0; i < NPROTOCOLS; i++)
		if (strcmp(d->protocol, protocols[i].name) == 0)
			return i;
	return -1;
}

bool sysdef_screen(const struct sysdef *d)
{
	int i = protocol_at(d);
	return i >= 0 && protocols[i].shown != NULL;
}

int sysdef_default_port(const struct sysdef *d)
{
	const struct proxied *p = proxied_as(d->protocol);
	int i = protocol_at(d);
	return p != NULL ? p->port : i >= 0 ? protocols[i].port : 22;
}

const char *sysdef_no_login(const struct sysdef *d)
{
	if (strcmp(sysdef_proto(d), SYS_SSH) == 0)
		return NULL;
	return sysdef_telnet(d) ? SYS_BY_HAND : sysdef_proxied(d) ? SYS_PROXIED : sysdef_screen(d) ? SYS_SCREEN : SYS_NEWER;
}

const char *sysdef_how(const struct sysdef *d)
{
	const struct proxied *p = proxied_as(d->protocol);
	return sysdef_telnet(d)			    ? "by Telnet (not encrypted)"
	       : p != NULL			    ? p->how
	       : strcmp(d->protocol, SYS_VNC) == 0  ? "a screen, by VNC"
	       : strcmp(d->protocol, SYS_RDP) == 0  ? "a screen, by RDP"
	       : strcmp(d->protocol, SYS_ILO4) == 0 ? "a screen, by iLO 4"
						    : d->username;
}

/* ---- a TCP port of this unit ---- */

bool sysdef_proxied(const struct sysdef *d)
{
	return proxied_as(d->protocol) != NULL;
}

bool sysdef_web(const struct sysdef *d)
{
	const struct proxied *p = proxied_as(d->protocol);
	return p != NULL && p->web;
}

const char *sysdef_device_tls(const struct sysdef *d)
{
	const struct proxied *p = proxied_as(d->protocol);
	return p != NULL ? p->tls : "none";
}

const char *sysdef_shows(const struct sysdef *d)
{
	return !sysdef_web(d) ? "port" : d->present[0] == '\0' ? "link" : d->present;
}

int sysdef_open_for(const struct sysdef *d)
{
	return d->open_min == 0 ? SYS_DEFAULT_OPEN : d->open_min;
}

int sysdef_port_at(const struct sysdef *d)
{
	return sysdef_proxied(d) ? d->ssh_port : 0;
}

const char *sysdef_proxy_ready(const struct sysdef *d)
{
	if (!sysdef_proxied(d))
		return "this system has no port to open";
	if (strcmp(sysdef_device_tls(d), "none") == 0)
		return NULL;
	if (d->cert == NULL)
		return "no certificate is accepted for this device yet: an administrator has to make the first connection";
	if (d->cert->via[0] != '\0')
		return "through mothership only: this unit cannot speak with the device itself";
	return NULL;
}

/* ---- a screen (Go's screen.go) ---- */

/* The logins a protocol knows: whether the device shows a certificate, and the strengths of
 * TLS ("" for a login without). Which may be saved does not matter here: none is. */
static const struct way {
	const char *protocol, *sec;
	bool cert;
	const char *tls;
} ways[] = {
	{SYS_VNC, "x509-plain", true, "new old"}, {SYS_VNC, "x509-vnc", true, "new old"},
	{SYS_VNC, "tls-vnc", false, "new old"},	  {SYS_VNC, "vnc", false, ""},
	{SYS_VNC, "tls-plain", false, "new old"}, {SYS_VNC, "x509-none", true, "new old"},
	{SYS_VNC, "tls-none", false, "new old"},  {SYS_VNC, "none", false, ""},
	{SYS_RDP, "nla", true, "new old"},	  {SYS_RDP, "nla-old", true, "new old"},
	{SYS_RDP, "tls", true, "new old"},	  {SYS_ILO4, "login", true, "old"},
};

static const struct way *way_of(const struct sysdef *d)
{
	for (size_t i = 0; d->screen != NULL && i < sizeof ways / sizeof ways[0]; i++)
		if (strcmp(ways[i].protocol, d->protocol) == 0 && strcmp(ways[i].sec, d->screen->t[SCR_SEC]) == 0)
			return &ways[i];
	return NULL;
}

bool sysdef_accepted(const struct sysdef *d)
{
	return way_of(d) != NULL;
}

/* A day that there is, YYYY-MM-DD. */
static bool is_day(const char *s)
{
	static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
	for (int i = 0; i < 10; i++)
		if (i == 4 || i == 7 ? s[i] != '-' : s[i] < '0' || s[i] > '9')
			return false;
	int y = atoi(s), m = atoi(s + 5), d = atoi(s + 8);
	bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
	return s[10] == '\0' && m >= 1 && m <= 12 && d >= 1 && d <= days[m - 1] + (m == 2 && leap);
}

/* Go's Cert.check. */
static int check_syscert(const struct syscert *c, char *err, size_t errlen)
{
	static const char *const versions[] = {"ssl3", "1.0", "1.1", "1.2", "1.3"};
	bool known = false;
	if (strlen(c->sha384) != 96 || strspn(c->sha384, "0123456789abcdef") != 96)
		return fail(err, errlen, "a certificate is named by its SHA-384, 96 hex digits");
	for (size_t i = 0; i < sizeof versions / sizeof versions[0]; i++)
		known |= strcmp(versions[i], c->tls) == 0;
	if (!known)
		return failq(err, errlen, "there is no TLS version ", c->tls, "");
	if (!is_day(c->at))
		return failq(err, errlen, "", c->at, " is not a day");
	if (c->until[0] != '\0' && !is_day(c->until))
		return failq(err, errlen, "", c->until, " is not a day");
	if (c->via[0] != '\0' && strcmp(c->via, "mothership") != 0)
		return failq(err, errlen, "seen by ", c->via, "");
	return 0;
}

int sysdef_check_cert(const struct sysdef *d, const struct syscert *c, char *err, size_t errlen)
{
	if (check_syscert(c, err, errlen) != 0)
		return -1;
	const char *tls = sysdef_device_tls(d);
	if (strcmp(tls, "none") == 0)
		return fail(err, errlen, "this system's connection has no certificate");
	if (strcmp(tls, "new") == 0 && strcmp(c->tls, "1.2") != 0 && strcmp(c->tls, "1.3") != 0)
		return fail(err, errlen, "TLS %s is old: choose old SSL/TLS", c->tls);
	if (strcmp(tls, "old") == 0 && strcmp(c->tls, "1.3") == 0)
		return fail(err, errlen, "TLS 1.3 is not old: choose TLS");
	return 0;
}

/* Go's checkProxied. */
static int check_proxied(const struct sysdef *d, bool saved, char *err, size_t errlen)
{
	bool any = d->username[0] != '\0' || d->key[0] != '\0' || d->host_key[0] != '\0';
	for (int i = 0; i < SYS_LISTS; i++)
		any |= d->alg[i].n > 0;
	if (any)
		return fail(err, errlen, "%s", SYS_PROXIED);
	if (saved)
		return 0; /* loaded_proxied has put it right */
	if (d->log_off || d->idle_min != 0 || d->alerts.n != 0)
		return fail(err, errlen, "such a system has no port log, no idle time and no texts to alert on");
	const char *p = d->present;
	if (p[0] != '\0' && !sysdef_web(d))
		return fail(err, errlen, "only a web page has a presentation");
	if (p[0] != '\0' && strcmp(p, "link") != 0 && strcmp(p, "port") != 0 && strcmp(p, "both") != 0)
		return failq(err, errlen, "the presentation ", p, ": link, port or both");
	if (d->open_min != 0 && (d->open_min < SYS_MIN_OPEN || d->open_min > SYS_MAX_OPEN))
		return fail(err, errlen, "open for %d minutes: %d to %d", d->open_min, SYS_MIN_OPEN, SYS_MAX_OPEN);
	if (strcmp(sysdef_shows(d), "link") == 0 && d->ssh_port == 0)
		return 0; /* con-ng picks it */
	if (d->ssh_port == 443)
		return fail(err, errlen, "TCP port 443 is the web UI");
	if (d->ssh_port < SYS_FIRST_PORT || d->ssh_port > 65535)
		return fail(err, errlen, "the port on this unit: %d to 65535", SYS_FIRST_PORT);
	return 0;
}

/* Go's loadedProxied: what an older version may have changed (it takes the system for one reached by
 * SSH) is put right; what is not understood gets the careful default. A port that cannot be is
 * none, and systems_mend_ports looks after it. */
static int loaded_proxied(struct sysdef *d)
{
	int bad = sysdef_text(&d->username, "") | sysdef_text(&d->host_key, "") | sysdef_text(&d->key, "");
	for (int i = 0; i < SYS_LISTS; i++)
		syslist_free(&d->alg[i]);
	d->ssh_off = true;
	d->log_off = false;
	d->idle_min = 0;
	extra_free(d->screen);
	d->screen = NULL;
	syslist_free(&d->alerts);
	if (!sysdef_web(d) || (strcmp(d->present, "port") != 0 && strcmp(d->present, "both") != 0))
		bad |= sysdef_text(&d->present, "");
	if (d->open_min < SYS_MIN_OPEN || d->open_min > SYS_MAX_OPEN)
		d->open_min = 0;
	if (d->ssh_port < SYS_FIRST_PORT || d->ssh_port > 65535)
		d->ssh_port = 0;
	if (d->cert != NULL && sysdef_check_cert(d, d->cert, NULL, 0) != 0) {
		syscert_free(d->cert);
		d->cert = NULL;
	}
	return bad;
}

int sys_pick_port(bool (*taken)(void *, int), void *arg, char *err, size_t errlen)
{
	int n = 0;
	uint16_t left[SYS_PICK_LAST - SYS_PICK_FIRST + 1];
	for (int p = SYS_PICK_FIRST; p <= SYS_PICK_LAST; p++)
		if (!taken(arg, p))
			left[n++] = (uint16_t)p;
	if (n > 0) {
		uint32_t r, most = UINT32_MAX - UINT32_MAX % (uint32_t)n;
		do {
			ssize_t got;
			while ((got = getrandom(&r, sizeof r, 0)) < 0 && errno == EINTR)
				;
			if (got != (ssize_t)sizeof r) {
				fail(err, errlen, "no random numbers");
				return 0;
			}
		} while (r >= most);
		return left[r % (uint32_t)n];
	}
	for (int p = SYS_FIRST_PORT; p <= 65535; p++)
		if (!taken(arg, p))
			return p;
	fail(err, errlen, "no TCP port of this unit is free");
	return 0;
}

static bool via_ok(const char *s)
{
	return s[0] == '\0' || strcmp(s, "mothership") == 0;
}

/* Go's checkAccepted, without its texts: whether what is accepted, if anything is, is whole. */
static bool accepted_ok(const struct sysdef *d)
{
	static const char *const versions[] = {"ssl3", "1.0", "1.1", "1.2", "1.3"};
	char *const *t = d->screen->t;
	const struct way *w = way_of(d);
	if (t[SCR_SEC][0] == '\0')
		return t[SCR_TLS][0] == '\0' && t[SCR_VIA][0] == '\0' && d->cert == NULL;
	bool new = strcmp(t[SCR_TLS], "new") == 0, old = strcmp(t[SCR_TLS], "old") == 0;
	if (w == NULL || w->cert != (d->cert != NULL) || !via_ok(t[SCR_VIA]) || (t[SCR_VIA][0] != '\0' && w->cert) ||
	    (w->tls[0] == '\0' ? t[SCR_TLS][0] != '\0' : !(old || (new && strstr(w->tls, "new") != NULL))))
		return false;
	if (d->cert == NULL)
		return true;
	const struct syscert *c = d->cert;
	bool known = false;
	for (size_t i = 0; i < sizeof versions / sizeof versions[0]; i++)
		known |= strcmp(c->tls, versions[i]) == 0;
	return known && strlen(c->sha384) == 96 && strspn(c->sha384, "0123456789abcdef") == 96 &&
	       is_day(c->at) && (c->until[0] == '\0' || is_day(c->until)) && via_ok(c->via);
}

int sysdef_accept_as(struct sysdef *d, const struct sysdef *old)
{
	bool same = old != NULL && old->screen != NULL && strcmp(old->protocol, d->protocol) == 0 &&
		    strcmp(old->host, d->host) == 0 && old->tcp_port == d->tcp_port;
	struct syscert *cert = NULL;
	if (same && old->cert != NULL && (cert = syscert_copy(old->cert)) == NULL)
		return -1;
	syscert_free(d->cert);
	d->cert = cert;
	int bad = 0;
	for (int i = SCR_SEC; i <= SCR_VIA; i++)
		bad |= sysdef_text(&d->screen->t[i], same ? old->screen->t[i] : "");
	return bad;
}

/* Go's loadedScreen. */
static int loaded_screen(struct sysdef *d)
{
	d->ssh_off = true;
	d->ssh_port = 0;
	d->open_min = 0;
	d->log_off = false;
	syslist_free(&d->alerts);
	if (d->idle_min > 0 && d->idle_min < SYS_SCREEN_IDLE_MIN)
		d->idle_min = SYS_SCREEN_IDLE_MIN;
	if (sysdef_text(&d->present, "") != 0)
		return -1;
	if (d->screen == NULL && (d->screen = extra_new(NULL, false)) == NULL)
		return -1;
	return accepted_ok(d) ? 0 : sysdef_accept_as(d, NULL);
}

int sysdef_loaded(struct sysdef *d)
{
	int bad = 0;
	if (d->protocol[0] == '\0' && marked(d->username) != NULL)
		bad = sysdef_text(&d->protocol, marked(d->username));
	else if (strcmp(d->protocol, SYS_SSH) == 0)
		bad = sysdef_text(&d->protocol, "");
	if (bad)
		return bad;
	if (sysdef_proxied(d))
		return loaded_proxied(d);
	bool screen = sysdef_screen(d);
	if (!screen && !sysdef_telnet(d) && d->protocol[0] != '\0')
		return 0; /* a newer con-ng's */
	if (!screen) {
		bad = sysdef_text(&d->present, "");
		d->open_min = 0;
		syscert_free(d->cert);
		d->cert = NULL;
		extra_free(d->screen);
		d->screen = NULL;
	}
	if (bad || d->protocol[0] == '\0')
		return bad;
	for (int i = 0; i < SYS_LISTS; i++)
		syslist_free(&d->alg[i]);
	return sysdef_text(&d->username, "") | sysdef_text(&d->host_key, "") | sysdef_text(&d->key, "") |
	       (screen ? loaded_screen(d) : 0);
}

/* Go's checkScreen. */
static int check_screen(const struct sysdef *d, char *err, size_t errlen)
{
	const char *name = protocols[protocol_at(d)].shown;
	bool any = d->username[0] != '\0' || d->key[0] != '\0' || d->host_key[0] != '\0';
	for (int i = 0; i < SYS_LISTS; i++)
		any |= d->alg[i].n > 0;
	if (any)
		return fail(err, errlen, "%s", SYS_SCREEN);
	if (!d->ssh_off || d->ssh_port != 0)
		return fail(err, errlen, "a screen has no port on this unit");
	if (d->alerts.n != 0 || d->log_off)
		return fail(err, errlen, "a screen has no port log and no texts to alert on");
	if (d->idle_min != 0 && (d->idle_min < SYS_SCREEN_IDLE_MIN || d->idle_min > PORTCFG_MAX_IDLE_MIN))
		return fail(err, errlen, "idle time %d minutes: %d to %d (a screen's place is not kept for ever)", d->idle_min,
			    SYS_SCREEN_IDLE_MIN, PORTCFG_MAX_IDLE_MIN);
	if (d->screen == NULL)
		return fail(err, errlen, "the screen's settings are needed");
	for (int i = SCR_USER; i <= SCR_DOMAIN; i++)
		if (strlen(d->screen->t[i]) > 256 || sys_has_control(d->screen->t[i]))
			return fail(err, errlen, "the user name and the domain at the device: at most 256 bytes, no control characters");
	bool rdp = strcmp(d->protocol, SYS_RDP) == 0;
	if (!rdp && d->screen->t[SCR_DOMAIN][0] != '\0')
		return fail(err, errlen, "%s has no domain", name);
	if (rdp && d->screen->view_only)
		return fail(err, errlen, "RDP has no view only: con-ng could not enforce it");
	return 0;
}

/* Go's checkProtocol. */
static int check_protocol(const struct sysdef *d, bool saved, char *err, size_t errlen)
{
	const char *p = sysdef_proto(d);
	if (sysdef_telnet(d) || strcmp(p, SYS_SSH) == 0) {
		if (d->present[0] != '\0' || d->open_min != 0)
			return fail(err, errlen, "a system with a terminal has no presentation, no time and no certificate");
		if (d->screen != NULL || d->cert != NULL)
			return fail(err, errlen, "a system with a terminal has no screen and no certificate");
	}
	if (sysdef_proxied(d))
		return check_proxied(d, saved, err, errlen);
	if (sysdef_screen(d))
		return check_screen(d, err, errlen);
	if (sysdef_telnet(d)) {
		bool any = d->username[0] != '\0' || d->key[0] != '\0';
		for (int i = 0; i < SYS_LISTS; i++)
			any |= d->alg[i].n > 0;
		return any ? fail(err, errlen, "%s", SYS_BY_HAND) : 0;
	}
	if (strcmp(p, SYS_SSH) == 0) {
		if (d->username[0] == '\0')
			return fail(err, errlen, "the user name is needed");
		const char *m = saved ? NULL : marked(d->username);
		if (m != NULL)
			return fail(err, errlen, "the user name \"%s\" means a system %s", d->username,
				    strcmp(m, SYS_TELNET) == 0 ? "reached by Telnet"
				    : proxied_as(m) != NULL    ? "that is not reached by SSH"
							       : "shown as a screen");
		return 0;
	}
	size_t n = strspn(p, "abcdefghijklmnopqrstuvwxyz0123456789-");
	if (!saved || n > 32 || p[n] != '\0')
		return failq(err, errlen, "the protocol ", p, " is not one that con-ng has");
	return 0;
}


/* ---- the catalogue ---- */

#define EX_SHA256 "diffie-hellman-group-exchange-sha256"
static const struct syschoice catalogue[] = {
	{SYS_KEX, "mlkem768x25519-sha256", false, NULL},
	{SYS_KEX, "sntrup761x25519-sha512", false, NULL},
	{SYS_KEX, "sntrup761x25519-sha512@openssh.com", false, NULL},
	{SYS_KEX, "curve25519-sha256", false, NULL},
	{SYS_KEX, "curve25519-sha256@libssh.org", false, NULL},
	{SYS_KEX, "ecdh-sha2-nistp256", false, NULL},
	{SYS_KEX, "ecdh-sha2-nistp384", false, NULL},
	{SYS_KEX, "ecdh-sha2-nistp521", false, NULL},
	{SYS_KEX, "diffie-hellman-group16-sha512", false, NULL},
	{SYS_KEX, "diffie-hellman-group18-sha512", false, NULL},
	{SYS_KEX, "diffie-hellman-group14-sha256", false, NULL},
	{SYS_KEX, EX_SHA256, true, "it may use a 1024-bit group"},
	{SYS_KEX, "diffie-hellman-group1-sha1", true, NULL},
	{SYS_KEX, "diffie-hellman-group14-sha1", true, NULL},
	{SYS_KEX, "diffie-hellman-group-exchange-sha1", true, NULL},
	{SYS_CIPHERS, "aes128-gcm@openssh.com", false, NULL},
	{SYS_CIPHERS, "aes256-gcm@openssh.com", false, NULL},
	{SYS_CIPHERS, "aes128-ctr", false, NULL},
	{SYS_CIPHERS, "aes192-ctr", false, NULL},
	{SYS_CIPHERS, "aes256-ctr", false, NULL},
	{SYS_CIPHERS, "aes128-cbc", true, NULL},
	{SYS_CIPHERS, "aes192-cbc", true, NULL},
	{SYS_CIPHERS, "aes256-cbc", true, NULL},
	{SYS_CIPHERS, "3des-cbc", true, NULL},
	{SYS_MACS, "umac-64-etm@openssh.com", false, NULL},
	{SYS_MACS, "umac-128-etm@openssh.com", false, NULL},
	{SYS_MACS, "hmac-sha2-256-etm@openssh.com", false, NULL},
	{SYS_MACS, "hmac-sha2-512-etm@openssh.com", false, NULL},
	{SYS_MACS, "hmac-sha1-etm@openssh.com", false, NULL},
	{SYS_MACS, "umac-64@openssh.com", false, NULL},
	{SYS_MACS, "umac-128@openssh.com", false, NULL},
	{SYS_MACS, "hmac-sha2-256", false, NULL},
	{SYS_MACS, "hmac-sha2-512", false, NULL},
	{SYS_MACS, "hmac-sha1", false, NULL},
	{SYS_MACS, "hmac-sha1-96", true, NULL},
	{SYS_MACS, "hmac-md5", true, NULL},
	{SYS_HOSTKEYS, "ssh-ed25519", false, NULL},
	{SYS_HOSTKEYS, "ecdsa-sha2-nistp256", false, NULL},
	{SYS_HOSTKEYS, "ecdsa-sha2-nistp384", false, NULL},
	{SYS_HOSTKEYS, "ecdsa-sha2-nistp521", false, NULL},
	{SYS_HOSTKEYS, "rsa-sha2-512", false, NULL},
	{SYS_HOSTKEYS, "rsa-sha2-256", false, NULL},
	{SYS_HOSTKEYS, "ssh-mldsa44-ed25519", false, NULL},
	{SYS_HOSTKEYS, "ssh-rsa", true, NULL},
};
#define NCATALOGUE ((int)(sizeof catalogue / sizeof catalogue[0]))

static const char *const retired[] = {
	"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com",
	"ecdsa-sha2-nistp384-cert-v01@openssh.com", "ecdsa-sha2-nistp521-cert-v01@openssh.com",
	"sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
	"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com",
	"rsa-sha2-256-cert-v01@openssh.com", "ssh-mldsa44-ed25519-cert", "sk-ssh-ed25519@openssh.com",
	"sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
};

const struct syschoice *sys_catalogue(int *n)
{
	*n = NCATALOGUE;
	return catalogue;
}

const struct syschoice *sys_choice(int list, const char *name)
{
	for (int i = 0; i < NCATALOGUE; i++)
		if (catalogue[i].list == list && strcmp(catalogue[i].name, name) == 0)
			return &catalogue[i];
	return NULL;
}

bool sys_retired(int list, const char *name)
{
	for (size_t i = 0; list == SYS_HOSTKEYS && i < sizeof retired / sizeof retired[0]; i++)
		if (strcmp(retired[i], name) == 0)
			return true;
	return false;
}

void sys_catalogue_json(struct buf *b)
{
	buf_adds(b, "[");
	for (int i = 0; i < NCATALOGUE; i++) {
		const struct syschoice *c = &catalogue[i];
		buf_addf(b, "%s{\"name\":\"%s\",\"list\":\"%s\",\"mark\":\"%s\"", i > 0 ? "," : "", c->name,
			 sys_list_names[c->list], c->legacy ? "legacy (insecure)" : "default");
		if (c->hint != NULL)
			buf_addf(b, ",\"hint\":\"%s\"", c->hint);
		buf_adds(b, "}");
	}
	buf_adds(b, "]");
}

/* ---- the rules ---- */

bool sys_has_control(const char *s)
{
	for (; *s != '\0'; s++)
		if ((unsigned char)*s < 0x20 || *s == 0x7f ||
		    ((unsigned char)s[0] == 0xc0 && (unsigned char)s[1] == 0x80))
			return true;
	return false;
}

bool sys_valid_name(const char *s)
{
	size_t n = strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-");
	return n >= 1 && n <= 32 && s[n] == '\0';
}

static bool has_space(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t n = strlen(s), w;
	for (size_t i = 0; i < n; i += w)
		if (go_is_space(go_decode_rune(p + i, n - i, &w)))
			return true;
	return false;
}

bool sysdef_valid_host(const char *h)
{
	unsigned char a[16];
	if (inet_pton(AF_INET, h, a) == 1 || inet_pton(AF_INET6, h, a) == 1)
		return true;
	size_t n = strlen(h);
	if (n > 0 && h[n - 1] == '.')
		n--;
	if (n == 0 || n > 253)
		return false;
	char last[64];
	for (size_t i = 0;;) {
		size_t k = 0;
		while (i + k < n && h[i + k] != '.') {
			char c = h[i + k];
			if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'))
				return false;
			k++;
		}
		if (k == 0 || k > 63 || h[i] == '-' || h[i + k - 1] == '-')
			return false;
		if (i + k == n) {
			memcpy(last, h + i, k);
			last[k] = '\0';
			break;
		}
		i += k + 1;
	}
	int v;
	return go_atoi(last, &v) != 0;
}

char *sys_clean_host_key(const char *line, bool with_host, char *err, size_t errlen)
{
	static const char bad[] = "the host key is not one OpenSSH key: its type and the key in base64";
	char *copy = strdup(line), *f[4], *save = NULL, *out = NULL;
	int n = 0;
	if (copy == NULL) {
		fail(err, errlen, "cannot allocate memory");
		return NULL;
	}
	if (!sys_has_control(line))
		for (char *w = strtok_r(copy, " ", &save); w != NULL && n < 4; w = strtok_r(NULL, " ", &save))
			f[n++] = w;
	int at = with_host && n == 3 ? 1 : 0;
	size_t cap = strlen(line) + 1;
	unsigned char *blob = malloc(cap);
	if (n - at == 2 && blob != NULL && asprintf(&out, "%s %s", f[at], f[at + 1]) >= 0 &&
	    sshkey_line_blob(out, false, blob, cap) < 0) {
		free(out);
		out = NULL;
	}
	if (out == NULL)
		fail(err, errlen, "%s", bad);
	free(blob);
	free(copy);
	return out;
}

int sysdef_validate(const struct sysdef *d, bool saved, char *err, size_t errlen)
{
	if (!sys_is(d->n))
		return fail(err, errlen, "there is no system %d: systems are 101 (NET-A) to 116 (NET-P)", d->n);
	if (!sys_valid_name(d->name))
		return failq(err, errlen, "the system's name: 1 to 32 letters, digits, '.', '-' and '_' (not ",
			     d->name, ")");
	if (!sysdef_valid_host(d->host))
		return failq(err, errlen, "the host ", d->host, " is not an address or a host name");
	if (d->tcp_port < 1 || d->tcp_port > 65535)
		return fail(err, errlen, "TCP port %d: 1 to 65535", d->tcp_port);
	if (check_protocol(d, saved, err, errlen) != 0)
		return -1;
	/* it reaches the client's command line and its % expansions */
	if (d->username[0] == '-' || strpbrk(d->username, "%:") != NULL || has_space(d->username))
		return fail(err, errlen, "the user name may not start with \"-\" or hold spaces, \"%%\" or \":\"");
	if (strlen(d->username) > 64 || sys_has_control(d->username))
		return failq(err, errlen, "the user name ", d->username,
			     ": at most 64 characters, none of them a control character");
	if (d->ssh_port < 0 || d->ssh_port > 65535)
		return fail(err, errlen, "TCP port %d: 1 to 65535", d->ssh_port);
	if (d->ssh_port == 22)
		return fail(err, errlen, "TCP port 22 is the unit's own SSH");
	if (d->ssh_port == 443)
		return fail(err, errlen, "TCP port 443 is the web UI");
	if (d->idle_min < 0 || d->idle_min > PORTCFG_MAX_IDLE_MIN)
		return fail(err, errlen, "idle time %d minutes: 0 (never) to %d", d->idle_min,
			    PORTCFG_MAX_IDLE_MIN);
	/* the alert texts by the serial ports' rules (Go's alert.Check) */
	struct portcfg pc;
	portcfg_default(&pc);
	if (d->alerts.n > PORTCFG_MAX_ALERTS)
		return fail(err, errlen, "at most %d texts to alert on", PORTCFG_MAX_ALERTS);
	for (int i = 0; i < d->alerts.n; i++)
		pc.alerts[pc.nalerts++] = d->alerts.v[i];
	if (portcfg_validate(&pc, err, errlen) != 0)
		return -1;
	for (int l = 0; l < SYS_LISTS; l++)
		for (int i = 0; i < d->alg[l].n; i++) {
			const char *name = d->alg[l].v[i];
			if (strcasestr(name, "chacha20") != NULL)
				return fail(err, errlen, "ChaCha20 is not offered");
			if (saved && sys_retired(l, name))
				continue;
			if (sys_choice(l, name) == NULL)
				return failq(err, errlen, "", name, " is not an algorithm the client offers");
			for (int k = 0; k < i; k++)
				if (strcmp(d->alg[l].v[k], name) == 0)
					return failq(err, errlen, "", name, " is chosen twice");
		}
	if (d->host_key[0] != '\0') {
		char *k = sys_clean_host_key(d->host_key, false, err, errlen);
		if (k == NULL)
			return -1;
		free(k);
	}
	if (d->key[0] != '\0' && !sys_valid_name(d->key))
		return failq(err, errlen, "the key's name: 1 to 32 letters, digits, '.', '-' and '_' (not ",
			     d->key, ")");
	return 0;
}

int sysdef_ssh_at(const struct sysdef *d)
{
	return d->ssh_off ? 0 : d->ssh_port != 0 ? d->ssh_port : PORTCFG_FIRST_SSH_PORT + d->n;
}

/* ---- JSON ---- */

void syslist_json(struct buf *b, const struct syslist *l)
{
	buf_adds(b, "[");
	for (int i = 0; i < l->n; i++) {
		if (i > 0)
			buf_adds(b, ",");
		gj_quote(b, l->v[i], strlen(l->v[i]));
	}
	buf_adds(b, "]");
}

static void text(struct buf *b, const char *key, const char *s)
{
	buf_addf(b, ",\"%s\":", key);
	gj_quote(b, s, strlen(s));
}

static void def_json(struct buf *b, const struct sysdef *d, const char *username)
{
	buf_addf(b, "\"n\":%d", d->n);
	text(b, "name", d->name);
	text(b, "host", d->host);
	buf_addf(b, ",\"tcp_port\":%d", d->tcp_port);
	text(b, "username", username);
	buf_addf(b, ",\"ssh_off\":%s", d->ssh_off ? "true" : "false");
	if (d->ssh_port != 0)
		buf_addf(b, ",\"ssh_port\":%d", d->ssh_port);
	if (d->log_off)
		buf_adds(b, ",\"log_off\":true");
	if (d->idle_min != 0)
		buf_addf(b, ",\"idle_min\":%d", d->idle_min);
	if (d->alerts.n > 0) {
		buf_adds(b, ",\"alerts\":");
		syslist_json(b, &d->alerts);
	}
	buf_adds(b, ",\"algorithms\":{");
	const char *sep = "";
	for (int l = 0; l < SYS_LISTS; l++)
		if (d->alg[l].n > 0) {
			buf_addf(b, "%s\"%s\":", sep, sys_list_names[l]);
			syslist_json(b, &d->alg[l]);
			sep = ",";
		}
	buf_adds(b, "}");
	if (d->host_key[0] != '\0')
		text(b, "host_key", d->host_key);
	if (d->key[0] != '\0')
		text(b, "key", d->key);
}

void syscert_json(struct buf *b, const struct syscert *c)
{
	buf_adds(b, "{\"sha384\":");
	gj_quote(b, c->sha384, strlen(c->sha384));
	text(b, "tls", c->tls);
	text(b, "at", c->at);
	if (c->until[0] != '\0')
		text(b, "until", c->until);
	if (c->via[0] != '\0')
		text(b, "via", c->via);
	buf_adds(b, "}");
}

/* What comes after the key; without the protocol for the view, which has it at its end. */
static void rest_json(struct buf *b, const struct sysdef *d, bool protocol)
{
	if (protocol && d->protocol[0] != '\0')
		text(b, "protocol", d->protocol);
	if (d->present[0] != '\0')
		text(b, "present", d->present);
	if (d->open_min != 0)
		buf_addf(b, ",\"open_min\":%d", d->open_min);
	if (d->cert != NULL) {
		buf_adds(b, ",\"cert\":");
		syscert_json(b, d->cert);
	}
	if (d->screen != NULL) {
		buf_adds(b, ",\"screen\":{\"user\":");
		gj_quote(b, d->screen->t[SCR_USER], strlen(d->screen->t[SCR_USER]));
		text(b, "domain", d->screen->t[SCR_DOMAIN]);
		text(b, "sec", d->screen->t[SCR_SEC]);
		text(b, "tls", d->screen->t[SCR_TLS]);
		if (d->screen->t[SCR_VIA][0] != '\0')
			text(b, "via", d->screen->t[SCR_VIA]);
		buf_addf(b, ",\"view_only\":%s}", d->screen->view_only ? "true" : "false");
	}
}

void sysdef_json(struct buf *b, const struct sysdef *d)
{
	def_json(b, d, d->username);
	rest_json(b, d, true);
}

void sysdef_json_file(struct buf *b, const struct sysdef *d)
{
	char mark[40];
	bool by_mark = sysdef_telnet(d) || sysdef_proxied(d) || sysdef_screen(d);
	if (by_mark)
		snprintf(mark, sizeof mark, "%.20s" SYS_MARK, d->protocol);
	def_json(b, d, by_mark ? mark : d->username);
	rest_json(b, d, true);
	if (d->id[0] != '\0')
		text(b, "id", d->id);
}

void sysdef_json_view(struct buf *b, const struct sysdef *d)
{
	def_json(b, d, d->username);
	rest_json(b, d, false);
}

void sysdef_in_init(struct sysdef_in *in, bool request)
{
	memset(in, 0, sizeof *in);
	in->name.s = in->host.s = in->username.s = in->host_key.s = in->key.s = in->protocol.s = in->present.s = in->id.s = "";
	static const char *const cert[5] = {"sha384", "tls", "at", "until", "via"};
	for (int i = 0; i < 5; i++) {
		in->certs[i].s = "";
		in->certf[i] = (struct gjd_field){cert[i], GJD_STR, &in->certs[i]};
	}
	in->cert = (struct gjd_obj){.fields = in->certf, .n = 5, .gotype = "systems.Cert"};
	for (int l = 0; l < SYS_LISTS; l++)
		in->algf[l] = (struct gjd_field){sys_list_names[l], GJD_STRS, &in->alg[l]};
	in->algo = (struct gjd_obj){.fields = in->algf, .n = SYS_LISTS, .gotype = "systems.Algos"};
	static const char *const screenn[SYS_TEXTS] = {"user", "domain", "sec", "tls", "via"};
	for (int i = 0; i < SYS_TEXTS; i++) {
		in->screent[i].s = "";
	}
	/* a request gives the login and view only: what is accepted is no part of a definition */
	int k = 0;
	for (int i = 0; i < (request ? SCR_SEC : SYS_TEXTS); i++)
		in->screenf[k++] = (struct gjd_field){screenn[i], GJD_STR, &in->screent[i]};
	in->screenf[k++] = (struct gjd_field){"view_only", GJD_BOOL, &in->view_only};
	in->screen = (struct gjd_obj){.fields = in->screenf, .n = k,
				      .gotype = request ? "web.screenReq" : "systems.Screen"};
	const struct gjd_field f[] = {
		{"n", GJD_INT, &in->n}, {"name", GJD_STR, &in->name}, {"host", GJD_STR, &in->host},
		{"tcp_port", GJD_INT, &in->tcp_port}, {"username", GJD_STR, &in->username},
		{"ssh_off", request ? GJD_PBOOL : GJD_BOOL, &in->ssh_off}, {"ssh_port", GJD_INT, &in->ssh_port},
		{"log_off", GJD_BOOL, &in->log_off}, {"idle_min", GJD_INT, &in->idle_min},
		{"alerts", GJD_STRS, &in->alerts}, {"algorithms", GJD_OBJ, &in->algo},
		{"key", GJD_STR, &in->key}, {"protocol", GJD_STR, &in->protocol}, {"present", GJD_STR, &in->present},
		{"open_min", GJD_INT, &in->open_min},
		{"screen", GJD_POBJ, &in->screen},
		/* a file's alone */
		{"host_key", GJD_STR, &in->host_key}, {"cert", GJD_POBJ, &in->cert},
		{"id", GJD_STR, &in->id},
	};
	memcpy(in->fields, f, sizeof f);
	in->nfields = request ? SYSDEF_FIELDS - 3 : SYSDEF_FIELDS; /* host_key, cert and id are in the file alone */
}

static int take_list(struct syslist *to, const struct gjd_strs *from)
{
	for (int i = 0; i < from->n; i++)
		if (syslist_add(to, from->v[i], strlen(from->v[i])) != 0)
			return -1;
	return 0;
}

static int take_extra(struct sysextra **to, const struct gjd_obj *o, const struct gjd_str *from, bool view_only)
{
	char *t[SYS_TEXTS];
	for (int i = 0; i < SYS_TEXTS; i++)
		t[i] = (char *)(uintptr_t)from[i].s; /* copied, not changed */
	return o->set && (*to = extra_new(t, view_only)) == NULL ? -1 : 0;
}

int sysdef_decoded(struct sysdef_in *in, struct sysdef *d)
{
	int bad = sysdef_init(d);
	if (!bad) {
		d->n = in->n.v;
		d->tcp_port = in->tcp_port.v;
		d->ssh_off = in->ssh_off.v;
		d->ssh_port = in->ssh_port.v;
		d->log_off = in->log_off.v;
		d->idle_min = in->idle_min.v;
		snprintf(d->id, sizeof d->id, "%s", sysid_valid(in->id.s) || in->id.s[0] == '\0' ? in->id.s : "?");
		bad = sysdef_text(&d->name, in->name.s) | sysdef_text(&d->host, in->host.s) |
		      sysdef_text(&d->username, in->username.s) | sysdef_text(&d->host_key, in->host_key.s) |
		      sysdef_text(&d->key, in->key.s) | sysdef_text(&d->protocol, in->protocol.s) |
		      sysdef_text(&d->present, in->present.s) |
		      take_extra(&d->screen, &in->screen, in->screent, in->view_only.v) | take_list(&d->alerts, &in->alerts);
		d->open_min = in->open_min.v;
		if (in->cert.set) {
			struct syscert c = {(char *)in->certs[0].s, (char *)in->certs[1].s, (char *)in->certs[2].s,
					    (char *)in->certs[3].s, (char *)in->certs[4].s};
			bad |= (d->cert = syscert_copy(&c)) == NULL;
		}
		for (int l = 0; l < SYS_LISTS; l++)
			bad |= take_list(&d->alg[l], &in->alg[l]);
	}
	gjd_free(in->fields, in->nfields);
	if (bad)
		sysdef_free(d);
	return bad ? -1 : 0;
}

void sys_json_indent(struct buf *out, const char *in, size_t len)
{
	int depth = 0;
	bool str = false;
	for (size_t i = 0; i < len; i++) {
		char c = in[i];
		if (str) {
			buf_add(out, &c, 1);
			if (c == '\\' && i + 1 < len)
				buf_add(out, &in[++i], 1);
			else if (c == '"')
				str = false;
			continue;
		}
		bool open = c == '{' || c == '[', close = c == '}' || c == ']';
		if (open && i + 1 < len && (in[i + 1] == '}' || in[i + 1] == ']')) {
			buf_add(out, in + i++, 2);
			continue;
		}
		if (close)
			buf_addf(out, "\n%*s", 2 * --depth, "");
		buf_add(out, &c, 1);
		if (open)
			depth++;
		if (open || c == ',')
			buf_addf(out, "\n%*s", 2 * depth, "");
		else if (c == ':')
			buf_adds(out, " ");
		str = c == '"';
	}
	buf_adds(out, "\n");
}
