/* SPDX-License-Identifier: GPL-2.0-only */
/* openings: see openings.h. The model is console/internal/proxy/openings.go. */
#include "openings.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proxyctl.h"
#include "safefile.h"
#include "sysproc.h"

#define ADDR_LEN INET6_ADDRSTRLEN
#define STUCK_MS 3000 /* for the front to say that it has closed one */
#define ENDED_MAX 32  /* reasons kept */
#define UNREADABLE "unreadable"
#define TEXT_LEN 300
#define START_LOOK_MS 250 /* while somebody waits for the programs */

struct ending {
	char text[TEXT_LEN]; /* "": none */
	int64_t at;
};

struct opening {
	struct opening *next;
	int id, n, person; /* person: the same for all openings of one user */
	char *user, *session, *stamp;
	time_t end;
	struct sysdef def; /* as it was opened */
	char addr[OPENINGS_ADDRS][ADDR_LEN];
	int naddr;
	int64_t until;
	bool told;  /* the front has heard of it */
	bool ready; /* the port listens */
	int clicks; /* that wait for it to be */
	int64_t conns, all, in, out;
	struct ending failure; /* the last one */
	bool silent;	       /* that the device does not answer was said: once an opening */
	char why[TEXT_LEN];    /* it is being closed: the front has been told, and says its last numbers */
	int64_t asked;
};

/* Somebody waits for an opening to be told to the front. */
enum what { CLICK, ALLOW, SEEN };
struct oask {
	struct oask *next;
	struct openings *m;
	enum what what;
	int id;	 /* the opening's */
	int req; /* at the front; 0: it waits until the programs know what they have to */
	bool longer, added;
	int64_t was; /* the opening's time before */
	int64_t since;
	char addr[ADDR_LEN];
	char ended[TEXT_LEN]; /* the opening has ended meanwhile, and why */
	open_done_fn done;
	open_left_fn left;
	void *arg;
};

struct reason { /* why a login's opening of a system has ended */
	struct reason *next;
	char *session;
	int n;
	struct ending e;
};

struct turned {
	struct { char addr[ADDR_LEN]; int64_t at; } a[OPENINGS_REFUSED_MAX];
	int n;
	int64_t line; /* the last line in the record; 0: none */
	int others;   /* since then */
};

struct clicker {
	struct clicker *next;
	char *user;
	int64_t at[OPENINGS_CLICKS]; /* the last ones, a ring; 0: none */
	int last;
};

struct openings {
	struct openings_opts o;
	struct proxyline *front, *dev;
	bool asking; /* one of them is being told what it has to know */
	char *sent, *sending; /* the list that the dialler has, and the one on its way */
	char tls[200], tls_sending[200]; /* the stamp of what the front has */
	bool quiet;	 /* that the programs are missing was said */
	int64_t missing; /* since when they are; 0: they are there */
	int last;
	struct opening *open;
	struct oask *asks;
	struct reason *ended;
	struct clicker *clickers;
	struct turned *refused[SYS_MAX];
	char changed[SYS_MAX][97];
	int64_t timer, kick;
};

struct openings_probe {
	struct loop *l;
	struct proxyline *p; /* NULL: it waits for the program */
	char path[200];
	struct buf ask;
	int64_t until, timer; /* it waits so long */
	openings_probed_fn fn;
	void *arg;
};

static void sync_programs(struct openings *m);

/* ---- small things ---- */

static int64_t now_of(const struct openings *m)
{
	return loop_now_ms(m->o.l) + 1; /* never 0 */
}

static const char *label(int n)
{
	static char l[SYSLABEL_LEN];
	return sys_label(n, l);
}

__attribute__((format(printf, 5, 6))) static void audit(struct openings *m, const char *by, const char *from, int n,
							 const char *fmt, ...)
{
	char text[700];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	m->o.audit(m->o.arg, by, from, text, n);
}

/* An address as Go's netip writes it, without its zone; an IPv4 one as such. */
static bool address(const char *s, char out[ADDR_LEN])
{
	unsigned char b[16];
	char t[ADDR_LEN];
	size_t len = strcspn(s, "%");
	if (len >= sizeof t || (s[len] == '%' && s[len + 1] == '\0'))
		return false;
	memcpy(t, s, len);
	t[len] = '\0';
	if (inet_pton(AF_INET, t, b) == 1)
		return s[len] == '\0' && inet_ntop(AF_INET, b, out, ADDR_LEN) != NULL;
	static const unsigned char mapped[12] = {[10] = 0xff, [11] = 0xff};
	if (inet_pton(AF_INET6, t, b) != 1)
		return false;
	return memcmp(b, mapped, 12) == 0 ? inet_ntop(AF_INET, b + 12, out, ADDR_LEN) != NULL
					  : inet_ntop(AF_INET6, b, out, ADDR_LEN) != NULL;
}

static int has_addr(const struct opening *o, const char *a)
{
	for (int i = 0; i < o->naddr; i++)
		if (strcmp(o->addr[i], a) == 0)
			return i;
	return -1;
}

/* An address first; the last of more than four goes. false: it was there. */
static bool add_addr(struct opening *o, const char *a)
{
	int i = has_addr(o, a), last = i >= 0 ? i : o->naddr < OPENINGS_ADDRS ? o->naddr++ : OPENINGS_ADDRS - 1;
	memmove(o->addr[1], o->addr[0], (size_t)last * ADDR_LEN);
	snprintf(o->addr[0], ADDR_LEN, "%s", a);
	return i < 0;
}

static void wiped(char *s)
{
	if (s != NULL)
		explicit_bzero(s, strlen(s));
	free(s);
}

static struct opening *opening_at(const struct openings *m, int64_t id)
{
	for (struct opening *o = m->open; o != NULL; o = o->next)
		if (o->id == id)
			return o;
	return NULL;
}

/* The same login. */
static bool is_of(const struct opening *o, const struct operson *who)
{
	return strcmp(o->session, who->session) == 0 && strcmp(o->user, who->user) == 0;
}

static struct opening *mine(const struct openings *m, const struct operson *who, int n)
{
	for (struct opening *o = m->open; o != NULL; o = o->next)
		if (o->n == n && o->why[0] == '\0' && is_of(o, who))
			return o;
	return NULL;
}

/* Whether an opening of a may go on as b's. */
static bool same_device(const struct sysdef *a, const struct sysdef *b)
{
	return strcmp(a->protocol, b->protocol) == 0 && strcmp(a->host, b->host) == 0 && a->tcp_port == b->tcp_port &&
	       sysdef_port_at(a) == sysdef_port_at(b) && (a->cert == NULL) == (b->cert == NULL) &&
	       (a->cert == NULL || (strcmp(a->cert->sha384, b->cert->sha384) == 0 && strcmp(a->cert->tls, b->cert->tls) == 0));
}

static struct reason *reason_of(struct openings *m, const char *session, int n)
{
	for (struct reason *r = m->ended; r != NULL; r = r->next)
		if (r->n == n && strcmp(r->session, session) == 0)
			return r;
	return NULL;
}

static void reason_drop(struct openings *m, struct reason *r)
{
	for (struct reason **at = &m->ended; *at != NULL; at = &(*at)->next)
		if (*at == r) {
			*at = r->next;
			wiped(r->session);
			free(r);
			return;
		}
}

/* The newest first; the oldest goes if there are too many. */
static void reason_keep(struct openings *m, const char *session, int n, const char *text)
{
	struct reason *r = reason_of(m, session, n), *last = NULL;
	int k = 0;
	if (r != NULL)
		reason_drop(m, r);
	for (struct reason *x = m->ended; x != NULL; x = x->next, k++)
		last = x;
	if (k >= ENDED_MAX)
		reason_drop(m, last);
	if ((r = calloc(1, sizeof *r)) == NULL || (r->session = strdup(session)) == NULL) {
		free(r); /* nobody is told why, that is all */
		return;
	}
	r->n = n;
	r->e.at = now_of(m);
	snprintf(r->e.text, sizeof r->e.text, "%s", text);
	r->next = m->ended;
	m->ended = r;
}

/* ---- the end of an opening ---- */

static void opening_free(struct opening *o)
{
	free(o->user);
	wiped(o->session);
	wiped(o->stamp);
	sysdef_free(&o->def);
	free(o);
}

static void take_out(struct openings *m, struct opening *o)
{
	for (struct opening **at = &m->open; *at != NULL; at = &(*at)->next)
		if (*at == o) {
			*at = o->next;
			opening_free(o);
			return;
		}
}

/* Take an opening away and say so, once, if it was one. */
static void finish(struct openings *m, struct opening *o, const char *why)
{
	if (o->why[0] != '\0')
		why = o->why;
	reason_keep(m, o->session, o->n, why);
	for (struct oask *a = m->asks; a != NULL; a = a->next)
		if (a->id == o->id)
			snprintf(a->ended, sizeof a->ended, "%s", why);
	if (o->ready)
		audit(m, "-", "", o->n, "system %s closed for %s: %s; %lld connections, %lld bytes in, %lld bytes out", label(o->n),
		      o->user, why, (long long)o->all, (long long)o->in, (long long)o->out);
	take_out(m, o);
}

static void tell_close(struct openings *m, int id)
{
	char rest[48];
	snprintf(rest, sizeof rest, "\"op\":\"close\",\"id\":%d", id);
	if (m->front != NULL)
		proxyline_tell(m->front, rest);
}

/* Close an opening at the front, and then here. o may be gone after this. */
static void end(struct openings *m, struct opening *o, const char *why)
{
	if (o->why[0] != '\0')
		return;
	snprintf(o->why, sizeof o->why, "%s", why);
	o->asked = now_of(m);
	if (m->front == NULL || !o->told)
		finish(m, o, why);
	else
		tell_close(m, o->id);
}

/* ---- the askers ---- */

static struct oask *ask_out(struct openings *m, struct oask *a)
{
	for (struct oask **at = &m->asks; *at != NULL; at = &(*at)->next)
		if (*at == a) {
			*at = a->next;
			break;
		}
	return a;
}

/* It has come to nothing: a (taken out) and the opening's part of it, and whoever waits is told. */
static void ask_failed(struct openings *m, struct oask *a, enum open_how how, const char *why)
{
	char text[TEXT_LEN];
	struct opening *o = opening_at(m, a->id);
	snprintf(text, sizeof text, "%s", a->ended[0] != '\0' ? a->ended : why);
	if (a->ended[0] != '\0')
		how = OPEN_REFUSED;
	if (o == NULL && a->req != 0) /* it went meanwhile: nothing may stay open that nobody here knows of */
		tell_close(m, a->id);
	if (o != NULL && a->what == CLICK) {
		o->clicks--;
		if (o->why[0] != '\0') {
			snprintf(text, sizeof text, "%s", o->why);
			how = OPEN_REFUSED;
		} else {
			if (a->longer)
				o->until = a->was;
			if (!o->ready && o->clicks == 0) { /* it never was one, and nobody else is opening it */
				if (o->told)
					tell_close(m, o->id);
				take_out(m, o);
			}
		}
	}
	if (a->done != NULL)
		a->done(a->arg, how, text);
	free(a);
}

static void added_line(struct openings *m, const struct opening *o, const char *addr, const char *how)
{
	audit(m, o->user, addr, o->n, "system %s is open for one more address, %s: %s", label(o->n), addr, how);
}

static bool kick_in(struct openings *m, long ms);

/* A click waits for programs that are due and not there yet: the start takes a while. */
static bool may_wait(const struct openings *m, const struct oask *a, const char *why)
{
	return a->what == CLICK && a->ended[0] == '\0' && strcmp(why, PROXY_GONE) == 0 && now_of(m) - a->since < m->o.start_ms;
}

static void on_front_answer(void *arg, const struct proxyev *e, const char *why)
{
	struct oask *a = arg;
	struct openings *m = a->m;
	struct opening *o = opening_at(m, a->id);
	if (e == NULL && o != NULL && o->why[0] == '\0' && may_wait(m, a, why) && kick_in(m, START_LOOK_MS)) {
		a->req = 0; /* the program was being ended: the next one is asked */
		return;
	}
	ask_out(m, a);
	if (e == NULL || e->error != NULL) {
		ask_failed(m, a, OPEN_REFUSED, e == NULL ? why : e->error);
		return;
	}
	if (o == NULL) {
		ask_failed(m, a, OPEN_NOT, OPENINGS_NONE);
		return;
	}
	if (o->why[0] != '\0' || (a->left != NULL && a->left(a->arg))) {
		ask_failed(m, a, OPEN_NOT, OPENINGS_NONE);
		return;
	}
	bool first = !o->ready;
	o->ready = true;
	if (a->what == CLICK) {
		o->clicks--;
		if (first) {
			audit(m, o->user, a->addr, o->n, "system %s opened for %s: TCP port %d, %d minutes", label(o->n), a->addr,
			      sysdef_port_at(&o->def), sysdef_open_for(&o->def));
		} else {
			audit(m, o->user, a->addr, o->n, "system %s stays open for %d minutes from now", label(o->n),
			      sysdef_open_for(&o->def));
			if (a->added)
				added_line(m, o, a->addr, "the login's");
		}
		/* that took its time: whether the login and its right are still there is looked at again */
		const struct operson who = {o->user, o->session, o->stamp, o->end};
		const char *no = m->o.holds(m->o.arg, &who, o->n);
		if (no != NULL) {
			char text[TEXT_LEN];
			snprintf(text, sizeof text, "%s", no);
			end(m, o, text);
			a->done(a->arg, OPEN_REFUSED, text);
			free(a);
			return;
		}
	} else {
		char how[100];
		snprintf(how, sizeof how, "allowed by %s", o->user);
		added_line(m, o, a->addr, a->what == ALLOW ? how : "the login's");
	}
	if (a->done != NULL)
		a->done(a->arg, OPEN_OK, NULL);
	free(a);
}

/* Tell the front an opening as it is now; the answer goes to a. */
static void tell_front(struct openings *m, struct oask *a)
{
	struct opening *o = opening_at(m, a->id);
	int64_t left = o != NULL ? (o->until - now_of(m) + 999) / 1000 : 0;
	if (o == NULL || o->why[0] != '\0' || left <= 0) {
		ask_failed(m, ask_out(m, a), OPEN_NOT, OPENINGS_NONE);
		return;
	}
	struct buf b = {0};
	buf_addf(&b, "\"op\":\"open\",\"id\":%d,\"n\":%d,\"who\":%d,\"port\":%d,\"addrs\":[", o->id, o->n, o->person, sysdef_port_at(&o->def));
	for (int i = 0; i < o->naddr; i++)
		buf_addf(&b, "%s\"%s\"", i > 0 ? "," : "", o->addr[i]);
	buf_addf(&b, "],\"for_s\":%lld", (long long)left);
	a->req = m->front != NULL ? proxyline_ask(m->front, &b, m->o.answer_ms, on_front_answer, a) : 0;
	buf_free(&b);
	if (a->req == 0)
		ask_failed(m, ask_out(m, a), OPEN_REFUSED, m->front == NULL ? PROXY_GONE : safefile_errstr(ENOMEM));
	else
		o->told = true;
}

/* The oldest click that waits for the programs. */
static struct oask *waiting(const struct openings *m)
{
	struct oask *a = m->asks;
	while (a != NULL && a->req != 0)
		a = a->next;
	return a;
}

/* ---- what the programs have to know ---- */

/* Whether there is a system that can be opened: then the programs run. */
static bool needed(const struct openings *m)
{
	for (int n = SYS_FIRST; n <= SYS_LAST; n++) {
		const struct sysdef *d = systems_def(m->o.systems, n);
		if (d != NULL && sysdef_proxied(d) && sysdef_proxy_ready(d) == NULL)
			return true;
	}
	return false;
}

/* What the dialler is to know: the systems that are open, and no others. The front, which reads what
 * strangers send, can ask for these alone. */
static void wanted(const struct openings *m, struct buf *b)
{
	const char *sep = "";
	buf_adds(b, "\"op\":\"systems\",\"list\":[");
	for (int n = SYS_FIRST; n <= SYS_LAST; n++) {
		const struct sysdef *d = systems_def(m->o.systems, n);
		bool open = false;
		for (const struct opening *o = m->open; o != NULL && d != NULL; o = o->next)
			open = open || (o->n == n && o->why[0] == '\0' && same_device(d, &o->def));
		if (!open || sysdef_proxy_ready(d) != NULL)
			continue;
		const char *tls = sysdef_device_tls(d);
		bool cert = d->cert != NULL && strcmp(tls, "none") != 0;
		buf_addf(b, "%s{\"n\":%d,\"host\":", sep, n);
		gj_quote(b, d->host, strlen(d->host));
		buf_addf(b, ",\"port\":%d,\"tls\":\"%s\",\"ver\":\"%s\",\"sha384\":\"%s\"}", d->tcp_port, tls, cert ? d->cert->tls : "",
			 cert ? d->cert->sha384 : "");
		sep = ",";
	}
	buf_adds(b, "]");
}

/* The programs do not know what they have to: whoever waits for it is told, or waits on if they are
 * due and not there yet. */
static void sync_failed(struct openings *m, const char *why)
{
	char text[TEXT_LEN + 30];
	struct oask *a;
	bool due = needed(m), gone = strcmp(why, PROXY_GONE) == 0;
	snprintf(text, sizeof text, "the systems' ports: %s", why);
	why = strchr(text, ':') + 2;
	if (due && m->missing == 0)
		m->missing = now_of(m);
	/* (a start that is merely under way is not worth a line) */
	if (due && !m->quiet && (!gone || now_of(m) - m->missing >= OPENINGS_SILENT_MS)) {
		m->quiet = true;
		if (m->o.log != NULL)
			m->o.log(text);
	}
	bool wait = due && gone && kick_in(m, START_LOOK_MS);
	do { /* (from the beginning after each: whoever is told may do anything) */
		for (a = m->asks; a != NULL && (a->req != 0 || (wait && may_wait(m, a, why))); a = a->next)
			;
		if (a != NULL)
			ask_failed(m, ask_out(m, a), OPEN_REFUSED, why);
	} while (a != NULL);
}

static void on_news(void *arg, const struct proxyev *e);

static void on_front_gone(void *arg)
{
	struct openings *m = arg;
	m->front = NULL;
	m->tls[0] = '\0';
	/* and with it all that was open */
	for (struct opening *o = m->open, *next; o != NULL; o = next) {
		next = o->next;
		if (o->ready || o->why[0] != '\0')
			finish(m, o, "the connection program ended and is started again");
		else
			o->told = false;
	}
}

static void on_dev_gone(void *arg)
{
	struct openings *m = arg;
	m->dev = NULL;
	free(m->sent);
	m->sent = NULL;
}

static void on_list(void *arg, const struct proxyev *e, const char *why)
{
	struct openings *m = arg;
	char text[TEXT_LEN];
	m->asking = false;
	free(m->sent); /* unknown, if this came to nothing */
	m->sent = NULL;
	if (e != NULL && e->error == NULL) {
		m->sent = m->sending;
		m->sending = NULL;
		sync_programs(m);
		return;
	}
	free(m->sending);
	m->sending = NULL;
	if (e != NULL)
		snprintf(text, sizeof text, "the list of systems was refused: %s", proxyev_str(e, "text"));
	sync_failed(m, e != NULL ? text : why);
}

static void on_tls(void *arg, const struct proxyev *e, const char *why)
{
	struct openings *m = arg;
	m->asking = false;
	if (e != NULL && e->error == NULL) {
		memcpy(m->tls, m->tls_sending, sizeof m->tls);
		sync_programs(m);
	} else {
		sync_failed(m, e != NULL ? e->error : why);
	}
}

static struct proxyline *dial(struct openings *m, const char *name, proxy_news_fn news, proxy_gone_fn gone, void *arg)
{
	char path[200];
	if (snprintf(path, sizeof path, "%s/%s", m->o.dir, name) >= (int)sizeof path)
		return NULL;
	return proxyline_dial(m->o.l, path, news, gone, arg);
}

/* Make the programs know what they have to, a step at a time: the list, the certificate. Then the
 * clicks that waited for it go on. */
static void sync_programs(struct openings *m)
{
	struct buf b = {0};
	char stamp[sizeof m->tls] = "", err[TEXT_LEN] = "";
	if (m->asking)
		return;
	if (!needed(m) && m->dev == NULL && m->front == NULL) {
		sync_failed(m, PROXY_GONE); /* nothing runs on a unit without such a system */
		return;
	}
	if (m->dev == NULL && (m->dev = dial(m, "dev.sock", NULL, on_dev_gone, m)) == NULL) {
		sync_failed(m, PROXY_GONE);
		return;
	}
	wanted(m, &b);
	if (b.oom) {
		buf_free(&b);
		sync_failed(m, safefile_errstr(ENOMEM));
		return;
	}
	if (m->sent == NULL || strcmp(m->sent, buf_str(&b)) != 0) {
		m->asking = proxyline_ask(m->dev, &b, m->o.answer_ms, on_list, m) != 0;
		m->sending = b.p;
		if (!m->asking) {
			free(m->sending);
			m->sending = NULL;
			sync_failed(m, safefile_errstr(ENOMEM));
		}
		return;
	}
	buf_free(&b);
	if (m->front == NULL) {
		m->tls[0] = '\0';
		if ((m->front = dial(m, "front.sock", on_news, on_front_gone, m)) == NULL) {
			sync_failed(m, PROXY_GONE);
			return;
		}
	}
	m->o.tls_stamp(m->o.arg, stamp, sizeof stamp);
	if (m->tls[0] == '\0' || (stamp[0] != '\0' && strcmp(stamp, m->tls) != 0)) {
		b = (struct buf){.secret = true};
		buf_adds(&b, "\"op\":\"tls\",");
		bool have = stamp[0] != '\0' && m->o.tls(m->o.arg, &b, err, sizeof err) == 0 && !b.oom;
		if (have) {
			memcpy(m->tls_sending, stamp, sizeof m->tls_sending);
			m->asking = proxyline_ask(m->front, &b, m->o.answer_ms, on_tls, m) != 0;
		}
		buf_free(&b);
		if (m->asking)
			return;
		if (m->tls[0] == '\0') { /* else what is there stays */
			char text[TEXT_LEN + 30];
			snprintf(text, sizeof text, "the unit's certificate: %s", err[0] != '\0' ? err : "it cannot be read");
			sync_failed(m, text);
			return;
		}
	}
	m->quiet = false;
	m->missing = 0;
	for (struct oask *a; (a = waiting(m)) != NULL;)
		tell_front(m, a);
}

/* ---- what the front says by itself ---- */

static bool is_sha384(const char *s)
{
	return strlen(s) == 96 && strspn(s, "0123456789abcdef") == 96;
}

static void on_turned(struct openings *m, int64_t at_n, const char *from)
{
	char a[ADDR_LEN], more[40] = "";
	if (at_n < SYS_FIRST || at_n > SYS_LAST || !address(from, a))
		return;
	int n = (int)at_n, i = 0;
	struct turned **at = &m->refused[n - SYS_FIRST], *r = *at;
	if (r == NULL && (r = *at = calloc(1, sizeof *r)) == NULL)
		return;
	int64_t now = now_of(m);
	while (i < r->n && strcmp(r->a[i].addr, a) != 0)
		i++;
	if (i < OPENINGS_REFUSED_MAX) {
		snprintf(r->a[i].addr, ADDR_LEN, "%s", a);
		r->a[i].at = now;
		r->n = i == r->n ? i + 1 : r->n;
	}
	if (r->line != 0 && now - r->line < 60000) {
		r->others++;
		return;
	}
	if (r->others > 0)
		snprintf(more, sizeof more, ", and %d before it", r->others);
	r->line = now;
	r->others = 0;
	audit(m, "-", "", n, "system %s: a connection from %s was refused%s", label(n), a, more);
}

/* A user's connection did not reach the device. */
static void on_failed(struct openings *m, struct opening *o, const struct proxyev *e)
{
	const char *code = proxyev_str(e, "code"), *why = proxyev_str(e, "why"), *other = proxyev_str(e, "sha384");
	int n = o->n;
	bool device = strcmp(code, "device") == 0, busy = strcmp(code, "busy") == 0;
	if (busy)
		snprintf(o->failure.text, TEXT_LEN, "all connections of %s are in use", label(n));
	else
		snprintf(o->failure.text, TEXT_LEN, "%s%s: %.240s", label(n), device ? " does not answer" : "", why);
	o->failure.at = now_of(m);
	bool first = !o->silent && !busy;
	o->silent = o->silent || first;
	if (strcmp(code, "cert") != 0) {
		if (first)
			audit(m, "-", "", n, "system %s: %s", label(n),
			      device ? "the device does not answer" : "no connection with the device");
		return;
	}
	/* another certificate, no matter which: nothing opens until somebody has looked at it */
	char *was = m->changed[n - SYS_FIRST];
	if (!is_sha384(other) || (o->def.cert != NULL && strcmp(other, o->def.cert->sha384) == 0))
		other = UNREADABLE;
	bool news = was[0] == '\0' || (strcmp(was, UNREADABLE) == 0 && strcmp(other, UNREADABLE) != 0);
	if (news)
		snprintf(was, sizeof m->changed[0], "%s", other);
	for (struct opening *x = m->open, *next; x != NULL; x = next) {
		next = x->next;
		if (x->n == n)
			end(m, x, OPENINGS_CHANGED);
	}
	if (news) {
		char text[200];
		snprintf(text, sizeof text, "the device shows another certificate: SHA-384 %s", other);
		m->o.alert(m->o.arg, n, strcmp(other, UNREADABLE) == 0 ? "the device shows another certificate, and con-ng cannot read it" : text);
	}
}

static void numbers(struct opening *o, const struct proxyev *e)
{
	o->conns = proxyev_int(e, "open");
	o->all = proxyev_int(e, "all");
	o->in = proxyev_int(e, "in");
	o->out = proxyev_int(e, "out");
}

static void on_news(void *arg, const struct proxyev *e)
{
	struct openings *m = arg;
	const char *from = proxyev_str(e, "refused");
	int64_t id;
	struct opening *o;
	if (from[0] != '\0') {
		on_turned(m, proxyev_int(e, "n"), from);
	} else if ((id = proxyev_int(e, "conn")) != 0) {
		if ((o = opening_at(m, id)) != NULL)
			numbers(o, e);
	} else if ((id = proxyev_int(e, "closed")) != 0) {
		if ((o = opening_at(m, id)) != NULL && (o->ready || o->why[0] != '\0')) {
			numbers(o, e);
			o->conns = 0;
			finish(m, o, "the time is up"); /* or why it was closed */
		}
	} else if ((id = proxyev_int(e, "failed")) != 0) {
		if ((o = opening_at(m, id)) != NULL && o->why[0] == '\0')
			on_failed(m, o, e);
	}
}

/* ---- each second ---- */

/* Forget what nobody asks for any more. */
static void tidy(struct openings *m, int64_t now)
{
	for (struct reason *r = m->ended, *next; r != NULL; r = next) {
		next = r->next;
		if (now - r->e.at > OPENINGS_REASON_MS)
			reason_drop(m, r);
	}
	for (int i = 0; i < SYS_MAX; i++) {
		struct turned *r = m->refused[i];
		if (r == NULL)
			continue;
		for (int k = 0; k < r->n;)
			if (now - r->a[k].at > OPENINGS_REFUSED_MS)
				r->a[k] = r->a[--r->n];
			else
				k++;
		if (r->n == 0 && now - r->line > OPENINGS_REFUSED_MS) {
			free(r);
			m->refused[i] = NULL;
		}
	}
	for (struct clicker **at = &m->clickers; *at != NULL;) {
		struct clicker *c = *at;
		if (now - c->at[c->last] > 60000) {
			*at = c->next;
			free(c->user);
			free(c);
		} else {
			at = &c->next;
		}
	}
}

static void look(struct loop *l, void *arg)
{
	(void)l;
	struct openings *m = arg;
	int64_t now = now_of(m);
	for (struct opening *o = m->open, *next; o != NULL; o = next) {
		next = o->next;
		const struct sysdef *d = systems_def(m->o.systems, o->n);
		const struct operson who = {o->user, o->session, o->stamp, o->end};
		const char *why = NULL;
		if (o->why[0] != '\0') {
			if (now - o->asked > STUCK_MS) /* no answer: the front is not to be waited for */
				finish(m, o, o->why);
			continue;
		}
		if (now >= o->until)
			why = "the time is up";
		else if (d == NULL)
			why = "the system was removed";
		else if (!same_device(d, &o->def))
			why = "the system was changed";
		else
			why = m->o.holds(m->o.arg, &who, o->n);
		if (why != NULL) {
			char text[TEXT_LEN];
			snprintf(text, sizeof text, "%s", why);
			end(m, o, text);
		}
	}
	tidy(m, now);
	if (m->dev != NULL || m->front != NULL || needed(m))
		sync_programs(m);
	else
		m->quiet = false, m->missing = 0;
}

/* ---- what the web UI asks ---- */

/* Whether user may click again now; the click counts. */
static bool may_click(struct openings *m, const char *user, int64_t now)
{
	struct clicker *c = m->clickers;
	while (c != NULL && strcmp(c->user, user) != 0)
		c = c->next;
	if (c == NULL) {
		if ((c = calloc(1, sizeof *c)) == NULL || (c->user = strdup(user)) == NULL) {
			free(c);
			return false;
		}
		c->next = m->clickers;
		m->clickers = c;
	}
	int oldest = (c->last + 1) % OPENINGS_CLICKS;
	if (c->at[oldest] != 0 && now - c->at[oldest] < 60000)
		return false;
	c->last = oldest;
	c->at[oldest] = now;
	return true;
}

static enum open_how no(enum open_how how, char *err, size_t errlen, const char *text)
{
	snprintf(err, errlen, "%s", text);
	return how;
}

/* An asker of opening o, in its turn; NULL: no memory. */
static struct oask *ask_new(struct openings *m, enum what what, const struct opening *o, const char *addr, open_done_fn done,
			    open_left_fn left, void *arg)
{
	struct oask *a = calloc(1, sizeof *a), **at = &m->asks;
	if (a == NULL)
		return NULL;
	*a = (struct oask){.m = m, .what = what, .id = o->id, .since = now_of(m), .done = done, .left = left, .arg = arg};
	snprintf(a->addr, sizeof a->addr, "%s", addr);
	while (*at != NULL)
		at = &(*at)->next;
	*at = a;
	return a;
}

static void on_kick(struct loop *l, void *arg)
{
	(void)l;
	struct openings *m = arg;
	m->kick = 0;
	sync_programs(m);
}

/* The clicks that wait go on after ms at the latest; false: no memory. */
static bool kick_in(struct openings *m, long ms)
{
	if (m->kick == 0 && (m->kick = loop_timer(m->o.l, ms, false, on_kick, m)) < 0)
		m->kick = 0;
	return m->kick != 0;
}

/* In the next round: never from inside the call that asked. */
static bool kick(struct openings *m)
{
	return kick_in(m, 0);
}

enum open_how openings_open(struct openings *m, const struct operson *who, int n, const char *from, open_done_fn done,
			    open_left_fn left, void *arg, char *err, size_t errlen)
{
	const struct sysdef *d = systems_def(m->o.systems, n);
	char by[SYSTEMS_WHO_LEN], addr[ADDR_LEN];
	int64_t now = now_of(m);
	if (d == NULL || !sysdef_proxied(d))
		return no(OPEN_REFUSED, err, errlen, "this system has no port to open");
	if (sysdef_proxy_ready(d) != NULL)
		return no(OPEN_REFUSED, err, errlen, sysdef_proxy_ready(d));
	if (systems_taken_by(m->o.systems, n, sysdef_port_at(d), by)) {
		snprintf(err, errlen, "TCP port %d is used by %s", sysdef_port_at(d), by);
		return OPEN_REFUSED;
	}
	if (!address(from, addr))
		return no(OPEN_REFUSED, err, errlen, "where the request came from is not known");
	if (!may_click(m, who->user, now))
		return no(OPEN_OFTEN, err, errlen, "too many clicks: wait a minute");
	if (m->changed[n - SYS_FIRST][0] != '\0')
		return no(OPEN_REFUSED, err, errlen, OPENINGS_CHANGED);
	struct opening *o = mine(m, who, n);
	bool longer = o != NULL;
	if (o == NULL) {
		int own = 0, all = 0, systems = 1, person = m->last + 1;
		bool seen[SYS_MAX] = {false};
		seen[n - SYS_FIRST] = true;
		for (const struct opening *x = m->open; x != NULL; x = x->next, all++) {
			systems += !seen[x->n - SYS_FIRST];
			seen[x->n - SYS_FIRST] = true;
			if (strcmp(x->user, who->user) == 0) {
				own++;
				person = x->person;
			}
		}
		if (own >= OPENINGS_PER_PERSON || all >= m->o.most || systems > m->o.most_systems)
			return no(OPEN_FULL, err, errlen, "too many are open: close one first");
		if (sysproc_available_kb() < m->o.free_kb)
			return no(OPEN_FULL, err, errlen, "the unit has too little memory for this now: try again later");
		if ((o = calloc(1, sizeof *o)) == NULL)
			return no(OPEN_FULL, err, errlen, safefile_errstr(ENOMEM));
		o->user = strdup(who->user);
		o->session = strdup(who->session);
		o->stamp = strdup(who->stamp);
		if (o->user == NULL || o->session == NULL || o->stamp == NULL || sysdef_copy(&o->def, d) != 0) {
			opening_free(o);
			return no(OPEN_FULL, err, errlen, safefile_errstr(ENOMEM));
		}
		o->id = ++m->last;
		o->n = n;
		o->person = person;
		o->end = who->end;
		o->next = m->open;
		m->open = o;
	}
	struct oask *a = ask_new(m, CLICK, o, addr, done, left, arg);
	if (a == NULL || !kick(m)) {
		if (a != NULL)
			free(ask_out(m, a));
		if (!longer)
			take_out(m, o);
		return no(OPEN_FULL, err, errlen, safefile_errstr(ENOMEM));
	}
	a->longer = longer;
	a->was = o->until;
	o->until = now + (int64_t)sysdef_open_for(d) * 60000;
	a->added = add_addr(o, addr);
	o->clicks++;
	struct reason *r = reason_of(m, who->session, n);
	if (r != NULL)
		reason_drop(m, r);
	return OPEN_OK;
}

enum open_how openings_allow(struct openings *m, const struct operson *who, int n, const char *from, open_done_fn done,
			     open_left_fn left, void *arg, char *err, size_t errlen)
{
	char addr[ADDR_LEN];
	struct opening *o = mine(m, who, n);
	if (!address(from, addr))
		return no(OPEN_NOT, err, errlen, "address: the one shown");
	if (o == NULL || !o->ready)
		return no(OPEN_NOT, err, errlen, OPENINGS_NONE);
	struct turned *r = m->refused[n - SYS_FIRST];
	int i = 0;
	while (r != NULL && i < r->n && strcmp(r->a[i].addr, addr) != 0)
		i++;
	if (r == NULL || i == r->n || now_of(m) - r->a[i].at > OPENINGS_REFUSED_MS)
		return no(OPEN_NOT, err, errlen, "no connection from this address was refused lately");
	struct oask *a = ask_new(m, ALLOW, o, addr, done, left, arg);
	if (a == NULL || !kick(m)) {
		if (a != NULL)
			free(ask_out(m, a));
		return no(OPEN_FULL, err, errlen, safefile_errstr(ENOMEM));
	}
	r->a[i] = r->a[--r->n];
	add_addr(o, addr);
	return OPEN_OK;
}

void openings_forget(struct openings *m, const void *arg)
{
	for (struct oask *a = m->asks, *next; a != NULL; a = next) {
		next = a->next;
		if (a->arg != arg || a->done == NULL)
			continue;
		a->done = NULL;
		a->left = NULL;
		a->arg = NULL;
		ask_out(m, a);
		proxyline_forget(m->front, a->req);
		ask_failed(m, a, OPEN_NOT, OPENINGS_NONE); /* taken back, if nobody else is opening it */
	}
}

bool openings_close(struct openings *m, const struct operson *who, int n, bool all)
{
	char why[100];
	bool some = false;
	snprintf(why, sizeof why, "closed by %s", who->user);
	for (struct opening *o = m->open, *next; o != NULL; o = next) {
		next = o->next;
		if (o->n != n || (!all && !is_of(o, who)))
			continue;
		some = true;
		end(m, o, why);
	}
	return some;
}

void openings_session_ended(struct openings *m, const char *session, const char *why)
{
	for (struct opening *o = m != NULL ? m->open : NULL, *next; o != NULL; o = next) {
		next = o->next;
		if (strcmp(o->session, session) == 0)
			end(m, o, why);
	}
}

void openings_seen(struct openings *m, const char *session, const char *from)
{
	char addr[ADDR_LEN];
	if (m == NULL || m->open == NULL || m->front == NULL || !address(from, addr))
		return;
	for (struct opening *o = m->open, *next; o != NULL; o = next) {
		next = o->next;
		if (strcmp(o->session, session) != 0 || !o->ready || o->why[0] != '\0' || has_addr(o, addr) >= 0)
			continue;
		struct oask *a = ask_new(m, SEEN, o, addr, NULL, NULL, NULL);
		if (a == NULL)
			return; /* with the next request */
		add_addr(o, addr);
		tell_front(m, a);
	}
}

void openings_changed(struct openings *m, int n)
{
	if (m == NULL || !sys_is(n))
		return;
	const struct sysdef *d = systems_def(m->o.systems, n);
	for (struct opening *o = m->open, *next; o != NULL; o = next) {
		next = o->next;
		if (o->n == n && (d == NULL || !same_device(d, &o->def)))
			end(m, o, "the system was changed");
	}
	char *other = m->changed[n - SYS_FIRST];
	if (other[0] != '\0' && (d == NULL || d->cert == NULL || strcmp(d->cert->sha384, other) == 0))
		other[0] = '\0';
}

static int ago(int64_t now, int64_t at)
{
	return now > at ? (int)((now - at) / 1000) : 0;
}

static void failure_json(struct buf *b, const char *text, int s, int others)
{
	buf_adds(b, "],\"failure\":");
	gj_quote(b, text, strlen(text));
	buf_addf(b, ",\"failure_s\":%d,\"others\":%d}", s, others);
}

void openings_state(struct openings *m, const struct operson *who, int n, struct buf *b)
{
	const struct sysdef *d = systems_def(m->o.systems, n);
	const struct opening *o = mine(m, who, n);
	int others = 0;
	int64_t now = now_of(m);
	bool open = o != NULL && o->ready;
	for (const struct opening *x = m->open; x != NULL; x = x->next)
		others += x->n == n && x->why[0] == '\0' && !is_of(x, who);
	int port = open ? sysdef_port_at(&o->def) : d != NULL ? sysdef_port_at(d) : 0;
	buf_addf(b, "{\"open\":%s,\"port\":%d,\"web\":%s,\"present\":\"%s\"", open ? "true" : "false", port,
		 d != NULL && sysdef_web(d) ? "true" : "false", d != NULL ? sysdef_shows(d) : "");
	if (!open) {
		const struct reason *r = reason_of(m, who->session, n);
		buf_adds(b, ",\"until_s\":0,\"addresses\":[],\"connections\":0,\"all\":0,\"in\":0,\"out\":0,\"refused\":[");
		failure_json(b, r != NULL ? r->e.text : m->changed[n - SYS_FIRST][0] != '\0' ? OPENINGS_CHANGED : "",
			     r != NULL ? ago(now, r->e.at) : 0, others);
		return;
	}
	buf_addf(b, ",\"until_s\":%d,\"addresses\":[", ago(o->until, now));
	for (int i = 0; i < o->naddr; i++)
		buf_addf(b, "%s\"%s\"", i > 0 ? "," : "", o->addr[i]);
	buf_addf(b, "],\"connections\":%lld,\"all\":%lld,\"in\":%lld,\"out\":%lld,\"refused\":[", (long long)o->conns,
		 (long long)o->all, (long long)o->in, (long long)o->out);
	/* the latest first */
	const struct turned *r = m->refused[n - SYS_FIRST];
	bool said[OPENINGS_REFUSED_MAX] = {false};
	const char *sep = "";
	for (int k = r != NULL ? r->n : 0; k > 0; k--) {
		int best = -1;
		for (int i = 0; i < r->n; i++)
			if (!said[i] && (best < 0 || r->a[i].at > r->a[best].at))
				best = i;
		said[best] = true;
		if (now - r->a[best].at > OPENINGS_REFUSED_MS || has_addr(o, r->a[best].addr) >= 0)
			continue;
		buf_addf(b, "%s{\"address\":\"%s\",\"ago_s\":%d}", sep, r->a[best].addr, ago(now, r->a[best].at));
		sep = ",";
	}
	failure_json(b, o->failure.text, o->failure.text[0] != '\0' ? ago(now, o->failure.at) : 0, others);
}

bool openings_mine(const struct openings *m, const struct operson *who, int n)
{
	const struct opening *o = m != NULL ? mine(m, who, n) : NULL;
	return o != NULL && o->ready;
}

int openings_count(const struct openings *m)
{
	int n = 0;
	for (const struct opening *o = m != NULL ? m->open : NULL; o != NULL; o = o->next)
		n += o->ready && o->why[0] == '\0';
	return n;
}

const char *openings_another(const struct openings *m, int n)
{
	return m != NULL && sys_is(n) ? m->changed[n - SYS_FIRST] : "";
}

void openings_accepted(struct openings *m, int n)
{
	if (m != NULL && sys_is(n))
		m->changed[n - SYS_FIRST][0] = '\0';
}

void openings_looked(struct openings *m, int n, const char *sha384)
{
	const struct sysdef *d = systems_def(m->o.systems, n);
	if (d != NULL && d->cert != NULL && strcmp(d->cert->sha384, sha384) == 0)
		openings_accepted(m, n);
}

/* ---- a look at a device ---- */

void openings_probe_end(struct openings_probe *p)
{
	if (p == NULL)
		return;
	loop_timer_cancel(p->l, p->timer);
	proxyline_close(p->p);
	buf_free(&p->ask);
	free(p);
}

static void probed(struct openings_probe *p, const struct openings_offer *o, const char *why)
{
	/* o points into what is still being read: the line goes after this */
	p->fn(p->arg, o, why);
	openings_probe_end(p);
}

static bool probe_asks(struct openings_probe *p);

static bool probe_waits(struct openings_probe *p); /* the program is due and not there yet; false: no more */

static void on_probe(void *arg, const struct proxyev *e, const char *why)
{
	struct openings_probe *p = arg;
	if (e == NULL && strcmp(why, PROXY_GONE) == 0 && probe_waits(p))
		return;
	if (e == NULL || e->error != NULL) {
		probed(p, NULL, e == NULL ? why : proxyev_str(e, "text"));
		return;
	}
	const struct openings_offer o = {proxyev_str(e, "sha384"), proxyev_str(e, "ver"),    proxyev_str(e, "cipher"),
					 proxyev_str(e, "subject"), proxyev_str(e, "issuer"), proxyev_str(e, "from"),
					 proxyev_str(e, "until"),   proxyev_str(e, "key")};
	probed(p, &o, NULL);
}

static void on_probe_again(struct loop *l, void *arg)
{
	(void)l;
	struct openings_probe *p = arg;
	p->timer = 0;
	if (!probe_asks(p) && !probe_waits(p))
		probed(p, NULL, PROXY_GONE);
}

static bool probe_waits(struct openings_probe *p)
{
	if (loop_now_ms(p->l) >= p->until)
		return false;
	proxyline_close(p->p);
	p->p = NULL;
	if ((p->timer = loop_timer(p->l, START_LOOK_MS, false, on_probe_again, p)) < 0)
		p->timer = 0;
	return p->timer != 0;
}

/* A line of its own: the answer takes its time. false: the program is not there. */
static bool probe_asks(struct openings_probe *p)
{
	if ((p->p = proxyline_dial(p->l, p->path, NULL, NULL, NULL)) == NULL)
		return false;
	if (proxyline_ask(p->p, &p->ask, OPENINGS_PROBE_MS, on_probe, p) != 0)
		return true;
	proxyline_close(p->p);
	p->p = NULL;
	return false;
}

struct openings_probe *openings_probe(struct openings *m, const struct sysdef *d, openings_probed_fn fn, void *arg, char *err,
				      size_t errlen)
{
	struct openings_probe *p = calloc(1, sizeof *p);
	snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	if (p == NULL)
		return NULL;
	*p = (struct openings_probe){.l = m->o.l, .fn = fn, .arg = arg, .until = loop_now_ms(m->o.l) + m->o.start_ms};
	buf_adds(&p->ask, "\"op\":\"probe\",\"host\":");
	gj_quote(&p->ask, d->host, strlen(d->host));
	buf_addf(&p->ask, ",\"port\":%d,\"tls\":\"%s\"", d->tcp_port, sysdef_device_tls(d));
	if (snprintf(p->path, sizeof p->path, "%s/dev.sock", m->o.dir) >= (int)sizeof p->path || p->ask.oom) {
		openings_probe_end(p);
		return NULL;
	}
	if (!probe_asks(p) && !probe_waits(p)) {
		openings_probe_end(p);
		return NULL;
	}
	return p;
}

/* ---- the whole ---- */

struct openings *openings_new(const struct openings_opts *o)
{
	struct openings *m = calloc(1, sizeof *m);
	if (m == NULL)
		return NULL;
	m->o = *o;
	if (m->o.most == 0)
		m->o.most = OPENINGS_MOST;
	if (m->o.most_systems == 0)
		m->o.most_systems = OPENINGS_SYSTEMS;
	if (m->o.free_kb == 0)
		m->o.free_kb = OPENINGS_FREE_KB;
	if (m->o.answer_ms == 0)
		m->o.answer_ms = PROXY_ANSWER_MS;
	if (m->o.start_ms == 0)
		m->o.start_ms = OPENINGS_START_MS;
	if ((m->timer = loop_timer(o->l, 1000, true, look, m)) < 0) {
		free(m);
		return NULL;
	}
	return m;
}

void openings_free(struct openings *m)
{
	if (m == NULL)
		return;
	loop_timer_cancel(m->o.l, m->timer);
	loop_timer_cancel(m->o.l, m->kick);
	proxyline_close(m->front); /* all that is open ends with it */
	proxyline_close(m->dev);
	m->front = m->dev = NULL;
	while (m->asks != NULL)
		free(ask_out(m, m->asks));
	while (m->open != NULL)
		finish(m, m->open, "con-ng's service stops");
	while (m->ended != NULL)
		reason_drop(m, m->ended);
	while (m->clickers != NULL) {
		struct clicker *c = m->clickers;
		m->clickers = c->next;
		free(c->user);
		free(c);
	}
	for (int i = 0; i < SYS_MAX; i++)
		free(m->refused[i]);
	free(m->sent);
	free(m->sending);
	free(m);
}
