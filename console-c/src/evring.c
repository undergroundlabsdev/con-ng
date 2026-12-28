/* SPDX-License-Identifier: GPL-2.0-only */
/* evring: see evring.h. The model is console/internal/events/events.go. */
#include "evring.h"
#include "syslabel.h"
#include "usbdef.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

struct evring {
	char run[17];
	int size;
	char **line; /* event seq is line[(seq - 1) % size] */
	uint64_t next;
	pthread_mutex_t mu;
	char (*usb)[USB_MID_LEN]; /* the USB consoles' ids; NULL: there was none yet */
	void (*added)(void *arg);
	void *arg;
};

struct evring *evring_new(int size)
{
	unsigned char id[8];
	size_t got = 0;
	while (got < sizeof id) {
		ssize_t k = getrandom(id + got, sizeof id - got, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return NULL;
		got += (size_t)k;
	}
	struct evring *r = calloc(1, sizeof *r);
	if (r == NULL)
		return NULL;
	r->size = size < 1 ? 1 : size;
	r->line = calloc((size_t)r->size, sizeof *r->line);
	if (r->line == NULL || pthread_mutex_init(&r->mu, NULL) != 0) {
		free(r->line);
		free(r);
		return NULL;
	}
	r->next = 1;
	for (size_t i = 0; i < sizeof id; i++)
		snprintf(r->run + 2 * i, 3, "%02x", id[i]);
	return r;
}

void evring_free(struct evring *r)
{
	if (r == NULL)
		return;
	for (int i = 0; i < r->size; i++)
		free(r->line[i]);
	free(r->line);
	free(r->usb);
	pthread_mutex_destroy(&r->mu);
	free(r);
}

const char *evring_run(const struct evring *r)
{
	return r->run;
}

void evring_on_add(struct evring *r, void (*fn)(void *arg), void *arg)
{
	pthread_mutex_lock(&r->mu);
	r->added = fn;
	r->arg = arg;
	pthread_mutex_unlock(&r->mu);
}

/* Go's clean: controls (C1 too) and invalid bytes are spaces; at most EVRING_TEXT_MAX
 * bytes, cut at a character with "...". */
static void clean(struct buf *out, const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	size_t n = strlen(s);
	while (n > 0) {
		size_t w;
		int32_t c = go_utf8_rune(p, n, &w);
		if (c == 0xfffd || c < 0x20 || (c >= 0x7f && c < 0xa0))
			c = ' ';
		go_put_rune(out, c);
		p += w;
		n -= w;
	}
	if (!out->oom && out->len > EVRING_TEXT_MAX) {
		size_t k = EVRING_TEXT_MAX - 3;
		while (k > 0 && ((unsigned char)out->p[k] & 0xc0) == 0x80)
			k--;
		out->len = k;
		buf_adds(out, "...");
	}
}

static void member(struct buf *b, const char *name, const char *v)
{
	if (v == NULL || v[0] == '\0')
		return;
	buf_addf(b, ",\"%s\":", name);
	gj_quote(b, v, strlen(v));
}

static uint64_t first_of(const struct evring *r)
{
	return r->next > (uint64_t)r->size ? r->next - (uint64_t)r->size : 1;
}

void evring_usb(struct evring *r, int n, const char *id)
{
	if (r == NULL || !usb_is(n))
		return;
	pthread_mutex_lock(&r->mu);
	if (r->usb == NULL && id[0] != '\0')
		r->usb = calloc(USB_MAX, sizeof *r->usb); /* no memory: nothing is told of them */
	if (r->usb != NULL)
		snprintf(r->usb[n - USB_FIRST], sizeof r->usb[0], "%s", id);
	pthread_mutex_unlock(&r->mu);
}

/* An event as it is kept: two bytes, the line, and, by the second one, another line after its NUL. */
enum { OF_SYSTEM = 1, SAFE, OTHER }; /* [1]: a line about a system that only LEVEL_MANAGE sees; that is
				      * safe as it is; another line follows, for those who see less */
enum { ABOUT_NONE, ABOUT_SYSTEM, ABOUT_USB }; /* [0]; a USB console's has its safe text alone */
#define HEAD 2

/* The line's end, from its text on. */
static void rest(struct buf *b, const char *text, int count, const char *usb)
{
	struct buf t = {0};
	clean(&t, text);
	member(b, "text", buf_str(&t));
	if (count != 0)
		buf_addf(b, ",\"count\":%d", count);
	member(b, "usb", usb);
	buf_adds(b, "}\n");
	b->oom = b->oom || t.oom;
	buf_free(&t);
}

static void add(struct evring *r, time_t at, const char *kind, int port, const char *user,
		const char *from, const char *text, int count, const struct audit_mark *m)
{
	struct audit_mark none = {0};
	if (m == NULL)
		m = &none;
	bool usb = usb_is(port);
	if (r == NULL || (usb && m->safe == NULL))
		return;
	if (usb && m->safe[0] != '\0')
		text = m->safe;
	bool system = m->system != 0 || sys_is(port);
	/* what those get who are not to have the text: the mark's */
	const char *less = usb ? NULL : system ? m->safe : m->plain;
	if (less != NULL && less[0] == '\0')
		less = NULL;
	const char kept[HEAD] = {system ? ABOUT_SYSTEM : usb ? ABOUT_USB : ABOUT_NONE, less != NULL ? OTHER : system && m->safe != NULL ? SAFE : OF_SYSTEM};
	struct buf b = {0};
	if (text == NULL)
		text = "";
	if (at == 0)
		at = time(NULL);
	struct tm tm;
	char stamp[40] = "1970-01-01T00:00:00Z";
	if (gmtime_r(&at, &tm) != NULL)
		strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &tm);
	pthread_mutex_lock(&r->mu);
	char id[USB_MID_LEN] = "";
	if (usb && r->usb != NULL)
		memcpy(id, r->usb[port - USB_FIRST], sizeof id);
	if (usb && id[0] == '\0') { /* mothership could not say whose it is */
		pthread_mutex_unlock(&r->mu);
		return;
	}
	buf_add(&b, kept, HEAD);
	buf_addf(&b, "{\"seq\":%llu,\"time\":\"%s\",\"kind\":", (unsigned long long)r->next, stamp);
	gj_quote(&b, kind, strlen(kind));
	if (port != 0)
		buf_addf(&b, ",\"port\":%d", port);
	member(&b, "user", user);
	member(&b, "from", from);
	size_t same = b.len - HEAD;
	rest(&b, text, count, id);
	if (less != NULL && !b.oom) {
		struct buf o = {0};
		buf_add(&o, b.p + HEAD, same);
		rest(&o, less, count, id);
		buf_add(&b, "", 1);
		buf_add(&b, o.p, o.len);
		b.oom = b.oom || o.oom;
		buf_free(&o);
	}
	void (*added)(void *arg) = NULL;
	void *arg = NULL;
	if (!b.oom) { /* out of memory: the event is lost, its number not used */
		char *fit = realloc(b.p, b.len + 1);
		char **slot = &r->line[(r->next - 1) % (uint64_t)r->size];
		free(*slot);
		*slot = fit != NULL ? fit : b.p;
		b = (struct buf){0};
		r->next++;
		added = r->added;
		arg = r->arg;
	}
	pthread_mutex_unlock(&r->mu);
	buf_free(&b);
	if (added != NULL)
		added(arg);
}

void evring_add(struct evring *r, time_t at, const char *kind, int port, const char *user,
		const char *from, const char *text)
{
	add(r, at, kind, port, user, from, text, 0, NULL);
}

void evring_add_marked(struct evring *r, time_t at, const char *kind, int port, const char *user, const char *from,
		       const char *text, const struct audit_mark *m)
{
	add(r, at, kind, port, user, from, text, 0, m);
}

void evring_ack(struct evring *r, int port, const char *user, int count)
{
	const struct audit_mark own = {.system = sys_is(port) ? port : 0, .safe = ""}; /* the unit's own words */
	char text[64];
	snprintf(text, sizeof text, "acknowledged %d alerts", count);
	add(r, 0, "ack", port, user, NULL, text, count, &own);
}

/* A kept event's line for who sees the systems as far as seen, and the USB consoles; NULL: none. */
static const char *line_for(const char *e, enum level seen, bool usb)
{
	if (e[0] == ABOUT_USB)
		return usb ? e + HEAD : NULL;
	bool system = e[0] == ABOUT_SYSTEM, all = system ? seen >= LEVEL_MANAGE : seen != LEVEL_NONE;
	if (system && seen == LEVEL_NONE)
		return NULL;
	if (e[1] == OTHER && !all)
		return e + HEAD + strlen(e + HEAD) + 1;
	return system && e[1] == OF_SYSTEM && !all ? NULL : e + HEAD;
}

uint64_t evring_follow(struct evring *r, const char *run, uint64_t from, uint64_t *first,
		       uint64_t *next)
{
	pthread_mutex_lock(&r->mu);
	*first = first_of(r);
	*next = r->next;
	uint64_t pos = *first;
	if (run != NULL && strcmp(run, r->run) == 0 && from >= *first && from <= *next)
		pos = from;
	pthread_mutex_unlock(&r->mu);
	return pos;
}

int evring_next(struct evring *r, uint64_t *pos, struct buf *out, enum level seen, bool usb)
{
	int rc = 0;
	pthread_mutex_lock(&r->mu);
	if (*pos < first_of(r))
		rc = -1;
	while (rc == 0 && *pos < r->next) {
		const char *line = line_for(r->line[(*pos - 1) % (uint64_t)r->size], seen, usb);
		if (line != NULL) {
			buf_adds(out, line);
			rc = out->oom ? -1 : 1;
		}
		(*pos)++;
	}
	pthread_mutex_unlock(&r->mu);
	return rc;
}
