/* SPDX-License-Identifier: GPL-2.0-only */
/* hubspeed: see hubspeed.h. The models are console/internal/hub/hub.go (FindSpeed, Readable)
 * and console/internal/portops/portops.go (Speeds, FindSpeed). */
#include "hubspeed.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gojson.h"
#include "safefile.h"

#define LOOK_MS 20 /* between looks at whether the device took the Return */
#define CANCELED "context canceled"
#define TIME_UP "context deadline exceeded"

const int hubspeed_rates[HUBSPEED_N] = {9600, 115200, 19200, 38400, 57600, 4800, 2400};

enum state { NEXT, ASKED, SETTLE, SEND, LISTEN };

struct hubspeed {
	struct loop *l;
	struct hub *h;
	struct hubspeed_opts o;
	enum state st;
	int64_t timer;
	int64_t deadline;
	bool cut;  /* the sleep under way is shorter than it should be: the time is up after it */
	bool sent; /* the hub took the Return */
	struct line orig;
	double score;
	struct speed_found f;
	size_t ntap;
	unsigned char tap[HUBSPEED_TAP];
};

double hubspeed_readable(const void *data, size_t len)
{
	const unsigned char *p = data;
	size_t n = 0;
	for (size_t i = 0; i < len; i++)
		n += (p[i] >= 0x20 && p[i] < 0x7f) || p[i] == '\r' || p[i] == '\n' || p[i] == '\t' ||
		     p[i] == '\b' || p[i] == 0x1b;
	return len == 0 ? 0 : (double)n / (double)len;
}

static void on_data(void *arg, const void *data, size_t len)
{
	struct hubspeed *s = arg;
	size_t room = sizeof s->tap - s->ntap;
	if (len > room)
		len = room;
	memcpy(s->tap + s->ntap, data, len);
	s->ntap += len;
}

/* Give the port its line back and tell the people; s is then out of the hub. The text of
 * what stopped it, NULL for none (why, or the port's refusal, in err). */
static const char *stop(struct hubspeed *s, const char *why, char *err, size_t errlen)
{
	loop_timer_cancel(s->l, s->timer);
	s->timer = 0;
	char rerr[300] = "", text[700], line[32];
	int rc = hub_probe_end(s->h, rerr, sizeof rerr);
	struct hub_info info;
	hub_info(s->h, &info);
	s->f.line = info.line;
	line_short(&info.line, line);
	if (rc != 0)
		snprintf(text, sizeof text, "the port did not take its settings back (%s): set them again", rerr);
	else if (why != NULL)
		snprintf(text, sizeof text, "finding the speed stopped (%s); back to %s", why, line);
	else if (s->f.best != 0)
		snprintf(text, sizeof text, "speed found: %d (not saved yet), back to %s", s->f.best, line);
	else
		snprintf(text, sizeof text, "no speed gave readable text; back to %s", line);
	if (rc != 0 && why == NULL)
		why = rerr;
	if (why != NULL) {
		snprintf(err, errlen, "%s", why);
		why = err;
	}
	hub_notice(s->h, text);
	return why;
}

static void finish(struct hubspeed *s, const char *why)
{
	char err[300];
	const char *e = stop(s, why, err, sizeof err);
	if (s->o.done != NULL)
		s->o.done(s->o.arg, e == NULL ? &s->f : NULL, e);
	free(s);
}

void hubspeed_cancel(struct hubspeed *s)
{
	if (s == NULL)
		return;
	char err[300];
	stop(s, CANCELED, err, sizeof err);
	free(s);
}

/* The hub is being freed. */
static void on_closing(void *arg)
{
	finish(arg, CANCELED);
}

static void on_timer(struct loop *l, void *arg);

/* Go on with st in ms (or when the time is up). */
static void go_on(struct hubspeed *s, enum state st, long ms)
{
	int64_t left = s->deadline - loop_now_ms(s->l);
	if (left < 0)
		left = 0;
	s->st = st;
	s->cut = ms > left;
	s->timer = loop_timer(s->l, s->cut ? (long)left : ms, false, on_timer, s);
	if (s->timer < 0) {
		s->timer = 0;
		finish(s, safefile_errstr(ENOMEM));
	}
}

static void next_speed(struct hubspeed *s)
{
	if (s->f.n == HUBSPEED_N) {
		finish(s, NULL);
		return;
	}
	struct line line = s->orig;
	char err[300];
	line.baud = hubspeed_rates[s->f.n];
	int r = hub_probe_line(s->h, &line, err, sizeof err);
	if (r < 0)
		finish(s, err);
	else if (r > 0)
		s->st = ASKED; /* on_line */
	else
		go_on(s, SETTLE, s->o.wait_ms / 4);
}

/* A USB adapter has the speed, or not. */
static void on_line(void *arg, const char *err)
{
	struct hubspeed *s = arg;
	if (err != NULL)
		finish(s, err);
	else
		go_on(s, SETTLE, s->o.wait_ms / 4);
}

static void send_return(struct hubspeed *s)
{
	int r = s->sent ? hub_probe_sent(s->h) : hub_probe_send(s->h, "\r", 1);
	if (r > 0 && !s->sent) {
		s->sent = true;
		r = hub_probe_sent(s->h);
	}
	if (r < 0)
		finish(s, HUB_ERR_NOT_OPEN);
	else if (r > 0)
		go_on(s, LISTEN, s->o.wait_ms);
	else if (loop_now_ms(s->l) >= s->deadline)
		finish(s, "the device does not take what is sent (flow control?): " TIME_UP);
	else
		go_on(s, SEND, LOOK_MS);
}

static void score(struct hubspeed *s)
{
	struct speed_probe *p = &s->f.probes[s->f.n];
	p->baud = hubspeed_rates[s->f.n++];
	p->bytes = (int)s->ntap;
	p->readable = hubspeed_readable(s->tap, s->ntap);
	/* the first 40 bytes, each rune that is not printable ASCII a "." */
	size_t n = s->ntap > 40 ? 40 : s->ntap, k = 0, w;
	for (size_t i = 0; i < n; i += w) {
		int32_t r = go_utf8_rune(s->tap + i, n - i, &w);
		p->sample[k++] = r >= 0x20 && r < 0x7f ? (char)r : '.';
	}
	p->sample[k] = '\0';
	if (p->bytes >= 2 && p->readable >= 0.9 && p->readable > s->score) {
		s->f.best = p->baud;
		s->score = p->readable;
	}
}

static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	struct hubspeed *s = arg;
	s->timer = 0;
	if (s->o.gone != NULL && s->o.gone(s->o.arg)) {
		finish(s, CANCELED);
		return;
	}
	if (s->cut && s->st != SEND) {
		finish(s, TIME_UP);
		return;
	}
	switch (s->st) {
	case ASKED: /* no timer */
		return;
	case SETTLE:
		s->ntap = 0;
		s->sent = false;
		send_return(s);
		return;
	case SEND:
		send_return(s);
		return;
	case LISTEN:
		score(s);
		next_speed(s);
		return;
	case NEXT:
		next_speed(s);
		return;
	}
}

struct hubspeed *hubspeed_start(struct loop *l, struct hub *h, const char *by,
				const struct hubspeed_opts *o, char *err, size_t errlen)
{
	struct hubspeed *s = calloc(1, sizeof *s);
	if (s == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return NULL;
	}
	s->l = l;
	s->h = h;
	s->o = *o;
	if (s->o.wait_ms <= 0)
		s->o.wait_ms = HUBSPEED_WAIT_MS;
	s->deadline = loop_now_ms(l) + (HUBSPEED_N + 2) * 2 * (int64_t)s->o.wait_ms;
	struct hub_probe p = {.arg = s, .data = on_data, .closing = on_closing, .line = on_line};
	if (hub_probe_begin(h, &p, err, errlen) != 0) {
		free(s);
		return NULL;
	}
	struct hub_info info;
	hub_info(h, &info);
	s->orig = info.line;
	/* the first speed from the loop: done is never called from here */
	s->timer = loop_timer(l, 0, false, on_timer, s);
	if (s->timer < 0) {
		s->timer = 0;
		(void)hub_probe_end(h, NULL, 0);
		free(s);
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return NULL;
	}
	char text[256];
	snprintf(text, sizeof text, "finding the port's speed (by %.100s): what follows may be garbled", by);
	hub_notice(h, text);
	return s;
}
