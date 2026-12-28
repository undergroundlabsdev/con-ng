/* SPDX-License-Identifier: GPL-2.0-only */
/* alerts: see alerts.h. The models are console/internal/alert/alert.go and
 * console/internal/portcfg/manager.go (alertFor, Alerts, watching, Pending, Ack). */
#include "alerts.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gojson.h"
#include "syslabel.h"

/* A state of the search: the longest end of what the line has given so far that begins a text
 * (Aho-Corasick). The states that go on from one stand together, in their bytes' order. */
struct node {
	uint16_t kids; /* the first of them */
	uint16_t fail; /* the state of the longest shorter end */
	uint16_t hit;  /* bit t: text t ends here */
	uint8_t nkids;
	uint8_t ch; /* the byte that leads here */
};

#define MAX_TEXT_BYTES (PORTCFG_MAX_ALERTS * PORTCFG_MAX_ALERT_LEN)

/* What a port with texts needs. */
struct watch {
	uint16_t told;                    /* bit t: text t alerted less than ALERTS_AGAIN_MS ago, */
	int64_t last[PORTCFG_MAX_ALERTS]; /* then; */
	int64_t until;                    /* and when the first of them may again (none: INT64_MAX) */
	uint64_t begins; /* the line in progress: where it begins in the output (opts.pos), */
	size_t used;    /* its bytes, */
	unsigned state; /* where the search is in it */
	unsigned found; /* and the texts it holds; */
	bool ink;       /* more than white space; */
	uint16_t skip;  /* the texts a pause has told; */
	int64_t at;     /* and, while it holds one, when it last grew */
	uint16_t end[PORTCFG_MAX_ALERTS]; /* where a text found first ends in it */
	uint8_t len[PORTCFG_MAX_ALERTS];  /* the texts' lengths */
	uint16_t same;    /* texts of a prompt told, no other line since */
	uint16_t prompts; /* texts seen at a prompt */
	bool person;      /* somebody has typed on the port, */
	int64_t typed_at; /* last then */
	/* What was typed and neither sent nor dropped yet (no Enter, Ctrl-C or Ctrl-U since): */
	bool unsent;
	size_t mark;     /* where it can begin in the line in progress, */
	uint16_t before; /* the texts before that, */
	unsigned typed_state, typed_has; /* the search in it, and the texts it holds */
	/* And what was dropped while the line in progress was there: it may still stand in it. */
	bool dropped; /* (mark is where it can begin) */
	unsigned dropped_has;
	int64_t timer;   /* the look for silence to come (0: none), */
	int64_t wake;    /* and when */
	uint8_t root[256]; /* the state a byte leads to from the start (state 0); at most 16 */
	unsigned char line[ALERTS_LINE];
	struct node node[]; /* one for each byte of the texts at most, and the start */
};

struct aport {
	struct alerts *a;
	struct watch *w; /* NULL: no texts */
	char label[48];
	int count;
	char *last;
	size_t last_len;
	struct timespec at;
};

struct item {
	int port;
	char label[48];
	char text[];
};

struct alerts {
	struct loop *l;
	struct alerts_opts o;
	struct hub_hooks next;
	pthread_t thread;
	pthread_mutex_t mu; /* the queue */
	pthread_cond_t work;
	struct item *q[ALERTS_QUEUE];
	int head, nq;
	bool stop;
	uint64_t steps; /* alerts_work */
	int nports, nslots;
	struct aport port[]; /* by sys_slot */
};

static struct aport *port_of(const struct alerts *a, int port)
{
	int i = a != NULL ? sys_slot(port, a->nports) : -1;
	return i >= 0 ? (struct aport *)&a->port[i] : NULL;
}

/* ---- the thread that tells ---- */

static void *teller(void *arg)
{
	struct alerts *a = arg;
	pthread_mutex_lock(&a->mu);
	for (;;) {
		struct timespec at;
		clock_gettime(CLOCK_MONOTONIC, &at);
		at.tv_sec += a->o.tick_ms / 1000;
		at.tv_nsec += a->o.tick_ms % 1000 * 1000000;
		if (at.tv_nsec >= 1000000000) {
			at.tv_sec++;
			at.tv_nsec -= 1000000000;
		}
		while (a->nq == 0 && !a->stop)
			if (a->o.tick == NULL) {
				pthread_cond_wait(&a->work, &a->mu);
			} else if (pthread_cond_timedwait(&a->work, &a->mu, &at) != 0) {
				pthread_mutex_unlock(&a->mu);
				a->o.tick(a->o.arg);
				pthread_mutex_lock(&a->mu);
				break;
			}
		if (a->nq == 0) {
			if (a->stop)
				break;
			continue;
		}
		struct item *it = a->q[a->head];
		a->head = (a->head + 1) % ALERTS_QUEUE;
		a->nq--;
		pthread_mutex_unlock(&a->mu);
		a->o.fire(a->o.arg, it->port, it->label, it->text);
		free(it);
		pthread_mutex_lock(&a->mu);
	}
	pthread_mutex_unlock(&a->mu);
	return NULL;
}

static void tell(struct alerts *a, int port, const char *text, size_t len)
{
	if (a->o.fire == NULL)
		return;
	struct item *it = malloc(sizeof *it + len + 1);
	if (it == NULL) {
		if (a->o.dropped != NULL)
			a->o.dropped(a->o.arg, port);
		return;
	}
	it->port = port;
	memcpy(it->label, port_of(a, port)->label, sizeof it->label);
	for (size_t i = 0; i < len; i++)
		it->text[i] = text[i] != '\0' ? text[i] : ' ';
	it->text[len] = '\0';
	pthread_mutex_lock(&a->mu);
	bool room = a->nq < ALERTS_QUEUE;
	if (room) {
		a->q[(a->head + a->nq++) % ALERTS_QUEUE] = it;
		pthread_cond_signal(&a->work);
	}
	pthread_mutex_unlock(&a->mu);
	if (!room) { /* a flood of alerts: some are dropped rather than the port waiting */
		free(it);
		if (a->o.dropped != NULL)
			a->o.dropped(a->o.arg, port);
	}
}

/* Go's alertFor: it waits to be acknowledged, and is told. A port coming back is news, not
 * an alert to wait. */
static void alert(struct alerts *a, int port, const char *text, size_t len)
{
	struct aport *p = port_of(a, port);
	if (!sys_is(port) && !(len == 13 && memcmp(text, "port reopened", 13) == 0)) {
		if (p->count < INT_MAX)
			p->count++;
		free(p->last);
		p->last = malloc(len + 1);
		p->last_len = p->last != NULL ? len : 0;
		if (p->last != NULL) {
			memcpy(p->last, text, len);
			p->last[len] = '\0';
		}
		loop_wall(a->l, &p->at);
	}
	tell(a, port, text, len);
}

/* ---- the texts ---- */

static inline unsigned lower(unsigned c)
{
	return c - 'A' < 26u ? c + 32 : c;
}

/* The state that byte c (lower case) leads to from s. Each turn goes to a shorter end of the
 * line, and each byte makes the end one longer at most: two turns a byte, over any line. */
static inline unsigned next_state(const struct watch *w, unsigned s, unsigned c, unsigned *steps)
{
	while (s != 0) {
		const struct node *x = &w->node[s];
		unsigned at = x->kids, n = x->nkids;
		++*steps;
		while (n > 0) {
			unsigned half = n / 2, ch = w->node[at + half].ch;
			++*steps;
			if (ch == c)
				return at + half;
			if (ch < c) {
				at += half + 1;
				n -= half + 1;
			} else {
				n = half;
			}
		}
		s = x->fail;
	}
	return w->root[c];
}

struct text {
	int t; /* its bit */
	size_t len;
	unsigned char s[PORTCFG_MAX_ALERT_LEN]; /* lower case */
};

static int by_bytes(const void *a, const void *b)
{
	const struct text *x = a, *y = b;
	int c = memcmp(x->s, y->s, x->len < y->len ? x->len : y->len);
	return c != 0 ? c : (x->len > y->len) - (x->len < y->len);
}

/* Make the states for n texts, sorted, no two the same: breadth first, so that a state's
 * fail is whole before the state is. A state is the texts lo..hi - 1's first depth bytes. */
static void build(struct watch *w, const struct text *x, int n)
{
	struct {
		uint8_t lo, hi, depth;
	} of[MAX_TEXT_BYTES + 1];
	unsigned count = 1, steps = 0;
	of[0].lo = of[0].depth = 0;
	of[0].hi = (uint8_t)n;
	for (unsigned s = 0; s < count; s++) {
		struct node *me = &w->node[s];
		int i = of[s].lo, hi = of[s].hi;
		size_t d = of[s].depth;
		me->hit = s != 0 ? w->node[me->fail].hit : 0;
		if (x[i].len == d) /* the shortest is first */
			me->hit |= (uint16_t)(1u << x[i++].t);
		me->kids = (uint16_t)count;
		while (i < hi) {
			unsigned char c = x[i].s[d];
			unsigned k = count++;
			of[k].lo = (uint8_t)i;
			while (i < hi && x[i].s[d] == c)
				i++;
			of[k].hi = (uint8_t)i;
			of[k].depth = (uint8_t)(d + 1);
			w->node[k].ch = c;
			w->node[k].fail = (uint16_t)(s != 0 ? next_state(w, me->fail, c, &steps) : 0);
			me->nkids++;
		}
		if (s == 0)
			for (unsigned k = 1; k < count; k++)
				w->root[w->node[k].ch] = (uint8_t)k;
	}
}

static void watch_free(struct alerts *a, struct watch *w)
{
	if (w != NULL)
		loop_timer_cancel(a->l, w->timer);
	free(w);
}

int alerts_set(struct alerts *a, int port, const struct portcfg *c)
{
	return alerts_watch(a, port, c->name, c->alerts, c->nalerts);
}

int alerts_watch(struct alerts *a, int port, const char *name, char *const *texts, int ntexts)
{
	struct aport *p = port_of(a, port);
	if (p == NULL)
		return 0;
	if (name[0] != '\0')
		snprintf(p->label, sizeof p->label, "%s", name);
	else
		sys_called(port, p->label);
	watch_free(a, p->w);
	p->w = NULL;
	struct text x[PORTCFG_MAX_ALERTS];
	int n = 0;
	size_t bytes = 0;
	for (int i = 0; i < ntexts && n < PORTCFG_MAX_ALERTS; i++) {
		size_t len = strlen(texts[i]);
		if (len == 0 || len > PORTCFG_MAX_ALERT_LEN)
			continue; /* portcfg_validate refuses them */
		x[n].t = n;
		x[n].len = len;
		for (size_t k = 0; k < len; k++)
			x[n].s[k] = (unsigned char)lower((unsigned char)texts[i][k]);
		bool dup = false; /* Go keeps the time of the last alert by the text */
		for (int t = 0; t < n; t++)
			dup |= by_bytes(&x[t], &x[n]) == 0;
		if (dup)
			continue;
		bytes += len;
		n++;
	}
	if (n == 0)
		return 0;
	struct watch *w = calloc(1, sizeof *w + (bytes + 1) * sizeof w->node[0]);
	if (w == NULL)
		return -1;
	w->until = INT64_MAX;
	qsort(x, (size_t)n, sizeof x[0], by_bytes);
	for (int i = 0; i < n; i++)
		w->len[x[i].t] = (uint8_t)x[i].len;
	build(w, x, n);
	p->w = w;
	return 0;
}

void alerts_forget(struct alerts *a, int port)
{
	struct aport *p = port_of(a, port);
	if (p == NULL)
		return;
	(void)alerts_watch(a, port, "", NULL, 0);
	free(p->last);
	p->last = NULL;
	p->last_len = 0;
	p->count = 0;
}

/* strings.TrimSpace of the line, cut to ALERTS_QUOTE bytes, after "the device sent: ". */
static void quote(struct alerts *a, int port, const unsigned char *s, size_t n)
{
	size_t from = 0, to = 0, w;
	while (from < n && go_is_space(go_utf8_rune(s + from, n - from, &w)))
		from += w;
	to = from;
	for (size_t i = from; i < n; i += w)
		if (!go_is_space(go_utf8_rune(s + i, n - i, &w)))
			to = i + w;
	static const char head[] = "the device sent: ";
	char text[sizeof head + ALERTS_QUOTE + 3];
	size_t k = sizeof head - 1, len = to - from;
	memcpy(text, head, k);
	memcpy(text + k, s + from, len > ALERTS_QUOTE ? ALERTS_QUOTE : len);
	k += len > ALERTS_QUOTE ? ALERTS_QUOTE : len;
	if (len > ALERTS_QUOTE) {
		memcpy(text + k, "...", 3);
		k += 3;
	}
	if (a->o.found != NULL)
		a->o.found(a->o.arg, port, port_of(a, port)->w->begins, text, k);
	alert(a, port, text, k);
}

void alerts_unplace(struct alerts *a)
{
	if (a != NULL)
		a->o.found = NULL;
}

/* The texts told that may alert again at now are no longer told. */
static void ready_again(struct alerts *a, struct watch *w, int64_t now)
{
	w->until = INT64_MAX;
	for (int t = 0; t < PORTCFG_MAX_ALERTS; t++) {
		a->steps++;
		if (!(w->told >> t & 1))
			continue;
		if (now - w->last[t] >= ALERTS_AGAIN_MS)
			w->told &= (uint16_t)~(1u << t);
		else if (w->last[t] + ALERTS_AGAIN_MS < w->until)
			w->until = w->last[t] + ALERTS_AGAIN_MS;
	}
}

/* Text t is told now. */
static void told(struct watch *w, int t, int64_t now)
{
	w->told |= (uint16_t)(1u << t);
	w->last[t] = now;
	if (now + ALERTS_AGAIN_MS < w->until)
		w->until = now + ALERTS_AGAIN_MS;
}

/* The line has ended: n bytes, which hold the texts whose bits are in due. The first of them
 * alerts. */
static void line_alerts(struct alerts *a, int port, struct watch *w, size_t n, unsigned due, int64_t now)
{
	int t = 0;
	while (!(due >> t & 1))
		t++;
	told(w, t, now);
	quote(a, port, w->line, n);
}

/* Whether the n bytes at s end as prompts do. */
static bool prompt_like(const unsigned char *s, size_t n)
{
	while (n > 0 && s[n - 1] == ' ')
		n--;
	return n > 0 && s[n - 1] != '\0' && strchr(">#$:?]", s[n - 1]) != NULL;
}

/* Go's judge, for a line that stands still, or (last) that nothing can follow: tells what is to be
 * told now, or gives in how long it may be (0: not at all). */
static int64_t judge(struct alerts *a, int port, struct watch *w, int64_t now, bool last)
{
	bool typed = w->unsent || w->dropped;
	unsigned in = typed ? w->before : w->found; /* what the device shows by itself */
	unsigned has = w->found;
	/* A crash within a minute of the last key that says just a text typed and not sent stays hidden
	 * until its line ends. (Later the line has more in it than an echo.) */
	if (typed && w->at - w->typed_at <= ALERTS_AGAIN_MS)
		has = in | (has & ~(w->typed_has | w->dropped_has));
	size_t shown = typed ? w->mark : w->used;
	bool prompt = prompt_like(w->line, shown);
	int64_t wait = 0;
	if (now >= w->until)
		ready_again(a, w, now);
	for (int t = 0; t < PORTCFG_MAX_ALERTS; t++) {
		a->steps++;
		if (!((has & ~(unsigned)w->skip) >> t & 1) || (prompt && (w->same >> t & 1)))
			continue;
		int64_t held = w->told >> t & 1 ? ALERTS_AGAIN_MS - (now - w->last[t]) : 0;
		/* (typed: ahead of the prompt, whose end is not known) */
		if (!last && (prompt || typed) && (w->prompts >> t & 1) && w->person &&
		    ALERTS_AGAIN_MS - (now - w->typed_at) > held)
			held = ALERTS_AGAIN_MS - (now - w->typed_at);
		if (held > 0) {
			if (wait == 0 || held < wait)
				wait = held;
			continue;
		}
		told(w, t, now);
		if (in >> t & 1)
			quote(a, port, w->line, shown);
		else /* among what is typed: the text alone */
			quote(a, port, w->line + w->end[t] - w->len[t], w->len[t]);
		w->skip |= (uint16_t)has;
		if (prompt)
			w->same |= (uint16_t)has;
		wait = 0;
		break;
	}
	if (prompt)
		w->prompts |= (uint16_t)has;
	return wait;
}

static void look(struct loop *l, void *arg);

/* Have the line in progress looked at in ms, or when that comes earlier. */
static void arm(struct aport *p, int64_t now, int64_t ms)
{
	struct watch *w = p->w;
	if (w->timer != 0) {
		if (w->wake - now <= ms)
			return;
		loop_timer_cancel(p->a->l, w->timer);
	}
	int64_t id = loop_timer(p->a->l, (long)ms, false, look, p);
	w->timer = id > 0 ? id : 0; /* (no memory: the next piece tries again) */
	w->wake = now + ms;
}

/* The line in progress alerts if it has stood still for long enough. */
static void look(struct loop *l, void *arg)
{
	struct aport *p = arg;
	struct alerts *a = p->a;
	struct watch *w = p->w;
	w->timer = 0;
	if (w->found == 0)
		return;
	int64_t now = loop_now_ms(l), wait = ALERTS_SILENCE_MS - (now - w->at);
	if (wait <= 0)
		wait = judge(a, sys_slot_port((int)(p - a->port), a->nports), w, now, false);
	if (wait > 0)
		arm(p, now, wait);
}

void alerts_data(struct alerts *a, int port, const void *data, size_t len)
{
	struct aport *p = port_of(a, port);
	if (p == NULL || p->w == NULL)
		return;
	struct watch *w = p->w;
	const unsigned char *d = data, *e = d + len;
	size_t n = w->used;
	unsigned state = w->state, found = w->found, steps = 0;
	uint64_t from = a->o.pos != NULL ? a->o.pos(a->o.arg, port) : 0;
	int64_t now = -1; /* the clock is read once a call, and only if a line holds a text */
	while (d < e) {
		unsigned c = *d++;
		if (c == '\n' || c == '\r') { /* many consoles send CR alone */
			unsigned due = found & ~(unsigned)w->skip;
			if (due != 0) {
				if (now < 0 && (now = loop_now_ms(a->l)) >= w->until)
					ready_again(a, w, now);
				if ((due & ~(unsigned)w->told) != 0)
					line_alerts(a, port, w, n, due & ~(unsigned)w->told, now);
			}
			if (w->ink)
				w->same &= (uint16_t)found;
			w->ink = false;
			w->before = w->skip = 0;
			w->dropped = false;
			w->dropped_has = 0;
			w->mark = n = 0;
			state = found = 0;
		} else if (n < ALERTS_LINE) {
			if (n == 0)
				w->begins = from + (uint64_t)(d - 1 - (const unsigned char *)data);
			w->line[n++] = (unsigned char)c;
			w->ink |= c > ' ';
			state = next_state(w, state, lower(c), &steps);
			unsigned first = w->node[state].hit & ~found;
			found |= first;
			for (int t = 0; first != 0; t++, first >>= 1)
				if (first & 1)
					w->end[t] = (uint16_t)n;
		}
	}
	w->used = n;
	w->state = state;
	w->found = found;
	a->steps += steps;
	if (found != 0) {
		w->at = now >= 0 ? now : loop_now_ms(a->l);
		arm(p, w->at, ALERTS_SILENCE_MS);
	}
}

/* Let go of what was typed. (What was dropped before is still not quoted.) */
static void sent(struct watch *w)
{
	w->unsent = false;
	w->typed_state = w->typed_has = w->dropped_has = 0;
}

/* The same for what never goes to the device: in the line in progress it neither alerts nor is
 * quoted. */
static void drop(struct watch *w)
{
	unsigned has = w->dropped_has;
	if (w->used > w->mark) /* its echo may stand there */
		has |= w->typed_has;
	w->dropped |= w->unsent;
	sent(w);
	w->dropped_has = has;
}

void alerts_typed(struct alerts *a, int port, const void *data, size_t len)
{
	struct aport *p = port_of(a, port);
	if (p == NULL || p->w == NULL || len == 0)
		return;
	struct watch *w = p->w;
	const unsigned char *d = data;
	unsigned steps = 0;
	w->person = true;
	w->typed_at = loop_now_ms(a->l);
	for (size_t i = 0; i < len; i++) {
		if (d[i] == '\r' || d[i] == '\n') {
			sent(w);
			continue;
		}
		if (d[i] == 0x03 || d[i] == 0x15) { /* Ctrl-C, Ctrl-U */
			drop(w);
			continue;
		}
		if (d[i] >= ' ' && d[i] != 0x7f && !w->unsent) {
			w->unsent = true;
			if (!w->dropped) {
				w->mark = w->used;
				w->before = (uint16_t)w->found;
			}
		}
		w->typed_state = next_state(w, w->typed_state, lower(d[i]), &steps);
		w->typed_has |= w->node[w->typed_state].hit;
	}
	a->steps += steps;
}

void alerts_opened(struct alerts *a, int port)
{
	struct aport *p = port_of(a, port);
	if (p == NULL || p->w == NULL)
		return;
	struct watch *w = p->w;
	if (w->found != 0)
		(void)judge(a, port, w, loop_now_ms(a->l), true);
	w->used = 0;
	w->state = w->found = 0;
	w->ink = false;
	w->skip = w->same = w->prompts = 0;
	sent(w);
	w->dropped = false;
	w->mark = 0;
	w->before = 0;
}

uint64_t alerts_work(const struct alerts *a)
{
	return a->steps;
}

void alerts_event(struct alerts *a, int port, const char *text)
{
	if (port_of(a, port) == NULL)
		return;
	if (strncmp(text, "port error", 10) == 0 || strcmp(text, "port reopened") == 0)
		alert(a, port, text, strlen(text));
}

void alerts_tell(struct alerts *a, int port, const char *text)
{
	if (port_of(a, port) != NULL)
		alert(a, port, text, strlen(text));
}

/* ---- acknowledging ---- */

void alerts_get(const struct alerts *a, int port, struct alerts_pending *out)
{
	const struct aport *p = port_of(a, port);
	*out = (struct alerts_pending){.last = ""};
	if (p == NULL || p->count == 0)
		return;
	out->count = p->count;
	if (p->last != NULL) {
		out->last = p->last;
		out->len = p->last_len;
	}
	out->at = p->at;
}

int alerts_ack(struct alerts *a, int port, const char *by, int seen)
{
	struct aport *p = port_of(a, port);
	if (p == NULL || p->count == 0)
		return 0;
	int had = seen;
	if (seen <= 0 || seen >= p->count) {
		had = p->count;
		p->count = 0;
		free(p->last);
		p->last = NULL;
		p->last_len = 0;
	} else {
		p->count -= seen;
	}
	if (a->o.say != NULL) {
		char line[160];
		char on[SYSLABEL_LEN];
		snprintf(line, sizeof line, "alerts on %s acknowledged by %s (%d)", sys_called(port, on), by, had);
		a->o.say(a->o.arg, line);
	}
	if (a->o.on_ack != NULL)
		a->o.on_ack(a->o.arg, port, by, had);
	return had;
}

/* ---- the hooks ---- */

static void hook_data(void *arg, int port, const void *data, size_t len)
{
	struct alerts *a = arg;
	if (a->next.data != NULL)
		a->next.data(a->next.arg, port, data, len);
	alerts_data(a, port, data, len);
}

static void hook_event(void *arg, int port, const char *text)
{
	struct alerts *a = arg;
	if (a->next.event != NULL)
		a->next.event(a->next.arg, port, text);
	alerts_event(a, port, text);
}

static void hook_typed(void *arg, int port, const void *data, size_t len)
{
	struct alerts *a = arg;
	if (a->next.typed != NULL)
		a->next.typed(a->next.arg, port, data, len);
	alerts_typed(a, port, data, len);
}

static void hook_opened(void *arg, int port)
{
	struct alerts *a = arg;
	if (a->next.opened != NULL)
		a->next.opened(a->next.arg, port);
	alerts_opened(a, port);
}

static void hook_audit(void *arg, const char *who, const char *what)
{
	struct alerts *a = arg;
	if (a->next.audit != NULL)
		a->next.audit(a->next.arg, who, what);
}

void alerts_hub_hooks(struct alerts *a, const struct hub_hooks *next, struct hub_hooks *out)
{
	a->next = next != NULL ? *next : (struct hub_hooks){0};
	*out = (struct hub_hooks){.arg = a, .data = hook_data, .event = hook_event, .typed = hook_typed,
				  .opened = hook_opened, .audit = hook_audit};
}

/* ---- starting and stopping ---- */

struct alerts *alerts_start(struct loop *l, int nports, const struct alerts_opts *o)
{
	struct alerts *a = calloc(1, sizeof *a + (size_t)(nports + PORT_EXTRA) * sizeof a->port[0]);
	if (a == NULL)
		return NULL;
	a->l = l;
	a->nports = nports;
	a->nslots = nports + PORT_EXTRA;
	if (o != NULL)
		a->o = *o;
	if (a->o.tick_ms <= 0)
		a->o.tick_ms = ALERTS_TICK_MS;
	for (int i = 0; i < a->nslots; i++) {
		a->port[i].a = a;
		sys_called(sys_slot_port(i, nports), a->port[i].label);
	}
	pthread_mutex_init(&a->mu, NULL);
	pthread_condattr_t ca;
	pthread_condattr_init(&ca);
	pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	pthread_cond_init(&a->work, &ca);
	pthread_condattr_destroy(&ca);
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	(void)pthread_attr_setstacksize(&attr, 128 * 1024);
	int e = pthread_create(&a->thread, &attr, teller, a);
	pthread_attr_destroy(&attr);
	if (e != 0) {
		pthread_cond_destroy(&a->work);
		pthread_mutex_destroy(&a->mu);
		free(a);
		errno = e;
		return NULL;
	}
	return a;
}

void alerts_stop(struct alerts *a)
{
	if (a == NULL)
		return;
	pthread_mutex_lock(&a->mu);
	a->stop = true;
	pthread_cond_signal(&a->work);
	pthread_mutex_unlock(&a->mu);
	pthread_join(a->thread, NULL);
	pthread_cond_destroy(&a->work);
	pthread_mutex_destroy(&a->mu);
	for (int i = 0; i < a->nslots; i++) {
		watch_free(a, a->port[i].w);
		free(a->port[i].last);
	}
	free(a);
}
