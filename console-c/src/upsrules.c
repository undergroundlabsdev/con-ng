/* SPDX-License-Identifier: GPL-2.0-only */
/* upsrules: see upsrules.h. The model, with the reasons, is console/internal/ups/rules.go. */
#include "upsrules.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
	ROW_MAINS = 2,
	ROW_BATTERY = 2,
	ROW_OVER = 2,
	ROW_LOW = 3,
	ROW_NOT_LOW = 3,
	ROW_CUT = 2,
	ROW_GONE = 3,
	SILENT_AFTER = 30,
	SILENT_TOLD = 60,
	CUT_OLD = 600,
	LOW_OLD = 600,
	LOOK_FIRST = 60,
	SETTLE_UP = 600,
	WAIT_UNSURE = 30,
	RETRY_EVERY = 30,
	HOUR = 3600,
	BURST = 7,
	LOUD = 3,
};

/* Whether status has word, between white space. */
static bool has_word(const char *status, const char *word)
{
	static const char space[] = " \t\n\v\f\r";
	size_t n = strlen(word);
	for (const char *p = status + strspn(status, space); *p != '\0'; p += strspn(p, space)) {
		size_t k = strcspn(p, space);
		if (k == n && memcmp(p, word, n) == 0)
			return true;
		p += k;
	}
	return false;
}

static struct upswords parse_words(const char *s)
{
	struct upswords w = {has_word(s, "OL"),	 has_word(s, "OB"), has_word(s, "LB"),	has_word(s, "FSD"),
			     has_word(s, "CAL"), has_word(s, "RB"), has_word(s, "OVER")};
	bool wait = has_word(s, "WAIT");
	w.ol = w.ol && !w.ob && !wait;
	w.ob = w.ob && !wait;
	return w;
}

static void step(struct upsrules *g, int64_t now);

void upsrules_start(struct upsrules *g, int64_t now, const struct upscfg *c)
{
	*g = (struct upsrules){.say = g->say, .arg = g->arg};
	upsrules_set(g, now, c);
}

void upsrules_set(struct upsrules *g, int64_t now, const struct upscfg *c)
{
	struct upsone old[UPS_MOST];
	int n = g->cfg.n;
	memcpy(old, g->e, sizeof old);
	g->cfg = *c;
	memset(g->e, 0, sizeof g->e);
	for (int i = 0; i < c->n; i++) {
		struct upsone *e = &g->e[i];
		*e = (struct upsone){.at = now, .credit = BURST * HOUR, .credit_at = now, .last = {.charge = -1, .runtime = -1},
				     .up_why = "the setting was changed"};
		for (int k = 0; k < n; k++)
			if (upsentry_same(&old[k].cfg, &c->e[i]))
				*e = old[k];
		e->cfg = c->e[i];
		snprintf(e->name, sizeof e->name, "UPS %d (%s)", i + 1, c->e[i].name);
	}
	step(g, now);
}

static bool pay(struct upsone *e, int64_t now, bool keep)
{
	int64_t c = e->credit + now - e->credit_at, need = keep ? 2 * HOUR : HOUR;
	e->credit = c < BURST * HOUR ? c : BURST * HOUR;
	e->credit_at = now;
	if (e->credit < need)
		return false;
	e->credit -= HOUR;
	return true;
}

__attribute__((format(printf, 2, 3))) static void say(struct upsrules *g, const char *fmt, ...)
{
	char text[1024];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	if (g->say != NULL)
		g->say(g->arg, text);
}

/* Tells text once told turns from false to true. */
static void begin(struct upsrules *g, int64_t now, struct upsone *e, bool on, bool *told, const char *text)
{
	if (on && !*told && pay(e, now, false)) {
		*told = true;
		say(g, "%s", text);
	}
}

/* Tells the end of what was told. */
static void over(struct upsrules *g, int64_t now, struct upsone *e, bool on, bool *told, const char *text)
{
	if (!*told)
		return;
	if (!on) {
		*told = false;
	} else if (pay(e, now, true)) {
		*told = false;
		say(g, "%s", text);
	}
}

static void aloud(struct upsrules *g, int64_t now, struct upsloud *l, const char *text)
{
	if (l->n == LOUD && now - l->at[0] < HOUR) {
		l->skipped++;
		return;
	}
	if (l->n == LOUD) {
		memmove(l->at, l->at + 1, sizeof l->at - sizeof l->at[0]);
		l->n--;
	}
	l->at[l->n++] = now;
	if (l->skipped > 0)
		say(g, "%s (%d more like it in the last hours were not told)", text, l->skipped);
	else
		say(g, "%s", text);
	l->skipped = 0;
}

static void row(int *n, bool yes)
{
	if (!yes)
		*n = 0;
	else if (*n < 100)
		++*n;
}

static bool under(const struct upsreading *r, int percent, int minutes)
{
	return (percent > 0 && r->charge >= 0 && r->charge <= percent) ||
	       (minutes > 0 && r->runtime >= 0 && r->runtime <= minutes * 60);
}

/* ", 64 %, 23 min", as far as they are known. */
static const char *numbers(const struct upsreading *r, char out[48])
{
	int n = 0;
	out[0] = '\0';
	if (r->charge >= 0)
		n = snprintf(out, 48, ", %d %%", r->charge);
	if (r->runtime >= 0)
		snprintf(out + n, 48 - (size_t)n, ", %d min", r->runtime / 60);
	return out;
}

void upsrules_take(struct upsrules *g, int64_t now, int i, const struct upsreading *r, bool conn)
{
	if (i < 0 || i >= g->cfg.n)
		return;
	struct upsone *e = &g->e[i];
	const struct upsalerts *a = &g->cfg.alerts;
	struct upswords w = parse_words(r->status);
	bool back = e->silent || !e->heard, first = !e->heard;
	char num[48], text[512];
	if (now - e->at > SILENT_AFTER)
		memset(&e->row, 0, sizeof e->row);
	e->heard = true;
	e->silent = false;
	e->at = e->seen = now;
	e->why[0] = '\0';
	e->last = *r;
	e->w = w;
	numbers(r, num);
	if (conn)
		e->without = false;
	if (!w.fsd) {
		e->fsd = UPS_FSD_NONE;
		e->without = true;
	} else if (e->fsd == UPS_FSD_NONE) {
		e->fsd = w.ol && !e->without ? UPS_FSD_OLD : UPS_FSD_FRESH;
		e->fsd_at = now;
	} else if (e->fsd == UPS_FSD_FRESH && w.ol && now - e->fsd_at >= CUT_OLD) {
		e->fsd = UPS_FSD_OLD;
	}
	bool mains = w.ol && e->fsd != UPS_FSD_FRESH, battery = w.ob && !w.cal;
	bool cut = e->fsd == UPS_FSD_FRESH && !w.cal;
	bool crit = battery && (w.lb || e->fsd == UPS_FSD_OLD || under(r, g->cfg.percent, g->cfg.minutes));
	row(&e->row.mains, mains);
	row(&e->row.battery, battery);
	row(&e->row.low, battery && (w.lb || under(r, g->cfg.alert_percent, g->cfg.alert_minutes)));
	row(&e->row.crit, crit);
	row(&e->row.not_crit, battery && !crit && !cut);
	row(&e->row.cut, cut);
	row(&e->row.over, w.over);
	row(&e->row.no_over, !w.over);
	row(&e->row.no_replace, !w.rb);
	if (first)
		e->from_start = battery;

	if (back && g->phase == UPS_IDLE && !crit && !cut)
		e->down = false;
	if (e->row.crit >= ROW_LOW || e->row.cut >= ROW_CUT)
		e->down = true;
	if (e->row.mains >= ROW_MAINS) {
		e->down = false;
		e->up_why = "the mains is back";
	} else if (e->row.not_crit >= ROW_NOT_LOW) {
		e->down = false;
		e->up_why = "the battery is no longer low";
	}

	snprintf(text, sizeof text, "%s answers again", e->name);
	over(g, now, e, a->answers, &e->told_quiet, text);
	if (e->row.battery >= ROW_BATTERY) {
		snprintf(text, sizeof text, "%s is on battery%s%s", e->name, num, e->from_start ? " (found when the service started)" : "");
		begin(g, now, e, a->battery, &e->told_battery, text);
	}
	if (e->row.low >= ROW_LOW) {
		snprintf(text, sizeof text, "%s: the battery is low%s", e->name, num);
		begin(g, now, e, a->low, &e->told_low, text);
	}
	if (e->row.cut >= ROW_CUT) {
		snprintf(text, sizeof text, "%s: its server says that it cuts the power now (FSD)", e->name);
		begin(g, now, e, a->low, &e->told_fsd, text);
	} else if (e->fsd == UPS_FSD_OLD) {
		snprintf(text, sizeof text, "%s: its server still says from before that it cuts the power (FSD); this is not counted while the mains is on", e->name);
		begin(g, now, e, a->low, &e->told_fsd, text);
	} else if (e->fsd == UPS_FSD_NONE) {
		e->told_fsd = false;
	}
	if (e->row.mains >= ROW_MAINS) {
		e->told_low = e->from_start = false;
		snprintf(text, sizeof text, "%s is back on mains%s", e->name, num);
		over(g, now, e, a->mains, &e->told_battery, text);
	}
	if (w.rb) {
		snprintf(text, sizeof text, "%s: its battery is to be replaced", e->name);
		begin(g, now, e, a->replace, &e->told_rb, text);
	} else if (e->row.no_replace >= ROW_GONE) {
		e->told_rb = false;
	}
	if (e->row.over >= ROW_OVER) {
		snprintf(text, sizeof text, "%s is overloaded", e->name);
		begin(g, now, e, a->overload, &e->told_over, text);
	} else if (e->row.no_over >= ROW_GONE) {
		e->told_over = false;
	}
	step(g, now);
}

static void quiet(struct upsone *e, const char *why)
{
	snprintf(e->why, sizeof e->why, "%s", why);
	if (e->silent)
		return;
	e->silent = true;
	if (e->row.cut >= 1 || e->row.crit >= 2)
		e->down = true;
}

void upsrules_fail(struct upsrules *g, int64_t now, int i, const char *why)
{
	if (i < 0 || i >= g->cfg.n)
		return;
	quiet(&g->e[i], why);
	step(g, now);
}

void upsrules_rest(struct upsrules *g, int64_t now, int i, const char *why)
{
	if (i < 0 || i >= g->cfg.n)
		return;
	quiet(&g->e[i], why);
	g->e[i].at = now; /* never silent for long enough to be told */
	memset(&g->e[i].row, 0, sizeof g->e[i].row);
	step(g, now);
}

void upsrules_tick(struct upsrules *g, int64_t now)
{
	char text[UPS_WHY_MAX + 256], num[48];
	for (int i = 0; i < g->cfg.n; i++) {
		struct upsone *e = &g->e[i];
		if (!e->silent && now - e->at >= SILENT_AFTER)
			quiet(e, "nothing has come for 30 s");
		if (e->silent && now - e->at >= SILENT_TOLD && !e->told_quiet) {
			bool ob = e->heard && e->w.ob;
			snprintf(text, sizeof text, "%s does not answer: %s%s%s", e->name, e->why, ob ? "; it was on battery" : "",
				 ob ? numbers(&e->last, num) : "");
			begin(g, now, e, g->cfg.alerts.silent, &e->told_quiet, text);
		}
	}
	const struct {
		struct upsloud *l;
		const char *what;
	} all[] = {{&g->begun, "began"}, {&g->off, "was called off"}, {&g->end, "was asked for"}, {&g->no, "was refused"}};
	for (int i = 0; i < 4; i++)
		if (all[i].l->skipped > 0 && now - all[i].l->at[0] >= HOUR) {
			snprintf(text, sizeof text, "the safe shutdown %s %d more times, not told one by one", all[i].what, all[i].l->skipped);
			all[i].l->skipped = 0;
			aloud(g, now, all[i].l, text);
		}
	step(g, now);
}

static int64_t wait_of(const struct upsrules *g)
{
	int64_t most = 0;
	for (int i = 0; i < g->cfg.n; i++) {
		const struct upsone *e = &g->e[i];
		int64_t w = g->cfg.wait;
		if (e->fsd == UPS_FSD_FRESH)
			w = e->silent || !upsentry_tls(&e->cfg) ? WAIT_UNSURE : 0;
		if (e->cfg.feeds && w > most)
			most = w;
	}
	return most;
}

static void step(struct upsrules *g, int64_t now)
{
	char text[256];
	bool seen = true; /* all that count are known to be low by readings since the hold began */
	for (int i = 0; i < g->cfg.n; i++) {
		struct upsone *e = &g->e[i];
		if (e->down && now - e->seen > LOW_OLD) {
			e->down = false;
			e->up_why = "contact lost, nothing has come for 10 minutes";
		}
		seen = seen && (!e->cfg.feeds || e->row.crit >= ROW_LOW || e->row.cut >= ROW_CUT);
	}
	if (seen)
		g->hold = 0;
	if (!g->cfg.shutdown) {
		if (g->phase == UPS_WAITING || g->phase == UPS_ASKING)
			aloud(g, now, &g->off, "the safe shutdown is called off: it was switched off");
		g->phase = UPS_IDLE;
		g->stopped = false;
		g->refused[0] = '\0';
		return;
	}
	const struct upsone *up = NULL;
	for (int i = 0; i < g->cfg.n && up == NULL; i++)
		if (g->e[i].cfg.feeds && !g->e[i].down)
			up = &g->e[i];
	if (g->stopped && upsrules_mains_seen(g))
		g->stopped = false;
	if (g->phase == UPS_IDLE && up == NULL && !g->stopped && now >= SETTLE_UP) {
		int64_t w = wait_of(g);
		char when[32] = "now";
		g->phase = UPS_WAITING;
		g->refused[0] = '\0';
		g->retry = 0;
		g->due = now + w;
		w = g->hold - now > w ? g->hold - now : w;
		for (int i = 0; i < g->cfg.n; i++)
			g->e[i].told_goes = false;
		if (w > 0)
			snprintf(when, sizeof when, "in %lld s", (long long)w);
		snprintf(text, sizeof text, "safe shutdown %s: the UPS that feeds this unit is on battery and low", when);
		aloud(g, now, &g->begun, text);
	}
	if (g->phase != UPS_WAITING)
		return;
	if (up != NULL) {
		g->phase = UPS_IDLE;
		snprintf(text, sizeof text, "the safe shutdown is called off: %s (%s)", up->up_why, up->name);
		aloud(g, now, &g->off, text);
		return;
	}
	for (int i = 0; i < g->cfg.n; i++) {
		struct upsone *e = &g->e[i];
		if (e->cfg.feeds && e->silent && !e->told_goes) {
			bool told = false;
			e->told_goes = true;
			snprintf(text, sizeof text, "%s does not answer any more: the safe shutdown goes on", e->name);
			begin(g, now, e, true, &told, text);
		}
	}
	int64_t w = now + wait_of(g);
	g->due = g->due < w ? g->due : w;
	if (now >= g->due && now >= g->hold && now >= g->retry)
		g->phase = UPS_ASKING;
}

void upsrules_asked(struct upsrules *g, int64_t now, const char *refused)
{
	char text[700];
	if (g->phase != UPS_ASKING && g->phase != UPS_GOING)
		return;
	if (refused[0] == '\0') {
		g->phase = UPS_GOING;
		aloud(g, now, &g->end, "the unit shuts down now: a low battery of the UPS");
		return;
	}
	g->phase = UPS_WAITING;
	g->retry = now + RETRY_EVERY;
	if (strncmp(refused, g->refused, sizeof g->refused - 1) != 0) {
		snprintf(g->refused, sizeof g->refused, "%s", refused);
		snprintf(text, sizeof text, "the safe shutdown was refused and is tried again every 30 s: %s", g->refused);
		aloud(g, now, &g->no, text);
	}
}

bool upsrules_stop(struct upsrules *g, int64_t now)
{
	if (g->phase != UPS_WAITING)
		return false;
	g->phase = UPS_IDLE;
	g->stopped = true;
	aloud(g, now, &g->off, "the safe shutdown was stopped by an administrator: none begins until the mains was back");
	return true;
}

bool upsrules_allow(struct upsrules *g, int64_t now)
{
	bool was = g->stopped;
	g->stopped = false;
	step(g, now);
	return was;
}

bool upsrules_mains_seen(const struct upsrules *g)
{
	for (int i = 0; i < g->cfg.n; i++)
		if (g->e[i].cfg.feeds && g->e[i].row.mains >= ROW_MAINS)
			return true;
	return false;
}

int upsrules_every(const struct upsrules *g, int i)
{
	if (i < 0 || i >= g->cfg.n)
		return 10;
	const struct upsone *e = &g->e[i];
	if (e->row.low > 0 || e->row.crit > 0 || e->row.cut > 0 || g->phase != UPS_IDLE)
		return 2;
	return e->w.ob ? 5 : 10;
}

int upsrules_apart(const struct upsrules *g, int i)
{
	if (g->phase != UPS_IDLE)
		return 10;
	return g->cfg.shutdown && i < g->cfg.n && g->e[i].cfg.feeds ? 30 : 300;
}

bool upsrules_watching(const struct upsrules *g)
{
	for (int i = 0; i < g->cfg.n && g->cfg.shutdown; i++)
		if (g->e[i].cfg.feeds && (g->e[i].w.ob || g->e[i].w.fsd || g->e[i].down))
			return true;
	return false;
}

const char *upsrules_on_battery(const struct upsrules *g)
{
	if (g->phase != UPS_IDLE)
		return UPS_GOING_DOWN;
	for (int i = 0; i < g->cfg.n; i++)
		if (g->e[i].heard && !g->e[i].silent && g->e[i].w.ob && !g->e[i].w.cal)
			return UPS_ON_BATTERY;
	return NULL;
}

/* ---- a service started again ---- */

static void id_of(const struct upsentry *e, char out[400])
{
	snprintf(out, 400, "%s %d %s", e->server, e->port, e->name);
}

static void quote(struct buf *b, const char *s)
{
	gj_quote(b, s, strlen(s));
}

static const char *yes(bool v)
{
	return v ? "true" : "false";
}

void upsrules_save(const struct upsrules *g, struct buf *b)
{
	bool waiting = g->phase != UPS_IDLE;
	buf_addf(b, "{\"waiting\":%s,\"due\":%lld,\"stopped\":%s,\"ups\":[", yes(waiting), waiting ? (long long)g->due : 0LL, yes(g->stopped));
	for (int i = 0; i < g->cfg.n; i++) {
		char id[400];
		id_of(&g->e[i].cfg, id);
		buf_adds(b, i > 0 ? ",{\"id\":" : "{\"id\":");
		quote(b, id);
		int64_t seen = g->e[i].down ? g->e[i].seen - g->e[i].seen % 30 : 0;
		buf_addf(b, ",\"down\":%s,\"fsd\":%d,\"seen\":%lld}", yes(g->e[i].down), (int)g->e[i].fsd, (long long)seen);
	}
	buf_adds(b, "]}");
}

static const struct gj *member(const struct gj *o, const char *name, enum gj_type t)
{
	for (const struct gj *m = o->type == GJ_OBJECT ? o->child : NULL; m != NULL; m = m->next)
		if (m->type == t && strcmp(m->key, name) == 0)
			return m;
	return NULL;
}

void upsrules_restore(struct upsrules *g, int64_t now, const char *data, size_t len)
{
	struct gj *doc = NULL;
	char err[128];
	if (gj_parse(data, len, &doc, err, sizeof err) != 0)
		return;
	const struct gj *list = member(doc, "ups", GJ_ARRAY), *due = member(doc, "due", GJ_NUMBER), *id, *fsd, *seen;
	for (int i = 0; i < g->cfg.n; i++) {
		char mine[400];
		id_of(&g->e[i].cfg, mine);
		for (const struct gj *o = list != NULL ? list->child : NULL; o != NULL; o = o->next) {
			int64_t n, at = 0;
			if ((id = member(o, "id", GJ_STRING)) == NULL || strcmp(id->s, mine) != 0 || (fsd = member(o, "fsd", GJ_NUMBER)) == NULL ||
			    gj_int(fsd, UPS_FSD_NONE, UPS_FSD_OLD, &n) != 0)
				continue;
			g->e[i].down = member(o, "down", GJ_TRUE) != NULL;
			g->e[i].fsd = (enum upsfsd)n;
			g->e[i].fsd_at = now;
			if ((seen = member(o, "seen", GJ_NUMBER)) != NULL && gj_int(seen, INT64_MIN, INT64_MAX, &at) != 0)
				at = 0;
			g->e[i].seen = at < now ? at : now;
		}
	}
	g->stopped = member(doc, "stopped", GJ_TRUE) != NULL && g->cfg.shutdown;
	int64_t d = 0;
	if (member(doc, "waiting", GJ_TRUE) != NULL && g->cfg.shutdown && due != NULL && gj_int(due, INT64_MIN, INT64_MAX, &d) == 0) {
		g->phase = UPS_WAITING;
		g->due = d < now + g->cfg.wait ? d : now + g->cfg.wait;
	}
	gj_free(doc);
	upsrules_resume(g, now);
}

void upsrules_resume(struct upsrules *g, int64_t now)
{
	g->hold = now + LOOK_FIRST;
	for (int i = 0; i < g->cfg.n; i++) {
		struct upsone *e = &g->e[i];
		e->row.mains = e->row.battery = e->row.low = e->row.crit = e->row.not_crit = e->row.cut = 0;
	}
	step(g, now);
}

/* ---- for the page ---- */

void upsrules_view(const struct upsrules *g, int i, struct upsview *v)
{
	static const char *const noted[][2] = {{"FSD", "the server says it cuts the power"}, {"RB", "battery to be replaced"},
		{"OVER", "overload"}, {"CAL", "battery test"}, {"BYPASS", "bypass"}, {"BOOST", "low voltage raised"},
		{"TRIM", "high voltage lowered"}, {"OFF", "output off"}, {"COMMBAD", "no contact with the UPS"},
		{"WAIT", "the server has just started"}};
	const struct upsone *e = &g->e[i];
	const char *text = NULL;
	char num[48];
	numbers(&e->last, num);
	*v = (struct upsview){.state = "new"};
	if (!e->heard && e->why[0] == '\0') {
		snprintf(v->text, sizeof v->text, "not read yet");
	} else if (e->silent) {
		bool ob = e->heard && e->w.ob;
		v->state = "silent";
		snprintf(v->text, sizeof v->text, "%s%s%s%s%s", strncmp(e->why, "not read", 8) == 0 ? "" : "not answering: ", e->why, ob ? "; it was on battery" : "",
			 ob ? num : "", e->down && g->cfg.shutdown && e->cfg.feeds ? "; it counts as low" : "");
	} else if (e->w.ob && (e->w.lb || e->row.low >= ROW_LOW)) {
		v->state = "low";
		text = "on battery, low";
	} else if (e->w.ob) {
		v->state = "battery";
		text = "on battery";
	} else if (e->w.ol) {
		v->state = "mains";
		text = "on mains";
	} else {
		v->state = "other";
		text = "neither on mains nor on battery";
	}
	if (text != NULL)
		snprintf(v->text, sizeof v->text, "%s%s", text, num);
	for (size_t k = 0; k < sizeof noted / sizeof noted[0] && e->heard && !e->silent; k++)
		if (has_word(e->last.status, noted[k][0]))
			v->notes[v->nnotes++] = noted[k][1];
}

void upsrules_view_json(struct buf *b, const struct upsrules *g, int i)
{
	struct upsview v;
	upsrules_view(g, i, &v);
	buf_addf(b, "{\"n\":%d,\"name\":", i + 1);
	quote(b, g->e[i].cfg.name);
	buf_addf(b, ",\"state\":\"%s\",\"text\":", v.state);
	quote(b, v.text);
	buf_addf(b, ",\"charge\":%d,\"runtime\":%d,\"notes\":[", g->e[i].last.charge, g->e[i].last.runtime);
	for (int k = 0; k < v.nnotes; k++) {
		buf_adds(b, k > 0 ? "," : "");
		quote(b, v.notes[k]);
	}
	buf_adds(b, "]}");
}

int64_t upsrules_left(const struct upsrules *g, int64_t now)
{
	int64_t at = g->due > g->hold ? g->due : g->hold;
	return (g->phase == UPS_WAITING || g->phase == UPS_ASKING) && at > now ? at - now : 0;
}

void upsrules_down_json(struct buf *b, const struct upsrules *g, int64_t now)
{
	bool wait = g->phase == UPS_WAITING || g->phase == UPS_ASKING, silent = false;
	for (int i = 0; i < g->cfg.n; i++)
		silent = silent || (wait && g->e[i].cfg.feeds && g->e[i].silent);
	buf_addf(b, "{\"on\":%s,\"phase\":\"%s\",\"left\":%lld,\"stopped\":%s,\"refused\":", yes(g->cfg.shutdown),
		 wait ? "wait" : g->phase == UPS_GOING ? "going" : "", (long long)upsrules_left(g, now), yes(g->stopped));
	quote(b, wait ? g->refused : "");
	buf_addf(b, ",\"silent\":%s}", yes(silent));
}
