/* SPDX-License-Identifier: GPL-2.0-only */
/* upsrules with the cases that Go's rules_test.go reads (fixtures/ups/rules.json), and what only
 * this make has: a UPS that is not read for a while, on purpose. */
#include "t.h"
#define TFIX_DIR "ups"
#include "tfix.h"

#include "safefile.h"
#include "upsrules.h"

static struct buf said;

static void on_say(void *arg, const char *text)
{
	(void)arg;
	buf_addf(&said, "%s\n", text);
}

static const struct gj *get(const struct gj *o, const char *name)
{
	for (const struct gj *m = o->child; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0)
			return m;
	return NULL;
}

static int64_t num(const struct gj *o, const char *name, int64_t otherwise)
{
	const struct gj *m = get(o, name);
	int64_t v = otherwise;
	if (m != NULL)
		CHECK_INT(gj_int(m, INT32_MIN, INT32_MAX, &v), 0);
	return v;
}

/* v as JSON again, for upscfg_parse. */
static void put_json(struct buf *b, const struct gj *v)
{
	if (v->type == GJ_STRING)
		gj_quote(b, v->s, v->len);
	else if (v->type == GJ_NUMBER)
		buf_adds(b, v->s);
	else if (v->type == GJ_TRUE || v->type == GJ_FALSE)
		buf_adds(b, v->type == GJ_TRUE ? "true" : "false");
	else {
		buf_adds(b, v->type == GJ_ARRAY ? "[" : "{");
		for (const struct gj *m = v->child; m != NULL; m = m->next) {
			if (v->type == GJ_OBJECT) {
				gj_quote(b, m->key, m->keylen);
				buf_adds(b, ":");
			}
			put_json(b, m);
			buf_adds(b, m->next != NULL ? "," : "");
		}
		buf_adds(b, v->type == GJ_ARRAY ? "]" : "}");
	}
}

static void run_case(const struct gj *c)
{
	static const char *const phases[] = {"", "wait", "ask", "going"};
	struct upscfg cfg;
	struct buf j = {0};
	char err[300] = "";
	int64_t start = num(c, "start", 0), last = 0;
	const char *name = get(c, "name")->s;
	put_json(&j, get(c, "config"));
	REQUIRE(upscfg_parse(buf_str(&j), j.len, &cfg, err, sizeof err) == 0);
	buf_free(&j);
	struct upsrules g = {.say = on_say};
	upsrules_start(&g, start, &cfg);
	for (const struct gj *s = get(c, "steps")->child; s != NULL; s = s->next) {
		int64_t t = num(s, "t", 0), now = start + t;
		int i = (int)num(s, "e", 0) - 1;
		const struct gj *m;
		for (; last < t; last++)
			upsrules_tick(&g, start + last + 1);
		if ((m = get(s, "status")) != NULL) {
			struct upsreading r = {.charge = (int)num(s, "charge", 0), .runtime = (int)num(s, "runtime", 0)};
			snprintf(r.status, sizeof r.status, "%s", m->s);
			upsrules_take(&g, now, i, &r, get(s, "new") != NULL);
		} else if ((m = get(s, "fail")) != NULL) {
			upsrules_fail(&g, now, i, m->s);
		} else if (get(s, "stop") != NULL) {
			CHECK(upsrules_stop(&g, now));
		} else if (get(s, "allow") != NULL) {
			upsrules_allow(&g, now);
		} else if ((m = get(s, "answer")) != NULL) {
			upsrules_asked(&g, now, m->s);
		} else if (get(s, "restart") != NULL) {
			struct buf st = {0};
			upsrules_save(&g, &st);
			g = (struct upsrules){.say = on_say};
			upsrules_start(&g, now, &cfg);
			upsrules_restore(&g, now, buf_str(&st), st.len);
			buf_free(&st);
		}
		struct buf want = {0};
		for (m = get(s, "say") != NULL ? get(s, "say")->child : NULL; m != NULL; m = m->next)
			buf_addf(&want, "%s\n", m->s);
		bool ok = CHECK_STR(buf_str(&said), buf_str(&want));
		buf_free(&said);
		buf_free(&want);
		if ((m = get(s, "phase")) != NULL)
			ok &= CHECK_STR(phases[g.phase], m->s);
		if (get(s, "left") != NULL)
			ok &= CHECK_INT(upsrules_left(&g, now), num(s, "left", -1));
		const char *told = upsrules_on_battery(&g);
		if ((m = get(s, "mothership")) != NULL)
			ok &= CHECK_STR(told != NULL ? told : "", m->s);
		if ((m = get(s, "stopped")) != NULL)
			ok &= CHECK_INT(g.stopped, m->type == GJ_TRUE);
		if (!ok)
			fprintf(stderr, "  %s, %lld s\n", name, (long long)t);
	}
}

TEST(the_same_cases_as_go)
{
	char *data = NULL, err[200] = "";
	size_t len = 0;
	struct gj *doc = NULL;
	int n = 0;
	REQUIRE(safefile_read(fixture("rules.json"), 0, &data, &len, err, sizeof err) == 0);
	REQUIRE(gj_parse(data, len, &doc, err, sizeof err) == 0);
	for (const struct gj *c = get(doc, "cases")->child; c != NULL; c = c->next, n++)
		run_case(c);
	CHECK(n >= 30);
	gj_free(doc);
	free(data);
}

TEST(a_rest_is_no_alert)
{
	struct upscfg c;
	struct upsrules g = {.say = on_say};
	struct upsreading ol = {.status = "OL", .charge = 90, .runtime = -1};
	struct upsview v;
	upscfg_default(&c);
	c.n = 1;
	c.e[0] = (struct upsentry){.server = "a", .port = 1, .name = "ups", .link = "tls", .feeds = true};
	upsrules_start(&g, 1000, &c);
	upsrules_take(&g, 1000, 0, &ol, true);
	upsrules_take(&g, 1010, 0, &ol, false);
	for (int t = 1011; t < 2000; t++) {
		upsrules_rest(&g, t, 0, "not read: the memory is needed for sessions");
		upsrules_tick(&g, t);
	}
	upsrules_view(&g, 0, &v);
	CHECK_STR(v.state, "silent");
	CHECK_STR(v.text, "not read: the memory is needed for sessions");
	CHECK_STR(buf_str(&said), "");
	/* what was counted before does not count on */
	CHECK(!upsrules_mains_seen(&g));
	/* then silent in earnest */
	upsrules_fail(&g, 2000, 0, "connection refused");
	for (int t = 2001; t < 2100; t++)
		upsrules_tick(&g, t);
	CHECK_STR(buf_str(&said), "UPS 1 (ups) does not answer: connection refused\n");
}
