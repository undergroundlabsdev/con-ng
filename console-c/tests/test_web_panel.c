/* SPDX-License-Identifier: GPL-2.0-only */
/* web_panel: the front panel's settings and its last event (panel_test.go's cases, and the
 * Opengear's "armed"). */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "panelcfg.h"
#include "web_panel.h"

static time_t clock_now;
static time_t now(void)
{
	return clock_now;
}

static char cfg[2300], status[2300];

static int up(struct tapi *r)
{
	if (tapi_up(r) != 0)
		return -1;
	snprintf(cfg, sizeof cfg, "%s/front-panel.json", r->dir);
	snprintf(status, sizeof status, "%s/status.json", r->dir);
	r->ctx.panel_status = status;
	return 0;
}

TEST(settings_api)
{
	struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	tapi_ask(&r, "GET", "/api/panel", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"factory_reset\":true,\"reset_users\":true}\n");
	tapi_ask(&r, "PUT", "/api/panel", "admin", "ok", "{\"factory_reset\":false,\"reset_users\":true}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "{\"factory_reset\":false,\"reset_users\":true}\n");
	struct panelcfg c;
	char err[512] = "";
	CHECK(panelcfg_load(cfg, &c, err, sizeof err) == 0 && !c.factory_reset && c.reset_users);
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, " admin ") != NULL);
	CHECK(strstr(a, " front panel settings: factory reset not allowed, reset users allowed\n") != NULL);
	free(a);
	const struct {
		const char *body, *err;
	} bad[] = {
		{"{\"factory_reset\":true}", "{\"error\":\"factory_reset and reset_users: each true or false\"}\n"},
		{"{\"factory_reset\":true,\"reset_users\":null}", "{\"error\":\"factory_reset and reset_users: each true or false\"}\n"},
		{"{\"factory_reset\":\"no\",\"reset_users\":true}", NULL},
		{"{\"factory_reset\":true,\"reset_users\":true,\"dhcp\":true}", "{\"error\":\"not a request this takes: json: unknown field \\\"dhcp\\\"\"}\n"},
		{"nope", NULL},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		tapi_ask(&r, "PUT", "/api/panel", "admin", "ok", bad[i].body, &p);
		CHECK_INT(p.status, 400);
		if (bad[i].err != NULL)
			CHECK_STR(tapi_body(&p), bad[i].err);
	}
	CHECK(panelcfg_load(cfg, &c, err, sizeof err) == 0 && !c.factory_reset);
	/* not from the unit's own pages; not an administrator; nobody */
	tapi_ask(&r, "PUT", "/api/panel", "admin", NULL, "{\"factory_reset\":true,\"reset_users\":true}", &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r, "PUT", "/api/panel", "bob", "ok", "{\"factory_reset\":true,\"reset_users\":true}", &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r, "GET", "/api/panel", "bob", NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r, "GET", "/api/panel", NULL, NULL, NULL, &p);
	CHECK_INT(p.status, 401);
	CHECK(panelcfg_load(cfg, &c, err, sizeof err) == 0 && !c.factory_reset);
	/* damaged: the defaults, and why */
	put(cfg, "nope", 4, 0600);
	tapi_ask(&r, "GET", "/api/panel", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	const char *t = tapi_body(&p);
	CHECK(strstr(t, "{\"error\":\"the front panel's settings could not be read (") == t);
	CHECK(strstr(tapi_body(&p), "): both are allowed until they are saved again\",\"factory_reset\":true,\"reset_users\":true}") != NULL);
	tapi_down(&r);
}

static void event(int64_t at, const char *state)
{
	char stamp[32], text[400];
	time_t t = (time_t)at;
	struct tm tm;
	gmtime_r(&t, &tm);
	strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &tm);
	int n = snprintf(text, sizeof text, "{\"action\":\"factory reset\",\"state\":\"%s\",\"text\":\"Factory reset in 3 s\",\"left\":3,\"at\":\"%s\"}\n", state, stamp);
	put(status, text, (size_t)n, 0644);
}

TEST(event_api)
{
	struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	tapi_ask(&r, "GET", "/api/panel/event", NULL, NULL, NULL, &p);
	CHECK_INT(p.status, 401);
	const char *none = "{\"event\":null}\n";
	tapi_ask(&r, "GET", "/api/panel/event", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), none);
	clock_now = time(NULL);
	r.ctx.now = now;
	const struct {
		const char *state;
		int age;
		bool shown;
	} cases[] = {
		{"release", 50, true},    {"release", 55, false},
		{"armed", 29, true},      {"armed", 33, false},     {"holding", 5, true},
		{"holding", 15, false},   {"cancelled", 50, true},  {"cancelled", 70, false},
		{"refused", 30, true},    {"running", 600, true},   {"running", 1200, false},
		{"done", 30, true},       {"failed", 30, true},     {"failed", 120, false},
		{"something", 1, false},  {"holding", -60, false},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		event(clock_now - cases[i].age, cases[i].state);
		/* any user: the reset ends every session */
		tapi_ask(&r, "GET", "/api/panel/event", i % 2 ? "bob" : "admin", NULL, NULL, &p);
		CHECK_INT(p.status, 200);
		char head[200];
		snprintf(head, sizeof head, "{\"event\":{\"action\":\"factory reset\",\"state\":\"%s\",\"text\":\"Factory reset in 3 s\",\"left\":3,\"at\":\"20", cases[i].state);
		if (cases[i].shown)
			CHECK(strncmp(tapi_body(&p), head, strlen(head)) == 0);
		else
			CHECK_STR(tapi_body(&p), none);
	}
	const char *bad[] = {"nope", "", "[]", "{\"state\":\"holding\"}", "{\"state\":\"holding\",\"at\":\"now\"}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		put(status, bad[i], strlen(bad[i]), 0644);
		tapi_ask(&r, "GET", "/api/panel/event", "admin", NULL, NULL, &p);
		CHECK_STR(tapi_body(&p), none);
	}
	r.ctx.now = NULL;
	tapi_down(&r);
}
