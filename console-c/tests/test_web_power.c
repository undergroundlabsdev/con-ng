/* SPDX-License-Identifier: GPL-2.0-only */
/* web_power: the restart and the safe shutdown asked for from the page (power_test.go's cases). */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "web_power.h"

static time_t clock_now;
static time_t now(void)
{
	return clock_now;
}

static char request[2300], answered[2300], mark[2300], source[2300];

static int up(struct tapi *r)
{
	char p[2300];
	if (tapi_up(r) != 0)
		return -1;
	snprintf(p, sizeof p, "%s/console", r->dir);
	mkdir(p, 0700);
	snprintf(request, sizeof request, "%s/console/power.request", r->dir);
	snprintf(answered, sizeof answered, "%s/power.answer", r->dir);
	snprintf(mark, sizeof mark, "%s/power-now", r->dir);
	snprintf(source, sizeof source, "%s/settings-source", r->dir);
	r->ctx.power_run = r->dir;
	clock_now = 1796289300;
	r->ctx.now = now;
	return 0;
}

static struct resp p;
static int post(struct tapi *r, const char *user, const char *origin, const char *body)
{
	tapi_ask(r, "POST", "/api/power", user, origin, body, &p);
	return p.status;
}
static const char *state(struct tapi *r)
{
	tapi_ask(r, "GET", "/api/power", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	return tapi_body(&p);
}
static void answer_is(const char *id, const char *rest)
{
	char t[400];
	int n = snprintf(t, sizeof t, "%.16s %s\n", id, rest);
	put(answered, t, (size_t)n, 0644);
}
static char *asked(void)
{
	static char line[400];
	FILE *f = fopen(request, "r");
	line[0] = '\0';
	if (f != NULL) {
		line[fread(line, 1, sizeof line - 1, f)] = '\0';
		fclose(f);
	}
	return line;
}

TEST(asks)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	CHECK_STR(state(&r), "{\"name\":\"unit-7\",\"state\":\"\",\"action\":\"\",\"error\":\"\"}\n");
	static const char *const bad[] = {"{}", "{\"action\":\"halt\"}", "{\"action\":\"shutdown\"}",
					  "{\"action\":\"shutdown\",\"name\":\"unit-8\"}", "{\"action\":\"shutdown\",\"name\":\"UNIT-7\"}",
					  "{\"action\":\"restart\",\"now\":true}", "x"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK_INT(post(&r, "admin", "ok", bad[i]), 400);
	/* not from the unit's own pages; not an administrator; nobody */
	CHECK_INT(post(&r, "admin", NULL, "{\"action\":\"restart\"}"), 403);
	CHECK_INT(post(&r, "admin", "bad", "{\"action\":\"restart\"}"), 403);
	CHECK_INT(post(&r, "bob", "ok", "{\"action\":\"restart\"}"), 403);
	CHECK_INT(post(&r, NULL, "ok", "{\"action\":\"restart\"}"), 401);
	tapi_ask(&r, "GET", "/api/power", "bob", NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	CHECK_STR(asked(), "");
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"restart\"}"), 202);
	CHECK(strstr(tapi_body(&p), "\"state\":\"asked\",\"action\":\"restart\",\"error\":\"\"") != NULL);
	char *line = asked();
	CHECK_INT((long)strspn(line, "0123456789abcdef"), 16);
	CHECK_STR(line + 16, " restart 12345 admin 192.0.2.7\n");
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, " admin 192.0.2.7 restart (web page)\n") != NULL);
	free(a);
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"restart\"}"), 409);
	answer_is("0000000000000000", "no another's");
	CHECK(strstr(state(&r), "\"asked\"") != NULL);
	answer_is(line, "no a card or drive is being prepared; wait until that has ended");
	CHECK(strstr(state(&r), "\"state\":\"refused\",\"action\":\"restart\",\"error\":\"a card or drive is being prepared; wait until that has ended\"") != NULL);
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"shutdown\",\"name\":\"unit-7\"}"), 202);
	put(mark, "shutdown\n", 9, 0644);
	answer_is(asked(), "ok");
	CHECK(strstr(state(&r), "\"state\":\"going\",\"action\":\"shutdown\"") != NULL);
	/* the mark gone while the unit still runs: it did not come about, and may be asked again */
	unlink(mark);
	CHECK(strstr(state(&r), "\"state\":\"refused\",\"action\":\"shutdown\",\"error\":\"" POWER_NOT_DONE "\"") != NULL);
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"restart\"}"), 202);
	tapi_down(&r);
}

/* A start that is not good (power_test.go: TestStartNotGood). */
TEST(a_start_that_is_not_good)
{
	static const struct {
		const char *text, *want;
	} said[] = {
		{"restart\n12400\nthe console service\n\n", "\"start\":{\"state\":\"restart\",\"missing\":\"the console service\",\"why\":\"\",\"in\":55}"},
		{"restart\n900\nx\n\n", "\"start\":{\"state\":\"restart\",\"missing\":\"x\",\"why\":\"\",\"in\":0}"},
		{"held\n0\nthe SSH server\nsomeone is <b>there\n", "\"why\":\"someone is \\u003cb\\u003ethere\",\"in\":0}"},
		{"stays\n0\nx\n4 restarts did nothing\n", "\"start\":{\"state\":\"stays\",\"missing\":\"x\",\"why\":\"4 restarts did nothing\",\"in\":0}"},
		{"", NULL}, {"restart", NULL}, {"x\n1\ny\nz\n", NULL}, {"restart\n1\n", NULL},
	};
	struct tapi r;
	char file[2300], hold[2300], line[64] = "";
	REQUIRE(up(&r) == 0);
	snprintf(file, sizeof file, "%s/boot-state", r.dir);
	snprintf(hold, sizeof hold, "%s/console/start.hold", r.dir);
	tapi_ask(&r, "GET", "/api/status", "bob", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"start\"") == NULL);
	for (size_t i = 0; i < sizeof said / sizeof said[0]; i++) {
		put(file, said[i].text, strlen(said[i].text), 0644);
		tapi_ask(&r, "GET", "/api/status", "bob", NULL, NULL, &p);
		CHECK_INT(p.status, 200);
		CHECK(said[i].want != NULL ? strstr(tapi_body(&p), said[i].want) != NULL : strstr(tapi_body(&p), "\"start\"") == NULL);
	}
	put(file, "stays\n0\nx\ny\n", 12, 0644);
	tapi_ask(&r, "POST", "/api/power/hold", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 409);
	CHECK_INT(access(hold, F_OK), -1);
	put(file, "restart\n12400\nx\n\n", 17, 0644);
	tapi_ask(&r, "POST", "/api/power/hold", "bob", "ok", NULL, &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r, "POST", "/api/power/hold", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	CHECK_INT(access(hold, F_OK), -1);
	tapi_ask(&r, "POST", "/api/power/hold", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 202);
	FILE *f = fopen(hold, "r");
	REQUIRE(f != NULL);
	CHECK(fgets(line, sizeof line, f) != NULL);
	fclose(f);
	CHECK_STR(line, "hold 12345\n");
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, " admin 192.0.2.7 no restart by itself for an hour") != NULL);
	free(a);
	tapi_down(&r);
}

TEST(mark_silence_and_what_refuses)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	put(mark, "restart\n", 8, 0644);
	CHECK(strstr(state(&r), "\"state\":\"going\",\"action\":\"restart\"") != NULL);
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"restart\"}"), 409);
	unlink(mark);
	r.ctx.restores = 1;
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"restart\"}"), 409);
	r.ctx.restores = 0;
	CHECK_STR(asked(), "");
	CHECK_INT(post(&r, "admin", "ok", "{\"action\":\"restart\"}"), 202);
	clock_now += POWER_WAIT_S + 1; /* (sessions run on another clock) */
	CHECK(strstr(state(&r), "\"state\":\"refused\"") != NULL && strstr(tapi_body(&p), POWER_NO_ANSWER) != NULL);
	CHECK_STR(asked(), "");
	put(source, "flash\n", 6, 0644);
	CHECK(strstr(state(&r), "\"warning\"") == NULL);
	put(source, "ram\n", 4, 0644);
	CHECK(strstr(state(&r), ",\"warning\":\"The settings in use are not the flash's") != NULL);
	tapi_down(&r);
}
