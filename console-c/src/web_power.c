/* SPDX-License-Identifier: GPL-2.0-only */
/* web_power: see web_power.h. The model is console/internal/web/power.go. */
#include "web_power.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "gjdecode.h"
#include "safefile.h"
#include "upsmgr.h"
#include "web_ports.h"
#include "web_update.h"

/* What con-power cannot see: an image still coming, a restore of this service's own. */
static const char *blocked(void *arg)
{
	struct webd_ctx *ctx = arg;
	if (web_update_busy(ctx))
		return "an update is under way; wait until it has ended";
	return ctx->restores > 0 ? "the settings are being restored; wait until that has ended" : NULL;
}

static const char *battery(void *arg)
{
	return upsmgr_on_battery(((const struct webd_ctx *)arg)->ups);
}

struct power *web_power_unit(struct webd_ctx *ctx)
{
	struct power *p = &ctx->power;
	p->run = ctx->power_run;
	p->sys_root = ctx->sys_root;
	p->now = ctx->now;
	p->blocked = blocked;
	p->battery = battery;
	p->arg = ctx;
	return p;
}

/* Where the settings in use come from, "" when it is not told. */
static const char *settings_source(const struct webd_ctx *ctx, char *out, size_t size)
{
	char path[PATH_MAX], *data = NULL;
	size_t len = 0;
	out[0] = '\0';
	safefile_join(path, sizeof path, ctx->power_run != NULL ? ctx->power_run : POWER_RUN, "settings-source");
	if (safefile_read(path, 1024, &data, &len, NULL, 0) != 0)
		return out;
	snprintf(out, size, "%.*s", (int)strcspn(data, "\n"), data);
	free(data);
	return out;
}

static const char *const states[] = {"", "asked", "going", "refused"};

static void answer(struct web_call *c, int status)
{
	struct webd_ctx *ctx = c->ctx;
	char host[HOST_NAME_MAX + 1], source[64];
	const char *action, *name = web_host_name(ctx, host);
	enum power_state now = power_state(web_power_unit(ctx), &action);
	const char *state = states[now], *why = now == POWER_REFUSED ? ctx->power.refused : "";
	struct buf b = {0};
	buf_adds(&b, "{\"name\":");
	gj_quote(&b, name, strlen(name));
	buf_addf(&b, ",\"state\":\"%s\",\"action\":\"%s\",\"error\":", state, action);
	gj_quote(&b, why, strlen(why));
	settings_source(ctx, source, sizeof source);
	if (source[0] != '\0' && strcmp(source, "flash") != 0)
		buf_adds(&b, ",\"warning\":\"The settings in use are not the flash's: what was changed since the start may be lost.\"");
	buf_adds(&b, "}");
	web_json(c, status, &b);
	buf_free(&b);
}

static void get_power(struct web_call *c)
{
	answer(c, 200);
}

/* Just before it is asked. */
struct asking {
	struct web_call *c;
	const char *what;
};
static void about(void *arg)
{
	const struct asking *k = arg;
	audit_record(k->c->ctx->audit, AUDIT_ADMIN, k->c->user, k->c->addr, "%s (web page)", k->what);
}

/* Where root's run-time folder and proc are, for reading. */
static struct power places(const struct webd_ctx *ctx)
{
	return (struct power){.run = ctx->power_run, .sys_root = ctx->sys_root};
}

/* What boot-confirm (root's: usr/lib/con-ng/start-watch) says of a start that is not good, see power.go: its
 * boot-state: a state, an uptime, what is missing, why. NULL when there is nothing to say; else the
 * text to be freed, cut into the four at l. */
static char *start_state(const struct webd_ctx *ctx, char *l[4])
{
	char path[PATH_MAX], *data = NULL;
	size_t len = 0;
	const struct power p = places(ctx);
	if (safefile_read(power_path(&p, "boot-state", path), 1024, &data, &len, NULL, 0) != 0)
		return NULL;
	char *at = data;
	for (int i = 0; i < 4 && at != NULL; i++) {
		l[i] = strsep(&at, "\n");
		if (i == 3 && (strcmp(l[0], "restart") == 0 || strcmp(l[0], "held") == 0 || strcmp(l[0], "stays") == 0))
			return data;
	}
	free(data);
	return NULL;
}

bool web_power_start_json(const struct webd_ctx *ctx, struct buf *b, const char *sep)
{
	char *l[4], *data = start_state(ctx, l), up[32];
	if (data == NULL)
		return false;
	const struct power p = places(ctx);
	long at = strtol(l[1], NULL, 10), left = 0;
	if (at > 0)
		left = at - (power_uptime(&p, up, sizeof up) ? strtol(up, NULL, 10) : 0);
	buf_addf(b, "%s\"start\":{\"state\":\"%s\",\"missing\":", sep, l[0]);
	gj_quote(b, l[2], strlen(l[2]));
	buf_adds(b, ",\"why\":");
	gj_quote(b, l[3], strlen(l[3]));
	buf_addf(b, ",\"in\":%ld}", left > 0 ? left : 0);
	free(data);
	return true;
}

/* An administrator keeps the unit from restarting by itself for an hour (power.go: holdStart). */
static void hold_start(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	char *l[4], *data = start_state(ctx, l), up[32], line[48], path[PATH_MAX], err[400] = "";
	bool comes = data != NULL && strcmp(l[0], "stays") != 0;
	free(data);
	const struct power p = places(ctx);
	if (!comes) {
		web_fail(c, 409, "the unit is not about to restart by itself");
		return;
	}
	if (!power_uptime(&p, up, sizeof up)) {
		web_fail(c, 500, "the unit's uptime cannot be read");
		return;
	}
	int n = snprintf(line, sizeof line, "hold %s\n", up);
	if (safefile_write(power_path(&p, "console/start.hold", path), line, (size_t)n, 0600, 0, err, sizeof err) != 0) {
		web_fail(c, 500, err);
		return;
	}
	audit_record(ctx->audit, AUDIT_ADMIN, c->user, c->addr,
		     "no restart by itself for an hour, though this start is not good (web page)");
	struct buf b = {0};
	buf_adds(&b, "{}");
	web_json(c, 202, &b);
	buf_free(&b);
}

static void post_power(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	struct gjd_str action = {.s = ""}, name = {.s = ""};
	const struct gjd_field f[] = {{"action", GJD_STR, &action}, {"name", GJD_STR, &name}};
	struct gj *doc = NULL;
	char err[1100] = "", host[HOST_NAME_MAX + 1];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_POWER_BODY_MAX, f, 2,
			     "struct { Action string \"json:\\\"action\\\"\"; Name string \"json:\\\"name\\\"\" }", "",
			     &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
		goto out;
	}
	bool shutdown = strcmp(action.s, "shutdown") == 0;
	if (!shutdown && strcmp(action.s, "restart") != 0) {
		web_fail(c, 400, "action: restart or shutdown");
		goto out;
	}
	if (shutdown && strcmp(name.s, web_host_name(ctx, host)) != 0) {
		web_fail(c, 400, "name: not this unit's name: nothing was done");
		goto out;
	}
	struct asking k = {c, shutdown ? "shutdown" : "restart"};
	int rc = power_ask(web_power_unit(ctx), shutdown, c->user, c->addr, about, &k, err, sizeof err);
	if (rc != 0) {
		if (rc == -2)
			audit_record(ctx->audit, AUDIT_ADMIN, c->user, c->addr, "%s not begun: %s", k.what, err);
		web_fail(c, rc > 0 ? 409 : 500, err);
		goto out;
	}
	answer(c, 202);
out:
	gj_free(doc);
}

int web_power_ups(struct webd_ctx *ctx, bool again, char *err, size_t errlen)
{
	return power_for_ups(web_power_unit(ctx), again, err, errlen) == 0 ? 0 : -1;
}

const char *web_power_state(struct webd_ctx *ctx, char *why, size_t size)
{
	const char *action;
	enum power_state now = power_state(web_power_unit(ctx), &action);
	snprintf(why, size, "%s", now == POWER_REFUSED ? ctx->power.refused : "");
	return states[now];
}

const struct web_route web_power_routes[] = {
	{"GET", "/api/power", WRAP_ADMIN, false, 0, get_power, 0},
	{"POST", "/api/power", WRAP_ADMIN, false, WEB_POWER_BODY_MAX * 2, post_power, 0},
	{"POST", "/api/power/hold", WRAP_ADMIN, false, 0, hold_start, 0},
};
const int web_power_nroutes = (int)(sizeof web_power_routes / sizeof web_power_routes[0]);
