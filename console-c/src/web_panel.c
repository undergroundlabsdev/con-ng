/* SPDX-License-Identifier: GPL-2.0-only */
/* web_panel: see web_panel.h. The model is console/internal/web/panel.go. */
#include "web_panel.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "audit.h"
#include "gjdecode.h"
#include "panelcfg.h"
#include "paneld.h"
#include "safefile.h"
#include "web_save.h"

#define STATUS_MAX 4096

static void cfg_path(const struct webd_ctx *ctx, char *out, size_t outlen)
{
	safefile_join(out, outlen, ctx->state_dir, PANELCFG_FILE);
}

/* error: "" for none (Go's map with it: its keys sorted). */
static void panel_json(struct buf *b, const struct panelcfg *cfg, const char *error)
{
	buf_adds(b, "{");
	if (error[0] != '\0') {
		buf_adds(b, "\"error\":");
		gj_quote(b, error, strlen(error));
		buf_adds(b, ",");
	}
	buf_addf(b, "\"factory_reset\":%s,\"reset_users\":%s}", cfg->factory_reset ? "true" : "false",
		 cfg->reset_users ? "true" : "false");
}

static void get_panel(struct web_call *c)
{
	char path[PATH_MAX], why[1024] = "", text[1200] = "";
	struct panelcfg cfg;
	cfg_path(c->ctx, path, sizeof path);
	if (panelcfg_load(path, &cfg, why, sizeof why) != 0)
		snprintf(text, sizeof text,
			 "the front panel's settings could not be read (%s): both are allowed until they are saved again", why);
	struct buf b = {0};
	panel_json(&b, &cfg, text);
	web_json(c, 200, &b);
	buf_free(&b);
}

struct panel_save {
	struct web_save s;
	struct panelcfg cfg;
	char path[PATH_MAX];
};
/* The folder is held for the write, against con-panel, which reads the file, changes it and
 * writes it back. */
static int panel_write(struct web_save *s, char *err, size_t errlen)
{
	struct panel_save *k = (struct panel_save *)s;
	int lock = safefile_lock(k->path, PANELCFG_LOCK_MS, err, errlen);
	if (lock == -1)
		return -1;
	int rc = panelcfg_save(k->path, &k->cfg, err, errlen);
	safefile_unlock(lock);
	return rc;
}
static void panel_kept(struct web_save *s)
{
	const struct panelcfg *cfg = &((struct panel_save *)s)->cfg;
	struct buf w = {0};
	panelcfg_words(&w, cfg);
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "front panel settings: %s", buf_str(&w));
	buf_free(&w);
	panel_json(&s->reply, cfg, "");
}
static void panel_free(struct web_save *s)
{
	free(s);
}
static const struct web_save_ops panel_ops = {NULL, panel_write, panel_kept, NULL, panel_free, NULL};

static void put_panel(struct web_call *c)
{
	struct gjd_bool fr = {0}, ru = {0};
	const struct gjd_field f[] = {{"factory_reset", GJD_PBOOL, &fr}, {"reset_users", GJD_PBOOL, &ru}};
	struct gj *doc = NULL;
	char err[1100] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_PANEL_BODY_MAX, f, 2,
			     "struct { FactoryReset *bool \"json:\\\"factory_reset\\\"\"; ResetUsers *bool "
			     "\"json:\\\"reset_users\\\"\" }", "", &doc, err, sizeof err);
	gj_free(doc);
	if (st != 0) {
		web_fail(c, st, err);
		return;
	}
	if (!fr.set || !ru.set) {
		web_fail(c, 400, "factory_reset and reset_users: each true or false");
		return;
	}
	struct panel_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, "cannot allocate memory");
		return;
	}
	web_save_init(&k->s, &panel_ops, c, WEB_SAVE_ADMIN);
	k->cfg = (struct panelcfg){.factory_reset = fr.v, .reset_users = ru.v};
	cfg_path(c->ctx, k->path, sizeof k->path);
	web_save(&k->s);
}

/* How long the page shows each state (Go's panelShown; armed: the window's 30 s, and the
 * next poll; release: as long as the button may still be held). */
static long shown_for(const char *state)
{
	static const struct {
		const char *state;
		long s;
	} t[] = {{"armed", ERASE_WINDOW_MS / 1000 + 1}, {"holding", 10},
		 {"release", (ERASE_HELD_MS - ERASE_HOLD_MS) / 1000 + 1}, {"running", 15 * 60},
		 {"cancelled", 60}, {"refused", 60}, {"done", 60}, {"failed", 60}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
		if (strcmp(t[i].state, state) == 0)
			return t[i].s;
	return -1;
}

static void panel_event(struct web_call *c)
{
	const char *path = c->ctx->panel_status != NULL ? c->ctx->panel_status : PANEL_STATUS;
	struct gjd_str action = {.s = ""}, state = {.s = ""}, text = {.s = ""}, at = {.s = ""};
	struct gjd_int left = {0};
	const struct gjd_field f[] = {{"action", GJD_STR, &action}, {"state", GJD_STR, &state},
				      {"text", GJD_STR, &text}, {"left", GJD_INT, &left}, {"at", GJD_STR, &at}};
	struct gj *doc = NULL;
	char *data = NULL, err[512];
	size_t len = 0;
	struct buf b = {0};
	struct tm tm;
	memset(&tm, 0, sizeof tm);
	buf_adds(&b, "{\"event\":");
	if (safefile_read(path, STATUS_MAX, &data, &len, err, sizeof err) == 0 &&
	    gjd_unmarshal(data, len, f, 5, "web.PanelEvent", "PanelEvent", &doc, err, sizeof err) == 0) {
		/* paneld's own form of the time: UTC, whole seconds */
		const char *end = strptime(at.s, "%Y-%m-%dT%H:%M:%SZ", &tm);
		time_t now = c->ctx->now != NULL ? c->ctx->now() : time(NULL);
		long age = end != NULL && *end == '\0' ? (long)(now - timegm(&tm)) : -2;
		if (age >= -1 && age <= shown_for(state.s)) {
			buf_adds(&b, "{\"action\":");
			gj_quote(&b, action.s, action.len);
			buf_adds(&b, ",\"state\":");
			gj_quote(&b, state.s, state.len);
			buf_adds(&b, ",\"text\":");
			gj_quote(&b, text.s, text.len);
			if (left.v != 0)
				buf_addf(&b, ",\"left\":%d", left.v);
			buf_adds(&b, ",\"at\":");
			gj_quote(&b, at.s, at.len);
			buf_adds(&b, "}}");
			goto out;
		}
	}
	buf_adds(&b, "null}");
out:
	web_json(c, 200, &b);
	buf_free(&b);
	gj_free(doc);
	free(data);
}

const struct web_route web_panel_routes[] = {
	{"GET", "/api/panel", WRAP_ADMIN, false, 0, get_panel, 0},
	{"PUT", "/api/panel", WRAP_ADMIN, false, WEB_PANEL_ROUTE_MAX, put_panel, 0},
	{"GET", "/api/panel/event", WRAP_API, false, 0, panel_event, 0},
};
const int web_panel_nroutes = (int)(sizeof web_panel_routes / sizeof web_panel_routes[0]);
