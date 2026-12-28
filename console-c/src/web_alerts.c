/* SPDX-License-Identifier: GPL-2.0-only */
/* web_alerts: see web_alerts.h. The models are W/control.go (findSpeed, ackAlerts) and
 * console/internal/portops (Ack, FindSpeed, Found). */
#include "web_alerts.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "alerts.h"
#include "audit.h"
#include "devices.h"
#include "gjdecode.h"
#include "portmgr.h"
#include "safefile.h"
#include "syslabel.h"
#include "web_admin.h"
#include "web_ports.h"

static void get_devices(struct web_call *c)
{
	struct buf b = {0};
	devices_json(&b);
	web_json(c, 200, &b);
	buf_free(&b);
}

static void ack(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	struct gjd_int seen = {0};
	if (c->req->body_len > 0) {
		const struct gjd_field f[] = {{"seen", GJD_INT, &seen}};
		struct gj *doc = NULL;
		char err[1100] = "";
		int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, f, 1,
					 "struct { Seen int \"json:\\\"seen\\\"\" }", "", &doc, err, sizeof err);
		gj_free(doc);
		if (status != 0) {
			web_fail(c, status, err);
			return;
		}
	}
	char called[SYSLABEL_LEN];
	int k = alerts_ack(ctx->ports->alerts, c->port, c->user, seen.v);
	if (k > 0)
		audit_port_only(ctx->audit, c->port, c->user, c->addr, "acknowledged %d alerts on %s", k,
				sys_called(c->port, called));
	web_reply_port(c, c->port);
}

/* ---- finding the speed ---- */

/* A float64 of 0 .. 1 as Go's encoding/json writes it: the shortest text that reads back. */
static void share(struct buf *out, double v)
{
	char t[40];
	for (int p = 1; p <= 17; p++) {
		snprintf(t, sizeof t, "%.*g", p, v);
		if (strtod(t, NULL) == v)
			break;
	}
	buf_adds(out, t);
}

void web_found_json(struct buf *out, const struct speed_found *f)
{
	buf_addf(out, "{\"best\":%d,\"probes\":[", f->best);
	for (int i = 0; i < f->n; i++) {
		const struct speed_probe *p = &f->probes[i];
		buf_addf(out, "%s{\"baud\":%d,\"bytes\":%d,\"readable\":", i > 0 ? "," : "", p->baud, p->bytes);
		share(out, p->readable);
		buf_adds(out, ",\"sample\":");
		gj_quote(out, p->sample, strlen(p->sample));
		buf_adds(out, "}");
	}
	buf_addf(out, "],\"line\":{\"baud\":%d,\"data_bits\":%d,\"parity\":\"%c\",\"stop_bits\":%d,\"rtscts\":%s}}",
		 f->line.baud, f->line.data_bits, f->line.parity, f->line.stop_bits,
		 f->line.rtscts ? "true" : "false");
}

/* A search on behalf of a deferred call. */
struct search {
	struct web_call *call;
	struct hubspeed *s;
	const struct speed_found *found; /* while the call is resumed */
	const char *err;
};

static bool asker_gone(void *arg)
{
	return web_peer_gone(((struct search *)arg)->call);
}

static void answer(struct web_call *c)
{
	struct search *s = c->arg;
	if (s->found == NULL) {
		web_fail(c, 400, s->err);
		return;
	}
	char called[SYSLABEL_LEN];
	audit_port(c->ctx->audit, c->port, c->user, c->addr, "found %s's speed: %d (0: none)",
		   sys_called(c->port, called), s->found->best);
	struct buf b = {0};
	web_found_json(&b, s->found);
	web_json(c, 200, &b);
	buf_free(&b);
}

static void found(void *arg, const struct speed_found *f, const char *err)
{
	struct search *s = arg;
	s->found = f;
	s->err = err;
	web_resume(s->call, answer);
	free(s);
}

/* The call has ended without an answer (the backstop, webd_close). */
static void call_gone(void *arg)
{
	struct search *s = arg;
	hubspeed_cancel(s->s);
	free(s);
}

static void findspeed(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	if (sys_is(c->port)) { /* Go's serialOnly: a system has no speed */
		web_fail(c, 404, "no such port");
		return;
	}
	/* (a second search of a port being searched gets this too while there are that many) */
	if (!web_hold(c, WEB_HOLD_SEARCH)) {
		if (webd_held(ctx, WEB_HOLD_SEARCH) < WEB_SEARCHES) { /* others hold the places */
			web_fail(c, 429, WEBD_BUSY_TEXT);
			return;
		}
		char t[128];
		snprintf(t, sizeof t, "the speed of %d ports is being found already, the most at once: "
				      "try again in a few seconds", WEB_SEARCHES);
		web_fail(c, 429, t);
		return;
	}
	struct search *s = calloc(1, sizeof *s);
	if (s == NULL) {
		web_text(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	s->call = c;
	const struct hubspeed_opts o = {.arg = s, .done = found, .gone = asker_gone, .wait_ms = ctx->speed_wait_ms};
	char err[300];
	s->s = hubspeed_start(ctx->loop, web_hub(ctx, c->port), c->user, &o, err, sizeof err);
	if (s->s == NULL) {
		free(s);
		web_fail(c, strcmp(err, HUB_ERR_BUSY) == 0 ? 409 : 400, err);
		return;
	}
	web_defer_with(c, call_gone, s);
}

const struct web_route web_alerts_routes[] = {
	{"GET", "/api/devices", WRAP_API, false, 0, get_devices, 0},
	{"POST", "/api/ports/{n}/alerts/ack", WRAP_MANAGE, false, WEB_SETTINGS_ROUTE_MAX, ack, 0},
	{"POST", "/api/ports/{n}/findspeed", WRAP_MANAGE, false, 0, findspeed, 0},
};
const int web_alerts_nroutes = (int)(sizeof web_alerts_routes / sizeof web_alerts_routes[0]);
