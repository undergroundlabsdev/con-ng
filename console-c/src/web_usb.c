/* SPDX-License-Identifier: GPL-2.0-only */
/* web_usb: see web_usb.h. The model is W/usb.go. */
#include "web_usb.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "gjdecode.h"
#include "gojson.h"
#include "portmgr.h"
#include "safefile.h"
#include "syslabel.h"
#include "systems.h"
#include "usbmgr.h"
#include "users.h"
#include "web_admin.h"
#include "web_ports.h"
#include "web_save.h"

/* false: answered. */
static bool have_usb(struct web_call *c)
{
	struct usbmgr *m = c->ctx->usb;
	if (m == NULL) {
		web_fail(c, 404, "not found");
		return false;
	}
	if (usbmgr_err(m) != NULL) {
		struct buf b = {0};
		buf_addf(&b, "the USB consoles could not be loaded: %s", usbmgr_err(m));
		web_fail(c, 503, buf_str(&b));
		buf_free(&b);
		return false;
	}
	return true;
}

/* The path's number, written plainly; 0 when it has answered. */
static int number(struct web_call *c)
{
	if (c->port == 0)
		web_fail(c, 404, USBMGR_NO_PORT);
	return c->port;
}

/* ---- a change ---- */

struct change {
	struct web_save s;
	enum usbchange_of what;
	int n;
	struct usbchange *ch;
	bool begun;               /* web_save's turn has come: usbchange_end is owed or done */
	bool tried;               /* the adapter may have the new line, not kept yet */
	const char *refused;      /* while the call is resumed */
};

static void line_back(struct change *m)
{
	struct hub *h = m->tried ? usbmgr_hub(m->s.ctx->usb, m->n) : NULL;
	if (h != NULL)
		hub_usb_line_back(h);
	m->tried = false;
}

static int change_begin(struct web_save *w, char *err, size_t errlen)
{
	struct change *m = (struct change *)w;
	m->begun = true;
	return usbchange_begin(m->ch, &w->fail, err, errlen);
}

static int change_write(struct web_save *w, char *err, size_t errlen)
{
	return usbchange_write(((struct change *)w)->ch, err, errlen);
}

static void change_kept(struct web_save *w)
{
	struct change *m = (struct change *)w;
	struct webd_ctx *ctx = w->ctx;
	struct buf line = {0};
	usbchange_end(m->ch, 0, &line, NULL, 0);
	line_back(m); /* nothing, but for settings that turned out to be the port's own */
	int n = usbchange_port(m->ch);
	const struct usbdef *d = usbmgr_def(ctx->usb, n);
	if (m->what == USB_SET && d != NULL) {
		portmgr_record(&line, n, &d->cfg);
		audit_change(ctx->audit, web_is_admin(ctx, w->user), n, w->user, w->addr, "%s", buf_str(&line));
		web_port_reply(ctx, n, &w->reply);
	} else {
		audit_only(ctx->audit, AUDIT_ADMIN, w->user, "", "%s", buf_str(&line));
		usbmgr_port_json(ctx->usb, n, &w->reply);
	}
	w->status = m->what == USB_SETUP ? 201 : m->what == USB_FORGET ? 204 : 200;
	buf_free(&line);
}

static void change_failed(struct web_save *w, char *err, size_t errlen)
{
	struct change *m = (struct change *)w;
	if (m->begun) {
		usbchange_end(m->ch, -1, NULL, err, errlen);
		line_back(m);
	}
}

static void change_free(struct web_save *w)
{
	struct change *m = (struct change *)w;
	line_back(m); /* no room to save it, or whoever asked may not any more */
	usbchange_free(m->ch);
	free(m);
}

static const struct web_save_ops change_ops = {
	change_begin, change_write, change_kept, change_failed, change_free, NULL,
};

/* NULL when it has answered. */
static struct change *change_new(struct web_call *c, enum usbchange_of what, int n, const char *key, const char *name,
				 const struct portcfg *cfg)
{
	struct change *m = calloc(1, sizeof *m);
	if (m == NULL || (m->ch = usbchange_new(c->ctx->usb, what, n, key, name, cfg, c->user)) == NULL) {
		free(m);
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return NULL;
	}
	m->what = what;
	m->n = n;
	web_save_init(&m->s, &change_ops, c, what == USB_SET ? WEB_SAVE_PORT : WEB_SAVE_ADMIN);
	return m;
}

static void change(struct web_call *c, enum usbchange_of what, int n, const char *key, const char *name)
{
	struct change *m = change_new(c, what, n, key, name, NULL);
	if (m != NULL)
		web_save(&m->s);
}

/* ---- a port's settings: the adapter is asked first ---- */

/* Whoever asked has gone: nothing is changed. */
static void asker_gone(void *arg)
{
	change_free(&((struct change *)arg)->s);
}

static void asked(struct web_call *c)
{
	struct change *m = c->arg;
	if (m->refused == NULL) {
		web_save(&m->s);
		return;
	}
	char text[700];
	snprintf(text, sizeof text, "the port refused the settings: %s", m->refused);
	web_fail(c, 400, text);
	change_free(&m->s);
}

static void on_line(void *arg, const char *err)
{
	struct change *m = arg;
	m->refused = err;
	web_resume(m->s.call, asked);
}

void web_usb_set(struct web_call *c, int n, const struct portcfg *cfg)
{
	char err[600] = "";
	int status = 400;
	if (!have_usb(c))
		return;
	struct change *m = change_new(c, USB_SET, n, NULL, NULL, cfg);
	if (m == NULL)
		return;
	struct hub *h = usbmgr_hub(c->ctx->usb, n);
	/* the place at once: it is needed after the adapter's answer */
	if (!web_hold(c, WEB_HOLD_SAVE)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
	} else if (usbchange_begin(m->ch, &status, err, sizeof err) != 0) {
		web_fail(c, status, err);
	} else if (h == NULL || cfg->off || usbchange_same(m->ch)) {
		web_save(&m->s);
		return;
	} else {
		int rc = hub_usb_line(h, &cfg->line, on_line, m, err, sizeof err);
		if (rc > 0) {
			web_save(&m->s);
			return;
		}
		if (rc == 0) {
			m->tried = true;
			web_defer_with(c, asker_gone, m);
			return;
		}
		web_fail(c, 409, err);
	}
	change_free(&m->s);
}

/* ---- the routes ---- */

static void list_usb(struct web_call *c)
{
	struct buf b = {0};
	if (!have_usb(c))
		return;
	usbmgr_view(c->ctx->usb, &b);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* The key and (named) the name a request gives; false when it has answered. *doc is to be freed. */
static bool read_key(struct web_call *c, bool named, struct gjd_str *key, struct gjd_str *name, struct gj **doc)
{
	const struct gjd_field fields[] = {{"key", GJD_STR, key}, {"name", GJD_STR, name}};
	char err[1100] = "";
	int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, fields, named ? 2 : 1,
				 named ? "struct { Key string \"json:\\\"key\\\"\"; Name string \"json:\\\"name\\\"\" }"
				       : "struct { Key string \"json:\\\"key\\\"\" }",
				 "", doc, err, sizeof err);
	if (status != 0)
		web_fail(c, status, err);
	return status == 0;
}

static void set_up(struct web_call *c)
{
	struct gjd_str key = {false, "", 0}, name = key;
	struct gj *doc = NULL;
	if (have_usb(c) && read_key(c, true, &key, &name, &doc))
		change(c, USB_SETUP, 0, key.s, name.s);
	gj_free(doc);
}

static void assign(struct web_call *c)
{
	struct gjd_str key = {false, "", 0}, none = key;
	struct gj *doc = NULL;
	int n;
	if (have_usb(c) && (n = number(c)) != 0 && read_key(c, false, &key, &none, &doc))
		change(c, USB_ASSIGN, n, key.s, NULL);
	gj_free(doc);
}

static void forget(struct web_call *c)
{
	int n;
	if (have_usb(c) && (n = number(c)) != 0)
		change(c, USB_FORGET, n, NULL, NULL);
}

const struct web_route web_usb_routes[] = {
	{"GET", "/api/usb-consoles", WRAP_ADMIN, false, 0, list_usb, 0},
	{"POST", "/api/usb-consoles", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, set_up, 0},
	{"PUT", "/api/usb-consoles/{n}/adapter", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, assign, 0},
	{"DELETE", "/api/usb-consoles/{n}", WRAP_ADMIN, false, 0, forget, 0},
};
const int web_usb_nroutes = (int)(sizeof web_usb_routes / sizeof web_usb_routes[0]);

/* ---- the TCP ports ---- */

int web_usb_clash(const struct portcfg *cfg, int nports, const struct systems *s, const char *dir, int n, int at,
		  char *err, size_t errlen)
{
	for (int i = 0; at != 0 && i < nports; i++) {
		int theirs = cfg[i].ssh_off ? 0 : cfg[i].ssh_port != 0 ? cfg[i].ssh_port : PORTCFG_FIRST_SSH_PORT + i + 1;
		if (theirs == at) {
			char both[2 * SYSLABEL_LEN + 8];
			snprintf(err, errlen, "SSH to %s would both be on TCP port %d", sys_pair(i + 1, n, both), at);
			return -1;
		}
	}
	return s != NULL || dir != NULL ? systems_ssh_clash(s, dir, n, at, err, errlen) : 0;
}
