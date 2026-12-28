/* SPDX-License-Identifier: GPL-2.0-only */
/* web_ports: see web_ports.h. The models are W/web.go (ports, hostName, portsJSON, putPort,
 * me, offers, terminal), W/control.go (disconnect), W/status.go (status, uptimeText) and
 * console/internal/portops (Of, DecodeSettings, SettingsRecord, Disconnect). */
#include "web_policy.h"
#include "web_ports.h"
#include "web_save.h"

#include <errno.h>
#include <glob.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/statfs.h>
#include <unistd.h>

#include "audit.h"
#include "portmgr.h"
#include "safefile.h"
#include "sysid.h"
#include "snapshot.h"
#include "upsmgr.h"
#include "sysmgr.h"
#include "usbmgr.h"
#include "systems.h"
#include "users.h"
#include "web_admin.h"
#include "web_login.h"
#include "web_power.h"
#include "web_proxy.h"
#include "web_systems.h"
#include "web_usb.h"

/* ---- the port as JSON ---- */

static void jstr(struct buf *b, const char *s)
{
	gj_quote(b, s, strlen(s));
}

static const char *jbool(bool v)
{
	return v ? "true" : "false";
}

/* Go's portcfg.Label: the name, or "port N". */
static void label(const struct portcfg *c, int n, char out[48])
{
	if (c->name[0] != '\0')
		snprintf(out, 48, "%s", c->name);
	else
		snprintf(out, 48, "port %d", n);
}

/* A time in UTC as Go's encoding/json writes it (RFC3339Nano: no trailing zeros). */
static void rfc3339(struct buf *out, const struct timespec *at)
{
	struct tm tm;
	char t[40] = "";
	if (gmtime_r(&at->tv_sec, &tm) != NULL)
		strftime(t, sizeof t, "%Y-%m-%dT%H:%M:%S", &tm);
	buf_adds(out, t);
	if (at->tv_nsec > 0) {
		snprintf(t, sizeof t, ".%09ld", (long)at->tv_nsec);
		for (size_t n = strlen(t); t[n - 1] == '0'; n--)
			t[n - 1] = '\0';
		buf_adds(out, t);
	}
	buf_adds(out, "Z");
}

void web_port_json(struct buf *out, const struct web_port *p)
{
	static const struct portcfg none;
	const struct sysdef *d = p->def;
	const struct portcfg *c = p->cfg != NULL ? p->cfg : &none;
	const struct hub_info *i = p->info;
	char own[SYSLABEL_LEN], lab[USB_LABEL_LEN], line[32], parity[2] = {i->line.parity, '\0'};
	if (p->usb != NULL)
		snprintf(lab, sizeof lab, "%s", c->name[0] != '\0' ? c->name : p->mothership ? sys_label(p->n, own) : p->usb->what);
	else
		label(c, p->n, lab);
	struct line serial = i->line;
	line_short(&serial, line);
	bool cts = i->cts, dsr = i->dsr;
	if (p->mothership && d != NULL) {
		memset(&serial, 0, sizeof serial);
		line[0] = parity[0] = '\0';
		cts = dsr = false;
	}
	buf_addf(out, "{\"n\":%d,\"kind\":\"%s\"", p->n, d != NULL ? "system" : p->usb != NULL ? "usb" : "serial");
	if (p->usb != NULL && !p->mothership) {
		buf_adds(out, ",\"usb\":{\"what\":");
		jstr(out, p->usb->what);
		buf_addf(out, ",\"present\":%s,\"by\":\"%s\",\"cable\":%s,\"dtr\":%s}", jbool(p->usb_present),
			 p->usb->by_serial ? "serial" : "socket", jbool(p->usb->cable), jbool(p->usb_dtr));
	}
	if (d != NULL && d->host[0] != '\0' && (!p->mothership || p->host)) {
		buf_adds(out, ",\"host\":");
		jstr(out, d->host);
	}
	buf_adds(out, ",\"name\":");
	jstr(out, d != NULL ? d->name : c->name);
	buf_adds(out, ",\"label\":");
	jstr(out, d != NULL ? d->name : lab);
	buf_addf(out, ",\"off\":%s,\"state\":", jbool(i->off));
	jstr(out, i->state != NULL ? i->state : "");
	buf_addf(out, ",\"settings\":{\"baud\":%d,\"data_bits\":%d,\"parity\":", serial.baud,
		 serial.data_bits);
	jstr(out, parity);
	buf_addf(out, ",\"stop_bits\":%d,\"rtscts\":%s},\"line\":", serial.stop_bits,
		 jbool(serial.rtscts));
	jstr(out, line);
	buf_addf(out, ",\"cts\":%s,\"dsr\":%s,\"attached\":[", jbool(cts), jbool(dsr));
	for (int k = 0; k < p->nwho; k++) {
		const struct hub_presence *w = &p->who[k];
		char since[40] = "";
		struct tm tm;
		time_t t = w->since;
		if (gmtime_r(&t, &tm) != NULL)
			strftime(since, sizeof since, "%Y-%m-%dT%H:%M:%SZ", &tm); /* RFC 3339, UTC */
		buf_addf(out, "%s{\"id\":%u,\"user\":", k > 0 ? "," : "", w->id);
		jstr(out, w->user);
		buf_adds(out, ",\"via\":");
		jstr(out, w->via);
		buf_adds(out, ",\"since\":");
		jstr(out, since);
		buf_addf(out, ",\"idle_s\":%lld}", w->idle_s);
	}
	/* seconds since the device last sent, truncated as Go's int64(d.Seconds()); -1 never */
	long long idle = -1;
	if (i->last_in.tv_sec != 0 || i->last_in.tv_nsec != 0) {
		int64_t ns = ((int64_t)p->now.tv_sec - (int64_t)i->last_in.tv_sec) * 1000000000 +
			     ((int64_t)p->now.tv_nsec - (int64_t)i->last_in.tv_nsec);
		idle = (long long)(ns / 1000000000);
	}
	buf_addf(out, "],\"bytes_in\":%llu,\"bytes_out\":%llu,\"idle_s\":%lld,\"ssh_off\":%s,",
		 (unsigned long long)i->bytes_in, (unsigned long long)i->bytes_out, idle,
		 jbool(d != NULL ? d->ssh_off : c->ssh_off));
	int ssh_port = d != NULL ? d->ssh_port : c->ssh_port;
	int nalerts = d == NULL ? c->nalerts : p->mothership ? 0 : d->alerts.n;
	buf_addf(out, "\"ssh_port\":%d,\"log_off\":%s,\"alerts\":[",
		 ssh_port != 0 ? ssh_port : PORTCFG_FIRST_SSH_PORT + p->n,
		 jbool(d != NULL ? d->log_off : c->log_off));
	for (int k = 0; k < nalerts; k++) {
		if (k > 0)
			buf_adds(out, ",");
		jstr(out, d != NULL ? d->alerts.v[k] : c->alerts[k]);
	}
	buf_addf(out, "],\"idle_min\":%d,\"access\":", d != NULL ? d->idle_min : c->idle_min);
	jstr(out, p->access != NULL ? p->access : "");
	buf_adds(out, ",\"device\":");
	jstr(out, c->device);
	const struct alerts_pending *a = p->alert;
	if (a != NULL && a->count > 0) {
		buf_addf(out, ",\"alert\":{\"count\":%d,\"last\":", a->count);
		gj_quote(out, a->last, a->len);
		buf_adds(out, ",\"at\":\"");
		rfc3339(out, &a->at);
		buf_adds(out, "\"");
		if (p->snapshot != NULL && p->snapshot[0] != '\0')
			buf_addf(out, ",\"snapshot\":\"%s\"", p->snapshot);
		if (p->snap_why != NULL && p->snap_why[0] != '\0') {
			buf_adds(out, ",\"why\":");
			jstr(out, p->snap_why);
		}
		buf_adds(out, "}");
	} else {
		buf_adds(out, ",\"alert\":{\"count\":0,\"last\":\"\",\"at\":\"0001-01-01T00:00:00Z\"}");
	}
	if (p->tags != NULL) {
		buf_adds(out, ",\"tags\":[");
		for (int i = port_own(p->n) ? 0 : p->tags->at[p->n - 1]; !port_own(p->n) && i < p->tags->at[p->n]; i++)
			buf_addf(out, "%s%u", i > p->tags->at[p->n - 1] ? "," : "", p->tags->list[p->tags->on[i]].id);
		buf_adds(out, "]");
	}
	if (p->refused != NULL && p->refused[0] != '\0')
		buf_addf(out, ",\"refused\":\"%s\"", p->refused);
	if (d != NULL && d->protocol[0] != '\0') {
		buf_adds(out, ",\"protocol\":");
		jstr(out, d->protocol);
	}
	if (d != NULL && sysdef_proxied(d))
		buf_addf(out, ",\"present\":\"%s\"", sysdef_shows(d));
	if (p->opened)
		buf_adds(out, ",\"opened\":true");
	if (p->mothership && d != NULL && sysid_valid(d->id))
		buf_addf(out, ",\"id\":\"%s\"", d->id);
	if (p->mothership && p->usb != NULL)
		buf_addf(out, ",\"id\":\"%s\"", p->usb->mid);
	buf_adds(out, "}");
}

/* System n's definition; NULL for a serial port. */
static const struct sysdef *system_at(const struct webd_ctx *ctx, int n)
{
	return sys_is(n) && ctx->systems != NULL ? systems_def(sysmgr_store(ctx->systems), n) : NULL;
}

/* Port n of the unit as the API gives it, appended to out (tags: tags_get's). */
static void port_of(struct webd_ctx *ctx, int n, const char *access, bool opened, const struct tag_table *tags,
		    struct buf *out)
{
	struct hub *h = web_hub(ctx, n);
	struct hub_presence who[HUB_MAX_CLIENTS];
	int nwho = hub_list(h, who);
	struct hub_info info;
	char refused[WEB_SYSTEMS_AT_LEN];
	hub_info(h, &info); /* last: its state is good until the next call into the hub */
	struct alerts_pending alert;
	const struct usbdef *usb = usbmgr_def(ctx->usb, n);
	struct web_port p = {.n = n, .cfg = usb != NULL ? &usb->cfg : port_own(n) ? NULL : &ctx->ports->cfg[n - 1],
			     .def = system_at(ctx, n), .usb = usb, .usb_present = usbmgr_present(ctx->usb, n), .usb_dtr = usbmgr_dtr(ctx->usb, n),
			     .refused = web_systems_refused(ctx, n, refused), .info = &info, .who = who,
			     .nwho = nwho, .access = access, .alert = &alert, .tags = tags, .opened = opened};
	alerts_get(ctx->ports->alerts, n, &alert);
	char snapshot[SNAPSHOT_ID_LEN];
	if (ctx->snaps != NULL && alert.count > 0 && !web_log_held(ctx, n)) {
		p.snap_why = snapshot_of(ctx->snaps, n, snapshot);
		p.snapshot = p.snap_why[0] != '\0' ? "none" : snapshot;
	}
	loop_wall(ctx->loop, &p.now);
	web_port_json(out, &p);
}

void web_port_reply(struct webd_ctx *ctx, int n, struct buf *out)
{
	port_of(ctx, n, "", false, tags_get(ctx->tags), out);
}

void web_reply_port(struct web_call *c, int n)
{
	struct buf b = {0};
	port_of(c->ctx, n, "", false, tags_get(c->ctx->tags), &b);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- the unit ---- */

const char *web_host_name(const struct webd_ctx *ctx, char *out)
{
	if (ctx->host != NULL && ctx->host[0] != '\0')
		return ctx->host;
	if (gethostname(out, HOST_NAME_MAX + 1) != 0)
		out[0] = '\0';
	out[HOST_NAME_MAX] = '\0';
	return out;
}

static const char *offers(const struct webd_ctx *ctx)
{
	return ctx->offers != NULL ? ctx->offers : "";
}

/* Whether the unit's offers list holds word. */
static bool offered(const struct webd_ctx *ctx, const char *word)
{
	size_t n = strlen(word);
	for (const char *s = offers(ctx); *s != '\0';) {
		size_t k = strcspn(s, " ");
		if (k == n && memcmp(s, word, n) == 0)
			return true;
		s += k;
		s += strspn(s, " ");
	}
	return false;
}

static const char *role_of(const struct webd_ctx *ctx, const char *user)
{
	const struct user *u = store_lookup(ctx->store, user);
	return u != NULL ? role_name(u->role) : "";
}

static enum level access_of(const struct webd_ctx *ctx, const char *user, int port)
{
	const struct user *u = store_lookup(ctx->store, user);
	return u != NULL ? user_access(u, port) : LEVEL_NONE;
}

/* ---- the pages ---- */

static void ports_page(struct web_call *c)
{
	char hb[HOST_NAME_MAX + 1];
	const char *host = web_host_name(c->ctx, hb);
	if (strcasecmp(host, "con-ng") == 0) /* the default name says nothing the brand does not */
		host = "";
	struct tmpl_val v[] = {
		{.name = "User", .kind = TV_STR, .s = c->user},
		{.name = "Role", .kind = TV_STR, .s = role_of(c->ctx, c->user)},
		{.name = "Host", .kind = TV_STR, .s = host},
		{.name = "Enrolled", .kind = TV_BOOL, .b = tags_enrolled(c->ctx->tags)},
		{.name = "Offers", .kind = TV_STR, .s = offers(c->ctx)},
	};
	web_page(c, 200, TMPL_CONSOLE, v, 5);
}

#define TAG_FIELDS 4

/* Port n's tags as port.html ranges over them: into v, whose rows the caller frees. */
static bool port_tags(const struct tag_table *t, int n, struct tmpl_val *v)
{
	int from = port_own(n) ? 0 : t->at[n - 1], k = port_own(n) ? 0 : t->at[n] - from; /* a system has none */
	/* the rows, and after them their fields, in one piece */
	struct tmpl_row *rows = malloc((size_t)(k + 1) * (sizeof *rows + TAG_FIELDS * sizeof *v));
	if (rows == NULL)
		return false;
	struct tmpl_val *f = (struct tmpl_val *)(void *)(rows + k + 1);
	for (int i = 0; i < k; i++, f += TAG_FIELDS) {
		const struct tag *g = &t->list[t->on[from + i]];
		f[0] = (struct tmpl_val){.name = "Name", .kind = TV_STR, .s = g->name};
		f[1] = (struct tmpl_val){.name = "Color", .kind = TV_STR, .s = g->color};
		f[2] = (struct tmpl_val){.name = "Ink", .kind = TV_STR, .s = tag_ink(g)};
		f[3] = (struct tmpl_val){.name = "Comment", .kind = TV_STR, .s = g->comment};
		rows[i] = (struct tmpl_row){f, TAG_FIELDS};
	}
	v->kind = TV_LIST;
	v->rows = rows;
	v->nrows = k;
	return true;
}

static void port_page(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	int n = c->port;
	enum level lv = n != 0 ? access_of(ctx, c->user, n) : LEVEL_NONE;
	if (lv < LEVEL_WATCH) {
		web_text(c, 404, "404 page not found");
		return;
	}
	struct hub_info info;
	hub_info(web_hub(ctx, n), &info);
	const struct sysdef *d = system_at(ctx, n);
	if (d != NULL && sysdef_web(d) && ctx->openings != NULL) {
		char to[24];
		snprintf(to, sizeof to, "/open/%d", n);
		web_redirect(c, 303, to);
		return;
	}
	char lab[80], line[32], num[SYSLABEL_LEN], called[SYSLABEL_LEN];
	if (d != NULL)
		snprintf(lab, sizeof lab, "%s", d->name);
	else if (usb_is(n))
		snprintf(lab, sizeof lab, "%s", usbdef_label(usbmgr_def(ctx->usb, n)));
	else
		label(&ctx->ports->cfg[n - 1], n, lab);
	line_short(&info.line, line);
	const struct tag_table *t = tags_get(ctx->tags);
	struct tmpl_val tags = {.name = "Tags", .kind = TV_NIL};
	if (t != NULL && !port_tags(t, n, &tags)) {
		web_text(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	struct tmpl_val v[] = {
		{.name = "User", .kind = TV_STR, .s = c->user},
		{.name = "N", .kind = TV_INT, .i = n},
		{.name = "Label", .kind = TV_STR, .s = sys_label(n, num)},
		{.name = "Called", .kind = TV_STR, .s = sys_called(n, called)},
		{.name = "System", .kind = TV_BOOL, .b = sys_is(n)},
		{.name = "Name", .kind = TV_STR, .s = lab},
		{.name = "Settings", .kind = TV_STR, .s = line},
		{.name = "Access", .kind = TV_STR, .s = level_name(lv)},
		tags,
		{.name = "Break", .kind = TV_BOOL, .b = !sys_is(n) || (d != NULL && sysdef_telnet(d))},
		{.name = "DTR", .kind = TV_BOOL, .b = usb_is(n) ? usbmgr_dtr(ctx->usb, n) : !sys_is(n)},
	};
	web_page(c, 200, TMPL_PORT, v, sizeof v / sizeof v[0]);
	free((void *)tags.rows);
}

/* ---- the API ---- */

static void ports_json(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	const struct user *u = store_lookup(ctx->store, c->user);
	const struct tag_table *tags = tags_get(ctx->tags);
	struct buf b = {0};
	buf_adds(&b, "[");
	bool first = true;
	for (int n = port_next(0, ctx->nhubs); u != NULL && n != 0; n = port_next(n, ctx->nhubs)) {
		enum level lv = user_access(u, n);
		if (lv < LEVEL_WATCH || web_hub(ctx, n) == NULL)
			continue;
		if (!first)
			buf_adds(&b, ",");
		first = false;
		port_of(ctx, n, level_name(lv), web_proxy_opened(c, n), tags, &b);
	}
	buf_adds(&b, "]");
	if (tags != NULL) {
		char line[80];
		snprintf(line, sizeof line, "Tags-Version: %s", tags->version);
		web_header(c, line);
	}
	web_json(c, 200, &b);
	buf_free(&b);
}

/* New settings for port n, ports.json written by the saver. */
struct port_save {
	struct web_save s;
	int n;
	int ssh_at; /* the TCP port its SSH is to be on, 0 for off */
	struct portmgr_change *ch;
};

static int port_begin(struct web_save *s, char *err, size_t errlen)
{
	struct port_save *p = (struct port_save *)s;
	const struct webd_ctx *ctx = s->ctx;
	int k;
	const struct usbdef *u = usbmgr_defs(ctx->usb, &k);
	if (usbdefs_ssh_clash(u, k, p->n, p->ssh_at, err, errlen) != 0)
		return -1;
	if ((ctx->systems != NULL || ctx->state_dir != NULL) &&
	    systems_ssh_clash(ctx->systems != NULL ? sysmgr_store(ctx->systems) : NULL, ctx->state_dir, p->n,
			      p->ssh_at, err, errlen) != 0)
		return -1;
	return portmgr_change_begin(p->ch, err, errlen);
}

static int port_write(struct web_save *s, char *err, size_t errlen)
{
	return portmgr_change_write(((struct port_save *)s)->ch, err, errlen);
}

static void port_kept(struct web_save *s)
{
	struct port_save *p = (struct port_save *)s;
	portmgr_change_end(p->ch, 0, NULL, 0);
	struct buf what = {0};
	portmgr_record(&what, p->n, &s->ctx->ports->cfg[p->n - 1]);
	audit_change(s->ctx->audit, web_is_admin(s->ctx, s->user), p->n, s->user, s->addr, "%s", buf_str(&what));
	buf_free(&what);
	port_of(s->ctx, p->n, "", false, tags_get(s->ctx->tags), &s->reply);
}

static void port_failed(struct web_save *s, char *err, size_t errlen)
{
	portmgr_change_end(((struct port_save *)s)->ch, -1, err, errlen);
}

static void port_free(struct web_save *s)
{
	portmgr_change_free(((struct port_save *)s)->ch);
	free(s);
}

static const struct web_save_ops port_ops = {port_begin, port_write, port_kept, port_failed, port_free,
					     NULL};

static void put_port(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	if (!web_same_origin(c)) {
		web_fail(c, 403, "not from the SLC16's own pages");
		return;
	}
	int n = c->port;
	if (n == 0 || sys_is(n) || web_hidden(ctx, c->user, n)) { /* a system's settings are its definition's */
		web_fail(c, 404, "no such port");
		return;
	}
	if (access_of(ctx, c->user, n) < LEVEL_MANAGE) {
		web_fail(c, 403, WEB_NOT_MANAGER);
		return;
	}
	if (c->req->body_len > WEB_SETTINGS_MAX) { /* Go's MaxBytesReader (ruling C-10) */
		web_fail(c, 413, "too large");
		return;
	}
	struct portcfg cfg;
	char err[512] = "";
	int rc = portcfg_decode(c->req->body, c->req->body_len, &cfg, err, sizeof err);
	if (rc != 0) {
		char msg[600];
		snprintf(msg, sizeof msg, "%s%s", rc == PORTCFG_DECODE_BAD ? "not port settings: " : "",
			 err);
		web_fail(c, 400, msg);
		return;
	}
	if (usb_is(n)) {
		web_usb_set(c, n, &cfg);
		portcfg_free(&cfg, 1);
		return;
	}
	struct port_save *p = calloc(1, sizeof *p);
	if (p == NULL || (p->ch = portmgr_change_new(ctx->ports, n, &cfg, c->user)) == NULL) {
		free(p);
		web_fail(c, 500, "cannot allocate memory");
	} else {
		web_save_init(&p->s, &port_ops, c, WEB_SAVE_PORT);
		p->s.fail = 400;
		p->n = n;
		p->ssh_at = cfg.ssh_off ? 0 : cfg.ssh_port != 0 ? cfg.ssh_port : PORTCFG_FIRST_SSH_PORT + n;
		web_save(&p->s);
	}
	portcfg_free(&cfg, 1);
}

static void me(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	char hb[HOST_NAME_MAX + 1];
	struct buf b = {0};
	buf_adds(&b, "{\"host\":");
	jstr(&b, web_host_name(ctx, hb));
	buf_adds(&b, ",\"offers\":[");
	int k = 0;
	for (const char *s = offers(ctx) + strspn(offers(ctx), " "); *s != '\0'; k++) {
		size_t len = strcspn(s, " ");
		if (k > 0)
			buf_adds(&b, ",");
		gj_quote(&b, s, len);
		s += len;
		s += strspn(s, " ");
	}
	const struct user *u = store_lookup(ctx->store, c->user);
	buf_adds(&b, "]");
	if (u != NULL && !(ctx->session_outside != NULL && ctx->session_outside(ctx, c->token)))
		web_policy_dates(&b, ctx->store, u, false);
	buf_addf(&b, ",\"ports\":%d,\"role\":", ctx->nhubs);
	jstr(&b, role_of(ctx, c->user));
	buf_adds(&b, ",\"user\":");
	jstr(&b, c->user);
	buf_adds(&b, "}");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* strconv.ParseUint(s, 10, 64): decimal digits only, in range. */
static bool parse_u64(const char *s, uint64_t *out)
{
	uint64_t v = 0;
	if (*s == '\0')
		return false;
	for (; *s != '\0'; s++) {
		if (*s < '0' || *s > '9')
			return false;
		unsigned d = (unsigned)(*s - '0');
		if (v > (UINT64_MAX - d) / 10)
			return false;
		v = v * 10 + d;
	}
	*out = v;
	return true;
}

static void disconnect(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	int n = c->port; /* manage's checks have made it a port this user manages */
	uint64_t id;
	if (c->seg[0] == NULL || !parse_u64(c->seg[0], &id)) {
		web_fail(c, 404, "no such session");
		return;
	}
	struct hub *h = web_hub(ctx, n);
	struct hub_presence who[HUB_MAX_CLIENTS];
	int nwho = hub_list(h, who);
	char user[64] = "", via[64] = "", called[SYSLABEL_LEN];
	for (int k = 0; k < nwho; k++)
		if (who[k].id == id) {
			snprintf(user, sizeof user, "%s", who[k].user);
			snprintf(via, sizeof via, "%s", who[k].via);
		}
	if (id > UINT_MAX || hub_disconnect(h, (unsigned)id, c->user) != 0) {
		web_fail(c, 404, HUB_ERR_NO_SESSION);
		return;
	}
	audit_ended(ctx->audit, n, c->user, c->addr, user, "disconnected %s (%s) from %s", user, via,
		    sys_called(n, called));
	web_reply_port(c, n);
}

/* ---- the status line ---- */

void web_uptime_text(long long sec, char out[48])
{
	long long d = sec / 86400, h = sec % 86400 / 3600, m = sec % 3600 / 60;
	if (d > 0)
		snprintf(out, 48, "%lldd %lldh", d, h);
	else if (h > 0)
		snprintf(out, 48, "%lldh %lldm", h, m);
	else
		snprintf(out, 48, "%lldm", m);
}

/* A file of the system's (under ctx->sys_root), whole; NULL if it cannot be read (Go's
 * os.ReadFile, whose error the status ignores). The caller frees it. */
static char *sys_read(const struct webd_ctx *ctx, const char *rel)
{
	char path[PATH_MAX];
	const char *root = ctx->sys_root != NULL && ctx->sys_root[0] != '\0' ? ctx->sys_root : "/";
	safefile_join(path, sizeof path, root, rel);
	char *data = NULL;
	size_t len;
	if (safefile_read(path, 65536, &data, &len, NULL, 0) != 0)
		return NULL;
	return data;
}

#define BLANKS " \t\n\v\f\r"

/* s with the blanks at either end taken off, in place (Go's strings.TrimSpace, ASCII). */
static char *trim(char *s)
{
	s += strspn(s, BLANKS);
	size_t n = strlen(s);
	while (n > 0 && strchr(BLANKS, s[n - 1]) != NULL)
		s[--n] = '\0';
	return s;
}

/* A float64 as Go's encoding/json writes m / 1000 (at most three decimals, no trailing
 * zeros). */
static void milli(struct buf *b, int m)
{
	char t[48];
	snprintf(t, sizeof t, "%.3f", (double)m / 1000);
	size_t n = strlen(t);
	while (n > 0 && t[n - 1] == '0')
		n--;
	if (n > 0 && t[n - 1] == '.')
		n--;
	t[n] = '\0';
	buf_adds(b, strcmp(t, "-0") == 0 ? "0" : t);
}

static void status(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	struct buf b = {0};
	const char *sep = "";
	buf_adds(&b, "{");
	if (offered(ctx, "bank")) {
		int bank = 2;
		char *cmd = sys_read(ctx, "proc/cmdline"), *save = NULL;
		for (char *w = cmd != NULL ? strtok_r(cmd, BLANKS, &save) : NULL; w != NULL;
		     w = strtok_r(NULL, BLANKS, &save))
			if (strcmp(w, "x15.bank=1") == 0)
				bank = 1;
		free(cmd);
		buf_addf(&b, "%s\"bank\":%d", sep, bank);
		sep = ",";
	}
	if (offered(ctx, "logcard") && ctx->logs_dir != NULL && ctx->logs_dir[0] != '\0') {
		struct statfs fs;
		if (statfs(ctx->logs_dir, &fs) == 0 && fs.f_blocks > 0) {
			buf_addf(&b, "%s\"logcard\":{\"free_mb\":%lld,\"free_pct\":%d}", sep,
				 (long long)((int64_t)fs.f_bavail * (int64_t)fs.f_bsize >> 20),
				 (int)((uint64_t)fs.f_bavail * 100 / (uint64_t)fs.f_blocks));
			sep = ",";
		}
	}
	char *mem = sys_read(ctx, "proc/meminfo"), *lsave = NULL;
	long long total = 0, avail = 0;
	for (char *line = mem != NULL ? strtok_r(mem, "\n", &lsave) : NULL; line != NULL;
	     line = strtok_r(NULL, "\n", &lsave)) {
		char *fsave = NULL, *key = strtok_r(line, BLANKS, &fsave);
		char *val = key != NULL ? strtok_r(NULL, BLANKS, &fsave) : NULL;
		int v = 0;
		if (val == NULL)
			continue;
		if (go_atoi(val, &v) != 0)
			v = 0; /* Go: n, _ := strconv.Atoi */
		if (strcmp(key, "MemTotal:") == 0)
			total = v;
		else if (strcmp(key, "MemAvailable:") == 0)
			avail = v;
	}
	free(mem);
	if (total > 0) {
		buf_addf(&b, "%s\"mem_used_pct\":%lld", sep, (total - avail) * 100 / total);
		sep = ",";
	}
	/* The unit's own words for the line (root's scripts write them, one a line, in RAM):
	 * which image runs, where the settings are, the internal drive. */
	char *notes = offered(ctx, "notes") ? sys_read(ctx, "run/con-ng/status-notes") : NULL, *nsave = NULL;
	int nnotes = 0;
	for (char *l = notes != NULL ? strtok_r(notes, "\n", &nsave) : NULL; l != NULL && nnotes < 8;
	     l = strtok_r(NULL, "\n", &nsave)) {
		if (strlen(l) > 120)
			l[120] = '\0';
		buf_adds(&b, nnotes++ > 0 ? "," : sep);
		if (nnotes == 1)
			buf_adds(&b, "\"notes\":[");
		jstr(&b, l);
	}
	if (nnotes > 0) {
		buf_adds(&b, "]");
		sep = ",";
	}
	free(notes);
	if (offered(ctx, "temperature")) {
		char pat[PATH_MAX];
		const char *root = ctx->sys_root != NULL && ctx->sys_root[0] != '\0' ? ctx->sys_root : "/";
		safefile_join(pat, sizeof pat, root, "sys/class/hwmon/hwmon*");
		glob_t g;
		bool have = false;
		int temp = 0;
		if (glob(pat, 0, NULL, &g) == 0) {
			for (size_t k = 0; k < g.gl_pathc; k++) {
				const char *base = strrchr(g.gl_pathv[k], '/') + 1;
				char rel[PATH_MAX];
				snprintf(rel, sizeof rel, "sys/class/hwmon/%s/name", base);
				char *name = sys_read(ctx, rel);
				bool ours = name != NULL && strcmp(trim(name), "ad7414") == 0;
				free(name);
				if (!ours)
					continue;
				snprintf(rel, sizeof rel, "sys/class/hwmon/%s/temp1_input", base);
				char *t = sys_read(ctx, rel);
				int m;
				if (t != NULL && go_atoi(trim(t), &m) == 0) {
					temp = m; /* the last such sensor's, as Go's loop */
					have = true;
				}
				free(t);
			}
			globfree(&g);
		}
		if (have) {
			buf_addf(&b, "%s\"temp_c\":", sep);
			milli(&b, temp);
			sep = ",";
		}
	}
	if (ctx->ups != NULL) {
		struct buf u = {0};
		if (upsmgr_status(ctx->ups, &u)) {
			buf_addf(&b, "%s\"ups\":%s", sep, buf_str(&u));
			sep = ",";
		}
		b.oom = b.oom || u.oom;
		buf_free(&u);
	}
	if (web_power_start_json(ctx, &b, sep))
		sep = ",";
	char *up = sys_read(ctx, "proc/uptime"), *usave = NULL;
	char *first = up != NULL ? strtok_r(up, BLANKS, &usave) : NULL;
	if (first != NULL) {
		char *end;
		errno = 0;
		double sec = strtod(first, &end); /* strconv.ParseFloat */
		if (*end == '\0' && errno == 0 && sec > -9.2e18 && sec < 9.2e18) {
			char t[48];
			web_uptime_text((long long)sec, t);
			buf_addf(&b, "%s\"uptime\":\"%s\"", sep, t);
		}
	}
	free(up);
	buf_adds(&b, "}");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- the routes ---- */

const struct web_route web_ports_routes[] = {
	{"GET", "/{$}", WRAP_PAGE, false, 0, ports_page, 0},
	{"GET", "/port/{n}", WRAP_PAGE, false, 0, port_page, 0},
	{"GET", "/api/ports", WRAP_API, false, 0, ports_json, 0},
	{"PUT", "/api/ports/{n}", WRAP_API, false, WEB_SETTINGS_ROUTE_MAX, put_port, 0},
	{"GET", "/api/me", WRAP_API, false, 0, me, 0},
	{"POST", "/api/ports/{n}/sessions/{id}/disconnect", WRAP_MANAGE, false, 0, disconnect, 0},
	{"GET", "/api/status", WRAP_API, false, 0, status, 0},
};
const int web_ports_nroutes = (int)(sizeof web_ports_routes / sizeof web_ports_routes[0]);
