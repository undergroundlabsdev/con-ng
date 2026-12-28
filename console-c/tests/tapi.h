/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tapi.h: the settings routes' tests' rig (network, crypto): webd on a socket in the test's
 * directory with the login, ports, administrators', network and crypto routes, the real
 * store, sessions and audit log, the Opengear's offers, the network files in the test's
 * directory and /proc/uptime from it; and the replay of a Go-made step file (net.txt,
 * crypto.txt: tools/opengear/fixture-gen/web apiRun). Include it after t.h, tfix.h (with
 * TFIX_DIR "web") and tweb.h.
 *
 * The store is the generator's adminStore: admin (administrator), bob (every port), mia
 * (must change the password). Sessions are started directly.
 */
#ifndef CONSOLE_C_TESTS_TAPI_H
#define CONSOLE_C_TESTS_TAPI_H

#include <ifaddrs.h>
#include <sys/stat.h>
#include <sys/time.h>

#include "alerts.h"
#include "audit.h"
#include "hub.h"
#include "loop.h"
#include "portcfg.h"
#include "portmgr.h"
#include "session.h"
#include "users.h"
#include "webd.h"
#include "aaa.h"
#include "web_aaa.h"
#include "tags.h"
#include "web_admin.h"
#include "web_alerts.h"
#include "web_crypto.h"
#include "web_login.h"
#include "web_mship.h"
#include "web_net.h"
#include "web_panel.h"
#include "web_ports.h"
#include "web_power.h"
#include "web_proxy.h"
#include "web_recovery.h"
#include "web_update.h"
#include "web_settings.h"
#include "web_snapshots.h"
#include "web_tags.h"
#include "web_systems.h"
#include "web_usb.h"

#define TAPI_NHUBS 6
#define TAPI_HOST "con-ng.example"
#define TAPI_ORIGIN "Origin: https://" TAPI_HOST "\r\n"
#define TAPI_XFF "X-Forwarded-For: 203.0.113.5, 192.0.2.7\r\n"
#define TAPI_OFFERS "aaa accept-ra alerts backup crypto devices dhcp-server erase-button findspeed mothership mship-systems net-both network notes ntp-default panel recovery-tftp"

/* The folder of the outside password check's helpers (aaa.h), when a test has one; NULL:
 * $CON_AAA, make check's. */
static const char *tapi_helpers;

/* What the test's ifaddrs_get gives (NULL: no address at all). */
static struct ifaddrs *tapi_addrs;

T_FN int tapi_get(struct ifaddrs **all)
{
	*all = tapi_addrs;
	return 0;
}

T_FN void tapi_put(struct ifaddrs *all)
{
	(void)all; /* the test's own */
}

T_FN const char *tapi_templates(void)
{
	const char *d = getenv("T_TEMPLATES");
	return d != NULL && *d != '\0' ? d : "../console/internal/web/templates";
}

T_FN time_t tapi_audit_now(void *arg)
{
	(void)arg;
	return (time_t)1796289300;
}

struct tapi {
	struct loop *l;
	struct store st;
	struct audit *audit;
	struct hub *hubs[TAPI_NHUBS];
	struct portmgr pm;
	struct webd_ctx ctx;
	struct web_route routes[120];
	struct tweb w;
	char dir[2048], sock[2200], auditlog[2200], trial[2200], good[2200], sys[2200];
	char recusage[2200], recdir[2200]; /* the recovery store's, not there */
	char trial_id[64]; /* the last accepted PUT /api/network's */
	char kept_id[64];  /* the last one kept at once */
	void (*wait)(struct tapi *r); /* a "wait" step (systems.txt); then times are masked, and */
	char base[17];                /* {BASE} is the last answer's "base" */
};

T_FN void tapi_user(struct tapi *r, const char *name, const char *pw, const char *role, bool must)
{
	char err[256] = "";
	if (!CHECK(store_create(&r->st, name, pw, role, NULL, 0, NULL, 0, must, err, sizeof err) == 0))
		fprintf(stderr, "store_create %s: %s\n", name, err);
}

T_FN int tapi_up(struct tapi *r)
{
	memset(r, 0, sizeof *r);
	tapi_addrs = NULL;
	r->l = loop_new(NULL);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->dir, sizeof r->dir, "%s", d);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", d);
	snprintf(r->auditlog, sizeof r->auditlog, "%s/audit.log", d);
	snprintf(r->trial, sizeof r->trial, "%s/net-trial", d);
	snprintf(r->good, sizeof r->good, "%s/network.good.json", d);
	snprintf(r->sys, sizeof r->sys, "%s/sys", d);
	snprintf(r->recusage, sizeof r->recusage, "%s/recovery-usage", d);
	snprintf(r->recdir, sizeof r->recdir, "%s/recovery-files", d);
	char p[2400];
	snprintf(p, sizeof p, "%s/sys/proc", d);
	mkdir(r->sys, 0700);
	mkdir(p, 0700);
	snprintf(p, sizeof p, "%s/sys/proc/uptime", d);
	put(p, "12345.67 4567.89\n", 17, 0644);
	static const struct store_opts slc = {.root_is_user = false};
	char err[512] = "";
	snprintf(p, sizeof p, "%s/users.json", d);
	if (store_open(&r->st, p, &slc, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	r->audit = audit_open(r->auditlog, AUDIT_CAP);
	if (r->audit == NULL)
		return -1;
	audit_set_clock(r->audit, tapi_audit_now, NULL);
	r->pm.n = TAPI_NHUBS;
	r->pm.alerts = alerts_start(r->l, TAPI_NHUBS, NULL);
	if (r->pm.alerts == NULL)
		return -1;
	struct hub_hooks hooks;
	alerts_hub_hooks(r->pm.alerts, NULL, &hooks);
	for (int i = 0; i < TAPI_NHUBS; i++) {
		portcfg_default(&r->pm.cfg[i]);
		char dev[2300];
		snprintf(dev, sizeof dev, "%s/ttyM%d", d, i);
		r->hubs[i] = hub_new(r->l, i + 1, dev, &r->pm.cfg[i], &hooks);
		if (r->hubs[i] == NULL)
			return -1;
	}
	snprintf(r->pm.path, sizeof r->pm.path, "%s/ports.json", d);
	r->pm.hubs = r->hubs;
	r->pm.nhubs = TAPI_NHUBS;
	int n = 0;
	const struct {
		const struct web_route *r;
		int n;
	} parts[] = {
		{web_login_routes, web_login_nroutes}, {web_ports_routes, web_ports_nroutes},
		{web_admin_routes, web_admin_nroutes}, {web_net_routes, web_net_nroutes},
		{web_aaa_routes, web_aaa_nroutes},
		{web_crypto_routes, web_crypto_nroutes},
		{web_panel_routes, web_panel_nroutes}, {web_settings_routes, web_settings_nroutes},
		{web_alerts_routes, web_alerts_nroutes}, {web_tags_routes, web_tags_nroutes},
		{web_mship_routes, web_mship_nroutes},
		{web_systems_routes, web_systems_nroutes},
		{web_usb_routes, web_usb_nroutes},
		{web_proxy_routes, web_proxy_nroutes},
		{web_recovery_routes, web_recovery_nroutes},
		{web_update_routes, web_update_nroutes},
		{web_power_routes, web_power_nroutes},
		{web_snapshots_routes, web_snapshots_nroutes},
	};
	for (size_t k = 0; k < sizeof parts / sizeof parts[0]; k++)
		for (int i = 0; i < parts[k].n; i++)
			r->routes[n++] = parts[k].r[i];
	r->ctx = (struct webd_ctx){.routes = r->routes,
				   .nroutes = n,
				   .store = &r->st,
				   .hubs = r->hubs,
				   .nhubs = TAPI_NHUBS,
				   .audit = r->audit,
				   .state_dir = r->dir,
				   .template_dir = tapi_templates(),
				   .ports = &r->pm,
				   .offers = TAPI_OFFERS,
				   .net_trial = r->trial,
				   .net_good = r->good,
				   .ifaddrs_get = tapi_get,
				   .ifaddrs_free = tapi_put,
				   .sys_root = r->sys,
				   .recovery_usage = r->recusage,
				   .recovery_dir = r->recdir,
				   .update_run = r->dir,
				   .host = "unit-7"};
	r->ctx.aaa = aaa_new(r->l, r->dir, tapi_helpers != NULL ? tapi_helpers : getenv("CON_AAA"), NULL);
	r->ctx.crypto.every_ms = -1; /* the file looked at again at each request, as Go's Live(0) */
	if (web_open(&r->ctx, r->l, err, sizeof err) != 0) {
		fprintf(stderr, "web_open: %s\n", err);
		return -1;
	}
	tg_ctx = &r->ctx;

	if (webd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "webd_listen: %s\n", err);
		return -1;
	}
	r->w = (struct tweb){r->l, r->sock};
	tapi_user(r, "admin", "the right password", "admin", false);
	tapi_user(r, "bob", "bob's password", "user", false);
	tapi_user(r, "mia", "mia's password", "user", true);
	return 0;
}

T_FN void tapi_down(struct tapi *r)
{
	web_close(&r->ctx);
	aaa_free(r->ctx.aaa);
	for (int i = 0; i < TAPI_NHUBS; i++)
		hub_free(r->hubs[i]);
	alerts_stop(r->pm.alerts);
	portcfg_free(r->pm.cfg, r->pm.n);
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
}

/* A session of user's (its token, one of the last four calls'). */
T_FN const char *tapi_login(struct tapi *r, const char *user)
{
	static char tok[4][SESSION_TOKEN_LEN + 1];
	static int next;
	char *t = tok[next++ % 4];
	const struct user *u = store_lookup(&r->st, user);
	t[0] = '\0';
	char stamp[USERS_STAMP_LEN];
	if (CHECK(u != NULL)) {
		users_stamp(u, stamp);
		CHECK(sessions_start(r->ctx.sessions, user, stamp, web_mono_s(&r->ctx), t) == 0);
	}
	return t;
}

/* METHOD path as user (NULL: no session), origin "ok", "bad" or NULL, body (NULL: none). */
T_FN void tapi_ask_n(struct tapi *r, const char *method, const char *path, const char *user,
		     const char *origin, const char *body, size_t blen, struct resp *p)
{
	struct buf req = {0};
	buf_addf(&req, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\n", method, path);
	if (user != NULL)
		buf_addf(&req, "Cookie: " WEB_COOKIE "=%s\r\n", tapi_login(r, user));
	if (origin != NULL && strcmp(origin, "ok") == 0)
		buf_adds(&req, TAPI_ORIGIN);
	else if (origin != NULL && strcmp(origin, "bad") == 0)
		buf_adds(&req, "Origin: https://elsewhere.example\r\n");
	buf_adds(&req, TAPI_XFF);
	if (body != NULL)
		buf_addf(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n", blen);
	buf_adds(&req, "Connection: close\r\n\r\n");
	if (body != NULL)
		buf_add(&req, body, blen);
	REQUIRE(!req.oom);
	tweb_exchange(&r->w, req.p, req.len, p);
	buf_free(&req);
}

T_FN void tapi_ask(struct tapi *r, const char *method, const char *path, const char *user,
		   const char *origin, const char *body, struct resp *p)
{
	tapi_ask_n(r, method, path, user, origin, body, body != NULL ? strlen(body) : 0, p);
}

T_FN const char *tapi_body(const struct resp *p)
{
	static char out[128 * 1024]; /* (the console page is over 70 KB) */
	snprintf(out, sizeof out, "%.*s", (int)p->body_len, p->body);
	return out;
}

/* s with every from replaced by to, malloc'd. */
T_FN char *tapi_replace(const char *s, size_t len, const char *from, const char *to, size_t *outlen)
{
	struct buf b = {0};
	size_t fl = strlen(from);
	for (size_t i = 0; i < len;) {
		if (fl > 0 && i + fl <= len && memcmp(s + i, from, fl) == 0) {
			buf_adds(&b, to);
			i += fl;
		} else {
			buf_add(&b, s + i, 1);
			i++;
		}
	}
	char *out = malloc(b.len + 1);
	if (out != NULL) {
		if (b.len > 0)
			memcpy(out, b.p, b.len);
		out[b.len] = '\0';
	}
	if (outlen != NULL)
		*outlen = b.len;
	buf_free(&b);
	return out;
}

/* What the generator masks: the state directory as STATE, the trial id as TRIALID. */
T_FN char *tapi_mask(struct tapi *r, const char *s, size_t len)
{
	size_t n;
	char *a = tapi_replace(s, len, r->dir, "STATE", &n);
	if (r->wait != NULL && a != NULL) { /* a time in RFC 3339 is TIME, a system's id in its file ID */
		char *to = a;
		for (char *p = a; *p != '\0';) {
			size_t t = strspn(p, "0123456789-") == 10 && p[10] == 'T' ? 11 + strspn(p + 11, "0123456789:.") : 0;
			if (t >= 19 && p[t] == 'Z') {
				memcpy(to, "TIME", 4);
				to += 4;
				p += t + 1;
			} else if (strncmp(p, "\"id\": \"", 7) == 0 && strspn(p + 7, "0123456789abcdef") == 32 && p[39] == '"') {
				memcpy(to, "\"id\": \"ID\"", 10);
				to += 10;
				p += 40;
			} else {
				*to++ = *p++;
			}
		}
		*to = '\0';
		n = (size_t)(to - a);
	}
	if (r->trial_id[0] == '\0')
		return a;
	char *b = tapi_replace(a, n, r->trial_id, "TRIALID", &n);
	free(a);
	if (r->kept_id[0] == '\0' || b == NULL)
		return b;
	a = tapi_replace(b, n, r->kept_id, "KEPTID", NULL);
	free(b);
	return a;
}

/* {TRIAL} as this side's trial id ("-" before any). */
T_FN char *tapi_sub(struct tapi *r, const char *s, size_t len, size_t *outlen)
{
	size_t n;
	char *a = tapi_replace(s, len, "{TRIAL}", r->trial_id[0] != '\0' ? r->trial_id : "-", &n);
	if (r->wait == NULL || a == NULL) {
		if (outlen != NULL)
			*outlen = n;
		return a;
	}
	char *b = tapi_replace(a, n, "{BASE}", r->base, outlen);
	free(a);
	return b;
}

T_FN char *tapi_audit_text(struct tapi *r)
{
	char *s = slurp(r->auditlog, NULL);
	return s != NULL ? s : strdup("");
}

/* The lines after before in after, each without its stamp, joined by a newline. */
T_FN void tapi_added(const char *before, const char *after, struct buf *out)
{
	const char *s = after + strlen(before);
	bool first = true;
	while (*s != '\0') {
		size_t n = strcspn(s, "\n");
		if (n > 20) {
			if (!first)
				buf_adds(out, "\n");
			buf_add(out, s + 20, n - 20);
			first = false;
		}
		s += n + (s[n] == '\n');
	}
}

/* The stored databases read again if they have changed, as Go reads them in the request (here
 * a thread does, tags.h). */
T_FN void tapi_tags(struct tapi *r)
{
	tags_settle(r->ctx.tags); /* what an earlier look began */
	(void)tags_get(r->ctx.tags);
	tags_settle(r->ctx.tags);
	(void)tags_get(r->ctx.tags);
}

/* A database's file, its time never an earlier one's (two of one size, written within the
 * file system's clock tick, look the same: con-uplink's are seconds apart). */
T_FN void tapi_put_db(const char *path, const char *data, size_t len)
{
	static int n;
	put(path, data, len, 0600);
	n++;
	struct timeval tv[2] = {{1796289300 + n, 0}, {1796289300 + n, 0}};
	CHECK(utimes(path, tv) == 0);
}

/* Replay the step file name (apiRun's lines) on r; the ipnet lines are skipped. *asks: the
 * number of requests. */
T_FN void tapi_replay(struct tapi *r, const char *name, int *asks_out)
{
	*asks_out = 0;
	FILE *fx = fopen(fixture(name), "r");
	REQUIRE(fx != NULL);
	static char line[200000];
	static struct resp p;
	int asks = 0, lineno = 0;
	while (fgets(line, sizeof line, fx) != NULL) {
		lineno++;
		line[strcspn(line, "\n")] = '\0';
		char *f[10];
		int nf = 0;
		for (char *save = NULL, *t = strtok_r(line, " ", &save); t != NULL && nf < 10;
		     t = strtok_r(NULL, " ", &save))
			f[nf++] = t;
		REQUIRE(nf >= 2);
		char path[4096];
		if (nf >= 2 && strcmp(f[0], "ask") != 0 && strcmp(f[0], "ipnet") != 0)
			snprintf(path, sizeof path, "%s/%s", r->dir, f[1]);
		if (strcmp(f[0], "file") == 0) {
			REQUIRE(nf == 3);
			size_t n;
			char *raw = unhex_alloc(f[2], &n);
			REQUIRE(raw != NULL);
			size_t m;
			char *c = tapi_sub(r, raw, n, &m);
			if (strncmp(f[1], "mothership-", 11) == 0)
				tapi_put_db(path, c, m);
			else
				put(path, c, m, 0600);
			free(raw);
			free(c);
		} else if (strcmp(f[0], "rm") == 0) {
			unlink(path);
		} else if (strcmp(f[0], "age") == 0) {
			REQUIRE(nf == 3);
			struct timeval tv[2];
			gettimeofday(&tv[0], NULL);
			tv[0].tv_sec -= atoi(f[2]);
			tv[1] = tv[0];
			CHECK(utimes(path, tv) == 0);
		} else if (strcmp(f[0], "saved") == 0) {
			REQUIRE(nf == 3);
			size_t n = 0;
			char *got = slurp(path, &n);
			char *want = unhex_alloc(f[2], NULL);
			REQUIRE(want != NULL);
			if (strcmp(f[2], "-") == 0) {
				if (!CHECK(got == NULL))
					fprintf(stderr, "  line %d: %s is there\n", lineno, f[1]);
			} else if (CHECK(got != NULL)) {
				char *m = tapi_mask(r, got, n);
				if (!CHECK_STR(m, want))
					fprintf(stderr, "  line %d: saved %s\n", lineno, f[1]);
				free(m);
			}
			free(got);
			free(want);
		} else if (strcmp(f[0], "ask") == 0) {
			REQUIRE(nf == 10);
			const char *who = f[1], *method = f[2], *upath = f[3], *origin = f[4];
			size_t blen = 0, sl = 0;
			char *raw = strcmp(f[5], "-") == 0 ? NULL : unhex_alloc(f[5], &blen);
			char *body = raw != NULL ? tapi_sub(r, raw, blen, &sl) : NULL;
			int status = atoi(f[6]);
			char *ctype = unhex_alloc(f[7], NULL), *want = unhex_alloc(f[8], NULL);
			char *audit_want = unhex_alloc(f[9], NULL);
			REQUIRE(ctype != NULL && want != NULL && audit_want != NULL);
			tapi_tags(r);
			char *before = tapi_audit_text(r);
			tapi_ask_n(r, method, upath, strcmp(who, "-") == 0 ? NULL : who,
				   strcmp(origin, "-") == 0 ? NULL : origin, body, sl, &p);
			char *after = tapi_audit_text(r);
			if (strcmp(method, "PUT") == 0 && strcmp(upath, "/api/network") == 0 &&
			    p.status == 200) {
				const char *t = strstr(tapi_body(&p), "\"trial_id\":\"");
				bool kept = t == NULL && (t = strstr(tapi_body(&p), "\"trial\":\"")) != NULL;
				if (CHECK(t != NULL))
					snprintf(r->trial_id, sizeof r->trial_id, "%.16s", t + (kept ? 9 : 12));
				if (kept) { /* root's part, at once, as the fixture's maker does it */
					char f1[4200], id[80];
					size_t n = 0;
					snprintf(f1, sizeof f1, "%s/network.json", r->dir);
					char *b = slurp(f1, &n);
					REQUIRE(b != NULL);
					snprintf(f1, sizeof f1, "%s/network.good.json", r->dir);
					put(f1, b, n, 0600);
					free(b);
					snprintf(f1, sizeof f1, "%s/net-taken", r->dir);
					snprintf(id, sizeof id, "%s\n", r->trial_id);
					put(f1, id, strlen(id), 0600);
					snprintf(r->kept_id, sizeof r->kept_id, "%s", r->trial_id);
				}
			}
			const char *base = strstr(tapi_body(&p), "\"base\":\"");
			if (base != NULL)
				snprintf(r->base, sizeof r->base, "%.16s", base + 8);
			struct buf added = {0};
			tapi_added(before, after, &added);
			char *got = tapi_mask(r, p.body, p.body_len);
			char *got_audit = tapi_mask(r, added.len ? added.p : "", added.len);
			bool ok = CHECK_INT(p.status, status);
			const char *ct = hval(&p, "Content-Type");
			ok &= CHECK_STR(ct != NULL ? ct : "", ctype);
			if (strcmp(method, "HEAD") != 0)
				ok &= CHECK_STR(got, want);
			ok &= CHECK_STR(got_audit, audit_want);
			if (!ok)
				fprintf(stderr, "  line %d: %s %s %s %.300s\n", lineno, who, method, upath,
					body != NULL ? body : "-");
			buf_free(&added);
			free(got);
			free(got_audit);
			free(before);
			free(after);
			free(raw);
			free(body);
			free(ctype);
			free(want);
			free(audit_want);
			asks++;
		} else if (strcmp(f[0], "wait") == 0) {
			REQUIRE(r->wait != NULL);
			r->wait(r);
		} else if (strcmp(f[0], "ipnet") != 0 && strcmp(f[0], "sshd") != 0) {
			CHECK(!"a step of an unknown kind");
		}
	}
	fclose(fx);
	*asks_out = asks;
}

#endif
