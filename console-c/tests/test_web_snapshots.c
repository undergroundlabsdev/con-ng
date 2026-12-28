/* SPDX-License-Identifier: GPL-2.0-only */
/* web_snapshots: Go's snapshots_test.go, with port 2 on a pty. */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include "tapi.h"

#include "snapshot.h"

static struct tapi r;
static struct resp p;
static struct tpty pty;
static struct snapshots *k;

static uint64_t pos(void *arg, int port)
{
	(void)arg;
	const struct hub *h = snapshot_hub(k, port);
	return h != NULL ? hub_pos(h) : 0;
}

static void found(void *arg, int port, uint64_t line, const char *text, size_t len)
{
	(void)arg;
	snapshot_alert(k, port, line, text, len);
}

static void on_ack(void *arg, int port, const char *by, int count)
{
	(void)arg;
	(void)by;
	(void)count;
	snapshot_seen(k, port);
}

static int up(bool on)
{
	char link[2300], run[2300], err[256];
	if (tapi_up(&r) != 0 || tpty_open(&pty) != 0)
		return -1;
	snprintf(link, sizeof link, "%s/ttyM1", r.dir);
	if (symlink(pty.path, link) != 0)
		return -1;
	for (int i = 0; i < 1000 && hub_device_fd(r.hubs[1]) < 0; i++)
		loop_once(r.l, 5);
	if (on) {
		snprintf(run, sizeof run, "%s/run", r.dir);
		mkdir(run, 0700);
		struct snapshot_opts o = {.l = r.l, .nports = TAPI_NHUBS, .run = run, .every_ms = 20};
		snapcfg_default(&o.cfg);
		if ((k = snapshot_new(&o)) == NULL)
			return -1;
		r.pm.snaps = r.ctx.snaps = k;
		for (int n = 1; n <= TAPI_NHUBS; n++)
			portmgr_snapshots(&r.pm, n);
		snapshot_start(k);
		/* alerts that know of them, in place of tapi's */
		struct alerts_opts ao = {.pos = pos, .found = found, .on_ack = on_ack};
		struct alerts *a = alerts_start(r.l, TAPI_NHUBS, &ao);
		struct hub_hooks hooks;
		alerts_hub_hooks(a, NULL, &hooks);
		for (int i = 0; i < TAPI_NHUBS; i++)
			hub_set_hooks(r.hubs[i], &hooks);
		alerts_stop(r.pm.alerts);
		r.pm.alerts = a;
	}
	static const int three[] = {3}, two[] = {2};
	if (store_create(&r.st, "ben", "ben's password", "user", three, 1, NULL, 0, false, err, sizeof err) != 0 ||
	    store_create(&r.st, "amy", "amy's password", "user", two, 1, NULL, 0, false, err, sizeof err) != 0)
		return -1;
	return hub_device_fd(r.hubs[1]) >= 0 ? 0 : -1;
}

static void down(void)
{
	alerts_unplace(r.pm.alerts);
	web_close(&r.ctx);
	snapshot_end(k, 5000);
	snapshot_free(k);
	r.ctx.snaps = NULL;
	/* the rest of tapi_down */
	aaa_free(r.ctx.aaa);
	for (int i = 0; i < TAPI_NHUBS; i++)
		hub_free(r.hubs[i]);
	alerts_stop(r.pm.alerts);
	portcfg_free(r.pm.cfg, r.pm.n);
	audit_close(r.audit);
	store_close(&r.st);
	loop_free(r.l);
	tpty_close(&pty);
	k = NULL;
}

static bool has(const char *s)
{
	bool ok = strstr(tapi_body(&p), s) != NULL;
	if (!ok)
		fprintf(stderr, "no %s in %d %.600s\n", s, p.status, tapi_body(&p));
	return ok;
}

static int get(const char *path, const char *user)
{
	tapi_ask(&r, "GET", path, user, NULL, NULL, &p);
	return p.status;
}

static int send_(const char *method, const char *path, const char *user, const char *body)
{
	tapi_ask(&r, method, path, user, "ok", body, &p);
	return p.status;
}

/* Port 2's part of the ports' list. */
static const char *port2(void)
{
	get("/api/ports", "admin");
	const char *s = strstr(tapi_body(&p), "\"n\":2,");
	return s != NULL && strstr(s, "\"alert\":") != NULL ? strstr(s, "\"alert\":") : "";
}

TEST(none_kept)
{
	REQUIRE(up(false) == 0);
	CHECK_INT(get("/api/snapshots", "admin"), 404);
	CHECK(has("{\"error\":\"this unit keeps no alert snapshots\"}"));
	CHECK_INT(get("/api/automation", "admin"), 404);
	CHECK_INT(send_("PUT", "/api/automation", "admin", "{}"), 404);
	down();
}

TEST(api)
{
	char id[SNAPSHOT_ID_LEN] = "", one[200], path[300];
	REQUIRE(up(true) == 0);
	CHECK_INT(send_("PUT", "/api/ports/2", "admin",
			"{\"name\":\"sw\",\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"alerts\":[\"<b>panic\"]}"), 200);
	static const char text[] = "\r\n<b>panic</b>\r\n";
	CHECK(write(pty.m, text, strlen(text)) > 0);
	for (int i = 0; i < 2000 && id[0] == '\0'; i++) {
		const char *a = port2();
		if (strstr(a, "\"snapshot\":\"none\"") != NULL)
			CHECK(strstr(a, "\"why\":\"it is not written yet\"") != NULL);
		else if (sscanf(strstr(a, "\"snapshot\":") != NULL ? strstr(a, "\"snapshot\":") : "", "\"snapshot\":\"%31[^\"]", id) == 1)
			CHECK(snapshot_id_ok(id));
		loop_once(r.l, 5);
	}
	REQUIRE(id[0] != '\0');
	snprintf(one, sizeof one, "/api/ports/2/snapshots/%s", id);
	CHECK_INT(get("/api/snapshots", "admin"), 200);
	CHECK(has("{\"reading\":false,\"slow\":false,\"snapshots\":[{\"id\":\""));
	CHECK(has(id));
	CHECK(has("\"port\":2,\"at\":\"") && has("\"alert\":\"the device sent: \\u003cb\\u003epanic\\u003c/b\\u003e\"") && has("\"running\":true,\"memory\":true}]}"));
	CHECK_INT(get(one, "admin"), 200);
	CHECK(strncmp(tapi_body(&p), "con-ng snapshot ", 16) == 0);
	CHECK(has("<b>panic</b>") && has("port:      port 2 (sw), 9600 8N1\n"));
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	CHECK_STR(hval(&p, "X-Content-Type-Options"), "nosniff");
	CHECK(hval(&p, "Content-Disposition") == NULL);
	for (int i = 0; i < 5; i++) { /* the readers' places are given back */
		snprintf(path, sizeof path, "%s?download=1", one);
		CHECK_INT(get(path, "admin"), 200);
	}
	snprintf(path, sizeof path, "attachment; filename=\"unit-7-port-02-%s.txt\"", id);
	CHECK_STR(hval(&p, "Content-Disposition"), path);
	CHECK_INT(send_("DELETE", one, "admin", NULL), 409);
	CHECK(has("it is still being recorded"));
	static const char *const none[] = {"/api/ports/3/snapshots/%s", "/api/ports/2/snapshots/999999-0eba2a57", "/api/ports/2/snapshots/..%%2fx", "/api/ports/2/snapshots/%s.part",
					   "/api/ports/77/snapshots/%s"};
	for (size_t i = 0; i < sizeof none / sizeof none[0]; i++) {
		snprintf(path, sizeof path, none[i], id);
		CHECK_INT(get(path, "admin"), 404);
	}
	/* rights: ben has port 3, amy uses port 2 */
	CHECK_INT(get(one, "ben"), 403);
	CHECK_INT(get("/api/snapshots", "ben"), 200);
	CHECK(has("\"snapshots\":[]}"));
	CHECK_INT(get("/api/automation", "ben"), 403);
	CHECK_INT(send_("PUT", "/api/automation", "ben", "{\"snapshots\":{\"on\":false}}"), 403);
	CHECK_INT(get(one, NULL), 401);
	CHECK_INT(get("/api/snapshots", NULL), 401);
	CHECK_INT(get(one, "amy"), 200);
	CHECK_INT(send_("DELETE", one, "amy", NULL), 403);
	tapi_ask(&r, "DELETE", one, "admin", "bad", NULL, &p);
	CHECK_INT(p.status, 403);
	/* the setting; off, it ends what is recorded */
	CHECK_INT(get("/api/automation", "admin"), 200);
	CHECK(has("{\"snapshots\":{\"on\":true,\"lines\":200,\"seconds\":60,\"keep\":100,\"where\":\"memory\",\"reading\":false,\"slow\":false,\"count\":1,\"bytes\":"));
	static const char *const bad[] = {"{\"snapshots\":{\"lines\":9}}", "{\"snapshots\":{\"seconds\":601}}", "{\"snapshots\":{\"keep\":201}}", "{\"snapshots\":{\"extra\":1}}", "[]"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK_INT(send_("PUT", "/api/automation", "admin", bad[i]), 400);
	CHECK_INT(send_("PUT", "/api/automation", "admin", "{\"snapshots\":{\"on\":false,\"lines\":50}}"), 200);
	CHECK(has("\"on\":false,\"lines\":50,\"seconds\":60,\"keep\":100"));
	struct snapcfg c;
	char err[300];
	snprintf(path, sizeof path, "%.250s/snapshots.json", r.dir);
	CHECK_INT(snapcfg_load(path, &c, err, sizeof err), 0);
	CHECK(!c.on && c.lines == 50);
	for (int i = 0; i < 2000 && send_("DELETE", one, "admin", NULL) == 409; i++)
		loop_once(r.l, 5);
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "{\"deleted\":true}\n");
	CHECK_INT(get(one, "admin"), 404);
	CHECK(strstr(port2(), "\"snapshot\":\"none\",\"why\":\"it has been removed\"}") != NULL);
	CHECK_INT(send_("POST", "/api/ports/2/alerts/ack", "admin", NULL), 200);
	CHECK(strstr(port2(), "\"alert\":{\"count\":0,\"last\":\"\",\"at\":\"0001-01-01T00:00:00Z\"}") != NULL);
	char *a = tapi_audit_text(&r);
	snprintf(path, sizeof path, " alert snapshot %s of port 2 deleted\n", id);
	CHECK(strstr(a, " alert snapshots: off\n") != NULL && strstr(a, path) != NULL);
	free(a);
	down();
}

/* The browser goes, or the service ends, while a text is read. */
TEST(gone_meanwhile)
{
	char one[200], id[SNAPSHOT_ID_LEN] = "";
	REQUIRE(up(true) == 0);
	snapshot_alert(k, 2, 0, "x", 1);
	for (int i = 0; i < 2000 && id[0] == '\0'; i++) {
		loop_once(r.l, 5);
		snapshot_of(k, 2, id);
	}
	REQUIRE(id[0] != '\0');
	snprintf(one, sizeof one, "/api/ports/2/snapshots/%s", id);
	for (int i = 0; i < 6; i++) {
		struct cli c;
		struct buf req = {0};
		buf_addf(&req, "GET %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n\r\n", one, tapi_login(&r, "admin"));
		cli_open(&r.w, &c);
		cli_send(&c, req.p, req.len);
		for (int j = 0; j < i; j++)
			loop_once(r.l, 0);
		cli_close(&c);
		buf_free(&req);
		for (int j = 0; j < 50; j++)
			loop_once(r.l, 1);
	}
	CHECK_INT(get(one, "admin"), 200); /* the places were given back */
	struct cli c;
	struct buf req = {0};
	buf_addf(&req, "GET %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n\r\n", one, tapi_login(&r, "admin"));
	cli_open(&r.w, &c);
	cli_send(&c, req.p, req.len);
	buf_free(&req);
	for (int j = 0; j < 3; j++)
		loop_once(r.l, 0);
	down();
	cli_close(&c);
}
