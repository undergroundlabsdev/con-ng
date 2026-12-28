/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_alerts: Go's TestDevicesAndAlertsAPI, TestFindSpeedAPI (console/internal/web), an
 * asker who goes half way, and the answer's JSON. Port 5 is a pty pair. (The refusals are
 * test_web_tags.c's as_go.)
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include "tapi.h"

#include "saver.h"

static struct tapi r;
static struct resp p;
static struct tpty pty;

static int up(void)
{
	char link[2300];
	if (tapi_up(&r) != 0 || tpty_open(&pty) != 0)
		return -1;
	snprintf(link, sizeof link, "%s/ttyM4", r.dir);
	if (symlink(pty.path, link) != 0)
		return -1;
	for (int i = 0; i < 1000 && hub_device_fd(r.hubs[4]) < 0; i++)
		loop_once(r.l, 5);
	return hub_device_fd(r.hubs[4]) >= 0 ? 0 : -1;
}

static void down(void)
{
	tapi_down(&r);
	tpty_close(&pty);
}

static bool has(const char *s)
{
	return strstr(tapi_body(&p), s) != NULL;
}

TEST(alert_and_ack)
{
	REQUIRE(up() == 0);
	tapi_ask(&r, "GET", "/api/devices", "bob", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(has("\"key\":\"cisco-ios\"") && has("%SYS-2-MALLOCFAIL"));
	tapi_ask(&r, "PUT", "/api/ports/5", "admin", "ok",
		 "{\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"device\":\"juniper\","
		 "\"alerts\":[\"Fatal trap\"]}", &p);
	CHECK_INT(p.status, 200);
	CHECK(has("\"device\":\"juniper\""));
	static const char text[] = "Fatal trap 12: page fault while in kernel mode\r\n";
	CHECK(write(pty.m, text, strlen(text)) > 0);
	struct alerts_pending w = {0};
	for (int i = 0; i < 500 && w.count == 0; i++) {
		loop_once(r.l, 5);
		alerts_get(r.pm.alerts, 5, &w);
	}
	tapi_ask(&r, "GET", "/api/ports", "admin", NULL, NULL, &p);
	CHECK(has("\"alert\":{\"count\":1,\"last\":\"the device sent: Fatal trap 12: page fault while in kernel mode\",\"at\":\"2"));
	tapi_ask(&r, "POST", "/api/ports/5/alerts/ack", "bob", "ok", NULL, &p);
	CHECK_INT(p.status, 403);
	alerts_event(r.pm.alerts, 5, "port error: EOF");
	tapi_ask(&r, "POST", "/api/ports/5/alerts/ack", "admin", "ok", "{\"seen\":1}", &p);
	CHECK_INT(p.status, 200);
	CHECK(has("\"alert\":{\"count\":1,\"last\":\"port error: EOF\""));
	CHECK(has("\"access\":\"\""));
	tapi_ask(&r, "POST", "/api/ports/5/alerts/ack", "admin", "ok", NULL, &p);
	CHECK(has("\"alert\":{\"count\":0,\"last\":\"\",\"at\":\"0001-01-01T00:00:00Z\"}"));
	tapi_ask(&r, "POST", "/api/ports/5/alerts/ack", "admin", "ok", NULL, &p); /* none: not recorded */
	CHECK_INT(p.status, 200);
	char *a = tapi_audit_text(&r);
	const char *first = strstr(a, "acknowledged 1 alerts on port 5\n");
	CHECK(first != NULL && strstr(first + 1, "acknowledged 1 alerts on port 5\n") != NULL);
	CHECK(strstr(a, "acknowledged 0") == NULL);
	free(a);
	down();
}

static speed_t speed(void)
{
	struct termios t;
	return tcgetattr(pty.s, &t) == 0 ? cfgetospeed(&t) : B0;
}

/* The device talks at 38400. */
static void device(void)
{
	char b[64];
	ssize_t n;
	while ((n = read(pty.m, b, sizeof b)) > 0)
		if (memchr(b, '\r', (size_t)n) != NULL) {
			const char *s = speed() == B38400 ? "\r\nlogin: " : "\xff\x80\xfe";
			CHECK(write(pty.m, s, strlen(s)) > 0);
		}
}

static void ask(struct cli *c, int port)
{
	struct buf req = {0};
	buf_addf(&req, "POST /api/ports/%d/findspeed HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
		 "=%s\r\n" TAPI_ORIGIN TAPI_XFF "Content-Length: 0\r\n\r\n", port, tapi_login(&r, "admin"));
	cli_open(&r.w, c);
	cli_send(c, req.p, req.len);
	buf_free(&req);
}

TEST(find_speed)
{
	REQUIRE(up() == 0);
	r.ctx.speed_wait_ms = 40;
	struct cli c;
	ask(&c, 5);
	bool busy = false;
	for (int i = 0; i < 5000 && !c.eof; i++) {
		device();
		cli_pump(&r.w, &c);
		if (!busy && speed() != B9600) {
			tapi_ask(&r, "POST", "/api/ports/5/findspeed", "admin", "ok", NULL, &p);
			CHECK_INT(p.status, 409);
			CHECK_STR(tapi_body(&p), "{\"error\":\"the port's speed is being found already\"}\n");
			busy = true;
		}
	}
	CHECK(busy);
	take_apart(&p, &c.got, c.eof);
	cli_close(&c);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "{\"best\":38400,\"probes\":[{\"baud\":9600,\"bytes\":3,\"readable\":0,\"sample\":\"...\"},") != NULL);
	CHECK(has("{\"baud\":38400,\"bytes\":9,\"readable\":1,\"sample\":\"..login: \"}"));
	CHECK(has("],\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}\n"));
	CHECK_INT(speed(), B9600);
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, "found port 5's speed: 38400 (0: none)\n") != NULL);
	free(a);
	tapi_ask(&r, "POST", "/api/ports/4/findspeed", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"the port is not open\"}\n");
	down();
}

static void open_port(int n, struct tpty *t)
{
	char link[2300];
	REQUIRE(tpty_open(t) == 0);
	snprintf(link, sizeof link, "%s/ttyM%d", r.dir, n - 1);
	REQUIRE(symlink(t->path, link) == 0);
	for (int i = 0; i < 2000 && hub_device_fd(r.hubs[n - 1]) < 0; i++)
		loop_once(r.l, 5);
	REQUIRE(hub_device_fd(r.hubs[n - 1]) >= 0);
}

/* WEB_SEARCHES at once in the service: each holds one of webd's few connections for its
 * whole time. The next is told so, everyone else is served, and a search that ends, or whose
 * asker goes, makes room. */
TEST(searches_at_once)
{
	REQUIRE(up() == 0);
	r.ctx.speed_wait_ms = 1500; /* some 15 s each, for a slow machine; an asker gone is seen at the next step */
	struct tpty more[WEB_SEARCHES];
	struct cli c[WEB_SEARCHES];
	for (int i = 1; i < WEB_SEARCHES; i++)
		open_port(i, &more[i]);
	open_port(WEB_SEARCHES, &more[0]);
	for (int i = 0; i < WEB_SEARCHES; i++)
		ask(&c[i], i > 0 ? i : 5);
	for (int i = 0; i < 2000 && webd_held(&r.ctx, WEB_HOLD_SEARCH) < WEB_SEARCHES; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), WEB_SEARCHES);
	char path[64];
	snprintf(path, sizeof path, "/api/ports/%d/findspeed", WEB_SEARCHES);
	tapi_ask(&r, "POST", path, "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"the speed of 4 ports is being found already, the most at once: try again in a few seconds\"}\n");
	tapi_ask(&r, "GET", "/api/ports", "bob", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	cli_close(&c[1]); /* its asker goes */
	for (int i = 0; i < 4000 && webd_held(&r.ctx, WEB_HOLD_SEARCH) == WEB_SEARCHES; i++)
		loop_once(r.l, 5);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), WEB_SEARCHES - 1);
	ask(&c[1], WEB_SEARCHES);
	for (int i = 0; i < 4000 && webd_held(&r.ctx, WEB_HOLD_SEARCH) < WEB_SEARCHES; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), WEB_SEARCHES);
	for (int i = 0; i < WEB_SEARCHES; i++)
		cli_close(&c[i]);
	for (int i = 0; i < 4000 && webd_held(&r.ctx, WEB_HOLD_SEARCH) > 0; i++)
		loop_once(r.l, 5);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), 0);
	/* the end of each gives its place back too; so does a refusal, which takes none */
	r.ctx.speed_wait_ms = 40;
	for (int i = 0; i < WEB_SEARCHES; i++)
		ask(&c[i], i > 0 ? i : 5);
	for (int i = 0; i < WEB_SEARCHES; i++) {
		CLI_UNTIL(&r.w, &c[i], c[i].eof);
		CHECK(strncmp(buf_str(&c[i].got), "HTTP/1.1 200", 12) == 0);
		cli_close(&c[i]);
	}
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), 0);
	tapi_ask(&r, "POST", "/api/ports/6/findspeed", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), 0);
	down();
	for (int i = 0; i < WEB_SEARCHES; i++)
		tpty_close(&more[i]);
}

/* The places are shared with everything else that waits: with six saves held two ports are
 * searched, and the third is told the unit is busy (not that four are being searched). */
TEST(searches_beside_saves)
{
	REQUIRE(up() == 0);
	r.ctx.speed_wait_ms = 400;
	struct tpty more[2];
	struct cli save[WEBD_HOLD_SAVES], c[2];
	open_port(1, &more[0]);
	open_port(2, &more[1]);
	saver_lock(r.ctx.saver); /* the flash */
	struct buf req = {0};
	buf_addf(&req, "PUT /api/notice HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		       TAPI_ORIGIN "Content-Type: application/json\r\nContent-Length: 12\r\n"
		       "Connection: close\r\n\r\n{\"text\":\"x\"}", tapi_login(&r, "admin"));
	for (int i = 0; i < WEBD_HOLD_SAVES; i++) {
		cli_open(&r.w, &save[i]);
		cli_send(&save[i], req.p, req.len);
	}
	buf_free(&req);
	for (int i = 0; i < 2000 && webd_held(&r.ctx, WEB_HOLD_SAVE) < WEBD_HOLD_SAVES; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SAVE), WEBD_HOLD_SAVES);
	ask(&c[0], 1);
	ask(&c[1], 2);
	for (int i = 0; i < 2000 && webd_held(&r.ctx, WEB_HOLD_SEARCH) < 2; i++)
		loop_once(r.l, 2);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), 2);
	tapi_ask(&r, "POST", "/api/ports/5/findspeed", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEBD_BUSY_TEXT "\"}\n");
	tapi_ask(&r, "GET", "/api/ports", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	saver_unlock(r.ctx.saver, false);
	for (int i = 0; i < WEBD_HOLD_SAVES; i++) {
		CLI_UNTIL(&r.w, &save[i], save[i].eof);
		CHECK(strncmp(buf_str(&save[i].got), "HTTP/1.1 200", 12) == 0);
		cli_close(&save[i]);
	}
	cli_close(&c[0]);
	cli_close(&c[1]);
	for (int i = 0; i < 2000 && webd_held(&r.ctx, WEB_HOLD_SEARCH) > 0; i++)
		loop_once(r.l, 5);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_SEARCH), 0);
	down();
	tpty_close(&more[0]);
	tpty_close(&more[1]);
}

/* The browser gone (lighttpd closes): the trials stop, the port has its line back. */
TEST(asker_gone)
{
	REQUIRE(up() == 0);
	r.ctx.speed_wait_ms = 200; /* all of it would take 1.75 s */
	struct cli c;
	ask(&c, 5);
	for (int i = 0; i < 2000 && speed() == B9600; i++)
		cli_pump(&r.w, &c);
	CHECK(speed() != B9600);
	cli_close(&c);
	int64_t t0 = t_mono_ms();
	while (speed() != B9600 && t_mono_ms() - t0 < 1500)
		loop_once(r.l, 5);
	CHECK(t_mono_ms() - t0 < 700);
	CHECK_INT(speed(), B9600);
	down();
}

/* The service stopping half way. */
TEST(stopped_half_way)
{
	REQUIRE(up() == 0);
	r.ctx.speed_wait_ms = 200;
	struct cli c;
	ask(&c, 5);
	for (int i = 0; i < 2000 && speed() == B9600; i++)
		cli_pump(&r.w, &c);
	CHECK(speed() != B9600);
	tapi_down(&r);
	CHECK_INT(speed(), B9600);
	cli_close(&c);
	tpty_close(&pty);
}

TEST(found_json)
{
	struct speed_found f = {.best = 0, .n = 3, .line = {115200, 7, 'E', 2, true},
				.probes = {{9600, 3, 1.0 / 3, "a\"b"}, {300, 4096, 1.0 / 4096, ""}, {1200, 40, 0.975, "<"}}};
	struct buf b = {0};
	web_found_json(&b, &f);
	CHECK_STR(buf_str(&b), "{\"best\":0,\"probes\":[{\"baud\":9600,\"bytes\":3,\"readable\":0.3333333333333333,\"sample\":\"a\\\"b\"},"
			       "{\"baud\":300,\"bytes\":4096,\"readable\":0.000244140625,\"sample\":\"\"},"
			       "{\"baud\":1200,\"bytes\":40,\"readable\":0.975,\"sample\":\"\\u003c\"}],"
			       "\"line\":{\"baud\":115200,\"data_bits\":7,\"parity\":\"E\",\"stop_bits\":2,\"rtscts\":true}}");
	buf_free(&b);
}
