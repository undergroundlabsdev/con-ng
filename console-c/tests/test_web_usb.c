/* SPDX-License-Identifier: GPL-2.0-only */
/* test_web_usb: the USB consoles' API, as the Go service's console/internal/web/usb_test.go: the
 * real routes, manager and hubs over a made-up sysfs (tusb.h), pseudo-terminals as adapters. */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include "safefile.h"
#include "tapi.h"
#include "ttyline.h"
#include "tusb.h"
#include "usbmgr.h"
#include "web_usb.h"

struct rig {
	struct tapi a;
	struct usbmgr_opts o;
	char sys[2100], dev[2100];
	struct tpty end[4];
	int left; /* lines of the record that would leave the unit with a USB console in them */
	struct resp p;
};

static void on_event(void *arg, int n, const char *text, const char *safe)
{
	(void)n;
	(void)safe;
	audit_only(((struct rig *)arg)->a.audit, AUDIT_EVENT, "-", "", "%s", text);
}

static int on_clash(void *arg, int n, int at, char *err, size_t errlen)
{
	struct rig *r = arg;
	return web_usb_clash(r->a.pm.cfg, r->a.pm.nhubs, NULL, r->a.dir, n, at, err, errlen);
}

static void on_grants(void *arg, struct user *u, int n)
{
	for (int i = 0; i < n; i++)
		usbmgr_level(((struct rig *)arg)->a.ctx.usb, u[i].name, u[i].uid, u[i].usb);
}

static void on_rights(void *arg)
{
	store_regrant(&((struct rig *)arg)->a.st);
}

static const struct user *on_users(void *arg, int *n)
{
	return store_users(&((struct rig *)arg)->a.st, n);
}

static void on_log(const char *line)
{
	fprintf(stderr, "     log: %s\n", line);
}

static void on_tap(void *arg, const char *who, const char *from, const char *text, const struct audit_mark *m)
{
	(void)who;
	(void)from;
	if (m->plain != NULL)
		text = m->plain;
	if (strstr(text, "USB") != NULL) {
		((struct rig *)arg)->left++;
		fprintf(stderr, "     leaves the unit: %s\n", text);
	}
}

static void up(struct rig *r)
{
	char err[300];
	memset(r, 0, sizeof *r);
	for (int i = 0; i < 4; i++)
		r->end[i].m = r->end[i].s = -1;
	REQUIRE(tapi_up(&r->a) == 0);
	snprintf(r->sys, sizeof r->sys, "%s/usbsys", r->a.dir);
	snprintf(r->dev, sizeof r->dev, "%s/dev", r->a.dir);
	mkdir(r->dev, 0755);
	tusb_tree(r->sys);
	audit_set_tap(r->a.audit, on_tap, r);
	r->o = (struct usbmgr_opts){.l = r->a.l, .state = r->a.dir, .sys = r->sys, .dev = r->dev, .saver = r->a.ctx.saver,
				    .alerts = r->a.pm.alerts, .arg = r, .event = on_event, .clash = on_clash, .users = on_users, .rights = on_rights,
				    .log = on_log, .every_ms = 20};
	r->a.ctx.usb = usbmgr_new(&r->o, err, sizeof err);
	REQUIRE(r->a.ctx.usb != NULL);
	r->a.st.opts.grants = on_grants;
	r->a.st.opts.grants_arg = r;
	static const int none[1];
	CHECK(store_create(&r->a.st, "vic", "vic's password", "user", none, 0, NULL, 0, false, err, sizeof err) == 0);
}

static void down(struct rig *r)
{
	struct usbmgr *m = r->a.ctx.usb;
	webd_close(&r->a.ctx); /* the order the service stops in */
	usbmgr_free(m);
	r->a.ctx.usb = NULL;
	tapi_down(&r->a);
	for (int i = 0; i < 4; i++)
		tpty_close(&r->end[i]);
	usleep(60000); /* threads' ends */
}

static void put_in(struct rig *r, int i, const char *node, struct tusb d)
{
	char p[2200];
	REQUIRE(tpty_open(&r->end[i]) == 0);
	snprintf(p, sizeof p, "%s/%s", r->dev, node);
	unlink(p);
	REQUIRE(symlink(r->end[i].path, p) == 0);
	tusb_plug(r->sys, node, d);
}

static void pull(struct rig *r, int i, const char *node, const char *path)
{
	char p[2200];
	snprintf(p, sizeof p, "%s/%s", r->dev, node);
	unlink(p);
	tusb_pull(r->sys, node, path);
	tpty_close(&r->end[i]);
}

static const char *ask(struct rig *r, const char *method, const char *path, const char *user, const char *body)
{
	tapi_ask(&r->a, method, path, user, strcmp(method, "GET") != 0 ? "ok" : NULL, body, &r->p);
	return tapi_body(&r->p);
}

/* A request that is to be answered with status, and with words in it. */
static bool expect(struct rig *r, const char *user, const char *method, const char *path, const char *body, int status,
		   const char *words)
{
	const char *got = ask(r, method, path, user, body);
	bool ok = r->p.status == status && strstr(got, words) != NULL;
	if (!ok)
		fprintf(stderr, "     %s %s %s: %d %s; not %d with %s\n", method, path, body != NULL ? body : "",
			r->p.status, got, status, words);
	return ok;
}

/* The list, once words are in it (or, not, no more in it). */
static const char *view(struct rig *r, const char *words, bool there)
{
	for (int64_t end = t_mono_ms() + 5000;;) {
		const char *got = ask(r, "GET", "/api/usb-consoles", "admin", NULL);
		if ((strstr(got, words) != NULL) == there)
			return got;
		if (t_mono_ms() > end) {
			fprintf(stderr, "     the list stays %s\n", got);
			CHECK(!"the list never got there");
			return got;
		}
		for (int k = 0; k < 4; k++)
			loop_once(r->a.l, 5);
	}
}

/* {"key": the one new adapter's EXTRA} */
static const char *with_key(struct rig *r, const char *extra)
{
	static char out[300];
	const char *k = strstr(view(r, "\"new\":[{\"key\":\"", true), "\"new\":[{\"key\":\"");
	k = k != NULL ? k + 15 : "";
	snprintf(out, sizeof out, "{\"key\":\"%.*s\"%s}", (int)strcspn(k, "\""), k, extra);
	return out;
}

#define LINE(name, baud, extra)                                                                                     \
	"{\"name\":\"" name "\",\"off\":false,\"line\":{\"baud\":" baud                                              \
	",\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}" extra "}"

TEST(usb_consoles)
{
	static struct rig r;
	up(&r);
	CHECK_STR(ask(&r, "GET", "/api/usb-consoles", "admin", NULL), "{\"max\":16,\"ignored\":0,\"ports\":[],\"new\":[]}\n");
	put_in(&r, 0, "ttyUSB0", ftdi);
	const char *body = with_key(&r, ",\"name\":\"core-sw\"");
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", body, 201,
		     "{\"n\":201,\"label\":\"USB-1\",\"name\":\"core-sw\",\"what\":\"FTDI cable\",\"cable\":true,\"present\":true,\"by\":\"socket\""));
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", "{\"key\":\"nope\"}", 409, ""));
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", "{\"kay\":\"nope\"}", 400, "unknown field"));
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200,
		     "{\"n\":201,\"kind\":\"usb\",\"usb\":{\"what\":\"FTDI cable\",\"present\":true,\"by\":\"socket\",\"cable\":true,\"dtr\":true},\"name\":\"core-sw\",\"label\":\"core-sw\""));

	/* Its settings are a serial port's. */
	CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("edge", "115200", ""), 200, "\"line\":\"115200 8N1\""));
	CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("edge", "115200", ",\"ssh_port\":3001"), 400,
		     "SSH to port 1 and USB-1 would both be on TCP port 3001"));
	CHECK(expect(&r, "admin", "PUT", "/api/ports/1", LINE("rtr", "9600", ",\"ssh_port\":3201"), 400,
		     "SSH to port 1 and USB-1 would both be on TCP port 3201"));
	CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("edge", "12345", ""), 400, "speed"));
	/* the adapter is asked: a pseudo-terminal has no 7E1 */
	CHECK(expect(&r, "admin", "PUT", "/api/ports/201",
		     "{\"name\":\"edge\",\"line\":{\"baud\":9600,\"data_bits\":7,\"parity\":\"E\",\"stop_bits\":1}}", 400,
		     "{\"error\":\"the port refused the settings: the adapter does not take 9600 7E1\"}"));
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200, "\"line\":\"115200 8N1\""));
	CHECK(expect(&r, "admin", "POST", "/api/ports/201/tags", "{}", 404, ""));
	ask(&r, "GET", "/port/201", "admin", NULL);
	CHECK(r.p.status == 200 && strstr(tapi_body(&r.p), "USB-1") != NULL && strstr(tapi_body(&r.p), "edge") != NULL &&
	      strstr(tapi_body(&r.p), "core-sw") == NULL);

	/* Rights: by grant only, which "all ports" is not. */
	CHECK(expect(&r, "vic", "GET", "/api/usb-consoles", NULL, 403, ""));
	CHECK(expect(&r, "vic", "GET", "/api/ports/201/logs", NULL, 404, "no such port"));
	CHECK(expect(&r, "vic", "PUT", "/api/ports/201", LINE("x", "9600", ""), 404, "no such port"));
	CHECK(expect(&r, "vic", "POST", "/api/ports/201/findspeed", NULL, 404, "no such port"));
	CHECK(strstr(ask(&r, "GET", "/api/ports", "vic", NULL), "edge") == NULL);
	CHECK(strstr(ask(&r, "GET", "/api/ports", "bob", NULL), "edge") == NULL);
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"role\":\"user\",\"systems\":{\"201\":\"manage\"}}", 200, "\"201\":\"manage\""));
	CHECK(expect(&r, "vic", "PUT", "/api/ports/201", LINE("edge2", "115200", ""), 200, "edge2"));
	CHECK(expect(&r, "vic", "DELETE", "/api/usb-consoles/201", NULL, 403, ""));

	/* Unplugged: its number and settings stay; another adapter can take them. */
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/202", NULL, 404, "no such USB console"));
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/0201", NULL, 404, "no such USB console"));
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/3", NULL, 404, "no such USB console"));
	pull(&r, 0, "ttyUSB0", "1-1.4");
	view(&r, "\"present\":false", true);
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200, "\"state\":\"unplugged\""));
	put_in(&r, 1, "ttyUSB1", cisco);
	CHECK(expect(&r, "admin", "PUT", "/api/usb-consoles/201/adapter", "{\"key\":\"nope\"}", 409, ""));
	CHECK(expect(&r, "admin", "PUT", "/api/usb-consoles/201/adapter", with_key(&r, ""), 200, "\"name\":\"edge2\""));
	view(&r, "\"new\":[]", true);
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/201", NULL, 409, "USB-1 is in use"));
	pull(&r, 1, "ttyUSB1", "1-1.2");
	view(&r, "\"present\":false", true);
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/201", NULL, 204, ""));
	CHECK_INT(user_access(store_lookup(&r.a.st, "vic"), 201), LEVEL_NONE);
	CHECK(expect(&r, "admin", "GET", "/api/ports/201/logs", NULL, 404, "no such port"));

	/* No line about it leaves the unit, and the user's does without it. */
	CHECK_INT(r.left, 0);
	char *text = tapi_audit_text(&r.a);
	CHECK(strstr(text, "user vic changed: role user, USB consoles USB-1 manage") != NULL);
	CHECK(strstr(text, "USB-1 set up: ") != NULL && strstr(text, "USB-1 forgotten: ") != NULL);
	CHECK(strstr(text, "vic 192.0.2.7: USB-1 settings: name \"edge2\", 115200 8N1, on, SSH 3201") != NULL ||
	      strstr(text, "USB-1 settings: name \"edge2\", 115200 8N1, on, SSH 3201") != NULL);
	free(text);
	down(&r);
}

/* The adapter takes its time: the loop goes on, a second change is refused, and one whose person
 * has gone is not made. */
TEST(a_slow_adapter)
{
	static struct rig r;
	up(&r);
	put_in(&r, 0, "ttyUSB0", ftdi);
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", with_key(&r, ""), 201, ""));
	view(&r, "\"state\":\"open\"", true);
	t_slow_req_ms = 600;
	atomic_store(&t_slow_req, TCSETS);
	int64_t t0 = t_mono_ms();
	struct cli c;
	cli_open(&r.a.w, &c);
	const char *body = LINE("slow", "19200", "");
	struct buf q = {0};
	buf_addf(&q, "PUT /api/ports/201 HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF
		     "Content-Length: %zu\r\n\r\n%s", tapi_login(&r.a, "admin"), strlen(body), body);
	cli_send(&c, q.p, q.len);
	buf_free(&q);
	for (int k = 0; k < 20; k++)
		loop_once(r.a.l, 5);
	CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("other", "38400", ""), 409, "USB-1's settings are being changed: try again"));
	CHECK(t_mono_ms() - t0 < 500);
	cli_close(&c); /* gone */
	while (t_mono_ms() - t0 < 1200)
		loop_once(r.a.l, 5);
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200, "\"line\":\"9600 8N1\""));
	CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("other", "38400", ""), 200, "\"line\":\"38400 8N1\""));
	down(&r);
}

/* A PUT of port 201's settings, sent and not waited for. */
static void put_away(struct rig *r, struct cli *c, const char *user, const char *body)
{
	struct buf q = {0};
	cli_open(&r->a.w, c);
	buf_addf(&q, "PUT /api/ports/201 HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF
		     "Content-Length: %zu\r\n\r\n%s", tapi_login(&r->a, user), strlen(body), body);
	cli_send(c, q.p, q.len);
	buf_free(&q);
	for (int k = 0; k < 20; k++)
		loop_once(r->a.l, 5);
}

/* An adapter that never answers: the change is refused with the reason, and nothing is kept. */
TEST(no_answer_to_a_change)
{
	static struct rig r;
	up(&r);
	put_in(&r, 0, "ttyUSB0", ftdi);
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", with_key(&r, ""), 201, ""));
	view(&r, "\"state\":\"open\"", true);
	t_hold(TCSETS);
	struct cli c;
	put_away(&r, &c, "admin", LINE("", "19200", ""));
	int64_t end = t_mono_ms() + 10000;
	while (!atomic_load(&t_holding) && t_mono_ms() < end)
		loop_once(r.a.l, 1);
	ttyline_limit_ms = 0;
	while (strstr(buf_str(&c.got), "\"}") == NULL && t_mono_ms() < end)
		cli_pump(&r.a.w, &c);
	ttyline_limit_ms = TTYLINE_LIMIT_MS;
	CHECK(strstr(buf_str(&c.got), " 400 ") != NULL);
	CHECK(strstr(buf_str(&c.got), "the port refused the settings: no answer from the adapter") != NULL);
	cli_close(&c);
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200, "\"line\":\"9600 8N1\""));
	t_hold(0);
	down(&r);
}

/* The USB consoles' file cannot get its name. */
static void no_usb_file(void *arg, const char *what, const char *path)
{
	(void)arg;
	if (strcmp(what, "rename") == 0 && strstr(path, ".usb-consoles") != NULL)
		unlink(path);
}

/* What another does meanwhile, kept or not, takes nothing from whoever waits for a slow adapter. */
static void another(int what)
{
	static struct rig r;
	up(&r);
	put_in(&r, 0, "ttyUSB0", ftdi);
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", with_key(&r, ""), 201, ""));
	view(&r, "\"state\":\"open\"", true);
	t_slow_req_ms = 600;
	atomic_store(&t_slow_req, TCSETS);
	int64_t t0 = t_mono_ms();
	struct cli c;
	put_away(&r, &c, "admin", LINE("", "19200", ""));
	if (what == 0) {
		CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("", "9600", ""), 200, "\"line\":\"9600 8N1\""));
	} else {
		safefile_set_step(no_usb_file, NULL);
		CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("", "9600", ",\"off\":true"), 500, "not kept"));
		safefile_set_step(NULL, NULL);
	}
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/201", NULL, 409, "USB-1's settings are being changed: try again"));
	CHECK(t_mono_ms() - t0 < 500);
	while (!c.eof && t_mono_ms() - t0 < 5000)
		cli_pump(&r.a.w, &c);
	take_apart(&r.p, &c.got, c.eof);
	CHECK_INT(r.p.status, 200);
	cli_close(&c);
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200, "\"line\":\"19200 8N1\""));
	down(&r);
}

TEST(the_same_settings_meanwhile) { another(0); }
TEST(a_write_that_fails_meanwhile) { another(1); }

/* A change of settings waits for a slow adapter: turned off meanwhile the port stays off, and who
 * loses the right meanwhile changes nothing. */
static void meanwhile(int what)
{
	static struct rig r;
	up(&r);
	put_in(&r, 0, "ttyUSB0", ftdi);
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", with_key(&r, ""), 201, ""));
	view(&r, "\"state\":\"open\"", true);
	CHECK(expect(&r, "admin", "PUT", "/api/users/bob", "{\"systems\":{\"201\":\"manage\"}}", 200, "\"201\":\"manage\""));
	t_slow_req_ms = 600;
	atomic_store(&t_slow_req, TCSETS);
	struct cli c;
	cli_open(&r.a.w, &c);
	const char *body = LINE("slow", "19200", "");
	struct buf q = {0};
	buf_addf(&q, "PUT /api/ports/201 HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF
		     "Content-Length: %zu\r\n\r\n%s", tapi_login(&r.a, "bob"), strlen(body), body);
	cli_send(&c, q.p, q.len);
	buf_free(&q);
	for (int k = 0; k < 20; k++)
		loop_once(r.a.l, 5);
	int64_t t0 = t_mono_ms();
	if (what == 0)
		CHECK(expect(&r, "admin", "PUT", "/api/ports/201", LINE("", "9600", ",\"off\":true"), 200, "\"state\":\"off\""));
	else
		CHECK(expect(&r, "admin", "PUT", "/api/users/bob", "{\"systems\":{}}", 200, "\"systems\":{}"));
	CHECK(t_mono_ms() - t0 < 500);
	while (t_mono_ms() - t0 < 1200)
		loop_once(r.a.l, 5);
	CHECK(expect(&r, "admin", "GET", "/api/ports", NULL, 200, what == 0 ? "\"state\":\"off\"" : "\"line\":\"9600 8N1\""));
	cli_close(&c);
	down(&r);
}

/* A file of the state's, or "". */
static const char *file_of(struct rig *r, const char *name)
{
	static char *text;
	char p[2200];
	free(text);
	snprintf(p, sizeof p, "%s/%s", r->a.dir, name);
	text = slurp(p, NULL);
	return text != NULL ? text : "";
}

/* The users' file cannot get its name: its new text is gone. */
static void no_users_file(void *arg, const char *what, const char *path)
{
	(void)arg;
	if (strcmp(what, "rename") == 0 && strstr(path, ".users-") != NULL)
		unlink(path);
}

/* The rights on USB consoles: in their file, never in the users'. */
TEST(rights)
{
	static struct rig r;
	up(&r);
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"201\":\"use\"}}", 400, "there is no USB console USB-1"));
	put_in(&r, 0, "ttyUSB0", ftdi);
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", with_key(&r, ""), 201, ""));
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"201\":\"use\",\"102\":\"watch\"}}", 200,
		     "\"systems\":{\"102\":\"watch\",\"201\":\"use\"}"));
	CHECK(strstr(file_of(&r, "users.json"), "\"102\"") != NULL && strstr(file_of(&r, "users.json"), "\"201\"") == NULL);
	CHECK(strstr(file_of(&r, "usb-consoles.json"), "\"user\": \"vic\"") != NULL);
	CHECK(expect(&r, "vic", "GET", "/api/ports", NULL, 200, "\"n\":201"));
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"201\":\"use\",\"205\":\"use\"}}", 400, "there is no USB console USB-5"));
	/* a new user, with nothing but that */
	CHECK(expect(&r, "admin", "POST", "/api/users",
		     "{\"name\":\"ned\",\"password\":\"ned's password\",\"role\":\"user\",\"ports\":[],\"systems\":{\"201\":\"manage\"}}", 201,
		     "\"systems\":{\"201\":\"manage\"}"));
	CHECK(strstr(file_of(&r, "usb-consoles.json"), "\"user\": \"ned\"") != NULL);
	/* who has the name, but is another by the uid, has nothing by it */
	unsigned uid = store_lookup(&r.a.st, "vic")->uid;
	unsigned char lv[USB_MAX] = {0};
	usbmgr_level(r.a.ctx.usb, "vic", uid, lv);
	CHECK_INT(lv[0], LEVEL_USE);
	lv[0] = LEVEL_NONE;
	usbmgr_level(r.a.ctx.usb, "vic", uid + 50, lv);
	CHECK_INT(lv[0], LEVEL_NONE);
	/* the users' file cannot be written: nor is the other one changed */
	safefile_set_step(no_users_file, NULL);
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"201\":\"manage\",\"101\":\"use\"}}", 400, "rename"));
	safefile_set_step(NULL, NULL);
	CHECK(strstr(strstr(file_of(&r, "usb-consoles.json"), "\"vic\""), "\"level\": \"use\"") != NULL);
	CHECK_INT(user_access(store_lookup(&r.a.st, "vic"), 201), LEVEL_USE);
	/* one who is removed has none any more, whoever gets the name */
	CHECK(expect(&r, "admin", "DELETE", "/api/users/ned", NULL, 204, ""));
	saver_drain(r.a.ctx.saver);
	CHECK(strstr(file_of(&r, "usb-consoles.json"), "ned") == NULL);
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{}}", 200, "\"systems\":{}"));
	CHECK(strstr(file_of(&r, "usb-consoles.json"), "rights") == NULL);
	CHECK_INT(r.left, 0);
	char *text = tapi_audit_text(&r.a);
	CHECK(strstr(text, "user ned created: user, ports [], watch [], manage [], 0 keys, USB consoles USB-1 manage\n") != NULL);
	CHECK(strstr(text, "user vic changed: systems NET-B watch, USB consoles USB-1 use\n") != NULL);
	free(text);
	down(&r);
}

TEST(off_meanwhile)
{
	meanwhile(0);
}

TEST(right_gone_meanwhile)
{
	meanwhile(1);
}

/* A unit without USB has none of it; one whose file is broken says so. */
TEST(not_there)
{
	static struct rig r;
	char p[2200], err[300];
	up(&r);
	struct usbmgr *m = r.a.ctx.usb;
	r.a.ctx.usb = NULL;
	CHECK(expect(&r, "admin", "GET", "/api/usb-consoles", NULL, 404, "not found"));
	CHECK(expect(&r, "admin", "GET", "/api/ports/201/logs", NULL, 404, "no such port"));
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"201\":\"use\"}}", 400, "this unit has no USB consoles"));
	usbmgr_free(m);
	snprintf(p, sizeof p, "%s/%s", r.a.dir, "usb-consoles.json");
	put(p, "{", 1, 0600);
	r.a.ctx.usb = usbmgr_new(&r.o, err, sizeof err);
	REQUIRE(r.a.ctx.usb != NULL);
	CHECK(expect(&r, "admin", "GET", "/api/usb-consoles", NULL, 503, "the USB consoles could not be loaded: "));
	CHECK(expect(&r, "admin", "POST", "/api/usb-consoles", "{\"key\":\"x\"}", 503, "could not be loaded"));
	CHECK(expect(&r, "admin", "DELETE", "/api/usb-consoles/201", NULL, 503, "could not be loaded"));
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"201\":\"use\"}}", 400, "the USB consoles could not be loaded: "));
	CHECK(expect(&r, "admin", "PUT", "/api/users/vic", "{\"systems\":{\"101\":\"use\"}}", 200, "\"101\":\"use\""));
	down(&r);
}
