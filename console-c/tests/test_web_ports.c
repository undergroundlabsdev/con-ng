/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_ports: the ports page, the port page and their API (contracts W §1.4, §3; the plan's
 * Task 5), through webd on a socket in the test's directory, with the real templates (the
 * shared files), sessions, port settings (portmgr) and audit log. The Go results are
 * tests/fixtures/web (generator tools/opengear/fixture-gen/web).
 *
 * Six ports whose devices do not exist (the hubs keep trying to open them). Users (an
 * Opengear store): admin (administrator), alice (uses ports 2 and 5), carol (uses every
 * port, manages port 1), wendy (watches port 3 only). Sessions are started directly (the
 * login is Task 4's).
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include <stdatomic.h>
#include <stdint.h>
#include <sys/stat.h>

#include "audit.h"
#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "portcfg.h"
#include "portmgr.h"
#include "safefile.h"
#include "saver.h"
#include "session.h"
#include "users.h"
#include "webd.h"
#include "web_login.h"
#include "web_ports.h"

#define NHUBS 6
#define HOST "con-ng.example"
#define ORIGIN "Origin: https://" HOST "\r\n"
#define XFF "X-Forwarded-For: 203.0.113.5, 192.0.2.7\r\n"

static const char *template_dir(void)
{
	const char *d = getenv("T_TEMPLATES");
	return d != NULL && *d != '\0' ? d : "../console/internal/web/templates";
}

static time_t audit_now(void *arg)
{
	(void)arg;
	return (time_t)1796289300;
}

struct rig {
	struct loop *l;
	struct store st;
	struct audit *audit;
	struct hub *hubs[NHUBS];
	struct portmgr pm;
	struct webd_ctx ctx;
	struct web_route routes[32];
	struct tweb w;
	char dir[2048], users[2200], sock[2200], auditlog[2200], sys[2200];
};

static const struct store_opts opengear = {.root_is_user = true};

static int rig_up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	r->l = loop_new(NULL);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->dir, sizeof r->dir, "%s", d);
	snprintf(r->users, sizeof r->users, "%s/users.json", d);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", d);
	snprintf(r->auditlog, sizeof r->auditlog, "%s/audit.log", d);
	snprintf(r->sys, sizeof r->sys, "%s/sys", d);
	static const char users[] =
		"{\"users\":["
		"{\"name\":\"admin\",\"hash\":\"$6$a$admin\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
		"{\"name\":\"alice\",\"hash\":\"$6$a$alice\",\"role\":\"user\",\"uid\":2001,\"ports\":[2,5]},"
		"{\"name\":\"carol\",\"hash\":\"$6$a$carol\",\"role\":\"user\",\"uid\":2002,\"ports\":null,\"manage\":[1]},"
		"{\"name\":\"wendy\",\"hash\":\"$6$a$wendy\",\"role\":\"user\",\"uid\":2003,\"ports\":[],\"watch\":[3]}"
		"],\"next_uid\":2004}\n";
	put(r->users, users, strlen(users), 0600);
	char err[512] = "";
	if (store_open(&r->st, r->users, &opengear, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	r->audit = audit_open(r->auditlog, AUDIT_CAP);
	if (r->audit == NULL)
		return -1;
	audit_set_clock(r->audit, audit_now, NULL);
	r->pm.n = NHUBS;
	for (int i = 0; i < NHUBS; i++) {
		portcfg_default(&r->pm.cfg[i]);
		char dev[2300];
		snprintf(dev, sizeof dev, "%s/ttyM%d", d, i);
		r->hubs[i] = hub_new(r->l, i + 1, dev, &r->pm.cfg[i], NULL);
		if (r->hubs[i] == NULL)
			return -1;
	}
	snprintf(r->pm.path, sizeof r->pm.path, "%s/ports.json", d);
	r->pm.hubs = r->hubs;
	r->pm.nhubs = NHUBS;
	int n = 0;
	for (int i = 0; i < web_login_nroutes; i++)
		r->routes[n++] = web_login_routes[i];
	for (int i = 0; i < web_ports_nroutes; i++)
		r->routes[n++] = web_ports_routes[i];
	r->ctx = (struct webd_ctx){.routes = r->routes,
				   .nroutes = n,
				   .store = &r->st,
				   .hubs = r->hubs,
				   .nhubs = NHUBS,
				   .audit = r->audit,
				   .state_dir = r->dir,
				   .template_dir = template_dir(),
				   .ports = &r->pm,
				   .offers = "",
				   .host = "unit-7",
				   .sys_root = r->sys};
	if (web_open(&r->ctx, r->l, err, sizeof err) != 0) {
		fprintf(stderr, "web_open: %s\n", err);
		return -1;
	}	tg_ctx = &r->ctx;

	if (webd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "webd_listen: %s\n", err);
		return -1;
	}
	r->w = (struct tweb){r->l, r->sock};
	return 0;
}

static void rig_down(struct rig *r)
{
	web_close(&r->ctx);
	for (int i = 0; i < NHUBS; i++)
		hub_free(r->hubs[i]);
	portcfg_free(r->pm.cfg, r->pm.n);
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
}

/* A session of user's (its token, one of the last four calls'). */
static const char *login_as(struct rig *r, const char *user)
{
	static char tok[4][SESSION_TOKEN_LEN + 1];
	static int next;
	char *t = tok[next++ % 4];
	const struct user *u = store_lookup(&r->st, user);
	t[0] = '\0';
	if (CHECK(u != NULL))
		CHECK(sessions_start(r->ctx.sessions, user, u->hash, web_mono_s(&r->ctx), t) == 0);
	return t;
}

/* METHOD path, as user's session (NULL: none), with the extra header lines and the body
 * (NULL: none). */
static void ask(struct rig *r, const char *method, const char *path, const char *tok,
		const char *extra, const char *body, struct resp *p)
{
	struct buf req = {0};
	buf_addf(&req, "%s %s HTTP/1.1\r\nHost: " HOST "\r\n", method, path);
	if (tok != NULL)
		buf_addf(&req, "Cookie: " WEB_COOKIE "=%s\r\n", tok);
	buf_addf(&req, "%s" XFF, extra != NULL ? extra : "");
	if (body != NULL)
		buf_addf(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n", strlen(body));
	buf_adds(&req, "Connection: close\r\n\r\n");
	if (body != NULL)
		buf_adds(&req, body);
	tweb_exchange(&r->w, req.p, req.len, p);
	buf_free(&req);
}

static const char *body_of(const struct resp *p)
{
	static char out[128 * 1024]; /* (the console page is over 70 KB) */
	snprintf(out, sizeof out, "%.*s", (int)p->body_len, p->body);
	return out;
}

static bool body_has(const struct resp *p, const char *s)
{
	return memmem(p->body, p->body_len, s, strlen(s)) != NULL;
}

static void check_fixture_body(const struct resp *p, const char *name)
{
	size_t wlen;
	char *want = slurp(fixture(name), &wlen);
	CHECK(want != NULL);
	if (want != NULL && (p->body_len != wlen || memcmp(p->body, want, wlen) != 0)) {
		size_t at = 0;
		while (at < wlen && at < p->body_len && p->body[at] == want[at])
			at++;
		fprintf(stderr, "the body differs from Go's %s at byte %zu (%zu bytes, want %zu)\n",
			name, at, p->body_len, wlen);
		t_failed = 1;
	}
	free(want);
}

/* The audit log's last line, without its time stamp and newline. */
static const char *last_audit(struct rig *r)
{
	static char out[1024];
	out[0] = '\0';
	char *s = slurp(r->auditlog, NULL);
	if (s == NULL)
		return out;
	size_t n = strlen(s);
	if (n > 0 && s[n - 1] == '\n')
		s[--n] = '\0';
	char *line = strrchr(s, '\n');
	line = line != NULL ? line + 1 : s;
	if (strlen(line) > 20)
		snprintf(out, sizeof out, "%s", line + 20);
	free(s);
	return out;
}

static void mkdirs(const char *path)
{
	char p[4096];
	snprintf(p, sizeof p, "%s", path);
	for (char *s = p + 1; *s != '\0'; s++)
		if (*s == '/') {
			*s = '\0';
			mkdir(p, 0755);
			*s = '/';
		}
	mkdir(p, 0755);
}

static void put_text(struct rig *r, const char *rel, const char *text)
{
	char path[4096], dir[4096];
	snprintf(path, sizeof path, "%s/%s", r->sys, rel);
	snprintf(dir, sizeof dir, "%s", path);
	*strrchr(dir, '/') = '\0';
	mkdirs(dir);
	put(path, text, strlen(text), 0644);
}

/* ---- the port as JSON ---- */

/* tools/opengear/fixture-gen/web apiPorts' state (keep the two in step). */
TEST(ports_json_matches_go)
{
	struct tm tm = {.tm_year = 2026 - 1900, .tm_mon = 11, .tm_mday = 13, .tm_hour = 10};
	time_t ten = timegm(&tm);
	struct timespec now = {ten + 600, 250000000};

	struct portcfg c1, c2, c3;
	portcfg_default(&c1);
	portcfg_default(&c2);
	snprintf(c2.name, sizeof c2.name, "router-7");
	c2.off = true;
	c2.line = (struct line){115200, 8, 'N', 1, true};
	c2.ssh_off = true;
	c2.ssh_port = 2222;
	c2.log_off = true;
	c2.alerts[0] = "panic";
	c2.alerts[1] = "a<b>&\xe2\x80\xa8" "c";
	c2.nalerts = 2;
	c2.idle_min = 30;
	snprintf(c2.device, sizeof c2.device, "cisco-ios");
	portcfg_default(&c3);
	c3.line = (struct line){300, 7, 'E', 2, false};

	struct hub_info i1 = {.state = "open", .line = line_default, .cts = true, .bytes_in = 12345,
			      .bytes_out = 678, .last_in = {now.tv_sec - 5, now.tv_nsec - 100000000}};
	struct hub_info i2 = {.state = "off", .off = true, .line = c2.line, .bytes_in = UINT64_MAX};
	struct hub_info i3 = {.state = "error: open /dev/ttyM2: <no> \"such\" & file \xff",
			      .line = c3.line, .dsr = true, .bytes_in = 1, .bytes_out = 2,
			      .last_in = {now.tv_sec - 34560001, now.tv_nsec + 100000000}};
	struct hub_presence who[2] = {
		{.id = 3, .user = "alice", .via = "web", .since = ten, .idle_s = 42},
		{.id = 4, .user = "bob", .via = "ssh, watching", .since = ten - 30, .idle_s = 0},
	};
	struct alerts_pending waits = {3, "the device sent: <a> & \0\xff", 25, {ten + 1, 120000000}};
	/* as if of an enrolled unit: ids 11, 9, 7 on port 3 */
	static const struct tag list[] = {{.id = 11}, {.id = 9}, {.id = 7}};
	static const uint16_t on[] = {0, 1, 2};
	struct tag_table tags = {.list = list, .n = 3, .on = on, .at = {0, 0, 0, 3}};
	struct web_port ports[3] = {
		{.n = 1, .cfg = &c1, .info = &i1, .who = who, .nwho = 2, .now = now, .access = "manage"},
		{.n = 2, .cfg = &c2, .info = &i2, .now = now, .access = "watch",
		 .alert = &waits, .tags = &tags},
		{.n = 3, .cfg = &c3, .info = &i3, .now = now, .access = "use", .tags = &tags},
	};
	struct buf b = {0};
	buf_adds(&b, "[");
	for (int i = 0; i < 3; i++) {
		if (i > 0)
			buf_adds(&b, ",");
		web_port_json(&b, &ports[i]);
	}
	buf_adds(&b, "]\n");
	size_t wlen;
	char *want = slurp(fixture("ports-api.json"), &wlen);
	REQUIRE(want != NULL);
	if (!CHECK(b.len == wlen && memcmp(b.p, want, wlen) == 0))
		fprintf(stderr, "got  %s\nwant %s", buf_str(&b), want);
	free(want);
	buf_free(&b);
}

TEST(uptime_text)
{
	char t[48];
	web_uptime_text(0, t);
	CHECK_STR(t, "0m");
	web_uptime_text(59, t);
	CHECK_STR(t, "0m");
	web_uptime_text(7 * 60 + 59, t);
	CHECK_STR(t, "7m");
	web_uptime_text(3600, t);
	CHECK_STR(t, "1h 0m");
	web_uptime_text(5 * 3600 + 12 * 60, t);
	CHECK_STR(t, "5h 12m");
	web_uptime_text(3 * 86400 + 4 * 3600 + 59, t);
	CHECK_STR(t, "3d 4h");
}

/* ---- the list ---- */

TEST(ports_only_watched)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "GET", "/api/ports", login_as(&r, "alice"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK_STR(hval(&p, "Content-Type"), "application/json");
	CHECK(hval(&p, "Tags-Version") == NULL);
	struct gj *v = NULL;
	char err[256];
	REQUIRE(gj_parse(p.body, p.body_len, &v, err, sizeof err) == 0);
	CHECK(v->type == GJ_ARRAY);
	int k = 0;
	for (const struct gj *e = v->child; e != NULL; e = e->next, k++) {
		CHECK(e->child != NULL && strcmp(e->child->key, "n") == 0);
		CHECK_STR(e->child->s, k == 0 ? "2" : "5");
	}
	CHECK_INT(k, 2);
	gj_free(v);
	CHECK(body_has(&p, "\"label\":\"port 2\""));
	CHECK(body_has(&p, "\"access\":\"use\""));
	CHECK(!body_has(&p, "\"tags\""));

	/* wendy watches port 3 only; the administrator sees all six */
	ask(&r, "GET", "/api/ports", login_as(&r, "wendy"), NULL, NULL, &p);
	CHECK(body_has(&p, "[{\"n\":3,"));
	CHECK(body_has(&p, "\"access\":\"watch\""));
	CHECK(!body_has(&p, "\"n\":4"));
	ask(&r, "GET", "/api/ports", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK(body_has(&p, "\"n\":6,"));
	CHECK(!body_has(&p, "\"access\":\"use\""));

	/* nobody's ports: [] */
	static const char none[] =
		"{\"users\":[{\"name\":\"admin\",\"hash\":\"$6$a$admin\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
		"{\"name\":\"alice\",\"hash\":\"$6$a$alice\",\"role\":\"user\",\"uid\":2001,\"ports\":[]}],\"next_uid\":2002}\n";
	put(r.users, none, strlen(none), 0600);
	ask(&r, "GET", "/api/ports", login_as(&r, "alice"), NULL, NULL, &p);
	CHECK_STR(body_of(&p), "[]\n");
	rig_down(&r);
}

/* ---- port settings ---- */

#define SETTINGS "{\"name\":\"router-7\",\"off\":false,\"line\":{\"baud\":115200,\"data_bits\":8," \
		 "\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":true},\"ssh_off\":false,\"ssh_port\":0," \
		 "\"log_off\":false,\"alerts\":[\"panic\"],\"idle_min\":30,\"device\":\"\"}"

TEST(put_port_admin)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "PUT", "/api/ports/2", login_as(&r, "admin"), ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK_STR(hval(&p, "Content-Type"), "application/json");
	CHECK(body_has(&p, "{\"n\":2,\"kind\":\"serial\",\"name\":\"router-7\",\"label\":\"router-7\",\"off\":false,"));
	CHECK(body_has(&p, "\"settings\":{\"baud\":115200,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,"
			   "\"rtscts\":true},\"line\":\"115200 8N1 RTS/CTS\""));
	CHECK(body_has(&p, "\"ssh_port\":3002,\"log_off\":false,\"alerts\":[\"panic\"],\"idle_min\":30,"));
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 port 2 settings: name \"router-7\", 115200 8N1 RTS/CTS, on, "
				  "SSH 3002, log off false, idle 30 min, device \"\", 1 alert texts");
	CHECK_STR(r.pm.cfg[1].name, "router-7");
	struct stat st;
	CHECK(stat(r.pm.path, &st) == 0);
	struct hub_info info;
	hub_info(r.hubs[1], &info);
	CHECK_INT(info.line.baud, 115200);

	/* the same again: 200 and recorded again (Go records every PUT that is taken) */
	ask(&r, "PUT", "/api/ports/2", login_as(&r, "admin"), ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 200);

	/* a manager of port 1 who is no administrator */
	ask(&r, "PUT", "/api/ports/1", login_as(&r, "carol"), ORIGIN,
	    "{\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"idle_min\":5}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(last_audit(&r), "carol 192.0.2.7 port 1 settings: name \"\", 9600 8N1, on, SSH 3001, log off "
				  "false, idle 5 min, device \"\", 0 alert texts");
	rig_down(&r);
}

TEST(put_port_refusals)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	const char *admin = login_as(&r, "admin");
	/* in Go's order: Origin, port, manager, size, body, settings */
	ask(&r, "PUT", "/api/ports/99", admin, NULL, "{", &p);
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"not from the SLC16's own pages\"}\n");
	ask(&r, "PUT", "/api/ports/2", admin, "Origin: https://" HOST "/\r\n", SETTINGS, &p);
	CHECK_INT(p.status, 403);
	ask(&r, "PUT", "/api/ports/7", admin, ORIGIN, "{", &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "{\"error\":\"no such port\"}\n");
	char big[WEB_SETTINGS_MAX + 2];
	memset(big, ' ', sizeof big - 1);
	big[0] = '{';
	big[sizeof big - 2] = '}';
	big[sizeof big - 1] = '\0';
	ask(&r, "PUT", "/api/ports/2", login_as(&r, "carol"), ORIGIN, big, &p);
	CHECK_INT(p.status, 403);
	ask(&r, "PUT", "/api/ports/2", admin, ORIGIN, big, &p);
	CHECK_INT(p.status, 413);
	check_body(&p, "{\"error\":\"too large\"}\n");
	big[sizeof big - 3] = '}';
	big[sizeof big - 2] = '\0'; /* 4096 bytes: taken, and invalid */
	ask(&r, "PUT", "/api/ports/2", admin, ORIGIN, big, &p);
	CHECK_INT(p.status, 400);
	check_body(&p, "{\"error\":\"speed 0 is not one the ports have\"}\n");
	ask(&r, "PUT", "/api/ports/2", admin, ORIGIN, "", &p);
	CHECK_INT(p.status, 400);
	check_body(&p, "{\"error\":\"not port settings: EOF\"}\n");
	ask(&r, "PUT", "/api/ports/2", admin, ORIGIN, "{\"extra\":1}", &p);
	check_body(&p, "{\"error\":\"not port settings: json: unknown field \\\"extra\\\"\"}\n");
	ask(&r, "PUT", "/api/ports/2", admin, ORIGIN,
	    "{\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"ssh_port\":3001}", &p);
	CHECK_INT(p.status, 400);
	check_body(&p, "{\"error\":\"SSH to ports 1 and 2 would both be on TCP port 3001\"}\n");
	/* nothing was written nor recorded */
	struct stat st;
	CHECK(stat(r.pm.path, &st) != 0);
	CHECK_STR(last_audit(&r), "");
	/* not logged in */
	ask(&r, "PUT", "/api/ports/2", NULL, ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 401);
	rig_down(&r);
}

TEST(put_port_not_manager)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "PUT", "/api/ports/2", login_as(&r, "alice"), ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 403);
	check_common(&p, true);
	check_body(&p, "{\"error\":\"only someone who manages the port may change it\"}\n");
	ask(&r, "PUT", "/api/ports/1", login_as(&r, "wendy"), ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"only someone who manages the port may change it\"}\n");
	rig_down(&r);
}

TEST(put_port_access_empty)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "PUT", "/api/ports/1", login_as(&r, "carol"), ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 200);
	CHECK(body_has(&p, "\"access\":\"\",\"device\":\"\",\"alert\":{\"count\":0,\"last\":\"\","
			   "\"at\":\"0001-01-01T00:00:00Z\"}}\n"));
	rig_down(&r);
}

TEST(put_port_trailing_data_taken)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "PUT", "/api/ports/3", login_as(&r, "admin"), ORIGIN, SETTINGS " {}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(r.pm.cfg[2].name, "router-7");
	ask(&r, "PUT", "/api/ports/4", login_as(&r, "admin"), ORIGIN,
	    "{\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},\"idle_min\":9}] not json",
	    &p);
	CHECK_INT(p.status, 200);
	CHECK_INT(r.pm.cfg[3].idle_min, 9);
	rig_down(&r);
}

TEST(port_path_not_canonical)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	const char *admin = login_as(&r, "admin");
	ask(&r, "PUT", "/api/ports/01", admin, ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "{\"error\":\"no such port\"}\n");
	ask(&r, "PUT", "/api/ports/+1", admin, ORIGIN, SETTINGS, &p);
	CHECK_INT(p.status, 404);
	ask(&r, "GET", "/port/01", admin, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "404 page not found\n");
	ask(&r, "POST", "/api/ports/01/sessions/1/disconnect", admin, ORIGIN, NULL, &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "{\"error\":\"no such port\"}\n");
	rig_down(&r);
}

/* ---- who is on ---- */

TEST(disconnect)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct client *bob = NULL, *eve = NULL;
	char err[256];
	REQUIRE(hub_attach(r.hubs[0], "bob", "ssh", false, &bob, err, sizeof err) == 0);
	REQUIRE(hub_attach(r.hubs[0], "eve", "web, watching", true, &eve, err, sizeof err) == 0);
	static struct resp p;
	char path[128];

	/* the list shows them */
	ask(&r, "GET", "/api/ports", login_as(&r, "carol"), NULL, NULL, &p);
	CHECK(body_has(&p, "\"user\":\"bob\",\"via\":\"ssh\",\"since\":\""));
	CHECK(body_has(&p, "\"user\":\"eve\",\"via\":\"web, watching\""));

	snprintf(path, sizeof path, "/api/ports/1/sessions/%u/disconnect", client_id(bob));
	ask(&r, "POST", path, login_as(&r, "carol"), ORIGIN, NULL, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK(body_has(&p, "{\"n\":1,"));
	CHECK(body_has(&p, "\"access\":\"\""));
	CHECK(!body_has(&p, "\"user\":\"bob\""));
	CHECK(body_has(&p, "\"user\":\"eve\""));
	CHECK_STR(last_audit(&r), "carol 192.0.2.7 disconnected bob (ssh) from port 1");
	CHECK_INT(client_end(bob), CLIENT_DISCONNECTED);

	/* the same id again: gone; a bad id; an id past 64 bits */
	ask(&r, "POST", path, login_as(&r, "carol"), ORIGIN, NULL, &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "{\"error\":\"no such session on the port (it may have ended)\"}\n");
	ask(&r, "POST", "/api/ports/1/sessions/x/disconnect", login_as(&r, "carol"), ORIGIN, NULL, &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "{\"error\":\"no such session\"}\n");
	ask(&r, "POST", "/api/ports/1/sessions/+2/disconnect", login_as(&r, "carol"), ORIGIN, NULL, &p);
	check_body(&p, "{\"error\":\"no such session\"}\n");
	ask(&r, "POST", "/api/ports/1/sessions/18446744073709551616/disconnect", login_as(&r, "carol"),
	    ORIGIN, NULL, &p);
	check_body(&p, "{\"error\":\"no such session\"}\n");
	ask(&r, "POST", "/api/ports/1/sessions/18446744073709551615/disconnect", login_as(&r, "carol"),
	    ORIGIN, NULL, &p);
	check_body(&p, "{\"error\":\"no such session on the port (it may have ended)\"}\n");
	/* a leading zero is a number (strconv.ParseUint) */
	snprintf(path, sizeof path, "/api/ports/1/sessions/0%u/disconnect", client_id(eve));
	ask(&r, "POST", path, login_as(&r, "admin"), ORIGIN, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 disconnected eve (web, watching) from port 1");

	/* manage's checks: Origin, the port, the right */
	ask(&r, "POST", path, login_as(&r, "carol"), NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"not from the SLC16's own pages\"}\n");
	ask(&r, "POST", "/api/ports/2/sessions/1/disconnect", login_as(&r, "alice"), ORIGIN, NULL, &p);
	CHECK_INT(p.status, 403);
	check_body(&p, "{\"error\":\"only someone who manages the port may do that\"}\n");
	hub_detach(bob);
	hub_detach(eve);
	rig_down(&r);
}

static atomic_bool flash_stopped, flash_reached;

static void flash_step(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (strcmp(what, "audit") != 0)
		return;
	atomic_store(&flash_reached, true);
	while (atomic_load(&flash_stopped))
		usleep(1000);
}

/* While the flash stands still, carol ends bob's sessions after filling the own lines about the
 * port: both names are in the log. */
TEST(disconnect_in_a_stall)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct saver *sv = saver_new(r.l);
	REQUIRE(sv != NULL);
	atomic_store(&flash_stopped, true);
	atomic_store(&flash_reached, false);
	safefile_set_step(flash_step, NULL);
	audit_set_saver(r.audit, sv);
	audit_record(r.audit, AUDIT_ADMIN, "x", "", "first");
	while (!atomic_load(&flash_reached))
		usleep(1000);
	for (int i = 0; i < 20; i++)
		audit_port(r.audit, 1, "carol", "", "terminal on port 1");
	const char *tok = login_as(&r, "carol");
	for (int i = 0; i < 6; i++) {
		struct client *bob = NULL;
		char err[256], path[128];
		static struct resp p;
		REQUIRE(hub_attach(r.hubs[0], "bob", "ssh", false, &bob, err, sizeof err) == 0);
		snprintf(path, sizeof path, "/api/ports/1/sessions/%u/disconnect", client_id(bob));
		ask(&r, "POST", path, tok, ORIGIN, NULL, &p);
		CHECK_INT(p.status, 200);
		hub_detach(bob);
	}
	atomic_store(&flash_stopped, false);
	audit_set_saver(r.audit, NULL);
	safefile_set_step(NULL, NULL);
	char *log = slurp(r.auditlog, NULL);
	REQUIRE(log != NULL);
	CHECK(strstr(log, " carol 192.0.2.7 disconnected bob (ssh) from port 1\n") != NULL);
	char want[80];
	snprintf(want, sizeof want, " carol - ended %d more sessions of bob on port 1, ", 6 - AUDIT_ENDED_LINES);
	CHECK(strstr(log, want) != NULL);
	free(log);
	saver_free(sv);
	rig_down(&r);
}

/* ---- the pages ---- */

static const char *const admin_ids[] = {"id=\"users\"",   "id=\"users-open\"",    "id=\"activity\"",
					"id=\"setup\"",   "id=\"settings-open\"", "id=\"network\"",
					"id=\"net-form\""};

TEST(console_page_admin_elements)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "GET", "/", login_as(&r, "alice"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	check_fixture_body(&p, "console-user.html");
	for (size_t i = 0; i < sizeof admin_ids / sizeof admin_ids[0]; i++)
		CHECK(!body_has(&p, admin_ids[i]));
	ask(&r, "GET", "/", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_fixture_body(&p, "console-admin.html");
	CHECK(body_has(&p, "id=\"users\""));
	/* not logged in */
	ask(&r, "GET", "/", NULL, NULL, NULL, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	rig_down(&r);
}

TEST(host_default_hidden)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.ctx.host = "Con-NG";
	static struct resp p;
	ask(&r, "GET", "/", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_fixture_body(&p, "console-host-empty.html");
	/* /api/me gives the name as it is */
	ask(&r, "GET", "/api/me", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK(body_has(&p, "{\"host\":\"Con-NG\","));
	/* the system's own name when none is set */
	r.ctx.host = NULL;
	char h[256] = "";
	gethostname(h, sizeof h - 1);
	ask(&r, "GET", "/api/me", login_as(&r, "admin"), NULL, NULL, &p);
	struct buf want = {0};
	buf_adds(&want, "{\"host\":");
	gj_quote(&want, h, strlen(h));
	CHECK(body_has(&p, buf_str(&want)));
	buf_free(&want);
	rig_down(&r);
}

TEST(port_page)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "GET", "/port/1", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	check_fixture_body(&p, "port-1.html");
	/* not watched; not a port; a port beyond the unit's */
	ask(&r, "GET", "/port/1", login_as(&r, "alice"), NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	check_body(&p, "404 page not found\n");
	ask(&r, "GET", "/port/7", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	/* wendy watches port 3: data-access watch, the name and the live line */
	char err[256];
	struct portcfg c;
	portcfg_default(&c);
	snprintf(c.name, sizeof c.name, "router-7");
	c.line.baud = 115200;
	c.line.rtscts = true;
	REQUIRE(portmgr_set(&r.pm, 3, &c, "admin", err, sizeof err) == 0);
	ask(&r, "GET", "/port/3", login_as(&r, "wendy"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(body_has(&p, "data-access=\"watch\""));
	CHECK(body_has(&p, "data-name=\"router-7\""));
	CHECK(body_has(&p, "115200 8N1 RTS/CTS"));
	rig_down(&r);
}

/* ---- me and status ---- */

TEST(me_offers)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct resp p;
	ask(&r, "GET", "/api/me", login_as(&r, "alice"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK_STR(hval(&p, "Content-Type"), "application/json");
	check_body(&p, "{\"host\":\"unit-7\",\"offers\":[],\"ports\":6,\"role\":\"user\",\"user\":\"alice\"}\n");
	r.ctx.offers = "bank network";
	ask(&r, "GET", "/api/me", login_as(&r, "admin"), NULL, NULL, &p);
	check_body(&p, "{\"host\":\"unit-7\",\"offers\":[\"bank\",\"network\"],\"ports\":6,\"role\":\"admin\","
		       "\"user\":\"admin\"}\n");
	ask(&r, "GET", "/", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK(body_has(&p, "data-offers=\"bank network\""));
	r.ctx.offers = NULL;
	ask(&r, "GET", "/api/me", login_as(&r, "admin"), NULL, NULL, &p);
	CHECK(body_has(&p, "\"offers\":[],"));
	/* not logged in */
	ask(&r, "GET", "/api/me", NULL, NULL, NULL, &p);
	CHECK_INT(p.status, 401);
	rig_down(&r);
}

TEST(status_keys)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	put_text(&r, "proc/uptime", "97200.73 1234.00\n");
	put_text(&r, "proc/meminfo", "MemTotal:          60000 kB\nMemFree:            1000 kB\n"
				     "MemAvailable:      45000 kB\nBuffers:  12 kB\n");
	put_text(&r, "proc/cmdline", "console=ttyS0 x15.bank=1\n");
	put_text(&r, "sys/class/hwmon/hwmon0/name", "other\n");
	put_text(&r, "sys/class/hwmon/hwmon0/temp1_input", "99000\n");
	put_text(&r, "sys/class/hwmon/hwmon1/name", "ad7414\n");
	put_text(&r, "sys/class/hwmon/hwmon1/temp1_input", "41500\n");
	r.ctx.logs_dir = r.dir;
	static struct resp p;
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	check_common(&p, true);
	CHECK_STR(hval(&p, "Content-Type"), "application/json");
	check_body(&p, "{\"mem_used_pct\":25,\"uptime\":\"1d 3h\"}\n");

	/* offered: bank, temperature, logcard */
	r.ctx.offers = "bank logcard temperature";
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	CHECK(strncmp(body_of(&p), "{\"bank\":1,\"logcard\":{\"free_mb\":", 31) == 0);
	CHECK(body_has(&p, ",\"free_pct\":"));
	CHECK(body_has(&p, "},\"mem_used_pct\":25,\"temp_c\":41.5,\"uptime\":\"1d 3h\"}\n"));
	put_text(&r, "proc/cmdline", "x15.bank=10 bank=1\n");
	put_text(&r, "sys/class/hwmon/hwmon1/temp1_input", "-2000\n");
	r.ctx.logs_dir = NULL;
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	check_body(&p, "{\"bank\":2,\"mem_used_pct\":25,\"temp_c\":-2,\"uptime\":\"1d 3h\"}\n");

	/* the unit's own words, when offered: root's scripts write them, JSON escapes them */
	put_text(&r, "run/con-ng/status-notes", "second image\nsettings: \"USB\" copy <b>\n");
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	CHECK(!body_has(&p, "notes"));
	r.ctx.offers = "notes";
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	check_body(&p, "{\"mem_used_pct\":25,\"notes\":[\"second image\",\"settings: \\\"USB\\\" copy \\u003cb\\u003e\"],\"uptime\":\"1d 3h\"}\n");
	put_text(&r, "run/con-ng/status-notes", "");
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	check_body(&p, "{\"mem_used_pct\":25,\"uptime\":\"1d 3h\"}\n");

	/* nothing readable: only what is always known (bank, when offered) */
	put_text(&r, "proc/uptime", "x\n");
	put_text(&r, "proc/meminfo", "MemTotal: 0 kB\n");
	r.ctx.offers = "";
	ask(&r, "GET", "/api/status", login_as(&r, "wendy"), NULL, NULL, &p);
	check_body(&p, "{}\n");
	rig_down(&r);
}
