/* SPDX-License-Identifier: GPL-2.0-only */
/* test_web_systems: the defined systems' API against the Go service's answers (systems.txt,
 * tools/opengear/fixture-gen/web/systems.go), over the real store and the real ports'
 * manager, with the stand-ins for the programs; then what this unit adds: the bound on the
 * answers that wait, and an asker that goes away. */
#include "t.h"
#include "tpty.h"

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/wait.h>

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "safefile.h"
#include "sshkey.h"
#include "sysmgr.h"
#include "sysproc.h"
#include "service.h"
#include "systems.h"
#include "telnet.h"

struct rig {
	struct tapi a; /* first: the wait step is given it */
	struct systems *store;
	char ssh[2300], probe[2300], run[2300], askpass[PATH_MAX + 64];
};

static void on_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	(void)m;
	audit_record(((struct rig *)arg)->a.audit, AUDIT_ADMIN, by, "", "%s", text);
}

static void on_session(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	(void)m;
	audit_event(((struct rig *)arg)->a.audit, by, "", "%s", text);
}

static void wait_key(struct tapi *a)
{
	struct rig *r = (struct rig *)a;
	for (int i = 0; systems_key_making(r->store) && i < 2000; i++)
		loop_once(a->l, 5);
	CHECK(!systems_key_making(r->store));
}

static void copy(const char *from, const char *to)
{
	char p[2300];
	size_t n;
	snprintf(p, sizeof p, "../systems/%s", from);
	char *s = slurp(fixture(p), &n);
	REQUIRE(s != NULL);
	put(to, s, n, 0755);
	free(s);
}

static void up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	REQUIRE(tapi_up(&r->a) == 0);
	char err[600] = "", keygen[PATH_MAX], exe[PATH_MAX];
	REQUIRE(realpath(fixture("../systems/fake-ssh-keygen"), keygen) != NULL);
	ssize_t k = readlink("/proc/self/exe", exe, sizeof exe - 1);
	REQUIRE(k > 0);
	exe[k] = '\0';
	*strrchr(exe, '/') = '\0';
	snprintf(r->askpass, sizeof r->askpass, "%s/../con-askpass", exe);
	snprintf(r->ssh, sizeof r->ssh, "%s/ssh", r->a.dir);
	snprintf(r->probe, sizeof r->probe, "%s/probe", r->a.dir);
	snprintf(r->run, sizeof r->run, "%s/run", r->a.dir);
	copy("web-ssh", r->ssh);
	copy("web-probe", r->probe);
	sysproc_min_kb = 0;
	const struct systems_opts so = {.dir = r->a.dir, .l = r->a.l, .audit = on_audit, .audit_arg = r,
					.keygen = keygen, .run = r->run, .saver = r->a.ctx.saver};
	r->store = systems_open(&so, err, sizeof err);
	REQUIRE(r->store != NULL);
	const struct sysmgr_opts mo = {.l = r->a.l, .store = r->store, .run = r->run, .client = r->ssh,
				       .askpass = r->askpass, .probe = r->probe, .saver = r->a.ctx.saver,
				       .audit = on_session, .audit_arg = r};
	r->a.ctx.systems = sysmgr_new(&mo, err, sizeof err);
	if (r->a.ctx.systems == NULL)
		fprintf(stderr, "%s\n", err);
	REQUIRE(r->a.ctx.systems != NULL);
	static const int none[1];
	CHECK(store_create(&r->a.st, "vic", "vic's password", "user", none, 0, NULL, 0, false, err, sizeof err) == 0);
	r->a.wait = wait_key;
}

static void down(struct rig *r)
{
	struct sysmgr *m = r->a.ctx.systems;
	/* the order the service stops in: the web, then the systems */
	webd_close(&r->a.ctx);
	sysmgr_free(m);
	r->a.ctx.systems = NULL;
	systems_free(r->store);
	tapi_down(&r->a);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
}

TEST(systems_api_matches_go)
{
	static struct rig r;
	int asks = 0;
	if (!TELNET_HERE)
		t_skip("built without Telnet, which the transcript has");
	up(&r);
	tapi_replay(&r.a, "systems.txt", &asks);
	CHECK(asks > 300);
	down(&r);
}

#define POSTX(r, path, body, p) tapi_ask(&(r)->a, "POST", path, "admin", "ok", body, p)

/* Built without the Telnet client: a system cannot be made one reached by it, and the page is
 * not told that it can. */
TEST(telnet_left_out)
{
	static struct rig r;
	static struct resp p;
	bool offered = strstr(" " SERVICE_OFFERS " ", " telnet ") != NULL;
	CHECK(offered == TELNET_HERE);
	up(&r);
	POSTX(&r, "/api/systems", "{\"name\":\"sw\",\"host\":\"h.example\",\"protocol\":\"telnet\"}", &p);
	CHECK_INT(p.status, TELNET_HERE ? 201 : 400);
	if (!TELNET_HERE)
		CHECK_STR(tapi_body(&p), "{\"error\":\"" TELNET_LEFT_OUT "\"}\n");
	down(&r);
}

/* A screen is kept here for mothership: nothing is saved for its login. */
TEST(screen_has_no_password)
{
	static struct rig r;
	static struct resp p;
	up(&r);
	POSTX(&r, "/api/systems", "{\"n\":101,\"name\":\"desk\",\"host\":\"h.example\",\"protocol\":\"vnc\",\"screen\":{\"user\":\"op\"}}", &p);
	CHECK_INT(p.status, 201);
	CHECK(strstr(tapi_body(&p), "\"tcp_port\":5900") != NULL);
	tapi_ask(&r.a, "PUT", "/api/systems/101/secret", "admin", "ok", "{\"password\":\"x\"}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" SYSTEMS_SCREEN_PASSWORD "\"}\n");
	down(&r);
}

TEST(without_a_store_every_route_says_why)
{
	static struct rig r;
	static struct resp p;
	char err[300];
	up(&r);
	struct sysmgr *m = r.a.ctx.systems;
	r.a.ctx.systems = NULL;
	tapi_ask(&r.a, "GET", "/api/systems", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 503);
	CHECK_STR(tapi_body(&p), "{\"error\":\"the defined systems could not be read when the service started (see its log)\"}\n");
	const struct systems_opts so = {.dir = r.a.dir, .l = r.a.l};
	struct systems *bad = systems_broken(&so, "systems.json: unexpected end of JSON input");
	char run[2400];
	snprintf(run, sizeof run, "%s/run2", r.a.dir);
	const struct sysmgr_opts mo = {.l = r.a.l, .store = bad, .run = run, .client = r.ssh};
	r.a.ctx.systems = sysmgr_new(&mo, err, sizeof err);
	REQUIRE(r.a.ctx.systems != NULL);
	static const char *const paths[][2] = {{"GET", "/api/systems"}, {"POST", "/api/systems"}, {"DELETE", "/api/systems/101"},
					       {"POST", "/api/system-keys"}, {"DELETE", "/api/system-keys/job"}};
	for (size_t i = 0; i < sizeof paths / sizeof paths[0]; i++) {
		tapi_ask(&r.a, paths[i][0], paths[i][1], "admin", "ok", NULL, &p);
		CHECK_INT(p.status, 503);
		CHECK_STR(tapi_body(&p), "{\"error\":\"the defined systems could not be loaded: systems.json: unexpected end of JSON input\"}\n");
	}
	sysmgr_free(r.a.ctx.systems);
	systems_free(bad);
	r.a.ctx.systems = m;
	down(&r);
}

/* A client on a system's terminal is seen, and may be ended by one who manages it; the login
 * test says "in use" meanwhile. */
TEST(sessions_and_tests)
{
	static struct rig r;
	static struct resp p;
	struct client *c;
	char err[300];
	up(&r);
	static const char fake[] = "#!/bin/sh\n\"$SSH_ASKPASS\" \"a@h's password: \" >/dev/null\nprintf 'sys> '\nread x\n";
	put(r.ssh, fake, sizeof fake - 1, 0755);
	POSTX(&r, "/api/systems", "{\"name\":\"sw\",\"host\":\"h.example\",\"username\":\"a\"}", &p);
	CHECK_INT(p.status, 201);
	tapi_ask(&r.a, "PUT", "/api/systems/101/secret", "admin", "ok", "{\"password\":\"Pa55\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK(systems_pin(r.store, 101, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE=", err, sizeof err) == 0);
	POSTX(&r, "/api/systems/101/test", NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"ok\":true,\"how\":\"password\"}\n");
	tapi_ask(&r.a, "PUT", "/api/users/vic", "admin", "ok", "{\"systems\":{\"101\":\"manage\"}}", &p);
	CHECK(hub_attach(web_hub(&r.a.ctx, 101), "admin", "web", false, &c, err, sizeof err) == 0);
	POSTX(&r, "/api/systems/101/test", NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"ok\":true,\"in_use\":true}\n");
	tapi_ask(&r.a, "GET", "/api/ports", "vic", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"via\":\"web\"") != NULL);
	tapi_ask(&r.a, "POST", "/api/ports/101/sessions/1/disconnect", "vic", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "\"kind\":\"system\",\"host\":\"h.example\"") != NULL);
	hub_detach(c);
	char *log = tapi_audit_text(&r.a);
	CHECK(strstr(log, "vic 192.0.2.7 disconnected admin (web) from NET-A\n") != NULL);
	CHECK(strstr(log, "admin 192.0.2.7 system NET-A login test by admin: ok\n") != NULL);
	CHECK(strstr(log, "login test by admin: ok (in use)\n") != NULL);
	CHECK(strstr(log, "Pa55") == NULL);
	free(log);
	/* what is changed is in the record's second file too; sessions and tests are not */
	char keep[2300];
	snprintf(keep, sizeof keep, "%s" AUDIT_KEEP, r.a.auditlog);
	log = slurp(keep, NULL);
	REQUIRE(log != NULL);
	CHECK(strstr(log, "admin 192.0.2.7 system NET-A credentials changed: password set\n") != NULL);
	CHECK(strstr(log, "user vic changed: systems") != NULL);
	CHECK(strstr(log, "login test") == NULL && strstr(log, "disconnected") == NULL && strstr(log, "opened by") == NULL);
	free(log);
	down(&r);
}

/* A system has no speed to find and no tags; its alerts can be acknowledged (none wait). */
/* A system whose log stopped for the day says so, with why; the others say nothing. */
TEST(log_stopped)
{
	static struct rig r;
	static struct resp p;
	char err[300], line[101];
	up(&r);
	const struct portlog_opts po = {.in_ram = -1};
	struct portlog *pl = portlog_start_opts(r.a.dir, 1, 1, &po);
	const struct sysmgr_opts mo = {.l = r.a.l, .store = r.store, .run = r.run, .client = r.ssh, .askpass = r.askpass,
				       .probe = r.probe, .audit = on_audit, .audit_arg = &r, .pl = pl, .log_dir = r.a.dir};
	sysmgr_free(r.a.ctx.systems);
	r.a.ctx.systems = sysmgr_new(&mo, err, sizeof err);
	REQUIRE(pl != NULL && r.a.ctx.systems != NULL);
	POSTX(&r, "/api/systems", "{\"name\":\"sw\",\"host\":\"h.example\",\"username\":\"a\"}", &p);
	POSTX(&r, "/api/systems", "{\"name\":\"lab\",\"host\":\"l.example\",\"username\":\"a\"}", &p);
	memset(line, 'x', 100);
	line[99] = '\n';
	for (int i = 0; i < 20000; i++) {
		portlog_data(pl, 101, line, 100);
		if (i % 200 == 0)
			portlog_sync(pl);
	}
	portlog_sync(pl);
	tapi_ask(&r.a, "GET", "/api/systems", "admin", NULL, NULL, &p);
	const char *at = strstr(tapi_body(&p), ",\"log_stopped\":\"for today at ");
	CHECK(at != NULL && strstr(at, " UTC: more than 1 MiB came\"},{\"n\":102,") != NULL);
	CHECK(at != NULL && strstr(at + 20, "log_stopped") == NULL);
	down(&r);
	portlog_stop(pl);
}

TEST(what_only_serial_ports_have)
{
	static struct rig r;
	static struct resp p;
	up(&r);
	POSTX(&r, "/api/systems", "{\"name\":\"sw\",\"host\":\"h.example\",\"username\":\"a\"}", &p);
	CHECK_INT(p.status, 201);
	POSTX(&r, "/api/ports/101/findspeed", NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(tapi_body(&p), "{\"error\":\"no such port\"}\n");
	POSTX(&r, "/api/ports/101/alerts/ack", "{}", &p);
	CHECK_INT(p.status, 200);
	put(path_in(r.a.dir, "mothership.json"), "{}", 2, 0600);
	tapi_ask(&r.a, "POST", "/api/ports/101/tags", "vic", "ok", "{\"tags\":[1]}", &p);
	CHECK_INT(p.status, 404);
	POSTX(&r, "/api/ports/101/tags", "{\"tags\":[1]}", &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(tapi_body(&p), "{\"error\":\"no such port\"}\n");
	tapi_ask(&r.a, "GET", "/api/ports", "admin", NULL, NULL, &p);
	const char *sys = strstr(tapi_body(&p), "{\"n\":101,");
	CHECK(sys != NULL && strstr(sys, "\"tags\":[]") != NULL);
	tapi_ask(&r.a, "GET", "/port/101", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "tagchip") == NULL);
	down(&r);
}

/* Three answers may wait (webd.h's WEBD_HOLD_JOBS); the next is told to come again, and the console's own requests go
 * on. Those whose asker is gone (here: the service stops) end their programs. */
TEST(the_waiting_answers_are_bounded)
{
	static struct rig r;
	static struct resp p;
	char err[300];
	up(&r);
	static const char fake[] = "#!/bin/sh\nexec sleep 60\n";
	put(r.ssh, fake, sizeof fake - 1, 0755);
	struct cli c[WEBD_HOLD_JOBS];
	for (int i = 0; i < WEBD_HOLD_JOBS + 1; i++) {
		char b[100], path[80];
		snprintf(b, sizeof b, "{\"name\":\"s%d\",\"host\":\"h\",\"username\":\"a\"}", i);
		POSTX(&r, "/api/systems", b, &p);
		CHECK(systems_pin(r.store, 101 + i, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE=", err, sizeof err) == 0);
		CHECK(systems_set_password(r.store, 101 + i, "x", err, sizeof err) == 0);
		snprintf(path, sizeof path, "/api/systems/%d/test", 101 + i);
		if (i == WEBD_HOLD_JOBS) {
			POSTX(&r, path, NULL, &p);
			CHECK_INT(p.status, 429);
			CHECK_STR(tapi_body(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
			break;
		}
		struct buf q = {0};
		buf_addf(&q, "POST %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN
			     "Connection: close\r\n\r\n", path, tapi_login(&r.a, "admin"));
		cli_open(&r.a.w, &c[i]);
		cli_send(&c[i], q.p, q.len);
		buf_free(&q);
		for (int k = 0; k < 20; k++)
			loop_once(r.a.l, 5);
		CHECK_INT(sysmgr_open(r.a.ctx.systems), i + 1);
	}
	POSTX(&r, "/api/systems/101/hostkey/fetch", NULL, &p);
	CHECK_INT(p.status, 429);
	tapi_ask(&r.a, "GET", "/api/systems", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	down(&r);
	for (int i = 0; i < WEBD_HOLD_JOBS; i++)
		cli_close(&c[i]);
}

/* ---- the saves ---- */

static pthread_t loop_thread;
static atomic_bool still;       /* the flash stands still at a "create" */
static atomic_int standing, on_loop;

static void step(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (pthread_equal(pthread_self(), loop_thread))
		atomic_fetch_add(&on_loop, 1);
	if (strcmp(what, "create") != 0)
		return;
	while (atomic_load(&still)) {
		atomic_store(&standing, 1);
		usleep(1000);
	}
	atomic_store(&standing, 0);
}

static void saves_up(struct rig *r)
{
	up(r);
	static const char offer[] = "{\"software\":\"SSH-1.99-Cisco-1.25\",\"kex\":[\"diffie-hellman-group1-sha1\"],"
				    "\"hostkeys\":[\"ssh-rsa\"],\"ciphers\":[\"aes256-cbc\"],\"macs\":[\"hmac-sha1\"]}";
	static const char key[] = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE=\n";
	put(path_in(r->a.dir, "offer"), offer, sizeof offer - 1, 0600);
	put(path_in(r->a.dir, "scan-key"), key, sizeof key - 1, 0600);
	audit_set_saver(r->a.audit, r->a.ctx.saver); /* as the service */
	loop_thread = pthread_self();
	atomic_store(&on_loop, 0);
	atomic_store(&still, false);
	atomic_store(&standing, 0);
	safefile_set_step(step, NULL);
}

static void saves_down(struct rig *r)
{
	saver_drain(r->a.ctx.saver);
	audit_set_saver(r->a.audit, NULL);
	safefile_set_step(NULL, NULL);
	down(r);
}

static void start(struct rig *r, struct cli *c, const char *user, const char *method, const char *path, const char *body)
{
	struct buf q = {0};
	buf_addf(&q, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN
		     TAPI_XFF "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
		 method, path, tapi_login(&r->a, user), strlen(body), body);
	cli_open(&r->a.w, c);
	cli_send(c, q.p, q.len);
	buf_free(&q);
}

static void until_standing(struct rig *r)
{
	for (int i = 0; i < 5000 && !atomic_load(&standing); i++)
		loop_once(r->a.l, 2);
	CHECK(atomic_load(&standing));
}

static int answer(struct rig *r, struct cli *c, struct resp *p)
{
	CLI_UNTIL(&r->a.w, c, c->eof);
	CHECK(c->eof);
	take_apart(p, &c->got, c->eof);
	cli_close(c);
	return p->status;
}

/* The JSON body that pastes the throwaway key. */
static void paste_body(struct buf *b, const char *name)
{
	size_t n;
	char *pem = slurp(fixture("../systems/keys/throwaway-test-key-ed25519-openssh"), &n);
	REQUIRE(pem != NULL);
	buf_addf(b, "{\"name\":\"%s\",\"private_key\":", name);
	gj_quote(b, pem, n);
	buf_adds(b, "}");
	free(pem);
}

/* Every change waits for its flash while the console goes on: nothing is written on the loop's
 * thread, others see the settings as they were, and the answer comes with the change. */
TEST(saves_beside_the_loop)
{
	static struct rig r;
	static struct resp p;
	struct buf key = {0};
	saves_up(&r);
	paste_body(&key, "k");
	const struct { const char *method, *path, *body; int status; const char *before; } steps[] = {
		{"POST", "/api/systems", "{\"name\":\"sw\",\"host\":\"h\",\"username\":\"a\"}", 201, "[]"},
		{"PUT", "/api/systems/101/secret", "{\"password\":\"Pa55\"}", 200, "\"password_set\":false"},
		{"PUT", "/api/systems/101", "{\"name\":\"sw2\",\"host\":\"h\",\"username\":\"a\"}", 200, "\"name\":\"sw\""},
		{"POST", "/api/systems/101/connect", "", 200, "\"algorithms\":{}"},
		{"POST", "/api/systems/101/hostkey/accept",
		 "{\"fingerprint\":\"FP\"}", 200, "\"host_key_fingerprint\":\"\""},
		{"POST", "/api/system-keys", key.p, 201, NULL},
		{"DELETE", "/api/system-keys/k", "", 204, NULL},
		{"DELETE", "/api/systems/101", "", 204, "\"name\":\"sw2\""},
	};
	for (size_t i = 0; i < sizeof steps / sizeof steps[0]; i++) {
		struct cli c;
		atomic_store(&still, true);
		char body[200];
		if (strstr(steps[i].path, "accept") != NULL) {
			unsigned char blob[SSHKEY_BLOB_MAX];
			char fp[SSHKEY_FP_LEN];
			long n = sshkey_line_blob("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE=", false, blob, sizeof blob);
			sshkey_fingerprint(blob, (size_t)n, fp);
			snprintf(body, sizeof body, "{\"fingerprint\":\"%s\"}", fp);
		}
		start(&r, &c, "admin", steps[i].method, steps[i].path,
		      strstr(steps[i].path, "accept") != NULL ? body : steps[i].body);
		until_standing(&r);
		CHECK(c.got.len == 0);
		tapi_ask(&r.a, "GET", "/api/systems", "admin", NULL, NULL, &p);
		CHECK_INT(p.status, 200);
		if (steps[i].before != NULL && !CHECK(strstr(tapi_body(&p), steps[i].before) != NULL))
			fprintf(stderr, "%zu: %s\n", i, tapi_body(&p));
		atomic_store(&still, false);
		if (!CHECK_INT(answer(&r, &c, &p), steps[i].status))
			fprintf(stderr, "%zu: %s\n", i, tapi_body(&p));
	}
	CHECK_INT(atomic_load(&on_loop), 0);
	buf_free(&key);
	saves_down(&r);
}

/* An administrator made an ordinary user by a change on its way: what they asked for after it
 * is refused at its turn, a pasted key too. */
TEST(systems_rights_taken_meanwhile)
{
	static struct rig r;
	static struct resp p;
	struct buf key = {0};
	saves_up(&r);
	paste_body(&key, "k");
	POSTX(&r, "/api/systems", "{\"name\":\"sw\",\"host\":\"h\",\"username\":\"a\"}", &p);
	tapi_ask(&r.a, "PUT", "/api/users/vic", "admin", "ok", "{\"role\":\"admin\"}", &p);
	REQUIRE(p.status == 200);
	atomic_store(&still, true);
	struct cli first, c[4];
	start(&r, &first, "admin", "PUT", "/api/users/vic", "{\"role\":\"user\",\"ports\":[]}");
	until_standing(&r);
	start(&r, &c[0], "vic", "POST", "/api/systems", "{\"name\":\"mine\",\"host\":\"h\",\"username\":\"a\"}");
	start(&r, &c[1], "vic", "PUT", "/api/systems/101/secret", "{\"password\":\"mine\"}");
	start(&r, &c[2], "vic", "DELETE", "/api/systems/101", "");
	start(&r, &c[3], "vic", "POST", "/api/system-keys", key.p);
	for (int i = 0; i < 100; i++)
		loop_once(r.a.l, 5);
	atomic_store(&still, false);
	CHECK_INT(answer(&r, &first, &p), 200);
	for (int i = 0; i < 4; i++)
		CHECK_INT(answer(&r, &c[i], &p), 403);
	CHECK_INT(systems_count(r.store), 1);
	struct syscreds cr;
	char err[300];
	CHECK_INT(systems_credentials(r.store, 101, &cr, err, sizeof err), 0);
	CHECK_STR(systems_key_fingerprint(r.store, "k"), "");
	buf_free(&key);
	saves_down(&r);
}

/* A pasted key whose browser has gone is kept; the grants left at a number are gone from the
 * users' file before a system is there. */
TEST(asker_gone_and_old_grants)
{
	static struct rig r;
	static struct resp p;
	struct buf key = {0};
	char err[300];
	size_t n;
	saves_up(&r);
	paste_body(&key, "k");
	POSTX(&r, "/api/systems", "{\"name\":\"sw\",\"host\":\"h\",\"username\":\"a\"}", &p);
	tapi_ask(&r.a, "PUT", "/api/users/vic", "admin", "ok", "{\"systems\":{\"101\":\"manage\"}}", &p);
	CHECK_INT(p.status, 200);
	CHECK_INT(systems_remove(r.store, 101, "admin", NULL, err, sizeof err), 0); /* the grant is left */
	POSTX(&r, "/api/systems", "{\"name\":\"new\",\"host\":\"h\",\"username\":\"a\"}", &p);
	CHECK_INT(p.status, 201);
	char *users = slurp(r.a.st.path, &n);
	CHECK(users != NULL && strstr(users, "\"101\"") == NULL);
	free(users);
	struct cli c;
	atomic_store(&still, true);
	start(&r, &c, "admin", "POST", "/api/system-keys", key.p);
	until_standing(&r);
	cli_close(&c);
	for (int i = 0; i < 10; i++)
		loop_once(r.a.l, 2);
	atomic_store(&still, false);
	for (int i = 0; i < 1000 && systems_key_fingerprint(r.store, "k")[0] == '\0'; i++)
		loop_once(r.a.l, 5);
	CHECK(systems_key_fingerprint(r.store, "k")[0] == 'S');
	buf_free(&key);
	saves_down(&r);
}
