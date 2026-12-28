/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_save: every route that keeps a setting, on a file layer made slow (safefile_set_step):
 * the ports flow while a save takes seconds, nothing of a file on the loop's thread, the
 * answer only after the last flush, changes in order and none lost, errors to the one who
 * asked, a caller gone, the end, a restore; and a power cut at every step of every file.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include <pthread.h>
#include <stdatomic.h>

#include "alertlog.h"
#include "cryptocfg.h"
#include "logread.h"
#include "netcfg.h"
#include "notice.h"
#include "safefile.h"
#include "saver.h"
#include "session.h"
#include "webauth.h"
#include "web_save.h"

/* ---- the slow file layer ---- */

static pthread_t loop_thread;
static atomic_int on_loop;   /* steps made on the loop's thread */
static atomic_int slow_ms;   /* the fsync of the file takes this */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static const char *stop_at; /* the step that waits, while not NULL (under mu) */
static bool stopped;
static atomic_int audits;        /* writes of the activity log begun */
static atomic_int audits_before; /* those of them before the last rename */

static void step(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (pthread_equal(pthread_self(), loop_thread))
		atomic_fetch_add(&on_loop, 1);
	if (strcmp(what, "audit") == 0)
		atomic_fetch_add(&audits, 1);
	else if (strcmp(what, "rename") == 0)
		atomic_store(&audits_before, atomic_load(&audits));
	int ms = atomic_load(&slow_ms);
	if (ms > 0 && strcmp(what, "fsync") == 0) {
		struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000};
		nanosleep(&ts, NULL);
	}
	pthread_mutex_lock(&mu);
	while (stop_at != NULL && strcmp(what, stop_at) == 0) {
		stopped = true;
		pthread_cond_wait(&cv, &mu);
	}
	stopped = false;
	pthread_mutex_unlock(&mu);
}

static void stop_flash(const char *at)
{
	pthread_mutex_lock(&mu);
	stop_at = at;
	pthread_cond_broadcast(&cv);
	pthread_mutex_unlock(&mu);
}

static bool is_stopped(void)
{
	pthread_mutex_lock(&mu);
	bool s = stopped;
	pthread_mutex_unlock(&mu);
	return s;
}

static int up(struct tapi *r)
{
	loop_thread = pthread_self();
	if (tapi_up(r) != 0)
		return -1;
	audit_set_saver(r->audit, r->ctx.saver); /* as the service */
	safefile_set_step(step, NULL);
	return 0;
}

static void down(struct tapi *r)
{
	stop_flash(NULL);
	atomic_store(&slow_ms, 0);
	saver_drain(r->ctx.saver);
	audit_set_saver(r->audit, NULL);
	safefile_set_step(NULL, NULL);
	tapi_down(r);
}

/* Start a request as user, not waiting. */
static void start(struct tapi *r, struct cli *c, const char *user, const char *method,
		  const char *path, const char *type, const char *body)
{
	struct buf req = {0};
	buf_addf(&req, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		       TAPI_ORIGIN TAPI_XFF "Content-Type: %s\r\nContent-Length: %zu\r\n"
		       "Connection: close\r\n\r\n", method, path, tapi_login(r, user), type,
		 strlen(body));
	buf_adds(&req, body);
	cli_open(&r->w, c);
	cli_send(c, req.p, req.len);
	buf_free(&req);
}

#define LINE(baud) "\"line\":{\"baud\":" #baud ",\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}"
#define JSON "application/json"
#define FORM "application/x-www-form-urlencoded"

static void until_stopped(struct tapi *r)
{
	for (int i = 0; i < 10000 && !is_stopped(); i++)
		loop_once(r->l, 2);
	CHECK(is_stopped());
}

static void idle(struct tapi *r)
{
	for (int i = 0; i < 10000 && saver_busy(r->ctx.saver) > 0; i++)
		loop_once(r->l, 2);
	CHECK_INT(saver_busy(r->ctx.saver), 0);
}

static int answer(struct tapi *r, struct cli *c, struct resp *p)
{
	CLI_UNTIL(&r->w, c, c->eof);
	CHECK(c->eof);
	take_apart(p, &c->got, c->eof);
	cli_close(c);
	return p->status;
}

/* The settings each route is sent, valid ones of each. */
static const char net_body[] = "{\"hostname\":\"unit-9\",\"eth0\":{\"mode\":\"dhcp\",\"address\":\"\","
			       "\"gateway\":\"\"},\"eth1\":{\"mode\":\"off\",\"address\":\"\",\"gateway\":\"\"},"
			       "\"dns\":[],\"ntp\":[],\"syslog\":\"\",\"rollback_minutes\":2}";
static const char aaa_body[] = "{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\"],\"secret\":\"s3cret\"}";
static const char port_body[] = "{\"name\":\"router\"," LINE(19200) ",\"off\":false}";

static const char panel_body[] = "{\"factory_reset\":false,\"reset_users\":true}";

/* ---- the ports flow ---- */

struct watch {
	struct client *c;
};

static void watch_notify(struct client *c, int what, void *arg)
{
	(void)c;
	(void)what;
	(void)arg;
}

static size_t take_all(struct watch *w)
{
	const void *d;
	size_t n, total = 0;
	while ((n = client_peek(w->c, &d)) > 0) {
		client_consumed(w->c, n);
		total += n;
	}
	return total;
}

/* Each route in turn, its save's fsync taking 5 s for the first and 1 s for the others, while
 * a port streams: each byte the device sends reaches the client at once, and no step of any
 * file (the activity log's too) is made on the loop's thread. */
TEST(ports_flow_while_saving)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	struct tpty pty = {.m = -1, .s = -1};
	REQUIRE(tpty_open(&pty) == 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub *h = hub_new(r.l, 1, pty.path, &cfg, NULL);
	REQUIRE(h != NULL);
	for (int i = 0; i < 200 && hub_device_fd(h) < 0; i++)
		loop_once(r.l, 5);
	REQUIRE(hub_device_fd(h) >= 0);
	struct watch w = {0};
	char err[128];
	REQUIRE(hub_attach(h, "carol", "web", true, &w.c, err, sizeof err) == 0);
	client_set_notify(w.c, watch_notify, &w);
	loop_once(r.l, 5);
	take_all(&w);

	char crypto[4096];
	struct cryptocfg cc;
	cryptocfg_default(&cc);
	struct buf cb = {0};
	cryptocfg_json(&cb, &cc);
	snprintf(crypto, sizeof crypto, "%s", buf_str(&cb));
	buf_free(&cb);
	const struct {
		const char *user, *method, *path, *type, *body;
		int status;
	} asks[] = {
		{"admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}", 200},
		{"admin", "PUT", "/api/ports/2", JSON, port_body, 200},
		{"admin", "PUT", "/api/network", JSON, net_body, 200},
		{"admin", "PUT", "/api/crypto", JSON, crypto, 200},
		{"admin", "PUT", "/api/notice", JSON, "{\"text\":\"hello\"}", 200},
		{"admin", "PUT", "/api/ssh", JSON, "{\"passwords\":false}", 200},
		{"admin", "PUT", "/api/aaa", JSON, aaa_body, 200},
		{"admin", "PUT", "/api/panel", JSON, panel_body, 200},
		{"admin", "POST", "/api/users", JSON,
		 "{\"name\":\"carl\",\"password\":\"carl's first\",\"role\":\"user\"}", 201},
		{"admin", "DELETE", "/api/users/carl", JSON, "", 204},
		{"bob", "POST", "/password", FORM,
		 "current=bob%27s+password&new=another+password&again=another+password", 200},
	};
	int64_t worst = 0;
	int samples = 0;
	atomic_store(&on_loop, 0);
	for (size_t k = 0; k < sizeof asks / sizeof asks[0]; k++) {
		atomic_store(&slow_ms, k == 0 ? 5000 : 1000);
		struct cli c;
		int64_t t0 = t_mono_ms();
		start(&r, &c, asks[k].user, asks[k].method, asks[k].path, asks[k].type, asks[k].body);
		while (!c.eof && t_mono_ms() - t0 < 60000) {
			int64_t sent = t_mono_ms();
			CHECK(write(pty.m, "x", 1) == 1);
			while (take_all(&w) == 0 && t_mono_ms() - sent < 3000) {
				loop_once(r.l, 1);
				if (!c.eof)
					cli_read(&c);
			}
			int64_t lat = t_mono_ms() - sent;
			worst = lat > worst ? lat : worst;
			samples++;
		}
		int64_t took = t_mono_ms() - t0;
		static struct resp p;
		if (!CHECK_INT(answer(&r, &c, &p), asks[k].status) ||
		    !CHECK(took >= (k == 0 ? 5000 : 1000)))
			fprintf(stderr, "  %s %s: %lld ms: %s\n", asks[k].method, asks[k].path,
				(long long)took, tapi_body(&p));
	}
	CHECK_INT(atomic_load(&on_loop), 0);
	CHECK(samples > 100);
	if (!CHECK(worst <= 500))
		fprintf(stderr, "ports_flow_while_saving: the slowest of %d bytes: %lld ms\n", samples,
			(long long)worst);
	if (getenv("T_VERBOSE") != NULL)
		fprintf(stderr, "%d bytes, the slowest %lld ms\n", samples, (long long)worst);
	hub_detach(w.c);
	hub_free(h);
	down(&r);
	tpty_close(&pty);
}

/* ---- the answer, and what is seen meanwhile ---- */

/* Stopped at the folder's flush, the last step: no answer, nothing recorded, the store as it
 * was (although the file has its name by now); after it, all three. */
TEST(answer_after_the_flush)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	stop_flash("syncdir");
	struct cli c;
	start(&r, &c, "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}");
	until_stopped(&r);
	for (int i = 0; i < 100; i++)
		cli_pump(&r.w, &c);
	CHECK(c.got.len == 0 && !c.eof);
	CHECK(store_lookup(&r.st, "bob")->role == ROLE_USER);
	char *log = tapi_audit_text(&r);
	CHECK_STR(log, "");
	free(log);
	stop_flash(NULL);
	CHECK_INT(answer(&r, &c, &p), 200);
	CHECK(strstr(tapi_body(&p), "\"role\":\"admin\"") != NULL);
	CHECK(store_lookup(&r.st, "bob")->role == ROLE_ADMIN);
	audit_sync(r.audit);
	log = tapi_audit_text(&r);
	CHECK(strstr(log, "admin 192.0.2.7 user bob changed: role admin\n") != NULL);
	free(log);
	down(&r);
}

/* Changes asked for while one is written are each made on the one before: none is lost, the
 * answers come in order. */
TEST(changes_in_flight_add_up)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	stop_flash("rename");
	struct cli c[5];
	start(&r, &c[0], "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}");
	until_stopped(&r);
	start(&r, &c[1], "admin", "PUT", "/api/users/bob", JSON, "{\"ports\":[3]}");
	for (int i = 0; i < 30; i++)
		loop_once(r.l, 1);
	start(&r, &c[2], "admin", "PUT", "/api/ssh", JSON, "{\"passwords\":false}");
	for (int i = 0; i < 30; i++)
		loop_once(r.l, 1);
	start(&r, &c[3], "admin", "PUT", "/api/ports/1", JSON, "{\"name\":\"one\"," LINE(9600) "}");
	for (int i = 0; i < 30; i++)
		loop_once(r.l, 1);
	start(&r, &c[4], "admin", "PUT", "/api/ports/2", JSON, "{\"name\":\"one\"," LINE(9600) "}");
	for (int i = 0; i < 30; i++)
		loop_once(r.l, 1);
	CHECK_INT(saver_busy(r.ctx.saver), 5);
	stop_flash(NULL);
	for (int i = 0; i < 4; i++)
		CHECK_INT(answer(&r, &c[i], &p), 200);
	/* the fifth sees the fourth's name taken */
	CHECK_INT(answer(&r, &c[4], &p), 400);
	CHECK(strstr(tapi_body(&p), "one") != NULL);
	struct store st;
	char err[512];
	REQUIRE(store_open(&st, path_in(r.dir, "users.json"), NULL, err, sizeof err) == 0);
	const struct user *u = store_lookup(&st, "bob");
	CHECK(u != NULL && u->role == ROLE_ADMIN && !u->use_all && portset_has(&u->use, 3));
	CHECK(!store_ssh_passwords(&st));
	store_close(&st);
	u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_ADMIN && !u->use_all && portset_has(&u->use, 3));
	down(&r);
}

/* con-users (another process) changes the file while a save is on its way: the save is made
 * again on the new file, and both changes are there. */
TEST(another_writer_meanwhile)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	saver_lock(r.ctx.saver); /* begun, not yet written */
	struct cli c;
	start(&r, &c, "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}");
	for (int i = 0; i < 100; i++)
		loop_once(r.l, 1);
	struct store other;
	char err[512];
	REQUIRE(store_open(&other, path_in(r.dir, "users.json"), NULL, err, sizeof err) == 0);
	REQUIRE(store_delete(&other, "mia", err, sizeof err) == 0);
	saver_unlock(r.ctx.saver, false);
	CHECK_INT(answer(&r, &c, &p), 200);
	CHECK(store_lookup(&other, "bob")->role == ROLE_ADMIN);
	CHECK(store_lookup(&other, "mia") == NULL);
	CHECK(store_lookup(&r.st, "bob")->role == ROLE_ADMIN);
	CHECK(store_lookup(&r.st, "mia") == NULL);
	store_close(&other);
	down(&r);
}

/* An administrator made an ordinary user by a change on its way: what they asked for after it
 * is refused, as it would have been a moment later. */
TEST(rights_taken_meanwhile)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	tapi_ask(&r, "PUT", "/api/users/bob", "admin", "ok", "{\"role\":\"admin\"}", &p);
	REQUIRE(p.status == 200);
	stop_flash("rename");
	struct cli a, b;
	start(&r, &a, "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"user\",\"ports\":[]}");
	until_stopped(&r);
	start(&r, &b, "bob", "PUT", "/api/notice", JSON, "{\"text\":\"mine\"}");
	struct cli c;
	start(&r, &c, "bob", "PUT", "/api/ports/2", JSON, port_body);
	for (int i = 0; i < 50; i++)
		loop_once(r.l, 1);
	stop_flash(NULL);
	CHECK_INT(answer(&r, &a, &p), 200);
	CHECK_INT(answer(&r, &b, &p), 403);
	CHECK_INT(answer(&r, &c, &p), 403);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	CHECK(access(path_in(r.dir, "ports.json"), F_OK) != 0);
	down(&r);
}

/* ---- failures ---- */

/* Nothing can be written: each is told so with today's texts, nothing is changed, the hub's
 * line is put back. */
TEST(errors_reach_the_asker)
{
	if (geteuid() == 0)
		return; /* root writes into a read-only directory */
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	REQUIRE(chmod(r.dir, 0500) == 0);
	const struct {
		const char *path, *body, *want;
		int status;
	} asks[] = {
		{"/api/users/bob", "{\"role\":\"admin\"}", "{\"error\":\"open ", 400},
		{"/api/ssh", "{\"passwords\":false}", "{\"error\":\"open ", 500},
		{"/api/ports/2", port_body, "{\"error\":\"the settings were not kept: open ", 400},
		{"/api/notice", "{\"text\":\"x\"}", "{\"error\":\"open ", 500},
		{"/api/network", net_body, "{\"error\":\"open ", 500},
		{"/api/aaa", aaa_body, "{\"error\":\"open ", 500},
	};
	for (size_t i = 0; i < sizeof asks / sizeof asks[0]; i++) {
		tapi_ask(&r, "PUT", asks[i].path, "admin", "ok", asks[i].body, &p);
		CHECK_INT(p.status, asks[i].status);
		if (!CHECK(strncmp(tapi_body(&p), asks[i].want, strlen(asks[i].want)) == 0 &&
			   strstr(tapi_body(&p), "permission denied") != NULL))
			fprintf(stderr, "  %s: %s\n", asks[i].path, tapi_body(&p));
	}
	CHECK(store_lookup(&r.st, "bob")->role == ROLE_USER);
	CHECK(store_ssh_passwords(&r.st));
	CHECK_STR(r.pm.cfg[1].name, "");
	struct hub_info info;
	hub_info(r.hubs[1], &info);
	CHECK_INT(info.line.baud, r.pm.cfg[1].line.baud);
	REQUIRE(chmod(r.dir, 0700) == 0);
	tapi_ask(&r, "PUT", "/api/users/bob", "admin", "ok", "{\"role\":\"admin\"}", &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

/* SAVER_MAX saves in hand: the next is refused, and nothing of it is done. */
TEST(busy)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	r.ctx.defer_ms = 50; /* each call is over long before its save */
	stop_flash("fsync");
	for (int i = 0; i < SAVER_MAX; i++) {
		tapi_ask(&r, "PUT", "/api/notice", "admin", "ok", "{\"text\":\"slow\"}", &p);
		CHECK_INT(p.status, 500);
		CHECK_STR(tapi_body(&p), WEB_SAVE_LATE "\n");
	}
	tapi_ask(&r, "PUT", "/api/ssh", "admin", "ok", "{\"passwords\":false}", &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEBD_BUSY_TEXT "\"}\n");
	/* reads are answered all the while */
	tapi_ask(&r, "GET", "/api/users", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	stop_flash(NULL);
	idle(&r);
	CHECK(store_ssh_passwords(&r.st));
	audit_sync(r.audit);
	char *log = tapi_audit_text(&r);
	int lines = 0;
	for (char *s = log; (s = strstr(s, "login notice changed\n")) != NULL; s++)
		lines++;
	CHECK_INT(lines, SAVER_MAX); /* made and recorded, answered or not */
	free(log);
	down(&r);
}

/* Read what has come for c, not waiting for its end. */
static void some_rounds(struct tapi *r, int n)
{
	for (int i = 0; i < n; i++)
		loop_once(r->l, 1);
}

static void with_the_flash(void *arg)
{
	(void)arg;
	pthread_mutex_lock(&mu);
	while (stop_at != NULL)
		pthread_cond_wait(&cv, &mu);
	pthread_mutex_unlock(&mu);
}

/* The normal backstop: six changes hold six connections, the seventh is refused, and everyone
 * else is served: a read, a page, a login; with the reader's places taken too. */
TEST(waiting_calls_leave_room)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	stop_flash("fsync");
	enum { SAVES = 6 };
	struct cli c[16];
	for (int i = 0; i < SAVES; i++) {
		start(&r, &c[i], "admin", "PUT", "/api/notice", JSON, "{\"text\":\"slow\"}");
		some_rounds(&r, 10);
	}
	until_stopped(&r);
	CHECK_INT(webd_conns(&r.ctx), SAVES);
	tapi_ask(&r, "PUT", "/api/ssh", "admin", "ok", "{\"passwords\":false}", &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEBD_BUSY_TEXT "\"}\n");
	/* a password's save needs the same places: refused before the hash is made */
	tapi_ask(&r, "PUT", "/api/users/bob", "admin", "ok", "{\"password\":\"reset by admin\"}", &p);
	CHECK_INT(p.status, 429);
	/* readers, held as long as the flash is; the places of all but logins end at 8 */
	logread_set_hold(r.ctx.reader, with_the_flash, NULL);
	int n = SAVES;
	for (; n < SAVES + 2; n++) {
		start(&r, &c[n], "admin", "GET", "/api/audit", JSON, "");
		some_rounds(&r, 10);
	}
	tapi_ask(&r, "GET", "/api/audit", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	tapi_ask(&r, "GET", "/api/me", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	tapi_ask(&r, "GET", "/api/users", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	struct cli in;
	start(&r, &in, "admin", "POST", "/login", FORM, "name=admin&password=the+right+password");
	CHECK_INT(answer(&r, &in, &p), 200);
	stop_flash(NULL);
	for (int i = 0; i < n; i++)
		CHECK_INT(answer(&r, &c[i], &p), 200);
	/* the places are given back */
	for (int i = 0; i < 2000 && webd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	for (int i = 0; i < 10; i++) {
		tapi_ask(&r, "PUT", "/api/notice", "admin", "ok", "{\"text\":\"x\"}", &p);
		CHECK_INT(p.status, 200);
	}
	down(&r);
}

static struct web_call *held[WEBD_CONNS_MAX];
static int nheld;

/* GET /hold/K: waits for K (enum web_hold_for), or 429. */
static void hold_route(struct web_call *c)
{
	if (!web_hold(c, (enum web_hold_for)atoi(c->seg[0]))) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	held[nheld++] = c;
	web_defer(c);
}

static void hold_over(struct web_call *c)
{
	web_empty(c, 204);
}

/* The places as every branch of the service shares them: each kind to its own most, all but
 * logins to 8, two for logins whatever the rest hold; 6 connections stay free. */
TEST(places_of_every_kind)
{
	static const struct web_route route = {"GET", "/hold/{k}", WRAP_NONE, false, 0, hold_route, 0};
	static const struct {
		enum web_hold_for k;
		int n; /* so many get a place, the next does not */
	} fill[] = {{WEB_HOLD_SEARCH, 4}, {WEB_HOLD_JOB, 3}, {WEB_HOLD_SAVE, 1}, {WEB_HOLD_READ, 0},
		    {WEB_HOLD_LOGIN, 2}};
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	r.ctx.routes = &route;
	r.ctx.nroutes = 1;
	struct cli c[WEBD_CONNS_MAX];
	for (size_t f = 0; f < sizeof fill / sizeof fill[0]; f++) {
		char path[32];
		snprintf(path, sizeof path, "/hold/%d", fill[f].k);
		for (int i = 0; i < fill[f].n; i++) {
			int n = nheld;
			start(&r, &c[n], "admin", "GET", path, JSON, "");
			some_rounds(&r, 20);
			REQUIRE(nheld == n + 1);
		}
		CHECK_INT(webd_held(&r.ctx, fill[f].k), fill[f].n);
		tapi_ask(&r, "GET", path, "admin", NULL, NULL, &p);
		CHECK_INT(p.status, 429);
	}
	CHECK_INT(nheld, WEBD_CONNS_MAX - 6);
	for (int i = 0; i < nheld; i++)
		web_resume(held[i], hold_over);
	for (int i = 0; i < nheld; i++)
		CHECK_INT(answer(&r, &c[i], &p), 204);
	for (int k = WEB_HOLD_NONE + 1; k < WEB_HOLD_NFOR; k++)
		CHECK_INT(webd_held(&r.ctx, (enum web_hold_for)k), 0);
	down(&r);
}

/* ---- a storm of alerts ---- */

#define STORM_PORTS 48

static void *storm(void *arg)
{
	for (int i = 0; i < 400 * STORM_PORTS; i++)
		alertlog_alert(arg, i / 400 + 1, "core",
			       "the device sent: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down");
	return NULL;
}

/* 48 devices alerting without end, one after the other (the most lines), while the flash stands still in the activity log's own
 * write: their thread is not held up, they take no place in the saver's queue, a settings
 * save goes first once the flash works, and the count of those not recorded is in the log. */
TEST(alert_storm)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	struct alertlog *g = alertlog_new(r.audit, STORM_PORTS, NULL, NULL);
	REQUIRE(g != NULL);
	atomic_store(&audits, 0);
	stop_flash("audit");
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, storm, g) == 0);
	pthread_join(th, NULL); /* the test hangs here if a record waits for the flash */
	until_stopped(&r);
	CHECK_INT(saver_busy(r.ctx.saver), 0);
	struct cli c;
	start(&r, &c, "admin", "PUT", "/api/notice", JSON, "{\"text\":\"in the storm\"}");
	for (int i = 0; i < 5000 && saver_busy(r.ctx.saver) == 0; i++)
		loop_once(r.l, 2);
	some_rounds(&r, 30);
	CHECK_INT(saver_busy(r.ctx.saver), 1);
	stop_flash(NULL);
	CHECK_INT(answer(&r, &c, &p), 200);
	CHECK_INT(atomic_load(&audits_before), 1); /* the write that stood still, no other */
	alertlog_free(g);
	audit_set_saver(r.audit, NULL); /* the service's stop */
	char *log = tapi_audit_text(&r);
	int lines = 0;
	for (const char *q = log; (q = strstr(q, "ALERT port ")) != NULL; q++)
		lines++;
	CHECK_INT(lines, ALERTLOG_LINES);
	CHECK(strstr(log, "ALERT not recorded one by one") != NULL);
	CHECK(strstr(log, "were lost") == NULL);
	free(log);
	down(&r);
}

/* ---- what allowed it, again ---- */

/* bob, an administrator, asks for each of the changes while something is on its way that ends
 * the session: refused, nothing of it done. */
static const struct {
	const char *method, *path, *type, *body;
} by_bob[] = {
	{"POST", "/api/users", JSON, "{\"name\":\"evil\",\"password\":\"evil password\",\"role\":\"admin\"}"},
	{"PUT", "/api/users/mia", JSON, "{\"role\":\"admin\"}"},
	{"PUT", "/api/ports/2", JSON, port_body},
	{"DELETE", "/api/users/mia", JSON, ""},
	{"PUT", "/api/notice", JSON, "{\"text\":\"evil\"}"},
	{"PUT", "/api/ssh", JSON, "{\"passwords\":false}"},
	{"PUT", "/api/network", JSON, net_body},
	{"POST", "/api/network/confirm", JSON, "{\"id\":\"0011223344556677\"}"},
	{"PUT", "/api/panel", JSON, panel_body},
	{"PUT", "/api/crypto", JSON, NULL}, /* the catalogue's defaults */
	{"POST", "/password", FORM, "current=bob%27s+password&new=another+password&again=another+password"},
	{"PUT", "/api/aaa", JSON, aaa_body},
};
#define N_BY_BOB (sizeof by_bob / sizeof by_bob[0])

static void ended_meanwhile(struct tapi *r, const char *method, const char *path, const char *body,
			    int status, int first, int last)
{
	static struct resp p;
	char err[512], crypto[4096];
	struct cryptocfg cc;
	cryptocfg_default(&cc);
	struct buf cb = {0};
	cryptocfg_json(&cb, &cc);
	snprintf(crypto, sizeof crypto, "%s", buf_str(&cb));
	buf_free(&cb);
	REQUIRE(store_set_role(&r->st, "bob", "admin", err, sizeof err) == 0);
	stop_flash("fsync");
	struct cli a, c[N_BY_BOB];
	start(r, &a, "admin", method, path, JSON, body);
	until_stopped(r);
	for (int i = first; i < last; i++) {
		start(r, &c[i], "bob", by_bob[i].method, by_bob[i].path, by_bob[i].type,
		      by_bob[i].body != NULL ? by_bob[i].body : crypto);
		int want = saver_busy(r->ctx.saver) + 1;
		for (int k = 0; k < 5000 && saver_busy(r->ctx.saver) < want; k++)
			loop_once(r->l, 2);
		CHECK_INT(saver_busy(r->ctx.saver), want);
	}
	stop_flash(NULL);
	CHECK_INT(answer(r, &a, &p), status);
	for (int i = first; i < last; i++) {
		if (!CHECK_INT(answer(r, &c[i], &p), 401))
			fprintf(stderr, "  %s %s: %s\n", by_bob[i].method, by_bob[i].path, tapi_body(&p));
		CHECK(strstr(tapi_body(&p), WEB_SAVE_ENDED) != NULL);
		CHECK(hval(&p, "Set-Cookie") == NULL);
	}
	CHECK(store_lookup(&r->st, "evil") == NULL);
	const struct user *mia = store_lookup(&r->st, "mia");
	CHECK(mia != NULL && mia->role == ROLE_USER);
	CHECK(store_ssh_passwords(&r->st));
	static const char *const none[] = {"ports.json", "notice.txt", "network.json", "network.confirm",
					   "crypto.json", "front-panel.json", "aaa.json"};
	for (size_t i = 0; i < sizeof none / sizeof none[0]; i++)
		CHECK(access(path_in(r->dir, none[i]), F_OK) != 0);
	audit_sync(r->audit);
	char *log = tapi_audit_text(r);
	CHECK(strstr(log, "bob 192.0.2.7") == NULL);
	free(log);
}

/* Their password reset: the administrator's holds, and must be changed. In rounds of five (at most
 * six changes wait). */
static void reset_round(int first, int last)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	ended_meanwhile(&r, "PUT", "/api/users/bob", "{\"password\":\"reset by admin\"}", 200, first, last);
	CHECK_INT(store_check(&r.st, "bob", "reset by admin"), 1);
	CHECK(store_lookup(&r.st, "bob")->must_change);
	down(&r);
}

TEST(password_reset_meanwhile)
{
	reset_round(0, 5);
}

TEST(password_reset_meanwhile_2)
{
	reset_round(5, 10);
}

TEST(password_reset_meanwhile_3)
{
	reset_round(10, (int)N_BY_BOB);
}

/* The user is removed. */
static void removed_round(int first, int last)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	ended_meanwhile(&r, "DELETE", "/api/users/bob", "", 204, first, last);
	CHECK(store_lookup(&r.st, "bob") == NULL);
	down(&r);
}

TEST(user_removed_meanwhile)
{
	removed_round(0, 5);
}

TEST(user_removed_meanwhile_2)
{
	removed_round(5, 10);
}

TEST(user_removed_meanwhile_3)
{
	removed_round(10, (int)N_BY_BOB);
}

/* A new shared secret on its way, and behind it a change that gives none: it keeps the new one,
 * not the one from before. */
TEST(secret_kept_in_order)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", aaa_body, &p);
	REQUIRE(p.status == 200);
	stop_flash("fsync");
	struct cli a, b;
	start(&r, &a, "admin", "PUT", "/api/aaa", JSON,
	      "{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\"],\"secret\":\"the new one\"}");
	until_stopped(&r);
	start(&r, &b, "admin", "PUT", "/api/aaa", JSON,
	      "{\"mode\":\"radius\",\"servers\":[\"192.0.2.10:1812\"],\"secret\":\"\"}");
	for (int k = 0; k < 5000 && saver_busy(r.ctx.saver) < 2; k++)
		loop_once(r.l, 2);
	CHECK_INT(saver_busy(r.ctx.saver), 2);
	stop_flash(NULL);
	CHECK_INT(answer(&r, &a, &p), 200);
	CHECK_INT(answer(&r, &b, &p), 200);
	char *f = slurp(path_in(r.dir, "aaa.json"), NULL);
	CHECK(f != NULL && strstr(f, "\"secret\": \"the new one\"") != NULL && strstr(f, "192.0.2.10") != NULL);
	free(f);
	/* the one set gone when the turn comes: as if none had ever been */
	stop_flash("fsync");
	start(&r, &a, "admin", "PUT", "/api/notice", JSON, "{\"text\":\"x\"}");
	until_stopped(&r);
	start(&r, &b, "admin", "PUT", "/api/aaa", JSON,
	      "{\"mode\":\"radius\",\"servers\":[\"192.0.2.10:1812\"],\"secret\":\"\"}");
	for (int k = 0; k < 5000 && saver_busy(r.ctx.saver) < 2; k++)
		loop_once(r.l, 2);
	unlink(path_in(r.dir, "aaa.json"));
	stop_flash(NULL);
	CHECK_INT(answer(&r, &a, &p), 200);
	CHECK_INT(answer(&r, &b, &p), 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"the shared secret: 1 to 128 characters, on one line\"}\n");
	CHECK(access(path_in(r.dir, "aaa.json"), F_OK) != 0);
	down(&r);
}

/* A logout: what was asked for and is not yet begun is not made. */
TEST(logout_meanwhile)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	stop_flash("fsync");
	struct cli a, b;
	start(&r, &a, "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}");
	until_stopped(&r);
	char tok[SESSION_TOKEN_LEN + 1];
	snprintf(tok, sizeof tok, "%s", tapi_login(&r, "admin"));
	struct buf req = {0};
	buf_addf(&req, "PUT /api/notice HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		       TAPI_ORIGIN TAPI_XFF "Content-Type: application/json\r\nContent-Length: 12\r\n"
		       "Connection: close\r\n\r\n{\"text\":\"x\"}", tok);
	cli_open(&r.w, &b);
	cli_send(&b, req.p, req.len);
	buf_free(&req);
	some_rounds(&r, 30);
	CHECK_INT(saver_busy(r.ctx.saver), 2);
	sessions_end(r.ctx.sessions, tok); /* the logout route's */
	stop_flash(NULL);
	CHECK_INT(answer(&r, &a, &p), 200);
	CHECK_INT(answer(&r, &b, &p), 401);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	down(&r);
}

/* A request whose body is held back until its asker's password has been reset (webd looked at
 * the session when the head came). */
TEST(body_held_back)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	char err[512];
	REQUIRE(store_set_role(&r.st, "bob", "admin", err, sizeof err) == 0);
	static const char body[] = "{\"name\":\"evil\",\"password\":\"evil password\",\"role\":\"admin\"}";
	struct buf req = {0};
	buf_addf(&req, "POST /api/users HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		       TAPI_ORIGIN TAPI_XFF "Content-Type: application/json\r\nContent-Length: %zu\r\n"
		       "Connection: close\r\n\r\n", tapi_login(&r, "bob"), sizeof body - 1);
	struct cli b;
	cli_open(&r.w, &b);
	cli_send(&b, req.p, req.len);
	buf_free(&req);
	some_rounds(&r, 30);
	tapi_ask(&r, "PUT", "/api/users/bob", "admin", "ok", "{\"password\":\"reset by admin\"}", &p);
	REQUIRE(p.status == 200);
	cli_send(&b, body, sizeof body - 1);
	CHECK_INT(answer(&r, &b, &p), 401);
	CHECK(store_lookup(&r.st, "evil") == NULL);
	down(&r);
}

/* con-users resets a password between the save of the user's own new one and its answer: the
 * browser's new login is not one with the administrator's password. */
static struct tapi *reset_in;

static void reset_step(void *arg, const char *what, const char *path)
{
	(void)path;
	if (strcmp(what, "audit") == 0 && reset_in != NULL) { /* kept: just before the answer */
		struct tapi *r = reset_in;
		reset_in = NULL;
		struct store other;
		char err[512];
		safefile_set_step(NULL, NULL);
		CHECK(store_open(&other, path_in(r->dir, "users.json"), NULL, err, sizeof err) == 0);
		CHECK(store_set_password(&other, "bob", "from the shell", false, err, sizeof err) == 0);
		store_close(&other);
	}
	(void)arg;
}

TEST(no_login_with_anothers_password)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0); /* the activity lines written at once, on the loop */
	static struct resp p;
	struct cli c;
	start(&r, &c, "bob", "POST", "/password", FORM,
	      "current=bob%27s+password&new=another+password&again=another+password");
	reset_in = &r;
	safefile_set_step(reset_step, NULL);
	CHECK_INT(answer(&r, &c, &p), 200);
	CHECK(reset_in == NULL);
	CHECK_INT(store_check(&r.st, "bob", "from the shell"), 1);
	const char *ck = hval(&p, "Set-Cookie");
	if (CHECK(ck != NULL)) {
		char tok[SESSION_TOKEN_LEN + 1];
		snprintf(tok, sizeof tok, "%s", strchr(ck, '=') + 1);
		CHECK(web_session_user(&r.ctx, tok) == NULL);
	}
	tapi_down(&r);
}

/* ---- con-users at the worst moment ---- */

struct shell {
	const char *dir;
	atomic_bool done;
	int rc;
	char err[512];
};

static void *con_users_deluser(void *arg)
{
	struct shell *h = arg;
	struct store s;
	h->rc = store_open(&s, path_in(h->dir, "users.json"), NULL, h->err, sizeof h->err);
	if (h->rc == 0) {
		h->rc = store_delete(&s, "mia", h->err, sizeof h->err);
		store_close(&s);
	}
	atomic_store(&h->done, true);
	return NULL;
}

/* con-users removes a user while a save of the users is at its fsync, or about to be renamed:
 * it waits, and both changes are there. */
static void con_users_at(const char *at)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	stop_flash(at);
	struct cli a;
	start(&r, &a, "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}");
	until_stopped(&r);
	struct shell h = {.dir = r.dir};
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, con_users_deluser, &h) == 0);
	usleep(200000);
	stop_flash(NULL);
	CHECK_INT(answer(&r, &a, &p), 200);
	pthread_join(th, NULL);
	if (!CHECK_INT(h.rc, 0))
		fprintf(stderr, "  %s\n", h.err);
	const struct user *u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_ADMIN);
	CHECK(store_lookup(&r.st, "mia") == NULL);
	down(&r);
}

TEST(con_users_at_the_write)
{
	con_users_at("write");
}

TEST(con_users_at_the_fsync)
{
	con_users_at("fsync");
}

TEST(con_users_at_the_rename)
{
	con_users_at("rename");
}

/* con-panel (another process) holds the settings' folder: the web's change waits for it, off
 * the loop, and goes on once it lets go. */
TEST(con_panel_meanwhile)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	char err[512] = "";
	int lock = safefile_lock(path_in(r.dir, "front-panel.json"), 0, err, sizeof err);
	REQUIRE(lock >= 0);
	struct cli a;
	start(&r, &a, "admin", "PUT", "/api/panel", JSON, panel_body);
	for (int i = 0; i < 100; i++) {
		loop_once(r.l, 5);
		cli_read(&a);
	}
	CHECK(!a.eof);
	CHECK(access(path_in(r.dir, "front-panel.json"), F_OK) != 0);
	safefile_unlock(lock);
	CHECK_INT(answer(&r, &a, &p), 200);
	CHECK(access(path_in(r.dir, "front-panel.json"), F_OK) == 0);
	down(&r);
}

/* ---- callers gone, the end ---- */

/* The browser goes while its new password is written: it is kept, recorded, and the user's
 * other sessions end, as had it stayed. */
TEST(the_caller_goes)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	char other[SESSION_TOKEN_LEN + 1];
	snprintf(other, sizeof other, "%s", tapi_login(&r, "bob"));
	r.ctx.defer_ms = 20000;
	stop_flash("rename");
	struct cli c;
	start(&r, &c, "bob", "POST", "/password", FORM,
	      "current=bob%27s+password&new=another+password&again=another+password");
	until_stopped(&r);
	cli_close(&c);
	CHECK(web_session_user(&r.ctx, other) != NULL);
	stop_flash(NULL);
	idle(&r);
	CHECK(web_session_user(&r.ctx, other) == NULL);
	CHECK_INT(store_check(&r.st, "bob", "another password"), 1);
	audit_sync(r.audit);
	char *log = tapi_audit_text(&r);
	CHECK(strstr(log, "bob 192.0.2.7 changed their password\n") != NULL);
	free(log);
	tapi_ask(&r, "GET", "/api/users", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

static void *let_go(void *arg)
{
	(void)arg;
	usleep(300000);
	stop_flash(NULL);
	return NULL;
}

/* The service ends with one save being written and two waiting: all three are made. */
TEST(the_end_waits)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	stop_flash("fsync");
	struct cli a, b, c;
	start(&r, &a, "admin", "PUT", "/api/users/bob", JSON, "{\"role\":\"admin\"}");
	until_stopped(&r);
	start(&r, &b, "admin", "DELETE", "/api/users/mia", JSON, "");
	start(&r, &c, "admin", "PUT", "/api/notice", JSON, "{\"text\":\"the last\"}");
	for (int i = 0; i < 50; i++)
		loop_once(r.l, 1);
	CHECK_INT(saver_busy(r.ctx.saver), 3);
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, let_go, NULL) == 0);
	audit_set_saver(r.audit, NULL);
	char dir[2048];
	snprintf(dir, sizeof dir, "%s", r.dir);
	tapi_down(&r);
	pthread_join(th, NULL);
	safefile_set_step(NULL, NULL);
	struct store st;
	char err[512];
	REQUIRE(store_open(&st, path_in(dir, "users.json"), NULL, err, sizeof err) == 0);
	CHECK(store_lookup(&st, "bob")->role == ROLE_ADMIN);
	CHECK(store_lookup(&st, "mia") == NULL);
	store_close(&st);
	char *n = slurp(path_in(dir, "notice.txt"), NULL);
	CHECK_STR(n, "the last\n");
	free(n);
	cli_close(&a);
	cli_close(&b);
	cli_close(&c);
}

/* A confirmation is checked when its turn has come: behind a new change of the network, it
 * confirms nothing. */
TEST(confirm_behind_a_change)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok", net_body, &p);
	REQUIRE(p.status == 200);
	char id[17], line[64], body[64];
	const char *t = strstr(tapi_body(&p), "\"trial_id\":\"");
	REQUIRE(t != NULL);
	snprintf(id, sizeof id, "%.16s", t + 12);
	snprintf(line, sizeof line, "%s 99999\n", id);
	put(r.trial, line, strlen(line), 0644);
	snprintf(body, sizeof body, "{\"id\":\"%s\"}", id);
	stop_flash("rename");
	struct cli a, b;
	start(&r, &a, "admin", "PUT", "/api/network", JSON, net_body);
	until_stopped(&r);
	start(&r, &b, "admin", "POST", "/api/network/confirm", JSON, body);
	for (int i = 0; i < 50; i++)
		loop_once(r.l, 1);
	stop_flash(NULL);
	CHECK_INT(answer(&r, &a, &p), 200);
	CHECK_INT(answer(&r, &b, &p), 409);
	CHECK(access(path_in(r.dir, "network.confirm"), F_OK) != 0);
	down(&r);
}

/* ---- a power cut at every step ---- */

static int cut_at, steps;

static void cut(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)what;
	(void)path;
	if (++steps == cut_at)
		_exit(42);
}

static int write_users(const char *dir, int v)
{
	struct store s;
	char err[512];
	if (store_open(&s, path_in(dir, "users.json"), NULL, err, sizeof err) != 0)
		return -1;
	struct store_draft d;
	memset(&d, 0, sizeof d);
	int rc = store_draft_begin(&s, &d, err, sizeof err);
	if (rc == 0)
		rc = store_set_ssh_passwords(&d.d, v != 0, err, sizeof err);
	if (rc == 0)
		rc = store_draft_write(&d, err, sizeof err);
	store_draft_end(&s, &d, rc == 0);
	CHECK(rc != 0 || store_ssh_passwords(&s) == (v != 0));
	store_close(&s);
	return rc;
}

static int write_ports(const char *dir, int v)
{
	struct portcfg c;
	char err[512];
	portcfg_default(&c);
	snprintf(c.name, sizeof c.name, "v%d", v);
	return portcfg_save(path_in(dir, "ports.json"), &c, 1, err, sizeof err);
}

static int write_crypto(const char *dir, int v)
{
	struct cryptocfg c;
	struct cryptocfg_live made;
	char err[512];
	cryptocfg_default(&c);
	c.tls12 = v != 0;
	return cryptocfg_live_save(path_in(dir, "crypto.json"), &c, &made, err, sizeof err);
}

static int write_net(const char *dir, int v)
{
	struct netcfg c;
	char err[512];
	if (netcfg_default(&c) != 0)
		return -1;
	c.rollback_minutes = v != 0 ? 4 : 2;
	int rc = netcfg_save(path_in(dir, "network.json"), &c, err, sizeof err);
	netcfg_free(&c);
	return rc;
}

static int write_notice(const char *dir, int v)
{
	char err[512];
	const char *t = v != 0 ? "new\n" : "old\n";
	return notice_write(dir, t, strlen(t), err, sizeof err);
}

static int write_reason(const char *dir, int v)
{
	char err[512];
	const char *t = v != 0 ? "new\n" : "old\n";
	return safefile_write(path_in(dir, "start-reason"), t, 4, 0600, 1, err, sizeof err);
}

/* The process ends at each step of each file's save: the file is the old one or the new one,
 * whole and private; the new one once its rename has been passed. */
TEST(cut_at_every_step)
{
	const struct {
		const char *file;
		int (*write)(const char *dir, int v);
	} files[] = {
		{"users.json", write_users},	 {"ports.json", write_ports}, {"crypto.json", write_crypto},
		{"network.json", write_net}, {"notice.txt", write_notice}, {"start-reason", write_reason},
	};
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "users.json"), NULL, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "admin", "a password", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	store_close(&s);
	for (size_t f = 0; f < sizeof files / sizeof files[0]; f++) {
		size_t nold, nnew;
		REQUIRE(files[f].write(d, 1) == 0);
		char *new = slurp(path_in(d, files[f].file), &nnew);
		REQUIRE(files[f].write(d, 0) == 0);
		char *old = slurp(path_in(d, files[f].file), &nold);
		REQUIRE(old != NULL && new != NULL && strcmp(old, new) != 0);
		int cuts = 0, olds = 0, news = 0;
		for (int at = 1; at < 50; at++) {
			REQUIRE(files[f].write(d, 0) == 0);
			fflush(NULL);
			pid_t pid = fork();
			REQUIRE(pid >= 0);
			if (pid == 0) {
				cut_at = at;
				safefile_set_step(cut, NULL);
				_exit(files[f].write(d, 1) == 0 ? 0 : 1);
			}
			int st = 0;
			while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
				;
			REQUIRE(WIFEXITED(st) && (WEXITSTATUS(st) == 0 || WEXITSTATUS(st) == 42));
			size_t n;
			char *got = slurp(path_in(d, files[f].file), &n);
			struct stat sb;
			CHECK(stat(path_in(d, files[f].file), &sb) == 0 && (sb.st_mode & 0777) == 0600);
			bool is_new = got != NULL && n == nnew && memcmp(got, new, n) == 0;
			bool is_old = got != NULL && n == nold && memcmp(got, old, n) == 0;
			free(got);
			if (WEXITSTATUS(st) == 0) {
				CHECK(is_new);
				break;
			}
			cuts++;
			olds += is_old;
			news += is_new;
			CHECK(is_old || is_new);
			CHECK(!(is_old && news > 0));
		}
		/* create, chmod, write, fsync, close, rename: the old one; the folder's flush: new */
		CHECK_INT(cuts, 7);
		CHECK_INT(olds, 6);
		CHECK_INT(news, 1);
		free(old);
		free(new);
	}
}
