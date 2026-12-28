/* SPDX-License-Identifier: GPL-2.0-only */
/* web_ups: the UPS's API through webd on a socket in the test's directory, with the real programs
 * ($CON_AAA's folder has con-ups and con-ups-tls) and a small NUT server in a process of its own: Go's
 * TestUPSAPI and TestUPSPower (console/internal/web/ups_test.go). */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include <arpa/inet.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "audit.h"
#include "portmgr.h"
#include "saver.h"
#include "session.h"
#include "sysproc.h"
#include "upsmgr.h"
#include "users.h"
#include "web_login.h"
#include "web_ports.h"
#include "web_power.h"
#include "web_ups.h"
#include "webd.h"

#define HOST "con-ng.example"
#define ORIGIN "Origin: https://" HOST "\r\n"

struct rig {
	struct loop *l;
	struct store st;
	struct audit *audit;
	struct saver *saver;
	struct webd_ctx ctx;
	struct portmgr pm;
	struct tweb w;
	struct web_route routes[60];
	char dir[300], state[340], sock[340], auditlog[340], users[400], run[340], root[340], prog[2][PATH_MAX];
	int port;
	pid_t server;
};

/* ---- a NUT server: its UPS's state is the file's text ---- */

static void answer(int fd, const char *status)
{
	char b[2048], line[512];
	size_t have = 0;
	for (;;) {
		char *nl;
		while ((nl = memchr(b, '\n', have)) == NULL) {
			ssize_t n = have < sizeof b ? read(fd, b + have, sizeof b - have) : 0;
			if (n <= 0)
				_exit(0);
			have += (size_t)n;
		}
		*nl = '\0';
		if (strcmp(b, "GET VAR \"rack\" ups.status") == 0) {
			char *s = slurp(status, NULL);
			snprintf(line, sizeof line, "VAR rack ups.status \"%s\"\n", s != NULL ? s : "");
			free(s);
		} else {
			snprintf(line, sizeof line, "%s", strncmp(b, "LIST", 4) == 0 ? "BEGIN LIST UPS\nEND LIST UPS\n" :
				 strncmp(b, "GET", 3) == 0 ? "ERR VAR-NOT-SUPPORTED\n" : "ERR UNKNOWN-COMMAND\n");
		}
		if (write(fd, line, strlen(line)) < 0)
			_exit(0);
		have -= (size_t)(nl + 1 - b);
		memmove(b, nl + 1, have);
	}
}

static void serve(struct rig *r)
{
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t n = sizeof a;
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	REQUIRE(bind(fd, (struct sockaddr *)&a, sizeof a) == 0 && listen(fd, 8) == 0);
	getsockname(fd, (struct sockaddr *)&a, &n);
	r->port = ntohs(a.sin_port);
	if ((r->server = fork()) == 0) {
		signal(SIGCHLD, SIG_IGN);
		for (;;) {
			int c = accept(fd, NULL, NULL);
			if (c >= 0 && fork() == 0)
				answer(c, path_in(r->dir, "status"));
			close(c);
		}
	}
	close(fd);
}

static void status_is(struct rig *r, const char *s)
{
	char p[400];
	snprintf(p, sizeof p, "%s/status.new", r->dir);
	put(p, s, strlen(s), 0600);
	rename(p, path_in(r->dir, "status"));
}

/* ---- the rig ---- */

static void nothing(void *arg, const char *text)
{
	(void)arg, (void)text;
}

static int on_power(void *arg, bool again, char *err, size_t errlen) { return web_power_ups(arg, again, err, errlen); }
static const char *on_state(void *arg, char *why, size_t size) { return web_power_state(arg, why, size); }

static struct upsmgr *ups_up(struct rig *r)
{
	const struct upsmgr_opts o = {.l = r->l, .saver = r->saver, .state = r->state, .run = path_in(r->run, "console"), .prog = r->prog[0],
				      .prog_tls = r->prog[1], .alert = nothing, .record = nothing, .log = nothing,
				      .power = on_power, .power_state = on_state, .arg = &r->ctx, .tick_ms = 50};
	return upsmgr_open(&o);
}

static void up(struct rig *r)
{
	char err[256] = "", key[40];
	memset(r, 0, sizeof *r);
	signal(SIGPIPE, SIG_IGN);
	sysproc_min_kb = 0;
	sysproc_max_data = (size_t)-1 / 2;
	snprintf(r->dir, sizeof r->dir, "%s", t_tmpdir());
	status_is(r, "OL");
	serve(r);
	r->l = loop_new(NULL);
	snprintf(r->state, sizeof r->state, "%s/state", r->dir);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", r->dir);
	snprintf(r->auditlog, sizeof r->auditlog, "%s/audit.log", r->dir);
	snprintf(r->users, sizeof r->users, "%s/users.json", r->state);
	snprintf(r->run, sizeof r->run, "%s/run", r->dir);
	snprintf(r->root, sizeof r->root, "%s/root", r->dir);
	REQUIRE(mkdir(r->state, 0700) == 0 && mkdir(r->run, 0755) == 0 && mkdir(r->root, 0755) == 0);
	REQUIRE(mkdir(path_in(r->run, "console"), 0755) == 0 && mkdir(path_in(r->run, "key"), 0755) == 0 && mkdir(path_in(r->root, "proc"), 0755) == 0);
	put(path_in(r->root, "proc/uptime"), "990.12 1.00\n", 12, 0644);
	put(path_in(r->run, "key/state"), "", 0, 0644);
	put(path_in(r->run, "key/form"), "sealed\n\n", 8, 0600);
	memset(key, 7, sizeof key);
	key[0] = 0;
	key[1] = 1;
	put(path_in(r->run, "key/settings"), key, sizeof key, 0600);
	setenv("CON_NG_RUN", r->run, 1);
	snprintf(r->prog[0], sizeof r->prog[0], "%s/con-ups", getenv("CON_AAA"));
	snprintf(r->prog[1], sizeof r->prog[1], "%s/con-ups-tls", getenv("CON_AAA"));
	const struct store_opts so = {.root_is_user = false};
	REQUIRE(store_open(&r->st, r->users, &so, err, sizeof err) == 0);
	CHECK(store_create(&r->st, "admin", "the right password", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK(store_create(&r->st, "bob", "bob's own password", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	r->audit = audit_open(r->auditlog, AUDIT_CAP);
	r->saver = saver_new(r->l);
	int n = 0;
	for (int i = 0; i < web_ups_nroutes; i++)
		r->routes[n++] = web_ups_routes[i];
	for (int i = 0; i < web_ports_nroutes; i++)
		r->routes[n++] = web_ports_routes[i];
	for (int i = 0; i < web_power_nroutes; i++)
		r->routes[n++] = web_power_routes[i];
	const char *t = getenv("T_TEMPLATES");
	r->ctx = (struct webd_ctx){.routes = r->routes, .nroutes = n, .store = &r->st, .audit = r->audit, .state_dir = r->state,
				   .saver = r->saver, .ports = &r->pm, .template_dir = t != NULL && *t != '\0' ? t : "../console/internal/web/templates",
				   .offers = "", .host = "u", .power_run = r->run, .sys_root = r->root};
	REQUIRE(web_open(&r->ctx, r->l, err, sizeof err) == 0);
	tg_ctx = &r->ctx;
	REQUIRE(webd_listen(r->l, r->sock, &r->ctx, err, sizeof err) == 0);
	r->w = (struct tweb){r->l, r->sock};
}

static void down(struct rig *r)
{
	kill(r->server, SIGKILL);
	waitpid(r->server, NULL, 0);
	web_close(&r->ctx);
	upsmgr_stop(r->ctx.ups);
	saver_drain(r->saver);
	upsmgr_free(r->ctx.ups);
	saver_free(r->saver);
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
	unsetenv("CON_NG_RUN");
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
}

static const char *body;

static int as(struct rig *r, const char *user, const char *method, const char *path, const char *json)
{
	static struct resp p;
	static char out[20000];
	char tok[SESSION_TOKEN_LEN + 1] = "";
	const struct user *u = store_lookup(&r->st, user);
	struct buf q = {0};
	CHECK(u != NULL && sessions_start(r->ctx.sessions, user, u->hash, web_mono_s(&r->ctx), tok) == 0);
	buf_addf(&q, "%s %s HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" ORIGIN, method, path, tok);
	if (json != NULL)
		buf_addf(&q, "Content-Type: application/json\r\nContent-Length: %zu\r\n", strlen(json));
	buf_addf(&q, "Connection: close\r\n\r\n%s", json != NULL ? json : "");
	tweb_exchange(&r->w, q.p, q.len, &p);
	buf_free(&q);
	snprintf(out, sizeof out, "%.*s", (int)p.body_len, p.body);
	body = out;
	return p.status;
}

static int ask(struct rig *r, const char *method, const char *path, const char *json)
{
	return as(r, "admin", method, path, json);
}

#define HAS(s) ((void)(CHECK(strstr(body, s) != NULL) || fprintf(stderr, "  %s\n", body)))
#define HASNT(s) CHECK(strstr(body, s) == NULL)

static bool until(struct rig *r, const char *path, const char *text)
{
	for (int i = 0; i < 600; i++) {
		CHECK_INT(ask(r, "GET", path, NULL), 200);
		if (strstr(body, text) != NULL)
			return true;
		for (int k = 0; k < 10; k++)
			loop_once(r->l, 5);
	}
	fprintf(stderr, "  %s\n  is not in: %s\n", text, body);
	return false;
}

static const char *setting(const struct rig *r, const char *more)
{
	static char s[800];
	snprintf(s, sizeof s, "{\"entries\":[{\"server\":\"127.0.0.1\",\"port\":%d,\"name\":\"rack\",\"link\":\"clear\",\"cert\":\"\",\"user\":\"monitor\","
		 "\"clear_password\":false,\"feeds\":true}],\"alert_percent\":30,\"alert_minutes\":10%s}", r->port, more);
	return s;
}

static bool can(void)
{
	if (getenv("CON_KEY") != NULL && getenv("CON_AAA") != NULL)
		return true;
	t_skip("no con-key and con-ups to start");
	return false;
}

TEST(api)
{
	static struct rig r;
	char p[600];
	if (!can())
		return;
	up(&r);
	CHECK_INT(ask(&r, "GET", "/api/ups", NULL), 404);
	CHECK_STR(body, "{\"error\":\"this unit follows no UPS\"}\n");
	r.ctx.ups = ups_up(&r);
	REQUIRE(r.ctx.ups != NULL);
	CHECK_INT(ask(&r, "GET", "/api/status", NULL), 200);
	HASNT("\"ups\""); /* none is set */
	CHECK_INT(ask(&r, "PUT", "/api/ups", setting(&r, "")), 200);
	CHECK(until(&r, "/api/status", "\"ups\":{\"text\":\"on mains (not encrypted)\",\"list\":[{\"n\":1,\"name\":\"rack\",\"state\":\"mains\","));
	HAS("},\"uptime\":\"");
	/* what is refused */
	static const char *const bad[] = {",\"wait\":10", ",\"wait\":601", ",\"x\":1", ",\"wait\":\"x\""};
	for (int i = 0; i < 4; i++)
		CHECK_INT(ask(&r, "PUT", "/api/ups", setting(&r, bad[i])), 400);
	CHECK_STR(body, "{\"error\":\"not a request this takes: json: cannot unmarshal string into Go struct field Config.wait of type int\"}\n");
	CHECK_INT(ask(&r, "PUT", "/api/ups", "{\"entries\":[{}]}"), 400);
	CHECK_INT(ask(&r, "PUT", "/api/ups", "{\"entries\":[],\"shutdown\":true}"), 400);
	CHECK_INT(ask(&r, "PUT", "/api/ups", "x"), 400);
	CHECK_INT(ask(&r, "PUT", "/api/ups", setting(&r, ",\"shutdown\":true,\"again\":true,\"wait\":600")), 200);
	HAS("\"shutdown\":true,\"percent\":0,\"minutes\":0,\"wait\":600,\"again\":true");
	CHECK_INT(ask(&r, "PUT", "/api/ups/1/password", "{\"password\":\"hush-hush\"}"), 200);
	HAS("\"password_set\":true");
	HASNT("hush");
	CHECK_INT(ask(&r, "PUT", "/api/ups/1/password", "{}"), 400);
	CHECK_STR(body, "{\"error\":\"password: the server's, or \\\"\\\" to forget it\"}\n");
	static const char *const none[] = {"2", "0", "x", "101"};
	for (int i = 0; i < 4; i++) {
		snprintf(p, sizeof p, "/api/ups/%s/password", none[i]);
		CHECK_INT(ask(&r, "PUT", p, "{\"password\":\"hush-hush\"}"), 400);
		CHECK_STR(body, "{\"error\":\"there is no such UPS in the setting\"}\n");
	}
	CHECK_INT(ask(&r, "POST", "/api/ups/1/test", ""), 200);
	HAS("\"error\":\"\",\"encrypted\":false,\"certificate\":null,\"accepted\":false,\"text\":\"on mains\"");
	CHECK_INT(ask(&r, "POST", "/api/ups/2/test", ""), 400);
	snprintf(p, sizeof p, "{\"fingerprint\":\"%096d\"}", 0);
	CHECK_INT(ask(&r, "POST", "/api/ups/1/accept", p), 400);
	CHECK_STR(body, "{\"error\":\"that is not the certificate the server showed: test the connection again\"}\n");
	CHECK_INT(ask(&r, "POST", "/api/ups/shutdown/stop", ""), 409);
	CHECK_STR(body, "{\"error\":\"no safe shutdown is waiting\"}\n");
	CHECK_INT(ask(&r, "POST", "/api/ups/shutdown/allow", ""), 409);
	CHECK(until(&r, "/api/ups", "\"text\":\"on mains\""));
	status_is(&r, "OB LB");
	CHECK(until(&r, "/api/ups", "\"phase\":\"wait\""));
	CHECK_INT(ask(&r, "POST", "/api/ups/shutdown/stop", ""), 200);
	HAS("\"stopped\":true");
	CHECK_INT(ask(&r, "POST", "/api/ups/shutdown/allow", ""), 200);
	HAS("\"stopped\":false");
	CHECK_INT(ask(&r, "PUT", "/api/ups/1/password", "{\"password\":\"\"}"), 200);
	HAS("\"password_set\":false");
	/* for administrators; the state is everybody's */
	CHECK_INT(as(&r, "bob", "GET", "/api/ups", NULL), 403);
	CHECK_INT(as(&r, "bob", "PUT", "/api/ups", setting(&r, "")), 403);
	CHECK_INT(as(&r, "bob", "POST", "/api/ups/1/test", ""), 403);
	CHECK_INT(as(&r, "bob", "POST", "/api/ups/shutdown/stop", ""), 403);
	CHECK_INT(as(&r, "bob", "GET", "/api/status", NULL), 200);
	HAS("\"ups\":{");
	HASNT("127.0.0.1");
	audit_sync(r.audit);
	char *log = slurp(r.auditlog, NULL);
	static const char *const want[] = {"UPS: one, UPS 1 in clear and feeding this unit; safe shutdown at the server's own low, after 600 s, starting again after 30 minutes",
					   "UPS 1: password set", "UPS 1: password removed", "UPS: the safe shutdown stopped", "UPS: the safe shutdown allowed again"};
	for (int i = 0; i < 5; i++)
		if (!CHECK(log != NULL && strstr(log, want[i]) != NULL))
			fprintf(stderr, "  %s\n  not in %s\n", want[i], log);
	snprintf(p, sizeof p, "%d", r.port);
	CHECK(log != NULL && strstr(log, "hush") == NULL && strstr(log, p) == NULL);
	free(log);
	down(&r);
}

/* The UPS's shutdown goes the way of the button, with a word of its own. */
TEST(power)
{
	static struct rig r;
	char err[600], why[600], id[20], word[40], a[100];
	if (!can())
		return;
	up(&r);
	for (int again = 0; again < 2; again++) {
		CHECK_INT(web_power_ups(&r.ctx, again, err, sizeof err), 0);
		char *s = slurp(path_in(r.run, "console/power.request"), NULL);
		REQUIRE(s != NULL && sscanf(s, "%16[0-9a-f] %39s 990 - -", id, word) == 2);
		CHECK_STR(s + 16 + 1 + strlen(word), " 990 - -\n");
		CHECK_STR(word, again ? "shutdown-ups-again" : "shutdown-ups");
		free(s);
		CHECK_STR(web_power_state(&r.ctx, why, sizeof why), "asked");
		CHECK_INT(web_power_ups(&r.ctx, again, err, sizeof err), -1);
		CHECK_STR(err, POWER_UNDER_WAY);
		int n = snprintf(a, sizeof a, "%s no the flash is being written\n", id);
		put(path_in(r.run, "power.answer"), a, (size_t)n, 0600);
		CHECK_STR(web_power_state(&r.ctx, why, sizeof why), "refused");
		CHECK_STR(why, "the flash is being written");
		CHECK_INT(ask(&r, "GET", "/api/power", NULL), 200);
		HAS("\"state\":\"refused\",\"action\":\"shutdown\"");
	}
	r.ctx.restores = 1;
	CHECK_INT(web_power_ups(&r.ctx, false, err, sizeof err), -1);
	CHECK(strstr(err, "being restored") != NULL);
	down(&r);
}
