/* SPDX-License-Identifier: GPL-2.0-only */
/* web_offbox: the off-box backup's API through webd on a socket in the test's directory, with
 * the real sessions, store, saver and activity record: Go's TestOffboxAPI
 * (console/internal/web/offbox_test.go) and each refusal's text. The SSH client is a stand-in. */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "audit.h"
#include "offbox.h"
#include "portmgr.h"
#include "saver.h"
#include "session.h"
#include "sysproc.h"
#include "users.h"
#include "web_login.h"
#include "web_offbox.h"
#include "webd.h"

#define HOST "con-ng.example"
#define ORIGIN "Origin: https://" HOST "\r\n"
#define KEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
#define SETTING(sched) "{\"schedule\":\"" sched "\",\"at\":\"03:00\",\"weekday\":0,\"method\":\"sftp\",\"host\":\"192.0.2.7\"," \
	"\"port\":22,\"user\":\"store\",\"dir\":\"\",\"host_key\":\"" KEY "\",\"keep\":3}"

struct rig {
	struct loop *l;
	struct store st;
	struct audit *audit;
	struct saver *saver;
	struct webd_ctx ctx;
	struct portmgr pm;
	struct tweb w;
	struct buf told;
	char dir[300], state[340], sock[340], auditlog[340], users[400], run[340], client[340], keygen[PATH_MAX];
};

static void on_host(void *arg, char *out, size_t n)
{
	(void)arg;
	snprintf(out, n, "u");
}

static void on_record(void *arg, const char *text)
{
	(void)arg, (void)text;
	CHECK(false); /* nothing is ever sent here */
}

static void on_alert(void *arg, const char *text, const char *detail)
{
	buf_addf(&((struct rig *)arg)->told, "%s: %s\n", text, detail);
}

static struct offbox *offbox_up(struct rig *r)
{
	char err[300] = "";
	const struct offbox_opts o = {.l = r->l, .saver = r->saver, .state = r->state, .run = r->run, .client = r->client,
				      .askpass = "/nonexistent", .keygen = r->keygen, .host = on_host, .record = on_record,
				      .alert = on_alert, .arg = r};
	struct offbox *b = offbox_open(&o, err, sizeof err);
	CHECK_STR(err, "");
	return b;
}

static void up(struct rig *r)
{
	char err[256] = "";
	memset(r, 0, sizeof *r);
	signal(SIGPIPE, SIG_IGN); /* as the service */
	sysproc_min_kb = 0;
	r->l = loop_new(NULL);
	snprintf(r->dir, sizeof r->dir, "%s", t_tmpdir());
	snprintf(r->state, sizeof r->state, "%s/state", r->dir);
	mkdir(r->state, 0700);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", r->dir);
	snprintf(r->auditlog, sizeof r->auditlog, "%s/audit.log", r->dir);
	snprintf(r->users, sizeof r->users, "%s/users.json", r->state);
	snprintf(r->run, sizeof r->run, "%s/offbox", r->dir);
	snprintf(r->client, sizeof r->client, "%s/ssh", r->dir);
	REQUIRE(realpath(fixture("../systems/fake-ssh-keygen"), r->keygen) != NULL);
	/* the client: a server whose host key is KEY, that lets nobody in */
	static const char fake[] = "#!/bin/sh\nfor a; do case $a in UserKnownHostsFile=*) k=${a#*=};; accept-new) ;; esac; done\n"
				   "[ -s \"$k\" ] || echo 'con-ng-system-101 " KEY "' >\"$k\"\n"
				   "echo 'x@h: Permission denied (publickey).' >&2\nexit 255\n";
	put(r->client, fake, sizeof fake - 1, 0700);
	const struct store_opts so = {.root_is_user = false};
	REQUIRE(store_open(&r->st, r->users, &so, err, sizeof err) == 0);
	CHECK(store_create(&r->st, "admin", "the right password", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK(store_create(&r->st, "bob", "bob's own password", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	r->audit = audit_open(r->auditlog, AUDIT_CAP);
	r->saver = saver_new(r->l);
	const char *t = getenv("T_TEMPLATES");
	r->ctx = (struct webd_ctx){.routes = web_offbox_routes, .nroutes = web_offbox_nroutes, .store = &r->st,
				   .audit = r->audit, .state_dir = r->state, .saver = r->saver, .ports = &r->pm,
				   .template_dir = t != NULL && *t != '\0' ? t : "../console/internal/web/templates",
				   .offers = "", .host = "u"};
	REQUIRE(web_open(&r->ctx, r->l, err, sizeof err) == 0);
	tg_ctx = &r->ctx;
	REQUIRE(webd_listen(r->l, r->sock, &r->ctx, err, sizeof err) == 0);
	r->w = (struct tweb){r->l, r->sock};
}

static void down(struct rig *r)
{
	web_close(&r->ctx);
	offbox_stop(r->ctx.offbox);
	saver_drain(r->saver);
	offbox_free(r->ctx.offbox);
	saver_free(r->saver);
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
	buf_free(&r->told);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
}

static const char *body;

static int as(struct rig *r, const char *user, const char *origin, const char *method, const char *path, const char *json)
{
	static struct resp p;
	static char out[20000];
	char tok[SESSION_TOKEN_LEN + 1] = "";
	const struct user *u = store_lookup(&r->st, user);
	struct buf q = {0};
	CHECK(u != NULL && sessions_start(r->ctx.sessions, user, u->hash, web_mono_s(&r->ctx), tok) == 0);
	buf_addf(&q, "%s /api/backup/offbox%s HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n%s", method, path, tok, origin);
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
	return as(r, "admin", ORIGIN, method, path, json);
}

#define HAS(s) CHECK(strstr(body, s) != NULL)
#define HASNT(s) CHECK(strstr(body, s) == NULL)

TEST(api)
{
	struct rig r;
	char p[400];
	up(&r);
	CHECK_INT(ask(&r, "GET", "", NULL), 404);
	CHECK_STR(body, "{\"error\":\"this unit sends no off-box backups\"}\n");
	r.ctx.offbox = offbox_up(&r);
	REQUIRE(r.ctx.offbox != NULL);
	CHECK_INT(ask(&r, "GET", "", NULL), 200);
	HAS("\"schedule\":\"off\"");
	HAS("\"left_out\":[\"the defined systems' passwords");
	HAS("\"the off-box backup's password and private key\"");
	/* administrators only, from the unit's own pages */
	CHECK_INT(as(&r, "bob", ORIGIN, "GET", "", NULL), 403);
	CHECK_INT(as(&r, "bob", ORIGIN, "POST", "/run", NULL), 403);
	CHECK_INT(as(&r, "admin", "", "PUT", "", SETTING("daily")), 403);
	CHECK_INT(as(&r, "admin", "", "POST", "/key", NULL), 403);
	/* refusals */
	CHECK_INT(ask(&r, "PUT", "", SETTING("hourly")), 400);
	CHECK_INT(ask(&r, "PUT", "", "{\"keep\":\"x\"}"), 400);
	CHECK_STR(body, "{\"error\":\"not a request this takes: json: cannot unmarshal string into Go struct field Config.keep of type int\"}\n");
	CHECK_INT(ask(&r, "PUT", "", "{\"password\":\"hush-hush\"}"), 400);
	HASNT("hush");
	CHECK_INT(ask(&r, "PUT", "/password", "{\"password\":\"hush-hush\"}"), 400);
	CHECK_STR(body, "{\"error\":\"set the server first: the password is kept for it alone\"}\n");
	CHECK_INT(ask(&r, "PUT", "/password", "{}"), 400);
	CHECK_STR(body, "{\"error\":\"password: the server's, or \\\"\\\" to forget it\"}\n");
	/* set */
	CHECK_INT(ask(&r, "PUT", "", SETTING("daily")), 200);
	HAS("\"fingerprint\":\"SHA256:");
	CHECK_INT(ask(&r, "PUT", "/password", "{\"password\":\"hush-hush\"}"), 200);
	HAS("\"password_set\":true");
	HASNT("hush");
	CHECK_INT(ask(&r, "PUT", "/password", "{\"password\":\"hush\\nhush\"}"), 400);
	CHECK_STR(body, "{\"error\":\"the password: at most 1024 bytes, without a line break\"}\n");
	CHECK_INT(ask(&r, "POST", "/key", ""), 200);
	HAS("\"public_key\":\"ecdsa-sha2-nistp384 ");
	HASNT("PRIVATE");
	/* the host key of a server, not kept */
	CHECK_INT(ask(&r, "POST", "/hostkey", "{\"host\":\"192.0.2.9\",\"port\":22}"), 200);
	HAS("{\"fingerprint\":\"SHA256:");
	HAS("\"host_key\":\"" KEY "\"}");
	CHECK_INT(ask(&r, "POST", "/hostkey", "{\"port\":22}"), 400);
	CHECK_STR(body, "{\"error\":\"the server is needed\"}\n");
	CHECK_INT(ask(&r, "POST", "/hostkey", "{\"host\":\"-oProxyCommand=x\",\"port\":22}"), 502);
	HAS("{\"error\":\"no host key: ");
	/* a copy: begun, and one at a time */
	CHECK_INT(ask(&r, "POST", "/run", ""), 202);
	CHECK_STR(body, "{\"running\":true}\n");
	for (int i = 0; i < 400 && r.told.len == 0; i++)
		loop_once(r.l, 20);
	CHECK_STR(buf_str(&r.told), "the settings backup asked for by admin was not sent: x@h: Permission denied (publickey).\n");
	CHECK_INT(ask(&r, "GET", "", NULL), 200);
	HAS("\"running\":false");
	HAS("Permission denied (publickey).");
	CHECK_INT(ask(&r, "DELETE", "/key", ""), 200);
	HAS("\"public_key\":\"\"");
	CHECK_INT(ask(&r, "PUT", "/password", "{\"password\":\"\"}"), 200);
	HAS("\"password_set\":false");
	/* recorded, without the server or a secret */
	char *log = slurp(r.auditlog, NULL);
	REQUIRE(log != NULL);
	body = log;
	HAS(" admin - off-box backup: daily at 03:00, by sftp, 3 copies kept\n");
	HAS(" off-box backup: password set\n");
	HAS(" off-box backup: password removed\n");
	HAS(" off-box backup: login key made\n");
	HAS(" off-box backup: login key removed\n");
	HASNT("hush");
	HASNT("192.0.2.");
	free(log);
	/* a setting that cannot be read is said */
	saver_drain(r.saver);
	offbox_stop(r.ctx.offbox);
	offbox_free(r.ctx.offbox);
	snprintf(p, sizeof p, "%s/" OFFBOXCFG_FILE, r.state);
	put(p, "{]", 2, 0600);
	r.ctx.offbox = offbox_up(&r);
	CHECK_INT(ask(&r, "GET", "", NULL), 500);
	HAS("{\"error\":\"the off-box backup's setting: ");
	down(&r);
}

/* The browser goes away while the unit asks a server, or makes a key; and the service stops. */
TEST(gone)
{
	struct rig r;
	up(&r);
	r.ctx.offbox = offbox_up(&r);
	REQUIRE(r.ctx.offbox != NULL);
	static const char slow[] = "#!/bin/sh\nexec sleep 600\n";
	put(r.client, slow, sizeof slow - 1, 0700);
	const char *const what[][2] = {{"hostkey", "{\"host\":\"192.0.2.9\",\"port\":22}"}, {"key", "  "}, {"hostkey", "{\"host\":\"192.0.2.9\",\"port\":22}"}};
	for (int i = 0; i < 3; i++) {
		char tok[SESSION_TOKEN_LEN + 1], q[1000];
		struct cli c;
		CHECK(sessions_start(r.ctx.sessions, "admin", store_lookup(&r.st, "admin")->hash, web_mono_s(&r.ctx), tok) == 0);
		int n = snprintf(q, sizeof q, "POST /api/backup/offbox/%s HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" ORIGIN
				 "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", what[i][0], tok,
				 strlen(what[i][1]), what[i][1]);
		cli_open(&r.w, &c);
		cli_send(&c, q, (size_t)n);
		for (int k = 0; k < 5; k++)
			loop_once(r.l, 20);
		if (i == 2) {
			down(&r);
			cli_close(&c);
			return;
		}
		cli_close(&c);
		for (int k = 0; k < 20; k++)
			loop_once(r.l, 20);
	}
}
