/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_admin: the administrators' API and the port logs (contracts W §1.4, §5.3; the plan's
 * Task 6), through webd on a socket in the test's directory, with the real password pool,
 * sessions, store, notice and audit log. The Go results are tests/fixtures/web (generator
 * tools/opengear/fixture-gen/web): admin.txt (the requests driven through Go's handler, in
 * order, on one store), logs.txt and audit.txt.
 *
 * The store of admin.txt is the generator's adminStore (an SLC store: Go has no Opengear
 * root): admin (administrator), bob (every port), mia (must change the password). The
 * Opengear's root is tried on a store of its own. Sessions are started directly.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tpushed.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/stat.h>

#include "audit.h"
#include "crypt6.h"
#include "gojson.h"
#include "hub.h"
#include "logread.h"
#include "loop.h"
#include "portcfg.h"
#include "portmgr.h"
#include "saver.h"
#include "session.h"
#include "users.h"
#include "webauth.h"
#include "webd.h"
#include "web_admin.h"
#include "web_login.h"
#include "web_policy.h"
#include "web_ports.h"

#define NHUBS 6
#define HOST "con-ng.example"
#define ORIGIN "Origin: https://" HOST "\r\n"
#define XFF "X-Forwarded-For: 203.0.113.5, 192.0.2.7\r\n"
#define KEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh me@desk"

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
	struct web_route routes[56];
	struct tweb w;
	char dir[2048], users[2200], sock[2200], auditlog[2200], logs[2200];
};

static const struct store_opts slc = {.root_is_user = false};
static const struct store_opts opengear = {.root_is_user = true};

/* A user made with a real hash (the store's own hasher). */
static void make_user(struct rig *r, const char *name, const char *pw, const char *role,
		      bool must_change)
{
	char err[256] = "";
	if (!CHECK(store_create(&r->st, name, pw, role, NULL, 0, NULL, 0, must_change, err,
				sizeof err) == 0))
		fprintf(stderr, "store_create %s: %s\n", name, err);
}

/* The rig on an empty store with opts (users made by the test). */
static int rig_up(struct rig *r, const struct store_opts *opts)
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
	snprintf(r->logs, sizeof r->logs, "%s/logs", d);
	char err[512] = "";
	if (store_open(&r->st, r->users, opts, err, sizeof err) != 0) {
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
	for (int i = 0; i < web_admin_nroutes; i++)
		r->routes[n++] = web_admin_routes[i];
	for (int i = 0; i < web_policy_nroutes; i++)
		r->routes[n++] = web_policy_routes[i];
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
				   .host = "unit-7"};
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

/* The generator's adminStore. */
static int rig_go(struct rig *r)
{
	if (rig_up(r, &slc) != 0)
		return -1;
	make_user(r, "admin", "the right password", "admin", false);
	make_user(r, "bob", "bob's password", "user", false);
	make_user(r, "mia", "mia's password", "user", true);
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

/* METHOD path, as the session tok (NULL: none), with the extra header lines and the body
 * (body_len bytes; body NULL: none). */
static void ask_n(struct rig *r, const char *method, const char *path, const char *tok,
		  const char *extra, const char *body, size_t body_len, struct resp *p)
{
	struct buf req = {0};
	buf_addf(&req, "%s %s HTTP/1.1\r\nHost: " HOST "\r\n", method, path);
	if (tok != NULL)
		buf_addf(&req, "Cookie: " WEB_COOKIE "=%s\r\n", tok);
	buf_addf(&req, "%s" XFF, extra != NULL ? extra : "");
	if (body != NULL)
		buf_addf(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n", body_len);
	buf_adds(&req, "Connection: close\r\n\r\n");
	if (body != NULL)
		buf_add(&req, body, body_len);
	REQUIRE(!req.oom);
	tweb_exchange(&r->w, req.p, req.len, p);
	buf_free(&req);
}

static void ask(struct rig *r, const char *method, const char *path, const char *tok,
		const char *extra, const char *body, struct resp *p)
{
	ask_n(r, method, path, tok, extra, body, body != NULL ? strlen(body) : 0, p);
}

static const char *body_of(const struct resp *p)
{
	static char out[128 * 1024];
	snprintf(out, sizeof out, "%.*s", (int)p->body_len, p->body);
	return out;
}

/* GET path as the session tok, an answer of any size: its status, its body into body. */
static int fetch(struct rig *r, const char *path, const char *tok, struct buf *body)
{
	struct buf req = {0};
	buf_addf(&req, "GET %s HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		       "Connection: close\r\n\r\n", path, tok);
	struct cli c;
	cli_open(&r->w, &c);
	cli_send(&c, req.p, req.len);
	CLI_UNTIL(&r->w, &c, c.eof);
	int status = 0;
	const char *end = c.got.len > 0 ? memmem(c.got.p, c.got.len, "\r\n\r\n", 4) : NULL;
	if (CHECK(end != NULL)) {
		sscanf(c.got.p, "HTTP/1.1 %d", &status);
		buf_add(body, end + 4, c.got.len - (size_t)(end + 4 - c.got.p));
	}
	cli_close(&c);
	buf_free(&req);
	return status;
}

/* "ok LEN FNV" of bytes. */
static void digest_of(const void *p, size_t n, char *out, size_t outlen)
{
	char h[17];
	fnv64_hex(p, n, h);
	snprintf(out, outlen, "ok %zu %s", n, h);
}

/* The audit log whole ("" when there is none). */
static char *audit_text(struct rig *r)
{
	char *s = slurp(r->auditlog, NULL);
	return s != NULL ? s : strdup("");
}

/* The audit log's last line, without its time stamp and newline. */
static const char *last_audit(struct rig *r)
{
	static char out[1024];
	out[0] = '\0';
	char *s = audit_text(r);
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

/* ---- Go's answers: admin.txt ---- */

/* The lines after before in after (the audit log grown), each without its stamp, joined by
 * a newline, into out. */
static void added_lines(const char *before, const char *after, struct buf *out)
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

/* Each request of admin.txt, in order, on the generator's store: the status, the
 * Content-Type, the body (not for HEAD: Go's recorder keeps what a server would not send)
 * and the activity lines are Go's. Covers the list (users-list-matches-go), the order of
 * every check of create and change, the refusals' texts and Go's reading of a JSON body. */
TEST(admin_api_matches_go)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	FILE *fx = fopen(fixture("admin.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[200000];
	static struct resp p;
	int steps = 0;
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char *f[9];
		int nf = 0;
		for (char *save = NULL, *t = strtok_r(line, " ", &save); t != NULL && nf < 9;
		     t = strtok_r(NULL, " ", &save))
			f[nf++] = t;
		REQUIRE(nf == 9);
		const char *who = f[0], *method = f[1], *path = f[2], *origin = f[3];
		int status = atoi(f[5]);
		size_t blen = 0;
		char *body = strcmp(f[4], "-") == 0 ? NULL : unhex_alloc(f[4], &blen);
		char *ctype = unhex_alloc(f[6], NULL), *want = unhex_alloc(f[7], NULL);
		char *audit_want = unhex_alloc(f[8], NULL);
		REQUIRE(ctype != NULL && want != NULL && audit_want != NULL);
		const char *extra = strcmp(origin, "ok") == 0	 ? ORIGIN
				    : strcmp(origin, "bad") == 0 ? "Origin: https://elsewhere.example\r\n"
								 : NULL;
		char *before = audit_text(&r);
		ask_n(&r, method, path, strcmp(who, "-") == 0 ? NULL : login_as(&r, who), extra, body,
		      blen, &p);
		char *after = audit_text(&r);
		struct buf added = {0};
		added_lines(before, after, &added);
		bool ok = CHECK_INT(p.status, status);
		const char *ct = hval(&p, "Content-Type");
		ok &= CHECK_STR(ct != NULL ? ct : "", ctype);
		if (strcmp(method, "HEAD") != 0)
			ok &= CHECK_STR(body_of(&p), want);
		ok &= CHECK_STR(buf_str(&added), audit_want);
		if (!ok)
			fprintf(stderr, "  step %d: %s %s %s %.200s\n", steps + 1, who, method, path,
				body != NULL ? body : "-");
		buf_free(&added);
		free(before);
		free(after);
		free(body);
		free(ctype);
		free(want);
		free(audit_want);
		steps++;
	}
	fclose(fx);
	CHECK(steps > 150);
	rig_down(&r);
}

/* ---- users ---- */

TEST(create_user)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	ask(&r, "POST", "/api/users", login_as(&r, "admin"), ORIGIN,
	    "{\"name\":\"carl\",\"password\":\"carl's first\",\"role\":\"user\",\"ports\":[5,2],"
	    "\"watch\":[3],\"keys\":[\"" KEY "\"]}",
	    &p);
	CHECK_INT(p.status, 201);
	CHECK_STR(body_of(&p), "{\"name\":\"carl\",\"role\":\"user\",\"ports\":[2,5],\"watch\":[3],"
			       "\"manage\":[],\"keys\":[\"" KEY "\"],\"must_change\":true,\"systems\":{}}\n");
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 user carl created: user, ports [2 5], watch [3], "
				  "manage [], 1 keys");
	const struct user *u = store_lookup(&r.st, "carl");
	REQUIRE(u != NULL);
	CHECK(u->must_change);
	CHECK(u->uid == 2003);
	CHECK_INT(store_check(&r.st, "carl", "carl's first"), 1);
	CHECK_INT(webauth_busy(r.ctx.auth), 0);
	/* the password never reaches the record nor the file */
	char *log = audit_text(&r), *file = slurp(r.users, NULL);
	CHECK(strstr(log, "carl's first") == NULL);
	CHECK(file != NULL && strstr(file, "carl's first") == NULL);
	free(log);
	free(file);
	rig_down(&r);
}

/* The pool's two places taken by checks that wait: a password to hash is answered busy, and
 * nothing is made or changed; what needs no hash goes on. */
static pthread_mutex_t gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cv = PTHREAD_COND_INITIALIZER;
static bool gate_open;
static atomic_int gate_waiting;

static int gate_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	(void)pw;
	(void)hash;
	atomic_fetch_add(&gate_waiting, 1);
	pthread_mutex_lock(&gate_mu);
	while (!gate_open)
		pthread_cond_wait(&gate_cv, &gate_mu);
	pthread_mutex_unlock(&gate_mu);
	return 0;
}

/* The same gate as a hold (webauth_set_hold, logread_set_hold): the job waits on it. */
static void gate_hold(void *arg)
{
	(void)gate_check(arg, "", "");
}

static void open_gate(void)
{
	pthread_mutex_lock(&gate_mu);
	gate_open = true;
	pthread_cond_broadcast(&gate_cv);
	pthread_mutex_unlock(&gate_mu);
}

static void gate_done(void *arg, bool ok)
{
	(void)ok;
	atomic_fetch_add((atomic_int *)arg, 1);
}

TEST(password_hash_uses_the_pool)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	webauth_set_check(r.ctx.auth, gate_check, NULL);
	atomic_int dones = 0;
	CHECK_INT(webauth_check(r.ctx.auth, "x", "x", gate_done, &dones), 0);
	/* one place taken: a new user's hash takes the other, and is answered */
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "POST", "/api/users", tok, ORIGIN,
	    "{\"name\":\"carl\",\"password\":\"carl's first\",\"role\":\"user\"}", &p);
	CHECK_INT(p.status, 201);
	CHECK_INT(webauth_check(r.ctx.auth, "y", "y", gate_done, &dones), 0);
	for (int i = 0; i < 2000 && atomic_load(&gate_waiting) < 2; i++)
		loop_once(r.l, 2);
	CHECK_INT(webauth_busy(r.ctx.auth), 2);
	ask(&r, "POST", "/api/users", tok, ORIGIN,
	    "{\"name\":\"dora\",\"password\":\"dora's first\",\"role\":\"user\"}", &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(body_of(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
	CHECK(store_lookup(&r.st, "dora") == NULL);
	ask(&r, "PUT", "/api/users/bob", tok, ORIGIN,
	    "{\"role\":\"admin\",\"ports\":[1],\"password\":\"reset by admin\"}", &p);
	CHECK_INT(p.status, 429);
	const struct user *u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_USER && u->use_all && !u->must_change);
	/* no password: no hash, no wait */
	ask(&r, "PUT", "/api/users/bob", tok, ORIGIN, "{\"role\":\"admin\"}", &p);
	CHECK_INT(p.status, 200);
	/* a refusal found before the hash is still answered as Go's */
	ask(&r, "POST", "/api/users", tok, ORIGIN,
	    "{\"name\":\"bob\",\"password\":\"long enough\",\"role\":\"user\"}", &p);
	CHECK_INT(p.status, 409);
	pthread_mutex_lock(&gate_mu);
	gate_open = true;
	pthread_cond_broadcast(&gate_cv);
	pthread_mutex_unlock(&gate_mu);
	for (int i = 0; i < 2000 && atomic_load(&dones) < 2; i++)
		loop_once(r.l, 2);
	CHECK_INT(atomic_load(&dones), 2);
	rig_down(&r);
}

/* A password holding U+0000 is refused before anything changes (crypt cannot hash it). */
TEST(nul_password_refused)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "POST", "/api/users", tok, ORIGIN,
	    "{\"name\":\"hal\",\"password\":\"hal\\u0000's first\",\"role\":\"user\"}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"the password holds a NUL byte\"}\n");
	CHECK(store_lookup(&r.st, "hal") == NULL);
	/* Go's length counts the NUL as one byte: seven bytes are too short */
	ask(&r, "POST", "/api/users", tok, ORIGIN,
	    "{\"name\":\"hal\",\"password\":\"abc\\u0000def\",\"role\":\"user\"}", &p);
	CHECK_STR(body_of(&p), "{\"error\":\"the password is too short (at least 8 characters)\"}\n");
	ask(&r, "PUT", "/api/users/bob", tok, ORIGIN,
	    "{\"role\":\"admin\",\"password\":\"bob\\u0000 reset\"}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"the password holds a NUL byte\"}\n");
	const struct user *u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_USER);
	rig_down(&r);
}

/* A later failure leaves the earlier changes (Go applies one after another). */
TEST(change_partial_apply)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	make_user(&r, "erin", "erin's password", "admin", false);
	static struct resp p;
	char body[400];
	snprintf(body, sizeof body, "{\"role\":\"user\",\"ports\":[4],\"keys\":[\"" KEY "\"],"
				    "\"password\":\"%0129d\"}", 0);
	ask(&r, "PUT", "/api/users/erin", login_as(&r, "admin"), ORIGIN, body, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"the password is too long\"}\n");
	const struct user *u = store_lookup(&r.st, "erin");
	REQUIRE(u != NULL);
	CHECK(u->role == ROLE_USER);
	CHECK(!u->use_all && portset_has(&u->use, 4) && !portset_has(&u->use, 1));
	CHECK_INT(u->nkeys, 1);
	CHECK(!u->must_change);
	CHECK_INT(store_check(&r.st, "erin", "erin's password"), 1);
	char *log = audit_text(&r);
	CHECK(strstr(log, "erin changed") == NULL); /* nothing recorded on a refusal */
	free(log);
	rig_down(&r);
}

/* A reset: the user's password is the new one, to be changed; the user's sessions end. */
/* With a max age the list, the answer to a change and /api/me say when a password expires; an
 * outside login's /api/me does not (TestChangedUserHasItsExpiry, TestExpiryIsNotForOutsideLogins). */
TEST(expiry_is_told)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "GET", "/api/me", tok, NULL, NULL, &p);
	CHECK(strstr(body_of(&p), "password_expires") == NULL);
	int64_t before = (int64_t)time(NULL);
	ask(&r, "PUT", "/api/password-policy", tok, ORIGIN,
	    "{\"min_length\":8,\"classes\":1,\"max_age_days\":10,\"history\":0}", &p);
	CHECK_INT(p.status, 200);
	ask(&r, "PUT", "/api/users/bob", tok, ORIGIN, "{\"watch\":[4]}", &p);
	CHECK_INT(p.status, 200);
	const char *at = strstr(body_of(&p), "\"password_expires\":");
	CHECK(at != NULL && atoll(at + 19) >= before + 10 * 86400 && atoll(at + 19) <= before + 10 * 86400 + 60);
	CHECK(strstr(body_of(&p), "password_expired\":true") == NULL);
	ask(&r, "GET", "/api/users", tok, NULL, NULL, &p);
	CHECK(strstr(body_of(&p), "\"password_expires\":") != NULL);
	ask(&r, "GET", "/api/me", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(body_of(&p), "\"password_expires\":") != NULL);
	sessions_set_outside(r.ctx.sessions, tok);
	ask(&r, "GET", "/api/me", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(body_of(&p), "password_expires") == NULL);
	rig_down(&r);
}

/* The list says of a user that mothership has one of that name too, and of no other. */
TEST(also_pushed_is_told)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "GET", "/api/users", tok, NULL, NULL, &p);
	CHECK(strstr(body_of(&p), "also_pushed") == NULL);
	tpushed_one(&r.st, "bob", 7, '7', "");
	ask(&r, "GET", "/api/users", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	const char *at = strstr(body_of(&p), "\"also_pushed\":\"mothership central also has a user bob with a right on this unit; it will count from then on\"");
	CHECK(at != NULL && strstr(at + 2, "also_pushed") == NULL);
	rig_down(&r);
}

TEST(change_password_reset)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *bob = login_as(&r, "bob");
	ask(&r, "GET", "/api/me", bob, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	ask(&r, "PUT", "/api/users/bob", login_as(&r, "admin"), ORIGIN,
	    "{\"password\":\"reset by admin\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(body_of(&p), "{\"name\":\"bob\",\"role\":\"user\",\"ports\":null,\"watch\":[],"
			       "\"manage\":[],\"keys\":[],\"must_change\":true,\"systems\":{}}\n");
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 user bob changed: password reset");
	CHECK_INT(store_check(&r.st, "bob", "reset by admin"), 1);
	CHECK_INT(store_check(&r.st, "bob", "bob's password"), 0);
	ask(&r, "GET", "/api/me", bob, NULL, NULL, &p);
	CHECK_INT(p.status, 401);
	char *log = audit_text(&r);
	CHECK(strstr(log, "reset by admin") == NULL);
	free(log);
	rig_down(&r);
}

TEST(delete_self_unknown_last_admin)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	/* admin is the only administrator: the store's "last administrator" is never reached
	 * from the web, oneself is refused first (as Go) */
	ask(&r, "DELETE", "/api/users/admin", tok, ORIGIN, NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"you cannot remove yourself\"}\n");
	ask(&r, "PUT", "/api/users/admin", tok, ORIGIN, "{\"role\":\"user\"}", &p);
	CHECK_STR(body_of(&p), "{\"error\":\"you cannot take the administrator's role from yourself\"}\n");
	ask(&r, "DELETE", "/api/users/nobody", tok, ORIGIN, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(body_of(&p), "{\"error\":\"no user nobody\"}\n");
	ask(&r, "DELETE", "/api/users/bob", tok, ORIGIN, NULL, &p);
	CHECK_INT(p.status, 204);
	CHECK(hval(&p, "Content-Type") == NULL);
	CHECK(hval(&p, "Content-Length") == NULL);
	CHECK_INT((int)p.body_len, 0);
	CHECK(store_lookup(&r.st, "bob") == NULL);
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 user bob removed");
	const struct user *u = store_lookup(&r.st, "admin");
	CHECK(u != NULL && u->role == ROLE_ADMIN);
	rig_down(&r);
}

/* The Opengear's root (uid 0) is a user, never removed nor made ordinary: the store's
 * texts (C1 §6). */
TEST(delete_root_opengear)
{
	struct rig r;
	REQUIRE(rig_up(&r, &opengear) == 0);
	char err[256];
	REQUIRE(store_make_default(&r.st, err, sizeof err) == 1);
	REQUIRE(store_set_password(&r.st, "root", "root's password", false, err, sizeof err) == 0);
	make_user(&r, "admin", "the right password", "admin", false);
	const struct user *root = store_lookup(&r.st, "root");
	REQUIRE(root != NULL && root->uid == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "DELETE", "/api/users/root", tok, ORIGIN, NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"root is the system's superuser (uid 0) and is kept\"}\n");
	ask(&r, "PUT", "/api/users/root", tok, ORIGIN, "{\"role\":\"user\",\"ports\":[1]}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"root is the system's superuser (uid 0) and stays an "
			       "administrator\"}\n");
	root = store_lookup(&r.st, "root");
	CHECK(root != NULL && root->role == ROLE_ADMIN && root->use_all);
	ask(&r, "POST", "/api/users", tok, ORIGIN,
	    "{\"name\":\"root\",\"password\":\"long enough\",\"role\":\"user\"}", &p);
	CHECK_INT(p.status, 409);
	CHECK_STR(body_of(&p), "{\"error\":\"there is already a user root\"}\n");
	/* root removes the other administrator, and is the last */
	const char *rt = login_as(&r, "root");
	ask(&r, "DELETE", "/api/users/admin", rt, ORIGIN, NULL, &p);
	CHECK_INT(p.status, 204);
	ask(&r, "DELETE", "/api/users/root", rt, ORIGIN, NULL, &p);
	CHECK_STR(body_of(&p), "{\"error\":\"you cannot remove yourself\"}\n");
	ask(&r, "GET", "/api/users", rt, NULL, NULL, &p);
	CHECK_STR(body_of(&p), "[{\"name\":\"root\",\"role\":\"admin\",\"ports\":null,\"watch\":[],"
			       "\"manage\":[],\"keys\":[],\"must_change\":false,\"systems\":{}}]\n");
	rig_down(&r);
}

/* ---- the notice, SSH passwords ---- */

TEST(notice_put)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "PUT", "/api/notice", tok, ORIGIN, "{\"text\":\"Keep out.\\r\\nPlease.  \\n\\n\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(body_of(&p), "{\"text\":\"Keep out.\\nPlease.\\n\"}\n");
	char path[2300];
	snprintf(path, sizeof path, "%s/notice.txt", r.dir);
	char *kept = slurp(path, NULL);
	CHECK(kept != NULL && strcmp(kept, "Keep out.\nPlease.\n") == 0);
	free(kept);
	struct stat st;
	CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 login notice changed");
	ask(&r, "PUT", "/api/notice", tok, ORIGIN, "{\"text\":null}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"text: the notice (empty for none)\"}\n");
	/* the 2048 bytes are Go's: U+0000 counts one */
	struct buf b = {0};
	buf_adds(&b, "{\"text\":\"");
	for (int i = 0; i < 2047; i++)
		buf_adds(&b, "n");
	buf_adds(&b, "\\u0000\"}");
	ask(&r, "PUT", "/api/notice", tok, ORIGIN, buf_str(&b), &p);
	CHECK_STR(body_of(&p), "{\"error\":\"the notice may hold only plain letters, digits, "
			       "punctuation and spaces (ASCII), tabs and line breaks\"}\n");
	buf_free(&b);
	/* 2048 bytes and the newline that is kept with them; not one more; é is two, and none */
	for (int n = 2047; n <= 2049; n++) {
		for (int wide = 0; wide < 2; wide++) {
			b = (struct buf){0};
			buf_adds(&b, "{\"text\":\"");
			for (int i = 0; i < (wide ? n % 2 : n); i++)
				buf_adds(&b, "n");
			for (int i = 0; wide && i < n / 2; i++)
				buf_adds(&b, "\xc3\xa9");
			buf_adds(&b, "\"}");
			ask(&r, "PUT", "/api/notice", tok, ORIGIN, buf_str(&b), &p);
			CHECK_INT(p.status, n <= 2048 && !wide ? 200 : 400);
			buf_free(&b);
		}
	}
	kept = slurp(path, NULL);
	CHECK(kept != NULL && strlen(kept) == 2049);
	free(kept);
	ask(&r, "PUT", "/api/notice", tok, ORIGIN, "{\"text\":\"Keep out.\\nPlease.\"}", &p);
	CHECK_INT(p.status, 200);
	ask(&r, "GET", "/api/notice", tok, NULL, NULL, &p);
	CHECK_STR(body_of(&p), "{\"text\":\"Keep out.\\nPlease.\\n\"}\n");
	rig_down(&r);
}

TEST(ssh_switch)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "PUT", "/api/ssh", tok, ORIGIN, "{\"passwords\":false}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(body_of(&p), "{\"passwords\":false}\n");
	CHECK(!store_ssh_passwords(&r.st));
	char *file = slurp(r.users, NULL);
	CHECK(file != NULL && strstr(file, "\"no_ssh_passwords\": true") != NULL);
	free(file);
	CHECK_STR(last_audit(&r), "admin 192.0.2.7 passwords for SSH to the ports: off");
	ask(&r, "PUT", "/api/ssh", tok, ORIGIN, "{\"passwords\":null}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"passwords: true or false\"}\n");
	ask(&r, "PUT", "/api/ssh", tok, ORIGIN, "{\"passwords\":\"no\"}", &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(body_of(&p), "{\"error\":\"not a request this takes: json: cannot unmarshal string "
			       "into Go struct field .passwords of type bool\"}\n");
	CHECK(!store_ssh_passwords(&r.st));
	ask(&r, "PUT", "/api/ssh", tok, ORIGIN, "{\"passwords\":true}", &p);
	CHECK(store_ssh_passwords(&r.st));
	ask(&r, "GET", "/api/ssh", tok, NULL, NULL, &p);
	CHECK_STR(body_of(&p), "{\"passwords\":true}\n");
	rig_down(&r);
}

/* 16 KiB of body is taken, a byte more is 413 (ruling C-10: after the wrapper). */
TEST(body_limit)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	char *body = malloc(WEB_USER_BODY_MAX + 2);
	REQUIRE(body != NULL);
	memset(body, ' ', WEB_USER_BODY_MAX + 1);
	memcpy(body, "{\"passwords\":false}", 19);
	ask_n(&r, "PUT", "/api/ssh", tok, ORIGIN, body, WEB_USER_BODY_MAX, &p);
	CHECK_INT(p.status, 200);
	ask_n(&r, "PUT", "/api/ssh", tok, ORIGIN, body, WEB_USER_BODY_MAX + 1, &p);
	CHECK_INT(p.status, 413);
	CHECK_STR(body_of(&p), "{\"error\":\"too large\"}\n");
	/* the wrapper first: a user's big body is refused as not an administrator's */
	ask_n(&r, "PUT", "/api/ssh", login_as(&r, "bob"), ORIGIN, body, WEB_USER_BODY_MAX + 1, &p);
	CHECK_INT(p.status, 403);
	free(body);
	rig_down(&r);
}

/* ---- the wrappers on every route ---- */

static const struct {
	const char *method, *path, *body;
} admin_routes[] = {
	{"GET", "/api/users", NULL},
	{"POST", "/api/users", "{\"name\":\"carl\",\"password\":\"long enough\",\"role\":\"admin\"}"},
	{"PUT", "/api/users/bob", "{\"role\":\"admin\"}"},
	{"DELETE", "/api/users/admin", NULL},
	{"GET", "/api/notice", NULL},
	{"PUT", "/api/notice", "{\"text\":\"mine\"}"},
	{"GET", "/api/ssh", NULL},
	{"PUT", "/api/ssh", "{\"passwords\":false}"},
	{"GET", "/api/audit", NULL},
};

TEST(admin_refusal_text)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "bob");
	for (size_t i = 0; i < sizeof admin_routes / sizeof admin_routes[0]; i++) {
		ask(&r, admin_routes[i].method, admin_routes[i].path, tok, ORIGIN, admin_routes[i].body,
		    &p);
		if (!CHECK_INT(p.status, 403) ||
		    !CHECK_STR(body_of(&p), "{\"error\":\"only an administrator may manage users\"}\n"))
			fprintf(stderr, "  %s %s\n", admin_routes[i].method, admin_routes[i].path);
	}
	ask(&r, "GET", "/api/users", NULL, NULL, NULL, &p);
	CHECK_INT(p.status, 401);
	const struct user *u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_USER);
	CHECK(store_lookup(&r.st, "carl") == NULL);
	CHECK(store_ssh_passwords(&r.st));
	rig_down(&r);
}

TEST(origin_on_writes)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	static const char *const origins[] = {NULL, "Origin: https://elsewhere.example\r\n",
					      "Origin: HTTPS://" HOST "\r\n",
					      "Origin: https://" HOST "/\r\n", "Origin: null\r\n"};
	for (size_t i = 0; i < sizeof admin_routes / sizeof admin_routes[0]; i++) {
		bool get = strcmp(admin_routes[i].method, "GET") == 0;
		for (size_t o = 0; o < sizeof origins / sizeof origins[0]; o++) {
			ask(&r, admin_routes[i].method, admin_routes[i].path, tok, origins[o],
			    admin_routes[i].body, &p);
			if (get) {
				CHECK_INT(p.status, 200);
				continue;
			}
			if (!CHECK_INT(p.status, 403) ||
			    !CHECK_STR(body_of(&p), "{\"error\":\"not from the SLC16's own pages\"}\n"))
				fprintf(stderr, "  %s %s\n", admin_routes[i].method, admin_routes[i].path);
		}
	}
	CHECK(store_lookup(&r.st, "carl") == NULL);
	const struct user *u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_USER);
	CHECK(store_ssh_passwords(&r.st));
	char *log = audit_text(&r);
	CHECK_STR(log, "");
	free(log);
	rig_down(&r);
}

/* ---- the activity log: audit.txt ---- */

/* q as a query value (every byte but letters and digits %-escaped). */
static void query_of(const char *q, struct buf *out)
{
	for (const unsigned char *s = (const unsigned char *)q; *s != '\0'; s++) {
		if ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9'))
			buf_add(out, s, 1);
		else
			buf_addf(out, "%%%02X", *s);
	}
}

TEST(audit_tail)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	FILE *fx = fopen(fixture("audit.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[1 << 16];
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	int tails = 0;
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		if (strncmp(line, "file ", 5) == 0) {
			char name[64];
			char *spec = malloc(strlen(line));
			REQUIRE(spec != NULL);
			CHECK(sscanf(line, "file %63s %s", name, spec) == 2);
			CHECK(put_spec(path_in(r.dir, name), spec, 0600) == 0);
			free(spec);
			continue;
		}
		int n, used = 0;
		char qh[256];
		if (sscanf(line, "tail %d %255s %n", &n, qh, &used) != 2)
			continue;
		char *q = unhex_alloc(qh, NULL);
		REQUIRE(q != NULL);
		if (n == AUDIT_TAIL_LINES) {
			struct buf path = {0};
			buf_adds(&path, "/api/audit");
			if (q[0] != '\0') {
				buf_adds(&path, "?q=");
				query_of(q, &path);
			}
			struct buf body = {0};
			CHECK_INT(fetch(&r, buf_str(&path), tok, &body), 200);
			buf_free(&path);
			char got[64];
			digest_of(body.p, body.len, got, sizeof got);
			if (!CHECK_STR(got, line + used))
				fprintf(stderr, "  q %s\n", qh);
			buf_free(&body);
		} else {
			struct buf out = {0};
			audit_tail(r.auditlog, n, q, &out);
			char got[64];
			digest_of(out.p, out.len, got, sizeof got);
			CHECK_STR(got, line + used);
			buf_free(&out);
		}
		free(q);
		tails++;
	}
	fclose(fx);
	CHECK(tails >= 33);
	unlink(path_in(r.dir, "audit.log.keep"));
	unlink(path_in(r.dir, "audit.log.keep.1"));
	/* a link at the log's path is not read */
	char real[2300];
	snprintf(real, sizeof real, "%s/elsewhere", r.dir);
	CHECK(rename(r.auditlog, real) == 0);
	CHECK(symlink(real, r.auditlog) == 0);
	char one[2300];
	snprintf(one, sizeof one, "%s.1", r.auditlog);
	unlink(one);
	ask(&r, "GET", "/api/audit", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_INT((int)p.body_len, 0);
	rig_down(&r);
}

/* ---- the port logs ---- */

/* logs.txt's files under r's log storage (port 2), and a port 3 log. */
static void make_logs(struct rig *r)
{
	char port[2400], p[2500];
	snprintf(port, sizeof port, "%s/port-02", r->logs);
	CHECK(mkdir(r->logs, 0750) == 0 && mkdir(port, 0750) == 0);
	FILE *fx = fopen(fixture("logs.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[1 << 16];
	while (fgets(line, sizeof line, fx) != NULL && strncmp(line, "file ", 5) == 0) {
		char day[32], *spec = malloc(strlen(line));
		REQUIRE(spec != NULL);
		CHECK(sscanf(line, "file %31s %s", day, spec) == 2);
		snprintf(p, sizeof p, "%s/%s.log", port, day);
		CHECK(put_spec(p, spec, 0640) == 0);
		free(spec);
	}
	fclose(fx);
	snprintf(p, sizeof p, "%s/notes.txt", port);
	put(p, "x", 1, 0640);
}

TEST(logs_days)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	/* no storage */
	ask(&r, "GET", "/api/ports/2/logs", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(body_of(&p), "{\"days\":[],\"enabled\":false,\"storage\":false}\n");
	make_logs(&r);
	r.ctx.logs_dir = r.logs;
	ask(&r, "GET", "/api/ports/2/logs", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(body_of(&p), "{\"days\":[{\"day\":\"2026-12-06\",\"bytes\":65555},"
			       "{\"day\":\"2026-12-05\",\"bytes\":0},"
			       "{\"day\":\"2026-12-04\",\"bytes\":1048577},"
			       "{\"day\":\"2026-12-03\",\"bytes\":1048576},"
			       "{\"day\":\"2026-12-02\",\"bytes\":1254199},"
			       "{\"day\":\"2026-12-01\",\"bytes\":70}],\"enabled\":true,\"storage\":true}\n");
	ask(&r, "GET", "/api/ports/3/logs", tok, NULL, NULL, &p);
	CHECK_STR(body_of(&p), "{\"days\":[],\"enabled\":true,\"storage\":true}\n");
	r.pm.cfg[2].log_off = true;
	ask(&r, "GET", "/api/ports/3/logs", tok, NULL, NULL, &p);
	CHECK_STR(body_of(&p), "{\"days\":[],\"enabled\":false,\"storage\":true}\n");
	/* the port checks */
	ask(&r, "GET", "/api/ports/7/logs", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(body_of(&p), "{\"error\":\"no such port\"}\n");
	ask(&r, "GET", "/api/ports/02/logs", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	char err[256];
	int ports[] = {3};
	CHECK(store_set_ports(&r.st, "bob", ports, 1, err, sizeof err) == 0);
	int watch[] = {4};
	CHECK(store_set_access(&r.st, "bob", watch, 1, NULL, 0, err, sizeof err) == 0);
	const char *bob = login_as(&r, "bob");
	ask(&r, "GET", "/api/ports/2/logs", bob, NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	CHECK_STR(body_of(&p), "{\"error\":\"you may not use this port\"}\n");
	ask(&r, "GET", "/api/ports/2/logs/2026-12-01", bob, NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	ask(&r, "GET", "/api/ports/4/logs", bob, NULL, NULL, &p); /* watching is enough */
	CHECK_INT(p.status, 200);
	ask(&r, "GET", "/api/ports/2/logs", NULL, NULL, NULL, &p);
	CHECK_INT(p.status, 401);
	/* a folder that cannot be read */
	char sub[2400];
	snprintf(sub, sizeof sub, "%s/port-05", r.logs);
	CHECK(mkdir(sub, 0) == 0);
	if (geteuid() != 0) {
		ask(&r, "GET", "/api/ports/5/logs", tok, NULL, NULL, &p);
		CHECK_INT(p.status, 500);
		char want[2600];
		snprintf(want, sizeof want, "{\"error\":\"open %s: permission denied\"}\n", sub);
		CHECK_STR(body_of(&p), want);
	}
	chmod(sub, 0750);
	rig_down(&r);
}

/* day as one path segment: every byte but letters, digits and "-" %-escaped. */
static void segment_of(const char *day, struct buf *out)
{
	for (const unsigned char *s = (const unsigned char *)day; *s != '\0'; s++) {
		if ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') ||
		    *s == '-')
			buf_add(out, s, 1);
		else
			buf_addf(out, "%%%02X", *s);
	}
}

/* logs.txt's reads of port 2 through the route: 200 and Go's bytes, or 404 and Go's text. */
TEST(logs_read_matches_go)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	make_logs(&r);
	r.ctx.logs_dir = r.logs;
	char p2[2500];
	snprintf(p2, sizeof p2, "%s/port-02/2026-12-08.log", r.logs);
	CHECK(mkdir(p2, 0750) == 0);
	snprintf(p2, sizeof p2, "%s/port-02/2026-12-09.log", r.logs);
	CHECK(symlink("2026-12-01.log", p2) == 0);
	FILE *fx = fopen(fixture("logs.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[1 << 16];
	const char *tok = login_as(&r, "admin");
	int reads = 0; /* read here: struct resp holds 128 KB, a day up to 1 MiB */
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char day[64], qh[256];
		int used = 0;
		if (strncmp(line, "read ", 5) != 0 ||
		    sscanf(line, "read %63s %255s %n", day, qh, &used) != 2 || strcmp(day, "=") == 0)
			continue; /* (an empty day is no path segment: the route is not reached) */
		char *q = unhex_alloc(qh, NULL);
		REQUIRE(q != NULL);
		struct buf path = {0};
		buf_adds(&path, "/api/ports/2/logs/");
		segment_of(day, &path);
		if (q[0] != '\0') {
			buf_adds(&path, "?q=");
			query_of(q, &path);
		}
		struct buf body = {0};
		int status = fetch(&r, buf_str(&path), tok, &body);
		char got[700];
		const char *want = line + used;
		if (strncmp(want, "ok ", 3) == 0) {
			char d[64], w2[700];
			digest_of(body.p, body.len, d, sizeof d);
			snprintf(got, sizeof got, "%d %s", status, d);
			snprintf(w2, sizeof w2, "200 %s", want);
			if (!CHECK_STR(got, w2))
				fprintf(stderr, "  %s\n", buf_str(&path));
		} else {
			struct buf w2 = {0};
			buf_adds(&w2, "404 {\"error\":");
			gj_quote(&w2, want + 4, strlen(want + 4));
			buf_adds(&w2, "}\n");
			snprintf(got, sizeof got, "%d %.*s", status, (int)body.len, body.len ? body.p : "");
			if (!CHECK_STR(got, buf_str(&w2)))
				fprintf(stderr, "  %s\n", buf_str(&path));
			buf_free(&w2);
		}
		buf_free(&body);
		buf_free(&path);
		free(q);
		reads++;
	}
	fclose(fx);
	CHECK(reads > 25);
	rig_down(&r);
}

TEST(logs_day_bad)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin");
	ask(&r, "GET", "/api/ports/2/logs/2026-12-01", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(body_of(&p), "{\"error\":\"the unit has no log storage\"}\n");
	make_logs(&r);
	r.ctx.logs_dir = r.logs;
	/* one segment that unescapes to a path: refused by the day's pattern */
	ask(&r, "GET", "/api/ports/2/logs/..%2f..%2fusers.json", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(body_of(&p), "{\"error\":\"\\\"../../users.json\\\" is not a day (YYYY-MM-DD)\"}\n");
	ask(&r, "GET", "/api/ports/2/logs/2026-12-07", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(body_of(&p), "{\"error\":\"no log of port 2 on 2026-12-07\"}\n");
	ask(&r, "GET", "/api/ports/9/logs/2026-12-01", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(body_of(&p), "{\"error\":\"no such port\"}\n");
	ask(&r, "GET", "/api/ports/2/logs/2026-12-01?q=CISCO", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	CHECK_STR(body_of(&p), "10:00:01 Cisco IOS\n");
	ask(&r, "HEAD", "/api/ports/2/logs/2026-12-01", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Length"), "70");
	CHECK_INT((int)p.body_len, 0);
	rig_down(&r);
}

/* ---- what goes on without the caller (ruling C-21) ---- */

/* Start METHOD path with body as admin's session, not waiting for the answer. */
static void start(struct rig *r, struct cli *c, const char *method, const char *path,
		  const char *tok, const char *body)
{
	struct buf req = {0};
	buf_addf(&req, "%s %s HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" ORIGIN XFF
		       "Content-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n"
		       "\r\n%s", method, path, tok, strlen(body), body);
	cli_open(&r->w, c);
	cli_send(c, req.p, req.len);
	buf_free(&req);
}

/* A reset and a create whose calls go while the hash is held (the backstop fires on one,
 * the client closes the other): once the hashes are made the store has both and the record
 * says so. */
TEST(hash_finishes_without_the_call)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	r.ctx.defer_ms = 200;
	webauth_set_hold(r.ctx.auth, gate_hold, NULL);
	const char *tok = login_as(&r, "admin");
	struct cli a, b;
	start(&r, &a, "PUT", "/api/users/bob", tok, "{\"role\":\"admin\",\"password\":\"reset by admin\"}");
	start(&r, &b, "POST", "/api/users", tok,
	      "{\"name\":\"carl\",\"password\":\"carl's first\",\"role\":\"user\",\"watch\":[2]}");
	for (int i = 0; i < 2000 && atomic_load(&gate_waiting) < 2; i++) {
		loop_once(r.l, 2);
		cli_read(&a);
		cli_read(&b);
	}
	REQUIRE(atomic_load(&gate_waiting) == 2);
	cli_close(&b); /* the create's client goes */
	CLI_UNTIL(&r.w, &a, a.eof); /* the reset's call: the backstop answers it */
	static struct resp p;
	take_apart(&p, &a.got, a.eof);
	CHECK_INT(p.status, 500);
	/* the request is one save, made once the hash is there: nothing of it yet */
	const struct user *u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->role == ROLE_USER && !u->must_change);
	CHECK(store_lookup(&r.st, "carl") == NULL);
	open_gate();
	for (int i = 0; i < 5000 && webauth_busy(r.ctx.auth) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(webauth_busy(r.ctx.auth), 0);
	for (int i = 0; i < 5000 && saver_busy(r.ctx.saver) > 0; i++)
		loop_once(r.l, 2);
	u = store_lookup(&r.st, "bob");
	CHECK(u != NULL && u->must_change && u->role == ROLE_ADMIN);
	CHECK_INT(store_check(&r.st, "bob", "reset by admin"), 1);
	u = store_lookup(&r.st, "carl");
	CHECK(u != NULL && u->must_change && portset_has(&u->watch, 2));
	CHECK_INT(store_check(&r.st, "carl", "carl's first"), 1);
	char *log = audit_text(&r);
	CHECK(strstr(log, "admin 192.0.2.7 user bob changed: role admin, password reset\n") != NULL);
	CHECK(strstr(log, "admin 192.0.2.7 user carl created: user, ports all, watch [2], manage [], "
			  "0 keys\n") != NULL);
	CHECK(strstr(log, "reset by admin") == NULL && strstr(log, "carl's first") == NULL);
	free(log);
	cli_close(&a);
	rig_down(&r);
}

/* ---- the port logs' reads off the loop (ruling C-20) ---- */

struct watch {
	struct client *c;
	size_t got;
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
	w->got += total;
	return total;
}

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void slow_hold(void *arg)
{
	(void)arg;
	struct timespec ts = {0, 300 * 1000000L};
	nanosleep(&ts, NULL);
}

/* A search through a day's file of 64 MiB that holds no match (and a reader slowed by 300
 * ms besides) while a port streams to a client: every byte reaches the client within 50 ms. */
TEST(log_search_does_not_block)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	char port[2400], path[2500];
	snprintf(port, sizeof port, "%s/port-02", r.logs);
	REQUIRE(mkdir(r.logs, 0750) == 0 && mkdir(port, 0750) == 0);
	snprintf(path, sizeof path, "%s/2026-12-10.log", port);
	/* 1048576 lines of 64 bytes */
	REQUIRE(put_spec(path, "1048576*31323a30303a303020616e206f7264696e617279206c696e65206f6620"
			       "746865206c6f672c206e6f7468696e6720746f2066696e6420696e20686572652e2e0a",
			 0640) == 0);
	struct stat st;
	REQUIRE(stat(path, &st) == 0 && st.st_size == 64 << 20);
	r.ctx.logs_dir = r.logs;
	logread_set_hold(r.ctx.reader, slow_hold, NULL);
	struct tpty pty = {.m = -1, .s = -1};
	REQUIRE(tpty_open(&pty) == 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub *h = hub_new(r.l, 1, pty.path, &cfg, NULL);
	REQUIRE(h != NULL);
	for (int i = 0; i < 100 && hub_device_fd(h) < 0; i++)
		loop_once(r.l, 5);
	REQUIRE(hub_device_fd(h) >= 0);
	struct watch w = {0};
	char err[128];
	REQUIRE(hub_attach(h, "admin", "web", true, &w.c, err, sizeof err) == 0);
	client_set_notify(w.c, watch_notify, &w);
	loop_once(r.l, 5);
	take_all(&w);

	struct cli a;
	struct buf req = {0};
	buf_addf(&req, "GET /api/ports/2/logs/2026-12-10?q=needle HTTP/1.1\r\nHost: " HOST "\r\n"
		       "Cookie: " WEB_COOKIE "=%s\r\nConnection: close\r\n\r\n", login_as(&r, "admin"));
	cli_open(&r.w, &a);
	cli_send(&a, req.p, req.len);
	buf_free(&req);
	int64_t t0 = mono_ms();
	int samples = 0;
	int64_t worst = 0;
	while (!a.eof && mono_ms() - t0 < 100000) {
		int64_t sent = mono_ms();
		CHECK(write(pty.m, "x", 1) == 1);
		while (take_all(&w) == 0 && mono_ms() - sent < 1000) {
			loop_once(r.l, 1);
			cli_read(&a);
		}
		int64_t lat = mono_ms() - sent;
		if (lat > worst)
			worst = lat;
		samples++;
	}
	int64_t took = mono_ms() - t0;
	bool ok = CHECK(a.eof);
	ok &= CHECK(samples >= 3);
	ok &= CHECK(worst <= 50);
	if (!ok) /* said only when it fails: a passing run is quiet */
		fprintf(stderr, "log_search_does_not_block: the search took %lld ms; %d bytes, the "
				"slowest %lld ms\n", (long long)took, samples, (long long)worst);
	static struct resp p;
	take_apart(&p, &a.got, a.eof);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Length"), "0");
	cli_close(&a);
	hub_detach(w.c);
	hub_free(h);
	rig_down(&r);
	tpty_close(&pty);
}

/* One read running and four waiting: a sixth is busy (JSON, as the route's other errors);
 * then all five are answered, in order. */
TEST(log_reads_busy)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	make_logs(&r);
	r.ctx.logs_dir = r.logs;
	logread_set_hold(r.ctx.reader, gate_hold, NULL);
	const char *tok = login_as(&r, "admin");
	struct cli c[5];
	for (int i = 0; i < 5; i++) {
		struct buf req = {0};
		buf_addf(&req, "GET /api/ports/2/logs/2026-12-01?q=%s HTTP/1.1\r\nHost: " HOST "\r\n"
			       "Cookie: " WEB_COOKIE "=%s\r\nConnection: close\r\n\r\n",
			 i % 2 ? "cisco" : "show", tok);
		cli_open(&r.w, &c[i]);
		cli_send(&c[i], req.p, req.len);
		buf_free(&req);
		for (int k = 0; k < 2000 && logread_busy(r.ctx.reader) < i + 1; k++)
			loop_once(r.l, 2);
	}
	CHECK_INT(logread_busy(r.ctx.reader), LOGREAD_RUNNING + LOGREAD_WAITING);
	static struct resp p;
	ask(&r, "GET", "/api/ports/2/logs/2026-12-01", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(body_of(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
	/* the listing of days waits its turn too (the storage may be a slow drive): refused */
	ask(&r, "GET", "/api/ports/2/logs", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	open_gate();
	for (int i = 0; i < 5; i++) {
		CLI_UNTIL(&r.w, &c[i], c[i].eof);
		take_apart(&p, &c[i].got, c[i].eof);
		CHECK_INT(p.status, 200);
		CHECK_STR(body_of(&p), i % 2 ? "10:00:01 Cisco IOS\n" : "10:00:00 show version\n");
		cli_close(&c[i]);
	}
	CHECK_INT(logread_busy(r.ctx.reader), 0);
	rig_down(&r);
}

/* A log's day, the listing of days and the activity log, when the reading takes longer than the
 * backstop: the answer says so, and nothing of a password. */
TEST(log_reads_late)
{
	static const char *const path[] = {"/api/ports/2/logs/2026-12-01?q=show", "/api/ports/2/logs", "/api/audit?q=show"};
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	make_logs(&r);
	r.ctx.logs_dir = r.logs;
	r.ctx.defer_ms = 200;
	logread_set_hold(r.ctx.reader, gate_hold, NULL);
	const char *tok = login_as(&r, "admin");
	for (int i = 0; i < 3; i++) {
		static struct resp p;
		ask(&r, "GET", path[i], tok, NULL, NULL, &p);
		CHECK_INT(p.status, 500);
		CHECK_STR(body_of(&p), "the log was not read in time: try again in a moment\n");
	}
	open_gate();
	for (int i = 0; i < 2000 && logread_busy(r.ctx.reader) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(logread_busy(r.ctx.reader), 0);
	rig_down(&r);
}

/* web_close with reads in hand (one running, its result not yet given; others waiting): the
 * thread is joined, the calls end without an answer, nothing leaks (ASan). */
TEST(log_reads_close_in_flight)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	make_logs(&r);
	r.ctx.logs_dir = r.logs;
	logread_set_hold(r.ctx.reader, slow_hold, NULL);
	const char *tok = login_as(&r, "admin");
	struct cli c[3];
	for (int i = 0; i < 3; i++) {
		struct buf req = {0};
		buf_addf(&req, "GET /api/ports/2/logs/2026-12-02 HTTP/1.1\r\nHost: " HOST "\r\n"
			       "Cookie: " WEB_COOKIE "=%s\r\nConnection: close\r\n\r\n", tok);
		cli_open(&r.w, &c[i]);
		cli_send(&c[i], req.p, req.len);
		buf_free(&req);
		for (int k = 0; k < 2000 && logread_busy(r.ctx.reader) < i + 1; k++)
			loop_once(r.l, 2);
	}
	CHECK_INT(logread_busy(r.ctx.reader), 3);
	web_close(&r.ctx);
	CHECK(r.ctx.reader == NULL);
	for (int i = 0; i < 3; i++) {
		cli_read(&c[i]);
		CHECK(c[i].eof && c[i].got.len == 0);
		cli_close(&c[i]);
	}
	rig_down(&r); /* web_close again: nothing to do */
}

/* Counts the reads the reader thread starts (logread_set_hold). */
static void count_hold(void *arg)
{
	atomic_fetch_add((atomic_int *)arg, 1);
}

/* A port-log read for admin on a connection of its own; the client does not read. */
static void day_request(struct rig *r, struct cli *c, const char *tok)
{
	struct buf req = {0};
	buf_addf(&req, "GET /api/ports/2/logs/2026-12-10 HTTP/1.1\r\nHost: " HOST "\r\n"
		       "Cookie: " WEB_COOKIE "=%s\r\nConnection: close\r\n\r\n", tok);
	cli_open(&r->w, c);
	cli_send(c, req.p, req.len);
	buf_free(&req);
}

/* The status and Content-Length of what a client got. */
static void day_answer(struct cli *c, int *status, long *length)
{
	static struct resp p;
	take_apart(&p, &c->got, c->eof);
	*status = p.status;
	const char *v = hval(&p, "Content-Length");
	*length = v != NULL ? atol(v) : -1;
}

/* Ruling C-25: one port-log answer alive at a time. A read of 1 MiB (the last of a 2 MiB
 * day) to a client that does not read its socket holds the reader's place: a second read is
 * neither read from disk nor allocated until the first answer has been taken whole, or its
 * connection has ended; then it is answered. */
TEST(log_answers_one_at_a_time)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	char port[2400], path[2500];
	snprintf(port, sizeof port, "%s/port-02", r.logs);
	REQUIRE(mkdir(r.logs, 0750) == 0 && mkdir(port, 0750) == 0);
	snprintf(path, sizeof path, "%s/2026-12-10.log", port);
	/* 32768 lines of 64 bytes: 2 MiB */
	REQUIRE(put_spec(path, "32768*31323a30303a303020616e206f7264696e617279206c696e65206f6620"
			       "746865206c6f672c206e6f7468696e6720746f2066696e6420696e20686572652e2e0a",
			 0640) == 0);
	r.ctx.logs_dir = r.logs;
	atomic_int reads = 0;
	logread_set_hold(r.ctx.reader, count_hold, &reads);
	const char *tok = login_as(&r, "admin");

	for (int ending = 0; ending < 2; ending++) {
		int before = atomic_load(&reads);
		struct cli a, b;
		day_request(&r, &a, tok);
		for (int k = 0; k < 2000 && atomic_load(&reads) < before + 1; k++)
			loop_once(r.l, 2);
		for (int k = 0; k < 200; k++) /* the answer given, its writing stalled */
			loop_once(r.l, 2);
		CHECK_INT(atomic_load(&reads), before + 1);
		CHECK_INT(logread_busy(r.ctx.reader), 1); /* a's place, held */
		day_request(&r, &b, tok);
		for (int k = 0; k < 300; k++) {
			loop_once(r.l, 2);
			cli_read(&b);
		}
		CHECK_INT(atomic_load(&reads), before + 1); /* b's read not started */
		CHECK_INT(logread_busy(r.ctx.reader), 2);
		CHECK(b.got.len == 0 && !b.eof);
		int st;
		long len;
		if (ending == 0) {
			/* a takes its answer: then b's read runs */
			CLI_UNTIL(&r.w, &a, a.eof);
			day_answer(&a, &st, &len);
			CHECK_INT(st, 200);
			CHECK(len > 1000000 && len <= 1 << 20);
			CHECK(a.got.len > (size_t)len);
		} else {
			/* a's connection ends without its answer: then b's read runs */
			cli_close(&a);
		}
		CLI_UNTIL(&r.w, &b, b.eof);
		day_answer(&b, &st, &len);
		CHECK_INT(st, 200);
		CHECK(len > 1000000 && len <= 1 << 20);
		CHECK_INT(atomic_load(&reads), before + 2);
		for (int k = 0; k < 200 && logread_busy(r.ctx.reader) > 0; k++)
			loop_once(r.l, 2);
		CHECK_INT(logread_busy(r.ctx.reader), 0);
		cli_close(&a);
		cli_close(&b);
	}
	rig_down(&r);
}

/* Ruling C-29: the activity view is read on the reader thread, as the port logs: while a
 * port-log answer of 1 MiB waits for a client that does not read, an activity read is not
 * started (nor allocated); it is answered once that answer has been taken. With the reader
 * full (the held answer and four waiting), one more is 429, JSON as the route's refusals. */
TEST(audit_read_waits_for_log_answer)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	char port[2400], path[2500];
	snprintf(port, sizeof port, "%s/port-02", r.logs);
	REQUIRE(mkdir(r.logs, 0750) == 0 && mkdir(port, 0750) == 0);
	snprintf(path, sizeof path, "%s/2026-12-10.log", port);
	REQUIRE(put_spec(path, "32768*31323a30303a303020616e206f7264696e617279206c696e65206f6620"
			       "746865206c6f672c206e6f7468696e6720746f2066696e6420696e20686572652e2e0a",
			 0640) == 0);
	r.ctx.logs_dir = r.logs;
	audit_record(r.audit, AUDIT_ADMIN, "admin", "192.0.2.4", "a line to find");
	atomic_int reads = 0;
	logread_set_hold(r.ctx.reader, count_hold, &reads);
	const char *tok = login_as(&r, "admin");
	struct cli a, b, more[3];
	day_request(&r, &a, tok);
	for (int k = 0; k < 2000 && atomic_load(&reads) < 1; k++)
		loop_once(r.l, 2);
	for (int k = 0; k < 200; k++)
		loop_once(r.l, 2);
	struct buf req = {0};
	buf_addf(&req, "GET /api/audit?q=to+find HTTP/1.1\r\nHost: " HOST "\r\n"
		       "Cookie: " WEB_COOKIE "=%s\r\nConnection: close\r\n\r\n", tok);
	cli_open(&r.w, &b);
	cli_send(&b, req.p, req.len);
	buf_free(&req);
	for (int k = 0; k < 300; k++) {
		loop_once(r.l, 2);
		cli_read(&b);
	}
	CHECK_INT(atomic_load(&reads), 1); /* the activity read not started */
	CHECK_INT(logread_busy(r.ctx.reader), 2);
	CHECK(b.got.len == 0 && !b.eof);
	/* full: the held answer, the activity read and three more */
	for (int i = 0; i < 3; i++)
		day_request(&r, &more[i], tok);
	for (int k = 0; k < 200 && logread_busy(r.ctx.reader) < 5; k++)
		loop_once(r.l, 2);
	CHECK_INT(logread_busy(r.ctx.reader), LOGREAD_RUNNING + LOGREAD_WAITING);
	static struct resp p;
	ask(&r, "GET", "/api/audit", tok, NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(body_of(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
	/* a takes its answer: the activity read runs and is answered */
	CLI_UNTIL(&r.w, &a, a.eof);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
	CHECK(strstr(body_of(&p), " admin 192.0.2.4 a line to find\n") != NULL);
	CHECK(atomic_load(&reads) >= 2);
	for (int i = 0; i < 3; i++) {
		CLI_UNTIL(&r.w, &more[i], more[i].eof);
		cli_close(&more[i]);
	}
	CHECK_INT(logread_busy(r.ctx.reader), 0);
	cli_close(&a);
	cli_close(&b);
	rig_down(&r);
}

/* The list says who has the web UI only, for the name of one of the unit's own accounts. */
TEST(left_out_is_told)
{
	struct rig r;
	REQUIRE(rig_go(&r) == 0);
	static struct resp p;
	const char *tok = login_as(&r, "admin"), *d = t_tmpdir();
	REQUIRE(d);
	char path[4200];
	snprintf(path, sizeof path, "%s/passwd", d);
	put(path, "bob:x:104:104::/:/bin/false\n", 28, 0644);
	ask(&r, "GET", "/api/users", tok, NULL, NULL, &p);
	CHECK(strstr(body_of(&p), "left_out") == NULL);
	users_set_accounts_base(d);
	ask(&r, "GET", "/api/users", tok, NULL, NULL, &p);
	const char *bob = strstr(body_of(&p), "\"name\":\"bob\""), *lo = strstr(body_of(&p), ",\"left_out\":true}");
	CHECK(bob != NULL && lo != NULL && lo > bob && strstr(lo + 12, "left_out") == NULL);
	users_set_accounts_base(NULL);
	rig_down(&r);
}
