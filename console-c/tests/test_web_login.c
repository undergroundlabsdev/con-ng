/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_login: /login, /logout, /password (contracts W §1.4, §2.1-§2.4; the plan's Task 4),
 * through webd on a socket in the test's directory, with the real sessions, limiter,
 * password-check pool, templates (the shared files, ../console/internal/web/templates) and
 * audit log. The users' hashes have few rounds, so that the checks are quick under qemu.
 *
 * Users (an Opengear store: root is a user): alice (user), bob (admin), root (admin, must
 * change). Two stub routes stand for the pages behind the gate: GET / (page) and
 * GET /api/me (api).
 */
#include "tpty.h"
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "taaa.h"
#ifndef CON_NG_NO_LDAP
#include "tldap.h"
#endif

#include <crypt.h>
#include <pthread.h>
#include <stdatomic.h>

#include "audit.h"
#include "crypt6.h"
#include "hub.h"
#include "loop.h"
#include "portcfg.h"
#include "session.h"
#include "users.h"
#include "tpushed.h"
#include "webauth.h"
#include "webd.h"
#include "web_login.h"

#define HOST "con-ng.example"
#define ORIGIN "Origin: https://" HOST "\r\n"
#define XFF "X-Forwarded-For: 203.0.113.5, 192.0.2.7\r\n"
#define FROM "192.0.2.7"

static const char *template_dir(void)
{
	const char *d = getenv("T_TEMPLATES");
	return d != NULL && *d != '\0' ? d : "../console/internal/web/templates";
}

/* A hash of pw with the rounds given (crypt_r directly: crypt6_hash always uses 2500). */
static void hash_of(const char *pw, int rounds, char out[128])
{
	char setting[64];
	snprintf(setting, sizeof setting, "$6$rounds=%d$saltsaltsaltsalt", rounds);
	struct crypt_data *cd = calloc(1, sizeof *cd);
	const char *h = crypt_r(pw, setting, cd);
	snprintf(out, 128, "%s", h != NULL ? h : "*");
	free(cd);
}

/* ---- the rig ---- */

struct fake {
	int64_t mono_ms;
};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct fake *f = arg;
	int64_t ms = f->mono_ms + (id == CLOCK_REALTIME ? (int64_t)1796289300 * 1000 : 0);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

static time_t audit_now(void *arg)
{
	(void)arg;
	return (time_t)1796289300;
}

static void stub_ports(struct web_call *c)
{
	web_text(c, 200, "ports");
}

static void stub_me(struct web_call *c)
{
	web_text(c, 200, "me");
}

struct rig {
	struct fake fk;
	struct loop *l;
	struct store st;
	struct audit *audit;
	struct webd_ctx ctx;
	struct web_route routes[16];
	struct tweb w;
	bool closed;
	char dir[2048], users[2200], sock[2200], auditlog[2200];
};

/* The users, with hashes of alice-password, bob-password and default (rounds given). */
static void write_users(struct rig *r, int rounds)
{
	char ha[128], hb[128], hr[128];
	hash_of("alice-password", rounds, ha);
	hash_of("bob-password", rounds, hb);
	hash_of("default", rounds, hr);
	char json[2048];
	snprintf(json, sizeof json,
		 "{\"users\":["
		 "{\"name\":\"alice\",\"hash\":\"%s\",\"role\":\"user\",\"uid\":2000,\"ports\":[1]},"
		 "{\"name\":\"bob\",\"hash\":\"%s\",\"role\":\"admin\",\"uid\":2001,\"ports\":null},"
		 "{\"name\":\"root\",\"hash\":\"%s\",\"role\":\"admin\",\"ports\":null,\"must_change\":true}"
		 "],\"next_uid\":2002}\n",
		 ha, hb, hr);
	put(r->users, json, strlen(json), 0600);
}

/* the store's clock: the real one and store_ahead_s */
static int64_t store_ahead_s;

static int64_t store_clock(void)
{
	return (int64_t)time(NULL) + store_ahead_s;
}

static const struct store_opts opengear = {.root_is_user = true, .now = store_clock};

/* real_clock: the loop on the system's clocks (the timing test); else a fake one. rounds:
 * the users' hashes' (0: no users.json written: the caller makes the store). */
static int rig_up(struct rig *r, bool real_clock, int rounds)
{
	memset(r, 0, sizeof *r);
	store_ahead_s = 0;
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(real_clock ? NULL : &clk);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->dir, sizeof r->dir, "%s", d);
	snprintf(r->users, sizeof r->users, "%s/users.json", d);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", d);
	snprintf(r->auditlog, sizeof r->auditlog, "%s/audit.log", d);
	if (rounds > 0)
		write_users(r, rounds);
	char err[512] = "";
	if (store_open(&r->st, r->users, &opengear, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	if (rounds == 0 && store_make_default(&r->st, err, sizeof err) != 1) {
		fprintf(stderr, "store_make_default: %s\n", err);
		return -1;
	}
	r->audit = audit_open(r->auditlog, AUDIT_CAP);
	if (r->audit == NULL)
		return -1;
	audit_set_clock(r->audit, audit_now, NULL);
	int n = 0;
	for (int i = 0; i < web_login_nroutes; i++)
		r->routes[n++] = web_login_routes[i];
	r->routes[n++] = (struct web_route){"GET", "/{$}", WRAP_PAGE, false, 0, stub_ports, 0};
	r->routes[n++] = (struct web_route){"GET", "/api/me", WRAP_API, false, 0, stub_me, 0};
	r->ctx = (struct webd_ctx){.routes = r->routes,
				   .nroutes = n,
				   .store = &r->st,
				   .audit = r->audit,
				   .state_dir = r->dir,
				   .template_dir = template_dir()};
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
	if (!r->closed)
		web_close(&r->ctx);
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
}

static void advance(struct rig *r, int64_t ms)
{
	r->fk.mono_ms += ms;
	loop_once(r->l, 0);
}

/* application/x-www-form-urlencoded, as a browser writes it */
static void form_add(struct buf *b, const char *key, const char *val, size_t vlen)
{
	if (b->len > 0)
		buf_adds(b, "&");
	buf_adds(b, key);
	buf_adds(b, "=");
	for (size_t i = 0; i < vlen; i++) {
		unsigned char ch = (unsigned char)val[i];
		if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
		    ch == '-' || ch == '_' || ch == '.' || ch == '~')
			buf_add(b, &ch, 1);
		else if (ch == ' ')
			buf_adds(b, "+");
		else
			buf_addf(b, "%%%02X", ch);
	}
}

/* POST path with the form body, the extra header lines (Origin, Cookie...) and lighttpd's
 * own (Host, X-Forwarded-For, Content-Length). */
static void post_form(struct rig *r, const char *path, const char *extra, const char *ctype,
		      const struct buf *body, struct resp *p)
{
	struct buf req = {0};
	buf_addf(&req,
		 "POST %s HTTP/1.1\r\nHost: " HOST "\r\n%sContent-Type: %s\r\n" XFF
		 "Content-Length: %zu\r\nConnection: close\r\n\r\n",
		 path, extra != NULL ? extra : "", ctype, body->len);
	if (body->len > 0)
		buf_add(&req, body->p, body->len);
	tweb_exchange(&r->w, req.p, req.len, p);
	buf_free(&req);
}

#define URLENC "application/x-www-form-urlencoded"

static void login(struct rig *r, const char *name, const char *pw, const char *extra,
		  struct resp *p)
{
	struct buf b = {0};
	form_add(&b, "name", name, strlen(name));
	form_add(&b, "password", pw, strlen(pw));
	post_form(r, "/login", extra, URLENC, &b, p);
	buf_free(&b);
}

static void change_pw(struct rig *r, const char *cookie_tok, const char *cur, const char *n1,
		      size_t n1len, const char *n2, size_t n2len, struct resp *p)
{
	char extra[256];
	snprintf(extra, sizeof extra, ORIGIN "Cookie: " WEB_COOKIE "=%s\r\n", cookie_tok);
	struct buf b = {0};
	form_add(&b, "name", "ignored", 7);
	form_add(&b, "current", cur, strlen(cur));
	form_add(&b, "new", n1, n1len);
	form_add(&b, "again", n2, n2len);
	post_form(r, "/password", extra, URLENC, &b, p);
	buf_free(&b);
}

static void get(struct rig *r, const char *path, const char *tok, struct resp *p)
{
	char req[1024];
	snprintf(req, sizeof req,
		 "GET %s HTTP/1.1\r\nHost: " HOST "\r\n%s%s%s" XFF "Connection: close\r\n\r\n", path,
		 tok != NULL ? "Cookie: " WEB_COOKIE "=" : "", tok != NULL ? tok : "",
		 tok != NULL ? "\r\n" : "");
	tweb_ask(&r->w, req, p);
}

/* The session token a response's Set-Cookie gives, checked to be exactly W §2.1's cookie. */
static bool cookie_token(const struct resp *p, char tok[SESSION_TOKEN_LEN + 1])
{
	const char *sc = hval(p, "Set-Cookie");
	tok[0] = '\0';
	if (!CHECK(sc != NULL))
		return false;
	static const char pre[] = WEB_COOKIE "=", post[] = "; Path=/; HttpOnly; Secure; SameSite=Strict";
	if (!CHECK(strncmp(sc, pre, strlen(pre)) == 0) ||
	    !CHECK_INT(strlen(sc), strlen(pre) + SESSION_TOKEN_LEN + strlen(post)) ||
	    !CHECK_STR(sc + strlen(pre) + SESSION_TOKEN_LEN, post))
		return false;
	memcpy(tok, sc + strlen(pre), SESSION_TOKEN_LEN);
	tok[SESSION_TOKEN_LEN] = '\0';
	for (int i = 0; i < SESSION_TOKEN_LEN; i++)
		if (!CHECK((tok[i] >= '0' && tok[i] <= '9') || (tok[i] >= 'a' && tok[i] <= 'f')))
			return false;
	return true;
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
		snprintf(out, sizeof out, "%s", line + 20); /* "2026-12-03 09:15:00 " */
	free(s);
	return out;
}

static int audit_lines(struct rig *r)
{
	char *s = slurp(r->auditlog, NULL);
	int n = 0;
	for (char *p = s; p != NULL && *p != '\0'; p++)
		n += *p == '\n';
	free(s);
	return n;
}

static void check_fixture_body(const struct resp *p, const char *name)
{
	size_t wlen;
	char *want = slurp(fixture(name), &wlen);
	CHECK(want != NULL);
	if (want != NULL && (p->body_len != wlen || memcmp(p->body, want, wlen) != 0)) {
		fprintf(stderr, "the page differs from Go's %s (%zu bytes, want %zu)\n", name,
			p->body_len, wlen);
		t_failed = 1;
	}
	free(want);
}

static bool body_has(const struct resp *p, const char *s)
{
	return memmem(p->body, p->body_len, s, strlen(s)) != NULL;
}

/* ---- the tests ---- */

TEST(login_ok)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	check_common(&p, true);
	char tok[SESSION_TOKEN_LEN + 1];
	CHECK(cookie_token(&p, tok));
	CHECK_STR(last_audit(&r), "alice " FROM " web login (the unit's own password)");
	/* the session works, and the login page sends it on */
	get(&r, "/", tok, &p);
	CHECK_INT(p.status, 200);
	check_body(&p, "ports\n");
	get(&r, "/login", tok, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	/* without it: the login page, Go's own bytes (the default notice, no error) */
	get(&r, "/login", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Type"), "text/html; charset=utf-8");
	CHECK(hval(&p, "Set-Cookie") == NULL);
	check_common(&p, true);
	CHECK(body_has(&p, "NOTICE: This is a private system"));
	CHECK(!body_has(&p, "class=\"error\""));
	/* the notice as kept in the state directory */
	put(path_in(r.dir, "notice.txt"), "Lab unit <7> & co.\n", 19, 0600);
	get(&r, "/login", NULL, &p);
	CHECK(body_has(&p, "<pre class=\"notice\">Lab unit &lt;7&gt; &amp; co.\n</pre>"));
	put(path_in(r.dir, "notice.txt"), "", 0, 0600);
	get(&r, "/login", NULL, &p);
	CHECK(!body_has(&p, "class=\"notice\""));
	/* a body exactly 4096 bytes long still counts (padding in another field) */
	struct buf b = {0};
	form_add(&b, "name", "alice", 5);
	form_add(&b, "password", "alice-password", 14);
	buf_adds(&b, "&pad=");
	while (b.len < WEB_FORM_MAX)
		buf_adds(&b, "x");
	post_form(&r, "/login", ORIGIN, URLENC "; charset=UTF-8", &b, &p);
	CHECK_INT(sent_on(&p), 303);
	buf_free(&b);
	rig_down(&r);
}

/* root/default on the Opengear (store_make_default, the store's own 2500 rounds) lands on
 * the password page, which knows it must change. */
TEST(login_must_change)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	static struct resp p;
	login(&r, "root", "default", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/password");
	char tok[SESSION_TOKEN_LEN + 1];
	CHECK(cookie_token(&p, tok));
	CHECK_STR(last_audit(&r), "root " FROM " web login (the unit's own password)");
	get(&r, "/password", tok, &p);
	CHECK_INT(p.status, 200);
	check_fixture_body(&p, "password-must.html");
	rig_down(&r);
}

TEST(wrong_password_same_as_unknown_name)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp wrong_pw, wrong_name, nul_name;
	login(&r, "alice", "not the password", ORIGIN, &wrong_pw);
	CHECK_STR(last_audit(&r), "alice " FROM " web login refused");
	login(&r, "nobody", "not the password", ORIGIN, &wrong_name);
	CHECK_STR(last_audit(&r), "? " FROM " web login refused");
	CHECK_INT(wrong_pw.status, 401);
	CHECK(wrong_pw.len == wrong_name.len && memcmp(wrong_pw.raw, wrong_name.raw, wrong_pw.len) == 0);
	CHECK(hval(&wrong_pw, "Set-Cookie") == NULL);
	CHECK_STR(hval(&wrong_pw, "Content-Type"), "text/html; charset=utf-8");
	check_common(&wrong_pw, true);
	check_fixture_body(&wrong_pw, "login-error.html");
	/* a name holding a NUL byte is nobody's: never alice's, never in the record */
	struct buf b = {0};
	form_add(&b, "name", "alice\0x", 7);
	form_add(&b, "password", "alice-password", 14);
	post_form(&r, "/login", ORIGIN, URLENC, &b, &nul_name);
	buf_free(&b);
	CHECK_INT(nul_name.status, 401);
	CHECK_STR(last_audit(&r), "? " FROM " web login refused");
	/* a password with a NUL after the right one is not right */
	b = (struct buf){0};
	form_add(&b, "name", "alice", 5);
	form_add(&b, "password", "alice-password\0", 15);
	post_form(&r, "/login", ORIGIN, URLENC, &b, &nul_name);
	buf_free(&b);
	CHECK_INT(nul_name.status, 401);
	/* four failures from this address so far: a minute on, they no longer count */
	advance(&r, 61000);
	/* the forms Go reads as empty: over 4096 bytes, another type */
	b = (struct buf){0};
	form_add(&b, "name", "bob", 3);
	form_add(&b, "password", "bob-password", 12);
	struct buf big = {0};
	buf_add(&big, b.p, b.len);
	buf_adds(&big, "&pad=");
	while (big.len <= WEB_FORM_MAX)
		buf_adds(&big, "x");
	post_form(&r, "/login", ORIGIN, URLENC, &big, &nul_name);
	CHECK_INT(nul_name.status, 401);
	CHECK_STR(last_audit(&r), "? " FROM " web login refused");
	post_form(&r, "/login", ORIGIN, "multipart/form-data; boundary=x", &b, &nul_name);
	CHECK_INT(nul_name.status, 401);
	post_form(&r, "/login", ORIGIN, "text/plain", &b, &nul_name);
	CHECK_INT(nul_name.status, 401);
	buf_free(&big);
	buf_free(&b);
	/* a query string is not the form */
	static struct resp q;
	char req[512];
	snprintf(req, sizeof req,
		 "POST /login?name=bob&password=bob-password HTTP/1.1\r\nHost: " HOST "\r\n" ORIGIN XFF
		 "Content-Type: " URLENC "\r\nContent-Length: 0\r\n\r\n");
	tweb_ask(&r.w, req, &q);
	CHECK_INT(q.status, 401);
	CHECK_INT(audit_lines(&r), 8);
	rig_down(&r);
}

TEST(login_origin)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	static const char *const bad[] = {"", "Origin: HTTPS://" HOST "\r\n", "Origin: https://" HOST "/\r\n",
					  "Origin: http://" HOST "\r\n", "Origin: null\r\n",
					  "Origin: https://other.example\r\n"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		login(&r, "alice", "alice-password", bad[i], &p);
		CHECK_INT(p.status, 403);
		check_body(&p, "this form must be sent from the SLC16's own login page\n");
		CHECK_STR(hval(&p, "Content-Type"), "text/plain; charset=utf-8");
		check_common(&p, true);
		CHECK(hval(&p, "Set-Cookie") == NULL);
	}
	CHECK_INT(audit_lines(&r), 0);
	rig_down(&r);
}

/* The gate: a check that waits until the test opens it. */
static pthread_mutex_t gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cv = PTHREAD_COND_INITIALIZER;
static bool gate_open;
static atomic_int gate_waiting;

static int gate_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	(void)hash;
	atomic_fetch_add(&gate_waiting, 1);
	pthread_mutex_lock(&gate_mu);
	while (!gate_open)
		pthread_cond_wait(&gate_cv, &gate_mu);
	pthread_mutex_unlock(&gate_mu);
	atomic_fetch_sub(&gate_waiting, 1);
	return strcmp(pw, "let me in") == 0;
}

static void look_done(void *arg, bool ok, const char *newhash, const char *err)
{
	(void)ok;
	(void)newhash;
	(void)err;
	++*(int *)arg;
}

static void open_gate(void)
{
	pthread_mutex_lock(&gate_mu);
	gate_open = true;
	pthread_cond_broadcast(&gate_cv);
	pthread_mutex_unlock(&gate_mu);
}

/* A login sent, not waited for. */
static void login_start(struct rig *r, struct cli *c, const char *name, const char *pw)
{
	struct buf b = {0}, req = {0};
	form_add(&b, "name", name, strlen(name));
	form_add(&b, "password", pw, strlen(pw));
	buf_addf(&req,
		 "POST /login HTTP/1.1\r\nHost: " HOST "\r\n" ORIGIN "Content-Type: " URLENC "\r\n" XFF
		 "Content-Length: %zu\r\n\r\n%s",
		 b.len, buf_str(&b));
	cli_open(&r->w, c);
	cli_send(c, req.p, req.len);
	buf_free(&b);
	buf_free(&req);
}

TEST(login_busy)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	webauth_set_check(r.ctx.auth, gate_check, NULL);
	struct cli a, b;
	login_start(&r, &a, "alice", "let me in");
	login_start(&r, &b, "bob", "wrong");
	for (int i = 0; i < TWEB_ROUNDS && atomic_load(&gate_waiting) < 2; i++)
		loop_once(r.l, 2);
	CHECK_INT(atomic_load(&gate_waiting), 2);
	/* both places taken: the third is busy, before the limiter (it counts no try) */
	static struct resp p;
	for (int i = 0; i < 6; i++) {
		login(&r, "alice", "alice-password", ORIGIN, &p);
		CHECK_INT(p.status, 429);
		CHECK(body_has(&p, "<p class=\"error\" role=\"alert\">The unit is busy. Try again in a moment.</p>"));
		CHECK(body_has(&p, "NOTICE: This is a private system"));
		CHECK(hval(&p, "Set-Cookie") == NULL);
	}
	CHECK_INT(audit_lines(&r), 0);
	open_gate();
	CLI_UNTIL(&r.w, &a, a.eof);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &a.got, a.eof);
	CHECK_INT(sent_on(&p), 303);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 401);
	cli_close(&a);
	cli_close(&b);
	/* free again; and the six busy answers were not tries: alice is not locked out */
	login(&r, "alice", "let me in", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	rig_down(&r);
}

TEST(login_limit)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	for (int i = 0; i < 5; i++) {
		login(&r, "alice", "wrong", ORIGIN, &p);
		CHECK_INT(p.status, 401);
	}
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	CHECK(body_has(&p, "<p class=\"error\" role=\"alert\">Too many attempts. Wait half a minute.</p>"));
	CHECK(hval(&p, "Set-Cookie") == NULL);
	CHECK_INT(audit_lines(&r), 5); /* a try held off is not recorded */
	/* another name from the same address is held off too (the address key) */
	login(&r, "bob", "bob-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	/* the lock lasts 30 s */
	advance(&r, 29000);
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	advance(&r, 2000);
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	rig_down(&r);
}

TEST(password_rules)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	login(&r, "alice", "alice-password", ORIGIN, &p);
	char tok[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok));
	/* the page */
	get(&r, "/password", tok, &p);
	CHECK_INT(p.status, 200);
	check_fixture_body(&p, "password-plain.html");
	get(&r, "/password", NULL, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	/* the Origin */
	char extra[256];
	snprintf(extra, sizeof extra, "Cookie: " WEB_COOKIE "=%s\r\n", tok);
	struct buf b = {0};
	form_add(&b, "current", "alice-password", 14);
	form_add(&b, "new", "new-password", 12);
	form_add(&b, "again", "new-password", 12);
	post_form(&r, "/password", extra, URLENC, &b, &p);
	buf_free(&b);
	CHECK_INT(p.status, 403);
	check_body(&p, "this form must be sent from the SLC16's own pages\n");
	/* the four rules, in order: each answer is the first that applies */
	change_pw(&r, tok, "wrong", "abc", 3, "abd", 3, &p);
	CHECK_INT(p.status, 400);
	CHECK(body_has(&p, "<p class=\"error\" role=\"alert\">The two new passwords are not the same.</p>"));
	CHECK(body_has(&p, "value=\"alice\""));
	CHECK(!body_has(&p, "autofocus>")); /* an error: no autofocus on the current field */
	change_pw(&r, tok, "wrong", "short", 5, "short", 5, &p);
	CHECK_INT(p.status, 400);
	CHECK(body_has(&p, ">The new password is too short.</p>"));
	change_pw(&r, tok, "alice-password", "alice-password", 14, "alice-password", 14, &p);
	CHECK_INT(p.status, 400);
	CHECK(body_has(&p, ">The new password must not be the current one.</p>"));
	change_pw(&r, tok, "wrong-password", "new-password", 12, "new-password", 12, &p);
	CHECK_INT(p.status, 401);
	check_fixture_body(&p, "password-error.html");
	/* the right current password, a new one the hasher refuses: 500, nothing changed */
	char np[200];
	memset(np, 'n', 129);
	change_pw(&r, tok, "alice-password", np, 129, np, 129, &p);
	CHECK_INT(p.status, 500);
	CHECK(body_has(&p, ">The password was not changed: the password is too long</p>"));
	change_pw(&r, tok, "alice-password", "new-pass\0word", 13, "new-pass\0word", 13, &p);
	CHECK_INT(p.status, 500);
	CHECK(body_has(&p, ">The password was not changed: the password holds a NUL byte</p>"));
	CHECK_INT(audit_lines(&r), 1); /* only the login */
	get(&r, "/", tok, &p);
	CHECK_INT(p.status, 200); /* still logged in: nothing changed */
	/* 128 bytes is not too long */
	memset(np, 'n', 128);
	change_pw(&r, tok, "alice-password", np, 128, np, 128, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	CHECK_STR(last_audit(&r), "alice " FROM " changed their password");
	np[128] = '\0';
	CHECK_INT(store_check(&r.st, "alice", np), 1);
	rig_down(&r);
}

/* Five typing mistakes lock the page for 30 s (each try counts until one is right). */
TEST(password_limit)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	login(&r, "alice", "alice-password", ORIGIN, &p);
	char tok[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok));
	for (int i = 0; i < 5; i++) {
		change_pw(&r, tok, "alice-password", "abc", 3, "abd", 3, &p);
		CHECK_INT(p.status, 400);
	}
	change_pw(&r, tok, "alice-password", "new-password", 12, "new-password", 12, &p);
	CHECK_INT(p.status, 429);
	CHECK(body_has(&p, ">Too many attempts. Wait half a minute.</p>"));
	rig_down(&r);
}

/* A user's own changes have a limit: each costs a slow hash and a line of the record. */
TEST(own_changes_limited)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	login(&r, "alice", "alice-password", ORIGIN, &p);
	char tok[SESSION_TOKEN_LEN + 1], pw[32] = "alice-password", next[32];
	REQUIRE(cookie_token(&p, tok));
	for (int i = 0; i < 3; i++) { /* the current one wrong: not a change */
		change_pw(&r, tok, "wrong", "new-password", 12, "new-password", 12, &p);
		CHECK_INT(p.status, 401);
	}
	for (int i = 0; i < 8; i++) {
		snprintf(next, sizeof next, "new-password-%d", i);
		change_pw(&r, tok, pw, next, strlen(next), next, strlen(next), &p);
		CHECK_INT(sent_on(&p), i < 5 ? 303 : 429);
		if (i < 5) {
			REQUIRE(cookie_token(&p, tok));
			memcpy(pw, next, sizeof pw);
		} else {
			CHECK(body_has(&p, ">The password was changed 5 times within 10 minutes. Try again later.</p>"));
		}
	}
	CHECK_INT(audit_lines(&r), 6);
	login(&r, "alice", pw, ORIGIN, &p); /* the refusals are no failed logins */
	CHECK_INT(sent_on(&p), 303);
	rig_down(&r);
}

TEST(password_change_ends_other_sessions)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	char a[SESSION_TOKEN_LEN + 1], b[SESSION_TOKEN_LEN + 1], c[SESSION_TOKEN_LEN + 1],
		other[SESSION_TOKEN_LEN + 1];
	login(&r, "alice", "alice-password", ORIGIN, &p);
	REQUIRE(cookie_token(&p, a));
	login(&r, "alice", "alice-password", ORIGIN, &p);
	REQUIRE(cookie_token(&p, b));
	login(&r, "bob", "bob-password", ORIGIN, &p);
	REQUIRE(cookie_token(&p, other));
	change_pw(&r, a, "alice-password", "a new password", 14, "a new password", 14, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	REQUIRE(cookie_token(&p, c));
	CHECK(strcmp(c, a) != 0);
	CHECK_STR(last_audit(&r), "alice " FROM " changed their password");
	get(&r, "/", a, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	get(&r, "/", b, &p);
	CHECK_INT(sent_on(&p), 303);
	get(&r, "/", c, &p);
	CHECK_INT(p.status, 200);
	get(&r, "/", other, &p);
	CHECK_INT(p.status, 200);
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	login(&r, "alice", "a new password", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	rig_down(&r);
}

TEST(logout_clears_cookie)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	login(&r, "alice", "alice-password", ORIGIN, &p);
	char tok[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok));
	int lines = audit_lines(&r);
	char req[512];
	/* with a valid session, another Origin is refused and the session stays */
	snprintf(req, sizeof req,
		 "POST /logout HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" XFF
		 "Content-Length: 0\r\n\r\n",
		 tok);
	tweb_ask(&r.w, req, &p);
	CHECK_INT(p.status, 403);
	check_body(&p, "this must be sent from the SLC16's own pages\n");
	get(&r, "/", tok, &p);
	CHECK_INT(p.status, 200);
	/* from our pages: ended, the cookie cleared */
	snprintf(req, sizeof req,
		 "POST /logout HTTP/1.1\r\nHost: " HOST "\r\n" ORIGIN "Cookie: " WEB_COOKIE "=%s\r\n" XFF
		 "Content-Length: 0\r\n\r\n",
		 tok);
	tweb_ask(&r.w, req, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	CHECK_STR(hval(&p, "Set-Cookie"), WEB_COOKIE "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
	CHECK_INT(p.body_len, 0);
	check_common(&p, true);
	get(&r, "/", tok, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_INT(sessions_count(r.ctx.sessions), 0);
	/* without a session no Origin is needed */
	snprintf(req, sizeof req,
		 "POST /logout HTTP/1.1\r\nHost: " HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" XFF
		 "Content-Length: 0\r\n\r\n",
		 tok);
	tweb_ask(&r.w, req, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(hval(&p, "Set-Cookie"), WEB_COOKIE "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
	tweb_ask(&r.w, "POST /logout HTTP/1.1\r\nHost: " HOST "\r\nContent-Length: 0\r\n\r\n", &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_INT(audit_lines(&r), lines); /* no record of a logout */
	rig_down(&r);
}

TEST(must_change_gate)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	login(&r, "root", "default", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/password");
	char tok[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok));
	get(&r, "/", tok, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/password");
	get(&r, "/api/me", tok, &p);
	CHECK_INT(p.status, 403);
	check_body(&p, "the password must be changed first\n");
	get(&r, "/login", tok, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	get(&r, "/nowhere", tok, &p);
	CHECK_INT(p.status, 404);
	get(&r, "/password", tok, &p);
	CHECK_INT(p.status, 200);
	CHECK(body_has(&p, "This password was given to you. Choose your own to go on."));
	CHECK(!body_has(&p, "Back to the ports"));
	/* the change lifts the gate */
	change_pw(&r, tok, "default", "root-password-1", 15, "root-password-1", 15, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	char tok2[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok2));
	CHECK(!store_lookup(&r.st, "root")->must_change);
	get(&r, "/", tok2, &p);
	CHECK_INT(p.status, 200);
	get(&r, "/api/me", tok2, &p);
	CHECK_INT(p.status, 200);
	get(&r, "/password", tok2, &p);
	CHECK(body_has(&p, "Back to the ports"));
	/* logout is allowed to a must-change user */
	CHECK_INT(store_set_password(&r.st, "root", "reset-by-admin", true, NULL, 0), 0);
	login(&r, "root", "reset-by-admin", ORIGIN, &p);
	REQUIRE(cookie_token(&p, tok));
	char req[512];
	snprintf(req, sizeof req,
		 "POST /logout HTTP/1.1\r\nHost: " HOST "\r\n" ORIGIN "Cookie: " WEB_COOKIE "=%s\r\n" XFF
		 "Content-Length: 0\r\n\r\n",
		 tok);
	tweb_ask(&r.w, req, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/login");
	rig_down(&r);
}

/* The policy: on the page, for one's own change (policy_test.go's TestPolicyAPI). */
TEST(password_policy)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	const struct pwpolicy pol = {.min_length = 10, .classes = 2, .max_age_days = 90, .history = 2};
	CHECK_INT(store_set_policy(&r.st, &pol, NULL, 0), 0);
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_STR(sent_to(&p), "/");
	char tok[SESSION_TOKEN_LEN + 1], old[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok));
	get(&r, "/password", tok, &p);
	CHECK(body_has(&p, "at least 10 characters"));
	CHECK(body_has(&p, "It needs 2 of these kinds of characters"));
	CHECK(body_has(&p, "It may not be one of the last 2 passwords. It lasts 90 days."));
	CHECK(body_has(&p, "minlength=\"10\""));
	change_pw(&r, tok, "alice-password", "short 1", 7, "short 1", 7, &p);
	CHECK_INT(p.status, 400);
	CHECK(body_has(&p, ">The new password is too short.</p>"));
	change_pw(&r, tok, "alice-password", "onlyletters", 11, "onlyletters", 11, &p);
	CHECK_INT(p.status, 400);
	CHECK(body_has(&p, ">The new password needs 2 of these kinds"));
	change_pw(&r, tok, "alice-password", "another one 2", 13, "another one 2", 13, &p);
	CHECK_INT(sent_on(&p), 303);
	memcpy(old, tok, sizeof old);
	REQUIRE(cookie_token(&p, tok));
	CHECK(strcmp(old, tok) != 0);
	/* a former one, the current one shown right; with it wrong nothing is said of the past */
	change_pw(&r, tok, "another one 2", "alice-password", 14, "alice-password", 14, &p);
	CHECK_INT(p.status, 400);
	CHECK(body_has(&p, ">The new password was used before: it may not be one of the last 2.</p>"));
	change_pw(&r, tok, "wrong", "alice-password", 14, "alice-password", 14, &p);
	CHECK_INT(p.status, 401);
	CHECK(!body_has(&p, "used before"));
	CHECK_INT(store_check(&r.st, "alice", "another one 2"), 1);
	change_pw(&r, tok, "another one 2", "another one 3", 13, "another one 3", 13, &p);
	CHECK_INT(sent_on(&p), 303);
	REQUIRE(cookie_token(&p, tok));
	/* two on (the present one counts), the first is free again */
	change_pw(&r, tok, "another one 3", "alice-password", 14, "alice-password", 14, &p);
	CHECK_INT(sent_on(&p), 303);
	rig_down(&r);
}

/* An expired password logs in and is held on the password page until it is changed
 * (TestExpiredPasswordIsChangedFirst). */
TEST(expired_is_changed_first)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	const struct pwpolicy pol = {.min_length = 8, .classes = 1, .max_age_days = 30};
	CHECK_INT(store_set_policy(&r.st, &pol, NULL, 0), 0);
	char tok[SESSION_TOKEN_LEN + 1], in[SESSION_TOKEN_LEN + 1];
	login(&r, "bob", "bob-password", ORIGIN, &p);
	CHECK_STR(sent_to(&p), "/");
	REQUIRE(cookie_token(&p, in));
	store_ahead_s = 31 * 86400;
	get(&r, "/api/me", in, &p); /* a session from before is held too */
	CHECK_INT(p.status, 403);
	check_body(&p, "the password must be changed first\n");
	sessions_set_outside(r.ctx.sessions, in); /* but not one an outside server let in */
	get(&r, "/api/me", in, &p);
	CHECK_INT(p.status, 200);
	login(&r, "bob", "bob-password", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/password");
	REQUIRE(cookie_token(&p, tok));
	get(&r, "/", tok, &p);
	CHECK_STR(sent_to(&p), "/password");
	get(&r, "/password", tok, &p);
	CHECK(body_has(&p, "Your password has expired. Choose a new one to go on."));
	CHECK(!body_has(&p, "Back to the ports"));
	change_pw(&r, tok, "bob-password", "another one", 11, "another one", 11, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	REQUIRE(cookie_token(&p, tok));
	get(&r, "/api/me", tok, &p);
	CHECK_INT(p.status, 200);
	rig_down(&r);
}

/* One look back at a time: a second one is told that the unit is busy, and the other place
 * stays for logins. */
TEST(one_look_back_at_a_time)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	const struct pwpolicy pol = {.min_length = 8, .classes = 1, .history = 2};
	CHECK_INT(store_set_policy(&r.st, &pol, NULL, 0), 0);
	login(&r, "alice", "alice-password", ORIGIN, &p);
	char tok[SESSION_TOKEN_LEN + 1];
	REQUIRE(cookie_token(&p, tok));
	CHECK(webauth_may_look(r.ctx.auth));
	gate_open = false;
	webauth_set_check(r.ctx.auth, gate_check, NULL);
	struct pwlook look = {.n = 1, .history = 2, .last = {"$6$rounds=1000$abc$x"}};
	static int hashed_calls;
	hashed_calls = 0;
	CHECK_INT(webauth_hash(r.ctx.auth, "someone else's", &look, look_done, &hashed_calls), 0);
	for (int i = 0; i < TWEB_ROUNDS && atomic_load(&gate_waiting) < 1; i++)
		loop_once(r.l, 1);
	CHECK(webauth_has_room(r.ctx.auth));
	CHECK(!webauth_may_look(r.ctx.auth));
	change_pw(&r, tok, "alice-password", "another one", 11, "another one", 11, &p);
	CHECK_INT(p.status, 429);
	CHECK(body_has(&p, "The unit is busy. Try again in a moment."));
	open_gate();
	for (int i = 0; i < TWEB_ROUNDS && hashed_calls == 0; i++)
		loop_once(r.l, 1);
	CHECK_INT(hashed_calls, 1);
	CHECK(webauth_may_look(r.ctx.auth));
	webauth_set_check(r.ctx.auth, NULL, NULL);
	change_pw(&r, tok, "alice-password", "another one", 11, "another one", 11, &p);
	CHECK_INT(sent_on(&p), 303);
	rig_down(&r);
}

/* ---- the loop is never held ---- */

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

/* The real check, made to last at least 300 ms however fast the machine: a check done on
 * the loop's thread would hold a byte that long. */
static int slow_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	int64_t t0 = mono_ms();
	int ok = crypt6_check(pw, hash);
	int64_t left = 300 - (mono_ms() - t0);
	if (left > 0) {
		struct timespec ts = {(time_t)(left / 1000), (long)(left % 1000) * 1000000};
		nanosleep(&ts, NULL);
	}
	return ok;
}

/* Two logins against hashes of CRYPT6_MAX_ROUNDS (the most crypt6 computes; a hash asking
 * for more is refused at once, so the plan's rounds=500000 would test nothing) run while a
 * port streams to a client: every byte the device sends reaches the client within 50 ms. */
TEST(login_does_not_block)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, CRYPT6_MAX_ROUNDS) == 0);
	webauth_set_check(r.ctx.auth, slow_check, NULL);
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
	REQUIRE(hub_attach(h, "carol", "web", true, &w.c, err, sizeof err) == 0);
	client_set_notify(w.c, watch_notify, &w);
	loop_once(r.l, 5);
	take_all(&w);

	struct cli a, b;
	int64_t t0 = mono_ms();
	login_start(&r, &a, "alice", "alice-password");
	login_start(&r, &b, "bob", "wrong");
	int samples = 0;
	int64_t worst = 0;
	while (!(a.eof && b.eof) && mono_ms() - t0 < 100000) {
		int64_t sent = mono_ms();
		CHECK(write(pty.m, "x", 1) == 1);
		while (take_all(&w) == 0 && mono_ms() - sent < 1000) {
			loop_once(r.l, 1);
			if (!a.eof)
				cli_read(&a);
			if (!b.eof)
				cli_read(&b);
		}
		int64_t lat = mono_ms() - sent;
		if (lat > worst)
			worst = lat;
		samples++; /* the next byte at once: one is always on its way */
	}
	int64_t took = mono_ms() - t0;
	bool ok = CHECK(a.eof && b.eof);
	ok &= CHECK(samples >= 3);
	ok &= CHECK(worst <= 50);
	if (!ok) /* said only when it fails: a passing run is quiet */
		fprintf(stderr, "login_does_not_block: the checks took %lld ms; %d bytes, the slowest %lld ms\n",
			(long long)took, samples, (long long)worst);
	static struct resp p;
	take_apart(&p, &a.got, a.eof);
	CHECK_INT(sent_on(&p), 303);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 401);
	cli_close(&a);
	cli_close(&b);
	hub_detach(w.c);
	hub_free(h);
	rig_down(&r);
	tpty_close(&pty);
}

/* web_close with checks in flight (one running, its result not yet given): the threads are
 * joined, the calls end without an answer, nothing leaks (ASan). */
TEST(close_in_flight)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, CRYPT6_MAX_ROUNDS) == 0);
	struct cli a, b;
	login_start(&r, &a, "alice", "alice-password");
	login_start(&r, &b, "bob", "bob-password");
	for (int i = 0; i < 50 && webauth_busy(r.ctx.auth) < 2; i++)
		loop_once(r.l, 2);
	CHECK_INT(webauth_busy(r.ctx.auth), 2);
	web_close(&r.ctx);
	r.closed = true;
	CHECK(r.ctx.srv == NULL && r.ctx.auth == NULL && r.ctx.sessions == NULL);
	cli_read(&a);
	cli_read(&b);
	CHECK(a.eof && a.got.len == 0);
	CHECK(b.eof && b.got.len == 0);
	CHECK_INT(audit_lines(&r), 0);
	cli_close(&a);
	cli_close(&b);
	web_close(&r.ctx); /* again: nothing */
	rig_down(&r);
}

/* ---- the outside password check (aaa.h; taaa.h's helper) ---- */

static void aaa_on(struct rig *r, const char *setting)
{
	taaa_up();
	taaa_set(r->dir, setting);
	r->ctx.aaa = aaa_new(r->l, r->dir, taaa_dir, NULL);
	REQUIRE(r->ctx.aaa != NULL);
}

static void aaa_down(struct rig *r)
{
	web_close(&r->ctx);
	r->closed = true;
	aaa_free(r->ctx.aaa);
	rig_down(r);
}

static void check_audit(struct rig *r, const char *want)
{
	char *a = slurp(r->auditlog, NULL);
	if (!CHECK(a != NULL && strstr(a, want) != NULL))
		fprintf(stderr, "  want %s  in %s\n", want, a != NULL ? a : "(none)");
	free(a);
}

/* A server's yes logs in (one whose password must be changed, to the password page) and its
 * no is final; a name that is no user's is refused whatever it says; the password page is
 * always the unit's own. */
TEST(aaa_server_decides)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_RADIUS);
	static struct resp p;
	taaa_answer('Y', "192.0.2.9:1812", "");
	login(&r, "alice", "server's", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	char tok[SESSION_TOKEN_LEN + 1];
	CHECK(cookie_token(&p, tok));
	CHECK_STR(taaa_asked(), "radius||s3cret|||2|15000|2|192.0.2.9:1812|192.0.2.10:1812|alice|server's|" FROM);
	check_audit(&r, "alice " FROM " web login (RADIUS server 192.0.2.9:1812)\n");
	get(&r, "/api/me", tok, &p);
	CHECK_INT(p.status, 200);
	login(&r, "root", "server's", ORIGIN, &p);
	CHECK_STR(sent_to(&p), "/password");
	login(&r, "ghost", "server's", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	CHECK(hval(&p, "Set-Cookie") == NULL);
	check_audit(&r, "? " FROM " web login refused\n");
	/* the age of the unit's own password is not the server's matter */
	const struct pwpolicy pol = {.min_length = 8, .classes = 1, .max_age_days = 30};
	CHECK_INT(store_set_policy(&r.st, &pol, NULL, 0), 0);
	store_ahead_s = 31 * 86400;
	char late[SESSION_TOKEN_LEN + 1];
	login(&r, "alice", "server's", ORIGIN, &p);
	CHECK_STR(sent_to(&p), "/");
	CHECK(cookie_token(&p, late));
	get(&r, "/api/me", late, &p);
	CHECK_INT(p.status, 200);
	store_ahead_s = 0;
	int n = taaa_count();
	change_pw(&r, tok, "server's", "a new password", 14, "a new password", 14, &p);
	CHECK_INT(p.status, 401);
	CHECK_INT(taaa_count(), n);
	taaa_answer('N', "192.0.2.9:1812", "");
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	aaa_down(&r);
}

/* No server answers, or a helper that fails: the unit's own password decides. */
TEST(aaa_no_server)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_TACACS_TLS);
	static struct resp p;
	taaa_answer('U', "aaa.example:300", "down");
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	check_audit(&r, "alice " FROM " web login (the unit's own password (no TACACS+ server answered))\n");
	login(&r, "alice", "server's", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	taaa_raw("Y", 1);
	login(&r, "alice", "server's", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	login(&r, "ghost", "decoy", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	aaa_down(&r);
}

/* A NUL byte in the name or the password: never sent to a server, never right. */
TEST(aaa_nul_is_not_sent)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_RADIUS);
	taaa_answer('Y', "192.0.2.9:1812", "");
	static struct resp p;
	for (int i = 0; i < 2; i++) {
		struct buf b = {0};
		form_add(&b, "name", "alice\0x", i == 0 ? 7 : 5);
		form_add(&b, "password", "server's\0x", i == 0 ? 8 : 10);
		post_form(&r, "/login", ORIGIN, URLENC, &b, &p);
		buf_free(&b);
		CHECK_INT(p.status, 401);
	}
	CHECK_INT(taaa_count(), 0);
	aaa_down(&r);
}

/* No time to find out what the server says: busy, whatever the password is; the unit's own is
 * not looked at. */
TEST(aaa_too_busy)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_RADIUS);
	taaa_answer('B', "192.0.2.9:1812", "");
	static struct resp p;
	login(&r, "bob", "bob-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	login(&r, "nobody", "bob-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	aaa_down(&r);
}

#ifndef CON_NG_NO_LDAP
static void keep_note(void *arg, const char *text)
{
	(void)arg;
	(void)text;
}

/* The directory could not be asked, which is known at once: busy, as when it is known later. Whom it shut
 * out is refused without a server, and that is no "busy". */
TEST(aaa_directory_not_asked)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	taaa_up();
	tldap_up();
	tldap_round(NULL, 0); /* the servers are there */
	tldap_set(r.dir, NULL, 0);
	r.ctx.aaa = aaa_new(r.l, r.dir, taaa_dir, NULL);
	mkdir(path_in(r.dir, "run"), 0700);
	const struct ldapside_opts o = {.l = r.l, .aaa = r.ctx.aaa, .store = &r.st, .state = r.dir, .run = path_in(r.dir, "run"),
					.helpers = taaa_dir, .note = keep_note, .alert = keep_note};
	struct ldapside *s = ldapside_new(&o);
	REQUIRE(r.ctx.aaa != NULL && s != NULL);
	static struct resp p;
	tldap_login('N', "disabled", NULL, "");
	login(&r, "bob", "bob-password", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	chmod(path_in(taaa_dir, "con-aaa-tls"), 0600); /* the helper cannot be started */
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	CHECK(strstr(p.raw, "The unit is busy") != NULL);
	char *known = strdup(p.body);
	login(&r, "nobody", "alice-password", ORIGIN, &p); /* nothing tells who has an account */
	CHECK_INT(p.status, 429);
	CHECK(known != NULL && strcmp(known, p.body) == 0);
	free(known);
	chmod(path_in(taaa_dir, "con-aaa-tls"), 0700);
	tldap_login('U', NULL, NULL, "");
	for (int i = 0; i < 2; i++) { /* (from the second on no server is asked) */
		login(&r, "bob", "bob-password", ORIGIN, &p);
		CHECK_INT(p.status, 401);
	}
	web_close(&r.ctx);
	r.closed = true;
	aaa_free(r.ctx.aaa);
	ldapside_free(s);
	rig_down(&r);
}
#endif

/* The setting cannot be read, and never was since the start: no password logs in. */
TEST(aaa_setting_unread)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_RADIUS);
	unlink(path_in(r.dir, "aaa.json"));
	REQUIRE(mkdir(path_in(r.dir, "aaa.json"), 0700) == 0);
	static struct resp p;
	login(&r, "alice", "alice-password", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	CHECK(hval(&p, "Set-Cookie") == NULL);
	check_audit(&r, "alice " FROM " web login refused\n");
	login(&r, "ghost", "x", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_LOGIN), 0);
	aaa_down(&r);
}

/* A source that has a login being asked about is told busy, before its try is counted; once
 * another has logged in, strangers share one place, and it finds the other free. */
TEST(aaa_places_by_source)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_RADIUS);
	taaa_answer('Y', "192.0.2.9:1812", "");
	static struct resp p;
	login(&r, "alice", "server's", ORIGIN, &p); /* FROM is known from here on */
	CHECK_INT(sent_on(&p), 303);
	taaa_hold(true);
	struct cli c[3];
	static const char *const from[] = {"198.51.100.1", "198.51.100.2", FROM};
	for (int i = 0; i < 3; i++) {
		char req[512];
		snprintf(req, sizeof req, "POST /login HTTP/1.1\r\nHost: " HOST "\r\n" ORIGIN "Content-Type: " URLENC
			 "\r\nX-Forwarded-For: %s\r\nContent-Length: 21\r\nConnection: close\r\n\r\n"
			 "name=alice&password=x", from[i]);
		cli_open(&r.w, &c[i]);
		cli_send(&c[i], req, strlen(req));
		for (int k = 0; k < 500 && !c[i].eof && aaa_busy(r.ctx.aaa, AAA_WEB) < (i == 2 ? 2 : 1); k++)
			cli_pump(&r.w, &c[i]);
		if (i == 1) {
			CLI_UNTIL(&r.w, &c[1], c[1].eof);
			take_apart(&p, &c[1].got, c[1].eof);
			CHECK_INT(p.status, 429);
		}
	}
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_WEB), 2);
	for (int i = 0; i < 8; i++) { /* more than the limiter allows */
		login(&r, "alice", "x", ORIGIN, &p);
		CHECK_INT(p.status, 429);
	}
	taaa_hold(false);
	for (int i = 0; i < 3; i += 2) {
		CLI_UNTIL(&r.w, &c[i], c[i].eof);
		take_apart(&p, &c[i].got, c[i].eof);
		CHECK_INT(sent_on(&p), 303);
	}
	login(&r, "alice", "server's", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	for (int i = 0; i < 3; i++)
		cli_close(&c[i]);
	aaa_down(&r);
}

/* Two logins being asked about: a third is told the unit is busy, other pages are served;
 * the end of the service with them out leaves nothing behind (ASan). */
TEST(aaa_slow_server)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 1000) == 0);
	aaa_on(&r, TAAA_RADIUS);
	taaa_answer('Y', "192.0.2.9:1812", "");
	taaa_hold(true);
	struct cli c[2];
	for (int i = 0; i < 2; i++) {
		char req[512];
		snprintf(req, sizeof req, "POST /login HTTP/1.1\r\nHost: " HOST "\r\n" ORIGIN "Content-Type: " URLENC
			 "\r\nX-Forwarded-For: 198.51.100.%d\r\nContent-Length: 21\r\nConnection: close\r\n\r\n"
			 "name=alice&password=x", i + 1);
		cli_open(&r.w, &c[i]);
		cli_send(&c[i], req, strlen(req));
		for (int k = 0; k < 500 && aaa_busy(r.ctx.aaa, AAA_WEB) < i + 1; k++)
			cli_pump(&r.w, &c[i]);
	}
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_WEB), 2);
	static struct resp p;
	login(&r, "bob", "bob-password", ORIGIN, &p);
	CHECK_INT(p.status, 429);
	get(&r, "/login", NULL, &p);
	CHECK_INT(p.status, 200);
	aaa_down(&r);
	taaa_hold(false);
	cli_close(&c[0]);
	cli_close(&c[1]);
}

/* A user that mothership gave: logs in with its hash, cannot change the password here, and the
 * session is that person's, not the name's. */
TEST(pushed_user)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1000) == 0);
	static struct resp p;
	char h[128], tok[SESSION_TOKEN_LEN + 1];
	REQUIRE(crypt6_hash("central password", h) == 0);
	tpushed_one(&r.st, "carol", 7, '1', h);
	login(&r, "carol", "central password", ORIGIN, &p);
	CHECK_INT(sent_on(&p), 303);
	CHECK_STR(sent_to(&p), "/");
	REQUIRE(cookie_token(&p, tok));
	CHECK_STR(last_audit(&r), "carol " FROM " web login (the password from mothership)");
	get(&r, "/password", tok, &p);
	CHECK_INT(p.status, 200);
	CHECK(body_has(&p, "Your password is set on mothership central: change it there."));
	change_pw(&r, tok, "central password", "a new password", 14, "a new password", 14, &p);
	CHECK_INT(p.status, 403);
	CHECK(body_has(&p, "Your password is set on mothership central: change it there."));
	CHECK(store_find(&r.st, "carol") == NULL);
	get(&r, "/", tok, &p);
	CHECK_INT(p.status, 200);
	tpushed_one(&r.st, "carol", 7, '2', h); /* somebody else */
	get(&r, "/", tok, &p);
	CHECK_INT(sent_on(&p), 303);
	tpushed_one(&r.st, "carol", 7, '2', "");
	login(&r, "carol", "decoy", ORIGIN, &p);
	CHECK_INT(p.status, 401);
	rig_down(&r);
}
