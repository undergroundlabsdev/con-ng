/* SPDX-License-Identifier: GPL-2.0-only */
/* test_web_proxy: the systems reached through a TCP port of the unit in the web UI, the cases of Go's
 * internal/web/proxy_test.go, over the real store, sessions and openings, against made-up programs in the
 * test's own loop that open whatever they are told to. */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "pushed.h"
#include "sysmgr.h"
#include "sysproc.h"
#include "systems.h"
#include "unixsock.h"

#define CONNS 8

struct rig;
struct conn {
	struct rig *r;
	int fd;
	bool front;
	struct buf in;
};

struct rig {
	struct tapi a;
	struct systems *store;
	int ls[2];
	struct conn conn[CONNS];
	char offer[600], run[2300];
	struct buf looks;
	const char *taken; /* by whom port 3005 is */
	bool mute;
	int alerts;
};

static char sha_a[97], sha_b[97];
static struct resp p;

/* ---- the programs ---- */

static const char *str_of(const struct gj *o, const char *name)
{
	for (const struct gj *m = o->child; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0)
			return m->s != NULL ? m->s : "";
	return "";
}

static void heard(struct conn *c, char *line)
{
	struct gj *o = NULL;
	char err[200], a[900] = "";
	struct rig *r = c->r;
	if (!CHECK_INT(gj_parse(line, strlen(line), &o, err, sizeof err), 0))
		return;
	const char *op = str_of(o, "op"), *req = str_of(o, "req"), *id = str_of(o, "id");
	if (strcmp(op, "systems") == 0) {
		snprintf(a, sizeof a, "{\"ok\":true,\"req\":%s}\n", req);
	} else if (strcmp(op, "probe") == 0) {
		buf_addf(&r->looks, "%s %s %s\n", str_of(o, "host"), str_of(o, "port"), str_of(o, "tls"));
		if (!r->mute)
			snprintf(a, sizeof a, "{\"req\":%s,%s\n", req, r->offer + 1);
	} else if (strcmp(op, "tls") == 0) {
		CHECK_STR(str_of(o, "cert"), "THE CERT\n");
		CHECK_STR(str_of(o, "key"), "THE KEY\n");
		snprintf(a, sizeof a, "{\"tls\":true,\"req\":%s}\n", req);
	} else if (strcmp(op, "open") == 0) {
		if (!r->mute)
			snprintf(a, sizeof a, "{\"ok\":%s,\"req\":%s}\n", id, req);
	} else if (strcmp(op, "close") == 0) {
		snprintf(a, sizeof a, "{\"closed\":%s,\"open\":0,\"all\":1,\"in\":1,\"out\":2}\n", id);
	}
	if (a[0] != '\0')
		CHECK(send(c->fd, a, strlen(a), MSG_NOSIGNAL) > 0);
	gj_free(o);
}

static void drop(struct conn *c)
{
	loop_del_fd(c->r->a.l, c->fd);
	close(c->fd);
	buf_free(&c->in);
	*c = (struct conn){.fd = -1};
}

static void on_said(struct loop *l, int fd, short ev, void *arg)
{
	struct conn *c = arg;
	char *room = buf_room(&c->in, 8192), *nl;
	ssize_t k = recv(fd, room, 8192, MSG_DONTWAIT);
	(void)l;
	(void)ev;
	if (k <= 0) {
		drop(c);
		return;
	}
	buf_commit(&c->in, (size_t)k);
	while (c->in.len > 0 && (nl = memchr(c->in.p, '\n', c->in.len)) != NULL) {
		size_t n = (size_t)(nl - c->in.p) + 1;
		*nl = '\0';
		heard(c, c->in.p);
		memmove(c->in.p, c->in.p + n, c->in.len - n + 1);
		c->in.len -= n;
	}
}

static void on_conn(struct loop *l, int fd, short ev, void *arg)
{
	struct rig *r = arg;
	struct conn *c = r->conn;
	int s = accept(fd, NULL, NULL);
	(void)ev;
	while (c < r->conn + CONNS && c->r != NULL)
		c++;
	if (!CHECK(s >= 0 && c < r->conn + CONNS))
		return;
	*c = (struct conn){.r = r, .fd = s, .front = fd == r->ls[1]};
	loop_add_fd(l, s, POLLIN, on_said, c);
}

/* ---- the unit ---- */

static void on_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	(void)m;
	audit_record(((struct rig *)arg)->a.audit, AUDIT_ADMIN, by, "", "%s", text);
}

static void on_taken(void *arg, int n, int port, char who[SYSTEMS_WHO_LEN])
{
	const struct rig *r = arg;
	(void)n;
	if (port == 3005 && r->taken != NULL)
		snprintf(who, SYSTEMS_WHO_LEN, "%s", r->taken);
}

static void on_alert(void *arg, int n, const char *text)
{
	(void)n;
	(void)text;
	((struct rig *)arg)->alerts++;
}

static void offer(struct rig *r, const char *sha, const char *ver, const char *subject)
{
	snprintf(r->offer, sizeof r->offer,
		 "{\"ok\":true,\"ver\":\"%s\",\"cipher\":\"AES256-SHA\",\"sha384\":\"%s\",\"subject\":\"%s\",\"issuer\":\"x\","
		 "\"from\":\"2009-01-01\",\"until\":\"2029-01-01\",\"key\":\"RSA 1024\"}", ver, sha, subject);
}

static void up(struct rig *r, bool programs)
{
	char err[600] = "", path[2400];
	memset(r, 0, sizeof *r);
	for (int i = 0; i < 96; i++) {
		sha_a[i] = "a1"[i % 2];
		sha_b[i] = "b2"[i % 2];
	}
	REQUIRE(tapi_up(&r->a) == 0);
	sysproc_min_kb = 0;
	snprintf(r->run, sizeof r->run, "%s/run", r->a.dir);
	const struct systems_opts so = {.dir = r->a.dir, .l = r->a.l, .audit = on_audit, .audit_arg = r, .run = r->run,
					.saver = r->a.ctx.saver};
	r->store = systems_open(&so, err, sizeof err);
	REQUIRE(r->store != NULL);
	systems_set_taken(r->store, on_taken, r);
	const struct sysmgr_opts mo = {.l = r->a.l, .store = r->store, .run = r->run, .client = "/bin/false",
				       .askpass = "/bin/false", .probe = "/bin/false", .saver = r->a.ctx.saver,
				       .audit = on_audit, .audit_arg = r};
	r->a.ctx.systems = sysmgr_new(&mo, err, sizeof err);
	REQUIRE(r->a.ctx.systems != NULL);
	r->ls[0] = r->ls[1] = -1;
	if (!programs)
		return;
	offer(r, sha_a, "1.0", "<b>old switch</b>");
	for (int i = 0; i < 2; i++) {
		snprintf(path, sizeof path, "%s/%s", r->a.dir, i == 0 ? "dev.sock" : "front.sock");
		r->ls[i] = unixsock_listen(path, 0600, err, sizeof err);
		REQUIRE(r->ls[i] >= 0);
		loop_add_fd(r->a.l, r->ls[i], POLLIN, on_conn, r);
		snprintf(path, sizeof path, "%s/%s", r->a.dir, i == 0 ? "tls-cert.pem" : "tls-key.pem");
		put(path, i == 0 ? "THE CERT\n" : "THE KEY\n", i == 0 ? 9 : 8, 0600);
	}
	const struct web_proxy_opts po = {.dir = r->a.dir, .alert = on_alert, .alert_arg = r, .free_kb = 1};
	REQUIRE(web_proxy_start(&r->a.ctx, &po) == 0);
}

static void down(struct rig *r)
{
	struct sysmgr *m = r->a.ctx.systems;
	webd_close(&r->a.ctx);
	web_proxy_close(&r->a.ctx);
	sysmgr_free(m);
	r->a.ctx.systems = NULL;
	systems_free(r->store);
	for (int i = 0; i < CONNS; i++)
		if (r->conn[i].r != NULL)
			drop(&r->conn[i]);
	for (int i = 0; i < 2; i++)
		if (r->ls[i] >= 0) {
			loop_del_fd(r->a.l, r->ls[i]);
			close(r->ls[i]);
		}
	buf_free(&r->looks);
	tapi_down(&r->a);
}

/* A request of an open session's. */
static void as(struct rig *r, const char *token, const char *method, const char *path, const char *body)
{
	struct buf b = {0};
	buf_addf(&b, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF, method, path, token);
	if (body != NULL)
		buf_addf(&b, "Content-Type: application/json\r\nContent-Length: %zu\r\n", strlen(body));
	buf_addf(&b, "Connection: close\r\n\r\n%s", body != NULL ? body : "");
	tweb_exchange(&r->a.w, b.p, b.len, &p);
	buf_free(&b);
}

#define OK(r, status_, tok, method, path, body)                                                                                \
	do {                                                                                                                   \
		as(r, tok, method, path, body);                                                                                \
		if (!CHECK_INT(p.status, status_))                                                                             \
			fprintf(stderr, "  line %d: %s %s: %s\n", __LINE__, method, path, tapi_body(&p));                      \
	} while (0)
#define HAS(text) CHECK(strstr(tapi_body(&p), text) != NULL)

static const char old_page[] = "{\"n\":103,\"name\":\"old-page\",\"host\":\"192.0.2.50\",\"tcp_port\":443,\"protocol\":\"web-oldtls\","
			       "\"present\":\"both\",\"ssh_port\":3099,\"ssh_off\":true}";
#define PLACE "{\"protocol\":\"web-oldtls\",\"host\":\"192.0.2.50\",\"tcp_port\":443}"
#define FETCH "/api/systems/103/cert/fetch"
#define ACCEPT "/api/systems/103/cert/accept"
#define OPEN "/api/ports/103/open"

static const char *accept_of(const char *sha, const char *ver, const char *place)
{
	static char b[600];
	snprintf(b, sizeof b, "{\"sha384\":\"%s\",\"tls\":\"%s\",\"place\":%s}", sha, ver, place);
	return b;
}

/* An administrator's session. */
static void admin_in(struct rig *r, char tok[SESSION_TOKEN_LEN + 1])
{
	snprintf(tok, SESSION_TOKEN_LEN + 1, "%s", tapi_login(&r->a, "admin"));
}

static void opened(struct rig *r, char tok[SESSION_TOKEN_LEN + 1])
{
	admin_in(r, tok);
	OK(r, 201, tok, "POST", "/api/systems", old_page);
	OK(r, 200, tok, "POST", FETCH, "{}");
	OK(r, 200, tok, "POST", ACCEPT, accept_of(sha_a, "1.0", PLACE));
}

static void user(struct rig *r, const char *name, const char *level, bool must)
{
	static const int none[1];
	char err[300] = "";
	const struct gjd_pair g = {.key = "103", .value = level};
	CHECK(store_create(&r->a.st, name, "a long password", "user", none, 0, NULL, 0, must, err, sizeof err) == 0);
	if (level != NULL && !CHECK(store_set_systems(&r->a.st, name, &g, 1, err, sizeof err) == 0))
		fprintf(stderr, "  %s\n", err);
}

TEST(certificate_shown_and_accepted)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1];
	up(&r, true);
	admin_in(&r, t);
	OK(&r, 201, t, "POST", "/api/systems", old_page);
	OK(&r, 409, t, "POST", OPEN, "");
	HAS("no certificate is accepted");
	OK(&r, 200, t, "POST", FETCH, "{}");
	HAS("\"place\":" PLACE);
	HAS(sha_a);
	HAS("\"tls\":\"1.0\"");
	HAS("\"subject\":\"\\u003cb\\u003eold switch\\u003c/b\\u003e\"");
	HAS("\"accepted\":null,\"same\":false}");
	CHECK_STR(buf_str(&r.looks), "192.0.2.50 443 old\n");
	/* What was decided on has to be what was shown: each part of it. */
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_b, "1.0", PLACE));
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.2", PLACE));
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.0", "{\"protocol\":\"web-oldtls\",\"host\":\"192.0.2.50\",\"tcp_port\":444}"));
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.0", "{\"protocol\":\"web-oldtls\",\"host\":\"192.0.2.51\",\"tcp_port\":443}"));
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.0", "{\"protocol\":\"web-tls\",\"host\":\"192.0.2.50\",\"tcp_port\":443}"));
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.0", "null"));
	/* Shown at another device, or with another strength, than the definition has now: nothing. */
	char *tls = tapi_replace(old_page, strlen(old_page), "web-oldtls", "web-tls", NULL);
	OK(&r, 200, t, "PUT", "/api/systems/103", tls);
	free(tls);
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.0", PLACE));
	OK(&r, 200, t, "PUT", "/api/systems/103", old_page);
	OK(&r, 200, t, "POST", FETCH, "{}");
	OK(&r, 200, t, "POST", ACCEPT, accept_of(sha_a, "1.0", PLACE));
	HAS(sha_a);
	OK(&r, 409, t, "POST", ACCEPT, accept_of(sha_a, "1.0", PLACE)); /* once */
	OK(&r, 200, t, "POST", FETCH, "{}");
	HAS("\"same\":true}");
	/* Another certificate at the device: beside the accepted one, and not in its place. */
	offer(&r, sha_b, "1.0", "other");
	OK(&r, 200, t, "POST", FETCH, "{}");
	HAS(sha_b);
	HAS("\"same\":false}");
	CHECK_STR(systems_def(r.store, 103)->cert->sha384, sha_a);
	/* the same one with a weaker version of TLS is another */
	offer(&r, sha_a, "ssl3", "other");
	OK(&r, 200, t, "POST", FETCH, "{}");
	HAS("\"same\":false}");
	snprintf(r.offer, sizeof r.offer, "{\"error\":\"cert\",\"text\":\"no version of TLS in common\"}");
	OK(&r, 502, t, "POST", FETCH, "{}");
	CHECK_STR(tapi_body(&p), "{\"error\":\"no version of TLS in common\"}\n");
	down(&r);
}

TEST(rights)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1], u[SESSION_TOKEN_LEN + 1];
	static const struct {
		const char *name, *level;
		int get, post, all, page;
	} who[] = {{"none", NULL, 404, 404, 404, 404}, {"watcher", "watch", 403, 403, 403, 200},
		   {"user", "use", 200, 200, 403, 200}, {"manager", "manage", 200, 200, 200, 200}};
	up(&r, true);
	opened(&r, t);
	OK(&r, 200, t, "POST", OPEN, "");
	for (int i = 0; i < 4; i++) {
		user(&r, who[i].name, who[i].level, false);
		snprintf(u, sizeof u, "%s", tapi_login(&r.a, who[i].name));
		OK(&r, 403, u, "POST", FETCH, "{}");
		OK(&r, 403, u, "POST", ACCEPT, "{}");
		OK(&r, who[i].get, u, "GET", OPEN, NULL);
		OK(&r, who[i].post, u, "POST", OPEN, "");
		OK(&r, who[i].page, u, "GET", "/open/103", NULL);
		if (who[i].page == 200) /* the page's script goes with the right */
			CHECK((strstr(tapi_body(&p), "/static/open.js") != NULL) == (who[i].post == 200));
		OK(&r, who[i].all, u, "DELETE", OPEN "?all=1", NULL);
	}
	OK(&r, 404, t, "POST", "/api/ports/3/open", "");
	OK(&r, 404, t, "GET", "/open/3", NULL);
	OK(&r, 404, t, "GET", "/open/0103", NULL);
	/* from another origin: a device's page, say; and without a login */
	tapi_ask(&r.a, "POST", OPEN, "admin", "bad", "", &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r.a, "POST", OPEN, NULL, "ok", "", &p);
	CHECK_INT(p.status, 401);
	/* A login whose password must be changed opens nothing. */
	user(&r, "ann", "manage", true);
	tapi_ask(&r.a, "POST", OPEN, "ann", "ok", "", &p);
	CHECK(p.status != 200);
	down(&r);
}

static int others(struct rig *r, const char *t)
{
	OK(r, 200, t, "GET", OPEN, NULL);
	const char *s = strstr(tapi_body(&p), "\"others\":");
	return s != NULL ? atoi(s + 9) : 0;
}

TEST(ends)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1], u[SESSION_TOKEN_LEN + 1], want[200], err[300];
	static const char *const why[] = {"the right to use the system was taken away", "logged out", "the password was changed",
					  "the user was removed"};
	up(&r, true);
	opened(&r, t);
	user(&r, "ann", "use", false);
	for (int i = 0; i < 4; i++) {
		struct gjd_pair g = {.key = "103", .value = "use"};
		CHECK(store_set_systems(&r.a.st, "ann", &g, 1, err, sizeof err) == 0);
		snprintf(u, sizeof u, "%s", tapi_login(&r.a, "ann"));
		OK(&r, 200, u, "POST", OPEN, "");
		HAS("\"open\":true");
		HAS("\"port\":3099");
		HAS("\"addresses\":[\"192.0.2.7\"]");
		OK(&r, 200, u, "GET", "/api/ports", NULL);
		HAS("\"opened\":true");
		HAS("\"present\":\"both\"");
		CHECK_INT(others(&r, t), 1);
		g.value = "watch";
		if (i == 0)
			CHECK(store_set_systems(&r.a.st, "ann", &g, 1, err, sizeof err) == 0);
		else if (i == 1)
			OK(&r, 303, u, "POST", "/logout", "");
		else if (i == 2)
			CHECK(store_set_password(&r.a.st, "ann", "another long one", false, err, sizeof err) == 0);
		else
			CHECK(store_delete(&r.a.st, "ann", err, sizeof err) == 0);
		for (int64_t end = loop_now_ms(r.a.l) + 10000; others(&r, t) != 0 && loop_now_ms(r.a.l) < end;)
			loop_once(r.a.l, 20);
		CHECK_INT(others(&r, t), 0);
		char *log = tapi_audit_text(&r.a);
		snprintf(want, sizeof want, "system NET-C closed for ann: %s", why[i]);
		if (!CHECK(strstr(log, want) != NULL))
			fprintf(stderr, "  %s\n%s", want, log);
		free(log);
	}
	down(&r);
}

static void most_use(void *arg, int *ports, int *systems)
{
	(void)arg;
	*ports = *systems = LEVEL_USE;
}

/* bea, from mothership, with that id and password. */
static void given(struct rig *r, int id, const char *hash)
{
	struct pushed_list l;
	struct buf b = {0};
	char err[256] = "";
	buf_adds(&b, "{\"mothership\":\"central\",\"made\":\"x\",\"hash\":\"");
	for (int i = 0; i < 96; i++)
		buf_adds(&b, "a");
	buf_addf(&b, "\",\"users\":[{\"id\":\"%032x\",\"n\":%d,\"name\":\"bea\",\"level\":\"operator\",\"hash\":\"$6$rounds=2500$abcdefghijklmnop$", id, id);
	for (int i = 0; i < 86; i++)
		buf_adds(&b, hash);
	buf_adds(&b, "\"}]}");
	REQUIRE(pushed_read(&l, buf_str(&b), b.len, PUSHED_USERS_MAX, PUSHED_BYTES_MAX, NULL, NULL, err, sizeof err) == 0);
	CHECK_INT(l.n, 1);
	l.most = most_use;
	CHECK_INT(store_set_pushed(&r->a.st, &l), 0);
	pushed_free(&l);
	buf_free(&b);
}

/* Somebody from mothership keeps what he opened, until his password or he himself is another. */
TEST(from_mothership)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1], u[SESSION_TOKEN_LEN + 1];
	up(&r, true);
	opened(&r, t);
	for (int i = 0; i < 2; i++) {
		given(&r, 1, "x");
		snprintf(u, sizeof u, "%s", tapi_login(&r.a, "bea"));
		OK(&r, 200, u, "POST", OPEN, "");
		HAS("\"open\":true");
		for (int64_t end = loop_now_ms(r.a.l) + 2500; loop_now_ms(r.a.l) < end;)
			loop_once(r.a.l, 20);
		CHECK_INT(others(&r, t), 1);
		given(&r, i == 0 ? 1 : 2, i == 0 ? "y" : "x");
		for (int64_t end = loop_now_ms(r.a.l) + 10000; others(&r, t) != 0 && loop_now_ms(r.a.l) < end;)
			loop_once(r.a.l, 20);
		CHECK_INT(others(&r, t), 0);
	}
	down(&r);
}

TEST(allow_a_refused_address)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1];
	up(&r, true);
	opened(&r, t);
	OK(&r, 200, t, "POST", OPEN, "");
	OK(&r, 404, t, "POST", OPEN "/allow", "{\"address\":\"192.0.2.9\"}");
	OK(&r, 400, t, "POST", OPEN "/allow", "{\"address\":\"<x>\"}");
	for (int i = 0; i < CONNS; i++)
		if (r.conn[i].r != NULL && r.conn[i].front)
			CHECK(send(r.conn[i].fd, "{\"refused\":\"192.0.2.9\",\"n\":103}\n", 32, MSG_NOSIGNAL) == 32);
	for (int i = 0; i < 500; i++) {
		OK(&r, 200, t, "GET", OPEN, NULL);
		if (strstr(tapi_body(&p), "\"address\":\"192.0.2.9\"") != NULL)
			break;
	}
	HAS("\"address\":\"192.0.2.9\"");
	OK(&r, 200, t, "POST", OPEN "/allow", "{\"address\":\"192.0.2.9\"}");
	HAS("\"addresses\":[\"192.0.2.9\",\"192.0.2.7\"]");
	down(&r);
}

/* A unit without the programs: nothing of it, and no such system can be made. */
TEST(no_proxy)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1];
	up(&r, false);
	admin_in(&r, t);
	OK(&r, 400, t, "POST", "/api/systems", old_page);
	HAS(WEB_NO_PROXY);
	OK(&r, 404, t, "POST", OPEN, "");
	OK(&r, 404, t, "GET", OPEN, NULL);
	OK(&r, 404, t, "POST", FETCH, "{}");
	OK(&r, 404, t, "GET", "/open/103", NULL);
	down(&r);
}

/* The port of a link is con-ng's to choose; the administrator's own is checked against all others. */
TEST(ports)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1];
	up(&r, true);
	r.taken = "port 5";
	admin_in(&r, t);
	char *b = tapi_replace(old_page, strlen(old_page), "3099", "3005", NULL);
	OK(&r, 400, t, "POST", "/api/systems", b);
	free(b);
	HAS("TCP port 3005 is used by port 5");
	OK(&r, 201, t, "POST", "/api/systems", "{\"n\":104,\"name\":\"link\",\"host\":\"192.0.2.51\",\"tcp_port\":80,\"protocol\":\"web-tcp\"}");
	const char *at = strstr(tapi_body(&p), "\"ssh_port\":");
	int port = at != NULL ? atoi(at + 11) : 0;
	CHECK(port >= 3300 && port <= 3999);
	OK(&r, 200, t, "POST", "/api/ports/104/open", ""); /* plain TCP needs no certificate */
	OK(&r, 303, t, "GET", "/port/104", NULL);
	CHECK_STR(hval(&p, "Location"), "/open/104");
	down(&r);
}

/* An asker that goes away while the device is looked at, or while its click waits. */
TEST(asker_gone)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1];
	struct cli c;
	struct buf b = {0};
	up(&r, true);
	opened(&r, t);
	r.mute = true;
	for (int k = 0; k < 2; k++) {
		buf_free(&b);
		b = (struct buf){0};
		buf_addf(&b, "POST %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF
			     "Content-Length: 2\r\n\r\n{}", k == 0 ? FETCH : OPEN, t);
		cli_open(&r.a.w, &c);
		cli_send(&c, b.p, b.len);
		for (int i = 0; i < 100; i++)
			loop_once(r.a.l, 1);
		close(c.fd);
		buf_free(&c.got);
		for (int i = 0; i < 100; i++)
			loop_once(r.a.l, 1);
	}
	buf_free(&b);
	r.mute = false;
	OK(&r, 200, t, "POST", FETCH, "{}");
	OK(&r, 200, t, "POST", OPEN, "");
	down(&r);
}

/* The service ends while both wait. */
TEST(ended_meanwhile)
{
	static struct rig r;
	char t[SESSION_TOKEN_LEN + 1];
	struct cli c[2];
	up(&r, true);
	opened(&r, t);
	r.mute = true;
	for (int k = 0; k < 2; k++) {
		struct buf b = {0};
		buf_addf(&b, "POST %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF
			     "Content-Length: 2\r\n\r\n{}", k == 0 ? FETCH : OPEN, t);
		cli_open(&r.a.w, &c[k]);
		cli_send(&c[k], b.p, b.len);
		buf_free(&b);
	}
	for (int i = 0; i < 100; i++)
		loop_once(r.a.l, 1);
	down(&r);
	for (int k = 0; k < 2; k++)
		close(c[k].fd);
}
