/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_recovery: the recovery file server's routes, through webd on a socket in the test's
 * directory. Go's answers for the setting are tests/fixtures/web/recovery.txt (generator
 * tools/opengear/fixture-gen/web, apiRun of recoverySteps). The files' routes hand the
 * connection to a program: this test itself, which then runs con-recovery's own code.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "crypt6.h"
#include "safefile.h"
#include "webfile.h"

/* Started as "PROG web DIR OP ...": con-recovery, before main. musl gives a constructor no
 * arguments: they are found where the kernel put them, argc, argv and NULL before the
 * environment. */
__attribute__((constructor, no_sanitize("address")))
static void be_con_recovery(void)
{
	int argc = 0;
	char **argv = environ - 1;
	while ((intptr_t)argv[-1] != argc) {
		argv--;
		argc++;
	}
	if (argc < 4 || strcmp(argv[1], "web") != 0)
		return;
	for (int fd = 4; fd < 64; fd++) {
		char p[40], to[300] = "";
		snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
		if (readlink(p, to, sizeof to - 1) > 0 && strstr(to, "socket:") != NULL) {
			dprintf(1, "a descriptor of the service's came along: %d %s\n", fd, to);
			_exit(3);
		}
	}
	const char *scores = getenv("T_WEBFILE_OOM");
	if (scores != NULL) { /* told once the service has set it: it does so right after the start */
		char s[20] = "";
		for (int i = 0; i < 100 && strcmp(s, "500\n") != 0; i++) {
			int fd = open("/proc/self/oom_score_adj", O_RDONLY | O_CLOEXEC);
			ssize_t n = read(fd, s, sizeof s - 1);
			close(fd);
			s[n > 0 ? n : 0] = '\0';
			usleep(2000);
		}
		int fd = open(scores, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		dprintf(fd, "%s", s);
		close(fd);
	}
	if (getenv("T_WEBFILE_SLOW") != NULL)
		webfile_times.look_ms = 100;
	_exit(webfile(argc - 2, argv + 2));
}

TEST(recovery_api_matches_go)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	int asks;
	tapi_replay(&r, "recovery.txt", &asks);
	CHECK(asks > 50);
	tapi_down(&r);
}

static bool audit_ends(struct tapi *r, const char *what)
{
	char *a = tapi_audit_text(r);
	size_t n = strlen(a), k = strlen(what);
	bool ok = n > k && a[n - 1] == '\n' && memcmp(a + n - 1 - k, what, k) == 0;
	if (!ok)
		fprintf(stderr, "the record: %s\n", a);
	free(a);
	return ok;
}

TEST(password)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	char path[2300], *s, *h;
	snprintf(path, sizeof path, "%s/recovery.json", r.dir);
	tapi_ask(&r, "PUT", "/api/recovery/sftp-password", "admin", "ok", "{\"password\":\"a\\u0000bcdefgh\"}", &p);
	CHECK_INT(p.status, 400);
	tapi_ask(&r, "PUT", "/api/recovery/sftp-password", "admin", "ok", "{\"password\":\"pass word \\u00e9\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "\"sftp_password_set\":true") != NULL);
	CHECK(strstr(p.raw, "$6$") == NULL);
	CHECK(audit_ends(&r, "admin 192.0.2.7 recovery TFTP: the device account's password set"));
	s = slurp(path, NULL);
	REQUIRE(s != NULL && (h = strstr(s, "$6$")) != NULL);
	h[strcspn(h, "\"")] = '\0';
	CHECK_INT(crypt6_check("pass word \303\251", h), 1);
	free(s);
	tapi_down(&r);
}

static void mounted(struct tapi *r)
{
	put(r->recusage, "100 5000000 6000000\n", 20, 0644);
	mkdir(r->recdir, 0755);
	r->ctx.recovery_prog = "/proc/self/exe";
}

/* Until the record has a new line (the program tells it as it ends). */
static void settle(struct tapi *r)
{
	char *a = tapi_audit_text(r), *b = NULL;
	for (int i = 0; i < 3000; i++) {
		loop_once(r->l, 2);
		free(b);
		b = tapi_audit_text(r);
		if (strcmp(a, b) != 0)
			break;
	}
	free(a);
	free(b);
}

static void upload(struct tapi *r, const char *name, const char *data, size_t n, struct resp *p)
{
	struct buf b = {0}, q = {0};
	buf_addf(&b, "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n\r\n", name);
	buf_add(&b, data, n);
	buf_adds(&b, "\r\n--B--\r\n");
	buf_addf(&q, "POST /api/recovery/files HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		     TAPI_ORIGIN TAPI_XFF "Content-Type: multipart/form-data; boundary=B\r\nContent-Length: %zu\r\n\r\n",
		 tapi_login(r, "admin"), b.len);
	buf_add(&q, b.p, b.len);
	tweb_exchange(&r->w, q.p, q.len, p);
	buf_free(&b);
	buf_free(&q);
	settle(r);
}

TEST(files)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 409);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEB_RECOVERY_NO_STORE "\"}\n");
	mounted(&r);
	tapi_ask(&r, "GET", "/api/recovery", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"store\":{\"free\":5000000,\"mounted\":true,\"total\":6000000,\"used\":100}") != NULL);
	upload(&r, "a.bin", "hello", 5, &p);
	CHECK_INT(p.status, 201);
	CHECK_STR(tapi_body(&p), "{\"name\":\"a.bin\",\"size\":5}\n");
	CHECK(strstr(p.head, "X-Content-Type-Options: nosniff") != NULL && strstr(p.head, "Cache-Control: no-store") != NULL);
	CHECK(audit_ends(&r, "admin 192.0.2.7 recovery TFTP: uploaded a.bin (5 bytes)"));
	static char big[40000];
	memset(big, 'x', sizeof big);
	upload(&r, "big", big, sizeof big, &p);
	CHECK_INT(p.status, 201);
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "{\"name\":\"big\",\"size\":40000,") != NULL);
	tapi_ask(&r, "GET", "/api/recovery/files/a%2Ebin", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "hello");
	tapi_ask(&r, "GET", "/api/recovery/files/..%2Faudit.log", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 400);
	tapi_ask(&r, "DELETE", "/api/recovery/files/a.bin", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 204);
	for (int i = 0; i < 200; i++)
		loop_once(r.l, 2);
	CHECK(audit_ends(&r, "admin 192.0.2.7 recovery TFTP: deleted a.bin"));
	r.ctx.recovery_prog = "/no/such/program";
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 500);
	tapi_down(&r);
}

/* Two uploads under way: a third, or a download, is told to wait; a list is not; none of them
 * holds one of webd's connections; one that is gone makes room. */
TEST(files_many)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	mounted(&r);
	struct cli c[2];
	for (int i = 0; i < 2; i++) {
		char q[1000];
		int n = snprintf(q, sizeof q,
				 "POST /api/recovery/files HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
				 "=%s\r\n" TAPI_ORIGIN "Content-Type: multipart/form-data; boundary=B\r\n"
				 "Content-Length: 1000\r\n\r\n--B\r\nContent-Disp",
				 tapi_login(&r, "admin"));
		cli_open(&r.w, &c[i]);
		cli_send(&c[i], q, (size_t)n);
		for (int k = 0; k < 50; k++)
			cli_pump(&r.w, &c[i]);
	}
	CHECK_INT(webd_conns(&r.ctx), 0);
	tapi_ask(&r, "GET", "/api/recovery/files/x", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEBD_BUSY_TEXT "\"}\n");
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	cli_close(&c[0]);
	for (int i = 0; i < 2000 && p.status != 404; i++) {
		loop_once(r.l, 2);
		tapi_ask(&r, "GET", "/api/recovery/files/x", "admin", NULL, NULL, &p);
	}
	CHECK_INT(p.status, 404);
	tapi_down(&r); /* with one still there */
	cli_close(&c[1]);
}

#define UPBODY "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"late\"\r\n\r\nhello\r\n--B--\r\n"

/* An upload under way: its head and its body's first some bytes are sent. */
static void begin_upload(struct tapi *r, struct cli *c, const char *tok, size_t some)
{
	char q[1000];
	int n = snprintf(q, sizeof q,
			 "POST /api/recovery/files HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
			 "=%s\r\n" TAPI_ORIGIN "Content-Type: multipart/form-data; boundary=B\r\n"
			 "Content-Length: %zu\r\n\r\n%.*s", tok, strlen(UPBODY), (int)some, UPBODY);
	cli_open(&r->w, c);
	cli_send(c, q, (size_t)n);
	for (int k = 0; k < 50; k++)
		cli_pump(&r->w, c);
}

static void ended_with(struct tapi *r, struct cli *c, int status, const char *body)
{
	static struct resp p;
	for (int i = 0; i < 6000 && !c->eof; i++)
		cli_pump(&r->w, c);
	CHECK(c->eof);
	take_apart(&p, &c->got, c->eof);
	CHECK_INT(p.status, status);
	CHECK_STR(tapi_body(&p), body);
	cli_close(c);
}

/* The right to an upload is looked at while it comes, and at its end. */
TEST(files_right_gone)
{
	struct tapi r;
	struct cli c;
	char p[2400], tok[SESSION_TOKEN_LEN + 1];
	static const char gone[] = "{\"error\":\"you are not logged in any more: the change was not made\"}\n";
	REQUIRE(tapi_up(&r) == 0);
	mounted(&r);
	snprintf(p, sizeof p, "%s/late", r.recdir);
	snprintf(tok, sizeof tok, "%s", tapi_login(&r, "admin"));
	begin_upload(&r, &c, tok, sizeof UPBODY - 1 - 9);
	sessions_end(r.ctx.sessions, tok);
	cli_send(&c, UPBODY + sizeof UPBODY - 1 - 9, 9); /* the rest at once: before the next look */
	ended_with(&r, &c, 401, gone);
	CHECK(access(p, F_OK) != 0);
	snprintf(tok, sizeof tok, "%s", tapi_login(&r, "admin"));
	begin_upload(&r, &c, tok, 60);
	sessions_end(r.ctx.sessions, tok);
	ended_with(&r, &c, 401, gone); /* nothing more comes: it is ended all the same */
	CHECK(access(p, F_OK) != 0);
	snprintf(tok, sizeof tok, "%s", tapi_login(&r, "admin"));
	begin_upload(&r, &c, tok, 60);
	cli_send(&c, UPBODY + 60, sizeof UPBODY - 1 - 60);
	ended_with(&r, &c, 201, "{\"name\":\"late\",\"size\":5}\n");
	CHECK(access(p, F_OK) == 0);
	tapi_down(&r);
}

/* The role taken away, and two uploads that hardly move: a third takes one's place. */
TEST(files_slow_make_room)
{
	struct tapi r;
	struct cli c[2], d;
	char err[200];
	static struct resp p;
	REQUIRE(tapi_up(&r) == 0);
	mounted(&r);
	tapi_user(&r, "second", "the right password", "admin", false);
	REQUIRE(setenv("T_WEBFILE_SLOW", "1", 1) == 0);
	for (int i = 0; i < 2; i++)
		begin_upload(&r, &c[i], tapi_login(&r, "admin"), 60);
	for (int i = 0; i < 300; i++)
		loop_once(r.l, 2);
	for (int i = 0; i < 2; i++) { /* the new one is taken, and one of the two is told */
		begin_upload(&r, &d, tapi_login(&r, "admin"), sizeof UPBODY - 1);
		ended_with(&r, &d, 201, "{\"name\":\"late\",\"size\":5}\n");
	}
	unsetenv("T_WEBFILE_SLOW");
	int ended = 0;
	for (int k = 0; k < 300; k++)
		for (int i = 0; i < 2; i++)
			cli_pump(&r.w, &c[i]);
	for (int i = 0; i < 2; i++)
		if (c[i].eof) {
			take_apart(&p, &c[i].got, true);
			CHECK_INT(p.status, 503);
			CHECK_STR(tapi_body(&p), "{\"error\":\"" WEB_RECOVERY_PLACE "\"}\n");
			ended++;
		}
	CHECK_INT(ended, 1); /* the second had the first one's place */
	for (int i = 0; i < 2; i++)
		cli_close(&c[i]);
	begin_upload(&r, &d, tapi_login(&r, "admin"), 60);
	CHECK_INT(store_set_role(&r.st, "admin", "user", err, sizeof err), 0);
	ended_with(&r, &d, 403, "{\"error\":\"only an administrator may manage users\"}\n");
	tapi_down(&r);
}

/* The service is kept from the kernel's choice when memory runs out; a transfer is not, and
 * goes before a person's session. */
TEST(files_go_first)
{
	struct tapi r;
	static struct resp p;
	char path[2300], *s;
	REQUIRE(tapi_up(&r) == 0);
	mounted(&r);
	snprintf(path, sizeof path, "%s/oom", r.dir);
	REQUIRE(setenv("T_WEBFILE_OOM", path, 1) == 0);
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	unsetenv("T_WEBFILE_OOM");
	CHECK_INT(p.status, 200);
	s = slurp(path, NULL);
	REQUIRE(s != NULL);
	CHECK_STR(s, "500\n");
	free(s);
	tapi_down(&r);
}

static struct web_call *held[WEBD_CONNS_MAX];
static int nheld;

static void hold_route(struct web_call *c)
{
	if (!web_hold(c, WEB_HOLD_JOB)) {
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

/* The helpers' places all taken (the other jobs of the service): a file waits its turn too,
 * and is served when one is given back. */
TEST(files_helpers_places)
{
	struct tapi r;
	static struct resp p;
	struct cli c[WEBD_HOLD_JOBS];
	REQUIRE(tapi_up(&r) == 0);
	mounted(&r);
	struct web_route *all = calloc((size_t)r.ctx.nroutes + 1, sizeof *all);
	REQUIRE(all != NULL);
	memcpy(all, r.ctx.routes, (size_t)r.ctx.nroutes * sizeof *all);
	all[r.ctx.nroutes] = (struct web_route){"GET", "/hold", WRAP_NONE, false, 0, hold_route, 0};
	r.ctx.routes = all;
	r.ctx.nroutes++;
	for (int i = 0; i < WEBD_HOLD_JOBS; i++) {
		static const char q[] = "GET /hold HTTP/1.1\r\nHost: " TAPI_HOST "\r\nConnection: close\r\n\r\n";
		cli_open(&r.w, &c[i]);
		cli_send(&c[i], q, sizeof q - 1);
		CLI_UNTIL(&r.w, &c[i], nheld == i + 1);
		REQUIRE(nheld == i + 1);
	}
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEBD_BUSY_TEXT "\"}\n");
	for (int i = 0; i < nheld; i++)
		web_resume(held[i], hold_over);
	for (int i = 0; i < nheld; i++) {
		CLI_UNTIL(&r.w, &c[i], c[i].eof);
		cli_close(&c[i]);
	}
	tapi_ask(&r, "GET", "/api/recovery/files", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	tapi_down(&r);
	free(all);
}

/* con-tftp changes the setting while the page's change waits for the folder: both are kept. */
TEST(another_writer_meanwhile)
{
	struct tapi r;
	struct cli c;
	static struct resp p;
	char path[2300], err[300], q[1000], *s;
	static const char body[] = "{\"size_cap_mib\":77}";
	static const char theirs[] = "{\"size_cap_mib\":64,\"sftp_enabled\":true}";
	REQUIRE(tapi_up(&r) == 0);
	snprintf(path, sizeof path, "%s/recovery.json", r.dir);
	int lock = safefile_lock(path, 1000, err, sizeof err);
	REQUIRE(lock >= 0);
	int n = snprintf(q, sizeof q,
			 "PUT /api/recovery HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
			 "=%s\r\n" TAPI_ORIGIN "Content-Type: application/json\r\nContent-Length: %zu\r\n"
			 "Connection: close\r\n\r\n%s", tapi_login(&r, "admin"), sizeof body - 1, body);
	cli_open(&r.w, &c);
	cli_send(&c, q, (size_t)n);
	for (int i = 0; i < 100; i++)
		cli_pump(&r.w, &c);
	CHECK(!c.eof);
	CHECK(access(path, F_OK) != 0);
	put(path, theirs, sizeof theirs - 1, 0600);
	safefile_unlock(lock);
	CLI_UNTIL(&r.w, &c, c.eof);
	take_apart(&p, &c.got, c.eof);
	cli_close(&c);
	CHECK_INT(p.status, 200);
	s = slurp(path, NULL);
	REQUIRE(s != NULL);
	CHECK(strstr(s, "\"size_cap_mib\": 77") != NULL && strstr(s, "\"sftp_enabled\": true") != NULL);
	free(s);
	tapi_down(&r);
}
