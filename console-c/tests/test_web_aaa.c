/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_aaa: the outside password check's setting, W/aaa.go's routes, texts and statuses, with
 * taaa.h's helper; and with the real con-aaa-tls ($CON_AAA: make check), a request signed and
 * given back.
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"
#include "taaa.h"

#ifndef CON_NG_NO_LDAP
#include "tldap.h"
#endif

#include <arpa/inet.h>
#include <netinet/in.h>

#define NO_FILES "{\"cas\":[],\"pending\":false,\"key_lost\":\"\",\"cert\":\"\",\"names\":[],\"expires\":\"\"}"

static struct resp p;

static int up(struct tapi *r)
{
	taaa_up();
	tapi_helpers = taaa_dir;
	return tapi_up(r);
}

static void ask(struct tapi *r, const char *method, const char *path, const char *body, int status,
		const char *want)
{
	tapi_ask(r, method, path, "admin", "ok", body, &p);
	if (!(CHECK_INT(p.status, status) & CHECK_STR(tapi_body(&p), want)))
		fprintf(stderr, "  %s %s %s\n", method, path, body != NULL ? body : "");
}

static void check_audit(struct tapi *r, const char *want)
{
	char *a = tapi_audit_text(r);
	if (!CHECK(strstr(a, want) != NULL))
		fprintf(stderr, "  want %s  in %s\n", want, a);
	CHECK(strstr(a, "s3cret") == NULL);
	free(a);
}

#define OFF "{\"ma_optional\":false,\"mode\":\"off\",\"secret_lost\":\"\",\"secret_set\":false,\"server_name\":\"\"," \
	    "\"servers\":[],\"timeout_s\":0,\"tls\":" NO_FILES ",\"transport\":\"\"}\n"
#define RADIUS "{\"ma_optional\":true,\"mode\":\"radius\",\"secret_lost\":\"\",\"secret_set\":true,\"server_name\":\"\"," \
	       "\"servers\":[\"192.0.2.9:1812\",\"192.0.2.10:1812\"],\"timeout_s\":2,\"tls\":" NO_FILES \
	       ",\"transport\":\"\"}\n"
#define PUT_RADIUS(secret) "{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\",\"192.0.2.10:1812\"]," \
			   "\"secret\":\"" secret "\",\"timeout_s\":2,\"ma_optional\":true}"

/* Only an administrator, from the unit's own pages. */
TEST(who_may)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static const char *const t[][2] = {{"GET", "/api/aaa"}, {"PUT", "/api/aaa"}, {"POST", "/api/aaa/test"},
					   {"POST", "/api/aaa/request"}, {"PUT", "/api/aaa/cert"},
					   {"PUT", "/api/aaa/ca"}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		const char *body = strcmp(t[i][0], "GET") == 0 || i == 3 ? NULL : "{}";
		tapi_ask(&r, t[i][0], t[i][1], "bob", "ok", body, &p);
		CHECK_INT(p.status, 403);
		tapi_ask(&r, t[i][0], t[i][1], NULL, "ok", body, &p);
		CHECK_INT(p.status, 401);
		if (i > 0) {
			tapi_ask(&r, t[i][0], t[i][1], "admin", "bad", body, &p);
			CHECK_INT(p.status, 403);
		}
	}
	CHECK_INT(taaa_count(), 0);
	CHECK(access(path_in(r.dir, "aaa.json"), F_OK) != 0);
	tapi_down(&r);
}

/* Read, set, kept, recorded, the secret never shown; no helper while there are no TLS files. */
TEST(set_and_shown)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	ask(&r, "GET", "/api/aaa", NULL, 200, OFF);
	ask(&r, "PUT", "/api/aaa", PUT_RADIUS("s3cret"), 200, RADIUS);
	check_audit(&r, "admin 192.0.2.7 outside password check: RADIUS 192.0.2.9:1812, "
			"192.0.2.10:1812\n");
	ask(&r, "GET", "/api/aaa", NULL, 200, RADIUS);
	ask(&r, "PUT", "/api/aaa", PUT_RADIUS(""), 200, RADIUS); /* keeps the one set */
	char *f = slurp(path_in(r.dir, "aaa.json"), NULL);
	CHECK(f != NULL && strstr(f, "\"secret\": \"s3cret\"") != NULL);
	free(f);
	struct stat st;
	CHECK(stat(path_in(r.dir, "aaa.json"), &st) == 0 && (st.st_mode & 07777) == 0600);
	ask(&r, "PUT", "/api/aaa", "{\"mode\":\"kerberos\"}", 400,
	    "{\"error\":\"unknown mode \\\"kerberos\\\" (off, tacacs, radius)\"}\n");
	ask(&r, "PUT", "/api/aaa", "{\"mode\":\"off\",\"nope\":1}", 400,
	    "{\"error\":\"not a request this takes: json: unknown field \\\"nope\\\"\"}\n");
	ask(&r, "PUT", "/api/aaa", "{\"mode\":\"radius\",\"servers\":5}", 400,
	    "{\"error\":\"not a request this takes: json: cannot unmarshal number into Go struct field "
	    "Config.servers of type []string\"}\n");
	char *big = malloc(WEB_AAA_BODY_MAX + 2);
	memset(big, ' ', WEB_AAA_BODY_MAX + 1);
	big[WEB_AAA_BODY_MAX + 1] = '\0';
	ask(&r, "PUT", "/api/aaa", big, 413, "{\"error\":\"too large\"}\n");
	free(big);
	put(path_in(r.dir, "aaa.json"), "nope", 4, 0600);
	tapi_ask(&r, "GET", "/api/aaa", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 500);
	CHECK(strstr(tapi_body(&p), "aaa.json: invalid character 'o' in literal null") != NULL);
	CHECK_INT(taaa_count(), 0);
	tapi_down(&r);
}

/* A saved secret that nobody can read just now is shown as set, and is not taken for none: a change
 * that would keep it is refused for now, and nothing is written. */
TEST(keeps_what_cannot_be_read)
{
	struct tapi r;
	char run[2100];
	snprintf(run, sizeof run, "%s/no-run", t_tmpdir()); /* con-key load has not been there */
	setenv("CON_NG_RUN", run, 1);
	REQUIRE(up(&r) == 0);
	static const char set[] = "{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\"],\"secret_sealed\":\"con-ng:1:0001010101010101:AAAA\"}";
	put(path_in(r.dir, "aaa.json"), set, strlen(set), 0600);
	tapi_ask(&r, "GET", "/api/aaa", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "\"secret_lost\":\"\",\"secret_set\":true") != NULL);
	static const char busy[] = "{\"error\":\"" AAACFG_PENDING "\"}\n";
	ask(&r, "PUT", "/api/aaa", "{\"mode\":\"off\"}", 503, busy);
	ask(&r, "PUT", "/api/aaa", PUT_RADIUS(""), 503, busy);
	ask(&r, "POST", "/api/aaa/test", "{\"user\":\"a\",\"password\":\"b\"}", 503, busy);
	char *f = slurp(path_in(r.dir, "aaa.json"), NULL);
	CHECK_STR(f, set);
	free(f);
	ask(&r, "PUT", "/api/aaa", PUT_RADIUS("s3cret"), 200, RADIUS);
	tapi_down(&r);
	unsetenv("CON_NG_RUN");
}

/* Over TLS the files must do before the setting is kept; with files there, they are shown. */
TEST(over_tls)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static const char tls[] = "{\"mode\":\"tacacs\",\"servers\":[\"a:300\"],\"transport\":\"tls\"}";
	static const char info[] = "{\"cas\":[\"CN=ca\"],\"pending\":true,\"cert\":\"CN=u\",\"names\":[\"u\"],"
				   "\"expires\":\"2030-01-02\"}";
	taaa_raw("-the CA: no certificate in it", 29);
	ask(&r, "PUT", "/api/aaa", tls, 400, "{\"error\":\"the CA: no certificate in it\"}\n");
	taaa_raw("oops", 4);
	ask(&r, "PUT", "/api/aaa", tls, 500, "{\"error\":\"no answer\"}\n");
	CHECK(access(path_in(r.dir, "aaa.json"), F_OK) != 0);
	char a[400], want[800];
	int n = snprintf(a, sizeof a, "+%s", info);
	taaa_raw(a, (size_t)n);
	snprintf(want, sizeof want, "{\"ma_optional\":false,\"mode\":\"tacacs\",\"secret_lost\":\"\",\"secret_set\":false,"
		 "\"server_name\":\"\",\"servers\":[\"a:300\"],\"timeout_s\":0,\"tls\":%s,\"transport\":\"tls\"}\n", info);
	ask(&r, "PUT", "/api/aaa", tls, 200, want);
	check_audit(&r, "outside password check: TACACS+ over TLS a:300\n");
	put(path_in(r.dir, "aaa-ca.pem"), "x", 1, 0600);
	ask(&r, "GET", "/api/aaa", NULL, 200, want);
	/* turning it off does not hang on the files */
	taaa_raw("oops", 4);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", "{\"mode\":\"off\"}", &p);
	CHECK_INT(p.status, 200);
	tapi_ask(&r, "GET", "/api/aaa", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 500);
	tapi_down(&r);
}

/* The panel's test of a login. */
TEST(tested)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static const char who[] = "{\"user\":\"al\\\"ice\",\"password\":\"p4ss\"}";
	ask(&r, "POST", "/api/aaa/test", who, 400, "{\"error\":\"no outside password check is set\"}\n");
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_answer('N', "192.0.2.9:1812", "bad\npassword"); /* no handshake: none is told */
	ask(&r, "POST", "/api/aaa/test", who, 200,
	    "{\"message\":\"bad password\",\"ok\":false,\"reached\":true,\"server\":\"192.0.2.9:1812\"}\n");
	CHECK_STR(taaa_asked(), "radius||s3cret|||2|6000|2|192.0.2.9:1812|192.0.2.10:1812|al\"ice|p4ss|");
	check_audit(&r, "admin 192.0.2.7 outside password check tested for \"al\\\"ice\": reached true, "
			"accepted false\n");
	/* a setting given, its secret the one kept */
	taaa_answer('U', "b:49", "down");
	ask(&r, "POST", "/api/aaa/test",
	    "{\"user\":\"u\",\"password\":\"p\",\"config\":{\"mode\":\"tacacs\",\"servers\":[\"b:49\"]}}", 200,
	    "{\"message\":\"down\",\"ok\":false,\"reached\":false,\"server\":\"b:49\"}\n");
	CHECK_STR(taaa_asked(), "tacacs||s3cret|||3|6000|1|b:49|u|p|");
	ask(&r, "POST", "/api/aaa/test", "{\"config\":{\"mode\":\"tacacs\",\"servers\":[]}}", 400,
	    "{\"error\":\"1 to 3 servers\"}\n");
	ask(&r, "POST", "/api/aaa/test", "{\"config\":{\"mode\":\"off\"}}", 400,
	    "{\"error\":\"no outside password check is set\"}\n");
	ask(&r, "POST", "/api/aaa/test", "{\"config\":{}}", 200,
	    "{\"message\":\"no outside password check is set\",\"ok\":false,\"reached\":false,\"server\":\"\"}\n");
	ask(&r, "POST", "/api/aaa/test", "{\"config\":null,\"user\":\"u\"}", 200,
	    "{\"message\":\"down\",\"ok\":false,\"reached\":false,\"server\":\"b:49\"}\n");
	taaa_answer('E', "", "TLS needs its files");
	ask(&r, "POST", "/api/aaa/test", "{\"config\":{\"mode\":\"tacacs\",\"servers\":[\"b:49\"],\"transport\":\"tls\"}}",
	    400, "{\"error\":\"TLS needs its files\"}\n");
	taaa_set(r.dir, TAAA_TACACS_TLS);
	ask(&r, "POST", "/api/aaa/test", who, 500, "{\"error\":\"TLS needs its files\"}\n");
	/* the setting was never changed by a test */
	char *f = slurp(path_in(r.dir, "aaa.json"), NULL);
	CHECK_STR(f, TAAA_TACACS_TLS);
	free(f);
	tapi_down(&r);
}

/* The fields of the helper's last job (4 bytes of length each), joined by "|". */
static const char *job_asked(void)
{
	static char out[4096];
	size_t n = 0, o = 0;
	char *s = slurp(path_in(taaa_dir, "asked"), &n);
	for (size_t at = 0; s != NULL && at + 4 <= n;) {
		size_t k = (size_t)(unsigned char)s[at + 2] << 8 | (unsigned char)s[at + 3];
		o += (size_t)snprintf(out + o, sizeof out - o, "%s%.*s", o > 0 ? "|" : "", (int)k, s + at + 4);
		at += 4 + k;
	}
	free(s);
	return out;
}

TEST(certificates)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	struct sockaddr_in a4[3] = {{.sin_family = AF_INET}, {.sin_family = AF_INET}, {.sin_family = AF_INET}};
	struct sockaddr_in6 a6[2] = {{.sin6_family = AF_INET6}, {.sin6_family = AF_INET6}};
	inet_pton(AF_INET, "127.0.0.1", &a4[0].sin_addr);
	inet_pton(AF_INET, "192.0.2.10", &a4[1].sin_addr);
	inet_pton(AF_INET, "169.254.7.7", &a4[2].sin_addr);
	inet_pton(AF_INET6, "fe80::1", &a6[0].sin6_addr);
	inet_pton(AF_INET6, "2001:db8::7", &a6[1].sin6_addr);
	struct ifaddrs i[6];
	memset(i, 0, sizeof i);
	for (int k = 0; k < 6; k++) {
		i[k].ifa_next = k < 5 ? &i[k + 1] : NULL;
		i[k].ifa_addr = k < 3 ? (struct sockaddr *)&a4[k] : k < 5 ? (struct sockaddr *)&a6[k - 3] : NULL;
	}
	tapi_addrs = i;
	taaa_raw("+{\"csr\":\"PEM\",\"tls\":{}}", 23);
	ask(&r, "POST", "/api/aaa/request", NULL, 200, "{\"csr\":\"PEM\",\"tls\":{}}\n");
	CHECK_STR(job_asked(), "unit-7|192.0.2.10|2001:db8::7");
	check_audit(&r, "outside password check: a new key and certificate request for TLS (the certificate "
			"in use stays until the new one is given)\n");
	static const char ok[] = "+{\"tls\":{\"cas\":[],\"pending\":false,\"cert\":\"CN=unit-7,O=X\\u0026Y\",\"names\":[],"
				 "\"expires\":\"2030-01-02\"},\"warnings\":[]}";
	taaa_raw(ok, sizeof ok - 1);
	tapi_ask(&r, "PUT", "/api/aaa/cert", "admin", "ok", "{\"cert\":\"C\\nC\",\"key\":\"K\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), ok + 1, sizeof ok - 2) == 0);
	CHECK_STR(job_asked(), "C\nC|K");
	check_audit(&r, "outside password check: the unit's TLS certificate CN=unit-7,O=X&Y, to 2030-01-02\n");
	static const char ca[] = "+{\"cas\":[\"CN=a\",\"CN=b\"],\"pending\":false,\"key_lost\":\"\",\"cert\":\"\",\"names\":[],\"expires\":\"\"}";
	taaa_raw(ca, sizeof ca - 1);
	tapi_ask(&r, "PUT", "/api/aaa/ca", "admin", "ok", "{\"ca\":\"PEMS\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(job_asked(), "PEMS");
	check_audit(&r, "outside password check: the servers' CA CN=a; CN=b\n");
	taaa_raw("-no certificate in it", 21);
	ask(&r, "PUT", "/api/aaa/ca", "{\"ca\":\"\"}", 400, "{\"error\":\"no certificate in it\"}\n");
	ask(&r, "PUT", "/api/aaa/cert", "{\"cert\":\"x\"}", 400, "{\"error\":\"no certificate in it\"}\n");
	/* 128 KiB is taken, more is not */
	size_t n = 128 * 1024 + 1;
	char *big = malloc(n + 1);
	memset(big, 'x', n);
	memcpy(big, "{\"ca\":\"", 7);
	memcpy(big + n - 3, "\"}", 3);
	taaa_raw(ca, sizeof ca - 1);
	tapi_ask(&r, "PUT", "/api/aaa/ca", "admin", "ok", big, &p);
	CHECK_INT(p.status, 200);
	memset(big + n - 3, 'x', 2);
	memcpy(big + n - 2, "\"}", 3);
	tapi_ask(&r, "PUT", "/api/aaa/ca", "admin", "ok", big, &p);
	CHECK_INT(p.status, 413);
	free(big);
	for (int k = 0; k < 500 && r.ctx.big_held > 0; k++)
		loop_once(r.l, 5);
	CHECK_INT(r.ctx.big_held, 0);
	/* room for two helpers */
	taaa_hold(true);
	struct cli c[2];
	for (int k = 0; k < 2; k++) {
		char req[512];
		snprintf(req, sizeof req, "POST /api/aaa/request HTTP/1.1\r\nHost: " TAPI_HOST "\r\n" TAPI_ORIGIN
			 "Cookie: " WEB_COOKIE "=%s\r\nConnection: close\r\n\r\n", tapi_login(&r, "admin"));
		cli_open(&r.w, &c[k]);
		cli_send(&c[k], req, strlen(req));
		for (int j = 0; j < 500 && aaa_busy(r.ctx.aaa, AAA_SET) < k + 1; j++)
			cli_pump(&r.w, &c[k]);
	}
	ask(&r, "POST", "/api/aaa/request", NULL, 429, "{\"error\":\"" WEBD_BUSY_TEXT "\"}\n");
	tapi_down(&r);
	taaa_hold(false);
	cli_close(&c[0]);
	cli_close(&c[1]);
}

/* The administrator is told of the handshake's time by a test, and by a test, a change and the
 * page's look at the setting, when the last server might be left out. */
TEST(warned_of_a_server_left_out)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
#define TLS3 "\"mode\":\"tacacs\",\"servers\":[\"a:300\",\"b:300\",\"c:300\"],\"timeout_s\":3,\"transport\":\"tls\""
	static const char warns[] = "\"warning\":\"if the servers before it hang, a login may not wait for the last "
				    "server (a TLS handshake takes this unit 4.5 s), and this unit's own password";
	taaa_answer_in('N', "a:300", "", 4400);
	ask(&r, "POST", "/api/aaa/test", "{\"user\":\"u\",\"password\":\"p\",\"config\":{" TLS3 "}}", 200,
	    "{\"handshake_ms\":4400,\"message\":\"\",\"ok\":false,\"reached\":true,\"server\":\"a:300\"}\n");
	taaa_raw("+" NO_FILES, sizeof NO_FILES);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", "{" TLS3 "}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "warning") == NULL);
	taaa_answer_in('N', "a:300", "", 4500);
	tapi_ask(&r, "POST", "/api/aaa/test", "admin", "ok", "{\"user\":\"u\",\"password\":\"p\"}", &p);
	CHECK(strncmp(tapi_body(&p), "{\"handshake_ms\":4500,", 21) == 0);
	CHECK(strstr(tapi_body(&p), warns) != NULL);
	taaa_raw("+" NO_FILES, sizeof NO_FILES);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", "{" TLS3 "}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), warns) != NULL);
	tapi_ask(&r, "GET", "/api/aaa", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), warns) != NULL);
	/* without TLS each has its time, however long the setting's */
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", "{\"mode\":\"tacacs\",\"servers\":[\"a:49\",\"b:49\"],"
							"\"secret\":\"s\",\"timeout_s\":10}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "warning") == NULL);
	tapi_down(&r);
}

/* The asker's password is reset while the body is held back: no helper is started for any of the
 * routes that need one. */
TEST(body_held_back)
{
	static const struct {
		const char *method, *path, *body;
	} t[] = {{"POST", "/api/aaa/test", "{\"config\":{\"mode\":\"tacacs\",\"servers\":[\"b:49\"],\"secret\":\"s\"}}"},
		 {"PUT", "/api/aaa/cert", "{\"cert\":\"x\"}"},
		 {"PUT", "/api/aaa/ca", "{\"ca\":\"x\"}"},
		 {"PUT", "/api/aaa", "{\"mode\":\"tacacs\",\"servers\":[\"b:49\"],\"transport\":\"tls\"}"}};
	struct tapi r;
	char err[256];
	REQUIRE(up(&r) == 0);
	taaa_answer('Y', "b:49", "");
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		REQUIRE(store_set_role(&r.st, "bob", "admin", err, sizeof err) == 0);
		char req[1024];
		size_t n = strlen(t[i].body);
		snprintf(req, sizeof req, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\n" TAPI_ORIGIN "Cookie: " WEB_COOKIE
			 "=%s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", t[i].method, t[i].path,
			 tapi_login(&r, "bob"), n);
		struct cli c;
		cli_open(&r.w, &c);
		cli_send(&c, req, strlen(req));
		cli_send(&c, t[i].body, n - 1);
		for (int k = 0; k < 20; k++)
			cli_pump(&r.w, &c);
		if (i % 2 == 0)
			REQUIRE(store_set_role(&r.st, "bob", "user", err, sizeof err) == 0);
		else
			sessions_end_user(r.ctx.sessions, "bob");
		cli_send(&c, t[i].body + n - 1, 1);
		CLI_UNTIL(&r.w, &c, c.eof);
		take_apart(&p, &c.got, c.eof);
		if (!CHECK_INT(p.status, i % 2 == 0 ? 403 : 401))
			fprintf(stderr, "  %s %s\n", t[i].method, t[i].path);
		cli_close(&c);
	}
	CHECK_INT(taaa_count(), 0);
	CHECK(access(path_in(r.dir, "aaa.json"), F_OK) != 0);
	tapi_down(&r);
}

static void logged_in(void *arg, enum aaa_verdict v, const char *how)
{
	(void)v;
	(void)how;
	++*(int *)arg;
}

/* With the servers silent, logins that hold every place of theirs do not keep an administrator
 * from the settings, where the check is switched off. */
TEST(logins_leave_room)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_RADIUS("s3cret"), &p);
	CHECK_INT(p.status, 200);
	static const char slow[] = "case $0 in */con-aaa) sleep 3;; esac\n"; /* not con-aaa-tls */
	put(path_in(taaa_dir, "script"), slow, strlen(slow), 0600);
	int n = 0;
	const char *how;
	for (int i = 0; i < AAA_ROOM; i++)
		CHECK_INT(aaa_login(r.ctx.aaa, AAA_WEB, taaa_user(true), "x", "y", i == 0 ? "10.0.0.1" : "10.0.0.2", logged_in, &n, &how, NULL), 1);
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_WEB), AAA_ROOM);
	tapi_ask(&r, "POST", "/api/aaa/request", "admin", "ok", NULL, &p);
	CHECK(p.status != 0 && p.status != 429);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", "{\"mode\":\"off\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK_INT(n, 0); /* all that while they were out */
	unlink(path_in(taaa_dir, "script"));
	tapi_down(&r);
}

/* The real helper: a request made; junk refused with its own words. (Signing: test_files.c.) */
TEST(real_helper)
{
	if (getenv("CON_AAA") == NULL)
		return; /* under qemu-user, which cannot start it */
	struct tapi r;
	tapi_helpers = NULL;
	REQUIRE(tapi_up(&r) == 0);
	tapi_ask(&r, "POST", "/api/aaa/request", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), "{\"csr\":\"-----BEGIN CERTIFICATE REQUEST-----\\n", 45) == 0);
	CHECK(strstr(tapi_body(&p), "\"tls\":{\"cas\":[],\"pending\":true,\"key_lost\":\"\",\"cert\":\"\",\"names\":[],\"expires\":\"\"}}") != NULL);
	CHECK(strstr(tapi_body(&p), "PRIVATE KEY") == NULL);
	tapi_ask(&r, "GET", "/api/aaa", "admin", "ok", NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"pending\":true") != NULL);
	ask(&r, "PUT", "/api/aaa/ca", "{\"ca\":\"junk\"}", 400,
	    "{\"error\":\"no certificate in it (PEM, -----BEGIN CERTIFICATE-----)\"}\n");
	ask(&r, "PUT", "/api/aaa/cert", "{\"cert\":\"junk\"}", 400,
	    "{\"error\":\"the certificate is not for the unit's key (nor the one just requested): tls: failed "
	    "to find any PEM data in certificate input\"}\n");
	ask(&r, "PUT", "/api/aaa", "{\"mode\":\"radius\",\"servers\":[\"a:2083\"],\"transport\":\"tls\"}", 400,
	    "{\"error\":\"TLS needs the CA of the servers' certificates (none set)\"}\n");
	tapi_down(&r);
}

static char *json_of(const char *a, const char *b)
{
	struct buf s = {0};
	char *x = slurp(fixture(a), NULL), *y = b != NULL ? slurp(fixture(b), NULL) : strdup("");
	if (!CHECK(x != NULL && y != NULL))
		abort();
	buf_addf(&s, "%s%s", x, y);
	struct buf q = {0};
	gj_quote(&q, s.p, s.len);
	buf_free(&s);
	free(x);
	free(y);
	return q.p;
}

/* An upload is tried as a login will use it, before it is written: what each login would then
 * refuse is refused here, and the file that works stays. */
TEST(cert_is_tried_first)
{
	if (getenv("CON_AAA") == NULL)
		return;
	static const struct {
		const char *cert, *with; /* with: pasted into the certificate's field as well */
		const char *err;         /* NULL: taken */
	} c[] = {
		{"../aaa/chain.pem", NULL, NULL},
		{"../aaa/chain-weak.pem", NULL, "ca key too small"},
		{"../aaa/chain.pem", "../aaa/other.pem", "tls: private key does not match public key"}, /* two keys: the first is used */
		{"../aaa/chain.pem", "../aaa/key.pem", NULL},
	};
	struct tapi r;
	tapi_helpers = NULL;
	REQUIRE(tapi_up(&r) == 0);
	for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
		char *cert = json_of(c[i].cert, c[i].with), *key = json_of("../aaa/key.pem", NULL);
		struct buf body = {0}, want = {0};
		buf_addf(&body, "{\"cert\":%s,\"key\":%s}", cert, key);
		char *before = slurp(path_in(r.dir, "aaa-client.pem"), NULL);
		tapi_ask(&r, "PUT", "/api/aaa/cert", "admin", "ok", body.p, &p);
		char *after = slurp(path_in(r.dir, "aaa-client.pem"), NULL);
		if (c[i].err == NULL) {
			CHECK_INT(p.status, 200);
		} else {
			buf_addf(&want, "{\"error\":\"the certificate cannot be used as given: %s\"}\n", c[i].err);
			CHECK_INT(p.status, 400);
			CHECK_STR(tapi_body(&p), want.p);
			CHECK(before != NULL && after != NULL && strcmp(after, before) == 0);
		}
		free(before);
		free(after);
		free(cert);
		free(key);
		buf_free(&body);
		buf_free(&want);
	}
	tapi_down(&r);
}

#ifndef CON_NG_NO_LDAP
static char noted[4096];

static void note(void *arg, const char *text)
{
	(void)arg;
	snprintf(noted + strlen(noted), sizeof noted - strlen(noted), "%s\n", text);
}

static int ldap_up(struct tapi *r, struct ldapside **s)
{
	noted[0] = '\0';
	if (up(r) != 0)
		return -1;
	tldap_up();
	mkdir(path_in(r->dir, "run"), 0700);
	const struct ldapside_opts o = {.l = r->l, .aaa = r->ctx.aaa, .store = &r->st, .state = r->dir, .run = path_in(r->dir, "run"),
					.helpers = taaa_dir, .note = note, .alert = note};
	r->ctx.ldap = *s = ldapside_new(&o);
	return *s != NULL ? 0 : -1;
}

static void ldap_down(struct tapi *r, struct ldapside *s)
{
	aaa_free(r->ctx.aaa);
	r->ctx.aaa = NULL;
	r->ctx.ldap = NULL;
	ldapside_free(s);
	tapi_down(r);
}

#define CA_JSON(x) "\"ca\":\"-----BEGIN CERTIFICATE-----\\n" x "\\n-----END CERTIFICATE-----\\n\""
#define PUT_LDAP(pw, more) "{" TLDAP_SERVERS TLDAP_DIR(pw) "}" more "}"
#define PW "\"password\":\"dirpass\","
#define OWN(n) ",\"own\":{\"name\":\"" n "\"}"
#define ASK_TEST(cfg) "{\"user\":\"admin\",\"password\":\"theirs\",\"config\":" cfg "}"

static bool said(const char *want)
{
	const bool is = strstr(tapi_body(&p), want) != NULL;
	if (!is)
		fprintf(stderr, "  want %s  in %s\n", want, tapi_body(&p));
	return is;
}

static bool in_file(const char *path, const char *want)
{
	char *f = slurp(path, NULL);
	const bool is = f != NULL && strstr(f, want) != NULL;
	free(f);
	return is;
}

/* What a setting needs before it is kept; and that nothing is written until it is right. */
TEST(ldap_needs)
{
	struct tapi r;
	struct ldapside *s;
	REQUIRE(ldap_up(&r, &s) == 0);
	static const struct {
		const char *body;
		int status;
		const char *error;
	} t[] = {
		{"{\"mode\":\"ldap\"}", 400, "the directory's setting is missing"},
		{PUT_LDAP(PW, OWN("admin")), 400, "the CA of the servers' certificates is needed (or the server's own certificate)"},
		{PUT_LDAP(PW, OWN("admin") ",\"ca\":\"junk\""), 400, "the CA: no certificate in it (PEM, -----BEGIN CERTIFICATE-----)"},
		{PUT_LDAP(PW, "," CA_JSON("AAAA")), 400, "say who always logs in with the unit's own password: one administrator, or nobody"},
		{PUT_LDAP("", OWN("") "," CA_JSON("AAAA")), 400, "the search account's password: 1 to 128 bytes"},
		{PUT_LDAP(PW, OWN("zoe") "," CA_JSON("AAAA")), 400, "zoe cannot always log in with the unit's own password: the unit has no such user any more"},
		{PUT_LDAP(PW, OWN("bob") "," CA_JSON("AAAA") ",\"untested\":true"), 400, "bob cannot always log in with the unit's own password: no longer an administrator"},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		struct buf want = {0};
		buf_adds(&want, "{\"error\":");
		gj_quote(&want, t[i].error, strlen(t[i].error));
		buf_adds(&want, "}\n");
		ask(&r, "PUT", "/api/aaa", t[i].body, t[i].status, buf_str(&want));
		buf_free(&want);
	}
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("") "," CA_JSON("AAAA")), &p);
	CHECK_INT(p.status, 409);
	CHECK(said("\"untested\":true}") && said("In the last 10 minutes no test of this setting went well"));
	CHECK(access(path_in(r.dir, "aaa.json"), F_OK) != 0);
	CHECK(access(path_in(r.dir, AAA_CA_FILE), F_OK) != 0);
	char *a = tapi_audit_text(&r);
	CHECK(strstr(a, "outside password check") == NULL);
	free(a);
	ldap_down(&r, s);
}

/* Tested, saved with its CA, recorded; then changed: what is the same needs no test, another CA or account
 * needs the password again, and the CA alone cannot be changed. */
TEST(ldap_saved)
{
	struct tapi r;
	struct ldapside *s;
	REQUIRE(ldap_up(&r, &s) == 0);
	tldap_login('Y', "ok", KEY_A, "");
	tapi_ask(&r, "POST", "/api/aaa/test", "admin", "ok", ASK_TEST(PUT_LDAP(PW, "," CA_JSON("AAAA"))), &p);
	CHECK_INT(p.status, 200);
	CHECK(said("{\"counts\":true,\"drops\":0,\"handshake_ms\":700,\"message\":\"\",\"ok\":true,\"reached\":true,\"server\":\"192.0.2.9:636\",\"steps\":["
		   "{\"mark\":\"+\",\"text\":\"192.0.2.9:636: the certificate is right, the search account was accepted\"},"
		   "{\"mark\":\"+\",\"text\":\"the user was found\"},{\"mark\":\"\",\"text\":\"no group is asked for\"},"
		   "{\"mark\":\"\",\"text\":\"the entry: uid=ann,dc=example\"},{\"mark\":\"+\",\"text\":\"SSH key that works: ssh-ed25519 SHA256:"));
	CHECK(said("{\"mark\":\"-\",\"text\":\"SSH key refused: an RSA key: only ssh-ed25519 here\"}]}"));
	check_audit(&r, "outside password check (LDAP) tested for \"admin\": reached true, accepted true\n");
	CHECK(access(path_in(r.dir, "aaa.json"), F_OK) != 0);
	/* without a key in the answer: said of him who got in; whoever is shut out was not asked about keys */
	for (int in = 0; in < 2; in++) {
		tldap_login(in ? 'Y' : 'N', in ? "ok" : "disabled", NULL, "");
		tapi_ask(&r, "POST", "/api/aaa/test", "admin", "ok", ASK_TEST(PUT_LDAP(PW, "," CA_JSON("AAAA"))), &p);
		CHECK_INT(p.status, 200);
		CHECK(said("the entry: uid=ann,dc=example"));
		CHECK_INT(said("no SSH key seen in the field"), in);
	}

	/* another CA is another setting */
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("admin") "," CA_JSON("BBBB")), &p);
	CHECK_INT(p.status, 409);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("admin") "," CA_JSON("AAAA")), &p);
	CHECK_INT(p.status, 200);
	CHECK(said("\"mode\":\"ldap\"") && said("\"cas\":[\"CN=dir\"]") && said("\"own\":\"admin\""));
	CHECK(strstr(tapi_body(&p), "dirpass") == NULL && strstr(tapi_body(&p), "warning\":\"your") == NULL);
	check_audit(&r, "outside password check: LDAP (ldaps) 192.0.2.9:636, 192.0.2.10:636; the users' SSH keys too, kept for 24 hours "
			"without a server; admin always with the unit's own password; the servers' CA CN=dir\n");
	CHECK(in_file(path_in(r.dir, AAA_CA_FILE), "AAAA") && in_file(path_in(r.dir, "aaa.json"), "dirpass"));

	/* no password: the saved one; the same setting is in force and needs no test */
	r.ctx.ldap_tested.mark[0] = '\0';
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP("", ""), &p);
	CHECK_INT(p.status, 200);
	CHECK(in_file(path_in(r.dir, "aaa.json"), "dirpass") && said("\"own\":\"admin\""));
	static const char bind[] = "{\"error\":\"" AAACFG_BIND "\"}\n";
	ask(&r, "PUT", "/api/aaa", PUT_LDAP("", "," CA_JSON("BBBB") ",\"untested\":true"), 400, bind);
	CHECK(in_file(path_in(r.dir, AAA_CA_FILE), "AAAA"));
	ask(&r, "PUT", "/api/aaa/ca", "{\"ca\":\"x\"}", 409, "{\"error\":\"with LDAP the CA is saved with the rest of the setting\"}\n");

	/* saved untested, with nobody chosen: told, and recorded */
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("") "," CA_JSON("BBBB") ",\"untested\":true"), &p);
	CHECK_INT(p.status, 200);
	CHECK(said("your own password was not tested with this setting. If the directory refuses admin"));
	check_audit(&r, "; saved without a test that went well\n");
	CHECK(in_file(path_in(r.dir, AAA_CA_FILE), "BBBB"));

	/* the directory's password is not RADIUS's secret */
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_RADIUS(""), &p);
	CHECK_INT(p.status, 400);
	CHECK(said(AAACFG_NO_SECRET));
	ldap_down(&r, s);
}

/* A setting that cannot be saved leaves no CA behind that was not there before. */
TEST(ldap_not_saved)
{
	struct tapi r;
	struct ldapside *s;
	REQUIRE(ldap_up(&r, &s) == 0);
	mkdir(path_in(r.dir, AAA_FILE), 0700);
	put(path_in(r.dir, AAA_FILE "/x"), "", 0, 0600);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("admin") "," CA_JSON("AAAA") ",\"untested\":true"), &p);
	CHECK_INT(p.status, 500);
	CHECK(access(path_in(r.dir, AAA_CA_FILE), F_OK) != 0);
	put(path_in(r.dir, AAA_CA_FILE), "before", 6, 0600);
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("admin") "," CA_JSON("AAAA") ",\"untested\":true"), &p);
	CHECK_INT(p.status, 500);
	CHECK(in_file(path_in(r.dir, AAA_CA_FILE), "before"));
	ldap_down(&r, s);
}

/* A test that fails does not count; guesses of a password through it are held back as at a login. */
TEST(ldap_tests_held_back)
{
	struct tapi r;
	struct ldapside *s;
	REQUIRE(ldap_up(&r, &s) == 0);
	tldap_login('N', "password", NULL, "the directory refuses the password");
	int held = 0, i;
	for (i = 0; i < 40 && held == 0; i++) {
		tapi_ask(&r, "POST", "/api/aaa/test", "admin", "ok", ASK_TEST(PUT_LDAP(PW, "," CA_JSON("AAAA"))), &p);
		if (p.status == 429)
			held = i;
		else if (!CHECK(p.status == 200 && said("{\"counts\":false,") && said("\"ok\":false,\"reached\":true")))
			break;
	}
	CHECK(held > 0 && said("Too many attempts. Wait half a minute."));
	tapi_ask(&r, "PUT", "/api/aaa", "admin", "ok", PUT_LDAP(PW, OWN("admin") "," CA_JSON("AAAA")), &p);
	CHECK_INT(p.status, 409);
	ldap_down(&r, s);
}

/* How it stands, and what an administrator can do about it. */
TEST(ldap_state)
{
	struct tapi r;
	struct ldapside *s;
	REQUIRE(up(&r) == 0);
	ask(&r, "GET", "/api/aaa/ldap", NULL, 404, "{\"error\":\"this unit has no LDAP\"}\n");
	tapi_down(&r);
	unlink(path_in(r.dir, "users.json"));
	REQUIRE(ldap_up(&r, &s) == 0);
	tapi_ask(&r, "GET", "/api/aaa/ldap", "bob", "ok", NULL, &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r, "GET", "/api/aaa/ldap", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(tapi_body(&p)[0] == '{');
	ask(&r, "POST", "/api/aaa/ldap", "{\"do\":\"dance\"}", 400, "{\"error\":\"do: fetch, gone or forget\"}\n");
	ask(&r, "POST", "/api/aaa/ldap", "{\"do\":\"gone\"}", 400, "{\"error\":\"names: who is really gone\"}\n");
	tapi_ask(&r, "POST", "/api/aaa/ldap", "admin", "ok", "{\"do\":\"fetch\"}", &p);
	CHECK_INT(p.status, 409);
	tapi_ask(&r, "POST", "/api/aaa/ldap", "admin", "ok", "{\"do\":\"forget\",\"user\":\"zoe\"}", &p);
	CHECK_INT(p.status, 409);
	tapi_ask(&r, "POST", "/api/aaa/ldap", "admin", "ok", "{\"do\":\"gone\",\"names\":[\"bob\"]}", &p);
	CHECK_INT(p.status, 200);
	ldap_down(&r, s);
}
#endif
