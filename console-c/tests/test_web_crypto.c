/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_crypto: the Crypto panel's routes (contracts W §5.2; plan 3 Task 4), through webd on a
 * socket in the test's directory. Go's answers are tests/fixtures/web/crypto.txt (generator
 * tools/opengear/fixture-gen/web, apiRun of cryptoSteps; Go's server without TLS, so its
 * "this" is empty, as behind lighttpd): the catalogue, the choice in force and its file,
 * Validate's joined texts, Go's reading of the body, a file changed beside the service. R3's
 * refusal, which Go has not, is checked apart.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

/* crypto-get-catalogue-matches-go, crypto-put-validate-joined: every request of crypto.txt
 * in order. */
TEST(crypto_api_matches_go)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	int asks;
	tapi_replay(&r, "crypto.txt", &asks);
	CHECK(asks > 40);
	tapi_down(&r);
}

/* crypto-guard-r3: a valid choice that keeps none of the groups browsers offer
 * (X25519MLKEM768, P-384, P-256) is refused 409 with R3's text, after Validate and before
 * anything is written or recorded; one of them alone is enough. */
TEST(crypto_guard_r3)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	const char *rest = "\"tls_ciphers\":[\"AES-256-GCM\"],\"ssh_kex\":[\"curve25519-sha256\"],\"ssh_ciphers\":[\"aes256-ctr\"],"
			   "\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	char body[1024], path[2200];
	snprintf(path, sizeof path, "%s/crypto.json", r.dir);
	const char *refused[] = {
		"{\"tls_groups\":[\"SecP384r1MLKEM1024\",\"SecP256r1MLKEM768\",\"P-521\"],",
		"{\"tls12\":true,\"tls_groups\":[\"P-521\"],",
		"{\"tls_groups\":[\"SecP256r1MLKEM768\"],",
	};
	for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {
		snprintf(body, sizeof body, "%s%s", refused[i], rest);
		tapi_ask(&r, "PUT", "/api/crypto", "admin", "ok", body, &p);
		CHECK_INT(p.status, 409);
		CHECK_STR(tapi_body(&p), "{\"error\":\"this choice would refuse the browsers in use: keep X25519MLKEM768, P-384 or P-256 chosen\"}\n");
		CHECK(access(path, F_OK) != 0);
	}
	char *audit = tapi_audit_text(&r);
	CHECK_STR(audit, "");
	free(audit);
	/* Validate first: an invalid choice is a 400, even without a browsers' group */
	snprintf(body, sizeof body, "{\"tls_groups\":[\"P-521\",\"P-521\"],%s", rest);
	tapi_ask(&r, "PUT", "/api/crypto", "admin", "ok", body, &p);
	CHECK_INT(p.status, 400);
	const char *taken[] = {"X25519MLKEM768", "P-384", "P-256"};
	for (size_t i = 0; i < 3; i++) {
		snprintf(body, sizeof body, "{\"tls_groups\":[\"SecP384r1MLKEM1024\",\"%s\"],%s", taken[i], rest);
		tapi_ask(&r, "PUT", "/api/crypto", "admin", "ok", body, &p);
		CHECK_INT(p.status, 200);
		CHECK(access(path, F_OK) == 0);
	}
	tapi_down(&r);
}

/* A PUT (GET with no body) of /api/crypto as lighttpd passes it on, with its word of the browser. */
static void ask_tls(struct tapi *r, const char *tls, const char *body, struct resp *p)
{
	struct buf b = {0};
	buf_addf(&b, "%s /api/crypto HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF
		 "X-Con-Ng-Tls: %s\r\n", body != NULL ? "PUT" : "GET", tapi_login(r, "admin"), tls);
	if (body != NULL)
		buf_addf(&b, "Content-Type: application/json\r\nContent-Length: %zu\r\n", strlen(body));
	buf_addf(&b, "Connection: close\r\n\r\n%s", body != NULL ? body : "");
	REQUIRE(!b.oom);
	tweb_exchange(&r->w, b.p, b.len, p);
	buf_free(&b);
}

/* With lighttpd's word of the browser's connection the guard is Go's: by what the browser
 * offered, and by the connection alone where that is not told. */
TEST(crypto_guard_by_the_offer)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	const char *browser = "TLSv1.3 X25519MLKEM768 TLS_AES_256_GCM_SHA384 X25519MLKEM768,x25519,secp256r1,secp384r1 "
			      "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384";
	const char *bare = "TLSv1.3 X25519MLKEM768 TLS_AES_256_GCM_SHA384 - -";
	const char *strong = "{\"tls_groups\":[\"SecP384r1MLKEM1024\",\"P-384\"],\"tls_ciphers\":[\"AES-256-GCM\"],\"ssh_kex\":[\"curve25519-sha256\"],"
			     "\"ssh_ciphers\":[\"aes256-ctr\"],\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	const char *none = "{\"tls_groups\":[\"P-521\"],\"tls_ciphers\":[\"AES-256-GCM\"],\"ssh_kex\":[\"curve25519-sha256\"],"
			   "\"ssh_ciphers\":[\"aes256-ctr\"],\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	ask_tls(&r, browser, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"this\":{\"cipher\":\"AES-256-GCM\",\"ciphers\":[\"AES-256-GCM\",\"AES-128-GCM\"],"
				    "\"group\":\"X25519MLKEM768\",\"groups\":[\"X25519MLKEM768\",\"P-384\",\"P-256\"],\"version\":\"TLS 1.3\"}}") != NULL);
	ask_tls(&r, bare, strong, &p);
	CHECK_INT(p.status, 409);
	CHECK_STR(tapi_body(&p), "{\"error\":\"this browser could not connect any more: keep one of its groups (X25519MLKEM768) and one of its ciphers (AES-256-GCM), or change from a browser that has the ones chosen\"}\n");
	ask_tls(&r, browser, none, &p);
	CHECK_INT(p.status, 409);
	ask_tls(&r, "TLSv1.3 secp521r1 TLS_AES_256_GCM_SHA384 - -", none, &p); /* R3 is for a connection not known */
	CHECK_INT(p.status, 200);
	ask_tls(&r, browser, strong, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "\"group\":\"X25519MLKEM768\"") != NULL);
	tapi_down(&r);
}

/* What console-sync says of a choice not in force (RUN/NAME.failed) is in GET's answer, and
 * nothing when there is none. */
TEST(crypto_not_in_force)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	char path[2200];
	r.ctx.crypto_run = r.dir;
	tapi_ask(&r, "GET", "/api/crypto", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "not_in_force") == NULL);
	snprintf(path, sizeof path, "%s/sshd-crypto.failed", r.dir);
	put(path, "sshd \"no\"\n", 10, 0644);
	snprintf(path, sizeof path, "%s/tls-crypto.failed", r.dir);
	put(path, "lighttpd refused\n", 17, 0644);
	tapi_ask(&r, "GET", "/api/crypto", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "},\"not_in_force\":\"lighttpd refused; sshd \\\"no\\\"\",\"pq_only\":") != NULL);
	tapi_down(&r);
}

/* The choice in force is looked at again at most every 5 s (Go's Live): a file changed
 * beside the service shows only then. */
TEST(crypto_live_every_5s)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.crypto.every_ms = 0; /* the service's: CRYPTOCFG_EVERY_MS */
	static struct resp p;
	tapi_ask(&r, "GET", "/api/crypto", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"config\":{\"tls12\":false,\"tls_groups\":[\"SecP384r1MLKEM1024\"") != NULL);
	char path[2200];
	snprintf(path, sizeof path, "%s/crypto.json", r.dir);
	const char *f = "{\"tls_groups\":[\"P-384\"],\"ssh_kex\":[\"curve25519-sha256\"],"
			"\"ssh_ciphers\":[\"aes256-ctr\"],\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	put(path, f, strlen(f), 0600);
	tapi_ask(&r, "GET", "/api/crypto", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"config\":{\"tls12\":false,\"tls_groups\":[\"SecP384r1MLKEM1024\"") != NULL);
	r.ctx.crypto.checked_ms -= CRYPTOCFG_EVERY_MS; /* 5 s later */
	tapi_ask(&r, "GET", "/api/crypto", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"config\":{\"tls12\":false,\"tls_groups\":[\"P-384\"],") != NULL);
	tapi_down(&r);
}
