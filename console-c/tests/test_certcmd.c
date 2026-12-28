/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * certcmd: con-cert install and show, as console/cmd/con-consoled/cert_test.go, with keys and
 * certificates made by this machine's openssl in the test's directory; and cert_parse on cut
 * and changed certificates (AddressSanitizer).
 */
#include "t.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <time.h>

#include "certcmd.h"
#include "gojson.h"
#include "safefile.h"

static const char *dir;
static char err[1024], out[2048];

__attribute__((format(printf, 1, 2)))
static int sh(const char *fmt, ...)
{
	char c[4096], all[4600];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(c, sizeof c, fmt, ap);
	va_end(ap);
	snprintf(all, sizeof all, "cd '%s' && { %s; } > sh.out 2>&1", dir, c);
	return system(all);
}

/* NAME.key and NAME.crt: a pair signed by itself; key: genpkey's options. */
static int pair(const char *name, const char *key, const char *more)
{
	return sh("openssl genpkey %s -out %s.key && openssl req -x509 -key %s.key -out %s.crt -subj /CN=%s "
		  "-addext subjectAltName=DNS:%s,IP:192.0.2.7,IP:2001:db8::1 %s",
		  key, name, name, name, name, name, more);
}
#define P384 "-algorithm EC -pkeyopt ec_paramgen_curve:P-384"

static char *file(const char *name)
{
	static char p[4096];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	return p;
}

static struct buf slurped(const char *name)
{
	char *d = NULL, e[256];
	size_t n = 0;
	struct buf b = {0};
	if (safefile_read(file(name), 0, &d, &n, e, sizeof e) == 0)
		buf_add(&b, d, n);
	free(d);
	return b;
}

static bool same(const char *a, const char *b)
{
	struct buf x = slurped(a), y = slurped(b);
	bool s = x.len > 0 && x.len == y.len && memcmp(x.p, y.p, x.len) == 0;
	buf_free(&x);
	buf_free(&y);
	return s;
}

static int run(int install, const char *in, time_t now)
{
	char st[4096];
	snprintf(st, sizeof st, "%s/state", dir);
	memset(out, 0, sizeof out);
	err[0] = '\0';
	FILE *m = fmemopen(out, sizeof out - 1, "w");
	int fd = open(in ? file(in) : "/dev/null", O_RDONLY | O_CLOEXEC);
	int rc = install ? cert_install(st, fd, now, NULL, m, err, sizeof err)
			 : cert_show(st, now, m, err, sizeof err);
	close(fd);
	fclose(m);
	return rc;
}

static void setup(void)
{
	dir = t_tmpdir();
	REQUIRE(dir != NULL);
	REQUIRE(sh("mkdir -m 700 state") == 0);
	REQUIRE(pair("con-ng", P384, "-days 90") == 0);
	REQUIRE(pair("other", P384, "-days 90") == 0);
	REQUIRE(sh("cp other.key state/tls-key.pem; cp other.crt state/tls-cert.pem; cp -r state was") == 0);
}

static void refused(const char *what, const char *in, const char *want)
{
	if (run(1, in, time(NULL)) == 0 || strstr(err, want) == NULL) {
		fprintf(stderr, "%s: %s%s, want %s\n", what, err, out, want);
		CHECK(!"refused as it should");
	}
	CHECK(same("state/tls-key.pem", "was/tls-key.pem"));
	CHECK(same("state/tls-cert.pem", "was/tls-cert.pem"));
	CHECK(sh("test \"$(ls -A state)\" = \"$(ls -A was)\"") == 0);
}

TEST(install_refused)
{
	setup();
	REQUIRE(sh("cat other.key con-ng.crt > in") == 0);
	refused("another key", "in", "do not go together: tls: private key does not match public key");
	refused("no key", "con-ng.crt", "0 private keys, want one");
	refused("no certificate", "con-ng.key", "no certificate");
	REQUIRE(sh("cat con-ng.key other.key con-ng.crt > in") == 0);
	refused("two keys", "in", "2 private keys, want one");
	REQUIRE(sh("echo hello > in") == 0);
	refused("not PEM", "in", "0 private keys, want one");
	refused("nothing", NULL, "0 private keys, want one");
	REQUIRE(sh("openssl ecparam -name secp384r1 > in; cat con-ng.key con-ng.crt >> in") == 0);
	refused("another block", "in", "a PEM block \"EC PARAMETERS\": only the private key and certificates may be sent");
	REQUIRE(sh("openssl pkey -in con-ng.key -aes256 -passout pass:x -out enc; cat enc con-ng.crt > in") == 0);
	refused("an encrypted key", "in", "a PEM block \"ENCRYPTED PRIVATE KEY\"");
	REQUIRE(sh("openssl ec -in con-ng.key -aes256 -passout pass:x -out enc; cat enc con-ng.crt > in") == 0);
	refused("an encrypted key of the old kind", "in", "tls: failed to parse private key");
	REQUIRE(sh("head -c 200000 /dev/zero | tr '\\0' a > in") == 0);
	refused("200 KB", "in", "more than 64 KB on standard input");
	REQUIRE(sh("{ cat con-ng.key con-ng.crt; echo '-----BEGIN CERTIFICATE-----'; echo AAAA; echo '-----END CERTIFICATE-----'; } > in") == 0);
	refused("a chain with something else in it", "in", "certificate 2 of the chain: x509: malformed certificate");
	REQUIRE(pair("weak", "-algorithm EC -pkeyopt ec_paramgen_curve:P-256", "-days 90") == 0);
	REQUIRE(sh("cat weak.key weak.crt > in") == 0);
	refused("P-256", "in", "an ECDSA key on P-256: the web server takes P-384");
	REQUIRE(pair("weak", "-algorithm EC -pkeyopt ec_paramgen_curve:P-521", "-days 90") == 0);
	REQUIRE(sh("cat weak.key weak.crt > in") == 0);
	refused("P-521", "in", "an ECDSA key on P-521");
	REQUIRE(pair("weak", "-algorithm RSA -pkeyopt rsa_keygen_bits:2048", "-days 90") == 0);
	REQUIRE(sh("cat weak.key weak.crt > in") == 0);
	refused("RSA 2048", "in", "an RSA key of 2048 bits: at least 3072");
	REQUIRE(pair("weak", "-algorithm ED25519", "-days 90") == 0);
	REQUIRE(sh("cat weak.key weak.crt > in") == 0);
	refused("Ed25519", "in", "another kind of key");
	REQUIRE(sh("cat con-ng.key con-ng.crt > in") == 0);
	CHECK_INT(run(1, "in", time(NULL) + 91 * 86400), -1);
	CHECK(strstr(err, "cert install: the certificate is valid from ") != NULL && strstr(err, ", not now (") != NULL);
	CHECK_INT(run(1, "in", time(NULL) - 2 * 86400), -1);
}

TEST(install_and_show)
{
	setup();
	REQUIRE(sh("cat con-ng.crt con-ng.key other.crt > in; cat con-ng.crt other.crt > chain") == 0);
	time_t now = time(NULL);
	char day[32], want[400];
	time_t end = now + 90 * 86400;
	strftime(day, sizeof day, "%Y-%m-%d", gmtime(&end));
	CHECK_INT(run(1, "in", now), 0);
	CHECK_STR(err, "");
	snprintf(want, sizeof want, "installed: con-ng, 192.0.2.7, 2001:db8::1, issued by con-ng, until %s; the web UI uses it within about a minute\n", day);
	CHECK_STR(out, want);
	CHECK(same("state/tls-key.pem", "con-ng.key"));
	CHECK(same("state/tls-cert.pem", "chain"));
	CHECK(same("state/tls-key.pem.prev", "other.key"));
	CHECK(same("state/tls-cert.pem.prev", "other.crt"));
	CHECK(sh("test \"$(stat -c %%a state/* | sort -u)\" = 600 && test \"$(ls -A state | wc -l)\" = 4") == 0);
	CHECK_INT(run(0, NULL, now + 10 * 86400), 0);
	CHECK(strncmp(out, "con-ng, 192.0.2.7, 2001:db8::1\nissued by con-ng\nvalid from ", 59) == 0);
	snprintf(want, sizeof want, " until %s (79 days left)\n", day);
	CHECK(strstr(out, want) != NULL || strstr(out, "(80 days left)\n") != NULL);
	/* a pair in force that is none is not kept over a good one */
	REQUIRE(sh("cp other.key state/tls-key.pem") == 0);
	CHECK_INT(run(1, "in", now), 0);
	CHECK(same("state/tls-key.pem.prev", "other.key"));
	CHECK(same("state/tls-cert.pem.prev", "other.crt"));
	CHECK(same("state/tls-key.pem", "con-ng.key"));
	/* RSA of 3072 bits, the old key format */
	REQUIRE(pair("rsa", "-algorithm RSA -pkeyopt rsa_keygen_bits:3072", "-days 90") == 0);
	REQUIRE(sh("openssl rsa -traditional -in rsa.key -out rsa.old; cat rsa.old rsa.crt > in") == 0);
	CHECK_INT(run(1, "in", time(NULL)), 0);
	CHECK_STR(err, "");
	CHECK(same("state/tls-key.pem", "rsa.old"));
	/* nothing there */
	REQUIRE(sh("rm state/*") == 0);
	CHECK_INT(run(0, NULL, now), -1);
	CHECK(strstr(err, "does not exist") != NULL);
	CHECK_INT(run(1, "in", time(NULL)), 0);
	CHECK(sh("test ! -e state/tls-key.pem.prev") == 0);
}

/* A certificate's names go to root's terminal: no control characters. */
TEST(show_no_escapes)
{
	setup();
	REQUIRE(sh("printf '[req]\\ndistinguished_name=d\\nprompt=no\\n[d]\\nCN=evil\\033[2J\\007.example\\n' > cnf; "
		   "openssl req -x509 -config cnf -key con-ng.key -days 9 -out state/tls-cert.pem") == 0);
	CHECK_INT(run(0, NULL, time(NULL)), 0);
	CHECK(strncmp(out, "evil?[2J?.example\n", 18) == 0);
	for (const char *p = out; *p; p++)
		CHECK(*p == '\n' || (*p >= 0x20 && *p < 0x7f));
}

TEST(parse_cut_and_changed)
{
	setup();
	REQUIRE(sh("openssl x509 -in con-ng.crt -outform DER -out der") == 0);
	struct buf b = slurped("der");
	REQUIRE(b.len > 100);
	struct cert_info c;
	CHECK_INT(cert_parse((unsigned char *)b.p, b.len, &c), 0);
	CHECK_STR(c.curve, "P-384");
	for (size_t n = 0; n < b.len; n++) {
		unsigned char *cut = malloc(n + 1);
		REQUIRE(cut != NULL);
		memcpy(cut, b.p, n);
		CHECK_INT(cert_parse(cut, n, &c), -1);
		free(cut);
	}
	srand(7);
	for (int i = 0; i < 20000; i++) {
		unsigned char *x = malloc(b.len);
		REQUIRE(x != NULL);
		memcpy(x, b.p, b.len);
		for (int k = 0; k < 1 + i % 4; k++)
			x[(size_t)rand() % b.len] = (unsigned char)rand();
		cert_parse(x, b.len, &c);
		free(x);
	}
	buf_free(&b);
}
