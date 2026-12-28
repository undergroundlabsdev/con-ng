/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * cryptocfg: crypto.json, the SSH servers' lines and lighttpd's TLS fragment (contracts W
 * §5.2; plan 3 Task 4, ruling R4). Go's results are the sshd lines of
 * tests/fixtures/web/crypto.txt (generator tools/opengear/fixture-gen/web): a crypto.json,
 * then Load's error or SSHDLines and Save of what it holds. The fragment has no Go model: its
 * texts are R4's.
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "consoled.h"
#include "cryptocfg.h"

/* con-consoled with argv in a child, its stdout and stderr in out: the exit code. */
static int run(const char *d, char *out, size_t outlen, char **argv)
{
	char path[4096];
	snprintf(path, sizeof path, "%s/.out", d);
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		int e = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (e < 0)
			_exit(99);
		dup2(e, 1);
		dup2(e, 2);
		close(e);
		int argc = 0;
		while (argv[argc] != NULL)
			argc++;
		int rc = con_consoled_main(argc, argv);
		fflush(NULL);
		_exit(rc);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	char *e = slurp(path, NULL);
	snprintf(out, outlen, "%s", e ? e : "");
	free(e);
	unlink(path);
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

static char *lines_of(const struct cryptocfg *c)
{
	struct buf b = {0};
	cryptocfg_sshd_lines(&b, c);
	char *s = strdup(buf_str(&b));
	buf_free(&b);
	return s;
}

/* sshd-lines-match-go: each crypto.json of the fixture through crypto-sshd (the program
 * itself): Go's SSHDLines of it, or for a file Load refuses the defaults' lines and Go's
 * message on standard error with Load's text; exit 0 either way. What Save writes of a choice
 * loaded is Go's too. */
TEST(sshd_lines_match_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[2048], file[2100], out[2100], msg[8192];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(file, sizeof file, "%s/crypto.json", state);
	snprintf(out, sizeof out, "%s/sshd-crypto.conf", d);
	REQUIRE(mkdir(state, 0700) == 0);
	struct cryptocfg def;
	cryptocfg_default(&def);
	char *deflines = lines_of(&def);
	FILE *fx = fopen(fixture("crypto.txt"), "r");
	REQUIRE(fx != NULL);
	static char line[100000];
	int n = 0;
	while (fgets(line, sizeof line, fx) != NULL) {
		if (strncmp(line, "sshd ", 5) != 0)
			continue;
		line[strcspn(line, "\n")] = '\0';
		char *f[5] = {0};
		int nf = 0;
		for (char *save = NULL, *t = strtok_r(line, " ", &save); t != NULL && nf < 5;
		     t = strtok_r(NULL, " ", &save))
			f[nf++] = t;
		REQUIRE(nf >= 4);
		unlink(file);
		size_t flen = 0;
		char *content = strcmp(f[1], "-") == 0 ? NULL : unhex_alloc(f[1], &flen);
		if (content != NULL)
			put(file, content, flen, 0600);
		char *argv[] = {"con-consoled", "-state", state, "crypto-sshd", out, NULL};
		int rc = run(d, msg, sizeof msg, argv);
		CHECK_INT(rc, 0);
		char *got = slurp(out, NULL);
		char *want = unhex_alloc(f[3], NULL);
		REQUIRE(got != NULL && want != NULL);
		if (strcmp(f[2], "ok") == 0) {
			CHECK_STR(got, want);
			CHECK_STR(msg, "");
			if (nf == 5 && strcmp(f[4], "-") != 0) { /* Save of what was loaded */
				struct cryptocfg c;
				char err[2048];
				REQUIRE(cryptocfg_load(file, &c, err, sizeof err) == 0);
				REQUIRE(cryptocfg_save(file, &c, err, sizeof err) == 0);
				char *saved = unhex_alloc(f[4], NULL);
				CHECK(same_bytes(file, saved, strlen(saved), "Save's"));
				free(saved);
			}
		} else {
			CHECK_STR(got, deflines);
			char expect[8192];
			char *masked = want; /* STATE/crypto.json in Go's text */
			snprintf(expect, sizeof expect, "the crypto settings are damaged (%s/%s): SSH gets the defaults\n",
				 state, masked + strlen("STATE/"));
			CHECK(strncmp(want, "STATE/", 6) == 0);
			CHECK_STR(msg, expect);
		}
		struct stat st;
		CHECK(stat(out, &st) == 0 && (st.st_mode & 0777) == 0644);
		free(got);
		free(want);
		free(content);
		n++;
	}
	fclose(fx);
	CHECK(n >= 10);
	CHECK_INT(nfiles(d), 2); /* the state and the lines: no temporary file left */
	free(deflines);
}

static char *fragment(const struct cryptocfg *c)
{
	struct buf b = {0};
	cryptocfg_lighttpd(&b, c);
	char *s = strdup(buf_str(&b));
	buf_free(&b);
	return s;
}

static const char *const header =
	"# The web UI's TLS, from the crypto settings (crypto.json): made by con-consoled\n"
	"# crypto-lighttpd; lighttpd.conf includes it after its own defaults, which it\n"
	"# replaces.\n"
	"ssl.openssl.ssl-conf-cmd := (\n";

/* lighttpd-fragment: TLS 1.3 alone: MinProtocol TLSv1.3, no CipherString; with tls12:
 * TLSv1.2 and the ECDHE AES-GCM suites; the groups in OpenSSL's names in the catalogue's order
 * whatever the order given; never ChaCha20. */
TEST(lighttpd_fragment)
{
	struct cryptocfg c;
	cryptocfg_default(&c);
	char *f = fragment(&c);
	char want[4096];
	snprintf(want, sizeof want, "%s"
		 "    \"MinProtocol\" => \"TLSv1.3\",\n"
		 "    \"Ciphersuites\" => \"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256\",\n"
		 "    \"Options\" => \"ServerPreference\",\n"
		 "    \"Groups\" => \"SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:secp384r1:prime256v1:secp521r1\",\n"
		 ")\n", header);
	CHECK_STR(f, want);
	CHECK(strstr(f, "CipherString") == NULL);
	free(f);

	const char *names[] = {"P-521", "X25519MLKEM768", "P-256"};
	const char *tls[] = {"AES-128-GCM", "AES-256-GCM"};
	const char *kex[] = {"curve25519-sha256"}, *ci[] = {"aes256-ctr"}, *mac[] = {"umac-128-etm@openssh.com"};
	struct cryptocfg_in in = {.tls12 = true, .names = {names, tls, kex, ci, mac}, .n = {3, 2, 1, 1, 1}};
	char err[512];
	REQUIRE(cryptocfg_validate(&in, &c, err, sizeof err) == 0);
	f = fragment(&c);
	snprintf(want, sizeof want, "%s"
		 "    \"MinProtocol\" => \"TLSv1.2\",\n"
		 "    \"Ciphersuites\" => \"TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256\",\n"
		 "    \"CipherString\" => \"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
		 "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256\",\n"
		 "    \"Options\" => \"ServerPreference\",\n"
		 "    \"Groups\" => \"X25519MLKEM768:prime256v1:secp521r1\",\n"
		 ")\n", header);
	CHECK_STR(f, want);
	/* never ChaCha20, in any output */
	struct buf all = {0};
	buf_adds(&all, f);
	cryptocfg_catalog_json(&all);
	cryptocfg_sshd_lines(&all, &c);
	cryptocfg_json(&all, &c);
	CHECK(strcasestr(buf_str(&all), "chacha") == NULL);
	buf_free(&all);
	free(f);
}

/* A cipher turned off is in no line of the fragment, on TLS 1.3 alone and with TLS 1.2. */
TEST(lighttpd_ciphers)
{
	const char *g[] = {"P-384"}, *kex[] = {"curve25519-sha256"}, *ci[] = {"aes256-ctr"};
	const char *mac[] = {"umac-128-etm@openssh.com"};
	const struct {
		const char *cipher, *s13, *s12, *off;
	} t[] = {
		{"AES-256-GCM", "\"TLS_AES_256_GCM_SHA384\"",
		 "\"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\"", "128"},
		{"AES-128-GCM", "\"TLS_AES_128_GCM_SHA256\"",
		 "\"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256\"", "AES_256"},
	};
	for (int i = 0; i < 4; i++) {
		const char *tls[] = {t[i / 2].cipher};
		struct cryptocfg_in in = {.tls12 = i % 2 == 1, .names = {g, tls, kex, ci, mac},
					  .n = {1, 1, 1, 1, 1}};
		struct cryptocfg c;
		char err[512], want[1024], s12[256] = "";
		REQUIRE(cryptocfg_validate(&in, &c, err, sizeof err) == 0);
		if (in.tls12)
			snprintf(s12, sizeof s12, "    \"CipherString\" => %s,\n", t[i / 2].s12);
		snprintf(want, sizeof want, "%s    \"MinProtocol\" => \"%s\",\n    \"Ciphersuites\" => %s,\n%s"
			 "    \"Options\" => \"ServerPreference\",\n"
			 "    \"Groups\" => \"secp384r1\",\n)\n", header, in.tls12 ? "TLSv1.2" : "TLSv1.3",
			 t[i / 2].s13, s12);
		char *f = fragment(&c);
		CHECK_STR(f, want);
		CHECK(strstr(f + strlen(header), t[i / 2].off) == NULL);
		free(f);
	}
}

/* crypto-lighttpd OUT: the fragment of the choice kept, 0644, whole; damaged settings: the
 * defaults' fragment and why, exit 0; an OUT that cannot be written: exit 1, Go's open text. */
TEST(crypto_lighttpd_command)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[2048], file[2100], out[2100], msg[8192];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(file, sizeof file, "%s/crypto.json", state);
	snprintf(out, sizeof out, "%s/crypto.conf", d);
	REQUIRE(mkdir(state, 0700) == 0);
	char *argv[] = {"con-consoled", "-state", state, "crypto-lighttpd", out, NULL};
	struct cryptocfg def;
	cryptocfg_default(&def);
	char *deffrag = fragment(&def);
	CHECK_INT(run(d, msg, sizeof msg, argv), 0);
	CHECK_STR(msg, "");
	CHECK(same_bytes(out, deffrag, strlen(deffrag), "the defaults' fragment"));
	struct stat st;
	CHECK(stat(out, &st) == 0 && (st.st_mode & 0777) == 0644);
	const char *pq = "{\"tls12\":true,\"tls_groups\":[\"X25519MLKEM768\",\"SecP384r1MLKEM1024\"],"
			 "\"ssh_kex\":[\"mlkem768x25519-sha256\"],\"ssh_ciphers\":[\"aes256-ctr\"],"
			 "\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	put(file, pq, strlen(pq), 0600);
	CHECK_INT(run(d, msg, sizeof msg, argv), 0);
	char *got = slurp(out, NULL);
	CHECK(got != NULL && strstr(got, "\"Groups\" => \"SecP384r1MLKEM1024:X25519MLKEM768\",\n") != NULL);
	CHECK(got != NULL && strstr(got, "\"MinProtocol\" => \"TLSv1.2\",\n") != NULL);
	free(got);
	put(file, "{damaged", 8, 0600);
	CHECK_INT(run(d, msg, sizeof msg, argv), 0);
	char want[4096];
	snprintf(want, sizeof want, "the crypto settings are damaged (%s: invalid character 'd' looking for beginning of object key string): the web UI gets the defaults\n", file);
	CHECK_STR(msg, want);
	CHECK(same_bytes(out, deffrag, strlen(deffrag), "the defaults' fragment"));
	/* a file that cannot be read says nothing of the choice: exit 1, OUT stays as it was
	 * (the defaults would offer AES-128 again) */
	unlink(file);
	const char *strong = "{\"tls_groups\":[\"P-384\"],\"tls_ciphers\":[\"AES-256-GCM\"],\"ssh_kex\":[\"curve25519-sha256\"],"
			     "\"ssh_ciphers\":[\"aes256-ctr\"],\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	put(file, strong, strlen(strong), 0600);
	CHECK_INT(run(d, msg, sizeof msg, argv), 0);
	got = slurp(out, NULL);
	REQUIRE(got != NULL && strstr(got, "AES_128") == NULL);
	unlink(file);
	REQUIRE(mkdir(file, 0700) == 0);
	CHECK_INT(run(d, msg, sizeof msg, argv), 1);
	CHECK(strstr(msg, "is not a plain file\n") != NULL && strstr(msg, "defaults") == NULL);
	CHECK(same_bytes(out, got, strlen(got), "the fragment before"));
	rmdir(file);
	if (geteuid() != 0) {
		put(file, strong, strlen(strong), 0600);
		REQUIRE(chmod(file, 0) == 0);
		CHECK_INT(run(d, msg, sizeof msg, argv), 1);
		CHECK(same_bytes(out, got, strlen(got), "the fragment before"));
		unlink(file);
	}
	free(got);
	/* longer than any choice: damaged */
	char *big = calloc(1, (1 << 20) + 65536);
	REQUIRE(big != NULL);
	memset(big, ' ', (1 << 20) + 65536);
	put(file, big, (1 << 20) + 65536, 0600);
	free(big);
	CHECK_INT(run(d, msg, sizeof msg, argv), 0);
	CHECK(strncmp(msg, "the crypto settings are damaged (", 33) == 0);
	CHECK(same_bytes(out, deffrag, strlen(deffrag), "the defaults' fragment"));
	unlink(file);
	char bad[2200];
	snprintf(bad, sizeof bad, "%s/none/crypto.conf", d);
	char *argv2[] = {"con-consoled", "-state", state, "crypto-lighttpd", bad, NULL};
	CHECK_INT(run(d, msg, sizeof msg, argv2), 1);
	snprintf(want, sizeof want, "con-consoled: open %s/none/.lighttpd-crypto-", d);
	if (!CHECK(strncmp(msg, want, strlen(want)) == 0))
		fprintf(stderr, "  got %s", msg);
	CHECK(strstr(msg, ": no such file or directory\n") != NULL);
	free(deffrag);
}

/* This browser as lighttpd's header tells it, and whether it could connect again (Go's
 * TestTakes, the same cases). */
TEST(client_takes)
{
#define G13 "X25519MLKEM768,secp256r1,secp384r1"
#define S13 "TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256," \
	    "ECDHE-ECDSA-AES128-GCM-SHA256,ECDHE-RSA-AES128-GCM-SHA256,ECDHE-ECDSA-AES256-GCM-SHA384"
#define PQ1024 1u
#define X25519PQ 4u
#define P384 8u
#define P256 16u
#define P521 32u
	const struct {
		const char *header;
		bool tls12;
		unsigned g, c;       /* the choice */
		unsigned has_g, has_c; /* the browser */
		bool want;
	} t[] = {
		{"TLSv1.3 X25519MLKEM768 TLS_AES_256_GCM_SHA384 " G13 " " S13, false, PQ1024 | P384, 1, X25519PQ | P384 | P256, 3, true},
		{"TLSv1.3 X25519MLKEM768 TLS_AES_256_GCM_SHA384 - -", false, PQ1024 | P384, 1, X25519PQ, 1, false},
		{"TLSv1.3 X25519MLKEM768 TLS_AES_256_GCM_SHA384 " G13 " " S13, false, PQ1024 | P521, 3, X25519PQ | P384 | P256, 3, false},
		{"TLSv1.3 prime256v1 TLS_AES_256_GCM_SHA384 " G13 " " S13, false, P256, 2, X25519PQ | P384 | P256, 3, true},
		{"TLSv1.3 secp256r1 TLS_AES_128_GCM_SHA256 secp256r1 TLS_AES_128_GCM_SHA256,ECDHE-ECDSA-AES256-GCM-SHA384", false, P256, 1, P256, 2, false},
		{"TLSv1.2 secp256r1 ECDHE-ECDSA-AES256-GCM-SHA384 " G13 " " S13, false, P256, 3, P384 | P256, 3, false},
		{"TLSv1.2 secp256r1 ECDHE-ECDSA-AES256-GCM-SHA384 " G13 " " S13, true, P384, 2, P384 | P256, 3, true},
		{"TLSv1.2 secp256r1 ECDHE-ECDSA-AES256-GCM-SHA384 " G13 " " S13, true, X25519PQ, 3, P384 | P256, 3, false},
		{"TLSv1.2 secp256r1 ECDHE-ECDSA-AES256-GCM-SHA384 - ECDHE-RSA-AES128-GCM-SHA256", true, P256, 2, P256, 1, false},
		{"TLSv1.3 x25519 TLS_CHACHA20_POLY1305_SHA256 - -", false, 63, 3, 0, 0, false},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		struct cryptocfg c = {.tls12 = t[i].tls12};
		struct cryptocfg_client who;
		c.set[CRYPTO_GROUPS] = t[i].g;
		c.set[CRYPTO_TLS_CIPHERS] = t[i].c;
		CHECK_INT(cryptocfg_client_of(t[i].header, &who), 0);
		if (!CHECK(who.groups == t[i].has_g && who.ciphers == t[i].has_c &&
			   cryptocfg_takes(&c, &who) == t[i].want))
			fprintf(stderr, "  case %zu: groups %#x, ciphers %#x\n", i, who.groups, who.ciphers);
	}
	const char *bad[] = {NULL, "", "-", "TLSv1.3", "TLSv1.3 a b c", "TLSv1.3 a b c d e", "TLSv1.1 a b c d", "SSLv3 a b c d"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		struct cryptocfg_client who;
		CHECK_INT(cryptocfg_client_of(bad[i], &who), -1);
	}
}

/* con-crypto: Go's show, for the choice kept and the defaults; default keeps the defaults;
 * a damaged file: show says so, default mends it. */
TEST(crypto_command)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[2048], file[2100], msg[8192], err[512];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(file, sizeof file, "%s/crypto.json", state);
	REQUIRE(mkdir(state, 0700) == 0);
	char *show[] = {"con-consoled", "-state", state, "crypto", "show", NULL};
	char *def[] = {"con-consoled", "-state", state, "crypto", "default", NULL};
	char *bare[] = {"con-consoled", "-state", state, "crypto", NULL};
	const char *defaults =
		"web UI: TLS 1.3; groups: SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768, P-384, P-256, P-521; ciphers: AES-256-GCM, AES-128-GCM\n"
		"SSH key exchange: mlkem768x25519-sha256, curve25519-sha256\nSSH ciphers: aes256-ctr\n"
		"SSH MACs: hmac-sha2-256-etm@openssh.com\npost-quantum only: no\n";
	CHECK_INT(run(d, msg, sizeof msg, show), 0);
	CHECK_STR(msg, defaults);
	const char *pq = "{\"tls12\":true,\"tls_groups\":[\"SecP384r1MLKEM1024\"],\"tls_ciphers\":[\"AES-256-GCM\"],"
			 "\"ssh_kex\":[\"mlkem768x25519-sha256\"],\"ssh_ciphers\":[\"aes256-ctr\"],"
			 "\"ssh_macs\":[\"hmac-sha2-256-etm@openssh.com\"]}";
	put(file, pq, strlen(pq), 0600);
	CHECK_INT(run(d, msg, sizeof msg, show), 0);
	CHECK_STR(msg, "web UI: TLS 1.2 and 1.3; groups: SecP384r1MLKEM1024; ciphers: AES-256-GCM\n"
		       "SSH key exchange: mlkem768x25519-sha256\nSSH ciphers: aes256-ctr\n"
		       "SSH MACs: hmac-sha2-256-etm@openssh.com\npost-quantum only: yes\n");
	CHECK_INT(run(d, msg, sizeof msg, bare), 1);
	CHECK_STR(msg, "con-crypto: usage: con-crypto show|default\n");
	put(file, "{damaged", 8, 0600);
	CHECK_INT(run(d, msg, sizeof msg, show), 1);
	CHECK_INT(run(d, msg, sizeof msg, def), 0);
	CHECK_STR(msg, "the defaults are back: the web UI and SSH take them within a few seconds\n");
	struct cryptocfg c, want;
	cryptocfg_default(&want);
	struct stat st;
	CHECK(cryptocfg_load(file, &c, err, sizeof err) == 0 && memcmp(&c, &want, sizeof c) == 0);
	CHECK(stat(file, &st) == 0 && (st.st_mode & 0777) == 0600);
	/* no room for a new file: the one there goes, which means the defaults too */
	put(file, pq, strlen(pq), 0600);
	struct rlimit was, none = {0, 0};
	REQUIRE(getrlimit(RLIMIT_FSIZE, &was) == 0);
	none.rlim_max = was.rlim_max;
	signal(SIGXFSZ, SIG_IGN);
	FILE *m = fmemopen(msg, sizeof msg, "w");
	REQUIRE(m != NULL && setrlimit(RLIMIT_FSIZE, &none) == 0);
	char *word[] = {"default"};
	int rc = cryptocfg_command(state, 1, word, m, m, err, sizeof err);
	setrlimit(RLIMIT_FSIZE, &was);
	signal(SIGXFSZ, SIG_DFL);
	fclose(m);
	CHECK_INT(rc, 0);
	CHECK(strstr(msg, ": the choice's file is removed instead\nthe defaults are back:") != NULL);
	CHECK(lstat(file, &st) != 0 && errno == ENOENT);
	/* no state at all: an error */
	char none_there[2100];
	snprintf(none_there, sizeof none_there, "%s/none", d);
	CHECK_INT(cryptocfg_command(none_there, 1, word, stdout, stderr, err, sizeof err), -1);
}

/* Validate's texts: each list's first problem, joined by a newline, in Go's order. */
TEST(validate_joined)
{
	const char *g[] = {"P-256", "x", "x"}, *k[] = {"curve25519-sha256", "curve25519-sha256"};
	const char *c[] = {"chacha20-poly1305@openssh.com"};
	struct cryptocfg_in in = {.names = {g, NULL, k, c, NULL}, .n = {3, 0, 2, 1, 0}};
	struct cryptocfg out;
	char err[1024];
	CHECK_INT(cryptocfg_validate(&in, &out, err, sizeof err), -1);
	CHECK_STR(err, "TLS groups: \"x\" is not one the unit offers\n"
		       "TLS ciphers: at least one is needed\n"
		       "SSH key exchange: \"curve25519-sha256\" is there twice\n"
		       "SSH ciphers: \"chacha20-poly1305@openssh.com\" is not one the unit offers\n"
		       "SSH MACs: at least one is needed");
}

/* Go's Live: the file looked at again at most every every_ms (by its mtime and size); a
 * file that does not load keeps the last good choice; Set puts a choice in force at once. */
TEST(live_reread)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char path[2100], err[512];
	snprintf(path, sizeof path, "%s/crypto.json", d);
	struct cryptocfg_live l = {.every_ms = 600000}; /* first more than any slow disk takes */
	struct cryptocfg c, def;
	cryptocfg_default(&def);
	cryptocfg_live_get(&l, path, &c);
	CHECK(memcmp(&c, &def, sizeof c) == 0);
	const char *g[] = {"P-384"}, *k[] = {"curve25519-sha256"}, *ci[] = {"aes128-ctr"};
	const char *m[] = {"umac-128-etm@openssh.com"}, *tls[] = {"AES-256-GCM"};
	struct cryptocfg_in in = {.names = {g, tls, k, ci, m}, .n = {1, 1, 1, 1, 1}};
	struct cryptocfg one;
	REQUIRE(cryptocfg_validate(&in, &one, err, sizeof err) == 0);
	REQUIRE(cryptocfg_save(path, &one, err, sizeof err) == 0);
	cryptocfg_live_get(&l, path, &c);
	CHECK(memcmp(&c, &def, sizeof c) == 0); /* within every_ms: not looked at */
	l.every_ms = 200;
	usleep(250000);
	cryptocfg_live_get(&l, path, &c);
	CHECK(memcmp(&c, &one, sizeof c) == 0);
	put(path, "{damaged", 8, 0600);
	usleep(250000);
	cryptocfg_live_get(&l, path, &c);
	CHECK(memcmp(&c, &one, sizeof c) == 0); /* the last good */
	REQUIRE(cryptocfg_live_set(&l, path, &def, err, sizeof err) == 0);
	cryptocfg_live_get(&l, path, &c);
	CHECK(memcmp(&c, &def, sizeof c) == 0);
	unlink(path);
	usleep(250000);
	cryptocfg_live_get(&l, path, &c); /* gone: the defaults */
	CHECK(memcmp(&c, &def, sizeof c) == 0);
	/* a file not read at the first look: the defaults, and looked at again */
	unlink(path);
	REQUIRE(mkdir(path, 0700) == 0);
	struct cryptocfg_live l3 = {.every_ms = -1};
	cryptocfg_live_get(&l3, path, &c);
	CHECK(memcmp(&c, &def, sizeof c) == 0);
	CHECK(l3.stamp_ok == false);
	rmdir(path);
	/* a damaged file at the first look: the defaults (Go's NewLive) */
	put(path, "[]", 2, 0600);
	struct cryptocfg_live l2 = {0};
	cryptocfg_live_get(&l2, path, &c);
	CHECK(memcmp(&c, &def, sizeof c) == 0);
	CHECK_INT(l2.every_ms, 0); /* 0: CRYPTOCFG_EVERY_MS */
}

/* R3's test of a choice: a group the browsers offer. */
TEST(browsers)
{
	const char *k[] = {"curve25519-sha256"}, *ci[] = {"aes256-ctr"};
	const char *m[] = {"hmac-sha2-256-etm@openssh.com"}, *tls[] = {"AES-256-GCM"};
	const struct {
		const char *g[3];
		int n;
		bool ok;
	} cases[] = {
		{{"X25519MLKEM768"}, 1, true},	{{"P-384"}, 1, true},
		{{"P-256"}, 1, true},		{{"SecP384r1MLKEM1024", "SecP256r1MLKEM768", "P-521"}, 3, false},
		{{"SecP384r1MLKEM1024"}, 1, false},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct cryptocfg_in in = {.names = {cases[i].g, tls, k, ci, m}, .n = {cases[i].n, 1, 1, 1, 1}};
		struct cryptocfg c;
		char err[256];
		REQUIRE(cryptocfg_validate(&in, &c, err, sizeof err) == 0);
		CHECK(cryptocfg_browsers(&c) == cases[i].ok);
	}
}

/* The defaults' fragment says what lighttpd.conf's own settings say (in force until the
 * first fragment is there): console-sync does not start lighttpd again for the defaults. */
TEST(fragment_defaults_are_lighttpd_conf)
{
	const char *conf = getenv("T_LIGHTTPD_CONF");
	if (conf == NULL || *conf == '\0')
		conf = "../br-external/board/opengear-im42xx/rootfs-overlay/etc/lighttpd/lighttpd.conf";
	char *c = slurp(conf, NULL);
	REQUIRE(c != NULL);
	const char *start = strstr(c, "ssl.openssl.ssl-conf-cmd = (\n");
	REQUIRE(start != NULL);
	start += strlen("ssl.openssl.ssl-conf-cmd = (\n");
	const char *end = strstr(start, ")\n");
	REQUIRE(end != NULL);
	struct cryptocfg def;
	cryptocfg_default(&def);
	char *f = fragment(&def);
	const char *fs = strstr(f, ":= (\n");
	REQUIRE(fs != NULL);
	fs += strlen(":= (\n");
	char want[2048], got[2048];
	snprintf(want, sizeof want, "%.*s", (int)(end - start), start);
	snprintf(got, sizeof got, "%.*s", (int)(strstr(fs, ")\n") - fs), fs);
	/* the same lines, in any order */
	for (char *save = NULL, *l = strtok_r(got, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save))
		if (!CHECK(strstr(want, l) != NULL))
			fprintf(stderr, "  lighttpd.conf lacks %s\n", l);
	CHECK_INT(strlen(want), strlen(fs) - strlen(strstr(fs, ")\n")));
	CHECK(strstr(c, "\ninclude \"/run/con-ng/tls/crypto.con[f]\"\n") > strstr(c, "ssl.openssl.ssl-conf-cmd = ("));
	free(f);
	free(c);
}
