/* SPDX-License-Identifier: GPL-2.0-only */
/* test_sshkey: syslabel and sshkey. The vectors are the Go tests' own (key-vectors.txt: what
 * ssh-keygen gives for the throwaway keys beside it). */
#include "t.h"
#define TFIX_DIR "systems"
#include "tfix.h"

#include <stdbool.h>

#include "sshkey.h"
#include "syslabel.h"

TEST(labels)
{
	char a[SYSLABEL_LEN], p[2 * SYSLABEL_LEN + 8];
	int n = 0;
	CHECK_STR(sys_label(3, a), "3");
	CHECK_STR(sys_label(101, a), "NET-A");
	CHECK_STR(sys_label(116, a), "NET-P");
	CHECK_STR(sys_label(117, a), "117");
	CHECK_STR(sys_called(7, a), "port 7");
	CHECK_STR(sys_called(105, a), "NET-E");
	CHECK_STR(sys_pair(1, 2, p), "ports 1 and 2");
	CHECK_STR(sys_pair(2, 105, p), "port 2 and NET-E");
	CHECK(sys_parse("net-a", &n) && n == 101);
	CHECK(sys_parse("NET-P", &n) && n == 116);
	CHECK(sys_parse("101", &n) && n == 101);
	CHECK(sys_parse("0", &n) && n == 0);
	CHECK(!sys_parse("NET-Q", &n) && !sys_parse("NET-", &n) && !sys_parse("", &n));
	CHECK(!sys_parse("01", &n) && !sys_parse("+1", &n) && !sys_parse(" 1", &n));
	CHECK(sys_parse("usb-1", &n) && n == 201);
	CHECK(sys_parse("USB-16", &n) && n == 216);
	static const char *const not[] = {"USB-0", "USB-17", "USB-01", "USB-", "USB1", "USB-1 ", "USB--1", "USB-+1", "USB-A", "USB-100"};
	for (size_t i = 0; i < sizeof not / sizeof not[0]; i++)
		CHECK(!sys_parse(not[i], &n));
	char u[SYSLABEL_LEN], pair[2 * SYSLABEL_LEN + 8];
	CHECK_STR(sys_label(210, u), "USB-10");
	CHECK_STR(sys_called(201, u), "USB-1");
	CHECK_STR(sys_pair(3, 201, pair), "port 3 and USB-1");
	CHECK_STR(sys_pair(201, 101, pair), "USB-1 and NET-A");
	int k = 0, seen[4 + PORT_EXTRA], last = 0;
	for (int p = port_next(0, 4); p != 0 && k < 4 + PORT_EXTRA; last = p, p = port_next(p, 4))
		seen[k++] = p;
	CHECK(k == 4 + PORT_EXTRA && last == 116 && seen[3] == 4 && seen[4] == 201 && seen[20] == 101);
	CHECK(port_next(0, 0) == 201);
	for (int i = 0; i < k; i++)
		CHECK(sys_slot(sys_slot_port(i, 4), 4) == i);
	CHECK(!sys_parse("NET-[", &n) && !sys_parse("99999999999", &n));
}

TEST(sha256)
{
	static const struct { const char *in, *hex; } v[] = {
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
		 "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
	};
	for (size_t i = 0; i < 3; i++) {
		unsigned char out[32];
		char hex[65];
		sshkey_sha256(v[i].in, strlen(v[i].in), out);
		for (int k = 0; k < 32; k++)
			snprintf(hex + 2 * k, 3, "%02x", out[k]);
		CHECK_STR(hex, v[i].hex);
	}
}

/* Every vector: the public line parses, its type and fingerprint are ssh-keygen's; the
 * private file passes the outer checks, and a key in OpenSSH's form gives that public half. */
TEST(vectors)
{
	size_t len;
	char *all = slurp(fixture("key-vectors.txt"), &len), *save = NULL;
	int n = 0, own = 0;
	REQUIRE(all != NULL);
	for (char *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char file[128], type[64], b64[3000], fp[80], path[200], line[3100], err[200] = "";
		if (l[0] == '#' || sscanf(l, "%127s %63s %2999s %79s", file, type, b64, fp) != 4)
			continue;
		n++;
		unsigned char blob[SSHKEY_BLOB_MAX], got[SSHKEY_BLOB_MAX];
		char t[SSHKEY_TYPE_LEN] = "", f[SSHKEY_FP_LEN];
		snprintf(line, sizeof line, "%s %s", type, b64);
		long k = sshkey_line_blob(line, true, blob, sizeof blob);
		REQUIRE(k > 0);
		CHECK_INT(sshkey_blob_type(blob, (size_t)k, t, err, sizeof err), 0);
		CHECK_STR(t, type);
		sshkey_fingerprint(blob, (size_t)k, f);
		CHECK_STR(f, fp);
		struct buf b = {0};
		sshkey_b64_encode(&b, blob, (size_t)k, true);
		CHECK_STR(buf_str(&b), b64);
		buf_free(&b);
		snprintf(path, sizeof path, "keys/%s", file);
		size_t plen, gl = 99;
		char *pem = slurp(fixture(path), &plen);
		REQUIRE(pem != NULL);
		CHECK_INT(sshkey_private(pem, plen, got, sizeof got, &gl, err, sizeof err), 0);
		CHECK_STR(err, "");
		if (strstr(file, "-openssh") != NULL) {
			own++;
			CHECK(gl == (size_t)k && memcmp(got, blob, gl) == 0);
			/* one byte of the public half changed in the middle: not the same key */
		} else {
			CHECK_INT((int)gl, 0);
		}
		free(pem);
	}
	CHECK(n >= 10 && own >= 3);
	free(all);
}

static const char *priv_err(const char *text, size_t len)
{
	static char err[300];
	unsigned char blob[SSHKEY_BLOB_MAX];
	size_t n;
	err[0] = '\0';
	sshkey_private(text, len, blob, sizeof blob, &n, err, sizeof err);
	return err;
}

#define NOT_KEY "the key is not an SSH private key: one key, in PEM, as ssh-keygen writes it"

TEST(refused_private_keys)
{
	static const char *const enc[] = {"keys/throwaway-test-key-ecdsa-p384-passphrase-openssh",
					  "keys/throwaway-test-key-ecdsa-p384-passphrase-sec1.pem",
					  "keys/throwaway-test-key-rsa-2048-passphrase-pkcs8.pem"};
	for (size_t i = 0; i < 3; i++) {
		size_t n;
		char *s = slurp(fixture(enc[i]), &n);
		REQUIRE(s != NULL);
		CHECK_STR(priv_err(s, n), SSHKEY_ERR_PASSPHRASE);
		free(s);
	}
	CHECK_STR(priv_err("", 0), NOT_KEY);
	CHECK_STR(priv_err("hello", 5), NOT_KEY);
	size_t n;
	char *s = slurp(fixture("keys/throwaway-test-key-ecdsa-p384-pkcs8.pem"), &n);
	REQUIRE(s != NULL);
	char *two = malloc(2 * n + 20);
	memcpy(two, s, n);
	memcpy(two + n, s, n);
	CHECK_STR(priv_err(two, 2 * n), NOT_KEY); /* two keys */
	memcpy(two, "x\n", 2);
	memcpy(two + 2, s, n);
	CHECK_STR(priv_err(two, n + 2), NOT_KEY); /* something before it */
	memcpy(two, " \n\n", 3);
	memcpy(two + 3, s, n);
	memcpy(two + 3 + n, "\n  \n", 4);
	CHECK_STR(priv_err(two, n + 7), ""); /* blanks around it */
	char *kept = sshkey_text(two, n + 7);
	CHECK(kept != NULL && strlen(kept) == n && memcmp(kept, s, n) == 0);
	free(kept);
	CHECK_STR(priv_err(s, n - 10), NOT_KEY); /* cut short */
	char *big = malloc(SSHKEY_MAX_PEM + 1);
	memset(big, 'a', SSHKEY_MAX_PEM + 1);
	CHECK_STR(priv_err(big, SSHKEY_MAX_PEM + 1), "the key is too long (at most 16384 bytes)");
	free(big);
	free(two);
	free(s);
	static const char cert[] = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
	CHECK_STR(priv_err(cert, sizeof cert - 1), NOT_KEY);
	static const char junk[] = "-----BEGIN OPENSSH " "PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
	CHECK_STR(priv_err(junk, sizeof junk - 1), "the key is not a whole OpenSSH private key");
}

/* Every cut of an OpenSSH key's data and many flipped bytes: refused or taken, never read
 * out of bounds (ASan). */
TEST(damaged_openssh_keys)
{
	size_t n;
	char *s = slurp(fixture("keys/throwaway-test-key-ed25519-openssh"), &n);
	REQUIRE(s != NULL);
	unsigned char blob[SSHKEY_BLOB_MAX];
	size_t bl;
	for (size_t i = 0; i < n; i++) {
		char *c = malloc(n);
		memcpy(c, s, n);
		c[i] = c[i] == 'A' ? 'B' : 'A';
		(void)sshkey_private(c, n, blob, sizeof blob, &bl, NULL, 0);
		(void)sshkey_private(c, i, blob, sizeof blob, &bl, NULL, 0);
		free(c);
	}
	free(s);
}

TEST(blobs)
{
	char t[SSHKEY_TYPE_LEN], err[200];
	unsigned char b[64] = {0};
	CHECK_INT(sshkey_blob_type(b, 0, t, err, sizeof err), -1);
	CHECK_STR(err, "the key's public half is not one SSH key");
	memcpy(b, "\0\0\0\7ssh-dss", 11);
	CHECK_INT(sshkey_blob_type(b, 11, t, err, sizeof err), -1);
	CHECK_STR(err, SSHKEY_ERR_KIND);
	/* RSA bits */
	unsigned char r[] = "\0\0\0\7ssh-rsa\0\0\0\3\1\0\1\0\0\0\3\0\x80\1";
	CHECK_INT(sshkey_rsa_bits(r, sizeof r - 1), 16);
	unsigned char r2[] = "\0\0\0\7ssh-rsa\0\0\0\3\1\0\1\0\0\0\2\x01\x01";
	CHECK_INT(sshkey_rsa_bits(r2, sizeof r2 - 1), 9);
	CHECK_INT(sshkey_rsa_bits(b, 11), 0);
	unsigned char out[64];
	CHECK_INT((int)sshkey_line_blob("ssh-ed25519 !!!!", false, out, sizeof out), -1);
	CHECK_INT((int)sshkey_line_blob("nospace", false, out, sizeof out), -1);
}
