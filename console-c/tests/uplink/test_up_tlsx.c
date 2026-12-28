/* SPDX-License-Identifier: GPL-2.0-only */
/* tlsx: certificates, keys and signatures made by the Go code, with Go's verdicts
 * (fixtures/mship: certs.txt, issued.txt, dbs.txt, pki/). Where the X.509 library itself
 * speaks, Go's text is compared up to its own words in brackets. */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include "lnk.h"
#include "tlsx.h"

static X509 *cert(const char *name)
{
	char p[100], err[200] = "";
	snprintf(p, sizeof p, "pki/%s.pem", name);
	size_t n;
	char *pem = slurp(fixture(p), &n);
	X509 *c = pem != NULL ? tlsx_cert_read(pem, n, err, sizeof err) : NULL;
	if (!CHECK(c != NULL))
		fprintf(stderr, "  %s: %s\n", name, err);
	free(pem);
	return c;
}

static int fields(char *l, char **f, int max)
{
	int n = 0;
	for (char *p = l; p != NULL && n < max; n++) {
		f[n] = p;
		p = strchr(p, '\t');
		if (p != NULL)
			*p++ = '\0';
	}
	return n;
}

static void cut(char *s)
{
	char *p = strstr(s, " (possibly because");
	if (p != NULL)
		*p = '\0';
}

TEST(mothership_as_go)
{
	char *all = slurp(fixture("certs.txt"), NULL);
	REQUIRE(all != NULL);
	int n = 0;
	for (char *save, *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *f[6], id[TLSX_ID_MAX], err[600], got[620];
		REQUIRE(fields(l, f, 6) == 6);
		X509 *leaf = cert(f[0]), *ca = cert(f[1]);
		int rc = tlsx_check(leaf, ca, f[2], f[3], atoi(f[4]), id, err, sizeof err);
		snprintf(got, sizeof got, rc == 0 ? "ok %s" : "err %s", rc == 0 ? id : err);
		cut(f[5]);
		if (!CHECK_STR(got, f[5]))
			fprintf(stderr, "  %s for %s\n", f[0], f[2]);
		X509_free(leaf);
		X509_free(ca);
		n++;
	}
	CHECK_INT(n, 17);
	free(all);
}

TEST(issued_as_go)
{
	size_t kn;
	char err[600], *pem = slurp(fixture("pki/unit-key.pem"), &kn);
	EVP_PKEY *key = tlsx_key_read(pem, kn, err, sizeof err);
	REQUIRE(key != NULL);
	X509 *ca = cert("ca");
	char *all = slurp(fixture("issued.txt"), NULL);
	for (char *save, *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *f[2], got[620];
		REQUIRE(fields(l, f, 2) == 2);
		X509 *c = cert(f[0]);
		int rc = tlsx_issued(c, ca, key, err, sizeof err);
		snprintf(got, sizeof got, rc == 0 ? "ok" : "err %s", err);
		cut(f[1]);
		CHECK_STR(got, f[1]);
		X509_free(c);
	}
	X509 *u = cert("unit");
	char id[TLSX_ID_MAX], fp[80], cn[80];
	tlsx_unit_id(u, id);
	CHECK_STR(id, "dev1");
	tlsx_cn(u, cn, sizeof cn);
	CHECK_STR(cn, "unit-7");
	tlsx_fingerprint(ca, fp);
	char *want = slurp(fixture("pki/fingerprint.txt"), NULL);
	want[strcspn(want, "\n")] = '\0';
	CHECK_STR(fp, want);
	free(want);
	X509_free(u);
	X509_free(ca);
	EVP_PKEY_free(key);
	free(pem);
	free(all);
}

TEST(databases_as_go)
{
	X509 *ca = cert("ca");
	char *all = slurp(fixture("dbs.txt"), NULL);
	int n = 0;
	for (char *save, *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *f[4];
		REQUIRE(fields(l, f, 4) == 4);
		size_t dn, sn;
		char *db = unhex_alloc(f[1], &dn), *sig = unhex_alloc(f[2], &sn);
		bool ok = tlsx_db_signed(ca, TLSX_DB_CONTEXT, (unsigned char *)db, dn, (unsigned char *)sig, sn);
		if (!CHECK_INT(ok, strncmp(f[3], "err bad signature", 17) != 0))
			fprintf(stderr, "  %s: %s\n", f[0], f[3]);
		free(db);
		free(sig);
		n++;
	}
	CHECK(n >= 7);
	X509_free(ca);
	free(all);
}

/* A key of our own: written, read back, and a request made with it (Go reads it in the
 * end-to-end test; here OpenSSL checks its signature). */
TEST(own_key)
{
	EVP_PKEY *k = tlsx_key();
	REQUIRE(k != NULL);
	struct buf pem = {0}, csr = {0};
	char err[200];
	CHECK_INT(tlsx_key_pem(k, &pem), 0);
	CHECK(strncmp(buf_str(&pem), "-----BEGIN " "PRIVATE KEY-----\n", 28) == 0);
	EVP_PKEY *back = tlsx_key_read(pem.p, pem.len, err, sizeof err);
	CHECK(back != NULL && EVP_PKEY_eq(k, back) == 1);
	CHECK_INT(tlsx_csr(back, "unit-7", &csr), 0);
	const unsigned char *p = (const unsigned char *)csr.p;
	X509_REQ *r = d2i_X509_REQ(NULL, &p, (long)csr.len);
	CHECK(r != NULL && X509_REQ_verify(r, k) == 1);
	X509_REQ_free(r);
	CHECK(tlsx_key_read("junk", 4, err, sizeof err) == NULL);
	CHECK_STR(err, "no PRIVATE KEY block");
	EVP_PKEY_free(k);
	EVP_PKEY_free(back);
	buf_free(&pem);
	buf_free(&csr);
	SSL_CTX *c = tlsx_ctx(err, sizeof err);
	CHECK(c != NULL);
	SSL_CTX_free(c);
}
