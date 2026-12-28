/* SPDX-License-Identifier: GPL-2.0-only */
/* files: see files.h. The model is console/internal/aaa/tlsfiles.go, and of Go's library
 * tls.X509KeyPair and pkix.Name.String. */
#include "files.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "aaacfg.h"
#include "safefile.h"
#include "sealing.h"

static int fail(char *err, size_t errlen, const char *fmt, ...)
	__attribute__((format(printf, 3, 4)));
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

static int no_memory(char *err, size_t errlen)
{
	return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
}

static bool ends_with(const char *s, const char *tail)
{
	size_t n = strlen(s), k = strlen(tail);
	return n >= k && strcmp(s + n - k, tail) == 0;
}

/* ---- PEM ---- */

struct block {
	char *type, *header;
	unsigned char *der;
	long len;
};

static void block_free(struct block *b)
{
	OPENSSL_free(b->type);
	OPENSSL_free(b->header);
	OPENSSL_clear_free(b->der, b->len > 0 ? (size_t)b->len : 0);
	memset(b, 0, sizeof *b);
}

/* The next block of bio that reads well (one that does not is passed over, as Go's
 * pem.Decode does): false at the end. */
static bool next_block(BIO *bio, struct block *b)
{
	memset(b, 0, sizeof *b);
	for (;;) {
		size_t left = BIO_ctrl_pending(bio);
		if (left == 0)
			return false;
		ERR_clear_error();
		if (PEM_read_bio(bio, &b->type, &b->header, &b->der, &b->len) == 1)
			return true;
		unsigned long e = ERR_peek_last_error();
		ERR_clear_error();
		memset(b, 0, sizeof *b);
		if (ERR_GET_REASON(e) == PEM_R_NO_START_LINE || BIO_ctrl_pending(bio) >= left)
			return false;
	}
}

static X509 *cert_of(const struct block *b)
{
	const unsigned char *p = b->der;
	X509 *x = d2i_X509(NULL, &p, b->len);
	if (x != NULL && p != b->der + b->len) {
		X509_free(x);
		x = NULL;
	}
	ERR_clear_error();
	return x;
}

/* Go's AppendCertsFromPEM: the CERTIFICATE blocks without headers that parse, each to the
 * store (and its subject to names, may be NULL); how many. */
static int add_cas(const char *pem, size_t len, X509_STORE *st)
{
	BIO *bio = BIO_new_mem_buf(pem, (int)len);
	struct block b;
	int n = 0;
	while (bio != NULL && next_block(bio, &b)) {
		if (strcmp(b.type, "CERTIFICATE") == 0 && b.header[0] == '\0') {
			X509 *x = cert_of(&b);
			if (x != NULL && (st == NULL || X509_STORE_add_cert(st, x) == 1))
				n++;
			X509_free(x);
		}
		block_free(&b);
	}
	BIO_free(bio);
	return n;
}

void pair_free(struct pair *p)
{
	X509_free(p->leaf);
	sk_X509_pop_free(p->chain, X509_free);
	EVP_PKEY_free(p->key);
	memset(p, 0, sizeof *p);
}

/* Whether the key is of the project's level (files.h). */
bool files_strong(EVP_PKEY *k)
{
	if (EVP_PKEY_is_a(k, "RSA") || EVP_PKEY_is_a(k, "RSA-PSS"))
		return EVP_PKEY_get_bits(k) >= 2048;
	if (EVP_PKEY_is_a(k, "ML-DSA-87"))
		return true;
	char g[64];
	size_t n;
	return EVP_PKEY_is_a(k, "EC") && EVP_PKEY_get_group_name(k, g, sizeof g, &n) == 1 &&
	       (strcmp(g, "secp384r1") == 0 || strcmp(g, "secp521r1") == 0);
}

/* X509KeyPair's text when what it looks for is not there: skipped holds the other blocks'
 * types, n of them, split by a space. */
static int not_found(bool key, const struct buf *skipped, int n, char *err, size_t errlen)
{
	const char *t = skipped->len > 0 ? skipped->p : "";
	if (n == 0)
		return fail(err, errlen, "tls: failed to find any PEM data in %s input",
			    key ? "key" : "certificate");
	if (key && n == 1 && strcmp(t, "CERTIFICATE") == 0)
		return fail(err, errlen, "tls: found a certificate rather than a key in the PEM for the "
					 "private key");
	if (!key && n == 1 && ends_with(t, "PRIVATE KEY"))
		return fail(err, errlen, "tls: failed to find certificate PEM data in certificate input, "
					 "but did find a private key; PEM inputs may have been switched");
	return fail(err, errlen, "tls: failed to find %s in %s input after skipping PEM blocks of the "
				 "following types: [%s]",
		    key ? "PEM block with type ending in \"PRIVATE KEY\"" : "\"CERTIFICATE\" PEM block",
		    key ? "key" : "certificate", t);
}

static void skip(struct buf *skipped, int *n, const char *type)
{
	buf_addf(skipped, "%s%s", *n > 0 ? " " : "", type);
	++*n;
}

int files_pair(const char *cert, size_t clen, const char *key, size_t klen, struct pair *p,
	       char *err, size_t errlen)
{
	memset(p, 0, sizeof *p);
	int rc = -1;
	struct block b;
	struct buf skipped = {0};
	int nskipped = 0;
	BIO *cb = BIO_new_mem_buf(cert, (int)clen), *kb = BIO_new_mem_buf(key, (int)klen);
	p->chain = sk_X509_new_null();
	if (cb == NULL || kb == NULL || p->chain == NULL) {
		no_memory(err, errlen);
		goto out;
	}
	while (next_block(cb, &b)) {
		if (strcmp(b.type, "CERTIFICATE") == 0) {
			X509 *x = cert_of(&b);
			if (x == NULL) {
				block_free(&b);
				fail(err, errlen, "x509: malformed certificate");
				goto out;
			}
			if (p->leaf == NULL) {
				p->leaf = x;
			} else if (sk_X509_push(p->chain, x) == 0) {
				X509_free(x);
				block_free(&b);
				no_memory(err, errlen);
				goto out;
			}
		} else {
			skip(&skipped, &nskipped, b.type);
		}
		block_free(&b);
	}
	if (p->leaf == NULL) {
		not_found(false, &skipped, nskipped, err, errlen);
		goto out;
	}
	skipped.len = 0;
	nskipped = 0;
	while (next_block(kb, &b)) {
		if (strcmp(b.type, "PRIVATE KEY") == 0 || ends_with(b.type, " PRIVATE KEY")) {
			/* an encrypted one is not taken: there is nobody to ask for its password */
			const unsigned char *d = b.der;
			if (b.header[0] == '\0' && strcmp(b.type, "ENCRYPTED PRIVATE KEY") != 0)
				p->key = d2i_AutoPrivateKey(NULL, &d, b.len);
			ERR_clear_error();
			block_free(&b);
			if (p->key == NULL) {
				fail(err, errlen, "tls: failed to parse private key");
				goto out;
			}
			break;
		}
		skip(&skipped, &nskipped, b.type);
		block_free(&b);
	}
	if (p->key == NULL) {
		not_found(true, &skipped, nskipped, err, errlen);
		goto out;
	}
	if (X509_check_private_key(p->leaf, p->key) != 1) {
		fail(err, errlen, "tls: private key does not match public key");
		goto out;
	}
	if (!files_strong(p->key)) {
		fail(err, errlen, "its key is weaker than the unit uses (P-384 or P-521, ML-DSA-87, or "
				  "RSA of 2048 bits or more)");
		goto out;
	}
	rc = 0;
out:
	ERR_clear_error();
	buf_free(&skipped);
	BIO_free(cb);
	BIO_free(kb);
	if (rc != 0)
		pair_free(p);
	return rc;
}

/* ---- a private key sealed with the unit's master key (sealing.h) ---- */

/* As the Go service's internal/aaa/sealed.go: a PEM block of its own type, with the sealed text on a
 * line of its own. An image that does not know it finds no key. */
#define SEALED_BEGIN "-----BEGIN CON-NG SEALED KEY-----\n"
#define SEALED_END "-----END CON-NG SEALED KEY-----\n"

/* The blocks of pem written again: its private keys (key), or all the others. */
static bool blocks(const char *pem, size_t len, bool key, BIO *out)
{
	BIO *bio = BIO_new_mem_buf(pem, (int)len);
	struct block b;
	bool ok = bio != NULL;
	while (ok && next_block(bio, &b)) {
		if (ends_with(b.type, "PRIVATE KEY") == key)
			ok = PEM_write_bio(out, b.type, b.header, b.der, b.len) > 0;
		block_free(&b);
	}
	BIO_free(bio);
	return ok;
}

/* What a file's key belongs to: its first certificate (base64), or "pending". */
static char *bind_of(const char *pem, size_t len)
{
	BIO *bio = BIO_new_mem_buf(pem, (int)len);
	struct block b;
	char *t = NULL;
	while (bio != NULL && t == NULL && next_block(bio, &b)) {
		if (strcmp(b.type, "CERTIFICATE") == 0 && (t = malloc((size_t)b.len / 3 * 4 + 5)) != NULL)
			EVP_EncodeBlock((unsigned char *)t, b.der, (int)b.len);
		block_free(&b);
	}
	BIO_free(bio);
	return t != NULL ? t : strdup("pending");
}

static bool has_key(const char *pem, size_t len)
{
	BIO *k = BIO_new(BIO_s_secmem());
	bool yes = k != NULL && blocks(pem, len, true, k) && BIO_ctrl_pending(k) > 0;
	BIO_free(k);
	return yes;
}

static void drop(char *p, size_t n)
{
	if (p != NULL)
		explicit_bzero(p, n);
	free(p);
}

/* The file *s (malloc'd, replaced) with its private key in clear; SEALING_OK, or why its key does
 * not open: then it is as it was. */
static enum sealing_why open_pem(char **s, size_t *n)
{
	const char *at = strstr(*s, SEALED_BEGIN);
	if (at == NULL)
		return SEALING_OK;
	const char *text = at + strlen(SEALED_BEGIN), *end = strchr(text, '\n'), *after = end != NULL ? end + 1 : text + strlen(text);
	if (strncmp(after, SEALED_END, strlen(SEALED_END)) == 0)
		after += strlen(SEALED_END);
	const size_t before = (size_t)(at - *s), rest = strlen(after);
	enum sealing_why why = SEALING_FAILED;
	char *sealed = strndup(text, strcspn(text, "\n")), *others = malloc(before + rest + 1), *key = NULL, *of = NULL, *out;
	size_t klen = 0;
	if (sealed == NULL || others == NULL)
		goto end;
	memcpy(others, *s, before);
	memcpy(others + before, after, rest + 1);
	if (has_key(others, before + rest)) { /* in clear too: the later one */
		why = SEALING_OK;
	} else if ((of = bind_of(others, before + rest)) != NULL) {
		const char *const bind[] = {of, NULL};
		struct sealing sl = {0};
		key = sealing_open(&sl, "aaa-client-key", bind, sealed, &klen, &why);
		sealing_end(&sl);
	}
	if (why == SEALING_OK) {
		if ((out = malloc(before + klen + rest + 1)) == NULL) {
			why = SEALING_FAILED;
			goto end;
		}
		memcpy(out, others, before);
		if (klen > 0)
			memcpy(out + before, key, klen);
		memcpy(out + before + klen, after, rest + 1);
		drop(*s, *n);
		*s = out;
		*n = before + klen + rest;
	}
end:
	drop(key, klen);
	free(sealed);
	free(others);
	free(of);
	return why;
}

/* (What nobody can tell just now is said in other words: whoever reads them must not take the key for lost.) */
static int lost(enum sealing_why why, char *err, size_t errlen)
{
	if (why == SEALING_FAILED)
		return fail(err, errlen, "the saved private key for the login servers cannot be read just now (con-key status); try again in a moment");
	return fail(err, errlen, "the saved private key for the login servers cannot be read (%s)", sealing_text(why));
}

/* A file of a key in clear in the form wanted, into out. */
static int want_pem(const char *s, size_t n, bool wanted, struct buf *out, char *err, size_t errlen)
{
	out->secret = true;
	if (!wanted || !has_key(s, n)) {
		buf_add(out, s, n);
		return out->oom ? no_memory(err, errlen) : 0;
	}
	BIO *k = BIO_new(BIO_s_secmem()), *others = BIO_new(BIO_s_mem());
	char *of = bind_of(s, n), *kp, *op, *sealed = NULL;
	if (k != NULL && others != NULL && of != NULL && blocks(s, n, true, k) && blocks(s, n, false, others)) {
		long kn = BIO_get_mem_data(k, &kp), on = BIO_get_mem_data(others, &op);
		const char *const bind[] = {of, NULL};
		struct sealing sl = {0};
		sealed = sealing_seal(&sl, "aaa-client-key", bind, kp, (size_t)kn);
		sealing_end(&sl);
		buf_add(out, op, (size_t)on);
		buf_addf(out, "%s%s\n%s", SEALED_BEGIN, sealed != NULL ? sealed : "", SEALED_END);
	}
	int rc = sealed == NULL || out->oom ? fail(err, errlen, "the private key could not be encrypted (con-key status)") : 0;
	free(sealed);
	free(of);
	BIO_free(k);
	BIO_free(others);
	return rc;
}

/* ---- the files ---- */

static int read_raw(const char *dir, const char *name, char **out, size_t *len, char *err, size_t errlen)
{
	char path[PATH_MAX];
	safefile_join(path, sizeof path, dir, name);
	return safefile_read(path, AAAFILE_MAX, out, len, err, errlen);
}

/* With its private key, if it has one, in clear. -2: the key is there, and cannot be read. */
static int read_file(const char *dir, const char *name, char **out, size_t *len, char *err,
		     size_t errlen)
{
	if (read_raw(dir, name, out, len, err, errlen) != 0)
		return -1;
	enum sealing_why why = open_pem(out, len);
	if (why == SEALING_OK)
		return 0;
	drop(*out, *len);
	*out = NULL;
	if (errlen > 0)
		lost(why, err, errlen);
	return -2;
}

static int write_file(const char *dir, const char *name, bool wanted, const void *data, size_t len, char *err,
		      size_t errlen)
{
	char path[PATH_MAX];
	struct buf b = {0};
	safefile_join(path, sizeof path, dir, name);
	int rc = want_pem(data, len, wanted, &b, err, errlen);
	if (rc == 0)
		rc = sealing_put(path, &b, err, errlen);
	buf_free(&b);
	return rc;
}

int files_reform(const char *dir, bool *is_lost, char *err, size_t errlen)
{
	static const char *const names[] = {AAA_CLIENT_FILE, AAA_PENDING_FILE};
	*is_lost = false;
	for (int i = 0; i < 2; i++) {
		char path[PATH_MAX], *s;
		size_t n;
		struct stat st;
		safefile_join(path, sizeof path, dir, names[i]);
		if (lstat(path, &st) != 0 && errno == ENOENT)
			continue;
		if (read_raw(dir, names[i], &s, &n, err, errlen) != 0)
			return -1;
		bool sealed = strstr(s, SEALED_BEGIN) != NULL;
		enum sealing_why why = open_pem(&s, &n);
		int rc = 0;
		const bool wanted = sealing_wanted();
		if (why == SEALING_FAILED) /* (nothing is known to be lost) */
			rc = lost(why, err, errlen);
		else if (why != SEALING_OK)
			*is_lost |= i == 0;
		else if (sealed != wanted && (sealed || has_key(s, n)))
			rc = write_file(dir, names[i], wanted, s, n, err, errlen);
		drop(s, n);
		if (rc != 0)
			return -1;
	}
	return 0;
}

/* Whether f is there: 0, -1 (none), or -2 with the text (it cannot be read). */
static int there(const struct aaafile *f, char *err, size_t errlen)
{
	if (f->state != '!')
		return f->state == '+' ? 0 : -1;
	fail(err, errlen, "there, but it cannot be read: %.*s", (int)f->n, f->p != NULL ? f->p : "");
	return -2;
}

int files_load_ca(const char *pem, size_t len, X509_STORE *cas, char *err, size_t errlen)
{
	return add_cas(pem, len, cas) > 0 ? 0 : fail(err, errlen, "the CA: no certificate in it");
}

int files_load(const struct aaafiles *f, X509_STORE *cas, struct pair *p, char *err, size_t errlen)
{
	memset(p, 0, sizeof *p);
	int got = there(&f->ca, err, errlen);
	if (got == -2)
		return got;
	if (got != 0)
		return fail(err, errlen, "TLS needs the CA of the servers' certificates (none set)");
	if (files_load_ca(f->ca.p, f->ca.n, cas, err, errlen) != 0)
		return -1;
	got = there(&f->client, err, errlen);
	if (got == -2)
		return got;
	if (got != 0)
		return fail(err, errlen, "TLS needs the unit's own certificate (make a request and have it "
					 "signed, or give a key and certificate)");
	char e[256], *s = malloc(f->client.n + 1);
	size_t n = f->client.n;
	if (s == NULL)
		return no_memory(err, errlen);
	memcpy(s, f->client.p, n);
	s[n] = '\0';
	enum sealing_why why = open_pem(&s, &n);
	int rc = why != SEALING_OK ? lost(why, e, sizeof e) : files_pair(s, n, s, n, p, e, sizeof e);
	drop(s, n);
	if (rc != 0)
		fail(err, errlen, "the unit's certificate: %s", e);
	/* a key that nobody can read just now is as a file that cannot be read: never the unit's own passwords */
	return rc == 0 ? 0 : why == SEALING_FAILED || (why == SEALING_NO_KEY && sealing_unsure()) ? -2 : -1;
}

int files_check_ca(const char *dir, char *err, size_t errlen)
{
	char *s;
	size_t n;
	if (read_file(dir, AAA_CA_FILE, &s, &n, err, errlen) != 0)
		return -1;
	int k = add_cas(s, n, NULL);
	free(s);
	return k > 0 ? 0 : fail(err, errlen, "no certificate in it");
}

/* The unit's own file, its bytes: a pair, and one that TLS takes. */
static int try_client(const char *s, size_t n, files_try takes, char *err, size_t errlen)
{
	struct pair p;
	if (files_pair(s, n, s, n, &p, err, errlen) != 0)
		return -1;
	int rc = takes(&p, err, errlen);
	pair_free(&p);
	return rc;
}

int files_check_client(const char *dir, files_try takes, char *err, size_t errlen)
{
	char *s;
	size_t n;
	int rc = read_file(dir, AAA_CLIENT_FILE, &s, &n, err, errlen);
	if (rc == -2) { /* another unit's, or an older key's: kept, and said (files_info) */
		if (read_raw(dir, AAA_CLIENT_FILE, &s, &n, err, errlen) != 0)
			return -1;
		rc = add_cas(s, n, NULL) > 0 ? 0 : fail(err, errlen, "no certificate in it");
		free(s);
		return rc;
	}
	if (rc != 0)
		return -1;
	rc = try_client(s, n, takes, err, errlen);
	drop(s, n);
	return rc;
}

int files_set_ca(const char *dir, const char *pem, size_t len, char *err, size_t errlen)
{
	if (add_cas(pem, len, NULL) == 0)
		return fail(err, errlen, "no certificate in it (PEM, -----BEGIN CERTIFICATE-----)");
	return write_file(dir, AAA_CA_FILE, sealing_wanted(), pem, len, err, errlen);
}

/* ---- a name as Go's pkix.Name.String writes it ---- */

static bool is_text(int type)
{
	return type == V_ASN1_UTF8STRING || type == V_ASN1_PRINTABLESTRING ||
	       type == V_ASN1_IA5STRING || type == V_ASN1_T61STRING || type == V_ASN1_BMPSTRING ||
	       type == V_ASN1_NUMERICSTRING;
}

static void put_attr(struct buf *b, const char *type, const ASN1_STRING *v, const char *sep)
{
	unsigned char *u = NULL;
	int n = is_text(ASN1_STRING_type(v)) ? ASN1_STRING_to_UTF8(&u, v) : -1;
	buf_addf(b, "%s%s=", sep, type);
	if (n < 0) {
		ERR_clear_error();
		ASN1_TYPE t = {.type = ASN1_STRING_type(v)};
		t.value.asn1_string = (ASN1_STRING *)(uintptr_t)v;
		unsigned char *der = NULL;
		int k = i2d_ASN1_TYPE(&t, &der);
		buf_adds(b, "#");
		for (int i = 0; i < k; i++)
			buf_addf(b, "%02x", der[i]);
		OPENSSL_free(der);
		return;
	}
	for (int i = 0; i < n; i++) {
		unsigned char c = u[i];
		if (strchr(",+\"\\<>;", c) != NULL ? c != '\0'
						   : (c == ' ' && (i == 0 || i == n - 1)) || (c == '#' && i == 0))
			buf_adds(b, "\\");
		buf_add(b, &c, 1);
	}
	OPENSSL_free(u);
}

/* The attributes Go's Name has fields for, in the order its String gives them; one: the
 * last of several is kept, the others are joined with "+". */
static const struct {
	int nid;
	const char *name;
	bool one;
} known[] = {
	{NID_serialNumber, "SERIALNUMBER", true},
	{NID_commonName, "CN", true},
	{NID_organizationalUnitName, "OU", false},
	{NID_organizationName, "O", false},
	{NID_postalCode, "POSTALCODE", false},
	{NID_streetAddress, "STREET", false},
	{NID_localityName, "L", false},
	{NID_stateOrProvinceName, "ST", false},
	{NID_countryName, "C", false},
};
#define NKNOWN ((int)(sizeof known / sizeof known[0]))

static void name_text(struct buf *b, const X509_NAME *n)
{
	int count = X509_NAME_entry_count(n);
	const char *sep = "";
	for (int k = 0; k < NKNOWN; k++) {
		int last = -1;
		for (int i = 0; i < count && known[k].one; i++)
			if (OBJ_obj2nid(X509_NAME_ENTRY_get_object(X509_NAME_get_entry(n, i))) == known[k].nid)
				last = i;
		for (int i = 0; i < count; i++) {
			const X509_NAME_ENTRY *e = X509_NAME_get_entry(n, i);
			const ASN1_STRING *v = X509_NAME_ENTRY_get_data(e);
			if (OBJ_obj2nid(X509_NAME_ENTRY_get_object(e)) != known[k].nid ||
			    (known[k].one && (i != last || ASN1_STRING_length(v) == 0)))
				continue;
			put_attr(b, known[k].name, v, sep);
			sep = known[k].one ? "," : "+";
		}
		if (b->len > 0)
			sep = ",";
	}
	for (int i = count - 1; i >= 0; i--) { /* the others, last first */
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(n, i);
		int nid = OBJ_obj2nid(X509_NAME_ENTRY_get_object(e)), k = 0;
		while (k < NKNOWN && known[k].nid != nid)
			k++;
		if (k < NKNOWN)
			continue;
		char oid[128];
		OBJ_obj2txt(oid, sizeof oid, X509_NAME_ENTRY_get_object(e), 1);
		put_attr(b, oid, X509_NAME_ENTRY_get_data(e), sep);
		sep = ",";
	}
}

static void quoted_name(struct buf *b, const X509 *x)
{
	struct buf t = {0};
	name_text(&t, X509_get_subject_name(x));
	gj_quote(b, buf_str(&t), t.len);
	buf_free(&t);
}

static void ip_text(struct buf *b, const ASN1_OCTET_STRING *ip)
{
	const unsigned char *d = ASN1_STRING_get0_data(ip);
	int n = ASN1_STRING_length(ip);
	static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
	char t[INET6_ADDRSTRLEN] = "";
	if (n == 16 && memcmp(d, mapped, 12) == 0) { /* Go's IP.String */
		d += 12;
		n = 4;
	}
	inet_ntop(n == 4 ? AF_INET : AF_INET6, d, t, sizeof t);
	gj_quote(b, t, strlen(t));
}

/* The SAN's DNS names, then its addresses (Go's order). */
static void names_json(struct buf *b, const X509 *x)
{
	GENERAL_NAMES *san = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
	const char *sep = "";
	for (int pass = 0; pass < 2; pass++)
		for (int i = 0; i < sk_GENERAL_NAME_num(san); i++) {
			const GENERAL_NAME *g = sk_GENERAL_NAME_value(san, i);
			if (pass == 0 && g->type == GEN_DNS) {
				buf_adds(b, sep);
				gj_quote(b, (const char *)ASN1_STRING_get0_data(g->d.dNSName),
					 (size_t)ASN1_STRING_length(g->d.dNSName));
				sep = ",";
			} else if (pass == 1 && g->type == GEN_IPADD &&
				   (ASN1_STRING_length(g->d.iPAddress) == 4 ||
				    ASN1_STRING_length(g->d.iPAddress) == 16)) {
				buf_adds(b, sep);
				ip_text(b, g->d.iPAddress);
				sep = ",";
			}
		}
	GENERAL_NAMES_free(san);
	ERR_clear_error();
}

static void day(char out[16], const ASN1_TIME *t)
{
	struct tm tm;
	out[0] = '\0';
	if (ASN1_TIME_to_tm(t, &tm) == 1)
		strftime(out, 16, "%Y-%m-%d", &tm);
}

static void info(const char *dir, const char *ca, size_t calen, struct buf *b);

void files_info(const char *dir, struct buf *b)
{
	char *s = NULL;
	size_t n = 0;
	(void)read_file(dir, AAA_CA_FILE, &s, &n, NULL, 0);
	info(dir, s, n, b);
	free(s);
}

int files_look_ca(const char *dir, const char *pem, size_t len, struct buf *b, char *err, size_t errlen)
{
	if (add_cas(pem, len, NULL) == 0)
		return fail(err, errlen, "the CA: no certificate in it (PEM, -----BEGIN CERTIFICATE-----)");
	info(dir, pem, len, b);
	return 0;
}

static void info(const char *dir, const char *ca, size_t calen, struct buf *b)
{
	char *s;
	size_t n;
	struct block bl;
	const char *sep = "";
	buf_adds(b, "{\"cas\":[");
	if (ca != NULL) {
		BIO *bio = BIO_new_mem_buf(ca, (int)calen);
		while (bio != NULL && next_block(bio, &bl)) {
			X509 *x = cert_of(&bl);
			if (x != NULL) {
				buf_adds(b, sep);
				quoted_name(b, x);
				sep = ",";
			}
			X509_free(x);
			block_free(&bl);
		}
		BIO_free(bio);
	}
	char path[PATH_MAX];
	struct stat st;
	safefile_join(path, sizeof path, dir, AAA_PENDING_FILE);
	buf_addf(b, "],\"pending\":%s", lstat(path, &st) == 0 ? "true" : "false");
	X509 *x = NULL;
	enum sealing_why why = SEALING_OK;
	if (read_raw(dir, AAA_CLIENT_FILE, &s, &n, NULL, 0) == 0) {
		why = open_pem(&s, &n);
		BIO *bio = BIO_new_mem_buf(s, (int)n);
		if (bio != NULL && next_block(bio, &bl)) {
			x = cert_of(&bl);
			block_free(&bl);
		}
		BIO_free(bio);
		drop(s, n);
	}
	char e[256] = "";
	if (why != SEALING_OK)
		lost(why, e, sizeof e);
	buf_adds(b, ",\"key_lost\":");
	gj_quote(b, e, strlen(e));
	buf_adds(b, ",\"cert\":");
	if (x == NULL) {
		buf_adds(b, "\"\",\"names\":[],\"expires\":\"\"}");
		return;
	}
	char d[16];
	day(d, X509_get0_notAfter(x));
	quoted_name(b, x);
	buf_adds(b, ",\"names\":[");
	names_json(b, x);
	buf_addf(b, "],\"expires\":\"%s\"}", d);
	X509_free(x);
}

/* ---- a request ---- */

static bool add_ext(STACK_OF(X509_EXTENSION) *exts, int nid, int crit, void *value)
{
	return value != NULL && X509V3_add1_i2d(&exts, nid, value, crit, X509V3_ADD_APPEND) == 1;
}

static GENERAL_NAMES *san_of(const char *host, const char *const *ips, int n)
{
	GENERAL_NAMES *san = GENERAL_NAMES_new();
	for (int i = -1; i < n && san != NULL; i++) {
		if (i < 0 && host[0] == '\0')
			continue;
		GENERAL_NAME *g = GENERAL_NAME_new();
		ASN1_STRING *v = NULL;
		if (i < 0) {
			v = ASN1_IA5STRING_new();
			if (v != NULL)
				ASN1_STRING_set(v, host, (int)strlen(host));
		} else {
			v = a2i_IPADDRESS(ips[i]);
			if (v == NULL) { /* not an address: left out */
				GENERAL_NAME_free(g);
				continue;
			}
		}
		if (g == NULL || v == NULL) {
			GENERAL_NAME_free(g);
			ASN1_STRING_free(v);
			GENERAL_NAMES_free(san);
			return NULL;
		}
		GENERAL_NAME_set0_value(g, i < 0 ? GEN_DNS : GEN_IPADD, v);
		if (sk_GENERAL_NAME_push(san, g) == 0) {
			GENERAL_NAME_free(g);
			GENERAL_NAMES_free(san);
			return NULL;
		}
	}
	return san;
}

int files_request(const char *dir, const char *host, const char *const *ips, int n,
		  struct buf *csr, char *err, size_t errlen)
{
	int rc = -1;
	EVP_PKEY *k = EVP_EC_gen("P-384");
	X509_REQ *req = X509_REQ_new();
	X509_NAME *name = X509_NAME_new();
	STACK_OF(X509_EXTENSION) *exts = sk_X509_EXTENSION_new_null();
	GENERAL_NAMES *san = san_of(host, ips, n);
	ASN1_BIT_STRING *ku = ASN1_BIT_STRING_new();
	EXTENDED_KEY_USAGE *eku = EXTENDED_KEY_USAGE_new();
	BIO *kb = BIO_new(BIO_s_secmem()), *rb = BIO_new(BIO_s_mem());
	bool ok = k != NULL && req != NULL && name != NULL && exts != NULL && san != NULL &&
		  ku != NULL && eku != NULL && kb != NULL && rb != NULL;
	ok = ok && ASN1_BIT_STRING_set_bit(ku, 0, 1) == 1; /* digitalSignature */
	ok = ok && sk_ASN1_OBJECT_push(eku, OBJ_nid2obj(NID_client_auth)) > 0;
	ok = ok && (host[0] == '\0' ||
		    X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_UTF8,
					       (const unsigned char *)host, -1, -1, 0) == 1);
	ok = ok && (sk_GENERAL_NAME_num(san) == 0 || add_ext(exts, NID_subject_alt_name, 0, san));
	ok = ok && add_ext(exts, NID_key_usage, 1, ku) && add_ext(exts, NID_ext_key_usage, 0, eku);
	ok = ok && X509_REQ_set_version(req, 0) == 1 && X509_REQ_set_subject_name(req, name) == 1 &&
	     X509_REQ_set_pubkey(req, k) == 1 && X509_REQ_add_extensions(req, exts) == 1 &&
	     X509_REQ_sign(req, k, EVP_sha384()) > 0;
	ok = ok && PEM_write_bio_PKCS8PrivateKey(kb, k, NULL, NULL, 0, NULL, NULL) == 1 &&
	     PEM_write_bio_X509_REQ(rb, req) == 1;
	if (!ok) {
		fail(err, errlen, "the key and its request could not be made: %s",
		     ERR_reason_error_string(ERR_peek_last_error()) != NULL
			     ? ERR_reason_error_string(ERR_peek_last_error())
			     : safefile_errstr(ENOMEM));
	} else {
		char *p;
		long len = BIO_get_mem_data(kb, &p);
		rc = write_file(dir, AAA_PENDING_FILE, sealing_wanted(), p, (size_t)len, err, errlen);
		if (rc == 0) {
			len = BIO_get_mem_data(rb, &p);
			buf_add(csr, p, (size_t)len);
		}
	}
	ERR_clear_error();
	BIO_free(kb);
	BIO_free(rb);
	EXTENDED_KEY_USAGE_free(eku);
	ASN1_BIT_STRING_free(ku);
	GENERAL_NAMES_free(san);
	sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
	X509_NAME_free(name);
	X509_REQ_free(req);
	EVP_PKEY_free(k);
	return rc;
}

/* ---- the unit's certificate ---- */

static void warn(struct buf *w, const char *text)
{
	if (w->len > 1)
		buf_adds(w, ",");
	gj_quote(w, text, strlen(text));
}

static bool for_clients(const X509 *x)
{
	EXTENDED_KEY_USAGE *e = X509_get_ext_d2i(x, NID_ext_key_usage, NULL, NULL);
	bool ok = sk_ASN1_OBJECT_num(e) <= 0;
	for (int i = 0; i < sk_ASN1_OBJECT_num(e); i++) {
		int nid = OBJ_obj2nid(sk_ASN1_OBJECT_value(e, i));
		ok |= nid == NID_client_auth || nid == NID_anyExtendedKeyUsage;
	}
	EXTENDED_KEY_USAGE_free(e);
	ERR_clear_error();
	return ok;
}

int files_set_cert(const char *dir, const char *cert, size_t clen, const char *key, size_t klen,
		   files_try takes, struct buf *w, char *err, size_t errlen)
{
	/* the keys there may be, in order: the one given, or the pending one, then the one in
	 * use */
	struct {
		char *p;
		size_t n;
		bool pending;
	} t[2] = {{0}};
	int nt = 0, rc = -1;
	struct pair p = {0};
	char e[256] = "no key";
	BIO *out = NULL;
	if (key == NULL) {
		char l1[256] = "", l2[256] = "";
		int a = read_file(dir, AAA_PENDING_FILE, &t[nt].p, &t[nt].n, l1, sizeof l1);
		if (a == 0)
			t[nt++].pending = true;
		int b = read_file(dir, AAA_CLIENT_FILE, &t[nt].p, &t[nt].n, l2, sizeof l2);
		if (b == 0)
			nt++;
		if (nt == 0 && (a == -2 || b == -2))
			return fail(err, errlen, "%s", a == -2 ? l1 : l2);
		if (nt == 0)
			return fail(err, errlen, "the unit has no key yet: make a request first, or give the "
						 "key with the certificate");
	}
	bool pending = false;
	const char *kp = key;
	size_t kn = klen;
	int got = -1;
	if (key != NULL)
		got = files_pair(cert, clen, key, klen, &p, e, sizeof e);
	for (int i = 0; i < nt && got != 0; i++) {
		got = files_pair(cert, clen, t[i].p, t[i].n, &p, e, sizeof e);
		kp = t[i].p;
		kn = t[i].n;
		pending = t[i].pending;
	}
	if (got != 0) {
		fail(err, errlen, "the certificate is not for the unit's key (nor the one just requested): %s", e);
		goto done;
	}
	time_t now = time(NULL);
	if (X509_cmp_time(X509_get0_notAfter(p.leaf), &now) < 0) {
		char d[16];
		day(d, X509_get0_notAfter(p.leaf));
		fail(err, errlen, "the certificate ended on %s", d);
		goto done;
	}
	buf_adds(w, "[");
	if (X509_cmp_time(X509_get0_notBefore(p.leaf), &now) > 0) {
		struct tm tm;
		char d[32] = "", s[128];
		if (ASN1_TIME_to_tm(X509_get0_notBefore(p.leaf), &tm) == 1)
			strftime(d, sizeof d, "%Y-%m-%d %H:%M", &tm);
		snprintf(s, sizeof s, "it is valid only from %s UTC (is the unit's clock right?)", d);
		warn(w, s);
	}
	if (!for_clients(p.leaf))
		warn(w, "it is not for client authentication (extended key usage): servers may refuse it");
	if (sk_X509_num(p.chain) == 0 &&
	    X509_NAME_cmp(X509_get_issuer_name(p.leaf), X509_get_subject_name(p.leaf)) != 0)
		warn(w, "no intermediate certificate with it: if the servers do not have it, paste the chain");
	buf_adds(w, "]");
	/* the certificates as given (Go's bytes.TrimSpace), then the key */
	static const char space[] = " \t\n\v\f\r";
	while (clen > 0 && strchr(space, cert[0]) != NULL && cert[0] != '\0') {
		cert++;
		clen--;
	}
	while (clen > 0 && strchr(space, cert[clen - 1]) != NULL && cert[clen - 1] != '\0')
		clen--;
	out = BIO_new(BIO_s_secmem());
	if (out == NULL || BIO_write(out, cert, (int)clen) != (int)clen || BIO_write(out, "\n", 1) != 1 ||
	    !blocks(kp, kn, true, out)) {
		no_memory(err, errlen);
		goto done;
	}
	char *data;
	long len = BIO_get_mem_data(out, &data);
	if (try_client(data, (size_t)len, takes, e, sizeof e) != 0) {
		fail(err, errlen, "the certificate cannot be used as given: %s", e);
		goto done;
	}
	rc = write_file(dir, AAA_CLIENT_FILE, sealing_wanted(), data, (size_t)len, err, errlen);
	if (rc == 0 && pending) {
		char path[PATH_MAX];
		safefile_join(path, sizeof path, dir, AAA_PENDING_FILE);
		unlink(path);
	}
done:
	BIO_free(out);
	pair_free(&p);
	for (int i = 0; i < nt; i++)
		drop(t[i].p, t[i].n);
	return rc;
}
