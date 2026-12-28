/* SPDX-License-Identifier: GPL-2.0-only */
/* certcmd: see certcmd.h. */
#include "certcmd.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "gojson.h"
#include "safefile.h"
#include "settings.h"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

/* ---- DER ---- */

struct der {
	const unsigned char *p;
	size_t n;
};

/* The next element of d: its tag and contents; d moves past it. */
static bool next_tlv(struct der *d, unsigned *tag, struct der *v)
{
	if (d->n < 2)
		return false;
	*tag = d->p[0];
	size_t len = d->p[1], head = 2;
	if ((*tag & 0x1f) == 0x1f)
		return false; /* no such tag in a certificate */
	if (len & 0x80) {
		size_t k = len & 0x7f;
		if (k == 0 || k > 3 || d->n < 2 + k)
			return false;
		len = 0;
		for (size_t i = 0; i < k; i++)
			len = len << 8 | d->p[2 + i];
		head += k;
	}
	if (len > d->n - head)
		return false;
	*v = (struct der){d->p + head, len};
	d->p += head + len;
	d->n -= head + len;
	return true;
}

static bool want(struct der *d, unsigned tag, struct der *v)
{
	unsigned t;
	return next_tlv(d, &t, v) && t == tag;
}

static bool is_oid(struct der v, const char *oid, size_t n)
{
	return v.n == n && memcmp(v.p, oid, n) == 0;
}
#define IS_OID(v, lit) is_oid(v, lit, sizeof(lit) - 1)

/* s put at out's end, anything but printable ASCII as "?" (it goes to root's terminal). */
static void put(char *out, size_t outlen, const unsigned char *s, size_t n)
{
	size_t at = strlen(out);
	for (size_t i = 0; i < n && at + 1 < outlen; i++)
		out[at++] = s[i] < 0x20 || s[i] > 0x7e ? '?' : (char)s[i];
	out[at] = '\0';
}

/* A Name's last commonName. */
static bool common_name(struct der name, char *out, size_t outlen)
{
	out[0] = '\0';
	while (name.n > 0) {
		struct der set, av, oid, v;
		unsigned t;
		if (!want(&name, 0x31, &set))
			return false;
		while (set.n > 0) {
			if (!want(&set, 0x30, &av) || !want(&av, 0x06, &oid) || !next_tlv(&av, &t, &v))
				return false;
			if (IS_OID(oid, "\x55\x04\x03")) {
				out[0] = '\0';
				put(out, outlen, v.p, v.n);
			}
		}
	}
	return true;
}

/* A UTCTime or GeneralizedTime ("...Z", with seconds). */
static bool der_time(struct der *d, time_t *out)
{
	unsigned t;
	struct der v;
	if (!next_tlv(d, &t, &v) || (t != 0x17 && t != 0x18))
		return false;
	size_t yd = t == 0x17 ? 2 : 4;
	if (v.n != yd + 11 || v.p[v.n - 1] != 'Z')
		return false;
	for (size_t i = 0; i + 1 < v.n; i++)
		if (v.p[i] < '0' || v.p[i] > '9')
			return false;
	int year = 0;
	for (size_t i = 0; i < yd; i++)
		year = year * 10 + (v.p[i] - '0');
	if (yd == 2)
		year += year >= 50 ? 1900 : 2000;
	int f[5];
	for (size_t i = 0; i < 5; i++)
		f[i] = (v.p[yd + 2 * i] - '0') * 10 + (v.p[yd + 2 * i + 1] - '0');
	if (f[0] < 1 || f[0] > 12 || f[1] < 1 || f[1] > 31 || f[2] > 23 || f[3] > 59 || f[4] > 60)
		return false;
	struct tm tm = {.tm_year = year - 1900, .tm_mon = f[0] - 1, .tm_mday = f[1],
			.tm_hour = f[2], .tm_min = f[3], .tm_sec = f[4]};
	*out = timegm(&tm);
	return true;
}

static bool public_key(struct der spki, struct cert_info *c)
{
	struct der alg, oid, bits, seq, n;
	if (!want(&spki, 0x30, &alg) || !want(&alg, 0x06, &oid) || !want(&spki, 0x03, &bits))
		return false;
	if (IS_OID(oid, "\x2a\x86\x48\xce\x3d\x02\x01")) {
		struct der curve;
		c->key = CERT_KEY_EC;
		if (!want(&alg, 0x06, &curve))
			return false;
		if (IS_OID(curve, "\x2a\x86\x48\xce\x3d\x03\x01\x07"))
			c->curve = "P-256";
		else if (IS_OID(curve, "\x2b\x81\x04\x00\x21"))
			c->curve = "P-224";
		else if (IS_OID(curve, "\x2b\x81\x04\x00\x22"))
			c->curve = "P-384";
		else if (IS_OID(curve, "\x2b\x81\x04\x00\x23"))
			c->curve = "P-521";
	} else if (IS_OID(oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")) {
		c->key = CERT_KEY_RSA;
		if (bits.n < 1 || bits.p[0] != 0)
			return false;
		bits.p++;
		bits.n--;
		if (!want(&bits, 0x30, &seq) || !want(&seq, 0x02, &n))
			return false;
		while (n.n > 0 && n.p[0] == 0) {
			n.p++;
			n.n--;
		}
		c->bits = (int)n.n * 8;
		if (n.n > 0)
			for (unsigned char top = n.p[0]; !(top & 0x80); top = (unsigned char)(top << 1))
				c->bits--;
	}
	return true;
}

static void add_name(char *out, size_t outlen, const unsigned char *s, size_t n)
{
	if (out[0] != '\0')
		put(out, outlen, (const unsigned char *)", ", 2);
	put(out, outlen, s, n);
}

/* The subjectAltName's DNS names, then its addresses (Go's order). */
static bool alt_names(struct der ext, char *out, size_t outlen)
{
	struct der names;
	if (!want(&ext, 0x30, &names))
		return false;
	for (int pass = 0; pass < 2; pass++) {
		struct der d = names, v;
		unsigned t;
		while (d.n > 0) {
			if (!next_tlv(&d, &t, &v))
				return false;
			if (pass == 0 && t == 0x82) {
				add_name(out, outlen, v.p, v.n);
			} else if (pass == 1 && t == 0x87) {
				char ip[INET6_ADDRSTRLEN];
				if ((v.n != 4 && v.n != 16) ||
				    inet_ntop(v.n == 4 ? AF_INET : AF_INET6, v.p, ip, sizeof ip) == NULL)
					return false;
				add_name(out, outlen, (const unsigned char *)ip, strlen(ip));
			}
		}
	}
	return true;
}

int cert_parse(const unsigned char *der, size_t len, struct cert_info *c)
{
	*c = (struct cert_info){.curve = ""};
	struct der all = {der, len}, cert, tbs, v, issuer, validity, subject, spki;
	unsigned t;
	if (!want(&all, 0x30, &cert) || all.n != 0 || !want(&cert, 0x30, &tbs))
		return -1;
	/* [0] version, serial, signature's algorithm */
	if (!next_tlv(&tbs, &t, &v) || (t == 0xa0 && !next_tlv(&tbs, &t, &v)) || t != 0x02 ||
	    !want(&tbs, 0x30, &v) || !want(&tbs, 0x30, &issuer) || !want(&tbs, 0x30, &validity) ||
	    !want(&tbs, 0x30, &subject) || !want(&tbs, 0x30, &spki))
		return -1;
	char cn[sizeof c->issuer];
	if (!common_name(issuer, c->issuer, sizeof c->issuer) || !common_name(subject, cn, sizeof cn) ||
	    !der_time(&validity, &c->not_before) || !der_time(&validity, &c->not_after) ||
	    !public_key(spki, c))
		return -1;
	while (tbs.n > 0) {
		struct der exts, ext, oid;
		if (!next_tlv(&tbs, &t, &v))
			return -1;
		if (t != 0xa3)
			continue;
		if (!want(&v, 0x30, &exts))
			return -1;
		while (exts.n > 0) {
			struct der val;
			if (!want(&exts, 0x30, &ext) || !want(&ext, 0x06, &oid) || !next_tlv(&ext, &t, &val) ||
			    (t == 0x01 && !next_tlv(&ext, &t, &val)) || t != 0x04)
				return -1;
			if (IS_OID(oid, "\x55\x1d\x11") && !alt_names(val, c->names, sizeof c->names))
				return -1;
		}
	}
	if (c->names[0] == '\0')
		snprintf(c->names, sizeof c->names, "%s", cn);
	return 0;
}

/* ---- the commands ---- */

static const char *day_of(time_t t, char out[32])
{
	struct tm tm;
	if (gmtime_r(&t, &tm) == NULL || strftime(out, 32, "%Y-%m-%d", &tm) == 0)
		snprintf(out, 32, "?");
	return out;
}

static bool type_is(const struct settings_pem *b, const char *lit)
{
	return b->tlen == strlen(lit) && memcmp(b->type, lit, b->tlen) == 0;
}

static void wipe_free(void *p, size_t n)
{
	if (p != NULL)
		explicit_bzero(p, n);
	free(p);
}

static void buf_wipe(struct buf *b)
{
	if (b->p != NULL)
		explicit_bzero(b->p, b->cap);
	buf_free(b);
}

/* Go's pem.EncodeToMemory of a block without headers. */
static void pem_put(struct buf *out, const struct settings_pem *b)
{
	static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	buf_addf(out, "-----BEGIN %.*s-----\n", (int)b->tlen, b->type);
	for (size_t i = 0; i < b->derlen; i += 48) {
		char line[65];
		size_t n = 0;
		for (size_t j = i; j < i + 48 && j < b->derlen; j += 3) {
			size_t left = b->derlen - j;
			unsigned v = (unsigned)b->der[j] << 16 | (left > 1 ? (unsigned)b->der[j + 1] << 8 : 0) |
				     (left > 2 ? b->der[j + 2] : 0);
			line[n++] = a[v >> 18];
			line[n++] = a[v >> 12 & 63];
			line[n++] = left > 1 ? a[v >> 6 & 63] : '=';
			line[n++] = left > 2 ? a[v & 63] : '=';
		}
		line[n++] = '\n';
		buf_add(out, line, n);
		explicit_bzero(line, sizeof line);
	}
	buf_addf(out, "-----END %.*s-----\n", (int)b->tlen, b->type);
}

/* openssl's words for the public key of a block. settings_openssl's result. */
static int public_of(const char *openssl, bool key, const struct settings_pem *b, struct buf *out)
{
	char *xargv[] = {"openssl", "x509", "-inform", "DER", "-noout", "-pubkey", NULL};
	char *kargv[] = {"openssl", "pkey", "-inform", "DER", "-pubout", "-passin", "pass:", NULL};
	int fd = memfd_create("cert", MFD_CLOEXEC);
	if (fd < 0)
		return -1;
	int rc = -1;
	if (write(fd, b->der, b->derlen) == (ssize_t)b->derlen && lseek(fd, 0, SEEK_SET) == 0)
		rc = settings_openssl(openssl, key ? kargv : xargv, fd, out);
	int e = errno;
	close(fd);
	errno = e;
	return rc;
}

/* The key is the certificate's, as openssl sees both (Go's tls.X509KeyPair). */
static int check_pair(const char *openssl, const struct settings_pem *cert, const struct settings_pem *key,
		      char *err, size_t errlen)
{
	static const char no[] = "cert install: the key and the certificate do not go together: ";
	struct buf cpub = {0}, kpub = {0};
	int x = public_of(openssl, false, cert, &cpub);
	int k = x == 0 ? public_of(openssl, true, key, &kpub) : 0;
	int rc = -1;
	if (x < 0 || k < 0)
		fail(err, errlen, "cert install: cannot run %s: %s", openssl, safefile_errstr(errno));
	else if (x != 0)
		fail(err, errlen, "%sx509: malformed certificate", no);
	else if (k != 0 || key->headers)
		fail(err, errlen, "%stls: failed to parse private key", no);
	else if (cpub.len == 0 || cpub.len != kpub.len || memcmp(cpub.p, kpub.p, cpub.len) != 0)
		fail(err, errlen, "%stls: private key does not match public key", no);
	else
		rc = 0;
	buf_free(&cpub);
	buf_free(&kpub);
	return rc;
}

static int check_leaf(const struct cert_info *c, time_t now, char *err, size_t errlen)
{
	char a[32], b[32], n[32];
	if (now < c->not_before || now > c->not_after)
		return fail(err, errlen, "cert install: the certificate is valid from %s to %s, not now (%s)",
			    day_of(c->not_before, a), day_of(c->not_after, b), day_of(now, n));
	if (c->key == CERT_KEY_EC && strcmp(c->curve, "P-384") != 0)
		return fail(err, errlen, "cert install: an ECDSA key on %s: the web server takes P-384 "
					 "(acme.sh: --keylength ec-384)",
			    c->curve[0] != '\0' ? c->curve : "another curve");
	if (c->key == CERT_KEY_RSA && c->bits < 3072)
		return fail(err, errlen, "cert install: an RSA key of %d bits: at least 3072", c->bits);
	if (c->key == CERT_KEY_OTHER)
		return fail(err, errlen, "cert install: another kind of key: the web server takes ECDSA (P-384) or RSA");
	return 0;
}

#define CERT_LOCK_MS 20000 /* for another program that changes the state */
#define OWNED (SAFEFILE_CHMOD_FIRST | SAFEFILE_SYNC_DIR | SAFEFILE_DIR_OWNER)

static int write_owned(const char *path, const char *data, size_t len, char *err, size_t errlen)
{
	return safefile_replace(path, ".new-", data, len, 0600, OWNED, err, errlen);
}

/* The pair in force, when it is one, kept as .prev. */
static int keep_prev(const char *key, const char *cert, const char *openssl, char *err, size_t errlen)
{
	char *k = NULL, *c = NULL, path[PATH_MAX], why[512];
	size_t kn = 0, cn = 0, next;
	struct settings_pem kb = {0}, cb = {0};
	int rc = 0;
	if (safefile_read(key, SETTINGS_MAX_FILE, &k, &kn, why, sizeof why) == 0 &&
	    safefile_read(cert, SETTINGS_MAX_FILE, &c, &cn, why, sizeof why) == 0 &&
	    settings_pem_next(k, kn, &kb, &next) && kb.der != NULL &&
	    settings_pem_next(c, cn, &cb, &next) && cb.der != NULL &&
	    check_pair(openssl, &cb, &kb, why, sizeof why) == 0) {
		snprintf(path, sizeof path, "%s.prev", key);
		rc = write_owned(path, k, kn, err, errlen);
		snprintf(path, sizeof path, "%s.prev", cert);
		if (rc == 0)
			rc = write_owned(path, c, cn, err, errlen);
	}
	wipe_free(kb.der, kb.derlen);
	free(cb.der);
	wipe_free(k, kn);
	free(c);
	return rc;
}

/* path as it was before the last install (.prev), if that is there. */
static void put_back(const char *path)
{
	char prev[PATH_MAX], why[256], *old = NULL;
	size_t n = 0;
	snprintf(prev, sizeof prev, "%s.prev", path);
	if (safefile_read(prev, SETTINGS_MAX_FILE, &old, &n, why, sizeof why) == 0)
		write_owned(path, old, n, why, sizeof why);
	wipe_free(old, n);
}

/* Both new files written whole, then put in place, the key first (as Go's certInstall):
 * console-sync waits until both stand still. */
static int put_pair(const char *state, const char *openssl, const struct buf *key, const struct buf *chain,
		    char *err, size_t errlen)
{
	char kp[PATH_MAX - 8], cp[PATH_MAX - 8], kn[PATH_MAX], cn[PATH_MAX];
	safefile_join(kp, sizeof kp, state, "tls-key.pem");
	safefile_join(cp, sizeof cp, state, "tls-cert.pem");
	/* Names of this install's own, of the kind the service's start clears away (.*-??????):
	 * a power cut leaves no key lying about, and two installs do not write one file. */
	char own[32];
	snprintf(own, sizeof own, ".tls-key-%06u", (unsigned)getpid() % 1000000);
	safefile_join(kn, sizeof kn, state, own);
	snprintf(own, sizeof own, ".tls-cert-%06u", (unsigned)getpid() % 1000000);
	safefile_join(cn, sizeof cn, state, own);
	if (keep_prev(kp, cp, openssl, err, errlen) != 0)
		return -1;
	int rc = -1;
	if (write_owned(kn, key->p, key->len, err, errlen) == 0 &&
	    write_owned(cn, chain->p, chain->len, err, errlen) == 0) {
		/* (a rename can be done and still fail, as its folder is flushed) */
		rc = safefile_rename(kn, kp, 1, err, errlen);
		if (rc == 0)
			rc = safefile_rename(cn, cp, 1, err, errlen);
		if (rc != 0) { /* both old files back: what is in force stays a pair */
			put_back(kp);
			put_back(cp);
		}
	}
	unlink(kn);
	unlink(cn);
	return rc;
}

/* The blocks of the input: the key, the first certificate, and both as they are written. */
struct sent {
	struct settings_pem key, leaf;
	struct buf keypem, chain;
	struct cert_info info;
};

static int read_blocks(const char *data, size_t len, struct sent *s, char *err, size_t errlen)
{
	int keys = 0, certs = 0;
	size_t at = 0, next;
	struct settings_pem b;
	while (settings_pem_next(data + at, len - at, &b, &next)) {
		at += next;
		if (b.der == NULL)
			return fail(err, errlen, "cannot allocate memory");
		if (type_is(&b, "CERTIFICATE")) {
			struct cert_info c;
			int bad = cert_parse(b.der, b.derlen, &c);
			pem_put(&s->chain, &b);
			if (certs++ == 0) {
				s->leaf = b;
				s->info = c;
			} else {
				free(b.der);
			}
			if (bad)
				return fail(err, errlen, "cert install: certificate %d of the chain: x509: malformed certificate", certs);
		} else if (type_is(&b, "PRIVATE KEY") || type_is(&b, "EC PRIVATE KEY") ||
			   type_is(&b, "RSA PRIVATE KEY")) {
			if (keys++ == 0) {
				pem_put(&s->keypem, &b);
				s->key = b;
			} else {
				wipe_free(b.der, b.derlen);
			}
		} else {
			struct buf q = {0};
			go_quote_bytes(&q, b.type, b.tlen);
			fail(err, errlen, "cert install: a PEM block %s: only the private key and certificates may be sent",
			     buf_str(&q));
			buf_free(&q);
			wipe_free(b.der, b.derlen);
			return -1;
		}
	}
	if (keys != 1)
		return fail(err, errlen, "cert install: %d private keys, want one", keys);
	if (certs == 0)
		return fail(err, errlen, "cert install: no certificate");
	if (s->keypem.oom || s->chain.oom)
		return fail(err, errlen, "cannot allocate memory");
	return 0;
}

int cert_install(const char *state, int in, time_t now, const char *openssl, FILE *msg, char *err,
		 size_t errlen)
{
	if (openssl == NULL)
		openssl = SETTINGS_OPENSSL;
	char *data = malloc(CERT_INPUT_MAX + 1);
	if (data == NULL)
		return fail(err, errlen, "cannot allocate memory");
	size_t len = 0;
	int rc = -1;
	struct sent s = {0};
	while (len < CERT_INPUT_MAX + 1) {
		ssize_t r = read(in, data + len, CERT_INPUT_MAX + 1 - len);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			fail(err, errlen, "read /dev/stdin: %s", safefile_errstr(errno));
			goto out;
		}
		if (r == 0)
			break;
		len += (size_t)r;
	}
	if (len > CERT_INPUT_MAX) {
		fail(err, errlen, "cert install: more than %d KB on standard input", CERT_INPUT_MAX >> 10);
		goto out;
	}
	if (read_blocks(data, len, &s, err, errlen) != 0 ||
	    check_pair(openssl, &s.leaf, &s.key, err, errlen) != 0 ||
	    check_leaf(&s.info, now, err, errlen) != 0)
		goto out;
	/* Held while the pair is looked at, kept and replaced: not while a restore, or another
	 * install, puts its own in place. */
	char path[PATH_MAX];
	safefile_join(path, sizeof path, state, "tls-key.pem");
	int lock = safefile_lock(path, CERT_LOCK_MS, err, errlen);
	if (lock == -1)
		goto out;
	int put = put_pair(state, openssl, &s.keypem, &s.chain, err, errlen);
	safefile_unlock(lock);
	if (put != 0)
		goto out;
	char day[32];
	fprintf(msg, "installed: %s, issued by %s, until %s; the web UI uses it within about a minute\n",
		s.info.names, s.info.issuer, day_of(s.info.not_after, day));
	rc = 0;
out:
	wipe_free(data, CERT_INPUT_MAX + 1);
	wipe_free(s.key.der, s.key.derlen);
	free(s.leaf.der);
	buf_wipe(&s.keypem);
	buf_free(&s.chain);
	return rc;
}

int cert_show(const char *state, time_t now, FILE *msg, char *err, size_t errlen)
{
	char path[PATH_MAX], a[32], b[32];
	char *data = NULL;
	size_t len = 0, next;
	safefile_join(path, sizeof path, state, "tls-cert.pem");
	if (safefile_read(path, SETTINGS_MAX_FILE, &data, &len, err, errlen) != 0)
		return -1;
	struct settings_pem p = {0};
	struct cert_info c;
	int rc = -1;
	if (!settings_pem_next(data, len, &p, &next) || !type_is(&p, "CERTIFICATE"))
		fail(err, errlen, "cert show: the certificate file holds no certificate");
	else if (p.der == NULL)
		fail(err, errlen, "cannot allocate memory");
	else if (cert_parse(p.der, p.derlen, &c) != 0)
		fail(err, errlen, "x509: malformed certificate");
	else
		rc = 0;
	if (rc == 0)
		fprintf(msg, "%s\nissued by %s\nvalid from %s until %s (%lld days left)\n", c.names, c.issuer,
			day_of(c.not_before, a), day_of(c.not_after, b),
			(long long)(c.not_after - now) / 86400);
	free(p.der);
	free(data);
	return rc;
}
