/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The unit's certificate is sent to a mothership whose CertificateRequest is Go's. OpenSSL
 * sends none by itself (tlsx.c, cert_request, has why): if this test fails after an update of
 * OpenSSL, that workaround has stopped working, and NO OPENGEAR CAN LINK TO ANY MOTHERSHIP.
 *
 * mothership here is the least TLS 1.3 server there can be (one suite, one group, no error
 * handling), over a socket pair: an OpenSSL server cannot be made to send such a request. The
 * request is one a mothership built with Go 1.27.4 sent, byte for byte.
 *
 * And mothership's refusal is read though the connection broke while the unit was sending.
 */
#include "t.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include "tlsx.h"

#define GROUP_ID 0x11ed
#define MLDSA87 0x0906

/* From a mothership's log of the handshake. After signature_algorithms (000d: ML-DSA-65, -87
 * and -44 the first) comes signature_algorithms_cert (0032), without ML-DSA. */
static const unsigned char go_request[] = {
	0x0d, 0x00, 0x00, 0x61, 0x00, 0x00, 0x5e, 0x00, 0x05, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00,
	0x0d, 0x00, 0x16, 0x00, 0x14, 0x09, 0x04, 0x09, 0x05, 0x09, 0x06, 0x08, 0x04, 0x04, 0x03, 0x08,
	0x07, 0x08, 0x05, 0x08, 0x06, 0x05, 0x03, 0x06, 0x03, 0x00, 0x32, 0x00, 0x16, 0x00, 0x14, 0x08,
	0x04, 0x04, 0x03, 0x08, 0x07, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x05,
	0x03, 0x06, 0x03, 0x00, 0x2f, 0x00, 0x1e, 0x00, 0x1c, 0x00, 0x1a, 0x30, 0x18, 0x31, 0x16, 0x30,
	0x14, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x0d, 0x6d, 0x6f, 0x74, 0x68, 0x65, 0x72, 0x73, 0x68,
	0x69, 0x70, 0x20, 0x43, 0x41};

/* ---- bytes ---- */

static void u8(struct buf *b, unsigned v) { buf_add(b, &(unsigned char){(unsigned char)v}, 1); }
static void u16(struct buf *b, unsigned v) { u8(b, v >> 8), u8(b, v); }
static void u24(struct buf *b, unsigned v) { u8(b, v >> 16), u16(b, v); }
static unsigned at16(const unsigned char *p) { return (unsigned)p[0] << 8 | p[1]; }

/* ---- the key schedule (RFC 8446, 7.1), SHA-384 ---- */

#define H 48

static void hmac(const unsigned char *key, const void *d, size_t n, unsigned char out[H])
{
	unsigned len = H;
	CHECK(HMAC(EVP_sha384(), key, H, d, n, out, &len) != NULL);
}

static void expand(const unsigned char secret[H], const char *label, const unsigned char *ctx, size_t cn, unsigned char *out,
		   size_t n)
{
	struct buf b = {0};
	unsigned char t[H];
	u16(&b, (unsigned)n);
	u8(&b, (unsigned)strlen(label) + 6);
	buf_adds(&b, "tls13 ");
	buf_adds(&b, label);
	u8(&b, (unsigned)cn);
	buf_add(&b, ctx, cn);
	u8(&b, 1);
	hmac(secret, b.p, b.len, t);
	memcpy(out, t, n);
	buf_free(&b);
}

static void hash(const struct buf *b, unsigned char out[H])
{
	CHECK_INT(EVP_Digest(b->p != NULL ? b->p : "", b->len, out, NULL, EVP_sha384(), NULL), 1);
}

struct keys {
	unsigned char secret[H], key[32], iv[12];
	unsigned long long seq;
};

static void traffic(struct keys *k, const unsigned char hs[H], const char *label, const unsigned char th[H])
{
	expand(hs, label, th, H, k->secret, H);
	expand(k->secret, "key", NULL, 0, k->key, 32);
	expand(k->secret, "iv", NULL, 0, k->iv, 12);
	k->seq = 0;
}

static void nonce(struct keys *k, unsigned char iv[12])
{
	memcpy(iv, k->iv, 12);
	for (int i = 0; i < 8; i++)
		iv[11 - i] ^= (unsigned char)(k->seq >> 8 * i);
	k->seq++;
}

/* ---- the server ---- */

struct server {
	int fd;
	struct buf in, seen; /* seen: the handshake's messages, for its hash */
	struct keys s, c;
	unsigned char hs[H]; /* the handshake secret */
};

static bool more(struct server *s)
{
	char b[8192];
	ssize_t n = recv(s->fd, b, sizeof b, MSG_DONTWAIT);
	if (n > 0)
		buf_add(&s->in, b, (size_t)n);
	return n > 0;
}

static void sealed(struct server *s, const struct buf *msgs, unsigned char type)
{
	for (size_t off = 0; off < msgs->len;) {
		size_t n = msgs->len - off < 8000 ? msgs->len - off : 8000;
		struct buf r = {0};
		unsigned char iv[12], out[8200];
		int k = 0, t = 0;
		u8(&r, 23), u16(&r, 0x0303), u16(&r, (unsigned)n + 17);
		nonce(&s->s, iv);
		EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
		CHECK(EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, s->s.key, iv) == 1 &&
		      EVP_EncryptUpdate(c, NULL, &k, (unsigned char *)r.p, 5) == 1 &&
		      EVP_EncryptUpdate(c, out, &k, (const unsigned char *)msgs->p + off, (int)n) == 1 &&
		      EVP_EncryptUpdate(c, out + k, &t, &type, 1) == 1 &&
		      EVP_EncryptFinal_ex(c, out + k + t, &t) == 1 &&
		      EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, out + n + 1) == 1);
		EVP_CIPHER_CTX_free(c);
		buf_add(&r, out, n + 17);
		CHECK_INT(send(s->fd, r.p, r.len, MSG_NOSIGNAL), r.len);
		buf_free(&r);
		off += n;
	}
}

/* The client's records, opened: its messages appended to out. */
static void opened(struct server *s, struct buf *out)
{
	while (more(s))
		;
	size_t off = 0;
	while (s->in.len - off >= 5) {
		const unsigned char *r = (const unsigned char *)s->in.p + off;
		size_t n = at16(r + 3);
		if (s->in.len - off < 5 + n)
			break;
		off += 5 + n;
		if (r[0] != 23) /* change_cipher_spec, or an alert in clear */
			continue;
		unsigned char iv[12], *p = malloc(n);
		int k = 0, t = 0;
		nonce(&s->c, iv);
		EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
		REQUIRE(p != NULL && n > 17);
		bool ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, s->c.key, iv) == 1 &&
			  EVP_DecryptUpdate(c, NULL, &k, r, 5) == 1 &&
			  EVP_DecryptUpdate(c, p, &k, r + 5, (int)n - 16) == 1 &&
			  EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(uintptr_t)(r + 5 + n - 16)) == 1 &&
			  EVP_DecryptFinal_ex(c, p + k, &t) == 1;
		EVP_CIPHER_CTX_free(c);
		CHECK(ok);
		if (ok && p[k - 1] == 22)
			buf_add(out, p, (size_t)k - 1);
		else if (ok && p[k - 1] == 21)
			CHECK_INT(p[1], -1); /* an alert: its number */
		free(p);
	}
	memmove(s->in.p, s->in.p + off, s->in.len - off);
	s->in.len -= off;
}

/* The client's share for the group, from its ClientHello; and its session ID. */
static const unsigned char *share(const unsigned char *m, size_t n, size_t *len, const unsigned char **sid)
{
	size_t at = 4 + 2 + 32;
	*sid = m + at;
	at += 1u + m[at];
	at += 2 + at16(m + at);
	at += 1u + m[at];
	for (at += 2; at + 4 <= n; at += 4 + at16(m + at + 2)) {
		if (at16(m + at) != 51)
			continue;
		for (size_t k = at + 6, end = at + 4 + at16(m + at + 2); k < end; k += 4 + at16(m + k + 2))
			if (at16(m + k) == GROUP_ID) {
				*len = at16(m + k + 2);
				return m + k + 4;
			}
	}
	return NULL;
}

static void certificate(struct buf *b, X509 *leaf, X509 *ca)
{
	struct buf l = {0};
	X509 *c[] = {leaf, ca};
	for (int i = 0; i < 2; i++) {
		unsigned char *der = NULL;
		int n = i2d_X509(c[i], &der);
		CHECK(n > 0);
		u24(&l, (unsigned)n);
		buf_add(&l, der, (size_t)n);
		u16(&l, 0);
		OPENSSL_free(der);
	}
	u8(b, 11), u24(b, (unsigned)l.len + 4), u8(b, 0), u24(b, (unsigned)l.len);
	buf_add(b, l.p, l.len);
	buf_free(&l);
}

/* All the server says, to its Finished. */
static void answer(struct server *s, X509 *leaf, X509 *ca, EVP_PKEY *key)
{
	while (more(s))
		;
	const unsigned char *r = (const unsigned char *)s->in.p;
	REQUIRE(s->in.len > 9 && r[0] == 22);
	size_t n = 0;
	while (s->in.len >= 5) { /* the records' headers taken out: the ClientHello */
		size_t k = at16((unsigned char *)s->in.p + 3);
		buf_add(&s->seen, s->in.p + 5, k);
		memmove(s->in.p, s->in.p + 5 + k, s->in.len - 5 - k);
		s->in.len -= 5 + k;
		n += k;
	}
	size_t sn = 0, cn = 0, zn = 0;
	const unsigned char *sid, *cs = share((unsigned char *)s->seen.p, s->seen.len, &sn, &sid);
	REQUIRE(cs != NULL && sn == 97 + 1568);
	EVP_PKEY *peer = NULL;
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "SecP384r1MLKEM1024", NULL);
	OSSL_PARAM ps[] = {OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)(uintptr_t)cs, sn), OSSL_PARAM_END};
	REQUIRE(c != NULL && EVP_PKEY_fromdata_init(c) == 1 && EVP_PKEY_fromdata(c, &peer, EVP_PKEY_PUBLIC_KEY, ps) == 1);
	EVP_PKEY_CTX_free(c);
	unsigned char ct[2000], z[200];
	c = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
	cn = sizeof ct, zn = sizeof z;
	REQUIRE(c != NULL && EVP_PKEY_encapsulate_init(c, NULL) == 1 && EVP_PKEY_encapsulate(c, ct, &cn, z, &zn) == 1);
	EVP_PKEY_CTX_free(c);
	EVP_PKEY_free(peer);

	struct buf m = {0}, h = {0}, rec = {0};
	unsigned char rnd[32], th[H], zero[H] = {0}, e[H], d[H], hs[H];
	RAND_bytes(rnd, 32);
	u16(&m, 0x0303);
	buf_add(&m, rnd, 32);
	buf_add(&m, sid, 1u + sid[0]);
	u16(&m, 0x1302), u8(&m, 0);
	u16(&m, (unsigned)(6 + 8 + cn));
	u16(&m, 43), u16(&m, 2), u16(&m, 0x0304);
	u16(&m, 51), u16(&m, (unsigned)cn + 4), u16(&m, GROUP_ID), u16(&m, (unsigned)cn);
	buf_add(&m, ct, cn);
	u8(&h, 2), u24(&h, (unsigned)m.len);
	buf_add(&h, m.p, m.len);
	buf_free(&m);
	buf_add(&s->seen, h.p, h.len);
	u8(&rec, 22), u16(&rec, 0x0303), u16(&rec, (unsigned)h.len);
	buf_add(&rec, h.p, h.len);
	CHECK_INT(send(s->fd, rec.p, rec.len, MSG_NOSIGNAL), rec.len);
	buf_free(&rec);
	buf_free(&h);

	struct buf none = {0};
	hash(&none, th);
	hmac(zero, zero, H, e);
	expand(e, "derived", th, H, d, H);
	hmac(d, z, zn, hs);
	memcpy(s->hs, hs, H);
	hash(&s->seen, th);
	traffic(&s->s, hs, "s hs traffic", th);
	traffic(&s->c, hs, "c hs traffic", th);

	struct buf f = {0};
	size_t was = s->seen.len;
	buf_add(&s->seen, "\x08\0\0\2\0\0", 6);
	buf_add(&s->seen, go_request, sizeof go_request);
	certificate(&s->seen, leaf, ca);
	struct buf t = {0};
	for (int i = 0; i < 64; i++)
		u8(&t, ' ');
	buf_add(&t, "TLS 1.3, server CertificateVerify", 34);
	hash(&s->seen, th);
	buf_add(&t, th, H);
	unsigned char sig[5000];
	size_t sl = sizeof sig;
	EVP_MD_CTX *mc = EVP_MD_CTX_new();
	CHECK(EVP_DigestSignInit(mc, NULL, NULL, NULL, key) == 1 &&
	      EVP_DigestSign(mc, sig, &sl, (unsigned char *)t.p, t.len) == 1);
	EVP_MD_CTX_free(mc);
	buf_free(&t);
	u8(&s->seen, 15), u24(&s->seen, (unsigned)sl + 4), u16(&s->seen, MLDSA87), u16(&s->seen, (unsigned)sl);
	buf_add(&s->seen, sig, sl);
	unsigned char fk[H], mac[H];
	expand(s->s.secret, "finished", NULL, 0, fk, H);
	hash(&s->seen, th);
	hmac(fk, th, H, mac);
	u8(&s->seen, 20), u24(&s->seen, H);
	buf_add(&s->seen, mac, H);
	buf_add(&f, s->seen.p + was, s->seen.len - was);
	sealed(s, &f, 22);
	buf_free(&f);
}

/* An alert after the server's Finished, as mothership sends when it does not know the unit. */
static void alert_out(struct server *s, unsigned char number)
{
	unsigned char th[H], zero[H] = {0}, d[H], master[H];
	struct buf none = {0}, a = {0};
	hash(&none, th);
	expand(s->hs, "derived", th, H, d, H);
	hmac(d, zero, H, master);
	hash(&s->seen, th);
	traffic(&s->s, master, "s ap traffic", th);
	u8(&a, 2), u8(&a, number);
	sealed(s, &a, 21);
	buf_free(&a);
}

/* ---- certificates ---- */

static X509 *issue(EVP_PKEY *key, const char *cn, X509 *ca, EVP_PKEY *by, const char *usage, const char *san)
{
	X509 *c = X509_new();
	X509_set_version(c, 2);
	ASN1_INTEGER_set(X509_get_serialNumber(c), ca != NULL ? 2 : 1);
	X509_gmtime_adj(X509_getm_notBefore(c), -3600);
	X509_gmtime_adj(X509_getm_notAfter(c), 3600);
	X509_set_pubkey(c, key);
	X509_NAME_add_entry_by_txt(X509_get_subject_name(c), "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
	X509_set_issuer_name(c, X509_get_subject_name(ca != NULL ? ca : c));
	const struct {
		int nid;
		const char *v;
	} ext[] = {{NID_basic_constraints, ca != NULL ? "critical,CA:FALSE" : "critical,CA:TRUE"},
		   {NID_key_usage, ca != NULL ? "critical,digitalSignature" : "critical,keyCertSign"}, {NID_ext_key_usage, usage},
		   {NID_subject_alt_name, san}};
	for (int i = 0; i < 4; i++) {
		X509_EXTENSION *x = ext[i].v != NULL ? X509V3_EXT_conf_nid(NULL, NULL, ext[i].nid, ext[i].v) : NULL;
		CHECK(ext[i].v == NULL || (x != NULL && X509_add_ext(c, x, -1) == 1));
		X509_EXTENSION_free(x);
	}
	CHECK(X509_sign(c, by, NULL) > 0);
	return c;
}

TEST(the_certificate_goes_to_a_go_mothership)
{
	char err[600] = "";
	int fd[2], rc;
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fd) == 0);
	EVP_PKEY *ck = tlsx_key(), *mk = tlsx_key(), *uk = tlsx_key();
	X509 *ca = issue(ck, "mothership CA", NULL, ck, NULL, NULL);
	X509 *ms = issue(mk, "mothership", ca, ck, "serverAuth", "DNS:m.example");
	X509 *unit = issue(uk, "unit-7", ca, ck, "clientAuth", "URI:con-ng:unit:u7");
	struct tlsx_peer p = {.ca = ca, .host = "m.example", .pinned = ""};
	SSL_CTX *ctx = tlsx_ctx(err, sizeof err);
	REQUIRE(ctx != NULL);
	SSL *ssl = tlsx_new(ctx, fd[0], &p, unit, uk, err, sizeof err);
	REQUIRE(ssl != NULL);
	struct server s = {.fd = fd[1]};
	CHECK_INT(SSL_do_handshake(ssl), -1); /* the ClientHello is out */
	answer(&s, ms, ca, mk);
	rc = SSL_do_handshake(ssl);
	if (!CHECK(rc == 1)) {
		int alert;
		tlsx_why(ssl, rc, errno, &p, &alert, err, sizeof err);
		fprintf(stderr, "  the handshake failed: %s\n", err);
	}
	struct buf m = {0};
	opened(&s, &m);
	/* Certificate: 11, length, context (empty), the list's length, the first one's length */
	const unsigned char *b = (const unsigned char *)m.p;
	size_t list = m.len > 8 && b[0] == 11 ? (size_t)b[5] << 16 | at16(b + 6) : 0;
	if (!CHECK(list > 2592))
		fprintf(stderr, "  THE UNIT'S CERTIFICATE WAS NOT SENT to a Go mothership (%s): cert_request in\n"
				"  uplink/tlsx.c no longer works with this OpenSSL: no Opengear could link\n", OpenSSL_version(OPENSSL_VERSION));
	unsigned char *der = NULL;
	int dn = i2d_X509(unit, &der);
	CHECK(list > 3 && ((size_t)b[8] << 16 | at16(b + 9)) == (size_t)dn && memcmp(b + 11, der, (size_t)dn) == 0);
	OPENSSL_free(der);
	size_t cv = 4 + 4 + list;
	CHECK(m.len > cv + 6 && b[cv] == 15 && at16(b + cv + 4) == MLDSA87); /* and signed for */
	CHECK_INT(tlsx_agreed(ssl, &p, err, sizeof err), 0);
	CHECK_STR(err, "");
	buf_free(&m);
	buf_free(&s.in);
	buf_free(&s.seen);
	SSL_free(ssl);
	SSL_CTX_free(ctx);
	X509_free(ca);
	X509_free(ms);
	X509_free(unit);
	EVP_PKEY_free(ck);
	EVP_PKEY_free(mk);
	EVP_PKEY_free(uk);
	close(fd[0]);
	close(fd[1]);
}

/* mothership refuses a unit it removed as soon as it has the certificate, and closes: a unit
 * still signing (a slow one) finds the connection broken when it goes on sending. */
TEST(a_refusal_is_read_after_a_broken_write)
{
	for (int said = 0; said < 2; said++) {
		char err[600] = "";
		int fd[2];
		REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fd) == 0);
		signal(SIGPIPE, SIG_IGN);
		EVP_PKEY *ck = tlsx_key(), *mk = tlsx_key(), *uk = tlsx_key();
		X509 *ca = issue(ck, "mothership CA", NULL, ck, NULL, NULL);
		X509 *ms = issue(mk, "mothership", ca, ck, "serverAuth", "DNS:m.example");
		X509 *unit = issue(uk, "unit-7", ca, ck, "clientAuth", "URI:con-ng:unit:u7");
		struct tlsx_peer p = {.ca = ca, .host = "m.example", .pinned = ""};
		SSL_CTX *ctx = tlsx_ctx(err, sizeof err);
		REQUIRE(ctx != NULL);
		SSL *ssl = tlsx_new(ctx, fd[0], &p, unit, uk, err, sizeof err);
		REQUIRE(ssl != NULL);
		struct server s = {.fd = fd[1]};
		CHECK_INT(SSL_do_handshake(ssl), -1);
		answer(&s, ms, ca, mk);
		if (said)
			alert_out(&s, 42);
		close(fd[1]);
		ERR_clear_error();
		int rc = SSL_do_handshake(ssl), e = errno;
		CHECK_INT(rc, -1);
		CHECK_INT(e, EPIPE);
		CHECK_INT(tlsx_refusal(ssl), said ? 42 : -1);
		CHECK_INT(ERR_peek_error(), 0);
		buf_free(&s.in);
		buf_free(&s.seen);
		SSL_free(ssl);
		SSL_CTX_free(ctx);
		X509_free(ca);
		X509_free(ms);
		X509_free(unit);
		EVP_PKEY_free(ck);
		EVP_PKEY_free(mk);
		EVP_PKEY_free(uk);
		close(fd[0]);
	}
}
