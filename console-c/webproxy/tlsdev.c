/* SPDX-License-Identifier: GPL-2.0-only */
#include "tlsdev.h"
#include "pen.h"
#include "pump.h"
#include "wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MOST 64
#define SHAKE_MS 20000
#define REST_MS (10 * 60 * 1000) /* without a connection: then the session is given up too */

#define NEW_CIPHERS "ECDHE+AESGCM:DHE+AESGCM:ECDHE+AES:DHE+AES:AESGCM:AES:!aNULL:!eNULL:!PSK:!SRP:!CAMELLIA:!ARIA:!AESCCM"
#define OLD_CIPHERS "ALL:!aNULL:!eNULL:!EXPORT:!PSK:!SRP:!CHACHA20:!CAMELLIA:!ARIA:!AESCCM"

struct conn {
	SSL *ssl; /* NULL: free */
	int id, dev, plain;
	bool up, again;
	int64_t end; /* of the handshake */
	struct pump p;
};

static struct dev_set set;
static SSL_CTX *ctx;
static SSL_SESSION *session;
static struct conn conns[MOST];
/* Of the handshake that is worked on: why it is refused. (One runs at a time here.) */
static struct dev_answer why;
static X509 *shown;
static bool looking;

bool tlsdev_has_ssl3(void)
{
#ifdef OPENSSL_NO_SSL3
	return false;
#else
	return true;
#endif
}

static int version_of(const char *v)
{
	static const struct { const char *name; int v; } t[] = {
		{ "ssl3", SSL3_VERSION }, { "1.0", TLS1_VERSION }, { "1.1", TLS1_1_VERSION }, { "1.2", TLS1_2_VERSION }, { "1.3", TLS1_3_VERSION } };
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		if (strcmp(t[i].name, v) == 0)
			return t[i].v;
	return 0;
}

static const char *name_of(int v)
{
	return v == SSL3_VERSION ? "ssl3" : v == TLS1_VERSION ? "1.0" : v == TLS1_1_VERSION ? "1.1" : v == TLS1_2_VERSION ? "1.2" : v == TLS1_3_VERSION ? "1.3" : "";
}

static bool sha384_of(X509 *x, char hex[97])
{
	unsigned char h[48];
	unsigned int n = 0;
	hex[0] = 0;
	if (X509_digest(x, EVP_sha384(), h, &n) != 1 || n != sizeof h)
		return false;
	for (int i = 0; i < 48; i++)
		snprintf(hex + 2 * i, 3, "%02x", h[i]);
	return true;
}

/* Size and kind of the certificate's key, for people; the bits, 0 if it is not understood. */
static int key_of(X509 *x, char *text, size_t max)
{
	EVP_PKEY *k = X509_get0_pubkey(x);
	int bits = k ? EVP_PKEY_get_bits(k) : 0;
	const char *kind = k ? EVP_PKEY_get0_type_name(k) : NULL;
	snprintf(text, max, "%s %d bits", kind ? kind : "unknown key,", bits);
	return bits;
}

static bool is_rsa(X509 *x)
{
	EVP_PKEY *k = X509_get0_pubkey(x);
	return k && EVP_PKEY_get_base_id(k) == EVP_PKEY_RSA;
}

static int check(X509_STORE_CTX *store, void *arg)
{
	X509 *x = X509_STORE_CTX_get0_cert(store);
	char hex[97] = "", key[64];
	(void)arg;
	if (!x || !sha384_of(x, hex)) {
		snprintf(why.code, sizeof why.code, "cert");
		snprintf(why.text, sizeof why.text, "The device shows no certificate that can be read.");
		return 0;
	}
	/* before anything else that is wrong with it: for another certificate the service closes the port */
	if (!looking && (strlen(set.sha384) != 96 || strcmp(hex, set.sha384) != 0)) {
		snprintf(why.code, sizeof why.code, "cert");
		snprintf(why.sha384, sizeof why.sha384, "%s", hex);
		snprintf(why.text, sizeof why.text, "The device shows another certificate than the accepted one.");
		return 0;
	}
	int bits = key_of(x, key, sizeof key);
	if (!set.old && is_rsa(x) && bits < 2048) {
		snprintf(why.code, sizeof why.code, "tls");
		snprintf(why.text, sizeof why.text, "This device's certificate key has %d bits. Choose old SSL/TLS.", bits);
		return 0;
	}
	if (looking && !shown && X509_up_ref(x))
		shown = x;
	return 1;
}

static int keep_session(SSL *s, SSL_SESSION *n)
{
	(void)s;
	SSL_SESSION_free(session);
	session = n;
	return 1; /* it is ours now */
}

/* All that OpenSSL has to open or ask of the system happens here, before the pen. */
static bool ready(void)
{
	unsigned char r[1];
	OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG | OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
	if (set.old) { /* RC4 is in a part of its own, which the image's library does not have */
		OSSL_PROVIDER_load(NULL, "legacy");
		if (!OSSL_PROVIDER_load(NULL, "default"))
			return false;
	}
	if (RAND_bytes(r, 1) != 1 || !(ctx = SSL_CTX_new(TLS_client_method())))
		return false;
	int only_one = set.ver[0] ? version_of(set.ver) : 0;
	int low, high;
	if (set.old) {
		low = only_one ? only_one : TLS1_VERSION;
		high = only_one ? only_one : TLS1_2_VERSION;
	} else {
		low = only_one == TLS1_3_VERSION ? TLS1_3_VERSION : TLS1_2_VERSION;
		high = TLS1_3_VERSION;
	}
	if (set.ver[0] && !only_one)
		return false;
	SSL_CTX_set_security_level(ctx, set.old ? 0 : 2);
	if (SSL_CTX_set_min_proto_version(ctx, low) != 1 || SSL_CTX_set_max_proto_version(ctx, high) != 1 ||
	    SSL_CTX_set_cipher_list(ctx, set.old ? OLD_CIPHERS : NEW_CIPHERS) != 1 ||
	    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256") != 1)
		return false;
	if (low == SSL3_VERSION)
		SSL_CTX_clear_options(ctx, SSL_OP_NO_SSLv3);
	SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | (set.old ? SSL_OP_LEGACY_SERVER_CONNECT : 0));
	SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	SSL_CTX_set_cert_verify_callback(ctx, check, NULL);
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
	SSL_CTX_sess_set_new_cb(ctx, keep_session);
	/* The error texts and the algorithms are fetched when they are first used: now. */
	SSL *s = SSL_new(ctx);
	SSL_free(s);
	ERR_clear_error();
	return s != NULL;
}

static SSL *begin(int dev)
{
	unsigned char a[16];
	SSL *s = SSL_new(ctx);
	if (!s || SSL_set_fd(s, dev) != 1 ||
	    (strcmp(set.ver, "ssl3") != 0 && inet_pton(AF_INET, set.host, a) != 1 && !strchr(set.host, ':') && set.host[0] &&
	     SSL_set_tlsext_host_name(s, set.host) != 1)) {
		SSL_free(s);
		return NULL;
	}
	if (session && !looking)
		SSL_set_session(s, session);
	SSL_set_connect_state(s);
	return s;
}

/* A step of the handshake: 1 it is over, 0 it waits (*ev for what), -1 it failed (why). */
static int step(SSL *s, short *ev)
{
	memset(&why, 0, sizeof why);
	ERR_clear_error();
	int r = SSL_do_handshake(s);
	if (r == 1)
		return 1;
	int e = SSL_get_error(s, r);
	*ev = e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN;
	if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
		return 0;
	if (!why.code[0]) {
		const char *t = ERR_reason_error_string(ERR_peek_last_error());
		snprintf(why.code, sizeof why.code, "tls");
		snprintf(why.text, sizeof why.text, "The device's TLS and con-ng's do not fit (%.100s).%s", t ? t : "broken off",
			 !set.old ? " Old SSL/TLS may." : tlsdev_has_ssl3() ? "" : " It may need SSL 3, RC4 or 3DES, which this unit does not have.");
	}
	return -1;
}

static bool to_pen(bool pen)
{
	signal(SIGPIPE, SIG_IGN);
	return !pen || pen_enter() == 0;
}

/* --- one look --- */

static void day_of(const ASN1_TIME *t, char out[11])
{
	struct tm d;
	out[0] = 0;
	if (t && ASN1_TIME_to_tm(t, &d) == 1 && d.tm_year >= -1900 && d.tm_year < 8100)
		snprintf(out, 11, "%04u-%02u-%02u", (unsigned)(d.tm_year + 1900) % 10000, (unsigned)(d.tm_mon + 1) % 100, (unsigned)d.tm_mday % 100);
}

static void names_of(const X509_NAME *n, char *out, size_t max)
{
	BIO *b = BIO_new(BIO_s_mem());
	out[0] = 0;
	if (b && n && X509_NAME_print_ex(b, n, 0, XN_FLAG_RFC2253 & ~ASN1_STRFLGS_ESC_MSB) >= 0) {
		int k = BIO_read(b, out, (int)max - 1);
		out[k > 0 ? k : 0] = 0;
	}
	BIO_free(b);
}

int tlsdev_look(int ctl, int dev, bool pen)
{
	struct dev_look l = { .code = "tls", .text = "con-ng could not make its TLS ready" };
	int fds[2], r = -1;
	struct pollfd first = { .fd = ctl, .events = POLLIN };
	looking = true;
	if (poll(&first, 1, 5000) != 1 || recv_with(ctl, &set, sizeof set, fds) != (ssize_t)sizeof set || !ready() ||
	    fcntl(dev, F_SETFL, fcntl(dev, F_GETFL) | O_NONBLOCK) || !to_pen(pen))
		goto out;
	SSL *s = begin(dev);
	int64_t end = now_ms() + SHAKE_MS;
	short ev = 0;
	while (s && (r = step(s, &ev)) == 0) {
		struct pollfd p = { .fd = dev, .events = ev };
		int64_t left = end - now_ms();
		if (left <= 0) {
			snprintf(l.text, sizeof l.text, "The device took the connection, and did not answer to TLS.");
			break;
		}
		poll(&p, 1, (int)left);
	}
	if (r < 0) {
		snprintf(l.code, sizeof l.code, "%s", why.code);
		snprintf(l.text, sizeof l.text, "%s", why.text);
	} else if (r == 1 && shown && sha384_of(shown, l.sha384)) {
		l.code[0] = l.text[0] = 0;
		snprintf(l.ver, sizeof l.ver, "%s", name_of(SSL_version(s)));
		snprintf(l.cipher, sizeof l.cipher, "%s", SSL_get_cipher_name(s));
		names_of(X509_get_subject_name(shown), l.subject, sizeof l.subject);
		names_of(X509_get_issuer_name(shown), l.issuer, sizeof l.issuer);
		day_of(X509_get0_notBefore(shown), l.from);
		day_of(X509_get0_notAfter(shown), l.until);
		key_of(shown, l.key, sizeof l.key);
		SSL_shutdown(s);
	}
out:
	return send_with(ctl, &l, sizeof l, -1, -1) ? 1 : 0;
}

/* --- a system's connections --- */

static void drop(struct conn *c)
{
	pump_free(&c->p);
	if (c->up) /* or OpenSSL gives up the session, because the browser broke off this one connection */
		SSL_set_shutdown(c->ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
	SSL_free(c->ssl);
	close(c->dev);
	close(c->plain);
	memset(c, 0, sizeof *c);
}

static bool tell(int ctl, int id)
{
	why.id = id;
	return send_with(ctl, &why, sizeof why, -1, -1) == 0;
}

/* The dialler has another connection for us. False: it has gone. */
static bool take(int ctl)
{
	struct dev_job j;
	int fds[2];
	ssize_t n = recv_with(ctl, &j, sizeof j, fds);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return true;
	if (n != (ssize_t)sizeof j || fds[1] < 0)
		return false;
	struct conn *c = NULL;
	for (int i = 0; i < set.most && !c; i++)
		if (!conns[i].ssl)
			c = &conns[i];
	SSL *s = c ? begin(fds[0]) : NULL;
	if (!s) {
		memset(&why, 0, sizeof why);
		snprintf(why.code, sizeof why.code, "busy");
		snprintf(why.text, sizeof why.text, "all places are taken");
		close(fds[0]);
		close(fds[1]);
		return tell(ctl, j.id);
	}
	*c = (struct conn){ .ssl = s, .id = j.id, .dev = fds[0], .plain = fds[1], .end = now_ms() + SHAKE_MS, .again = true };
	return true;
}

static bool work(int ctl, struct conn *c, int64_t now, short *ev)
{
	c->again = false;
	if (!c->up) {
		int r = now >= c->end ? -1 : step(c->ssl, ev);
		if (now >= c->end) {
			memset(&why, 0, sizeof why);
			snprintf(why.code, sizeof why.code, "tls");
			snprintf(why.text, sizeof why.text, "The device took the connection, and did not answer to TLS.");
		}
		if (r == 0)
			return true;
		int id = c->id;
		if (r < 0) {
			if (strcmp(why.code, "tls") == 0) { /* perhaps the old session's fault */
				SSL_SESSION_free(session);
				session = NULL;
			}
			drop(c);
			return tell(ctl, id);
		}
		if (!tell(ctl, id))
			return false;
		c->up = true;
		pump_start(&c->p, c->ssl, c->dev, c->plain, now);
	}
	switch (pump_run(&c->p, now)) {
	case PUMP_ON:
		return true;
	case PUMP_MORE:
		c->again = true;
		return true;
	default:
		drop(c);
		return true;
	}
}

int tlsdev_run(int ctl, bool pen)
{
	int fds[2];
	struct pollfd first = { .fd = ctl, .events = POLLIN };
	if (poll(&first, 1, 5000) != 1 || recv_with(ctl, &set, sizeof set, fds) != (ssize_t)sizeof set || set.most < 1 ||
	    set.most > MOST || !ready() || !to_pen(pen))
		return 1;
	short ev[MOST] = { 0 };
	int64_t rest = now_ms() + REST_MS;
	for (;;) {
		struct pollfd p[1 + 2 * MOST];
		int64_t now = now_ms(), next = rest;
		bool any = false;
		p[0] = (struct pollfd){ .fd = ctl, .events = POLLIN };
		for (int i = 0; i < set.most; i++) {
			struct conn *c = &conns[i];
			struct pollfd *a = &p[1 + 2 * i], *b = a + 1;
			*a = *b = (struct pollfd){ .fd = -1 };
			if (!c->ssl)
				continue;
			any = true;
			int64_t d = c->end;
			short want[2] = { ev[i], 0 };
			if (c->up) {
				pump_events(&c->p, &want[0], &want[1]);
				d = pump_deadline(&c->p);
			}
			if (want[0])
				*a = (struct pollfd){ .fd = c->dev, .events = want[0] };
			if (want[1])
				*b = (struct pollfd){ .fd = c->plain, .events = want[1] };
			if (c->again)
				next = now;
			else if (d < next)
				next = d;
		}
		if (any)
			rest = now + REST_MS;
		else if (now >= rest)
			return 0;
		int64_t wait = next - now;
		if (poll(p, 1 + 2 * (nfds_t)set.most, wait > 0 ? (int)wait : 0) < 0 && errno != EINTR)
			return 1;
		now = now_ms();
		for (int i = 0; i < set.most; i++) {
			struct conn *c = &conns[i];
			int64_t d = c->up ? pump_deadline(&c->p) : c->end;
			if (c->ssl && (c->again || p[1 + 2 * i].revents || p[2 + 2 * i].revents || now >= d) && !work(ctl, c, now, &ev[i]))
				return 1;
		}
		if (p[0].revents && !take(ctl))
			return 0;
	}
}
