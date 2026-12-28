/* SPDX-License-Identifier: GPL-2.0-only */
/* pump: the bytes of one connection, its ends, and its memory; over socket pairs. */
#include "t.h"

#include <openssl/ec.h>
#include <openssl/x509.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>

#include "pump.h"

static struct pump p;
static SSL *peer; /* the one who has TLS with the pump */
static int plain; /* the one on the plain side */
static int peerfd;

static SSL_CTX *server(void)
{
	SSL_CTX *c = SSL_CTX_new(TLS_server_method());
	EVP_PKEY *k = EVP_EC_gen("P-384");
	X509 *x = X509_new();
	X509_gmtime_adj(X509_getm_notBefore(x), 0);
	X509_gmtime_adj(X509_getm_notAfter(x), 86400);
	X509_set_pubkey(x, k);
	X509_sign(x, k, EVP_sha384());
	CHECK(SSL_CTX_use_certificate(c, x) == 1 && SSL_CTX_use_PrivateKey(c, k) == 1);
	X509_free(x);
	EVP_PKEY_free(k);
	SSL_CTX_set_mode(c, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS);
	return c;
}

static void up(void)
{
	int a[2], b[2];
	signal(SIGPIPE, SIG_IGN); /* as in the programs */
	SSL_CTX *sc = server(), *cc = SSL_CTX_new(TLS_client_method());
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, b) == 0);
	SSL *s = SSL_new(sc);
	peer = SSL_new(cc);
	SSL_set_fd(s, a[0]);
	SSL_set_fd(peer, peerfd = a[1]);
	SSL_set_accept_state(s);
	SSL_set_connect_state(peer);
	for (int i = 0; i < 20; i++) {
		SSL_do_handshake(peer);
		SSL_do_handshake(s);
	}
	REQUIRE(SSL_is_init_finished(s) && SSL_is_init_finished(peer));
	SSL_CTX_free(sc);
	SSL_CTX_free(cc);
	plain = b[1];
	pump_start(&p, s, a[0], b[0], 0);
}

static void down(void)
{
	pump_free(&p);
	SSL_free(p.ssl);
	SSL_free(peer);
	close(p.net);
	close(p.plain);
	close(plain);
	close(peerfd);
}

static enum pump_state go(int64_t now)
{
	enum pump_state s = PUMP_MORE;
	for (int i = 0; i < 100 && s == PUMP_MORE; i++)
		s = pump_run(&p, now);
	return s;
}

TEST(both_ways_and_no_memory_at_rest)
{
	char b[64] = "";
	up();
	CHECK_INT(go(0), PUMP_ON);
	CHECK(SSL_write(peer, "hello", 5) == 5);
	CHECK_INT(go(1), PUMP_ON);
	CHECK(read(plain, b, sizeof b) == 5 && !memcmp(b, "hello", 5));
	CHECK(write(plain, "world!", 6) == 6);
	CHECK_INT(go(2), PUMP_ON);
	CHECK(SSL_read(peer, b, sizeof b) == 6 && !memcmp(b, "world!", 6));
	CHECK_INT(p.from_net, 5);
	CHECK_INT(p.from_plain, 6);
	CHECK(!p.in && !p.out);
	down();
}

/* 20 MB of numbers each way at once, with readers of all speeds. */
TEST(much)
{
	enum { ALL = 20 << 20 };
	static uint8_t in[ALL], out[ALL], b[70000];
	uint32_t r = 88172645u;
	size_t sent[2] = { 0 }, got[2] = { 0 };
	enum pump_state s = PUMP_ON;
	up();
	for (size_t i = 0; i < ALL; i++) {
		r ^= r << 13, r ^= r >> 17, r ^= r << 5;
		in[i] = (uint8_t)r;
		out[i] = (uint8_t)(r >> 8);
	}
	for (int i = 0; (got[0] < ALL || got[1] < ALL) && i < 4000000 && s <= PUMP_MORE; i++) {
		r ^= r << 13, r ^= r >> 17, r ^= r << 5;
		size_t n = r % sizeof b + 1, k;
		k = ALL - sent[0] < 40000 ? ALL - sent[0] : 40000; /* (one that waits is to be tried again with the same) */
		if (k && (r & 0x10000)) {
			int w = SSL_write(peer, in + sent[0], (int)k);
			sent[0] += w > 0 ? (size_t)w : 0;
		}
		k = ALL - sent[1] < n ? ALL - sent[1] : n;
		if (k && (r & 0x20000)) {
			ssize_t w = write(plain, out + sent[1], k);
			sent[1] += w > 0 ? (size_t)w : 0;
		}
		s = pump_run(&p, 0);
		if (r & 0x40000) {
			ssize_t w = read(plain, b, n);
			REQUIRE(w <= 0 || !memcmp(b, in + got[0], (size_t)w));
			got[0] += w > 0 ? (size_t)w : 0;
		}
		if (r & 0x80000) {
			int w = SSL_read(peer, b, (int)n);
			REQUIRE(w <= 0 || !memcmp(b, out + got[1], (size_t)w));
			got[1] += w > 0 ? (size_t)w : 0;
		}
	}
	CHECK_INT(got[0], ALL);
	CHECK_INT(got[1], ALL);
	down();
}

/* A reader that does not read: the pump stops reading the other side, and waits for it alone. */
TEST(slow)
{
	static char b[65536];
	short net, pl;
	size_t sent = 0;
	up();
	for (int i = 0; i < 1000; i++) {
		ssize_t n = write(plain, b, sizeof b);
		sent += n > 0 ? (size_t)n : 0;
		CHECK(pump_run(&p, 0) <= PUMP_MORE);
	}
	CHECK(sent < 2 << 20);
	CHECK_INT(go(0), PUMP_ON);
	pump_events(&p, &net, &pl);
	CHECK_INT(net, POLLIN | POLLOUT);
	CHECK_INT(pl, 0);
	down();
}

TEST(a_proper_end_of_the_net)
{
	char b[64];
	short net, pl;
	up();
	CHECK(SSL_write(peer, "last", 4) == 4 && SSL_shutdown(peer) == 0);
	CHECK_INT(go(5), PUMP_ON);
	CHECK(read(plain, b, sizeof b) == 4 && read(plain, b, sizeof b) == 0);
	CHECK(write(plain, "answer", 6) == 6); /* the other direction goes on */
	CHECK_INT(go(6), PUMP_ON);
	CHECK(SSL_read(peer, b, sizeof b) == 6);
	pump_events(&p, &net, &pl);
	CHECK(net == 0 && pl == POLLIN);
	CHECK_INT(pump_deadline(&p), 5 + PUMP_HALF_MS);
	shutdown(plain, SHUT_WR);
	CHECK_INT(go(7), PUMP_ENDED);
	CHECK(SSL_read(peer, b, sizeof b) == 0 && SSL_get_shutdown(peer) & SSL_RECEIVED_SHUTDOWN);
	down();
}

TEST(a_proper_end_of_the_plain_side)
{
	char b[64];
	up();
	CHECK(write(plain, "last", 4) == 4 && shutdown(plain, SHUT_WR) == 0);
	CHECK_INT(go(5), PUMP_ON);
	CHECK(SSL_read(peer, b, sizeof b) == 4);
	int n = SSL_read(peer, b, sizeof b);
	CHECK_INT(SSL_get_error(peer, n), SSL_ERROR_ZERO_RETURN); /* close_notify, not a broken line */
	CHECK(SSL_write(peer, "more", 4) == 4);
	CHECK_INT(go(6), PUMP_ON);
	CHECK(read(plain, b, sizeof b) == 4);
	CHECK_INT(go(5 + PUMP_HALF_MS), PUMP_BROKEN);
	down();
}

TEST(broken_ends)
{
	char b[64];
	up();
	CHECK(SSL_write(peer, "part", 4) == 4);
	close(peerfd); /* no close_notify: whoever reads on the plain side is not told of a proper end */
	peerfd = -1;
	CHECK_INT(go(0), PUMP_BROKEN);
	down();
	up();
	close(plain); /* whole: broken, too; and the user gets no close_notify */
	plain = -1;
	CHECK_INT(go(0), PUMP_BROKEN);
	pump_free(&p);
	SSL_free(p.ssl);
	p.ssl = NULL;
	close(p.net);
	p.net = -1;
	int n = SSL_read(peer, b, sizeof b);
	CHECK(SSL_get_error(peer, n) != SSL_ERROR_ZERO_RETURN);
	down();
}

TEST(idle)
{
	up();
	CHECK_INT(go(100), PUMP_ON);
	CHECK_INT(pump_deadline(&p), PUMP_IDLE_MS);
	CHECK(write(plain, "x", 1) == 1);
	CHECK_INT(go(100), PUMP_ON);
	CHECK_INT(pump_deadline(&p), 100 + PUMP_IDLE_MS);
	CHECK_INT(go(99 + PUMP_IDLE_MS), PUMP_ON);
	CHECK_INT(go(100 + PUMP_IDLE_MS), PUMP_BROKEN);
	down();
}
