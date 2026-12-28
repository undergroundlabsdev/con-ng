/* SPDX-License-Identifier: GPL-2.0-only */
/* The child for a session, between a service and a VNC server that this test plays. */
#include "t.h"
#include "dial.h"
#include "des.h"
#include "sandbox.h"
#include "screen.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>

static int svc, dev;
static pid_t pid;

static void spawn(struct screen_set set, bool look)
{
	int a[2], b[2];
	const int small = 16 * 1024;
	signal(SIGPIPE, SIG_IGN);
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, a) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, b) == 0);
	for (int i = 0; i < 2; i++) {
		setsockopt(a[i], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
		setsockopt(b[i], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
	}
	pid = fork();
	if (!pid) {
		close(a[0]);
		close(b[0]);
		fcntl(a[1], F_SETFL, O_NONBLOCK);
		fcntl(b[1], F_SETFL, O_NONBLOCK);
		_exit(look ? screen_look(a[1], b[1], set.rdp, false, false) : screen_run(a[1], b[1], &set, false));
	}
	close(a[1]);
	close(b[1]);
	svc = a[0];
	dev = b[0];
}

/* n bytes within 5 s: how many came. */
static size_t get(int fd, void *p, size_t n)
{
	size_t at = 0;
	while (at < n) {
		struct pollfd q = { .fd = fd, .events = POLLIN };
		if (poll(&q, 1, 5000) <= 0)
			break;
		ssize_t k = read(fd, (char *)p + at, n - at);
		if (k <= 0)
			break;
		at += (size_t)k;
	}
	return at;
}

static uint8_t fb[FRAME_MAX + 1];
static size_t fn;

/* The next frame's kind, its bytes in fb (with a NUL); -1: the end of all. */
static int next(void)
{
	uint8_t h[3];
	if (get(svc, h, 3) != 3)
		return -1;
	fn = (size_t)h[1] << 8 | h[2];
	if (fn > FRAME_MAX || get(svc, fb, fn) != fn)
		return -1;
	fb[fn] = 0;
	return h[0];
}

static void say(int kind, const void *p, size_t n)
{
	uint8_t m[3 + 5000] = { (uint8_t)kind, (uint8_t)(n >> 8), (uint8_t)n };
	memcpy(m + 3, p, n);
	CHECK(write(svc, m, 3 + n) == (ssize_t)(3 + n));
}
#define SAY(k, s) say(k, s, sizeof(s) - 1)

static void expect(int fd, const void *want, size_t n)
{
	uint8_t b[64];
	CHECK(get(fd, b, n) == n && memcmp(b, want, n) == 0);
}
#define EXPECT(fd, s) expect(fd, s, sizeof(s) - 1)
#define DEV(s) CHECK(write(dev, s, sizeof(s) - 1) == sizeof(s) - 1)

static struct screen_set plain(enum access a)
{
	return (struct screen_set){ .sec = SEC_VNC, .access = a, .idle_s = 3600 };
}

static void log_in(void)
{
	uint8_t want[16];
	vnc_answer("secret-1", 8, (const uint8_t *)"0123456789abcdef", want);
	SAY(5, "{\"user\":\"\",\"password\":\"secret-1\"}");
	DEV("RFB 003.008\n");
	EXPECT(dev, "RFB 003.008\n");
	DEV("\1\2");
	EXPECT(dev, "\2");
	DEV("0123456789abcdef");
	expect(dev, want, 16);
}

static void opened(struct screen_set set)
{
	spawn(set, false);
	log_in();
	DEV("\0\0\0\0");
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, set.view || set.access == ACCESS_WATCH ? "{\"ok\":true,\"sec\":\"vnc\",\"tls\":\"\",\"view\":true}"
								    : "{\"ok\":true,\"sec\":\"vnc\",\"tls\":\"\",\"view\":false}");
	CHECK_INT(next(), 0);
	CHECK_STR((char *)fb, "RFB 003.008\n");
	SAY(0, "RFB 003.008\n\1\0"); /* all at once */
	CHECK_INT(next(), 0);
	CHECK(fn == 6 && memcmp(fb, "\1\1\0\0\0\0", 6) == 0);
	EXPECT(dev, "\1");
}

static int ended(void)
{
	int st = -1;
	for (int i = 0; i < 500; i++) {
		if (waitpid(pid, &st, WNOHANG) == pid)
			return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
		usleep(10000);
	}
	kill(pid, SIGKILL);
	waitpid(pid, &st, 0);
	return -2;
}

TEST(a_session)
{
	opened(plain(ACCESS_USE));
	DEV("the screen's bytes");
	CHECK_INT(next(), 0);
	CHECK_STR((char *)fb, "the screen's bytes");
	SAY(0, "\4\1\0\0\0\0\0a");
	EXPECT(dev, "\4\1\0\0\0\0\0a");
	SAY(3, "");
	CHECK_INT(next(), 3);
	CHECK_INT(next(), -1);
	CHECK_INT(ended(), 0);
	char c;
	CHECK_INT(read(dev, &c, 1), 0); /* the device's side is closed too */
}

TEST(nothing_is_said_to_the_device_before_the_login_is_here)
{
	spawn(plain(ACCESS_USE), false);
	DEV("RFB 003.008\n");
	struct pollfd q = { .fd = dev, .events = POLLIN };
	CHECK_INT(poll(&q, 1, 300), 0);
	close(svc);
	CHECK_INT(ended(), 0);
}

TEST(power_is_told)
{
	opened(plain(ACCESS_MANAGE));
	SAY(0, "\xfa\0\1\3");
	EXPECT(dev, "\xfa\0\1\3");
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"power\":\"restart\"}");
}

TEST(a_refused_login)
{
	spawn(plain(ACCESS_USE), false);
	log_in();
	DEV("\0\0\0\1\0\0\0\3no\"");
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"error\":\"login\",\"text\":\"The device refused the login. The device says: no\\\"\"}");
	CHECK_INT(next(), 2);
	CHECK_INT(next(), -1);
	CHECK_INT(ended(), 0);
}

TEST(what_breaks_the_rules)
{
	static char big[4097];
	static const char many[] = "\5\0\2{}\5\0\2{}"; /* two logins */
	static const struct { const char *p; size_t n; } t[] = {
		{ many, sizeof many - 1 }, { "\0\0\1x", 4 }, { "\1\0\0", 3 }, { "\4\0\1x", 4 }, { "\5\0\2[]", 5 }, { "\5\0\0", 3 },
		{ "\5\0\13{\"user\":1}", 14 }, { "\5\0\15{\"stay\":true}", 16 }, { "\0\x40\1", 3 }, { "\6\0\0", 3 },
	};
	for (size_t i = 0; i < sizeof t / sizeof *t; i++)
		for (size_t cut = 0; cut < t[i].n; cut++) {
			spawn(plain(ACCESS_USE), false);
			CHECK(write(svc, t[i].p, cut) == (ssize_t)cut);
			if (cut)
				usleep(2000);
			(void)!write(svc, t[i].p + cut, t[i].n - cut); /* the child may have seen enough already */
			CHECK_INT(next(), 2);
			CHECK_STR((char *)fb, "breaks the rules of the stream");
			CHECK_INT(ended(), 0);
			close(svc);
			close(dev);
		}
	spawn(plain(ACCESS_USE), false);
	memset(big, ' ', sizeof big);
	say(5, big, sizeof big);
	CHECK_INT(next(), 2);
	CHECK_INT(ended(), 0);
	/* once it is open: only "stay" */
	opened(plain(ACCESS_USE));
	SAY(5, "{\"stay\":true}");
	SAY(0, "\4\1\0\0\0\0\0a");
	EXPECT(dev, "\4\1\0\0\0\0\0a");
	SAY(5, "{}");
	CHECK_INT(next(), 2);
	CHECK_INT(ended(), 0);
}

TEST(the_limits_of_time)
{
	screen_times.login = 300;
	screen_times.browser = 300;
	spawn(plain(ACCESS_USE), false);
	SAY(5, "{}");
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"error\":\"device\",\"text\":\"The device did not finish the login in time.\"}");
	CHECK_INT(ended(), 0);
	spawn(plain(ACCESS_USE), false);
	log_in();
	DEV("\0\0\0\0");
	CHECK_INT(next(), 5);
	CHECK_INT(next(), 0);
	CHECK_INT(next(), 2);
	CHECK_STR((char *)fb, "No browser came for this screen.");
	CHECK_INT(ended(), 0);
}

static int after_pictures(void)
{
	int k;
	while ((k = next()) == 0)
		;
	return k;
}

TEST(idle)
{
	struct screen_set set = plain(ACCESS_USE);
	set.idle_s = 2;
	opened(set);
	/* a picture that changes does not count */
	for (int i = 0; i < 14; i++) {
		DEV("picture");
		usleep(100000);
	}
	CHECK_INT(after_pictures(), 5);
	CHECK_STR((char *)fb, "{\"idle_s\":1}");
	SAY(5, "{\"stay\":true}");
	CHECK_INT(after_pictures(), 5);
	CHECK_STR((char *)fb, "{\"idle_s\":0}");
	CHECK_INT(after_pictures(), 5); /* asked again */
	SAY(0, "\4\1\0\0\0\0\0a"); /* a key counts */
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"idle_s\":0}");
	CHECK_INT(next(), 5);
	CHECK_INT(next(), 2);
	CHECK_STR((char *)fb, "ended: nobody used the keys or the mouse");
	CHECK_INT(ended(), 0);
}

static long memory(void)
{
	char path[64], line[128];
	long kb = 0;
	snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
	FILE *f = fopen(path, "r");
	while (f && fgets(line, sizeof line, f))
		sscanf(line, "VmRSS: %ld", &kb);
	if (f)
		fclose(f);
	return kb;
}

TEST(sides_that_do_not_read)
{
	opened(plain(ACCESS_USE));
	fcntl(dev, F_SETFL, O_NONBLOCK);
	static char much[8192];
	long before = memory(), all = 0;
	/* the browser takes nothing: the device is not read any more */
	for (int i = 0; i < 3000; i++) {
		ssize_t n = write(dev, much, sizeof much);
		if (n > 0)
			all += n;
		else
			usleep(200);
	}
	CHECK(all < 200 * 1024);
	CHECK(memory() < before + 512);
	/* and it goes on where it was */
	long got = 0;
	while (got < all && next() == 0)
		got += (long)fn;
	CHECK_INT(got, all);
	/* nor is it a loop that burns the processor: the device closes while the browser takes nothing */
	for (int i = 0; i < 200; i++)
		(void)!write(dev, much, sizeof much);
	close(dev);
	struct timespec a, b;
	clockid_t c;
	CHECK_INT(clock_getcpuclockid(pid, &c), 0);
	clock_gettime(c, &a);
	usleep(500000);
	clock_gettime(c, &b);
	CHECK((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < 100);
}

/* The device's end of TLS with a certificate of its own, whose SHA-384 is put into set. */
static SSL *tls_device(struct screen_set *set)
{
	EVP_PKEY *key = EVP_EC_gen("P-384");
	X509 *cert = X509_new();
	unsigned char *der = NULL, h[48];
	SSL_CTX *c = SSL_CTX_new(TLS_server_method());
	X509_gmtime_adj(X509_getm_notBefore(cert), 0);
	X509_gmtime_adj(X509_getm_notAfter(cert), 1000);
	X509_set_pubkey(cert, key);
	X509_sign(cert, key, EVP_sha384());
	int n = i2d_X509(cert, &der);
	EVP_Digest(der, (size_t)n, h, NULL, EVP_sha384(), NULL);
	for (int i = 0; i < 48; i++)
		snprintf(set->tls.sha384 + 2 * i, 3, "%02x", h[i]);
	SSL_CTX_use_certificate(c, cert);
	SSL_CTX_use_PrivateKey(c, key);
	SSL *t = SSL_new(c);
	SSL_CTX_free(c);
	X509_free(cert);
	EVP_PKEY_free(key);
	OPENSSL_free(der);
	return t;
}

/* A session with x509-none open. */
static SSL *opened_tls(void)
{
	struct screen_set set = { .sec = SEC_X509_NONE, .access = ACCESS_USE, .idle_s = 3600 };
	SSL *t = tls_device(&set);
	spawn(set, false);
	SAY(5, "{}");
	DEV("RFB 003.008\n");
	EXPECT(dev, "RFB 003.008\n");
	DEV("\1\x13");
	EXPECT(dev, "\x13");
	DEV("\0\2");
	EXPECT(dev, "\0\2");
	DEV("\0\1\0\0\1\x04");
	EXPECT(dev, "\0\0\1\x04");
	DEV("\1");
	SSL_set_fd(t, dev);
	CHECK_INT(SSL_accept(t), 1);
	CHECK_INT(SSL_write(t, "\0\0\0\0", 4), 4);
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"ok\":true,\"sec\":\"x509-none\",\"tls\":\"1.3\",\"view\":false}");
	CHECK_INT(next(), 0);
	SAY(0, "RFB 003.008\n\1\0");
	CHECK_INT(next(), 0);
	char b;
	CHECK_INT(SSL_read(t, &b, 1), 1);
	return t;
}

TEST(new_keys_without_end)
{
	screen_times.stuck = 1500;
	SSL *t = opened_tls();
	fcntl(dev, F_SETFL, O_NONBLOCK);
#ifdef __SANITIZE_ADDRESS__
	const long most = 1 << 20; /* the sanitizer keeps what is freed */
#else
	const long most = 512;
#endif
	long before = memory(), asked = 0, grown = before;
	int64_t end = time(NULL) + 6;
	int st = 0;
	while (time(NULL) < end && waitpid(pid, &st, WNOHANG) == 0) {
		SSL_key_update(t, SSL_KEY_UPDATE_REQUESTED); /* not while the last one is being sent */
		if (SSL_do_handshake(t) == 1)
			asked++;
		else
			usleep(20);
		long now = memory(); /* 0: it has ended */
		if (now > grown)
			grown = now;
		if (grown > before + most)
			break;
	}
	CHECK(asked > 500);
	CHECK(grown <= before + most);
	CHECK_INT(next(), 2);
	CHECK_STR((char *)fb, "The device does not take what is sent.");
	kill(pid, SIGKILL);
	SSL_free(t);
}

/* A device that asks without end and takes the answers: the processor is not its own. */
TEST(new_keys_without_end_and_read)
{
	SSL *t = opened_tls();
	fcntl(dev, F_SETFL, O_NONBLOCK);
	int64_t end = time(NULL) + 20;
	int st = 0;
	long asked = 0;
	char b[64];
	while (time(NULL) < end && waitpid(pid, &st, WNOHANG) == 0) {
		SSL_key_update(t, SSL_KEY_UPDATE_REQUESTED);
		if (SSL_do_handshake(t) == 1)
			asked++;
		if (SSL_read(t, b, sizeof b) <= 0 && asked % 50 == 0)
			usleep(100);
	}
	CHECK(asked > 1000);
	CHECK(time(NULL) < end);
	CHECK_INT(next(), 2);
	CHECK_STR((char *)fb, "The device asks for new keys again and again.");
	kill(pid, SIGKILL);
	SSL_free(t);
}

/* A device that takes its time with an answer, but takes it, goes on. */
TEST(new_keys_now_and_then)
{
	screen_times.stuck = 1500;
	SSL *t = opened_tls();
	for (int i = 0; i < 400; i++) {
		CHECK_INT(SSL_key_update(t, SSL_KEY_UPDATE_REQUESTED), 1);
		CHECK_INT(SSL_do_handshake(t), 1);
	}
	CHECK_INT(SSL_write(t, "picture", 7), 7);
	CHECK_INT(next(), 0);
	CHECK_STR((char *)fb, "picture");
	SAY(0, "\4\1\0\0\0\0\0a");
	char b[8];
	CHECK_INT(SSL_read(t, b, 8), 8);
	CHECK(memcmp(b, "\4\1\0\0\0\0\0a", 8) == 0);
	SSL_free(t);
}

static int64_t ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void *drip(void *arg)
{
	for (int i = 0; i < 20000; i++)
		if (arg ? SSL_write(arg, "x", 1) != 1 : write(dev, "x", 1) != 1)
			break;
	return NULL;
}

/* Bytes that come one by one go on in few pieces, and a lone one at once. */
TEST(small_pieces_are_joined)
{
	for (int with = 0; with < 2; with++) {
		SSL *t = NULL;
		if (with)
			t = opened_tls();
		else
			opened(plain(ACCESS_USE));
		int64_t began = ms();
		pthread_t p;
		size_t got = 0;
		int frames = 0;
		REQUIRE(pthread_create(&p, NULL, drip, t) == 0);
		while (got < 20000 && next() == 0) {
			got += fn;
			frames++;
		}
		pthread_join(p, NULL);
		int64_t took = ms() - began;
		CHECK_INT(got, 20000);
		CHECK(frames <= took / 5 + 10);
		began = ms();
		if (with)
			SSL_write(t, "y", 1);
		else
			DEV("y");
		CHECK_INT(next(), 0);
		CHECK(ms() - began < 100);
		SSL_free(t);
	}
}

TEST(nobody_is_there_any_more)
{
	opened(plain(ACCESS_USE));
	close(svc);
	CHECK_INT(ended(), 0);
	opened(plain(ACCESS_USE));
	close(dev);
	CHECK_INT(next(), 3);
	CHECK_INT(ended(), 0);
	spawn(plain(ACCESS_USE), false);
	SAY(5, "{}");
	close(dev);
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"error\":\"device\",\"text\":\"The device has closed the connection.\"}");
}

TEST(the_look)
{
	char line[300] = "";
	spawn(plain(ACCESS_USE), true);
	EXPECT(dev, "");
	DEV("RFB 003.008\n");
	EXPECT(dev, "RFB 003.008\n");
	DEV("\3\2\1\x1e");
	get(svc, line, sizeof line - 1);
	CHECK_STR(line, "{\"ok\":true,\"sec\":[\"vnc\",\"none\"],\"others\":\"Apple's login\",\"cert\":\"\",\"ver\":\"\"}\n");
	CHECK_INT(ended(), 0);
	spawn(plain(ACCESS_USE), true);
	DEV("HTTP/1.1 400 Bad\r\n");
	memset(line, 0, sizeof line);
	get(svc, line, sizeof line - 1);
	CHECK_STR(line, "{\"error\":\"device\",\"text\":\"This is not a VNC server.\"}\n");
}

/* --- RDP; its login is test_px_rdp's --- */

#define REQUEST_NLA "\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\x0b\0\0\0"
#define REQUEST_TLS "\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\1\0\0\0"
#define CONFIRM(s) "\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\0\x08\0" s "\0\0\0"

TEST(rdp_without_a_login)
{
	struct screen_set set = { .rdp = true, .rsec = RDP_TLS, .access = ACCESS_USE, .idle_s = 2 };
	SSL *t = tls_device(&set);
	spawn(set, false);
	struct pollfd q = { .fd = dev, .events = POLLIN };
	CHECK_INT(poll(&q, 1, 200), 0); /* nothing before the service's word */
	SAY(5, "{}");
	EXPECT(dev, REQUEST_TLS);
	DEV(CONFIRM("\1"));
	SSL_set_fd(t, dev);
	CHECK_INT(SSL_accept(t), 1);
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"ok\":true,\"sec\":\"tls\",\"tls\":\"1.3\",\"view\":false}");
	CHECK_INT(next(), 0);
	CHECK(fn == 19 && memcmp(fb, CONFIRM("\1"), 19) == 0);
	char b[16];
	SAY(0, "\3\0\0\x08join");
	CHECK_INT(SSL_read(t, b, 16), 8);
	CHECK(memcmp(b, "\3\0\0\x08join", 8) == 0);
	CHECK_INT(SSL_write(t, "picture", 7), 7);
	CHECK_INT(next(), 0);
	CHECK_STR((char *)fb, "picture");
	/* what the viewer says by itself does not count, a key does */
	for (int i = 0; i < 8; i++) {
		usleep(100000);
		SAY(0, "\3\0\0\x08mine");
	}
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"idle_s\":1}");
	SAY(0, "\x04\x04\0\x1e");
	CHECK_INT(next(), 5);
	CHECK_STR((char *)fb, "{\"idle_s\":0}");
	SAY(0, "\3\0\0\1");
	CHECK_INT(next(), 2);
	CHECK_STR((char *)fb, "This browser sent something that con-ng does not know.");
	CHECK_INT(ended(), 0);
	SSL_free(t);
}

/* A server that takes nothing: the browser is not read any more, whatever the viewer says of itself. */
TEST(rdp_answers_that_are_not_taken)
{
	struct screen_set set = { .rdp = true, .rsec = RDP_TLS, .access = ACCESS_USE, .idle_s = 3600 };
	SSL *t = tls_device(&set);
	spawn(set, false);
	SAY(5, "{}");
	EXPECT(dev, REQUEST_TLS);
	DEV(CONFIRM("\1"));
	SSL_set_fd(t, dev);
	CHECK_INT(SSL_accept(t), 1);
	CHECK_INT(next(), 5);
	CHECK_INT(next(), 0);
	/* one frame with a thousand messages of 8 bytes, again and again */
	static uint8_t m[3 + 8000], b[8000];
	m[1] = 8000 >> 8;
	m[2] = 8000 & 255;
	for (int i = 0; i < 1000; i++)
		memcpy(m + 3 + 8 * i, "\3\0\0\x08mine", 8);
	fcntl(svc, F_SETFL, O_NONBLOCK);
	long before = memory(), all = 0;
	for (int i = 0; i < 3000; i++) {
		size_t at = (size_t)all % sizeof m;
		ssize_t n = write(svc, m + at, sizeof m - at);
		if (n > 0)
			all += n;
		else
			usleep(200);
	}
	CHECK(all < 600 * 1024);
	CHECK(memory() < before + 512);
	fcntl(svc, F_SETFL, 0);
	/* it takes them again: all come, in order */
	long want = all / (long)sizeof m * 8000 + (all % (long)sizeof m > 3 ? all % (long)sizeof m - 3 : 0), got = 0;
	while (got < want) {
		int n = SSL_read(t, b, sizeof b);
		if (n <= 0)
			break;
		for (int i = 0; i < n; i++)
			if (b[i] != m[3 + (got + i) % 8])
				CHECK(!"in order");
		got += n;
	}
	CHECK_INT(got, want);
	SSL_free(t);
}

TEST(rdp_another_certificate)
{
	struct screen_set set = { .rdp = true, .rsec = RDP_NLA, .access = ACCESS_USE };
	SSL *t = tls_device(&set);
	set.tls.sha384[5] ^= 1;
	spawn(set, false);
	SAY(5, "{\"user\":\"op\",\"password\":\"secret-1\"}");
	EXPECT(dev, REQUEST_NLA);
	DEV(CONFIRM("\2"));
	SSL_set_fd(t, dev);
	SSL_accept(t);
	CHECK_INT(next(), 5);
	CHECK(strncmp((char *)fb, "{\"error\":\"cert\",", 16) == 0);
	CHECK_INT(next(), 2);
	char b[64];
	CHECK(SSL_read(t, b, sizeof b) <= 0); /* nothing of the login */
	CHECK_INT(ended(), 0);
	SSL_free(t);
}

TEST(rdp_closes_before_it_is_open)
{
	struct screen_set set = { .rdp = true, .rsec = RDP_NLA, .access = ACCESS_USE };
	SSL *t = tls_device(&set);
	for (int proper = 0; proper < 2; proper++) {
		spawn(set, false);
		SAY(5, "{\"user\":\"op\",\"password\":\"secret-1\"}");
		EXPECT(dev, REQUEST_NLA);
		DEV(CONFIRM("\2"));
		SSL_clear(t);
		SSL_set_fd(t, dev);
		CHECK_INT(SSL_accept(t), 1);
		char b[64];
		CHECK(SSL_read(t, b, sizeof b) > 0);
		if (proper)
			SSL_shutdown(t);
		close(dev);
		CHECK_INT(next(), 5);
		CHECK_STR((char *)fb, "{\"error\":\"device\",\"text\":\"The device has closed the connection.\"}");
		CHECK_INT(ended(), 0);
	}
	SSL_free(t);
}

TEST(rdp_the_look)
{
	static char line[4000];
	struct screen_set set = { .rdp = true };
	for (int nla = 0; nla < 2; nla++) {
		SSL *t = tls_device(&set);
		spawn(set, true);
		EXPECT(dev, REQUEST_NLA);
		if (nla)
			DEV(CONFIRM("\2"));
		else
			DEV(CONFIRM("\1"));
		SSL_set_fd(t, dev);
		CHECK_INT(SSL_accept(t), 1);
		if (nla) {
			uint8_t b[200];
			int n = SSL_read(t, b, sizeof b);
			CHECK(n > 50 && b[0] == 0x30 && memmem(b, (size_t)n, "NTLMSSP\0\1", 9));
			/* version 6 and a token: enough to know it */
			CHECK_INT(SSL_write(t, "\x30\x11\xa0\3\2\1\6\xa1\x0a\x30\x08\x30\6\xa0\4\4\2xy", 19), 19);
		}
		memset(line, 0, sizeof line);
		get(svc, line, sizeof line - 1);
		CHECK(strncmp(line, nla ? "{\"ok\":true,\"sec\":[\"nla\"],\"others\":\"\",\"cert\":\"MII" : "{\"ok\":true,\"sec\":[\"tls\"],\"others\":\"\",\"cert\":\"MII", 40) == 0);
		CHECK(strstr(line, "\",\"ver\":\"1.3\"}\n") != NULL);
		CHECK_INT(ended(), 0);
		SSL_free(t);
	}
	spawn(set, true);
	DEV("\3\0\0\x0b\6\xd0\0\0\0\0\0");
	memset(line, 0, sizeof line);
	get(svc, line, sizeof line - 1);
	CHECK(strstr(line, "{\"error\":\"refused\"") == line && strstr(line, "old encryption"));
}

static int in_the_box(void (*f)(void))
{
	int st;
	pid_t p = fork();
	if (!p) {
		if (sandbox_private())
			_exit(99);
		if (sandbox_enter())
			_exit(errno == EINVAL || errno == ENOSYS ? 98 : 99);
		f();
		_exit(0);
	}
	waitpid(p, &st, 0);
	return WIFSIGNALED(st) ? WTERMSIG(st) : -WEXITSTATUS(st);
}

static void f_socket(void) { socket(AF_INET, SOCK_STREAM, 0); }
static void f_open(void) { (void)!open("/etc/passwd", O_RDONLY); }
static void f_exec(void) { execl("/bin/true", "true", (char *)NULL); }
static void f_kill(void) { kill(getppid(), 0); }
static void f_tgkill(void) { syscall(SYS_tgkill, getpid(), getpid(), 0); }
static void f_ptrace(void) { syscall(SYS_ptrace, 16, getppid(), 0, 0); }
static void f_vm(void) { syscall(SYS_process_vm_readv, getppid(), 0, 0, 0, 0, 0); }
static void f_prctl(void) { prctl(PR_SET_DUMPABLE, 1); }
static void f_fork(void) { syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0); }
static void f_run(void) { syscall(SYS_mprotect, (uintptr_t)&svc & ~4095ul, 4096, 7); }
static void f_dup(void) { dup(0); }
static void f_nothing(void)
{
	struct timespec t;
	char b[8];
	clock_gettime(CLOCK_MONOTONIC, &t);
	poll(NULL, 0, 1);
	free(malloc(1 << 20));
	(void)!read(-1, b, 1);
	recv(-1, b, 1, 0);
	send(-1, b, 1, 0);
}

TEST(the_sandbox)
{
#ifdef __SANITIZE_ADDRESS__
	int fine = 0; /* the sanitizer's own calls: only what ends it is looked at */
#else
	int fine = in_the_box(f_nothing);
#endif
	/* qemu-user sets no filter. Only test_units_qemu.sh may say that it is there: on a unit this must fail. */
	if (getenv("T_QEMU_USER") && in_the_box(f_nothing) == -98)
		t_skip("qemu-user sets no filter: nothing would be asked");
	CHECK_INT(fine, 0);
	void (*const bad[])(void) = { f_socket, f_open, f_exec, f_kill, f_tgkill, f_ptrace, f_vm, f_prctl, f_fork, f_run, f_dup };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
		CHECK_INT(in_the_box(bad[i]), SIGSYS);
}

static bool refused(const char *text)
{
	struct sockaddr_in6 a = { .sin6_family = AF_INET6 };
	struct sockaddr_in b = { .sin_family = AF_INET };
	if (inet_pton(AF_INET6, text, &a.sin6_addr) == 1)
		return dial_refused((struct sockaddr *)&a);
	CHECK_INT(inet_pton(AF_INET, text, &b.sin_addr), 1);
	return dial_refused((struct sockaddr *)&b);
}

TEST(addresses)
{
	static const char *no[] = { "0.0.0.0", "0.1.2.3", "127.0.0.1", "127.9.9.9", "224.0.0.1", "239.1.1.1", "240.0.0.1", "255.255.255.255", "::", "::1",
		"ff02::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::127.0.0.1", "64:ff9b::127.0.0.1", "2002:7f00:1::", "::ffff:224.0.0.1" };
	static const char *yes[] = { "192.0.2.31", "10.0.0.1", "2001:db8::1", "fe80::1", "fd00::5", "::ffff:192.0.2.1", "64:ff9b::192.0.2.1" };
	for (size_t i = 0; i < sizeof no / sizeof *no; i++)
		if (!refused(no[i]))
			CHECK_STR(no[i], "refused");
	for (size_t i = 0; i < sizeof yes / sizeof *yes; i++)
		if (refused(yes[i]))
			CHECK_STR(yes[i], "taken");
}
