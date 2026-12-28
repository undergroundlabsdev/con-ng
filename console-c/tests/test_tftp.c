/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tftp: the recovery store's TFTP server against a client written here, packet by packet, as
 * console/internal/recovery's tests. Each test's server runs in a process of its own, on the
 * loopback of a network namespace of the test's own: nothing listens on the machine. Where
 * there are no such namespaces the tests of the network are left out, unless T_LOOPBACK=1
 * says that the machine's own loopback may be used.
 */
#include "t.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <sched.h>
#include <stdbool.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>

#include "tftp.h"

static char dir[4096], logp[4200];
static struct sockaddr_in server;
static pid_t pid;
static int stop_w = -1;

static bool put_text(const char *p, const char *s)
{
	int fd = open(p, O_WRONLY);
	bool ok = fd >= 0 && write(fd, s, strlen(s)) == (ssize_t)strlen(s);
	if (fd >= 0)
		close(fd);
	return ok;
}

static bool own_net(void)
{
	char m[64];
	unsigned u = getuid(), g = getgid();
	if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
		return getenv("T_LOOPBACK") != NULL;
	put_text("/proc/self/setgroups", "deny");
	snprintf(m, sizeof m, "%u %u 1", u, u);
	put_text("/proc/self/uid_map", m);
	snprintf(m, sizeof m, "%u %u 1", g, g);
	put_text("/proc/self/gid_map", m);
	struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP};
	int s = socket(AF_INET, SOCK_DGRAM, 0);
	bool ok = s >= 0 && ioctl(s, SIOCSIFFLAGS, &r) == 0;
	close(s);
	return ok;
}

static void to_log(void *arg, const char *l)
{
	(void)arg;
	int fd = open(logp, O_WRONLY | O_CREAT | O_APPEND, 0600);
	dprintf(fd, "%s\n", l);
	close(fd);
}

static void up_log(void *arg, const char *n, const char *h, int64_t size)
{
	char l[300];
	snprintf(l, sizeof l, "UP %s %s %lld", n, h, (long long)size);
	to_log(arg, l);
}

static int confirms;
static ssize_t count_confirm(int fd, const void *p, size_t n, const struct sockaddr *to, socklen_t tl)
{
	confirms++;
	if (confirms == 2) { /* a kernel that refuses the flag: the packet goes without it */
		errno = EOPNOTSUPP;
		return -1;
	}
	char l[64];
	const unsigned char *b = p;
	snprintf(l, sizeof l, "CONFIRM %d %d", b[1], b[2] << 8 | b[3]);
	to_log(NULL, l);
	return sendto(fd, p, n, MSG_CONFIRM, to, tl);
}

/* The server started; false: no network of our own (the test is left out). */
static bool serve(struct tftp_cfg c)
{
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(logp, sizeof logp, "%s/.log", dir);
	if (!own_net()) {
		printf("     (left out: no network namespace; T_LOOPBACK=1 uses the loopback)\n");
		return false;
	}
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), p[2];
	socklen_t l = sizeof server;
	server = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	if (tftp_want_iface(fd, AF_INET) != 0 || bind(fd, (void *)&server, l) != 0 || getsockname(fd, (void *)&server, &l) != 0 || pipe(p) != 0) {
		CHECK(!"the server's socket");
		return false;
	}
	c.dir = rstore_dir(dir);
	c.log = to_log;
	c.uploaded = up_log;
	pid = fork();
	if (pid == 0) {
		close(p[1]);
		struct tftp *t = tftp_new(&c, &fd, 1);
		int rc = t == NULL ? 1 : tftp_run(t, p[0]);
		tftp_free(t);
		close(c.dir);
		exit(rc != 0);
	}
	close(p[0]);
	close(fd);
	close(c.dir);
	stop_w = p[1];
	return true;
}

/* The server stopped: it ended well (no sanitizer's word either). */
static void done(void)
{
	int st = -1;
	close(stop_w);
	CHECK(waitpid(pid, &st, 0) == pid && st == 0);
}

static const char *slurp_log(void)
{
	static char b[20000];
	int fd = open(logp, O_RDONLY);
	ssize_t n = fd < 0 ? 0 : read(fd, b, sizeof b - 1);
	if (fd >= 0)
		close(fd);
	b[n < 0 ? 0 : n] = '\0';
	return b;
}

static bool logged(const char *s)
{
	for (int i = 0; i < 100; i++) {
		if (strstr(slurp_log(), s) != NULL)
			return true;
		usleep(20000);
	}
	fprintf(stderr, "not logged: %s; the log: %s\n", s, slurp_log());
	return false;
}

static void file(const char *name, size_t n)
{
	char p[4400];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	for (size_t i = 0; i < n;) {
		unsigned char b[4096];
		size_t k = n - i < sizeof b ? n - i : sizeof b;
		for (size_t j = 0; j < k; j++)
			b[j] = (unsigned char)((i + j) * 31 >> 3);
		REQUIRE(write(fd, b, k) == (ssize_t)k);
		i += k;
	}
	close(fd);
}

static long size_of(const char *name)
{
	char p[4400];
	struct stat st;
	snprintf(p, sizeof p, "%s/%s", dir, name);
	return stat(p, &st) == 0 ? (long)st.st_size : -1;
}

/* No upload's temporary file is there. */
static bool clean(void)
{
	char c[4400];
	snprintf(c, sizeof c, "ls -A '%s' | grep -q '^.tmp-'", dir);
	for (int i = 0; i < 100; i++) {
		if (system(c) != 0)
			return true;
		usleep(20000);
	}
	return false;
}

/* ---- the client ---- */

struct cl {
	int fd;
	struct sockaddr_in tid;
	unsigned char p[2048];
	ssize_t n;
};

static void client(struct cl *c)
{
	c->fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	REQUIRE(bind(c->fd, (void *)&a, sizeof a) == 0);
}

static void request(struct cl *c, int op, const char *s, size_t n)
{
	unsigned char b[600] = {0, (unsigned char)op};
	memcpy(b + 2, s, n);
	REQUIRE(sendto(c->fd, b, n + 2, 0, (void *)&server, sizeof server) == (ssize_t)n + 2);
}
#define REQ(c, op, s) request(c, op, s, sizeof(s) - 1)

static void say(struct cl *c, int op, unsigned block, const void *data, size_t n)
{
	unsigned char b[700] = {0, (unsigned char)op, (unsigned char)(block >> 8), (unsigned char)block};
	if (n > 0)
		memcpy(b + 4, data, n);
	(void)!sendto(c->fd, b, n + 4, 0, (void *)&c->tid, sizeof c->tid);
}

/* The next packet within ms: its opcode, 0 for none. */
static int hear(struct cl *c, int ms)
{
	struct pollfd p = {.fd = c->fd, .events = POLLIN};
	socklen_t l = sizeof c->tid;
	if (poll(&p, 1, ms) != 1)
		return 0;
	c->n = recvfrom(c->fd, c->p, sizeof c->p - 1, 0, (void *)&c->tid, &l);
	c->p[c->n < 0 ? 0 : c->n] = 0;
	return c->p[1];
}
#define BLOCK(c) ((unsigned)(c)->p[2] << 8 | (c)->p[3])
#define TEXT(c) ((const char *)(c)->p + 4)

/* A whole get, one ACK a block: the bytes, checked against file()'s; -1 if it broke. */
static long get(struct cl *c, const char *name)
{
	char r[200];
	int n = snprintf(r, sizeof r, "%s%coctet%c", name, 0, 0);
	size_t at = 0;
	request(c, TFTP_RRQ, r, (size_t)n);
	for (unsigned b = 1;; b++) {
		if (hear(c, 3000) != TFTP_DATA || BLOCK(c) != (b & 0xffff))
			return -1;
		for (ssize_t i = 4; i < c->n; i++, at++)
			if (c->p[i] != (unsigned char)(at * 31 >> 3))
				return -1;
		say(c, TFTP_ACK, b, NULL, 0);
		if (c->n < 516)
			return (long)at;
	}
}

static long nanos_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* ---- the tests ---- */

TEST(requests)
{
	struct tftp_req q;
#define P(s, up) tftp_parse((const unsigned char *)s, sizeof(s) - 1, up, &q)
	CHECK(!P("", true) && !P("\0", true) && !P("\0\3a", true) && !P("\1\1a\0octet\0", true));
	REQUIRE(P("\0\1/f.bin\0OcTeT\0", false));
	CHECK(q.error == NULL && q.op == TFTP_RRQ);
	CHECK_STR(q.name, "f.bin");
	CHECK(P("\0\1f\0octet\0blksize\0" "1468\0tsize\0" "0\0", false) && q.error == NULL);
	CHECK(P("\0\1f\0netascii\0", false) && q.error == NULL);
	static const struct { const char *p; size_t n; int code; const char *e, *shown; } bad[] = {
#define B(s, c, e, w) {s, sizeof(s) - 1, c, e, w}
		B("\0\1", 4, "malformed request", "\"\""),
		B("\0\1f", 4, "malformed request", "f"),
		B("\0\1f\0", 4, "malformed request", "f"),
		B("\0\1f\0octet", 4, "malformed request", "f"),
		B("\0\1f\0octet\0x", 4, "malformed request", "f"),
		B("\0\1f\0mail\0", 4, "transfer mode not supported", "f"),
		B("\0\2f\0mail\0", 4, "transfer mode not supported", "f"),
		B("\0\2../f\0octet\0", 2, "uploads are off", "\"../f\""),
		B("\0\1../f\0octet\0", 2, "bad file name", "\"../f\""),
		B("\0\1a\"\n\0octet\0", 2, "bad file name", "\"a\\\"\\x0a\""),
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		REQUIRE(tftp_parse((const unsigned char *)bad[i].p, bad[i].n, false, &q));
		CHECK_STR(q.error, bad[i].e);
		CHECK_INT(q.code, bad[i].code);
		CHECK_STR(q.shown, bad[i].shown);
	}
}

static unsigned rnd(unsigned *s)
{
	return (*s = *s * 1103515245u + 12345u) >> 16;
}
#define RND rnd(&s)

/* Random and changed packets: the sanitizers' test of the parser, the same each run. */
TEST(fuzz_requests)
{
	static const char *const seeds[] = {"\0\1f\0octet\0", "\0\2/a.b\0netascii\0blksize\0" "512\0", "\0\1\0\0\0"};
	static const size_t len[] = {10, 28, 5};
	unsigned s = 1;
	const char *many = getenv("T_FUZZ");
	long rounds = many != NULL ? atol(many) : 200000;
	for (long i = 0; i < rounds; i++) {
		int k = (int)(RND % 3);
		size_t n = RND % 4 == 0 ? RND % 1500 : len[k];
		unsigned char *p = malloc(n > 0 ? n : 1); /* its own size: a byte past it is seen */
		for (size_t j = 0; j < n; j++)
			p[j] = j < len[k] && n >= len[k] ? (unsigned char)seeds[k][j] : (unsigned char)(RND % 5 ? 'a' : RND);
		for (unsigned c = RND % 5; c > 0 && n > 0; c--)
			p[RND % n] = (unsigned char)(RND % 3 ? RND : 0);
		struct tftp_req q;
		size_t cut = n > 0 && RND % 3 == 0 ? RND % n : n;
		unsigned char *x = malloc(cut > 0 ? cut : 1);
		memcpy(x, p, cut);
		if (tftp_parse(x, cut, RND % 2, &q)) {
			if (q.error == NULL && !rstore_name_ok(q.name)) {
				CHECK(!"a name the store does not take was let through");
				return;
			}
			if (strpbrk(q.shown, "\n\r\033") != NULL) {
				CHECK(!"a control character for the log");
				return;
			}
		}
		free(x);
		free(p);
	}
}

TEST(gets)
{
	if (!serve((struct tftp_cfg){0}))
		return;
	struct cl c;
	client(&c);
	static const size_t sizes[] = {0, 5, 512, 1024, 100000};
	for (int i = 0; i < 5; i++) {
		file("f", sizes[i]);
		CHECK_INT(get(&c, "f"), (long)sizes[i]);
	}
	CHECK_INT(get(&c, "/f"), 100000);
	/* options are ignored: DATA, no OACK */
	REQ(&c, TFTP_RRQ, "f\0octet\0blksize\0" "1468\0");
	CHECK_INT(hear(&c, 2000), TFTP_DATA);
	CHECK_INT(c.n, 516);
	say(&c, TFTP_ERROR, 0, "stop", 5);
	CHECK(logged("tftp get f to 127.0.0.1: the client ended the transfer"));
	CHECK(logged("tftp get f to 127.0.0.1: 100000 bytes"));
	REQ(&c, TFTP_RRQ, "gone\0octet\0");
	CHECK_INT(hear(&c, 2000), TFTP_ERROR);
	CHECK_INT(BLOCK(&c), 1);
	CHECK_STR(TEXT(&c), "file not found");
	REQ(&c, TFTP_WRQ, "f\0octet\0");
	CHECK_INT(hear(&c, 2000), TFTP_ERROR);
	CHECK_INT(BLOCK(&c), 2);
	CHECK_STR(TEXT(&c), "uploads are off");
	char p[4400];
	snprintf(p, sizeof p, "%s/ln", dir);
	REQUIRE(symlink("/etc/passwd", p) == 0);
	REQ(&c, TFTP_RRQ, "ln\0octet\0");
	CHECK_INT(hear(&c, 2000), TFTP_ERROR);
	CHECK_STR(TEXT(&c), "access violation");
	done();
}

TEST(wraps)
{
	if (!serve((struct tftp_cfg){0}))
		return;
	struct cl c;
	client(&c);
	long n = 65537L * 512 + 7;
	file("big", (size_t)n);
	CHECK_INT(get(&c, "big"), n);
	done();
}

TEST(lost_and_doubled)
{
	if (!serve((struct tftp_cfg){0}))
		return;
	struct cl c, o;
	client(&c);
	client(&o);
	file("f", 1500);
	REQ(&c, TFTP_RRQ, "f\0octet\0");
	REQ(&c, TFTP_RRQ, "f\0octet\0"); /* asked twice: one transfer */
	CHECK_INT(hear(&c, 2000), TFTP_DATA);
	CHECK_INT(hear(&c, 300), 0);
	long t = nanos_ms();
	CHECK_INT(hear(&c, 3000), TFTP_DATA); /* no ACK: again after a second */
	t = nanos_ms() - t;
	CHECK(BLOCK(&c) == 1 && t > 500 && t < 1500);
	o.tid = c.tid; /* another address: ERROR 5, and the transfer goes on */
	say(&o, TFTP_ACK, 1, NULL, 0);
	CHECK_INT(hear(&o, 2000), TFTP_ERROR);
	CHECK_INT(BLOCK(&o), 5);
	CHECK_STR(TEXT(&o), "unknown transfer ID");
	say(&c, TFTP_ACK, 1, NULL, 0);
	CHECK(hear(&c, 2000) == TFTP_DATA && BLOCK(&c) == 2);
	say(&c, TFTP_ACK, 1, NULL, 0); /* late: no answer */
	CHECK_INT(hear(&c, 300), 0);
	say(&c, TFTP_ACK, 2, NULL, 0);
	CHECK(hear(&c, 2000) == TFTP_DATA && BLOCK(&c) == 3 && c.n == 4 + 1500 - 1024);
	say(&c, TFTP_ACK, 3, NULL, 0);
	CHECK(logged("1500 bytes"));
	done();
}

TEST(puts)
{
	if (!serve((struct tftp_cfg){.upload = true}))
		return;
	struct cl c;
	client(&c);
	char d[600];
	memset(d, 'x', sizeof d);
	REQ(&c, TFTP_WRQ, "/new\0octet\0");
	CHECK(hear(&c, 2000) == TFTP_ACK && BLOCK(&c) == 0);
	say(&c, TFTP_DATA, 1, d, 512);
	CHECK(hear(&c, 2000) == TFTP_ACK && BLOCK(&c) == 1);
	say(&c, TFTP_DATA, 1, d, 512); /* doubled: no answer */
	CHECK_INT(hear(&c, 300), 0);
	CHECK_INT(size_of("new"), -1); /* nothing shows before the end */
	say(&c, TFTP_DATA, 2, d, 100);
	CHECK(hear(&c, 5000) == TFTP_ACK && BLOCK(&c) == 2);
	CHECK_INT(size_of("new"), 612);
	say(&c, TFTP_DATA, 2, d, 100); /* the last ACK lost: said again */
	CHECK(hear(&c, 800) == TFTP_ACK && BLOCK(&c) == 2);
	CHECK(logged("UP new 127.0.0.1 612") && logged("tftp put new from 127.0.0.1: 612 bytes"));
	usleep(1200000); /* the transfer is over */
	REQ(&c, TFTP_WRQ, "even\0octet\0"); /* a multiple of 512: an empty last block */
	CHECK(hear(&c, 2000) == TFTP_ACK);
	say(&c, TFTP_DATA, 1, d, 512);
	CHECK(hear(&c, 2000) == TFTP_ACK);
	say(&c, TFTP_DATA, 2, d, 0);
	CHECK(hear(&c, 5000) == TFTP_ACK && size_of("even") == 512);
	usleep(1200000);
	REQ(&c, TFTP_WRQ, "over\0octet\0");
	CHECK(hear(&c, 2000) == TFTP_ACK);
	say(&c, TFTP_DATA, 1, d, 513);
	CHECK(hear(&c, 2000) == TFTP_ERROR && BLOCK(&c) == 4);
	CHECK_STR(TEXT(&c), "block over 512 bytes");
	CHECK(clean() && size_of("over") == -1);
	done();
}

TEST(put_given_up)
{
	if (!serve((struct tftp_cfg){.upload = true, .give_up_ms = 400}))
		return;
	struct cl c;
	client(&c);
	REQ(&c, TFTP_WRQ, "half\0octet\0");
	CHECK(hear(&c, 2000) == TFTP_ACK);
	say(&c, TFTP_DATA, 1, "0", 1);
	CHECK(hear(&c, 5000) == TFTP_ACK); /* one byte: a whole file */
	CHECK(logged("half from 127.0.0.1: 1 bytes"));
	usleep(1300000);
	REQ(&c, TFTP_WRQ, "half2\0octet\0");
	CHECK(hear(&c, 2000) == TFTP_ACK);
	CHECK(logged("tftp put half2 from 127.0.0.1: timed out"));
	CHECK(clean() && size_of("half2") == -1);
	done();
}

TEST(caps)
{
	if (!serve((struct tftp_cfg){0}))
		return;
	file("f", 5000);
	struct cl c[5];
	for (int i = 0; i < 5; i++) {
		client(&c[i]);
		REQ(&c[i], TFTP_RRQ, "f\0octet\0");
		CHECK_INT(hear(&c[i], 2000), i < 4 ? TFTP_DATA : TFTP_ERROR);
	}
	CHECK_INT(BLOCK(&c[4]), 0);
	CHECK_STR(TEXT(&c[4]), "busy: too many transfers, try again later");
	say(&c[0], TFTP_ERROR, 0, "x", 2);
	CHECK(logged("the client ended"));
	REQ(&c[4], TFTP_RRQ, "f\0octet\0");
	CHECK_INT(hear(&c[4], 2000), TFTP_DATA);
	CHECK(strstr(slurp_log(), "busy") == NULL);
	done();
}

TEST(all_caps)
{
	if (!serve((struct tftp_cfg){.max_host = 100}))
		return;
	file("f", 5000);
	struct cl c[17];
	for (int i = 0; i < 17; i++) {
		client(&c[i]);
		REQ(&c[i], TFTP_RRQ, "f\0octet\0");
		CHECK_INT(hear(&c[i], 2000), i < 16 ? TFTP_DATA : TFTP_ERROR);
	}
	done();
}

/* A slow transfer whose peer never answers sends its first packet five times, no more, each wait twice
 * the one before. */
TEST(slow_first)
{
	if (!serve((struct tftp_cfg){.slow = true, .upload = true}))
		return;
	struct cl c;
	client(&c);
	file("f", 5000);
	for (int w = 0; w < 2; w++) {
		if (w)
			REQ(&c, TFTP_WRQ, "n\0octet\0");
		else
			REQ(&c, TFTP_RRQ, "f\0octet\0");
		int n = 0;
		for (long t = nanos_ms(); hear(&c, 2000) != 0; t = nanos_ms()) {
			CHECK(n == 0 || nanos_ms() - t >= (100L << (n - 1)) * 9 / 10);
			n++;
		}
		CHECK_INT(n, 5);
	}
	CHECK(logged("tftp put n from 127.0.0.1: timed out"));
	/* answered once, the rest is under GiveUp alone */
	REQ(&c, TFTP_RRQ, "f\0octet\0");
	CHECK_INT(hear(&c, 1000), TFTP_DATA);
	say(&c, TFTP_ACK, 1, NULL, 0);
	int n = 0;
	for (long t = nanos_ms(); nanos_ms() - t < 1800;)
		n += hear(&c, 300) == TFTP_DATA && BLOCK(&c) == 2;
	CHECK(n > 11);
	say(&c, TFTP_ERROR, 0, "x", 2);
	file("g", 20000);
	CHECK(logged("the client ended"));
	CHECK_INT(get(&c, "g"), 20000);
	done();
}

/* So without the slow mode: four times, at 0, 1, 3 and 7 s, and an answer is taken until GiveUp. */
TEST(first)
{
	if (!serve((struct tftp_cfg){.upload = true}))
		return;
	struct cl c[3];
	int n[3] = {0};
	file("f", 700);
	for (int i = 0; i < 3; i++)
		client(&c[i]);
	REQ(&c[0], TFTP_RRQ, "f\0octet\0");
	REQ(&c[1], TFTP_WRQ, "n\0octet\0");
	REQ(&c[2], TFTP_RRQ, "f\0octet\0"); /* busy for 9 s, then it goes on */
	for (long t = nanos_ms(); nanos_ms() - t < 16000;) {
		for (int i = 0; i < 2; i++)
			n[i] += hear(&c[i], 20) != 0;
		if (n[2] == 0 && nanos_ms() - t > 9000) {
			while (hear(&c[2], 0) != 0)
				n[2]++;
			say(&c[2], TFTP_ACK, 1, NULL, 0);
			CHECK(hear(&c[2], 500) == TFTP_DATA && BLOCK(&c[2]) == 2);
			say(&c[2], TFTP_ACK, 2, NULL, 0);
		}
	}
	for (int i = 0; i < 3; i++)
		CHECK_INT(n[i], 4);
	CHECK(logged("tftp get f to 127.0.0.1: timed out") && logged("tftp put n from 127.0.0.1: timed out") &&
	      logged("tftp get f to 127.0.0.1: 700 bytes"));
	done();
}

/* A client that lost the first packet and asks again, from the same port, gets it at once: once a second at
 * most, and only for the same request. */
TEST(asked_again)
{
	if (!serve((struct tftp_cfg){.upload = true}))
		return;
	file("f", 700);
	file("two", 9);
	for (int w = 0; w < 2; w++) {
		struct cl c;
		int op = w ? TFTP_WRQ : TFTP_RRQ, answer = w ? TFTP_ACK : TFTP_DATA;
		client(&c);
		REQ(&c, op, "f\0octet\0");
		CHECK_INT(hear(&c, 500), answer);
		usleep(300000);
		REQ(&c, op, "f\0octet\0"); /* too soon */
		CHECK_INT(hear(&c, 1000), answer); /* the timer's, at 1 s */
		usleep(1100000);
		REQ(&c, op, "two\0octet\0");
		CHECK_INT(hear(&c, 200), 0);
		REQ(&c, op, "f\0octet\0");
		CHECK_INT(hear(&c, 300), answer);
		for (int i = 0; i < 5; i++)
			REQ(&c, op, "f\0octet\0");
		CHECK_INT(hear(&c, 200), 0);
	}
	done();
}

/* MSG_CONFIRM from the peer's first answer on, never before; refused, the packet goes. */
TEST(confirm)
{
	if (!serve((struct tftp_cfg){.confirm = count_confirm}))
		return;
	struct cl c;
	client(&c);
	file("f", 1600);
	CHECK_INT(get(&c, "f"), 1600);
	CHECK(logged("1600 bytes"));
	const char *l = slurp_log();
	CHECK(strstr(l, "CONFIRM 3 1\n") == NULL && strstr(l, "CONFIRM 3 2\n") != NULL &&
	      strstr(l, "CONFIRM 3 3\n") == NULL && strstr(l, "CONFIRM 3 4\n") != NULL);
	done();
}

/* Packets of any kind to the server and to a transfer: it lives, and serves after them. */
TEST(fuzz_server)
{
	if (!serve((struct tftp_cfg){.upload = true, .give_up_ms = 300}))
		return;
	unsigned s = 7;
	file("f", 3000);
	for (int i = 0; i < 3000; i++) {
		struct cl c;
		client(&c);
		unsigned char b[1000];
		size_t n = RND % (RND % 4 ? 40 : sizeof b);
		for (size_t j = 0; j < n; j++)
			b[j] = (unsigned char)(RND % 3 ? 0 : RND);
		if (n > 1)
			b[1] = (unsigned char)(RND % 7);
		(void)!sendto(c.fd, b, n, 0, (void *)&server, sizeof server);
		if (i % 10 == 0) {
			if (RND % 2)
				REQ(&c, TFTP_RRQ, "f\0octet\0");
			else
				REQ(&c, TFTP_WRQ, "w\0octet\0");
			if (hear(&c, 50) != 0)
				for (int k = 0; k < 5; k++)
					(void)!sendto(c.fd, b, RND % (n + 1), 0, (void *)&c.tid, sizeof c.tid);
		}
		close(c.fd);
	}
	usleep(700000);
	struct cl c;
	client(&c);
	CHECK_INT(get(&c, "f"), 3000);
	CHECK(clean());
	done();
}
