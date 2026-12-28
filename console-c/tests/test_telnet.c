/* SPDX-License-Identifier: GPL-2.0-only */
/* test_telnet: the Telnet client: the vectors it shares with the Go service's
 * (fixtures/telnet/vectors.txt), hostile input, and the program over a socket pair (nothing
 * listens on the network). */
#include "tpty.h"
#include "t.h"
#define TFIX_DIR "telnet"
#include "tfix.h"

#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <termios.h>
#include <time.h>

#include "gojson.h"
#include "telnet.h"

/* REQUIRE, for a function that gives something. */
#define NEED(cond) do { if (!(cond)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond); exit(1); } } while (0)

/* Give in to t in pieces of at most piece bytes and answers' room of cap, the results at the
 * ends of data and answer. 0, or -1 when it does not stop negotiating. */
static int give(struct telnet *t, const unsigned char *in, size_t n, size_t piece, size_t cap, struct buf *data,
		struct buf *answer)
{
	for (size_t at = 0; at < n;) {
		size_t k = n - at < piece ? n - at : piece, nd = 0, na = 0;
		/* of the exact size, for the sanitizer */
		unsigned char *d = malloc(k), *a = malloc(cap), *b = malloc(k);
		NEED(d != NULL && a != NULL && b != NULL);
		memcpy(b, in + at, k);
		long took = telnet_in(t, b, k, d, &nd, a, cap, &na);
		NEED(nd <= k && na <= cap && took != 0 && took <= (long)k);
		buf_add(data, d, nd);
		buf_add(answer, a, na);
		free(d);
		free(a);
		free(b);
		if (took < 0)
			return -1;
		at += (size_t)took;
	}
	return 0;
}

/* "41 fffd01x3 -": bytes in hex, some repeated, none. */
static void hexes(const char *s, struct buf *b)
{
	for (; *s != '\0'; s += strspn(s, " ")) {
		unsigned char w[64];
		size_t n = 0;
		long times = 1;
		int k;
		if (*s == '-') {
			s++;
			continue;
		}
		for (; n < sizeof w && sscanf(s, "%2hhx%n", &w[n], &k) == 1 && k == 2; s += 2)
			n++;
		NEED(n > 0);
		if (*s == 'x') {
			char *end;
			times = strtol(s + 1, &end, 10);
			s = end;
		}
		while (times-- > 0)
			buf_add(b, w, n);
	}
}

static void same(const char *what, const char *name, const struct buf *got, const char *want)
{
	struct buf w = {0};
	hexes(want, &w);
	if (got->len != w.len || (w.len > 0 && memcmp(got->p, w.p, w.len) != 0)) {
		fprintf(stderr, "  %s: %s: %zu bytes, not %zu, or others\n", name, what, got->len, w.len);
		t_failed = 1;
	}
	buf_free(&w);
}

static int vectors(size_t piece)
{
	size_t n;
	char *all = slurp(fixture("vectors.txt"), &n), *save = NULL, name[200] = "";
	struct telnet t = {0};
	struct buf data = {0}, answer = {0}, sent = {0};
	int cases = 0, rc = 0;
	bool ended = true;
	NEED(all != NULL);
	for (char *l = strtok_r(all, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char *v = l + strcspn(l, " ");
		if (*v != '\0')
			*v++ = '\0';
		if (l[0] == '#')
			continue;
		if (strcmp(l, "case") == 0 || strcmp(l, "in") == 0 || strcmp(l, "out") == 0) {
			if ((rc != 0) != ended && cases > 0) {
				fprintf(stderr, "  %s: ends: %d\n", name, rc);
				t_failed = 1;
			}
			rc = 0;
			ended = false;
			buf_free(&data);
			buf_free(&answer);
			buf_free(&sent);
			data = answer = sent = (struct buf){0};
		}
		if (strcmp(l, "case") == 0) {
			t = (struct telnet){0};
			snprintf(name, sizeof name, "%s", v);
			cases++;
		} else if (strcmp(l, "in") == 0) {
			struct buf in = {0};
			hexes(v, &in);
			rc = give(&t, (const unsigned char *)in.p, in.len, piece, piece == 1 ? TELNET_ANSWER_MAX : 8192, &data, &answer);
			buf_free(&in);
		} else if (strcmp(l, "out") == 0) {
			struct buf in = {0};
			hexes(v, &in);
			unsigned char *out = malloc(2 * in.len + 1);
			NEED(out != NULL);
			buf_add(&sent, out, telnet_out(&t, (const unsigned char *)in.p, in.len, out));
			free(out);
			buf_free(&in);
		} else if (strcmp(l, "data") == 0) {
			same("data", name, &data, v);
		} else if (strcmp(l, "answer") == 0) {
			same("answer", name, &answer, v);
		} else if (strcmp(l, "sent") == 0) {
			same("sent", name, &sent, v);
		} else if (strcmp(l, "end") == 0) {
			ended = true;
		} else {
			CHECK_STR(l, "a known word");
		}
	}
	CHECK((rc != 0) == ended);
	buf_free(&data);
	buf_free(&answer);
	buf_free(&sent);
	free(all);
	return cases;
}

TEST(shared_vectors)
{
	CHECK(vectors(1 << 20) > 15);
	vectors(1); /* cut at every byte */
	vectors(3);
}

/* Whatever comes: no more answers than TELNET_MAX_ANSWERS, no more data than bytes, the same
 * whole and in pieces. T_FUZZ: for how many seconds (2). */
TEST(hostile_input)
{
	static const unsigned char likely[] = {255, 255, 254, 253, 252, 251, 250, 240, 243, 242, 0, 1, 3, 24, 31, 39, 5, 13, 10};
	const char *secs = getenv("T_FUZZ");
	time_t end = time(NULL) + (secs != NULL ? atoi(secs) : 2);
	uint64_t x = 88172645463325252ull;
	unsigned long rounds = 0;
	while (time(NULL) < end) {
		static unsigned char in[3000];
		x ^= x << 13, x ^= x >> 7, x ^= x << 17;
		size_t n = 1 + x % sizeof in, piece = 1 + (x >> 20) % 200, cap = TELNET_ANSWER_MAX + (x >> 30) % 60;
		int bias = (int)((x >> 40) % 8);
		for (size_t i = 0; i < n; i++) {
			x ^= x << 13, x ^= x >> 7, x ^= x << 17;
			in[i] = (int)(x % 8) < bias ? likely[(x >> 8) % sizeof likely] : (unsigned char)(x >> 16);
		}
		struct telnet a = {0}, b = {0};
		struct buf da = {0}, aa = {0}, db = {0}, ab = {0};
		int ra = give(&a, in, n, n, sizeof in * 8, &da, &aa), rb = give(&b, in, n, piece, cap, &db, &ab);
		CHECK_INT(ra, rb);
		CHECK(da.len == db.len && (da.len == 0 || memcmp(da.p, db.p, da.len) == 0));
		CHECK(aa.len == ab.len && (aa.len == 0 || memcmp(aa.p, ab.p, aa.len) == 0));
		CHECK(a.answers <= TELNET_MAX_ANSWERS && aa.len <= TELNET_MAX_ANSWERS * TELNET_ANSWER_MAX && a.nsub <= TELNET_MAX_SUB);
		CHECK(memmem(buf_str(&aa), aa.len, "\377\373\047", 3) == NULL); /* never WILL NEW-ENVIRON */
		buf_free(&da);
		buf_free(&aa);
		buf_free(&db);
		buf_free(&ab);
		rounds++;
	}
	CHECK(rounds > 20);
}

/* ---- the program ---- */

struct prog {
	struct tpty tty;
	int dev; /* the device's end */
	pid_t pid;
};

static void run(struct prog *p)
{
	int s[2];
	struct termios t;
	REQUIRE(tpty_open(&p->tty) == 0 && tcgetattr(p->tty.s, &t) == 0);
	cfmakeraw(&t); /* as sysport.c makes it */
	tcsetattr(p->tty.s, TCSANOW, &t);
	fcntl(p->tty.s, F_SETFL, O_RDWR);
	REQUIRE(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s) == 0);
	p->dev = s[1];
	p->pid = fork();
	REQUIRE(p->pid >= 0);
	if (p->pid == 0) {
		fcntl(s[0], F_SETFL, O_NONBLOCK);
		dup2(p->tty.s, 0);
		dup2(p->tty.s, 1);
		close(p->tty.m);
		close(s[1]);
		_exit(telnet_serve(s[0]));
	}
	close(s[0]);
}

/* Read until n bytes have come from fd (10 s). */
static size_t get(int fd, char *b, size_t n)
{
	size_t k = 0;
	struct pollfd p = {fd, POLLIN, 0};
	while (k < n && poll(&p, 1, 10000) > 0) {
		ssize_t r = read(fd, b + k, n - k);
		if (r <= 0)
			break;
		k += (size_t)r;
	}
	return k;
}

static int over(struct prog *p)
{
	int st = 0;
	for (int i = 0; i < 1000 && waitpid(p->pid, &st, WNOHANG) == 0; i++) {
		const struct timespec ts = {0, 10000000};
		nanosleep(&ts, NULL);
	}
	kill(p->pid, SIGKILL);
	close(p->dev);
	tpty_close(&p->tty);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}

#define GETS(fd, want) do { \
	char b_[300] = ""; \
	size_t n_ = sizeof(want) - 1; \
	CHECK_INT(get(fd, b_, n_), n_); \
	CHECK(memcmp(b_, want, n_) == 0); \
} while (0)
#define PUTS(fd, s) CHECK(write(fd, s, sizeof(s) - 1) == (ssize_t)sizeof(s) - 1)

TEST(a_session)
{
	struct prog p;
	run(&p);
	PUTS(p.dev, "\377\375\030\377\373\001login: ");
	GETS(p.dev, "\377\373\030\377\375\001");
	GETS(p.tty.m, "login: ");
	PUTS(p.tty.m, "bob\r");
	GETS(p.dev, "bob\r\0");
	kill(p.pid, TELNET_BREAK_SIGNAL);
	GETS(p.dev, "\377\363");
	PUTS(p.tty.m, "\377");
	GETS(p.dev, "\377\377");
	shutdown(p.dev, SHUT_RDWR);
	CHECK_INT(over(&p), TELNET_END_CLOSED | TELNET_HEARD);
}

TEST(a_silent_device)
{
	struct prog p;
	run(&p);
	PUTS(p.tty.m, "x");
	GETS(p.dev, "x");
	shutdown(p.dev, SHUT_RDWR);
	CHECK_INT(over(&p), TELNET_END_CLOSED);
}

/* It negotiates without end, and never reads an answer: it is ended all the same. */
TEST(a_device_that_never_stops)
{
	struct prog p;
	run(&p);
	fcntl(p.dev, F_SETFL, O_NONBLOCK);
	signal(SIGPIPE, SIG_IGN);
	for (int i = 0; i < 1000000 && (write(p.dev, "\377\375\001", 3) > 0 || errno == EAGAIN); i++)
		;
	CHECK_INT(over(&p), TELNET_END_NEGOTIATING | TELNET_HEARD);
}

/* A device that takes nothing more: what it sends still comes, and what is typed waits. */
TEST(a_device_that_does_not_read)
{
	struct prog p;
	char b[4096], back[10];
	run(&p);
	memset(b, 'a', sizeof b);
	size_t typed = 0;
	for (int i = 0, idle = 0; idle < 30 && i < 20000; i++) {
		ssize_t w = write(p.tty.m, b, sizeof b);
		const struct timespec ts = {0, 10000000};
		if (w > 0) {
			typed += (size_t)w;
			idle = 0;
		} else {
			idle++;
			nanosleep(&ts, NULL);
		}
	}
	CHECK(typed > 0);
	PUTS(p.dev, "XOFF here");
	CHECK_INT(get(p.tty.m, back, 9), 9);
	CHECK(memcmp(back, "XOFF here", 9) == 0);
	/* and once it reads again, all of it comes */
	size_t got = 0;
	while (got < typed) {
		size_t k = get(p.dev, b, typed - got < sizeof b ? typed - got : sizeof b);
		if (k == 0)
			break;
		got += k;
	}
	CHECK_INT(got, typed);
	/* the terminal closed by the service: it ends */
	close(p.tty.m);
	p.tty.m = -1;
	int how = over(&p);
	CHECK(how == (TELNET_END_CLOSED | TELNET_HEARD) || how == -SIGHUP);
}

/* (The note that it has connected needs a listener: the end to end run has it.) */
/* Nobody there (port 1 of this machine), and a name that is none: said on standard error. */
TEST(no_answer)
{
	int e[2];
	char b[400] = "";
	REQUIRE(pipe(e) == 0);
	dup2(e[1], 2);
	CHECK_INT(telnet_main("127.0.0.1", "1"), TELNET_END_NO_ANSWER);
	CHECK(read(e[0], b, sizeof b - 1) > 0);
	CHECK_STR(b, "connect to 127.0.0.1, TCP port 1: Connection refused\n");
}
