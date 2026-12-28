/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portlog: the ports' logs, as console/internal/portlog and keepLogsSmall (contracts §5),
 * with Go's texts. The clock is a fake one the test moves (both the stamps and the trims'
 * timing); portlog_sync waits for the writer thread. The storage failing is a write hook
 * (struct portlog_opts.write) that fails with ENOSPC, or a storage folder that is not
 * there; the writer stuck is a write hook that waits on a pipe until the test closes it.
 * The hub's hooks are tried with a hub on a pty (tpty.h), as test_hub.c does.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>

#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "portcfg.h"
#include "portlog.h"

/* ---- a fake clock, read from two threads ---- */

struct fake {
	pthread_mutex_t mu;
	int64_t wall_ms;
	int64_t mono_ms;
};

static struct fake fk = {PTHREAD_MUTEX_INITIALIZER, 0, 1000000};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	struct fake *f = arg;
	pthread_mutex_lock(&f->mu);
	int64_t ms = id == CLOCK_REALTIME ? f->wall_ms : f->mono_ms;
	pthread_mutex_unlock(&f->mu);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

static const struct loop_clock fake_clock = {fake_now, &fk};

/* 2026-12-DD hh:mm:ss UTC, in seconds. */
static int64_t day_at(int dd, int h, int m, int s)
{
	struct tm tm = {.tm_year = 2026 - 1900, .tm_mon = 11, .tm_mday = dd,
			.tm_hour = h, .tm_min = m, .tm_sec = s};
	return (int64_t)timegm(&tm);
}

static int64_t at(int h, int m, int s) { return day_at(3, h, m, s); }

/* Set both clocks: the wall clock to s (seconds), and the monotonic one moved as much. */
static void set_clock_ms(int64_t wall_ms)
{
	pthread_mutex_lock(&fk.mu);
	fk.mono_ms += wall_ms - fk.wall_ms;
	fk.wall_ms = wall_ms;
	pthread_mutex_unlock(&fk.mu);
}

static void set_clock(int64_t s) { set_clock_ms(s * 1000); }

/* ---- the files ---- */

/* snprintf into a path buffer; a path too long fails the test (and is cut). */
#define PATHF(out, ...) CHECK(snprintf((out), sizeof(out), __VA_ARGS__) < (int)sizeof(out))

static char *port_file(const char *dir, int port, const char *day)
{
	static char p[4][4200];
	static int next;
	char *o = p[next++ % 4];
	CHECK(snprintf(o, sizeof p[0], "%s/port-%02d/%s.log", dir, port, day) < (int)sizeof p[0]);
	return o;
}

/* The file's text ("" if there is none); one of the last four results. */
static const char *read_file(const char *path)
{
	static struct buf b[4];
	static int next;
	struct buf *o = &b[next++ % 4];
	o->len = 0;
	buf_adds(o, "");
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		char tmp[8192];
		ssize_t n;
		while ((n = read(fd, tmp, sizeof tmp)) > 0)
			buf_add(o, tmp, (size_t)n);
		close(fd);
	}
	return buf_str(o);
}

static const char *log_of(const char *dir, int port, const char *day)
{
	return read_file(port_file(dir, port, day));
}

static bool exists(const char *path)
{
	struct stat st;
	return lstat(path, &st) == 0;
}

static char *join(const char *a, const char *b)
{
	static char p[8][4200];
	static int next;
	char *o = p[next++ % 8];
	CHECK(snprintf(o, sizeof p[0], "%s/%s", a, b) < (int)sizeof p[0]);
	return o;
}

/* A file of size bytes (sparse) at dir/sub/name; sub made if need be. */
static void make_file(const char *dir, const char *sub, const char *name, off_t size)
{
	char d[4200], p[4300];
	PATHF(d, "%s/%s", dir, sub);
	mkdir(d, 0750);
	PATHF(p, "%s/%s", d, name);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
	CHECK(fd >= 0);
	if (fd >= 0) {
		CHECK(ftruncate(fd, size) == 0);
		close(fd);
	}
}

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- the service's log ---- */

struct said {
	pthread_mutex_t mu;
	struct buf lines; /* each line and "\n" */
	int n;
};

static struct said said = {PTHREAD_MUTEX_INITIALIZER, {0}, 0};

static void say(void *arg, const char *line)
{
	struct said *s = arg;
	pthread_mutex_lock(&s->mu);
	buf_adds(&s->lines, line);
	buf_adds(&s->lines, "\n");
	s->n++;
	pthread_mutex_unlock(&s->mu);
}

static int said_n(void)
{
	pthread_mutex_lock(&said.mu);
	int n = said.n;
	pthread_mutex_unlock(&said.mu);
	return n;
}

static struct portlog *start(const char *dir, int nports, long max_mb)
{
	struct portlog_opts o = {.clock = &fake_clock, .say = say, .say_arg = &said, .in_ram = -1};
	return portlog_start_opts(dir, nports, max_mb, &o);
}

/* ---- Go's TestLinesAndEvents, TestNewDay ---- */

TEST(lines_and_events)
{
	umask(027);
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(9, 15, 0));
	struct portlog *pl = start(dir, 4, 512);
	REQUIRE(pl != NULL);
	const char *a = "\r\nrtr-a con0 is now available\r\n\r\nPress RETURN";
	portlog_data(pl, 3, a, strlen(a));
	set_clock(at(9, 15, 7));
	const char *b = " to get started.\r\nrtr-a>";
	portlog_data(pl, 3, b, strlen(b));
	portlog_event(pl, 3, "attached: bob (ssh)");
	portlog_data(pl, 3, "show ver", 8);
	portlog_data(pl, 1, "port one\n", 9);
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 3, "2026-12-03"),
		  "09:15:00 \n09:15:00 rtr-a con0 is now available\n09:15:00 \n"
		  "09:15:00 Press RETURN to get started.\n"
		  "09:15:07 rtr-a>\n09:15:07 [attached: bob (ssh)]\n09:15:07 show ver\n");
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "09:15:07 port one\n");
	CHECK(!exists(join(dir, "port-02")));
	struct stat st;
	CHECK(stat(port_file(dir, 3, "2026-12-03"), &st) == 0 && (st.st_mode & 07777) == 0640);
	CHECK(stat(join(dir, "port-03"), &st) == 0 && (st.st_mode & 07777) == 0750);
}

/* Each item is stamped with the time it was handed over, not the time it is written. */
TEST(stamped_when_handed_over)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(10, 0, 0));
	struct portlog *pl = start(dir, 1, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "one\n", 4);
	portlog_sync(pl);
	set_clock(at(10, 0, 2));
	portlog_data(pl, 1, "two\n", 4);
	portlog_sync(pl);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "10:00:00 one\n10:00:02 two\n");
	set_clock(at(10, 0, 5));
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "10:00:00 one\n10:00:02 two\n");
}

TEST(day_rollover)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(23, 59, 59));
	struct portlog *pl = start(dir, 12, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 12, "late line\nhalf", 14);
	portlog_sync(pl);
	set_clock(day_at(4, 0, 0, 1));
	const char *b = " of a line\nnext day\n";
	portlog_data(pl, 12, b, strlen(b));
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 12, "2026-12-03"), "23:59:59 late line\n23:59:59 half\n");
	CHECK_STR(log_of(dir, 12, "2026-12-04"), "00:00:01  of a line\n00:00:01 next day\n");
}

/* An event ends a line in progress; a day's change before an event, too. */
TEST(event_ends_the_line)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(23, 59, 58));
	struct portlog *pl = start(dir, 2, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 2, "Password:", 9);
	set_clock(day_at(4, 0, 0, 0));
	portlog_event(pl, 2, "left: bob (web)");
	portlog_event(pl, 2, "");
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 2, "2026-12-03"), "23:59:58 Password:\n");
	CHECK_STR(log_of(dir, 2, "2026-12-04"), "00:00:00 [left: bob (web)]\n");
}

/* Bytes that are not text are written as they are, '\r' only is dropped. */
TEST(raw_bytes)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(1, 2, 3));
	struct portlog *pl = start(dir, 1, 512);
	REQUIRE(pl != NULL);
	const unsigned char d[] = {0xff, 0x00, '\r', 0x1b, '[', 'm', '\n', '\r', '\r', '\n'};
	portlog_data(pl, 1, d, sizeof d);
	portlog_stop(pl);
	const unsigned char want[] = "01:02:03 \xff\x00\x1b[m\n01:02:03 \n";
	struct stat st;
	REQUIRE(stat(port_file(dir, 1, "2026-12-03"), &st) == 0);
	CHECK_INT(st.st_size, sizeof want - 1);
	int fd = open(port_file(dir, 1, "2026-12-03"), O_RDONLY);
	unsigned char got[64] = {0};
	CHECK_INT(read(fd, got, sizeof got), sizeof want - 1);
	close(fd);
	CHECK(memcmp(got, want, sizeof want - 1) == 0);
}

/* ---- the queue's 64 KiB byte ring, wrapped ----
 *
 * A model of Go's Log.put (contracts §5) gives each day file's expected text; the items are
 * handed over one at a time and each written out (portlog_sync) before the next, so that
 * nothing is dropped and the ring's free part starts at the total of the bytes handed over,
 * modulo PORTLOG_QUEUE_BYTES: the tests know where each item lies, and which ones are cut in
 * two by the ring's end. */

struct model {
	struct buf day[3]; /* 2026-12-03, -04, -05 */
	bool line_start;
	int cur; /* the day whose file is open, -1 none */
	size_t put; /* bytes handed over: the ring's next free byte, modulo its size */
	int wraps;  /* items cut in two by the ring's end */
};

static void m_open(struct model *m, int d)
{
	if (m->cur >= 0 && m->cur != d && !m->line_start) {
		buf_add(&m->day[m->cur], "\n", 1);
		m->line_start = true;
	}
	m->cur = d;
}

static void m_stamp(struct model *m, int64_t ms)
{
	char st[16];
	int64_t s = ms / 1000;
	snprintf(st, sizeof st, "%02d:%02d:%02d ", (int)(s / 3600 % 24), (int)(s / 60 % 60),
		 (int)(s % 60));
	buf_add(&m->day[m->cur], st, 9);
}

static void m_ring(struct model *m, size_t n)
{
	size_t off = m->put % PORTLOG_QUEUE_BYTES;
	if (off + n > PORTLOG_QUEUE_BYTES)
		m->wraps++;
	m->put += n;
}

static void m_data(struct model *m, int d, int64_t ms, const unsigned char *b, size_t n)
{
	m_ring(m, n);
	m_open(m, d);
	for (size_t i = 0; i < n; i++) {
		if (b[i] == '\r')
			continue;
		if (m->line_start) {
			m_stamp(m, ms);
			m->line_start = false;
		}
		buf_add(&m->day[m->cur], &b[i], 1);
		if (b[i] == '\n')
			m->line_start = true;
	}
}

static void m_event(struct model *m, int d, int64_t ms, const char *t)
{
	m_ring(m, strlen(t));
	m_open(m, d);
	if (!m->line_start)
		buf_add(&m->day[m->cur], "\n", 1);
	m_stamp(m, ms);
	buf_adds(&m->day[m->cur], "[");
	buf_adds(&m->day[m->cur], t);
	buf_adds(&m->day[m->cur], "]\n");
	m->line_start = true;
}

/* Hand over data, to the log and the model, and have it written out. */
static void both_data(struct portlog *pl, struct model *m, int d, int64_t ms,
		      const unsigned char *b, size_t n)
{
	portlog_data(pl, 1, b, n);
	m_data(m, d, ms, b, n);
	portlog_sync(pl);
}

static void both_event(struct portlog *pl, struct model *m, int d, int64_t ms, const char *t)
{
	portlog_event(pl, 1, t);
	m_event(m, d, ms, t);
	portlog_sync(pl);
}

/* The day files must be the model's, byte for byte. */
static void model_matches(struct model *m, const char *dir, const char *what)
{
	if (m->cur >= 0 && !m->line_start)
		buf_add(&m->day[m->cur], "\n", 1);
	static const char *const names[3] = {"2026-12-03", "2026-12-04", "2026-12-05"};
	for (int k = 0; k < 3; k++) {
		const char *got = log_of(dir, 1, names[k]);
		if (strlen(got) != m->day[k].len ||
		    memcmp(got, m->day[k].len > 0 ? buf_str(&m->day[k]) : "", m->day[k].len) != 0) {
			fprintf(stderr, "%s, %s: %zu bytes, the model's %zu\n", what, names[k],
				strlen(got), m->day[k].len);
			CHECK(0);
		}
		buf_free(&m->day[k]);
	}
}

/* Lines of 64 bytes (63 and a '\n') of letters, n bytes in all, ending with a '\n'. */
static void filler(unsigned char *b, size_t n)
{
	for (size_t i = 0; i < n; i++)
		b[i] = i % 64 == 63 || i == n - 1 ? '\n' : (unsigned char)('a' + i % 26);
}

/* Items cut in two by the ring's end: a "\r\n" whose '\r' is the ring's last byte and '\n'
 * its first; an event across the end; an item that ends exactly at the end, a '\r', and the
 * next item's '\n' at the start. */
TEST(ring_wrap_cr_lf_split)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	int64_t ms = at(8, 0, 0) * 1000;
	set_clock_ms(ms);
	struct portlog *pl = start(dir, 1, 512);
	REQUIRE(pl != NULL);
	struct model m = {.line_start = true, .cur = -1};
	static unsigned char b[PORTLOG_QUEUE_BYTES];
	const size_t Q = PORTLOG_QUEUE_BYTES;

	filler(b, Q - 6);
	both_data(pl, &m, 0, ms, b, Q - 6);
	CHECK_INT(m.put % Q, Q - 6);
	ms += 1000;
	set_clock_ms(ms);
	/* "abcde\r" are the ring's last 6 bytes, "\nfghij" its first */
	both_data(pl, &m, 0, ms, (const unsigned char *)"abcde\r\nfghij", 12);
	CHECK_INT(m.put % Q, 6);
	CHECK_INT(m.wraps, 1);

	filler(b, Q - 9);
	both_data(pl, &m, 0, ms, b, Q - 9); /* to 3 bytes before the end */
	ms += 1000;
	set_clock_ms(ms);
	both_event(pl, &m, 0, ms, "wrapped event"); /* 3 bytes, then 10 from the start */
	CHECK_INT(m.put % Q, 10);
	CHECK_INT(m.wraps, 2);

	filler(b, Q - 11);
	b[Q - 12] = 'z'; /* a line in progress */
	both_data(pl, &m, 0, ms, b, Q - 11);
	ms += 1000;
	set_clock_ms(ms);
	both_data(pl, &m, 0, ms, (const unsigned char *)"\r", 1); /* the ring's last byte */
	CHECK_INT(m.put % Q, 0);
	both_data(pl, &m, 0, ms, (const unsigned char *)"\nnext line\n", 11); /* from its start */
	CHECK_INT(m.wraps, 2);
	portlog_stop(pl);

	const char *got = log_of(dir, 1, "2026-12-03");
	CHECK(strstr(got, "\n08:00:01 abcde\n08:00:01 fghij") != NULL);
	CHECK(strstr(got, "fghijabcdefghij") != NULL); /* the next item goes on the line */
	CHECK(strstr(got, "\n08:00:02 [wrapped event]\n") != NULL);
	CHECK(strstr(got, "z\n08:00:03 next line\n") != NULL);
	CHECK(strchr(got, '\r') == NULL);
	model_matches(&m, dir, "ring_wrap_cr_lf_split");
}

/* Random items (data of 1 to 32000 bytes with '\r', '\n' and 0xff in it, events, days that
 * change) through the ring many times over: the files are the model's. */
static unsigned rnd_state = 12345;
static unsigned rnd(void)
{
	rnd_state = rnd_state * 1103515245u + 12345u;
	return (rnd_state >> 8) & 0xffffff;
}

TEST(ring_wrap_as_the_model)
{
	static unsigned char b[32000];
	int wraps = 0;
	for (int round = 0; round < 6; round++) {
		char dir[4200];
		PATHF(dir, "%s/r%d", t_tmpdir(), round);
		REQUIRE(mkdir(dir, 0750) == 0);
		struct model m = {.line_start = true, .cur = -1};
		int d = 0;
		int64_t ms = day_at(3, 23, 50, 0) * 1000;
		set_clock_ms(ms);
		struct portlog *pl = start(dir, 1, 512);
		REQUIRE(pl != NULL);
		for (int i = 0; i < 300; i++) {
			unsigned r = rnd() % 100;
			if (r < 3 && d < 2) {
				d++;
				ms = day_at(3 + d, 0, 0, (int)(rnd() % 50)) * 1000;
				set_clock_ms(ms);
			} else if (r < 8) {
				ms += rnd() % 3000;
				set_clock_ms(ms);
			}
			if (r % 10 == 9) {
				char t[64];
				snprintf(t, sizeof t, "event %d", i);
				both_event(pl, &m, d, ms, t);
			} else {
				size_t n = 1 + rnd() % (rnd() % 4 == 0 ? sizeof b : 300);
				for (size_t k = 0; k < n; k++) {
					unsigned c = rnd() % 20;
					b[k] = c == 0 ? '\r' : c == 1 ? '\n' : c == 2 ? 0xff : (unsigned char)('a' + c);
				}
				both_data(pl, &m, d, ms, b, n);
			}
		}
		portlog_stop(pl);
		wraps += m.wraps;
		char what[32];
		snprintf(what, sizeof what, "round %d", round);
		model_matches(&m, dir, what);
	}
	CHECK(wraps >= 6 * 10); /* the ring went round many times, items cut in two */
}

/* A port out of range, and a NULL log, are nothing. */
TEST(out_of_range)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(1, 0, 0));
	struct portlog *pl = start(dir, 2, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 0, "x\n", 2);
	portlog_data(pl, 3, "x\n", 2);
	portlog_event(pl, -1, "x");
	portlog_set_off(pl, 9, true);
	portlog_stop(pl);
	CHECK(!exists(join(dir, "port-00")));
	CHECK(!exists(join(dir, "port-03")));
	portlog_data(NULL, 1, "x", 1);
	portlog_event(NULL, 1, "x");
	portlog_set_off(NULL, 1, true);
	portlog_sync(NULL);
	portlog_stop(NULL);
	CHECK(portlog_start(dir, 0, 512) == NULL);
	CHECK(portlog_start(dir, 100, 512) == NULL);
}

/* ---- writer-queue-full: the writer stuck, the port never waits ---- */

struct gate {
	int rd;                 /* the write hook waits for this pipe to close */
	pthread_mutex_t mu;
	int entered;            /* the hook has been called */
	int calls;
};

static ssize_t gate_write(void *arg, int fd, const void *buf, size_t n)
{
	struct gate *g = arg;
	pthread_mutex_lock(&g->mu);
	g->entered = 1;
	g->calls++;
	pthread_mutex_unlock(&g->mu);
	char c;
	while (read(g->rd, &c, 1) > 0)
		;
	return write(fd, buf, n);
}

static bool gate_entered(struct gate *g)
{
	pthread_mutex_lock(&g->mu);
	bool e = g->entered;
	pthread_mutex_unlock(&g->mu);
	return e;
}

TEST(writer_queue_full)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	int p[2];
	REQUIRE(pipe(p) == 0);
	struct gate g = {.rd = p[0], .mu = PTHREAD_MUTEX_INITIALIZER};
	struct portlog_opts o = {.clock = &fake_clock, .write = gate_write, .write_arg = &g};
	struct portlog *pl = portlog_start_opts(dir, 2, 512, &o);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "first\n", 6);
	for (int i = 0; i < 5000 && !gate_entered(&g); i++)
		usleep(1000);
	REQUIRE(gate_entered(&g)); /* the writer is stuck in its write, its queue empty */

	set_clock(at(12, 0, 1));
	char chunk[1001];
	memset(chunk, 'x', 1000);
	chunk[1000] = '\n';
	int64_t t0 = mono_ms();
	for (int i = 0; i < 2000; i++)
		portlog_data(pl, 1, chunk, sizeof chunk);
	/* no room for data, but for an event (the bytes bound: Go's queue counts items) */
	portlog_event(pl, 1, "attached: kept (ssh)");
	int64_t took = mono_ms() - t0;
	CHECK(took < 1000);
	if (took >= 1000)
		fprintf(stderr, "2000 chunks took %lld ms with the writer stuck\n", (long long)took);
	/* the other port's queue is its own */
	portlog_data(pl, 2, "two\n", 4);

	close(p[1]); /* the writer goes on */
	portlog_stop(pl);
	close(p[0]);

	/* 65 chunks fit in PORTLOG_QUEUE_BYTES (65536 / 1001), the 1935 others were dropped:
	 * told before the first item the writer takes after the drops */
	struct buf want = {0};
	buf_adds(&want, "12:00:00 first\n12:00:01 [the log could not keep up: 1936935 bytes dropped]\n");
	for (int i = 0; i < 65; i++) {
		buf_adds(&want, "12:00:01 ");
		buf_add(&want, chunk, sizeof chunk);
	}
	buf_adds(&want, "12:00:01 [attached: kept (ssh)]\n");
	CHECK(strcmp(log_of(dir, 1, "2026-12-03"), buf_str(&want)) == 0);
	CHECK_INT(strlen(log_of(dir, 1, "2026-12-03")), want.len);
	CHECK_STR(log_of(dir, 2, "2026-12-03"), "12:00:01 two\n");
	buf_free(&want);
}

/* The items' bound: 256 small items, then data is dropped, an event too (silently). */
TEST(queue_items_bound)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	int p[2];
	REQUIRE(pipe(p) == 0);
	struct gate g = {.rd = p[0], .mu = PTHREAD_MUTEX_INITIALIZER};
	struct portlog_opts o = {.clock = &fake_clock, .write = gate_write, .write_arg = &g};
	struct portlog *pl = portlog_start_opts(dir, 1, 512, &o);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "a", 1);
	for (int i = 0; i < 5000 && !gate_entered(&g); i++)
		usleep(1000);
	REQUIRE(gate_entered(&g));
	set_clock(at(12, 0, 1));
	for (int i = 0; i < 300; i++)
		portlog_data(pl, 1, "b", 1);
	portlog_event(pl, 1, "attached: lost (ssh)");
	close(p[1]);
	set_clock(at(12, 0, 9));
	portlog_stop(pl);
	close(p[0]);
	struct buf want = {0};
	buf_adds(&want, "12:00:00 a\n12:00:01 [the log could not keep up: 44 bytes dropped]\n12:00:01 ");
	for (int i = 0; i < 256; i++)
		buf_adds(&want, "b");
	buf_adds(&want, "\n");
	CHECK_STR(log_of(dir, 1, "2026-12-03"), buf_str(&want));
	buf_free(&want);
}

/* ---- storage-full: writes fail, retried a minute later ---- */

struct full {
	pthread_mutex_t mu;
	int failing;
	int calls;
};

static ssize_t full_write(void *arg, int fd, const void *buf, size_t n)
{
	struct full *f = arg;
	pthread_mutex_lock(&f->mu);
	f->calls++;
	int failing = f->failing;
	pthread_mutex_unlock(&f->mu);
	if (failing) {
		errno = ENOSPC;
		return -1;
	}
	return write(fd, buf, n);
}

static int full_calls(struct full *f)
{
	pthread_mutex_lock(&f->mu);
	int n = f->calls;
	pthread_mutex_unlock(&f->mu);
	return n;
}

static void full_set(struct full *f, int failing)
{
	pthread_mutex_lock(&f->mu);
	f->failing = failing;
	pthread_mutex_unlock(&f->mu);
}

TEST(storage_full)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(8, 0, 0));
	struct full f = {.mu = PTHREAD_MUTEX_INITIALIZER, .failing = 1};
	struct portlog_opts o = {.clock = &fake_clock, .write = full_write, .write_arg = &f};
	struct portlog *pl = portlog_start_opts(dir, 1, 512, &o);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "lost one\n", 9);
	portlog_sync(pl);
	CHECK_INT(full_calls(&f), 1);
	full_set(&f, 0);
	set_clock_ms(at(8, 0, 59) * 1000 + 999); /* not a minute yet: not tried */
	portlog_data(pl, 1, "lost two\n", 9);
	portlog_event(pl, 1, "attached: bob (ssh)");
	portlog_sync(pl);
	CHECK_INT(full_calls(&f), 1);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "");
	set_clock(at(8, 1, 0)); /* a minute: tried again */
	portlog_data(pl, 1, "kept\n", 5);
	portlog_sync(pl);
	CHECK_INT(full_calls(&f), 2);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "08:01:00 kept\n");
	/* fails again: the file let go, the next minute tried again */
	full_set(&f, 1);
	set_clock(at(8, 2, 0));
	portlog_data(pl, 1, "lost three\n", 11);
	portlog_sync(pl);
	CHECK_INT(full_calls(&f), 3);
	full_set(&f, 0);
	set_clock(at(8, 2, 30));
	portlog_data(pl, 1, "lost four\n", 10);
	portlog_sync(pl);
	CHECK_INT(full_calls(&f), 3);
	set_clock(at(8, 3, 1));
	portlog_data(pl, 1, "kept again\n", 11);
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "08:01:00 kept\n08:03:01 kept again\n");
}

/* At the service's end: which logs miss the last of what their devices sent, and why. */
TEST(what_the_end_lost)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	char why[PORTLOG_UNSAVED_LEN];
	struct portlog_lost lost;
	static const char full[] = "the last lines of these port logs could not be written, as the log storage is full: 1";
	for (int how = 0; how < 7; how++) {
		set_clock(at(8, 0, 0));
		struct full f = {.mu = PTHREAD_MUTEX_INITIALIZER, .failing = how > 1};
		struct portlog_opts o = {.clock = &fake_clock, .write = full_write, .write_arg = &f};
		struct portlog *pl = portlog_start_opts(dir, 12, 512, &o);
		REQUIRE(pl != NULL);
		const char *want = "";
		if (how == 1) { /* full at the end */
			portlog_data(pl, 1, "kept\n", 5);
			portlog_sync(pl);
			full_set(&f, 1);
		}
		if (how == 2) /* only who came and went */
			portlog_event(pl, 1, "attached: bob (ssh)");
		else if (how != 3) /* 3: nothing came */
			portlog_data(pl, 1, "last\n", 5);
		portlog_sync(pl);
		if (how == 1 || how == 4)
			want = full;
		if (how == 5) { /* room again, and more came */
			full_set(&f, 0);
			set_clock(at(8, 1, 1));
			portlog_data(pl, 1, "more\n", 5);
		}
		if (how == 6) {
			for (int n = 2; n <= 12; n++)
				portlog_data(pl, n, "last\n", 5);
			want = "the last lines of these port logs could not be written, as the log storage is full: 1, 2, 3, 4, 5, 6, 7, 8 and 4 more";
		}
		portlog_ending(pl);
		portlog_set_off(pl, 1, how == 4); /* as a system's, before the rest */
		portlog_end(pl, 60000, &lost);
		portlog_unsaved(why, &lost, false, false);
		CHECK_STR(why, want);
	}
	/* no log storage is no loss; a folder that cannot be made is one */
	struct portlog *pl = portlog_start(join(dir, "none"), 1, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "x\n", 2);
	portlog_ending(pl);
	portlog_end(pl, 60000, &lost);
		portlog_unsaved(why, &lost, false, false);
	CHECK_STR(why, "");
	const char *d2 = join(dir, "two");
	REQUIRE(mkdir(d2, 0750) == 0);
	int fd = open(join(d2, "port-01"), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
	REQUIRE(fd >= 0);
	close(fd);
	pl = portlog_start(d2, 1, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "x\n", 2);
	portlog_ending(pl);
	portlog_end(pl, 60000, &lost);
		portlog_unsaved(why, &lost, false, false);
	CHECK_STR(why, "the last lines of these port logs could not be written, as the log storage reported an error: 1");
	portlog_end(NULL, 60000, &lost);
	portlog_unsaved(why, &lost, false, false);
	CHECK_STR(why, "");
}

/* The storage folder is not there: nothing kept, nothing waits; once it is, a minute after
 * the last try, the log goes on. */
TEST(storage_gone)
{
	const char *base = t_tmpdir();
	REQUIRE(base != NULL);
	char dir[4200];
	PATHF(dir, "%s/gone", base);
	set_clock(at(7, 0, 0));
	struct portlog *pl = start(dir, 1, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "lost\n", 5);
	portlog_event(pl, 1, "attached: x (web)");
	portlog_sync(pl);
	CHECK(!exists(dir));
	REQUIRE(mkdir(dir, 0750) == 0);
	set_clock(at(7, 0, 30));
	portlog_data(pl, 1, "still lost\n", 11);
	portlog_sync(pl);
	CHECK(!exists(join(dir, "port-01")));
	set_clock(at(7, 1, 0));
	portlog_data(pl, 1, "kept\n", 5);
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "07:01:00 kept\n");
}

/* The clock set back by years while a log waits for its next try: it does not wait for years. */
TEST(storage_gone_and_the_clock_set_back)
{
	const char *base = t_tmpdir();
	REQUIRE(base != NULL);
	char dir[4200];
	PATHF(dir, "%s/gone", base);
	set_clock(at(7, 0, 0) + 10 * 365 * 86400LL);
	struct portlog *pl = start(dir, 1, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "lost\n", 5);
	portlog_sync(pl);
	CHECK(!exists(dir));
	REQUIRE(mkdir(dir, 0750) == 0);
	set_clock(at(7, 0, 0));
	portlog_data(pl, 1, "kept\n", 5);
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "07:00:00 kept\n");
}

/* A port folder that is a link, and a day file that is a link or a FIFO, are never written
 * through; the writer does not stop at the FIFO. */
TEST(links_and_fifos_refused)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(6, 0, 0));
	char other[4200];
	PATHF(other, "%s/other", dir);
	REQUIRE(mkdir(other, 0700) == 0);
	REQUIRE(symlink(other, join(dir, "port-01")) == 0);
	REQUIRE(mkdir(join(dir, "port-02"), 0750) == 0);
	REQUIRE(symlink(join(other, "x.log"), port_file(dir, 2, "2026-12-03")) == 0);
	REQUIRE(mkdir(join(dir, "port-03"), 0750) == 0);
	REQUIRE(mkfifo(port_file(dir, 3, "2026-12-03"), 0640) == 0);
	struct portlog *pl = start(dir, 3, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "one\n", 4);
	portlog_data(pl, 2, "two\n", 4);
	portlog_data(pl, 3, "three\n", 6);
	portlog_stop(pl);
	CHECK(!exists(join(other, "2026-12-03.log")));
	CHECK(!exists(join(other, "x.log")));
}

/* ---- log_off ---- */

TEST(log_off)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(5, 0, 0));
	struct portlog *pl = start(dir, 2, 512);
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 1, true);
	portlog_data(pl, 1, "not kept\n", 9);
	portlog_event(pl, 1, "attached: bob (ssh)");
	portlog_sync(pl);
	CHECK(!exists(join(dir, "port-01")));

	/* off in the middle of a line: what was queued is written and the line ended; on again,
	 * a new line */
	portlog_data(pl, 2, "half", 4);
	portlog_set_off(pl, 2, true);
	portlog_data(pl, 2, " never", 6);
	portlog_set_off(pl, 2, true);
	portlog_sync(pl);
	CHECK_STR(log_of(dir, 2, "2026-12-03"), "05:00:00 half\n");
	set_clock(at(5, 0, 4));
	portlog_set_off(pl, 2, false);
	portlog_set_off(pl, 2, false);
	portlog_data(pl, 2, "again\n", 6);
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 2, "2026-12-03"), "05:00:00 half\n05:00:04 again\n");
	CHECK(!exists(join(dir, "port-01")));
}

/* Off and on again before the writer got there: the old log's line still ends, the new one
 * starts a line. */
TEST(log_off_and_on_queued)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(5, 0, 0));
	int p[2];
	REQUIRE(pipe(p) == 0);
	struct gate g = {.rd = p[0], .mu = PTHREAD_MUTEX_INITIALIZER};
	struct portlog_opts o = {.clock = &fake_clock, .write = gate_write, .write_arg = &g};
	struct portlog *pl = portlog_start_opts(dir, 1, 512, &o);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "x\n", 2);
	for (int i = 0; i < 5000 && !gate_entered(&g); i++)
		usleep(1000);
	REQUIRE(gate_entered(&g));
	portlog_data(pl, 1, "old", 3);
	portlog_set_off(pl, 1, true);
	portlog_set_off(pl, 1, false);
	portlog_data(pl, 1, "new", 3);
	close(p[1]);
	portlog_stop(pl);
	close(p[0]);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "05:00:00 x\n05:00:00 old\n05:00:00 new\n");
}

/* ---- trim ---- */

TEST(trim_oldest_first_never_today)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	const off_t k = 400 << 10;
	make_file(dir, "port-01", "2026-11-30.log", k);
	make_file(dir, "port-02", "2026-12-01.log", k);
	make_file(dir, "port-01", "2026-12-02.log", k);
	make_file(dir, "port-02", "2026-12-03.log", k);
	make_file(dir, "port-02", "notes.txt", 10 * k);   /* not a day file: not counted */
	make_file(dir, "other", "2026-11-01.log", 10 * k); /* not a port folder */
	/* 1600 KiB of day files: the two oldest go, 800 KiB stay (<= 1 MiB) */
	CHECK_INT(portlog_trim(dir, 1 << 20, (time_t)at(12, 0, 0)), 2);
	CHECK(!exists(join(dir, "port-01/2026-11-30.log")));
	CHECK(!exists(join(dir, "port-02/2026-12-01.log")));
	CHECK(exists(join(dir, "port-01/2026-12-02.log")));
	CHECK(exists(join(dir, "port-02/2026-12-03.log")));
	CHECK(exists(join(dir, "port-02/notes.txt")));
	CHECK(exists(join(dir, "other/2026-11-01.log")));
	/* today's are never removed, even over the limit */
	CHECK_INT(portlog_trim(dir, 1, (time_t)at(12, 0, 0)), 1);
	CHECK(!exists(join(dir, "port-01/2026-12-02.log")));
	CHECK(exists(join(dir, "port-02/2026-12-03.log")));
	CHECK_INT(portlog_trim(dir, 1, (time_t)at(12, 0, 0)), 0);
	/* under the limit: nothing */
	make_file(dir, "port-01", "2026-11-01.log", 1);
	CHECK_INT(portlog_trim(dir, 1 << 20, (time_t)at(12, 0, 0)), 0);
	CHECK(exists(join(dir, "port-01/2026-11-01.log")));
	errno = 0;
	CHECK_INT(portlog_trim(join(dir, "missing"), 1, 0), -1);
	CHECK_INT(errno, ENOENT);
}

/* The same day on two ports: by port folder; links are not followed nor counted. */
TEST(trim_ties_and_links)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	const off_t k = 400 << 10;
	make_file(dir, "port-02", "2026-12-01.log", k);
	make_file(dir, "port-01", "2026-12-01.log", k);
	make_file(dir, "port-03", "2026-12-02.log", k);
	char other[4200];
	PATHF(other, "%s/elsewhere", dir);
	make_file(dir, "elsewhere", "2026-11-01.log", 10 * k);
	REQUIRE(symlink(other, join(dir, "port-09")) == 0);
	REQUIRE(symlink(join(other, "2026-11-01.log"), join(dir, "port-03/2026-11-02.log")) == 0);
	CHECK_INT(portlog_trim(dir, 900 << 10, (time_t)at(12, 0, 0)), 1);
	CHECK(!exists(join(dir, "port-01/2026-12-01.log")));
	CHECK(exists(join(dir, "port-02/2026-12-01.log")));
	CHECK(exists(join(dir, "elsewhere/2026-11-01.log")));
	CHECK(exists(join(dir, "port-03/2026-11-02.log")));
}

/* At start, then every 10 minutes (the monotonic clock), with Go's line. */
TEST(trim_at_start_and_every_10_minutes)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	const off_t k = 400 << 10;
	make_file(dir, "port-01", "2026-11-30.log", k);
	make_file(dir, "port-02", "2026-12-01.log", k);
	make_file(dir, "port-01", "2026-12-02.log", k);
	set_clock(at(12, 0, 0));
	struct portlog *pl = start(dir, 2, 1);
	REQUIRE(pl != NULL);
	portlog_sync(pl);
	CHECK_INT(said_n(), 1);
	pthread_mutex_lock(&said.mu);
	CHECK_STR(buf_str(&said.lines),
		  "port logs: removed the 1 oldest day files to stay under 1 MB\n");
	pthread_mutex_unlock(&said.mu);
	CHECK(!exists(join(dir, "port-01/2026-11-30.log")));

	make_file(dir, "port-02", "2026-11-29.log", k);
	make_file(dir, "port-02", "2026-11-28.log", k);
	set_clock_ms(at(12, 9, 59) * 1000 + 999);
	portlog_sync(pl);
	CHECK_INT(said_n(), 1);
	CHECK(exists(join(dir, "port-02/2026-11-28.log")));
	set_clock(at(12, 10, 0));
	portlog_sync(pl);
	CHECK_INT(said_n(), 2);
	CHECK(!exists(join(dir, "port-02/2026-11-28.log")));
	CHECK(!exists(join(dir, "port-02/2026-11-29.log")));
	CHECK(exists(join(dir, "port-02/2026-12-01.log")));
	pthread_mutex_lock(&said.mu);
	CHECK_STR(buf_str(&said.lines),
		  "port logs: removed the 1 oldest day files to stay under 1 MB\n"
		  "port logs: removed the 2 oldest day files to stay under 1 MB\n");
	pthread_mutex_unlock(&said.mu);
	/* the next is 10 minutes after that one; nothing removed: nothing said */
	set_clock(at(12, 20, 0));
	portlog_sync(pl);
	CHECK_INT(said_n(), 2);
	portlog_stop(pl);
}

/* ---- the hub's hooks: a hub on a pty, its log ---- */

struct owner {
	struct client *c;
	struct buf got;
};

static void owner_notify(struct client *c, int what, void *arg)
{
	(void)c;
	(void)what;
	(void)arg;
}

static const char *owner_got(struct owner *o)
{
	const void *p;
	size_t n;
	while ((n = client_peek(o->c, &p)) > 0) {
		buf_add(&o->got, p, n);
		client_consumed(o->c, n);
	}
	return buf_str(&o->got);
}

static void hub_rig(struct portlog_opts *o, bool fail)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(9, 0, 0));
	struct portlog *pl = portlog_start_opts(dir, 1, 512, o);
	REQUIRE(pl != NULL);
	struct loop *l = loop_new(NULL);
	struct tpty p;
	REQUIRE(l != NULL && tpty_open(&p) == 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub_hooks hooks;
	portlog_hub_hooks(pl, &hooks);
	CHECK(hooks.arg == pl);
	CHECK(hooks.audit == NULL);
	struct hub *h = hub_new(l, 1, p.path, &cfg, &hooks);
	REQUIRE(h != NULL);
	loop_once(l, 0);
	REQUIRE(hub_device_fd(h) >= 0);
	struct owner ow = {0};
	char err[128] = "";
	REQUIRE(hub_attach(h, "bob", "ssh", false, &ow.c, err, sizeof err) == 0);
	client_set_notify(ow.c, owner_notify, &ow);
	CHECK(write(p.m, "login: \r\nok\r\n", 13) == 13);
	for (int i = 0; i < 1000 && strcmp(owner_got(&ow), "login: \r\nok\r\n") != 0; i++)
		loop_once(l, 5);
	CHECK_STR(owner_got(&ow), "login: \r\nok\r\n");
	hub_detach(ow.c);
	hub_set_hooks(h, NULL);
	hub_free(h);
	loop_free(l);
	tpty_close(&p);
	portlog_stop(pl);
	buf_free(&ow.got);
	CHECK_STR(log_of(dir, 1, "2026-12-03"),
		  fail ? "" : "09:00:00 [attached: bob (ssh)]\n09:00:00 login: \n09:00:00 ok\n"
			      "09:00:00 [left: bob (ssh)]\n");
}

TEST(hub_hooks)
{
	struct portlog_opts o = {.clock = &fake_clock};
	hub_rig(&o, false);
}

/* The storage failing: the hub's clients have everything all the same. */
TEST(hub_hooks_storage_full)
{
	struct full f = {.mu = PTHREAD_MUTEX_INITIALIZER, .failing = 1};
	struct portlog_opts o = {.clock = &fake_clock, .write = full_write, .write_arg = &f};
	hub_rig(&o, true);
	CHECK(full_calls(&f) >= 1);
}

/* ---- reading (the web's): tests/fixtures/web/logs.txt, from Go's Days and Read ---- */

/* Go's logs.txt files made in dir's port-02, with the same entries beside them (the
 * generator's logExtras). */
static void make_logs(const char *dir, FILE *fx)
{
	char port[4200], p[4400], line[1 << 16];
	PATHF(port, "%s/port-02", dir);
	CHECK(mkdir(port, 0750) == 0);
	while (fgets(line, sizeof line, fx) != NULL && strncmp(line, "file ", 5) == 0) {
		char day[32], *spec = malloc(strlen(line));
		REQUIRE(spec != NULL);
		CHECK(sscanf(line, "file %31s %s", day, spec) == 2);
		PATHF(p, "%s/%s.log", port, day);
		CHECK(put_spec(p, spec, 0640) == 0);
		free(spec);
	}
	PATHF(p, "%s/notes.txt", port);
	put(p, "x", 1, 0640);
	PATHF(p, "%s/2026-12-1.log", port);
	put(p, "x", 1, 0640);
	PATHF(p, "%s/2026-12-10.log.1", port);
	put(p, "x", 1, 0640);
	PATHF(p, "%s/2026-12-08.log", port);
	CHECK(mkdir(p, 0750) == 0);
	PATHF(p, "%s/2026-12-09.log", port);
	CHECK(symlink("2026-12-01.log", p) == 0);
}

TEST(read_as_go)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	FILE *fx = fopen(fixture("logs.txt"), "r");
	REQUIRE(fx != NULL);
	make_logs(dir, fx);
	rewind(fx);
	static char line[1 << 16];
	int reads = 0;
	while (fgets(line, sizeof line, fx) != NULL) {
		line[strcspn(line, "\n")] = '\0';
		char err[512] = "";
		if (strncmp(line, "days ", 5) == 0 || strncmp(line, "days3 ", 6) == 0) {
			int port = line[4] == '3' ? 3 : 2;
			struct portlog_day d[16];
			int n = portlog_days(dir, port, d, 16, err, sizeof err);
			struct buf got = {0};
			if (port == 3) {
				buf_addf(&got, "days3 %d", n);
			} else {
				buf_adds(&got, "days");
				for (int i = 0; i < n && i < 16; i++)
					buf_addf(&got, " %s:%lld", d[i].day, d[i].bytes);
			}
			CHECK_STR(buf_str(&got), line);
			buf_free(&got);
			/* room for fewer: the newest, and the count of all */
			CHECK_INT(portlog_days(dir, 2, d, 2, err, sizeof err), 6);
			CHECK_STR(d[0].day, "2026-12-06");
			CHECK_STR(d[1].day, "2026-12-05");
			continue;
		}
		if (strncmp(line, "read", 4) != 0)
			continue;
		char kind[8], day[64], qh[256];
		int used = 0;
		REQUIRE(sscanf(line, "%7s %63s %255s %n", kind, day, qh, &used) == 3);
		const char *want = line + used;
		char *q = unhex_alloc(qh, NULL);
		REQUIRE(q != NULL);
		struct buf out = {0};
		int port = strcmp(kind, "read3") == 0 ? 3 : 2;
		int rc = portlog_read(dir, port, strcmp(day, "=") == 0 ? "" : day, q, &out, err,
				      sizeof err);
		char got[600];
		if (rc != 0) {
			snprintf(got, sizeof got, "err %s", err);
		} else {
			char h[17];
			fnv64_hex(out.p, out.len, h);
			snprintf(got, sizeof got, "ok %zu %s", out.len, h);
		}
		if (!CHECK_STR(got, want))
			fprintf(stderr, "  read %s q %s\n", day, qh);
		buf_free(&out);
		free(q);
		reads++;
	}
	fclose(fx);
	CHECK(reads > 30);
}

/* A read of a day over PORTLOG_READ_MAX is read straight into out (ruling C-31): one
 * allocation of PORTLOG_READ_MAX + 1 bytes, no second buffer of 1 MiB; the answer is the last
 * PORTLOG_READ_MAX bytes from the first whole line, after what out held. */
TEST(read_into_out_once)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	char port[4200], p[4400];
	PATHF(port, "%s/port-02", dir);
	REQUIRE(mkdir(port, 0750) == 0);
	PATHF(p, "%s/2026-12-06.log", port);
	struct buf file = {0};
	for (int i = 0; file.len < PORTLOG_READ_MAX + PORTLOG_READ_MAX / 2; i++)
		buf_addf(&file, "line %d of the day\n", i);
	put(p, file.p, file.len, 0640);
	size_t from = file.len - PORTLOG_READ_MAX;
	const char *nl = memchr(file.p + from, '\n', PORTLOG_READ_MAX);
	REQUIRE(nl != NULL);
	size_t at = (size_t)(nl - file.p) + 1;
	char err[512] = "";
	struct buf out = {0};
	CHECK_INT(portlog_read(dir, 2, "2026-12-06", NULL, &out, err, sizeof err), 0);
	CHECK(out.cap == PORTLOG_READ_MAX + 1);
	CHECK(out.len == file.len - at && memcmp(out.p, file.p + at, out.len) == 0);
	CHECK(out.p[out.len] == '\0');
	buf_free(&out);
	/* appended after what out held */
	buf_adds(&out, "before|");
	CHECK_INT(portlog_read(dir, 2, "2026-12-06", "", &out, err, sizeof err), 0);
	CHECK(out.len == 7 + file.len - at && memcmp(out.p, "before|", 7) == 0 &&
	      memcmp(out.p + 7, file.p + at, out.len - 7) == 0);
	buf_free(&out);
	buf_free(&file);
}

/* A port folder that is a link is no log (Go's realDir); a FIFO named as a day is no log and
 * does not stop the read. */
TEST(read_links_and_fifos)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	char real[4200], link[4200], p[4400], err[256];
	PATHF(real, "%s/elsewhere", dir);
	CHECK(mkdir(real, 0750) == 0);
	PATHF(p, "%s/2026-12-01.log", real);
	put(p, "secret\n", 7, 0640);
	PATHF(link, "%s/port-04", dir);
	CHECK(symlink(real, link) == 0);
	struct portlog_day d[4];
	CHECK_INT(portlog_days(dir, 4, d, 4, err, sizeof err), 0);
	struct buf out = {0};
	CHECK_INT(portlog_read(dir, 4, "2026-12-01", NULL, &out, err, sizeof err), -1);
	CHECK_STR(err, "no log of port 4 on 2026-12-01");
	CHECK_INT((int)out.len, 0);
	PATHF(p, "%s/port-05", dir);
	CHECK(mkdir(p, 0750) == 0);
	PATHF(p, "%s/port-05/2026-12-02.log", dir);
	CHECK(mkfifo(p, 0640) == 0);
	CHECK_INT(portlog_days(dir, 5, d, 4, err, sizeof err), 0);
	CHECK_INT(portlog_read(dir, 5, "2026-12-02", "x", &out, err, sizeof err), -1);
	CHECK_STR(err, "no log of port 5 on 2026-12-02");
	/* a folder that cannot be read */
	PATHF(p, "%s/port-06", dir);
	CHECK(mkdir(p, 0) == 0);
	if (geteuid() != 0) {
		CHECK_INT(portlog_days(dir, 6, d, 4, err, sizeof err), -1);
		char want[4400];
		PATHF(want, "open %s/port-06: permission denied", dir);
		CHECK_STR(err, want);
	}
	chmod(p, 0750);
	buf_free(&out);
}

/* A defined system's log: off until it is turned on, in the folder of its number, and idle
 * once turned off and written. */
TEST(systems)
{
	char dir[4000], err[300];
	struct portlog_day d[2];
	struct buf b = {0};
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	struct portlog *pl = portlog_start(dir, 2, 10);
	REQUIRE(pl != NULL);
	portlog_data(pl, 101, "lost\n", 5);
	portlog_data(pl, 3, "lost\n", 5);
	portlog_data(pl, 117, "lost\n", 5);
	portlog_set_off(pl, 116, false);
	portlog_data(pl, 116, "kept", 4);
	portlog_event(pl, 116, "an event");
	portlog_set_off(pl, 116, true);
	for (int i = 0; i < 1000 && !portlog_idle(pl, 116); i++)
		usleep(5000);
	CHECK(portlog_idle(pl, 116) && portlog_idle(pl, 101) && portlog_idle(NULL, 1));
	CHECK_INT(portlog_days(dir, 101, d, 2, err, sizeof err), 0);
	REQUIRE(portlog_days(dir, 116, d, 2, err, sizeof err) == 1);
	CHECK_INT(portlog_read(dir, 116, d[0].day, NULL, &b, err, sizeof err), 0);
	CHECK(strstr(buf_str(&b), " kept\n") != NULL && strstr(buf_str(&b), " [an event]\n") != NULL);
	CHECK_INT(portlog_read(dir, 101, "2026-12-01", NULL, &b, err, sizeof err), -1);
	CHECK_STR(err, "no log of NET-A on 2026-12-01");
	buf_free(&b);
	portlog_stop(pl);
}

/* ---- what one day's file may take ---- */

/* n lines of 100 bytes from port, as fast as the queue takes them, numbered from from. */
static void chatter(struct portlog *pl, int port, int from, int n)
{
	char l[112];
	for (int i = from; i < from + n; i++) {
		snprintf(l, sizeof l, "line %08d %-85s\n", i, "x");
		portlog_data(pl, port, l, strlen(l));
		if (i % 200 == 199)
			portlog_sync(pl);
	}
	portlog_sync(pl);
}

/* How many files under dir this process has open. */
static int open_files(const char *dir)
{
	int n = 0;
	for (int fd = 3; fd < 256; fd++) {
		char link[40], to[4200];
		snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
		ssize_t k = readlink(link, to, sizeof to - 1);
		n += k > (ssize_t)strlen(dir) && strncmp(to, dir, strlen(dir)) == 0 && strstr(to, ".log") != NULL;
	}
	return n;
}

static off_t size_of(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0 ? st.st_size : -1;
}

/* The file holds the last lines, whole, under one line that says so, and is within max. */
static void kept_the_last(const char *path, off_t max, int last)
{
	char want[64], head[64];
	const char *text = read_file(path);
	CHECK(size_of(path) > max / 4 && size_of(path) <= max);
	snprintf(want, sizeof want, "12:00:00 line %08d ", last);
	CHECK(strstr(text, want) != NULL);
	snprintf(head, sizeof head, "12:00:00 [only the end of this day's log is kept");
	CHECK(strncmp(text, head, strlen(head)) == 0);
	CHECK(strstr(text + 1, "only the end") != NULL && strstr(strstr(text, "only the end") + 1, "only the end") == NULL);
	const char *second = strchr(text, '\n');
	CHECK(second != NULL && strncmp(second + 1, "12:00:00 line ", 14) == 0);
}

/* In RAM: a system that talks without end, and a serial port that does, each keep the last of
 * their own log; the others lose nothing; all of it together has a bound. */
TEST(ram_day_file_limit)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	struct portlog_opts o = {.clock = &fake_clock, .in_ram = 1};
	struct portlog *pl = portlog_start_opts(dir, 48, 2, &o);
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 101, false);
	portlog_set_off(pl, 102, false);
	chatter(pl, 2, 0, 3);
	chatter(pl, 102, 0, 3);
	chatter(pl, 101, 0, 30000);
	chatter(pl, 1, 0, 5000);
	kept_the_last(port_file(dir, 101, "2026-12-03"), 65536, 29999);
	kept_the_last(port_file(dir, 1, "2026-12-03"), 65536, 4999);
	CHECK_INT(size_of(port_file(dir, 2, "2026-12-03")), 3 * 109);
	CHECK_INT(size_of(port_file(dir, 102, "2026-12-03")), 3 * 109);
	portlog_stop(pl);
	CHECK(PORTLOG_RAM_PORTS + PORTLOG_RAM_SYSTEMS + (2 << 20) <= PORTLOG_RAM_MB << 20);
	/* found larger than that at the start (an older version's): brought down at once */
	make_file(dir, "port-01", "2026-12-03.log", 3 << 20);
	pl = portlog_start_opts(dir, 48, 2, &o);
	chatter(pl, 1, 0, 1000);
	CHECK(size_of(port_file(dir, 1, "2026-12-03")) <= 65536);
	portlog_stop(pl);
}

/* ---- a unit short of memory ---- */

/* A made-up unit: what it has with no logs, less what the logs take. */
struct unit {
	const char *dir;
	atomic_long kb;
	atomic_int asked;
};

static long logs_kb(const char *dir)
{
	long kb = 0;
	for (int p = 1; p <= 116; p++)
		for (int d = 1; d <= 3; d++) {
			char day[16];
			struct stat st;
			snprintf(day, sizeof day, "2026-12-%02d", d);
			char path[4200];
			PATHF(path, "%s/port-%02d/%s.log", dir, p, day);
			if (stat(path, &st) == 0)
				kb += (long)(st.st_size + 1023) / 1024;
		}
	return kb;
}

static long unit_has(void *arg)
{
	struct unit *u = arg;
	atomic_fetch_add(&u->asked, 1);
	long kb = atomic_load(&u->kb);
	return kb < 0 ? -1 : kb - logs_kb(u->dir);
}

/* Not the machine's own SSH connections. */
static long no_strangers(void *arg, long *least)
{
	(void)arg;
	*least = 0;
	return 0;
}

static struct portlog *start_unit(struct unit *u, long kb, int in_ram)
{
	said.n = 0;
	said.lines.len = 0;
	atomic_store(&u->kb, kb);
	struct portlog_opts o = {.clock = &fake_clock, .say = say, .say_arg = &said, .in_ram = in_ram, .available = unit_has, .available_arg = u,
				 .strangers = no_strangers};
	return portlog_start_opts(u->dir, 48, 2, &o);
}

static void rounds(struct portlog *pl, int64_t *t, int n)
{
	while (n-- > 0) {
		set_clock(*t += PORTLOG_RAM_ROUND_MS / 1000);
		portlog_sync(pl);
	}
}

#define SHORT_SAID "port logs: the unit is short of memory: less of them is kept until there is more\n"
#define ROOM_SAID "port logs: there is memory again: as much of them is kept as before\n"

/* The logs in RAM give way, the oldest days first, then the first part of today's files, open
 * or not; a cut file says why in its first line, and the unit's log hears it once. */
TEST(short_of_memory)
{
	static struct unit u;
	char l[120];
	int64_t t = at(12, 0, 0);
	u.dir = t_tmpdir();
	REQUIRE(u.dir != NULL);
	set_clock(t);
	make_file(u.dir, "port-05", "2026-12-01.log", 900 << 10);
	make_file(u.dir, "port-05", "2026-12-02.log", 400 << 10);
	struct portlog *pl = start_unit(&u, 20000, 1);
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 101, false);
	chatter(pl, 1, 0, 500);
	chatter(pl, 2, 0, 20);
	chatter(pl, 101, 0, 500);
	chatter(pl, 3, 0, 500); /* and off: its file is not open */
	portlog_set_off(pl, 3, true);
	rounds(pl, &t, 3);
	const char *day = "2026-12-03";
	CHECK(size_of(port_file(u.dir, 1, day)) > 50000);
	CHECK_INT(said_n(), 0);
	/* a little short: the oldest day is enough */
	long had = logs_kb(u.dir);
	CHECK(had > 1450 && had < 1500);
	atomic_store(&u.kb, 4096 + had - 100);
	rounds(pl, &t, 1); /* once is not enough: a login or a module's load takes that for a moment */
	CHECK(exists(port_file(u.dir, 5, "2026-12-01")));
	atomic_store(&u.kb, 4096 + had);
	rounds(pl, &t, 1);
	atomic_store(&u.kb, 4096 + had - 100);
	rounds(pl, &t, 1);
	CHECK(exists(port_file(u.dir, 5, "2026-12-01")));
	atomic_store(&u.kb, -1); /* not known says nothing either way */
	rounds(pl, &t, 1);
	CHECK(exists(port_file(u.dir, 5, "2026-12-01")));
	atomic_store(&u.kb, 4096 + had - 100);
	rounds(pl, &t, 1);
	CHECK(!exists(port_file(u.dir, 5, "2026-12-01")) && exists(port_file(u.dir, 5, "2026-12-02")));
	CHECK(size_of(port_file(u.dir, 1, day)) > 50000);
	/* very short: down to the floor, and not below it */
	atomic_store(&u.kb, 1000);
	rounds(pl, &t, 1); /* the harder steps at once */
	CHECK(!exists(port_file(u.dir, 5, "2026-12-02")));
	for (int i = 0; i < 3; i++) {
		static const int ports[] = {1, 3, 101};
		const char *text = read_file(port_file(u.dir, ports[i], day));
		size_t n = strlen(text);
		CHECK(n <= 16384 && n > 8000);
		snprintf(l, sizeof l, "line %08d", 499);
		CHECK(strstr(text, l) != NULL);
		CHECK(strstr(text, " KiB at most, as the unit is short of memory]\n") != NULL &&
		      strstr(text, " KiB at most, as the unit is short of memory]\n") < strchr(text, '\n'));
	}
	CHECK_INT(size_of(port_file(u.dir, 2, day)), 20 * 109); /* a short one is left as it is */
	/* what comes now is kept, within the smaller limit */
	chatter(pl, 1, 500, 2000);
	const char *now = read_file(port_file(u.dir, 1, day));
	CHECK(strlen(now) <= 16384 && strstr(now, "line 00002499 ") != NULL);
	static char burst[14000]; /* handed over in one go */
	memset(burst, 'x', sizeof burst);
	for (size_t i = 99; i < sizeof burst; i += 100)
		burst[i] = '\n';
	for (int i = 0; i < 6; i++) {
		portlog_data(pl, 1, burst, sizeof burst);
		portlog_sync(pl);
		CHECK_INT((size_of(port_file(u.dir, 1, day)) - 1) / 16384, 0);
	}
	CHECK_STR(buf_str(&said.lines), SHORT_SAID);
	/* not known: as it was */
	atomic_store(&u.kb, -1);
	rounds(pl, &t, 20);
	chatter(pl, 1, 2500, 1000);
	CHECK_INT((size_of(port_file(u.dir, 1, day)) - 1) / 16384, 0);
	/* more, but not clearly so; then clearly, for a minute a step */
	atomic_store(&u.kb, 8000);
	rounds(pl, &t, 20);
	chatter(pl, 1, 3500, 1000);
	CHECK_INT((size_of(port_file(u.dir, 1, day)) - 1) / 16384, 0);
	atomic_store(&u.kb, 12000);
	rounds(pl, &t, PORTLOG_RAM_CALM * PORTLOG_RAM_CUTS - 1);
	CHECK_STR(buf_str(&said.lines), SHORT_SAID);
	rounds(pl, &t, 1);
	CHECK_STR(buf_str(&said.lines), SHORT_SAID ROOM_SAID);
	chatter(pl, 1, 4500, 400);
	CHECK(size_of(port_file(u.dir, 1, day)) > 32768);
	portlog_stop(pl);
}

/* The first file of a new day brings a look of its own: within one dip it is no second one. */
TEST(short_of_memory_at_midnight)
{
	static struct unit u;
	int64_t t = at(23, 59, 48);
	u.dir = t_tmpdir();
	REQUIRE(u.dir != NULL);
	set_clock(t);
	make_file(u.dir, "port-05", "2026-12-01.log", 900 << 10);
	make_file(u.dir, "port-05", "2026-12-02.log", 400 << 10);
	struct portlog *pl = start_unit(&u, 20000, 1);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "a line\n", 7);
	portlog_sync(pl);
	atomic_store(&u.kb, 4096 + logs_kb(u.dir) - 100);
	rounds(pl, &t, 1);
	set_clock(t += 4);
	portlog_data(pl, 1, "a line\n", 7);
	portlog_sync(pl);
	portlog_sync(pl);
	CHECK(exists(port_file(u.dir, 1, "2026-12-04")));
	CHECK(exists(port_file(u.dir, 5, "2026-12-01")));
	CHECK_INT(said_n(), 0);
	rounds(pl, &t, 1);
	CHECK(!exists(port_file(u.dir, 5, "2026-12-01")));
	CHECK_STR(buf_str(&said.lines), SHORT_SAID);
	portlog_stop(pl);
}

/* Every log full on a unit that has room for a part of them: they settle, and do not swing. */
TEST(short_of_memory_settles)
{
	static struct unit u;
	int64_t t = at(12, 0, 0);
	u.dir = t_tmpdir();
	REQUIRE(u.dir != NULL);
	set_clock(t);
	struct portlog *pl = start_unit(&u, 5400, 1); /* 4 systems and 7 sessions open (measured) */
	REQUIRE(pl != NULL);
	for (int p = 101; p <= 116; p++)
		portlog_set_off(pl, p, false);
	for (int i = 0; i < 40; i++) {
		for (int p = 1; p <= 116; p = p == 48 ? 101 : p + 1)
			chatter(pl, p, i * 100, 100);
		rounds(pl, &t, 1);
		if (i > 3)
			CHECK(unit_has(&u) >= PORTLOG_RAM_LOW_KB);
	}
	CHECK_STR(buf_str(&said.lines), SHORT_SAID);
	/* the sessions gone, the logs take their room again and stay */
	atomic_store(&u.kb, 13000);
	for (int i = 0; i < 60; i++) {
		for (int p = 1; p <= 116; p = p == 48 ? 101 : p + 1)
			chatter(pl, p, i * 100, 100);
		rounds(pl, &t, 1);
	}
	CHECK_STR(buf_str(&said.lines), SHORT_SAID ROOM_SAID);
	CHECK(logs_kb(u.dir) > 2048);
	portlog_stop(pl);
}

/* ---- people who have logged in need the memory ---- */

struct people {
	struct unit u; /* first: unit_has takes it */
	atomic_int sessions;
	atomic_long strangers; /* what connections that wait to log in hold; -1: cannot be told */
	atomic_bool ended; /* they end just before they are counted */
	atomic_int asked;
	atomic_int told;
	char line[200];
};

static int people_in(void *arg)
{
	return atomic_load(&((struct people *)arg)->sessions);
}

static long people_waiting(void *arg, long *least)
{
	struct people *p = arg;
	atomic_fetch_add(&p->asked, 1);
	if (atomic_load(&p->ended))
		atomic_store(&p->strangers, 0);
	if (atomic_load(&p->strangers) > 0) /* a little is not seen */
		*least = atomic_load(&p->strangers) * 9 / 10;
	return atomic_load(&p->strangers);
}

static long people_have(void *arg)
{
	struct people *p = arg;
	long wait = atomic_load(&p->strangers), kb = unit_has(&p->u);
	return kb < 0 ? kb : kb - (wait > 0 ? wait : 0);
}

static void people_told(void *arg, const char *line)
{
	struct people *p = arg;
	snprintf(p->line, sizeof p->line, "%s", line);
	atomic_fetch_add(&p->told, 1);
}

/* 48 ports and 16 systems, each with 64 KiB of today's; kb: what the unit has beside them. */
static struct portlog *start_people(struct people *p, long kb, int in_ram, int64_t t)
{
	memset(p, 0, sizeof *p);
	p->u.dir = t_tmpdir();
	if (p->u.dir == NULL)
		return NULL;
	set_clock(t);
	said.n = 0;
	said.lines.len = 0;
	atomic_store(&p->u.kb, kb);
	struct portlog_opts o = {.clock = &fake_clock, .say = say, .say_arg = &said, .in_ram = in_ram,
				 .available = people_have, .available_arg = p, .sessions = people_in, .strangers = people_waiting,
				 .people_arg = p, .gave = people_told, .gave_arg = p};
	struct portlog *pl = portlog_start_opts(p->u.dir, 48, 2, &o);
	for (int n = 101; pl != NULL && n <= 116; n++)
		portlog_set_off(pl, n, false);
	return pl;
}

static void fill(struct portlog *pl, int from, int lines)
{
	for (int p = 1; p <= 116; p = p == 48 ? 101 : p + 1)
		chatter(pl, p, from, lines);
}

#define ROOM_WANTED PORTLOG_RAM_SESSION_KB
#define GAVE "the port logs in RAM were shortened to today's newest 2 MB, as open sessions need the memory: older lines are gone"

TEST(people_need_the_room)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	const char *day = "2026-12-03";
	struct portlog *pl = start_people(&p, 30000, 1, t);
	REQUIRE(pl != NULL);
	fill(pl, 0, 590); /* 64 KiB a port, all but a little */
	rounds(pl, &t, 1);
	long had = logs_kb(p.u.dir);
	CHECK(had > 3900 && had <= 4096);
	/* nobody has logged in: whatever is available, down to the harder steps' mark, nothing goes */
	atomic_store(&p.u.kb, 4096 + had);
	rounds(pl, &t, 5);
	CHECK_INT(logs_kb(p.u.dir), had);
	CHECK_INT(atomic_load(&p.asked), 0);
	/* somebody has, and there is room */
	atomic_store(&p.sessions, 1);
	atomic_store(&p.u.kb, ROOM_WANTED + had);
	rounds(pl, &t, 5);
	CHECK_INT(logs_kb(p.u.dir), had);
	/* a dip of one look is none */
	atomic_store(&p.u.kb, ROOM_WANTED + had - 1);
	rounds(pl, &t, 1);
	atomic_store(&p.u.kb, ROOM_WANTED + had);
	rounds(pl, &t, 1);
	atomic_store(&p.u.kb, ROOM_WANTED + had - 1);
	rounds(pl, &t, 1);
	CHECK_INT(logs_kb(p.u.dir), had);
	CHECK_INT(atomic_load(&p.told), 0);
	rounds(pl, &t, 1);
	long now = logs_kb(p.u.dir);
	CHECK(now <= 2048 && now > 1900); /* the newest 2 MB, not less */
	CHECK_INT(atomic_load(&p.told), 1);
	CHECK_STR(p.line, GAVE);
	for (int n = 1; n <= 116; n = n == 48 ? 101 : n + 1) {
		const char *text = read_file(port_file(p.u.dir, n, day));
		CHECK(strstr(text, "line 00000589 ") != NULL);
		CHECK(strstr(text, "[only the end of this day's log is kept: 32 KiB at most, as open sessions need the memory]\n") != NULL);
	}
	/* more people, less room, more lines: no new cut, no new line of activity, within the 2 MB */
	for (int i = 0; i < 20; i++) {
		atomic_fetch_add(&p.sessions, 1);
		atomic_store(&p.u.kb, 5000 + 2048);
		fill(pl, 590 + i * 30, 30);
		rounds(pl, &t, 1);
		CHECK(logs_kb(p.u.dir) <= 2048);
	}
	CHECK_INT(atomic_load(&p.told), 1);
	CHECK(strstr(buf_str(&said.lines), "short of memory") == NULL);
	/* all of them gone: a minute with room for what the logs may grow by, then as before */
	atomic_store(&p.sessions, 0);
	atomic_store(&p.u.kb, PORTLOG_RAM_SPARE_KB + 4096 - 150); /* (the test counts whole KiB) */
	rounds(pl, &t, 3 * PORTLOG_RAM_CALM);
	CHECK(strstr(buf_str(&said.lines), "as before") == NULL);
	atomic_store(&p.u.kb, PORTLOG_RAM_SPARE_KB + 4096 + 150);
	rounds(pl, &t, PORTLOG_RAM_CALM + 1);
	CHECK_STR(strstr(buf_str(&said.lines), "port logs: there is memory for"), "port logs: there is memory for sessions again: as much of them is kept as before\n");
	fill(pl, 1190, 600);
	CHECK(logs_kb(p.u.dir) > 2048);
	portlog_stop(pl);
}

/* What waits to log in holds the memory: the logs stay, whoever else has logged in. */
TEST(strangers_cannot_shorten)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 30000, 1, t);
	REQUIRE(pl != NULL);
	fill(pl, 0, 590);
	long had = logs_kb(p.u.dir);
	atomic_store(&p.sessions, 3);
	atomic_store(&p.u.kb, ROOM_WANTED + had);
	atomic_store(&p.strangers, ROOM_WANTED - PORTLOG_RAM_LOW_KB);
	rounds(pl, &t, 30);
	CHECK_INT(logs_kb(p.u.dir), had);
	/* cannot be told: they stay too */
	atomic_store(&p.strangers, -1);
	atomic_store(&p.u.kb, PORTLOG_RAM_LOW_KB + had);
	rounds(pl, &t, 30);
	CHECK_INT(logs_kb(p.u.dir), had);
	CHECK_INT(atomic_load(&p.told), 0);
	/* theirs is not what is missing: the people's sessions alone are enough */
	atomic_store(&p.strangers, 1000);
	atomic_store(&p.u.kb, ROOM_WANTED + had - 1);
	rounds(pl, &t, 2);
	CHECK(logs_kb(p.u.dir) <= 2048);
	CHECK_INT(atomic_load(&p.told), 1);
	portlog_stop(pl);
}

/* Those who have not logged in, by waiting, do not keep the logs short once the people are gone;
 * and when they leave, no next cut follows. */
/* The harder steps, below PORTLOG_RAM_LOW_KB: not for what strangers hold; but whoever takes the
 * memory, the logs give way before the unit is in danger. */
TEST(strangers_and_the_harder_steps)
{
	static const struct {
		long real, strangers; /* available without them, and what they hold (-1: cannot be told) */
		bool cut;
	} cases[] = {
		{PORTLOG_RAM_LOW_KB + 500, 1000, false}, /* 3596 there are, 4596 without them */
		{PORTLOG_RAM_LOW_KB + 200, PORTLOG_RAM_LOW_KB + 200 - PORTLOG_RAM_HARD_KB, false}, /* just at the hard mark */
		{PORTLOG_RAM_LOW_KB + 200, PORTLOG_RAM_LOW_KB + 210 - PORTLOG_RAM_HARD_KB, true}, /* and under it */
		{PORTLOG_RAM_LOW_KB + 4000, 6000, true}, /* theirs alone: a unit truly short all the same */
		{PORTLOG_RAM_LOW_KB - 100, 300, true}, /* short without them too */
		{PORTLOG_RAM_LOW_KB - 100, 0, true},
		{PORTLOG_RAM_LOW_KB - 100, -1, true}, /* not known: as if there were none */
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		static struct people p;
		int64_t t = at(12, 0, 0);
		struct portlog *pl = start_people(&p, 30000, 1, t);
		REQUIRE(pl != NULL);
		fill(pl, 0, 590);
		rounds(pl, &t, 1);
		long had = logs_kb(p.u.dir);
		atomic_store(&p.u.kb, cases[i].real + had);
		atomic_store(&p.strangers, cases[i].strangers);
		rounds(pl, &t, 1); /* one look is not enough, as ever */
		CHECK_INT(logs_kb(p.u.dir), had);
		rounds(pl, &t, 10);
		if (cases[i].cut) {
			CHECK(logs_kb(p.u.dir) <= 2048);
			CHECK(strstr(buf_str(&said.lines), SHORT_SAID) != NULL);
		} else {
			CHECK_INT(logs_kb(p.u.dir), had);
			CHECK(strstr(buf_str(&said.lines), "short of memory") == NULL);
		}
		portlog_stop(pl);
	}
}

TEST(strangers_cannot_keep_short)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 11000, 1, t);
	REQUIRE(pl != NULL);
	fill(pl, 0, 590);
	atomic_store(&p.sessions, 4);
	rounds(pl, &t, 3);
	CHECK_INT(atomic_load(&p.told), 1);
	/* a unit joined to a mothership (measured: 11168 with 4 MB of logs, nobody there) */
	atomic_store(&p.sessions, 0);
	atomic_store(&p.u.kb, 11168 + 4096);
	atomic_store(&p.strangers, 3816); /* the flood that was measured */
	rounds(pl, &t, PORTLOG_RAM_CALM + 1);
	fill(pl, 590, 600);
	CHECK(logs_kb(p.u.dir) > 2100);
	atomic_store(&p.sessions, 1);
	atomic_store(&p.strangers, 0);
	for (int i = 0; i < 30; i++) {
		fill(pl, 1190 + 60 * i, 60);
		rounds(pl, &t, 1);
	}
	CHECK_INT(atomic_load(&p.told), 1);
	portlog_stop(pl);
}

/* One that ends between the look at the memory and the count is in neither: it brings no cut. */
TEST(strangers_that_end_meanwhile)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 30000, 1, t);
	REQUIRE(pl != NULL);
	fill(pl, 0, 590);
	long had = logs_kb(p.u.dir);
	atomic_store(&p.sessions, 1);
	atomic_store(&p.u.kb, ROOM_WANTED + had);
	atomic_store(&p.ended, true);
	for (int i = 0; i < 10; i++) {
		atomic_store(&p.strangers, 2000);
		rounds(pl, &t, 1);
	}
	CHECK_INT(atomic_load(&p.asked), 10);
	CHECK_INT(atomic_load(&p.told), 0);
	portlog_stop(pl);
}

/* One long log among short ones: there are no 2 MB to come down to, nothing is gained. The
 * days before are within the 2 MB of all, as always. */
TEST(people_little_to_give)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 6000, 1, t);
	REQUIRE(pl != NULL);
	atomic_store(&p.sessions, 1);
	chatter(pl, 1, 0, 590);
	chatter(pl, 2, 0, 3);
	rounds(pl, &t, 10);
	CHECK(size_of(port_file(p.u.dir, 1, "2026-12-03")) > 60000);
	CHECK_INT(atomic_load(&p.told), 0);
	CHECK_INT(atomic_load(&p.asked), 0); /* nor is /proc walked for it */
	portlog_stop(pl);
}

/* USB consoles have their share of the 2 MB, the others that much less. */
TEST(people_with_usb_consoles)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 11000, 1, t);
	REQUIRE(pl != NULL);
	for (int n = 201; n <= 216; n++) {
		CHECK_INT(portlog_set_off(pl, n, false), 0);
		chatter(pl, n, 0, 590);
	}
	fill(pl, 0, 590);
	atomic_store(&p.sessions, 1);
	rounds(pl, &t, 3);
	CHECK_INT(atomic_load(&p.told), 1);
	long all = logs_kb(p.u.dir);
	for (int n = 201; n <= 216; n++) {
		long k = (long)size_of(port_file(p.u.dir, n, "2026-12-03")) / 1024;
		CHECK(k >= 23 && k <= 25);
		all += k + 1;
	}
	CHECK(all <= 2048 && all > 1800);
	portlog_stop(pl);
}

/* Every port talks without end while sessions come and go: one cut, no swinging. */
TEST(people_settle)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 12200, 1, t);
	REQUIRE(pl != NULL);
	fill(pl, 0, 590);
	for (int i = 0; i < 72; i++) {
		int in = i % 12 < 8 ? 0 : 5; /* all gone for more than a minute, and back */
		atomic_store(&p.sessions, in);
		atomic_store(&p.u.kb, 12200 - 800 * in);
		fill(pl, 590 + i * 60, 60);
		rounds(pl, &t, 1);
	}
	CHECK_INT(atomic_load(&p.told), 1);
	portlog_stop(pl);
}

/* Then memory runs short all the same: the steps below their mark are as they were. */
TEST(people_then_short)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 11000, 1, t);
	REQUIRE(pl != NULL);
	fill(pl, 0, 590);
	atomic_store(&p.sessions, 4);
	rounds(pl, &t, 3);
	CHECK_INT(atomic_load(&p.told), 1);
	atomic_store(&p.u.kb, 5000); /* 3 MB with these logs */
	rounds(pl, &t, 2);
	CHECK(logs_kb(p.u.dir) <= 1024);
	CHECK(strstr(read_file(port_file(p.u.dir, 1, "2026-12-03")), "16 KiB at most, as the unit is short of memory]") != NULL);
	CHECK_STR(buf_str(&said.lines), SHORT_SAID);
	/* there is more, but not enough for the whole logs and people: what is said is so */
	atomic_store(&p.u.kb, PORTLOG_RAM_HIGH_KB + 2200);
	rounds(pl, &t, PORTLOG_RAM_CALM * PORTLOG_RAM_CUTS + 1);
	CHECK_STR(buf_str(&said.lines), SHORT_SAID "port logs: there is memory again: they are kept as short as open sessions need, no shorter\n");
	CHECK_INT(atomic_load(&p.told), 1);
	portlog_stop(pl);
}

TEST(people_logs_on_a_drive)
{
	static struct people p;
	int64_t t = at(12, 0, 0);
	struct portlog *pl = start_people(&p, 100, -1, t);
	REQUIRE(pl != NULL);
	atomic_store(&p.sessions, 9);
	chatter(pl, 1, 0, 1000);
	rounds(pl, &t, 100);
	CHECK_INT(size_of(port_file(p.u.dir, 1, "2026-12-03")), 1000 * 109);
	CHECK_INT(atomic_load(&p.asked) + atomic_load(&p.told), 0);
	portlog_stop(pl);
}

/* A file of a day that is over, removed while the log had it open, gives its memory back. */
TEST(ram_yesterday_let_go)
{
	static struct unit u;
	int64_t t = at(23, 59, 0);
	u.dir = t_tmpdir();
	REQUIRE(u.dir != NULL);
	set_clock(t);
	struct portlog *pl = start_unit(&u, 20000, 1);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "a piece", 7);
	portlog_sync(pl);
	CHECK_INT(open_files(u.dir), 1);
	t = day_at(4, 0, 0, 5);
	rounds(pl, &t, 1);
	CHECK_INT(open_files(u.dir), 0);
	CHECK_STR(read_file(port_file(u.dir, 1, "2026-12-03")), "23:59:00 a piece\n");
	portlog_stop(pl);
}

/* Logs on a drive are not concerned. */
TEST(short_of_memory_on_a_drive)
{
	static struct unit u;
	int64_t t = at(12, 0, 0);
	u.dir = t_tmpdir();
	REQUIRE(u.dir != NULL);
	set_clock(t);
	atomic_store(&u.asked, 0);
	struct portlog *pl = start_unit(&u, 100, -1);
	REQUIRE(pl != NULL);
	chatter(pl, 1, 0, 1000);
	rounds(pl, &t, 100);
	CHECK_INT(size_of(port_file(u.dir, 1, "2026-12-03")), 1000 * 109);
	CHECK_INT(atomic_load(&u.asked), 0);
	CHECK_INT(said_n(), 0);
	portlog_stop(pl);
}

/* On a disk: a system has a share of the room, a serial port writes as it did. */
TEST(disk_systems_share)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	struct portlog *pl = start(dir, 48, 16); /* the systems' quarter: 4 MB, 256 KiB each */
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 116, false);
	chatter(pl, 116, 0, 10000);
	chatter(pl, 48, 0, 10000);
	kept_the_last(port_file(dir, 116, "2026-12-03"), 262144, 9999);
	CHECK_INT(size_of(port_file(dir, 48, "2026-12-03")), 10000 * 109);
	portlog_stop(pl);
}

/* The systems' earlier days go before a serial port's older one, while they take more than
 * their quarter. */
/* Something else appends to the day's file while it is open here (con-usb, when the drive's
 * folder has just been put over the RAM's). */
static void append(const char *path, const char *text)
{
	FILE *f = fopen(path, "a");
	REQUIRE(f != NULL);
	fputs(text, f);
	fclose(f);
}

TEST(appended_from_outside)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	struct portlog *pl = start(dir, 48, 1); /* the systems': 64 KiB each */
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 101, false);
	static const int ports[] = {1, 101};
	for (int i = 0; i < 2; i++) {
		int n = ports[i];
		portlog_data(pl, n, "one\n", 4);
		portlog_sync(pl);
		append(port_file(dir, n, "2026-12-03"), "from outside\n");
		portlog_data(pl, n, "two\n", 4);
		portlog_sync(pl);
		CHECK_STR(read_file(port_file(dir, n, "2026-12-03")), "12:00:00 one\nfrom outside\n12:00:00 two\n");
	}
	/* the same after the file was shortened; and what came from outside counts */
	chatter(pl, 101, 0, 1000);
	append(port_file(dir, 101, "2026-12-03"), "from outside\n");
	portlog_data(pl, 101, "three\n", 6);
	portlog_sync(pl);
	const char *text = read_file(port_file(dir, 101, "2026-12-03"));
	CHECK(strncmp(text, "12:00:00 [only the end", 22) == 0);
	CHECK(strstr(text, "x") != NULL && strstr(text, "\nfrom outside\n12:00:00 three\n") != NULL);
	for (int i = 0; i < 2000; i++)
		append(port_file(dir, 101, "2026-12-03"), "a line of 33 bytes from outside.\n");
	portlog_data(pl, 101, "four\n", 5);
	portlog_sync(pl);
	CHECK(size_of(port_file(dir, 101, "2026-12-03")) <= 65536);
	CHECK(strstr(read_file(port_file(dir, 101, "2026-12-03")), "outside.\n12:00:00 four\n") != NULL);
	portlog_stop(pl);
}

/* On a drive (flash) a system that never stops may write 16 times its day's file; then its
 * log stops for the day, under one line. */
TEST(disk_daily_amount)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	struct portlog *pl = start(dir, 48, 1); /* the systems': 64 KiB each, 1 MiB a day */
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 101, false);
	chatter(pl, 101, 0, 20000);
	const char *path = port_file(dir, 101, "2026-12-03"), *text = read_file(path);
	const char *said = strstr(text, "12:00:00 [more than 1 MiB came today: this log stops here until tomorrow (UTC)]\n");
	CHECK(said != NULL && strchr(said, '\n')[1] == '\0');
	CHECK(strstr(text, "line 00009") != NULL && strstr(text, "line 000110") == NULL);
	off_t was = size_of(path);
	chatter(pl, 101, 0, 1000);
	CHECK_INT(size_of(path), was);
	/* and goes on the next day */
	set_clock(day_at(4, 0, 0, 1));
	portlog_data(pl, 101, "morning\n", 8);
	portlog_sync(pl);
	CHECK_STR(read_file(port_file(dir, 101, "2026-12-04")), "00:00:01 morning\n");
	portlog_stop(pl);
}

static int stop_calls;

static void on_stop(void *arg)
{
	(void)arg;
	stop_calls++;
}

/* Go's TestEventsAfterTheStop and TestStopIsTold: who comes and goes is noted after the stop
 * too, up to a bound; the stop is told once a day, and said until the next. */
TEST(events_after_the_stop)
{
	const char *dir = t_tmpdir();
	char why[PORTLOG_STOP_LEN], ev[64];
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	stop_calls = 0;
	struct portlog *pl = start(dir, 48, 8);
	REQUIRE(pl != NULL);
	portlog_on_stop(pl, on_stop, NULL);
	portlog_set_off(pl, 101, false);
	CHECK(!portlog_stopped(pl, 101, why));
	CHECK_INT(portlog_next_stop(pl), 0);
	chatter(pl, 101, 0, 40000);
	const char *path = port_file(dir, 101, "2026-12-03");
	off_t first = size_of(path);
	CHECK(portlog_stopped(pl, 101, why));
	CHECK_STR(why, "for today at 12:00 UTC: more than 2 MiB came");
	CHECK_INT(portlog_next_stop(pl), 101);
	CHECK_INT(portlog_next_stop(pl), 0);
	set_clock(at(12, 1, 0));
	portlog_event(pl, 101, "attached: bob (web)");
	portlog_data(pl, 101, "more\nand a piece", 16);
	portlog_event(pl, 101, "left: bob (web)");
	portlog_sync(pl);
	CHECK_STR(read_file(path) + first, "12:01:00 [attached: bob (web)]\n12:01:00 [left: bob (web)]\n");
	for (int i = 0; i < 2000; i++) {
		snprintf(ev, sizeof ev, "attached: eve%d (web)", i);
		portlog_event(pl, 101, ev);
		if (i % 100 == 99)
			portlog_sync(pl);
	}
	off_t n = size_of(path) - first;
	CHECK(n >= PORTLOG_EVENTS_AFTER && n <= PORTLOG_EVENTS_AFTER + 300);
	const char *end = strstr(read_file(path), "[no more of these lines today: the activity record has them]\n");
	CHECK(end != NULL && strchr(end, '\n')[1] == '\0');
	CHECK_INT(portlog_next_stop(pl), 0);
	CHECK_INT(stop_calls, 1);
	set_clock(day_at(4, 0, 0, 1));
	CHECK(!portlog_stopped(pl, 101, why));
	/* the log ended (off, or its system removed) and begun again is a new one, as Go's */
	chatter(pl, 101, 0, 40000);
	CHECK_INT(portlog_next_stop(pl), 101);
	portlog_set_off(pl, 101, true);
	portlog_sync(pl);
	portlog_set_off(pl, 101, false);
	CHECK(!portlog_stopped(pl, 101, why));
	portlog_data(pl, 101, "anew\n", 5);
	portlog_sync(pl);
	CHECK(strstr(read_file(port_file(dir, 101, "2026-12-04")), "00:00:01 anew\n") != NULL);
	portlog_stop(pl);
}

/* The clock set back day after day, all logs full: in RAM the days that are not today's are
 * earlier ones, whatever their date. On a drive they stay. */
TEST(clock_back)
{
	for (int ram = 1; ram >= -1; ram -= 2) {
		const char *dir = t_tmpdir();
		REQUIRE(dir != NULL);
		struct portlog_opts o = {.clock = &fake_clock, .in_ram = ram};
		set_clock(day_at(8, 12, 0, 0));
		struct portlog *pl = portlog_start_opts(dir, 2, 2, &o);
		REQUIRE(pl != NULL);
		portlog_sync(pl); /* the first trim is over */
		make_file(dir, "port-02", "2026-12-08.log", 1500 << 10);
		portlog_data(pl, 1, "a\n", 2);
		portlog_sync(pl);
		make_file(dir, "port-02", "2026-12-07.log", 1500 << 10);
		set_clock(day_at(6, 12, 0, 0));
		portlog_data(pl, 1, "b\n", 2);
		portlog_sync(pl);
		portlog_data(pl, 1, "c\n", 2);
		portlog_sync(pl);
		CHECK_INT(exists(join(dir, "port-02/2026-12-07.log")) + exists(join(dir, "port-02/2026-12-08.log")), ram > 0 ? 1 : 2);
		CHECK(exists(port_file(dir, 1, "2026-12-06")));
		portlog_stop(pl);
	}
}

TEST(trim_systems_share)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	const off_t k = 400 << 10;
	make_file(dir, "port-01", "2026-11-01.log", k);
	make_file(dir, "port-101", "2026-11-29.log", k);
	make_file(dir, "port-102", "2026-11-30.log", k);
	make_file(dir, "port-101", "2026-12-01.log", k);
	CHECK_INT(portlog_trim(dir, 2 << 20, (time_t)at(12, 0, 0)), 2);
	CHECK(exists(join(dir, "port-01/2026-11-01.log")));
	CHECK(!exists(join(dir, "port-101/2026-11-29.log")));
	CHECK(!exists(join(dir, "port-102/2026-11-30.log")));
	CHECK(exists(join(dir, "port-101/2026-12-01.log")));
}

/* A removed system's log is still the systems': it goes before a serial port's older days. */
TEST(trim_systems_share_removed)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	const off_t k = 400 << 10;
	make_file(dir, "port-01", "2026-11-01.log", k);
	make_file(dir, "port-01.removed-20261130-120000", "2026-11-02.log", k); /* no system's */
	make_file(dir, "port-101.removed-20261130-120000", "2026-11-29.log", k);
	make_file(dir, "port-101.removed-20261130-120000-2", "2026-11-30.log", k);
	make_file(dir, "port-102", "2026-12-01.log", k);
	CHECK_INT(portlog_trim(dir, 2 << 20, (time_t)at(12, 0, 0)), 2);
	CHECK(exists(join(dir, "port-01/2026-11-01.log")));
	CHECK(exists(join(dir, "port-01.removed-20261130-120000/2026-11-02.log")));
	CHECK(!exists(join(dir, "port-101.removed-20261130-120000/2026-11-29.log")));
	CHECK(!exists(join(dir, "port-101.removed-20261130-120000-2/2026-11-30.log")));
	CHECK(exists(join(dir, "port-102/2026-12-01.log")));
}

/* A new day: the days before are trimmed then, not up to ten minutes later. */
TEST(trim_at_a_new_day)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(23, 59, 0));
	struct portlog *pl = start(dir, 2, 1);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "a\n", 2);
	portlog_sync(pl);
	make_file(dir, "port-02", "2026-12-02.log", 2 << 20);
	portlog_data(pl, 1, "b\n", 2);
	portlog_sync(pl);
	CHECK(exists(join(dir, "port-02/2026-12-02.log")));
	set_clock(day_at(4, 0, 0, 1));
	portlog_data(pl, 1, "c\n", 2);
	portlog_sync(pl);
	CHECK(!exists(join(dir, "port-02/2026-12-02.log")));
	portlog_stop(pl);
}

/* ---- the storage changed under the service (the Opengear's internal drive mounted over the
 * folder, or taken away) ---- */

/* The folder at the path becomes another one: the open day files are let go within
 * PORTLOG_STORAGE_MS and the log goes on in the new folder, at once even if the old one had
 * failed. */
TEST(storage_changes)
{
	const char *base = t_tmpdir();
	REQUIRE(base != NULL);
	char dir[4200], old[4200];
	PATHF(dir, "%s/logs", base);
	PATHF(old, "%s/old", base);
	REQUIRE(mkdir(dir, 0750) == 0);
	set_clock(at(7, 0, 0));
	struct portlog *pl = start(dir, 2, 512);
	REQUIRE(pl != NULL);
	portlog_data(pl, 1, "in the old", 10);
	portlog_sync(pl);
	REQUIRE(rename(dir, old) == 0 && mkdir(dir, 0750) == 0);
	set_clock(at(7, 0, 6));
	portlog_data(pl, 1, "in the new\n", 11);
	portlog_data(pl, 2, "two\n", 4);
	portlog_sync(pl);
	CHECK_STR(log_of(old, 1, "2026-12-03"), "07:00:00 in the old\n");
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "07:00:06 in the new\n");
	/* the storage gone, then there again: no minute's wait */
	REQUIRE(rename(dir, join(base, "gone")) == 0);
	set_clock(at(7, 0, 20));
	portlog_data(pl, 1, "lost\n", 5);
	portlog_sync(pl);
	REQUIRE(mkdir(dir, 0750) == 0);
	set_clock(at(7, 0, 26));
	portlog_data(pl, 1, "kept\n", 5);
	portlog_stop(pl);
	CHECK_STR(log_of(dir, 1, "2026-12-03"), "07:00:26 kept\n");
}

/* DIR/.logs-max: this storage's own limit in MB, in place of the service's. */
TEST(storage_own_limit)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(7, 0, 0));
	REQUIRE(mkdir(join(dir, "port-01"), 0750) == 0);
	char *mb = calloc(1, 1 << 20);
	REQUIRE(mb != NULL);
	put(port_file(dir, 1, "2026-11-01"), mb, 1 << 20, 0640);
	put(port_file(dir, 1, "2026-11-02"), mb, 1 << 20, 0640);
	put(port_file(dir, 1, "2026-11-03"), mb, 1 << 20, 0640);
	put(join(dir, ".logs-max"), "2\n", 2, 0640);
	struct portlog *pl = start(dir, 1, 512);
	REQUIRE(pl != NULL);
	portlog_sync(pl);
	CHECK(!exists(port_file(dir, 1, "2026-11-01")));
	CHECK(exists(port_file(dir, 1, "2026-11-02")));
	portlog_stop(pl);
	/* nonsense in it: the service's limit */
	put(join(dir, ".logs-max"), "0x1\n", 4, 0640);
	pl = start(dir, 1, 1);
	REQUIRE(pl != NULL);
	portlog_sync(pl);
	CHECK(!exists(port_file(dir, 1, "2026-11-02")));
	CHECK(exists(port_file(dir, 1, "2026-11-03")));
	portlog_stop(pl);
	free(mb);
}

/* The storage's own limit sets the systems' daily amount too: a quarter of it for all 16. */
TEST(storage_own_limit_systems)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	set_clock(at(12, 0, 0));
	put(join(dir, ".logs-max"), "16\n", 3, 0640);
	struct portlog *pl = start(dir, 48, 1); /* the service's own would be 64 KiB each */
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 116, false);
	chatter(pl, 116, 0, 10000);
	kept_the_last(port_file(dir, 116, "2026-12-03"), 262144, 9999);
	portlog_stop(pl);
}

/* What a system wrote to one storage does not count against its day on the next. */
TEST(storage_changes_daily_amount)
{
	const char *base = t_tmpdir();
	REQUIRE(base != NULL);
	char dir[4200];
	PATHF(dir, "%s/logs", base);
	REQUIRE(mkdir(dir, 0750) == 0);
	set_clock(at(12, 0, 0));
	struct portlog *pl = start(dir, 48, 1);
	REQUIRE(pl != NULL);
	portlog_set_off(pl, 101, false);
	chatter(pl, 101, 0, 20000);
	CHECK(strstr(read_file(port_file(dir, 101, "2026-12-03")), "this log stops here") != NULL);
	char why[PORTLOG_STOP_LEN];
	CHECK(portlog_stopped(pl, 101, why));
	REQUIRE(rename(dir, join(base, "old")) == 0 && mkdir(dir, 0750) == 0);
	set_clock(at(12, 0, 6));
	portlog_data(pl, 101, "goes on\n", 8);
	portlog_sync(pl);
	CHECK_STR(log_of(dir, 101, "2026-12-03"), "12:00:06 goes on\n");
	CHECK(!portlog_stopped(pl, 101, why));
	portlog_stop(pl);
}

/* A USB console's log: a serial port's, that is off and takes nothing until it is turned on. In
 * RAM its day's room comes out of the days before. */
TEST(usb_console)
{
	const char *dir = t_tmpdir();
	set_clock(at(12, 0, 0));
	for (int d = 1; d <= 2; d++) {
		char name[32];
		snprintf(name, sizeof name, "2026-12-%02d.log", d);
		make_file(dir, d == 1 ? "port-02" : "port-201", name, 1000 << 10);
	}
	struct portlog_opts o = {.clock = &fake_clock, .in_ram = 1};
	struct portlog *pl = portlog_start_opts(dir, 48, 2, &o);
	REQUIRE(pl != NULL);
	portlog_data(pl, 201, "lost\n", 5);
	CHECK(portlog_idle(pl, 201));
	portlog_sync(pl);
	CHECK(size_of(port_file(dir, 2, "2026-12-01")) > 0); /* both days fit in 2 MB */
	CHECK_INT(portlog_set_off(pl, 217, false), 0);
	CHECK_INT(portlog_set_off(pl, 201, false), 0);
	chatter(pl, 201, 0, 3000);
	kept_the_last(port_file(dir, 201, "2026-12-03"), 65536, 2999);
	set_clock(at(12, 1, 0));
	portlog_sync(pl);
	CHECK_INT(size_of(port_file(dir, 2, "2026-12-01")), -1);
	CHECK(size_of(port_file(dir, 201, "2026-12-02")) > 0);
	char why[PORTLOG_STOP_LEN];
	CHECK(!portlog_stopped(pl, 201, why));
	portlog_set_off(pl, 201, true);
	portlog_sync(pl);
	CHECK(portlog_idle(pl, 201));
	portlog_stop(pl);
	/* on a drive a day has no limit of its own */
	o.in_ram = -1;
	pl = portlog_start_opts(dir, 48, 512, &o);
	portlog_set_off(pl, 202, false);
	chatter(pl, 202, 0, 3000);
	CHECK(size_of(port_file(dir, 202, "2026-12-03")) > 300000);
	portlog_stop(pl);
}

/* The same lines as Go's TestUnsaved; con-hold reads at most 255 bytes of one. */
TEST(unsaved_said)
{
	static const struct {
		struct portlog_lost l;
		bool record, usb;
		const char *want;
	} c[] = {
		{{0}, false, false, ""},
		{{0}, true, false, "the last lines of the activity record could not be written"},
		{{1, 1, 0, {2}}, false, true, "the last lines of the USB consoles file could not be written, nor those of these port logs, as the log storage is full: 2"},
		{{8, 0, 0, {209, 210, 211, 212, 213, 214, 215, 216}}, true, true,
		 "the last lines of the activity record and of the USB consoles file could not be written, nor those of these port logs, as the log storage reported an error: USB-9, USB-10, USB-11, USB-12, USB-13, USB-14, USB-15, USB-16"},
		{{3, 3, 0, {3, 101, 201}}, false, false, "the last lines of these port logs could not be written, as the log storage is full: 3, NET-A, USB-1"},
		{{12, 0, 0, {1, 2, 3, 4, 5, 6, 7, 8}}, false, false,
		 "the last lines of these port logs could not be written, as the log storage reported an error: 1, 2, 3, 4, 5, 6, 7, 8 and 4 more"},
		{{2, 0, 2, {2, 5}}, false, false, "the last lines of these port logs may not be saved, as the log storage is too slow: 2, 5"},
		{{2, 0, 1, {2, 5}}, false, false,
		 "the last lines of these port logs could not be written or may not be saved, as the log storage reported an error or is too slow: 2, 5"},
		{{1, 0, 1, {2}}, true, false,
		 "the last lines of the activity record could not be written, and those of these port logs may not be saved, as the log storage is too slow: 2"},
		{{8, 0, 1, {209, 210, 211, 212, 213, 214, 215, 216}}, true, true,
		 "the last lines of the activity record and of the USB consoles file could not be written, and those of these port logs could not be written or may not be saved, as the log storage reported an error or is too slow: USB-9, USB-10, USB-11, USB-12 and 4 more"},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		char out[PORTLOG_UNSAVED_LEN];
		portlog_unsaved(out, &c[i].l, c[i].record, c[i].usb);
		CHECK_STR(out, c[i].want);
	}
}

/* A drive for the service's end: what was asked of it, and whether it hangs. */
struct drive {
	pthread_mutex_t mu;
	int all, one, all_at;
	bool hangs;
};

static int drive_sync(void *arg, int fd, bool all)
{
	struct drive *d = arg;
	char link[64], path[4200] = "";
	pthread_mutex_lock(&d->mu);
	if (all)
		d->all_at = d->one;
	all ? d->all++ : d->one++;
	while (d->hangs) {
		pthread_mutex_unlock(&d->mu);
		usleep(10000);
		pthread_mutex_lock(&d->mu);
	}
	pthread_mutex_unlock(&d->mu);
	snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
	(void)!readlink(link, path, sizeof path - 1);
	if (all || strstr(path, "/port-05/") == NULL)
		return 0;
	errno = EIO;
	return -1;
}

static ssize_t plain_write(void *arg, int fd, const void *b, size_t n)
{
	(void)arg;
	return write(fd, b, n);
}

/* At the end the drive is written through once, before each log's own file; what it does not take in time is
 * not known to be there, and is not waited for. */
TEST(the_end_in_time)
{
	const char *dir = t_tmpdir();
	REQUIRE(dir != NULL);
	static struct drive d = {.mu = PTHREAD_MUTEX_INITIALIZER};
	struct portlog_opts o = {.write = plain_write, .sync = drive_sync, .write_arg = &d};
	for (int how = 0; how < 2; how++) {
		struct portlog_lost lost;
		struct portlog *pl = portlog_start_opts(dir, 48, 512, &o);
		REQUIRE(pl != NULL);
		for (int n = 1; n <= 48; n++)
			if (n != 7) /* nothing came */
				portlog_data(pl, n, "a line\n", 7);
		d.hangs = how == 1;
		portlog_ending(pl);
		struct timespec t0, t1;
		clock_gettime(CLOCK_MONOTONIC, &t0);
		portlog_end(pl, how == 0 ? 60000 : 1000, &lost);
		clock_gettime(CLOCK_MONOTONIC, &t1);
		if (how == 0) {
			CHECK_INT(lost.n, 1);
			CHECK_INT(lost.port[0], 5);
			CHECK_INT(lost.slow, 0);
			CHECK_INT(d.all, 1);
			CHECK_INT(d.all_at, 0);
			CHECK_INT(d.one, 47);
			continue;
		}
		CHECK(t1.tv_sec - t0.tv_sec < 5);
		CHECK_INT(lost.n, 47);
		CHECK_INT(lost.slow, 47);
		CHECK_INT(lost.port[6], 8);
		pthread_mutex_lock(&d.mu);
		d.hangs = false;
		pthread_mutex_unlock(&d.mu);
		sleep(1); /* the writer that was left comes to its end */
	}
}

/* A drive that refuses one log's lines, then hangs: in the next log's write, or in the writer's own rounds. */
struct bad_drive {
	atomic_bool hangs, let_go;
};

static ssize_t bad_write(void *arg, int fd, const void *b, size_t n)
{
	struct bad_drive *d = arg;
	char link[64], path[4200] = "";
	snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
	(void)!readlink(link, path, sizeof path - 1);
	if (strstr(path, "/port-05/") != NULL) {
		errno = EIO;
		return -1;
	}
	if (strstr(path, "/port-06/") != NULL)
		for (d->hangs = true; !d->let_go;)
			usleep(10000);
	return write(fd, b, n);
}

static long bad_available(void *arg)
{
	struct bad_drive *d = arg;
	while (d->hangs && !d->let_go)
		usleep(10000);
	return 1 << 20;
}

TEST(lost_before_it_hangs)
{
	static struct bad_drive d;
	static struct portlog *volatile left[2]; /* portlog_end leaves them to their writers */
	for (int how = 0; how < 2; how++) {
		const char *dir = t_tmpdir();
		REQUIRE(dir != NULL);
		struct portlog_opts o = {.write = bad_write, .write_arg = &d, .available = bad_available, .available_arg = &d,
					 .in_ram = how == 1 ? 1 : -1};
		struct portlog_lost lost;
		d.hangs = d.let_go = false;
		struct portlog *pl = portlog_start_opts(dir, 8, 512, &o);
		REQUIRE(pl != NULL);
		REQUIRE((left[how] = pl) != NULL);
		portlog_data(pl, 5, "a line\n", 7);
		portlog_sync(pl);
		if (how == 0) {
			portlog_data(pl, 6, "a line\n", 7);
			for (int i = 0; i < 500 && !d.hangs; i++)
				usleep(10000);
			CHECK(d.hangs);
		} else { /* no log has a file open */
			d.hangs = true;
			sleep(PORTLOG_RAM_ROUND_MS / 1000 + 1);
		}
		portlog_ending(pl);
		portlog_end(pl, 500, &lost);
		CHECK_INT(lost.n, how == 0 ? 2 : 1);
		CHECK_INT(lost.port[0], 5);
		CHECK_INT(lost.slow, how == 0 ? 1 : 0);
		d.let_go = true;
		sleep(1); /* the writer that was left comes to its end */
	}
}

/* ---- the alert snapshots beside the logs ---- */

struct other {
	struct unit u;
	atomic_int has, asked;
};

static bool other_spares(void *arg)
{
	struct other *o = arg;
	atomic_fetch_add(&o->asked, 1);
	if (atomic_load(&o->has) == 0)
		return false;
	atomic_fetch_sub(&o->has, 1);
	atomic_fetch_add(&o->u.kb, 300);
	return true;
}

/* Short of memory, what else is in memory gives way before the logs do. */
TEST(others_give_way_first)
{
	static struct other o;
	int64_t t = at(12, 0, 0);
	o.u.dir = t_tmpdir();
	set_clock(t);
	make_file(o.u.dir, "port-05", "2026-12-01.log", 900 << 10);
	atomic_store(&o.u.kb, 20000);
	atomic_store(&o.has, 1);
	struct portlog_opts po = {.clock = &fake_clock, .in_ram = 1, .available = unit_has, .available_arg = &o.u, .strangers = no_strangers,
				  .spare = other_spares, .spare_arg = &o};
	struct portlog *pl = portlog_start_opts(o.u.dir, 48, 2, &po);
	REQUIRE(pl != NULL);
	rounds(pl, &t, 3);
	CHECK_INT(atomic_load(&o.asked), 0);
	atomic_store(&o.u.kb, 4096 + logs_kb(o.u.dir) - 100);
	rounds(pl, &t, 4); /* its 300 kB are enough */
	CHECK_INT(atomic_load(&o.asked), 1);
	CHECK(exists(port_file(o.u.dir, 5, "2026-12-01")));
	atomic_store(&o.u.kb, 4096 + logs_kb(o.u.dir) - 100);
	rounds(pl, &t, 4); /* it has no more: the logs */
	CHECK_INT(atomic_load(&o.asked), 2);
	CHECK(!exists(port_file(o.u.dir, 5, "2026-12-01")));
	portlog_stop(pl);
}

/* On a drive their room is not the logs'; in RAM it is no matter. */
TEST(room_set_aside)
{
	for (int ram = 1; ram >= -1; ram -= 2) {
		char dir[4100];
		PATHF(dir, "%s/%d", t_tmpdir(), ram);
		mkdir(dir, 0750);
		set_clock(day_at(9, 12, 0, 0));
		for (int d = 1; d <= 4; d++) {
			char name[32];
			snprintf(name, sizeof name, "2026-12-%02d.log", d);
			make_file(dir, "port-02", name, 700 << 10);
		}
		struct portlog_opts o = {.clock = &fake_clock, .in_ram = ram, .aside = 1 << 20};
		struct portlog *pl = portlog_start_opts(dir, 48, 3, &o);
		REQUIRE(pl != NULL);
		portlog_sync(pl);
		int n = 0;
		for (int d = 1; d <= 4; d++) {
			char day[32];
			snprintf(day, sizeof day, "2026-12-%02d", d);
			n += exists(port_file(dir, 2, day));
		}
		CHECK_INT(n, ram > 0 ? 4 : 2); /* 2.7 of 3 MB; of 2 */
		portlog_stop(pl);
	}
}
