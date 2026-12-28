/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * snapshot: the tests of console/internal/snapshot, with this make's sizes. The devices are ptys; what
 * comes out of one was sent to a device, and fails the test. The clock is the real one with what the
 * test adds to it.
 */
#include "tpty.h"

#include "t.h"

#include <dirent.h>
#include <pthread.h>
#include <stdatomic.h>

#include "safefile.h"
#include "snapshot.h"

#define EVERY 5
#define PORTS 48

struct dev {
	struct tpty p;
	struct hub *h;
};

struct rig {
	struct loop *l;
	struct snapshots *k;
	char run[512], logs[512];
	struct dev d[PORTS + 1];
	atomic_long mono, wall; /* ms added */
	atomic_int hang, fail, syncs, makes, appends;
	atomic_int gone; /* what a look at the storage fails with */
	atomic_int append_ms; /* how long the storage takes for one */
	atomic_int no_thread; /* memory's writer cannot be had */
	atomic_long kb;
	pthread_mutex_t mu;
	struct buf said;
	struct buf b;
	struct buf text;
	enum snapshot_err e;
	int done;
	int every; /* 0: EVERY */
};

static struct rig r;

static int now(void *arg, clockid_t id, struct timespec *ts)
{
	(void)arg;
	clock_gettime(id, ts);
	int64_t ms = (int64_t)ts->tv_sec * 1000 + ts->tv_nsec / 1000000 + atomic_load(id == CLOCK_REALTIME ? &r.wall : &r.mono);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}
static const struct loop_clock clk = {now, NULL};

static int step(void *arg, bool memory, const char *op)
{
	(void)arg;
	if (strcmp(op, "start") == 0)
		return memory && atomic_load(&r.no_thread) ? EAGAIN : 0;
	if (memory)
		return 0;
	while (atomic_load(&r.hang))
		usleep(500);
	if (strcmp(op, "append") == 0) {
		atomic_fetch_add(&r.appends, 1);
		usleep((useconds_t)atomic_load(&r.append_ms) * 1000);
	}
	if (strcmp(op, "sync") == 0)
		atomic_fetch_add(&r.syncs, 1);
	if (strcmp(op, "make") == 0)
		atomic_fetch_add(&r.makes, 1);
	return strcmp(op, "stat") == 0 ? atomic_load(&r.gone) : atomic_load(&r.fail);
}

static long available(void *arg)
{
	(void)arg;
	return atomic_load(&r.kb);
}

static void say(void *arg, const char *line)
{
	(void)arg;
	pthread_mutex_lock(&r.mu);
	buf_addf(&r.said, "%s\n", line);
	pthread_mutex_unlock(&r.mu);
}

/* The service started again, with the same folders. */
static int again(void)
{
	struct snapshot_opts o = {.l = r.l, .clock = &clk, .nports = PORTS, .run = r.run, .logs = r.logs, .say = say, .step = step,
				  .available = available, .in_ram = -1, .every_ms = r.every > 0 ? r.every : EVERY};
	snapcfg_default(&o.cfg);
	r.k = snapshot_new(&o);
	return r.k != NULL ? 0 : -1;
}

static int up(bool storage)
{
	memset(&r, 0, sizeof r);
	pthread_mutex_init(&r.mu, NULL);
	atomic_store(&r.kb, 20000);
	const char *t = t_tmpdir();
	static int nth_up;
	snprintf(r.run, sizeof r.run, "%s/run%d", t, ++nth_up);
	snprintf(r.logs, sizeof r.logs, "%s/logs%d", t, nth_up);
	mkdir(r.run, 0700);
	if (storage)
		mkdir(r.logs, 0700);
	r.l = loop_new(&clk);
	return r.l != NULL ? again() : -1;
}

static void end(void)
{
	snapshot_end(r.k, 20000);
	snapshot_free(r.k);
	r.k = NULL;
}

/* One round of the loop; nothing was sent to a device. */
static void round_(void)
{
	char b[64];
	loop_once(r.l, 1);
	for (int n = 1; n <= PORTS; n++)
		if (r.d[n].h != NULL && read(r.d[n].p.m, b, sizeof b) > 0)
			CHECK(!"something was sent to the device");
}

static void down(void)
{
	atomic_store(&r.hang, 0);
	if (r.k != NULL)
		end();
	for (int i = 0; i < t_nioctls; i++)
		CHECK(t_ioctls[i].req != TIOCSBRK);
	for (int n = 1; n <= PORTS; n++)
		if (r.d[n].h != NULL) {
			hub_free(r.d[n].h);
			tpty_close(&r.d[n].p);
		}
	loop_free(r.l);
	buf_free(&r.said);
	buf_free(&r.b);
	buf_free(&r.text);
}

#define UNTIL(what)                                                          \
	do {                                                                 \
		int64_t until_ = t_mono_ms() + 20000;                        \
		while (!(what) && t_mono_ms() < until_)                      \
			round_();                                            \
		if (!(what)) {                                               \
			fprintf(stderr, "not within 20 s: %s\n", #what);     \
			REQUIRE(what);                                       \
		}                                                            \
	} while (0)

static void settle(void)
{
	for (int64_t to = t_mono_ms() + 12 * EVERY; t_mono_ms() < to;)
		round_();
}

static void wait_s(long s)
{
	atomic_fetch_add(&r.mono, s * 1000);
	atomic_fetch_add(&r.wall, s * 1000);
	settle();
}

static bool is_open(int n)
{
	struct hub_span s;
	hub_span(r.d[n].h, 0, &s);
	return s.open;
}

static struct hub *device(int n)
{
	struct portcfg c;
	portcfg_default(&c);
	if (tpty_open(&r.d[n].p) != 0)
		return NULL;
	r.d[n].h = hub_new(r.l, n, r.d[n].p.path, &c, NULL);
	for (int i = 0; i < 2000 && r.d[n].h != NULL && !is_open(n); i++)
		round_();
	hub_logged(r.d[n].h, true);
	return r.d[n].h;
}

static void port(int n)
{
	REQUIRE(device(n) != NULL);
	snapshot_port(r.k, n, r.d[n].h, "sw", "9600 8N1", NULL);
}

static void send_n(int n, const char *s, size_t len)
{
	uint64_t to = hub_pos(r.d[n].h) + len;
	for (size_t at = 0; at < len;) {
		ssize_t w = write(r.d[n].p.m, s + at, len - at);
		if (w > 0)
			at += (size_t)w;
		round_();
	}
	UNTIL(hub_pos(r.d[n].h) >= to);
}

static void send_(int n, const char *s)
{
	send_n(n, s, strlen(s));
}

static void many(int n, const char *s, int times)
{
	struct buf b = {0};
	for (int i = 0; i < times; i++)
		buf_adds(&b, s);
	send_n(n, b.p, b.len);
	buf_free(&b);
}

/* The device sends a line that alerts. */
static void alert(int n, const char *s)
{
	uint64_t at = hub_pos(r.d[n].h);
	char t[300];
	snprintf(t, sizeof t, "%s\r\n", s);
	send_(n, t);
	snprintf(t, sizeof t, "the device sent: %s", s);
	snapshot_alert(r.k, n, at, t, strlen(t));
}

static bool all(void *arg, int n)
{
	return arg == NULL || *(int *)arg == n;
}

static const char *list(void)
{
	r.b.len = 0;
	snapshot_list_json(r.k, &r.b, all, NULL);
	return buf_str(&r.b);
}

static int times(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s += strlen(what))
		n++;
	return n;
}

static int count(void)
{
	return times(list(), "\"id\":");
}

/* The i-th of the list, from "{" to "}". */
static const char *nth(int i)
{
	static char out[4][1024];
	static int at;
	const char *s = list();
	for (; s != NULL && i >= 0; i--) {
		s = strstr(s, "{\"id\":");
		if (s != NULL && i > 0)
			s++;
	}
	at = (at + 1) % 4;
	snprintf(out[at], sizeof out[at], "%.*s", s != NULL ? (int)strcspn(s, "}") : 0, s != NULL ? s : "");
	return out[at];
}

static const char *nth_id(int i)
{
	static char id[SNAPSHOT_ID_LEN];
	id[0] = '\0';
	sscanf(nth(i), "{\"id\":\"%31[^\"]", id);
	return id;
}

static const char *of(int n)
{
	static char id[SNAPSHOT_ID_LEN];
	snapshot_of(r.k, n, id);
	return id;
}

static const char *why(int n)
{
	char id[SNAPSHOT_ID_LEN];
	return snapshot_of(r.k, n, id);
}

static void read_done(void *arg, enum snapshot_err e, struct buf *text)
{
	(void)arg;
	buf_free(&r.text);
	r.text = *text;
	*text = (struct buf){0};
	r.e = e;
	r.done++;
}

static const char *text(int n, const char *id)
{
	int was = r.done;
	enum snapshot_err e = snapshot_read(r.k, n, id, read_done, NULL);
	CHECK_STR(snapshot_err_text(e), "");
	if (e != SNAPSHOT_OK)
		return "";
	for (int64_t to = t_mono_ms() + 20000; r.done == was && t_mono_ms() < to;)
		round_();
	CHECK_INT(r.done, was + 1);
	CHECK_STR(snapshot_err_text(r.e), "");
	snapshot_release(r.k);
	return buf_str(&r.text) != NULL ? buf_str(&r.text) : "";
}

static bool is_whole(int n)
{
	const char *id = of(n), *at = id[0] != '\0' ? strstr(list(), id) : NULL;
	return at != NULL && strstr(at, "running") == NULL ? true : at != NULL && strstr(at, "running") > strchr(at, '}');
}

/* Port n's last alert's, once it is whole. */
static const char *whole(int n)
{
	for (int64_t to = t_mono_ms() + 20000; !is_whole(n) && t_mono_ms() < to;)
		round_();
	CHECK(is_whole(n));
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, of(n));
	return text(n, id);
}

/* The parts in their turn. */
#define HAS(t, ...) has(__LINE__, t, (const char *[]){__VA_ARGS__, NULL})
static void has(int line, const char *t, const char *const *parts)
{
	const char *s = t;
	for (; *parts != NULL; parts++) {
		const char *f = strstr(s, *parts);
		if (f == NULL) {
			fprintf(stderr, "line %d: \"%s\" is not there, in its turn, in:\n%.900s ... %s\n", line, *parts, t,
				strlen(t) > 300 ? t + strlen(t) - 300 : t);
			CHECK(f != NULL);
			return;
		}
		s = f + strlen(*parts);
	}
}
#define HASNOT(t, part) CHECK(strstr(t, part) == NULL)

static int files(const char *dir)
{
	char p[600];
	int n = 0;
	snprintf(p, sizeof p, "%s/snapshots", dir);
	DIR *d = opendir(p);
	for (struct dirent *e; d != NULL && (e = readdir(d)) != NULL;)
		n += e->d_name[0] != '.';
	if (d != NULL)
		closedir(d);
	return n;
}

static void put_file(const char *dir, const char *name, const char *s)
{
	char p[700], err[300];
	snprintf(p, sizeof p, "%s/snapshots/%s", dir, name);
	CHECK_INT(safefile_write(p, s, strlen(s), 0600, 0, err, sizeof err), 0);
}

/* Started, and the storage looked at (an alert before that goes to memory first). */
static void start(void)
{
	snapshot_start(r.k);
	for (int64_t to = t_mono_ms() + 20000; strstr(list(), "\"reading\":true") != NULL && t_mono_ms() < to;)
		round_();
}

TEST(snapshot)
{
	REQUIRE(up(true) == 0);
	port(3);
	start();
	for (int i = 0; i < 300; i++) {
		char s[40];
		snprintf(s, sizeof s, "line %d\r\n", i);
		send_(3, s);
	}
	alert(3, "%SYS-2-MALLOCFAIL");
	CHECK_STR(why(3), "it is not written yet");
	UNTIL(of(3)[0] != '\0');
	HAS(list(), "{\"reading\":false,\"slow\":false,\"snapshots\":[{\"id\":\"000001-", "\"port\":3,\"at\":\"",
	    "\"alert\":\"the device sent: %SYS-2-MALLOCFAIL\",\"bytes\":", "\"running\":true}]}");
	settle();
	wait_s(2);
	send_(3, "traceback 1\r\ntrace");
	settle();
	wait_s(1);
	send_(3, "back 2\r\n");
	alert(3, "a second one");
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, of(3));
	settle();
	HAS(text(3, id), "traceback 1"); /* while it runs */
	CHECK_INT(snapshot_delete(r.k, 3, id), SNAPSHOT_RUNNING);
	wait_s(57);
	const char *t = whole(3);
	HAS(t, "con-ng snapshot 000001-", "\nport:      port 3 (sw), 9600 8N1\n", "alert:     ", " UTC  the device sent: %SYS-2-MALLOCFAIL\n",
	    "connected: nobody\n", "kept:      200 lines before, up to 60 s after\n", "--- before", "\nline 100\r\n", "line 299\r\n",
	    "--- the alert, and what came after it ---\n", " %SYS-2-MALLOCFAIL\r\n", " traceback 1\r\n", " traceback 2\r\n", "[end: 60 s]\n");
	HAS(t, " a second one\r\n");
	HAS(t, " [another alert: the device sent: a second one]\n");
	HASNOT(t, "line 99\r");
	HASNOT(t, "con-ng-snapshot 1");
	HASNOT(t, "overwritten");
	CHECK_INT(files(r.logs), 1);
	CHECK_INT(snapshot_delete(r.k, 3, id), SNAPSHOT_OK);
	CHECK_STR(why(3), "it has been removed");
	UNTIL(files(r.logs) == 0);
	snapshot_seen(r.k, 3);
	CHECK_STR(why(3), "");
	down();
}

/* More at once than are recorded at once in memory: each has its own in the end. */
TEST(many_at_once)
{
	for (int storage = 0; storage < 2; storage++) {
		REQUIRE(up(storage) == 0);
		for (int n = 1; n <= 20; n++) {
			port(n);
			send_(n, "before\r\n");
		}
		start();
		for (int n = 1; n <= 20; n++)
			alert(n, "panic");
		int at_once = storage ? 20 : 4;
		UNTIL(count() == at_once);
		settle();
		CHECK_INT(count(), at_once);
		for (int i = 0; i < 4; i++)
			wait_s(60);
		CHECK_INT(times(list(), "running"), 0);
		CHECK_INT(count(), 20);
		HAS(whole(20), "before\r\n", "panic\r\n", "[end: 60 s]");
		down();
	}
}

/* Never more than the limits; the end is always there. */
TEST(sizes)
{
	for (int storage = 0; storage < 2; storage++) {
		REQUIRE(up(storage) == 0);
		port(1);
		many(1, "x", 40 << 10); /* no line end at all */
		send_(1, "\r\n");
		start();
		alert(1, "panic");
		UNTIL(of(1)[0] != '\0');
		for (int i = 0; i < 20; i++) {
			many(1, "\n", 1 << 10); /* one byte is ten in the text */
			many(1, "0123456789abcdef0123456789abcdef\r\n", storage ? 600 : 100);
			settle();
		}
		send_(1, "the last words");
		wait_s(60);
		const char *t = whole(1);
		CHECK(strlen(t) <= (storage ? 256u : 32u) << 10);
		CHECK(strlen(t) > (storage ? 200u : 20u) << 10);
		HAS(t, "panic\r\n", " bytes left out]\n", "the last words\n[end: 60 s]\n");
		down();
	}
}

TEST(overwritten)
{
	REQUIRE(up(true) == 0);
	port(1);
	send_(1, "begin\r\n");
	many(1, "a", 1000);
	send_(1, "\r\n");
	start();
	settle();
	atomic_store(&r.hang, 1);
	wait_s(5); /* the writer looks at its storage, and stays there */
	snapshot_set(r.k, &(struct snapcfg){true, 200, 60, 100});
	settle();
	alert(1, "panic");
	many(1, "0123456789abcd\r\n", 5 << 10); /* 80 KiB */
	atomic_store(&r.hang, 0);
	settle();
	wait_s(60);
	HAS(whole(1), "kept:      0 lines before", "[1,009 bytes were overwritten", "--- the alert", " bytes were overwritten", "0123456789abcd\r\n",
	    "[end: 60 s]\n");
	down();
}

TEST(ends)
{
	REQUIRE(up(true) == 0);
	start();
	for (int n = 1; n <= 4; n++) {
		port(n);
		send_(n, "one\r\n");
		alert(n, "panic");
		send_(n, "two\r\n");
		if (n > 1)
			settle();
		if (n <= 2) {
			hub_logged(r.d[n].h, false);
			send_(n, "secret");
			if (n == 2)
				hub_logged(r.d[n].h, true);
			send_(n, "later");
		} else if (n == 3) {
			hub_forget_output(r.d[n].h);
			(void)!write(r.d[n].p.m, "secret", 6);
		} else {
			struct portcfg c;
			char err[200];
			portcfg_default(&c);
			c.off = true;
			CHECK_INT(hub_configure(r.d[n].h, &c, "", err, sizeof err), 0);
		}
		const char *t = whole(n);
		HAS(t, "one\r\n", "panic\r\n", "two\r\n", n == 4 ? "[end: the port was turned off]" : "[end: the port's log was turned off, or");
		HASNOT(t, "secret");
		HASNOT(t, "later");
	}
	port(20);
	alert(20, "panic");
	struct snapcfg c;
	snapshot_config(r.k, &c);
	c.on = false;
	snapshot_set(r.k, &c);
	HAS(whole(20), "[end: the snapshots were turned off]");
	alert(20, "panic");
	CHECK_STR(why(20), "the snapshots are turned off");
	down();
}

/* Nothing from where the log was off: neither the alert nor the lines before, nor the texts of others. */
TEST(log_off)
{
	REQUIRE(up(true) == 0);
	start();
	port(1);
	hub_logged(r.d[1].h, false);
	send_(1, "secret\r\n");
	alert(1, "secret panic");
	UNTIL(strcmp(why(1), "the port's log is off") == 0);
	send_(1, "more secret\r\n");
	hub_logged(r.d[1].h, true);
	alert(1, "panic");
	UNTIL(of(1)[0] != '\0');
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, of(1));
	send_(1, "oo");
	hub_logged(r.d[1].h, false);
	uint64_t at = hub_pos(r.d[1].h) - 2;
	send_(1, "ps se"); /* the watch hears of it within the piece that ends the line */
	snapshot_alert(r.k, 1, at, "the device sent: oops secret", 28);
	UNTIL(strstr(list(), "running") == NULL);
	CHECK_STR(why(1), "the port's log is off");
	const char *t = text(1, id);
	HAS(t, "kept:      0 lines before", "panic\r\n", "[end: the port's log");
	HASNOT(t, "secret");
	CHECK_INT(count(), 1);
	down();
}

TEST(warnings_then_a_crash)
{
	REQUIRE(up(true) == 0);
	start();
	port(1);
	for (int i = 0; i < 30; i++) {
		char s[40];
		snprintf(s, sizeof s, "warning %d", i);
		alert(1, s);
		settle();
		wait_s(60);
		CHECK(count() <= 3);
	}
	alert(1, "Kernel panic");
	send_(1, "the last words");
	settle();
	wait_s(61);
	HAS(whole(1), "Kernel panic\r\n", "the last words\n[end");
	settle();
	CHECK_INT(count(), 3);
	HAS(list(), "Kernel panic", "warning 1\"", "warning 0\"");
	CHECK_INT(files(r.logs), 3);
	wait_s(3600);
	alert(1, "again");
	UNTIL(count() == 4);
	down();
}

TEST(late_in_a_recording)
{
	REQUIRE(up(true) == 0);
	start();
	port(1);
	alert(1, "one");
	settle();
	wait_s(55);
	alert(1, "two");
	settle();
	wait_s(5);
	wait_s(45);
	send_(1, "long after\r\n");
	settle();
	wait_s(15);
	HAS(whole(1), "one\r\n--- the alert", "two\r\n", "long after\r\n[end: 60 s]");
	CHECK_INT(count(), 2);
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, nth_id(1));
	const char *t = text(1, id);
	HAS(t, " two\r\n", "[end: 60 s]");
	HAS(t, "[another alert: the device sent: two]");
	HASNOT(t, "long after");
	down();
}

TEST(who_goes_first)
{
	REQUIRE(up(true) == 0);
	struct snapcfg c;
	struct snapshot_owner a, b;
	const char *fa = "a", *fb = "b";
	snapshot_config(r.k, &c);
	c.keep = 10;
	snapshot_set(r.k, &c);
	port(1);
	port(2);
	REQUIRE(device(3) != NULL);
	snapshot_port(r.k, 101, r.d[3].h, "NET-A", "", snapshot_owner_of(&a, &fa, 1));
	start();
	for (int i = 0; i < 14; i++) {
		int n = i == 0 ? 1 : i == 7 ? 101 : 2, d = i == 7 ? 3 : n;
		uint64_t at = hub_pos(r.d[d].h);
		send_(d, "x\r\n");
		snapshot_alert(r.k, n, at, i == 0 ? "the cause" : "loud", i == 0 ? 9 : 4);
		settle();
		wait_s(3660);
		whole(n);
		if (i == 7)
			snapshot_port(r.k, 101, r.d[3].h, "NET-A", "", snapshot_owner_of(&b, &fb, 1));
	}
	CHECK_INT(count(), 10);
	HAS(list(), "the cause\"");
	HASNOT(list(), "\"port\":101");
	struct buf s = {0};
	snapshot_status_json(r.k, &s);
	HAS(buf_str(&s), "{\"on\":true,\"lines\":200,\"seconds\":60,\"keep\":10,\"where\":\"storage\",\"reading\":false,\"slow\":false,\"count\":10,",
	    "\"most\":16777216,\"after\":");
	buf_free(&s);
	down();
}

TEST(restart)
{
	struct snapshot_owner a, b;
	const char *fa = "a", *fb = "b";
	char p[700];
	REQUIRE(up(true) == 0);
	REQUIRE(device(3) != NULL);
	snapshot_port(r.k, 101, r.d[3].h, "NET-A", "", snapshot_owner_of(&a, &fa, 1));
	start();
	uint64_t at = hub_pos(r.d[3].h);
	send_(3, "panic\r\nmore\r\n");
	snapshot_alert(r.k, 101, at, "panic", 5);
	end();
	struct buf o = {0};
	buf_adds(&o, "con-ng-snapshot 1 101 ");
	for (int i = 0; i < SHA384_LEN; i++)
		buf_addf(&o, "%02x", a.mark[i]);
	buf_adds(&o, " 5 old\ntext");
	put_file(r.logs, "000041-00000000.part", buf_str(&o));
	buf_free(&o);
	put_file(r.logs, "notes.txt", "mine");
	put_file(r.logs, "000050-00000000.txt", "con-ng-snapshot 1 101 - 5");
	put_file(r.logs, "000051-00000000.txt", "");
	snprintf(p, sizeof p, "%s/snapshots/000099-00000000.txt", r.logs);
	CHECK_INT(symlink("/etc/passwd", p), 0);
	snprintf(p, sizeof p, "%s/snapshots/000098-00000000.txt", r.logs);
	CHECK_INT(mkfifo(p, 0600), 0);
	REQUIRE(again() == 0);
	snapshot_port(r.k, 101, r.d[3].h, "NET-A", "", &a);
	CHECK_INT(snapshot_delete(r.k, 101, "000041-00000000"), SNAPSHOT_SLOW);
	start();
	UNTIL(strstr(list(), "\"reading\":false") != NULL);
	CHECK_INT(count(), 2);
	HAS(nth(0), "\"000041-00000000\"", "\"at\":\"1970-01-01T00:00:05Z\",\"alert\":\"old\"");
	HAS(text(101, "000041-00000000"), "text\n[cut short: the console service ended]\n");
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, nth_id(1));
	HAS(text(101, id), "panic\r\n", "more\r\n", "[end: the console service ended]");
	at = hub_pos(r.d[3].h);
	send_(3, "next\r\n");
	snapshot_alert(r.k, 101, at, "next", 4);
	UNTIL(strncmp(of(101), "0000", 4) == 0);
	CHECK(strcmp(of(101), "000051") > 0);
	CHECK_INT(snapshot_read(r.k, 5, id, read_done, NULL), SNAPSHOT_NONE);
	end();
	/* the number changed hands while the service did not run */
	REQUIRE(again() == 0);
	snapshot_port(r.k, 101, r.d[3].h, "NET-A", "", snapshot_owner_of(&b, &fb, 1));
	start();
	UNTIL(strstr(list(), "\"reading\":false") != NULL);
	CHECK_INT(count(), 0);
	CHECK_INT(snapshot_read(r.k, 101, "000041-00000000", read_done, NULL), SNAPSHOT_NONE);
	CHECK_INT(snapshot_delete(r.k, 101, "000041-00000000"), SNAPSHOT_NONE);
	CHECK(files(r.logs) >= 6);
	CHECK(!snapshot_id_ok("../notes"));
	CHECK(!snapshot_id_ok("000041-0000000"));
	CHECK(snapshot_id_ok("000041-0000000f"));
	down();
}

TEST(adopt_and_remove)
{
	struct snapshot_owner a, b;
	const char *fa = "adapter 1", *fb = "adapter 2";
	REQUIRE(up(true) == 0);
	REQUIRE(device(1) != NULL && device(2) != NULL);
	snapshot_port(r.k, 201, r.d[1].h, "", "9600 8N1", snapshot_owner_of(&a, &fa, 1));
	snapshot_port(r.k, 101, r.d[2].h, "NET-A", "", &a);
	start();
	snapshot_alert(r.k, 201, 0, "panic", 5);
	snapshot_alert(r.k, 101, 0, "panic", 5);
	settle();
	wait_s(60);
	whole(201);
	whole(101);
	snapshot_adopt(r.k, 201, snapshot_owner_of(&b, &fb, 1));
	snapshot_port(r.k, 201, r.d[1].h, "", "9600 8N1", &b);
	CHECK_INT(count(), 2);
	snapshot_alert(r.k, 101, 0, "again", 5); /* running when it goes */
	UNTIL(count() == 3);
	snapshot_remove(r.k, 101);
	CHECK_INT(count(), 1);
	UNTIL(files(r.logs) == 1);
	end();
	REQUIRE(again() == 0);
	snapshot_port(r.k, 201, r.d[1].h, "", "9600 8N1", &b);
	start();
	UNTIL(count() == 1);
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, nth_id(0));
	HAS(text(201, id), "con-ng snapshot", "[end: 60 s]");
	down();
}

/* Without a storage in the service's folder; one that comes takes them over; another begins anew. */
TEST(storage_comes)
{
	REQUIRE(up(false) == 0);
	port(1);
	start();
	alert(1, "panic");
	settle();
	wait_s(60);
	struct buf was = {0};
	buf_adds(&was, whole(1));
	HAS(nth(0), "\"memory\":true");
	wait_s(3600);
	alert(1, "running");
	UNTIL(count() == 2);
	mkdir(r.logs, 0700);
	snapshot_set(r.k, &(struct snapcfg){true, 200, 60, 100}); /* the writer looks now, not in 5 s */
	wait_s(6);
	UNTIL(files(r.logs) == 1 && files(r.run) == 1);
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, nth_id(1));
	HASNOT(nth(1), "memory");
	HAS(nth(0), "memory");
	CHECK_STR(text(1, id), buf_str(&was));
	buf_free(&was);
	wait_s(60);
	UNTIL(files(r.logs) == 2 && files(r.run) == 0);
	CHECK_INT(count(), 2);
	/* another storage at the same place */
	char p[600];
	snprintf(p, sizeof p, "%s.old", r.logs);
	CHECK_INT(rename(r.logs, p), 0);
	mkdir(r.logs, 0700);
	snapshot_set(r.k, &(struct snapcfg){true, 200, 60, 100});
	wait_s(6);
	UNTIL(count() == 0);
	down();
}

TEST(storage_fails)
{
	REQUIRE(up(true) == 0);
	port(1);
	start();
	alert(1, "one");
	UNTIL(of(1)[0] != '\0');
	settle();
	atomic_store(&r.fail, ENOSPC);
	send_(1, "more\r\n");
	settle();
	wait_s(3660);
	alert(1, "two");
	UNTIL(count() == 2 && strstr(nth(0), "memory") != NULL);
	atomic_store(&r.fail, 0);
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, nth_id(1));
	HAS(text(1, id), "one\r\n"); /* what was written until then */
	pthread_mutex_lock(&r.mu);
	CHECK_INT(times(buf_str(&r.said), "\n"), 1);
	HAS(buf_str(&r.said), "alert snapshots: the log storage: no space");
	pthread_mutex_unlock(&r.mu);
	wait_s(120);
	UNTIL(strstr(nth(0), "memory") == NULL);
	down();
}

/* A storage that never answers: nobody waits for it, not the loop, not the end. */
TEST(storage_hangs)
{
	REQUIRE(up(true) == 0);
	port(1);
	port(2);
	start();
	alert(1, "one");
	UNTIL(of(1)[0] != '\0');
	char first[SNAPSHOT_ID_LEN];
	strcpy(first, of(1));
	settle();
	atomic_store(&r.hang, 1);
	send_(1, "while it hangs\r\n");
	settle();
	wait_s(11);
	HAS(list(), "\"slow\":true");
	alert(2, "two");
	settle();
	hub_logged(r.d[1].h, false);
	send_(1, "secret\r\n");
	settle();
	wait_s(60);
	HAS(whole(2), "two\r\n", "[end: 60 s]");
	HAS(nth(0), "memory");
	HAS(nth(1), "running");
	int was = r.done;
	for (int i = 0; i < SNAPSHOT_READERS; i++)
		CHECK_INT(snapshot_read(r.k, 1, first, read_done, NULL), SNAPSHOT_OK);
	CHECK_INT(snapshot_read(r.k, 1, first, read_done, NULL), SNAPSHOT_SLOW);
	CHECK_INT(r.done, was);
	wait_s(11);
	CHECK_INT(r.done, was + SNAPSHOT_READERS);
	CHECK_INT(r.e, SNAPSHOT_SLOW);
	for (int i = 0; i < SNAPSHOT_READERS; i++)
		snapshot_release(r.k);
	CHECK_INT(snapshot_read(r.k, 1, first, read_done, NULL), SNAPSHOT_OK);
	CHECK_INT(snapshot_delete(r.k, 2, nth_id(0)), SNAPSHOT_OK);
	int64_t from = t_mono_ms();
	snapshot_end(r.k, 200);
	CHECK(t_mono_ms() - from < 5000);
	CHECK_INT(r.e, SNAPSHOT_STOPPING);
	/* what was called after the end does nothing; the writer, when its storage answers, ends */
	snapshot_alert(r.k, 1, 0, "late", 4);
	snapshot_remove(r.k, 1);
	CHECK_STR(why(1), "");
	snapshot_free(r.k); /* which frees it */
	r.k = NULL;
	atomic_store(&r.hang, 0);
	usleep(300000);
	down();
}

/* It hangs and answers in the end: the recording is whole up to where the log was turned off. */
TEST(storage_answers_late)
{
	REQUIRE(up(true) == 0);
	port(1);
	start();
	alert(1, "one");
	UNTIL(of(1)[0] != '\0');
	settle();
	atomic_store(&r.hang, 1);
	send_(1, "while it hangs\r\n");
	settle();
	hub_logged(r.d[1].h, false);
	send_(1, "secret\r\n");
	settle();
	atomic_store(&r.hang, 0);
	const char *t = whole(1);
	HAS(t, "one\r\n", "while it hangs\r\n[end: the port's log was turned off");
	HASNOT(t, "secret");
	down();
}

TEST(sync_)
{
	REQUIRE(up(true) == 0);
	for (int n = 1; n <= 10; n++)
		port(n);
	start();
	for (int n = 1; n <= 10; n++)
		alert(n, "panic");
	UNTIL(count() == 10);
	settle();
	int was = r.syncs;
	CHECK(was > 0 && was <= 10);
	for (int i = 0; i < 20; i++) {
		send_(1, "x");
		round_();
	}
	CHECK_INT(r.syncs, was);
	wait_s(5);
	CHECK_INT(r.syncs, was + 1);
	down();
}

/* Too little memory: none in memory, and it says so; on a drive all the same. */
TEST(low_memory)
{
	for (int storage = 0; storage < 2; storage++) {
		REQUIRE(up(storage) == 0);
		atomic_store(&r.kb, SNAPSHOT_LOW_KB - 1);
		port(1);
		start();
		if (storage)
			UNTIL(strstr(list(), "\"reading\":false") != NULL);
		alert(1, "panic");
		UNTIL(storage ? of(1)[0] != '\0' : strcmp(why(1), "there is too little memory for it") == 0);
		CHECK_INT(count(), storage);
		down();
	}
}

/* The memory is needed: those in memory go, but the newest and what is being recorded. */
TEST(spare)
{
	REQUIRE(up(false) == 0);
	for (int n = 1; n <= 7; n++) {
		port(n);
		send_(n, "x\r\n");
	}
	start();
	for (int n = 1; n <= 7; n++)
		alert(n, "panic");
	UNTIL(count() == 4);
	CHECK(!snapshot_spare(r.k));
	wait_s(60);
	UNTIL(count() == 7 && times(list(), "running") == 0);
	CHECK(snapshot_spare(r.k));
	UNTIL(count() == SNAPSHOT_NEWEST);
	CHECK(!snapshot_spare(r.k));
	CHECK_INT(files(r.run), SNAPSHOT_NEWEST);
	CHECK(!snapshot_spare(NULL));
	down();
}

/* In memory never more than the limit, whatever the setting is. */
TEST(memory_is_bounded)
{
	REQUIRE(up(false) == 0);
	for (int n = 1; n <= 16; n++)
		port(n);
	start();
	for (int round = 0; round < 3; round++) {
		for (int n = 1; n <= 16; n++)
			alert(n, "panic");
		settle();
		for (int n = 1; n <= 16; n++)
			many(n, "0123456789abcdef0123456789abcdef\r\n", 1200);
		wait_s(61);
		wait_s(61);
		struct buf s = {0};
		snapshot_status_json(r.k, &s);
		const char *b = strstr(buf_str(&s), "\"bytes\":");
		REQUIRE(b != NULL);
		CHECK(atoi(b + 8) <= SNAPSHOT_MEMORY);
		CHECK(atoi(b + 8) > SNAPSHOT_MEMORY / 4);
		buf_free(&s);
		wait_s(3600);
	}
	down();
}

/* What a file of the storage holds; "" when there is not just one that has it. */
static const char *file_with(const char *what)
{
	static char out[8192];
	char p[900];
	snprintf(p, sizeof p, "%s/snapshots", r.logs);
	DIR *d = opendir(p);
	bool found = false;
	for (struct dirent *e; d != NULL && !found && (e = readdir(d)) != NULL;) {
		snprintf(p, sizeof p, "%s/snapshots/%s", r.logs, e->d_name);
		FILE *f = e->d_name[0] != '.' ? fopen(p, "r") : NULL;
		if (f == NULL)
			continue;
		out[fread(out, 1, sizeof out - 1, f)] = '\0';
		fclose(f);
		found = strstr(out, what) != NULL;
	}
	if (d != NULL)
		closedir(d);
	return found ? out : "";
}

static const char *line_of(int n, const struct snapshot_owner *o)
{
	static char out[200];
	int at = snprintf(out, sizeof out, "con-ng-snapshot 1 %d ", n);
	for (int i = 0; i < SHA384_LEN; i++)
		at += snprintf(out + at, sizeof out - (size_t)at, "%02x", o->mark[i]);
	return out;
}

/* Whether the file with this text is that owner's. (line_of has one buffer: called twice in one
 * comparison, the second call may come first or last.) */
static bool is_of(const char *what, int n, const struct snapshot_owner *o)
{
	const char *line = line_of(n, o);
	return strncmp(file_with(what), line, strlen(line)) == 0;
}

/* A port that changes hands: its new owner gets nothing of what waited. */
TEST(new_owner)
{
	struct snapshot_owner a, b;
	const char *fa = "system A", *fb = "system B";
	REQUIRE(up(true) == 0);
	REQUIRE(device(1) != NULL);
	snapshot_port(r.k, 101, r.d[1].h, "core", "", snapshot_owner_of(&a, &fa, 1));
	start();
	uint64_t at = hub_pos(r.d[1].h);
	send_(1, "first\r\n");
	snapshot_alert(r.k, 101, at, "first", 5);
	UNTIL(of(101)[0] != '\0');
	settle();
	wait_s(40);
	at = hub_pos(r.d[1].h);
	send_(1, "SECRET of A\r\n");
	snapshot_alert(r.k, 101, at, "SECRET of A", 11); /* waits */
	settle();
	hub_forget_output(r.d[1].h);
	snapshot_port(r.k, 101, r.d[1].h, "edge", "", snapshot_owner_of(&b, &fb, 1));
	settle();
	wait_s(60);
	settle();
	CHECK_INT(count(), 0);
	CHECK_STR(of(101), "");
	CHECK_STR(why(101), "");
	at = hub_pos(r.d[1].h);
	send_(1, "of B\r\n");
	snapshot_alert(r.k, 101, at, "of B", 4);
	UNTIL(of(101)[0] != '\0');
	settle();
	wait_s(60);
	const char *t = whole(101);
	HAS(t, "(edge)", "of B");
	HASNOT(t, "SECRET");
	HASNOT(t, "core");
	const char *f = file_with("SECRET");
	CHECK(f[0] == '\0' || is_of("SECRET", 101, &a));
	down();
}

/* The same while its file is being made, or before the writer has come to it; an adoption takes it along,
 * and what waits. */
TEST(new_owner_at_the_make)
{
	struct snapshot_owner a, b;
	const char *fa = "adapter 1", *fb = "adapter 2";
	snapshot_owner_of(&a, &fa, 1);
	snapshot_owner_of(&b, &fb, 1);
	for (int i = 0; i < 4; i++) {
		bool adopted = i & 1, before = i & 2;
		REQUIRE(up(true) == 0);
		REQUIRE(device(1) != NULL);
		snapshot_port(r.k, 201, r.d[1].h, "old", "", &a);
		start();
		settle();
		atomic_store(&r.hang, 1);
		if (before) { /* the look at the storage, every 5 s */
			snapshot_set(r.k, &(struct snapcfg){true, 200, 60, 100});
			atomic_fetch_add(&r.mono, 6000);
			snapshot_set(r.k, &(struct snapcfg){true, 200, 60, 100});
			settle();
		}
		uint64_t at = hub_pos(r.d[1].h);
		send_(1, "SECRET of 1\r\n");
		snapshot_alert(r.k, 201, at, "SECRET of 1", 11);
		settle();
		CHECK_INT(count(), 0);
		hub_forget_output(r.d[1].h);
		if (adopted)
			snapshot_adopt(r.k, 201, &b);
		snapshot_port(r.k, 201, r.d[1].h, "new", "", &b);
		atomic_store(&r.hang, 0);
		settle();
		wait_s(60);
		UNTIL(strstr(file_with("SECRET"), "[end: ") != NULL);
		settle();
		CHECK_INT(count(), adopted);
		UNTIL(is_of("SECRET", 201, adopted ? &b : &a));
		if (adopted) {
			char id[SNAPSHOT_ID_LEN];
			strcpy(id, nth_id(0));
			HAS(text(201, id), "(old)", "SECRET of 1");
			at = hub_pos(r.d[1].h);
			wait_s(3600);
			snapshot_alert(r.k, 201, at, "one", 3);
			settle();
			wait_s(40);
			snapshot_alert(r.k, 201, at, "two", 3); /* waits */
			settle();
			snapshot_adopt(r.k, 201, &a);
			wait_s(20);
			UNTIL(count() == 3);
		}
		down();
	}
}

/* While a port sends, the writer pauses all the same: one append for each round, not for each byte. */
TEST(rounds)
{
	REQUIRE(up(true) == 0);
	end();
	r.every = 100;
	REQUIRE(again() == 0);
	port(1);
	start();
	alert(1, "panic");
	UNTIL(of(1)[0] != '\0');
	atomic_store(&r.append_ms, 10);
	int was = atomic_load(&r.appends);
	int64_t from = t_mono_ms();
	while (t_mono_ms() - from < 2000) { /* less than a piece in a round, or one is two appends */
		send_(1, "x");
		usleep(100);
	}
	int had = atomic_load(&r.appends) - was, most = (int)((t_mono_ms() - from) / 100);
	CHECK(had >= 2);
	if (had > most * 3 / 2 + 3) {
		fprintf(stderr, "%d appends in %d rounds\n", had, most);
		CHECK(!"the writer does not pause");
	}
	atomic_store(&r.append_ms, 0);
	down();
}

/* A file that somebody put there, with a number at the end of the range or past it, spoils nothing. */
TEST(number_out_of_range)
{
	static const char *const n[] = {"999999999999", "99999999999", "9999999999"};
	for (int i = 0; i < 3; i++) {
		char p[700];
		REQUIRE(up(true) == 0);
		snprintf(p, sizeof p, "%s/snapshots", r.logs);
		mkdir(p, 0700);
		snprintf(p, sizeof p, "%s-00000000.txt", n[i]);
		put_file(r.logs, p, "not ours\n");
		port(1);
		start();
		for (int j = 0; j < 2; j++) {
			alert(1, "panic");
			UNTIL(of(1)[0] != '\0');
			settle();
			wait_s(60);
			whole(1);
			wait_s(3600);
		}
		end();
		REQUIRE(again() == 0);
		snapshot_port(r.k, 1, r.d[1].h, "sw", "", NULL);
		start();
		UNTIL(count() == 2);
		for (int j = 2; j > 0; j--) {
			char id[SNAPSHOT_ID_LEN];
			strcpy(id, nth_id(0));
			CHECK(snapshot_id_ok(id));
			HAS(text(1, id), "panic");
			CHECK_INT(snapshot_delete(r.k, 1, id), SNAPSHOT_OK);
		}
		CHECK_INT(count(), 0);
		down();
	}
}

/* An alert when the storage hangs already and nobody knows yet: in memory once it is known, if there is
 * enough. */
TEST(hangs_at_the_alert)
{
	REQUIRE(up(true) == 0);
	port(1);
	start();
	settle();
	send_(1, "before it\r\n");
	atomic_store(&r.hang, 1);
	alert(1, "power lost");
	settle();
	wait_s(5);
	CHECK_INT(count(), 0);
	atomic_store(&r.kb, SNAPSHOT_LOW_KB - 1);
	wait_s(6);
	CHECK_INT(count(), 0);
	CHECK_STR(why(1), "the storage does not answer");
	atomic_store(&r.kb, 20000);
	UNTIL(count() == 1);
	HAS(nth(0), "\"memory\":true");
	send_(1, "after it\r\n");
	settle();
	wait_s(35);
	alert(1, "again"); /* the next one waits for it */
	settle();
	wait_s(20);
	UNTIL(count() == 2);
	wait_s(60);
	HAS(whole(1), "again");
	char id[SNAPSHOT_ID_LEN];
	strcpy(id, nth_id(1));
	HAS(text(1, id), "before it\r\n--- the alert", "power lost\r\n", "after it\r\n", "[end: 60 s]");
	atomic_store(&r.hang, 0);
	settle();
	wait_s(60);
	UNTIL(files(r.logs) == 2 && files(r.run) == 0);
	settle();
	CHECK_INT(files(r.logs), 2);
	CHECK_INT(count(), 2);
	CHECK_INT(times(list(), "running"), 0);
	down();
}

/* And the storage answers after all, with an error: memory's recording goes on to its end. */
TEST(hangs_then_fails)
{
	REQUIRE(up(true) == 0);
	port(1);
	start();
	settle();
	atomic_store(&r.hang, 1);
	alert(1, "power lost");
	settle();
	wait_s(11);
	UNTIL(count() == 1);
	HAS(nth(0), "\"memory\":true");
	atomic_store(&r.fail, EIO);
	atomic_store(&r.hang, 0);
	settle();
	send_(1, "after it\r\n");
	settle();
	wait_s(50);
	HAS(whole(1), "power lost\r\n", "after it\r\n", "[end: 60 s]");
	CHECK_INT(count(), 1);
	int64_t from = t_mono_ms();
	end();
	CHECK(t_mono_ms() - from < 10000);
	down();
}

/* The drive taken away, which the writer has not seen yet: nothing is made in what is in its place. */
TEST(drive_away)
{
	REQUIRE(up(true) == 0);
	port(1);
	start();
	settle();
	char p[600];
	snprintf(p, sizeof p, "%s.away", r.logs);
	CHECK_INT(rename(r.logs, p), 0);
	mkdir(r.logs, 0700);
	atomic_store(&r.gone, ENODEV); /* on a unit it is RAM, which look() tells (in_ram); here it is a plain folder */
	alert(1, "panic");
	UNTIL(count() == 1);
	snprintf(p, sizeof p, "%s/snapshots", r.logs);
	CHECK(access(p, F_OK) != 0);
	HAS(nth(0), "\"memory\":true");
	down();
}

/* Memory's writer could not be had: it is said, and a storage does without it. */
TEST(no_writer)
{
	for (int storage = 0; storage < 2; storage++) {
		REQUIRE(up(storage) == 0);
		atomic_store(&r.no_thread, 1);
		port(1);
		start();
		if (!storage)
			settle();
		alert(1, "panic");
		UNTIL(storage ? of(1)[0] != '\0' : strcmp(why(1), "there is too little memory for it") == 0);
		CHECK_INT(count(), storage);
		down();
	}
}

/* More changes of the log between two looks than the hub remembers: it ends where it was seen last. */
TEST(many_log_changes)
{
	REQUIRE(up(true) == 0);
	end();
	r.every = 1500;
	REQUIRE(again() == 0);
	port(1);
	start();
	alert(1, "panic");
	UNTIL(of(1)[0] != '\0');
	send_(1, "seen\r\n");
	for (int64_t to = t_mono_ms() + 3200; t_mono_ms() < to;)
		round_();
	int64_t from = t_mono_ms();
	for (int i = 0; i < 20; i++) {
		hub_logged(r.d[1].h, false);
		send_(1, "secret\r\n");
		hub_logged(r.d[1].h, true);
		send_(1, "open\r\n");
	}
	CHECK(t_mono_ms() - from < 1500);
	const char *t = whole(1);
	HAS(t, "seen\r\n", "[end: the port's log was turned off");
	HASNOT(t, "secret");
	down();
}

TEST(config)
{
	char p[300], err[300];
	struct snapcfg c, want = {false, 10, 600, 200}, def;
	snapcfg_default(&def);
	snprintf(p, sizeof p, "%s/snapshots.json", t_tmpdir());
	CHECK_INT(snapcfg_load(p, &c, err, sizeof err), 0);
	CHECK(c.on && c.lines == def.lines && c.seconds == def.seconds && c.keep == def.keep);
	CHECK_INT(snapcfg_save(p, &want, err, sizeof err), 0);
	CHECK_INT(snapcfg_load(p, &c, err, sizeof err), 0);
	CHECK(!c.on && c.lines == 10 && c.seconds == 600 && c.keep == 200);
	static const char *const bad[] = {"", "{\"on\":1}", "{\"lines\":9}", "{\"lines\":501}", "{\"seconds\":9}", "{\"seconds\":601}", "{\"keep\":9}", "{\"keep\":201}",
					  "{\"what\":1}", "{} {}"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		CHECK_INT(snapcfg_parse(bad[i], strlen(bad[i]), &c, err, sizeof err), -1);
		CHECK(c.on && c.lines == def.lines && c.seconds == def.seconds && c.keep == def.keep);
	}
}
