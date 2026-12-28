/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * alerts: the vectors of console/internal/alert/alert_test.go, then what portcfg.Manager
 * adds (what waits, acknowledging, the queue), the filter against a plain search, and the
 * bounds. The loop runs on a fake clock.
 */
#include "t.h"

#include <ctype.h>
#include <pthread.h>
#include <stdatomic.h>

#include "alerts.h"
#include "gojson.h"

struct rig {
	int64_t ms;
	struct loop *l;
	struct alerts *a;
	pthread_mutex_t mu;
	struct buf fired; /* "PORT LABEL: TEXT\n" */
	atomic_int nfired;
	atomic_int hold; /* fire waits while it is 1 */
	atomic_int entered;
	atomic_int ndropped, ticks;
	struct buf acked, said;
	struct portcfg cfg;
};

static int now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct rig *r = arg;
	(void)id;
	ts->tv_sec = (time_t)(r->ms / 1000);
	ts->tv_nsec = (long)(r->ms % 1000) * 1000000;
	return 0;
}

static void fire(void *arg, int port, const char *label, const char *text)
{
	struct rig *r = arg;
	atomic_store(&r->entered, 1);
	while (atomic_load(&r->hold))
		usleep(1000);
	pthread_mutex_lock(&r->mu);
	buf_addf(&r->fired, "%d %s: %s\n", port, label, text);
	pthread_mutex_unlock(&r->mu);
	atomic_fetch_add(&r->nfired, 1);
}

static void dropped(void *arg, int port)
{
	if (port == 1)
		atomic_fetch_add(&((struct rig *)arg)->ndropped, 1);
}

static void tick(void *arg)
{
	atomic_fetch_add(&((struct rig *)arg)->ticks, 1);
}

static void on_ack(void *arg, int port, const char *by, int count)
{
	buf_addf(&((struct rig *)arg)->acked, "%d %s %d\n", port, by, count);
}

static void say(void *arg, const char *line)
{
	buf_addf(&((struct rig *)arg)->said, "%s\n", line);
}

static int up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	r->ms = 1796289300000;
	pthread_mutex_init(&r->mu, NULL);
	struct loop_clock clk = {now, r};
	r->l = loop_new(&clk);
	struct alerts_opts o = {.arg = r, .fire = fire, .on_ack = on_ack, .say = say,
				.dropped = dropped, .tick = tick, .tick_ms = 20};
	r->a = r->l != NULL ? alerts_start(r->l, 48, &o) : NULL;
	portcfg_default(&r->cfg);
	return r->a != NULL ? 0 : -1;
}

/* Ends the thread first: all that was queued has then been told. */
static const char *told(struct rig *r)
{
	alerts_stop(r->a);
	r->a = NULL;
	return buf_str(&r->fired);
}

static void down(struct rig *r)
{
	alerts_stop(r->a);
	loop_free(r->l);
	buf_free(&r->fired);
	buf_free(&r->acked);
	buf_free(&r->said);
}

static void texts(struct rig *r, int port, int n, char **t)
{
	struct portcfg c = r->cfg;
	c.nalerts = n;
	for (int i = 0; i < n; i++)
		c.alerts[i] = t[i];
	CHECK_INT(alerts_set(r->a, port, &c), 0);
}
#define TEXTS(r, port, ...)                                                          \
	texts(r, port, (int)(sizeof((char *[]){__VA_ARGS__}) / sizeof(char *)),      \
	      (char *[]){__VA_ARGS__})

static void feed(struct rig *r, int port, const char *s)
{
	alerts_data(r->a, port, s, strlen(s));
}

static int count(struct rig *r, int port)
{
	struct alerts_pending p;
	alerts_get(r->a, port, &p);
	return p.count;
}

static const char *last(struct rig *r, int port)
{
	struct alerts_pending p;
	alerts_get(r->a, port, &p);
	return p.last;
}

/* Go's TestTextOnAPort. */
TEST(text_on_a_port)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	TEXTS(&r, 3, "%SYS-2-", "traceback");
	feed(&r, 3, "rtr-a# sh ver\r\n%SYS-2-MALLOCFAIL: Memory alloca");
	CHECK_INT(count(&r, 3), 0); /* before the line ended */
	feed(&r, 3, "tion failed\r\nok\r\n");
	CHECK_STR(last(&r, 3), "the device sent: %SYS-2-MALLOCFAIL: Memory allocation failed");
	feed(&r, 3, "TRACEBACK at 0x1\r\n");
	CHECK_STR(last(&r, 3), "the device sent: TRACEBACK at 0x1");
	CHECK_INT(count(&r, 3), 2);
	feed(&r, 3, "%SYS-2-MALLOCFAIL again\n"); /* within a minute */
	CHECK_INT(count(&r, 3), 2);
	r.ms += 59999;
	feed(&r, 3, "%SYS-2-MALLOCFAIL again\n");
	CHECK_INT(count(&r, 3), 2);
	r.ms += 1;
	feed(&r, 3, "%SYS-2-MALLOCFAIL later\n");
	CHECK_INT(count(&r, 3), 3);
	CHECK_INT(count(&r, 4), 0);
	CHECK_STR(told(&r), "3 port 3: the device sent: %SYS-2-MALLOCFAIL: Memory allocation failed\n"
			    "3 port 3: the device sent: TRACEBACK at 0x1\n"
			    "3 port 3: the device sent: %SYS-2-MALLOCFAIL later\n");
	down(&r);
}

/* A line is looked at in its first 1024 bytes; what is beyond is dropped to the line's end. */
TEST(long_line)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	TEXTS(&r, 1, "boom");
	char big[5000];
	memset(big, 'x', sizeof big);
	memcpy(big + 1021, "boom", 4); /* one byte beyond */
	alerts_data(r.a, 1, big, sizeof big);
	feed(&r, 1, "boom\n");
	CHECK_INT(count(&r, 1), 0);
	memset(big, 'x', sizeof big);
	memcpy(big + 1020, "boom", 4);
	alerts_data(r.a, 1, big, sizeof big);
	CHECK_INT(count(&r, 1), 0);
	feed(&r, 1, "\n");
	CHECK_INT(count(&r, 1), 1);
	down(&r);
}

/* Go's TestPortEvents, and what waits: "port reopened" is told but does not wait. */
TEST(port_events)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	alerts_event(r.a, 2, "attached: bob (ssh)");
	CHECK_INT(count(&r, 2), 0);
	alerts_event(r.a, 2, "port error: input/output error");
	alerts_event(r.a, 2, "port reopened");
	CHECK_INT(count(&r, 2), 1);
	CHECK_STR(last(&r, 2), "port error: input/output error");
	CHECK_STR(told(&r), "2 port 2: port error: input/output error\n2 port 2: port reopened\n");
	down(&r);
}

/* Go's TestCRLinesAndShortQuotes. */
TEST(cr_lines_and_short_quotes)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	TEXTS(&r, 1, "tok-cr");
	feed(&r, 1, "tok-cr here\r");
	CHECK_STR(last(&r, 1), "the device sent: tok-cr here");
	TEXTS(&r, 1, "x");
	char line[902];
	memset(line, 'x', 900);
	line[900] = '\n';
	line[901] = '\0';
	feed(&r, 1, line);
	CHECK_INT(strlen(last(&r, 1)), 17 + 200 + 3);
	CHECK_STR(last(&r, 1) + 17 + 198, "xx...");
	/* 200 bytes are quoted whole, white space at the ends (Unicode's too) not at all */
	TEXTS(&r, 1, "y");
	feed(&r, 1, " \t\xc2\xa0y z\xe3\x80\x80 \n");
	CHECK_STR(last(&r, 1), "the device sent: y z");
	down(&r);
}

/* One alert a line; a text that is not due gives way to the next one the line holds. */
TEST(one_a_line)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	TEXTS(&r, 1, "alpha", "beta", "ALPHA");
	feed(&r, 1, "alpha beta\n");
	CHECK_INT(count(&r, 1), 1);
	feed(&r, 1, "alpha beta\n"); /* beta */
	CHECK_INT(count(&r, 1), 2);
	feed(&r, 1, "alpha beta\n"); /* neither: ALPHA is alpha */
	CHECK_INT(count(&r, 1), 2);
	/* new settings: a new watch, ready at once, without the line in progress */
	feed(&r, 1, "alp");
	TEXTS(&r, 1, "alpha");
	feed(&r, 1, "ha\n");
	CHECK_INT(count(&r, 1), 2);
	feed(&r, 1, "alpha\n");
	CHECK_INT(count(&r, 1), 3);
	/* a text over two lines is on neither */
	TEXTS(&r, 1, "alpha");
	feed(&r, 1, "al\npha\nalph\ra\n");
	CHECK_INT(count(&r, 1), 3);
	feed(&r, 1, "alpha\nplain\n");
	CHECK_INT(count(&r, 1), 4);
	/* no texts: nothing */
	alerts_set(r.a, 1, &r.cfg);
	feed(&r, 1, "alpha\n");
	CHECK_INT(count(&r, 1), 4);
	down(&r);
}

TEST(label_is_the_name)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	snprintf(r.cfg.name, sizeof r.cfg.name, "core switch");
	alerts_set(r.a, 7, &r.cfg);
	alerts_event(r.a, 7, "port error: EOF");
	CHECK_STR(told(&r), "7 core switch: port error: EOF\n");
	down(&r);
}

/* Manager.Ack: the first seen of them, or all. */
TEST(acknowledging)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	CHECK_INT(alerts_ack(r.a, 5, "bob", 0), 0);
	CHECK_STR(buf_str(&r.acked), "");
	for (int i = 0; i < 5; i++)
		alerts_event(r.a, 5, "port error: EOF");
	struct alerts_pending p;
	alerts_get(r.a, 5, &p);
	CHECK_INT(p.count, 5);
	CHECK_INT(p.at.tv_sec, 1796289300);
	CHECK_INT(alerts_ack(r.a, 5, "bob", 2), 2);
	CHECK_INT(count(&r, 5), 3);
	CHECK_STR(last(&r, 5), "port error: EOF");
	CHECK_INT(alerts_ack(r.a, 5, "bob", 9), 3);
	alerts_get(r.a, 5, &p);
	CHECK_INT(p.count, 0);
	CHECK_STR(p.last, "");
	CHECK_INT(p.at.tv_sec, 0);
	alerts_event(r.a, 5, "port error: EOF");
	CHECK_INT(alerts_ack(r.a, 5, "admin", -1), 1);
	CHECK_STR(buf_str(&r.acked), "5 bob 2\n5 bob 3\n5 admin 1\n");
	CHECK_STR(buf_str(&r.said), "alerts on port 5 acknowledged by bob (2)\n"
				    "alerts on port 5 acknowledged by bob (3)\n"
				    "alerts on port 5 acknowledged by admin (1)\n");
	CHECK_INT(alerts_ack(r.a, 0, "x", 0), 0);
	CHECK_INT(alerts_ack(r.a, 49, "x", 0), 0);
	CHECK_INT(alerts_ack(NULL, 1, "x", 0), 0);
	down(&r);
}

/* A defined system's (101 to 116): told under its name, but nothing waits (Go's Manager has the
 * serial ports' alone); without texts from alerts_watch with none on. */
/* ---- a line without an end: console/internal/alert/prompt_test.go ---- */

static void waits(struct rig *r, int64_t ms)
{
	for (int64_t end = r->ms + ms; r->ms < end;) {
		int64_t step = end - r->ms < 50 ? end - r->ms : 50;
		r->ms += step;
		loop_once(r->l, 0);
	}
}

/* Keys without an echo. */
static void keys(struct rig *r, const char *s)
{
	alerts_typed(r->a, 1, s, strlen(s));
}

static void types(struct rig *r, const char *s)
{
	for (; *s != '\0'; s++) {
		keys(r, (char[]){*s, '\0'});
		waits(r, 50);
		feed(r, 1, *s == '\r' ? "\r\n" : (char[]){*s, '\0'});
		waits(r, 200);
	}
}

static int raised(const struct rig *r)
{
	struct alerts_pending p;
	alerts_get(r->a, 1, &p);
	return p.count;
}

/* That there are n by now, the last of which is text. */
static void want_(struct rig *r, const char *file, int line, int n, const char *text)
{
	struct alerts_pending p;
	char last[300], what[400];
	alerts_get(r->a, 1, &p);
	snprintf(last, sizeof last, "%.*s", (int)p.len, p.last != NULL ? p.last : "");
	snprintf(what, sizeof what, "the device sent: %s", text);
	if (p.count != n || strcmp(last, what) != 0)
		fprintf(stderr, "%s:%d: %d alerts, last \"%s\"; want %d, \"%s\"\n", file, line, p.count, last, n, what);
	CHECK(p.count == n && strcmp(last, what) == 0);
}
#define WANT(r, n, text) want_(r, __FILE__, __LINE__, n, text)

static void one_text(struct rig *r, const char *text)
{
	CHECK_INT(up(r), 0);
	char *t[] = {(char *)text};
	texts(r, 1, 1, t);
}

TEST(prompt_after_silence)
{
	static const char *const prompts[][3] = {
		{"ROMMON", "rommon 1 > ", "rommon 1 >"}, {"Switch", "switch: ", "switch:"}, {"grub r", "grub rescue> ", "grub rescue>"},
		{"kernel", "Kernel panic - not syncing: Fatal exception", "Kernel panic - not syncing: Fatal exception"}};
	for (int i = 0; i < 4; i++) {
		struct rig r;
		one_text(&r, prompts[i][0]);
		char begin[32];
		snprintf(begin, sizeof begin, "Booting...\r\n%.3s", prompts[i][1]);
		feed(&r, 1, begin);
		waits(&r, 1500);
		feed(&r, 1, prompts[i][1] + 3);
		waits(&r, 1900);
		CHECK_INT(raised(&r), 0);
		waits(&r, 200);
		WANT(&r, 1, prompts[i][2]);
		waits(&r, 600000);
		CHECK_INT(raised(&r), 1);
		down(&r);
	}
}

TEST(prompt_once)
{
	struct rig r;
	CHECK_INT(up(&r), 0);
	char *t[] = {"panic", "fatal"};
	texts(&r, 1, 2, t);
	feed(&r, 1, "Kernel panic");
	waits(&r, 3000);
	WANT(&r, 1, "Kernel panic");
	waits(&r, 120000);
	feed(&r, 1, " - not syncing");
	waits(&r, 3000);
	feed(&r, 1, "\r\n");
	CHECK_INT(raised(&r), 1);
	feed(&r, 1, "Kernel panic again\r\n");
	WANT(&r, 2, "Kernel panic again");
	feed(&r, 1, "panic two"); /* within the minute: when that is over */
	waits(&r, 55000);
	CHECK_INT(raised(&r), 2);
	waits(&r, 120000);
	WANT(&r, 3, "panic two");
	feed(&r, 1, ": fatal\r\n"); /* a second text on the line is news */
	WANT(&r, 4, "panic two: fatal");
	down(&r);
}

TEST(working_in_the_boot_loader)
{
	struct rig r;
	one_text(&r, "rommon");
	feed(&r, 1, "\r\nrommon 1 > ");
	waits(&r, 300000);
	WANT(&r, 1, "rommon 1 >");
	types(&r, "dir");
	waits(&r, 20000);
	types(&r, " flash:");
	waits(&r, 20000);
	types(&r, "\r");
	CHECK_INT(raised(&r), 1);
	keys(&r, "se"); /* ahead of the prompt */
	feed(&r, 1, "Directory of flash:\r\nrommon 2 > se");
	waits(&r, 50000);
	CHECK_INT(raised(&r), 1);
	types(&r, "t\r"); /* a whole line */
	WANT(&r, 2, "rommon 2 > set");
	feed(&r, 1, "PS1=x\r\nrommon 3 > ");
	waits(&r, 58000);
	CHECK_INT(raised(&r), 2);
	waits(&r, 3600000);
	WANT(&r, 3, "rommon 3 >");
	down(&r);
}

TEST(prompt_back_within_a_minute)
{
	struct rig r;
	one_text(&r, "rommon");
	feed(&r, 1, "rommon 1 > ");
	waits(&r, 300000);
	types(&r, "boot\r");
	feed(&r, 1, "Loading c1900.bin\r\n");
	waits(&r, 40000);
	feed(&r, 1, "bad image\r\nrommon 1 > ");
	waits(&r, 19000);
	CHECK_INT(raised(&r), 1);
	waits(&r, 2000);
	WANT(&r, 2, "rommon 1 >");
	waits(&r, 3600000);
	CHECK_INT(raised(&r), 2);
	down(&r);
}

TEST(new_line_while_a_prompt_waits)
{
	struct rig r;
	CHECK_INT(up(&r), 0);
	char *t[] = {"rommon", "panic"};
	texts(&r, 1, 2, t);
	feed(&r, 1, "rommon 1 > ");
	waits(&r, 300000);
	types(&r, "x\r");
	feed(&r, 1, "no\r\nrommon 2 > ");
	waits(&r, 5000);
	CHECK_INT(raised(&r), 1);
	feed(&r, 1, "\r\nKernel panic - not syncing");
	WANT(&r, 2, "rommon 2 >");
	waits(&r, 2100);
	WANT(&r, 3, "Kernel panic - not syncing");
	down(&r);
}

TEST(prompt_again_by_itself)
{
	struct rig r;
	one_text(&r, "switch:");
	feed(&r, 1, "switch: ");
	waits(&r, 600000);
	CHECK_INT(raised(&r), 1);
	feed(&r, 1, "\r\nswitch: ");
	waits(&r, 600000);
	CHECK_INT(raised(&r), 1);
	feed(&r, 1, "\r\nBase ethernet MAC\r\nswitch: "); /* the line that ended, and another start */
	CHECK_INT(raised(&r), 2);
	waits(&r, 600000);
	CHECK_INT(raised(&r), 3);
	down(&r);
}

TEST(echo_and_last_words)
{
	struct rig r;
	CHECK_INT(up(&r), 0);
	char *t[] = {"reload", "panic", "%sys-2-"};
	texts(&r, 1, 3, t);
	feed(&r, 1, "core# ");
	types(&r, "reload");
	waits(&r, 10000);
	CHECK_INT(raised(&r), 0);
	types(&r, "\r");
	WANT(&r, 1, "core# reload");
	feed(&r, 1, "Kernel panic - not syncing");
	waits(&r, 100);
	keys(&r, "x"); /* no echo any more */
	waits(&r, 3000);
	WANT(&r, 2, "Kernel panic - not syncing");
	feed(&r, 1, "\r\n%SYS-2-MAL");
	keys(&r, "x");
	feed(&r, 1, "LOCFAIL\r\n");
	WANT(&r, 3, "%SYS-2-MALLOCFAIL");
	down(&r);
}

TEST(keys_without_echo)
{
	static const char *const k[][2] = {{"\r", ""}, {"\r\r\r", ""}, {"\x03", ""}, {"show ver\r", ""}, {"x", "panic"}, {"show ver", "panic"}};
	for (int i = 0; i < 12; i++) {
		struct rig r;
		one_text(&r, "panic");
		feed(&r, 1, "\r\n");
		keys(&r, k[i / 2][0]);
		waits(&r, 1000);
		feed(&r, 1, i % 2 ? "Kernel panic - not syncing" : "Initializing flash...\r\nKernel panic - not syncing");
		waits(&r, 2100);
		WANT(&r, 1, k[i / 2][1][0] != '\0' ? k[i / 2][1] : "Kernel panic - not syncing");
		feed(&r, 1, "\r\n");
		CHECK_INT(raised(&r), 1);
		down(&r);
	}
}

TEST(pause_mutes_no_whole_line)
{
	struct rig r;
	one_text(&r, "%sys-2-");
	feed(&r, 1, "%SYS-2-MALL");
	waits(&r, 3000);
	feed(&r, 1, "OCFAIL\r\n");
	WANT(&r, 1, "%SYS-2-MALL");
	waits(&r, 60000);
	for (int i = 0; i < 5; i++) {
		keys(&r, "x");
		feed(&r, 1, "%SYS-2-MALLOCFAIL: again\r\n");
		WANT(&r, i + 2, "%SYS-2-MALLOCFAIL: again");
		waits(&r, 60000);
	}
	down(&r);
}

TEST(typed_not_sent_is_not_quoted)
{
	struct rig r;
	one_text(&r, "login");
	feed(&r, 1, "router login: ");
	types(&r, "S3cret");
	waits(&r, 3000);
	WANT(&r, 1, "router login:");
	down(&r);

	CHECK_INT(up(&r), 0);
	char *t[] = {"secret", "hunter"};
	texts(&r, 1, 2, t);
	feed(&r, 1, "core# ");
	keys(&r, "conf t\renable secret hunter2");
	feed(&r, 1, "conf t\r\ncore(config)# enable secret hunter2");
	waits(&r, 3600000);
	CHECK_INT(raised(&r), 0);
	keys(&r, "\r");
	feed(&r, 1, "\r\n");
	WANT(&r, 1, "core(config)# enable secret hunter2");
	down(&r);

	CHECK_INT(up(&r), 0);
	char *t2[] = {"kernel", "panic"};
	texts(&r, 1, 2, t2); /* typed ahead, echoed later; then the device dies on that line */
	keys(&r, "S3cret");
	feed(&r, 1, "Starting...\r\nlogin: S3cretKernel PANIC - halted");
	waits(&r, 3000);
	WANT(&r, 1, "Kernel");
	down(&r);
}

TEST(dropped_hides_nothing_later)
{
	struct rig r;
	for (int i = 0; i < 2; i++) { /* Ctrl-C, Ctrl-U */
		one_text(&r, "panic");
		feed(&r, 1, "core# ");
		types(&r, "show panic");
		keys(&r, i ? "\x15" : "\x03");
		waits(&r, 5000);
		CHECK_INT(raised(&r), 0);
		feed(&r, 1, "\r\ncore# ");
		WANT(&r, 1, "core# show panic"); /* a whole line, as ever */
		waits(&r, 120000);
		keys(&r, "x"); /* within a minute of a key */
		feed(&r, 1, "\r\nKernel panic - not syncing");
		waits(&r, 2100);
		WANT(&r, 2, "panic");
		feed(&r, 1, "\r\n");
		keys(&r, i ? "\x15show panic\x15" : "\x03show panic\x03");
		waits(&r, 120000);
		feed(&r, 1, "Kernel panic - not syncing");
		waits(&r, 2100);
		WANT(&r, 3, "panic");
		waits(&r, 120000);
		feed(&r, 1, "\r\nKernel panic - not syncing");
		waits(&r, 2100);
		WANT(&r, 4, "Kernel panic - not syncing");
		down(&r);
	}
	CHECK_INT(up(&r), 0); /* nor is it quoted, nor what is typed after it on that line */
	char *t[] = {"login", "secret", "s3cret"};
	texts(&r, 1, 3, t);
	feed(&r, 1, "router login: ");
	types(&r, "S3cret");
	keys(&r, "\x15");
	feed(&r, 1, "\b \b\b \b");
	types(&r, "secret");
	waits(&r, 3600000);
	WANT(&r, 1, "router login:");
	down(&r);

	one_text(&r, "panic"); /* Enter without an echo: the text is told, not the line */
	feed(&r, 1, "login: ");
	types(&r, "S3cret");
	keys(&r, "\x15\r");
	feed(&r, 1, "Kernel panic");
	waits(&r, 3000);
	WANT(&r, 1, "panic");
	down(&r);
}

TEST(typed_hides_for_a_minute)
{
	struct rig r;
	one_text(&r, "panic");
	feed(&r, 1, "core# ");
	types(&r, "show panic");
	waits(&r, 24 * 3600000);
	CHECK_INT(raised(&r), 0);
	feed(&r, 1, "\r\n");
	WANT(&r, 1, "core# show panic"); /* a whole line, as ever */
	waits(&r, 120000);
	feed(&r, 1, "Kernel panic - not syncing");
	waits(&r, 2100);
	WANT(&r, 2, "panic");
	down(&r);

	one_text(&r, "panic");
	feed(&r, 1, "core# ");
	types(&r, "show panic");
	waits(&r, 50000);
	feed(&r, 1, "\r\nKernel panic - not syncing");
	WANT(&r, 1, "core# show panic");
	waits(&r, 3600000);
	CHECK_INT(raised(&r), 1); /* taken for the echo */
	feed(&r, 1, "\r\n");
	WANT(&r, 2, "Kernel panic - not syncing");
	down(&r);
}

TEST(opened_forgets_the_line)
{
	struct rig r;
	CHECK_INT(up(&r), 0);
	char *t[] = {"switch:", "panic"};
	texts(&r, 1, 2, t);
	feed(&r, 1, "switch: ");
	waits(&r, 600000);
	CHECK_INT(raised(&r), 1);
	alerts_opened(r.a, 1);
	CHECK_INT(raised(&r), 1);
	feed(&r, 1, "Switch: ");
	waits(&r, 3000);
	WANT(&r, 2, "Switch:");
	feed(&r, 1, "\r\nKernel panic");
	alerts_opened(r.a, 1);
	WANT(&r, 3, "Kernel panic");
	feed(&r, 1, "ok");
	waits(&r, 600000);
	CHECK_INT(raised(&r), 3);
	down(&r);
}

/* New settings, or the port gone, while the look for silence is to come. */
TEST(prompt_and_new_texts)
{
	struct rig r;
	CHECK_INT(up(&r), 0);
	char *t[] = {"rommon"};
	texts(&r, 1, 1, t);
	feed(&r, 1, "rommon 1 > ");
	texts(&r, 1, 1, t);
	waits(&r, 5000);
	feed(&r, 1, "rommon 1 > ");
	alerts_forget(r.a, 1);
	waits(&r, 5000);
	texts(&r, 1, 1, t);
	feed(&r, 1, "rommon 1 > "); /* left to down() */
	CHECK_INT(raised(&r), 0);
	down(&r);
}

TEST(systems)
{
	struct rig r;
	char *t[] = {"panic"};
	REQUIRE(up(&r) == 0);
	CHECK_INT(alerts_watch(r.a, 101, "core-sw", t, 1), 0);
	CHECK_INT(alerts_watch(r.a, 116, "", t, 1), 0);
	CHECK_INT(alerts_watch(r.a, 117, "x", t, 1), 0);
	feed(&r, 101, "kernel PANIC\n");
	feed(&r, 116, "panic\n");
	feed(&r, 102, "panic\n");
	feed(&r, 48, "panic\n");
	feed(&r, 117, "panic\n");
	alerts_event(r.a, 101, "port error: EOF");
	CHECK_INT(count(&r, 101), 0);
	CHECK_INT(alerts_ack(r.a, 101, "bob", 0), 0);
	CHECK_INT(alerts_watch(r.a, 101, "", NULL, 0), 0);
	feed(&r, 101, "panic\n");
	CHECK_STR(told(&r), "101 core-sw: the device sent: kernel PANIC\n116 NET-P: the device sent: panic\n"
			    "101 core-sw: port error: EOF\n");
	CHECK_STR(buf_str(&r.said), "");
	down(&r);
}

/* A USB console's wait to be acknowledged, as a serial port's. */
TEST(usb_consoles)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	CHECK_INT(alerts_watch(r.a, 201, "Cisco console", NULL, 0), 0);
	alerts_event(r.a, 201, "port error: EIO");
	alerts_event(r.a, 201, "port reopened");
	alerts_event(r.a, 201, "USB-1 is unplugged: this goes on when it is plugged in again");
	alerts_event(r.a, 216, "port error: EIO");
	CHECK_INT(count(&r, 201), 1);
	CHECK_INT(alerts_ack(r.a, 201, "bob", 0), 1);
	CHECK_STR(told(&r), "201 Cisco console: port error: EIO\n201 Cisco console: port reopened\n216 USB-16: port error: EIO\n");
	CHECK_STR(buf_str(&r.said), "alerts on USB-1 acknowledged by bob (1)\n");
	down(&r);
}

/* A writer that does not come back: all count, ALERTS_QUEUE wait, nothing blocks. */
TEST(flood)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	atomic_store(&r.hold, 1);
	alerts_event(r.a, 1, "port error: EOF");
	for (int i = 0; i < 2000 && !atomic_load(&r.entered); i++)
		usleep(1000);
	CHECK(atomic_load(&r.entered));
	for (int i = 0; i < 500; i++)
		alerts_event(r.a, 1, "port error: EOF");
	CHECK_INT(count(&r, 1), 501);
	atomic_store(&r.hold, 0);
	told(&r);
	CHECK_INT(atomic_load(&r.nfired), 1 + ALERTS_QUEUE);
	CHECK_INT(atomic_load(&r.ndropped), 500 - ALERTS_QUEUE); /* each is told or dropped */
	down(&r);
}

/* A NUL in the line: kept in what waits, a space in what is told; a text after it matches. */
TEST(nul_in_a_line)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	TEXTS(&r, 1, "panic");
	alerts_data(r.a, 1, "a\0panic\n", 8);
	struct alerts_pending p;
	alerts_get(r.a, 1, &p);
	CHECK_INT(p.count, 1);
	CHECK_INT(p.len, 17 + 7);
	CHECK(p.len == 24 && memcmp(p.last + 17, "a\0panic", 7) == 0);
	CHECK_STR(told(&r), "1 port 1: the device sent: a panic\n");
	down(&r);
}

/* The filter and the search say what a plain search says, over random lines and texts of a
 * small alphabet (many near misses), however the bytes are cut into reads. */
TEST(as_a_plain_search)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	unsigned seed = 1;
	static const char abc[] = "aAbB%-\xe9";
	int hits = 0;
	for (int round = 0; round < 3000; round++) {
		char t[PORTCFG_MAX_ALERTS][10], *tp[PORTCFG_MAX_ALERTS];
		int nt = 1 + rand_r(&seed) % PORTCFG_MAX_ALERTS;
		for (int i = 0; i < nt; i++) {
			int n = 1 + rand_r(&seed) % 9;
			if (round % 3 != 0 && n < 5)
				n = 5;
			for (int k = 0; k < n; k++)
				t[i][k] = abc[rand_r(&seed) % 7];
			t[i][n] = '\0';
			tp[i] = t[i];
		}
		texts(&r, 1, nt, tp);
		char line[128];
		int n = 1 + rand_r(&seed) % 120;
		for (int k = 0; k < n; k++)
			line[k] = abc[rand_r(&seed) % 7];
		line[n] = '\0';
		bool want = false;
		for (int i = 0; i < nt; i++)
			want |= strcasestr(line, t[i]) != NULL;
		int had = count(&r, 1);
		for (int k = 0; k < n;) {
			int m = 1 + rand_r(&seed) % (n - k);
			alerts_data(r.a, 1, line + k, (size_t)m);
			k += m;
		}
		alerts_data(r.a, 1, "\r\n", 2);
		if (!CHECK_INT(count(&r, 1) - had, want))
			fprintf(stderr, "  line \"%s\"\n", line);
		hits += want;
	}
	CHECK(hits > 300 && hits < 2900);
	down(&r);
}

/* What the matching of data costs, in steps, a byte; fed chunk bytes at a time. The clock
 * stands still, so each text alerts at most once: what is left is the matching. */
static double cost(struct rig *r, const char *data, size_t len, size_t chunk)
{
	uint64_t w = alerts_work(r->a);
	size_t done = 0;
	while (done < 100000)
		for (size_t k = 0; k < len; k += chunk) {
			size_t n = len - k < chunk ? len - k : chunk;
			alerts_data(r->a, 1, data + k, n);
			done += n;
		}
	return (double)(alerts_work(r->a) - w) / (double)done;
}

/* 16 texts of 64 bytes: head, then fill, the last two bytes the text's own. */
static void sixteen(struct rig *r, const char *head, char fill)
{
	static char t[16][65];
	char *tp[16];
	for (int i = 0; i < 16; i++) {
		memset(t[i], fill, 64);
		memcpy(t[i], head, strlen(head));
		t[i][62] = (char)('0' + i / 10);
		t[i][63] = (char)('0' + i % 10);
		tp[i] = t[i];
	}
	texts(r, 1, 16, tp);
}

/* No texts and no data make a byte cost more than ALERTS_STEPS (alerts.h): one port's
 * device cannot hold the loop up for the others. Counted, not timed. */
TEST(work_is_bounded)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	char line[2048];
	/* the review's: texts that begin with what each very short line is */
	sixteen(&r, "%z", 'q');
	CHECK(cost(&r, "%z\n", 3, 3) <= ALERTS_STEPS);
	CHECK(cost(&r, "%z\n%z\n%z\n%z\n%z\n", 15, 15) <= ALERTS_STEPS);
	/* long lines that nearly hold every text, over and over */
	sixteen(&r, "%z", 'a');
	memset(line, 'a', sizeof line);
	line[1023] = '\n';
	CHECK(cost(&r, line, 1024, 1024) <= ALERTS_STEPS);
	sixteen(&r, "a", 'a');
	CHECK(cost(&r, line, 1024, 1024) <= ALERTS_STEPS);
	for (int i = 62; i < 1023; i += 63)
		line[i] = 'b';
	CHECK(cost(&r, line, 1024, 1024) <= ALERTS_STEPS);
	/* one-byte texts, all told within the minute, in lines of one byte */
	char one[16][2], *op[16];
	for (int i = 0; i < 16; i++) {
		one[i][0] = (char)('a' + i);
		one[i][1] = '\0';
		op[i] = one[i];
	}
	texts(&r, 1, 16, op);
	const char *each = "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl\nm\nn\no\np\n";
	feed(&r, 1, each);
	CHECK(cost(&r, each, 32, 32) <= ALERTS_STEPS);
	/* a byte that 16 texts go on from, each its own way */
	static char fork[16][4], *fp[16];
	for (int i = 0; i < 16; i++) {
		snprintf(fork[i], sizeof fork[i], "a%cz", "bcdefghijklmnopq"[i]);
		fp[i] = fork[i];
	}
	texts(&r, 1, 16, fp);
	memset(line, 'a', sizeof line);
	line[1023] = '\n';
	CHECK(cost(&r, line, 1024, 1024) <= ALERTS_STEPS);
	/* two such in a chain, both looked at for each byte */
	for (int i = 0; i < 15; i++)
		snprintf(fork[i], sizeof fork[i], i < 8 ? "aa%c" : "a%c", "bcdefghijklmnop"[i]);
	texts(&r, 1, 15, fp);
	double two = cost(&r, line, 1024, 1024);
	CHECK(two <= ALERTS_STEPS && two > 5);
	/* and whatever chance finds: texts and lines of two or three letters */
	unsigned seed = 7;
	double most = 0;
	for (int round = 0; round < 300; round++) {
		static char t[16][65];
		char *tp[16];
		int letters = 2 + round % 2;
		for (int i = 0; i < 16; i++) {
			int n = 1 + rand_r(&seed) % 64;
			for (int k = 0; k < n; k++)
				t[i][k] = rand_r(&seed) % 8 != 0 ? 'a' : (char)('a' + rand_r(&seed) % letters);
			t[i][n] = '\0';
			tp[i] = t[i];
		}
		texts(&r, 1, 16, tp);
		int n = 2 + rand_r(&seed) % 200;
		for (int k = 0; k < n; k++)
			line[k] = rand_r(&seed) % 8 != 0 ? 'a' : (char)('a' + rand_r(&seed) % letters);
		line[n - 1] = '\n';
		double c = cost(&r, line, (size_t)n, (size_t)n);
		most = c > most ? c : most;
	}
	CHECK(most <= ALERTS_STEPS);
	printf("     chance's most: %.2f steps a byte\n", most);
	down(&r);
}

/* What a device type's own texts cost on that device's ordinary output. */
TEST(work_on_ordinary_output)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	static const char ios[] =
		"*Mar  1 00:01:12.345: %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to up\r\n"
		"*Mar  1 00:01:13.345: %SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.7)\r\n";
	TEXTS(&r, 1, "%SYS-2-", "%SYS-3-", "%LINK-3-UPDOWN", "traceback", "%PLATFORM-", "crashinfo", "rommon", "power supply");
	CHECK(cost(&r, ios, sizeof ios - 1, sizeof ios - 1) <= 2);
	printf("     %.2f steps a byte\n", cost(&r, ios, sizeof ios - 1, sizeof ios - 1));
	down(&r);
}

/* The tick, while nothing is told and between alerts. */
TEST(ticks)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	for (int i = 0; i < 2000 && atomic_load(&r.ticks) < 3; i++)
		usleep(1000);
	CHECK(atomic_load(&r.ticks) >= 3);
	alerts_event(r.a, 1, "port error: EOF");
	int had = atomic_load(&r.ticks);
	for (int i = 0; i < 2000 && atomic_load(&r.ticks) < had + 2; i++)
		usleep(1000);
	CHECK(atomic_load(&r.ticks) >= had + 2);
	CHECK_INT(atomic_load(&r.nfired), 1);
	down(&r);
}

static void next_data(void *arg, int port, const void *data, size_t len)
{
	buf_addf(arg, "%d<%.*s>", port, (int)len, (const char *)data);
}

static void next_event(void *arg, int port, const char *text)
{
	buf_addf(arg, "%d[%s]", port, text);
}

/* The hub's hooks: the port log's first, then the alerts. */
TEST(hooks)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	struct buf seen = {0};
	struct hub_hooks next = {.arg = &seen, .data = next_data, .event = next_event}, h;
	alerts_hub_hooks(r.a, &next, &h);
	TEXTS(&r, 9, "oops");
	h.data(h.arg, 9, "Oops\n", 5);
	h.event(h.arg, 9, "port error: EOF");
	h.audit(h.arg, "x", "y");
	CHECK_STR(buf_str(&seen), "9<Oops\n>9[port error: EOF]");
	CHECK_INT(count(&r, 9), 2);
	alerts_hub_hooks(r.a, NULL, &h);
	h.data(h.arg, 9, "x", 1);
	h.event(h.arg, 9, "port error: EOF");
	CHECK_INT(count(&r, 9), 3);
	buf_free(&seen);
	down(&r);
}

/* ---- where an alert's line begins (Go's Watch.Place) ---- */

static uint64_t placed_at;
static struct buf placed;

static uint64_t pos(void *arg, int port)
{
	(void)arg;
	return port == 1 ? placed_at : 0;
}

static void found(void *arg, int port, uint64_t line, const char *text, size_t len)
{
	CHECK_INT(atomic_load(&((struct rig *)arg)->nfired), 0); /* it holds: told before fire is */
	buf_addf(&placed, "%d %llu ", port, (unsigned long long)line);
	buf_add(&placed, text, len);
	buf_adds(&placed, "\n");
}

static void piece(struct rig *r, const char *s)
{
	feed(r, 1, s);
	placed_at += strlen(s);
}

TEST(where_the_line_begins)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	alerts_stop(r.a);
	struct alerts_opts o = {.arg = &r, .fire = fire, .pos = pos, .found = found, .tick_ms = 20, .tick = tick};
	REQUIRE((r.a = alerts_start(r.l, 48, &o)) != NULL);
	atomic_store(&r.hold, 1);
	TEXTS(&r, 1, "panic", "oops");
	placed_at = 100;
	piece(&r, "one\r\ntwo\r\nker"); /* 100 .. 113; the third line from 110 */
	piece(&r, "nel pan");
	piece(&r, "ic\r\n\r\noops\r\n");
	CHECK_STR(buf_str(&placed), "1 110 the device sent: kernel panic\n1 126 the device sent: oops\n");
	alerts_unplace(r.a);
	r.ms += 3600000;
	piece(&r, "panic\r\n");
	CHECK_INT(placed.len, strlen("1 110 the device sent: kernel panic\n1 126 the device sent: oops\n"));
	atomic_store(&r.hold, 0);
	buf_free(&placed);
	down(&r);
}
