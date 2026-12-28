/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hubspeed: the vectors of console/internal/hub/control_test.go (TestReadable, TestFindSpeed,
 * TestFindSpeedGivesUpOnABlockedWrite, TestFindSpeedHoldsOthersTypingAndBoundsTap), and the
 * port's own line given back on every way out. The port is a pty pair whose master plays a
 * device that answers a Return at its own speed with text, at others with garbage.
 */
#include "tpty.h"

#include "t.h"

#include "gojson.h"
#include "hub.h"
#include "hubspeed.h"
#include "loop.h"

struct rig {
	struct loop *l;
	struct tpty p;
	char dev[4200];
	struct hub *h;
	struct buf events, data;
	speed_t true_speed;
	int returns, others; /* what the device got */
	speed_t seen[64];    /* the line's speed at each Return */
	bool deaf, flood;
	int done;
	struct speed_found f;
	bool found;
	char err[400];
	speed_t at_done; /* the line's speed when done was called */
	int gone_after;  /* gone says yes once so many Returns were seen (0: never) */
};

static void on_event(void *arg, int port, const char *text)
{
	(void)port;
	buf_addf(&((struct rig *)arg)->events, "%s|", text);
}

static void on_data(void *arg, int port, const void *data, size_t len)
{
	(void)port;
	buf_add(&((struct rig *)arg)->data, data, len);
}

static speed_t speed(struct rig *r)
{
	struct termios t;
	return tcgetattr(r->p.s, &t) == 0 ? cfgetospeed(&t) : B0;
}

static void on_done(void *arg, const struct speed_found *f, const char *err)
{
	struct rig *r = arg;
	r->done++;
	r->found = f != NULL;
	if (f != NULL)
		r->f = *f;
	snprintf(r->err, sizeof r->err, "%s", err != NULL ? err : "");
	r->at_done = speed(r);
}

static bool gone(void *arg)
{
	struct rig *r = arg;
	return r->gone_after > 0 && r->returns >= r->gone_after;
}

static int up(struct rig *r, speed_t true_speed)
{
	memset(r, 0, sizeof *r);
	r->true_speed = true_speed;
	r->l = loop_new(NULL);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL || tpty_open(&r->p) != 0)
		return -1;
	snprintf(r->dev, sizeof r->dev, "%s/ttyM0", d);
	if (symlink(r->p.path, r->dev) != 0)
		return -1;
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub_hooks hooks = {.arg = r, .data = on_data, .event = on_event};
	r->h = hub_new(r->l, 1, r->dev, &cfg, &hooks);
	if (r->h == NULL)
		return -1;
	loop_once(r->l, 0);
	return hub_device_fd(r->h) >= 0 ? 0 : -1;
}

static void down(struct rig *r)
{
	hub_free(r->h);
	loop_free(r->l);
	tpty_close(&r->p);
	buf_free(&r->events);
	buf_free(&r->data);
}

/* The device: a round of it. */
static void device(struct rig *r)
{
	char b[256];
	ssize_t n;
	while (!r->deaf && (n = read(r->p.m, b, sizeof b)) > 0)
		for (ssize_t i = 0; i < n; i++) {
			if (b[i] != '\r') {
				r->others++;
				continue;
			}
			speed_t s = speed(r);
			if (r->returns < 64)
				r->seen[r->returns] = s;
			r->returns++;
			const char *say = s == r->true_speed ? "\r\nswitch> " : "\xff\x80\x01\xfe~\x90";
			CHECK(write(r->p.m, say, strlen(say)) > 0);
		}
	if (r->flood) {
		char x[1024];
		memset(x, 'x', sizeof x);
		(void)!write(r->p.m, x, sizeof x);
	}
}

static void run(struct rig *r, int rounds)
{
	for (int i = 0; i < rounds && !r->done; i++) {
		device(r);
		loop_once(r->l, 2);
	}
}

static struct hubspeed *begin(struct rig *r, long wait_ms)
{
	struct hubspeed_opts o = {.arg = r, .done = on_done, .gone = gone, .wait_ms = wait_ms};
	char err[200] = "";
	struct hubspeed *s = hubspeed_start(r->l, r->h, "admin", &o, err, sizeof err);
	CHECK_STR(err, "");
	return s;
}

static void take(struct client *c, struct buf *b)
{
	const void *p;
	size_t n;
	while ((n = client_peek(c, &p)) > 0) {
		buf_add(b, p, n);
		client_consumed(c, n);
	}
}

/* Go's TestReadable. */
TEST(readable)
{
	CHECK(hubspeed_readable("", 0) == 0);
	CHECK(hubspeed_readable("\r\nswitch> ", 10) == 1);
	CHECK(hubspeed_readable("ab\xff\xfe", 4) == 0.5);
	CHECK(hubspeed_readable("\0\0\0\x80", 4) == 0);
	CHECK(hubspeed_readable("\b\t\x1b\x7f", 4) == 0.75);
}

/* Go's TestFindSpeed. */
TEST(find)
{
	struct rig r;
	REQUIRE(up(&r, B115200) == 0);
	struct client *c = NULL;
	CHECK_INT(hub_attach(r.h, "alice", "web", false, &c, NULL, 0), 0);
	struct buf got = {0};
	take(c, &got);
	buf_free(&got);
	REQUIRE(begin(&r, 60) != NULL);
	run(&r, 3000);
	CHECK_INT(r.done, 1);
	CHECK(r.found);
	CHECK_INT(r.f.best, 115200);
	CHECK_INT(r.f.n, 7);
	CHECK_INT(r.f.line.baud, 9600);
	static const speed_t want[] = {B9600, B115200, B19200, B38400, B57600, B4800, B2400};
	CHECK_INT(r.returns, 7);
	for (int i = 0; i < 7; i++) {
		CHECK_INT(r.seen[i], want[i]);
		CHECK_INT(r.f.probes[i].baud, hubspeed_rates[i]);
	}
	CHECK_STR(r.f.probes[1].sample, "..switch> ");
	CHECK_INT(r.f.probes[1].bytes, 10);
	CHECK(r.f.probes[1].readable == 1);
	CHECK(r.f.probes[0].readable < 0.5);
	CHECK_STR(r.f.probes[0].sample, "....~.");
	CHECK_INT(r.at_done, B9600);
	struct hub_info i;
	hub_info(r.h, &i);
	CHECK_INT(i.line.baud, 9600);
	CHECK_INT(i.bytes_in, 0);
	CHECK_INT(r.data.len, 0); /* not in the log */
	take(c, &got);
	CHECK(strstr(buf_str(&got), "[finding the port's speed (by admin): what follows may be garbled]") != NULL);
	CHECK(strstr(buf_str(&got), "switch> ") != NULL);
	CHECK(strstr(buf_str(&got), "[speed found: 115200 (not saved yet), back to 9600 8N1]") != NULL);
	/* nor in the scrollback */
	struct client *c2 = NULL;
	hub_attach(r.h, "carol", "web", false, &c2, NULL, 0);
	buf_free(&got);
	take(c2, &got);
	CHECK(strstr(buf_str(&got), "switch> ") == NULL);

	/* the device goes on as before */
	CHECK(write(r.p.m, "hello", 5) == 5);
	for (int k = 0; k < 20 && r.data.len < 5; k++)
		loop_once(r.l, 5);
	CHECK_STR(buf_str(&r.data), "hello");

	/* no speed */
	r.true_speed = B300;
	r.done = 0;
	REQUIRE(begin(&r, 20) != NULL);
	run(&r, 3000);
	CHECK(r.found);
	CHECK_INT(r.f.best, 0);
	CHECK_INT(r.at_done, B9600);
	CHECK(strstr(buf_str(&r.events), "no speed gave readable text; back to 9600 8N1|") != NULL);
	buf_free(&got);
	hub_detach(c);
	hub_detach(c2);
	down(&r);
}

/* Refused: twice at once, a port not open. */
TEST(refused)
{
	struct rig r;
	REQUIRE(up(&r, B9600) == 0);
	struct hubspeed *s = begin(&r, 50);
	REQUIRE(s != NULL);
	struct hubspeed_opts o = {.arg = &r, .done = on_done};
	char err[200] = "";
	CHECK(hubspeed_start(r.l, r.h, "bob", &o, err, sizeof err) == NULL);
	CHECK_STR(err, "the port's speed is being found already");
	hubspeed_cancel(s);
	CHECK(strstr(buf_str(&r.events), "finding the speed stopped (context canceled); back to 9600 8N1|") != NULL);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", NULL, 0), 0);
	CHECK(hubspeed_start(r.l, r.h, "bob", &o, err, sizeof err) == NULL);
	CHECK_STR(err, "the port is not open");
	CHECK_INT(r.done, 0);
	down(&r);
}

/* Go's TestFindSpeedGivesUpOnABlockedWrite: the device takes nothing. */
TEST(blocked)
{
	struct rig r;
	REQUIRE(up(&r, B9600) == 0);
	r.deaf = true;
	struct client *c = NULL;
	CHECK_INT(hub_attach(r.h, "alice", "web", false, &c, NULL, 0), 0);
	char x[4096];
	memset(x, 'x', sizeof x);
	while (hub_write(c, x, sizeof x) > 0)
		;
	int64_t t0 = t_mono_ms();
	REQUIRE(begin(&r, 20) != NULL); /* its time: 360 ms */
	run(&r, 3000);
	CHECK(t_mono_ms() - t0 < 2000);
	CHECK_INT(r.done, 1);
	CHECK(!r.found);
	CHECK_STR(r.err, "the device does not take what is sent (flow control?): context deadline exceeded");
	CHECK_INT(r.at_done, B9600);
	struct hubspeed *again = begin(&r, 20);
	CHECK(again != NULL);
	hubspeed_cancel(again);
	hub_detach(c);
	down(&r);
}

/* Go's TestFindSpeedHoldsOthersTypingAndBoundsTap. */
TEST(typing_held_and_tap_bounded)
{
	struct rig r;
	REQUIRE(up(&r, B9600) == 0);
	struct client *c = NULL;
	CHECK_INT(hub_attach(r.h, "bob", "ssh", false, &c, NULL, 0), 0);
	r.flood = true;
	REQUIRE(begin(&r, 100) != NULL);
	struct buf got = {0};
	while (!r.done) {
		CHECK_INT(hub_write(c, "reload", 6), 6);
		run(&r, 1);
		buf_free(&got);
		take(c, &got);
	}
	CHECK(r.found);
	CHECK_INT(r.f.probes[1].bytes, HUBSPEED_TAP);
	CHECK_INT(strlen(r.f.probes[1].sample), 40);
	CHECK_INT(r.others, 0);
	CHECK_INT(r.data.len, 0);
	/* and goes out again after */
	r.flood = false;
	CHECK_INT(hub_write(c, "reload", 6), 6);
	for (int i = 0; i < 100 && r.others < 6; i++) {
		device(&r);
		loop_once(r.l, 2);
	}
	CHECK_INT(r.others, 6);
	buf_free(&got);
	hub_detach(c);
	down(&r);
}

/* Until the line is at a trial speed. */
static void to_trial(struct rig *r)
{
	for (int i = 0; i < 2000 && speed(r) == B9600; i++) {
		device(r);
		loop_once(r->l, 2);
	}
	CHECK(speed(r) != B9600);
}

TEST(canceled_half_way)
{
	struct rig r;
	REQUIRE(up(&r, B9600) == 0);
	struct hubspeed *s = begin(&r, 40);
	REQUIRE(s != NULL);
	to_trial(&r);
	hubspeed_cancel(s);
	CHECK_INT(speed(&r), B9600);
	CHECK_INT(r.done, 0);
	down(&r);
}

/* Whoever asked has gone. */
TEST(asker_gone)
{
	struct rig r;
	REQUIRE(up(&r, B2400) == 0);
	r.gone_after = 3;
	REQUIRE(begin(&r, 40) != NULL);
	run(&r, 3000);
	CHECK_INT(r.done, 1);
	CHECK_STR(r.err, "context canceled");
	CHECK_INT(r.at_done, B9600);
	CHECK_INT(r.returns, 3);
	down(&r);
}

/* The port turned off half way: its own speed back before the close, "the port is not open". */
TEST(turned_off_half_way)
{
	struct rig r;
	REQUIRE(up(&r, B9600) == 0);
	REQUIRE(begin(&r, 40) != NULL);
	to_trial(&r);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", NULL, 0), 0);
	CHECK_INT(speed(&r), B9600);
	run(&r, 3000);
	CHECK_INT(r.done, 1);
	CHECK_STR(r.err, "the port is not open");
	down(&r);
}

/* New settings half way: those are what the port gets at the end. */
TEST(configured_half_way)
{
	struct rig r;
	REQUIRE(up(&r, B115200) == 0);
	REQUIRE(begin(&r, 40) != NULL);
	to_trial(&r);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.line.baud = 38400;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", NULL, 0), 0);
	run(&r, 3000);
	CHECK(r.found);
	CHECK_INT(r.at_done, B38400);
	CHECK_INT(r.f.line.baud, 38400);
	down(&r);
}

/* The service stopping half way (hub_free). */
TEST(freed_half_way)
{
	struct rig r;
	REQUIRE(up(&r, B9600) == 0);
	REQUIRE(begin(&r, 40) != NULL);
	to_trial(&r);
	hub_free(r.h);
	r.h = NULL;
	CHECK_INT(speed(&r), B9600);
	CHECK_INT(r.done, 1);
	CHECK_STR(r.err, "context canceled");
	loop_once(r.l, 0);
	loop_free(r.l);
	tpty_close(&r.p);
	buf_free(&r.events);
	buf_free(&r.data);
}
