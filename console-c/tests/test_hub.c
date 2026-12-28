/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hub and loop: one port's session on the event loop, as console/internal/hub (contracts
 * §4), with Go's texts. The port is a pty pair (tpty.h): the hub opens the slave by a path
 * (a symbolic link in the test's directory, so that the "device" can come back as another
 * pty) and the test plays the device on the master. The loop runs on a fake clock, one
 * round at a time, except in the break test, which measures real time.
 */
#include "tpty.h"

#include "t.h"

#include <pthread.h>
#include <sys/socket.h>

#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "serial.h"

/* ---- a fake clock ---- */

struct fake {
	int64_t mono_ms;
	int64_t wall_s; /* the wall clock is mono_ms / 1000 + wall_s */
};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct fake *f = arg;
	int64_t ms = f->mono_ms + (id == CLOCK_REALTIME ? f->wall_s * 1000 : 0);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

/* ---- what the hooks were told ---- */

struct rec {
	struct buf events; /* "a|b|c" */
	struct buf data;
	int port;
};

static void rec_event(void *arg, int port, const char *text)
{
	struct rec *r = arg;
	if (r->events.len > 0)
		buf_adds(&r->events, "|");
	buf_adds(&r->events, text);
	r->port = port;
}

static void rec_data(void *arg, int port, const void *data, size_t len)
{
	struct rec *r = arg;
	buf_add(&r->data, data, len);
	r->port = port;
}

/* ---- a client's owner ---- */

struct owner {
	struct client *c;
	struct buf got; /* all it took */
	int outputs, endeds, rooms;
};

static void owner_notify(struct client *c, int what, void *arg)
{
	struct owner *o = arg;
	(void)c;
	o->outputs += !!(what & CLIENT_OUTPUT);
	o->endeds += !!(what & CLIENT_ENDED);
	o->rooms += !!(what & CLIENT_ROOM);
}

/* Take everything queued for the client. */
static void take(struct owner *o)
{
	const void *p;
	size_t n;
	while ((n = client_peek(o->c, &p)) > 0) {
		buf_add(&o->got, p, n);
		client_consumed(o->c, n);
	}
}

static const char *got(struct owner *o)
{
	take(o);
	return buf_str(&o->got);
}

/* ---- the rig: a loop, a pty and a hub on it ---- */

struct rig {
	struct fake fk;
	struct loop *l;
	struct tpty p;
	char dev[4200];
	struct hub *h;
	struct rec rec;
};

static int rig_up(struct rig *r, bool real_clock, int idle_min)
{
	memset(r, 0, sizeof *r);
	r->p.m = r->p.s = -1;
	r->fk.wall_s = 1765000000;
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(real_clock ? NULL : &clk);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL || tpty_open(&r->p) != 0)
		return -1;
	snprintf(r->dev, sizeof r->dev, "%s/ttyM0", d);
	unlink(r->dev);
	if (symlink(r->p.path, r->dev) != 0)
		return -1;
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.idle_min = idle_min;
	struct hub_hooks hooks = {.arg = &r->rec, .data = rec_data, .event = rec_event};
	r->h = hub_new(r->l, 1, r->dev, &cfg, &hooks);
	if (r->h == NULL)
		return -1;
	loop_once(r->l, 0); /* the open */
	return hub_device_fd(r->h) >= 0 ? 0 : -1;
}

static void rig_down(struct rig *r)
{
	hub_free(r->h);
	loop_free(r->l);
	tpty_close(&r->p);
	buf_free(&r->rec.events);
	buf_free(&r->rec.data);
}

static void attach(struct rig *r, struct owner *o, const char *user, const char *via,
		   bool watching)
{
	char err[128] = "";
	memset(o, 0, sizeof *o);
	CHECK_INT(hub_attach(r->h, user, via, watching, &o->c, err, sizeof err), 0);
	CHECK_STR(err, "");
	if (o->c != NULL)
		client_set_notify(o->c, owner_notify, o);
}

static void owner_free(struct owner *o)
{
	hub_detach(o->c);
	o->c = NULL;
	buf_free(&o->got);
}

/* Rounds of the loop, each waiting up to 5 ms for the pty. */
T_FN void pump(struct rig *r, int rounds)
{
	for (int i = 0; i < rounds; i++)
		loop_once(r->l, 5);
}

/* Pump until cond holds, for at most about 5 s. */
#define PUMP_UNTIL(r, cond)                                                              \
	do {                                                                             \
		for (int pu_ = 0; pu_ < 1000 && !(cond); pu_++)                          \
			loop_once((r)->l, 5);                                            \
	} while (0)

/* The device sends data, as fast as the pty takes it, the loop running between; between()
 * runs after each round (the owners that keep up). */
static void device_sends(struct rig *r, const void *data, size_t n,
			 void (*between)(void *), void *arg)
{
	const char *d = data;
	size_t off = 0;
	int idle = 0;
	while (off < n && idle < 2000) {
		ssize_t w = write(r->p.m, d + off, n - off);
		if (w > 0)
			off += (size_t)w;
		loop_once(r->l, w > 0 ? 0 : 5);
		if (between != NULL)
			between(arg);
		idle = w > 0 ? 0 : idle + 1;
	}
	CHECK_INT(off, n);
	/* what is still in the pty */
	for (int i = 0; i < 20; i++) {
		loop_once(r->l, 5);
		if (between != NULL)
			between(arg);
	}
}

/* What the device received (the master's input), waiting up to wait_ms for more. */
static size_t device_got(struct rig *r, char *out, size_t max, int wait_ms)
{
	size_t n = 0;
	for (int quiet = 0; quiet < wait_ms / 5 && n < max;) {
		ssize_t k = read(r->p.m, out + n, max - n);
		if (k > 0) {
			n += (size_t)k;
			quiet = 0;
		} else {
			loop_once(r->l, 5);
			quiet++;
		}
	}
	return n;
}

static void pattern(unsigned char *p, size_t n, size_t from)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (unsigned char)((from + i) * 7 % 251);
}

static void advance(struct rig *r, int64_t ms)
{
	r->fk.mono_ms += ms;
	loop_once(r->l, 0);
}

static bool closing(struct hub *h)
{
	struct hub_info info;
	hub_info(h, &info);
	return info.closing;
}

/* Wait for the device's close, on its thread, to be done (and the loop told). */
static void settle(struct rig *r)
{
	PUMP_UNTIL(r, !closing(r->h));
	CHECK(!closing(r->h));
}

/* The device comes back: another pty at the same path. */
static int device_back(struct rig *r)
{
	if (tpty_open(&r->p) != 0)
		return -1;
	char tmp[4300];
	snprintf(tmp, sizeof tmp, "%s.new", r->dev);
	return symlink(r->p.path, tmp) == 0 && rename(tmp, r->dev) == 0 ? 0 : -1;
}

/* ---- Go's Duration.String ---- */

TEST(go_duration_as_go)
{
	static const struct {
		int64_t ns;
		const char *want;
	} cases[] = {
		/* time_test.go's durationTests */
		{0, "0s"},
		{1, "1ns"},
		{1100, "1.1µs"},
		{2200000, "2.2ms"},
		{3300000000LL, "3.3s"},
		{4LL * 60000000000LL + 5000000000LL, "4m5s"},
		{4LL * 60000000000LL + 5001000000LL, "4m5.001s"},
		{5LL * 3600000000000LL + 6LL * 60000000000LL + 7001000000LL, "5h6m7.001s"},
		{8LL * 60000000000LL + 1, "8m0.000000001s"},
		{INT64_MAX, "2562047h47m16.854775807s"},
		{INT64_MIN, "-2562047h47m16.854775808s"},
		/* the idle times a port has */
		{60000000000LL, "1m0s"},
		{600000000000LL, "10m0s"},
		{3600000000000LL, "1h0m0s"},
		{1440LL * 60000000000LL, "24h0m0s"},
		{-1, "-1ns"},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		char out[40];
		go_duration(cases[i].ns, out);
		CHECK_STR(out, cases[i].want);
	}
}

/* ---- the loop ---- */

struct tick {
	char order[64];
	int n;
	struct loop *l;
	int64_t cancel; /* a timer the first callback cancels */
};

static void tick_a(struct loop *l, void *arg)
{
	(void)l;
	struct tick *t = arg;
	t->order[t->n++] = 'a';
	if (t->cancel) {
		loop_timer_cancel(t->l, t->cancel);
		t->cancel = 0;
	}
}

static void tick_b(struct loop *l, void *arg)
{
	(void)l;
	struct tick *t = arg;
	t->order[t->n++] = 'b';
}

static void tick_c(struct loop *l, void *arg)
{
	(void)l;
	struct tick *t = arg;
	t->order[t->n++] = 'c';
}

TEST(loop_timers_on_a_fake_clock)
{
	struct fake fk = {1000, 0};
	struct loop_clock clk = {fake_now, &fk};
	struct loop *l = loop_new(&clk);
	REQUIRE(l != NULL);
	CHECK_INT(loop_now_ms(l), 1000);
	struct tick t = {.l = l};
	CHECK(loop_timer(l, 300, false, tick_b, &t) > 0);
	CHECK(loop_timer(l, 100, true, tick_a, &t) > 0);
	int64_t c = loop_timer(l, 250, false, tick_c, &t);
	CHECK(c > 0);
	CHECK_INT(loop_timer(l, -1, false, tick_c, &t), -1);
	CHECK_INT(loop_timer(l, 0, true, tick_c, &t), -1);
	loop_once(l, 0);
	CHECK_STR(t.order, "");
	fk.mono_ms += 100;
	loop_once(l, 0);
	CHECK_STR(t.order, "a");
	loop_timer_cancel(l, c);
	fk.mono_ms += 100;
	loop_once(l, 0);
	CHECK_STR(t.order, "aa");
	fk.mono_ms += 100; /* 300: both due; at the same time, the one made first first */
	loop_once(l, 0);
	CHECK_STR(t.order, "aaba");
	fk.mono_ms += 250; /* late: each due timer once in a round, the earliest first */
	loop_once(l, 0);
	CHECK_STR(t.order, "aabaa");
	/* a callback cancels another timer due in the same round */
	int64_t b = loop_timer(l, 100, false, tick_b, &t);
	t.cancel = b;
	fk.mono_ms += 100;
	loop_once(l, 0);
	CHECK_STR(t.order, "aabaaa");
	/* 0 ms: the next round */
	CHECK(loop_timer(l, 0, false, tick_c, &t) > 0);
	loop_once(l, 0);
	CHECK_STR(t.order, "aabaaac");
	/* one that waits is made due sooner; one that is gone is not */
	int64_t d = loop_timer(l, 90, false, tick_c, &t);
	loop_timer_in(l, d, 0);
	loop_once(l, 0);
	CHECK_STR(t.order, "aabaaacc");
	loop_timer_in(l, d, 0);
	loop_once(l, 0);
	CHECK_STR(t.order, "aabaaacc");
	struct timespec ts;
	fk.wall_s = 1765000000;
	loop_wall(l, &ts);
	CHECK_INT(ts.tv_sec, 1765000000 + 1);
	loop_free(l);
}

struct fdcase {
	struct loop *l;
	int other;    /* the descriptor the first callback takes out */
	int calls[2]; /* by which */
	int fds[2];
};

static void fd_cb(struct loop *l, int fd, short revents, void *arg)
{
	struct fdcase *f = arg;
	(void)revents;
	int which = fd == f->fds[0] ? 0 : 1;
	f->calls[which]++;
	char b[16];
	(void)!read(fd, b, sizeof b);
	if (f->other >= 0) {
		loop_del_fd(l, f->other);
		f->other = -1;
	}
}

/* Timer numbers are 64 bits, and should they wrap, a number still in use is not given
 * again: cancelling the new timer leaves the old repeating one running (the recheck's,
 * a hub's reap). */
static void count_tick(struct loop *l, void *arg)
{
	(void)l;
	(*(int *)arg)++;
}

TEST(loop_timer_ids_wrap)
{
	struct fake fk = {0, 0};
	struct loop_clock clk = {fake_now, &fk};
	struct loop *l = loop_new(&clk);
	REQUIRE(l != NULL);
	int fired = 0, other = 0;
	int64_t keep = loop_timer(l, 100, true, count_tick, &fired);
	CHECK_INT(keep, 1);
	int64_t second = loop_timer(l, 100000, false, count_tick, &other);
	CHECK_INT(second, 2);
	loop_timer_cancel(l, second);
	loop_once(l, 0); /* the cancelled one is dropped */
	/* past 2^31 the numbers go on (the old int would have wrapped here) */
	loop_set_next_timer_id(l, INT32_MAX);
	int64_t big = loop_timer(l, 100000, false, count_tick, &other);
	CHECK_INT(big, (int64_t)INT32_MAX + 1);
	loop_timer_cancel(l, big);
	/* the wrap: 1 is in use (keep), so the next number after INT64_MAX is 2 */
	loop_set_next_timer_id(l, INT64_MAX - 1);
	int64_t last = loop_timer(l, 100000, false, count_tick, &other);
	CHECK_INT(last, INT64_MAX);
	int64_t wrapped = loop_timer(l, 100000, false, count_tick, &other);
	CHECK_INT(wrapped, 2);
	loop_timer_cancel(l, wrapped);
	loop_timer_cancel(l, last);
	for (int i = 0; i < 5; i++) {
		fk.mono_ms += 100;
		loop_once(l, 0);
	}
	CHECK_INT(fired, 5); /* the repeating timer lives on */
	CHECK_INT(other, 0);
	loop_free(l);
}

TEST(loop_fd_taken_out_in_a_round)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	int a[2], b[2];
	REQUIRE(pipe(a) == 0 && pipe(b) == 0);
	struct fdcase f = {.l = l, .fds = {a[0], b[0]}};
	CHECK_INT(loop_add_fd(l, a[0], POLLIN, fd_cb, &f), 0);
	CHECK_INT(loop_add_fd(l, b[0], POLLIN, fd_cb, &f), 0);
	CHECK_INT(loop_add_fd(l, b[0], POLLIN, fd_cb, &f), -1);
	CHECK_INT(errno, EEXIST);
	REQUIRE(write(a[1], "x", 1) == 1 && write(b[1], "y", 1) == 1);
	/* both ready; a's callback (a came first) takes b out: b is not called */
	f.other = b[0];
	loop_once(l, 100);
	CHECK_INT(f.calls[0], 1);
	CHECK_INT(f.calls[1], 0);
	CHECK_INT(loop_del_fd(l, b[0]), -1);
	CHECK_INT(errno, ENOENT);
	/* events 0: not reported, even a hangup */
	CHECK_INT(loop_mod_fd(l, a[0], 0), 0);
	close(a[1]);
	int before = f.calls[0];
	loop_once(l, 20);
	CHECK_INT(f.calls[0], before);
	CHECK_INT(loop_mod_fd(l, b[0], POLLIN), -1);
	loop_free(l);
	close(a[0]);
	close(b[0]);
	close(b[1]);
}

struct waker {
	struct loop *l;
	int woken;
};

static void on_wake(struct loop *l, void *arg)
{
	struct waker *w = arg;
	w->woken++;
	loop_stop(l);
}

static void *wake_thread(void *arg)
{
	struct waker *w = arg;
	usleep(20000);
	loop_wake(w->l);
	return NULL;
}

TEST(loop_woken_by_another_thread)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct waker w = {.l = l};
	CHECK_INT(loop_on_wake(l, on_wake, &w), 0);
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, wake_thread, &w) == 0);
	CHECK_INT(loop_run(l), 0); /* returns once the wake-up stopped it */
	pthread_join(th, NULL);
	CHECK_INT(w.woken, 1);
	/* wake-ups before the loop gets to them: one call */
	loop_wake(l);
	loop_wake(l);
	loop_once(l, 0);
	CHECK_INT(w.woken, 2);
	loop_once(l, 0);
	CHECK_INT(w.woken, 2);
	loop_free(l);
}

/* ---- the hub ---- */

/* Two clients get every byte the device sends, in order; what one types reaches it. */
TEST(fan_out)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	attach(&r, &b, "bob", "web", false);
	size_t n = 100000;
	unsigned char *data = malloc(n);
	REQUIRE(data != NULL);
	pattern(data, n, 0);
	device_sends(&r, data, n, NULL, NULL);
	take(&a);
	take(&b);
	CHECK_INT(a.got.len, n);
	CHECK_INT(b.got.len, n);
	CHECK(a.got.len == n && memcmp(a.got.p, data, n) == 0);
	CHECK(b.got.len == n && memcmp(b.got.p, data, n) == 0);
	CHECK(a.outputs >= 1 && b.outputs >= 1);
	CHECK_INT(r.rec.data.len, n);
	CHECK(r.rec.data.len == n && memcmp(r.rec.data.p, data, n) == 0);
	CHECK_INT(r.rec.port, 1);

	CHECK_INT(hub_write(a.c, "show run\r", 9), 9);
	char dev[64];
	CHECK_INT(device_got(&r, dev, sizeof dev, 200), 9);
	CHECK(memcmp(dev, "show run\r", 9) == 0);
	/* typing is not shown to the others: only the device echoes */
	take(&b);
	CHECK_INT(b.got.len, n);

	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_STR(info.state, "open");
	CHECK_INT(info.bytes_in, n);
	CHECK_INT(info.bytes_out, 9);
	CHECK_INT(info.last_in.tv_sec, r.fk.wall_s);
	CHECK_INT(info.attached, 2);
	CHECK_STR(hub_name(r.h), "port-01");
	owner_free(&a);
	owner_free(&b);
	free(data);
	rig_down(&r);
}

/* A client attaching late gets the last 64 KiB, then the live bytes: nothing lost or
 * doubled. */
TEST(scrollback)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	size_t n = 100000, more = 5000;
	unsigned char *data = malloc(n + more);
	REQUIRE(data != NULL);
	pattern(data, n + more, 0);
	device_sends(&r, data, n, NULL, NULL);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	const void *p;
	CHECK_INT(client_peek(a.c, &p), HUB_SCROLLBACK);
	device_sends(&r, data + n, more, NULL, NULL);
	take(&a);
	CHECK_INT(a.got.len, HUB_SCROLLBACK + more);
	CHECK(a.got.len == HUB_SCROLLBACK + more &&
	      memcmp(a.got.p, data + n - HUB_SCROLLBACK, HUB_SCROLLBACK + more) == 0);
	/* a short scrollback is given whole */
	owner_free(&a);
	free(data);
	rig_down(&r);

	REQUIRE(rig_up(&r, false, 0) == 0);
	device_sends(&r, "login: ", 7, NULL, NULL);
	attach(&r, &a, "alice", "ssh", false);
	CHECK_STR(got(&a), "login: ");
	owner_free(&a);
	rig_down(&r);
}

/* What a watching client types never reaches the device. */
TEST(watch_only)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner w, u;
	attach(&r, &w, "wendy", "ssh, watching", true);
	attach(&r, &u, "ursula", "ssh", false);
	CHECK_INT(hub_write(w.c, "reload\r", 7), 7);
	CHECK_INT(hub_write(u.c, "hi", 2), 2);
	CHECK_INT(hub_write(w.c, "reload\r", 7), 7);
	char dev[64];
	CHECK_INT(device_got(&r, dev, sizeof dev, 200), 2);
	CHECK(memcmp(dev, "hi", 2) == 0);
	device_sends(&r, "ok", 2, NULL, NULL);
	CHECK_STR(got(&w), "ok");
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h, pr), 2);
	CHECK_STR(pr[0].via, "ssh, watching");
	owner_free(&w);
	owner_free(&u);
	rig_down(&r);
}

static void keep_up(void *arg)
{
	take(arg);
}

/* Client A never takes its output; the device sends 300 KiB: A ends with the drop text,
 * B gets all of it, the hub kept reading. */
TEST(slow_reader)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	attach(&r, &b, "bob", "ssh", false);
	size_t n = 300 * 1024;
	unsigned char *data = malloc(n);
	REQUIRE(data != NULL);
	pattern(data, n, 0);
	device_sends(&r, data, n, keep_up, &b);
	CHECK_INT(client_end(a.c), CLIENT_TOO_SLOW);
	CHECK_STR(client_reason(a.c), "dropped: not reading the device's output fast enough");
	CHECK_STR(client_reason(a.c), HUB_ERR_TOO_SLOW);
	CHECK_INT(a.endeds, 1);
	/* what A was given is a start of the stream, short of the limit by less than a read */
	const void *p;
	size_t qa = client_peek(a.c, &p);
	CHECK(qa <= HUB_QUEUE_MAX && qa > HUB_QUEUE_MAX - 32768);
	CHECK(qa <= n && memcmp(p, data, qa) == 0);
	take(&b);
	CHECK_INT(b.got.len, n);
	CHECK(b.got.len == n && memcmp(b.got.p, data, n) == 0);
	CHECK_INT(client_end(b.c), CLIENT_LIVE);
	CHECK_STR(client_reason(b.c), "");
	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_INT(info.bytes_in, n);
	CHECK_INT(info.attached, 1);
	/* an ended client takes nothing more and its typing is refused */
	CHECK_INT(hub_write(a.c, "x", 1), -1);
	device_sends(&r, "more", 4, keep_up, &b);
	CHECK_INT(client_peek(a.c, &p), qa);
	/* the drop is not a leave: Go logs nothing for it */
	owner_free(&a);
	CHECK_STR(buf_str(&r.rec.events), "attached: alice (ssh)|attached: bob (ssh)");
	owner_free(&b);
	free(data);
	rig_down(&r);
}

TEST(ninth_client)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner o[HUB_MAX_CLIENTS];
	char user[16];
	for (int i = 0; i < HUB_MAX_CLIENTS; i++) {
		snprintf(user, sizeof user, "u%d", i);
		attach(&r, &o[i], user, "ssh", false);
	}
	struct client *c = NULL;
	char err[128] = "";
	CHECK_INT(hub_sessions(), HUB_MAX_CLIENTS);
	CHECK_INT(hub_attach(r.h, "ninth", "ssh", false, &c, err, sizeof err), -1);
	CHECK_INT(hub_sessions(), HUB_MAX_CLIENTS);
	CHECK_STR(err, "the port already has 8 people attached");
	CHECK(c == NULL);
	owner_free(&o[3]);
	CHECK_INT(hub_attach(r.h, "ninth", "ssh", false, &c, err, sizeof err), 0);
	CHECK_INT(client_id(c), 9);
	hub_detach(c);
	for (int i = 0; i < HUB_MAX_CLIENTS; i++)
		if (i != 3)
			owner_free(&o[i]);
	CHECK_INT(hub_sessions(), 0);
	rig_down(&r);
}

/* A notice goes to the people attached, not into the scrollback. */
TEST(notice_not_in_scrollback)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	device_sends(&r, "abc", 3, NULL, NULL);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.line.baud = 115200;
	char err[256] = "";
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK_STR(got(&a), "abc\r\n[port settings: 115200 8N1, by bob]\r\n");
	attach(&r, &b, "carol", "web", false);
	CHECK_STR(got(&b), "abc");
	CHECK_STR(buf_str(&r.rec.events),
		  "attached: alice (ssh)|port settings: 115200 8N1, by bob|attached: carol (web)");
	CHECK_STR(buf_str(&r.rec.data), "abc");
	owner_free(&a);
	owner_free(&b);
	rig_down(&r);
}

/* A line change reaches the open port without a reopen, and is told. */
TEST(configure_line)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	int fd = hub_device_fd(r.h);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.line.baud = 115200;
	char err[256] = "";
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK_INT(hub_device_fd(r.h), fd);
	struct termios t;
	REQUIRE(tcgetattr(r.p.s, &t) == 0);
	CHECK_INT(t.c_cflag & CBAUD, B115200);
	CHECK_INT(t.c_cflag & CSIZE, CS8);
	CHECK_STR(got(&a), "\r\n[port settings: 115200 8N1, by bob]\r\n");
	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_INT(info.line.baud, 115200);

	/* 7E1 RTS/CTS */
	cfg.line.data_bits = 7;
	cfg.line.parity = 'E';
	cfg.line.rtscts = true;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	REQUIRE(tcgetattr(r.p.s, &t) == 0);
	CHECK_INT(t.c_cflag & (CBAUD | PARODD | CRTSCTS), B115200 | CRTSCTS);
	/* a pty keeps CS8 and no parity: what the hub asked for (tpty.h) */
	CHECK_INT(t_tcsets.c_cflag & (CSIZE | PARENB | PARODD | CRTSCTS), CS7 | PARENB | CRTSCTS);
	CHECK_STR(got(&a), "\r\n[port settings: 115200 8N1, by bob]\r\n"
			   "\r\n[port settings: 115200 7E1 RTS/CTS, by bob]\r\n");

	/* only the idle time: nothing told; settings the ports cannot have: refused, kept */
	cfg.idle_min = 5;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	cfg.line.baud = 9601;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), -1);
	CHECK_STR(err, "speed 9601 is not one the ports have");
	hub_info(r.h, &info);
	CHECK_INT(info.line.baud, 115200);
	/* by NULL: put back, nobody told */
	portcfg_default(&cfg);
	CHECK_INT(hub_configure(r.h, &cfg, NULL, err, sizeof err), 0);
	REQUIRE(tcgetattr(r.p.s, &t) == 0);
	CHECK_INT(t.c_cflag & CBAUD, B9600);
	CHECK_STR(got(&a), "\r\n[port settings: 115200 8N1, by bob]\r\n"
			   "\r\n[port settings: 115200 7E1 RTS/CTS, by bob]\r\n");
	CHECK_INT(hub_device_fd(r.h), fd);
	owner_free(&a);
	rig_down(&r);
}

/* Turning the port off ends every session, told why; nobody may attach; on again opens it
 * with no failure told. */
TEST(turn_off)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	attach(&r, &b, "bob", "web", false);
	device_sends(&r, "x", 1, NULL, NULL);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	char err[256] = "";
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK_STR(got(&a), "x\r\n[port turned off by bob]\r\n");
	CHECK_STR(got(&b), "x\r\n[port turned off by bob]\r\n");
	CHECK_INT(client_end(a.c), CLIENT_OFF);
	CHECK_STR(client_reason(a.c), "this port is turned off");
	CHECK_INT(a.endeds, 1);
	CHECK_INT(hub_device_fd(r.h), -1);
	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_STR(info.state, "off");
	CHECK(info.off);
	CHECK_INT(info.attached, 0);
	struct client *c = NULL;
	CHECK_INT(hub_attach(r.h, "carol", "ssh", false, &c, err, sizeof err), -1);
	CHECK_STR(err, "this port is turned off");
	owner_free(&a);
	owner_free(&b);
	CHECK_STR(buf_str(&r.rec.events), "attached: alice (ssh)|attached: bob (web)|"
					  "port turned off by bob|left: alice (ssh)|left: bob (web)");
	/* turned off: a reopen is not tried */
	advance(&r, HUB_RETRY_MS);
	CHECK_INT(hub_device_fd(r.h), -1);

	/* on again: opened once the old close is done, no failure told */
	cfg.off = false;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	PUMP_UNTIL(&r, hub_device_fd(r.h) >= 0);
	CHECK(hub_device_fd(r.h) >= 0);
	hub_info(r.h, &info);
	CHECK_STR(info.state, "open");
	attach(&r, &a, "alice", "ssh", false);
	CHECK_STR(got(&a), "x");
	device_sends(&r, "y", 1, NULL, NULL);
	CHECK_STR(got(&a), "xy");
	owner_free(&a);
	CHECK(strstr(buf_str(&r.rec.events), "port error") == NULL);
	CHECK(strstr(buf_str(&r.rec.events), "reopened") == NULL);
	rig_down(&r);
}

/* The device goes away: "port error: ..." once; tries every 5 s; "port reopened" when it is
 * back. */
TEST(reopen)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	tpty_close(&r.p);
	PUMP_UNTIL(&r, hub_device_fd(r.h) < 0);
	settle(&r);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n");
	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_STR(info.state, "error: EOF");
	CHECK_INT(a.outputs, 1);

	/* not before 5 s */
	advance(&r, HUB_RETRY_MS - 1);
	hub_info(r.h, &info);
	CHECK_STR(info.state, "error: EOF");
	/* the device is not back: the open fails, told nobody */
	advance(&r, 1);
	hub_info(r.h, &info);
	CHECK(strncmp(info.state, "error: open ", 12) == 0);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n");
	advance(&r, HUB_RETRY_MS);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n");

	/* it is back (another pty at the same path) */
	REQUIRE(device_back(&r) == 0);
	advance(&r, HUB_RETRY_MS);
	CHECK(hub_device_fd(r.h) >= 0);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n\r\n[port reopened]\r\n");
	hub_info(r.h, &info);
	CHECK_STR(info.state, "open");
	device_sends(&r, "back", 4, NULL, NULL);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n\r\n[port reopened]\r\nback");
	CHECK_STR(buf_str(&r.rec.events),
		  "attached: alice (ssh)|port error: EOF|port reopened");
	owner_free(&a);
	rig_down(&r);
}

/* A port that cannot be opened at the start: told once, then reopened. */
TEST(open_fails_at_start)
{
	struct fake fk = {0, 1765000000};
	struct loop_clock clk = {fake_now, &fk};
	struct loop *l = loop_new(&clk);
	REQUIRE(l != NULL);
	const char *d = t_tmpdir();
	REQUIRE(d != NULL);
	char dev[4200], want[4400];
	snprintf(dev, sizeof dev, "%s/ttyM0", d);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.line.baud = 115200;
	struct rec rec = {0};
	struct hub_hooks hooks = {.arg = &rec, .event = rec_event};
	struct hub *h = hub_new(l, 2, dev, &cfg, &hooks);
	REQUIRE(h != NULL);
	struct hub_info info;
	hub_info(h, &info);
	CHECK_STR(info.state, "not open yet");
	CHECK_STR(hub_name(h), "port-02");
	loop_once(l, 0);
	snprintf(want, sizeof want, "error: open %s: no such file or directory", dev);
	hub_info(h, &info);
	CHECK_STR(info.state, want);
	snprintf(want, sizeof want, "port error: open %s: no such file or directory", dev);
	CHECK_STR(buf_str(&rec.events), want);
	CHECK_INT(rec.port, 2);
	fk.mono_ms += HUB_RETRY_MS;
	loop_once(l, 0);
	CHECK_STR(buf_str(&rec.events), want);
	/* a file that is not a tty: the settings fail as Go's ("settings ...: ...") */
	int f = open(dev, O_CREAT | O_WRONLY, 0600);
	REQUIRE(f >= 0);
	close(f);
	fk.mono_ms += HUB_RETRY_MS;
	loop_once(l, 0);
	snprintf(want, sizeof want, "error: %s: reading the line settings: inappropriate ioctl for device",
		 dev);
	hub_info(h, &info);
	CHECK_STR(info.state, want);
	char brk[64] = "";
	CHECK_INT(hub_break(h, brk, sizeof brk), -1);
	CHECK_STR(brk, "the port is not open");
	hub_free(h);
	loop_free(l);
	buf_free(&rec.events);
}

/* The port's idle time (1 minute here) ends the sessions nobody typed in, checked every
 * 15 s. */
TEST(idle)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1) == 0);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	attach(&r, &b, "bob", "ssh", false);
	advance(&r, 15000);
	advance(&r, 15000);
	CHECK_INT(hub_write(b.c, "x", 1), 1); /* bob types at 30 s */
	advance(&r, 15000);
	CHECK_INT(client_end(a.c), CLIENT_LIVE);
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h, pr), 2);
	CHECK_INT(pr[0].idle_s, 45);
	CHECK_INT(pr[1].idle_s, 15);
	advance(&r, 15000); /* 60 s */
	CHECK_INT(client_end(a.c), CLIENT_IDLE);
	CHECK_STR(client_reason(a.c), "disconnected: idle");
	CHECK_STR(got(&a), "\r\n[disconnected: no typing for 1m0s]\r\n");
	CHECK_INT(client_end(b.c), CLIENT_LIVE);
	advance(&r, 15000);
	CHECK_INT(client_end(b.c), CLIENT_LIVE);
	advance(&r, 15000); /* bob: 60 s since the last key */
	CHECK_INT(client_end(b.c), CLIENT_IDLE);
	CHECK_STR(got(&b), "\r\n[disconnected: no typing for 1m0s]\r\n");
	CHECK_STR(buf_str(&r.rec.events),
		  "attached: alice (ssh)|attached: bob (ssh)|idle: alice (ssh), no typing for "
		  "1m0s|idle: bob (ssh), no typing for 1m0s");
	owner_free(&a);
	owner_free(&b);
	/* no idle time: never */
	struct portcfg cfg;
	portcfg_default(&cfg);
	char err[64];
	CHECK_INT(hub_configure(r.h, &cfg, "admin", err, sizeof err), 0);
	attach(&r, &a, "alice", "ssh", false);
	for (int i = 0; i < 10; i++)
		advance(&r, 15000);
	CHECK_INT(client_end(a.c), CLIENT_LIVE);
	/* set while attached: applies at once, from the last typing */
	cfg.idle_min = 2;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", err, sizeof err), 0);
	advance(&r, 15000);
	CHECK_INT(client_end(a.c), CLIENT_IDLE);
	CHECK_STR(got(&a), "\r\n[disconnected: no typing for 2m0s]\r\n");
	owner_free(&a);
	rig_down(&r);
}

/* Disconnect and the list of who is on. */
TEST(disconnect_and_list)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	advance(&r, 2000);
	attach(&r, &b, "bob", "web", false);
	advance(&r, 30000);
	CHECK_INT(hub_write(b.c, "x", 1), 1);
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h, pr), 2);
	CHECK_INT(pr[0].id, 1);
	CHECK_STR(pr[0].user, "alice");
	CHECK_STR(pr[0].via, "ssh");
	CHECK_INT(pr[0].since, r.fk.wall_s);
	CHECK_INT(pr[0].idle_s, 32);
	CHECK_INT(pr[1].id, 2);
	CHECK_STR(pr[1].user, "bob");
	CHECK_STR(pr[1].via, "web");
	CHECK_INT(pr[1].since, r.fk.wall_s + 2);
	CHECK_INT(pr[1].idle_s, 0);
	CHECK_INT(client_id(b.c), 2);

	CHECK_INT(hub_disconnect(r.h, 1, "admin"), 0);
	CHECK_INT(client_end(a.c), CLIENT_DISCONNECTED);
	CHECK_STR(client_reason(a.c), "disconnected");
	CHECK_STR(got(&a), "\r\n[disconnected by admin]\r\n");
	CHECK_INT(a.endeds, 1);
	CHECK_INT(hub_list(r.h, pr), 1);
	CHECK_STR(pr[0].user, "bob");
	CHECK_INT(hub_disconnect(r.h, 1, "admin"), -1);
	CHECK_INT(hub_disconnect(r.h, 99, "admin"), -1);
	owner_free(&a);
	owner_free(&b);
	CHECK_STR(buf_str(&r.rec.events), "attached: alice (ssh)|attached: bob (web)|"
					  "disconnected: alice (ssh), by admin|left: bob (web)");
	rig_down(&r);
}

/* Typing the device does not take waits in the hub, up to HUB_DEVQ_MAX; then hub_write
 * says 0, and CLIENT_ROOM comes when the device has taken it. Nothing is lost or
 * reordered. */
TEST(device_room)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	enum { CHUNK = 1000, MAXSENT = 4 << 20 };
	unsigned char *sent = malloc(MAXSENT);
	REQUIRE(sent != NULL);
	pattern(sent, MAXSENT, 0);
	size_t n = 0;
	long w = 1;
	while (n + CHUNK <= MAXSENT && (w = hub_write(a.c, sent + n, CHUNK)) == CHUNK) {
		n += CHUNK;
		loop_once(r.l, 0);
	}
	CHECK_INT(w, 0);
	CHECK_INT(a.rooms, 0);
	/* the device reads */
	char *dev = malloc(MAXSENT);
	REQUIRE(dev != NULL);
	size_t k = device_got(&r, dev, MAXSENT, 300);
	CHECK_INT(k, n);
	CHECK(k == n && memcmp(dev, sent, n) == 0);
	CHECK_INT(a.rooms, 1);
	CHECK_INT(hub_write(a.c, sent + n, CHUNK), CHUNK);
	CHECK_INT(device_got(&r, dev, MAXSENT, 200), CHUNK);
	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_INT(info.bytes_out, n + CHUNK);
	owner_free(&a);
	free(sent);
	free(dev);
	rig_down(&r);
}

/* The port not open: typing is ignored (taken), and counts as typing. */
TEST(write_while_not_open)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	tpty_close(&r.p);
	PUMP_UNTIL(&r, hub_device_fd(r.h) < 0);
	advance(&r, 15000);
	advance(&r, 15000);
	advance(&r, 15000);
	CHECK_INT(hub_write(a.c, "x", 1), 1);
	advance(&r, 15000);
	CHECK_INT(client_end(a.c), CLIENT_LIVE);
	owner_free(&a);
	rig_down(&r);
}

static void keep_up_break(void *arg)
{
	take(arg);
}

/* A break: TIOCSBRK, then TIOCCBRK 300 ms later from a loop timer; the loop goes on
 * meanwhile (the device's bytes arrive), and typing waits for the break to end. */
TEST(break)
{
	struct rig r;
	REQUIRE(rig_up(&r, true, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	int fd = hub_device_fd(r.h);
	int from = t_nioctls;
	char err[128] = "";
	int64_t t0 = t_mono_ms();
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	int on = t_find_ioctl(fd, TIOCSBRK, from);
	CHECK(on >= 0);
	CHECK_INT(t_find_ioctl(fd, TIOCCBRK, from), -1);
	CHECK_INT(hub_write(a.c, "after", 5), 5);
	device_sends(&r, "during", 6, keep_up_break, &a);
	CHECK_STR(buf_str(&a.got), "during");
	int off = t_find_ioctl(fd, TIOCCBRK, from);
	if (t_mono_ms() - t0 < SERIAL_BREAK_MS - 20) {
		CHECK_INT(off, -1);
		char dev[16];
		ssize_t k = read(r.p.m, dev, sizeof dev);
		CHECK_INT(k, -1); /* the typing waits */
	}
	PUMP_UNTIL(&r, t_find_ioctl(fd, TIOCCBRK, from) >= 0);
	off = t_find_ioctl(fd, TIOCCBRK, from);
	REQUIRE(on >= 0 && off > on);
	int64_t held = t_ioctls[off].at_ms - t_ioctls[on].at_ms;
	CHECK(held >= SERIAL_BREAK_MS);
	CHECK(held < SERIAL_BREAK_MS + 1500); /* qemu-user is slow, not that slow */
	char dev[16];
	CHECK_INT(device_got(&r, dev, sizeof dev, 300), 5);
	CHECK(memcmp(dev, "after", 5) == 0);
	if (t_break_faked)
		printf("break: the kernel here (qemu-user) has no TIOCSBRK/TIOCCBRK on a pty; "
		       "answered 0 as Linux does\n");
	owner_free(&a);
	rig_down(&r);
}

/* ---- review fixes: notify functions, the close on a thread, edges ---- */

/* An owner that detaches its own client when told (its socket said EPIPE, say). */
struct quitter {
	struct owner o;
	int on; /* the notifications to detach on */
};

static void quitter_notify(struct client *c, int what, void *arg)
{
	struct quitter *q = arg;
	owner_notify(c, what, &q->o);
	if (what & q->on) {
		q->on = 0;
		hub_detach(c);
		q->o.c = NULL;
	}
}

static void quitter_attach(struct rig *r, struct quitter *q, const char *user)
{
	attach(r, &q->o, user, "ssh", false);
	q->on = 0;
	if (q->o.c != NULL)
		client_set_notify(q->o.c, quitter_notify, q);
}

/* B detaches itself on CLIENT_OUTPUT: A and C get the bytes all the same. */
TEST(notify_detach_self_on_output)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, c;
	struct quitter b;
	attach(&r, &a, "alice", "ssh", false);
	quitter_attach(&r, &b, "bob");
	attach(&r, &c, "carol", "ssh", false);
	b.on = CLIENT_OUTPUT;
	device_sends(&r, "hello", 5, NULL, NULL);
	CHECK(b.o.c == NULL);
	CHECK_STR(got(&a), "hello");
	CHECK_STR(got(&c), "hello");
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h, pr), 2);
	CHECK_INT(hub_sessions(), 2);
	CHECK_STR(pr[0].user, "alice");
	CHECK_STR(pr[1].user, "carol");
	device_sends(&r, "!", 1, NULL, NULL);
	CHECK_STR(got(&a), "hello!");
	CHECK_STR(got(&c), "hello!");
	CHECK_STR(buf_str(&r.rec.events), "attached: alice (ssh)|attached: bob (ssh)|"
					  "attached: carol (ssh)|left: bob (ssh)");
	owner_free(&a);
	owner_free(&c);
	buf_free(&b.o.got);
	rig_down(&r);
}

/* The same in a delivery that drops an earlier client as too slow. */
TEST(notify_detach_self_after_a_drop)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, c;
	struct quitter b;
	attach(&r, &a, "alice", "ssh", false);
	unsigned char *data = malloc(HUB_QUEUE_MAX);
	REQUIRE(data != NULL);
	pattern(data, HUB_QUEUE_MAX, 0);
	device_sends(&r, data, HUB_QUEUE_MAX - 10, NULL, NULL); /* alice nearly full */
	quitter_attach(&r, &b, "bob");
	attach(&r, &c, "carol", "ssh", false);
	take(&b.o);
	take(&c);
	b.on = CLIENT_OUTPUT;
	device_sends(&r, data, 100, NULL, NULL); /* drops alice; bob detaches */
	CHECK_INT(client_end(a.c), CLIENT_TOO_SLOW);
	CHECK(b.o.c == NULL);
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h, pr), 1);
	CHECK_STR(pr[0].user, "carol");
	take(&c);
	CHECK_INT(c.got.len, HUB_SCROLLBACK + 100);
	owner_free(&a);
	owner_free(&c);
	buf_free(&b.o.got);
	free(data);
	rig_down(&r);
}

/* Detaching itself on CLIENT_ENDED is safe: turned off, disconnected, idle, freed hub. */
TEST(notify_detach_self_on_ended)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 1) == 0);
	struct quitter a, b, c, d;
	quitter_attach(&r, &a, "alice");
	quitter_attach(&r, &b, "bob");
	a.on = b.on = CLIENT_ENDED;
	CHECK_INT(hub_disconnect(r.h, client_id(a.o.c), "admin"), 0);
	CHECK(a.o.c == NULL);
	CHECK_INT(a.o.endeds, 1);
	advance(&r, 60000); /* bob idle */
	CHECK(b.o.c == NULL);
	quitter_attach(&r, &c, "carol");
	quitter_attach(&r, &d, "dave");
	c.on = d.on = CLIENT_ENDED;
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	char err[64];
	CHECK_INT(hub_configure(r.h, &cfg, "admin", err, sizeof err), 0);
	CHECK(c.o.c == NULL && d.o.c == NULL);
	CHECK_INT(c.o.endeds + d.o.endeds, 2);
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h, pr), 0);
	cfg.off = false;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", err, sizeof err), 0);
	/* hub_free: the clients still attached are told; one detaches itself, the other is
	 * left to its owner, as every ended client */
	struct quitter e, f;
	quitter_attach(&r, &e, "erin");
	quitter_attach(&r, &f, "frank");
	e.on = CLIENT_ENDED;
	hub_free(r.h);
	r.h = NULL;
	CHECK(e.o.c == NULL);
	CHECK_INT(e.o.endeds, 1);
	CHECK_INT(f.o.endeds, 1);
	REQUIRE(f.o.c != NULL);
	CHECK_INT(client_end(f.o.c), CLIENT_CLOSED);
	CHECK_INT(hub_sessions(), 1);
	hub_detach(f.o.c); /* frank's owner frees it */
	CHECK_INT(hub_sessions(), 0);
	f.o.c = NULL;
	struct quitter *all[] = {&a, &b, &c, &d, &e, &f};
	for (size_t i = 0; i < sizeof all / sizeof all[0]; i++)
		buf_free(&all[i]->o.got);
	rig_down(&r);
}

/* What hub_free tells: CLIENT_CLOSED, Go's "detached". */
static void closed_notify(struct client *c, int what, void *arg)
{
	(void)what;
	int *seen = arg;
	*seen = client_end(c) == CLIENT_CLOSED && strcmp(client_reason(c), "detached") == 0;
}

TEST(hub_free_ends_the_clients)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a, b;
	attach(&r, &a, "alice", "ssh", false);
	attach(&r, &b, "bob", "ssh", false);
	device_sends(&r, "queued", 6, NULL, NULL);
	int seen = 0;
	client_set_notify(a.c, closed_notify, &seen);
	hub_free(r.h);
	r.h = NULL;
	CHECK_INT(seen, 1);
	CHECK_INT(hub_sessions(), 2); /* until their owners free them */
	CHECK_INT(b.endeds, 1);
	/* the ended clients are their owners': what was queued is still there to take, after
	 * the hub is gone, and the owners free them */
	CHECK_INT(client_end(a.c), CLIENT_CLOSED);
	CHECK_STR(client_reason(b.c), "detached");
	CHECK_STR(got(&a), "queued");
	CHECK_STR(got(&b), "queued");
	CHECK_INT(hub_write(a.c, "x", 1), -1);
	owner_free(&a);
	owner_free(&b);
	CHECK_INT(hub_sessions(), 0);
	rig_down(&r);
}

/* Misuse from a notify function aborts. */
static int misuse_kind;
static struct client *misuse_other;
static struct rig *misuse_rig;

static void misuse_notify(struct client *c, int what, void *arg)
{
	(void)what;
	(void)arg;
	struct client *n = NULL;
	char err[64];
	switch (misuse_kind) {
	case 0: hub_attach(misuse_rig->h, "eve", "ssh", false, &n, err, sizeof err); break;
	case 1: hub_detach(misuse_other); break;
	case 2: hub_write(c, "x", 1); break;
	case 3: hub_disconnect(misuse_rig->h, client_id(misuse_other), "eve"); break;
	}
}

/* Run misuse kind in a child: whether it died of SIGABRT. */
static int misuse_aborts(int kind)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		struct rig r;
		if (rig_up(&r, false, 0) != 0)
			_exit(2);
		struct owner a, b;
		attach(&r, &a, "alice", "ssh", false);
		attach(&r, &b, "bob", "ssh", false);
		misuse_kind = kind;
		misuse_other = b.c;
		misuse_rig = &r;
		client_set_notify(a.c, misuse_notify, NULL);
		int fd = open("/dev/null", O_WRONLY);
		dup2(fd, 2); /* the abort's message */
		device_sends(&r, "x", 1, NULL, NULL);
		_exit(0);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	return WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT;
}

/* hub_free of the client's own hub from a CLIENT_ROOM notification aborts (R18): the hub
 * is in the middle of telling its clients. */
static void room_free_notify(struct client *c, int what, void *arg)
{
	(void)c;
	if (what & CLIENT_ROOM)
		hub_free(((struct rig *)arg)->h);
}

static int room_free_aborts(void)
{
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		struct rig r;
		if (rig_up(&r, false, 0) != 0)
			_exit(2);
		struct owner a;
		attach(&r, &a, "alice", "ssh", false);
		client_set_notify(a.c, room_free_notify, &r);
		unsigned char chunk[1000];
		memset(chunk, 'r', sizeof chunk);
		for (int i = 0; i < 100000 && hub_write(a.c, chunk, sizeof chunk) > 0; i++)
			loop_once(r.l, 0);
		int fd = open("/dev/null", O_WRONLY);
		dup2(fd, 2); /* the abort's message */
		char dev[65536];
		device_got(&r, dev, sizeof dev, 300); /* the device reads: CLIENT_ROOM */
		_exit(0);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	return WIFSIGNALED(st) && WTERMSIG(st) == SIGABRT;
}

TEST(notify_misuse_aborts)
{
	CHECK(room_free_aborts()); /* hub_free from CLIENT_ROOM */
	CHECK(misuse_aborts(0)); /* hub_attach */
	CHECK(misuse_aborts(1)); /* hub_detach of another client */
	CHECK(misuse_aborts(2)); /* hub_write */
	CHECK(misuse_aborts(3)); /* hub_disconnect */
}

/* CLIENT_ROOM comes from a timer: the owner may write there. */
struct writer {
	struct owner o;
	const unsigned char *rest;
	size_t left, chunk;
};

static void writer_notify(struct client *c, int what, void *arg)
{
	struct writer *w = arg;
	owner_notify(c, what, &w->o);
	while ((what & CLIENT_ROOM) && w->left > 0) {
		size_t n = w->left < w->chunk ? w->left : w->chunk;
		long k = hub_write(c, w->rest, n);
		if (k <= 0)
			break;
		w->rest += n;
		w->left -= n;
	}
}

TEST(room_lets_the_owner_write)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct writer w = {.chunk = 1000};
	attach(&r, &w.o, "alice", "ssh", false);
	client_set_notify(w.o.c, writer_notify, &w);
	enum { MAXSENT = 4 << 20 };
	unsigned char *sent = malloc(MAXSENT);
	char *dev = malloc(MAXSENT);
	REQUIRE(sent != NULL && dev != NULL);
	pattern(sent, MAXSENT, 0);
	size_t n = 0;
	while (n + 1000 <= MAXSENT / 2 && hub_write(w.o.c, sent + n, 1000) == 1000) {
		n += 1000;
		loop_once(r.l, 0);
	}
	REQUIRE(n + 1000 <= MAXSENT / 2);
	w.rest = sent + n;
	w.left = 20000; /* written from the CLIENT_ROOM notifications */
	size_t k = device_got(&r, dev, MAXSENT, 300);
	CHECK_INT(w.left, 0);
	CHECK(w.o.rooms >= 1);
	CHECK_INT(k, n + 20000);
	CHECK(k == n + 20000 && memcmp(dev, sent, k) == 0);
	owner_free(&w.o);
	free(sent);
	free(dev);
	rig_down(&r);
}

/* The break on the fake clock: held 300 ms to the millisecond. */
TEST(break_on_the_fake_clock)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	int fd = hub_device_fd(r.h);
	int from = t_nioctls;
	char err[64];
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	CHECK(t_find_ioctl(fd, TIOCSBRK, from) >= 0);
	advance(&r, 299);
	CHECK_INT(t_find_ioctl(fd, TIOCCBRK, from), -1);
	advance(&r, 1);
	CHECK(t_find_ioctl(fd, TIOCCBRK, from) >= 0);
	/* a break asked for during one lasts 300 ms from then */
	from = t_nioctls;
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	advance(&r, 200);
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	advance(&r, 299);
	CHECK_INT(t_find_ioctl(fd, TIOCCBRK, from), -1);
	advance(&r, 1);
	CHECK(t_find_ioctl(fd, TIOCCBRK, from) >= 0);
	CHECK_INT(t_find_ioctl(fd, TIOCSBRK, t_find_ioctl(fd, TIOCSBRK, from) + 1), -1);
	rig_down(&r);
}

/* DTR dropped: a second, typing waits meanwhile; asked for during one, a second from then. */
TEST(dtr_on_the_fake_clock)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	int fd = hub_device_fd(r.h);
	int from = t_nioctls;
	char err[64], dev[16];
	CHECK_INT(hub_dtr(r.h, NULL, err, sizeof err), 0);
	CHECK(t_find_ioctl(fd, TIOCMBIC, from) >= 0);
	CHECK(hub_signalling(r.h));
	CHECK_INT(hub_write(a.c, "later", 5), 5);
	advance(&r, 900);
	CHECK_INT(hub_dtr(r.h, NULL, err, sizeof err), 0);
	advance(&r, 999);
	CHECK_INT(t_find_ioctl(fd, TIOCMBIS, from), -1);
	CHECK_INT(read(r.p.m, dev, sizeof dev), -1);
	advance(&r, 1);
	CHECK(t_find_ioctl(fd, TIOCMBIS, from) >= 0);
	CHECK(!hub_signalling(r.h));
	CHECK_INT(t_find_ioctl(fd, TIOCMBIC, t_find_ioctl(fd, TIOCMBIC, from) + 1), -1);
	for (int i = 0; i < 5; i++)
		advance(&r, 0);
	CHECK_INT(read(r.p.m, dev, sizeof dev), 5);
	/* a break that ends while DTR is down does not let typing out */
	CHECK_INT(hub_dtr(r.h, NULL, err, sizeof err), 0);
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	CHECK_INT(hub_write(a.c, "x", 1), 1);
	advance(&r, 500);
	CHECK_INT(read(r.p.m, dev, sizeof dev), -1);
	/* turned off meanwhile: nothing after */
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	settle(&r);
	from = t_nioctls;
	advance(&r, 2000);
	CHECK_INT(t_find_ioctl(fd, TIOCMBIS, from), -1);
	CHECK_INT(hub_dtr(r.h, NULL, err, sizeof err), -1);
	CHECK_STR(err, HUB_ERR_NOT_OPEN);
	owner_free(&a);
	rig_down(&r);
}

/* SysRq: after what was typed before it has gone, and nothing between the break and the
 * letter, whoever types. */
TEST(sysrq)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	int fd = hub_device_fd(r.h);
	int from = t_nioctls;
	char err[64], dev[16];
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	CHECK_INT(hub_write(a.c, "before", 6), 6);
	CHECK_INT(hub_sysrq(r.h, 'h', NULL, err, sizeof err), 1); /* a break is on */
	advance(&r, 300);
	for (int i = 0; i < 5; i++)
		advance(&r, 0);
	CHECK_INT(read(r.p.m, dev, sizeof dev), 6);
	atomic_store(&t_lsr, 1); /* the UART still sends */
	CHECK_INT(hub_sysrq(r.h, 'h', NULL, err, sizeof err), 1);
	atomic_store(&t_lsr, 2);
	from = t_nioctls;
	CHECK_INT(hub_sysrq(r.h, 'h', NULL, err, sizeof err), 0);
	atomic_store(&t_lsr, 0);
	CHECK(t_find_ioctl(fd, TIOCSBRK, from) >= 0);
	CHECK_INT(hub_write(a.c, "typed", 5), 5);
	advance(&r, 299);
	CHECK_INT(read(r.p.m, dev, sizeof dev), -1);
	advance(&r, 1);
	for (int i = 0; i < 5; i++)
		advance(&r, 0);
	CHECK_INT(read(r.p.m, dev, sizeof dev), 6);
	CHECK(memcmp(dev, "htyped", 6) == 0);
	owner_free(&a);
	rig_down(&r);
}

/* Turned off during a break: the break is cleared, then the port closed; nothing after. */
TEST(break_during_turn_off)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	int fd = hub_device_fd(r.h);
	int from = t_nioctls;
	char err[64];
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	settle(&r);
	int on = t_find_ioctl(fd, TIOCSBRK, from), off = t_find_ioctl(fd, TIOCCBRK, from);
	int closed = t_find_ioctl(fd, T_CLOSE, from);
	CHECK(on >= 0 && off > on && closed > off);
	int n = t_nioctls;
	advance(&r, 400);
	for (int i = n; i < t_nioctls; i++)
		CHECK(t_ioctls[i].req != TIOCCBRK);
	rig_down(&r);
}

/* Settings given while the port is failed, or off, reach it when it opens again. */
TEST(configure_while_failed)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	tpty_close(&r.p);
	PUMP_UNTIL(&r, hub_device_fd(r.h) < 0);
	settle(&r);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.line.baud = 115200;
	char err[64];
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n\r\n[port settings: 115200 8N1, by bob]\r\n");
	/* back: the reopen gives it the new line */
	REQUIRE(device_back(&r) == 0);
	advance(&r, HUB_RETRY_MS);
	REQUIRE(hub_device_fd(r.h) >= 0);
	struct termios t;
	REQUIRE(tcgetattr(r.p.s, &t) == 0);
	CHECK_INT(t.c_cflag & CBAUD, B115200);
	CHECK_STR(got(&a), "\r\n[port error: EOF]\r\n\r\n[port settings: 115200 8N1, by bob]\r\n"
			   "\r\n[port reopened]\r\n");

	/* failed again, then turned off: no reopen while off */
	tpty_close(&r.p);
	PUMP_UNTIL(&r, hub_device_fd(r.h) < 0);
	settle(&r);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK_INT(client_end(a.c), CLIENT_OFF);
	REQUIRE(device_back(&r) == 0);
	advance(&r, HUB_RETRY_MS);
	advance(&r, HUB_RETRY_MS);
	CHECK_INT(hub_device_fd(r.h), -1);
	struct hub_info info;
	hub_info(r.h, &info);
	CHECK_STR(info.state, "off");
	/* on: opened with its line, the failure's recovery told (as Go) */
	cfg.off = false;
	cfg.line.baud = 57600;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	PUMP_UNTIL(&r, hub_device_fd(r.h) >= 0);
	REQUIRE(tcgetattr(r.p.s, &t) == 0);
	CHECK_INT(t.c_cflag & CBAUD, B57600);
	CHECK_STR(buf_str(&r.rec.events),
		  "attached: alice (ssh)|port error: EOF|port settings: 115200 8N1, by bob|"
		  "port reopened|port error: EOF|port turned off by bob|left: alice (ssh)|"
		  "port settings: 57600 8N1, by bob|port reopened");
	owner_free(&a);
	rig_down(&r);
}

/* Exactly HUB_QUEUE_MAX waiting is kept; one byte more drops the client. */
TEST(queue_limit_exact)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	unsigned char *data = malloc(HUB_QUEUE_MAX);
	REQUIRE(data != NULL);
	pattern(data, HUB_QUEUE_MAX, 0);
	device_sends(&r, data, HUB_SCROLLBACK, NULL, NULL);
	struct owner a;
	attach(&r, &a, "alice", "ssh", false);
	const void *p;
	CHECK_INT(client_peek(a.c, &p), HUB_SCROLLBACK);
	device_sends(&r, data, HUB_QUEUE_MAX - HUB_SCROLLBACK, NULL, NULL);
	CHECK_INT(client_peek(a.c, &p), HUB_QUEUE_MAX);
	CHECK_INT(client_end(a.c), CLIENT_LIVE);
	device_sends(&r, "z", 1, NULL, NULL);
	CHECK_INT(client_end(a.c), CLIENT_TOO_SLOW);
	CHECK_INT(client_peek(a.c, &p), HUB_QUEUE_MAX);
	owner_free(&a);
	free(data);
	rig_down(&r);
}

/* A close that waits (a serial port draining against flow control) does not stop the
 * loop: another port's bytes arrive meanwhile; the port is opened again only after it. */
TEST(close_does_not_stop_the_loop)
{
	struct rig r;
	REQUIRE(rig_up(&r, false, 0) == 0);
	struct tpty p2;
	REQUIRE(tpty_open(&p2) == 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub *h2 = hub_new(r.l, 2, p2.path, &cfg, NULL);
	REQUIRE(h2 != NULL);
	loop_once(r.l, 0);
	REQUIRE(hub_device_fd(h2) >= 0);
	char err[64];
	struct client *c2 = NULL;
	REQUIRE(hub_attach(h2, "bob", "ssh", false, &c2, err, sizeof err) == 0);

	t_slow_close_ms = 1500;
	atomic_store(&t_slow_close_done, 0);
	atomic_store(&t_slow_close_fd, hub_device_fd(r.h));
	int64_t t0 = t_mono_ms();
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", err, sizeof err), 0);
	CHECK(t_mono_ms() - t0 < 500); /* not waited for */
	cfg.off = false;
	CHECK_INT(hub_configure(r.h, &cfg, "admin", err, sizeof err), 0);
	CHECK(write(p2.m, "port 2", 6) == 6);
	const void *d;
	for (int i = 0; i < 200 && client_peek(c2, &d) < 6; i++)
		loop_once(r.l, 5);
	CHECK_INT(client_peek(c2, &d), 6);
	CHECK(memcmp(d, "port 2", 6) == 0);
	CHECK(t_mono_ms() - t0 < 1000);
	CHECK_INT(atomic_load(&t_slow_close_done), 0);
	CHECK_INT(hub_device_fd(r.h), -1); /* port 1 waits for its close */
	CHECK(closing(r.h));
	PUMP_UNTIL(&r, hub_device_fd(r.h) >= 0);
	CHECK(hub_device_fd(r.h) >= 0);
	CHECK_INT(atomic_load(&t_slow_close_done), 1);
	CHECK(t_mono_ms() - t0 >= 1500);
	hub_detach(c2);
	hub_free(h2);
	tpty_close(&p2);
	rig_down(&r);
}

/* ---- on demand: whoever attaches while the ended device is still ending ---- */

struct dev {
	int opens, fd[2]; /* the hub's end, ours */
	bool ended;
};

static int dev_open(void *arg, char *err, size_t errlen)
{
	struct dev *d = arg;
	(void)err;
	(void)errlen;
	d->opens++;
	return socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, d->fd) == 0 ? d->fd[0] : -1;
}

static void dev_close(void *arg, int fd, bool ended)
{
	struct dev *d = arg;
	d->ended = ended;
	close(fd);
}

TEST(demand_attach_while_ending)
{
	for (int stays = 1; stays >= 0; stays--) {
		struct fake fk = {.wall_s = 1765000000};
		struct loop_clock clk = {fake_now, &fk};
		struct loop *l = loop_new(&clk);
		struct dev d = {0};
		struct hub_device device = {.arg = &d, .open = dev_open, .close = dev_close};
		struct owner a = {0}, b = {0};
		char err[200];
		struct hub *h = hub_new_demand(l, 101, "system-101", &device, 60000, 5000, NULL);
		CHECK(h != NULL);
		CHECK_INT(hub_attach(h, "alice", "web", false, &a.c, err, sizeof err), 0);
		loop_once(l, 0);
		CHECK_INT(d.opens, 1);
		close(d.fd[1]); /* the client goes */
		loop_once(l, 0);
		CHECK(d.ended);
		/* bob comes while the owner still waits for it to be gone */
		CHECK_INT(hub_attach(h, "bob", "ssh", false, &b.c, err, sizeof err), 0);
		loop_once(l, 0);
		CHECK_INT(d.opens, 1);
		if (!stays)
			hub_detach(b.c);
		hub_device_ended(h, "connection closed");
		loop_once(l, 0);
		CHECK_INT(d.opens, 1); /* never sooner than the rest */
		fk.mono_ms += 5001;
		loop_once(l, 0);
		loop_once(l, 0);
		/* a new one for bob, with nothing typed; none for alice, who only stayed */
		CHECK_INT(d.opens, stays ? 2 : 1);
		if (stays) {
			CHECK_STR(hub_wanted_by(h), "bob (ssh)");
			close(d.fd[1]);
		}
		if (stays)
			hub_detach(b.c);
		hub_detach(a.c);
		hub_free(h);
		loop_free(l);
		buf_free(&a.got);
		buf_free(&b.got);
	}
}

/* Somebody types: the hooks hear of it before the device gets it; a watching session does not. */
struct typing {
	struct tpty *p;
	int told, early;
};

static void on_typed(void *arg, int port, const void *data, size_t len)
{
	struct typing *t = arg;
	struct pollfd pf = {.fd = t->p->m, .events = POLLIN};
	CHECK_INT(port, 1);
	CHECK(len == 1 && memcmp(data, "x", 1) == 0);
	t->told++;
	t->early += poll(&pf, 1, 0) == 0;
}

TEST(typed_is_told_first)
{
	struct rig r;
	CHECK_INT(rig_up(&r, false, 0), 0);
	struct typing t = {.p = &r.p};
	struct hub_hooks hooks = {.arg = &t, .typed = on_typed};
	hub_set_hooks(r.h, &hooks);
	struct owner a, w;
	attach(&r, &a, "alice", "web", false);
	attach(&r, &w, "wendy", "web", true);
	CHECK_INT(hub_write(w.c, "x", 1), 1);
	CHECK_INT(t.told, 0);
	CHECK_INT(hub_write(a.c, "x", 1), 1);
	CHECK_INT(t.told, 1);
	CHECK_INT(t.early, 1);
	hub_set_hooks(r.h, NULL);
	hub_detach(a.c);
	hub_detach(w.c);
	rig_down(&r);
}

/* ---- positions (Go's hub/span_test.go) ---- */

static uint64_t piece_at[8];
static int pieces;
static void on_piece(void *arg, int port, const void *data, size_t len)
{
	const struct rig *r = arg;
	(void)port;
	(void)data;
	(void)len;
	if (pieces < 8)
		piece_at[pieces++] = hub_pos(r->h);
}

static void sends(struct rig *r, const char *s, size_t n)
{
	uint64_t to = hub_pos(r->h) + n;
	struct buf b = {0};
	while (b.len < n)
		buf_adds(&b, s);
	for (size_t at = 0; at < n;) {
		ssize_t w = write(r->p.m, b.p + at, n - at);
		if (w > 0)
			at += (size_t)w;
		loop_once(r->l, 1);
	}
	buf_free(&b);
	for (int i = 0; i < 5000 && hub_pos(r->h) < to; i++)
		loop_once(r->l, 1);
	CHECK_INT(hub_pos(r->h), to);
}

#define AT(where, k, f, t, o)                                                                  \
	do {                                                                                   \
		struct hub_span s_;                                                            \
		hub_span(r.h, where, &s_);                                                     \
		CHECK_INT(s_.kept, k);                                                         \
		if (k) {                                                                       \
			CHECK_INT(s_.from, f);                                                 \
			CHECK_INT(s_.to, t);                                                   \
			CHECK_INT(s_.over, o);                                                 \
		}                                                                              \
	} while (0)

TEST(read_at)
{
	struct rig r;
	char b[8];
	uint64_t lost;
	CHECK_INT(rig_up(&r, false, 0), 0);
	struct hub_hooks hooks = {.arg = &r, .data = on_piece};
	hub_set_hooks(r.h, &hooks);
	sends(&r, "first\n", 6);
	sends(&r, "second\n", 7);
	CHECK(pieces >= 2 && piece_at[0] == 0);
	CHECK_INT(hub_read_at(r.h, b, 5, 6, &lost), 5);
	CHECK(memcmp(b, "secon", 5) == 0 && lost == 0);
	CHECK_INT(hub_read_at(r.h, b, 5, 13, &lost), 0);
	CHECK_INT(hub_read_at(r.h, b, 5, UINT64_MAX, &lost), 0);
	CHECK_INT(lost, 0);
	sends(&r, "x", HUB_SCROLLBACK - 3);
	sends(&r, "end", 3);
	CHECK_INT(hub_read_at(r.h, b, 5, 6, &lost), 5);
	CHECK(memcmp(b, "xxxxx", 5) == 0);
	CHECK_INT(lost, 7);
	CHECK_INT(hub_read_at(r.h, b, 5, hub_pos(r.h) - 4, &lost), 4);
	CHECK(memcmp(b, "xend", 4) == 0 && lost == 0);
	/* another device's port: nothing of the former one's, all of it counted */
	uint64_t was = hub_pos(r.h);
	hub_forget_output(r.h);
	CHECK_INT(hub_read_at(r.h, b, 5, was - 10, &lost), 0);
	hub_set_hooks(r.h, NULL);
	rig_down(&r);
}

TEST(spans)
{
	struct rig r;
	struct hub_span s;
	CHECK_INT(rig_up(&r, false, 0), 0);
	sends(&r, ".", 10);
	AT(5, false, 0, 0, false);
	hub_logged(r.h, true);
	hub_logged(r.h, true);
	sends(&r, ".", 10);
	AT(15, true, 10, 20, false);
	AT(10, true, 10, 20, false);
	AT(9, false, 0, 0, false);
	hub_logged(r.h, false);
	sends(&r, ".", 10);
	AT(15, true, 10, 20, true);
	AT(20, false, 0, 0, false);
	hub_logged(r.h, true);
	sends(&r, ".", 10);
	hub_logged(r.h, false);
	AT(15, true, 10, 20, true);
	AT(35, true, 30, 40, true);
	hub_span(r.h, 35, &s);
	CHECK(s.open && !s.off && s.opened_at == 0);
	/* more gaps than are kept: more is left out, never less */
	hub_logged(r.h, true);
	for (int i = 0; i < 20; i++) {
		hub_logged(r.h, false);
		sends(&r, ".", 1);
		hub_logged(r.h, true);
		sends(&r, ".", 1);
	}
	AT(35, false, 0, 0, false);
	AT(79, true, 79, 80, false);
	rig_down(&r);
}
