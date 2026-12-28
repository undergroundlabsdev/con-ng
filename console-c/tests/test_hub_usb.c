/* SPDX-License-Identifier: GPL-2.0-only */
/* hub, a USB console's port: its tty on a thread, the adapter coming and going, and calls that
 * take long or never end. The adapter is a pseudo-terminal (tpty.h). */
#include "tpty.h"

#include "t.h"

#include "gojson.h"
#include "hub.h"
#include "hubspeed.h"
#include "loop.h"
#include "serial.h"
#include "ttyline.h"

struct fake {
	int64_t ms;
};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	int64_t ms = ((struct fake *)arg)->ms;
	*ts = (struct timespec){ms / 1000 + (id == CLOCK_REALTIME ? 1765000000 : 0), ms % 1000 * 1000000};
	return 0;
}

struct rig {
	struct fake fk;
	struct loop *l;
	struct tpty p;
	struct hub *h;
	struct buf events, data;
	struct client *c;
	struct buf got;
	int rooms;
	int answers;
	char answer[300];
};

static void on_event(void *arg, int port, const char *text)
{
	struct rig *r = arg;
	(void)port;
	if (r->events.len > 0)
		buf_adds(&r->events, "|");
	buf_adds(&r->events, text);
}

static void on_data(void *arg, int port, const void *data, size_t len)
{
	(void)port;
	buf_add(&((struct rig *)arg)->data, data, len);
}

static void on_notify(struct client *c, int what, void *arg)
{
	struct rig *r = arg;
	r->rooms += !!(what & CLIENT_ROOM);
	if (what & CLIENT_ENDED) {
		hub_detach(c);
		r->c = NULL;
	}
}

static void on_answer(void *arg, const char *err)
{
	struct rig *r = arg;
	r->answers++;
	snprintf(r->answer, sizeof r->answer, "%s", err != NULL ? err : "taken");
}

static void pull(struct rig *r)
{
	const void *p;
	size_t n;
	while (r->c != NULL && (n = client_peek(r->c, &p)) > 0) {
		buf_add(&r->got, p, n);
		client_consumed(r->c, n);
	}
}

static const char *state(struct rig *r)
{
	struct hub_info i;
	hub_info(r->h, &i);
	return i.state;
}

/* Rounds of the loop until the port's state is want, at most ms. */
static bool until(struct rig *r, const char *want, int ms)
{
	int64_t end = t_mono_ms() + ms;
	while (strcmp(state(r), want) != 0) {
		if (t_mono_ms() > end)
			return false;
		loop_once(r->l, 5);
	}
	pull(r);
	return true;
}

static void rounds(struct rig *r, int ms)
{
	int64_t end = t_mono_ms() + ms;
	while (t_mono_ms() < end)
		loop_once(r->l, 5);
	pull(r);
}

/* Rounds of the loop until cond, for 5 s at most: what the thread and the tty do takes its time. */
#define ROUNDS_UNTIL(r, cond) \
	do { \
		int64_t end_ = t_mono_ms() + 5000; \
		while (!(cond) && t_mono_ms() < end_) \
			rounds(r, 5); \
	} while (0)

static void seen(struct hub *h, enum hub_usb what, const char *dev, int64_t look_ms)
{
	struct hub_adapter a = {.dev = dev};
	hub_usb_seen(h, what, &a, look_ms);
}

static bool up(struct rig *r, bool here)
{
	memset(r, 0, sizeof *r);
	r->fk.ms = 1000000;
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(&clk);
	if (r->l == NULL || tpty_open(&r->p) != 0)
		return false;
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub_hooks hooks = {.arg = r, .data = on_data, .event = on_event};
	r->h = hub_new_usb(r->l, 201, "port-201", &cfg, &hooks);
	if (r->h == NULL)
		return false;
	seen(r->h, here ? HUB_USB_HERE : HUB_USB_AWAY, r->p.path, r->fk.ms);
	return !here || until(r, "open", 3000);
}

static void attach(struct rig *r)
{
	char err[200];
	CHECK_INT(hub_attach(r->h, "bob", "web", false, &r->c, err, sizeof err), 0);
	client_set_notify(r->c, on_notify, r);
	pull(r);
}

static void down(struct rig *r)
{
	hub_free(r->h);
	r->h = NULL;
	loop_free(r->l);
	tpty_close(&r->p);
	buf_free(&r->events);
	buf_free(&r->data);
	buf_free(&r->got);
	usleep(50000); /* the thread's end */
}

static void clear(struct rig *r)
{
	buf_free(&r->events);
	buf_free(&r->got);
	buf_free(&r->data);
}

#define AWAY "USB-1 is unplugged: this goes on when it is plugged in again"
#define BACK "USB-1 is plugged in again"

TEST(session_and_unplug)
{
	static struct rig r;
	REQUIRE(up(&r, true));
	CHECK_STR(buf_str(&r.events), "");
	CHECK_STR(hub_name(r.h), "port-201");
	CHECK_INT(hub_device_fd(r.h), -1);
	CHECK(hub_is_open(r.h));
	attach(&r);
	REQUIRE(write(r.p.m, "hello", 5) == 5);
	ROUNDS_UNTIL(&r, r.got.len >= 5 && r.data.len >= 5);
	CHECK_STR(buf_str(&r.got), "hello");
	CHECK_STR(buf_str(&r.data), "hello");
	CHECK_INT(hub_write(r.c, "hi", 2), 2);
	char b[8] = "";
	ssize_t n = 0;
	ROUNDS_UNTIL(&r, (n = read(r.p.m, b, sizeof b)) > 0);
	CHECK(n == 2 && memcmp(b, "hi", 2) == 0);
	/* pulled out: the read fails first, and nobody is told of an error */
	clear(&r);
	close(r.p.m);
	r.p.m = -1;
	ROUNDS_UNTIL(&r, !hub_is_open(r.h));
	CHECK(!hub_is_open(r.h));
	CHECK_STR(state(&r), "not open yet");
	CHECK_STR(buf_str(&r.events), "");
	r.fk.ms += 1500;
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms - 10);
	pull(&r);
	CHECK_STR(state(&r), "unplugged");
	CHECK_STR(buf_str(&r.events), AWAY);
	CHECK_STR(buf_str(&r.got), "\r\n[" AWAY "]\r\n");
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	CHECK_INT(hub_write(r.c, "lost", 4), 4);
	CHECK_STR(buf_str(&r.events), AWAY);
	/* back, on another node; first in doubt */
	tpty_close(&r.p);
	REQUIRE(tpty_open(&r.p) == 0);
	clear(&r);
	seen(r.h, HUB_USB_WAIT, r.p.path, r.fk.ms);
	CHECK_STR(state(&r), "unsteady");
	rounds(&r, 50);
	CHECK(!hub_is_open(r.h));
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	CHECK(until(&r, "open", 3000));
	CHECK_STR(buf_str(&r.events), BACK);
	CHECK_STR(buf_str(&r.got), "\r\n[" BACK "]\r\n");
	CHECK(read(r.p.m, b, sizeof b) <= 0); /* what was typed is lost */
	down(&r);
}

/* Absent when the service starts: nothing is said until somebody comes, or it does. */
TEST(absent_at_start)
{
	static struct rig r;
	REQUIRE(up(&r, false));
	rounds(&r, 50);
	CHECK_STR(state(&r), "unplugged");
	CHECK_STR(buf_str(&r.events), "");
	attach(&r);
	CHECK_STR(buf_str(&r.got), "\r\n[" AWAY "]\r\n");
	CHECK_STR(buf_str(&r.events), "attached: bob (web)");
	clear(&r);
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	CHECK_STR(state(&r), "not open yet");
	CHECK(until(&r, "open", 3000));
	CHECK_STR(buf_str(&r.events), BACK);
	down(&r);
}

/* It comes back and goes again before it was ever open: who has been told that it is unplugged is not
 * told again; who came meanwhile is, once. */
TEST(gone_again_before_it_was_open)
{
	static struct rig r;
	struct client *late;
	char err[200], got[400];
	const void *p = "";
	REQUIRE(up(&r, true));
	attach(&r);
	clear(&r);
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	pull(&r);
	CHECK_STR(buf_str(&r.got), "\r\n[" AWAY "]\r\n");
	clear(&r);
	for (int i = 0; i < 2; i++) {
		seen(r.h, HUB_USB_WAIT, r.p.path, r.fk.ms);
		if (i == 0) {
			REQUIRE(hub_attach(r.h, "zoe", "web", false, &late, err, sizeof err) == 0);
			CHECK_INT(client_peek(late, &p), 0);
		}
		buf_free(&r.events);
		seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
		pull(&r);
		CHECK_STR(buf_str(&r.got), "");
		CHECK_STR(buf_str(&r.events), "");
		size_t n = client_peek(late, &p);
		snprintf(got, sizeof got, "%.*s", (int)n, (const char *)p);
		client_consumed(late, n);
		CHECK_STR(got, i == 0 ? "\r\n[" AWAY "]\r\n" : "");
	}
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	CHECK(until(&r, "open", 3000));
	CHECK_STR(buf_str(&r.events), BACK);
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	CHECK_STR(buf_str(&r.events), BACK "|" AWAY);
	hub_detach(late);
	down(&r);
}

/* An adapter that is there and fails is an error, once, and tried every 5 s. */
TEST(errors)
{
	static struct rig r;
	REQUIRE(up(&r, true));
	attach(&r);
	clear(&r);
	tcflush(r.p.s, TCIOFLUSH);
	close(r.p.m);
	r.p.m = -1;
	ROUNDS_UNTIL(&r, !hub_is_open(r.h));
	CHECK(!hub_is_open(r.h));
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms - 5); /* a look begun before: says nothing */
	CHECK_STR(buf_str(&r.events), "");
	r.fk.ms += 2000;
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	CHECK(strncmp(buf_str(&r.events), "port error: ", 12) == 0);
	CHECK(strncmp(state(&r), "error: ", 7) == 0);
	clear(&r);
	/* again at 5 s: EIO now, another reason; told once */
	for (int i = 0; i < 12; i++) {
		r.fk.ms += 2000;
		seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
		rounds(&r, 40);
	}
	CHECK(strncmp(buf_str(&r.events), "port error: open ", 17) == 0 && strchr(buf_str(&r.events), '|') == NULL);
	clear(&r);
	tpty_close(&r.p);
	REQUIRE(tpty_open(&r.p) == 0);
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	for (int i = 0; i < 6 && !hub_is_open(r.h); i++) {
		r.fk.ms += 2000;
		seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
		rounds(&r, 40);
	}
	CHECK_STR(buf_str(&r.events), "port reopened");
	/* no look comes back: told all the same after 10 s */
	clear(&r);
	close(r.p.m);
	r.p.m = -1;
	ROUNDS_UNTIL(&r, !hub_is_open(r.h));
	r.fk.ms += 9000;
	rounds(&r, 30);
	CHECK_STR(buf_str(&r.events), "");
	r.fk.ms += 2000;
	rounds(&r, 30);
	CHECK(strncmp(buf_str(&r.events), "port error: ", 12) == 0);
	down(&r);
}

/* The node is made by root's half a moment later: nobody hears of it for 10 s. */
TEST(node_comes_late)
{
	static struct rig r;
	REQUIRE(up(&r, false));
	char dev[4200];
	snprintf(dev, sizeof dev, "%s/ttyUSB0", t_tmpdir());
	unlink(dev);
	seen(r.h, HUB_USB_HERE, dev, r.fk.ms);
	for (int i = 0; i < 3; i++) {
		rounds(&r, 40);
		r.fk.ms += 2000;
		seen(r.h, HUB_USB_HERE, dev, r.fk.ms);
	}
	CHECK_STR(state(&r), "not open yet");
	CHECK_STR(buf_str(&r.events), "");
	REQUIRE(symlink(r.p.path, dev) == 0);
	r.fk.ms += 2000;
	CHECK(until(&r, "open", 3000));
	CHECK_STR(buf_str(&r.events), BACK);
	/* never made */
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	unlink(dev);
	clear(&r);
	for (int i = 0; i < 10; i++) {
		seen(r.h, HUB_USB_HERE, dev, r.fk.ms);
		rounds(&r, 40);
		r.fk.ms += 2000;
	}
	char want[4400];
	snprintf(want, sizeof want, "port error: open %s: no such file or directory", dev);
	CHECK_STR(buf_str(&r.events), want);
	down(&r);
}

/* An adapter that does not answer: the loop goes on, the port fails, and it is not opened again
 * before the call has come back. */
TEST(no_answer)
{
	static struct rig r;
	ttyline_limit_ms = 150;
	REQUIRE(up(&r, true));
	attach(&r);
	clear(&r);
	t_slow_req_ms = 1200;
	atomic_store(&t_slow_req, TIOCSBRK);
	char err[200];
	int64_t was = t_mono_ms();
	CHECK_INT(hub_break(r.h, err, sizeof err), 0);
	CHECK_INT(hub_write(r.c, "x", 1), 1);
	(void)state(&r);
	CHECK(t_mono_ms() - was < 100);
	usleep(250000);
	r.fk.ms += 1000;
	rounds(&r, 20);
	r.fk.ms += 2000;
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	CHECK_STR(buf_str(&r.events), "port error: no answer from the adapter");
	CHECK_STR(state(&r), "error: no answer from the adapter");
	r.fk.ms += 5000;
	rounds(&r, 20);
	CHECK(!hub_is_open(r.h));
	CHECK(until(&r, "open", 4000)); /* as soon as the old one is closed */
	CHECK(t_mono_ms() - was >= 1100);
	CHECK_STR(buf_str(&r.events), "port error: no answer from the adapter|port reopened");
	/* a hub that goes while its adapter hangs */
	t_slow_req_ms = 500;
	atomic_store(&t_slow_req, TIOCSBRK);
	hub_break(r.h, err, sizeof err);
	was = t_mono_ms();
	down(&r);
	CHECK(t_mono_ms() - was < 300);
	usleep(700000);
}

TEST(settings)
{
	static struct rig r;
	REQUIRE(up(&r, true));
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct line odd = cfg.line;
	odd.data_bits = 7, odd.parity = 'E';
	char err[300];
	CHECK_INT(hub_usb_line(r.h, &cfg.line, on_answer, &r, err, sizeof err), 1); /* it has it */
	CHECK_INT(hub_usb_line(r.h, &odd, on_answer, &r, err, sizeof err), 0);
	CHECK_INT(hub_usb_line(r.h, &odd, on_answer, &r, err, sizeof err), -1);
	CHECK_STR(err, "USB-1's settings are being changed: try again in a moment");
	ROUNDS_UNTIL(&r, r.answers >= 1);
	CHECK_INT(r.answers, 1);
	CHECK_STR(r.answer, "the adapter does not take 9600 7E1");
	hub_usb_line_back(r.h);
	/* taken, then kept */
	cfg.line.baud = 38400;
	r.answer[0] = '\0';
	CHECK_INT(hub_usb_line(r.h, &cfg.line, on_answer, &r, err, sizeof err), 0);
	ROUNDS_UNTIL(&r, r.answer[0] != '\0');
	CHECK_STR(r.answer, "taken");
	CHECK_STR(buf_str(&r.events), "");
	int n = t_nioctls;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	rounds(&r, 50);
	CHECK_INT(t_nioctls, n); /* not given twice */
	CHECK_STR(buf_str(&r.events), "port settings: 38400 8N1, by bob");
	/* taken, then given back: whoever saves could not, or went away meanwhile */
	struct line fast = cfg.line;
	fast.baud = 115200;
	CHECK_INT(hub_usb_line(r.h, &fast, on_answer, &r, err, sizeof err), 0);
	hub_usb_line_back(r.h);
	ROUNDS_UNTIL(&r, (t_tcsets.c_cflag & CBAUD) == B38400);
	rounds(&r, 100);
	CHECK_INT(r.answers, 2);
	CHECK((t_tcsets.c_cflag & CBAUD) == B38400);
	/* unplugged while it is asked: it gets the setting when it is back */
	CHECK_INT(hub_usb_line(r.h, &fast, on_answer, &r, err, sizeof err), 0);
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	CHECK_INT(r.answers, 3);
	CHECK_STR(r.answer, "taken");
	cfg.line = fast;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	CHECK(until(&r, "open", 3000));
	CHECK((t_tcsets.c_cflag & CBAUD) == B115200);
	/* off and on */
	attach(&r);
	clear(&r);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK(r.c == NULL);
	CHECK_STR(state(&r), "off");
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	seen(r.h, HUB_USB_HERE, r.p.path, r.fk.ms);
	rounds(&r, 50);
	CHECK_STR(state(&r), "off");
	CHECK_STR(buf_str(&r.events), "port turned off by bob|left: bob (web)");
	cfg.off = false;
	CHECK_INT(hub_configure(r.h, &cfg, "bob", err, sizeof err), 0);
	CHECK(until(&r, "open", 3000));
	down(&r);
}

/* The tty's thread is inside the held call, and the loop takes the port as failed for it. */
static void give_up(struct rig *r)
{
	int64_t end = t_mono_ms() + 5000;
	while (!atomic_load(&t_holding) && t_mono_ms() < end)
		loop_once(r->l, 1);
	CHECK(atomic_load(&t_holding));
	ttyline_limit_ms = 0;
	r->fk.ms += 1000; /* the tick */
	while (hub_is_open(r->h) && t_mono_ms() < end)
		loop_once(r->l, 1);
	CHECK(!hub_is_open(r->h));
	ttyline_limit_ms = TTYLINE_LIMIT_MS;
}

/* The held call comes back, and the port is opened again. */
static void open_again(struct rig *r)
{
	t_hold(0);
	r->fk.ms += 2000;
	seen(r->h, HUB_USB_HERE, r->p.path, r->fk.ms);
	r->fk.ms += 5000;
	CHECK(until(r, "open", 5000));
	rounds(r, 20);
}

/* New settings without an answer are refused, though the port is closed by then; and the old ones
 * are the port's again, whether the new ones were never taken or could not be kept. */
TEST(settings_without_an_answer)
{
	static struct rig r;
	REQUIRE(up(&r, true));
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct line fast = cfg.line;
	fast.baud = 38400;
	char err[300];
	t_hold(TCSETS);
	CHECK_INT(hub_usb_line(r.h, &fast, on_answer, &r, err, sizeof err), 0);
	give_up(&r);
	CHECK_INT(r.answers, 1);
	CHECK_STR(r.answer, "no answer from the adapter");
	hub_usb_line_back(r.h);
	open_again(&r);
	CHECK((t_tcsets.c_cflag & CBAUD) == B9600);
	/* taken, not kept, and no answer to the old ones */
	CHECK_INT(hub_usb_line(r.h, &fast, on_answer, &r, err, sizeof err), 0);
	while (r.answers < 2)
		loop_once(r.l, 1);
	CHECK_STR(r.answer, "taken");
	CHECK((t_tcsets.c_cflag & CBAUD) == B38400);
	t_hold(TCSETS);
	hub_usb_line_back(r.h);
	give_up(&r);
	open_again(&r);
	CHECK((t_tcsets.c_cflag & CBAUD) == B9600);
	CHECK_INT(r.answers, 2);
	down(&r);
}

/* More typed than the adapter takes: all of it arrives, and whoever was told to wait is told. */
TEST(flow)
{
	static struct rig r;
	REQUIRE(up(&r, true));
	attach(&r);
	static char piece[3000], got[90000];
	memset(piece, 'x', sizeof piece);
	size_t put = 0, had = 0;
	int64_t end = t_mono_ms() + 10000;
	bool full = false;
	while (had < sizeof got && t_mono_ms() < end) {
		if (put < sizeof got && (!full || r.rooms > 0)) {
			long n = hub_write(r.c, piece, sizeof piece);
			full = n == 0;
			r.rooms = 0;
			put += (size_t)n;
		}
		if (full || put == sizeof got) {
			ssize_t n = read(r.p.m, got + had, sizeof got - had);
			had += n > 0 ? (size_t)n : 0;
		}
		loop_once(r.l, 1);
	}
	CHECK_INT(put, sizeof got);
	CHECK_INT(had, sizeof got);
	struct hub_info i;
	hub_info(r.h, &i);
	CHECK_INT(i.bytes_out, sizeof got);
	down(&r);
}

struct found {
	int calls, best;
	char err[200];
};

static void on_found(void *arg, const struct speed_found *f, const char *err)
{
	struct found *o = arg;
	o->calls++;
	o->best = f != NULL ? f->best : -1;
	snprintf(o->err, sizeof o->err, "%s", err != NULL ? err : "");
}

TEST(find_speed)
{
	static struct rig r;
	REQUIRE(up(&r, true));
	struct found f = {0};
	struct hubspeed_opts o = {.arg = &f, .done = on_found, .wait_ms = 40};
	char err[200];
	REQUIRE(hubspeed_start(r.l, r.h, "bob", &o, err, sizeof err) != NULL);
	int64_t end = t_mono_ms() + 8000;
	while (f.calls == 0 && t_mono_ms() < end) {
		loop_once(r.l, 2);
		r.fk.ms += 2;
		char b[16];
		if (read(r.p.m, b, sizeof b) > 0)
			(void)!write(r.p.m, (t_tcsets.c_cflag & CBAUD) == B19200 ? "login: " : "\x80\xfe\x01\x02", 4);
	}
	CHECK_INT(f.calls, 1);
	CHECK_STR(f.err, "");
	CHECK_INT(f.best, 19200);
	ROUNDS_UNTIL(&r, (t_tcsets.c_cflag & CBAUD) == B9600);
	CHECK((t_tcsets.c_cflag & CBAUD) == B9600);
	CHECK_STR(state(&r), "open");
	/* pulled out in the middle */
	bool begun = false; /* once the adapter has the old setting back */
	ROUNDS_UNTIL(&r, (begun = hubspeed_start(r.l, r.h, "bob", &o, err, sizeof err) != NULL));
	REQUIRE(begun);
	for (int i = 0; i < 20; i++, r.fk.ms += 2)
		loop_once(r.l, 2);
	seen(r.h, HUB_USB_AWAY, "", r.fk.ms);
	for (int i = 0; i < 200 && f.calls == 1; i++, r.fk.ms += 2)
		loop_once(r.l, 2);
	CHECK_INT(f.calls, 2);
	CHECK_STR(f.err, HUB_ERR_NOT_OPEN);
	down(&r);
}

