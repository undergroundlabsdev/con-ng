/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * msockd: the console service's mothership socket, against console/internal/msock: its
 * answers (fixtures/mship/requests.txt) and msock_test.go's cases. The rig: two ports on pty
 * pairs, their hubs, the port manager and the server on one loop; the test is con-uplink.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"
#include "tpush.h"
#include "pushkeep.h"

#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "alerts.h"
#include "audit.h"
#include "gojson.h"
#include "mpolicy.h"
#include "msetting.h"
#include "msockd.h"
#include "sysmgr.h"
#include "sysproc.h"
#include "webd.h"
#include "tusb.h"
#include "unitid.h"
#include "usbmgr.h"
#include "usbmid.h"

#define NPORTS 2

struct rig {
	struct loop *l;
	struct tpty p[NPORTS];
	struct hub *h[NPORTS];
	struct portmgr pm;
	struct audit *audit;
	struct saver *saver;
	struct msock_ctx ctx;
	char sock[4200], policy[4200], auditp[4200];
};

static void policy(struct rig *r, const char *json)
{
	put(r->policy, json, strlen(json), 0600);
}

static void on_ack(void *arg, int port, const char *by, int count)
{
	evring_ack(((struct rig *)arg)->ctx.events, port, by, count);
}

static int ahead_s; /* how far a test has put the clocks forward */

static int now(void *arg, clockid_t id, struct timespec *ts)
{
	(void)arg;
	int rc = clock_gettime(id, ts);
	ts->tv_sec += ahead_s;
	return rc;
}

static int rig_up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	const char *d = t_tmpdir();
	static const struct loop_clock clock = {.now = now};
	ahead_s = 0;
	r->l = loop_new(&clock);
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->sock, sizeof r->sock, "%s/mothership.sock", d);
	snprintf(r->policy, sizeof r->policy, "%s/%s", d, MPOLICY_FILE);
	snprintf(r->auditp, sizeof r->auditp, "%s/audit.log", d);
	unlink(r->policy);
	unlink(r->auditp);
	r->audit = audit_open(r->auditp, AUDIT_CAP);
	r->saver = saver_new(r->l);
	static struct alerts_opts ao;
	ao = (struct alerts_opts){.arg = r, .on_ack = on_ack};
	r->pm.alerts = alerts_start(r->l, NPORTS, &ao);
	if (r->saver == NULL || r->pm.alerts == NULL)
		return -1;
	for (int i = 0; i < NPORTS; i++) {
		if (tpty_open(&r->p[i]) != 0)
			return -1;
		portcfg_default(&r->pm.cfg[i]);
		r->h[i] = hub_new(r->l, i + 1, r->p[i].path, &r->pm.cfg[i], NULL);
		if (r->h[i] == NULL)
			return -1;
	}
	snprintf(r->pm.cfg[1].name, sizeof r->pm.cfg[1].name, "rtr-b");
	loop_once(r->l, 0);
	r->pm.hubs = r->h;
	r->pm.nhubs = r->pm.n = NPORTS;
	snprintf(r->pm.path, sizeof r->pm.path, "%s/ports.json", d);
	r->ctx = (struct msock_ctx){.hubs = r->h, .nhubs = NPORTS, .ports = &r->pm,
				    .policy = r->policy, .audit = r->audit, .saver = r->saver,
				    .events = evring_new(8), .hello_ms = 300, .recheck_ms = 30,
				    .stall_ms = 400};
	char err[256];
	if (msockd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "msockd_listen: %s\n", err);
		return -1;
	}
	return 0;
}

static void rig_down(struct rig *r)
{
	struct evring *e = r->ctx.events;
	msockd_close(&r->ctx);
	pushkeep_free(r->ctx.pushed);
	alerts_stop(r->pm.alerts);
	saver_free(r->saver);
	evring_free(e);
	for (int i = 0; i < NPORTS; i++) {
		hub_free(r->h[i]);
		tpty_close(&r->p[i]);
	}
	portcfg_free(r->pm.cfg, NPORTS);
	audit_close(r->audit);
	loop_free(r->l);
}

struct cli {
	int fd;
	struct buf got;
	bool eof;
};

static void cli_open(struct rig *r, struct cli *c)
{
	memset(c, 0, sizeof *c);
	c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.107s", r->sock);
	CHECK(c->fd >= 0 && connect(c->fd, (struct sockaddr *)&sa, sizeof sa) == 0);
	fcntl(c->fd, F_SETFL, O_NONBLOCK);
}

static void cli_read(struct cli *c)
{
	char b[65536];
	for (;;) {
		ssize_t k = read(c->fd, b, sizeof b);
		if (k > 0) {
			buf_add(&c->got, b, (size_t)k);
			continue;
		}
		if (k == 0 || (errno != EAGAIN && errno != EINTR))
			c->eof = true;
		return;
	}
}

static void pump(struct rig *r, struct cli *c)
{
	loop_once(r->l, 2);
	if (!c->eof)
		cli_read(c);
}

static bool has(struct buf *b, const char *s)
{
	return b->len > 0 && memmem(b->p, b->len, s, strlen(s)) != NULL;
}

#define UNTIL(r, c, cond)                                                                \
	do {                                                                             \
		for (int64_t t0_ = t_mono_ms(); t_mono_ms() < t0_ + 8000 && !(cond);)                        \
			pump((r), (c));                                                  \
	} while (0)

static void cli_send(struct rig *r, struct cli *c, const void *s, size_t n)
{
	const char *p = s;
	for (int i = 0; n > 0 && i < 2000; i++) {
		ssize_t k = send(c->fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (k > 0) {
			p += k;
			n -= (size_t)k;
		} else {
			pump(r, c);
		}
	}
	CHECK_INT(n, 0);
}

static void cli_frame(struct rig *r, struct cli *c, int kind, const char *s)
{
	size_t n = strlen(s);
	char h[3] = {(char)kind, (char)(n >> 8), (char)n};
	cli_send(r, c, h, 3);
	cli_send(r, c, s, n);
}

static void cli_close(struct cli *c)
{
	close(c->fd);
	buf_free(&c->got);
}

/* The answer to one request (its newline cut); the caller frees it. */
static char *ask(struct rig *r, const char *req, size_t n)
{
	struct cli c;
	cli_open(r, &c);
	cli_send(r, &c, req, n);
	UNTIL(r, &c, c.eof);
	CHECK(c.eof);
	char *s = strdup(buf_str(&c.got) != NULL ? buf_str(&c.got) : "");
	size_t k = strlen(s);
	if (k > 0 && s[k - 1] == '\n')
		s[k - 1] = '\0';
	cli_close(&c);
	return s;
}

#define ASK(r, req, want)                                                                \
	do {                                                                             \
		char *a_ = ask((r), req "\n", strlen(req "\n"));                         \
		CHECK_STR(a_, want);                                                     \
		free(a_);                                                                \
	} while (0)

static bool logged(struct rig *r, const char *s)
{
	char *a = slurp(r->auditp, NULL);
	bool yes = a != NULL && strstr(a, s) != NULL;
	free(a);
	return yes;
}

static void device_wants(struct rig *r, int n, const char *want)
{
	struct buf got = {0};
	char b[4096];
	for (int i = 0; i < 1000 && !has(&got, want); i++) {
		ssize_t k = read(r->p[n - 1].m, b, sizeof b);
		if (k > 0)
			buf_add(&got, b, (size_t)k);
		else
			loop_once(r->l, 5);
	}
	CHECK(has(&got, want));
	buf_free(&got);
}

TEST(answers_as_go)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct evring *ring = r.ctx.events;
	r.ctx.events = NULL; /* the generator's server keeps none */
	char *all = slurp(fixture("requests.txt"), NULL);
	REQUIRE(all != NULL);
	int n = 0;
	for (char *save, *line = strtok_r(all, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *req = strchr(line, '\t'), *want = strchr(req + 1, '\t');
		*req++ = *want++ = '\0';
		size_t pl, rl;
		char *p = unhex_alloc(line, &pl), *q = unhex_alloc(req, &rl);
		put(r.policy, p, pl, 0600);
		char *got = ask(&r, q, rl);
		CHECK_STR(got, want);
		free(got);
		free(p);
		free(q);
		n++;
	}
	CHECK(n > 15);
	free(all);
	r.ctx.events = ring;
	rig_down(&r);
}

/* A restore is writing, or has written: nothing is answered but that. */
TEST(none_after_a_restore)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct store st;
	r.ctx.store = &st;
	store_freeze(&st, true);
	static const char *const ops[] = {"{\"op\":\"events\"}\n", "{\"op\":\"policy\"}\n", "{\"op\":\"offers\"}\n",
					  "{\"op\":\"attach\",\"port\":1,\"user\":\"amy\",\"level\":\"use\"}\n"};
	for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++) {
		char *got = ask(&r, ops[i], strlen(ops[i]));
		CHECK(strstr(got, "\"error\":\"the settings were restored: the service is starting again\"") != NULL);
		free(got);
	}
	store_freeze(&st, false);
	char *got = ask(&r, ops[1], strlen(ops[1]));
	CHECK(strstr(got, "restored") == NULL);
	free(got);
	rig_down(&r);
}

TEST(no_request_in_time)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&r, &c, "{\"op\"", 5);
	UNTIL(&r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "{\"ok\":false,\"error\":\"no request\"}\n");
	cli_close(&c);
	CHECK_INT(msockd_conns(&r.ctx), 0);
	rig_down(&r);
}

TEST(ports_have_the_level_granted)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"watch\"}");
	const char *q = "{\"op\":\"ports\",\"user\":\"bob\",\"level\":\"manage\"}\n";
	char *a = ask(&r, q, strlen(q));
	CHECK(strncmp(a, "{\"ok\":true,\"ports\":[{\"n\":1,", 27) == 0);
	CHECK(strstr(a, "\"access\":\"watch\"") != NULL);
	CHECK(strstr(a, "\"access\":\"manage\"") == NULL);
	CHECK(strstr(a, "rtr-b") != NULL);
	free(a);
	rig_down(&r);
}

TEST(a_session)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	/* the request and the first typing in one piece */
	const char two[] = "{\"op\":\"attach\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\"}\n\0\0\5hello";
	cli_send(&r, &c, two, sizeof two - 1);
	device_wants(&r, 2, "hello");
	UNTIL(&r, &c, has(&c.got, "\n"));
	CHECK(c.got.len > 0 && strncmp(c.got.p, "{\"ok\":true,\"name\":\"rtr-b\",\"access\":\"use\"}\n", 42) == 0);
	CHECK(write(r.p[1].m, "login: ", 7) == 7);
	UNTIL(&r, &c, has(&c.got, "login: "));
	CHECK(has(&c.got, "login: "));
	struct hub_presence who[HUB_MAX_CLIENTS];
	REQUIRE(hub_list(r.h[1], who) == 1);
	CHECK_STR(who[0].user, "bob");
	CHECK_STR(who[0].via, "mothership");
	int before = t_nioctls;
	cli_frame(&r, &c, 1, "");
	for (int i = 0; i < 200 && t_find_ioctl(hub_device_fd(r.h[1]), TIOCSBRK, before) < 0; i++)
		pump(&r, &c);
	CHECK(t_find_ioctl(hub_device_fd(r.h[1]), TIOCSBRK, before) >= 0);
	cli_frame(&r, &c, 2, "the browser went");
	UNTIL(&r, &c, c.eof);
	CHECK(c.eof);
	CHECK_INT(hub_list(r.h[1], who), 0);
	CHECK(logged(&r, "bob via mothership - bob via mothership: terminal on port 2 (use)\n"));
	CHECK(logged(&r, ": terminal on port 2 ended: the browser went\n"));
	cli_close(&c);
	rig_down(&r);
}

static void attach(struct rig *r, struct cli *c, const char *level)
{
	char q[200];
	cli_open(r, c);
	snprintf(q, sizeof q, "{\"op\":\"attach\",\"port\":1,\"user\":\"bob\",\"level\":\"%s\"}\n", level);
	cli_send(r, c, q, strlen(q));
	UNTIL(r, c, has(&c->got, "\n") || c->eof);
}

/* The policy lowered in a session: to watch, then to none. */
TEST(the_policy_is_looked_at_again)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	attach(&r, &c, "use");
	CHECK(has(&c.got, "\"access\":\"use\""));
	policy(&r, "{\"ports\":\"watch\"}");
	UNTIL(&r, &c, has(&c.got, "only watch this port"));
	CHECK(has(&c.got, "\r\n[the unit's policy now lets mothership only watch this port: what you type is not sent]\r\n"));
	cli_frame(&r, &c, 0, "rm -rf");
	for (int i = 0; i < 30; i++)
		pump(&r, &c);
	char b[16];
	CHECK(read(r.p[0].m, b, sizeof b) < 0);
	int before = t_nioctls;
	cli_frame(&r, &c, 1, "");
	for (int i = 0; i < 20; i++)
		pump(&r, &c);
	CHECK(t_find_ioctl(hub_device_fd(r.h[0]), TIOCSBRK, before) < 0);
	policy(&r, "{\"ports\":\"none\"}");
	UNTIL(&r, &c, c.eof);
	CHECK(c.eof);
	CHECK(has(&c.got, "the unit's policy offers mothership none of its ports"));
	CHECK(logged(&r, "terminal on port 1: watching only from now on (the unit's policy)"));
	CHECK(logged(&r, "terminal on port 1 ended: the unit's policy offers mothership none of its ports"));
	cli_close(&c);
	rig_down(&r);
}

TEST(watching_types_nothing)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	attach(&r, &c, "watch");
	UNTIL(&r, &c, has(&c.got, "watching only"));
	CHECK(has(&c.got, "\"access\":\"watch\"}\n"));
	CHECK(has(&c.got, "\r\n[watching only: what you type is not sent]\r\n"));
	cli_frame(&r, &c, 0, "x");
	for (int i = 0; i < 20; i++)
		pump(&r, &c);
	char b[16];
	CHECK(read(r.p[0].m, b, sizeof b) < 0);
	cli_close(&c);
	rig_down(&r);
}

TEST(bad_frames_end_it)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	attach(&r, &c, "use");
	cli_send(&r, &c, "\0\100\1", 3); /* 16385 */
	UNTIL(&r, &c, c.eof);
	CHECK(has(&c.got, "a bad frame: link: frame of 16385 bytes (at most 16384)"));
	cli_close(&c);
	attach(&r, &c, "use");
	cli_send(&r, &c, "\7\0\0", 3);
	UNTIL(&r, &c, c.eof);
	CHECK(has(&c.got, "a frame of unknown kind 7"));
	cli_close(&c);
	rig_down(&r);
}

/* A device that takes nothing: the typing waits, the loop goes on, the session ends. */
TEST(a_port_that_takes_nothing)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	attach(&r, &c, "use");
	static char big[16384 + 1];
	memset(big, 'x', sizeof big - 1);
	for (int i = 0; i < 12 && !c.eof; i++) {
		char h[3] = {0, 0x40, 0};
		struct buf f = {0};
		buf_add(&f, h, 3);
		buf_add(&f, big, 16384);
		for (size_t off = 0, idle = 0; off < f.len && idle < 400 && !c.eof;) {
			ssize_t k = send(c.fd, f.p + off, f.len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
			if (k > 0)
				off += (size_t)k, idle = 0;
			else
				idle++, pump(&r, &c);
		}
		buf_free(&f);
	}
	UNTIL(&r, &c, c.eof);
	CHECK(has(&c.got, "the port took nothing of what was typed for 400ms"));
	cli_close(&c);
	rig_down(&r);
}

TEST(managing)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	const char *q = "{\"op\":\"settings\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\"}\n";
	char *a = ask(&r, q, strlen(q));
	CHECK(strncmp(a, "{\"ok\":true,\"port\":{\"n\":2,", 25) == 0);
	CHECK(strstr(a, ",\"settings\":{\"name\":\"rtr-b\",\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}}") != NULL);
	CHECK(strstr(a, "\"access\":\"manage\"") != NULL);
	free(a);
	ASK(&r, "{\"op\":\"set\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\",\"settings\":{\"baud\":1}}",
	    "{\"ok\":false,\"error\":\"not port settings: json: unknown field \\\"baud\\\"\"}");
	q = "{\"op\":\"set\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\",\"settings\": "
	    "{\"name\":\"sw,}\\\"1\",\"line\":{\"baud\":115200,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}} }\n";
	a = ask(&r, q, strlen(q));
	CHECK(strstr(a, "\"ok\":") != NULL);
	free(a);
	q = "{\"op\":\"set\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\",\"settings\": "
	    "{\"name\":\"sw-1\",\"line\":{\"baud\":115200,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}} }\n";
	a = ask(&r, q, strlen(q));
	CHECK(strncmp(a, "{\"ok\":true,\"port\":{\"n\":2,", 25) == 0);
	CHECK(strstr(a, "sw-1") != NULL);
	free(a);
	CHECK_INT(r.pm.cfg[1].line.baud, 115200);
	CHECK(logged(&r, "bob via mothership - bob via mothership: port 2 settings: "));
	struct cli c;
	attach(&r, &c, "use");
	struct hub_presence who[HUB_MAX_CLIENTS];
	REQUIRE(hub_list(r.h[0], who) == 1);
	char line[200];
	snprintf(line, sizeof line, "{\"op\":\"disconnect\",\"port\":1,\"id\":%u,\"user\":\"eve\",\"level\":\"manage\"}\n", who[0].id);
	a = ask(&r, line, strlen(line));
	CHECK(strncmp(a, "{\"ok\":true,\"port\":", 18) == 0);
	free(a);
	UNTIL(&r, &c, c.eof);
	CHECK(has(&c.got, "disconnected by eve via mothership"));
	CHECK(logged(&r, "eve via mothership: disconnected bob (mothership) from port 1"));
	cli_close(&c);
	ASK(&r, "{\"op\":\"disconnect\",\"port\":1,\"id\":18446744073709551615,\"user\":\"eve\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"" HUB_ERR_NO_SESSION "\"}");
	ASK(&r, "{\"op\":\"settings\",\"port\":3,\"user\":\"eve\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"no such port\"}");
	rig_down(&r);
}

#define SET1 "{\"op\":\"set\",\"port\":1,\"user\":\"bob\",\"level\":\"manage\",\"settings\":{\"name\":\"%s\",\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}}\n"

/* While the flash stands still nothing waits for it; new settings are kept though con-uplink has
 * gone, and refused if the policy no longer allows them when their turn comes. */
TEST(settings_wait_for_the_flash)
{
	struct rig r;
	struct cli a, b;
	char q[400];
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	saver_lock(r.saver);
	snprintf(q, sizeof q, SET1, "first");
	cli_open(&r, &a);
	cli_send(&r, &a, q, strlen(q));
	snprintf(q, sizeof q, SET1, "second");
	cli_open(&r, &b);
	cli_send(&r, &b, q, strlen(q));
	for (int i = 0; i < 30; i++)
		pump(&r, &b);
	CHECK(!b.eof && b.got.len == 0);
	ASK(&r, "{\"op\":\"offers\"}", "{\"ok\":true}"); /* meanwhile others are served */
	cli_close(&a);
	for (int i = 0; i < 30 && msockd_conns(&r.ctx) > 1; i++)
		pump(&r, &b);
	CHECK_INT(msockd_conns(&r.ctx), 1);
	policy(&r, "{\"ports\":\"use\"}"); /* the first is being written: it stands */
	saver_unlock(r.saver, false);
	UNTIL(&r, &b, b.eof);
	CHECK_STR(buf_str(&b.got), "{\"ok\":false,\"error\":\"the unit's policy does not let mothership manage its ports\"}\n");
	cli_close(&b);
	CHECK_STR(r.pm.cfg[0].name, "first");
	CHECK(logged(&r, "bob via mothership: port 1 settings: name \"first\""));
	CHECK(logged(&r, "bob via mothership: refused: settings of port 1: the unit's policy does not"));
	CHECK(!logged(&r, "\"second\""));
	/* the end of the service: what is in hand is finished */
	policy(&r, "{\"ports\":\"manage\"}");
	snprintf(q, sizeof q, SET1, "last");
	cli_open(&r, &a);
	cli_send(&r, &a, q, strlen(q));
	for (int i = 0; i < 100 && saver_busy(r.saver) == 0; i++)
		loop_once(r.l, 5);
	msockd_close(&r.ctx);
	CHECK_STR(r.pm.cfg[0].name, "last");
	cli_close(&a);
	rig_down(&r);
}

/* mothership's new settings take two of the saver's places at most: the others are the unit's own
 * users'. */
TEST(settings_leave_room)
{
	struct rig r;
	struct cli c[SAVER_MAX];
	char q[400];
	int over = 0;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	saver_lock(r.saver);
	snprintf(q, sizeof q, SET1, "x");
	for (int i = 0; i < SAVER_MAX; i++) {
		cli_open(&r, &c[i]);
		cli_send(&r, &c[i], q, strlen(q));
		for (int k = 0; k < 10; k++)
			pump(&r, &c[i]);
		if (c[i].eof && strstr(buf_str(&c[i].got), WEBD_BUSY_TEXT) != NULL)
			over++;
	}
	CHECK_INT(over, SAVER_MAX - 2);
	CHECK_INT(saver_busy(r.saver), 2);
	saver_unlock(r.saver, false);
	for (int i = 0; i < SAVER_MAX; i++) {
		UNTIL(&r, &c[i], c[i].eof);
		cli_close(&c[i]);
	}
	char *a = ask(&r, q, strlen(q)); /* their places are free again */
	CHECK(strncmp(a, "{\"ok\":true", 10) == 0);
	free(a);
	rig_down(&r);
}

static void tapped(void *arg, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	(void)who;
	(void)from;
	buf_addf(arg, "[%s]", m != NULL && m->plain != NULL ? m->plain : what); /* what one that sees no systems gets */
}

/* A port's SSH cannot be put on a defined system's TCP port from mothership either (Go's
 * SSHClash), and the systems are not mothership's to see: no port 101, and no word of one in
 * the answer or the activity it is sent. */
TEST(the_systems_ports_are_taken)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	static const char defs[] = "{\"systems\":[{\"n\":101,\"name\":\"sw\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\",\"algorithms\":{}}]}";
	const char *d = t_tmpdir();
	put(path_in(d, "systems.json"), defs, sizeof defs - 1, 0600);
	r.ctx.state_dir = d;
#define SET_SSH "{\"op\":\"set\",\"port\":1,\"user\":\"bob\",\"level\":\"manage\",\"settings\":{\"ssh_port\":%d,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}}\n"
	char q[400];
	struct buf got = {0};
	audit_set_tap(r.audit, tapped, &got);
	snprintf(q, sizeof q, SET_SSH, 3101);
	char *a = ask(&r, q, strlen(q));
	CHECK_STR(a, "{\"ok\":false,\"error\":\"TCP port 3101 is in use on the unit\"}");
	CHECK_STR(buf_str(&got), "[bob via mothership: refused: settings of port 1: TCP port 3101 is in use on the unit]");
	CHECK(logged(&r, "refused: settings of port 1: SSH to port 1 and NET-A would both be on TCP port 3101"));
	audit_set_tap(r.audit, NULL, NULL);
	buf_free(&got);
	free(a);
	CHECK_INT(r.pm.cfg[0].ssh_port, 0);
	snprintf(q, sizeof q, SET_SSH, 3102);
	a = ask(&r, q, strlen(q));
	CHECK(strncmp(a, "{\"ok\":true", 10) == 0);
	free(a);
	CHECK_INT(r.pm.cfg[0].ssh_port, 3102);
	ASK(&r, "{\"op\":\"settings\",\"port\":101,\"user\":\"eve\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"no such port\"}");
	unlink(path_in(d, "systems.json"));
	rig_down(&r);
}

/* Nor on a USB console's, which mothership is told as little of. */
TEST(the_usb_consoles_ports_are_taken)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	const char *d = t_tmpdir();
	struct buf got = {0};
	char *a;
	struct usbdef def = {.n = 201, .what = "FTDI cable", .cable = true,
			     .id = {.vendor = "0403", .product = "6001", .path = "1-1.4", .iface = "00"}};
	struct buf file = {0};
	char err[300];
	portcfg_default(&def.cfg);
	usbdefs_encode(&file, &def, 1);
	put(path_in(d, "usb-consoles.json"), file.p, file.len, 0600);
	buf_free(&file);
	const struct usbmgr_opts uo = {.l = r.l, .state = d, .sys = "/nonexistent"};
	struct usbmgr *usb = usbmgr_new(&uo, err, sizeof err);
	REQUIRE(usb != NULL && usbmgr_err(usb) == NULL);
	r.ctx.usb = usb;
	audit_set_tap(r.audit, tapped, &got);
	static const char set2[] = "{\"op\":\"set\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\",\"settings\":{\"ssh_port\":3201,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}}\n";
	a = ask(&r, set2, sizeof set2 - 1);
	CHECK_STR(a, "{\"ok\":false,\"error\":\"TCP port 3201 is in use on the unit\"}");
	CHECK_STR(buf_str(&got), "[bob via mothership: refused: settings of port 2: TCP port 3201 is in use on the unit]");
	audit_set_tap(r.audit, NULL, NULL);
	buf_free(&got);
	free(a);
	ASK(&r, "{\"op\":\"settings\",\"port\":201,\"user\":\"eve\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"no such port\"}");
	a = ask(&r, "{\"op\":\"list\"}\n", 14);
	CHECK(strstr(a, "USB") == NULL && strstr(a, "201") == NULL);
	free(a);
	r.ctx.usb = NULL;
	usbmgr_free(usb);
	unlink(path_in(d, "usb-consoles.json"));
	rig_down(&r);
}

/* The alerts seen are acknowledged, those since are not; mothership gets the ring's own event
 * and no copy of the activity line. */
TEST(alerts_acknowledged)
{
	struct rig r;
	struct buf tap = {0}, ev = {0};
	uint64_t first, next, at;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	audit_set_tap(r.audit, tapped, &tap);
	for (int i = 0; i < 3; i++)
		alerts_event(r.pm.alerts, 2, "port error: x");
	const char *q = "{\"op\":\"ack\",\"port\":2,\"seen\":2,\"user\":\"bob\",\"level\":\"manage\"}\n";
	char *a = ask(&r, q, strlen(q));
	CHECK(strncmp(a, "{\"ok\":true,\"port\":{\"n\":2,", 25) == 0);
	free(a);
	struct alerts_pending p;
	alerts_get(r.pm.alerts, 2, &p);
	CHECK_INT(p.count, 1);
	CHECK(logged(&r, "bob via mothership - bob via mothership: acknowledged 2 alerts on port 2\n"));
	CHECK(tap.len == 0);
	at = evring_follow(r.ctx.events, "", 0, &first, &next);
	CHECK_INT(evring_next(r.ctx.events, &at, &ev, LEVEL_NONE, false), 1);
	CHECK(has(&ev, "\"kind\":\"ack\",\"port\":2,\"user\":\"bob via mothership\",\"text\":\"acknowledged 2 alerts\",\"count\":2}\n"));
	CHECK_INT(evring_next(r.ctx.events, &at, &ev, LEVEL_NONE, false), 0);
	ASK(&r, "{\"op\":\"ack\",\"port\":2,\"user\":\"bob\",\"level\":\"use\"}",
	    "{\"ok\":false,\"error\":\"only someone who manages the port may do that\"}");
	alerts_get(r.pm.alerts, 2, &p);
	CHECK_INT(p.count, 1);
	audit_set_tap(r.audit, NULL, NULL);
	buf_free(&tap);
	buf_free(&ev);
	rig_down(&r);
}

#define FIND(n) "{\"op\":\"findspeed\",\"port\":" #n ",\"user\":\"bob\",\"level\":\"manage\"}\n"

/* A speed is found; the port has its own line back, too when con-uplink goes half way or the
 * policy is lowered. */
TEST(the_speed_is_found)
{
	struct rig r;
	struct cli c;
	struct termios t;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	r.ctx.speed_wait_ms = 40;
	cli_open(&r, &c);
	cli_send(&r, &c, FIND(1), sizeof FIND(1) - 1);
	bool ok = false;
	for (int64_t t0 = t_mono_ms(); t_mono_ms() < t0 + 8000 && !c.eof;) {
		char b[256];
		if (read(r.p[0].m, b, sizeof b) > 0 && tcgetattr(r.p[0].s, &t) == 0) {
			const char *say = cfgetospeed(&t) == B115200 ? "\r\nswitch> " : "\xff\x80\x01\xfe~\x90";
			ok = write(r.p[0].m, say, strlen(say)) > 0;
		}
		pump(&r, &c);
	}
	CHECK(ok);
	CHECK(c.got.len > 0 && strncmp(c.got.p, "{\"ok\":true,\"found\":{\"best\":115200,\"probes\":[{", 45) == 0);
	CHECK(has(&c.got, "],\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}}\n"));
	CHECK(logged(&r, "bob via mothership: found port 1's speed: 115200 (0: none)\n"));
	cli_close(&c);
	r.ctx.speed_wait_ms = 2000;
	for (int turn = 0; turn < 2; turn++) {
		cli_open(&r, &c);
		cli_send(&r, &c, FIND(1), sizeof FIND(1) - 1);
		for (int i = 0; i < 20; i++)
			pump(&r, &c);
		ASK(&r, "{\"op\":\"findspeed\",\"port\":1,\"user\":\"bob\",\"level\":\"manage\"}",
		    "{\"ok\":false,\"error\":\"" HUB_ERR_BUSY "\"}");
		CHECK_INT(msockd_conns(&r.ctx), 1);
		if (turn == 0) {
			cli_close(&c);
		} else {
			policy(&r, "{\"ports\":\"use\"}");
			UNTIL(&r, &c, c.eof);
			CHECK_STR(buf_str(&c.got), "{\"ok\":false,\"error\":\"the unit's policy does not let mothership manage its ports\"}\n");
			cli_close(&c);
		}
		for (int i = 0; i < 200 && msockd_conns(&r.ctx) > 0; i++)
			loop_once(r.l, 5);
		CHECK_INT(msockd_conns(&r.ctx), 0);
		CHECK(tcgetattr(r.p[0].s, &t) == 0 && cfgetospeed(&t) == B9600);
	}
	/* two at once; the server closed while they run */
	policy(&r, "{\"ports\":\"manage\"}");
	struct cli d;
	cli_open(&r, &c);
	cli_send(&r, &c, FIND(1), sizeof FIND(1) - 1);
	cli_open(&r, &d);
	cli_send(&r, &d, FIND(2), sizeof FIND(2) - 1);
	for (int i = 0; i < 20; i++)
		pump(&r, &d);
	ASK(&r, "{\"op\":\"findspeed\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"the speed of 2 ports is being found for mothership already, the most at once: try again in a few seconds\"}");
	cli_close(&c);
	cli_close(&d);
	rig_down(&r);
}

TEST(events_follow)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	evring_add(r.ctx.events, 1800000000, "service", 0, NULL, NULL, "one");
	struct cli c;
	cli_open(&r, &c);
	cli_send(&r, &c, "{\"op\":\"events\"}\n", 16);
	UNTIL(&r, &c, has(&c.got, "one"));
	char want[200];
	snprintf(want, sizeof want, "{\"ok\":true}\n{\"run\":\"%s\",\"first\":1,\"next\":2}\n{\"seq\":1,", evring_run(r.ctx.events));
	CHECK(c.got.len > strlen(want) && strncmp(c.got.p, want, strlen(want)) == 0);
	ASK(&r, "{\"op\":\"event\",\"kind\":\"link\",\"text\":\"link to a up\"}", "{\"ok\":true}");
	UNTIL(&r, &c, has(&c.got, "link to a up"));
	CHECK(has(&c.got, "\"kind\":\"link\",\"text\":\"link to a up\"}\n"));
	ASK(&r, "{\"op\":\"event\",\"kind\":\"link\",\"text\":\"link to a up\"}",
	    "{\"ok\":false,\"error\":\"the same event was given less than a minute ago\"}");
	ASK(&r, "{\"op\":\"event\",\"kind\":\"link\"}", "{\"ok\":false,\"error\":\"an event has a text\"}");
	cli_close(&c);
	for (int i = 0; i < 20 && msockd_conns(&r.ctx) > 0; i++)
		loop_once(r.l, 5);
	CHECK_INT(msockd_conns(&r.ctx), 0);
	rig_down(&r);
}

/* Bytes at random, whole and cut requests: nothing breaks (the sanitizers look). */
TEST(junk)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	static const char *const seeds[] = {
		"{\"op\":\"set\",\"port\":2,\"user\":\"bob\",\"level\":\"manage\",\"settings\":{\"name\":\"a\\\"b\"},\"id\":7}\n",
		"{\"op\":\"attach\",\"port\":1,\"user\":\"bob\",\"level\":\"use\"}\n\0\0\1x\2\0\3bye",
		"{\"op\":\"events\",\"run\":\"0123456789abcdef\",\"from\":3}\n"};
	srand(7);
	for (int i = 0; i < 400; i++) {
		char b[200];
		size_t n = i % 3 == 1 ? strlen(seeds[1]) + 10 : strlen(seeds[i % 3]);
		memcpy(b, seeds[i % 3], n);
		for (int k = rand() % 4; k > 0; k--)
			b[(size_t)rand() % n] = (char)(rand() % 3 ? "{}[]\",:\\0\n "[rand() % 11] : rand());
		struct cli c;
		cli_open(&r, &c);
		(void)!send(c.fd, b, n, MSG_NOSIGNAL);
		for (int k = 0; k < 4; k++)
			pump(&r, &c);
		cli_close(&c);
		loop_once(r.l, 0);
	}
	rig_down(&r);
}

/* con-uplink asks for the policy here: the file is the service's alone. */
TEST(the_policy_is_told)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	ASK(&r, "{\"op\":\"policy\"}",
	    "{\"ok\":true,\"policy\":{\"ports\":\"\",\"shell\":\"\",\"updates\":\"\",\"restore\":\"\",\"admin\":\"\"}}");
	policy(&r, "{\"ports\":\"watch\",\"shell\":\"off\"}");
	ASK(&r, "{\"op\":\"policy\",\"user\":\"\",\"level\":\"\"}",
	    "{\"ok\":true,\"policy\":{\"ports\":\"watch\",\"shell\":\"off\",\"updates\":\"\",\"restore\":\"\",\"admin\":\"\"}}");
	policy(&r, "{\"ports\":\"all\"}");
	char *a = ask(&r, "{\"op\":\"policy\"}\n", 16);
	CHECK(strncmp(a, "{\"ok\":true,\"error\":\"", 20) == 0 && strstr(a, "is not one of none, watch, use, manage") != NULL);
	CHECK(strstr(a, ",\"policy\":{\"ports\":\"none\",\"shell\":\"off\",\"updates\":\"off\",\"restore\":\"off\",\"admin\":\"off\"}}") != NULL);
	free(a);
	rig_down(&r);
}

/* Only the account con-uplink runs as is let in, whatever the socket's mode. */
TEST(only_con_uplinks_account)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.ctx.peer_set = true;
	r.ctx.peer = geteuid();
	char *a = ask(&r, "{\"op\":\"offers\"}\n", 16);
	CHECK_STR(a, "{\"ok\":true}");
	free(a);
	r.ctx.peer = geteuid() + 1; /* the service's own account is not con-uplink's */
	a = ask(&r, "", 0);
	CHECK_STR(a, "");
	free(a);
	CHECK_INT(msockd_conns(&r.ctx), 0);
	struct stat st;
	CHECK(stat(r.sock, &st) == 0 && (st.st_mode & 0777) == 0600);
	rig_down(&r);
}

/* con-uplink taken over: it may say anything on the socket. With the policy none, no request
 * opens a port, shows, sets or ends anything, whatever name and level it gives. */
TEST(none_holds_against_con_uplink_itself)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"none\",\"shell\":\"on\",\"updates\":\"on\",\"restore\":\"on\",\"admin\":\"on\"}");
	static const char *const ops[] = {"attach", "settings", "set", "disconnect", "findspeed", "ack"};
	static const char *const users[] = {"root", "admin", "bob"};
	static const char *const levels[] = {"watch", "use", "manage"};
	char q[400];
	for (size_t o = 0; o < 6; o++)
		for (size_t u = 0; u < 3; u++)
			for (size_t v = 0; v < 3; v++) {
				snprintf(q, sizeof q, "{\"op\":\"%s\",\"user\":\"%s\",\"level\":\"%s\",\"port\":1,\"id\":1,\"settings\":"
						      "{\"name\":\"pwned\",\"baud\":1200}}\n",
					 ops[o], users[u], levels[v]);
				char *a = ask(&r, q, strlen(q));
				if (!CHECK(strncmp(a, "{\"ok\":false,", 12) == 0 && strstr(a, "policy") != NULL))
					fprintf(stderr, "  %s: %s\n", q, a);
				free(a);
			}
	ASK(&r, "{\"op\":\"ports\",\"user\":\"root\",\"level\":\"manage\"}", "{\"ok\":true,\"ports\":[]}");
	ASK(&r, "{\"op\":\"setpolicy\",\"user\":\"root\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"unknown op \\\"setpolicy\\\"\"}");
	/* a frame of typing sent all the same reaches no port */
	struct cli c;
	cli_open(&r, &c);
	const char two[] = "{\"op\":\"attach\",\"port\":1,\"user\":\"root\",\"level\":\"use\"}\n\0\0\6reboot";
	cli_send(&r, &c, two, sizeof two - 1);
	UNTIL(&r, &c, c.eof);
	cli_close(&c);
	char b[16];
	CHECK(read(r.p[0].m, b, sizeof b) <= 0);
	CHECK_STR(r.pm.cfg[0].name, "");
	char *p = slurp(r.policy, NULL);
	CHECK(p != NULL && strstr(p, "\"ports\":\"none\"") != NULL);
	free(p);
	rig_down(&r);
}

/* Not enrolled, or told to leave: con-uplink's account is served nothing, whatever it still
 * has open, and whatever the policy. */
TEST(nothing_when_not_enrolled)
{
	struct rig r;
	char on[2300], mark[2300];
	REQUIRE(rig_up(&r) == 0);
	snprintf(on, sizeof on, "%s/" MSOCK_JOINED, t_tmpdir());
	snprintf(mark, sizeof mark, "%s/%s", t_tmpdir(), MSOCK_LEAVING);
	r.ctx.enrolled = on;
	r.ctx.leaving = mark;
	policy(&r, "{\"ports\":\"manage\"}");
	static const char at[] = "{\"op\":\"attach\",\"port\":1,\"user\":\"bob\",\"level\":\"use\"}\n", ev[] = "{\"op\":\"events\"}\n";
	for (int turn = 0; turn < 2; turn++) {
		put(on, "{}", 2, 0600);
		unlink(mark);
		struct cli a, e;
		cli_open(&r, &a);
		cli_send(&r, &a, at, sizeof at - 1);
		UNTIL(&r, &a, strstr(buf_str(&a.got), "\"ok\":true") != NULL);
		cli_open(&r, &e);
		cli_send(&r, &e, ev, sizeof ev - 1);
		UNTIL(&r, &e, strstr(buf_str(&e.got), "\"next\"") != NULL);
		if (turn == 0)
			unlink(on);
		else
			put(mark, "", 0, 0600); /* mothership.json is con-uplink's to make: it does not count then */
		UNTIL(&r, &e, e.eof);
		UNTIL(&r, &a, a.eof);
		CHECK(e.eof && a.eof);
		cli_close(&a);
		cli_close(&e);
		static const char *const ops[] = {"ports", "attach", "settings", "events", "event", "policy", "offers"};
		for (int i = 0; i < 7; i++) {
			char q[200];
			snprintf(q, sizeof q, "{\"op\":\"%s\",\"user\":\"root\",\"level\":\"manage\",\"port\":1}\n", ops[i]);
			char *s = ask(&r, q, strlen(q));
			CHECK_STR(s, "{\"ok\":false,\"error\":\"this unit has not joined a mothership\"}");
			free(s);
		}
	}
	rig_down(&r);
}

/* none, set while nothing can be saved, ends what is open and is what con-uplink is told. */
TEST(a_policy_not_saved_holds)
{
	struct rig r;
	char held[2300];
	REQUIRE(rig_up(&r) == 0);
	snprintf(held, sizeof held, "%s/%s", t_tmpdir(), MPOLICY_HELD);
	r.ctx.held = held;
	policy(&r, "{\"ports\":\"manage\"}");
	struct cli a;
	static const char at[] = "{\"op\":\"attach\",\"port\":1,\"user\":\"bob\",\"level\":\"use\"}\n";
	cli_open(&r, &a);
	cli_send(&r, &a, at, sizeof at - 1);
	UNTIL(&r, &a, strstr(buf_str(&a.got), "\"ok\":true") != NULL);
	put(held, "{\"ports\":\"none\"}", 16, 0600);
	UNTIL(&r, &a, a.eof);
	CHECK(a.eof);
	cli_close(&a);
	ASK(&r, "{\"op\":\"ports\",\"user\":\"root\",\"level\":\"manage\"}", "{\"ok\":true,\"ports\":[]}");
	ASK(&r, "{\"op\":\"policy\"}",
	    "{\"ok\":true,\"policy\":{\"ports\":\"none\",\"shell\":\"\",\"updates\":\"\",\"restore\":\"\",\"admin\":\"\"}}");
	unlink(held);
	rig_down(&r);
}

/* ---- the defined systems (Go's systems_test.go), opened by the outbound client's stand-in ---- */

#define PINNED "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
#define NO_SYSTEMS "the unit's policy offers mothership none of its systems"

struct sysrig {
	struct rig r;
	struct systems *store;
	struct sysmgr *m;
	struct msetting_at at;
	struct buf told; /* what a mothership is sent of the activity's lines: "TEXT|SYSTEM|SAFE" each */
	char dir[2100], bin[2200], ids[2][40];
};

static void on_line(void *arg, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	(void)who;
	(void)from;
	buf_addf(arg, "%s|%d|%s\n", what, m != NULL ? m->system : 0, m == NULL ? "" : m->safe != NULL ? m->safe : "(withheld)");
}

static void sys_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	(void)arg;
	(void)by;
	(void)text;
	(void)m;
}

static void no_log(const char *line)
{
	(void)line;
}

static int sys_define(struct sysrig *s, int n, const char *name, const char *host, bool telnet)
{
	struct sysdef d;
	char err[300] = "";
	sysdef_init(&d);
	d.n = n;
	d.tcp_port = telnet ? 23 : 22;
	d.ssh_off = true;
	sysdef_text(&d.name, name);
	sysdef_text(&d.host, host);
	if (telnet)
		sysdef_text(&d.protocol, "telnet");
	else
		sysdef_text(&d.username, "secret-user");
	int rc = systems_set(s->store, &d, "admin", err, sizeof err);
	if (rc == 0 && !telnet && (systems_pin(s->store, n, PINNED, err, sizeof err) != 0 ||
				   systems_set_password(s->store, n, "secret-word", err, sizeof err) != 0))
		rc = -1;
	if (rc != 0)
		fprintf(stderr, "  define: %s\n", err);
	sysdef_free(&d);
	return rc;
}

static int sys_up(struct sysrig *s)
{
	static char keygen[PATH_MAX], client[2300], run[2200], askpass[4200], telnet[2300];
	static const char tel[] = "#!/bin/sh\ntrap 'echo BREAK' URG\nprintf 'login: '\nwhile :; do read -r l && echo \"got $l\"; done\n";
	char err[300], exe[4000];
	size_t n;
	memset(s, 0, sizeof *s);
	if (rig_up(&s->r) != 0)
		return -1;
	snprintf(s->dir, sizeof s->dir, "%s", t_tmpdir());
	snprintf(s->bin, sizeof s->bin, "%s/bin", s->dir);
	snprintf(run, sizeof run, "%s/sys", s->dir);
	snprintf(client, sizeof client, "%s/ssh", s->bin);
	snprintf(telnet, sizeof telnet, "%s/tel", s->bin);
	mkdir(s->bin, 0755);
	mkdir(run, 0700);
	char *fake = slurp(fixture("../systems/fake-ssh"), &n);
	ssize_t k = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (fake == NULL || k <= 0 || realpath(fixture("../systems/fake-ssh-keygen"), keygen) == NULL)
		return -1;
	exe[k] = '\0';
	*strrchr(exe, '/') = '\0';
	snprintf(askpass, sizeof askpass, "%s/../con-askpass", exe);
	put(client, fake, n, 0755);
	put(telnet, tel, sizeof tel - 1, 0755);
	free(fake);
	sysproc_min_kb = 0;
	unlink(path_in(s->dir, "systems.json"));
	for (int w = 0; w < MSET_COUNT; w++)
		unlink(path_in(s->dir, msettings[w].file));
	const struct systems_opts so = {.dir = s->dir, .l = s->r.l, .audit = sys_audit, .log = no_log, .keygen = keygen, .run = run};
	s->store = systems_open(&so, err, sizeof err);
	if (s->store == NULL)
		return -1;
	const struct sysmgr_opts mo = {.l = s->r.l, .store = s->store, .run = run, .client = client, .askpass = askpass,
				       .probe = telnet, .retry_ms = 20, .audit = sys_audit, .log = no_log};
	s->m = sysmgr_new(&mo, err, sizeof err);
	if (s->m == NULL || sys_define(s, 101, "router", "ok1.test", false) != 0 || sys_define(s, 102, "old", "old.test", true) != 0)
		return -1;
	for (int i = 0; i < 2; i++)
		snprintf(s->ids[i], sizeof s->ids[i], "%s", systems_def(s->store, 101 + i)->id);
	s->at = (struct msetting_at){.dir = s->dir};
	s->r.ctx.state_dir = s->dir;
	s->r.ctx.systems = s->m;
	s->r.ctx.settings = &s->at;
	audit_set_tap(s->r.audit, on_line, &s->told);
	return 0;
}

static void sys_down(struct sysrig *s)
{
	audit_set_tap(s->r.audit, NULL, NULL);
	buf_free(&s->told);
	msockd_close(&s->r.ctx);
	sysmgr_free(s->m);
	systems_free(s->store);
	rig_down(&s->r);
}

static void set_systems(struct sysrig *s, const char *v)
{
	char err[1300] = "";
	msetting_set(&s->at, MSET_SYSTEMS, v, err, sizeof err);
	CHECK_STR(err, "");
}

static int times_in(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s += strlen(what))
		n++;
	return n;
}

TEST(offers_systems)
{
	static struct sysrig s;
	REQUIRE(sys_up(&s) == 0);
	ASK(&s.r, "{\"op\":\"offers\"}", "{\"ok\":true,\"systems\":true}");
	s.r.ctx.systems = NULL;
	ASK(&s.r, "{\"op\":\"offers\"}", "{\"ok\":true}");
	s.r.ctx.systems = s.m;
	sys_down(&s);
}

/* One that does not know systems sees none, whatever is set; and nobody manages one. */
TEST(a_system_is_not_offered_to_an_older_mothership)
{
	static struct sysrig s;
	char q[200];
	REQUIRE(sys_up(&s) == 0);
	policy(&s.r, "{\"ports\":\"manage\"}");
	set_systems(&s, "manage");
	char *a = ask(&s.r, "{\"op\":\"ports\",\"user\":\"alice\",\"level\":\"manage\"}\n", 47);
	CHECK(times_in(a, "\"n\":") == 2 && strstr(a, "\"kind\":\"system\"") == NULL && strstr(a, "router") == NULL);
	free(a);
	ASK(&s.r, "{\"op\":\"attach\",\"port\":101,\"user\":\"alice\",\"level\":\"manage\"}", "{\"ok\":false,\"error\":\"no such port\"}");
	static const char *const ops[] = {"settings", "disconnect", "findspeed", "ack"};
	for (size_t i = 0; i < 8; i++) {
		snprintf(q, sizeof q, "{\"op\":\"%s\",\"port\":101,\"user\":\"alice\",\"level\":\"manage\",\"systems\":%s}\n", ops[i / 2],
			 i % 2 ? "true" : "false");
		a = ask(&s.r, q, strlen(q));
		CHECK_STR(a, "{\"ok\":false,\"error\":\"no such port\"}");
		free(a);
	}
	CHECK_INT(sysmgr_open(s.m), 0);
	sys_down(&s);
}

TEST(systems_not_set_are_none)
{
	static struct sysrig s;
	static const char list[] = "{\"op\":\"ports\",\"user\":\"alice\",\"level\":\"manage\",\"systems\":true}\n";
	REQUIRE(sys_up(&s) == 0);
	policy(&s.r, "{\"ports\":\"manage\"}");
	char *a = ask(&s.r, list, sizeof list - 1);
	CHECK_INT(times_in(a, "\"n\":"), 2);
	free(a);
	ASK(&s.r, "{\"op\":\"attach\",\"port\":101,\"user\":\"alice\",\"level\":\"manage\",\"systems\":true}",
	    "{\"ok\":false,\"error\":\"" NO_SYSTEMS "\"}");
	CHECK(logged(&s.r, "alice via mothership: refused: terminal on NET-A: " NO_SYSTEMS "\n"));
	CHECK(strstr(buf_str(&s.told), "|101|alice via mothership: refused: terminal on NET-A\n") != NULL);
	/* nor does a damaged file allow anything; con-uplink is told of it */
	put(path_in(s.dir, msettings[MSET_SYSTEMS].file), "{", 1, 0600);
	a = ask(&s.r, list, sizeof list - 1);
	CHECK_INT(times_in(a, "\"n\":"), 2);
	free(a);
	a = ask(&s.r, "{\"op\":\"policy\"}\n", 16);
	CHECK(strstr(a, "\"systems_set\":\"none\",\"systems_error\":\"") != NULL);
	free(a);
	set_systems(&s, "use");
	a = ask(&s.r, "{\"op\":\"policy\"}\n", 16);
	CHECK(strstr(a, "},\"systems_set\":\"use\"}") != NULL);
	free(a);
	sys_down(&s);
}

TEST(systems_listed)
{
	static struct sysrig s;
	static const struct { const char *set, *level, *access; bool host; } c[] = {
		{"use", "watch", "watch", false},    {"use", "use", "use", false},	{"use", "manage", "use", false},
		{"watch", "manage", "watch", false}, {"manage", "watch", "watch", false}, {"manage", "use", "use", false},
		{"manage", "manage", "use", true}};
	char q[200], want[400];
	REQUIRE(sys_up(&s) == 0);
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		set_systems(&s, c[i].set);
		snprintf(q, sizeof q, "{\"op\":\"ports\",\"user\":\"alice\",\"level\":\"%s\",\"systems\":true}\n", c[i].level);
		char *a = ask(&s.r, q, strlen(q));
		CHECK_INT(times_in(a, "\"n\":"), 4);
		char *at = strstr(a, "{\"n\":101,");
		if (CHECK(at != NULL)) {
			snprintf(want, sizeof want, "\"access\":\"%s\"", c[i].access);
			CHECK_INT(times_in(at, want), 2);
			CHECK(strstr(at, "\"name\":\"router\"") != NULL && strstr(at, "\"kind\":\"system\"") != NULL);
			CHECK(c[i].host == (strstr(at, "ok1.test") != NULL));
			CHECK(strstr(at, "secret") == NULL && strstr(at, "\"baud\":9600") == NULL && strstr(at, "\"cts\":true") == NULL);
			snprintf(want, sizeof want, "\"id\":\"%s\"}", s.ids[0]);
			CHECK(strstr(at, want) != NULL);
			snprintf(want, sizeof want, "\"protocol\":\"telnet\",\"id\":\"%s\"}]}", s.ids[1]);
			CHECK(strstr(at, want) != NULL);
		}
		free(a);
	}
	/* the policy's ports says nothing of the systems */
	policy(&s.r, "{\"ports\":\"none\"}");
	set_systems(&s, "watch");
	char *a = ask(&s.r, q, strlen(q));
	CHECK(strncmp(a, "{\"ok\":true,\"ports\":[{\"n\":101,", 29) == 0);
	free(a);
	/* one removed is not there */
	char err[300];
	CHECK_INT(systems_remove(s.store, 101, "admin", NULL, err, sizeof err), 0);
	a = ask(&s.r, q, strlen(q));
	CHECK(strstr(a, "{\"n\":101,") == NULL && strstr(a, "{\"n\":102,") != NULL);
	free(a);
	ASK(&s.r, "{\"op\":\"attach\",\"port\":101,\"user\":\"alice\",\"level\":\"use\",\"systems\":true}",
	    "{\"ok\":false,\"error\":\"no such port\"}");
	sys_down(&s);
}

static void open_system(struct sysrig *s, struct cli *c, int n, const char *level)
{
	char q[200];
	cli_open(&s->r, c);
	snprintf(q, sizeof q, "{\"op\":\"attach\",\"port\":%d,\"user\":\"alice\",\"level\":\"%s\",\"systems\":true}\n", n, level);
	cli_send(&s->r, c, q, strlen(q));
	UNTIL(&s->r, c, has(&c->got, "\n") || c->eof);
}

TEST(a_system_opened)
{
	static struct sysrig s;
	struct cli c;
	struct hub_presence who[HUB_MAX_CLIENTS];
	REQUIRE(sys_up(&s) == 0);
	set_systems(&s, "use");
	open_system(&s, &c, 101, "manage");
	CHECK(strncmp(buf_str(&c.got), "{\"ok\":true,\"name\":\"router\",\"access\":\"use\"}\n", 43) == 0);
	UNTIL(&s.r, &c, has(&c.got, "fake ok1.test> "));
	CHECK(has(&c.got, "fake ok1.test> "));
	cli_frame(&s.r, &c, 0, "show version\n");
	UNTIL(&s.r, &c, has(&c.got, "got: show version"));
	CHECK(has(&c.got, "got: show version"));
	REQUIRE(hub_list(sysmgr_hub(s.m, 101), who) == 1);
	CHECK_STR(who[0].user, "alice");
	CHECK_STR(who[0].via, "mothership");
	/* a break: told why not, and the session goes on */
	cli_frame(&s.r, &c, 1, "");
	UNTIL(&s.r, &c, has(&c.got, "[a system has no break]\r\n"));
	CHECK(has(&c.got, "\r\n[a system has no break]\r\n"));
	cli_frame(&s.r, &c, 0, "after\n");
	UNTIL(&s.r, &c, has(&c.got, "got: after"));
	CHECK(has(&c.got, "got: after"));
	cli_frame(&s.r, &c, 2, "closed");
	UNTIL(&s.r, &c, c.eof);
	CHECK_INT(hub_list(sysmgr_hub(s.m, 101), who), 0);
	CHECK(logged(&s.r, "alice via mothership: terminal on NET-A (use)\n"));
	CHECK(logged(&s.r, "alice via mothership: terminal on NET-A ended: closed\n"));
	CHECK(strstr(buf_str(&s.told), "alice via mothership: terminal on NET-A (use)|101|") != NULL);
	CHECK(strstr(buf_str(&s.told), "alice via mothership: terminal on NET-A ended: closed|101|alice via mothership: terminal on NET-A ended\n") != NULL);
	CHECK(strstr(buf_str(&s.told), "(withheld)") == NULL && !has(&c.got, "secret"));
	cli_close(&c);
	sys_down(&s);
}

/* Too little memory for a client: said as to people at the unit, and the service goes on. */
TEST(no_memory_for_a_client)
{
	static struct sysrig s;
	struct cli c;
	REQUIRE(sys_up(&s) == 0);
	set_systems(&s, "use");
	sysproc_min_kb = 1L << 30;
	open_system(&s, &c, 101, "manage");
	UNTIL(&s.r, &c, has(&c.got, SYSPROC_NO_ROOM));
	CHECK(has(&c.got, "\r\n[" SYSPROC_NO_ROOM "]\r\n"));
	CHECK_INT(sysmgr_open(s.m), 0);
	ASK(&s.r, "{\"op\":\"offers\"}", "{\"ok\":true,\"systems\":true}");
	sysproc_min_kb = 0;
	for (int i = 0; i < 10; i++)
		pump(&s.r, &c);
	cli_frame(&s.r, &c, 0, "\n");
	UNTIL(&s.r, &c, has(&c.got, "fake ok1.test> "));
	CHECK(has(&c.got, "fake ok1.test> "));
	cli_close(&c);
	sys_down(&s);
}

TEST(telnet_takes_a_break)
{
	static struct sysrig s;
	struct cli c;
	REQUIRE(sys_up(&s) == 0);
	set_systems(&s, "use");
	open_system(&s, &c, 102, "use");
#ifndef CON_NG_NO_TELNET
	UNTIL(&s.r, &c, has(&c.got, "login: "));
	cli_frame(&s.r, &c, 1, "");
	cli_frame(&s.r, &c, 0, "\n");
	UNTIL(&s.r, &c, has(&c.got, "BREAK"));
	CHECK(has(&c.got, "BREAK"));
#endif
	cli_close(&c);
	sys_down(&s);
}

TEST(a_system_watched_and_lowered)
{
	static struct sysrig s;
	struct cli c;
	REQUIRE(sys_up(&s) == 0);
	set_systems(&s, "watch");
	open_system(&s, &c, 101, "use");
	CHECK(has(&c.got, "\"access\":\"watch\"}\n"));
	UNTIL(&s.r, &c, has(&c.got, "watching only") && has(&c.got, "ok1.test> "));
	cli_frame(&s.r, &c, 0, "typed\n");
	cli_frame(&s.r, &c, 1, "");
	for (int i = 0; i < 60; i++)
		pump(&s.r, &c);
	CHECK(!has(&c.got, "got: typed") && !has(&c.got, "no break"));
	set_systems(&s, "none");
	UNTIL(&s.r, &c, c.eof);
	CHECK(c.eof && has(&c.got, NO_SYSTEMS));
	cli_close(&c);
	set_systems(&s, "use");
	open_system(&s, &c, 101, "use");
	policy(&s.r, "{\"ports\":\"none\"}"); /* the ports' policy has no part in it */
	for (int i = 0; i < 60; i++)
		pump(&s.r, &c);
	CHECK(!c.eof);
	set_systems(&s, "watch");
	UNTIL(&s.r, &c, has(&c.got, "only watch this system"));
	CHECK(has(&c.got, "\r\n[the unit's policy now lets mothership only watch this system: what you type is not sent]\r\n"));
	CHECK(logged(&s.r, "terminal on NET-A: watching only from now on (the unit's policy)"));
	/* removed under it: the session ends */
	char err[300];
	CHECK_INT(systems_remove(s.store, 101, "admin", NULL, err, sizeof err), 0);
	UNTIL(&s.r, &c, c.eof);
	CHECK(c.eof);
	cli_close(&c);
	sys_down(&s);
}

/* The setting decides what an events stream is told of the systems, and is looked at again. */
TEST(events_of_systems)
{
	static struct sysrig s;
	struct cli old, c;
	REQUIRE(sys_up(&s) == 0);
	const struct audit_mark safe = {.system = 101, .safe = "short line"}, closed = {.system = 101};
	cli_open(&s.r, &old);
	cli_send(&s.r, &old, "{\"op\":\"events\"}\n", 16);
	cli_open(&s.r, &c);
	cli_send(&s.r, &c, "{\"op\":\"events\",\"systems\":true}\n", 31);
	UNTIL(&s.r, &c, has(&c.got, "\"next\""));
	evring_add_marked(s.r.ctx.events, 1800000000, "audit", 0, "a", NULL, "hidden at none", &safe);
	evring_add(s.r.ctx.events, 1800000000, "audit", 0, "a", NULL, "plain one");
	UNTIL(&s.r, &c, has(&c.got, "plain one"));
	CHECK(has(&c.got, "plain one") && !has(&c.got, "short line") && !has(&c.got, "hidden"));
	set_systems(&s, "use");
	for (int i = 0; i < 30; i++)
		pump(&s.r, &c);
	evring_add_marked(s.r.ctx.events, 1800000000, "audit", 0, "a", NULL, "whole line", &safe);
	evring_add_marked(s.r.ctx.events, 1800000000, "audit", 0, "a", NULL, "for admins", &closed);
	evring_add(s.r.ctx.events, 1800000000, "audit", 0, "a", NULL, "plain two");
	UNTIL(&s.r, &c, has(&c.got, "plain two"));
	CHECK(has(&c.got, "short line") && !has(&c.got, "whole line") && !has(&c.got, "for admins"));
	set_systems(&s, "manage");
	for (int i = 0; i < 30; i++)
		pump(&s.r, &c);
	evring_add_marked(s.r.ctx.events, 1800000000, "audit", 0, "a", NULL, "whole two", &safe);
	UNTIL(&s.r, &c, has(&c.got, "whole two"));
	CHECK(has(&c.got, "whole two"));
	UNTIL(&s.r, &old, has(&old.got, "plain two"));
	CHECK(has(&old.got, "plain two") && !has(&old.got, "short line") && !has(&old.got, "whole two"));
	cli_close(&old);
	cli_close(&c);
	sys_down(&s);
}

/* ---- the USB consoles (Go's usbshown_test.go) ---- */

#define NOT_THERE "{\"ok\":false,\"error\":\"this USB console is not there\"}"

struct usbrig {
	struct rig r;
	struct usbmgr *m;
	struct msetting_at at;
	struct tpty end[2];
	char dir[2100], sys[2200], dev[2200], ids[2][USB_MID_LEN];
};

static void usb_event(void *arg, int n, const char *text, const char *safe)
{
	audit_about(((struct usbrig *)arg)->r.audit, AUDIT_EVENT, n, safe, "-", "", "%s", text);
}

static void usb_named(void *arg, int n, const char *id)
{
	evring_usb(((struct usbrig *)arg)->r.ctx.events, n, id);
}

static void usb_tap(void *arg, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	evring_add_marked(((struct usbrig *)arg)->r.ctx.events, 0, "activity", m->usb, who, from, what, m);
}

static void usb_log(const char *line)
{
	(void)line;
}

static void usb_in(struct usbrig *s, int i, const char *path, const char *serial)
{
	char node[20], p[2300];
	snprintf(node, sizeof node, "ttyACM%d", i);
	snprintf(p, sizeof p, "%s/%s", s->dev, node);
	tpty_close(&s->end[i]);
	REQUIRE(tpty_open(&s->end[i]) == 0);
	unlink(p);
	REQUIRE(symlink(s->end[i].path, p) == 0);
	tusb_plug(s->sys, node, (struct tusb){path, "00", "0403", "6001", serial, "MARKWORDS", "cdc_acm"});
}

static void usb_out(struct usbrig *s, int i, const char *path)
{
	char node[20], p[2300];
	snprintf(node, sizeof node, "ttyACM%d", i);
	snprintf(p, sizeof p, "%s/%s", s->dev, node);
	unlink(p);
	tusb_pull(s->sys, node, path);
	tpty_close(&s->end[i]);
}

static bool usb_is_open(struct usbrig *s, int n)
{
	const struct usbdef *d = usbmgr_def(s->m, n);
	for (int64_t t0 = t_mono_ms(); t_mono_ms() < t0 + 5000;) {
		if (d != NULL && usbmgr_reach(s->m, n, d->mid))
			return true;
		loop_once(s->r.l, 5);
		d = usbmgr_def(s->m, n);
	}
	return false;
}

/* The new adapter at path becomes a port (n 0), or port n's. */
static int usb_give(struct usbrig *s, int n, const char *path, const char *name)
{
	char want[80], key[64] = "", err[600] = "";
	int status;
	snprintf(want, sizeof want, "{\"key\":\"%s:", path);
	for (int64_t t0 = t_mono_ms(); key[0] == '\0' && t_mono_ms() < t0 + 5000;) {
		struct buf b = {0};
		usbmgr_view(s->m, &b);
		const char *at = strstr(buf_str(&b), want);
		if (at != NULL)
			snprintf(key, sizeof key, "%.*s", (int)strcspn(at + 8, "\""), at + 8);
		buf_free(&b);
		loop_once(s->r.l, 5);
	}
	for (int64_t t0 = t_mono_ms(); t_mono_ms() < t0 + 5000;) { /* a former adapter may be closing */
		struct usbchange *c = usbchange_new(s->m, n == 0 ? USB_SETUP : USB_ASSIGN, n, key, name, NULL, "admin");
		struct buf line = {0};
		int rc = usbchange_begin(c, &status, err, sizeof err);
		if (rc == 0)
			rc = usbchange_write(c, err, sizeof err);
		usbchange_end(c, rc, &line, err, sizeof err);
		int port = rc == 0 ? usbchange_port(c) : 0;
		usbchange_free(c);
		buf_free(&line);
		if (rc == 0)
			return port;
		loop_once(s->r.l, 5);
	}
	fprintf(stderr, "     %s\n", err);
	return 0;
}

static void usb_shown(struct usbrig *s, const char *v)
{
	char err[1300] = "";
	msetting_set(&s->at, MSET_USB, v, err, sizeof err);
	CHECK_STR(err, "");
}

/* A unit with two USB consoles, core and edge, joined, the policy's ports at manage and the switch on. */
static int usb_up(struct usbrig *s, int consoles)
{
	char err[300];
	memset(s, 0, sizeof *s);
	for (int i = 0; i < 2; i++)
		s->end[i].m = s->end[i].s = -1;
	if (rig_up(&s->r) != 0)
		return -1;
	snprintf(s->dir, sizeof s->dir, "%s", t_tmpdir());
	snprintf(s->sys, sizeof s->sys, "%s/usbsys%d", s->dir, ++tusb_num);
	snprintf(s->dev, sizeof s->dev, "%s/usbdev", s->dir);
	mkdir(s->dev, 0755);
	tusb_tree(s->sys);
	unlink(path_in(s->dir, "usb-consoles.json"));
	unlink(path_in(s->dir, USB_IDS_FILE));
	for (int w = 0; w < MSET_COUNT; w++)
		unlink(path_in(s->dir, msettings[w].file));
	put(path_in(s->dir, MSOCK_JOINED), "joined\n", 7, 0600);
	if (unitid_ensure(s->dir, err, sizeof err) != 0)
		return -1;
	evring_free(s->r.ctx.events);
	s->r.ctx.events = evring_new(100);
	const struct usbmgr_opts o = {.l = s->r.l, .state = s->dir, .sys = s->sys, .dev = s->dev, .alerts = s->r.pm.alerts, .arg = s,
				      .event = usb_event, .named = usb_named, .log = usb_log, .every_ms = 20};
	s->m = usbmgr_new(&o, err, sizeof err);
	if (s->m == NULL)
		return -1;
	s->at = (struct msetting_at){.dir = s->dir};
	msockd_close(&s->r.ctx); /* with the USB consoles from its start, as in the service */
	s->r.ctx.usb = s->m;
	s->r.ctx.settings = &s->at;
	s->r.ctx.speed_wait_ms = 40;
	if (msockd_listen(s->r.l, s->r.sock, &s->r.ctx, err, sizeof err) != 0)
		return -1;
	audit_set_tap(s->r.audit, usb_tap, s);
	policy(&s->r, "{\"ports\":\"manage\"}");
	usb_shown(s, "on");
	static const char *const paths[] = {"1-1.2", "1-1.3"}, *const serials[] = {"MARKSERIAL1", "OTHERSERIAL"}, *const names[] = {"core", "edge"};
	for (int i = 0; i < consoles; i++) {
		usb_in(s, i, paths[i], serials[i]);
		if (usb_give(s, 0, paths[i], names[i]) != 201 + i || !usb_is_open(s, 201 + i))
			return -1;
		snprintf(s->ids[i], USB_MID_LEN, "%s", usbmgr_def(s->m, 201 + i)->mid);
	}
	return 0;
}

static void usb_down(struct usbrig *s)
{
	audit_set_tap(s->r.audit, NULL, NULL);
	msockd_close(&s->r.ctx);
	usbmgr_free(s->m);
	rig_down(&s->r);
	for (int i = 0; i < 2; i++)
		tpty_close(&s->end[i]);
}

/* None of what the adapters are goes out. */
static void no_secrets(const char *s)
{
	static const char *const secrets[] = {"MARKSERIAL", "OTHERSERIAL", "MARKWORDS", "0403", "6001", "1-1."};
	for (size_t i = 0; i < sizeof secrets / sizeof secrets[0]; i++)
		if (!CHECK(strstr(s, secrets[i]) == NULL))
			fprintf(stderr, "     %s goes out: %s\n", secrets[i], s);
}

#define GOOD_LINE "\"line\":{\"baud\":115200,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}"

/* The answer to op, as from a mothership that knows USB consoles or not (id NULL: without one). */
static char *usb_ask(struct usbrig *s, const char *op, const char *level, const char *id, bool knows)
{
	char q[700];
	int n = snprintf(q, sizeof q, "{\"op\":\"%s\",\"user\":\"alice\",\"level\":\"%s\"", op, level);
	if (strcmp(op, "ports") != 0)
		n += snprintf(q + n, sizeof q - (size_t)n, ",\"port\":201");
	if (id != NULL)
		n += snprintf(q + n, sizeof q - (size_t)n, ",\"usb\":\"%s\"", id);
	if (knows)
		n += snprintf(q + n, sizeof q - (size_t)n, ",\"usb_ok\":true");
	if (strcmp(op, "set") == 0)
		n += snprintf(q + n, sizeof q - (size_t)n, ",\"settings\":{\"name\":\"new\",\"ssh_off\":true,\"ssh_port\":2222," GOOD_LINE "}");
	n += snprintf(q + n, sizeof q - (size_t)n, "}\n");
	char *a = ask(&s->r, q, (size_t)n);
	no_secrets(a);
	return a;
}

/* The list has these many ports, and known (NULL: not said) after them. */
static void usb_list(struct usbrig *s, int ports, const char *known)
{
	char *a = usb_ask(s, "ports", "manage", NULL, true);
	const char *at = strstr(a, "],\"usb_known\":");
	CHECK_INT(times_in(a, "\"n\":"), ports);
	if (known == NULL)
		CHECK(at == NULL);
	else if (CHECK(at != NULL))
		CHECK_STR(at + 14, known);
	free(a);
}

static void usb_gone(struct usbrig *s, int n)
{
	for (int64_t t0 = t_mono_ms(); t_mono_ms() < t0 + 5000 && usbmgr_reach(s->m, n, usbmgr_def(s->m, n)->mid);)
		loop_once(s->r.l, 5);
}

TEST(usb_listed_while_open)
{
	static struct usbrig s;
	char known[60], want[100];
	REQUIRE(usb_up(&s, 0) == 0);
	usb_list(&s, NPORTS, "[]}");
	usb_in(&s, 0, "1-1.2", "MARKSERIAL1");
	for (int i = 0; i < 30; i++)
		loop_once(s.r.l, 5);
	usb_list(&s, NPORTS, "[]}"); /* a new adapter is not told */
	CHECK_INT(usb_give(&s, 0, "1-1.2", ""), 201);
	CHECK(usb_is_open(&s, 201));
	snprintf(s.ids[0], USB_MID_LEN, "%s", usbmgr_def(s.m, 201)->mid);
	snprintf(known, sizeof known, "[\"%s\"]}", s.ids[0]);
	usb_list(&s, NPORTS + 1, known);
	char *a = usb_ask(&s, "ports", "manage", NULL, true), *at = strstr(a, "{\"n\":201,\"kind\":\"usb\",\"name\":\"\",\"label\":\"USB-1\",");
	snprintf(want, sizeof want, "\"id\":\"%s\"}],\"usb_known\"", s.ids[0]);
	CHECK(at != NULL && strstr(at, want) != NULL && strstr(at, "\"access\":\"manage\"") != NULL && strstr(at, "\"usb\":") == NULL);
	free(a);
	s.r.ctx.usb_unsure = true; /* the settings are in RAM: which it has is not said */
	usb_list(&s, NPORTS + 1, NULL);
	s.r.ctx.usb_unsure = false;
	usb_out(&s, 0, "1-1.2");
	usb_gone(&s, 201);
	usb_list(&s, NPORTS, known);
	usb_in(&s, 0, "1-1.2", "MARKSERIAL1");
	CHECK(usb_is_open(&s, 201));
	CHECK_STR(usbmgr_def(s.m, 201)->mid, s.ids[0]);
	usb_list(&s, NPORTS + 1, known);
	usb_down(&s);
}

/* The switch off, or a mothership that does not know them: the answers of a unit from before this. */
TEST(usb_shown_only_by_the_switch)
{
	static struct usbrig s;
	static const char *const ops[] = {"ports", "attach", "settings", "set", "disconnect", "findspeed", "ack"};
	char *before[7], known[100];
	REQUIRE(usb_up(&s, 2) == 0);
	s.r.ctx.usb = NULL;
	for (int i = 0; i < 7; i++)
		before[i] = usb_ask(&s, ops[i], "manage", NULL, false);
	s.r.ctx.usb = s.m;
	ASK(&s.r, "{\"op\":\"policy\"}", "{\"ok\":true,\"policy\":{\"ports\":\"manage\",\"shell\":\"\",\"updates\":\"\",\"restore\":\"\",\"admin\":\"\"},\"usb\":true}");
	for (int turn = 0; turn < 4; turn++) {
		if (turn == 1)
			usb_shown(&s, "off");
		else if (turn == 2)
			unlink(path_in(s.dir, msettings[MSET_USB].file)); /* joined before there was a switch */
		else if (turn == 3)
			put(path_in(s.dir, msettings[MSET_USB].file), "{", 1, 0600);
		for (int i = 0; i < 7; i++) {
			char *a = usb_ask(&s, ops[i], "manage", turn > 0 ? s.ids[0] : NULL, turn > 0);
			size_t n = strcspn(before[i], "}"); /* the serial ports' times run on */
			char *t = strstr(before[i], "\"idle_s\"");
			if (t != NULL)
				n = (size_t)(t - before[i]);
			CHECK(strncmp(a, before[i], n) == 0 && strstr(a, "usb") == NULL);
			CHECK_INT(times_in(a, "\"n\":"), times_in(before[i], "\"n\":"));
			free(a);
		}
		if (turn > 0) {
			char *a = ask(&s.r, "{\"op\":\"policy\"}\n", 16);
			CHECK(strstr(a, "\"usb\"") == NULL);
			free(a);
		}
	}
	for (int i = 0; i < 7; i++)
		free(before[i]);
	usb_shown(&s, "on");
	snprintf(known, sizeof known, "[\"%s\",\"%s\"]}", s.ids[0], s.ids[1]);
	static const char *const levels[][2] = {{"watch", "watch"}, {"use", "use"}, {"", "use"}, {"manage", "manage"}};
	for (int i = 0; i < 4; i++) {
		char p[60], want[60];
		snprintf(p, sizeof p, "{\"ports\":\"%s\"}", levels[i][0]);
		policy(&s.r, p);
		usb_list(&s, NPORTS + 2, known);
		snprintf(want, sizeof want, "\"access\":\"%s\"", levels[i][1]);
		char *a = usb_ask(&s, "ports", "manage", NULL, true), *at = strstr(a, "{\"n\":201,");
		CHECK(at != NULL && times_in(at, want) == 2);
		free(a);
	}
	policy(&s.r, "{\"ports\":\"none\"}");
	usb_list(&s, 0, NULL);
	char *a = usb_ask(&s, "attach", "use", s.ids[0], true);
	CHECK_STR(a, "{\"ok\":false,\"error\":\"the unit's policy offers mothership none of its ports\"}");
	free(a);
	policy(&s.r, "{\"ports\":\"use\"}");
	a = usb_ask(&s, "settings", "manage", s.ids[0], true);
	CHECK(strstr(a, "does not let mothership manage") != NULL);
	free(a);
	usb_down(&s);
}

/* Every request names the console by its id: else the answer is one, and nothing happens on the port. */
TEST(usb_by_its_id)
{
	static struct usbrig s;
	static const char *const ops[] = {"attach", "settings", "set", "disconnect", "findspeed", "ack"};
	REQUIRE(usb_up(&s, 2) == 0);
	const struct portcfg was = usbmgr_def(s.m, 201)->cfg;
	const char *const bad[] = {NULL, "", "x", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", s.ids[1]};
	for (int i = 0; i < 6; i++)
		for (int k = 0; k < 6; k++) {
			char *a = usb_ask(&s, ops[i], "manage", bad[k], true);
			CHECK_STR(a, NOT_THERE);
			free(a);
		}
	CHECK_STR(usbmgr_def(s.m, 201)->cfg.name, "core");
	for (int i = 1; i < 6; i++) {
		if (strcmp(ops[i], "disconnect") == 0)
			continue;
		char *a = usb_ask(&s, ops[i], "manage", s.ids[0], true);
		if (!CHECK(strncmp(a, "{\"ok\":true", 10) == 0))
			fprintf(stderr, "     %s: %s\n", ops[i], a);
		free(a);
	}
	const struct usbdef *d = usbmgr_def(s.m, 201);
	CHECK_STR(d->cfg.name, "new");
	CHECK_INT(d->cfg.line.baud, 115200);
	CHECK(d->cfg.ssh_off == was.ssh_off && d->cfg.ssh_port == was.ssh_port);
	CHECK_STR(d->mid, s.ids[0]);
	ahead_s += 3600; /* the record has room for refusals again */
	/* a refusal that names the other one names it to the unit's record alone */
	char q[400];
	int n = snprintf(q, sizeof q, "{\"op\":\"set\",\"user\":\"alice\",\"level\":\"manage\",\"port\":201,\"usb_ok\":true,\"usb\":\"%s\","
				     "\"settings\":{\"name\":\"edge\"," GOOD_LINE "}}\n", s.ids[0]);
	char *a = ask(&s.r, q, (size_t)n);
	CHECK_STR(a, "{\"ok\":false,\"error\":\"its name or its TCP port is in use on the unit\"}");
	free(a);
	CHECK(logged(&s.r, "USB-2"));
	usb_out(&s, 0, "1-1.2");
	usb_gone(&s, 201);
	a = usb_ask(&s, "attach", "use", s.ids[0], true);
	CHECK_STR(a, NOT_THERE);
	free(a);
	usb_down(&s);
}

static void usb_attach(struct usbrig *s, struct cli *c, const char *id)
{
	char q[200];
	int n = snprintf(q, sizeof q, "{\"op\":\"attach\",\"user\":\"alice\",\"level\":\"use\",\"port\":201,\"usb_ok\":true,\"usb\":\"%s\"}\n", id);
	cli_open(&s->r, c);
	cli_send(&s->r, c, q, (size_t)n);
	UNTIL(&s->r, c, has(&c->got, "\n") || c->eof);
}

/* A session ends when the adapter goes; the same adapter has the same id, another one that gets the port's
 * settings a new one, and nothing of the former one's lines goes out under that. */
TEST(a_usb_session_follows_the_adapter)
{
	static struct usbrig s;
	struct hub_presence who[HUB_MAX_CLIENTS];
	struct cli c;
	REQUIRE(usb_up(&s, 1) == 0);
	usb_attach(&s, &c, s.ids[0]);
	CHECK(has(&c.got, "{\"ok\":true,\"name\":\"core\",\"access\":\"use\"}\n"));
	CHECK(write(s.end[0].m, "FORMER-LINES", 12) == 12);
	UNTIL(&s.r, &c, has(&c.got, "FORMER-LINES"));
	usb_out(&s, 0, "1-1.2");
	UNTIL(&s.r, &c, c.eof);
	CHECK(c.eof && c.got.len > 12 && memcmp(c.got.p + c.got.len - 12, "\2\0\11unplugged", 12) == 0);
	CHECK_INT(hub_list(usbmgr_hub(s.m, 201), who), 0);
	cli_close(&c);
	usb_in(&s, 0, "1-1.4", "MARKSERIAL1");
	CHECK(usb_is_open(&s, 201));
	usb_attach(&s, &c, s.ids[0]);
	UNTIL(&s.r, &c, has(&c.got, "FORMER-LINES")); /* it is the same one */
	CHECK(has(&c.got, "FORMER-LINES"));
	usb_out(&s, 0, "1-1.4");
	UNTIL(&s.r, &c, c.eof);
	cli_close(&c);
	usb_in(&s, 0, "1-1.5", "OTHERSERIAL");
	CHECK_INT(usb_give(&s, 201, "1-1.5", NULL), 201);
	CHECK(usb_is_open(&s, 201));
	CHECK(strcmp(usbmgr_def(s.m, 201)->mid, s.ids[0]) != 0);
	char *a = usb_ask(&s, "attach", "use", s.ids[0], true);
	CHECK_STR(a, NOT_THERE);
	free(a);
	usb_attach(&s, &c, usbmgr_def(s.m, 201)->mid);
	CHECK(write(s.end[0].m, "NEW-LINES", 9) == 9);
	UNTIL(&s.r, &c, has(&c.got, "NEW-LINES"));
	CHECK(has(&c.got, "NEW-LINES") && !has(&c.got, "FORMER-LINES"));
	usb_shown(&s, "off");
	UNTIL(&s.r, &c, c.eof);
	CHECK(c.eof && has(&c.got, "the unit does not show its USB consoles on mothership any more"));
	CHECK_INT(hub_list(usbmgr_hub(s.m, 201), who), 0);
	cli_close(&c);
	usb_down(&s);
}

/* The texts of the events there are for a mothership that knows USB consoles or not, one a line. */
static void usb_events(struct usbrig *s, bool knows, const char *want)
{
	struct cli c;
	struct buf texts = {0};
	const char *q = knows ? "{\"op\":\"events\",\"usb_ok\":true}\n" : "{\"op\":\"events\"}\n";
	cli_open(&s->r, &c);
	cli_send(&s->r, &c, q, strlen(q));
	UNTIL(&s->r, &c, has(&c.got, "the last") || c.eof);
	no_secrets(buf_str(&c.got));
	for (const char *at = buf_str(&c.got); (at = strstr(at, "{\"seq\":")) != NULL; at++) {
		const char *t = strstr(at, "\"text\":\"") + 8;
		int n = (int)strcspn(t, "\"");
		if (strncmp(t, "the last", 8) == 0)
			break;
		buf_addf(&texts, "%.*s\n", n, t);
		char id[60];
		snprintf(id, sizeof id, "\"usb\":\"%s\"}\n", s->ids[0]);
		CHECK(strstr(at, "\"port\":201,") != NULL && strncmp(strchr(at, '\n') + 1 - strlen(id), id, strlen(id)) == 0);
	}
	CHECK_STR(texts.len > 0 ? buf_str(&texts) : "", want);
	buf_free(&texts);
	cli_close(&c);
}

TEST(events_of_usb_consoles)
{
	static struct usbrig s;
	const struct audit_mark whole = {.safe = ""};
	struct cli c;
	REQUIRE(usb_up(&s, 1) == 0);
	usb_attach(&s, &c, s.ids[0]);
	cli_frame(&s.r, &c, 2, "");
	UNTIL(&s.r, &c, c.eof);
	cli_close(&c);
	free(usb_ask(&s, "settings", "manage", "x", true)); /* a refusal */
	free(usb_ask(&s, "findspeed", "manage", s.ids[0], true));
	usb_in(&s, 1, "1-1.3", "MARKSERIAL1"); /* it says it is the same one */
	for (int64_t t0 = t_mono_ms(); t_mono_ms() < t0 + 5000 && usbmgr_def(s.m, 201)->by_serial;)
		loop_once(s.r.l, 5);
	evring_add_marked(s.r.ctx.events, 0, "alert", 201, NULL, NULL, "%LINK-DOWN", &whole);
	evring_add(s.r.ctx.events, 0, "alert", 201, NULL, NULL, "nobody decided");
	evring_add(s.r.ctx.events, 0, "service", 0, NULL, NULL, "the last");
	usb_events(&s, true, "alice via mothership: terminal on USB-1 (use)\nalice via mothership: terminal on USB-1 ended\n"
			     "USB-1: another adapter says it is the same one\n%LINK-DOWN\n");
	usb_events(&s, false, "");
	policy(&s.r, "{\"ports\":\"none\"}");
	usb_events(&s, true, "");
	policy(&s.r, "{\"ports\":\"watch\"}");
	usb_shown(&s, "off");
	usb_events(&s, true, "");
	usb_down(&s);
}

/* The adapter goes while its speed is being found, and in the midst of a session, a hundred times. */
TEST(pulled_out_under_mothership)
{
	static struct usbrig s;
	struct cli c;
	char q[200];
	REQUIRE(usb_up(&s, 1) == 0);
	s.r.ctx.speed_wait_ms = 2000;
	cli_open(&s.r, &c);
	int n = snprintf(q, sizeof q, "{\"op\":\"findspeed\",\"user\":\"alice\",\"level\":\"manage\",\"port\":201,\"usb_ok\":true,\"usb\":\"%s\"}\n", s.ids[0]);
	cli_send(&s.r, &c, q, (size_t)n);
	for (int i = 0; i < 20; i++)
		pump(&s.r, &c);
	CHECK(!c.eof);
	usb_out(&s, 0, "1-1.2");
	UNTIL(&s.r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), NOT_THERE "\n");
	cli_close(&c);
	for (int i = 0; i < 100; i++) {
		usb_in(&s, 0, "1-1.2", "MARKSERIAL1");
		if (!CHECK(usb_is_open(&s, 201)))
			break;
		usb_attach(&s, &c, s.ids[0]);
		usb_out(&s, 0, "1-1.2");
		UNTIL(&s.r, &c, c.eof);
		CHECK(c.eof && c.got.len > 9 && memcmp(c.got.p + c.got.len - 9, "unplugged", 9) == 0);
		cli_close(&c);
		ahead_s += 61; /* one plugged in too often is not opened at once */
	}
	CHECK_INT(msockd_conns(&s.r.ctx), 0);
	usb_down(&s);
}

/* A mothership's request about a unit without USB. */
TEST(no_usb_in_the_unit)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	policy(&r, "{\"ports\":\"manage\"}");
	static const char q[] = "{\"op\":\"ports\",\"user\":\"bob\",\"level\":\"manage\",\"usb_ok\":true}\n";
	char *a = ask(&r, q, sizeof q - 1);
	CHECK(times_in(a, "\"n\":") == NPORTS && strstr(a, "usb") == NULL);
	free(a);
	ASK(&r, "{\"op\":\"attach\",\"port\":201,\"user\":\"bob\",\"level\":\"use\",\"usb_ok\":true,\"usb\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}",
	    "{\"ok\":false,\"error\":\"no such port\"}");
	rig_down(&r);
}

/* ---- the restart (Go's restart_test.go) ---- */

struct powerrig {
	struct rig r;
	struct msetting_at at;
	struct power pw;
	char dir[2100], root[2200], request[2300];
};

static void joined_is(struct powerrig *p, const char *text)
{
	put(path_in(p->dir, MSOCK_JOINED), text, strlen(text), 0600);
}

static void uptime_is(struct powerrig *p, const char *text)
{
	put(path_in(p->root, "proc/uptime"), text, strlen(text), 0644);
}

static int power_up(struct powerrig *p, const char *sw, const char *admin)
{
	char j[100], err[1300] = "";
	memset(p, 0, sizeof *p);
	if (rig_up(&p->r) != 0)
		return -1;
	snprintf(p->dir, sizeof p->dir, "%s", t_tmpdir());
	snprintf(p->root, sizeof p->root, "%s/root", p->dir);
	snprintf(p->request, sizeof p->request, "%s/console/power.request", p->dir);
	mkdir(p->root, 0755);
	mkdir(path_in(p->root, "proc"), 0755);
	mkdir(path_in(p->dir, "console"), 0700);
	unlink(p->request);
	unlink(path_in(p->dir, "power.answer"));
	unlink(path_in(p->dir, "power-now"));
	unlink(path_in(p->dir, msettings[MSET_RESTART].file));
	uptime_is(p, "4000.00 1.00\n");
	joined_is(p, "joined\n");
	p->at = (struct msetting_at){.dir = p->dir};
	p->pw = (struct power){.run = p->dir, .sys_root = p->root};
	p->r.ctx.settings = &p->at;
	p->r.ctx.power = &p->pw;
	if (msetting_set(&p->at, MSET_RESTART, sw, err, sizeof err) != 0)
		return -1;
	snprintf(j, sizeof j, "{\"admin\":\"%s\"}", admin);
	policy(&p->r, j);
	return 0;
}

/* con-power's answer to what lies in its folder. */
static void power_answers(struct powerrig *p, const char *rest)
{
	char t[400];
	char *q = slurp(p->request, NULL);
	if (strcmp(rest, "ok") == 0)
		put(path_in(p->dir, "power-now"), "restart\n", 8, 0644);
	if (CHECK(q != NULL && strlen(q) > 16)) {
		int n = snprintf(t, sizeof t, "%.16s %s\n", q, rest);
		put(path_in(p->dir, "power.answer"), t, (size_t)n, 0644);
	}
	free(q);
}

#define RESTART(level) "{\"op\":\"restart\",\"user\":\"mary\",\"level\":\"" level "\"}\n"

/* Sent; the answer is not there before con-power's. */
static void ask_restart(struct powerrig *p, struct cli *c)
{
	cli_open(&p->r, c);
	cli_send(&p->r, c, RESTART("manage"), strlen(RESTART("manage")));
	UNTIL(&p->r, c, c->eof || access(p->request, F_OK) == 0);
}

TEST(a_restart_needs_both)
{
	static struct powerrig p;
	static const struct { const char *sw, *admin, *level, *damage, *want; } c[] = {
		{"on", "off", "manage", NULL, "the unit's policy does not let mothership administer it"},
		{"on", "", "manage", NULL, "the unit's policy does not let mothership administer it"},
		{"off", "on", "manage", NULL, "this unit's setting does not let mothership restart it"},
		{"off", "off", "use", NULL, "this unit's setting does not let mothership restart it"},
		{"on", "on", "use", NULL, "only an administrator may restart the unit"},
		{"on", "on", "watch", NULL, "only an administrator may restart the unit"},
		{"on", "on", "manage", "mothership-restart.json", "this unit's setting does not let mothership restart it"},
		{"on", "on", "manage", MPOLICY_FILE, "the unit's policy does not let mothership administer it"},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		char q[200], want[300];
		REQUIRE(power_up(&p, c[i].sw, c[i].admin) == 0);
		if (c[i].damage != NULL)
			put(path_in(p.dir, c[i].damage), "{", 1, 0600);
		snprintf(q, sizeof q, "{\"op\":\"restart\",\"user\":\"mary\",\"level\":\"%s\"}\n", c[i].level);
		char *a = ask(&p.r, q, strlen(q));
		snprintf(want, sizeof want, "{\"ok\":false,\"error\":\"%s\"}", c[i].want);
		CHECK_STR(a, want);
		free(a);
		CHECK(access(p.request, F_OK) != 0);
		snprintf(want, sizeof want, "mary via mothership - mary via mothership: refused: restart of the unit: %s\n", c[i].want);
		CHECK(logged(&p.r, want));
		a = ask(&p.r, "{\"op\":\"policy\"}\n", 16);
		CHECK((strstr(a, "\"restart\":true") != NULL) ==
		      (strcmp(c[i].sw, "on") == 0 && (c[i].damage == NULL || strcmp(c[i].damage, "mothership-restart.json") != 0)));
		free(a);
		rig_down(&p.r);
	}
}

TEST(a_restart_asked)
{
	static struct powerrig p;
	struct cli c;
	REQUIRE(power_up(&p, "on", "on") == 0);
	ask_restart(&p, &c);
	for (int i = 0; i < 20; i++)
		pump(&p.r, &c);
	CHECK(!c.eof && c.got.len == 0);
	char *q = slurp(p.request, NULL);
	CHECK(q != NULL && strstr(q, "restart") != NULL && strstr(q, "shutdown") == NULL);
	free(q);
	CHECK(logged(&p.r, "mary via mothership - mary via mothership: restart of the unit asked\n"));
	/* a second one while the first is under way */
	char *a = ask(&p.r, RESTART("manage"), strlen(RESTART("manage")));
	CHECK_STR(a, "{\"ok\":false,\"error\":\"" POWER_UNDER_WAY "\"}");
	free(a);
	power_answers(&p, "ok");
	UNTIL(&p.r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "{\"ok\":true}\n");
	cli_close(&c);
	rig_down(&p.r);
}

TEST(a_restart_the_unit_refuses)
{
	static struct powerrig p;
	struct cli c;
	REQUIRE(power_up(&p, "on", "on") == 0);
	uptime_is(&p, "600.00 1.00\n");
	ask_restart(&p, &c);
	power_answers(&p, "no the flash is being written");
	UNTIL(&p.r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "{\"ok\":false,\"error\":\"the flash is being written\"}\n");
	CHECK(logged(&p.r, "refused: restart of the unit: the flash is being written"));
	cli_close(&c);
	unlink(p.request);
	uptime_is(&p, "599.00 1.00\n");
	ASK(&p.r, "{\"op\":\"restart\",\"user\":\"mary\",\"level\":\"manage\"}", "{\"ok\":false,\"error\":\"" POWER_TOO_SOON "\"}");
	CHECK(access(p.request, F_OK) != 0);
	uptime_is(&p, "4000.00 1.00\n");
	/* turned off, it holds for the next request */
	char err[600];
	CHECK_INT(msetting_set(&p.at, MSET_RESTART, "off", err, sizeof err), 0);
	ASK(&p.r, "{\"op\":\"restart\",\"user\":\"mary\",\"level\":\"manage\"}",
	    "{\"ok\":false,\"error\":\"this unit's setting does not let mothership restart it\"}");
	rig_down(&p.r);
}

/* con-uplink goes while it waits: nothing is left of the connection. */
TEST(a_restart_nobody_waits_for)
{
	static struct powerrig p;
	struct cli c;
	REQUIRE(power_up(&p, "on", "on") == 0);
	ask_restart(&p, &c);
	cli_close(&c);
	for (int i = 0; i < 200 && msockd_conns(&p.r.ctx) > 0; i++)
		loop_once(p.r.l, 5);
	CHECK_INT(msockd_conns(&p.r.ctx), 0);
	power_answers(&p, "ok");
	for (int i = 0; i < 300; i++)
		loop_once(p.r.l, 2);
	rig_down(&p.r);
}

/* A request says no more than that: nothing in it can become a shutdown. */
TEST(a_restart_has_no_other_fields)
{
	static struct powerrig p;
	static const char *const more[] = {"\"kind\":\"shutdown\"", "\"text\":\"shutdown\"", "\"port\":1", "\"seen\":1", "\"systems\":true",
					   "\"settings\":\"x\"", "\"action\":\"shutdown\"", "\"id\":1", "\"from\":1", "\"run\":\"x\""};
	static const char *const ops[] = {"shutdown", "reboot", "poweroff"};
	char q[200];
	REQUIRE(power_up(&p, "on", "on") == 0);
	for (size_t i = 0; i < sizeof more / sizeof more[0]; i++) {
		snprintf(q, sizeof q, "{\"op\":\"restart\",\"user\":\"mary\",\"level\":\"manage\",%s}\n", more[i]);
		char *a = ask(&p.r, q, strlen(q));
		CHECK(strncmp(a, "{\"ok\":false,", 12) == 0);
		free(a);
	}
	for (size_t i = 0; i < 3; i++) {
		snprintf(q, sizeof q, "{\"op\":\"%s\",\"user\":\"mary\",\"level\":\"manage\"}\n", ops[i]);
		char *a = ask(&p.r, q, strlen(q));
		CHECK(strncmp(a, "{\"ok\":false,", 12) == 0);
		free(a);
	}
	CHECK(access(p.request, F_OK) != 0);
	char *src = slurp("src/msockd.c", NULL);
	CHECK(src == NULL || strcasestr(src, "shutdown") == NULL);
	free(src);
	rig_down(&p.r);
}

/* Requests cut, turned round and with bytes at random, with systems and restart in them. */
TEST(junk_with_systems)
{
	static struct sysrig s;
	static const char *const seeds[] = {
		"{\"op\":\"attach\",\"port\":101,\"user\":\"bob\",\"level\":\"use\",\"systems\":true}\n",
		"{\"op\":\"ports\",\"user\":\"bob\",\"level\":\"manage\",\"systems\":true}\n",
		"{\"op\":\"restart\",\"user\":\"bob\",\"level\":\"manage\"}\n",
		"{\"op\":\"events\",\"systems\":true,\"run\":\"0123456789abcdef\",\"from\":3}\n"};
	REQUIRE(sys_up(&s) == 0);
	set_systems(&s, "manage");
	srand(11);
	for (int i = 0; i < 400; i++) {
		char b[200];
		size_t n = strlen(seeds[i % 4]);
		memcpy(b, seeds[i % 4], n);
		for (int k = rand() % 4; k > 0; k--)
			b[(size_t)rand() % n] = (char)(rand() % 3 ? "{}[]\",:\\0\n "[rand() % 11] : rand());
		struct cli c;
		cli_open(&s.r, &c);
		(void)!send(c.fd, b, n - (i % 7 == 0 ? (size_t)rand() % n : 0), MSG_NOSIGNAL);
		for (int k = 0; k < 4; k++)
			pump(&s.r, &c);
		cli_close(&c);
		loop_once(s.r.l, 0);
	}
	sys_down(&s);
}

/* ---- the users that mothership gives ---- */

struct pushrig {
	struct rig r;
	struct store s;
	struct pushkeep *k;
	char state[1024], run[1100], ca[1100], print[PUSHSW_PRINT];
	int done;
	char why[600];
};

static void push_most(void *arg, int *ports, int *systems)
{
	(void)arg;
	*ports = *systems = LEVEL_MANAGE;
}

static void push_say(void *arg, const char *text)
{
	(void)arg;
	(void)text;
}

static void push_alert(void *arg, const char *text, const char *detail)
{
	(void)arg;
	fprintf(stderr, "alert: %s: %s\n", text, detail);
}

static bool push_may(void *arg)
{
	(void)arg;
	return true;
}

static void push_done(void *arg, const char *err)
{
	struct pushrig *p = arg;
	p->done++;
	snprintf(p->why, sizeof p->why, "%s", err != NULL ? err : "");
}

/* A unit that has joined, with an administrator of its own; the switch is off. every_ms: a list at most so often. */
static int push_up(struct pushrig *p, long every_ms)
{
	static struct pushkeep_cfg c;
	char err[600] = "", der[200];
	const struct store_opts so = {.root_is_user = true};
	memset(p, 0, sizeof *p);
	if (rig_up(&p->r) != 0)
		return -1;
	snprintf(p->state, sizeof p->state, "%.*s/state", (int)(strrchr(p->r.sock, '/') - p->r.sock), p->r.sock);
	setenv("CON_NG_RUN", p->state, 1); /* no master key */
	mkdir(p->state, 0700);
	snprintf(p->run, sizeof p->run, "%s/clear.json", p->state);
	snprintf(p->ca, sizeof p->ca, "%s/ca", p->state);
	memset(der, 0x30, sizeof der);
	put(p->ca, der, sizeof der, 0644);
	pushsw_ca_print((unsigned char *)der, sizeof der, p->print);
	put(path_in(p->state, MSOCK_JOINED), "joined\n", 7, 0600);
	if (store_open(&p->s, path_in(p->state, "users.json"), &so, err, sizeof err) != 0 ||
	    store_create(&p->s, "root1", "a password of mine", "admin", NULL, 0, NULL, 0, false, err, sizeof err) != 0) {
		fprintf(stderr, "%s\n", err);
		return -1;
	}
	c = (struct pushkeep_cfg){.state = p->state, .run = p->run, .helper = tpush_self(), .ca = p->ca, .l = p->r.l, .store = &p->s,
				  .most = push_most, .record = push_say, .alert = push_alert, .arg = p, .every_ms = every_ms, .look_ms = 20};
	p->r.ctx.pushed = p->k = pushkeep_new(&c);
	return p->k != NULL ? 0 : -1;
}

static void push_down(struct pushrig *p)
{
	rig_down(&p->r);
	store_close(&p->s);
}

static void push_on(struct pushrig *p)
{
	pushkeep_set(p->k, PUSHSW_ORDINARY, p->print, push_may, push_done, p);
	for (int i = 0; i < 3000 && p->done == 0; i++)
		loop_once(p->r.l, 10);
	CHECK_STR(p->why, "");
	CHECK_INT(p->done, 1);
}

/* con-uplink's two lines. */
static struct buf push_req(const unsigned char *block, size_t n)
{
	static const char d[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	struct buf b = {0};
	char *t = malloc(n / 3 * 4 + 8);
	size_t k = 0;
	for (size_t i = 0; i < n; i += 3) {
		unsigned v = (unsigned)block[i] << 16 | (i + 1 < n ? (unsigned)block[i + 1] << 8 : 0) | (i + 2 < n ? block[i + 2] : 0);
		t[k++] = d[v >> 18];
		t[k++] = d[v >> 12 & 63];
		t[k++] = i + 1 < n ? d[v >> 6 & 63] : '=';
		t[k++] = i + 2 < n ? d[v & 63] : '=';
	}
	buf_adds(&b, "{\"op\":\"users\"}\n{\"users\":\"");
	buf_add(&b, t, k);
	buf_adds(&b, "\"}\n");
	free(t);
	return b;
}

static void push_give(struct pushrig *p, uint64_t position, size_t pad, const char *want)
{
	size_t n;
	unsigned char *bl = tpush_block(0x30, position, pad, &n, (const char *const[]){"alice operator", NULL});
	struct buf b = push_req(bl, n);
	char *a = ask(&p->r, b.p, b.len);
	CHECK_STR(a, want);
	free(a);
	free(bl);
	buf_free(&b);
}

static char *push_ask(struct pushrig *p, const char *req)
{
	return ask(&p->r, req, strlen(req));
}

static char *mark_in(struct pushrig *p, const char *req)
{
	char *a = push_ask(p, req), *m = strstr(a, "\"users_mark\":\"");
	m = m != NULL ? strndup(m + 14, 16) : strdup("");
	free(a);
	return m;
}

#define USERS_STATE "{\"op\":\"users-state\"}\n"

TEST(users_are_taken)
{
	static struct pushrig p;
	REQUIRE(push_up(&p, 1) == 0);
	char *off = mark_in(&p, "{\"op\":\"policy\"}\n"), *a;
	CHECK_INT(strlen(off), 16);
	a = push_ask(&p, USERS_STATE);
	CHECK(strstr(a, off) != NULL && strstr(a, "\"op\":\"users-key\",\"on\":false}") != NULL);
	free(a);
	push_give(&p, 1, 0, "{\"ok\":false,\"error\":\"" PUSHKEEP_OFF "\"}");
	push_on(&p);
	char *on = mark_in(&p, "{\"op\":\"policy\"}\n");
	CHECK(strcmp(on, off) != 0);
	push_give(&p, 1, 0, "{\"ok\":true}");
	CHECK(store_lookup(&p.s, "alice") != NULL);
	char *has_mark = mark_in(&p, USERS_STATE);
	CHECK(strcmp(on, has_mark) != 0);
	a = push_ask(&p, USERS_STATE);
	CHECK(strstr(a, "\"have\":{") != NULL && strstr(a, "seed") == NULL && strstr(a, "alice") == NULL);
	free(a);
	push_give(&p, 1, 0, "{\"ok\":true}"); /* the same again */
	/* the longest goes through */
	size_t n;
	free(tpush_block(0x30, 2, 0, &n, (const char *const[]){"alice operator", NULL}));
	push_give(&p, 2, PUSHKEEP_BLOCK_MAX - n, "{\"ok\":true}");
	push_give(&p, 1, 0, "{\"ok\":false,\"error\":\"older than the list in use\"}");
	/* what is no list, or longer, is not taken, and holds no place */
	static const char *const bad[] = {"\n", "{}\n", "{\"users\":\"\"}x\n", "{\"users\":\"%%%%\"}\n", "{\"users\":\"AA\n", "{\"other\":\"AAAA\"}\n"};
	for (size_t i = 0; i < 2 * (sizeof bad / sizeof *bad); i++) {
		struct buf q = {0};
		buf_adds(&q, "{\"op\":\"users\"}\n");
		buf_adds(&q, bad[i / 2]);
		a = ask(&p.r, q.p, q.len);
		CHECK_STR(a, "{\"ok\":false,\"error\":\"" PUSHED_NOT_THIS "\"}");
		free(a);
		buf_free(&q);
	}
	struct cli c;
	const size_t most = MSOCK_USERS_LINE + 100;
	char *much = malloc(most);
	memset(much, 'A', most);
	cli_open(&p.r, &c);
	cli_send(&p.r, &c, "{\"op\":\"users\"}\n", 15);
	for (size_t at = 0; at < most && !c.eof;) {
		ssize_t k = send(c.fd, much + at, most - at, MSG_NOSIGNAL | MSG_DONTWAIT);
		at += k > 0 ? (size_t)k : 0;
		pump(&p.r, &c);
	}
	UNTIL(&p.r, &c, c.eof);
	CHECK(has(&c.got, PUSHED_LENGTH));
	cli_close(&c);
	free(much);
	CHECK(store_lookup(&p.s, "alice") != NULL);
	push_give(&p, 3, 0, "{\"ok\":true}");
	free(off);
	free(on);
	free(has_mark);
	push_down(&p);
}

/* One at work and one that waits; a third is told before it has sent a byte of its list. Whoever goes
 * leaves his place, whether his list was read or not. */
TEST(users_busy)
{
	static struct pushrig p;
	struct cli half, waits, third;
	REQUIRE(push_up(&p, 1500) == 0);
	push_on(&p);
	push_give(&p, 1, 0, "{\"ok\":true}"); /* the next begins 1.5 s after it */
	size_t n;
	unsigned char *bl = tpush_block(0x30, 2, 0, &n, NULL);
	struct buf b = push_req(bl, n);
	free(bl);
	cli_open(&p.r, &waits);
	cli_send(&p.r, &waits, b.p, b.len);
	cli_open(&p.r, &half);
	cli_send(&p.r, &half, b.p, 5000);
	for (int i = 0; i < 20; i++)
		pump(&p.r, &half);
	CHECK(!half.eof && !waits.eof);
	cli_open(&p.r, &third);
	cli_send(&p.r, &third, b.p, 15);
	UNTIL(&p.r, &third, third.eof);
	CHECK(has(&third.got, "{\"ok\":false,\"error\":\"busy\"}"));
	cli_close(&third);
	cli_close(&half);
	cli_close(&waits);
	for (int i = 0; i < 20; i++)
		loop_once(p.r.l, 5);
	CHECK(pushkeep_room(p.k, 0));
	CHECK(store_lookup(&p.s, "alice") != NULL); /* his list was dropped */
	push_give(&p, 3, 0, "{\"ok\":true}");
	/* and one who sends nothing more has his time */
	p.r.ctx.users_ms = 100;
	cli_open(&p.r, &half);
	cli_send(&p.r, &half, b.p, 5000);
	UNTIL(&p.r, &half, half.eof);
	CHECK(half.eof);
	cli_close(&half);
	buf_free(&b);
	push_down(&p);
}

TEST(no_users_taken)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	ASK(&r, "{\"op\":\"users-state\"}", "{\"ok\":false,\"error\":\"" PUSHKEEP_OFF "\"}");
	ASK(&r, "{\"op\":\"users\"}", "{\"ok\":false,\"error\":\"" PUSHKEEP_OFF "\"}");
	static const char q[] = "{\"op\":\"policy\"}\n";
	char *a = ask(&r, q, sizeof q - 1);
	CHECK(strstr(a, "users") == NULL);
	free(a);
	rig_down(&r);
}
