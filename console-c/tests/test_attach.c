/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * attachd and con-attach: the SSH side of a port session, as console/internal/attach and
 * console/cmd/con-attach (contracts §2), with Go's texts; attach_test.go's cases and the
 * plan's.
 *
 * The rig: three ports on pty pairs (tpty.h; the test plays the devices on the masters),
 * their hubs and the attach server on one loop with a fake clock, a users.json in the test's
 * directory, and the activity log. The test's clients are its own sockets, or con-attach
 * itself (con_attach_main) in a child process, the loop running in the test meanwhile.
 *
 * Identity: SO_PEERCRED gives the test's own uid on every connection; the server's uid
 * naming function (attach_ctx.uid_name) is the rig's, which records the uid it was asked
 * about and answers the name the test chose (rig.who), or none. attach_uid_name, the
 * service's own (getpwuid_r; uid 0 is root on the Opengear), is tested apart, and with the
 * test's real account in default_names_by_the_system.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "attach"
#include "tfix.h"

#include <signal.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <pwd.h>

#include "portmgr.h"
#include "attachcli.h"
#include "attachd.h"
#include "audit.h"
#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "safefile.h"
#include "saver.h"
#include "serial.h"
#include "sysmgr.h"
#include "sysproc.h"
#include "systems.h"
#include "tusb.h"
#include "usbmgr.h"
#include "users.h"
#include "tpushed.h"

#define NPORTS 3

/* ---- the rig ---- */

struct fake {
	int64_t mono_ms;
};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct fake *f = arg;
	int64_t ms = f->mono_ms + (id == CLOCK_REALTIME ? (int64_t)1796289300 * 1000 : 0);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

static time_t audit_clock(void *arg)
{
	(void)arg;
	return (time_t)1796289300; /* 2026-12-03 09:15:00 UTC */
}

struct rig {
	struct fake fk;
	struct loop *l;
	struct tpty p[NPORTS];
	char dev[NPORTS][4200];
	struct hub *h[NPORTS];
	struct store st;
	struct audit *audit;
	struct attach_ctx ctx;
	char users[4200], sock[4200], auditp[4200];
	const char *who; /* the name the rig gives any uid; NULL: none */
	uid_t as;        /* the uid it says that name has; 0: the name's in users_json */
	uid_t asked;     /* the uid it was last asked to name */
	int nasked;
};

/* The uids of users_json's users (and of a stranger, whom the store does not know). */
static uid_t uid_of(const char *name)
{
	static const struct {
		const char *name;
		uid_t uid;
	} t[] = {{"admin", 2000}, {"alice", 2001}, {"wanda", 2002}, {"nemo", 2003}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
		if (strcmp(t[i].name, name) == 0)
			return t[i].uid;
	return 2099;
}

static int rig_uid_name(void *arg, uid_t uid, char *name, size_t len, uid_t *as)
{
	struct rig *r = arg;
	r->asked = uid;
	r->nasked++;
	if (r->who == NULL)
		return -1;
	snprintf(name, len, "%s", r->who);
	*as = r->as != 0 ? r->as : uid_of(r->who);
	return 0;
}

static const char users_json[] =
	"{\"users\":["
	"{\"name\":\"admin\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
	"{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1,2,3]},"
	"{\"name\":\"nemo\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2003,\"ports\":[1]},"
	"{\"name\":\"wanda\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2002,\"ports\":[],\"watch\":[2]}"
	"],\"next_uid\":2004}\n";

/* users.json as another process writes it (root's con-users): a new file renamed over it. */
static void write_users(struct rig *r, const char *json)
{
	char tmp[4300];
	snprintf(tmp, sizeof tmp, "%s.new", r->users);
	put(tmp, json, strlen(json), 0600);
	CHECK(rename(tmp, r->users) == 0);
}

static int rig_up_with(struct rig *r, const char *json, bool hook)
{
	memset(r, 0, sizeof *r);
	for (int i = 0; i < NPORTS; i++)
		r->p[i].m = r->p[i].s = -1;
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(&clk);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->users, sizeof r->users, "%s/users.json", d);
	snprintf(r->sock, sizeof r->sock, "%s/attach.sock", d);
	snprintf(r->auditp, sizeof r->auditp, "%s/audit.log", d);
	unlink(r->auditp); /* a second rig in the same test starts afresh */
	write_users(r, json);
	char err[512] = "";
	struct store_opts opts = {.root_is_user = true};
	if (store_open(&r->st, r->users, &opts, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	r->audit = audit_open(r->auditp, AUDIT_CAP);
	if (r->audit == NULL)
		return -1;
	audit_set_clock(r->audit, audit_clock, NULL);
	for (int i = 0; i < NPORTS; i++) {
		if (tpty_open(&r->p[i]) != 0)
			return -1;
		snprintf(r->dev[i], sizeof r->dev[i], "%s/ttyM%d", d, i);
		unlink(r->dev[i]);
		if (symlink(r->p[i].path, r->dev[i]) != 0)
			return -1;
		struct portcfg cfg;
		portcfg_default(&cfg);
		r->h[i] = hub_new(r->l, i + 1, r->dev[i], &cfg, NULL);
		if (r->h[i] == NULL)
			return -1;
	}
	loop_once(r->l, 0); /* the opens */
	for (int i = 0; i < NPORTS; i++)
		if (hub_device_fd(r->h[i]) < 0)
			return -1;
	r->who = "alice";
	r->ctx = (struct attach_ctx){.hubs = r->h, .nhubs = NPORTS, .store = &r->st,
				     .audit = r->audit};
	if (hook) {
		r->ctx.uid_name = rig_uid_name;
		r->ctx.uid_arg = r;
	}
	if (attachd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "attachd_listen: %s\n", err);
		return -1;
	}
	return 0;
}

static int rig_up(struct rig *r)
{
	return rig_up_with(r, users_json, true);
}

static void rig_down(struct rig *r)
{
	attachd_close(&r->ctx);
	for (int i = 0; i < NPORTS; i++) {
		hub_free(r->h[i]);
		tpty_close(&r->p[i]);
	}
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
}

static void advance(struct rig *r, int64_t ms)
{
	r->fk.mono_ms += ms;
	loop_once(r->l, 0);
}

/* The device on port n (from 1) sends s. */
static void device_says(struct rig *r, int n, const char *s)
{
	CHECK(write(r->p[n - 1].m, s, strlen(s)) == (ssize_t)strlen(s));
	for (int i = 0; i < 5; i++)
		loop_once(r->l, 2);
}

/* What the device on port n received, the loop running, until want has come (or ~5 s). */
static void device_wants(struct rig *r, int n, struct buf *got, const char *want)
{
	char b[4096];
	for (int i = 0; i < 1000 && (got->len == 0 || strstr(buf_str(got), want) == NULL); i++) {
		ssize_t k = read(r->p[n - 1].m, b, sizeof b);
		if (k > 0)
			buf_add(got, b, (size_t)k);
		else
			loop_once(r->l, 5);
	}
}

/* ---- the test's own clients ---- */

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

static void cli_send(struct cli *c, const char *s, size_t n)
{
	CHECK(send(c->fd, s, n, MSG_NOSIGNAL) == (ssize_t)n);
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

static void cli_pump(struct rig *r, struct cli *c)
{
	loop_once(r->l, 2);
	if (!c->eof)
		cli_read(c);
}

static bool has(struct cli *c, const char *s)
{
	return c->got.len > 0 && strstr(buf_str(&c->got), s) != NULL;
}

#define CLI_UNTIL(r, c, cond)                                                            \
	do {                                                                             \
		for (int cu_ = 0; cu_ < 2500 && !(cond); cu_++)                          \
			cli_pump((r), (c));                                              \
	} while (0)

static void cli_close(struct cli *c)
{
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
	buf_free(&c->got);
}

/* Send line, then read to the end: what the server said. */
static const char *exchange(struct rig *r, const char *line)
{
	static char out[4][256];
	static int next;
	char *o = out[next++ % 4];
	struct cli c;
	cli_open(r, &c);
	cli_send(&c, line, strlen(line));
	CLI_UNTIL(r, &c, c.eof);
	CHECK(c.eof);
	snprintf(o, sizeof out[0], "%s", buf_str(&c.got));
	cli_close(&c);
	return o;
}

static int attached(struct rig *r, int n)
{
	struct hub_presence pr[HUB_MAX_CLIENTS];
	return hub_list(r->h[n - 1], pr);
}

/* ---- the refusals, in Go's order ---- */

/* Nothing said for 5 s: "no request". */
TEST(no_request_after_5s)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTA", 4); /* part of a line is no request either */
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, 4999);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	advance(&r, 1);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof);
	CHECK_STR(buf_str(&c.got), "ERR no request\n");
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	cli_close(&c);
	/* the connection ended before its line: no request */
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1", 8);
	shutdown(c.fd, SHUT_WR);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "ERR no request\n");
	cli_close(&c);
	rig_down(&r);
}

TEST(bad_request)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char a65[68], a500[600];
	memset(a65, 'A', 65);
	snprintf(a65 + 65, sizeof a65 - 65, "\n");
	memset(a500, 'A', 500);
	snprintf(a500 + 500, sizeof a500 - 500, "\n");
	const char *lines[] = {a65, a500, "ATTACH x\n", "HELLO\n", "ATTACH\n", "ATTACH 1 2\n",
			       "attach 1\n", "ATTACH  1\n", "ATTACH 1\r\n", "ATTACH \n",
			       "ATTACH 1 \n", " ATTACH 1\n", "ATTACH 0x1\n",
			       "ATTACH 99999999999\n", "\n"};
	for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++)
		if (!CHECK_STR(exchange(&r, lines[i]), "ERR bad request\n"))
			fprintf(stderr, "  for the line \"%.40s\"\n", lines[i]);
	CHECK_INT(r.nasked, 0); /* not even asked who: the request comes first */
	/* 65 bytes and no LF yet: refused at the 65th */
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, a65, 65);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "ERR bad request\n");
	cli_close(&c);
	/* 64 bytes is a line: "ATTACH " and 57 digits */
	char full[80];
	snprintf(full, sizeof full, "ATTACH %057d\n", 4);
	CHECK_STR(exchange(&r, full), "ERR no such port\n");
	rig_down(&r);
}

/* A uid without an account, and an account that is not a user: "not allowed" and nothing
 * else (no port data). */
TEST(not_allowed)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	device_says(&r, 1, "secret> ");
	r.who = NULL;
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed\n");
	CHECK_INT(r.nasked, 1);
	CHECK_INT(r.asked, geteuid()); /* SO_PEERCRED's */
	r.who = "stranger";
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed\n");
	/* the user comes before the port */
	CHECK_STR(exchange(&r, "ATTACH 99\n"), "ERR not allowed\n");
	CHECK_STR(exchange(&r, "ATTACH 0\n"), "ERR not allowed\n");
	/* the request before the user */
	CHECK_STR(exchange(&r, "ATTACH x\n"), "ERR bad request\n");
	CHECK_INT(attached(&r, 1), 0);
	rig_down(&r);
}

/* The store's user must have the peer's uid (R19): the right name with another uid is not
 * the user. */
TEST(none_after_a_restore)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	store_freeze(&r.st, true);
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR the settings were restored: the service is starting again\n");
	CHECK_INT(attached(&r, 1), 0);
	store_freeze(&r.st, false); /* nothing was restored */
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, attached(&r, 1) == 1);
	CHECK_INT(attached(&r, 1), 1);
	cli_close(&c);
	rig_down(&r);
}

TEST(uid_must_match)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.as = 2009;
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed\n");
	r.as = 2002; /* wanda's uid, alice's name */
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed\n");
	r.as = 2001;
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	CHECK_STR(buf_str(&c.got), "OK port-01\n");
	cli_close(&c);
	rig_down(&r);
}

TEST(no_such_port)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *lines[] = {"ATTACH 0\n", "ATTACH 4\n", "ATTACH -1\n", "ATTACH 99999\n",
			       "ATTACH 2147483647\n", "ATTACH -2147483648\n"};
	for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++)
		if (!CHECK_STR(exchange(&r, lines[i]), "ERR no such port\n"))
			fprintf(stderr, "  for the line \"%s\"\n", lines[i]);
	/* the port before the rights: nemo has port 1 only */
	r.who = "nemo";
	CHECK_STR(exchange(&r, "ATTACH 4\n"), "ERR no such port\n");
	rig_down(&r);
}

TEST(not_allowed_on_this_port)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.who = "nemo";
	CHECK_STR(exchange(&r, "ATTACH 2\n"), "ERR not allowed on this port\n");
	r.who = "wanda"; /* watches port 2 only */
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed on this port\n");
	CHECK_STR(exchange(&r, "ATTACH 3\n"), "ERR not allowed on this port\n");
	CHECK_INT(attached(&r, 1) + attached(&r, 2) + attached(&r, 3), 0);
	rig_down(&r);
}

/* The hub's refusals: a port turned off, a ninth person. */
TEST(hub_refusals)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	char err[128];
	CHECK_INT(hub_configure(r.h[1], &cfg, "admin", err, sizeof err), 0);
	CHECK_STR(exchange(&r, "ATTACH 2\n"), "ERR this port is turned off\n");
	struct cli c[HUB_MAX_CLIENTS];
	for (int i = 0; i < HUB_MAX_CLIENTS; i++) {
		cli_open(&r, &c[i]);
		cli_send(&c[i], "ATTACH 3\n", 9);
		CLI_UNTIL(&r, &c[i], has(&c[i], "\n"));
		CHECK_STR(buf_str(&c[i].got), "OK port-03\n");
	}
	CHECK_INT(attached(&r, 3), 8);
	CHECK_STR(exchange(&r, "ATTACH 3\n"), "ERR the port already has 8 people attached\n");
	for (int i = 0; i < HUB_MAX_CLIENTS; i++)
		cli_close(&c[i]);
	for (int i = 0; i < 100 && attached(&r, 3) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(attached(&r, 3), 0);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	rig_down(&r);
}

/* What the unit has left, made up (kB; -1: it cannot be told); NULL's own again: mem_real. */
static const char *mem_was;

static void mem_is(long kb)
{
	static char p[2300];
	char text[80];
	if (mem_was == NULL)
		mem_was = sysproc_meminfo;
	snprintf(p, sizeof p, "%s/meminfo", t_tmpdir());
	snprintf(text, sizeof text, "MemTotal: 48000 kB\nMemAvailable: %ld kB\n", kb);
	put(p, text, kb < 0 ? 0 : strlen(text), 0600);
	sysproc_meminfo = p;
}

static void mem_real(void)
{
	sysproc_meminfo = mem_was;
}

static void gets_in(struct rig *r)
{
	struct cli c;
	cli_open(r, &c);
	cli_send(&c, "ATTACH 2\n", 9);
	CLI_UNTIL(r, &c, has(&c, "\n"));
	CHECK_STR(buf_str(&c.got), "OK port-02\n");
	cli_close(&c);
}

/* A unit short of memory: no new session, for an administrator at a lower mark than for
 * others; the sessions open stay. Not known: nobody is refused for it. */
TEST(short_of_memory)
{
	struct rig r;
	struct cli c;
	static const char no[] = "ERR the unit is short of memory: no new session now; close one, or try again in a minute\n";
	REQUIRE(rig_up(&r) == 0);
	mem_is(SYSPROC_SESSION_KB);
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	CHECK_STR(buf_str(&c.got), "OK port-01\n");
	mem_is(SYSPROC_SESSION_KB - 1);
	CHECK_STR(exchange(&r, "ATTACH 2\n"), no);
	CHECK_STR(exchange(&r, "ATTACH 4\n"), "ERR no such port\n");
	r.who = "wanda";
	CHECK_STR(exchange(&r, "ATTACH 2\n"), no);
	r.who = "admin";
	mem_is(SYSPROC_ADMIN_KB);
	gets_in(&r);
	mem_is(SYSPROC_ADMIN_KB - 1);
	CHECK_STR(exchange(&r, "ATTACH 2\n"), no);
	r.who = "alice";
	mem_is(-1);
	gets_in(&r);
	mem_is(0);
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 5);
	CHECK_INT(attached(&r, 1), 1);
	cli_close(&c);
	mem_real();
	rig_down(&r);
}

/* At most ATTACH_MAX_SESSIONS (16) sessions in all, across the ports (the C port's bound for
 * a 64 MB unit, contracts §2; Go has none): the 17th is refused, watching or not, after the
 * user's own checks; a place freed is taken again. */
TEST(total_session_cap)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	CHECK_INT(ATTACH_MAX_SESSIONS, 16);
	struct cli c[2 * HUB_MAX_CLIENTS];
	for (int i = 0; i < 2 * HUB_MAX_CLIENTS; i++) {
		const char *line = i < HUB_MAX_CLIENTS ? "ATTACH 1\n" : "ATTACH 2\n";
		cli_open(&r, &c[i]);
		cli_send(&c[i], line, strlen(line));
		CLI_UNTIL(&r, &c[i], has(&c[i], "\n"));
		CHECK_STR(buf_str(&c[i].got), i < HUB_MAX_CLIENTS ? "OK port-01\n" : "OK port-02\n");
	}
	CHECK_INT(attached(&r, 1), 8);
	CHECK_INT(attached(&r, 2), 8);
	CHECK_STR(exchange(&r, "ATTACH 3\n"), "ERR the unit already has 16 sessions attached\n");
	CHECK_INT(attached(&r, 3), 0);
	r.who = "wanda"; /* watching port 2 only: refused the same */
	CHECK_STR(exchange(&r, "ATTACH 2\n"), "ERR the unit already has 16 sessions attached\n");
	CHECK_STR(exchange(&r, "ATTACH 3\n"), "ERR not allowed on this port\n");
	r.who = "alice";
	CHECK_STR(exchange(&r, "ATTACH 4\n"), "ERR no such port\n");
	CHECK_INT(attachd_sessions(&r.ctx), 16);
	/* one leaves: its place is free again */
	cli_close(&c[0]);
	for (int i = 0; i < 100 && attached(&r, 1) > 7; i++)
		loop_once(r.l, 2);
	CHECK_INT(attached(&r, 1), 7);
	struct cli more;
	cli_open(&r, &more);
	cli_send(&more, "ATTACH 3\n", 9);
	CLI_UNTIL(&r, &more, has(&more, "\n"));
	CHECK_STR(buf_str(&more.got), "OK port-03\n");
	/* one the hub ends (a manager's disconnect) frees its place once its end is sent */
	struct hub_presence pr[HUB_MAX_CLIENTS];
	REQUIRE(hub_list(r.h[2], pr) == 1);
	CHECK_INT(hub_disconnect(r.h[2], pr[0].id, "admin"), 0);
	CLI_UNTIL(&r, &more, more.eof);
	CHECK(more.eof);
	cli_close(&more);
	cli_open(&r, &more);
	cli_send(&more, "ATTACH 3\n", 9);
	CLI_UNTIL(&r, &more, has(&more, "\n"));
	CHECK_STR(buf_str(&more.got), "OK port-03\n");
	cli_close(&more);
	for (int i = 1; i < 2 * HUB_MAX_CLIENTS; i++)
		cli_close(&c[i]);
	for (int i = 0; i < 200 && attachd_sessions(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	rig_down(&r);
}

/* PEOPLE: how many are on the ports, the web page's and those who only watch too; an answer also while
 * every place is taken. Nothing is recorded of it. (Asked by this account, as root is not at hand.) */
TEST(people)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.who = NULL; /* it is no user's question */
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 0\n");
	CHECK_STR(exchange(&r, "PEOPLE 1\n"), "ERR bad request\n");
	CHECK_STR(exchange(&r, "PEOPLES\n"), "ERR bad request\n");
	r.who = "alice";
	struct cli c[2 * HUB_MAX_CLIENTS + 1];
	int n = 0;
	for (; n < 2 * HUB_MAX_CLIENTS; n++) {
		const char *line = n < HUB_MAX_CLIENTS ? "ATTACH 1\n" : "ATTACH 2\n";
		cli_open(&r, &c[n]);
		cli_send(&c[n], line, strlen(line));
		CLI_UNTIL(&r, &c[n], has(&c[n], "\n"));
	}
	CHECK_STR(exchange(&r, "ATTACH 3\n"), "ERR the unit already has 16 sessions attached\n");
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 16\n");
	while (--n > 0)
		cli_close(&c[n]);
	for (int i = 0; i < 200 && attachd_sessions(&r.ctx) > 1; i++)
		loop_once(r.l, 2);
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 1\n");
	cli_close(&c[0]);
	for (int i = 0; i < 200 && attachd_sessions(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	r.who = "wanda"; /* watches only */
	cli_open(&r, &c[0]);
	cli_send(&c[0], "ATTACH 2\n", 9);
	CLI_UNTIL(&r, &c[0], has(&c[0], "\n"));
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 1\n");
	cli_close(&c[0]);
	char *log = slurp(r.auditp, NULL);
	CHECK(log == NULL || strstr(log, "PEOPLE") == NULL);
	free(log);
	rig_down(&r);
}

/* PORTS: what the person may open, and nothing about the rest. */
TEST(ports)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	CHECK_STR(exchange(&r, "PORTS\n"), "OK 3\n1\t\ton\n2\t\ton\n3\t\ton\n");
	CHECK_STR(exchange(&r, "PORTS 1\n"), "ERR bad request\n");
	r.who = "wanda";
	CHECK_STR(exchange(&r, "PORTS\n"), "OK 1\n2\t\ton\twatch\n");
	r.who = NULL;
	CHECK_STR(exchange(&r, "PORTS\n"), "ERR not allowed\n");
	r.who = "alice";
	static struct portmgr named; /* a name with what a terminal would obey */
	snprintf(named.cfg[0].name, sizeof named.cfg[0].name, "core \x1b[2J\xc3\xa9");
	r.ctx.ports = &named;
	struct portcfg off;
	portcfg_default(&off);
	off.off = true;
	char err[300];
	CHECK_INT(hub_configure(r.h[1], &off, "admin", err, sizeof err), 0);
	CHECK_STR(exchange(&r, "PORTS\n"), "OK 3\n1\tcore ?[2J\xc3\xa9\ton\n2\t\toff\n3\t\ton\n");
	r.ctx.ports = NULL;
	rig_down(&r);
}

static int some_open(void *arg) { return *(int *)arg; }

/* PEOPLE counts the systems that are open through a port of the unit, beside whoever is on a port. */
TEST(people_openings)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	int open = 0;
	r.ctx.openings = some_open;
	r.ctx.openings_arg = &open;
	r.who = "alice";
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 0\n");
	open = 3;
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 3\n");
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	CHECK_STR(exchange(&r, "PEOPLE\n"), "OK 4\n");
	cli_close(&c);
	rig_down(&r);
}

/* ---- sessions ---- */

TEST(ok_port_03)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	device_says(&r, 3, "boot done\r\nrtr> ");
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 3\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "rtr> "));
	CHECK_STR(buf_str(&c.got), "OK port-03\nboot done\r\nrtr> "); /* the scrollback */
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h[2], pr), 1);
	CHECK_STR(pr[0].user, "alice");
	CHECK_STR(pr[0].via, "ssh");
	/* typing reaches port 3's device only */
	cli_send(&c, "show ver\r", 9);
	struct buf dev = {0};
	device_wants(&r, 3, &dev, "show ver\r");
	CHECK_STR(buf_str(&dev), "show ver\r");
	char b[16];
	CHECK(read(r.p[0].m, b, sizeof b) < 0 && read(r.p[1].m, b, sizeof b) < 0);
	/* the device's output, live */
	device_says(&r, 3, "v1.2\r\n");
	CLI_UNTIL(&r, &c, has(&c, "v1.2"));
	CHECK(has(&c, "rtr> v1.2\r\n"));
	/* leaving frees the place, and is recorded */
	cli_close(&c);
	for (int i = 0; i < 100 && attached(&r, 3) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(attached(&r, 3), 0);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	static const char want[] = "2026-12-03 09:15:00 alice - ssh session on port 3\n"
				   "2026-12-03 09:15:00 alice - ssh session on port 3 ended\n";
	CHECK(same_bytes(r.auditp, want, sizeof want - 1, "want"));
	buf_free(&dev);
	rig_down(&r);
}

/* What follows the line in the same write is the session's: typed to the device. */
TEST(bytes_after_the_line_are_typing)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\nenable\r", 16);
	struct buf dev = {0};
	device_wants(&r, 1, &dev, "enable\r");
	CHECK_STR(buf_str(&dev), "enable\r");
	cli_pump(&r, &c);
	CHECK_STR(buf_str(&c.got), "OK port-01\n");
	buf_free(&dev);
	cli_close(&c);
	rig_down(&r);
}

/* A watcher is told so after OK; what they type is read and thrown away. */
TEST(watch_only)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.who = "wanda";
	device_says(&r, 2, "sw> ");
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 2\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "sw> "));
	CHECK_STR(buf_str(&c.got),
		  "OK port-02\n\r\n[watching only: what you type is not sent]\r\nsw> ");
	struct hub_presence pr[HUB_MAX_CLIENTS];
	CHECK_INT(hub_list(r.h[1], pr), 1);
	CHECK_STR(pr[0].via, "ssh, watching");
	char big[10000];
	memset(big, 'z', sizeof big);
	for (int i = 0; i < 10; i++) {
		cli_send(&c, big, sizeof big);
		for (int k = 0; k < 5; k++)
			cli_pump(&r, &c);
	}
	device_says(&r, 2, "from the device\r\n");
	CLI_UNTIL(&r, &c, has(&c, "from the device"));
	CHECK(!c.eof);
	char b[16];
	CHECK(read(r.p[1].m, b, sizeof b) < 0 && errno == EAGAIN);
	cli_close(&c);
	rig_down(&r);
}

/* ---- the 10 s recheck ---- */

static void recheck_case(const char *who, int port, const char *json, const char *why)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.who = who;
	struct cli c;
	char line[32];
	snprintf(line, sizeof line, "ATTACH %d\n", port);
	cli_open(&r, &c);
	cli_send(&c, line, strlen(line));
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	write_users(&r, json);
	advance(&r, 9999);
	cli_pump(&r, &c);
	CHECK(!c.eof && !has(&c, why));
	advance(&r, 1);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof);
	CHECK(c.got.len > 0 && strstr(buf_str(&c.got), "\n") != NULL);
	const char *after = c.got.len > 0 ? strchr(buf_str(&c.got), '\n') + 1 : "";
	if (strncmp(after, ATTACH_WATCHING, strlen(ATTACH_WATCHING)) == 0)
		after += strlen(ATTACH_WATCHING);
	char want[128];
	snprintf(want, sizeof want, "\r\n[%s]\r\n", why);
	CHECK_STR(after, want);
	CHECK_INT(attached(&r, port), 0);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	char wantlog[256];
	snprintf(wantlog, sizeof wantlog,
		 "2026-12-03 09:15:00 %s - ssh session on port %d\n"
		 "2026-12-03 09:15:00 %s - ssh session on port %d ended\n", who, port, who, port);
	CHECK(same_bytes(r.auditp, wantlog, strlen(wantlog), "want"));
	cli_close(&c);
	rig_down(&r);
}

TEST(recheck_removed)
{
	recheck_case("alice", 1,
		     "{\"users\":[{\"name\":\"admin\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,"
		     "\"ports\":null}],\"next_uid\":2004}\n",
		     "this user was removed");
}

TEST(recheck_demoted_to_watch)
{
	recheck_case("alice", 1,
		     "{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,"
		     "\"ports\":[2,3],\"watch\":[1]}],\"next_uid\":2004}\n",
		     "you may now only watch this port: attach again");
}

TEST(recheck_no_longer_use)
{
	/* use, now nothing */
	recheck_case("alice", 1,
		     "{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,"
		     "\"ports\":[2,3]}],\"next_uid\":2004}\n",
		     "you may no longer use this port");
	/* watch, now nothing */
	recheck_case("wanda", 2,
		     "{\"users\":[{\"name\":\"wanda\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2002,"
		     "\"ports\":[]}],\"next_uid\":2004}\n",
		     "you may no longer use this port");
}

/* Removed and made again under the same name: a new uid, so the old session's user is
 * gone (R19). */
TEST(recheck_remade_user)
{
	recheck_case("alice", 1,
		     "{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2005,"
		     "\"ports\":[1,2,3]}],\"next_uid\":2006}\n",
		     "this user was removed");
}

/* Unchanged, or given more (watch to use): the session goes on. */
TEST(recheck_keeps)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli a, w;
	cli_open(&r, &a);
	cli_send(&a, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &a, has(&a, "\n"));
	r.who = "wanda";
	cli_open(&r, &w);
	cli_send(&w, "ATTACH 2\n", 9);
	CLI_UNTIL(&r, &w, has(&w, "]\r\n"));
	advance(&r, 10000);
	write_users(&r, "{\"users\":["
			"{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1]},"
			"{\"name\":\"wanda\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2002,\"ports\":[2]}"
			"],\"next_uid\":2004}\n");
	advance(&r, 10000);
	advance(&r, 10000);
	cli_pump(&r, &a);
	cli_pump(&r, &w);
	CHECK(!a.eof && !w.eof);
	CHECK_STR(buf_str(&a.got), "OK port-01\n");
	CHECK_STR(buf_str(&w.got), "OK port-02\n" ATTACH_WATCHING);
	CHECK_INT(attachd_sessions(&r.ctx), 2);
	cli_close(&a);
	cli_close(&w);
	rig_down(&r);
}

/* ---- ended by the hub ---- */

TEST(disconnected_by_a_manager)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	struct hub_presence pr[HUB_MAX_CLIENTS];
	REQUIRE(hub_list(r.h[0], pr) == 1);
	CHECK_INT(hub_disconnect(r.h[0], pr[0].id, "alice"), 0);
	CLI_UNTIL(&r, &c, c.eof);
	/* the hub's notice says it: no second line */
	CHECK_STR(buf_str(&c.got), "OK port-01\n\r\n[disconnected by alice]\r\n");
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	cli_close(&c);
	rig_down(&r);
}

TEST(port_turned_off)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	struct portcfg cfg;
	portcfg_default(&cfg);
	cfg.off = true;
	char err[128];
	CHECK_INT(hub_configure(r.h[0], &cfg, "bob", err, sizeof err), 0);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(buf_str(&c.got),
		  "OK port-01\n\r\n[port turned off by bob]\r\n\r\n[this port is turned off]\r\n");
	cli_close(&c);
	rig_down(&r);
}

/* The hub freed under a session: it ends with nothing said (Go's ErrClosed), and the
 * client, left to its owner (R18), is detached by it. */
TEST(hub_freed_under_a_session)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 2\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	device_says(&r, 2, "last words");
	hub_free(r.h[1]);
	r.h[1] = NULL;
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "OK port-02\nlast words");
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	cli_close(&c);
	/* a NULL entry (R19): no such port */
	CHECK_STR(exchange(&r, "ATTACH 2\n"), "ERR no such port\n");
	rig_down(&r);
}

static void pattern(unsigned char *p, size_t n, size_t from)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (unsigned char)((from + i) * 7 % 251);
}

/* The device on port n sends n bytes of pattern, as fast as the pty takes them, the loop
 * running between (the client reading nothing). */
static void device_floods(struct rig *r, int port, const unsigned char *data, size_t n)
{
	size_t off = 0;
	int idle = 0;
	while (off < n && idle < 2000) {
		ssize_t w = write(r->p[port - 1].m, data + off, n - off > 4096 ? 4096 : n - off);
		if (w > 0)
			off += (size_t)w;
		loop_once(r->l, w > 0 ? 0 : 2);
		idle = w > 0 ? 0 : idle + 1;
	}
	CHECK_INT(off, n);
	for (int i = 0; i < 50; i++)
		loop_once(r->l, 2);
}

/* A reader too slow is dropped by the hub: it still gets what was queued, then the reason,
 * then the end; the other session on the port goes on. */
TEST(slow_reader_dropped)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli slow, fast;
	cli_open(&r, &slow);
	cli_send(&slow, "ATTACH 1\n", 9);
	cli_open(&r, &fast);
	cli_send(&fast, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &fast, has(&fast, "\n"));
	REQUIRE(attached(&r, 1) == 2);
	enum { N = 1 << 20 };
	unsigned char *data = malloc(N);
	REQUIRE(data != NULL);
	pattern(data, N, 0);
	size_t off = 0;
	int idle = 0;
	while (off < N && idle < 2000) {
		ssize_t w = write(r.p[0].m, data + off, N - off > 4096 ? 4096 : N - off);
		if (w > 0)
			off += (size_t)w;
		loop_once(r.l, w > 0 ? 0 : 2);
		cli_read(&fast);
		idle = w > 0 ? 0 : idle + 1;
	}
	CHECK_INT(off, N);
	CHECK_INT(attached(&r, 1), 1); /* the slow one is out of the hub */
	CLI_UNTIL(&r, &fast, fast.got.len >= 11 + N);
	CHECK(fast.got.len == 11 + N && memcmp(fast.got.p + 11, data, N) == 0);
	CLI_UNTIL(&r, &slow, slow.eof);
	static const char why[] = "\r\n[dropped: not reading the device's output fast enough]\r\n";
	size_t wl = sizeof why - 1;
	CHECK(slow.got.len > 11 + wl && slow.got.len < 11 + N);
	CHECK(memcmp(slow.got.p, "OK port-01\n", 11) == 0);
	CHECK(memcmp(slow.got.p + slow.got.len - wl, why, wl) == 0);
	CHECK(memcmp(slow.got.p + 11, data, slow.got.len - 11 - wl) == 0);
	CHECK_INT(attachd_sessions(&r.ctx), 1);
	free(data);
	cli_close(&slow);
	cli_close(&fast);
	rig_down(&r);
}

/* A socket that takes nothing for 30 s while output waits ends its session. */
TEST(write_stall_30s)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	enum { N = 400 << 10 }; /* more than the socket holds, less than it and the queue */
	unsigned char *data = malloc(N);
	REQUIRE(data != NULL);
	pattern(data, N, 0);
	device_floods(&r, 1, data, N);
	advance(&r, ATTACH_WRITE_MS - 1);
	CHECK_INT(attachd_sessions(&r.ctx), 1);
	advance(&r, 1);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	CHECK_INT(attached(&r, 1), 0);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof && c.got.len > 11 && c.got.len < 11 + N);
	CHECK(memcmp(c.got.p + 11, data, c.got.len - 11) == 0);
	static const char want[] = "2026-12-03 09:15:00 alice - ssh session on port 1\n"
				   "2026-12-03 09:15:00 alice - ssh session on port 1 ended\n";
	CHECK(same_bytes(r.auditp, want, sizeof want - 1, "want"));
	free(data);
	cli_close(&c);
	rig_down(&r);
}

/* A socket that is slow but takes something within each 30 s is kept. */
TEST(slow_but_moving_is_kept)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	enum { N = 260 << 10 }; /* more than the socket holds, less than it and the queue */
	unsigned char *data = malloc(N);
	REQUIRE(data != NULL);
	pattern(data, N, 0);
	device_floods(&r, 1, data, N);
	/* each time just short of 30 s, it takes what the socket holds: the clock starts again */
	for (int i = 0; i < 3; i++) {
		advance(&r, ATTACH_WRITE_MS - 1);
		CHECK_INT(attachd_sessions(&r.ctx), 1);
		cli_read(&c);
		for (int k = 0; k < 5; k++)
			loop_once(r.l, 2);
	}
	CLI_UNTIL(&r, &c, c.got.len >= 11 + N);
	CHECK(c.got.len == 11 + N && memcmp(c.got.p + 11, data, N) == 0);
	CHECK_INT(attachd_sessions(&r.ctx), 1);
	free(data);
	cli_close(&c);
	rig_down(&r);
}

/* Typing the device cannot take yet waits (the socket is not read meanwhile), and goes
 * out whole and in order. */
TEST(typing_waits_for_the_device)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	enum { N = 1 << 20 };
	unsigned char *data = malloc(N), *got = malloc(N);
	REQUIRE(data != NULL && got != NULL);
	pattern(data, N, 3);
	size_t sent = 0, recvd = 0;
	/* first the device reads nothing: everything fills, and the client is held back */
	for (int i = 0, idle = 0; sent < N && idle < 50; i++) {
		ssize_t k = send(c.fd, data + sent, N - sent, MSG_NOSIGNAL);
		if (k > 0)
			sent += (size_t)k, idle = 0;
		else
			idle++;
		loop_once(r.l, 2);
	}
	CHECK(sent < N);
	/* then it reads */
	for (int idle = 0; recvd < N && idle < 2000;) {
		ssize_t k = send(c.fd, data + sent, N - sent, MSG_NOSIGNAL);
		if (k > 0)
			sent += (size_t)k;
		ssize_t m = read(r.p[0].m, got + recvd, N - recvd);
		if (m > 0)
			recvd += (size_t)m;
		idle = k > 0 || m > 0 ? 0 : idle + 1;
		loop_once(r.l, k > 0 || m > 0 ? 0 : 2);
	}
	CHECK_INT(recvd, N);
	CHECK(recvd == N && memcmp(got, data, N) == 0);
	free(data);
	free(got);
	cli_close(&c);
	rig_down(&r);
}

/* A person who leaves while their typing waits for the device is seen gone (POLLRDHUP,
 * R19), and their place on the port freed. */
TEST(gone_while_typing_waits)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	enum { N = 1 << 20 };
	unsigned char *data = malloc(N);
	REQUIRE(data != NULL);
	pattern(data, N, 5);
	size_t sent = 0;
	for (int idle = 0; sent < N && idle < 50;) {
		ssize_t k = send(c.fd, data + sent, N - sent, MSG_NOSIGNAL);
		if (k > 0)
			sent += (size_t)k, idle = 0;
		else
			idle++;
		loop_once(r.l, 2);
	}
	CHECK(sent < N); /* held back: the device reads nothing */
	CHECK_INT(attached(&r, 1), 1);
	cli_close(&c);
	for (int i = 0; i < 200 && attachd_sessions(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	CHECK_INT(attached(&r, 1), 0);
	free(data);
	rig_down(&r);
}

/* attachd_close ends every session, and records their ends. */
TEST(close_ends_the_sessions)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "\n"));
	attachd_close(&r.ctx);
	CHECK_INT(attached(&r, 1), 0);
	cli_read(&c);
	CHECK(c.eof);
	struct stat st;
	CHECK(lstat(r.sock, &st) != 0 && errno == ENOENT);
	static const char want[] = "2026-12-03 09:15:00 alice - ssh session on port 1\n"
				   "2026-12-03 09:15:00 alice - ssh session on port 1 ended\n";
	CHECK(same_bytes(r.auditp, want, sizeof want - 1, "want"));
	cli_close(&c);
	rig_down(&r); /* a second close: nothing */
}

/* The socket: mode 0660, and unixsock's rules (a live one is not taken over). */
TEST(socket_file)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct stat st;
	CHECK(stat(r.sock, &st) == 0 && S_ISSOCK(st.st_mode) && (st.st_mode & 0777) == 0660);
	struct attach_ctx other = r.ctx;
	other.srv = NULL;
	char err[4400], want[4400];
	CHECK_INT(attachd_listen(r.l, r.sock, &other, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is in use: is the service already running?", r.sock);
	CHECK_STR(err, want);
	rig_down(&r);
}

/* ---- naming the peer ---- */

TEST(uid_names)
{
	char name[64];
	/* the Opengear: uid 0 is root, whatever the accounts say */
	CHECK_INT(attach_uid_name(true, 0, name, sizeof name), 0);
	CHECK_STR(name, "root");
	/* otherwise the system's accounts */
	struct passwd pw, *res = NULL;
	char b[4096];
	int rc = attach_uid_name(false, geteuid(), name, sizeof name);
	if (getpwuid_r(geteuid(), &pw, b, sizeof b, &res) == 0 && res != NULL) {
		CHECK_INT(rc, 0);
		CHECK_STR(name, pw.pw_name);
		/* a name that does not fit is none */
		CHECK_INT(attach_uid_name(false, geteuid(), name, strlen(pw.pw_name)), -1);
	} else {
		CHECK_INT(rc, -1);
	}
	CHECK_INT(attach_uid_name(false, (uid_t)0x7ffffff0, name, sizeof name), -1);
	CHECK_INT(attach_uid_name(true, (uid_t)0x7ffffff0, name, sizeof name), -1);
}

/* Without the hook, the server names the peer by the system's accounts, and the store's
 * user must have the peer's uid. As root (the Opengear's root, uid 0) the test attaches;
 * otherwise its uid is below 2000, which no store user can have: a user with the test's own
 * name (another uid) is refused, as is a uid with no account. */
TEST(default_names_by_the_system)
{
	char me[64];
	bool known = attach_uid_name(true, geteuid(), me, sizeof me) == 0;
	char json[1024];
	struct rig r;
	if (known && geteuid() == 0) {
		snprintf(json, sizeof json, "{\"users\":[{\"name\":\"root\",\"hash\":\"x\","
			 "\"role\":\"admin\",\"uid\":0,\"ports\":null}],\"next_uid\":2000}\n");
		REQUIRE(rig_up_with(&r, json, false) == 0);
		struct cli c;
		cli_open(&r, &c);
		cli_send(&c, "ATTACH 1\n", 9);
		CLI_UNTIL(&r, &c, has(&c, "\n"));
		CHECK_STR(buf_str(&c.got), "OK port-01\n");
		struct hub_presence pr[HUB_MAX_CLIENTS];
		CHECK_INT(hub_list(r.h[0], pr), 1);
		CHECK_STR(pr[0].user, "root");
		cli_close(&c);
		rig_down(&r);
		return;
	}
	if (known && users_valid_name(me)) {
		snprintf(json, sizeof json, "{\"users\":[{\"name\":\"%s\",\"hash\":\"x\","
			 "\"role\":\"user\",\"uid\":2001,\"ports\":[1]}],\"next_uid\":2002}\n", me);
		if (rig_up_with(&r, json, false) == 0) {
			CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed\n");
			rig_down(&r);
			return;
		}
		rig_down(&r); /* a system name the store refuses */
	}
	REQUIRE(rig_up_with(&r, users_json, false) == 0);
	CHECK_STR(exchange(&r, "ATTACH 1\n"), "ERR not allowed\n");
	fprintf(stderr, "  (default_names_by_the_system: uid %u has %s)\n", (unsigned)geteuid(),
		known ? "an account the store cannot hold" : "no account");
	rig_down(&r);
}

/* ---- the signals ---- */

/* Send line and let its time pass: the answer. */
static const char *signalled(struct rig *r, const char *line)
{
	static char out[256];
	struct cli c;
	cli_open(r, &c);
	cli_send(&c, line, strlen(line));
	for (int i = 0; i < 300 && !c.eof; i++) {
		cli_pump(r, &c);
		r->fk.mono_ms += 50;
	}
	CHECK(c.eof);
	snprintf(out, sizeof out, "%s", buf_str(&c.got));
	cli_close(&c);
	return out;
}

static int lines_of(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s++)
		n++;
	return n;
}

TEST(signals)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	int fd = hub_device_fd(r.h[2]);
	char dev[16];
	int from = t_nioctls;
	CHECK_STR(signalled(&r, "BREAK 3\n"), "OK sent\n");
	int on = t_find_ioctl(fd, TIOCSBRK, from);
	CHECK(on >= 0 && t_find_ioctl(fd, TIOCCBRK, on) > on);
	CHECK_STR(signalled(&r, "DTR 3\n"), "OK sent\n");
	CHECK(t_find_ioctl(fd, TIOCMBIC, from) >= 0 && t_find_ioctl(fd, TIOCMBIS, from) >= 0);
	CHECK_INT(read(r.p[2].m, dev, sizeof dev), -1);
	from = t_nioctls;
	CHECK_STR(signalled(&r, "SYSRQ 3 h\n"), "OK sent\n");
	CHECK(t_find_ioctl(fd, TIOCSBRK, from) >= 0);
	for (int i = 0; i < 5; i++)
		loop_once(r.l, 2);
	CHECK(read(r.p[2].m, dev, sizeof dev) == 1 && dev[0] == 'h');
	/* not before its time; the sender gone, the break goes on to its end */
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "BREAK 3\n", 8);
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	CHECK_INT(attached(&r, 3), 0);
	cli_close(&c);
	for (int i = 0; i < 200 && attachd_sessions(&r.ctx) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	advance(&r, 300);
	/* four at once, no fifth; another port is free */
	struct cli four[4];
	for (int i = 0; i < 4; i++) {
		cli_open(&r, &four[i]);
		cli_send(&four[i], "BREAK 3\n", 8);
	}
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 2);
	CHECK_STR(exchange(&r, "BREAK 3\n"), "ERR other signals to this port are being sent: try again\n");
	CHECK_STR(signalled(&r, "BREAK 2\n"), "OK sent\n");
	for (int i = 0; i < 4; i++) {
		CLI_UNTIL(&r, &four[i], four[i].eof);
		CHECK_STR(buf_str(&four[i].got), "OK sent\n");
		cli_close(&four[i]);
	}
	/* a SysRq behind typing that is held (a break without end): given up */
	from = t_nioctls;
	cli_open(&r, &c);
	cli_send(&c, "SYSRQ 3 b\n", 10);
	char err[64];
	for (int i = 0; i < 60 && !c.eof; i++) {
		CHECK_INT(hub_break(r.h[2], err, sizeof err), 0);
		cli_pump(&r, &c);
		advance(&r, 200);
	}
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(buf_str(&c.got), "ERR " HUB_ERR_HELD "\n");
	cli_close(&c);
	advance(&r, 400);
	CHECK_INT(read(r.p[2].m, dev, sizeof dev), -1);
	/* a break from within a session is not recorded, a SysRq that was not sent neither */
	char *log = slurp(r.auditp, NULL);
	CHECK(log != NULL && lines_of(log, "\n") == 2);
	CHECK(log != NULL && strstr(log, " alice - DTR dropped on port 3 by SSH\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice - SysRq h sent to port 3 by SSH\n") != NULL);
	free(log);
	/* every command is, with its address; the port's name is in the answer */
	static struct portmgr pm;
	strcpy(pm.cfg[2].name, "core-switch");
	r.ctx.ports = &pm;
	CHECK_STR(signalled(&r, "BREAK 3 192.0.2.7\n"), "OK sent core-switch\n");
	CHECK_STR(signalled(&r, "BREAK 2 -\n"), "OK sent\n");
	CHECK_STR(signalled(&r, "DTR 3 2001:db8::7\n"), "OK sent core-switch\n");
	CHECK_STR(signalled(&r, "SYSRQ 3 b 192.0.2.7\n"), "OK sent core-switch\n");
	log = slurp(r.auditp, NULL);
	CHECK(log != NULL && lines_of(log, "\n") == 6);
	CHECK(log != NULL && strstr(log, " alice 192.0.2.7 break sent to port 3 by SSH\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice - break sent to port 2 by SSH\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice 2001:db8::7 DTR dropped on port 3 by SSH\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice 192.0.2.7 SysRq b sent to port 3 by SSH\n") != NULL);
	free(log);
	rig_down(&r);
}

/* A SysRq that waits (here: for a break to end) is given up with its connection, and refused when
 * the rights or the port are others by the end of the wait. */
TEST(signals_after_a_wait)
{
	static const char *const users[] = {
		NULL, /* the connection ends */
		"{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1],\"watch\":[3]}],\"next_uid\":2004}\n",
		"{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1]}],\"next_uid\":2004}\n",
		"{\"users\":[],\"next_uid\":2004}\n",
		"", /* the port is another */
	};
	static const char *const want[] = {"", "ERR you may only watch this port\n", "ERR not allowed on this port\n",
					   "ERR not allowed\n", "ERR the port is not open\n"};
	for (int i = 0; i < 5; i++) {
		struct rig r;
		struct cli c;
		char err[64], dev[16];
		REQUIRE(rig_up(&r) == 0);
		CHECK_INT(hub_break(r.h[2], err, sizeof err), 0);
		int from = t_nioctls;
		cli_open(&r, &c);
		cli_send(&c, "SYSRQ 3 b\n", 10);
		for (int j = 0; j < 20; j++)
			cli_pump(&r, &c);
		CHECK(!c.eof && attachd_sessions(&r.ctx) == 1);
		if (i == 0) {
			cli_close(&c);
			for (int j = 0; j < 200 && attachd_sessions(&r.ctx) > 0; j++)
				loop_once(r.l, 2);
			CHECK_INT(attachd_sessions(&r.ctx), 0);
		} else if (users[i][0] != '\0') {
			write_users(&r, users[i]);
		} else {
			struct portcfg cfg;
			portcfg_default(&cfg);
			struct hub *other = hub_new(r.l, 3, r.dev[2], &cfg, NULL);
			REQUIRE(other != NULL);
			for (int j = 0; j < 5; j++)
				loop_once(r.l, 2);
			hub_free(r.h[2]);
			r.h[2] = other;
		}
		for (int j = 0; j < 50; j++) {
			advance(&r, 50);
			if (i > 0)
				cli_pump(&r, &c);
		}
		if (i > 0) {
			CHECK_STR(buf_str(&c.got), want[i]);
			cli_close(&c);
		}
		for (int j = from; j < t_nioctls; j++)
			CHECK(t_ioctls[j].req != TIOCSBRK);
		CHECK_INT(read(r.p[2].m, dev, sizeof dev), -1);
		char *log = slurp(r.auditp, NULL);
		CHECK(log == NULL || strstr(log, "SysRq") == NULL);
		free(log);
		rig_down(&r);
	}
}

/* Gone before the service came to look (a stall): what was asked is not sent. */
TEST(signals_of_who_has_gone)
{
	static const char *const lines[] = {"BREAK 3 -\n", "DTR 3 -\n", "SYSRQ 3 b -\n"};
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	int from = t_nioctls;
	for (int i = 0; i < 3; i++) {
		struct cli c;
		cli_open(&r, &c);
		cli_send(&c, lines[i], strlen(lines[i]));
		cli_close(&c);
	}
	for (int i = 0; i < 50; i++)
		advance(&r, 50);
	for (int j = from; j < t_nioctls; j++)
		CHECK(t_ioctls[j].req != TIOCSBRK && t_ioctls[j].req != TIOCMBIC);
	CHECK_INT(attachd_sessions(&r.ctx), 0);
	rig_down(&r);
}

/* The people at the port are told who hung up, and who sent a SysRq; not of a break. */
TEST(signals_are_told)
{
	struct rig r;
	struct cli c;
	REQUIRE(rig_up(&r) == 0);
	r.who = "admin";
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 3\n", 9);
	CLI_UNTIL(&r, &c, has(&c, "OK "));
	r.who = "alice";
	signalled(&r, "BREAK 3 -\n");
	signalled(&r, "DTR 3 -\n");
	signalled(&r, "SYSRQ 3 b -\n");
	CLI_UNTIL(&r, &c, has(&c, "SysRq"));
	for (int i = 0; i < 5; i++)
		cli_pump(&r, &c);
	CHECK(has(&c, "\r\n[DTR dropped by alice]\r\n"));
	CHECK(has(&c, "\r\n[SysRq b sent by alice]\r\n"));
	CHECK_INT(lines_of(buf_str(&c.got), "alice"), 2);
	cli_close(&c);
	rig_down(&r);
}

TEST(signals_refused)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	int from = t_nioctls;
	static const char *const bad[] = {"BREAK\n", "BREAK 1 2\n", "BREAK x\n", "DTR 1 h\n", "SYSRQ 1\n",
					  "SYSRQ 1 z\n", "SYSRQ 1 hb\n", "SYSRQ 1  h\n", "break 1\n", "SYSRQ 1 \n",
					  "BREAK 1 192.0.2.7 1\n", "BREAK 1 192.0.2\n", "BREAK 1 \n", "DTR 1 fe80::1%eth0\n",
					  "SYSRQ 1 h h\n", "ATTACH 1 192.0.2.7\n", "ATTACH 1 -\n"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK_STR(exchange(&r, bad[i]), "ERR bad request\n");
	static const char *const what[] = {"BREAK %d\n", "SYSRQ %d h\n", "DTR %d\n"};
	struct portcfg cfg;
	char err[64], line[32];
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(hub_configure(r.h[2], &cfg, "bob", err, sizeof err), 0);
	for (int i = 0; i < 3; i++) {
#define ASK(n) (snprintf(line, sizeof line, what[i], n), exchange(&r, line))
		r.who = "wanda";
		CHECK_STR(ASK(2), "ERR you may only watch this port\n");
		CHECK_STR(ASK(1), "ERR not allowed on this port\n");
		CHECK_STR(ASK(9), "ERR no such port\n");
		CHECK_STR(ASK(101), "ERR no such port\n");
		r.who = NULL;
		CHECK_STR(ASK(1), "ERR not allowed\n");
		r.who = "alice";
		CHECK_STR(ASK(3), "ERR this port is turned off\n");
#undef ASK
	}
	for (int n = from; n < t_nioctls; n++)
		CHECK(t_ioctls[n].req != TIOCSBRK && t_ioctls[n].req != TIOCMBIC);
	rig_down(&r);
}

/* ---- con-attach ---- */

struct kid {
	pid_t pid;
	int in, out, err; /* our ends: its stdin (-1 if not a pipe), stdout, stderr */
	struct buf o, e;
	bool oeof, eeof, exited;
	int status;
};

/* Run con-attach with argv in a child; SSH_CONNECTION is sshconn (NULL: unset); its stdin is
 * the terminal at tty if not NULL, else a pipe. */
static void kid_start(struct kid *k, char *const argv[], const char *sshconn, const char *tty)
{
	memset(k, 0, sizeof *k);
	int pi[2] = {-1, -1}, po[2], pe[2];
	CHECK((tty != NULL || pipe(pi) == 0) && pipe(po) == 0 && pipe(pe) == 0);
	fflush(NULL);
	k->pid = fork();
	if (k->pid == 0) {
		int in = tty != NULL ? open(tty, O_RDWR | O_NOCTTY) : pi[0];
		dup2(in, 0);
		dup2(po[1], 1);
		dup2(pe[1], 2);
		int mine[] = {in, pi[1], po[0], po[1], pe[0], pe[1]};
		for (size_t i = 0; i < sizeof mine / sizeof mine[0]; i++)
			if (mine[i] > 2)
				close(mine[i]);
		if (sshconn != NULL)
			setenv("SSH_CONNECTION", sshconn, 1);
		else
			unsetenv("SSH_CONNECTION");
		int argc = 0;
		while (argv[argc] != NULL)
			argc++;
		int rc = con_attach_main(argc, (char **)argv);
		fflush(NULL);
		_exit(rc);
	}
	if (tty == NULL) {
		close(pi[0]);
		k->in = pi[1];
	} else {
		k->in = -1;
	}
	close(po[1]);
	close(pe[1]);
	k->out = po[0];
	k->err = pe[0];
	fcntl(k->out, F_SETFL, O_NONBLOCK);
	fcntl(k->err, F_SETFL, O_NONBLOCK);
}

static void drain(int fd, struct buf *b, bool *eof)
{
	char t[65536];
	while (!*eof) {
		ssize_t n = read(fd, t, sizeof t);
		if (n > 0)
			buf_add(b, t, (size_t)n);
		else if (n == 0 || errno != EAGAIN)
			*eof = true;
		else
			break;
	}
}

static void kid_pump(struct rig *r, struct kid *k)
{
	if (r != NULL)
		loop_once(r->l, 2);
	else
		usleep(2000);
	drain(k->out, &k->o, &k->oeof);
	drain(k->err, &k->e, &k->eeof);
	if (!k->exited && waitpid(k->pid, &k->status, WNOHANG) == k->pid)
		k->exited = true;
}

#define KID_UNTIL(r, k, cond)                                                            \
	do {                                                                             \
		for (int ku_ = 0; ku_ < 5000 && !(cond); ku_++)                          \
			kid_pump((r), (k));                                              \
	} while (0)

static bool kid_has(struct kid *k, const char *s)
{
	return k->o.len > 0 && strstr(buf_str(&k->o), s) != NULL;
}

/* Wait for it to end: its exit code (-1 if it did not exit). */
static int kid_wait(struct rig *r, struct kid *k)
{
	KID_UNTIL(r, k, k->exited && k->oeof && k->eeof);
	if (!k->exited) {
		kill(k->pid, SIGKILL);
		waitpid(k->pid, &k->status, 0);
		return -1;
	}
	return WIFEXITED(k->status) ? WEXITSTATUS(k->status) : -1;
}

static void kid_free(struct kid *k)
{
	if (k->in >= 0)
		close(k->in);
	close(k->out);
	close(k->err);
	buf_free(&k->o);
	buf_free(&k->e);
}

static const char usage[] = "usage: con-attach [-no-leave] PORT\n"
			    "       con-attach [-no-leave] -ssh\n"
			    "       con-attach        (the ports you may open)\n"
			    "PORT: a serial port's number (3), or a defined system's label (NET-A to NET-P,\n"
			    "any letter case) or number (101 to 116), or a USB console's (USB-1 to USB-16,\n"
			    "201 to 216). Ctrl-] typed twice in a row leaves the port; with -no-leave it does\n"
			    "not (what starts con-attach for an SSH login gives that). -ssh: the port of the\n"
			    "SSH connection's TCP port.\n";

/* Run con-attach with no server: its exit code, stderr in err (and stdout must be empty). */
static int run_alone(char *const argv[], const char *sshconn, char *err, size_t errlen)
{
	struct kid k;
	kid_start(&k, argv, sshconn, NULL);
	int rc = kid_wait(NULL, &k);
	snprintf(err, errlen, "%s", buf_str(&k.e));
	CHECK_STR(buf_str(&k.o), "");
	kid_free(&k);
	return rc;
}

TEST(con_attach_ssh_connection)
{
	char err[1024];
	char *ssh[] = {"con-attach", "-ssh", NULL};
	CHECK_INT(run_alone(ssh, "1.2.3.4 5 6.7.8.9 3049", err, sizeof err), 1);
	CHECK_STR(err, "con-attach: TCP port 3049 is not one of the device ports' (3001 to 3048)\n");
	CHECK_INT(run_alone(ssh, "1.2.3.4 5 6.7.8.9 3000", err, sizeof err), 1);
	CHECK_STR(err, "con-attach: TCP port 3000 is not one of the device ports' (3001 to 3048)\n");
	CHECK_INT(run_alone(ssh, "1.2.3.4 5 6.7.8.9 30x1", err, sizeof err), 1);
	CHECK_STR(err, "con-attach: TCP port 30x1 is not one of the device ports' (3001 to 3048)\n");
	CHECK_INT(run_alone(ssh, "1.2.3.4 5 6.7.8.9", err, sizeof err), 1);
	CHECK_STR(err, "con-attach: not an SSH connection to a port (SSH_CONNECTION is "
		       "\"1.2.3.4 5 6.7.8.9\")\n");
	CHECK_INT(run_alone(ssh, NULL, err, sizeof err), 1);
	CHECK_STR(err, "con-attach: not an SSH connection to a port (SSH_CONNECTION is \"\")\n");
	CHECK_INT(run_alone(ssh, "a\tb\n\xc0\x80", err, sizeof err), 1);
	CHECK_STR(err, "con-attach: not an SSH connection to a port (SSH_CONNECTION is "
		       "\"a\\tb\\n\\xc0\\x80\")\n");
	/* strings.Fields: any white space between, and at the ends */
	int port = 0;
	CHECK_INT(attach_ssh_port("  1.2.3.4\t5 \n6.7.8.9   3001 ", &port, err, sizeof err), 0);
	CHECK_INT(port, 1);
	CHECK_INT(attach_ssh_port("a b c 3048", &port, err, sizeof err), 0);
	CHECK_INT(port, 48);
	CHECK_INT(attach_ssh_port("a b c +3002", &port, err, sizeof err), 0);
	CHECK_INT(port, 2);
	/* a good port, then no service */
	char sock[4200], want[4400];
	snprintf(sock, sizeof sock, "%s/none.sock", t_tmpdir());
	char *withsock[] = {"con-attach", "-socket", sock, "-ssh", NULL};
	CHECK_INT(run_alone(withsock, "1.2.3.4 5 6.7.8.9 3002", err, sizeof err), 1);
	snprintf(want, sizeof want, "con-attach: port 2: cannot reach the console service: "
		 "dial unix %s: connect: no such file or directory\n", sock);
	CHECK_STR(err, want);
}

TEST(con_attach_usage)
{
	char err[1024];
	char *none[] = {"con-attach", "-socket", "/nonexistent", NULL};
	char *two[] = {"con-attach", "1", "2", NULL};
	char *sshport[] = {"con-attach", "-ssh", "3", NULL};
	char *after[] = {"con-attach", "3", "-ssh", NULL};
	char *nosock[] = {"con-attach", "-socket", NULL};
	char *bad[] = {"con-attach", "-x", "1", NULL};
	char *badbool[] = {"con-attach", "-ssh=maybe", NULL};
	static const char *const noport[] = {"x", "99999999999", "0", "49", "100", "117", "NET-Q", "NET-", "200", "217", "USB-0", "USB-17", "USB-01", "03", "+3", "", "net-aa"};
	for (size_t i = 0; i < sizeof noport / sizeof noport[0]; i++) {
		char *argv[] = {"con-attach", (char *)noport[i], NULL}, w[1000];
		CHECK_INT(run_alone(argv, NULL, err, sizeof err), 2);
		snprintf(w, sizeof w, "con-attach: \"%s\" is not a port: 1 to 48, a USB console, USB-1 to USB-16 (201 to 216), or a system, NET-A to NET-P (101 to 116)\n%s",
			 noport[i], usage);
		CHECK_STR(err, w);
	}
	static const char *const systems[] = {"NET-B", "net-b", "102"};
	for (size_t i = 0; i < 3; i++) {
		char *argv[] = {"con-attach", "-socket", "/nonexistent", (char *)systems[i], NULL};
		CHECK_INT(run_alone(argv, NULL, err, sizeof err), 1);
		CHECK_STR(err, "con-attach: NET-B: cannot reach the console service: dial unix /nonexistent: connect: no such file or directory\n");
	}
	CHECK_INT(run_alone(none, NULL, err, sizeof err), 2);
	CHECK(strncmp(err, usage, sizeof usage - 1) == 0);
	CHECK_STR(err + sizeof usage - 1, "no list of your ports: cannot reach the console service: dial unix /nonexistent: connect: no such file or directory\n");
	CHECK_INT(run_alone(two, NULL, err, sizeof err), 2);
	CHECK_STR(err, usage);
	CHECK_INT(run_alone(sshport, NULL, err, sizeof err), 2);
	CHECK_STR(err, usage);
	CHECK_INT(run_alone(after, NULL, err, sizeof err), 2);
	CHECK_STR(err, usage);
	/* Go's flag package's own lines first */
	char want[1000];
	CHECK_INT(run_alone(nosock, NULL, err, sizeof err), 2);
	snprintf(want, sizeof want, "flag needs an argument: -socket\n%s", usage);
	CHECK_STR(err, want);
	CHECK_INT(run_alone(bad, NULL, err, sizeof err), 2);
	snprintf(want, sizeof want, "flag provided but not defined: -x\n%s", usage);
	CHECK_STR(err, want);
	CHECK_INT(run_alone(badbool, NULL, err, sizeof err), 2);
	snprintf(want, sizeof want, "invalid boolean value \"maybe\" for -ssh: parse error\n%s",
		 usage);
	CHECK_STR(err, want);
	/* asked for: on stdout, exit 0 */
	static const char *const help[] = {"help", "-h", "--help"};
	for (size_t i = 0; i < 3; i++) {
		char *argv[] = {"con-attach", (char *)help[i], NULL};
		struct kid k;
		kid_start(&k, argv, NULL, NULL);
		CHECK_INT(kid_wait(NULL, &k), 0);
		CHECK_STR(buf_str(&k.o), usage);
		CHECK_STR(buf_str(&k.e), "");
		kid_free(&k);
	}
}

/* Without a port: the usage, and on stdout the ports that the person may open. */
TEST(con_attach_lists)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static const struct {
		const char *who, *said;
	} c[] = {{"alice", "the ports you may open:\n  1       on\n  2       on\n  3       on\n"},
		 {"wanda", "the ports you may open:\n  2       on, watch only\n"},
		 {"nobody", ""}};
	for (size_t i = 0; i < 3; i++) {
		char *argv[] = {"con-attach", "-socket", r.sock, NULL};
		struct kid k;
		r.who = c[i].who;
		kid_start(&k, argv, NULL, NULL);
		CHECK_INT(kid_wait(&r, &k), 2);
		CHECK_STR(buf_str(&k.o), c[i].said);
		CHECK_STR(buf_str(&k.e) + sizeof usage - 1, c[i].said[0] != '\0' ? "" : "no list of your ports: not allowed\n");
		kid_free(&k);
	}
	r.who = "wanda";
	write_users(&r, "{\"users\":[{\"name\":\"wanda\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2002,\"ports\":[]}],\"next_uid\":2004}\n");
	char *argv[] = {"con-attach", "-socket", r.sock, NULL};
	struct kid k;
	kid_start(&k, argv, NULL, NULL);
	CHECK_INT(kid_wait(&r, &k), 2);
	CHECK_STR(buf_str(&k.o), "you may open no port\n");
	kid_free(&k);
	rig_down(&r);
}

/* Ctrl-] twice in a row leaves, on a terminal and without -no-leave; the first has gone to the device. */
TEST(con_attach_leave_key)
{
	static const struct {
		const char *typed, *device;
		bool option, left;
	} c[] = {{"a\x1d" "b\x1d\x1dxy", "a\x1d" "b\x1d", false, true}, {"a\x1d\x1d" "b", "a\x1d\x1d" "b", true, false}};
	for (size_t i = 0; i < 2; i++) {
		struct rig r;
		REQUIRE(rig_up(&r) == 0);
		struct tpty t;
		REQUIRE(tpty_open(&t) == 0);
		struct termios before, after;
		REQUIRE(tcgetattr(t.s, &before) == 0);
		device_says(&r, 1, "sw> ");
		char *argv[] = {"con-attach", "-socket", r.sock, "1", NULL, NULL};
		if (c[i].option) {
			argv[3] = "-no-leave";
			argv[4] = "1";
		}
		struct kid k;
		kid_start(&k, argv, NULL, t.path);
		KID_UNTIL(&r, &k, kid_has(&k, "sw> "));
		CHECK_STR(buf_str(&k.e), c[i].option ? "[port 1: port-01. To leave, close the connection (with ssh: Enter, then ~.)]\r\n"
						     : "[port 1: port-01. Ctrl-] twice: leave]\r\n");
		/* (one at a time: the two need not come in one read) */
		for (const char *p = c[i].typed; *p != '\0'; p++) {
			CHECK(write(t.m, p, 1) == 1);
			for (int j = 0; j < 5; j++)
				kid_pump(&r, &k);
		}
		struct buf dev = {0};
		device_wants(&r, 1, &dev, c[i].device);
		CHECK_STR(buf_str(&dev), c[i].device);
		buf_free(&dev);
		CHECK(k.exited == c[i].left);
		if (!c[i].left)
			kill(k.pid, SIGTERM);
		CHECK_INT(kid_wait(&r, &k), 0);
		REQUIRE(tcgetattr(t.s, &after) == 0);
		CHECK(after.c_lflag == before.c_lflag && after.c_iflag == before.c_iflag);
		kid_free(&k);
		tpty_close(&t);
		rig_down(&r);
	}
}

/* A whole session through con-attach: the scrollback, typing, the device's output; its
 * stdin ending ends it (exit 0), and the session with it. */
TEST(con_attach_session)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	device_says(&r, 3, "rtr> ");
	char *argv[] = {"con-attach", "--socket", r.sock, "3", NULL};
	struct kid k;
	kid_start(&k, argv, NULL, NULL);
	KID_UNTIL(&r, &k, kid_has(&k, "rtr> "));
	CHECK_STR(buf_str(&k.o), "rtr> ");
	CHECK(write(k.in, "show\r", 5) == 5);
	struct buf dev = {0};
	device_wants(&r, 3, &dev, "show\r");
	CHECK_STR(buf_str(&dev), "show\r");
	device_says(&r, 3, "ok\r\n");
	KID_UNTIL(&r, &k, kid_has(&k, "ok\r\n"));
	CHECK_INT(attached(&r, 3), 1);
	close(k.in);
	k.in = -1;
	CHECK_INT(kid_wait(&r, &k), 0);
	CHECK_STR(buf_str(&k.e), ""); /* not a terminal: no banner */
	for (int i = 0; i < 100 && attached(&r, 3) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(attached(&r, 3), 0);
	buf_free(&dev);
	kid_free(&k);
	rig_down(&r);
}

/* A command given to the SSH login. */
TEST(con_attach_command)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static struct portmgr pm;
	strcpy(pm.cfg[2].name, "core-switch");
	r.ctx.ports = &pm;
	char *argv[] = {"con-attach", "-socket", r.sock, "3", NULL};
	struct kid k;
	int fd = hub_device_fd(r.h[2]);
	int from = t_nioctls;
	static const struct {
		const char *words;
		int rc;
		const char *err; /* its beginning */
	} t[] = {{" break ", 0, "sent to port 3, core-switch: break\n"}, {"dtr", 0, "sent to port 3, core-switch: DTR dropped\n"},
		 {"sysrq h", 0, "sent to port 3, core-switch: SysRq h\n"},
		 {"reboot", 2, "con-ng: this port takes these commands:\n  break "},
		 {"break 3", 2, "con-ng: "}, {"sysrq", 2, "con-ng: "}, {"sysrq H", 2, "con-ng: "},
		 {"sysrq hb", 2, "con-ng: "}, {"sysrq h b", 2, "con-ng: "}, {"scp -t /", 2, "con-ng: "}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		setenv("SSH_ORIGINAL_COMMAND", t[i].words, 1);
		kid_start(&k, argv, i == 0 ? "192.0.2.7 50000 192.0.2.1 3003" : i == 1 ? "fe80::7%eth0 1 fe80::1%eth0 3003" : NULL, NULL);
		for (int j = 0; j < 5000 && !k.exited; j++) {
			kid_pump(&r, &k);
			r.fk.mono_ms += 5;
		}
		CHECK_INT(kid_wait(&r, &k), t[i].rc);
		CHECK_STR(buf_str(&k.o), "");
		CHECK(strncmp(buf_str(&k.e), t[i].err, strlen(t[i].err)) == 0);
		kid_free(&k);
	}
	CHECK(t_find_ioctl(fd, TIOCSBRK, from) >= 0 && t_find_ioctl(fd, TIOCMBIC, from) >= 0);
	char dev[16];
	for (int i = 0; i < 5; i++)
		loop_once(r.l, 2);
	CHECK(read(r.p[2].m, dev, sizeof dev) == 1 && dev[0] == 'h');
	char *log = slurp(r.auditp, NULL);
	CHECK(log != NULL && strstr(log, " alice 192.0.2.7 break sent to port 3 by SSH\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice fe80::7 DTR dropped on port 3 by SSH\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice - SysRq h sent to port 3 by SSH\n") != NULL);
	free(log);
	/* the SSH connection ends while the SysRq waits: it ends too, and nothing is sent */
	char no[64];
	CHECK_INT(hub_break(r.h[2], no, sizeof no), 0);
	from = t_nioctls;
	setenv("SSH_ORIGINAL_COMMAND", "sysrq b", 1);
	kid_start(&k, argv, NULL, NULL);
	KID_UNTIL(&r, &k, attachd_sessions(&r.ctx) == 1);
	for (int i = 0; i < 20; i++)
		kid_pump(&r, &k);
	CHECK(!k.exited && attachd_sessions(&r.ctx) == 1);
	close(k.out);
	k.out = open("/dev/null", O_RDONLY);
	KID_UNTIL(&r, &k, k.exited && attachd_sessions(&r.ctx) == 0);
	CHECK(k.exited && attachd_sessions(&r.ctx) == 0);
	CHECK_INT(kid_wait(&r, &k), 1);
	kid_free(&k);
	advance(&r, 400);
	advance(&r, 400);
	CHECK_INT(t_find_ioctl(fd, TIOCSBRK, from), -1);
	r.who = "nemo";
	setenv("SSH_ORIGINAL_COMMAND", "break", 1);
	kid_start(&k, argv, NULL, NULL);
	CHECK_INT(kid_wait(&r, &k), 1);
	CHECK_STR(buf_str(&k.e), "con-attach: port 3: not allowed on this port\n");
	kid_free(&k);
	/* only blanks: the terminal, as without */
	r.who = "alice";
	device_says(&r, 3, "rtr> ");
	setenv("SSH_ORIGINAL_COMMAND", " \t", 1);
	kid_start(&k, argv, NULL, NULL);
	KID_UNTIL(&r, &k, kid_has(&k, "rtr> "));
	CHECK(kid_has(&k, "rtr> "));
	unsetenv("SSH_ORIGINAL_COMMAND");
	close(k.in);
	k.in = -1;
	CHECK_INT(kid_wait(&r, &k), 0);
	kid_free(&k);
	rig_down(&r);
}

/* SIGUSR1 in a session: a break; what is typed after it comes after it, the device's output
 * meanwhile; many asked for during one are one more; a refusal is said and the session goes on. */
TEST(con_attach_break)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	device_says(&r, 3, "rtr> ");
	char *argv[] = {"con-attach", "-socket", r.sock, "3", NULL};
	struct kid k;
	int fd = hub_device_fd(r.h[2]);
	kid_start(&k, argv, NULL, NULL);
	KID_UNTIL(&r, &k, kid_has(&k, "rtr> "));
	int from = t_nioctls;
	kill(k.pid, SIGUSR1);
	CHECK(write(k.in, "h", 1) == 1);
	KID_UNTIL(&r, &k, t_find_ioctl(fd, TIOCSBRK, from) >= 0);
	CHECK(t_find_ioctl(fd, TIOCSBRK, from) >= 0);
	device_says(&r, 3, "still here");
	KID_UNTIL(&r, &k, kid_has(&k, "still here"));
	for (int i = 0; i < 1000; i++)
		kill(k.pid, SIGUSR1);
	usleep(20000);
	char dev[16];
	CHECK_INT(read(r.p[2].m, dev, sizeof dev), -1);
	advance(&r, 300);
	int first = t_find_ioctl(fd, TIOCSBRK, from);
	KID_UNTIL(&r, &k, t_find_ioctl(fd, TIOCSBRK, first + 1) >= 0);
	int second = t_find_ioctl(fd, TIOCSBRK, first + 1);
	CHECK(second > first);
	for (int i = 0; i < 50; i++) {
		advance(&r, 20);
		kid_pump(&r, &k);
	}
	struct buf got = {0};
	device_wants(&r, 3, &got, "h");
	CHECK_STR(buf_str(&got), "h");
	CHECK_INT(t_find_ioctl(fd, TIOCSBRK, second + 1), -1);
	CHECK_STR(buf_str(&k.e), "");
	/* refused: from another uid's name it is not allowed */
	r.who = NULL;
	kill(k.pid, SIGUSR1);
	KID_UNTIL(&r, &k, k.e.len > 0 && strchr(buf_str(&k.e), ']') != NULL);
	kid_pump(&r, &k);
	CHECK_STR(buf_str(&k.e), "\r\n[no break sent: not allowed]\r\n");
	r.who = "alice";
	CHECK(write(k.in, "on", 2) == 2);
	device_wants(&r, 3, &got, "on");
	CHECK_STR(buf_str(&got), "hon");
	close(k.in);
	k.in = -1;
	CHECK_INT(kid_wait(&r, &k), 0);
	buf_free(&got);
	kid_free(&k);
	rig_down(&r);
}

/* Refused: "con-attach: port N: <reason>", exit 1. */
TEST(con_attach_refused)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.who = "nemo";
	char *argv[] = {"con-attach", "-socket=x", "-socket", r.sock, "2", NULL};
	struct kid k;
	kid_start(&k, argv, NULL, NULL);
	CHECK_INT(kid_wait(&r, &k), 1);
	CHECK_STR(buf_str(&k.e), "con-attach: port 2: not allowed on this port\n");
	kid_free(&k);
	char *neg[] = {"con-attach", "-socket", r.sock, "--", "9", NULL};
	kid_start(&k, neg, NULL, NULL);
	CHECK_INT(kid_wait(&r, &k), 1);
	CHECK_STR(buf_str(&k.e), "con-attach: port 9: no such port\n");
	kid_free(&k);
	rig_down(&r);
}

/* A manager's disconnect: the hub's line once (con-attach adds nothing), exit 0. */
TEST(con_attach_disconnect)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	device_says(&r, 1, "sw> ");
	char *argv[] = {"con-attach", "-socket", r.sock, "1", NULL};
	struct kid k;
	kid_start(&k, argv, NULL, NULL);
	KID_UNTIL(&r, &k, kid_has(&k, "sw> "));
	struct hub_presence pr[HUB_MAX_CLIENTS];
	REQUIRE(hub_list(r.h[0], pr) == 1);
	CHECK_INT(hub_disconnect(r.h[0], pr[0].id, "alice"), 0);
	CHECK_INT(kid_wait(&r, &k), 0);
	CHECK_STR(buf_str(&k.o), "sw> \r\n[disconnected by alice]\r\n");
	CHECK_STR(buf_str(&k.e), "");
	kid_free(&k);
	rig_down(&r);
}

/* On a terminal: the banner, raw mode while attached (Go's flags), the terminal put back
 * on a signal (exit 0) and at the end. */
TEST(con_attach_terminal)
{
	static const int sigs[] = {SIGHUP, SIGTERM, SIGINT, 0};
	for (int si = 0; si < 4; si++) {
		struct rig r;
		REQUIRE(rig_up(&r) == 0);
		device_says(&r, 1, "sw> ");
		struct tpty t;
		REQUIRE(tpty_open(&t) == 0);
		struct termios before;
		REQUIRE(tcgetattr(t.s, &before) == 0);
		before.c_iflag |= ICRNL | IXON | BRKINT;
		before.c_oflag |= OPOST;
		before.c_lflag |= ICANON | ECHO | ISIG | IEXTEN;
		REQUIRE(tcsetattr(t.s, TCSANOW, &before) == 0);
		REQUIRE(tcgetattr(t.s, &before) == 0);
		char *argv[] = {"con-attach", "-socket", r.sock, "1", NULL};
		struct kid k;
		kid_start(&k, argv, NULL, t.path);
		KID_UNTIL(&r, &k, kid_has(&k, "sw> "));
		CHECK_STR(buf_str(&k.e),
			  "[port 1: port-01. Ctrl-] twice: leave]\r\n");
		struct termios raw;
		REQUIRE(tcgetattr(t.s, &raw) == 0);
		CHECK(!(raw.c_iflag & (IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON)));
		CHECK(!(raw.c_oflag & OPOST));
		CHECK(!(raw.c_lflag & (ECHO | ECHONL | ICANON | ISIG | IEXTEN)));
		CHECK((raw.c_cflag & CSIZE) == CS8 && !(raw.c_cflag & PARENB));
		CHECK(raw.c_cc[VMIN] == 1 && raw.c_cc[VTIME] == 0);
		/* a key goes as it is: CR stays CR (no ICRNL), ^C is a byte (no ISIG) */
		CHECK(write(t.m, "a\r\x03", 3) == 3);
		struct buf dev = {0};
		device_wants(&r, 1, &dev, "\x03");
		CHECK(dev.len == 3 && memcmp(dev.p, "a\r\x03", 3) == 0);
		buf_free(&dev);
		if (sigs[si] != 0) {
			kill(k.pid, sigs[si]);
		} else {
			struct hub_presence pr[HUB_MAX_CLIENTS];
			REQUIRE(hub_list(r.h[0], pr) == 1);
			hub_disconnect(r.h[0], pr[0].id, "admin"); /* the end of the session */
		}
		CHECK_INT(kid_wait(&r, &k), 0);
		struct termios after;
		REQUIRE(tcgetattr(t.s, &after) == 0);
		CHECK(after.c_iflag == before.c_iflag && after.c_oflag == before.c_oflag &&
		      after.c_lflag == before.c_lflag && after.c_cflag == before.c_cflag &&
		      after.c_cc[VMIN] == before.c_cc[VMIN]);
		if (t_failed)
			fprintf(stderr, "  (signal %d)\n", sigs[si]);
		kid_free(&k);
		tpty_close(&t);
		rig_down(&r);
	}
}

/* ---- sessions while the flash stands still ---- */

static atomic_bool flash_stopped, flash_reached;

static void flash_step(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (strcmp(what, "audit") != 0)
		return;
	atomic_store(&flash_reached, true);
	while (atomic_load(&flash_stopped))
		usleep(1000);
}

/* alice opens and closes sessions without end meanwhile: the first are recorded, the others
 * counted under carol's name and the port's. */
TEST(sessions_in_a_stall)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct saver *sv = saver_new(r.l);
	REQUIRE(sv != NULL);
	atomic_store(&flash_stopped, true);
	atomic_store(&flash_reached, false);
	safefile_set_step(flash_step, NULL);
	audit_set_saver(r.audit, sv);
	audit_record(r.audit, AUDIT_ADMIN, "x", "", "first");
	while (!atomic_load(&flash_reached))
		usleep(1000);
	for (int k = 0; k < 20; k++) {
		struct cli c;
		cli_open(&r, &c);
		cli_send(&c, "ATTACH 1\n", 9);
		CLI_UNTIL(&r, &c, has(&c, "OK "));
		CHECK_INT(attached(&r, 1), 1);
		cli_close(&c);
		for (int i = 0; i < 1000 && attached(&r, 1) > 0; i++)
			loop_once(r.l, 2);
	}
	atomic_store(&flash_stopped, false);
	audit_set_saver(r.audit, NULL);
	safefile_set_step(NULL, NULL);
	char *log = slurp(r.auditp, NULL);
	REQUIRE(log != NULL);
	int n = 0;
	for (const char *q = log; (q = strstr(q, "alice - ssh session on port 1")) != NULL; q++)
		n++;
	CHECK_INT(n, AUDIT_PORT_LINES);
	char want[80];
	snprintf(want, sizeof want, " alice - %d more lines about port 1 (", 40 - AUDIT_PORT_LINES);
	CHECK(strstr(log, want) != NULL);
	free(log);
	saver_free(sv);
	rig_down(&r);
}

static void grants(void *arg, struct user *u, int n)
{
	for (int i = 0; i < n; i++)
		usbmgr_level(arg, u[i].name, u[i].uid, u[i].usb);
}

/* So is a USB console: its name, or what its adapter is, in the reply. */
TEST(usb_consoles_are_ports)
{
	struct rig r;
	char err[300], p[4300];
	struct tpty end;
	static const char users[] =
		"{\"users\":[{\"name\":\"admin\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
		"{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":null}],\"next_uid\":2002}";
	REQUIRE(rig_up_with(&r, users, true) == 0);
	const char *d = t_tmpdir();
	struct usbdef defs[2] = {{.n = 201, .what = "FTDI cable", .cable = true}, {.n = 202, .what = "Cisco console"}};
	for (int i = 0; i < 2; i++) {
		defs[i].id = (struct usbid){.vendor = "0403", .product = "6001", .iface = "00"};
		snprintf(defs[i].id.path, sizeof defs[i].id.path, "1-1.%d", 4 + i);
		portcfg_default(&defs[i].cfg);
	}
	struct buf file = {0};
	REQUIRE(usbdef_give(&defs[0], "alice", 2001, LEVEL_USE) == 0);
	usbdefs_encode(&file, defs, 2);
	usbdef_free(&defs[0]);
	put(path_in(d, "usb-consoles.json"), file.p, file.len, 0600);
	buf_free(&file);
	char sys[4200];
	snprintf(sys, sizeof sys, "%s/sys", d);
	tusb_tree(sys);
	tusb_plug(sys, "ttyUSB0", ftdi);
	REQUIRE(tpty_open(&end) == 0);
	snprintf(p, sizeof p, "%s/ttyUSB0", d);
	REQUIRE(symlink(end.path, p) == 0);
	const struct usbmgr_opts uo = {.l = r.l, .state = d, .sys = sys, .dev = d, .every_ms = 20};
	r.ctx.usb = usbmgr_new(&uo, err, sizeof err);
	REQUIRE(r.ctx.usb != NULL && usbmgr_err(r.ctx.usb) == NULL);
	r.st.opts.grants = grants;
	r.st.opts.grants_arg = r.ctx.usb;
	store_regrant(&r.st);
	CHECK_STR(exchange(&r, "ATTACH 202\n"), "ERR no such port\n");
	CHECK(strstr(exchange(&r, "PORTS\n"), "\n201\tFTDI cable\ton\n") != NULL && strstr(exchange(&r, "PORTS\n"), "\n202") == NULL);
	CHECK_STR(exchange(&r, "ATTACH 203\n"), "ERR no such port\n");
	CHECK_STR(exchange(&r, "ATTACH 217\n"), "ERR no such port\n");
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 201\n", 11);
	CLI_UNTIL(&r, &c, has(&c, "OK "));
	CHECK(strncmp(buf_str(&c.got), "OK FTDI cable\n", 14) == 0);
	struct hub_info info = {.state = ""};
	for (int i = 0; i < 400 && strcmp(info.state, "open") != 0; i++) {
		loop_once(r.l, 5);
		hub_info(usbmgr_hub(r.ctx.usb, 201), &info);
	}
	CHECK_STR(info.state, "open");
	CHECK(usbmgr_dtr(r.ctx.usb, 201) && !usbmgr_dtr(r.ctx.usb, 202) && !usbmgr_dtr(r.ctx.usb, 3));
	CHECK_STR(signalled(&r, "DTR 201\n"), "OK sent FTDI cable\n");
	/* (the tty's thread has the real clock: until the line is up again nothing is taken) */
	const char *said = "";
	for (int i = 0; i < 20; i++) {
		usleep((SERIAL_DTR_MS + 200) * 1000);
		said = signalled(&r, "SYSRQ 201 h\n");
		if (strncmp(said, "ERR the device does not take", 28) != 0)
			break;
	}
	CHECK_STR(said, "OK sent FTDI cable\n");
	char letter = 0;
	for (int i = 0; i < 1000 && read(end.m, &letter, 1) != 1; i++)
		loop_once(r.l, 5);
	CHECK(letter == 'h');
	CHECK(write(end.m, "usb> ", 5) == 5);
	CLI_UNTIL(&r, &c, has(&c, "usb> "));
	CHECK(has(&c, "usb> "));
	cli_close(&c);
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 2);
	char *log = slurp(r.auditp, NULL);
	CHECK(log != NULL && strstr(log, " alice - ssh session on USB-1\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice - ssh session on USB-1 ended\n") != NULL);
	free(log);
	r.st.opts.grants = NULL;
	usbmgr_free(r.ctx.usb);
	r.ctx.usb = NULL;
	tpty_close(&end);
	rig_down(&r);
	usleep(60000); /* threads' ends */
}

/* A defined system is attached by its number, as a port: its name in the reply, "NET-A" in
 * the record; one the user may not see is no such port, as a number with none. */
TEST(systems_are_ports)
{
	struct rig r;
	char err[300], run[4300], client[4300];
	static const char fake[] = "#!/bin/sh\nstty raw -echo\nprintf 'sys> '\nread x\necho \"got $x\"\nread x\n";
	static const char secret[] = "{\"systems\":{\"101\":{\"password\":\"p\"}}}";
	static const char defs[] =
		"{\"systems\":[{\"n\":101,\"name\":\"core-sw\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"ssh_off\":true,"
		"\"algorithms\":{},\"host_key\":\"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAAQE=\"},"
		"{\"n\":102,\"name\":\"two\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"ssh_off\":true,\"algorithms\":{}}]}";
	static const char users[] =
		"{\"users\":[{\"name\":\"admin\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
		"{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":null,\"systems\":{\"101\":\"use\"}}],\"next_uid\":2002}";
	REQUIRE(rig_up_with(&r, users, true) == 0);
	const char *d = t_tmpdir();
	put(path_in(d, "systems.json"), defs, sizeof defs - 1, 0600);
	put(path_in(d, "systems-secrets.json"), secret, sizeof secret - 1, 0600);
	snprintf(run, sizeof run, "%s/run", d);
	snprintf(client, sizeof client, "%s/ssh", d);
	put(client, fake, sizeof fake - 1, 0755);
	sysproc_min_kb = 0;
	const struct systems_opts so = {.dir = d, .l = r.l};
	struct systems *s = systems_open(&so, err, sizeof err);
	if (s == NULL)
		fprintf(stderr, "%s\n", err);
	REQUIRE(s != NULL);
	const struct sysmgr_opts mo = {.l = r.l, .store = s, .run = run, .client = client, .askpass = "/bin/false"};
	r.ctx.systems = sysmgr_new(&mo, err, sizeof err);
	REQUIRE(r.ctx.systems != NULL);
	CHECK_STR(exchange(&r, "ATTACH 102\n"), "ERR no such port\n");
	CHECK(strstr(exchange(&r, "PORTS\n"), "\n101\tcore-sw\ton\n") != NULL && strstr(exchange(&r, "PORTS\n"), "\n102") == NULL);
	CHECK_STR(exchange(&r, "ATTACH 103\n"), "ERR no such port\n");
	CHECK_STR(exchange(&r, "ATTACH 117\n"), "ERR no such port\n");
	r.who = "admin";
	CHECK_STR(exchange(&r, "ATTACH 103\n"), "ERR no such port\n");
	r.who = "alice";
	CHECK_STR(exchange(&r, "BREAK 101\n"), "ERR a system has no break\n");
	CHECK_STR(exchange(&r, "SYSRQ 101 h\n"), "ERR a system has no break\n");
	CHECK_STR(exchange(&r, "DTR 101\n"), "ERR there is no DTR line on this port\n");
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 101\n", 11);
	CLI_UNTIL(&r, &c, has(&c, "sys> "));
	CHECK(strncmp(buf_str(&c.got), "OK core-sw\n", 11) == 0);
	cli_send(&c, "hello\n", 6);
	CLI_UNTIL(&r, &c, has(&c, "got hello"));
	CHECK(has(&c, "got hello"));
	cli_close(&c);
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 2);
	char *log = slurp(r.auditp, NULL);
	CHECK(log != NULL && strstr(log, " alice - ssh session on NET-A\n") != NULL);
	CHECK(log != NULL && strstr(log, " alice - ssh session on NET-A ended\n") != NULL);
	free(log);
	sysmgr_free(r.ctx.systems);
	r.ctx.systems = NULL;
	systems_free(s);
	rig_down(&r);
}

/* A user that mothership gave: the account must be that person's, by the uid at the start and by the
 * permanent id while the session lasts. */
TEST(pushed_user)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.who = "carol";
	r.as = PUSHED_UID + 7;
	struct cli c;
	for (int i = 0; i < 2; i++) { /* another id with the same number; then none at all */
		tpushed_one(&r.st, "carol", 7, '1', "");
		cli_open(&r, &c);
		cli_send(&c, "ATTACH 1\n", 9);
		CLI_UNTIL(&r, &c, has(&c, "\n"));
		CHECK(has(&c, "OK "));
		advance(&r, 10001);
		cli_pump(&r, &c);
		CHECK(!c.eof);
		if (i == 0)
			tpushed_one(&r.st, "carol", 7, '2', "");
		else
			store_set_pushed(&r.st, NULL);
		advance(&r, 10001);
		CLI_UNTIL(&r, &c, c.eof);
		CHECK(has(&c, "[this user was removed]"));
		cli_close(&c);
	}
	tpushed_one(&r.st, "carol", 8, '1', ""); /* the account is the former number's */
	cli_open(&r, &c);
	cli_send(&c, "ATTACH 1\n", 9);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(has(&c, "ERR not allowed"));
	cli_close(&c);
	rig_down(&r);
}
