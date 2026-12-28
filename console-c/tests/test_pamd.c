/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pamd: the PAM module's socket, as console/internal/aaa's PAMServer (contracts §6), with
 * Go's texts; pam_test.go's cases and the plan's.
 *
 * The rig: the server on a loop with a fake clock, a users.json in the test's directory
 * (alice, and newbie whose password must be changed), the activity log, the limiter. The
 * test's clients are its own sockets, sending what pam_slc.so sends.
 *
 * Identity: SO_PEERCRED gives the test's own uid, not root's; the rig's peer hook
 * (pam_ctx.peer_uid) asks the kernel too (unixsock_peer_uid), records what it said, and
 * answers the uid the test chose. real_peer_uid runs the server without the hook.
 *
 * The check hook (pam_ctx.check) runs crypt6_check on the worker and records what it was
 * given, how many ran at once, and can be held (the gate) to keep the worker busy. The test
 * pam_does_not_block has no hook: the real check, on a hash at the rounds cap.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "pamd"
#include "tfix.h"
#define TAAA_SPAWN
#include "taaa.h"
#ifndef CON_NG_NO_LDAP
#include "ldapside.h"
#endif

#include <crypt.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "audit.h"
#include "crypt6.h"
#include "gojson.h"
#include "hub.h"
#include "limiter.h"
#include "loop.h"
#include "pamd.h"
#include "unixsock.h"
#include "users.h"
#include "tpushed.h"

#define STAMP "2026-12-03 09:15:00 "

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

/* What the check hook saw; shared with the worker thread. */
struct hook {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	int calls, running, max_running;
	char last_pw[512], last_hash[160];
	bool hold; /* checks wait while it is set */
};

/* rig.tick: the clock goes on as the real one, for what waits for a helper to do something: a
 * faster one would run out of the service's times (1 s to end after a yes, 4 s for a place) on a
 * busy machine. */
#define REAL (-1)

struct rig {
	struct fake fk;
	struct loop *l;
	struct store st;
	struct audit *audit;
	struct limiter *lim;
	struct pam_ctx ctx;
	char users[4200], sock[4200], auditp[4200];
	uid_t peer;  /* the uid the peer hook answers */
	uid_t asked; /* what the kernel said, as the hook last saw it */
	int nasked;
	struct hook hk;
	int64_t tick; /* ms the fake clock goes on with each round of the loop, or REAL */
	int64_t us;   /* REAL: what is not a whole ms yet */
};

static int rig_peer(void *arg, int fd, uid_t *uid)
{
	struct rig *r = arg;
	uid_t real;
	if (unixsock_peer_uid(fd, &real) != 0)
		return -1;
	r->asked = real;
	r->nasked++;
	*uid = r->peer;
	return 0;
}

static int rig_check(void *arg, const char *pw, const char *hash)
{
	struct hook *h = arg;
	pthread_mutex_lock(&h->mu);
	h->calls++;
	if (++h->running > h->max_running)
		h->max_running = h->running;
	snprintf(h->last_pw, sizeof h->last_pw, "%s", pw);
	snprintf(h->last_hash, sizeof h->last_hash, "%s", hash);
	while (h->hold)
		pthread_cond_wait(&h->cv, &h->mu);
	pthread_mutex_unlock(&h->mu);
	int ok = crypt6_check(pw, hash);
	pthread_mutex_lock(&h->mu);
	h->running--;
	pthread_mutex_unlock(&h->mu);
	return ok;
}

static void hook_hold(struct hook *h, bool hold)
{
	pthread_mutex_lock(&h->mu);
	h->hold = hold;
	pthread_cond_broadcast(&h->cv);
	pthread_mutex_unlock(&h->mu);
}

static int hook_calls(struct hook *h)
{
	pthread_mutex_lock(&h->mu);
	int n = h->calls;
	pthread_mutex_unlock(&h->mu);
	return n;
}

static int rig_up_with(struct rig *r, bool peer_hook)
{
	memset(r, 0, sizeof *r);
	pthread_mutex_init(&r->hk.mu, NULL);
	pthread_cond_init(&r->hk.cv, NULL);
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(&clk);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->users, sizeof r->users, "%s/users.json", d);
	snprintf(r->sock, sizeof r->sock, "%s/pam.sock", d);
	snprintf(r->auditp, sizeof r->auditp, "%s/audit.log", d);
	char err[512] = "";
	struct store_opts opts = {.root_is_user = true};
	if (store_open(&r->st, r->users, &opts, err, sizeof err) != 0 ||
	    store_create(&r->st, "alice", "alice's password", "user", NULL, 0, NULL, 0, false,
			 err, sizeof err) != 0 ||
	    store_create(&r->st, "newbie", "default password", "user", NULL, 0, NULL, 0, true,
			 err, sizeof err) != 0) {
		fprintf(stderr, "store: %s\n", err);
		return -1;
	}
	r->audit = audit_open(r->auditp, AUDIT_CAP);
	r->lim = limiter_new();
	if (r->audit == NULL || r->lim == NULL)
		return -1;
	audit_set_clock(r->audit, audit_clock, NULL);
	r->ctx = (struct pam_ctx){.store = &r->st, .limiter = r->lim, .audit = r->audit,
				  .check = rig_check, .check_arg = &r->hk};
	if (peer_hook) {
		r->ctx.peer_uid = rig_peer;
		r->ctx.peer_arg = r;
	}
	if (pamd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "pamd_listen: %s\n", err);
		return -1;
	}
	return 0;
}

static int rig_up(struct rig *r)
{
	return rig_up_with(r, true);
}

static void rig_down(struct rig *r)
{
	pamd_close(&r->ctx);
	limiter_free(r->lim);
	audit_close(r->audit);
	store_close(&r->st);
	loop_free(r->l);
}

static void advance(struct rig *r, int64_t ms)
{
	r->fk.mono_ms += ms;
	loop_once(r->l, 0);
}

/* The activity log as it is now ("" if there is none). */
static const char *audit_now(struct rig *r)
{
	static char out[8192];
	char *s = slurp(r->auditp, NULL);
	snprintf(out, sizeof out, "%s", s != NULL ? s : "");
	free(s);
	return out;
}

/* The activity log's last line. */
static const char *last_line(struct rig *r)
{
	const char *a = audit_now(r);
	size_t n = strlen(a);
	if (n == 0)
		return a;
	const char *p = a + n - 1; /* its LF */
	while (p > a && p[-1] != '\n')
		p--;
	return p;
}

/* ---- the test's own clients ---- */

struct cli {
	int fd;
	struct buf got;
	bool eof;
};

static void cli_open_at(const char *path, struct cli *c)
{
	memset(c, 0, sizeof *c);
	c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.107s", path);
	CHECK(c->fd >= 0 && connect(c->fd, (struct sockaddr *)&sa, sizeof sa) == 0);
	fcntl(c->fd, F_SETFL, O_NONBLOCK);
}

static void cli_open(struct rig *r, struct cli *c)
{
	cli_open_at(r->sock, c);
}

static void cli_send(struct cli *c, const void *s, size_t n)
{
	CHECK(send(c->fd, s, n, MSG_NOSIGNAL) == (ssize_t)n);
}

/* What pam_slc.so sends: the three fields, each with its NUL, in one write. */
static void cli_ask(struct cli *c, const char *user, const char *pw, const char *rhost)
{
	char req[4096];
	size_t n = 0;
	const char *f[3] = {user, pw, rhost};
	for (int i = 0; i < 3; i++) {
		size_t k = strlen(f[i]);
		REQUIRE(n + k + 1 <= sizeof req);
		memcpy(req + n, f[i], k + 1);
		n += k + 1;
	}
	cli_send(c, req, n);
}

static void cli_read(struct cli *c)
{
	char b[4096];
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
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	if (r->tick != REAL)
		r->fk.mono_ms += r->tick;
	loop_once(r->l, 2);
	if (r->tick == REAL) {
		clock_gettime(CLOCK_MONOTONIC, &b);
		r->us += (b.tv_sec - a.tv_sec) * 1000000 + (b.tv_nsec - a.tv_nsec) / 1000;
		r->fk.mono_ms += r->us / 1000;
		r->us %= 1000;
	}
	if (!c->eof)
		cli_read(c);
}

#define CLI_UNTIL(r, c, cond)                                                            \
	do {                                                                             \
		time_t cu_ = time(NULL) + 20;                                            \
		while (time(NULL) < cu_ && !(cond))                                      \
			cli_pump((r), (c));                                              \
	} while (0)

static void cli_close(struct cli *c)
{
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
	buf_free(&c->got);
}

static const char *got(struct cli *c)
{
	return c->got.len > 0 ? buf_str(&c->got) : "";
}

/* Ask, and read to the end: what the server said ("" for nothing). */
static const char *ask(struct rig *r, const char *user, const char *pw, const char *rhost)
{
	static char out[4][64];
	static int next;
	char *o = out[next++ % 4];
	struct cli c;
	cli_open(r, &c);
	cli_ask(&c, user, pw, rhost);
	CLI_UNTIL(r, &c, c.eof);
	CHECK(c.eof);
	snprintf(o, sizeof out[0], "%s", got(&c));
	cli_close(&c);
	return o;
}

/* ---- the answers ---- */

/* pam_test.go: OK for the right password, NO for a wrong one and for a name the unit does
 * not know, each recorded with Go's words. */
TEST(ok_and_no)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "OK\n");
	CHECK_STR(ask(&r, "alice", "wrong", "10.0.0.5"), "NO\n");
	CHECK_STR(ask(&r, "nobody-here", "x", ""), "NO\n");
	CHECK_STR(audit_now(&r),
		  STAMP "alice - SSH password from 10.0.0.5 accepted (the unit's own password)\n"
		  STAMP "alice - SSH password from 10.0.0.5 refused (the unit's own password)\n"
		  STAMP "? - SSH password from refused (no such user)\n");
	CHECK_INT(hook_calls(&r.hk), 3);
	CHECK_INT(r.asked, geteuid()); /* SO_PEERCRED's */
	CHECK_INT(pamd_connections(&r.ctx), 0);
	rig_down(&r);
}

/* What pam_con_console.so sends of the serial console's login: no user, the event, the name. */
#define TELL(r, event, name) CHECK_STR(ask((r), "", (event), (name)), "OK\n")
#define SC_OK STAMP "alice - password at the serial console accepted (the unit's own password)\n"
#define SC_NO STAMP "alice - password at the serial console refused (the unit's own password)\n"

/* console_test.go: a login, a refused login and a logout, in the words of the SSH lines; a
 * name the unit does not have is never recorded; an ordinary user's password is taken by
 * login, whose shell then says no. None of it is a try of the limiter's or a password check. */
TEST(console_notes)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char err[256] = "";
	REQUIRE(store_create(&r.st, "bob", "bob's password", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	TELL(&r, "console-accepted", "bob");
	TELL(&r, "console-logout", "bob");
	TELL(&r, "console-refused", "bob");
	TELL(&r, "console-refused", "hunter2 typed as the name");
	TELL(&r, "console-something", "bob");
	TELL(&r, "console-accepted", "alice"); /* an ordinary user */
	TELL(&r, "console-logout", "alice");
	CHECK_STR(audit_now(&r),
		  STAMP "bob - password at the serial console accepted (the unit's own password)\n"
		  STAMP "bob - logout at the serial console\n"
		  STAMP "bob - password at the serial console refused (the unit's own password)\n"
		  STAMP "? - password at the serial console refused (no such user)\n"
		  STAMP "alice - password at the serial console refused (the account is for the device ports only)\n");
	CHECK_INT(hook_calls(&r.hk), 0);
	rig_down(&r);
}

/* Past a few refused logins in an hour they are counted: one line when the hour is over, or
 * when the service stops. */
TEST(console_flood)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	for (int i = 0; i < 200; i++)
		TELL(&r, "console-refused", "alice");
	CHECK_STR(audit_now(&r), SC_NO SC_NO SC_NO SC_NO SC_NO);
	advance(&r, 3600 * 1000 - 1000);
	CHECK_STR(audit_now(&r), SC_NO SC_NO SC_NO SC_NO SC_NO);
	advance(&r, 2000);
	CHECK_STR(last_line(&r), STAMP "- - 195 more refused logins at the serial console in the last hour, not listed\n");
	for (int i = 0; i < 7; i++)
		TELL(&r, "console-refused", "alice");
	pamd_close(&r.ctx);
	CHECK_STR(last_line(&r), STAMP "- - 2 more refused logins at the serial console in the last hour, not listed\n");
	limiter_free(r.lim);
	audit_close(r.audit);
	store_close(&r.st);
	loop_free(r.l);
}

/* An hour with nothing past the few says nothing, and accepted logins are not counted. */
TEST(console_quiet_hour)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char err[256] = "";
	REQUIRE(store_create(&r.st, "bob", "bob's password", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	TELL(&r, "console-refused", "alice");
	advance(&r, 3601 * 1000);
	CHECK_STR(audit_now(&r), SC_NO);
	for (int i = 0; i < 8; i++)
		TELL(&r, "console-accepted", "bob");
	int lines = 0;
	for (const char *p = audit_now(&r); (p = strchr(p, '\n')) != NULL; p++)
		lines++;
	CHECK_INT(lines, 9);
	rig_down(&r);
}

/* The recovery store's device account: its setting's hash, while scp and sftp are on, and
 * nothing else (Go's PAMServer.recovery). */
TEST(recovery_account)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char path[4300], json[400], h[128], err[256] = "";
	snprintf(path, sizeof path, "%s.recovery", r.users);
	REQUIRE(crypt6_hash("device password", h) == 0);
	CHECK_STR(ask(&r, "recovery", "device password", "10.0.0.5"), "NO\n"); /* no path */
	CHECK_STR(last_line(&r), STAMP "recovery - SSH password from 10.0.0.5 refused (no recovery account)\n");
	r.ctx.recovery = path;
	CHECK_STR(ask(&r, "recovery", "device password", "10.0.0.5"), "NO\n"); /* no setting */
	int n = snprintf(json, sizeof json, "{\"size_cap_mib\":64,\"sftp_enabled\":false,\"sftp_hash\":\"%s\"}", h);
	put(path, json, (size_t)n, 0600);
	CHECK_STR(ask(&r, "recovery", "device password", "10.0.0.6"), "NO\n"); /* off */
	CHECK_STR(last_line(&r), STAMP "recovery - SSH password from 10.0.0.6 refused (no recovery account)\n");
	CHECK_INT(hook_calls(&r.hk), 0);
	n = snprintf(json, sizeof json, "{\"size_cap_mib\":64,\"sftp_enabled\":true,\"sftp_hash\":\"%s\"}", h);
	put(path, json, (size_t)n, 0600);
	CHECK_STR(ask(&r, "recovery", "device password", "10.0.0.7"), "OK\n");
	CHECK_STR(last_line(&r), STAMP "recovery - SSH password from 10.0.0.7 accepted (the recovery account's password)\n");
	CHECK_STR(ask(&r, "recovery", "wrong", "10.0.0.7"), "NO\n");
	CHECK_STR(last_line(&r), STAMP "recovery - SSH password from 10.0.0.7 refused (the recovery account's password)\n");
	put(path, "{", 1, 0600);
	CHECK_STR(ask(&r, "recovery", "device password", "10.0.0.8"), "NO\n");
	put(path, "{\"size_cap_mib\":64,\"sftp_enabled\":true}", 40, 0600);
	CHECK_STR(ask(&r, "recovery", "", "10.0.0.8"), "NO\n"); /* keys only */
	/* the name is reserved */
	CHECK(store_create(&r.st, "recovery", "a password", "user", NULL, 0, NULL, 0, false, err, sizeof err) != 0);
	rig_down(&r);
}

/* Only root is answered: any other peer is closed without a word, nothing checked, nothing
 * recorded. */
TEST(not_root_no_answer)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	r.peer = 1000;
	CHECK_STR(ask(&r, "alice", "alice's password", ""), "");
	r.peer = 2001;
	CHECK_STR(ask(&r, "alice", "alice's password", ""), "");
	CHECK_INT(r.nasked, 2);
	CHECK_INT(r.asked, geteuid());
	CHECK_INT(hook_calls(&r.hk), 0);
	CHECK_STR(audit_now(&r), "");
	r.peer = 0;
	CHECK_STR(ask(&r, "alice", "alice's password", ""), "OK\n");
	rig_down(&r);
}

/* Without the hook, the kernel's uid decides: the tests do not run as root, so no answer
 * (as root, an answer). */
TEST(real_peer_uid)
{
	struct rig r;
	REQUIRE(rig_up_with(&r, false) == 0);
	const char *want = geteuid() == 0 ? "OK\n" : "";
	CHECK_STR(ask(&r, "alice", "alice's password", ""), want);
	if (geteuid() != 0)
		CHECK_INT(hook_calls(&r.hk), 0);
	rig_down(&r);
}

/* A field over 400 bytes: NO at once, nothing checked, the limiter not asked, nothing
 * recorded. 400 bytes is a field. */
TEST(field_over_400)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char f401[402], f400[401];
	memset(f401, 'a', 401);
	f401[401] = '\0';
	memset(f400, 'a', 400);
	f400[400] = '\0';
	CHECK_STR(ask(&r, f401, "x", "10.0.0.9"), "NO\n");
	CHECK_STR(ask(&r, "alice", f401, "10.0.0.9"), "NO\n");
	CHECK_STR(ask(&r, "alice", "x", f401), "NO\n");
	CHECK_INT(hook_calls(&r.hk), 0);
	CHECK_STR(audit_now(&r), "");
	/* the 401st byte is enough: no NUL, no more bytes, no time passing */
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, f401, 401);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(got(&c), "NO\n");
	cli_close(&c);
	/* not counted: ten more from that address, then the right password */
	for (int i = 0; i < 10; i++)
		ask(&r, "alice", f401, "10.0.0.9");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.9"), "OK\n");
	CHECK_INT(hook_calls(&r.hk), 1);
	/* 400 bytes in each field: checked (an unknown name, a wrong password) */
	CHECK_STR(ask(&r, f400, f400, f400), "NO\n");
	CHECK_INT(hook_calls(&r.hk), 2);
	CHECK_STR(r.hk.last_pw, f400);
	rig_down(&r);
}

/* A user whose password must be changed is refused with the right password, in Go's words;
 * with a wrong one it is the unit's own password that refused. */
TEST(must_change_refused)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	CHECK_STR(ask(&r, "newbie", "default password", "10.0.0.5"), "NO\n");
	CHECK_STR(ask(&r, "newbie", "wrong", "10.0.0.5"), "NO\n");
	CHECK_STR(audit_now(&r),
		  STAMP "newbie - SSH password from 10.0.0.5 refused (the password must be changed "
			"in the web UI first)\n"
		  STAMP "newbie - SSH password from 10.0.0.5 refused (the unit's own password)\n");
	/* however often: the password is right, so it is no guess */
	for (int i = 0; i < 7; i++)
		ask(&r, "newbie", "default password", "10.0.0.5");
	CHECK_INT(hook_calls(&r.hk), 9);
	CHECK_STR(last_line(&r), STAMP "newbie - SSH password from 10.0.0.5 refused (the password "
				       "must be changed in the web UI first)\n");
	rig_down(&r);
}

/* alice's password 100 days old, and passwords last 30 */
static void expire(struct rig *r)
{
	size_t n;
	char *s = slurp(r->users, &n), pol[200], set[64];
	REQUIRE(s != NULL);
	long long ago = (long long)time(NULL) - 100 * 86400;
	char *p = strstr(s, "\"password_set\": ");
	struct buf b = {0};
	snprintf(set, sizeof set, "\"password_set\": %lld", ago);
	snprintf(pol, sizeof pol, "{\"policy\": {\"min_length\": 8, \"classes\": 1, \"max_age_days\": 30, \"history\": 0, \"expiry_since\": %lld},", ago);
	buf_adds(&b, pol);
	if (p == NULL) { /* a date is only kept once there is a policy */
		p = strstr(s, "\"name\": \"alice\"");
		REQUIRE(p != NULL);
		buf_add(&b, s + 1, (size_t)(p - s - 1));
		buf_addf(&b, "%s, ", set);
		buf_adds(&b, p);
	} else {
		buf_add(&b, s + 1, (size_t)(p - s - 1));
		buf_adds(&b, set);
		buf_adds(&b, p + 16 + strspn(p + 16, "0123456789"));
	}
	put(r->users, buf_str(&b), b.len, 0600);
	buf_free(&b);
	free(s);
}

/* pam_test.go's TestPAMExpiredPassword, the unit's own password's part. */
TEST(expired_refused)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	expire(&r);
	for (int i = 0; i < 7; i++) {
		CHECK_STR(ask(&r, "alice", "alice's password", "192.0.2.9"), "NO\n");
		CHECK_STR(last_line(&r), STAMP "alice - SSH password from 192.0.2.9 refused (the password has "
					       "expired: it must be changed in the web UI first)\n");
	}
	CHECK_INT(hook_calls(&r.hk), 7);
	rig_down(&r);
}

/* pam_test.go: too many wrong tries are held off, the right password too; the other
 * addresses are not; the lock ends after 30 s. */
TEST(held_off)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	for (int i = 0; i < 10; i++)
		CHECK_STR(ask(&r, "alice", "wrong", "10.9.9.9"), "NO\n");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.9.9.9"), "NO\n");
	CHECK_INT(hook_calls(&r.hk), 5); /* the five the limiter let through */
	CHECK_STR(last_line(&r), STAMP "alice - SSH password from 10.9.9.9 refused (held off: "
				       "too many wrong tries)\n");
	/* a held-off name the store does not know is "?" */
	CHECK_STR(ask(&r, "ghost", "x", "10.9.9.9"), "NO\n");
	CHECK_STR(last_line(&r), STAMP "? - SSH password from 10.9.9.9 refused (held off: too "
				       "many wrong tries)\n");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "OK\n");
	advance(&r, 29000);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.9.9.9"), "NO\n");
	advance(&r, 1000);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.9.9.9"), "OK\n");
	rig_down(&r);
}

/* A right password clears the count. */
TEST(success_clears)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	for (int round = 0; round < 3; round++) {
		for (int i = 0; i < 4; i++)
			CHECK_STR(ask(&r, "alice", "wrong", "10.0.0.8"), "NO\n");
		CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.8"), "OK\n");
	}
	CHECK_INT(limiter_size(r.lim), 0);
	rig_down(&r);
}

/* An unknown name is checked against the decoy, a hash of the same cost as a user's; a known
 * one against the user's own hash. */
TEST(decoy_for_unknown)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	CHECK_STR(ask(&r, "ghost", "some password", "10.0.0.5"), "NO\n");
	CHECK_STR(r.hk.last_hash, store_decoy_hash());
	CHECK_STR(r.hk.last_pw, "some password");
	CHECK(strncmp(store_decoy_hash(), "$6$rounds=2500$", 15) == 0);
	CHECK_INT(crypt6_check("decoy", store_decoy_hash()), 1); /* a real hash: full cost */
	/* even the decoy's own password is no login */
	CHECK_STR(ask(&r, "ghost", "decoy", "10.0.0.5"), "NO\n");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "OK\n");
	const struct user *u = store_lookup(&r.st, "alice");
	REQUIRE(u != NULL);
	CHECK_STR(r.hk.last_hash, u->hash);
	/* the empty name is no user either */
	CHECK_STR(ask(&r, "", "x", "10.0.0.5"), "NO\n");
	CHECK_STR(r.hk.last_hash, store_decoy_hash());
	rig_down(&r);
}

/* A users.json changed by another process is seen by the next request. */
TEST(store_changes_are_seen)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "OK\n");
	/* another process (a second store on the same file) removes alice */
	struct store other;
	char err[256];
	REQUIRE(store_open(&other, r.users, NULL, err, sizeof err) == 0);
	CHECK_INT(store_delete(&other, "alice", err, sizeof err), 0);
	store_close(&other);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "NO\n");
	CHECK_STR(last_line(&r), STAMP "? - SSH password from 10.0.0.5 refused (no such user)\n");
	rig_down(&r);
}

/* One check at a time; the requests that come meanwhile wait, at most 16 of them: one more
 * is NO at once, recorded, and not counted against the limiter. */
TEST(queue_bound)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	hook_hold(&r.hk, true);
	struct cli c[PAM_QUEUE_MAX + 2];
	char rhost[32];
	for (int i = 0; i < PAM_QUEUE_MAX + 1; i++) {
		cli_open(&r, &c[i]);
		snprintf(rhost, sizeof rhost, "10.0.1.%d", i);
		cli_ask(&c[i], "alice", "alice's password", rhost);
		for (int k = 0; k < 2000 && !(pamd_checking(&r.ctx) && pamd_waiting(&r.ctx) == i);
		     k++)
			cli_pump(&r, &c[i]);
	}
	CHECK(pamd_checking(&r.ctx));
	CHECK_INT(pamd_waiting(&r.ctx), PAM_QUEUE_MAX);
	struct cli *x = &c[PAM_QUEUE_MAX + 1];
	cli_open(&r, x);
	cli_ask(x, "alice", "alice's password", "10.0.0.7");
	CLI_UNTIL(&r, x, x->eof);
	CHECK_STR(got(x), "NO\n");
	CHECK_STR(audit_now(&r), STAMP "alice - SSH password from 10.0.0.7 refused (too many "
				       "password checks waiting)\n");
	/* the others have no answer yet */
	for (int i = 0; i < PAM_QUEUE_MAX + 1; i++) {
		cli_read(&c[i]);
		CHECK(!c[i].eof && c[i].got.len == 0);
	}
	hook_hold(&r.hk, false);
	for (int i = 0; i < PAM_QUEUE_MAX + 1; i++) {
		CLI_UNTIL(&r, &c[i], c[i].eof);
		if (!CHECK_STR(got(&c[i]), "OK\n"))
			fprintf(stderr, "  request %d\n", i);
	}
	CHECK_INT(hook_calls(&r.hk), PAM_QUEUE_MAX + 1);
	CHECK_INT(r.hk.max_running, 1);
	CHECK_INT(limiter_size(r.lim), 0); /* the refused one was not counted */
	CHECK(!pamd_checking(&r.ctx));
	CHECK_INT(pamd_waiting(&r.ctx), 0);
	for (int i = 0; i < PAM_QUEUE_MAX + 2; i++)
		cli_close(&c[i]);
	rig_down(&r);
}

/* The fields have 5 s to come; a connection that ends before them, or runs out of time, is
 * closed without an answer. Bytes after the third NUL are not looked at; the fields may come
 * a byte at a time. */
TEST(read_deadline)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct cli c;
	cli_open(&r, &c);
	cli_send(&c, "alice\0alice's password", 22);
	for (int i = 0; i < 20; i++)
		cli_pump(&r, &c);
	advance(&r, 4999);
	cli_pump(&r, &c);
	CHECK(!c.eof && c.got.len == 0);
	advance(&r, 1);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK(c.eof);
	CHECK_STR(got(&c), "");
	cli_close(&c);
	/* two fields, then the end */
	cli_open(&r, &c);
	cli_send(&c, "alice\0alice's password\0", 23);
	shutdown(c.fd, SHUT_WR);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(got(&c), "");
	cli_close(&c);
	CHECK_INT(hook_calls(&r.hk), 0);
	CHECK_STR(audit_now(&r), "");
	/* more after the third NUL */
	static const char extra[] = "alice\0alice's password\0\0and more\0";
	cli_open(&r, &c);
	cli_send(&c, extra, sizeof extra - 1);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(got(&c), "OK\n");
	cli_close(&c);
	/* a byte at a time */
	static const char req[] = "alice\0alice's password\0" "10.0.0.5";
	cli_open(&r, &c);
	for (size_t i = 0; i < sizeof req; i++) { /* the string's own NUL is the third */
		cli_send(&c, req + i, 1);
		cli_pump(&r, &c);
	}
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(got(&c), "OK\n");
	cli_close(&c);
	CHECK_INT(pamd_connections(&r.ctx), 0);
	rig_down(&r);
}

/* The socket is root's alone (0600), made as Go's ListenPAM: a socket left there is
 * replaced, live or not; anything else is refused. Closing removes it. */
TEST(socket_file)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct stat st;
	REQUIRE(lstat(r.sock, &st) == 0);
	CHECK(S_ISSOCK(st.st_mode));
	CHECK_INT(st.st_mode & 0777, 0600);
	/* a second server on the same path takes it over (Go's ListenPAM removes the old) */
	struct pam_ctx ctx2 = r.ctx;
	ctx2.srv = NULL;
	char err[512] = "";
	CHECK_INT(pamd_listen(r.l, r.sock, &ctx2, err, sizeof err), 0);
	CHECK_STR(ask(&r, "alice", "alice's password", ""), "OK\n");
	pamd_close(&ctx2);
	CHECK(lstat(r.sock, &st) != 0); /* closing removes the file */
	pamd_close(&r.ctx);
	/* a file that is not a socket is never removed */
	put(r.sock, "keep", 4, 0600);
	err[0] = '\0';
	CHECK_INT(pamd_listen(r.l, r.sock, &r.ctx, err, sizeof err), -1);
	char want[4400];
	snprintf(want, sizeof want, "%s exists and is not a socket", r.sock);
	CHECK_STR(err, want);
	CHECK(same_bytes(r.sock, "keep", 4, "the file"));
	CHECK(r.ctx.srv == NULL);
	unlink(r.sock);
	CHECK_INT(pamd_listen(r.l, r.sock, &r.ctx, err, sizeof err), 0);
	rig_down(&r);
}

static void *release_later(void *arg)
{
	struct hook *h = arg;
	usleep(200 * 1000);
	hook_hold(h, false);
	return NULL;
}

/* Closing while a check runs and others wait: the worker finishes its check and ends, the
 * connections are closed unanswered, nothing leaks. */
TEST(close_while_checking)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	hook_hold(&r.hk, true);
	struct cli c[4];
	char rhost[32];
	for (int i = 0; i < 4; i++) {
		cli_open(&r, &c[i]);
		snprintf(rhost, sizeof rhost, "10.0.2.%d", i);
		cli_ask(&c[i], "alice", "alice's password", rhost);
		for (int k = 0; k < 2000 && !(pamd_checking(&r.ctx) && pamd_waiting(&r.ctx) == i);
		     k++)
			cli_pump(&r, &c[i]);
	}
	CHECK_INT(pamd_waiting(&r.ctx), 3);
	/* a fifth still reading */
	struct cli rd;
	cli_open(&r, &rd);
	cli_send(&rd, "alice", 5);
	for (int i = 0; i < 10; i++)
		cli_pump(&r, &rd);
	CHECK_INT(pamd_connections(&r.ctx), 5);
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, release_later, &r.hk) == 0);
	pamd_close(&r.ctx);
	pthread_join(t, NULL);
	for (int i = 0; i < 4; i++) {
		cli_read(&c[i]);
		CHECK(c[i].eof);
		CHECK_STR(got(&c[i]), "");
		cli_close(&c[i]);
	}
	cli_read(&rd);
	CHECK(rd.eof);
	cli_close(&rd);
	CHECK_INT(pamd_connections(&r.ctx), 0);
	struct stat st;
	CHECK(lstat(r.sock, &st) != 0);
	rig_down(&r); /* a second close does nothing */
}

/* ---- the plan's pam-does-not-block ---- */

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int root_peer(void *arg, int fd, uid_t *uid)
{
	(void)arg;
	(void)fd;
	*uid = 0;
	return 0;
}

/* While the worker checks a 128-byte password on a hash at the rounds cap (100000: a minute
 * or so on the unit), a hub on a pty keeps delivering the device's bytes to its client
 * within 50 ms: the loop never waits for a check. The real clock and the real crypt6_check.
 * (A loop that waited for each check, as a mutation, fails here: one such check takes about
 * 75 ms even on the workstation.) */
TEST(pam_does_not_block)
{
	struct loop *l = loop_new(NULL);
	const char *d = t_tmpdir();
	REQUIRE(l != NULL && d != NULL);
	/* a user whose hash has the most rounds allowed, and whose password is the longest
	 * there may be (128 bytes): the dearest check there is (SHA-crypt's cost grows with
	 * the password's length) */
	char longpw[CRYPT6_MAX_PASSWORD + 1];
	for (int i = 0; i < CRYPT6_MAX_PASSWORD; i++)
		longpw[i] = (char)('a' + i % 26);
	longpw[CRYPT6_MAX_PASSWORD] = '\0';
	char setting[64];
	snprintf(setting, sizeof setting, "$6$rounds=%d$abcdefghijklmnop", CRYPT6_MAX_ROUNDS);
	struct crypt_data *cd = calloc(1, sizeof *cd);
	REQUIRE(cd != NULL);
	const char *h = crypt_r(longpw, setting, cd);
	REQUIRE(h != NULL && strncmp(h, setting, strlen(setting)) == 0);
	char hash[160];
	snprintf(hash, sizeof hash, "%s", h);
	char json[1024];
	snprintf(json, sizeof json,
		 "{\"users\":[{\"name\":\"slow\",\"hash\":\"%s\",\"role\":\"user\",\"uid\":2000,"
		 "\"ports\":null}],\"next_uid\":2001}\n", hash);
	free(cd);
	char users[4200], sock[4200], dev[4200];
	snprintf(users, sizeof users, "%s/users.json", d);
	snprintf(sock, sizeof sock, "%s/pam.sock", d);
	snprintf(dev, sizeof dev, "%s/ttyM0", d);
	put(users, json, strlen(json), 0600);
	struct store st;
	char err[512] = "";
	struct store_opts opts = {.root_is_user = true};
	REQUIRE(store_open(&st, users, &opts, err, sizeof err) == 0);
	struct limiter *lim = limiter_new();
	REQUIRE(lim != NULL);
	struct pam_ctx ctx = {.store = &st, .limiter = lim, .peer_uid = root_peer};
	REQUIRE(pamd_listen(l, sock, &ctx, err, sizeof err) == 0);
	/* the port, and a client of its hub */
	struct tpty p;
	REQUIRE(tpty_open(&p) == 0);
	REQUIRE(symlink(p.path, dev) == 0);
	struct portcfg cfg;
	portcfg_default(&cfg);
	struct hub *hb = hub_new(l, 1, dev, &cfg, NULL);
	REQUIRE(hb != NULL);
	loop_once(l, 0);
	REQUIRE(hub_device_fd(hb) >= 0);
	struct client *cl;
	REQUIRE(hub_attach(hb, "watcher", "ssh", false, &cl, err, sizeof err) == 0);

	/* How long one check takes here; enough requests at once to keep the worker busy for
	 * 300 ms or more (on the unit or under qemu, one is seconds), so that a loop that did
	 * the checks itself would hold the device's bytes far longer than 50 ms. */
	int64_t t1 = mono_ms();
	CHECK_INT(crypt6_check(longpw, hash), 1);
	t1 = mono_ms() - t1;
	int batch = t1 > 0 ? (int)((300 + t1 - 1) / t1) : PAM_QUEUE_MAX + 1;
	if (batch > PAM_QUEUE_MAX + 1)
		batch = PAM_QUEUE_MAX + 1;
	int samples = 0, answers = 0, asked = 0;
	int64_t worst = 0;
	struct cli c[PAM_QUEUE_MAX + 1];
	for (int round = 0; round < 5 && samples < 20; round++) {
		char rhost[32];
		for (int i = 0; i < batch; i++) {
			cli_open_at(sock, &c[i]);
			snprintf(rhost, sizeof rhost, "10.0.3.%d", asked++); /* the limiter: apart */
			cli_ask(&c[i], "slow", longpw, rhost);
		}
		int open = batch;
		int64_t deadline = mono_ms() + 100000;
		while (open > 0 && mono_ms() < deadline) {
			bool before = pamd_checking(&ctx);
			/* the device says a byte; the client must have it within 50 ms */
			REQUIRE(write(p.m, "x", 1) == 1);
			int64_t t0 = mono_ms(), took = -1;
			while (mono_ms() - t0 < 1000) {
				loop_once(l, 5);
				const void *data;
				size_t n = client_peek(cl, &data);
				if (n > 0) {
					client_consumed(cl, n);
					took = mono_ms() - t0;
					break;
				}
			}
			CHECK(took >= 0);
			if (before && pamd_checking(&ctx)) {
				samples++;
				if (took > worst)
					worst = took;
			}
			for (int i = 0; i < batch; i++) {
				if (c[i].fd < 0)
					continue;
				cli_read(&c[i]);
				if (c[i].eof) {
					CHECK_STR(got(&c[i]), "OK\n");
					answers++;
					open--;
					cli_close(&c[i]);
				}
			}
			usleep(2000);
		}
		CHECK_INT(open, 0);
	}
	bool ok = CHECK(samples >= 20);
	ok &= CHECK_INT(answers, asked);
	ok &= CHECK(worst <= 50);
	if (!ok) /* said only when it fails: a passing run is quiet */
		printf("pam_does_not_block: a check of %d rounds takes %lld ms here; %d asked, %d "
		       "answered; %d samples during checks, the worst %lld ms\n", CRYPT6_MAX_ROUNDS,
		       (long long)t1, asked, answers, samples, (long long)worst);
	hub_detach(cl);
	hub_free(hb);
	pamd_close(&ctx);
	tpty_close(&p);
	limiter_free(lim);
	store_close(&st);
	loop_free(l);
}

/* ---- the outside password check (aaa.h; taaa.h's helper) ---- */

static char aaa_said[2048];

static void aaa_say(void *arg, const char *line)
{
	(void)arg;
	snprintf(aaa_said, sizeof aaa_said, "%s", line);
}

static int rig_up_aaa(struct rig *r)
{
	if (rig_up(r) != 0)
		return -1;
	taaa_up();
	taaa_set(t_tmpdir(), TAAA_RADIUS);
	r->ctx.aaa = aaa_new(r->l, t_tmpdir(), taaa_dir, aaa_say);
	r->tick = REAL;
	return r->ctx.aaa != NULL ? 0 : -1;
}

static void rig_down_aaa(struct rig *r)
{
	pamd_close(&r->ctx);
	aaa_free(r->ctx.aaa);
	rig_down(r);
}

/* A server's yes lets a user in and its no is final, the unit's own password or not; no hash
 * is checked. A name that is no user's is refused whatever the server says, and one whose
 * password must be changed too. */
TEST(aaa_server_decides)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	taaa_answer('Y', "192.0.2.9:1812", "");
	CHECK_STR(ask(&r, "alice", "server's", "10.0.0.5"), "OK\n");
	CHECK_STR(taaa_asked(), "radius||s3cret|||2|15000|2|192.0.2.9:1812|192.0.2.10:1812|alice|server's|10.0.0.5");
	CHECK_STR(ask(&r, "ghost", "server's", "10.0.0.5"), "NO\n");
	CHECK_STR(ask(&r, "newbie", "server's", "10.0.0.5"), "NO\n");
	taaa_answer('N', "192.0.2.9:1812", "");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "NO\n");
	CHECK_INT(hook_calls(&r.hk), 0);
	CHECK_INT(taaa_count(), 4);
	CHECK_STR(audit_now(&r),
		  STAMP "alice - SSH password from 10.0.0.5 accepted (RADIUS server 192.0.2.9:1812)\n"
		  STAMP "? - SSH password from 10.0.0.5 refused (no such user)\n"
		  STAMP "newbie - SSH password from 10.0.0.5 refused (the password must be changed "
			"in the web UI first)\n"
		  STAMP "alice - SSH password from 10.0.0.5 refused (RADIUS server 192.0.2.9:1812)\n");
	/* the server's yes is not held up by the age of the unit's own password */
	expire(&r);
	taaa_answer('Y', "192.0.2.9:1812", "");
	CHECK_STR(ask(&r, "alice", "server's", "10.0.0.5"), "OK\n");
	taaa_answer('N', "192.0.2.9:1812", "");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "NO\n");
	/* the server's noes are counted: held off, the server not asked */
	for (int i = 0; i < 4; i++)
		ask(&r, "alice", "x", "10.0.0.5");
	int n = taaa_count();
	CHECK_STR(ask(&r, "alice", "x", "10.0.0.5"), "NO\n");
	CHECK_INT(taaa_count(), n);
	rig_down_aaa(&r);
}

/* The recovery store's device account is the unit's own: its hash decides, on or off, and no
 * server is asked about it or told its password. */
TEST(aaa_never_for_recovery)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	char path[4300], json[400], h[128];
	snprintf(path, sizeof path, "%s.recovery", r.users);
	REQUIRE(crypt6_hash("device password", h) == 0);
	taaa_answer('Y', "192.0.2.9:1812", ""); /* it would let anyone in */
	CHECK_STR(ask(&r, "recovery", "server's", "10.0.0.5"), "NO\n");
	r.ctx.recovery = path;
	int n = snprintf(json, sizeof json, "{\"size_cap_mib\":64,\"sftp_enabled\":false,\"sftp_hash\":\"%s\"}", h);
	put(path, json, (size_t)n, 0600);
	CHECK_STR(ask(&r, "recovery", "server's", "10.0.0.5"), "NO\n");
	n = snprintf(json, sizeof json, "{\"size_cap_mib\":64,\"sftp_enabled\":true,\"sftp_hash\":\"%s\"}", h);
	put(path, json, (size_t)n, 0600);
	CHECK_STR(ask(&r, "recovery", "server's", "10.0.0.6"), "NO\n");
	taaa_answer('N', "192.0.2.9:1812", ""); /* it would keep everyone out */
	CHECK_STR(ask(&r, "recovery", "device password", "10.0.0.6"), "OK\n");
	CHECK_INT(taaa_count(), 0);
	rig_down_aaa(&r);
}

/* No server answers: the unit's own password, with every rule of its own. */
TEST(aaa_no_server)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	taaa_answer('U', "192.0.2.9:1812", "no answer");
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "OK\n");
	CHECK_STR(ask(&r, "alice", "server's", "10.0.0.5"), "NO\n");
	CHECK_STR(ask(&r, "newbie", "default password", "10.0.0.5"), "NO\n");
	CHECK_STR(ask(&r, "ghost", "decoy", "10.0.0.6"), "NO\n");
	CHECK_INT(hook_calls(&r.hk), 4);
	CHECK_STR(audit_now(&r),
		  STAMP "alice - SSH password from 10.0.0.5 accepted (the unit's own password (no "
			"RADIUS server answered))\n"
		  STAMP "alice - SSH password from 10.0.0.5 refused (the unit's own password (no "
			"RADIUS server answered))\n"
		  STAMP "newbie - SSH password from 10.0.0.5 refused (the password must be changed "
			"in the web UI first)\n"
		  STAMP "? - SSH password from 10.0.0.6 refused (no such user)\n");
	CHECK_STR(aaa_said, "no RADIUS server answered (no answer): the unit's own passwords until one "
			    "does");
	rig_down_aaa(&r);
}

/* A user removed while the server is being asked is no user when it says yes. */
TEST(aaa_user_removed_meanwhile)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	taaa_answer('Y', "192.0.2.9:1812", "");
	taaa_hold(true);
	struct cli c;
	cli_open(&r, &c);
	cli_ask(&c, "alice", "server's", "10.0.0.5");
	CLI_UNTIL(&r, &c, aaa_busy(r.ctx.aaa, AAA_SSH) == 1);
	char err[256];
	CHECK_INT(store_delete(&r.st, "alice", err, sizeof err), 0);
	taaa_hold(false);
	CLI_UNTIL(&r, &c, c.eof);
	CHECK_STR(got(&c), "NO\n");
	cli_close(&c);
	CHECK_STR(last_line(&r), STAMP "? - SSH password from 10.0.0.5 refused (no such user)\n");
	rig_down_aaa(&r);
}

/* The longest way to the unit's own password, every server silent, against what waits for it:
 * the module's 30 s, with 3 s for the hash and the one before it, and sshd's grace time with
 * 15 s for the connection and the typing; or, when the module has waited for a service that was
 * starting again (WAIT_MS), with 5 s for them. */
TEST(times_add_up)
{
	CHECK(PAM_ROOM_MS + AAA_LOGIN_MS + AAA_SLACK_MS + AAA_GRACE_MS + 3000 <= 30000);
	/* a third login waits out the first two, with one silent server as the page sets it */
	CHECK(PAM_ROOM_MS >= 3000 + 1000);
	char *module = slurp("../br-external/package/con-ng-pam/src/pam_slc.c", NULL);
	const char *rcv = module != NULL ? strstr(module, "rcv = {") : NULL;
	CHECK(rcv != NULL && atoi(rcv + 7) >= 30); /* 90: the SLC's service may take longer */
	const char *wait = module != NULL ? strstr(module, "#define WAIT_MS ") : NULL;
	const int wait_ms = wait != NULL ? atoi(wait + 16) : 0;
	CHECK(wait_ms > 0);
	free(module);
	static const char *const conf[] = {"sshd_config", "sshd_config_ports"};
	for (int i = 0; i < 2; i++) {
		char p[256];
		snprintf(p, sizeof p, "../br-external/board/opengear-im42xx/rootfs-overlay/etc/ssh/%s", conf[i]);
		char *s = slurp(p, NULL), *g = s != NULL ? strstr(s, "\nLoginGraceTime ") : NULL;
		CHECK(g != NULL && atoi(g + 16) >= 30 + 15);
		CHECK(g != NULL && atoi(g + 16) * 1000 >= wait_ms + 30000 + 5000);
		free(s);
	}
}

/* No time to find out what the server says: refused, never the unit's own password; and the
 * same for one that waits too long for its turn, which is told so while the module still
 * listens. */
TEST(aaa_too_busy)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	r.tick = 20;
	taaa_answer('B', "192.0.2.9:1812", "");
	struct cli c[AAA_ROOM + 2];
	cli_open(&r, &c[0]);
	cli_ask(&c[0], "alice", "alice's", "10.0.4.1");
	CLI_UNTIL(&r, &c[0], c[0].eof);
	CHECK_STR(got(&c[0]), "NO\n");
	CHECK_STR(last_line(&r), STAMP "alice - SSH password from 10.0.4.1 refused (the unit was too busy to ask "
				       "the server)\n");
	cli_close(&c[0]);
	taaa_answer('Y', "192.0.2.9:1812", "");
	taaa_hold(true);
	r.tick = 0;
	for (int i = 0; i < AAA_ROOM + 2; i++) {
		char rhost[32];
		snprintf(rhost, sizeof rhost, "10.0.5.%d", i + 1);
		cli_open(&r, &c[i]);
		cli_ask(&c[i], "alice", "server's", rhost);
		for (int k = 0; k < 5; k++)
			cli_pump(&r, &c[i]);
	}
	r.tick = 20;
	for (int i = AAA_ROOM; i < AAA_ROOM + 2; i++) {
		CLI_UNTIL(&r, &c[i], c[i].eof);
		CHECK_STR(got(&c[i]), "NO\n");
		cli_close(&c[i]);
	}
	CHECK_STR(last_line(&r), STAMP "alice - SSH password from 10.0.5.4 refused (too many password checks waiting)\n");
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_SSH), AAA_ROOM); /* those being asked about go on */
	r.tick = REAL;
	taaa_hold(false);
	for (int i = 0; i < AAA_ROOM; i++) {
		CLI_UNTIL(&r, &c[i], c[i].eof);
		CHECK_STR(got(&c[i]), "OK\n");
		cli_close(&c[i]);
	}
	rig_down_aaa(&r);
}

/* No helper can be started for a while, and none runs whose end would call the next: those
 * waiting are asked about as soon as it goes again, each in its 3 s, and nobody is refused
 * for one that failed before. */
TEST(aaa_room_comes_back)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	r.tick = 0;
	taaa_answer('Y', "192.0.2.9:1812", "");
	spawn_fails = ENOMEM;
	struct cli c[3];
	for (int i = 0; i < 3; i++) {
		cli_open(&r, &c[i]);
		cli_ask(&c[i], "alice", "server's", "10.0.6.1");
		for (int k = 0; k < 5; k++)
			cli_pump(&r, &c[i]);
	}
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_SSH), 0);
	spawn_fails = 0;
	r.tick = REAL;
	for (int i = 0; i < 3; i++) {
		CLI_UNTIL(&r, &c[i], c[i].eof);
		CHECK_STR(got(&c[i]), "OK\n");
		cli_close(&c[i]);
	}
	/* it goes on failing: refused, in time */
	spawn_fails = EAGAIN;
	cli_open(&r, &c[0]);
	cli_ask(&c[0], "alice", "alice's password", "10.0.6.2");
	CLI_UNTIL(&r, &c[0], c[0].eof);
	CHECK_STR(got(&c[0]), "NO\n");
	cli_close(&c[0]);
	spawn_fails = 0;
	rig_down_aaa(&r);
}

/* The check is switched off while its two places are held: who waits, and who comes after,
 * needs no place any more. */
TEST(aaa_switched_off_meanwhile)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	r.tick = 0;
	taaa_answer('Y', "192.0.2.9:1812", "");
	taaa_hold(true);
	struct cli c[AAA_ROOM + 2];
	for (int i = 0; i < AAA_ROOM + 1; i++) {
		char rhost[32];
		snprintf(rhost, sizeof rhost, "10.0.7.%d", i + 1);
		cli_open(&r, &c[i]);
		cli_ask(&c[i], "alice", "alice's password", rhost);
		for (int k = 0; k < 5; k++)
			cli_pump(&r, &c[i]);
	}
	taaa_set(t_tmpdir(), "{\"mode\":\"off\"}");
	r.tick = 2;
	cli_open(&r, &c[AAA_ROOM + 1]);
	cli_ask(&c[AAA_ROOM + 1], "alice", "alice's password", "10.0.7.9");
	for (int i = AAA_ROOM; i < AAA_ROOM + 2; i++) {
		CLI_UNTIL(&r, &c[i], c[i].eof);
		CHECK_STR(got(&c[i]), "OK\n");
	}
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_SSH), AAA_ROOM);
	taaa_hold(false);
	for (int i = 0; i < AAA_ROOM + 2; i++)
		cli_close(&c[i]);
	rig_down_aaa(&r);
}

/* Two logins from one source: the second waits, and does not hold up one from elsewhere that
 * came after it; once somebody has logged in, strangers wait for each other, and one who has
 * logged in before does not wait for them. In the end all get in. */
TEST(aaa_places_by_source)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	taaa_answer('Y', "192.0.2.9:1812", "");
	for (int known = 0; known < 2; known++) {
		if (known)
			CHECK_STR(ask(&r, "alice", "server's", "10.0.8.9"), "OK\n");
		r.tick = 0;
		taaa_hold(true);
		int before = taaa_count();
		static const char *const from[2][3] = {{"10.0.8.1", "10.0.8.1", "10.0.8.2"},
						       {"10.0.9.1", "10.0.9.2", "10.0.8.9"}};
		struct cli c[3];
		for (int i = 0; i < 3; i++) {
			cli_open(&r, &c[i]);
			cli_ask(&c[i], "alice", "server's", from[known][i]);
			for (int k = 0; k < 5; k++)
				cli_pump(&r, &c[i]);
			CHECK_INT(aaa_busy(r.ctx.aaa, AAA_SSH), i == 2 ? 2 : 1);
		}
		for (int k = 0; k < 500 && taaa_count() < before + 2; k++)
			usleep(10000);
		CHECK(strstr(taaa_asked(), known ? "10.0.9.2" : "none") == NULL);
		r.tick = REAL;
		taaa_hold(false);
		for (int i = 0; i < 3; i++) {
			CLI_UNTIL(&r, &c[i], c[i].eof);
			CHECK_STR(got(&c[i]), "OK\n");
			cli_close(&c[i]);
		}
		CHECK_INT(taaa_count(), before + 3);
	}
	rig_down_aaa(&r);
}

/* The setting cannot be read, and never was since the start: refused, and the log says why. */
TEST(aaa_setting_unread)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	unlink(path_in(t_tmpdir(), "aaa.json"));
	REQUIRE(mkdir(path_in(t_tmpdir(), "aaa.json"), 0700) == 0);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "NO\n");
	CHECK_STR(last_line(&r), STAMP "alice - SSH password from 10.0.0.5 refused (refused: the outside password "
				       "check's setting cannot be read)\n");
	CHECK_STR(ask(&r, "ghost", "x", "10.0.0.5"), "NO\n");
	CHECK_STR(last_line(&r), STAMP "? - SSH password from 10.0.0.5 refused (no such user)\n");
	CHECK_INT(hook_calls(&r.hk), 0);
	rmdir(path_in(t_tmpdir(), "aaa.json"));
	rig_down_aaa(&r);
}

/* A server that is slow: two are asked about at once, more wait in order within the queue's
 * bound, the loop goes on; a waiting one whose client has gone is not asked about. */
TEST(aaa_slow_server)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	r.tick = 0;
	taaa_answer('Y', "192.0.2.9:1812", "");
	taaa_hold(true);
	struct cli c[AAA_ROOM + PAM_QUEUE_MAX + 1];
	const int all = AAA_ROOM + PAM_QUEUE_MAX;
	for (int i = 0; i <= all; i++) {
		char rhost[32];
		cli_open(&r, &c[i]);
		snprintf(rhost, sizeof rhost, "10.0.2.%d", i);
		cli_ask(&c[i], "alice", "server's", rhost);
		for (int k = 0; k < 5; k++)
			cli_pump(&r, &c[i]);
	}
	CHECK_INT(aaa_busy(r.ctx.aaa, AAA_SSH), AAA_ROOM);
	CLI_UNTIL(&r, &c[all], c[all].eof);
	CHECK_STR(got(&c[all]), "NO\n");
	CHECK_STR(last_line(&r), STAMP "alice - SSH password from 10.0.2.18 refused (too many password "
				       "checks waiting)\n");
	cli_close(&c[all]);
	cli_close(&c[4]);
	cli_close(&c[0]); /* being asked about: its answer goes nowhere */
	taaa_hold(false);
	r.tick = REAL;
	for (int i = 1; i < all; i++) {
		if (i == 4)
			continue;
		CLI_UNTIL(&r, &c[i], c[i].eof);
		CHECK_STR(got(&c[i]), "OK\n");
		cli_close(&c[i]);
	}
	CHECK_INT(taaa_count(), all - 1);
	CHECK_INT(pamd_connections(&r.ctx), 0);
	/* and the end with some asked about and some waiting */
	taaa_hold(true);
	for (int i = 0; i < 4; i++) {
		cli_open(&r, &c[i]);
		cli_ask(&c[i], "alice", "server's", "10.0.3.1");
		for (int k = 0; k < 5; k++)
			cli_pump(&r, &c[i]);
	}
	rig_down_aaa(&r);
	for (int i = 0; i < 4; i++) {
		cli_read(&c[i]);
		CHECK_STR(got(&c[i]), "");
		cli_close(&c[i]);
	}
	taaa_hold(false);
}

/* pam_test.go's TestPAMNeverTheServiceAccount: a user with the name of one of the unit's own
 * accounts is refused with the right password, for the account is a service's. */
TEST(never_the_service_account)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *d = t_tmpdir();
	REQUIRE(d);
	char base[2000];
	snprintf(base, sizeof base, "%s/base", d);
	mkdir(base, 0755);
	put(path_in(base, "passwd"), "alice:x:104:104::/:/bin/false\n", 30, 0644);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "OK\n");
	users_set_accounts_base(base);
	CHECK_STR(ask(&r, "alice", "alice's password", "10.0.0.5"), "NO\n");
	CHECK_STR(last_line(&r), STAMP "alice - SSH password from 10.0.0.5 refused (" PAM_HOW_LEFT_OUT ")\n");
	users_set_accounts_base(NULL);
	rig_down(&r);
}

/* con-ldap gone: root alone, who has a directory; the names of those believed gone are told. */
TEST(ldap_gone)
{
	struct rig r;
	REQUIRE(rig_up_aaa(&r) == 0);
	CHECK_STR(ask(&r, "", "ldap-gone", ""), "NO\n");
#ifndef CON_NG_NO_LDAP
	char run[2300];
	snprintf(run, sizeof run, "%s/run", t_tmpdir());
	mkdir(run, 0700);
	const struct ldapside_opts o = {.l = r.l, .aaa = r.ctx.aaa, .store = &r.st, .state = t_tmpdir(), .run = run, .helpers = taaa_dir};
	r.ctx.ldap = ldapside_new(&o);
	REQUIRE(r.ctx.ldap != NULL);
	CHECK_STR(ask(&r, "", "ldap-gone", ""), "OK \n");
	r.peer = 1000;
	CHECK_STR(ask(&r, "", "ldap-gone", ""), "");
	r.peer = 0;
	CHECK(strstr(audit_now(&r), "LDAP: they are really gone") == NULL);
	struct ldapside *s = r.ctx.ldap;
	pamd_close(&r.ctx);
	aaa_free(r.ctx.aaa);
	ldapside_free(s);
	rig_down(&r);
#else
	rig_down_aaa(&r);
#endif
}

/* A user that mothership gave: its own hash decides; one without a hash is refused, in the time of
 * the decoy, whatever is typed. */
TEST(pushed_users)
{
	struct rig r;
	char h[128];
	REQUIRE(rig_up(&r) == 0);
	REQUIRE(crypt6_hash("central password", h) == 0);
	tpushed_one(&r.st, "carol", 7, '1', h);
	CHECK_STR(ask(&r, "carol", "central password", "10.0.0.5"), "OK\n");
	CHECK_STR(ask(&r, "carol", "wrong", "10.0.0.5"), "NO\n");
	TELL(&r, "console-refused", "carol");
	tpushed_one(&r.st, "carol", 7, '1', "");
	CHECK_STR(ask(&r, "carol", "decoy", "10.0.0.5"), "NO\n");
	CHECK_STR(r.hk.last_hash, store_decoy_hash());
	CHECK_STR(audit_now(&r),
		  STAMP "carol - SSH password from 10.0.0.5 accepted (the password from mothership)\n"
		  STAMP "carol - SSH password from 10.0.0.5 refused (the password from mothership)\n"
		  STAMP "carol - password at the serial console refused (the password from mothership)\n"
		  STAMP "carol - SSH password from 10.0.0.5 refused (the password from mothership)\n");
	rig_down(&r);
}
