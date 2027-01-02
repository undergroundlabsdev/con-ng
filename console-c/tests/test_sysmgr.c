/* SPDX-License-Identifier: GPL-2.0-only */
/* test_sysmgr: the defined systems' ports, opened on demand, with the outbound client's
 * stand-in: the cases of the Go service's console/internal/sysport (sysport_test.go,
 * hold_test.go, logaside_test.go, reason_test.go, mark_test.go), its texts, and this unit's
 * own limits (four open, room in memory). */
#include "t.h"
#include "tpty.h"

#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "sysmgr.h"
#include "sysproc.h"
#include "telnet.h"

#include <sys/resource.h>

#define TFIX_DIR "systems"
#include "tfix.h"

#define PINNED "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh"

static int64_t ahead_ms; /* the clock, moved on by the tests */
static int now(void *arg, clockid_t id, struct timespec *ts)
{
	(void)arg;
	int rc = clock_gettime(id, ts);
	ts->tv_sec += ahead_ms / 1000;
	return rc;
}

struct env {
	struct loop *l;
	struct systems *store;
	struct sysmgr *m;
	struct portlog *pl;
	struct sysmgr_opts o;
	char dir[300], bin[320], run[320], client[340], askpass[4096], logs[320], held[340];
	struct buf audit, marks;
	int logs_mb;
	bool logging, keep_state;
	const struct alerts_opts *l_alerts; /* watch for alerts, told these */
	struct alerts *alerts;
};

static struct buf logged;

static void on_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	struct env *e = arg;
	buf_addf(&e->audit, "%s: %s\n", by, text);
	buf_addf(&e->marks, "%s|%d|%s|%s\n", text, m->system, m->safe != NULL ? m->safe : "", m->unit_only ? "unit" : "");
	CHECK(m->log_stop == (strstr(text, " stopped for today") != NULL));
}

static void on_log(const char *line)
{
	buf_addf(&logged, "%s\n", line);
}

static void start(struct env *e)
{
	char err[300], keygen[PATH_MAX];
	REQUIRE(realpath(fixture("fake-ssh-keygen"), keygen) != NULL);
	const struct systems_opts so = {.dir = e->dir, .l = e->l, .audit = on_audit, .audit_arg = e, .log = on_log,
					.keygen = keygen, .run = e->run};
	e->store = systems_open(&so, err, sizeof err);
	REQUIRE(e->store != NULL);
	struct hub_hooks hooks = {0};
	if (e->logging) {
		const struct portlog_opts po = {.in_ram = -1};
		e->pl = portlog_start_opts(e->logs, 2, e->logs_mb > 0 ? e->logs_mb : 10, &po);
		portlog_hub_hooks(e->pl, &hooks);
		e->o.log_dir = e->logs;
		e->o.held_path = e->held;
	}
	struct hub_hooks all = hooks;
	if (e->l_alerts != NULL) {
		e->alerts = alerts_start(e->l, 3, e->l_alerts);
		REQUIRE(e->alerts != NULL);
		alerts_hub_hooks(e->alerts, &hooks, &all);
	}
	e->o.alerts = e->alerts;
	e->o.l = e->l;
	e->o.store = e->store;
	e->o.run = e->run;
	e->o.client = e->client;
	e->o.askpass = e->askpass;
	e->o.audit = on_audit;
	e->o.audit_arg = e;
	e->o.log = on_log;
	e->o.pl = e->pl;
	e->o.hooks = &all;
	e->o.retry_ms = 20;
	e->m = sysmgr_new(&e->o, err, sizeof err);
	if (e->m == NULL)
		fprintf(stderr, "%s\n", err);
	REQUIRE(e->m != NULL);
}

static void stop(struct env *e)
{
	sysmgr_free(e->m);
	alerts_stop(e->alerts);
	e->alerts = NULL;
	portlog_stop(e->pl);
	e->pl = NULL;
	systems_free(e->store);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD); /* every client waited for */
}

static void prepare(struct env *e)
{
	static const struct loop_clock clock = {.now = now};
	char exe[4000];
	size_t n;
	ssize_t k = readlink("/proc/self/exe", exe, sizeof exe - 1);
	REQUIRE(k > 0);
	exe[k] = '\0';
	*strrchr(exe, '/') = '\0';
	snprintf(e->askpass, sizeof e->askpass, "%s/../con-askpass", exe);
	e->l = loop_new(&clock);
	snprintf(e->dir, sizeof e->dir, "%s", t_tmpdir());
	snprintf(e->bin, sizeof e->bin, "%s/bin", e->dir);
	snprintf(e->run, sizeof e->run, "%s/sys", e->dir);
	snprintf(e->logs, sizeof e->logs, "%s/logs", e->dir);
	snprintf(e->held, sizeof e->held, "%s/%s", e->dir, SYSMGR_LOGS_HELD);
	snprintf(e->client, sizeof e->client, "%s/ssh", e->bin);
	mkdir(e->bin, 0755);
	mkdir(e->run, 0700);
	mkdir(e->logs, 0755);
	char *fake = slurp(fixture("fake-ssh"), &n);
	put(e->client, fake, n, 0755);
	free(fake);
	sysproc_min_kb = 0;
	buf_free(&logged);
	logged = (struct buf){0};
}

static void up(struct env *e)
{
	prepare(e);
	start(e);
}

static void down(struct env *e)
{
	stop(e);
	loop_free(e->l);
	buf_free(&e->audit);
	buf_free(&e->marks);
	buf_free(&logged);
}

/* ---- waiting ---- */

#define WAIT(e, cond) do { \
	int i_ = 0; \
	while (!(cond) && i_++ < 3000) \
		loop_once((e)->l, 5); \
	if (!(cond)) \
		fprintf(stderr, "  waited in vain for: %s\n", #cond); \
	CHECK(cond); \
} while (0)

static void run_for(struct env *e, int ms)
{
	int64_t end = loop_now_ms(e->l) + ms;
	while (loop_now_ms(e->l) < end)
		loop_once(e->l, 5);
}

struct person {
	struct client *c;
	struct buf got;
};

static const char *seen(struct person *p)
{
	const void *d;
	size_t n;
	while ((n = client_peek(p->c, &d)) > 0) {
		buf_add(&p->got, d, n);
		client_consumed(p->c, n);
	}
	return buf_str(&p->got);
}

static struct person attach(struct env *e, int n, const char *user, const char *via)
{
	struct person p = {0};
	char err[300] = "";
	if (sysmgr_hub(e->m, n) == NULL || hub_attach(sysmgr_hub(e->m, n), user, via, strstr(via, "watching") != NULL, &p.c, err, sizeof err) != 0) {
		fprintf(stderr, "  no session on %d: %s\n", n, err);
		exit(1);
	}
	return p;
}

static void leave(struct person *p)
{
	hub_detach(p->c);
	buf_free(&p->got);
	*p = (struct person){0};
}

static void types(struct person *p, const char *s)
{
	CHECK(hub_write(p->c, s, strlen(s)) == (long)strlen(s));
}

#define SEES(e, p, text) WAIT(e, strstr(seen(p), text) != NULL)
static bool audited(struct env *e, const char *line)
{
	return strstr(buf_str(&e->audit), line) != NULL;
}

/* The fake client's record NAME for host ("" if none), and how often it was started. */
static const char *rec(struct env *e, const char *host, const char *name)
{
	static char *kept[8];
	static int k;
	char path[600];
	snprintf(path, sizeof path, "%s/rec-%s.%s", e->bin, host, name);
	k = (k + 1) % 8;
	free(kept[k]);
	kept[k] = slurp(path, NULL);
	return kept[k] != NULL ? kept[k] : "";
}

static int starts_of(struct env *e, const char *host)
{
	int n = 0;
	for (const char *p = rec(e, host, "pids"); *p != '\0'; p++)
		n += *p == '\n';
	return n;
}

static int last_pid(struct env *e, const char *host)
{
	const char *s = rec(e, host, "pids"), *p = s + strlen(s);
	if (p > s)
		p--;
	while (p > s && p[-1] != '\n')
		p--;
	return atoi(p);
}

static bool alive(int pid)
{
	char path[40];
	snprintf(path, sizeof path, "/proc/%d", pid);
	return access(path, F_OK) == 0;
}

/* ---- the systems ---- */

static void change(struct env *e, int n, const char *host, const char *user, const char *key, int tcp, int idle)
{
	struct sysdef d;
	char err[300] = "";
	if (systems_def(e->store, n) != NULL) {
		sysdef_copy(&d, systems_def(e->store, n));
	} else {
		sysdef_init(&d);
		d.n = n;
		d.tcp_port = 22;
		d.ssh_off = true;
		char name[20];
		snprintf(name, sizeof name, "sys%d", n);
		sysdef_text(&d.name, name);
		sysdef_text(&d.username, "netops");
	}
	if (host != NULL)
		sysdef_text(&d.host, host);
	if (user != NULL)
		sysdef_text(&d.username, user);
	if (key != NULL)
		sysdef_text(&d.key, key);
	if (tcp > 0)
		d.tcp_port = tcp;
	if (idle > 0)
		d.idle_min = idle;
	if (systems_set(e->store, &d, "admin", err, sizeof err) != 0)
		fprintf(stderr, "  set: %s\n", err);
	CHECK_STR(err, "");
	sysdef_free(&d);
}

static void define(struct env *e, int n, const char *host, const char *password)
{
	char err[300] = "";
	change(e, n, host, NULL, NULL, 0, 0);
	CHECK_INT(systems_pin(e->store, n, PINNED, err, sizeof err), 0);
	if (password[0] != '\0')
		CHECK_INT(systems_set_password(e->store, n, password, err, sizeof err), 0);
}

static int imported;
static void on_import(void *arg, const char *view, const char *err)
{
	(void)arg;
	imported++;
	if (view == NULL)
		fprintf(stderr, "  import: %s\n", err);
	CHECK(view != NULL);
}

static void import(struct env *e, const char *name, const char *file)
{
	size_t n;
	char err[300] = "", *pem = slurp(fixture(file), &n);
	imported = 0;
	CHECK_INT(systems_import_key(e->store, name, pem, n, "admin", NULL, on_import, NULL, err, sizeof err), 0);
	CHECK_STR(err, "");
	WAIT(e, imported == 1);
	free(pem);
}

static struct hub_info info_of(struct env *e, int n)
{
	struct hub_info i;
	hub_info(sysmgr_hub(e->m, n), &i);
	return i;
}

static bool key_changed(struct env *e, int n)
{
	time_t t;
	return sysmgr_key_changed(e->m, n, &t) && t > 0;
}

static bool is_held(struct env *e, int n)
{
	time_t t;
	return sysmgr_login_refused(e->m, n, &t);
}

/* ---- the tests ---- */

TEST(opens_on_attach)
{
	struct env e = {0};
	up(&e);
	define(&e, 101, "ok.test", "s3cret-Pass word");
	run_for(&e, 100);
	CHECK_INT(starts_of(&e, "ok.test"), 0);
	CHECK_STR(info_of(&e, 101).state, "not connected");
	CHECK(!info_of(&e, 101).cts);
	CHECK(sysmgr_hub(e.m, 102) == NULL && sysmgr_hub(NULL, 101) == NULL);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	CHECK_STR(seen(&a), "fake ok.test> "); /* nothing before it */
	types(&a, "show ver\n");
	SEES(&e, &a, "got: show ver\r\n");
	CHECK_INT(starts_of(&e, "ok.test"), 1);
	CHECK(audited(&e, "-: system NET-A opened by alice (web)\n-: system NET-A connected\n"));
	CHECK_INT(sysmgr_open(e.m), 1);
	CHECK_STR(info_of(&e, 101).state, "open");
	/* the password: through the askpass helper alone, once */
	CHECK_STR(rec(&e, "ok.test", "password"), "s3cret-Pass word\n");
	CHECK(strstr(rec(&e, "ok.test", "again"), "given") == NULL);
	CHECK(strstr(rec(&e, "ok.test", "args"), "s3cret") == NULL && strstr(rec(&e, "ok.test", "env"), "s3cret") == NULL);
	char want[6000];
	snprintf(want, sizeof want, "PATH=/usr/bin:/bin\nTERM=xterm\nSSH_ASKPASS=%s\nSSH_ASKPASS_REQUIRE=force\nCON_NG_ASKPASS=%s/101-", e.askpass, e.run);
	CHECK(strncmp(rec(&e, "ok.test", "env"), want, strlen(want)) == 0);
	CHECK(strstr(rec(&e, "ok.test", "env"), ".ask\nDISPLAY=none\n") != NULL);
	CHECK_STR(rec(&e, "ok.test", "known"), "con-ng-system-101 " PINNED "\n");
	CHECK_INT(nfiles(e.run), 1); /* the known hosts file alone: the socket is gone once used */
	/* a break is refused, and nothing reaches the device */
	char err[300];
	CHECK_INT(hub_break(sysmgr_hub(e.m, 101), err, sizeof err), -1);
	CHECK_STR(err, "a system has no break");
	/* the second person gets the scrollback, and no second client starts */
	struct person b = attach(&e, 101, "bob", "ssh");
	CHECK(strstr(seen(&b), "got: show ver\r\n") != NULL);
	run_for(&e, 100);
	CHECK_INT(starts_of(&e, "ok.test"), 1);
	leave(&a);
	leave(&b);
	int pid = last_pid(&e, "ok.test");
	down(&e);
	CHECK(!alive(pid));
}

/* Before the client has taken the terminal nothing typed is echoed by it, changed, taken for the
 * unit's own (Ctrl-C) or lost (Go's TestTypedBeforeTheSession). */
TEST(typed_before_the_session)
{
	struct env e = {0};
	char go[2200];
	up(&e);
	define(&e, 101, "slow.test", "pw");
	struct person a = attach(&e, 101, "alice", "web");
	WAIT(&e, starts_of(&e, "slow.test") == 1);
	types(&a, "a\x03");
	types(&a, "\x04" "b");
	types(&a, "c\n");
	run_for(&e, 200);
	CHECK_STR(seen(&a), "");
	CHECK(!audited(&e, "system NET-A connected"));
	snprintf(go, sizeof go, "%s/go", e.bin);
	put(go, "", 0, 0600);
	SEES(&e, &a, "got: a\x03\x04" "bc\r\nfake slow.test> ");
	CHECK_STR(seen(&a), "fake slow.test> got: a\x03\x04" "bc\r\nfake slow.test> ");
	CHECK_INT(starts_of(&e, "slow.test"), 1);
	leave(&a);
	down(&e);
}

TEST(key_file_and_idle_close)
{
	struct env e = {0};
	static const char *const old[] = {"105.key", "105.known", "105.ask", "105-3.key", "105-3.known", "105-3.ask",
					  "fetch-123.known", "keygen-3", "keygen-3.pub"};
	prepare(&e);
	for (size_t i = 0; i < sizeof old / sizeof old[0]; i++)
		put(path_in(e.run, old[i]), "old", 3, 0600);
	put(path_in(e.run, "other"), "kept", 4, 0600);
	chmod(e.run, 0755);
	e.o.idle_close_ms = 300;
	start(&e);
	struct stat st;
	CHECK(stat(e.run, &st) == 0 && (st.st_mode & 0777) == 0700);
	CHECK_INT(nfiles(e.run), 1);
	define(&e, 101, "ok.test", "");
	import(&e, "lab", "keys/throwaway-test-key-ecdsa-p384-openssh");
	change(&e, 101, NULL, NULL, "lab", 0, 0);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	const char *args = rec(&e, "ok.test", "args");
	CHECK(strstr(args, "-o PasswordAuthentication=no") != NULL && strstr(args, "-o KbdInteractiveAuthentication=no") != NULL);
	CHECK(strstr(args, ".key -o IdentitiesOnly=yes") != NULL && strstr(args, "PubkeyAuthentication=no") == NULL);
	CHECK_STR(rec(&e, "ok.test", "keymode"), "600\n");
	CHECK(strstr(rec(&e, "ok.test", "key"), "PRIVATE KEY-----") != NULL);
	int pid = last_pid(&e, "ok.test");
	leave(&a);
	run_for(&e, 150);
	CHECK(alive(pid)); /* not before the idle time */
	WAIT(&e, !alive(pid) && sysmgr_open(e.m) == 0);
	CHECK_STR(info_of(&e, 101).state, "not connected");
	CHECK(audited(&e, "-: system NET-A connection closed: ended by the unit\n"));
	CHECK_INT(nfiles(e.run), 1);
	/* and it opens again for the next person */
	struct person b = attach(&e, 101, "bob", "web");
	WAIT(&e, starts_of(&e, "ok.test") == 2);
	SEES(&e, &b, "ok.test> fake ok.test> "); /* the scrollback, then the new session */
	leave(&b);
	down(&e);
}

TEST(no_pinned_key)
{
	struct env e = {0};
	up(&e);
	change(&e, 101, "ok.test", NULL, NULL, 0, 0);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "\r\n[no host key is accepted for it yet: an administrator makes the first connection in Settings › Systems]\r\n");
	run_for(&e, 100);
	CHECK_INT(starts_of(&e, "ok.test"), 0);
	CHECK_INT(sysmgr_open(e.m), 0);
	leave(&a);
	down(&e);
}

/* What each of the client's ends is told as, in the notice and in the record. */
TEST(why_it_ended)
{
	static const struct {
		const char *host, *notice, *audit, *more, *log;
		bool session;
	} v[] = {
		{"refuse.test", "[connection closed: the login was refused]", "connection closed: the login was refused",
		 "netops@refuse.test: Permission denied (password).", "", false},
		{"changed.test", "[the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection]",
		 "refused: the host key has changed", "", "", false},
		{"typechanged.test", "[the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection (its type too: it now offers ssh-ed25519)]",
		 "refused: the host key has changed", "", "", false},
		{"forged.test", "[connection closed: the session ended]", "connection closed: the session ended",
		 "Received disconnect from 192.0.2.1 port 22:2: x", "", false},
		{"permforged.test", "[connection closed: the login was refused]", "connection closed: the login was refused",
		 "x@h: Permission denied (publickey,", "", false},
		{"extforged.test", "[connection closed: the session ended]", "connection closed: the session ended", "", "", true},
		{"badopt.test", "[connection closed: the unit's SSH client refused its own options: report this]",
		 "connection closed: the unit's SSH client refused its own options: report this", "",
		 "system NET-A: the SSH client said of its options: command-line line 0: Bad configuration option: frobnicate", false},
		{"noanswer.test", "[connection closed: no answer from the system]", "connection closed: no answer from the system",
		 "ssh: connect to host noanswer.test port 22: Connection refused", "", false},
		{"pq.test", "[connection closed: the session ended]", "connection closed: the session ended", "", "", true},
		{"unsupported.test", "[connection closed: the session ended]", "connection closed: the session ended", "",
		 "Unsupported option", true},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		struct env e = {0};
		char line[300];
		up(&e);
		define(&e, 101, v[i].host, "pw");
		struct person a = attach(&e, 101, "alice", "web");
		if (v[i].session) {
			SEES(&e, &a, "> ");
			types(&a, "exit\n");
		}
		SEES(&e, &a, v[i].notice);
		CHECK(strstr(seen(&a), "netops") == NULL && strstr(seen(&a), "192.0.2") == NULL && strstr(seen(&a), "**") == NULL);
		snprintf(line, sizeof line, "-: system NET-A %s\n", v[i].audit);
		CHECK(audited(&e, line));
		if (strstr(v[i].audit, "host key") == NULL)
			CHECK(!audited(&e, "host key has"));
		snprintf(line, sizeof line, "-: system NET-A: the SSH client said: %s\n", v[i].more);
		CHECK_INT(audited(&e, "client said:"), v[i].more[0] != '\0');
		CHECK(v[i].more[0] == '\0' || audited(&e, line));
		CHECK(strstr(buf_str(&logged), v[i].log) != NULL);
		/* the client's words stay on the unit; the rest is the system's */
		CHECK(v[i].more[0] == '\0' || strstr(buf_str(&e.marks), "|0||unit\n") != NULL);
		CHECK(strstr(buf_str(&e.marks), "opened by alice (web)|101||\n") != NULL);
		CHECK_INT(sysmgr_open(e.m), 0);
		CHECK_INT(nfiles(e.run), 0);
		run_for(&e, 150); /* never tried again by itself */
		CHECK_INT(starts_of(&e, v[i].host), 1);
		leave(&a);
		down(&e);
	}
}

/* Linked with --wrap: no memory for a timer of its own, which only an ended connection asks for. */
static bool no_timer;
int64_t __real_loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg);
int64_t __wrap_loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg);
int64_t __wrap_loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg)
{
	if (no_timer) {
		errno = ENOMEM;
		return -1;
	}
	return __real_loop_timer(l, ms, repeat, cb, arg);
}

/* A connection that ends while there is no memory gives its place back all the same. */
TEST(ends_without_memory)
{
	for (int i = 0; i < 4; i++) { /* the client ends first, or its terminal */
		struct env e = {0};
		up(&e);
		define(&e, 101, i % 2 != 0 ? "late.test" : "ok.test", "pw");
		struct person a = attach(&e, 101, "alice", "web");
		SEES(&e, &a, "> ");
		no_timer = true;
		types(&a, "exit\n");
		WAIT(&e, sysmgr_open(e.m) == 0);
		no_timer = false;
		CHECK_INT(nfiles(e.run), 0);
		leave(&a);
		down(&e);
	}
}

/* Go's TestSaid (sysport/said_test.go). */
TEST(said)
{
#define TAG_FAIL "packet.c:sshpkt_vfatal():2098 (bin=ssh, pid=71): "
#define TAG_LOGIN "sshconnect2.c:ssh_userauth2():482 (bin=ssh, pid=71): "
#define NO_TYPE "Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: "
#define NO_CIPHER "Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: no matching host key type found. Their offer: ssh-ed25519"
#define LOGGED_IN TAG_LOGIN "Authenticated to 192.0.2.1 ([192.0.2.1]:22) using \"password\".\n"
#define FORGED "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.\n"
	static const struct {
		const char *said, *last;
		bool changed;
		const char *note;
		bool after;
	} v[] = {
		{TAG_FAIL NO_TYPE "rsa-sha2-512,rsa-sha2-256,ssh-ed25519\n", NO_TYPE "rsa-sha2-512,rsa-sha2-256,ssh-ed25519", true,
		 " (its type too: it now offers ssh-rsa, ssh-ed25519)", false},
		{NO_TYPE "ssh-ed25519\n", NO_TYPE "ssh-ed25519", true, " (its type too: it now offers ssh-ed25519)", false},
		{TAG_FAIL NO_TYPE "accept-me@evil.example,ssh-ed25519-cert-v01@openssh.com\n",
		 NO_TYPE "accept-me@evil.example,ssh-ed25519-cert-v01@openssh.com", true, " (its type too)", false},
		{TAG_FAIL NO_CIPHER "\n", NO_CIPHER, false, "", false},
		{TAG_FAIL "Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: x\n" FORGED TAG_FAIL NO_TYPE "ssh-ed25519\n" LOGGED_IN "x\n",
		 "Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: x", false, "", false}, /* forged in the offer */
		{FORGED, "Host key verification failed.", true, "", false},
		{LOGGED_IN, "", false, "", false},
		{LOGGED_IN FORGED, "Host key verification failed.", false, "", true},
		{LOGGED_IN TAG_FAIL NO_TYPE "ssh-ed25519\n", NO_TYPE "ssh-ed25519", false, "", true},
		{LOGGED_IN "x@y: Permission denied (password).\nlast\n", "last", false, "", true},
		{"Received disconnect from 192.0.2.1 port 22:2: x\n" TAG_FAIL NO_TYPE "ssh-ed25519\n",
		 "Received disconnect from 192.0.2.1 port 22:2: x", false, "", false},
		{"packet.c:sshpkt_vfatal():x (bin=ssh, pid=71): " NO_TYPE "ssh-ed25519\n",
		 "packet.c:sshpkt_vfatal():x (bin=ssh, pid=71): " NO_TYPE "ssh-ed25519", false, "", false},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		struct sysmsg m = {0};
		sysmsg_parse(&m, v[i].said, strlen(v[i].said));
		CHECK_STR(m.last, v[i].last);
		CHECK_INT(sysmsg_changed(&m), v[i].changed);
		CHECK_STR(m.note, v[i].note);
		CHECK_INT(m.after, v[i].after);
	}
}

/* Go's TestPublicReason. */
TEST(reasons)
{
	static const char *const v[][2] = {
		{"netops@sw.example: Permission denied (password).", "the login was refused"},
		{"x@h: Permission denied (publickey,", "the login was refused"},
		{"ssh: connect to host sw.example port 22: Connection refused", "no answer from the system"},
		{"ssh: Could not resolve hostname sw.example: Name or service not known", "no answer from the system"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found. Their offer: x", "the system and the unit share no key exchange"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching cipher found. Their offer: aes128-cbc", "the system and the unit share no cipher"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching MAC found. Their offer: hmac-md5", "the system and the unit share no MAC"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. Their offer: ssh-dss", "the system and the unit share no host key"},
		{"Unable to negotiate with 192.0.2.1 port 22: no matching secret found. Their offer: x", "the session ended"},
		{"Received disconnect from 192.0.2.1 port 22:2: secret device text", "the session ended"},
		{"Disconnected from 192.0.2.1 port 22", "the session ended"},
		{"Connection closed by 192.0.2.1 port 22", "the connection was lost"},
		{"Connection reset by 192.0.2.1 port 22", "the connection was lost"},
		{"Timeout, server 192.0.2.1 not responding.", "the connection was lost"},
		{"client_loop: send disconnect: Broken pipe", "the connection was lost"},
		{"anything else: secret banner of the device, admin@rtr.example", "the session ended"},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++)
		CHECK_STR(sysmsg_reason(v[i][0]), v[i][1]);
}

/* At most four open; a place given back is taken when someone types; no room in memory is
 * said, and the ports stay. */
TEST(cap_and_room)
{
	struct env e = {0};
	struct person p[5];
	char host[20], want[60];
	prepare(&e);
	e.o.idle_close_ms = 200;
	start(&e);
	for (int i = 0; i < 5; i++) {
		snprintf(host, sizeof host, "ok%d.test", i);
		define(&e, 101 + i, host, "pw");
	}
	for (int i = 0; i < 4; i++) {
		p[i] = attach(&e, 101 + i, "alice", "web");
		snprintf(want, sizeof want, "fake ok%d.test> ", i);
		SEES(&e, &p[i], want);
	}
	CHECK_INT(sysmgr_open(e.m), 4);
	p[4] = attach(&e, 105, "bob", "web");
	SEES(&e, &p[4], "\r\n[the unit already has 4 systems open]\r\n");
	CHECK_INT(starts_of(&e, "ok4.test"), 0);
	struct syslogin r;
	CHECK(sysmgr_test(e.m, 105, NULL, NULL, &r)); /* the test is counted too */
	CHECK_STR(r.reason, "the unit already has 4 systems open");
	leave(&p[0]);
	WAIT(&e, sysmgr_open(e.m) == 3);
	sysproc_min_kb = 1L << 30;
	types(&p[4], "\n");
	SEES(&e, &p[4], "\r\n[" SYSPROC_NO_ROOM "]\r\n");
	CHECK_INT(starts_of(&e, "ok4.test"), 0);
	types(&p[1], "still\n");
	SEES(&e, &p[1], "got: still\r\n");
	sysproc_min_kb = 0;
	run_for(&e, 50);
	types(&p[4], "\n");
	SEES(&e, &p[4], "fake ok4.test> ");
	for (int i = 1; i < 5; i++)
		leave(&p[i]);
	down(&e);
}

/* A mothership opens at most half of the places; people at the unit have the others, and a system
 * one of them is on too is not counted as mothership's. */
TEST(motherships_half)
{
	struct env e = {0};
	struct person p[5];
	char host[20], want[60];
	prepare(&e);
	e.o.idle_close_ms = 200;
	start(&e);
	for (int i = 0; i < 4; i++) {
		snprintf(host, sizeof host, "ok%d.test", i);
		define(&e, 101 + i, host, "pw");
	}
	for (int i = 0; i < 2; i++) {
		p[i] = attach(&e, 101 + i, "mary", i == 0 ? "mothership" : "mothership, watching");
		snprintf(want, sizeof want, "fake ok%d.test> ", i);
		SEES(&e, &p[i], want);
	}
	p[2] = attach(&e, 103, "mary", "mothership");
	SEES(&e, &p[2], "\r\n[mothership has 2 systems open on this unit already]\r\n");
	CHECK_INT(starts_of(&e, "ok2.test"), 0);
	/* the unit's own person opens another; and joins one of mothership's, which has a place again */
	p[3] = attach(&e, 104, "alice", "web");
	SEES(&e, &p[3], "fake ok3.test> ");
	CHECK_INT(sysmgr_open(e.m), 3);
	p[4] = attach(&e, 101, "alice", "web");
	run_for(&e, 50);
	types(&p[2], "\n");
	SEES(&e, &p[2], "fake ok2.test> ");
	CHECK_INT(sysmgr_open(e.m), 4);
	for (int i = 0; i < 5; i++)
		leave(&p[i]);
	down(&e);
}

TEST(removed_and_changed)
{
	struct env e = {0};
	char err[300];
	bool gone;
	up(&e);
	define(&e, 101, "ok.test", "pw");
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	/* a new password alone keeps the connection */
	CHECK_INT(systems_set_password(e.store, 101, "new", err, sizeof err), 0);
	types(&a, "still\n");
	SEES(&e, &a, "got: still\r\n");
	change(&e, 101, "ok2.test", NULL, NULL, 0, 0);
	SEES(&e, &a, "[connection closed: the system's definition changed]");
	CHECK_INT(systems_pin(e.store, 101, PINNED, err, sizeof err), 0);
	run_for(&e, 50);
	types(&a, "\n");
	SEES(&e, &a, "fake ok2.test> ");
	CHECK_STR(rec(&e, "ok2.test", "password"), "new\n");
	struct person b = attach(&e, 101, "bob", "web"); /* is not shown what the former device showed */
	SEES(&e, &b, "fake ok2.test> ");
	CHECK(strstr(seen(&b), "still") == NULL);
	leave(&b);
	int pid = last_pid(&e, "ok2.test");
	CHECK_INT(systems_remove(e.store, 101, "admin", &gone, err, sizeof err), 0);
	SEES(&e, &a, "[system NET-A was removed]");
	CHECK_INT(client_end(a.c), CLIENT_OFF);
	CHECK(sysmgr_hub(e.m, 101) == NULL);
	WAIT(&e, !alive(pid) && sysmgr_open(e.m) == 0);
	leave(&a);
	/* removed and defined again while the old client still ends: a port of its own */
	define(&e, 101, "stubborn.test", "pw");
	a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake stubborn.test> ");
	pid = last_pid(&e, "stubborn.test");
	CHECK_INT(systems_remove(e.store, 101, "admin", &gone, err, sizeof err), 0);
	leave(&a);
	define(&e, 101, "ok.test", "pw");
	a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	CHECK(strstr(seen(&a), "stubborn") == NULL);
	CHECK_INT(sysmgr_open(e.m), 2);
	ahead_ms += 5000; /* it is killed */
	WAIT(&e, !alive(pid) && sysmgr_open(e.m) == 1);
	types(&a, "here\n");
	SEES(&e, &a, "got: here\r\n");
	CHECK_INT(nfiles(e.run), 1);
	leave(&a);
	down(&e);
}

/* The service stops while clients are open, one of them removed and still ending. */
TEST(stops_with_clients)
{
	struct env e = {0};
	char err[300];
	up(&e);
	define(&e, 101, "stubborn.test", "pw");
	define(&e, 102, "ok.test", "pw");
	struct person a = attach(&e, 101, "alice", "web"), b = attach(&e, 102, "bob", "web");
	SEES(&e, &a, "> ");
	SEES(&e, &b, "> ");
	int p1 = last_pid(&e, "stubborn.test"), p2 = last_pid(&e, "ok.test");
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	leave(&a);
	stop(&e);
	CHECK(!alive(p1) && !alive(p2));
	CHECK_INT(client_end(b.c), CLIENT_CLOSED);
	CHECK_INT(nfiles(e.run), 0);
	leave(&b);
	loop_free(e.l);
	buf_free(&e.audit);
	buf_free(&e.marks);
	buf_free(&logged);
}

TEST(refused_login_held)
{
	struct env e = {0};
	char err[300];
	up(&e);
	define(&e, 101, "refuse.test", "expired");
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "[connection closed: the login was refused]");
	CHECK(is_held(&e, 101));
	for (int i = 0; i < 5; i++) {
		types(&a, "\n");
		run_for(&e, 30);
	}
	SEES(&e, &a, "\r\n[" SYSMGR_LOGIN_REFUSED "]\r\n");
	struct person w = attach(&e, 101, "wanda", "web, watching");
	SEES(&e, &w, "[" SYSMGR_LOGIN_REFUSED "]");
	leave(&w);
	CHECK_INT(starts_of(&e, "refuse.test"), 1);
	/* each of these lets it go: exactly one attempt at the next key typed */
	import(&e, "netkey", "keys/throwaway-test-key-ecdsa-p384-openssh");
	for (int i = 0; i < 5; i++) {
		switch (i) {
		case 0:
		case 1: systems_set_password(e.store, 101, "new one", err, sizeof err); break;
		case 2: change(&e, 101, NULL, NULL, "netkey", 0, 0); break;
		case 3: change(&e, 101, NULL, "netops2", NULL, 0, 0); break;
		case 4:
			change(&e, 101, NULL, NULL, NULL, 2222, 0);
			systems_pin(e.store, 101, PINNED, err, sizeof err);
			break;
		}
		run_for(&e, 60);
		CHECK_INT(starts_of(&e, "refuse.test"), 1 + i);
		types(&a, "\n");
		WAIT(&e, starts_of(&e, "refuse.test") == 2 + i && is_held(&e, 101) && sysmgr_open(e.m) == 0);
		run_for(&e, 60);
		types(&a, "\n");
		run_for(&e, 60);
		CHECK_INT(starts_of(&e, "refuse.test"), 2 + i);
	}
	/* an idle time does not */
	change(&e, 101, NULL, NULL, NULL, 0, 30);
	types(&a, "\n");
	run_for(&e, 100);
	CHECK_INT(starts_of(&e, "refuse.test"), 6);
	leave(&a);
	down(&e);
}

/* Go's TestHungUpAfterThePasswordHeld: a system that hangs up once it has the password is held as
 * after a refused login; one lost before that, or once the login was done, is not. */
TEST(hung_up_after_the_password_held)
{
#define DROPPED "the login was refused, or the connection was lost just after the password was given"
	static const char *const host[] = {"hangup.test", "toomany.test", "lostearly.test", "lostlater.test"};
	struct env e = {0};
	up(&e);
	for (int i = 0; i < 4; i++) {
		const int n = 101 + i;
		const bool held = i < 2;
		define(&e, n, host[i], "expired");
		struct person a = attach(&e, n, "alice", "web");
		SEES(&e, &a, held ? "[connection closed: " DROPPED "]" : "[connection closed: the connection was lost]");
		WAIT(&e, sysmgr_open(e.m) == 0);
		CHECK_INT(is_held(&e, n), held);
		ahead_ms += 3600 * 1000; /* no delay after a failure stands in the way */
		run_for(&e, 40);
		types(&a, "\n");
		if (held) {
			SEES(&e, &a, "\r\n[" DROPPED ": an administrator tests the connection in Settings › Systems]\r\n");
			run_for(&e, 60);
			CHECK_INT(starts_of(&e, host[i]), 1);
		} else {
			WAIT(&e, starts_of(&e, host[i]) == 2 && sysmgr_open(e.m) == 0);
			CHECK(!is_held(&e, n));
		}
		leave(&a);
	}
	down(&e);
}

TEST(failure_backoff)
{
	static const int delay[] = {5, 15, 60, 300, 300};
	struct env e = {0};
	char err[300], want[200];
	up(&e);
	define(&e, 101, "noanswer.test", "pw");
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "[connection closed: no answer from the system]");
	for (int i = 0; i < 5; i++) {
		run_for(&e, 40);
		ahead_ms += delay[i] * 1000 - 1500;
		run_for(&e, 5);
		a.got.len = 0;
		types(&a, "\n");
		snprintf(want, sizeof want, "[the connection failed %d times in a row: the unit tries again when someone types or attaches after ", i + 1);
		SEES(&e, &a, want);
		CHECK_INT(starts_of(&e, "noanswer.test"), 1 + i);
		ahead_ms += 1500;
		run_for(&e, 40);
		types(&a, "\n");
		WAIT(&e, starts_of(&e, "noanswer.test") == 2 + i && sysmgr_open(e.m) == 0);
	}
	CHECK(!is_held(&e, 101));
	change(&e, 101, "ok.test", NULL, NULL, 0, 0); /* another address: at once */
	systems_pin(e.store, 101, PINNED, err, sizeof err);
	run_for(&e, 40);
	types(&a, "\n");
	SEES(&e, &a, "fake ok.test> ");
	leave(&a);
	down(&e);
}

struct answer {
	int n;
	struct syslogin r;
};
static void on_answer(void *arg, const struct syslogin *r)
{
	struct answer *a = arg;
	a->n++;
	a->r = *r;
}

static struct syslogin test_login(struct env *e, int n)
{
	struct answer a = {0};
	if (!sysmgr_test(e->m, n, on_answer, &a, &a.r)) {
		WAIT(e, a.n == 1);
		WAIT(e, sysmgr_open(e->m) == 0);
	}
	return a.r;
}

static const char *shown(const struct syslogin *r)
{
	static struct buf b;
	buf_free(&b);
	b = (struct buf){0};
	syslogin_json(&b, r);
	return buf_str(&b);
}

TEST(login_test)
{
	struct env e = {0};
	struct syslogin r;
	prepare(&e);
	e.o.login_ms = getenv("T_RUNNER") != NULL ? 8000 : 500; /* qemu-user starts programs slowly */
	start(&e);
	r = test_login(&e, 109);
	CHECK_STR(shown(&r), "{\"ok\":false,\"reason\":\"there is no system NET-I\"}");
	change(&e, 103, "ok.test", NULL, NULL, 0, 0);
	r = test_login(&e, 103);
	CHECK_STR(r.reason, SYS_NO_HOST_KEY);
	define(&e, 101, "ok.test", "");
	r = test_login(&e, 101);
	CHECK_STR(shown(&r), "{\"ok\":false,\"reason\":\"the system has no saved password or key\"}");
	char err[300];
	systems_set_password(e.store, 101, "pw", err, sizeof err);
	size_t before = e.audit.len;
	r = test_login(&e, 101);
	CHECK_STR(shown(&r), "{\"ok\":true,\"how\":\"password\"}");
	CHECK_INT((int)e.audit.len, (int)before); /* the test's connection is no session */
	/* a key offered, and the password asked for after it: the key was refused */
	import(&e, "lab", "keys/throwaway-test-key-ecdsa-p384-openssh");
	change(&e, 101, NULL, NULL, "lab", 0, 0);
	r = test_login(&e, 101);
	CHECK_STR(shown(&r), "{\"ok\":true,\"how\":\"password\",\"key\":\"lab\",\"key_refused\":true}");
	systems_set_password(e.store, 101, "", err, sizeof err);
	r = test_login(&e, 101);
	CHECK_STR(shown(&r), "{\"ok\":true,\"how\":\"key\",\"key\":\"lab\"}");
	/* people are using it: not disturbed */
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	int n = starts_of(&e, "ok.test");
	CHECK(sysmgr_test(e.m, 101, NULL, NULL, &r));
	CHECK_STR(shown(&r), "{\"ok\":true,\"in_use\":true}");
	CHECK_INT(starts_of(&e, "ok.test"), n);
	leave(&a);
	/* one at a time for one system */
	struct answer first = {0};
	define(&e, 102, "ok.test", "pw");
	REQUIRE(!sysmgr_test(e.m, 102, on_answer, &first, &first.r));
	CHECK(sysmgr_test(e.m, 102, NULL, NULL, &r));
	CHECK_STR(r.reason, "a login test of system NET-B is running already");
	WAIT(&e, first.n == 1);
	down(&e);

	const struct {
		const char *host, *json;
	} v[] = {
		{"refuse.test", "{\"ok\":false,\"reason\":\"the system refused the login\"}"},
		{"noauth.test", "{\"ok\":true,\"how\":\"none\"}"},
		{"changed.test", "{\"ok\":false,\"reason\":\"the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection\"}"},
		{"typechanged.test", "{\"ok\":false,\"reason\":\"the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection (its type too: it now offers ssh-ed25519)\"}"},
		{"badopt.test", "{\"ok\":false,\"reason\":\"the unit's SSH client refused its own options: report this\"}"},
		{"hang.test", getenv("T_RUNNER") != NULL
			? "{\"ok\":false,\"reason\":\"no answer within 8s (or the system wrote nothing after the login)\"}"
			: "{\"ok\":false,\"reason\":\"no answer within 500ms (or the system wrote nothing after the login)\"}"},
		{"noanswer.test", "{\"ok\":false,\"reason\":\"connection closed: no answer from the system\"}"},
	};
	memset(&e, 0, sizeof e);
	prepare(&e);
	e.o.login_ms = getenv("T_RUNNER") != NULL ? 8000 : 500; /* qemu-user starts programs slowly */
	start(&e);
	for (int i = 0; i < 6; i++) {
		define(&e, 101 + i, v[i].host, "pw");
		r = test_login(&e, 101 + i);
		CHECK_STR(shown(&r), v[i].json);
	}
	CHECK(is_held(&e, 101) && !is_held(&e, 106));
	CHECK(!key_changed(&e, 101) && !key_changed(&e, 102) && key_changed(&e, 103) && key_changed(&e, 104));
	CHECK(audited(&e, "-: system NET-A: the SSH client said: netops@refuse.test: Permission denied (password).\n"));
	CHECK(!audited(&e, "opened by") && !audited(&e, "connection closed"));
	define(&e, 108, "hangup.test", "pw");
	r = test_login(&e, 108);
	CHECK_STR(r.reason, "the system refused the login, or the connection was lost just after the password was given");
	CHECK(is_held(&e, 108));
	/* one that works lets the hold go; the asker who leaves has it ended */
	put(path_in(e.bin, "refuse-now"), "", 0, 0600);
	define(&e, 107, "flaky.test", "pw");
	r = test_login(&e, 107);
	CHECK(!r.ok && is_held(&e, 107));
	unlink(path_in(e.bin, "refuse-now"));
	r = test_login(&e, 107);
	CHECK(r.ok && !is_held(&e, 107));
	struct answer gone = {0};
	CHECK(!sysmgr_test(e.m, 105, on_answer, &gone, &r));
	sysmgr_forget(e.m, &gone);
	WAIT(&e, sysmgr_open(e.m) == 0);
	CHECK_INT(gone.n, 0);
	/* and one still under way when the service stops */
	CHECK(!sysmgr_test(e.m, 105, on_answer, &gone, &r));
	down(&e);
	CHECK_INT(gone.n, 0);
}

/* A key named and not here: nothing is started; the people are not told its name. */
TEST(key_not_here)
{
	struct env e = {0};
	prepare(&e);
	static const char defs[] = "{\"systems\":[{\"n\":101,\"name\":\"sw\",\"host\":\"ok.test\",\"tcp_port\":22,\"username\":\"netops\",\"ssh_off\":true,\"host_key\":\"" PINNED "\",\"key\":\"lab\"}]}";
	put(path_in(e.dir, SYSTEMS_FILE), defs, sizeof defs - 1, 0600);
	start(&e);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "\r\n[the key this system logs in with is not on this unit]\r\n");
	CHECK(strstr(seen(&a), "lab") == NULL);
	CHECK(strstr(buf_str(&logged), "system NET-A: the key lab is not on this unit\n") != NULL);
	struct syslogin r = test_login(&e, 101);
	CHECK_STR(r.reason, "the key lab is not on this unit");
	CHECK_INT(starts_of(&e, "ok.test"), 0);
	leave(&a);
	down(&e);
}

/* A client that cannot be started: said in fixed words, the cause in the service's log. */
TEST(start_failure)
{
	struct env e = {0};
	up(&e);
	define(&e, 101, "ok.test", "pw");
	unlink(e.client);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "\r\n[the connection could not be started: see the unit's log]\r\n");
	CHECK(strstr(buf_str(&logged), "system NET-A: the client did not start: no such file or directory\n") != NULL);
	CHECK_INT(nfiles(e.run), 0);
	CHECK_INT(sysmgr_open(e.m), 0);
	leave(&a);
	down(&e);
}

static int aside(struct env *e, char name[256])
{
	DIR *d = opendir(e->logs);
	struct dirent *x;
	int n = 0;
	while ((x = readdir(d)) != NULL)
		if (strstr(x->d_name, ".removed-") != NULL) {
			snprintf(name, 256, "%s", x->d_name);
			n++;
		}
	closedir(d);
	return n;
}

static void put_log(struct env *e, int n, const char *text)
{
	char p[400];
	snprintf(p, sizeof p, "%s/port-%d", e->logs, n);
	mkdir(p, 0750);
	put(path_in(p, "2026-12-01.log"), text, strlen(text), 0640);
}

TEST(logged_and_set_aside)
{
	struct env e = {.logging = true};
	char err[300], name[256] = "", want[400];
	struct portlog_day day[4];
	up(&e);
	define(&e, 101, "ok.test", "pw");
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	types(&a, "core\n");
	SEES(&e, &a, "got: core\r\n");
	portlog_sync(e.pl);
	REQUIRE(portlog_days(e.logs, 101, day, 4, err, sizeof err) == 1);
	struct buf b = {0};
	CHECK_INT(portlog_read(e.logs, 101, day[0].day, NULL, &b, err, sizeof err), 0);
	CHECK(strstr(buf_str(&b), "[attached: alice (web)]\n") != NULL && strstr(buf_str(&b), " fake ok.test> got: core\n") != NULL);
	buf_free(&b);
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	leave(&a);
	CHECK(sysmgr_log_held(e.m, 101)); /* until it is all written */
	WAIT(&e, aside(&e, name) == 1);
	CHECK(strncmp(name, "port-101.removed-", 17) == 0);
	snprintf(want, sizeof want, "-: system NET-A removed: its log is kept aside as %s\n", name);
	CHECK(audited(&e, want));
	b = (struct buf){0};
	char path[700];
	snprintf(path, sizeof path, "%s/%s/%s.log", e.logs, name, day[0].day);
	char *old = slurp(path, NULL);
	CHECK(old != NULL && strstr(old, "[system NET-A was removed]\n") != NULL && strstr(old, "[left: alice (web)]\n") != NULL);
	free(old);
	/* a new system there: a log of its own */
	define(&e, 101, "ok2.test", "pw");
	CHECK(!sysmgr_log_held(e.m, 101));
	CHECK_INT(portlog_days(e.logs, 101, day, 4, err, sizeof err), 0);
	a = attach(&e, 101, "bob", "web");
	SEES(&e, &a, "fake ok2.test> ");
	portlog_sync(e.pl);
	CHECK_INT(portlog_days(e.logs, 101, day, 4, err, sizeof err), 1);
	/* removed and defined again at once: the old log aside, the new one kept from then on */
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	leave(&a);
	define(&e, 101, "ok3.test", "pw");
	WAIT(&e, aside(&e, name) == 2);
	a = attach(&e, 101, "carol", "web");
	SEES(&e, &a, "fake ok3.test> ");
	portlog_sync(e.pl);
	CHECK_INT(portlog_days(e.logs, 101, day, 4, err, sizeof err), 1);
	leave(&a);
	/* defined over an old log */
	put_log(&e, 102, "old\n");
	define(&e, 102, "lab.test", "pw");
	CHECK(audited(&e, "-: system NET-B defined: a former system's log at its number is kept aside as port-102.removed-"));
	CHECK_INT(portlog_days(e.logs, 102, day, 4, err, sizeof err), 0);
	down(&e);
}

static void fired(void *arg, int port, const char *label, const char *text)
{
	buf_addf(arg, "%d %s: %s\n", port, label, text);
}

/* The texts of a system's definition raise alerts, under its name; changed, new ones do; a
 * removed system's no longer. */
TEST(alerts_of_the_definition)
{
	struct env e = {0};
	struct buf got = {0};
	char err[300];
	const struct alerts_opts ao = {.arg = &got, .fire = fired};
	prepare(&e);
	e.l_alerts = &ao;
	start(&e);
	define(&e, 101, "ok.test", "pw");
	struct sysdef d;
	REQUIRE(sysdef_copy(&d, systems_def(e.store, 101)) == 0);
	CHECK_INT(syslist_add(&d.alerts, "got: PANIC", 10), 0);
	CHECK_INT(systems_set(e.store, &d, "admin", err, sizeof err), 0);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	types(&a, "panic\n");
	SEES(&e, &a, "got: panic\r\n");
	struct alerts_pending p;
	alerts_get(e.alerts, 101, &p);
	CHECK_INT(p.count, 0); /* Go's Manager has the serial ports' alone */
	/* another system's change is no new watch: the same text not again within a minute */
	define(&e, 102, "lab.test", "pw");
	types(&a, "panic\n");
	run_for(&e, 200);
	/* another text: told */
	CHECK_INT(syslist_add(&d.alerts, "oops", 4), 0);
	sysdef_text(&d.name, "renamed");
	CHECK_INT(systems_set(e.store, &d, "admin", err, sizeof err), 0);
	types(&a, "oops\n");
	SEES(&e, &a, "got: oops\r\n");
	sysdef_free(&d);
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	leave(&a);
	alerts_data(e.alerts, 101, "oops\n", 5);
	down(&e);
	CHECK_STR(buf_str(&got), "101 sys101: the device sent: fake ok.test> got: panic\n101 renamed: the device sent: got: oops\n");
	buf_free(&got);
}

/* Go's TestLogStopIsRecorded: a log that stops for the day is one line of the record, with
 * whose sessions were open, and one alert. */
TEST(log_stop_recorded)
{
	struct env e = {.logging = true, .logs_mb = 1}; /* 1 MiB a day for a system */
	struct buf got = {0};
	char why[PORTLOG_STOP_LEN], block[6001];
	const struct alerts_opts ao = {.arg = &got, .fire = fired};
	const char *line = "-: the log of system NET-A stopped for today: more than 1 MiB came; sessions open: bob (web), alice (ssh)\n";
	prepare(&e);
	e.l_alerts = &ao;
	start(&e);
	define(&e, 101, "ok.test", "pw");
	struct person b = attach(&e, 101, "bob", "web"), a = attach(&e, 101, "alice", "ssh");
	SEES(&e, &a, "fake ok.test> ");
	CHECK(!sysmgr_log_stopped(e.m, 101, why) && !sysmgr_log_stopped(e.m, 102, why));
	memset(block, 'x', sizeof block);
	for (int i = 99; i < 6000; i += 100)
		block[i] = '\n';
	for (int round = 0; round < 2; round++) {
		for (int i = 0; i < 400; i++) {
			portlog_data(e.pl, 101, block, 6000);
			if (i % 8 == 0)
				portlog_sync(e.pl);
		}
		WAIT(&e, audited(&e, line));
		run_for(&e, 100);
	}
	CHECK(strstr(strstr(buf_str(&e.audit), line) + strlen(line), "stopped for today") == NULL);
	CHECK(strstr(buf_str(&e.marks), "sessions open: bob (web), alice (ssh)|101||\n") != NULL);
	CHECK(sysmgr_log_stopped(e.m, 101, why));
	CHECK(strncmp(why, "for today at ", 13) == 0 && strstr(why, " UTC: more than 1 MiB came") != NULL);
	leave(&a);
	leave(&b);
	down(&e);
	CHECK_STR(buf_str(&got), "101 sys101: its log stopped for today: more than 1 MiB came\n");
	buf_free(&got);
}

TEST(log_held)
{
	struct env e = {.logging = true};
	char err[300], name[256];
	if (geteuid() == 0)
		return; /* root renames in a folder it may not write */
	up(&e);
	define(&e, 101, "ok.test", "pw");
	put_log(&e, 101, "core\n");
	chmod(e.logs, 0500);
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	WAIT(&e, audited(&e, "-: system NET-A removed: its log could not be set aside: it is not shown at NET-A until an administrator moves or deletes the folder port-101 in the log storage\n"));
	CHECK(sysmgr_log_held(e.m, 101));
	CHECK(same_bytes(e.held, "{\"held\":[101]}\n", 15, "the held file"));
	define(&e, 101, "ok2.test", "pw");
	CHECK(sysmgr_log_held(e.m, 101));
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok2.test> ");
	leave(&a);
	/* a start that can rename it lets the number go */
	stop(&e);
	chmod(e.logs, 0700);
	start(&e);
	CHECK(!sysmgr_log_held(e.m, 101));
	CHECK_INT(aside(&e, name), 1);
	CHECK(audited(&e, "-: system NET-A: a former system's log at its number is kept aside as port-101.removed-"));
	CHECK(same_bytes(e.held, "{\"held\":[]}\n", 12, "the held file"));
	/* let go when moved by hand */
	put_log(&e, 101, "core\n");
	chmod(e.logs, 0500);
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	WAIT(&e, audited(&e, "could not be set aside"));
	run_for(&e, 200);
	CHECK(sysmgr_log_held(e.m, 101));
	chmod(e.logs, 0700);
	char from[400], to[400];
	snprintf(from, sizeof from, "%s/port-101", e.logs);
	snprintf(to, sizeof to, "%s/moved", e.logs);
	CHECK_INT(rename(from, to), 0);
	CHECK(!sysmgr_log_held(e.m, 101));
	down(&e);
}

static int asked;
static void on_key(void *arg, const char *line, const char *err)
{
	(void)arg, (void)line, (void)err;
	asked++;
}

/* Two fetches at once and no more; one forgotten gives its place back. */
TEST(asking)
{
	struct env e = {0};
	char err[300];
	bool busy;
	int a, b;
	up(&e);
	define(&e, 101, "ok.test", "");
	const struct sysdef *d = systems_def(e.store, 101);
	CHECK_INT(sysmgr_fetch(e.m, d, on_key, &a, &busy, err, sizeof err), 0);
	CHECK_INT(sysmgr_fetch(e.m, d, on_key, &b, &busy, err, sizeof err), 0);
	CHECK_INT(sysmgr_fetch(e.m, d, on_key, NULL, &busy, err, sizeof err), -1);
	CHECK(busy);
	CHECK_STR(err, "host keys are being fetched already: try again in a moment");
	sysmgr_forget(e.m, &a);
	CHECK_INT(sysmgr_fetch(e.m, d, on_key, NULL, &busy, err, sizeof err), 0);
	sysmgr_forget(e.m, &b);
	down(&e); /* one under way is ended */
	CHECK_INT(asked, 0);
}

/* The real client and a real server, for tests/opengear/test_offbox_ssh.sh (SYSTEM_REAL: a file as
 * test_offbox.c's real_server has it): a host key of another type than the accepted one, nothing in
 * common, and a banner that says what the client says of a changed key. */
TEST(real_server)
{
	const char *f = getenv("SYSTEM_REAL");
	size_t n;
	char *s = f != NULL ? slurp(f, &n) : NULL, *v[5], *save = NULL, *key, err[300] = "";
	struct env e = {0};
	if (s == NULL)
		t_skip("no SYSTEM_REAL: tests/opengear/test_offbox_ssh.sh runs it");
	for (int i = 0; i < 5; i++)
		REQUIRE((v[i] = strtok_r(i == 0 ? s : NULL, "\n", &save)) != NULL);
	REQUIRE((key = slurp(v[4], &n)) != NULL);
	key[strcspn(key, "\n")] = '\0'; /* "TYPE BASE64 comment" */
	*strrchr(key, ' ') = '\0';
	prepare(&e);
	snprintf(e.client, sizeof e.client, "%s", v[0]);
	sysproc_max_data = (size_t)-1; /* the client may be qemu's */
	start(&e);
	for (int i = 0; i < 3; i++) {
		static const char *const notice[] = {
			"\r\n[" SYSPORT_KEY_CHANGED " (its type too: it now offers ecdsa-sha2-nistp384)]\r\n",
			"\r\n[connection closed: the login was refused]\r\n",
			"\r\n[connection closed: the system and the unit share no cipher]\r\n",
		};
		define(&e, 101 + i, "127.0.0.1", "none");
		change(&e, 101 + i, NULL, v[2], NULL, atoi(v[1]), 0);
		if (i == 2) {
			struct sysdef d;
			sysdef_copy(&d, systems_def(e.store, 103));
			CHECK_INT(syslist_add(&d.alg[SYS_CIPHERS], "aes256-cbc", 10), 0);
			CHECK_INT(systems_set(e.store, &d, "admin", err, sizeof err), 0);
			sysdef_free(&d);
		}
		CHECK_INT(systems_pin(e.store, 101 + i, i == 0 ? PINNED : key, err, sizeof err), 0);
		CHECK_STR(err, "");
		CHECK_INT(systems_set_password(e.store, 101 + i, "none", err, sizeof err), 0);
		struct person a = attach(&e, 101 + i, "alice", "web");
		SEES(&e, &a, notice[i]);
		if (strstr(seen(&a), notice[i]) == NULL)
			fprintf(stderr, "  got: %s\n  activity: %s\n", seen(&a), buf_str(&e.audit));
		CHECK_INT(audited(&e, "refused: the host key has changed"), i == 0);
		buf_free(&e.audit);
		e.audit = (struct buf){0};
		leave(&a);
	}
	free(key);
	free(s);
	down(&e);
}

static const char *says(struct env *e, struct person *a, const char *s, const char *want)
{
	(void)seen(a);
	buf_free(&a->got);
	a->got = (struct buf){0};
	types(a, s);
	SEES(e, a, want);
	return seen(a);
}

static int times(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s++)
		n++;
	return n;
}

/* The shells of a real server (Go's TestSSHDShells), for tests/opengear/test_offbox_ssh.sh. SYSTEM_SHELLS: a
 * file with the client, the port, the user, the host key's file, and the file in which the server
 * looks for the shell to run. The terminal is one as a person at an ordinary terminal has it. */
TEST(real_shells)
{
	const char *f = getenv("SYSTEM_SHELLS");
	static const char *const shells[] = {"dash -i", "busybox ash -i", "bash --norc --noprofile -i"};
	size_t n;
	char *s = f != NULL ? slurp(f, &n) : NULL, *v[5], *save = NULL, *key, err[300] = "";
	if (s == NULL)
		t_skip("no SYSTEM_SHELLS: tests/opengear/test_offbox_ssh.sh runs it");
	for (int i = 0; i < 5; i++)
		REQUIRE((v[i] = strtok_r(i == 0 ? s : NULL, "\n", &save)) != NULL);
	REQUIRE((key = slurp(v[3], &n)) != NULL);
	key[strcspn(key, "\n")] = '\0';
	*strrchr(key, ' ') = '\0';
	for (int i = 0; i < 3; i++) {
		struct env e = {0};
		int64_t t0;
		put(v[4], shells[i], strlen(shells[i]), 0644);
		prepare(&e);
		snprintf(e.client, sizeof e.client, "%s", v[0]);
		sysproc_max_data = (size_t)-1; /* the client may be qemu's */
		start(&e);
		if (i == 0) /* (the state's folder is one for the three) */
			import(&e, "k", "keys/throwaway-test-key-ecdsa-p384-pkcs8.pem");
		define(&e, 101, "127.0.0.1", "");
		change(&e, 101, NULL, v[2], "k", atoi(v[1]), 0);
		CHECK_INT(systems_pin(e.store, 101, key, err, sizeof err), 0);
		CHECK_STR(err, "");
		struct person a = attach(&e, 101, "alice", "web");
		WAIT(&e, audited(&e, "system NET-A opened by"));
		types(&a, "echo early-$((40+2))\r"); /* before the login is through: it reaches the shell, whole */
		SEES(&e, &a, "early-42\r\n");
		WAIT(&e, strstr(seen(&a), "early-42") != NULL && strstr(strstr(seen(&a), "early-42"), "% ") != NULL);
		CHECK_INT(times(says(&e, &a, "echo one-$((1+1))\r", "one-2\r\n% "), "echo one-$((1+1))"), 1);
		CHECK(strstr(says(&e, &a, "stty size; stty speed\r", "38400\r\n% "), "24 80\r\n") != NULL);
		says(&e, &a, "printf 'na'; echo 'me:'; read x; echo \"x=<$x>\"\r", "name:\r\n");
		run_for(&e, 300);
		CHECK(strncmp(says(&e, &a, "ab\xc3\xa9\x7f" "c\r", "x=<abc>\r\n% "), "ab", 2) == 0);
		says(&e, &a, "printf 'word'; echo ':'; stty -echo; read p; stty echo; echo \"p=${#p}\"\r", "word:\r\n");
		run_for(&e, 300);
		CHECK_INT(times(says(&e, &a, "geheim\r", "p=6\r\n% "), "geheim"), 0);
		says(&e, &a, "echo abX\x7f" "c-$((3+4))\r", "\nabc-7\r\n% ");
		t0 = loop_now_ms(e.l);
		says(&e, &a, "echo wait-$((5+5)); sleep 60\r", "\nwait-10\r\n");
		run_for(&e, 300);
		says(&e, &a, "\x03", "% ");
		CHECK(loop_now_ms(e.l) - t0 < 15000);
		says(&e, &a, "echo rc-$?\r", "\nrc-130\r\n% ");
		CHECK(times(says(&e, &a, "exit\r", "[connection closed: the session ended]\r\n"), "exit") <= 2);
		leave(&a);
		down(&e);
	}
	free(key);
	free(s);
}

/* ---- by Telnet ---- */

static void by_telnet(struct env *e, int n, const char *host, int tcp)
{
	struct sysdef d;
	char err[300] = "";
	sysdef_init(&d);
	d.n = n;
	d.tcp_port = tcp;
	char name[20];
	snprintf(name, sizeof name, "sys%d", n);
	sysdef_text(&d.name, name);
	sysdef_text(&d.host, host);
	sysdef_text(&d.protocol, SYS_TELNET);
	CHECK_INT(systems_set(e->store, &d, "admin", err, sizeof err), 0);
	CHECK_STR(err, "");
	sysdef_free(&d);
}

#define TELNET_LINE "\x18\x1b[0m\r\n[" TELNET_NOTICE "]\r\n"

/* The client's stand-in in place of this program: what it is started with, and how its end is
 * told (telnet.h's exit statuses). Nothing is written to the run-time folder. */
TEST(telnet_system)
{
	struct env e = {0};
	static const char script[] = "#!/bin/sh\n"
		"echo \"$* $# $(env | grep -c .)\" >> \"${0%/*}/started\"\n"
		"case $2 in\n"
		"gone.test) echo 'connect to gone.test, TCP port 23: Connection refused' >&2; exit 1 ;;\n"
		"lost.test) echo 'read: Connection reset by peer' >&2; exit 18 ;;\n"
		"loop.test) exit 19 ;;\n"
		"slow.test) until [ -e \"${0%/*}/go\" ]; do sleep 0.02; done; trap 'echo BREAK; exit 0' URG; echo connected >&2\n"
		"  while :; do sleep 0.02; done ;;\n"
		"esac\n"
		"trap 'echo BREAK' URG\n"
		"printf 'login: '\n"
		"while :; do if read -r l; then [ \"$l\" = quit ] && exit 16; [ \"$l\" = die ] && kill -9 $$; echo \"got $l\"; else [ $? -gt 128 ] || exit 0; fi; done\n";
	char prog[400], err[300];
	prepare(&e);
	snprintf(prog, sizeof prog, "%s/self", e.bin);
	put(prog, script, sizeof script - 1, 0755);
	e.o.probe = prog;
	start(&e);
	by_telnet(&e, 101, "tel.test", 2023);
	CHECK_INT(hub_break(sysmgr_hub(e.m, 101), err, sizeof err), -1);
	CHECK_STR(err, HUB_ERR_NOT_OPEN);
	struct person a = attach(&e, 101, "alice", "web");
	if (!TELNET_HERE) {
		SEES(&e, &a, TELNET_LEFT_OUT);
		leave(&a);
		down(&e);
		return;
	}
	SEES(&e, &a, "]\r\nlogin: ");
	CHECK_STR(seen(&a), TELNET_LINE "login: ");
	types(&a, "bob\n");
	SEES(&e, &a, "got bob");
	CHECK_INT(hub_break(sysmgr_hub(e.m, 101), err, sizeof err), 0);
	types(&a, "\n"); /* (a shell that does not end its read for a signal) */
	SEES(&e, &a, "BREAK");
	CHECK_INT(nfiles(e.run), 0);
	CHECK_INT(starts_of(&e, "tel.test"), 0); /* never the SSH client */
	CHECK(audited(&e, "-: system NET-A opened by alice (web)\n-: system NET-A connected by Telnet: not encrypted\n"));
	/* the next person is told too, after what was before; it is not said again to the first */
	struct person b = attach(&e, 101, "bob", "ssh");
	const char *s = seen(&b);
	CHECK(strstr(s, "login: ") != NULL && strstr(s, TELNET_LINE) > strstr(s, "login: "));
	CHECK(strstr(strstr(seen(&a), TELNET_LINE) + 1, TELNET_LINE) == NULL);
	leave(&b);
	types(&a, "quit\n");
	SEES(&e, &a, "[connection closed: the session ended");
	CHECK(audited(&e, "-: system NET-A connection closed: the session ended\n"));
	size_t n;
	char *started = slurp(path_in(e.bin, "started"), &n);
	CHECK(started != NULL && strncmp(started, "telnet tel.test 2023 3 ", 23) == 0);
	free(started);
	/* opened again: said again */
	types(&a, "x\n");
	WAIT(&e, sysmgr_open(e.m) == 1);
	SEES(&e, &a, "ended]\r\n" TELNET_LINE "login: ");
	/* its client killed by a signal after it has worked: not a failed connection, no wait */
	types(&a, "die\n");
	SEES(&e, &a, "[connection closed: the connection was lost]");
	WAIT(&e, sysmgr_open(e.m) == 0);
	run_for(&e, 40);
	buf_free(&a.got);
	types(&a, "x\n");
	SEES(&e, &a, "]\r\n");
	CHECK(strstr(seen(&a), "in a row") == NULL);
	WAIT(&e, sysmgr_open(e.m) == 1);
	SEES(&e, &a, TELNET_LINE "login: ");
	leave(&a);
	/* recorded when it connects, not at the first byte; a break before that is refused */
	by_telnet(&e, 105, "slow.test", 23);
	a = attach(&e, 105, "alice", "web");
	SEES(&e, &a, TELNET_LINE);
	run_for(&e, 150);
	CHECK(!audited(&e, "-: system NET-E connected"));
	CHECK_INT(hub_break(sysmgr_hub(e.m, 105), err, sizeof err), -1);
	CHECK_STR(err, HUB_ERR_NOT_OPEN);
	put(path_in(e.bin, "go"), "", 0, 0600);
	WAIT(&e, audited(&e, "-: system NET-E connected by Telnet: not encrypted\n"));
	CHECK_STR(seen(&a), TELNET_LINE);
	CHECK_INT(hub_break(sysmgr_hub(e.m, 105), err, sizeof err), 0);
	SEES(&e, &a, "BREAK");
	leave(&a);
	static const struct { const char *host, *said, *raw; } ends[] = {
		{"gone.test", "no answer from the system", "connect to gone.test, TCP port 23: Connection refused"},
		{"lost.test", "the connection was lost", "read: Connection reset by peer"},
		{"loop.test", TELNET_NEGOTIATING, NULL}};
	for (int i = 0; i < 3; i++) {
		char want[300];
		by_telnet(&e, 102 + i, ends[i].host, 23);
		a = attach(&e, 102 + i, "alice", "web");
		SEES(&e, &a, ends[i].said);
		snprintf(want, sizeof want, "-: system NET-%c connection closed: %s\n", 'B' + i, ends[i].said);
		CHECK(audited(&e, want));
		snprintf(want, sizeof want, "system NET-%c: the Telnet client said: %s|0||unit\n", 'B' + i, ends[i].raw != NULL ? ends[i].raw : "");
		CHECK((strstr(buf_str(&e.marks), want) != NULL) == (ends[i].raw != NULL));
		leave(&a);
	}
	down(&e);
}

/* What a system reached by Telnet sent last and its log could not take is said at the service's end. */
TEST(telnet_log_misses)
{
	static const char script[] = "#!/bin/sh\nprintf 'login: '\ntrap 'printf bye; exit 0' HUP TERM\nwhile :; do sleep 0.05; done\n";
	struct env e = {.logging = true};
	struct portlog_lost lost = {0};
	char prog[400], log[400];
	if (!TELNET_HERE)
		return;
	prepare(&e);
	snprintf(prog, sizeof prog, "%s/self", e.bin);
	put(prog, script, sizeof script - 1, 0755);
	e.o.probe = prog;
	start(&e);
	by_telnet(&e, 101, "tel.test", 23);
	snprintf(log, sizeof log, "%s/port-101", e.logs);
	put(log, "", 0, 0600); /* no folder can be made there */
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "login: ");
	portlog_ending(e.pl);
	leave(&a);
	sysmgr_free(e.m);
	portlog_end(e.pl, 10000, &lost);
	e.m = NULL;
	e.pl = NULL;
	CHECK_INT(lost.n, 1);
	CHECK_INT(lost.port[0], 101);
	down(&e);
}

/* As ends_without_memory, by Telnet. */
TEST(telnet_ends_without_memory)
{
	static const char script[] = "#!/bin/sh\n"
		"[ $2 = late.test ] && { trap '' HUP; sleep 0.3 & }\n"
		"printf 'login: '\nread -r l\nexit 16\n";
	for (int i = 0; TELNET_HERE && i < 4; i++) { /* the client ends first, or its terminal */
		struct env e = {0};
		char prog[400];
		prepare(&e);
		snprintf(prog, sizeof prog, "%s/self", e.bin);
		put(prog, script, sizeof script - 1, 0755);
		e.o.probe = prog;
		start(&e);
		by_telnet(&e, 101, i % 2 != 0 ? "late.test" : "tel.test", 23);
		struct person a = attach(&e, 101, "alice", "web");
		SEES(&e, &a, "login: ");
		no_timer = true;
		types(&a, "quit\n");
		WAIT(&e, sysmgr_open(e.m) == 0);
		no_timer = false;
		leave(&a);
		down(&e);
	}
}

/* A system shown as a screen is never opened here: whoever tries is told the way. */
TEST(screen_not_opened)
{
	struct env e = {0};
	struct sysdef d;
	char err[300];
	prepare(&e);
	start(&e);
	REQUIRE(sysdef_init(&d) == 0);
	d.n = 101;
	d.tcp_port = 5900;
	d.ssh_off = true;
	d.screen = calloc(1, sizeof *d.screen);
	REQUIRE(d.screen != NULL);
	for (int i = 0; i < SYS_TEXTS; i++)
		REQUIRE(sysdef_text(&d.screen->t[i], "") == 0);
	REQUIRE(sysdef_text(&d.name, "desk") == 0 && sysdef_text(&d.host, "ok.test") == 0 && sysdef_text(&d.protocol, SYS_VNC) == 0);
	REQUIRE(systems_set(e.store, &d, "root", err, sizeof err) == 0);
	sysdef_free(&d);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, SYS_SCREEN_FAR);
	CHECK_INT(sysmgr_open(e.m), 0);
	leave(&a);
	down(&e);
}

/* Whoever was attached when a system was changed from SSH to Telnet is told as it connects. */
TEST(ssh_to_telnet)
{
	struct env e = {0};
	static const char script[] = "#!/bin/sh\ntrap '' TERM HUP\necho $$ > \"${0%/*}/pid\"\nnice > \"${0%/*}/nice\"\n"
		"printf 'login: '\nwhile :; do sleep 1; done\n";
	char prog[400];
	size_t n;
	int own = getpriority(PRIO_PROCESS, 0), nice = own > 5 ? own : 5; /* the tests may run nicer than that */
	if (!TELNET_HERE)
		t_skip("built without Telnet");
	prepare(&e);
	snprintf(prog, sizeof prog, "%s/self", e.bin);
	put(prog, script, sizeof script - 1, 0755);
	e.o.probe = prog;
	start(&e);
	define(&e, 101, "ok.test", "pw");
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	CHECK(strstr(seen(&a), "Telnet") == NULL);
	CHECK_INT(getpriority(PRIO_PROCESS, (id_t)last_pid(&e, "ok.test")), nice); /* after the serial ports */
	by_telnet(&e, 101, "tel.test", 23);
	SEES(&e, &a, "definition changed]");
	types(&a, "\n");
	SEES(&e, &a, TELNET_LINE "login: ");
	char *ni = slurp(path_in(e.bin, "nice"), &n);
	CHECK_INT(ni != NULL ? atoi(ni) : -1, nice);
	free(ni);
	/* the service's end with it open: ended outright and waited for, as the SSH client */
	char *pid = slurp(path_in(e.bin, "pid"), &n);
	CHECK(pid != NULL && alive(atoi(pid)));
	leave(&a);
	down(&e);
	CHECK(pid != NULL && !alive(atoi(pid)));
	free(pid);
}

/* A change of the protocol ends the session, and the notice and the break go with it. */
TEST(telnet_to_ssh)
{
	struct env e = {0};
	static const char script[] = "#!/bin/sh\nprintf 'login: '\nexec cat\n";
	char prog[400], err[300];
	if (!TELNET_HERE)
		t_skip("built without Telnet");
	prepare(&e);
	snprintf(prog, sizeof prog, "%s/self", e.bin);
	put(prog, script, sizeof script - 1, 0755);
	e.o.probe = prog;
	start(&e);
	by_telnet(&e, 101, "tel.test", 23);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "login: ");
	struct sysdef d;
	sysdef_copy(&d, systems_def(e.store, 101));
	sysdef_text(&d.protocol, "");
	sysdef_text(&d.username, "netops");
	CHECK_INT(systems_set(e.store, &d, "admin", err, sizeof err), 0);
	sysdef_free(&d);
	SEES(&e, &a, "the system's definition changed");
	struct person b = attach(&e, 101, "bob", "web");
	SEES(&e, &b, SYS_NO_HOST_KEY);
	CHECK(strstr(seen(&b), TELNET_LINE) == NULL);
	leave(&a);
	leave(&b);
	down(&e);
}

/* A newer con-ng's system: it says so, and nothing is started. */
TEST(newer_protocol)
{
	struct env e = {0};
	prepare(&e);
	static const char f[] = "{\"systems\":[{\"n\":101,\"name\":\"w\",\"host\":\"h\",\"tcp_port\":443,\"username\":\"newer(no-login)\",\"protocol\":\"newer\"},"
				"{\"n\":102,\"name\":\"p\",\"host\":\"h\",\"tcp_port\":443,\"username\":\"tls(no-login)\",\"protocol\":\"tls\"}]}";
	put(path_in(e.dir, SYSTEMS_FILE), f, sizeof f - 1, 0600);
	start(&e);
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, SYS_NEWER);
	struct person b = attach(&e, 102, "alice", "web"); /* and one that has a port, and no terminal */
	SEES(&e, &b, SYS_PROXIED);
	CHECK_INT(sysmgr_open(e.m), 0);
	leave(&b);
	leave(&a);
	down(&e);
}

/* A system to the alert snapshots: its hub, a log that is off (nothing of it is kept), its end. */
TEST(tells_the_snapshots)
{
	struct env e = {0};
	char err[300];
	struct hub_span span;
	struct sysdef d;
	prepare(&e);
	struct snapshot_opts so = {.l = e.l, .nports = 2, .run = e.dir, .every_ms = 5};
	struct snapshots *snaps = snapshot_new(&so);
	REQUIRE(snaps != NULL);
	e.o.snaps = snaps;
	start(&e);
	snapshot_start(snaps);
	define(&e, 101, "ok.test", "pw");
	CHECK(snapshot_hub(snaps, 101) != NULL && snapshot_hub(snaps, 101) == sysmgr_hub(e.m, 101));
	struct person a = attach(&e, 101, "alice", "web");
	SEES(&e, &a, "fake ok.test> ");
	hub_span(snapshot_hub(snaps, 101), 0, &span);
	CHECK(span.kept);
	REQUIRE(sysdef_copy(&d, systems_def(e.store, 101)) == 0);
	d.log_off = true;
	CHECK_INT(systems_set(e.store, &d, "admin", err, sizeof err), 0);
	sysdef_free(&d);
	hub_span(snapshot_hub(snaps, 101), hub_pos(snapshot_hub(snaps, 101)), &span);
	CHECK(!span.kept);
	CHECK_INT(systems_remove(e.store, 101, "admin", NULL, err, sizeof err), 0);
	CHECK(snapshot_hub(snaps, 101) == NULL);
	leave(&a);
	stop(&e);
	snapshot_end(snaps, 5000);
	loop_free(e.l);
	snapshot_free(snaps);
	buf_free(&e.audit);
	buf_free(&e.marks);
	buf_free(&logged);
}
