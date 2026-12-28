/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * aaa: who decides a login (checker_test.go's cases), and the helpers' lives: whatever a
 * helper does (no answer, half a one, too much, a bad end, never ending), the login is never
 * let in by it, and the loop never waits for it. The helper is taaa.h's script.
 */
#include "t.h"
#define TFIX_DIR "aaa"
#include "tfix.h"
#define TAAA_SPAWN
#include "taaa.h"

#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>

/* aaa.c's waitpid, for what cannot be brought about otherwise: a process the kernel does not
 * let die yet (stuck in a disk write). */
static bool undead;       /* no process ends */
static int waits;         /* calls that would have stopped the loop */

pid_t waitpid(pid_t pid, int *status, int options)
{
	if (!(options & WNOHANG))
		waits++;
	if (undead && (options & WNOHANG))
		return 0;
	return wait4(pid, status, options, NULL);
}

struct rig {
	struct loop *l;
	struct aaa *a;
	const char *dir;
};

static char logged[4096];

static void say(void *arg, const char *line)
{
	(void)arg;
	size_t n = strlen(logged);
	snprintf(logged + n, sizeof logged - n, "%s\n", line);
}

static int up(struct rig *r)
{
	logged[0] = '\0';
	r->dir = t_tmpdir();
	taaa_up();
	r->l = loop_new(NULL);
	r->a = aaa_new(r->l, r->dir, taaa_dir, say);
	return r->l != NULL && r->a != NULL ? 0 : -1;
}

static void down(struct rig *r)
{
	aaa_free(r->a);
	loop_free(r->l);
}

struct verdict {
	int calls;
	enum aaa_verdict v;
	char how[1200];
};

static void done(void *arg, enum aaa_verdict v, const char *how)
{
	struct verdict *d = arg;
	d->calls++;
	d->v = v;
	snprintf(d->how, sizeof d->how, "%s", how);
}

static long ms_now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void run_until(struct rig *r, const int *calls, int want, int ms)
{
	long end = ms_now() + ms;
	while (*calls < want && ms_now() < end)
		loop_once(r->l, 20);
}

/* aaa_login to its end: d->calls 0 when the unit's own password decides at once. */
static int login(struct rig *r, bool exists, const char *name, const char *pw, struct verdict *d)
{
	memset(d, 0, sizeof *d);
	const char *how;
	int rc = aaa_login(r->a, AAA_SSH, taaa_user(exists), name, pw, "10.0.0.5", done, d, &how, NULL);
	if (rc == 0 || rc == 2) {
		d->v = rc == 0 ? AAA_OWN : AAA_NO;
		snprintf(d->how, sizeof d->how, "%s", how);
	} else if (rc == 1) {
		CHECK_INT(d->calls, 0); /* never inside the call */
		run_until(r, &d->calls, 1, 30000);
		CHECK_INT(d->calls, 1);
	}
	return rc;
}

/* The unit's key: the byte b, and what con-key ($CON_KEY's stand-in) does; run is RUN. */
static char run_dir[2100];

static void unit(int b, const char *con_key)
{
	char k[40], t[2200];
	snprintf(run_dir, sizeof run_dir, "%s/run", t_tmpdir());
	mkdir(run_dir, 0755);
	mkdir(path_in(run_dir, "key"), 0755);
	memset(k, b, sizeof k);
	k[0] = 0;
	k[1] = 1;
	unlink(path_in(run_dir, "key/settings"));
	put(path_in(run_dir, "key/settings"), k, sizeof k, 0600);
	put(path_in(run_dir, "key/state"), "", 0, 0644);
	put(path_in(run_dir, "key/form"), "sealed\n\n", 8, 0644);
	int n = snprintf(t, sizeof t, "#!/bin/sh\necho x >> '%s/asked'\n%s\n", run_dir, con_key);
	put(path_in(run_dir, "con-key"), t, (size_t)n, 0700);
	setenv("CON_NG_RUN", run_dir, 1);
	setenv("CON_KEY", path_in(run_dir, "con-key"), 1);
	sealing_pause_ms = 0;
}

static int asked(void)
{
	char *s = slurp(path_in(run_dir, "asked"), NULL);
	int n = 0;
	for (const char *p = s; p != NULL && (p = strchr(p, '\n')) != NULL; p++)
		n++;
	free(s);
	return n;
}

#define SEALED "{\"mode\":\"radius\",\"servers\":[\"h:1\"],\"secret_sealed\":\"con-ng:1:0001010101010101:AAAA\"}"
#define ANSWERS "while read -r l; do echo '= czNjcmV0'; done" /* (s3cret) */

/* A login whose shared secret is still to be opened is decided at once, on the loop, whatever con-key
 * does: refused until the answer is there (never by the unit's own password), or by the setting last
 * read. An answer is kept, a refusal too: con-key is asked once. */
TEST(the_loop_never_waits_for_con_key)
{
	struct rig r;
	struct verdict d;
	unit(1, "echo $$ > ${0%/*}/pid; exec sleep 60");
	REQUIRE(up(&r) == 0);
	taaa_answer('Y', "h:1", "");
	taaa_set(r.dir, SEALED);
	for (int i = 0; i < 3; i++) {
		long was = ms_now();
		CHECK_INT(login(&r, true, "alice", "x", &d), 2);
		CHECK(ms_now() - was < 1000);
		CHECK_STR(d.how, AAA_HOW_UNREAD);
	}
	usleep(300000);
	CHECK_INT(asked(), 1); /* one at a time */
	char *pid = slurp(path_in(run_dir, "pid"), NULL);
	REQUIRE(pid != NULL && atoi(pid) > 1);
	kill(atoi(pid), SIGKILL);
	free(pid);
	usleep(300000);
	unit(1, ANSWERS);
	int rc = 2;
	for (int i = 0; rc == 2 && i < 100; i++) {
		rc = login(&r, true, "alice", "x", &d);
		usleep(20000);
	}
	CHECK_INT(rc, 1);
	CHECK_INT(d.v, AAA_YES);
	int n = asked();
	login(&r, true, "alice", "x", &d);
	CHECK_INT(asked(), n);
	/* another setting, which con-key hangs on: the last one holds */
	unit(1, "exec sleep 2");
	taaa_set(r.dir, "{\"mode\":\"radius\",\"servers\":[\"h:2\"],\"secret_sealed\":\"con-ng:1:0001010101010101:AAAA\"}");
	long was = ms_now();
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	CHECK(ms_now() - was < 1500);
	usleep(2500000);
	down(&r);
}

/* Refusals are kept; one read before holds when the secret is lost for good; with none before, the
 * unit's own passwords count. */
TEST(a_lost_secret)
{
	struct rig r;
	struct verdict d;
	unit(1, "while read -r l; do echo other-key; done");
	REQUIRE(up(&r) == 0);
	aaa_free(r.a);
	taaa_answer('Y', "h:1", "");
	taaa_set(r.dir, SEALED);
	r.a = aaa_new(r.l, r.dir, taaa_dir, say); /* (opened here, before the loop) */
	for (int i = 0; i < 3; i++) {
		CHECK_INT(login(&r, true, "alice", "x", &d), 0);
		CHECK_INT(asked(), 1);
	}
	taaa_set(r.dir, "{\"mode\":\"radius\",\"servers\":[\"h:1\"],\"secret\":\"s\"}");
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	taaa_set(r.dir, SEALED);
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	CHECK_INT(d.v, AAA_YES);
	CHECK(strstr(logged, "cannot be read (it was encrypted by another unit, or before this unit's master key was lost or renewed); the one last read holds\n") != NULL);
	down(&r);
}

/* The real helpers and con-key, no stand-ins, for the shared secret and for the TLS key: a key of the
 * unit's that is not readable just now is no lost one. The login is refused, and no server is asked;
 * with the key back the servers are (here none answers); with a key that is lost, the unit's own
 * passwords count. */
static void reformed(void *arg, int rc, const char *data, size_t n)
{
	(void)data;
	(void)n;
	*(int *)arg = rc == 0 ? 1 : 2;
}

/* This process has opened another secret last, so that it does not know the setting's, as a new one. */
static void forget(const char *dir)
{
	struct aaacfg c;
	char err[1024] = "";
	put(path_in(dir, "other.json"), "{\"mode\":\"radius\",\"servers\":[\"h:9\"],\"secret\":\"o\"}", 48, 0600);
	CHECK_INT(aaacfg_load(path_in(dir, "other.json"), &c, err, sizeof err), 0);
	CHECK_INT(aaacfg_save(path_in(dir, "other.json"), &c, err, sizeof err), 0);
	aaacfg_wipe(&c);
}

TEST(an_unread_key_is_no_lost_key)
{
	const char *aaa = getenv("CON_AAA"), *con_key = getenv("CON_KEY");
	if (aaa == NULL || con_key == NULL)
		return; /* under qemu-user, which cannot start them */
	char key[1100];
	snprintf(key, sizeof key, "%s", con_key);
	enum { DIR_THERE, NOT_LOADED, NO_CON_KEY, CHIP_SILENT, NUNREAD };
	for (int tls = 0; tls < 2; tls++) {
		struct rig r;
		struct verdict d;
		char err[1024] = "", t[4400];
		REQUIRE(up(&r) == 0);
		aaa_free(r.a);
		unit(1, "exit 1");
		setenv("CON_KEY", key, 1);
		for (int i = 0; i < 2; i++) { /* the service gives its helpers no environment */
			const char *name = i ? "con-aaa-tls" : "con-aaa";
			int n = snprintf(t, sizeof t, "#!/bin/sh\nCON_NG_RUN='%s' CON_KEY='%s'\n[ ! -e '%s/no-con-key' ] || CON_KEY=/nonexistent\n"
					 "export CON_NG_RUN CON_KEY\nexec '%s/%s' \"$@\"\n", run_dir, key, run_dir, aaa, name);
			put(path_in(taaa_dir, name), t, (size_t)n, 0700);
		}
		if (tls) {
			char *pem[2] = {slurp(fixture("chain.pem"), NULL), slurp(fixture("key.pem"), NULL)};
			struct buf both = {0};
			buf_addf(&both, "%s%s", pem[0], pem[1]);
			copy_fixture("ca.pem", path_in(r.dir, "aaa-ca.pem"));
			put(path_in(r.dir, "aaa-client.pem"), both.p, both.len, 0600);
			taaa_set(r.dir, "{\"mode\":\"radius\",\"servers\":[\"127.0.0.1:1\"],\"transport\":\"tls\",\"timeout_s\":1}");
			buf_free(&both);
			free(pem[0]);
			free(pem[1]);
			int over = 0;
			r.a = aaa_new(r.l, r.dir, taaa_dir, say);
			REQUIRE(aaa_job(r.a, "reform", NULL, 0, reformed, &over) == 0);
			run_until(&r, &over, 1, 30000);
			CHECK_INT(over, 1);
			aaa_free(r.a);
		} else {
			struct aaacfg c;
			taaa_set(r.dir, "{\"mode\":\"radius\",\"servers\":[\"127.0.0.1:1\"],\"secret\":\"s\",\"timeout_s\":1}");
			REQUIRE(aaacfg_load(path_in(r.dir, "aaa.json"), &c, err, sizeof err) == 0);
			REQUIRE(aaacfg_save(path_in(r.dir, "aaa.json"), &c, err, sizeof err) == 0);
			aaacfg_wipe(&c);
		}
		char *f = slurp(path_in(r.dir, tls ? "aaa-client.pem" : "aaa.json"), NULL);
		CHECK(f != NULL && strstr(f, "con-ng:1:") != NULL && strstr(f, "PRIVATE KEY") == NULL);
		free(f);
		for (int how = 0; how < NUNREAD; how++) {
			forget(r.dir);
			unlink(path_in(run_dir, "key/settings"));
			if (how == DIR_THERE)
				mkdir(path_in(run_dir, "key/settings"), 0700);
			else if (how == NOT_LOADED)
				unlink(path_in(run_dir, "key/state"));
			else if (how == CHIP_SILENT)
				put(path_in(run_dir, "key/state"), "unusable -\n\n", 12, 0644);
			else
				unit(1, "exit 1");
			if (how == NO_CON_KEY)
				put(path_in(run_dir, "no-con-key"), "", 0, 0600);
			setenv("CON_KEY", how == NO_CON_KEY ? "/nonexistent" : key, 1);
			r.a = aaa_new(r.l, r.dir, taaa_dir, say);
			for (int i = 0; i < 3; i++) {
				login(&r, true, "alice", "x", &d);
				if (!CHECK_INT(d.v, AAA_NO) || !CHECK_STR(d.how, AAA_HOW_UNREAD))
					fprintf(stderr, "  tls %d, way %d, try %d\n", tls, how, i);
				usleep(50000);
			}
			rmdir(path_in(run_dir, "key/settings"));
			unlink(path_in(run_dir, "no-con-key"));
			unit(1, "exit 1");
			setenv("CON_KEY", key, 1);
			d.v = AAA_NO;
			for (int i = 0; d.v == AAA_NO && i < 100; i++) {
				login(&r, true, "alice", "x", &d);
				usleep(20000);
			}
			CHECK_STR(d.how, "the unit's own password (no RADIUS server answered)");
			aaa_free(r.a);
		}
		forget(r.dir);
		unit(2, "exit 1");
		logged[0] = '\0'; /* (it is full) */
		setenv("CON_KEY", key, 1);
		r.a = aaa_new(r.l, r.dir, taaa_dir, say);
		d.v = AAA_NO;
		for (int i = 0; d.v == AAA_NO && i < 100; i++) {
			login(&r, true, "alice", "x", &d);
			usleep(20000);
		}
		CHECK_INT(d.v, AAA_OWN);
		CHECK(strstr(logged, "it was encrypted by another unit") != NULL);
		down(&r);
	}
}

/* The real helper, asking a port where nobody listens: the files a login has worked with hold
 * when a bad upload, a damage or a removal comes after, as Go holds what it has read; what
 * decides is then what no server's answer brings, not a refusal of every password. */
TEST(last_good_tls_files_hold)
{
	if (getenv("CON_AAA") == NULL)
		return; /* under qemu-user, which cannot start it */
	static const char *const bad[] = {"x", NULL, "", NULL};
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	aaa_free(r.a);
	r.a = aaa_new(r.l, r.dir, getenv("CON_AAA"), say);
	taaa_set(r.dir, "{\"mode\":\"tacacs\",\"servers\":[\"127.0.0.1:1\"],\"transport\":\"tls\",\"timeout_s\":1}");
	char *pem[2] = {slurp(fixture("chain.pem"), NULL), slurp(fixture("key.pem"), NULL)};
	struct buf both = {0};
	buf_addf(&both, "%s%s", pem[0], pem[1]);
	for (int i = 0; i < 4; i++) {
		const char *name = i < 2 ? "aaa-client.pem" : "aaa-ca.pem";
		copy_fixture("ca.pem", path_in(r.dir, "aaa-ca.pem"));
		put(path_in(r.dir, "aaa-client.pem"), both.p, both.len, 0600);
		login(&r, true, "alice", "x", &d);
		CHECK_STR(d.how, "the unit's own password (no TACACS+ server answered)");
		if (bad[i] != NULL)
			put(path_in(r.dir, name), bad[i], strlen(bad[i]), 0600);
		else
			unlink(path_in(r.dir, name));
		logged[0] = '\0';
		login(&r, true, "alice", "x", &d);
		CHECK_INT(d.v, AAA_OWN);
		CHECK_STR(d.how, "the unit's own password (no TACACS+ server answered)");
		if (!CHECK(strstr(logged, "; the one last read holds\n") != NULL))
			fprintf(stderr, "  row %d: %s\n", i, logged);
	}
	/* what a new service finds damaged is Go's damaged setting: the own passwords */
	aaa_free(r.a);
	r.a = aaa_new(r.l, r.dir, getenv("CON_AAA"), say);
	login(&r, true, "alice", "x", &d);
	CHECK_STR(d.how, AAA_HOW_OWN);
	CHECK(strstr(logged, "; the unit's own passwords until it is set again\n") != NULL);
	buf_free(&both);
	free(pem[0]);
	free(pem[1]);
	down(&r);
}

/* The mode off, no setting, or a damaged one: the unit's own password, no helper. */
/* The service is kept from the kernel's choice when memory runs out; its helpers are not. */
TEST(helpers_are_ordinary)
{
	struct rig r;
	struct verdict d;
	size_t n;
	char *was = slurp("/proc/self/oom_score_adj", &n);
	REQUIRE(was != NULL && up(&r) == 0);
	if (strcmp(was, "0\n") == 0) { /* else 0 may not be ours to set */
		taaa_set(r.dir, TAAA_RADIUS);
		taaa_answer('Y', "192.0.2.9:1812", "");
		put("/proc/self/oom_score_adj", "500", 3, 0600);
		CHECK_INT(login(&r, true, "alice", "x", &d), 1);
		put("/proc/self/oom_score_adj", "0", 1, 0600);
		char *got = slurp(path_in(taaa_dir, "oom"), &n);
		CHECK_STR(got, "0\n");
		free(got);
	}
	free(was);
	down(&r);
}

TEST(off_is_the_units_own)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	CHECK_STR(d.how, "the unit's own password");
	taaa_set(r.dir, "{\"mode\":\"off\",\"servers\":[\"a:1\"],\"secret\":\"s\"}");
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	CHECK_STR(logged, "");
	down(&r); /* with nothing read since the start */
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, "{\"mode\":\"radius\",\"servers\":[]}");
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	CHECK_STR(d.how, "the unit's own password");
	char want[4096];
	snprintf(want, sizeof want, "the outside password check's setting: %s/aaa.json: 1 to 3 servers; "
				    "the unit's own passwords until it is set again\n", r.dir);
	CHECK_STR(logged, want);
	CHECK_INT(taaa_count(), 0);
	const char *how;
	CHECK_INT(aaa_login(NULL, AAA_WEB, taaa_user(true), "a", "b", "", done, &d, &how, NULL), 0);
	CHECK_STR(how, "the unit's own password");
	CHECK_INT(aaa_busy(NULL, AAA_WEB), 0);
	down(&r);
}

/* A setting that is there but cannot be used does not switch the check off (Go's current):
 * the one last read, or saved, holds. With none since the start, one that cannot be read
 * refuses every password, a damaged one leaves the unit's own; none at all is off. */
TEST(a_setting_that_cannot_be_used)
{
	struct rig r;
	struct verdict d;
	char p[2200], want[4096];
	static const char *const damaged[] = {"", "nope", "{\"mode\":\"radius\",\"servers\":[]}",
					      "{\"mode\":\"radius\",\"servers\":[\"a:1\"],\"secret\":\"s\",\"rights\":{\"on\":true}}"};
	REQUIRE(up(&r) == 0);
	snprintf(p, sizeof p, "%s/aaa.json", r.dir);
	taaa_answer('N', "192.0.2.9:1812", "");
	/* nothing read yet: a folder in its place cannot be read */
	REQUIRE(mkdir(p, 0700) == 0);
	for (int i = 0; i < 2; i++) {
		CHECK_INT(login(&r, i == 0, "alice", "x", &d), 2);
		CHECK_STR(d.how, "refused: the outside password check's setting cannot be read");
	}
	CHECK(strstr(logged, "/aaa.json") != NULL && strstr(logged, "there, but it cannot be read") != NULL &&
	      strstr(logged, "; no password is taken until it can be read\n") != NULL);
	CHECK_INT(taaa_count(), 0);
	/* it can again: the server decides; and goes on to whatever becomes of the file */
	REQUIRE(rmdir(p) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	CHECK_INT(d.v, AAA_NO);
	for (size_t i = 0; i <= sizeof damaged / sizeof damaged[0]; i++) {
		logged[0] = '\0';
		if (i > 0) {
			taaa_set(r.dir, damaged[i - 1]);
		} else {
			unlink(p);
			REQUIRE(mkdir(p, 0700) == 0);
		}
		CHECK_INT(login(&r, true, "alice", "x", &d), 1);
		CHECK_INT(d.v, AAA_NO);
		CHECK_STR(d.how, "RADIUS server 192.0.2.9:1812");
		CHECK(strstr(logged, "; the one last read holds\n") != NULL);
		CHECK(strncmp(taaa_asked(), "radius||s3cret|", 15) == 0);
		if (i == 0)
			rmdir(p);
	}
	/* one just saved holds in the same way */
	struct aaacfg c;
	char err[512];
	taaa_set(r.dir, "{\"mode\":\"tacacs\",\"servers\":[\"b:49\"],\"secret\":\"new\"}");
	REQUIRE(aaacfg_load(p, &c, err, sizeof err) == 0);
	taaa_set(r.dir, "nope");
	aaa_saved(r.a, &c);
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	CHECK(strncmp(taaa_asked(), "tacacs||new|", 12) == 0);
	/* no file is off, and what was read before is forgotten */
	unlink(p);
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	taaa_set(r.dir, "nope");
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	CHECK_STR(d.how, "the unit's own password");
	down(&r);
	/* damaged from the start: the unit's own, and the log says so */
	for (size_t i = 0; i < sizeof damaged / sizeof damaged[0]; i++) {
		REQUIRE(up(&r) == 0);
		taaa_set(r.dir, damaged[i]);
		CHECK_INT(login(&r, true, "alice", "x", &d), 0);
		CHECK_STR(d.how, "the unit's own password");
		CHECK(strstr(logged, "; the unit's own passwords until it is set again\n") != NULL);
		down(&r);
	}
	snprintf(want, sizeof want, "the outside password check's setting: %s/aaa.json: this unit does not take "
				    "users' rights from the login server; the unit's own passwords until it is set "
				    "again\n", r.dir);
	CHECK_STR(logged, want);
}

/* No descriptor left: a file that is not there is still none; one that is cannot be read. */
TEST(no_descriptors)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	struct rlimit old, none = {0, 0};
	REQUIRE(getrlimit(RLIMIT_NOFILE, &old) == 0);
	none.rlim_max = old.rlim_max;
	const char *how[2] = {"", ""};
	int rc[2];
	for (int i = 0; i < 2; i++) {
		if (i == 1)
			taaa_set(r.dir, TAAA_RADIUS);
		REQUIRE(setrlimit(RLIMIT_NOFILE, &none) == 0);
		rc[i] = aaa_login(r.a, AAA_SSH, taaa_user(true), "alice", "x", "10.0.0.5", done, &d, &how[i], NULL);
		REQUIRE(setrlimit(RLIMIT_NOFILE, &old) == 0);
	}
	CHECK_INT(rc[0], 0);
	CHECK_STR(how[0], "the unit's own password");
	CHECK_INT(rc[1], 2);
	CHECK_STR(how[1], AAA_HOW_UNREAD);
	down(&r);
}

/* The files of TLS: once they did, files that do no more refuse; none that ever did leave the
 * unit's own passwords; one that cannot be read always refuses. */
TEST(key_let_go_when_switched_off)
{
	struct rig r;
	struct verdict d = {0};
	const char *how;
	struct aaacfg off = {.mode = AAA_OFF};
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_TACACS_TLS);
	put(path_in(r.dir, "aaa-ca.pem"), "CA1", 3, 0600);
	put(path_in(r.dir, "aaa-client.pem"), "PAIR1", 5, 0600);
	taaa_answer('N', "aaa.example:300", "");
	taaa_hold(true);
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "alice", "x", "10.0.0.5", done, &d, &how, NULL), 1);
	aaa_saved(r.a, &off); /* while that login is under way */
	taaa_hold(false);
	run_until(&r, &d.calls, 1, 30000);
	CHECK_INT(d.v, AAA_NO);
	/* nothing was kept: other files are asked with alone */
	put(path_in(r.dir, "aaa-client.pem"), "PAIR2", 5, 0600);
	login(&r, true, "alice", "x", &d);
	CHECK_STR(taaa_asked(), "tacacs|tls||tac.example||3|15000|1|aaa.example:300|alice|x|10.0.0.5|+CA1|+PAIR2");
	down(&r);
}

TEST(tls_files_that_cannot_be_used)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_TACACS_TLS);
#define ASKED "tacacs|tls||tac.example||3|15000|1|aaa.example:300|alice|x|10.0.0.5"
	/* none has worked since the start */
	put(path_in(r.dir, "aaa-ca.pem"), "junk", 4, 0600);
	taaa_answer('E', "", "the CA: no certificate in it");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_OWN);
	CHECK_STR(d.how, AAA_HOW_OWN);
	CHECK_STR(taaa_asked(), ASKED "|+junk|-");
	mkdir(path_in(r.dir, "aaa-client.pem"), 0700);
	taaa_answer('R', "", "there, but it cannot be read");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_NO);
	CHECK_STR(d.how, AAA_HOW_UNREAD);
	CHECK(strstr(taaa_asked(), "|+junk|!") != NULL);
	rmdir(path_in(r.dir, "aaa-client.pem"));
	/* these do: they go along once others are there, until those have worked */
	put(path_in(r.dir, "aaa-ca.pem"), "CA1", 3, 0600);
	put(path_in(r.dir, "aaa-client.pem"), "PAIR1", 5, 0600);
	taaa_answer_in('N', "aaa.example:300", "", 2900);
	login(&r, true, "alice", "x", &d);
	CHECK_INT(aaa_shake(r.a), 2900);
	login(&r, true, "alice", "x", &d);
	CHECK_STR(taaa_asked(), ASKED "|+CA1|+PAIR1");
	unlink(path_in(r.dir, "aaa-client.pem"));
	logged[0] = '\0';
	taaa_answer_all('Y', "aaa.example:300", "", 0, "TLS needs the unit's own certificate");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_YES);
	CHECK_STR(taaa_asked(), ASKED "|+CA1|-|+CA1|+PAIR1");
	CHECK_STR(logged, "the outside password check's setting: TLS needs the unit's own certificate; the one last "
			  "read holds\n");
	login(&r, true, "alice", "x", &d); /* what was not used did not work */
	CHECK_STR(taaa_asked(), ASKED "|+CA1|-|+CA1|+PAIR1");
	/* not even the good ones could be used: the unit's want, and no way to its own passwords */
	taaa_answer('E', "", "TLS: malloc failure");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_BUSY);
	put(path_in(r.dir, "aaa-client.pem"), "PAIR2", 5, 0600);
	taaa_answer('U', "aaa.example:300", "no answer");
	login(&r, true, "alice", "x", &d);
	CHECK_STR(taaa_asked(), ASKED "|+CA1|+PAIR2|+CA1|+PAIR1");
	login(&r, true, "alice", "x", &d);
	CHECK_STR(taaa_asked(), ASKED "|+CA1|+PAIR2");
	/* a test is of what is there; a setting saved holds with its files */
	put(path_in(r.dir, "aaa-ca.pem"), "CA3", 3, 0600);
	struct aaacfg c;
	char err[256];
	REQUIRE(aaacfg_load(path_in(r.dir, "aaa.json"), &c, err, sizeof err) == 0);
	aaa_saved(r.a, &c);
	unlink(path_in(r.dir, "aaa-ca.pem"));
	login(&r, true, "alice", "x", &d);
	CHECK_STR(taaa_asked(), ASKED "|-|+PAIR2|+CA3|+PAIR2");
	/* switched off, they are let go */
	taaa_set(r.dir, "{\"mode\":\"off\"}");
	login(&r, true, "alice", "x", &d);
	taaa_set(r.dir, TAAA_TACACS_TLS);
	login(&r, true, "alice", "x", &d);
	CHECK_STR(taaa_asked(), ASKED "|-|+PAIR2");
	CHECK_INT(aaa_shake(r.a), 2900); /* what had no handshake says nothing of it */
	down(&r);
}

/* Whose logins get the two places: one each for a source; the sources that never logged in
 * share one as soon as another has. SSH and the web apart. */
TEST(places_by_source)
{
	static const struct {
		const char *known, *first, *next;
		bool may;
	} t[] = {
		{NULL, "10.0.0.1", "10.0.0.1", false},
		{NULL, "10.0.0.1", "10.0.0.2", true}, /* nobody known yet */
		{NULL, "10.0.0.1", "::ffff:10.0.0.1", false},
		{NULL, "2001:db8:1:2::1", "2001:db8:1:2:ffff::9", false}, /* one /64 */
		{NULL, "2001:db8:1:2::1", "2001:db8:1:3::1", true},
		{NULL, "", "nonsense", false},
		{"10.0.0.9", "10.0.0.1", "10.0.0.2", false}, /* two strangers */
		{"10.0.0.9", "10.0.0.1", "10.0.0.9", true},
		{"10.0.0.9", "10.0.0.9", "10.0.0.1", true},
		{"10.0.0.9", "10.0.0.9", "10.0.0.9", false},
		{"2001:db8:1:2::1", "10.0.0.1", "2001:db8:1:2::2", true},
		{"", "10.0.0.1", "10.0.0.2", true}, /* no address is nobody */
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		struct rig r;
		struct verdict d[3];
		const char *how;
		memset(d, 0, sizeof d);
		REQUIRE(up(&r) == 0);
		taaa_set(r.dir, TAAA_RADIUS);
		taaa_hold(true);
		if (t[i].known != NULL)
			aaa_known(r.a, t[i].known);
		CHECK_INT(aaa_login(r.a, AAA_WEB, taaa_user(true), "a", "x", t[i].first, done, &d[0], &how, NULL), 1);
		bool ok = CHECK_INT(aaa_may(r.a, AAA_WEB, t[i].next), t[i].may);
		ok &= CHECK_INT(aaa_login(r.a, AAA_WEB, taaa_user(true), "a", "x", t[i].next, done, &d[1], &how, NULL),
				t[i].may ? 1 : -1);
		ok &= CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "a", "x", t[i].next, done, &d[2], &how, NULL), 1);
		if (!ok)
			fprintf(stderr, "  row %d\n", (int)i);
		taaa_hold(false);
		down(&r);
	}
	/* the last AAA_KNOWN are remembered, the one longest not seen goes first */
	struct rig r;
	struct verdict d = {0};
	const char *how;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_hold(true);
	aaa_known(r.a, "10.1.0.1");
	aaa_known(r.a, "10.1.0.2");
	aaa_known(r.a, "10.1.0.1"); /* again: the latest */
	for (int i = 0; i < AAA_KNOWN - 1; i++) {
		char a[32];
		snprintf(a, sizeof a, "10.2.0.%d", i);
		aaa_known(r.a, a);
	}
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "a", "x", "10.3.0.1", done, &d, &how, NULL), 1);
	CHECK(aaa_may(r.a, AAA_SSH, "10.1.0.1"));
	CHECK(!aaa_may(r.a, AAA_SSH, "10.1.0.2"));
	CHECK(aaa_may(NULL, AAA_SSH, "10.1.0.2"));
	taaa_hold(false);
	down(&r);
}

/* A server's yes and no; the question as con-aaa takes it, nothing of it in the arguments
 * or the environment. */
TEST(a_server_decides)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_answer('Y', "192.0.2.10:1812", "welcome");
	CHECK_INT(login(&r, true, "alice", "pa|ss", &d), 1);
	CHECK_INT(d.v, AAA_YES);
	CHECK_STR(d.how, "RADIUS server 192.0.2.10:1812");
	CHECK_STR(taaa_asked(), "radius||s3cret|||2|15000|2|192.0.2.9:1812|192.0.2.10:1812|alice|pa|ss|10.0.0.5");
	char *args = slurp(path_in(taaa_dir, "args"), NULL), *env = slurp(path_in(taaa_dir, "env"), NULL);
	CHECK(args != NULL && strstr(args, "con-aaa ask\n") != NULL);
	CHECK(env != NULL && strstr(env, "HOME=") == NULL && strstr(env, "s3cret") == NULL);
	free(args);
	free(env);
	taaa_answer('N', "192.0.2.9:1812", "no");
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	CHECK_INT(d.v, AAA_NO);
	/* what a server's name says is one printable line */
	taaa_answer('N', "a\nb\x1b[2J", "no");
	login(&r, true, "alice", "x", &d);
	CHECK_STR(d.how, "RADIUS server a b [2J");
	/* over TLS: the other helper, with the files (none here) and without the secret */
	taaa_set(r.dir, TAAA_TACACS_TLS);
	taaa_answer('Y', "aaa.example:300", "");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_YES);
	CHECK_STR(d.how, "TACACS+ server aaa.example:300");
	CHECK_STR(taaa_asked(), "tacacs|tls||tac.example||3|15000|1|aaa.example:300|alice|x|10.0.0.5|-|-");
	args = slurp(path_in(taaa_dir, "args"), NULL);
	CHECK(args != NULL && strstr(args, "con-aaa-tls ask\n") != NULL);
	free(args);
	CHECK_STR(logged, "");
	CHECK_INT(aaa_busy(r.a, AAA_SSH), 0);
	down(&r);
}

/* No server: the unit's own password, said once, and once more when one answers. TLS files
 * that cannot be used: the unit's own, said. */
TEST(no_server_is_the_units_own)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_answer('U', "192.0.2.10:1812", "connection\nrefused");
	for (int i = 0; i < 2; i++) {
		CHECK_INT(login(&r, true, "alice", "x", &d), 1);
		CHECK_INT(d.v, AAA_OWN);
		CHECK_STR(d.how, "the unit's own password (no RADIUS server answered)");
	}
	CHECK_STR(logged, "no RADIUS server answered (connection refused): the unit's own passwords until "
			  "one does\n");
	logged[0] = '\0';
	taaa_answer('N', "192.0.2.9:1812", "");
	login(&r, true, "alice", "x", &d);
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_NO);
	CHECK_STR(logged, "RADIUS server 192.0.2.9:1812 answers again\n");
	logged[0] = '\0';
	taaa_answer('E', "", "TLS needs the CA of the servers' certificates (none set)");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_OWN);
	CHECK_STR(d.how, "the unit's own password");
	CHECK_STR(logged, "the outside password check's setting: TLS needs the CA of the servers' "
			  "certificates (none set); the unit's own passwords until it is set again\n");
	/* no helper at all */
	logged[0] = '\0';
	unlink(path_in(taaa_dir, "con-aaa"));
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	CHECK_STR(d.how, "the unit's own password (no RADIUS server answered)");
	CHECK(strstr(logged, "no RADIUS server answered (the check cannot be started: ") != NULL);
	down(&r);
}

/* Every answer a helper can give with every way it can end. A no is final whatever the helper
 * does after it, as in Go; a yes counts only from a whole answer and a clean end; a helper
 * killed before it could say anything (memory ran out, the unit is too busy) is no silence of
 * the servers, and does not bring the unit's own passwords back. */
TEST(answers_and_ends)
{
	enum { CLEAN, FAILED, KILLED, CRASHED, LINGERS, NENDS };
	static const char *const how[NENDS] = {
		[CLEAN] = "cat $d/answer; exit 0",
		[FAILED] = "cat $d/answer; exit 1",
		[KILLED] = "cat $d/answer; kill -9 $$",
		[CRASHED] = "cat $d/answer; kill -SEGV $$",
		[LINGERS] = "cat $d/answer; exec sleep 60 > /dev/null < /dev/null", /* output closed */
	};
	static const struct {
		const char *name, *p;
		size_t n;
		enum aaa_verdict want[NENDS];
	} t[] = {
#define A(s) "" s, sizeof s - 1
#define O AAA_OWN
#define Y AAA_YES
#define N AAA_NO
#define B AAA_BUSY
		{"a yes", A("Y\0\1a\0\1t\0\1" "0\0\0"), {Y, B, B, B, B}},
		{"a no", A("N\0\1a\0\1t\0\1" "0\0\0"), {N, N, N, N, N}},
		{"no server", A("U\0\1a\0\1t\0\1" "0\0\0"), {O, O, O, O, O}},
		{"bad files", A("E\0\0\0\1t\0\1" "0\0\0"), {O, O, O, O, O}},
		{"no time", A("B\0\1a\0\1t\0\1" "0\0\0"), {B, B, B, B, B}},
		{"nothing", A(""), {O, O, B, O, B}},
		{"no reading the files", A("R\0\0\0\1t\0\1" "0\0\0"), {N, N, N, N, N}},
		{"half a yes", A("Y\0\1a\0\5t"), {O, O, B, O, B}},
		{"half a no", A("N\0\1a\0\5t"), {O, O, B, O, B}},
		{"a yes and more", A("Y\0\1a\0\1t\0\1" "0\0\0z"), {O, O, B, O, B}},
#undef A
#undef O
#undef Y
#undef N
#undef B
	};
	static const char *const said[] = {[AAA_OWN] = "the unit's own password", [AAA_YES] = "RADIUS server a",
					   [AAA_NO] = "RADIUS server a", [AAA_BUSY] = "the unit was too busy to ask"};
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	waits = 0;
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		taaa_raw(t[i].p, t[i].n);
		for (int e = 0; e < NENDS; e++) {
			put(path_in(taaa_dir, "script"), how[e], strlen(how[e]), 0600);
			long at = ms_now();
			login(&r, true, "alice", "x", &d);
			const char *say_how = t[i].p[0] == 'R' ? AAA_HOW_UNREAD : said[d.v];
			if (!(CHECK_INT(d.v, t[i].want[e]) & CHECK(strncmp(d.how, say_how, strlen(say_how)) == 0)))
				fprintf(stderr, "  %s, end %d: %s\n", t[i].name, e, d.how);
			/* a no is not waited over */
			if (t[i].want[e] == AAA_NO)
				CHECK(ms_now() - at < 3000);
		}
	}
	CHECK_INT(waits, 0);
	CHECK_INT(aaa_busy(r.a, AAA_SSH), 0);
	down(&r);
}

/* A whole answer from a helper that never closes its output: a no counts all the same, when
 * the time is up; a yes does not. */
TEST(answer_without_an_end)
{
	struct rig r;
	struct verdict d[2];
	const char *how;
	REQUIRE(up(&r) == 0);
	memset(d, 0, sizeof d);
	taaa_set(r.dir, TAAA_RADIUS);
	static const char open[] = "cat $d/answer; exec sleep 60";
	put(path_in(taaa_dir, "script"), open, strlen(open), 0600);
	for (int i = 0; i < 2; i++) {
		taaa_answer(i == 0 ? 'Y' : 'N', "a", "");
		CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "alice", "x", i == 0 ? "10.0.0.1" : "10.0.0.2", done, &d[i], &how, NULL), 1);
		for (int k = 0; k < 50; k++)
			loop_once(r.l, 20);
	}
	run_until(&r, &d[0].calls, 1, 30000);
	run_until(&r, &d[1].calls, 1, 5000);
	CHECK_INT(d[0].v, AAA_BUSY);
	CHECK_INT(d[1].v, AAA_NO);
	down(&r);
}

/* A helper that has been killed and still does not end (its disk write hangs) never stops
 * the loop: its place is free, it is looked at now and then, and too many of them are "no
 * room", not ever more processes. */
TEST(one_that_cannot_die)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_answer('N', "a", "");
	undead = true;
	waits = 0;
	const char *how;
	int n = 0;
	while (n < 20 && login(&r, true, "alice", "x", &d) == 1) {
		CHECK_INT(d.v, AAA_NO);
		CHECK_INT(aaa_busy(r.a, AAA_SSH), 0);
		n++;
	}
	CHECK_INT(n, 4);
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "alice", "x", "", done, &d, &how, NULL), -1);
	undead = false;
	for (int i = 0; i < 30; i++)
		loop_once(r.l, 20);
	CHECK_INT(login(&r, true, "alice", "x", &d), 1);
	undead = true;
	login(&r, true, "alice", "x", &d);
	long t = ms_now();
	down(&r);
	undead = false;
	CHECK(ms_now() - t < 1000);
	CHECK_INT(waits, 0);
	while (waitpid(-1, NULL, 0) > 0)
		;
}

/* No memory or no process left for a helper is a full house, not a silent server. */
TEST(no_room_for_a_process)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	static const int e[] = {EAGAIN, ENOMEM, EMFILE, ENFILE};
	for (size_t i = 0; i < sizeof e / sizeof e[0]; i++) {
		spawn_fails = e[i];
		CHECK_INT(login(&r, true, "alice", "x", &d), -1);
	}
	spawn_fails = ENOENT; /* not installed: that lasts */
	CHECK_INT(login(&r, true, "alice", "x", &d), 0);
	CHECK_INT(aaa_busy(r.a, AAA_SSH), 0);
	spawn_fails = 0;
	down(&r);
}

/* What a helper killed while it wrote a file left behind goes when the service starts; it may
 * be a key. Nothing else does. */
TEST(left_over_files)
{
	const char *d = t_tmpdir();
	static const char *const f[] = {".aaa-AbC123", ".aaa-xxxxxx", ".aaa-toolong1", ".aaa-", "aaa-ca.pem", ".other"};
	for (int i = 0; i < 6; i++)
		put(path_in(d, f[i]), "x", 1, 0600);
	mkdir(path_in(d, ".aaa-folder"), 0700);
	struct loop *l = loop_new(NULL);
	struct aaa *a = aaa_new(l, d, NULL, NULL);
	for (int i = 0; i < 6; i++)
		CHECK_INT(access(path_in(d, f[i]), F_OK) == 0, i > 1);
	CHECK(access(path_in(d, ".aaa-folder"), F_OK) == 0);
	aaa_free(a);
	loop_free(l);
}

/* A helper that says something else, says it badly, or ends badly is no answer: never a yes. */
TEST(a_broken_helper_is_no_answer)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	static const struct {
		const char *p;
		size_t n;
	} bad[] = {{"", 0}, {"Y", 1}, {"Y\0\0", 3}, {"Y\0\1a\0\5xx", 8}, {"X\0\0\0\0", 5},
		   {"\0\0\0\0\0", 5}, {"Y\0\0\0\0z", 6}, {"YY\0\0\0\0", 6}, {"Y\xff\xff", 3}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		taaa_raw(bad[i].p, bad[i].n);
		login(&r, true, "alice", "x", &d);
		if (!CHECK_INT(d.v, AAA_OWN))
			fprintf(stderr, "  %zu\n", i);
	}
	char *big = malloc(100000);
	memset(big, 'Y', 100000);
	taaa_raw(big, 100000);
	free(big);
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_OWN);
	taaa_answer('Y', "192.0.2.9:1812", "");
	login(&r, true, "alice", "x", &d);
	CHECK_INT(d.v, AAA_YES);
	CHECK_INT(aaa_busy(r.a, AAA_SSH), 0);
	down(&r);
}

/* A name that is no user's is asked about too; the recovery account's never is. */
TEST(who_is_asked_about)
{
	struct rig r;
	struct verdict d;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_answer('Y', "192.0.2.9:1812", "");
	CHECK_INT(login(&r, false, "mallory", "x", &d), 1);
	CHECK_INT(login(&r, false, "recovery", "x", &d), 0);
	CHECK_INT(taaa_count(), 1);
	CHECK_INT(login(&r, true, "recovery", "x", &d), 1); /* a user of that name */
	down(&r);
}

/* Room for two for SSH and two for the web, apart; the loop goes on meanwhile; one dropped is
 * killed and says nothing more; at the end every other one is told no. */
TEST(room_drop_and_the_end)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	taaa_set(r.dir, TAAA_RADIUS);
	taaa_answer('Y', "192.0.2.9:1812", "");
	taaa_hold(true);
	struct verdict d[5];
	memset(d, 0, sizeof d);
	struct aaa_run *run[5] = {0};
	const char *how;
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "a", "x", "10.0.0.1", done, &d[0], &how, &run[0]), 1);
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "b", "x", "10.0.0.2", done, &d[1], &how, &run[1]), 1);
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "c", "x", "10.0.0.3", done, &d[2], &how, &run[2]), -1);
	CHECK(run[2] == NULL);
	CHECK_INT(aaa_login(r.a, AAA_WEB, taaa_user(true), "d", "x", "", done, &d[3], &how, &run[3]), 1);
	CHECK_INT(aaa_busy(r.a, AAA_SSH), 2);
	CHECK_INT(aaa_busy(r.a, AAA_WEB), 1);
	long t = ms_now();
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 0);
	CHECK(ms_now() - t < 1000);
	aaa_drop(r.a, run[0]);
	CHECK_INT(aaa_busy(r.a, AAA_SSH), 1);
	taaa_hold(false);
	run_until(&r, &d[1].calls, 1, 20000);
	run_until(&r, &d[3].calls, 1, 20000);
	CHECK_INT(d[1].v, AAA_YES);
	CHECK_INT(d[3].v, AAA_YES);
	CHECK_INT(d[0].calls, 0);
	taaa_hold(true);
	CHECK_INT(aaa_login(r.a, AAA_SSH, taaa_user(true), "e", "x", "", done, &d[4], &how, NULL), 1);
	t = ms_now();
	down(&r);
	CHECK(ms_now() - t < 2000);
	CHECK_INT(d[4].calls, 1);
	CHECK_INT(d[4].v, AAA_NO);
	taaa_hold(false);
}

struct tested {
	int calls;
	bool unusable, reached, ok;
	char server[600], message[1200];
};

static void test_done(void *arg, const struct aaa_result *r)
{
	struct tested *t = arg;
	t->calls++;
	t->unusable = r->unusable;
	t->reached = r->reached;
	t->ok = r->ok;
	snprintf(t->server, sizeof t->server, "%s", r->server);
	snprintf(t->message, sizeof t->message, "%s", r->message);
}

/* A helper that hangs is killed: a test of one server of 1 s is given 2 s and the grace. */
TEST(a_hung_helper_is_killed)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	struct aaacfg c;
	char err[256];
	taaa_set(r.dir, "{\"mode\":\"tacacs\",\"servers\":[\"192.0.2.9:49\"],\"secret\":\"s\",\"timeout_s\":1}");
	REQUIRE(aaacfg_load(aaa_path(r.a), &c, err, sizeof err) == 0);
	taaa_answer('Y', "192.0.2.9:49", "hello\tthere");
	struct tested t = {0};
	CHECK_INT(aaa_test(r.a, &c, "alice", "x", test_done, &t), 0);
	run_until(&r, &t.calls, 1, 20000);
	CHECK(t.reached && t.ok && !t.unusable);
	CHECK_STR(t.server, "192.0.2.9:49");
	CHECK_STR(t.message, "hello there");
	CHECK_STR(taaa_asked(), "tacacs||s|||1|2000|1|192.0.2.9:49|alice|x|");
	taaa_hold(true);
	memset(&t, 0, sizeof t);
	long at = ms_now();
	CHECK_INT(aaa_test(r.a, &c, "alice", "x", test_done, &t), 0);
	run_until(&r, &t.calls, 1, 20000);
	long took = ms_now() - at;
	CHECK(took >= 2000 + AAA_SLACK_MS && took < 20000);
	CHECK(t.calls == 1 && !t.reached && !t.ok);
	CHECK_STR(t.message, "no answer in time");
	CHECK_INT(aaa_busy(r.a, AAA_WEB), 0);
	down(&r);
}

struct jobbed {
	int calls, rc;
	char *text;
	size_t len;
};

static void job_done(void *arg, int rc, const char *text, size_t len)
{
	struct jobbed *j = arg;
	j->calls++;
	j->rc = rc;
	j->text = strdup(text);
	j->len = len;
}

/* The certificate jobs: '+' and '-'; a large input goes through while the helper is slow to
 * read; what is neither, and a bad end, is a failure. */
TEST(jobs)
{
	struct rig r;
	REQUIRE(up(&r) == 0);
	char *big = malloc(300000);
	memset(big, 'c', 300000);
	struct aaa_field f[] = {{big, 300000}, {"key", 3}, {"", 0}};
	struct jobbed j = {0};
	taaa_raw("+{\"a\":1}", 8);
	CHECK_INT(aaa_job(r.a, "cert", f, 3, job_done, &j), 0);
	run_until(&r, &j.calls, 1, 20000);
	CHECK_INT(j.rc, 0);
	CHECK_STR(j.text, "{\"a\":1}");
	size_t n = 0;
	char *in = slurp(path_in(taaa_dir, "asked"), &n);
	CHECK_INT(n, 300000 + 3 + 12);
	CHECK(in != NULL && memcmp(in, "\0\4\x93\xe0" "cc", 6) == 0 &&
	      memcmp(in + 300004, "\0\0\0\3key\0\0\0\0", 11) == 0);
	free(in);
	free(j.text);
	taaa_raw("-no certificate", 15);
	j = (struct jobbed){0};
	CHECK_INT(aaa_job(r.a, "ca", f + 1, 1, job_done, &j), 0);
	run_until(&r, &j.calls, 1, 20000);
	CHECK_INT(j.rc, 1);
	CHECK_STR(j.text, "no certificate");
	free(j.text);
	const char *bad[] = {"", "?x"};
	for (int i = 0; i < 2; i++) {
		taaa_raw(bad[i], strlen(bad[i]));
		j = (struct jobbed){0};
		CHECK_INT(aaa_job(r.a, "info", NULL, 0, job_done, &j), 0);
		run_until(&r, &j.calls, 1, 20000);
		CHECK_INT(j.rc, -1);
		free(j.text);
	}
	free(big);
	down(&r);
}
