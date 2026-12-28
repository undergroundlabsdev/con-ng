/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_mship: the Mothership tab's API against Go's (fixtures/web/mothership.txt, made by
 * tools/opengear/fixture-gen/web), with a script in con-uplink's place.
 */
#include "t.h"

#include <pthread.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"
#include "tpush.h"
#include "pushkeep.h"
#include "mpolicy.h"
#include "msetting.h"
#include "msockd.h"
#include "saver.h"
#include "session.h"
#include "uprun.h"

/* As the generator's uplinkScript. */
static const char script[] =
	"#!/bin/sh\n"
	"code=; read -r code\n"
	"case \"$5\" in\n"
	"quiet) exit 3 ;;\n"
	"much) while [ $((n += 1)) -le 300 ]; do echo \"a line of 16 byte\"; done; exit 1 ;;\n"
	"fail) echo \"con-uplink: mothership: the code is not valid\" >&2; exit 1 ;;\n"
	"slow) sleep 30 ;;\n"
	"esac\n"
	"echo \"con-uplink: $* [$code]\"\n";

static char uplink[2300], status[2300];
static struct uprun runner;

/* The runner itself: the child of the process that keeps it. */
static pid_t runner_of(pid_t keeper)
{
	char cmd[60];
	snprintf(cmd, sizeof cmd, "pgrep -P %d", (int)keeper);
	FILE *f = popen(cmd, "r");
	int pid = 0;
	if (f != NULL) {
		if (fscanf(f, "%d", &pid) != 1)
			pid = 0;
		pclose(f);
	}
	return pid;
}

static int up(struct tapi *r)
{
	if (tapi_up(r) != 0)
		return -1;
	snprintf(uplink, sizeof uplink, "%s/uplink", r->dir);
	snprintf(status, sizeof status, "%s/uplink.json", r->dir);
	put(uplink, script, sizeof script - 1, 0700);
	unsetenv("LD_PRELOAD"); /* under qemu it is an ARM object, which this machine's sh complains of */
	chmod(uplink, 0700);
	r->ctx.uplink = uplink;
	r->ctx.uplink_status = status;
	r->ctx.uprun = &runner;
	char err[200] = "";
	if (uprun_start(&runner, NULL, err, sizeof err) != 0)
		fprintf(stderr, "uprun_start: %s\n", err);
	return runner.fd >= 0 ? 0 : -1;
}

static void down(struct tapi *r)
{
	tapi_down(r);
	uprun_stop(&runner);
}

static int nothing_write(void *arg, char *err, size_t errlen)
{
	(void)arg;
	(void)err;
	(void)errlen;
	return 0;
}

static void nothing_done(void *arg, int rc, const char *err)
{
	(void)arg;
	(void)rc;
	(void)err;
}

TEST(as_go)
{
	static struct tapi r;
	REQUIRE(up(&r) == 0);
	int asks;
	tapi_replay(&r, "mothership.txt", &asks);
	CHECK(asks > 50);
	down(&r);
}

/* The same on a unit with USB consoles: a join asks, the page does while nobody has said, and the switch. */
TEST(usb_as_go)
{
	static struct tapi r;
	static struct resp p;
	char joined[2300];
	int asks;
	REQUIRE(up(&r) == 0);
	r.ctx.offers = TAPI_OFFERS " usb-consoles";
	tapi_replay(&r, "mothership-usb.txt", &asks);
	CHECK(asks > 15);
	/* on is for the mothership there is, and a join says it after its record */
	snprintf(joined, sizeof joined, "%s/" MSOCK_JOINED, r.dir);
	unlink(joined);
	r.ctx.joined = joined;
	tapi_ask(&r, "PUT", "/api/mothership/usb", "admin", "ok", "{\"on\":true}", &p);
	CHECK(p.status != 200);
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok",
		 "{\"address\":\"m\",\"name\":\"u\",\"code\":\"A\",\"fingerprint\":\"0\",\"internet\":true,\"usb\":true}", &p);
	CHECK_INT(p.status, 200);
	char *log = slurp(path_in(r.dir, "audit.log"), NULL);
	CHECK(log != NULL && strstr(log, "joined mothership m as u, over the Internet, its USB consoles shown there\n") != NULL);
	free(log);
	tapi_ask(&r, "GET", "/api/mothership/policy", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"switches\":{\"restart\":false,\"usb\":true}") != NULL && strstr(tapi_body(&p), "usb_ask") == NULL);
	tapi_ask(&r, "PUT", "/api/mothership/usb", "admin", "ok", "{\"on\":false}", &p);
	CHECK(p.status == 200 && strstr(tapi_body(&p), "\"usb\":false}") != NULL);
	unlink(path_in(r.dir, msettings[MSET_USB].file)); /* joined before there was a question */
	tapi_ask(&r, "GET", "/api/mothership/policy", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), ",\"usb_ask\":true}") != NULL);
	down(&r);
}

/* One at a time; one that does not finish is killed; one that runs at the end too. */
TEST(slow)
{
	static struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	static const char slow[] = "{\"address\":\"m\",\"name\":\"slow\",\"code\":\"A\",\"fingerprint\":\"0\"}";
	r.ctx.uplink_ms = 300;
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", slow, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"con-uplink did not finish within a minute\"}\n");
	CHECK(r.ctx.mship_job == NULL);
	r.ctx.uplink_ms = 0;
	struct cli c;
	cli_open(&r.w, &c);
	struct buf q = {0};
	buf_addf(&q, "POST /api/mothership/join HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
		     TAPI_ORIGIN "Content-Length: %zu\r\n\r\n%s", tapi_login(&r, "admin"), strlen(slow), slow);
	cli_send(&c, q.p, q.len);
	for (int i = 0; i < 500 && r.ctx.mship_job == NULL; i++)
		cli_pump(&r.w, &c);
	REQUIRE(r.ctx.mship_job != NULL);
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 409);
	CHECK_STR(tapi_body(&p), "{\"error\":\"a join or a leave is under way\"}\n");
	cli_close(&c);
	buf_free(&q);
	down(&r);
}

TEST(no_program)
{
	static struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	r.ctx.uplink = "/none/con-uplink";
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"fork/exec /none/con-uplink: no such file or directory\"}\n");
	down(&r);
}

/* The enrolment is looked for in con-uplink's own directory, and its status is a stranger's
 * file: a link to one of the service's is not followed, nor a pipe waited for. */
TEST(con_uplinks_files)
{
	static struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	char d[2300], f[2400], secret[2400];
	snprintf(d, sizeof d, "%s/up", r.dir);
	mkdir(d, 0700);
	r.ctx.uplink_dir = d;
	snprintf(f, sizeof f, "%s/mothership.json", r.dir);
	put(f, "{}", 2, 0600);
	unlink(status);
	tapi_ask(&r, "GET", "/api/mothership", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"configured\":false}\n"); /* the service's own directory does not count */
	snprintf(f, sizeof f, "%s/mothership.json", d);
	put(f, "{}", 2, 0600);
	tapi_ask(&r, "GET", "/api/mothership", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"configured\":false,\"enrolled\":true}\n");
	snprintf(secret, sizeof secret, "%s/secret.json", r.dir);
	put(secret, "{\"configured\":true,\"name\":\"the secret\"}", 39, 0600);
	for (int i = 0; i < 3; i++) {
		unlink(status);
		CHECK_INT(i == 0 ? symlink(secret, status) : i == 1 ? link(secret, status) : mkfifo(status, 0600), 0);
		tapi_ask(&r, "GET", "/api/mothership", "admin", NULL, NULL, &p);
		CHECK_INT(p.status, 500);
		CHECK(strstr(tapi_body(&p), "the secret") == NULL);
	}
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "/up leave") != NULL);
	down(&r);
}

/* The process that runs con-uplink is of an account that may be taken over: killed, stopped
 * or silent, it costs the join, not the service. */
TEST(the_runner_gone)
{
	static struct tapi r;
	static struct resp p;
	static const char slow[] = "{\"address\":\"m\",\"name\":\"slow\",\"code\":\"A\",\"fingerprint\":\"0\"}";
	REQUIRE(up(&r) == 0);
	r.ctx.uplink_ms = 300;
	pid_t it = runner_of(runner.pid);
	REQUIRE(it > 1);
	kill(it, SIGSTOP);
	int64_t t0 = loop_now_ms(r.l);
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", slow, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"con-uplink did not finish within a minute\"}\n");
	CHECK(loop_now_ms(r.l) - t0 < 5000);
	kill(runner.pid, SIGKILL); /* and nothing starts it again */
	kill(it, SIGKILL);
	r.ctx.uplink_ms = 0;
	for (int i = 0; i < 2; i++) {
		tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
		CHECK_INT(p.status, 400);
		CHECK(strstr(tapi_body(&p), "{\"error\":\"fork/exec ") != NULL);
		CHECK(r.ctx.mship_job == NULL);
	}
	r.ctx.uprun = NULL;
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	down(&r);
}

/* A run whose answer came late is not the next one's. */
TEST(answers_are_not_mixed_up)
{
	char err[200], path[2300];
	int io[2], e = -1, st = -1, k = 0;
	REQUIRE(uprun_start(&runner, NULL, err, sizeof err) == 0);
	REQUIRE(pipe(io) == 0);
	snprintf(path, sizeof path, "%s/no such program", t_tmpdir());
	CHECK_INT(uprun_run(&runner, (const char *const[]){path, NULL}, io[0], io[1], 1), 0);
	CHECK_INT(uprun_run(&runner, (const char *const[]){"/bin/sh", "-c", "exit 7", NULL}, io[0], io[1], 2), 0);
	for (int i = 0; i < 400 && (k = uprun_ended(&runner, 2, &e, &st)) == 0; i++)
		usleep(10000);
	CHECK_INT(k, 1);
	CHECK_INT(e, 0);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 7);
	close(io[0]);
	close(io[1]);
	uprun_stop(&runner);
	CHECK_INT(runner.fd, -1);
}

/* The runner killed: there is another, for a run that waits too. */
TEST(runner_comes_again)
{
	char err[200], b[10] = "";
	int io[2], e = -1, st = -1, k = 0;
	REQUIRE(uprun_start(&runner, NULL, err, sizeof err) == 0);
	REQUIRE(pipe(io) == 0);
	pid_t was = runner_of(runner.pid);
	REQUIRE(was > 1);
	kill(was, SIGKILL);
	usleep(100000);
	CHECK_INT(uprun_run(&runner, (const char *const[]){"/bin/echo", "hello", NULL}, io[0], io[1], 1), 0);
	for (int i = 0; i < 400 && (k = uprun_ended(&runner, 1, &e, &st)) == 0; i++)
		usleep(10000);
	CHECK_INT(k, 1);
	CHECK_INT(e, 0);
	CHECK_INT(st, 0);
	CHECK(read(io[0], b, 6) == 6 && strcmp(b, "hello\n") == 0);
	pid_t now = runner_of(runner.pid);
	CHECK(now > 1 && now != was);
	close(io[0]);
	close(io[1]);
	uprun_stop(&runner);
}

static void *kills(void *arg)
{
	(void)arg;
	usleep(700000);
	pid_t pid = runner_of(runner.pid);
	if (pid > 1)
		kill(pid, SIGKILL);
	return NULL;
}

/* A join lost with the runner is said, and what to do; the next one is run. */
TEST(run_lost_with_the_runner)
{
	static struct tapi r;
	static struct resp p;
	static const char gone[] = "#!/bin/sh\nexec sleep 1\n"; /* (alone, it ends soon) */
	static const char join[] = "{\"address\":\"m\",\"name\":\"n\",\"code\":\"A\",\"fingerprint\":\"0\"}";
	REQUIRE(up(&r) == 0);
	put(uplink, gone, sizeof gone - 1, 0700);
	pthread_t t;
	REQUIRE(pthread_create(&t, NULL, kills, NULL) == 0);
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", join, &p);
	pthread_join(t, NULL);
	CHECK_INT(p.status, 400);
	CHECK(strstr(tapi_body(&p), "con-mothership on the unit") != NULL);
	put(uplink, script, sizeof script - 1, 0700);
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", join, &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

/* A join and a leave where root does its part: the service's own record says whether the unit
 * has joined, whatever con-uplink's account puts into its directory. */
TEST(leave_is_roots)
{
	static struct tapi r;
	static struct resp p;
	static const char join[] = "{\"address\":\"m\",\"name\":\"n\",\"code\":\"A\",\"fingerprint\":\"0\"}";
	static const char no[] = "{\"address\":\"fail\",\"name\":\"fail\",\"code\":\"A\",\"fingerprint\":\"0\"}";
	REQUIRE(up(&r) == 0);
	char mark[2300], on[2300], theirs[2300], failed[2400], held[2300], cmd[9600];
	snprintf(mark, sizeof mark, "%s/leaving", r.dir);
	snprintf(failed, sizeof failed, "%s.failed", mark);
	snprintf(on, sizeof on, "%s/mothership-joined", r.dir);
	snprintf(held, sizeof held, "%s/uplink.held", r.dir);
	snprintf(theirs, sizeof theirs, "%s/mothership.json", r.dir);
	r.ctx.leaving = mark;
	r.ctx.joined = on;
	r.ctx.link_held = held;
	put(theirs, "{}", 2, 0600); /* theirs to make */
	tapi_ask(&r, "GET", "/api/mothership", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"configured\":false}\n");
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"this unit has not joined a mothership\"}\n");
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", no, &p);
	CHECK(access(on, F_OK) != 0);
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", join, &p);
	CHECK_INT(p.status, 200);
	CHECK(access(on, F_OK) == 0);
	put(held, "it \"filled\" its directory\n", 26, 0644);
	tapi_ask(&r, "GET", "/api/mothership", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"configured\":false,\"enrolled\":true,\"held\":\"it \\\"filled\\\" its directory\"}\n");
	unlink(held);
	/* root's part, a moment later; the runner is stopped: nothing is asked of it */
	kill(runner.pid, SIGSTOP);
	put(failed, "old", 3, 0600);
	snprintf(cmd, sizeof cmd, "(while ! [ -e '%s' ]; do sleep 0.05; done; sleep 0.3; [ -e '%s' ] || rm '%s') &", mark, on, mark);
	CHECK_INT(system(cmd), 0);
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "{\"message\":\"left mothership: its address, CA, this unit's key and certificate removed\"}\n");
	CHECK(access(mark, F_OK) != 0 && access(on, F_OK) != 0);
	/* root could not remove all: said */
	put(on, "", 0, 0600);
	snprintf(cmd, sizeof cmd, "(while ! [ -e '%s' ]; do sleep 0.05; done; echo 'some files stay' > '%s'; rm '%s') &", mark, failed, mark);
	CHECK_INT(system(cmd), 0);
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK(strstr(tapi_body(&p), "no access any more. But not all was removed here (some files stay)") != NULL);
	/* root does not come: said, the mark stays (nothing is served), and no join meanwhile */
	put(on, "", 0, 0600);
	r.ctx.uplink_ms = 300;
	tapi_ask(&r, "POST", "/api/mothership/leave", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 400);
	CHECK(strstr(tapi_body(&p), "no access any more") != NULL);
	CHECK(access(mark, F_OK) == 0 && access(on, F_OK) != 0 && r.ctx.mship_job == NULL);
	tapi_ask(&r, "GET", "/api/mothership", "admin", NULL, NULL, &p);
	CHECK_STR(tapi_body(&p), "{\"configured\":false}\n");
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", join, &p);
	CHECK_INT(p.status, 409);
	/* a join that cannot be recorded is none */
	unlink(mark);
	kill(runner.pid, SIGCONT);
	r.ctx.uplink_ms = 0;
	r.ctx.joined = "/none such/joined";
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok", join, &p);
	CHECK_INT(p.status, 400);
	CHECK(strstr(tapi_body(&p), "could not be kept here") != NULL);
	down(&r);
}

/* The settings' flash is full: "none" is in force at once, and said not to be saved. */
TEST(a_policy_that_cannot_be_saved)
{
	static struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	char held[2300], full[2300];
	const char *was = r.ctx.state_dir;
	snprintf(held, sizeof held, "%s/%s", r.dir, MPOLICY_HELD);
	snprintf(full, sizeof full, "%s/none such", r.dir);
	r.ctx.policy_held = held;
	r.ctx.state_dir = full;
	static const char none[] = "{\"ports\":\"none\"}";
	tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", none, &p);
	CHECK_INT(p.status, 500);
	CHECK(strstr(tapi_body(&p), "NOT SAVED") != NULL && strstr(tapi_body(&p), "in force now") != NULL);
	tapi_ask(&r, "GET", "/api/mothership/policy", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"unsaved\":\"") != NULL && strstr(tapi_body(&p), "\"effective\":{\"ports\":\"none\"") != NULL);
	r.ctx.state_dir = was;
	tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", none, &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "unsaved") == NULL && access(held, F_OK) != 0);
	down(&r);
}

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

/* The switch for people from mothership (Go's TestMothershipUsersAPI). */
TEST(people_from_mothership)
{
	static struct tapi r;
	static struct resp p;
	char ca[2300], run[2300], joined[2300], body[300], print[PUSHSW_PRINT], der[200];
	const char *const path = "/api/mothership/users";
	REQUIRE(up(&r) == 0);
	setenv("CON_NG_RUN", r.dir, 1); /* no master key */
	tapi_ask(&r, "PUT", path, "admin", "ok", "{\"level\":\"ordinary\"}", &p);
	CHECK_INT(p.status, 409);
	tapi_ask(&r, "GET", "/api/mothership/policy", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"users\"") == NULL);
	snprintf(ca, sizeof ca, "%s/" PUSHSW_CA, r.dir);
	snprintf(run, sizeof run, "%s/pushed.json", r.dir);
	snprintf(joined, sizeof joined, "%s/" MSOCK_JOINED, r.dir);
	const struct pushkeep_cfg kc = {.state = r.dir, .run = run, .helper = tpush_self(), .ca = ca, .l = r.l, .store = &r.st,
					.most = push_most, .record = push_say, .alert = push_alert, .every_ms = 1, .look_ms = 20};
	struct pushkeep *k = r.ctx.pushed = pushkeep_new(&kc);
	REQUIRE(k != NULL);
#define PUT(json, code, want)                                                                                  \
	do {                                                                                                   \
		tapi_ask(&r, "PUT", path, "admin", "ok", json, &p);                                            \
		CHECK_INT(p.status, code);                                                                     \
		if (!CHECK(strstr(tapi_body(&p), want) != NULL))                                               \
			fprintf(stderr, "%s: %s\n", json, tapi_body(&p));                                      \
	} while (0)
	unlink(joined);
	PUT("{\"level\":\"ordinary\"}", 409, "has not joined");
	put(joined, "joined\n", 7, 0600);
	memset(der, 0x30, sizeof der);
	put(ca, der, sizeof der, 0644);
	pushsw_ca_print((unsigned char *)der, sizeof der, print);
	for (int i = 0; i < 20; i++)
		loop_once(r.l, 10); /* the keeper looks */
	tapi_ask(&r, "GET", "/api/mothership/policy", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), print) != NULL && strstr(tapi_body(&p), "\"level\":\"off\"") != NULL);
	PUT("{\"level\":\"ordinary\"}", 409, "fingerprint");
	PUT("{\"level\":\"ordinary\",\"fingerprint\":\"0000\"}", 409, "fingerprint");
	PUT("{\"level\":\"everybody\"}", 409, "say off");
	snprintf(body, sizeof body, "{\"level\":\"ordinary\",\"fingerprint\":\"%s\"}", print);
	PUT(body, 200, "\"level\":\"ordinary\"");
	CHECK(strstr(tapi_body(&p), "seed") == NULL);
	PUT("{\"level\":\"administrators\"}", 200, "\"level\":\"administrators\"");
	tapi_ask(&r, "PUT", path, "bob", "ok", "{\"level\":\"off\"}", &p);
	CHECK_INT(p.status, 403);
	CHECK(access(path_in(r.dir, PUSHSW_FILE), F_OK) == 0);
	PUT("{\"level\":\"off\"}", 200, "\"level\":\"off\"");
	CHECK(access(path_in(r.dir, PUSHSW_FILE), F_OK) != 0);
	char *log = tapi_audit_text(&r);
	CHECK(strstr(log, "people from mothership may log in: administrators\n") != NULL && strstr(log, "everybody") == NULL);
	free(log);
	/* a join turns it off */
	PUT(body, 200, "\"level\":\"ordinary\"");
	r.ctx.joined = joined;
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok",
		 "{\"address\":\"m\",\"name\":\"u\",\"code\":\"A\",\"fingerprint\":\"0\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK(access(path_in(r.dir, PUSHSW_FILE), F_OK) != 0);
#undef PUT
	r.ctx.pushed = NULL;
	pushkeep_free(k);
	down(&r);
}

/* The settings beside the policy: the same, for systems and the switch; the page's own words. */
TEST(settings_that_cannot_be_saved)
{
	static struct tapi r;
	static struct resp p;
	char full[2300], joined[2300];
	REQUIRE(up(&r) == 0);
	const char *was = r.ctx.state_dir;
	const struct msetting_at at = {.dir = r.dir, .held = r.dir};
	snprintf(full, sizeof full, "%s/none such", r.dir);
	snprintf(joined, sizeof joined, "%s/mothership-joined", r.dir);
	r.ctx.held_dir = r.dir;
	put(joined, "joined\n", 7, 0600);
	tapi_ask(&r, "PUT", "/api/mothership/restart", "admin", "ok", "{\"on\":true}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "\"switches\":{\"restart\":true}") != NULL);
	tapi_ask(&r, "PUT", "/api/mothership/systems", "admin", "ok", "{\"systems\":\"use\"}", &p);
	CHECK_INT(p.status, 200);
	char *audit = tapi_audit_text(&r);
	CHECK(strstr(audit, " mothership may restart this unit: on\n") != NULL && strstr(audit, " mothership policy: systems use\n") != NULL);
	free(audit);
	r.ctx.state_dir = full;
	tapi_ask(&r, "PUT", "/api/mothership/systems", "admin", "ok", "{\"systems\":\"none\"}", &p);
	CHECK_INT(p.status, 500);
	r.ctx.state_dir = was;
	/* (held for what the file says is more) */
	struct msetting_held h;
	msetting_hold(&at, MSET_SYSTEMS, "none", &h);
	tapi_ask(&r, "GET", "/api/mothership/policy", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"systems\":\"none\",\"systems_effective\":\"none\",\"take-updates\":\"off\",\"unsaved\":\"") != NULL);
	tapi_ask(&r, "PUT", "/api/mothership/systems", "admin", "ok", "{\"systems\":\"none\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "unsaved") == NULL && !msetting_waits(&at));
	/* with no place left among the saves, the switch goes off all the same */
	static struct saver_job j[SAVER_MAX];
	saver_lock(r.ctx.saver);
	for (int i = 0; i < SAVER_MAX; i++) {
		j[i] = (struct saver_job){.write = nothing_write, .done = nothing_done};
		saver_put(r.ctx.saver, &j[i]);
	}
	tapi_ask(&r, "PUT", "/api/mothership/restart", "admin", "ok", "{\"on\":false}", &p);
	CHECK_INT(p.status, 429);
	CHECK(strstr(tapi_body(&p), "in force now") != NULL && !msetting_on(&at, MSET_RESTART) && !r.ctx.policy_saving);
	saver_unlock(r.ctx.saver, false);
	saver_drain(r.ctx.saver);
	CHECK_INT(msetting_retry(&at, NULL, 0), 1);
	/* a join begins with it off, whatever was there */
	tapi_ask(&r, "PUT", "/api/mothership/restart", "admin", "ok", "{\"on\":true}", &p);
	CHECK(msetting_on(&at, MSET_RESTART));
	r.ctx.joined = joined;
	tapi_ask(&r, "POST", "/api/mothership/join", "admin", "ok",
		 "{\"address\":\"m\",\"name\":\"u\",\"code\":\"A\",\"fingerprint\":\"0\"}", &p);
	CHECK_INT(p.status, 200);
	CHECK(!msetting_on(&at, MSET_RESTART) && access(path_in(r.dir, "mothership-restart.json"), F_OK) != 0);
	down(&r);
}

/* While the flash stands still: what a policy lowers is in force at once, a second one is not
 * taken, and one whose session has ended by then leaves everything as it was. */
TEST(a_policy_that_waits)
{
	static struct tapi r;
	static struct resp p;
	REQUIRE(up(&r) == 0);
	char held[2300], file[2300];
	struct mpolicy now;
	snprintf(held, sizeof held, "%s/%s", r.dir, MPOLICY_HELD);
	snprintf(file, sizeof file, "%s/%s", r.dir, MPOLICY_FILE);
	r.ctx.policy_held = held;
	tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", "{\"ports\":\"manage\"}", &p);
	CHECK_INT(p.status, 200);
	for (int turn = 0; turn < 2; turn++) {
		struct buf q = {0};
		static const char body[] = "{\"ports\":\"watch\",\"admin\":\"on\"}";
		saver_lock(r.ctx.saver);
		/* (another save goes first: this one's begin, and its look at the session, come after it) */
		static const char other[] = "{\"ports\":\"none\"}";
		const char *token = tapi_login(&r, "admin");
		buf_addf(&q, "PUT /api/mothership/policy HTTP/1.1\r\nHost: " TAPI_HOST "\r\n" TAPI_ORIGIN "Cookie: " WEB_COOKIE "=%s\r\nContent-Length: %zu\r\n\r\n%s", token, sizeof body - 1, body);
		static struct saver_job first;
		if (turn == 1) {
			first = (struct saver_job){.write = nothing_write, .done = nothing_done};
			saver_put(r.ctx.saver, &first);
		}
		struct cli c;
		cli_open(&r.w, &c);
		cli_send(&c, q.p, q.len);
		for (int i = 0; i < 30; i++)
			loop_once(r.l, 2);
		CHECK(r.ctx.policy_saving);
		mpolicy_now(file, held, &now, NULL, 0);
		CHECK_STR(now.v[0], "watch");
		CHECK(strcmp(now.v[4], "on") != 0); /* what it raises is not yet */
		tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", other, &p);
		CHECK_INT(p.status, 409);
		if (turn == 1)
			sessions_end_user(r.ctx.sessions, "admin");
		saver_unlock(r.ctx.saver, false);
		CLI_UNTIL(&r.w, &c, c.eof);
		CHECK(strncmp(buf_str(&c.got), turn == 0 ? "HTTP/1.1 200" : "HTTP/1.1 401", 12) == 0);
		CHECK(!r.ctx.policy_saving && access(held, F_OK) != 0);
		mpolicy_now(file, held, &now, NULL, 0);
		CHECK_STR(now.v[0], turn == 0 ? "watch" : "manage");
		CHECK_STR(now.v[4], turn == 0 ? "on" : "");
		cli_close(&c);
		buf_free(&q);
		if (turn == 0)
			tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", "{\"ports\":\"manage\"}", &p);
	}
	down(&r);
}

/* With no place left among the saves, what a policy lowers is in force all the same. */
TEST(a_policy_when_all_is_busy)
{
	static struct tapi r;
	static struct resp p;
	static struct saver_job j[SAVER_MAX];
	REQUIRE(up(&r) == 0);
	char held[2300], file[2300];
	struct mpolicy now;
	snprintf(held, sizeof held, "%s/%s", r.dir, MPOLICY_HELD);
	snprintf(file, sizeof file, "%s/%s", r.dir, MPOLICY_FILE);
	r.ctx.policy_held = held;
	tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", "{\"ports\":\"use\"}", &p);
	CHECK_INT(p.status, 200);
	saver_lock(r.ctx.saver);
	for (int i = 0; i < SAVER_MAX; i++) {
		j[i] = (struct saver_job){.write = nothing_write, .done = nothing_done};
		saver_put(r.ctx.saver, &j[i]);
	}
	tapi_ask(&r, "PUT", "/api/mothership/policy", "admin", "ok", "{\"ports\":\"none\",\"admin\":\"on\"}", &p);
	CHECK_INT(p.status, 429);
	CHECK(strstr(tapi_body(&p), "NOT SAVED") != NULL && strstr(tapi_body(&p), "in force now") != NULL);
	CHECK(!r.ctx.policy_saving);
	mpolicy_now(file, held, &now, NULL, 0);
	CHECK_STR(now.v[0], "none");
	CHECK(strcmp(now.v[4], "on") != 0);
	saver_unlock(r.ctx.saver, false);
	saver_drain(r.ctx.saver);
	CHECK_INT(mpolicy_retry(file, held, NULL, 0), 1); /* the service's timer */
	mpolicy_load(file, &now, NULL, 0);
	CHECK_STR(now.v[0], "none");
	down(&r);
}

/* A join is answered, and shown, once its record is on the flash; the end of the service
 * waits for it. */
TEST(the_joins_record_waits)
{
	static struct tapi r;
	REQUIRE(up(&r) == 0);
	char on[2300];
	snprintf(on, sizeof on, "%s/mothership-joined", r.dir);
	r.ctx.joined = on;
	static const char join[] = "{\"address\":\"m\",\"name\":\"n\",\"code\":\"A\",\"fingerprint\":\"0\"}";
	struct buf q = {0};
	saver_lock(r.ctx.saver);
	buf_addf(&q, "POST /api/mothership/join HTTP/1.1\r\nHost: " TAPI_HOST "\r\n" TAPI_ORIGIN "Cookie: " WEB_COOKIE "=%s\r\nContent-Length: %zu\r\n\r\n%s", tapi_login(&r, "admin"), sizeof join - 1, join);
	struct cli c;
	cli_open(&r.w, &c);
	cli_send(&c, q.p, q.len);
	for (int i = 0; i < 1000 && saver_busy(r.ctx.saver) == 0; i++)
		loop_once(r.l, 5);
	CHECK_INT(saver_busy(r.ctx.saver), 1);
	CHECK(r.ctx.mship_job != NULL && access(on, F_OK) != 0);
	CHECK_INT(webd_held(&r.ctx, WEB_HOLD_JOB), 1);
	saver_unlock(r.ctx.saver, false);
	down(&r); /* the save in hand is finished first */
	CHECK(access(on, F_OK) == 0);
	cli_close(&c);
	buf_free(&q);
}

/* The runner has nothing of the service's: a pipe it writes to ends with it, though the
 * runner is stopped by its account. */
TEST(the_runner_holds_nothing)
{
	int out[2], other[2];
	char b[100], err[200], fd[64];
	REQUIRE(pipe(out) == 0 && pipe(other) == 0);
	fflush(NULL);
	pid_t pid = fork(); /* the service, its output a pipe */
	if (pid == 0) {
		struct uprun u;
		unsetenv("LD_PRELOAD"); /* as in up(): sh would complain of it into the pipe */
		dup2(out[1], 1);
		dup2(out[1], 2);
		dup2(other[1], 0);
		close(out[0]), close(out[1]), close(other[0]), close(other[1]);
		if (uprun_start(&u, NULL, err, sizeof err) != 0)
			_exit(1);
		pid_t it = runner_of(u.pid);
		kill(u.pid, SIGSTOP); /* (or it would wake the runner and end it) */
		kill(it, SIGSTOP);
		dprintf(1, "%d %d\n", (int)it, (int)u.pid);
		_exit(0); /* with no word to the runner */
	}
	close(out[1]);
	close(other[1]);
	ssize_t n = read(out[0], b, sizeof b - 1);
	REQUIRE(n > 0);
	b[n] = '\0';
	int runs[2] = {0}, st;
	REQUIRE(sscanf(b, "%d %d", runs, runs + 1) == 2 && runs[0] > 1 && runs[1] > 1);
	waitpid(pid, &st, 0);
	CHECK_INT(st, 0);
	struct pollfd p[2] = {{.fd = out[0], .events = POLLIN}, {.fd = other[0], .events = POLLIN}};
	poll(p, 1, 2000);
	poll(p + 1, 1, 2000);
	CHECK(p[0].revents & POLLHUP);
	CHECK(p[1].revents & POLLHUP);
	for (int i = 0; i < 128; i++) { /* of both: the socket between them, and /dev/null */
		char to[200];
		snprintf(fd, sizeof fd, "/proc/%d/fd/%d", runs[i / 64], i % 64);
		ssize_t k = readlink(fd, to, sizeof to - 1);
		to[k > 0 ? k : 0] = '\0';
		if (i % 64 < 3 && getuid() == 0)
			CHECK_STR(to, "/dev/null");
		else if (i % 64 > 3)
			CHECK_STR(to, "");
	}
	kill(runs[1], SIGKILL);
	kill(runs[0], SIGKILL);
	close(out[0]);
	close(other[0]);
}
