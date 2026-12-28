/* SPDX-License-Identifier: GPL-2.0-only */
/* run: what the links' own tests (the Go package's, test_uplink_rig.sh) do not reach: the
 * policy asked of the console service, and a unit out of memory for a timer. mothership is a
 * port that refuses. Linked with --wrap=loop_timer. */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gojson.h"
#include "run.h"
#include "unixsock.h"

static bool no_timers;
int64_t __real_loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg);
int64_t __wrap_loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg);
int64_t __wrap_loop_timer(struct loop *l, long ms, bool repeat, loop_timer_fn cb, void *arg)
{
	return no_timers ? -1 : __real_loop_timer(l, ms, repeat, cb, arg);
}

static char dir[300], sock[400], status[400];
static struct buf logs;
static const char *reply; /* the console service's answer to policy; NULL: it hangs up */
static int asked;

static void say(const char *line)
{
	buf_adds(&logs, line);
	buf_adds(&logs, "\n");
}

static int ports(void *arg)
{
	(void)arg;
	return 16;
}

static void copy(const char *from, const char *to)
{
	char f[100], p[600];
	size_t n;
	snprintf(f, sizeof f, "pki/%s.pem", from);
	char *b = slurp(fixture(f), &n);
	REQUIRE(b != NULL);
	snprintf(p, sizeof p, "%s/%s", dir, to);
	put(p, b, n, 0600);
	free(b);
}

static void put_text(const char *to, const char *text)
{
	char p[600];
	snprintf(p, sizeof p, "%s/%s", dir, to);
	put(p, text, strlen(text), 0600);
}

/* One request: read when it is there (con-uplink's side is on the same loop), answered. */
static void request(struct loop *l, int fd, short ev, void *arg)
{
	(void)ev, (void)arg;
	char b[512];
	ssize_t k = recv(fd, b, sizeof b - 1, MSG_DONTWAIT);
	b[k > 0 ? k : 0] = '\0';
	if (strstr(b, "\"op\":\"policy\"") != NULL) {
		asked++;
		if (reply != NULL)
			CHECK(send(fd, reply, strlen(reply), MSG_NOSIGNAL) > 0);
	}
	loop_del_fd(l, fd);
	close(fd);
}

static void served(struct loop *l, int fd, short ev, void *arg)
{
	(void)ev, (void)arg;
	int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
	if (c >= 0)
		CHECK_INT(loop_add_fd(l, c, POLLIN, request, NULL), 0);
}

static struct run *up(struct loop **l, int *lfd)
{
	char err[600] = "";
	snprintf(dir, sizeof dir, "/tmp/test_up_run.XXXXXX");
	CHECK(mkdtemp(dir) != NULL);
	snprintf(sock, sizeof sock, "%s/s", dir);
	snprintf(status, sizeof status, "%s/uplink.json", dir);
	copy("ca", "mothership-ca.pem");
	copy("unit-key", "mothership-key.pem");
	copy("unit", "mothership-cert.pem");
	put_text("mothership.json", "{\"address\":\"127.0.0.1:1\",\"name\":\"unit-7\"}\n");
	*l = loop_new(NULL);
	*lfd = unixsock_listen(sock, 0600, err, sizeof err);
	CHECK(*lfd >= 0 && loop_add_fd(*l, *lfd, POLLIN, served, NULL) == 0);
	const struct run_cfg c = {.dir = dir, .status = status, .socket = sock, .root = "/", .ports = ports, .log = say,
				  .poll_ms = 20, .backoff_min_ms = 50, .backoff_max_ms = 100};
	return run_new(*l, &c, err, sizeof err);
}

static void down(struct run *r, struct loop *l, int lfd)
{
	char c[400];
	run_free(r);
	loop_del_fd(l, lfd);
	unixsock_close(lfd, sock);
	loop_free(l);
	snprintf(c, sizeof c, "rm -rf %s", dir);
	CHECK_INT(system(c), 0);
	buf_free(&logs);
}

static bool said(const char *s)
{
	return logs.len > 0 && strstr(buf_str(&logs), s) != NULL;
}

static void until(struct loop *l, const char *s)
{
	for (int i = 0; i < 400 && !said(s); i++)
		loop_once(l, 10);
	if (!CHECK(said(s)))
		fprintf(stderr, "  not said: %s\n  %s\n", s, buf_str(&logs));
}

TEST(the_policy_is_the_services)
{
	struct loop *l;
	int lfd;
	reply = "{\"ok\":true,\"policy\":{\"ports\":\"watch\",\"shell\":\"\",\"updates\":\"\",\"restore\":\"\",\"admin\":\"\"}}\n";
	struct run *r = up(&l, &lfd);
	REQUIRE(r != NULL);
	put_text("mothership-policy.json", "{\"ports\":\"manage\"}"); /* a file here means nothing */
	until(l, "policy for mothership: ports watch, shell on, updates off, restore off, admin off\n");
	CHECK(!said("ports use") && !said("ports manage") && !said("ports none"));
	until(l, "refused"); /* the link is tried after that */
	CHECK(strstr(buf_str(&logs), "policy for mothership") < strstr(buf_str(&logs), "refused"));
	reply = "{\"ok\":true,\"error\":\"x.json: bad\",\"policy\":{\"ports\":\"none\",\"shell\":\"off\",\"updates\":\"off\",\"restore\":\"off\",\"admin\":\"off\"}}\n";
	until(l, "the policy for mothership cannot be read (x.json: bad): nothing is allowed until it is set again\n");
	until(l, "policy for mothership: ports none, shell off, updates off, restore off, admin off: sent to mothership\n");
	/* the setting systems: its change, a file that cannot be read, a value no version knows */
	reply = "{\"ok\":true,\"policy\":{\"ports\":\"none\"},\"systems_set\":\"use\",\"restart\":true}\n";
	until(l, "setting systems for mothership: use: sent to the motherships that know systems\n");
	reply = "{\"ok\":true,\"policy\":{\"ports\":\"none\"},\"systems_set\":\"none\",\"systems_error\":\"y.json: bad\"}\n";
	until(l, "the setting systems for mothership cannot be read (y.json: bad): no system is offered until it is set again\n");
	until(l, "setting systems for mothership: none: sent");
	reply = "{\"ok\":true,\"policy\":{\"ports\":\"use\"},\"systems_set\":\"all\"}\n"; /* not an answer: nothing changes */
	asked = 0;
	for (int k = 0; k < 400 && asked < 3; k++)
		loop_once(l, 10);
	CHECK(!said("ports use"));
	reply = "{\"ok\":true,\"policy\":{\"ports\":\"none\",\"shell\":\"off\",\"updates\":\"off\",\"restore\":\"off\",\"admin\":\"off\"}}\n";
	asked = 0;
	for (int k = 0; k < 400 && asked < 3; k++)
		loop_once(l, 10);
	/* no answer, or not one: what was told stays, the service decides anyway */
	size_t was = logs.len;
	static const char *const bad[] = {NULL, "{\"ok\":true}\n", "{\"ok\":true,\"policy\":{\"ports\":\"all\"}}\n", "junk\n"};
	for (int i = 0; i < 4; i++) {
		reply = bad[i];
		asked = 0;
		for (int k = 0; k < 400 && asked < 3; k++)
			loop_once(l, 10);
		CHECK(asked >= 3);
	}
	CHECK(strstr(buf_str(&logs) + was, "policy for mothership: ports") == NULL);
	down(r, l, lfd);
}

/* Without the service the link is made all the same, telling that nothing is allowed. */
TEST(no_service)
{
	struct loop *l;
	int lfd;
	reply = NULL;
	struct run *r = up(&l, &lfd);
	REQUIRE(r != NULL);
	until(l, "policy for mothership: ports none, shell off");
	until(l, "refused");
	down(r, l, lfd);
}

/* A link whose timer cannot be made would be dead for good: the program ends instead, and is
 * started again. */
TEST(no_memory_for_a_timer)
{
	struct loop *l;
	int lfd;
	char err[300] = "";
	reply = NULL;
	struct run *r = up(&l, &lfd);
	REQUIRE(r != NULL);
	until(l, "refused");
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		no_timers = true;
		for (int i = 0; i < 300; i++)
			loop_once(l, 10);
		_exit(0);
	}
	int st = -1;
	CHECK(waitpid(pid, &st, 0) == pid);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 1);
	no_timers = true;
	const struct run_cfg c = {.dir = dir, .status = status, .socket = sock, .root = "/", .ports = ports, .log = say};
	struct run *none = run_new(l, &c, err, sizeof err);
	CHECK(none == NULL);
	CHECK_STR(err, "cannot allocate memory");
	no_timers = false;
	if (none != NULL)
		run_free(none);
	down(r, l, lfd);
}
