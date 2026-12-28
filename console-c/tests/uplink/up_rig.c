/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * up_rig: con-uplink's links (run.c) as the Go tests of the link want them, run by them in
 * place of the Go con-uplink (console/internal/mship/uplink/crig_test.go): the waits a
 * thousandth of their length, a clock moved by an offset, every refusal logged, the log on
 * standard output. Not installed.
 *
 *   up_rig DIR STATUS SOCKET OFFSET-SECONDS STALL-MS all|sparing ASKS ASK-MS
 *
 * UP_RIG_COPIES, if set, is con-usb's directory (run.h's copies).
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "enrol.h"
#include "gojson.h"
#include "mpolicy.h"
#include "msetting.h"
#include "refusal.h"
#include "run.h"
#include "svc.h"
#include "unitinfo.h"
#include "unixsock.h"

static long offset;
static struct loop *loop;
static bool sparing; /* refusals logged as in production, not every one */
static volatile sig_atomic_t stopping;

/* linked with --wrap for these */
time_t __real_time(time_t *t);
time_t __wrap_time(time_t *t);
bool __real_refusal_let(struct refusal *r, int64_t now_ms, char *more, size_t morelen);
bool __wrap_refusal_let(struct refusal *r, int64_t now_ms, char *more, size_t morelen);
void __wrap_unit_info(const char *root, int ports, struct unit *u);
void __wrap_unit_health(const char *root, struct health *h);

time_t __wrap_time(time_t *t)
{
	time_t now = __real_time(NULL) + offset;
	if (t != NULL)
		*t = now;
	return now;
}

bool __wrap_refusal_let(struct refusal *r, int64_t now_ms, char *more, size_t morelen)
{
	if (sparing)
		return __real_refusal_let(r, now_ms, more, morelen);
	more[0] = '\0';
	return true;
}

void __wrap_unit_info(const char *root, int ports, struct unit *u)
{
	(void)root;
	memset(u, 0, sizeof *u);
	strcpy(u->model, "SLC16");
	strcpy(u->version, "test");
	strcpy(u->boot_id, "boot-1");
	strcpy(u->name, "unit-1");
	u->ports = ports;
}

void __wrap_unit_health(const char *root, struct health *h)
{
	(void)root;
	memset(h, 0, sizeof *h);
	h->uptime = 1;
	h->mem_kb = 1234;
}

/* The tests' console service is Go's, which does not know "policy" (its con-uplink reads the
 * file, which the tests write in dir): that request goes to a socket of the rig's own, but
 * with UP_RIG_ASKS. */
struct svc *__real_svc_ask(struct loop *l, const char *path, struct buf *req, long ms, svc_fn fn, void *arg);
struct svc *__wrap_svc_ask(struct loop *l, const char *path, struct buf *req, long ms, svc_fn fn, void *arg);
static char policy_sock[120], policy_file[4096];
static const char *state;

/* Go's file of the switch says on (whom it is for is the console service's to look at). */
static bool switch_on(const char *key)
{
	char p[4200], b[300] = "", want[40];
	snprintf(p, sizeof p, "%s/mothership-%s.json", state, key);
	snprintf(want, sizeof want, "\"%s\":true", key);
	FILE *f = fopen(p, "r");
	if (f != NULL) {
		b[fread(b, 1, sizeof b - 1, f)] = '\0';
		fclose(f);
	}
	return strstr(b, want) != NULL;
}

struct svc *__wrap_svc_ask(struct loop *l, const char *path, struct buf *req, long ms, svc_fn fn, void *arg)
{
	bool policy = getenv("UP_RIG_ASKS") == NULL && req->len > 0 && memmem(req->p, req->len, "\"op\":\"policy\"", 13) != NULL;
	return __real_svc_ask(l, policy ? policy_sock : path, req, ms, fn, arg);
}

/* The request is read before the end: closed with it unread, the answer could be lost. */
static void policy_asked(struct loop *l, int fd, short ev, void *arg)
{
	(void)ev, (void)arg;
	char b[4096];
	if (recv(fd, b, sizeof b, MSG_DONTWAIT) > 0)
		return;
	loop_del_fd(l, fd);
	close(fd);
}

static void on_policy(struct loop *l, int fd, short ev, void *arg)
{
	(void)l, (void)ev, (void)arg;
	int c = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
	struct mpolicy p;
	struct buf b = {0};
	char err[1000];
	int rc = mpolicy_load(policy_file, &p, err, sizeof err);
	buf_adds(&b, "{\"ok\":true");
	if (rc != 0) {
		buf_adds(&b, ",\"error\":");
		gj_quote(&b, err, strlen(err));
	}
	buf_adds(&b, ",\"policy\":");
	mpolicy_json(&b, &p, false);
	char v[MSET_VALUE];
	if (msetting_file(state, MSET_SYSTEMS, v, err, sizeof err) < 0) {
		buf_adds(&b, ",\"systems_error\":");
		gj_quote(&b, err, strlen(err));
	}
	if (v[0] != '\0')
		buf_addf(&b, ",\"systems_set\":\"%s\"", v);
	if (switch_on("restart"))
		buf_adds(&b, ",\"restart\":true");
	buf_adds(&b, switch_on("usb") ? ",\"usb\":true}\n" : "}\n");
	puts("wait poll 10"); /* a look at the files */
	fflush(stdout);
	loop_add_fd(l, c, POLLIN, policy_asked, NULL);
	if (send(c, b.p, b.len, MSG_NOSIGNAL) < 0)
		perror("up_rig: policy");
	buf_free(&b);
}

/* The tests' clock moves time itself; the steady clock, by which a renewal waits its day, with
 * it here, and only here (the links' own waits are real). */
bool __real_enrol_renew_due(time_t now, time_t from, time_t until, int64_t mono_ms, int64_t last_ms);
bool __wrap_enrol_renew_due(time_t now, time_t from, time_t until, int64_t mono_ms, int64_t last_ms);
bool __wrap_enrol_renew_due(time_t now, time_t from, time_t until, int64_t mono_ms, int64_t last_ms)
{
	static long asked_at;
	bool due = __real_enrol_renew_due(now, from, until, mono_ms + (offset - asked_at) * (int64_t)1000, last_ms);
	if (due)
		asked_at = offset;
	return due;
}

static int ports(void *arg)
{
	(void)arg;
	return 16;
}

static void say(const char *line)
{
	puts(line);
	fflush(stdout);
}

/* As the tests' clock: a wait told, and a thousandth of it waited. */
static long waits(void *arg, long ms)
{
	(void)arg;
	printf("wait backoff %ld\n", ms);
	fflush(stdout);
	return ms >= 1000 ? ms / 1000 : 1;
}

/* Each line on stdin: the seconds the clock is ahead by now. */
static void on_clock(struct loop *l, int fd, short ev, void *arg)
{
	(void)ev, (void)arg;
	char b[64];
	ssize_t n = read(fd, b, sizeof b - 1);
	if (n <= 0) {
		loop_del_fd(l, fd);
		return;
	}
	b[n] = '\0';
	offset = atol(b);
}

static void on_signal(int sig)
{
	(void)sig;
	stopping = 1;
	loop_wake(loop);
}

static void on_wake(struct loop *l, void *arg)
{
	(void)arg;
	if (stopping)
		loop_stop(l);
}

int main(int argc, char **argv)
{
	if (argc != 9)
		return 2;
	char err[300];
	offset = atol(argv[4]);
	struct run_cfg c = {.dir = argv[1], .status = argv[2], .socket = argv[3], .root = "/", .ports = ports, .log = say,
			    .poll_ms = 10, .health_ms = 60, .stable_ms = 100, .waits = waits,
			    .stall_ms = atol(argv[5]), .asks = argv[7], .ask_ms = atol(argv[8]),
			    .copies = getenv("UP_RIG_COPIES"), .copy_ms = 200};
	state = argv[1];
	sparing = strcmp(argv[6], "sparing") == 0;
	signal(SIGPIPE, SIG_IGN);
	loop = loop_new(NULL);
	loop_on_wake(loop, on_wake, NULL);
	loop_add_fd(loop, 0, POLLIN, on_clock, NULL);
	signal(SIGTERM, on_signal);
	snprintf(policy_file, sizeof policy_file, "%s/%s", argv[1], MPOLICY_FILE);
	snprintf(policy_sock, sizeof policy_sock, "/tmp/up_rig.%d", (int)getpid());
	int pfd = unixsock_listen(policy_sock, 0600, err, sizeof err);
	if (pfd < 0 || loop_add_fd(loop, pfd, POLLIN, on_policy, NULL) != 0) {
		fprintf(stderr, "%s\n", err);
		return 1;
	}
	struct run *r = run_new(loop, &c, err, sizeof err);
	if (r == NULL) {
		fprintf(stderr, "%s\n", err);
		return 1;
	}
	loop_run(loop);
	run_free(r);
	unixsock_close(pfd, policy_sock);
	loop_free(loop);
	return 0;
}
