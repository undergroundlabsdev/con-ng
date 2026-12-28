/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * webauth: the web's password checks off the loop (contracts W §2.3; the plan's Task 4).
 * Real crypt for the results; a check the test holds (a gate) for the slots.
 */
#include "t.h"

#include <crypt.h>
#include <pthread.h>
#include <stdatomic.h>

#include "crypt6.h"
#include "loop.h"
#include "webauth.h"

/* A hash of pw with few rounds, so that the tests are quick under qemu too. */
static void quick_hash(const char *pw, char out[128])
{
	struct crypt_data *cd = calloc(1, sizeof *cd);
	const char *h = crypt_r(pw, "$6$rounds=1000$abcdefgh12345678", cd);
	snprintf(out, 128, "%s", h != NULL ? h : "*");
	free(cd);
}

/* The gate: a check that waits until the test opens it. */
static pthread_mutex_t gate_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cv = PTHREAD_COND_INITIALIZER;
static bool gate_open;
static atomic_int gate_waiting;

static int gate_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	atomic_fetch_add(&gate_waiting, 1);
	pthread_mutex_lock(&gate_mu);
	while (!gate_open)
		pthread_cond_wait(&gate_cv, &gate_mu);
	pthread_mutex_unlock(&gate_mu);
	atomic_fetch_sub(&gate_waiting, 1);
	return strcmp(pw, hash) == 0;
}

static void open_gate(void)
{
	pthread_mutex_lock(&gate_mu);
	gate_open = true;
	pthread_cond_broadcast(&gate_cv);
	pthread_mutex_unlock(&gate_mu);
}

struct result {
	int calls;
	bool ok;
	char newhash[128], err[128];
	pthread_t thread;
};

static void done(void *arg, bool ok)
{
	struct result *r = arg;
	r->calls++;
	r->ok = ok;
	r->thread = pthread_self();
}

static void done_change(void *arg, bool ok, const char *newhash, const char *err)
{
	struct result *r = arg;
	r->calls++;
	r->ok = ok;
	snprintf(r->newhash, sizeof r->newhash, "%s", newhash);
	snprintf(r->err, sizeof r->err, "%s", err);
	r->thread = pthread_self();
}

#define RUN_UNTIL(l, cond)                                                               \
	do {                                                                             \
		for (int ru_ = 0; ru_ < 20000 && !(cond); ru_++)                         \
			loop_once((l), 5);                                               \
	} while (0)

TEST(two_slots)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct webauth *w = webauth_new(l);
	REQUIRE(w != NULL);
	webauth_set_check(w, gate_check, NULL);
	struct result r[4] = {{0}};
	CHECK(webauth_has_room(w));
	CHECK_INT(webauth_check(w, "a", "a", done, &r[0]), 0);
	CHECK(webauth_has_room(w));
	CHECK_INT(webauth_check(w, "b", "x", done, &r[1]), 0);
	CHECK(!webauth_has_room(w));
	CHECK_INT(webauth_busy(w), 2);
	/* both running (held at the gate): a third is refused, whatever its kind */
	RUN_UNTIL(l, atomic_load(&gate_waiting) == 2);
	CHECK_INT(atomic_load(&gate_waiting), 2);
	CHECK_INT(webauth_check(w, "c", "c", done, &r[2]), -1);
	CHECK_INT(webauth_change(w, "c", "c", "newpassword", NULL, done_change, &r[2]), -1);
	for (int i = 0; i < 20; i++)
		loop_once(l, 1);
	CHECK_INT(r[0].calls + r[1].calls + r[2].calls, 0);
	open_gate();
	RUN_UNTIL(l, r[0].calls == 1 && r[1].calls == 1);
	CHECK_INT(r[0].calls, 1);
	CHECK(r[0].ok);
	CHECK_INT(r[1].calls, 1);
	CHECK(!r[1].ok);
	CHECK_INT(r[2].calls, 0);
	/* the slots are free again */
	CHECK_INT(webauth_busy(w), 0);
	CHECK_INT(webauth_check(w, "c", "c", done, &r[2]), 0);
	CHECK_INT(webauth_check(w, "d", "d", done, &r[3]), 0);
	RUN_UNTIL(l, r[2].calls == 1 && r[3].calls == 1);
	CHECK(r[2].ok && r[3].ok);
	webauth_free(w);
	CHECK_INT(r[2].calls, 1); /* nothing more at the free */
	loop_free(l);
}

/* A done function that gives the next job (a slot freed before its done runs). */
static struct webauth *chain_w;
static int chained;

static void done_chain(void *arg, bool ok)
{
	(void)arg;
	(void)ok;
	if (chained++ < 3)
		CHECK_INT(webauth_check(chain_w, "x", "y", done_chain, NULL), 0);
}

TEST(done_on_loop_thread)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct webauth *w = webauth_new(l);
	REQUIRE(w != NULL);
	char right[128];
	quick_hash("the right password", right);
	struct result good = {0}, bad = {0}, long_pw = {0};
	CHECK_INT(webauth_check(w, "the right password", right, done, &good), 0);
	CHECK_INT(webauth_check(w, "a wrong password", right, done, &bad), 0);
	/* not inside the call, nor without the loop */
	CHECK_INT(good.calls + bad.calls, 0);
	usleep(200000);
	CHECK_INT(good.calls + bad.calls, 0);
	RUN_UNTIL(l, good.calls == 1 && bad.calls == 1);
	CHECK_INT(good.calls, 1);
	CHECK(good.ok);
	CHECK(pthread_equal(good.thread, pthread_self()));
	CHECK_INT(bad.calls, 1);
	CHECK(!bad.ok);
	CHECK(pthread_equal(bad.thread, pthread_self()));

	/* a password over 128 bytes is never right, even when its first 128 are */
	char pw[200], h[128];
	memset(pw, 'p', 128);
	pw[128] = '\0';
	quick_hash(pw, h);
	CHECK_INT(webauth_check(w, pw, h, done, &good), 0);
	RUN_UNTIL(l, good.calls == 2);
	CHECK(good.ok);
	pw[128] = 'p';
	pw[129] = '\0';
	CHECK_INT(webauth_check(w, pw, h, done, &long_pw), 0);
	RUN_UNTIL(l, long_pw.calls == 1);
	CHECK(!long_pw.ok);

	/* done may give the next job */
	chain_w = w;
	chained = 0;
	CHECK_INT(webauth_check(w, "x", "y", done_chain, NULL), 0);
	RUN_UNTIL(l, chained == 4);
	CHECK_INT(chained, 4);
	webauth_free(w);
	loop_free(l);
}

TEST(change)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct webauth *w = webauth_new(l);
	REQUIRE(w != NULL);
	char cur[128];
	quick_hash("current password", cur);
	struct result ok = {0}, wrong = {0}, toolong = {0};
	CHECK_INT(webauth_change(w, "current password", cur, "the new password", NULL, done_change, &ok), 0);
	CHECK_INT(webauth_change(w, "not it", cur, "the new password", NULL, done_change, &wrong), 0);
	RUN_UNTIL(l, ok.calls == 1 && wrong.calls == 1);
	CHECK(ok.ok);
	CHECK_STR(ok.err, "");
	CHECK(strncmp(ok.newhash, "$6$rounds=2500$", 15) == 0);
	CHECK_INT(crypt6_check("the new password", ok.newhash), 1);
	CHECK(pthread_equal(ok.thread, pthread_self()));
	CHECK(!wrong.ok);
	CHECK_STR(wrong.newhash, "");
	CHECK_STR(wrong.err, "");
	char np[200];
	memset(np, 'n', 129);
	np[129] = '\0';
	CHECK_INT(webauth_change(w, "current password", cur, np, NULL, done_change, &toolong), 0);
	RUN_UNTIL(l, toolong.calls == 1);
	CHECK(toolong.ok);
	CHECK_STR(toolong.newhash, "");
	CHECK_STR(toolong.err, "the password is too long");
	webauth_free(w);
	loop_free(l);
}

/* A password an administrator sets: hashed in a slot, no check first; the hasher's refusals as
 * the change's. */
TEST(hash_only)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct webauth *w = webauth_new(l);
	REQUIRE(w != NULL);
	webauth_set_check(w, gate_check, NULL); /* never asked: the gate stays shut */
	struct result ok = {0}, toolong = {0}, empty = {0};
	char np[200];
	memset(np, 'n', 129);
	np[129] = '\0';
	CHECK_INT(webauth_hash(w, "set by an admin", NULL, done_change, &ok), 0);
	CHECK_INT(webauth_hash(w, np, NULL, done_change, &toolong), 0);
	CHECK_INT(webauth_hash(w, "x", NULL, done_change, &empty), -1); /* both slots taken */
	RUN_UNTIL(l, ok.calls == 1 && toolong.calls == 1);
	CHECK(ok.ok);
	CHECK_STR(ok.err, "");
	CHECK(strncmp(ok.newhash, "$6$rounds=2500$", 15) == 0);
	CHECK_INT(crypt6_check("set by an admin", ok.newhash), 1);
	CHECK(pthread_equal(ok.thread, pthread_self()));
	CHECK(toolong.ok);
	CHECK_STR(toolong.newhash, "");
	CHECK_STR(toolong.err, "the password is too long");
	CHECK_INT(webauth_hash(w, "", NULL, done_change, &empty), 0);
	RUN_UNTIL(l, empty.calls == 1);
	CHECK_STR(empty.err, "the password is empty");
	CHECK_INT(webauth_busy(w), 0);
	webauth_free(w);
	loop_free(l);
}

/* Shutdown with checks in flight: stop finishes the running one and keeps its result; free
 * gives every done not yet run, with ok false, once. */
TEST(stop_and_free)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct webauth *w = webauth_new(l);
	REQUIRE(w != NULL);
	webauth_set_check(w, gate_check, NULL);
	struct result r[2] = {{0}};
	CHECK_INT(webauth_check(w, "a", "a", done, &r[0]), 0);
	CHECK_INT(webauth_change(w, "b", "b", "new password", NULL, done_change, &r[1]), 0);
	RUN_UNTIL(l, atomic_load(&gate_waiting) == 2);
	open_gate();
	webauth_stop(w);
	CHECK_INT(r[0].calls + r[1].calls, 0);
	CHECK_INT(webauth_check(w, "c", "c", done, &r[0]), -1); /* stopped */
	webauth_free(w);
	CHECK_INT(r[0].calls, 1);
	CHECK(!r[0].ok);
	CHECK(pthread_equal(r[0].thread, pthread_self()));
	CHECK_INT(r[1].calls, 1);
	CHECK(!r[1].ok);
	CHECK_STR(r[1].newhash, "");
	webauth_free(NULL);
	loop_free(l);
}

/* Freed without a stop, with a job not taken yet by its thread: the same. */
TEST(free_unstopped)
{
	struct loop *l = loop_new(NULL);
	REQUIRE(l != NULL);
	struct webauth *w = webauth_new(l);
	REQUIRE(w != NULL);
	struct result r = {0};
	char h[128];
	quick_hash("pw", h);
	CHECK_INT(webauth_check(w, "pw", h, done, &r), 0);
	webauth_free(w);
	CHECK_INT(r.calls, 1);
	loop_free(l);
}
