/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * saver: the order of begin, write and done, their threads, a file changed meanwhile, a
 * restore, the end; and the activity log written by it.
 */
#include "t.h"

#define TFIX_DIR "audit"
#include "tfix.h"

#include <pthread.h>
#include <stdatomic.h>
#include <time.h>

#include "audit.h"
#include "gojson.h"
#include "loop.h"
#include "safefile.h"
#include "saver.h"

static pthread_t loop_thread;
static char trace[1024]; /* the loop's */

/* The gate a write waits at while closed. */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static bool closed;
static int inside;

static void at_gate(void)
{
	pthread_mutex_lock(&mu);
	inside++;
	pthread_cond_broadcast(&cv);
	while (closed)
		pthread_cond_wait(&cv, &mu);
	inside--;
	pthread_mutex_unlock(&mu);
}

static void gate(bool shut)
{
	pthread_mutex_lock(&mu);
	closed = shut;
	pthread_cond_broadcast(&cv);
	pthread_mutex_unlock(&mu);
}

static int at_it(void)
{
	pthread_mutex_lock(&mu);
	int n = inside;
	pthread_mutex_unlock(&mu);
	return n;
}

struct tj {
	struct saver_job j;
	const char *name;
	int begin_rc, write_rc, agains;
	atomic_int writes;
	bool wrong_thread; /* the thread's until done */
	struct saver *s;
	struct tj *then; /* given in done */
	int rc;
	char err[SAVER_ERR];
};

static void note(const char *what, const char *name)
{
	size_t n = strlen(trace);
	snprintf(trace + n, sizeof trace - n, "%s%s ", what, name);
}

static int t_begin(void *arg, char *err, size_t errlen)
{
	struct tj *t = arg;
	CHECK(pthread_equal(pthread_self(), loop_thread));
	note("b", t->name);
	if (t->begin_rc != 0)
		snprintf(err, errlen, "begin says no");
	return t->begin_rc;
}

static int t_write(void *arg, char *err, size_t errlen)
{
	struct tj *t = arg;
	if (pthread_equal(pthread_self(), loop_thread))
		t->wrong_thread = true;
	at_gate();
	if (atomic_fetch_add(&t->writes, 1) < t->agains)
		return SAVER_AGAIN;
	if (t->write_rc != 0)
		snprintf(err, errlen, "write says no");
	return t->write_rc;
}

static void t_done(void *arg, int rc, const char *err)
{
	struct tj *t = arg;
	CHECK(pthread_equal(pthread_self(), loop_thread));
	CHECK(!t->wrong_thread);
	note(rc == 0 ? "d" : "f", t->name);
	t->rc = rc;
	snprintf(t->err, sizeof t->err, "%s", err);
	if (t->then != NULL)
		saver_put(t->s, &t->then->j);
}

static void give(struct saver *s, struct tj *t, const char *name)
{
	t->name = name;
	t->s = s;
	t->j = (struct saver_job){.begin = t_begin, .write = t_write, .done = t_done, .arg = t,
				  .always = t->j.always};
	saver_put(s, &t->j);
}

static void run(struct loop *l, struct saver *s)
{
	for (int i = 0; i < 20000 && saver_busy(s) > 0; i++)
		loop_once(l, 2);
	CHECK_INT(saver_busy(s), 0);
}

/* The next save begins only when the one before is done; nothing runs inside saver_put; one
 * that fails, in begin or in write, stops no other. */
TEST(one_at_a_time_in_order)
{
	loop_thread = pthread_self();
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	REQUIRE(s != NULL);
	struct tj a = {0}, b = {.begin_rc = -1}, c = {.write_rc = -1}, d = {0};
	give(s, &a, "1");
	give(s, &b, "2");
	give(s, &c, "3");
	give(s, &d, "4");
	CHECK_STR(trace, "");
	CHECK_INT(saver_busy(s), 4);
	run(l, s);
	CHECK_STR(trace, "b1 d1 b2 f2 b3 f3 b4 d4 ");
	CHECK_STR(b.err, "begin says no");
	CHECK_INT(atomic_load(&b.writes), 0);
	CHECK_STR(c.err, "write says no");
	CHECK_STR(d.err, "");
	saver_free(s);
	loop_free(l);
}

static void tick(struct loop *l, void *arg)
{
	(void)l;
	++*(int *)arg;
}

/* While a write stands still the loop goes on. */
TEST(the_loop_goes_on)
{
	loop_thread = pthread_self();
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	REQUIRE(s != NULL);
	int ticks = 0;
	loop_timer(l, 1, true, tick, &ticks);
	gate(true);
	struct tj a = {0};
	give(s, &a, "1");
	while (ticks < 200)
		loop_once(l, 5);
	CHECK_STR(trace, "b1 ");
	CHECK_INT(at_it(), 1);
	gate(false);
	run(l, s);
	CHECK_STR(trace, "b1 d1 ");
	saver_free(s);
	loop_free(l);
}

/* A file that is not the one begin built on: begin and write again, before the next save; at
 * most SAVER_TRIES times. */
TEST(again)
{
	loop_thread = pthread_self();
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	REQUIRE(s != NULL);
	struct tj a = {.agains = 2}, b = {0}, c = {.agains = 1000};
	give(s, &a, "1");
	give(s, &b, "2");
	give(s, &c, "3");
	run(l, s);
	CHECK_STR(trace, "b1 b1 b1 d1 b2 d2 b3 b3 b3 b3 f3 ");
	CHECK_INT(atomic_load(&c.writes), SAVER_TRIES);
	CHECK_STR(c.err, SAVER_AGAIN_TEXT);
	saver_free(s);
	loop_free(l);
}

static void *restorer(void *arg)
{
	struct saver *s = arg;
	saver_lock(s);
	at_gate();
	saver_unlock(s, true);
	return NULL;
}

/* A restore holds the files: a save begun meanwhile is not written after it, nor is a later
 * one, but one marked always is. One that failed changes nothing. */
TEST(restore_seals)
{
	loop_thread = pthread_self();
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	REQUIRE(s != NULL);
	saver_lock(s);
	saver_unlock(s, false);
	struct tj z = {0};
	give(s, &z, "0");
	run(l, s);
	CHECK_INT(z.rc, 0);
	gate(true);
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, restorer, s) == 0);
	while (at_it() == 0)
		loop_once(l, 1);
	struct tj a = {0}, b = {0}, c = {.j.always = true};
	give(s, &a, "1");
	give(s, &b, "2");
	give(s, &c, "3");
	for (int i = 0; i < 50; i++)
		loop_once(l, 1);
	CHECK_STR(trace, "b0 d0 b1 ");
	gate(false);
	run(l, s);
	pthread_join(th, NULL);
	CHECK_STR(trace, "b0 d0 b1 f1 f2 b3 d3 ");
	CHECK_INT(atomic_load(&a.writes), 0);
	CHECK_STR(a.err, SAVER_SEALED_TEXT);
	CHECK_STR(b.err, SAVER_SEALED_TEXT);
	saver_free(s);
	loop_free(l);
}

/* The end finishes what is in hand without the loop, and what a done gives. */
TEST(drain)
{
	loop_thread = pthread_self();
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	REQUIRE(s != NULL);
	struct tj a = {0}, b = {0}, c = {0};
	c.name = "3";
	c.s = s;
	c.j = (struct saver_job){.begin = t_begin, .write = t_write, .done = t_done, .arg = &c};
	b.then = &c;
	give(s, &a, "1");
	give(s, &b, "2");
	saver_drain(s);
	CHECK_STR(trace, "b1 d1 b2 d2 b3 d3 ");
	give(s, &a, "4");
	saver_free(s); /* drains too */
	CHECK_STR(trace, "b1 d1 b2 d2 b3 d3 b4 d4 ");
	loop_free(l);
}

TEST(room)
{
	loop_thread = pthread_self();
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	REQUIRE(s != NULL);
	static struct tj t[SAVER_MAX];
	for (int i = 0; i < SAVER_MAX; i++) {
		CHECK(saver_has_room(s));
		give(s, &t[i], "x");
	}
	CHECK(!saver_has_room(s));
	run(l, s);
	CHECK(saver_has_room(s));
	saver_free(s);
	loop_free(l);
}

/* ---- the activity log ---- */

static time_t fixed(void *arg)
{
	(void)arg;
	return (time_t)1796289300;
}

#define STAMP "2026-12-03 09:15:00 "

static void audit_step(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (strcmp(what, "audit") != 0)
		return;
	if (pthread_equal(pthread_self(), loop_thread))
		note("!", "loop");
	at_gate();
}

static void *recorder(void *arg)
{
	for (int i = 0; i < 200; i++)
		audit_record(arg, AUDIT_ADMIN, "t", "", "line %d", i);
	return NULL;
}

/* Lines recorded while the flash stands still wait in memory; all are in the file, in order,
 * after it; audit_sync by a reader brings every line recorded so far. */
TEST(audit_through_the_saver)
{
	loop_thread = pthread_self();
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	struct audit *a = audit_open(p, AUDIT_CAP);
	REQUIRE(s != NULL && a != NULL);
	audit_set_clock(a, fixed, NULL);
	audit_record(a, AUDIT_ADMIN, "x", "", "before");
	safefile_set_step(audit_step, NULL);
	gate(true);
	audit_set_saver(a, s);
	audit_record(a, AUDIT_ADMIN, "x", "", "one");
	while (at_it() == 0)
		usleep(1000);
	audit_record(a, AUDIT_ADMIN, "x", "", "two");
	audit_record(a, AUDIT_ADMIN, "x", "", "three");
	CHECK(same_bytes(p, STAMP "x - before\n", strlen(STAMP "x - before\n"), "want"));
	gate(false);
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, recorder, a) == 0);
	pthread_join(th, NULL);
	audit_set_saver(a, NULL);
	safefile_set_step(NULL, NULL);
	audit_record(a, AUDIT_ADMIN, "x", "", "after");
	struct buf want = {0};
	buf_adds(&want, STAMP "x - before\n" STAMP "x - one\n" STAMP "x - two\n" STAMP "x - three\n");
	for (int i = 0; i < 200; i++)
		buf_addf(&want, STAMP "t - line %d\n", i);
	buf_adds(&want, STAMP "x - after\n");
	CHECK(same_bytes(p, want.p, want.len, "want"));
	buf_free(&want);
	/* (audit_set_saver's own flush may run on the loop's thread: only at the end) */
	audit_close(a);
	saver_free(s);
	loop_free(l);
}

/* A flash that takes nothing for long: at most AUDIT_WAITING bytes wait, the rest are counted
 * and the count is told, after the lines kept. */
TEST(audit_overflow_is_told)
{
	loop_thread = pthread_self();
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "audit.log");
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	struct audit *a = audit_open(p, AUDIT_CAP);
	REQUIRE(s != NULL && a != NULL);
	audit_set_clock(a, fixed, NULL);
	safefile_set_step(audit_step, NULL);
	audit_set_saver(a, s);
	gate(true);
	audit_record(a, AUDIT_ADMIN, "x", "", "first");
	while (at_it() == 0)
		usleep(1000);
	int each = (int)strlen(STAMP "x - line 0000\n"), fit = (int)AUDIT_WAITING / each;
	for (int i = 0; i < fit + 7; i++)
		audit_record(a, AUDIT_ADMIN, "x", "", "line %04d", i);
	gate(false);
	audit_sync(a);
	audit_record(a, AUDIT_ADMIN, "x", "", "later");
	audit_set_saver(a, NULL);
	safefile_set_step(NULL, NULL);
	struct buf want = {0};
	buf_adds(&want, STAMP "x - first\n");
	for (int i = 0; i < fit; i++)
		buf_addf(&want, STAMP "x - line %04d\n", i);
	buf_adds(&want, STAMP "- - 7 activity lines were lost: the storage was too slow\n" STAMP "x - later\n");
	CHECK(same_bytes(p, want.p, want.len, "want"));
	buf_free(&want);
	audit_close(a);
	saver_free(s);
	loop_free(l);
}

/* Lines written together are cut into PATH and PATH.1 exactly as lines written one by one. */
TEST(audit_rotation_the_same)
{
	loop_thread = pthread_self();
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct loop *l = loop_new(NULL);
	struct saver *s = saver_new(l);
	struct audit *a = audit_open(path_in(d, "a.log"), 400), *b = audit_open(path_in(d, "b.log"), 400);
	REQUIRE(s != NULL && a != NULL && b != NULL);
	audit_set_clock(a, fixed, NULL);
	audit_set_clock(b, fixed, NULL);
	safefile_set_step(audit_step, NULL);
	audit_set_saver(b, s);
	gate(true);
	audit_record(b, AUDIT_ADMIN, "x", "", "line %d %.*s", 0, 0, "");
	while (at_it() == 0)
		usleep(1000);
	static const char fill[] = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";
	for (int i = 1; i < 40; i++)
		audit_record(b, AUDIT_ADMIN, "x", "", "line %d %.*s", i, i, fill);
	gate(false);
	audit_set_saver(b, NULL);
	for (int i = 0; i < 40; i++)
		audit_record(a, AUDIT_ADMIN, "x", "", "line %d %.*s", i, i, fill);
	safefile_set_step(NULL, NULL);
	size_t n;
	char *one = slurp(path_in(d, "a.log"), &n);
	REQUIRE(one != NULL);
	CHECK(same_bytes(path_in(d, "b.log"), one, n, "a.log"));
	free(one);
	one = slurp(path_in(d, "a.log.1"), &n);
	REQUIRE(one != NULL);
	CHECK(same_bytes(path_in(d, "b.log.1"), one, n, "a.log.1"));
	free(one);
	audit_close(a);
	audit_close(b);
	saver_free(s);
	loop_free(l);
}

/* ---- lines anyone with one port can repeat ---- */

struct stall {
	struct loop *l;
	struct saver *s;
	struct audit *a;
	char path[2100];
};

/* A log whose flash stands still in the write of its first line, "first". */
static int stall_up(struct stall *t)
{
	loop_thread = pthread_self();
	const char *d = t_tmpdir();
	if (d == NULL)
		return -1;
	snprintf(t->path, sizeof t->path, "%s/audit.log", d);
	t->l = loop_new(NULL);
	t->s = saver_new(t->l);
	t->a = audit_open(t->path, AUDIT_CAP);
	if (t->s == NULL || t->a == NULL)
		return -1;
	audit_set_clock(t->a, fixed, NULL);
	safefile_set_step(audit_step, NULL);
	audit_set_saver(t->a, t->s);
	gate(true);
	audit_record(t->a, AUDIT_ADMIN, "x", "", "first");
	while (at_it() == 0)
		usleep(1000);
	return 0;
}

/* The flash works again, and the service stops: the log, to be freed. */
static char *stall_over(struct stall *t)
{
	gate(false);
	audit_set_saver(t->a, NULL);
	safefile_set_step(NULL, NULL);
	return slurp(t->path, NULL);
}

static void stall_down(struct stall *t)
{
	audit_close(t->a);
	saver_free(t->s);
	loop_free(t->l);
}

static int times(const char *s, const char *what)
{
	int n = 0;
	for (; (s = strstr(s, what)) != NULL; s++)
		n++;
	return n;
}

#define LEFT_OUT " (terminals, SSH sessions and the like) were not recorded one by one: the storage was too slow\n"

/* One user opens and closes sessions on one port without end: the first are recorded, the
 * others counted; another user's session, a login and a change are there. */
TEST(port_lines_one_user)
{
	struct stall t;
	REQUIRE(stall_up(&t) == 0);
	for (int i = 0; i < 1000; i++) {
		audit_port(t.a, 5, "bob", "192.0.2.7", "terminal on port 5");
		audit_port(t.a, 5, "bob", "", "ssh session on port 5 ended");
	}
	audit_port(t.a, 6, "bob", "", "ssh session on port 6");
	audit_port(t.a, 5, "eve", "", "ssh session on port 5");
	audit_record(t.a, AUDIT_ADMIN, "root", "192.0.2.1", "web login (x)");
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	struct buf want = {0};
	buf_adds(&want, STAMP "x - first\n");
	for (int i = 0; i < AUDIT_PORT_LINES / 2; i++)
		buf_adds(&want, STAMP "bob 192.0.2.7 terminal on port 5\n" STAMP "bob - ssh session on port 5 ended\n");
	buf_adds(&want, STAMP "bob - ssh session on port 6\n" STAMP "eve - ssh session on port 5\n"
			STAMP "root 192.0.2.1 web login (x)\n");
	buf_addf(&want, STAMP "bob - %d more lines about port 5" LEFT_OUT, 2000 - AUDIT_PORT_LINES);
	CHECK_STR(log, buf_str(&want));
	/* told once; recorded one by one again */
	audit_port(t.a, 5, "bob", "", "ssh session on port 5");
	audit_sync(t.a);
	buf_adds(&want, STAMP "bob - ssh session on port 5\n");
	free(log);
	log = slurp(t.path, NULL);
	CHECK_STR(log, buf_str(&want));
	free(log);
	buf_free(&want);
	stall_down(&t);
}

/* Many users on all ports: their lines take no more than their room, all are recorded or
 * counted, and every login after them is kept, as many as the room of their own holds. */
TEST(port_lines_many)
{
	struct stall t;
	REQUIRE(stall_up(&t) == 0);
	int given = 0;
	for (int round = 0; round < 20; round++)
		for (int u = 0; u < 3; u++)
			for (int p = 1; p <= 48; p++, given++) {
				char who[16];
				snprintf(who, sizeof who, "user%d", u);
				audit_port(t.a, p, who, "192.0.2.7", "terminal on port %d", p);
			}
	int logins = 0;
	for (size_t n = 0; n < AUDIT_WAITING - AUDIT_WAITING_LOW - 200; logins++)
		n += strlen(STAMP "root 192.0.2.1 web login (the unit's own password)\n"),
			audit_record(t.a, AUDIT_ADMIN, "root", "192.0.2.1", "web login (%s)", "the unit's own password");
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	CHECK_INT(times(log, " web login ("), logins);
	CHECK(strstr(log, "were lost") == NULL);
	int kept = times(log, " terminal on port "), left = 0;
	CHECK(kept > 0 && (size_t)kept * strlen(STAMP "user0 192.0.2.7 terminal on port 1\n") <= AUDIT_PORTS_WAITING);
	for (const char *q = log; (q = strstr(q, " more lines about ")) != NULL; q++) {
		const char *b = q;
		while (b[-1] != ' ')
			b--;
		left += atoi(b);
	}
	CHECK_INT(kept + left, given);
	CHECK(strstr(log, " more lines about other users and ports" LEFT_OUT) != NULL);
	free(log);
	stall_down(&t);
}

/* What may use only the first part of the room: refused, not lost, and what follows is kept. */
TEST(low_room)
{
	struct stall t;
	REQUIRE(stall_up(&t) == 0);
	int n = 0;
	while (n < 5000 && audit_low(t.a, "-", "", "ALERT %04d", n))
		n++;
	CHECK_INT(n, (int)(AUDIT_WAITING_LOW / strlen(STAMP "- - ALERT 0000\n")));
	CHECK(!audit_low(t.a, "-", "", "ALERT again"));
	audit_port(t.a, 1, "bob", "", "ssh session on port 1");
	audit_record(t.a, AUDIT_ADMIN, "root", "", "a login");
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	CHECK_INT(times(log, "ALERT "), n);
	const char *end = strstr(log, STAMP "root - a login\n");
	CHECK(end != NULL);
	if (end != NULL)
		CHECK_STR(end, STAMP "root - a login\n" STAMP "bob - 1 more lines about port 1" LEFT_OUT);
	free(log);
	CHECK(audit_low(t.a, "-", "", "ALERT direct"));
	stall_down(&t);
}

/* A flood of refused logins while the flash stands still: some are recorded, the others
 * counted, and the accepted logins and changes after them are kept. */
TEST(refusals_in_a_stall)
{
	struct stall t;
	REQUIRE(stall_up(&t) == 0);
	while (audit_low(t.a, "-", "", "ALERT without end")) /* the alerts' part full too */
		;
	for (int i = 0; i < 5000; i++)
		audit_refused(t.a, "?", "192.0.2.7", "192.0.2.7", "web login refused");
	audit_tags(t.a, false, 5, "bob", "", "port 5 tags set through mothership: none");
	for (int i = 0; i < 40; i++)
		audit_record(t.a, AUDIT_ADMIN, "root", "192.0.2.1", "web login (x) %d", i);
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	CHECK(strstr(log, "were lost") == NULL);
	CHECK_INT(times(log, " web login (x) "), 40);
	int kept = times(log, " web login refused\n");
	char want[200];
	snprintf(want, sizeof want, " - - %d more refused logins were not recorded one by one: the storage was too slow\n",
		 5000 - kept);
	CHECK(kept > 10 && strstr(log, want) != NULL);
	CHECK(strstr(log, " bob - 1 more lines about port 5" LEFT_OUT) != NULL);
	free(log);
	stall_down(&t);
	/* the stop tells every one that is not in the kept file */
	char one[2200];
	snprintf(one, sizeof one, "%s.keep", t.path);
	log = slurp(one, NULL);
	REQUIRE(log != NULL);
	snprintf(want, sizeof want, "refused logins not kept one by one in the last 1 h: %d from 192.0.2.7\n",
		 5000 - times(log, " web login refused\n"));
	CHECK(strstr(log, want) != NULL);
	CHECK(strstr(log, "changes of ports not kept one by one in the last 1 h: 1 by bob on port 5\n") != NULL);
	CHECK_INT(times(log, " web login (x) "), 40);
	free(log);
}

#define ENDED ", which were not recorded one by one: the storage was too slow\n"

/* Who ended whose session is always told, by both names, however full the room is. */
TEST(ended_by_another)
{
	struct stall t;
	REQUIRE(stall_up(&t) == 0);
	for (int i = 0; i < 100; i++)
		audit_port(t.a, 5, "bob", "", "terminal on port 5");
	for (int i = 0; i < 100; i++)
		audit_ended(t.a, 5, "bob", "192.0.2.7", "alice", "disconnected alice (ssh) from port 5");
	audit_ended(t.a, 5, "bob", "192.0.2.7", "bob", "disconnected bob (web) from port 5");
	while (audit_low(t.a, "-", "", "ALERT without end"))
		;
	audit_ended(t.a, 5, "bob", "192.0.2.7", "carol", "disconnected carol (ssh) from port 5");
	audit_ended(t.a, 6, "eve", "192.0.2.8", "alice", "disconnected alice (web) from port 6");
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	CHECK_INT(times(log, "bob 192.0.2.7 disconnected alice (ssh) from port 5\n"), AUDIT_ENDED_LINES);
	char want[200];
	snprintf(want, sizeof want, " bob - ended %d more sessions of alice on port 5" ENDED, 100 - AUDIT_ENDED_LINES);
	CHECK(strstr(log, want) != NULL);
	CHECK(strstr(log, " bob - ended 1 more sessions of carol on port 5" ENDED) != NULL);
	CHECK(strstr(log, " eve - ended 1 more sessions of alice on port 6" ENDED) != NULL);
	/* one's own is one of the port's lines */
	snprintf(want, sizeof want, " bob - %d more lines about port 5" LEFT_OUT, 101 - AUDIT_PORT_LINES);
	CHECK(strstr(log, want) != NULL);
	free(log);
	/* told once */
	audit_sync(t.a);
	log = slurp(t.path, NULL);
	CHECK_INT(times(log, " more sessions of "), 3);
	free(log);
	stall_down(&t);
}

/* More than the table keeps apart: the others are lines in the whole room. */
TEST(ended_many)
{
	struct stall t;
	REQUIRE(stall_up(&t) == 0);
	for (int k = 0; k < 3; k++)
		for (int i = 0; i < AUDIT_ENDED_PAIRS + 20; i++) {
			char whom[16];
			snprintf(whom, sizeof whom, "user%02d", i);
			audit_ended(t.a, 5, "admin", "", whom, "disconnected %s (ssh) from port 5", whom);
		}
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	CHECK_INT(times(log, " disconnected user"), 3 * (AUDIT_ENDED_PAIRS + 20));
	free(log);
	stall_down(&t);
}

static void tap(void *arg, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	(void)m;
	buf_addf(arg, "[%s|%s|%s]", who, from, what);
}

/* The tap (mothership's copy) has the lines that wait, not those that are only counted, nor the
 * counts. */
TEST(the_tap_in_a_stall)
{
	struct stall t;
	struct buf got = {0};
	REQUIRE(stall_up(&t) == 0);
	audit_set_tap(t.a, tap, &got);
	for (int i = 0; i < 100; i++) {
		audit_port(t.a, 5, "bob", "", "terminal on port 5");
		audit_tags(t.a, false, 6, "bob", "", "port 6 tags set");
		audit_ended(t.a, 5, "bob", "", "alice", "disconnected alice");
	}
	for (int i = 0; i < 500; i++)
		audit_refused(t.a, "?", "", "192.0.2.7", "web login refused");
	char *log = stall_over(&t);
	REQUIRE(log != NULL);
	const char *g = buf_str(&got);
	CHECK_INT(times(g, "terminal on port 5]"), AUDIT_PORT_LINES);
	CHECK_INT(times(g, "port 6 tags set]"), AUDIT_PORT_LINES);
	CHECK_INT(times(g, "disconnected alice]"), AUDIT_ENDED_LINES);
	int refused = times(log, " web login refused\n");
	CHECK(refused > 10 && refused < 500);
	CHECK_INT(times(g, "web login refused]"), refused);
	CHECK_INT(times(g, "["), 2 * AUDIT_PORT_LINES + AUDIT_ENDED_LINES + refused);
	free(log);
	stall_down(&t);
	buf_free(&got);
}
