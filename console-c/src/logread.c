/* SPDX-License-Identifier: GPL-2.0-only */
/* logread: see logread.h. The thread's pattern is webauth's. */
#include "logread.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "portlog.h"

#define JOBS (LOGREAD_RUNNING + LOGREAD_WAITING)
#define STOPPING_TEXT "the unit is stopping"

enum jstate {
	J_FREE,    /* the loop's: no job */
	J_QUEUED,  /* given, the thread not yet on it */
	J_RUNNING, /* the thread's */
	J_DONE,    /* the result is in, for the loop to give to done */
	J_SENDING, /* given to done; its answer is on its way: the place is held until
		      logread_release (ruling C-25) */
};

struct job {
	enum jstate st;     /* under r->mu */
	unsigned long seq;  /* the order jobs came in */
	logread_fn fn;      /* fn(arg); else: */
	struct audit *audit; /* audit_tail of it (port as n, q); else portlog_read */
	char *dir, *day, *q;
	int port;
	logread_done_fn done;
	void *arg;
	/* the result */
	int rc;
	struct buf text;
	char err[640];
};

struct logread {
	struct loop *l;
	pthread_t th;
	bool started, stopped, quit;
	pthread_mutex_t mu;
	pthread_cond_t cv;
	unsigned long next_seq;
	void (*hold)(void *arg);
	void *hold_arg;
	struct job job[JOBS];
};

static void job_clear(struct job *j)
{
	free(j->dir);
	free(j->day);
	free(j->q);
	buf_free(&j->text);
	memset(j, 0, sizeof *j);
}

/* The queued job that came first, or NULL (under r->mu). */
static struct job *first_in(struct logread *r, enum jstate st)
{
	struct job *found = NULL;
	for (int i = 0; i < JOBS; i++)
		if (r->job[i].st == st && (found == NULL || r->job[i].seq < found->seq))
			found = &r->job[i];
	return found;
}

/* Whether an answer is still alive: a result not yet given, or given and not yet released
 * (under r->mu). No read starts while one is (ruling C-25: one port-log answer at a time). */
static bool answer_alive(struct logread *r)
{
	return first_in(r, J_DONE) != NULL || first_in(r, J_SENDING) != NULL;
}

static void *reader(void *arg)
{
	struct logread *r = arg;
	pthread_mutex_lock(&r->mu);
	for (;;) {
		struct job *j = NULL;
		while (!r->quit && (answer_alive(r) || (j = first_in(r, J_QUEUED)) == NULL))
			pthread_cond_wait(&r->cv, &r->mu);
		if (r->quit)
			break;
		j->st = J_RUNNING;
		void (*hold)(void *) = r->hold;
		void *hold_arg = r->hold_arg;
		pthread_mutex_unlock(&r->mu);
		if (hold != NULL)
			hold(hold_arg);
		if (j->fn != NULL) {
			j->rc = j->fn(j->arg, &j->text, j->err, sizeof j->err);
		} else if (j->audit != NULL) {
			audit_view(j->audit, j->port, j->q, &j->text);
			j->rc = 0;
		} else {
			j->rc = portlog_read(j->dir, j->port, j->day, j->q, &j->text, j->err,
					     sizeof j->err);
		}
		if (j->rc == 0 && j->text.oom) {
			j->rc = -1;
			snprintf(j->err, sizeof j->err, "cannot allocate memory");
		}
		pthread_mutex_lock(&r->mu);
		j->st = J_DONE;
		pthread_mutex_unlock(&r->mu);
		loop_wake(r->l); /* a full pipe is a wake-up on its way */
		pthread_mutex_lock(&r->mu);
	}
	pthread_mutex_unlock(&r->mu);
	return NULL;
}

/* Give each finished job's result to its done, in the order they came (the loop's
 * thread): the job then holds its place (J_SENDING) until logread_release. Shutting: every
 * job in hand, with rc -1, and no place held. */
static void deliver(struct logread *r, bool shutting)
{
	for (;;) {
		pthread_mutex_lock(&r->mu);
		struct job *j = first_in(r, J_DONE);
		if (j == NULL && shutting)
			j = first_in(r, J_QUEUED);
		if (shutting)
			for (int i = 0; i < JOBS; i++)
				if (r->job[i].st == J_SENDING)
					job_clear(&r->job[i]);
		pthread_mutex_unlock(&r->mu);
		if (j == NULL)
			return;
		/* the result out of the job, the job held (or free, shutting), then done (which
		 * may give the next, or release this one) */
		struct job got = *j;
		j->dir = j->day = j->q = NULL;
		j->text = (struct buf){0};
		pthread_mutex_lock(&r->mu);
		job_clear(j);
		if (!shutting)
			j->st = J_SENDING;
		pthread_mutex_unlock(&r->mu);
		if (shutting) {
			got.rc = -1;
			snprintf(got.err, sizeof got.err, STOPPING_TEXT);
			buf_free(&got.text);
		}
		got.done(got.arg, got.rc, &got.text, got.err);
		job_clear(&got);
	}
}

static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	deliver(arg, false);
}

struct logread *logread_new(struct loop *l)
{
	struct logread *r = calloc(1, sizeof *r);
	if (r == NULL)
		return NULL;
	r->l = l;
	if (pthread_mutex_init(&r->mu, NULL) != 0) {
		free(r);
		return NULL;
	}
	if (pthread_cond_init(&r->cv, NULL) != 0) {
		pthread_mutex_destroy(&r->mu);
		free(r);
		return NULL;
	}
	pthread_attr_t attr;
	int rc;
	if (loop_on_wake(l, on_wake, r) != 0)
		goto fail;
	if ((rc = pthread_attr_init(&attr)) != 0) {
		errno = rc;
		goto fail_wake;
	}
	/* 64 KiB: portlog_read's buffers are on the heap */
	(void)pthread_attr_setstacksize(&attr, LOGREAD_STACK);
	rc = pthread_create(&r->th, &attr, reader, r);
	pthread_attr_destroy(&attr);
	if (rc != 0) {
		errno = rc;
		goto fail_wake;
	}
	r->started = true;
	return r;
fail_wake:
	loop_off_wake(l, on_wake, r);
fail: {
	int e = errno;
	pthread_cond_destroy(&r->cv);
	pthread_mutex_destroy(&r->mu);
	free(r);
	errno = e;
	return NULL;
}
}

/* Queue a job (the strings copied): 0, or -1 (none free, stopped, no memory). */
static int give(struct logread *r, logread_fn fn, struct audit *audit, const char *dir, int port,
		const char *day, const char *q, logread_done_fn done, void *arg)
{
	if (r == NULL || r->stopped)
		return -1;
	pthread_mutex_lock(&r->mu);
	struct job *j = first_in(r, J_FREE);
	pthread_mutex_unlock(&r->mu);
	if (j == NULL)
		return -1;
	/* a free job is the loop's alone: filled before it is queued */
	j->dir = strdup(dir);
	j->day = strdup(day);
	j->q = strdup(q != NULL ? q : "");
	if (j->dir == NULL || j->day == NULL || j->q == NULL) {
		job_clear(j);
		return -1;
	}
	j->fn = fn;
	j->audit = audit;
	j->port = port;
	j->done = done;
	j->arg = arg;
	pthread_mutex_lock(&r->mu);
	j->seq = r->next_seq++;
	j->st = J_QUEUED;
	pthread_cond_broadcast(&r->cv);
	pthread_mutex_unlock(&r->mu);
	return 0;
}

int logread_day(struct logread *r, const char *dir, int port, const char *day, const char *q,
		logread_done_fn done, void *arg)
{
	return give(r, NULL, NULL, dir, port, day, q, done, arg);
}

int logread_audit(struct logread *r, struct audit *a, int n, const char *q,
		  logread_done_fn done, void *arg)
{
	return give(r, NULL, a, "", n, "", q, done, arg);
}

int logread_job(struct logread *r, logread_fn fn, logread_done_fn done, void *arg)
{
	return give(r, fn, NULL, "", 0, "", "", done, arg);
}

void logread_release(struct logread *r)
{
	if (r == NULL)
		return;
	pthread_mutex_lock(&r->mu);
	struct job *j = first_in(r, J_SENDING);
	if (j != NULL) {
		job_clear(j);
		pthread_cond_broadcast(&r->cv);
	}
	pthread_mutex_unlock(&r->mu);
}

int logread_busy(const struct logread *r)
{
	int n = 0;
	pthread_mutex_lock((pthread_mutex_t *)&r->mu);
	for (int i = 0; i < JOBS; i++)
		n += r->job[i].st != J_FREE;
	pthread_mutex_unlock((pthread_mutex_t *)&r->mu);
	return n;
}

void logread_set_hold(struct logread *r, void (*hold)(void *arg), void *arg)
{
	pthread_mutex_lock(&r->mu);
	r->hold = hold;
	r->hold_arg = arg;
	pthread_mutex_unlock(&r->mu);
}

void logread_stop(struct logread *r)
{
	if (r == NULL || r->stopped)
		return;
	pthread_mutex_lock(&r->mu);
	r->quit = true;
	pthread_cond_broadcast(&r->cv);
	pthread_mutex_unlock(&r->mu);
	if (r->started)
		pthread_join(r->th, NULL);
	r->stopped = true;
}

void logread_free(struct logread *r)
{
	if (r == NULL)
		return;
	logread_stop(r);
	loop_off_wake(r->l, on_wake, r);
	deliver(r, true);
	pthread_cond_destroy(&r->cv);
	pthread_mutex_destroy(&r->mu);
	free(r);
}
