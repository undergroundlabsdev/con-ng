/* SPDX-License-Identifier: GPL-2.0-only */
/* saver: see saver.h. The queue is the loop's alone; the thread sees one job at a time (cur),
 * handed over and back under mu. The threads' pattern is webauth's and logread's. */
#include "saver.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

struct saver {
	struct loop *l;
	/* the loop's */
	struct saver_job *head, *tail;
	struct saver_job *cur; /* with the thread (its fields the thread's from have to finished) */
	int n;                 /* waiting and cur */
	/* under mu */
	pthread_mutex_t mu;
	pthread_cond_t work; /* the thread waits on it */
	pthread_cond_t idle; /* saver_drain and saver_on_poke wait on it */
	bool have, finished, poked, poking, quit, sealed;
	void (*poke)(void *arg);
	void *poke_arg;
	/* held while a save is written, and by a restore */
	pthread_mutex_t files;
	pthread_t th;
};

static bool is_sealed(struct saver *s)
{
	pthread_mutex_lock(&s->mu);
	bool sealed = s->sealed;
	pthread_mutex_unlock(&s->mu);
	return sealed;
}

bool saver_sealed(struct saver *s)
{
	return s != NULL && is_sealed(s);
}

static int refuse(struct saver_job *j, const char *text)
{
	snprintf(j->err, sizeof j->err, "%s", text);
	return -1;
}

/* ---- the thread ---- */

static void write_one(struct saver *s, struct saver_job *j)
{
	pthread_mutex_lock(&s->files);
	/* a restore may have come between begin and here: what begin built is out of date */
	if (!j->always && is_sealed(s))
		j->rc = refuse(j, SAVER_SEALED_TEXT);
	else
		j->rc = j->write(j->arg, j->err, sizeof j->err);
	pthread_mutex_unlock(&s->files);
}

static void *saver_thread(void *arg)
{
	struct saver *s = arg;
	pthread_mutex_lock(&s->mu);
	for (;;) {
		if (s->have) {
			struct saver_job *j = s->cur;
			s->have = false;
			pthread_mutex_unlock(&s->mu);
			write_one(s, j);
			pthread_mutex_lock(&s->mu);
			s->finished = true;
			pthread_cond_broadcast(&s->idle);
			pthread_mutex_unlock(&s->mu);
			loop_wake(s->l); /* a full pipe is a wake-up on its way */
			pthread_mutex_lock(&s->mu);
		} else if (s->poked) {
			s->poked = false;
			void (*fn)(void *) = s->poke;
			void *fn_arg = s->poke_arg;
			if (fn == NULL)
				continue;
			s->poking = true;
			pthread_mutex_unlock(&s->mu);
			fn(fn_arg);
			pthread_mutex_lock(&s->mu);
			s->poking = false;
			pthread_cond_broadcast(&s->idle);
		} else if (s->quit) {
			break;
		} else {
			pthread_cond_wait(&s->work, &s->mu);
		}
	}
	pthread_mutex_unlock(&s->mu);
	return NULL;
}

/* ---- the loop's side ---- */

static void push_front(struct saver *s, struct saver_job *j)
{
	j->next = s->head;
	s->head = j;
	if (s->tail == NULL)
		s->tail = j;
}

/* The job is over: its done, after which it may be gone. */
static void over(struct saver *s, struct saver_job *j)
{
	s->n--;
	j->done(j->arg, j->rc, j->err);
}

/* One step: the result of the save written, if there is one, then the next begun. */
static void turn(struct saver *s)
{
	pthread_mutex_lock(&s->mu);
	bool finished = s->finished;
	s->finished = false;
	pthread_mutex_unlock(&s->mu);
	if (finished) {
		struct saver_job *j = s->cur;
		s->cur = NULL;
		if (j->rc == SAVER_AGAIN) {
			if (++j->tries < SAVER_TRIES)
				push_front(s, j);
			else
				j->rc = refuse(j, SAVER_AGAIN_TEXT);
		}
		if (j->rc != SAVER_AGAIN)
			over(s, j);
	}
	if (s->cur != NULL || s->head == NULL)
		return;
	struct saver_job *j = s->head;
	s->head = j->next;
	if (s->head == NULL)
		s->tail = NULL;
	j->next = NULL;
	j->rc = 0;
	j->err[0] = '\0';
	if (!j->always && is_sealed(s))
		j->rc = refuse(j, SAVER_SEALED_TEXT);
	else if (j->begin != NULL && j->begin(j->arg, j->err, sizeof j->err) != 0)
		j->rc = -1;
	if (j->rc != 0) {
		over(s, j);
		if (s->head != NULL)
			loop_wake(s->l); /* the next in the next turn: a port may be waiting */
		return;
	}
	pthread_mutex_lock(&s->mu);
	s->cur = j;
	s->have = true;
	pthread_cond_signal(&s->work);
	pthread_mutex_unlock(&s->mu);
}

static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	turn(arg);
}

struct saver *saver_new(struct loop *l)
{
	struct saver *s = calloc(1, sizeof *s);
	if (s == NULL)
		return NULL;
	s->l = l;
	/* none of these four can fail with the default attributes (glibc and musl) */
	pthread_mutex_init(&s->mu, NULL);
	pthread_mutex_init(&s->files, NULL);
	pthread_cond_init(&s->work, NULL);
	pthread_cond_init(&s->idle, NULL);
	pthread_attr_t attr;
	int rc = loop_on_wake(l, on_wake, s) != 0 ? errno : pthread_attr_init(&attr);
	if (rc == 0) {
		(void)pthread_attr_setstacksize(&attr, SAVER_STACK);
		/* the signals are the loop's thread's: none cuts a write short */
		sigset_t all, old;
		sigfillset(&all);
		pthread_sigmask(SIG_SETMASK, &all, &old);
		rc = pthread_create(&s->th, &attr, saver_thread, s);
		pthread_sigmask(SIG_SETMASK, &old, NULL);
		pthread_attr_destroy(&attr);
	}
	if (rc == 0)
		return s;
	loop_off_wake(l, on_wake, s);
	pthread_cond_destroy(&s->idle);
	pthread_cond_destroy(&s->work);
	pthread_mutex_destroy(&s->files);
	pthread_mutex_destroy(&s->mu);
	free(s);
	errno = rc;
	return NULL;
}

bool saver_has_room(const struct saver *s)
{
	return s->n < SAVER_MAX;
}

int saver_busy(const struct saver *s)
{
	return s->n;
}

void saver_put(struct saver *s, struct saver_job *j)
{
	j->tries = 0;
	j->next = NULL;
	if (s->tail != NULL)
		s->tail->next = j;
	else
		s->head = j;
	s->tail = j;
	s->n++;
	loop_wake(s->l);
}

void saver_on_poke(struct saver *s, void (*fn)(void *arg), void *arg)
{
	pthread_mutex_lock(&s->mu);
	while (s->poking)
		pthread_cond_wait(&s->idle, &s->mu);
	s->poke = fn;
	s->poke_arg = arg;
	pthread_mutex_unlock(&s->mu);
}

void saver_poke(struct saver *s)
{
	pthread_mutex_lock(&s->mu);
	s->poked = true;
	pthread_cond_signal(&s->work);
	pthread_mutex_unlock(&s->mu);
}

void saver_lock(struct saver *s)
{
	if (s != NULL)
		pthread_mutex_lock(&s->files);
}

void saver_unlock(struct saver *s, bool sealed)
{
	if (s == NULL)
		return;
	if (sealed) {
		pthread_mutex_lock(&s->mu);
		s->sealed = true;
		pthread_mutex_unlock(&s->mu);
	}
	pthread_mutex_unlock(&s->files);
}

void saver_drain(struct saver *s)
{
	while (s->n > 0) {
		if (s->cur != NULL) {
			pthread_mutex_lock(&s->mu);
			while (!s->finished)
				pthread_cond_wait(&s->idle, &s->mu);
			pthread_mutex_unlock(&s->mu);
		}
		turn(s);
	}
}

void saver_free(struct saver *s)
{
	if (s == NULL)
		return;
	saver_drain(s);
	pthread_mutex_lock(&s->mu);
	s->quit = true;
	pthread_cond_signal(&s->work);
	pthread_mutex_unlock(&s->mu);
	pthread_join(s->th, NULL);
	loop_off_wake(s->l, on_wake, s);
	pthread_cond_destroy(&s->idle);
	pthread_cond_destroy(&s->work);
	pthread_mutex_destroy(&s->files);
	pthread_mutex_destroy(&s->mu);
	free(s);
}
