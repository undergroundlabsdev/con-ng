/* SPDX-License-Identifier: GPL-2.0-only */
/* webauth: see webauth.h. The model is W/web.go's hashSlot and the password checks of login
 * and changePassword; the threads' pattern is pamd's worker. */
#include "webauth.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypt6.h"
#include "safefile.h"

enum sstate {
	S_FREE,    /* the loop's: no job */
	S_QUEUED,  /* given, its thread not yet on it */
	S_RUNNING, /* its thread's */
	S_DONE,    /* the result is in, for the loop to give to done */
};

enum kind { K_CHECK, K_CHANGE, K_HASH };

struct slot {
	struct webauth *w;
	pthread_t th;
	bool started;
	enum sstate st; /* under w->mu */
	enum kind kind;
	/* the job: the loop's while S_FREE, the thread's from S_QUEUED to S_DONE */
	char pw[CRYPT6_MAX_PASSWORD + 1];
	bool pw_long;
	char hash[128];
	char newpw[CRYPT6_MAX_PASSWORD + 1];
	bool new_long;
	struct pwlook *look; /* the caller's; NULL: none */
	/* the result */
	bool ok;
	char newhash[128];
	char err[128];
	webauth_done_fn done;
	webauth_change_fn done_change;
	void *arg;
};

struct webauth {
	struct loop *l;
	pthread_mutex_t mu;
	pthread_cond_t cv;
	bool quit, stopped;
	int (*check)(void *arg, const char *pw, const char *hash);
	void *check_arg;
	void (*hold)(void *arg);
	void *hold_arg;
	struct slot slot[WEBAUTH_SLOTS];
};

static void wipe(struct slot *s)
{
	explicit_bzero(s->pw, sizeof s->pw);
	explicit_bzero(s->hash, sizeof s->hash);
	explicit_bzero(s->newpw, sizeof s->newpw);
	explicit_bzero(s->newhash, sizeof s->newhash);
	s->err[0] = '\0';
	s->pw_long = s->new_long = s->ok = false;
	s->look = NULL;
	s->done = NULL;
	s->done_change = NULL;
	s->arg = NULL;
}

static int real_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	return crypt6_check(pw, hash);
}

/* The job of slot s, on its thread: nothing but the hashing (never the store, nor anything
 * else of the loop's). */
static void run_job(struct slot *s, int (*check)(void *, const char *, const char *), void *carg)
{
	if (s->kind == K_HASH)
		s->ok = true;
	else
		s->ok = !s->pw_long && check(carg, s->pw, s->hash) == 1;
	if (s->kind == K_CHECK || !s->ok)
		return;
	if (s->new_long) {
		snprintf(s->err, sizeof s->err, "the password is too long");
	} else if (s->newpw[0] == '\0') {
		snprintf(s->err, sizeof s->err, "the password is empty");
	} else if (s->look != NULL && pwlook_run(s->look, s->newpw, check, carg)) {
		pwlook_text(s->look, s->err, sizeof s->err);
	} else if (crypt6_hash(s->newpw, s->newhash) != 0) {
		snprintf(s->err, sizeof s->err, "%s", safefile_errstr(errno));
		explicit_bzero(s->newhash, sizeof s->newhash);
	}
}

static void *worker(void *arg)
{
	struct slot *s = arg;
	struct webauth *w = s->w;
	pthread_mutex_lock(&w->mu);
	for (;;) {
		while (s->st != S_QUEUED && !w->quit)
			pthread_cond_wait(&w->cv, &w->mu);
		if (w->quit)
			break;
		s->st = S_RUNNING;
		int (*check)(void *, const char *, const char *) = w->check != NULL ? w->check : real_check;
		void *carg = w->check_arg;
		void (*hold)(void *) = w->hold;
		void *harg = w->hold_arg;
		pthread_mutex_unlock(&w->mu);
		if (hold != NULL)
			hold(harg);
		run_job(s, check, carg);
		pthread_mutex_lock(&w->mu);
		s->st = S_DONE;
		pthread_mutex_unlock(&w->mu);
		loop_wake(w->l); /* a full pipe is a wake-up on its way */
		pthread_mutex_lock(&w->mu);
	}
	pthread_mutex_unlock(&w->mu);
	return NULL;
}

/* Give each finished job's result to its done (the loop's thread). */
static void deliver(struct webauth *w, bool shutting)
{
	for (int i = 0; i < WEBAUTH_SLOTS; i++) {
		struct slot *s = &w->slot[i];
		pthread_mutex_lock(&w->mu);
		enum sstate st = s->st;
		pthread_mutex_unlock(&w->mu);
		if (!(st == S_DONE || (shutting && st == S_QUEUED)))
			continue;
		/* the result out of the slot, the slot free and wiped, then done (which may
		 * give the next job) */
		bool ok = s->ok && !shutting;
		enum kind kind = s->kind;
		char newhash[128] = "", err[128] = "";
		if (ok) {
			memcpy(newhash, s->newhash, sizeof newhash);
			memcpy(err, s->err, sizeof err);
		}
		webauth_done_fn done = s->done;
		webauth_change_fn done_change = s->done_change;
		void *arg = s->arg;
		wipe(s);
		pthread_mutex_lock(&w->mu);
		s->st = S_FREE;
		pthread_mutex_unlock(&w->mu);
		if (kind != K_CHECK)
			done_change(arg, ok, newhash, err);
		else
			done(arg, ok);
		explicit_bzero(newhash, sizeof newhash);
	}
}

static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	deliver(arg, false);
}

struct webauth *webauth_new(struct loop *l)
{
	struct webauth *w = calloc(1, sizeof *w);
	if (w == NULL)
		return NULL;
	w->l = l;
	if (pthread_mutex_init(&w->mu, NULL) != 0) {
		free(w);
		return NULL;
	}
	if (pthread_cond_init(&w->cv, NULL) != 0) {
		pthread_mutex_destroy(&w->mu);
		free(w);
		return NULL;
	}
	if (loop_on_wake(l, on_wake, w) != 0)
		goto fail;
	pthread_attr_t attr;
	if (pthread_attr_init(&attr) != 0)
		goto fail;
	/* 64 KiB: crypt_r's state is on the heap (crypt6); a C library that wants more for
	 * its stacks keeps its own default */
	(void)pthread_attr_setstacksize(&attr, WEBAUTH_STACK);
	for (int i = 0; i < WEBAUTH_SLOTS; i++) {
		w->slot[i].w = w;
		int rc = pthread_create(&w->slot[i].th, &attr, worker, &w->slot[i]);
		if (rc != 0) {
			pthread_attr_destroy(&attr);
			errno = rc;
			goto fail;
		}
		w->slot[i].started = true;
	}
	pthread_attr_destroy(&attr);
	return w;
fail: {
	int e = errno;
	webauth_stop(w);
	loop_off_wake(l, on_wake, w);
	pthread_cond_destroy(&w->cv);
	pthread_mutex_destroy(&w->mu);
	free(w);
	errno = e;
	return NULL;
}
}

static struct slot *free_slot(const struct webauth *w)
{
	if (w->stopped)
		return NULL;
	struct slot *found = NULL;
	pthread_mutex_lock((pthread_mutex_t *)&w->mu);
	for (int i = 0; i < WEBAUTH_SLOTS && found == NULL; i++)
		if (w->slot[i].st == S_FREE)
			found = (struct slot *)&w->slot[i];
	pthread_mutex_unlock((pthread_mutex_t *)&w->mu);
	return found;
}

bool webauth_has_room(const struct webauth *w)
{
	return free_slot(w) != NULL;
}

bool webauth_may_look(const struct webauth *w)
{
	bool free_now = true;
	pthread_mutex_lock((pthread_mutex_t *)&w->mu);
	for (int i = 0; i < WEBAUTH_SLOTS; i++) /* (look: the loop's, as is st but for its progress) */
		free_now &= w->slot[i].st == S_FREE || w->slot[i].look == NULL;
	pthread_mutex_unlock((pthread_mutex_t *)&w->mu);
	return free_now;
}

int webauth_busy(const struct webauth *w)
{
	int n = 0;
	pthread_mutex_lock((pthread_mutex_t *)&w->mu);
	for (int i = 0; i < WEBAUTH_SLOTS; i++)
		n += w->slot[i].st != S_FREE;
	pthread_mutex_unlock((pthread_mutex_t *)&w->mu);
	return n;
}

/* Copy a password into a slot's buffer: too long is a flag, never a cut. */
static void put_pw(char *dst, bool *too_long, const char *pw)
{
	size_t n = strlen(pw);
	*too_long = n > CRYPT6_MAX_PASSWORD;
	if (!*too_long)
		memcpy(dst, pw, n + 1);
	else
		dst[0] = '\0';
}

static int give(struct webauth *w, enum kind kind, const char *pw, const char *hash,
		const char *newpw, struct pwlook *look, webauth_done_fn done, webauth_change_fn done_change,
		void *arg)
{
	struct slot *s = free_slot(w);
	if (look != NULL && look->n == 0)
		look = NULL;
	if (s == NULL || (look != NULL && !webauth_may_look(w)))
		return -1;
	s->look = look;
	s->kind = kind;
	put_pw(s->pw, &s->pw_long, pw);
	if (strlen(hash) < sizeof s->hash)
		memcpy(s->hash, hash, strlen(hash) + 1);
	else
		s->hash[0] = '\0'; /* no hash the store keeps: never right */
	if (newpw != NULL)
		put_pw(s->newpw, &s->new_long, newpw);
	s->done = done;
	s->done_change = done_change;
	s->arg = arg;
	pthread_mutex_lock(&w->mu);
	s->st = S_QUEUED;
	pthread_cond_broadcast(&w->cv);
	pthread_mutex_unlock(&w->mu);
	return 0;
}

int webauth_check(struct webauth *w, const char *pw, const char *hash, webauth_done_fn done,
		  void *arg)
{
	return give(w, K_CHECK, pw, hash, NULL, NULL, done, NULL, arg);
}

int webauth_change(struct webauth *w, const char *pw, const char *hash, const char *newpw,
		   struct pwlook *look, webauth_change_fn done, void *arg)
{
	return give(w, K_CHANGE, pw, hash, newpw, look, NULL, done, arg);
}

int webauth_hash(struct webauth *w, const char *pw, struct pwlook *look, webauth_change_fn done, void *arg)
{
	return give(w, K_HASH, "", "", pw, look, NULL, done, arg);
}

void webauth_set_check(struct webauth *w, int (*check)(void *arg, const char *pw, const char *hash),
		       void *arg)
{
	pthread_mutex_lock(&w->mu);
	w->check = check;
	w->check_arg = arg;
	pthread_mutex_unlock(&w->mu);
}

void webauth_set_hold(struct webauth *w, void (*hold)(void *arg), void *arg)
{
	pthread_mutex_lock(&w->mu);
	w->hold = hold;
	w->hold_arg = arg;
	pthread_mutex_unlock(&w->mu);
}

void webauth_stop(struct webauth *w)
{
	if (w == NULL || w->stopped)
		return;
	pthread_mutex_lock(&w->mu);
	w->quit = true;
	pthread_cond_broadcast(&w->cv);
	pthread_mutex_unlock(&w->mu);
	for (int i = 0; i < WEBAUTH_SLOTS; i++)
		if (w->slot[i].started)
			pthread_join(w->slot[i].th, NULL);
	w->stopped = true;
}

void webauth_free(struct webauth *w)
{
	if (w == NULL)
		return;
	webauth_stop(w);
	loop_off_wake(w->l, on_wake, w);
	deliver(w, true);
	pthread_cond_destroy(&w->cv);
	pthread_mutex_destroy(&w->mu);
	explicit_bzero(w, sizeof *w);
	free(w);
}
