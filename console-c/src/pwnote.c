/* SPDX-License-Identifier: GPL-2.0-only */
/* pwnote: see pwnote.h. */
#include "pwnote.h"

#include <stdio.h>
#include <stdlib.h>

struct pwnote {
	struct loop *l;
	struct store *st;
	struct saver *sv;
	void (*say)(void *arg, const char *line);
	int64_t timer;
	bool busy;
	struct store_draft d;
	struct saver_job job;
};

static int note_begin(void *arg, char *err, size_t errlen)
{
	struct pwnote *n = arg;
	if (store_draft_begin(n->st, &n->d, err, errlen) != 0)
		return -1;
	return store_note_ahead(&n->d.d, err, errlen) < 0 ? -1 : 0;
}

static int note_write(void *arg, char *err, size_t errlen)
{
	return store_draft_write(&((struct pwnote *)arg)->d, err, errlen);
}

static void note_done(void *arg, int rc, const char *err)
{
	struct pwnote *n = arg;
	store_draft_end(n->st, &n->d, rc == 0);
	n->busy = false;
	if (rc != 0 && n->say != NULL) {
		char line[SAVER_ERR + 64];
		snprintf(line, sizeof line, "the password dates: %s", err);
		n->say(NULL, line);
	}
}

static void look(struct loop *l, void *arg)
{
	struct pwnote *n = arg;
	(void)l;
	if (n->busy || store_frozen(n->st) || !store_ahead(n->st) || !saver_has_room(n->sv))
		return;
	n->busy = true;
	n->job = (struct saver_job){.begin = note_begin, .write = note_write, .done = note_done, .arg = n};
	saver_put(n->sv, &n->job);
}

struct pwnote *pwnote_new(struct loop *l, struct store *st, struct saver *sv, long every,
			  void (*say)(void *arg, const char *line))
{
	struct pwnote *n = calloc(1, sizeof *n);
	if (n == NULL)
		return NULL;
	n->l = l;
	n->st = st;
	n->sv = sv;
	n->say = say;
	n->timer = loop_timer(l, every, true, look, n);
	if (n->timer < 0) {
		free(n);
		return NULL;
	}
	return n;
}

void pwnote_free(struct pwnote *n)
{
	if (n == NULL)
		return;
	loop_timer_cancel(n->l, n->timer);
	free(n);
}
