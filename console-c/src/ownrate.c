/* SPDX-License-Identifier: GPL-2.0-only */
/* ownrate: see ownrate.h. */
#include "ownrate.h"

#include <stdlib.h>
#include <string.h>

struct who {
	char *name;
	time_t at[OWNRATE_MAX]; /* oldest first */
	int n;
};

struct ownrate {
	struct who *v;
	size_t n, cap;
};

struct ownrate *ownrate_new(void)
{
	return calloc(1, sizeof(struct ownrate));
}

void ownrate_free(struct ownrate *r)
{
	if (r == NULL)
		return;
	for (size_t i = 0; i < r->n; i++)
		free(r->v[i].name);
	free(r->v);
	free(r);
}

/* The user's place, or NULL; the changes whose window is over are dropped first, for all, and
 * so are the users with none left. */
static struct who *find(struct ownrate *r, const char *name, time_t now)
{
	struct who *found = NULL;
	size_t kept = 0;
	for (size_t i = 0; i < r->n; i++) {
		struct who w = r->v[i];
		int over = 0;
		while (over < w.n && now - w.at[over] >= OWNRATE_WINDOW_S)
			over++;
		w.n -= over;
		memmove(w.at, w.at + over, (size_t)w.n * sizeof w.at[0]);
		if (w.n == 0) {
			free(w.name);
			continue;
		}
		r->v[kept] = w;
		if (strcmp(w.name, name) == 0)
			found = &r->v[kept];
		kept++;
	}
	r->n = kept;
	return found;
}

bool ownrate_full(struct ownrate *r, const char *name, time_t now)
{
	const struct who *w = find(r, name, now);
	return w != NULL && w->n == OWNRATE_MAX;
}

bool ownrate_take(struct ownrate *r, const char *name, time_t now)
{
	struct who *w = find(r, name, now);
	if (w == NULL) {
		if (r->n == r->cap) {
			size_t c = r->cap ? r->cap * 2 : 4;
			struct who *v = realloc(r->v, c * sizeof *v);
			if (v == NULL)
				return false;
			r->v = v;
			r->cap = c;
		}
		w = &r->v[r->n];
		*w = (struct who){.name = strdup(name)};
		if (w->name == NULL)
			return false;
		r->n++;
	}
	if (w->n == OWNRATE_MAX)
		return false;
	w->at[w->n++] = now;
	return true;
}

void ownrate_give(struct ownrate *r, const char *name)
{
	for (size_t i = 0; i < r->n; i++)
		if (strcmp(r->v[i].name, name) == 0 && r->v[i].n > 0)
			r->v[i].n--;
}
