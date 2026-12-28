/* SPDX-License-Identifier: GPL-2.0-only */
/* refuse: see refuse.h. */
#include "refuse.h"

#include <string.h>

/* Compared as the file keeps them: whatever is written of a user counts, a field added to
 * struct user later too. Without the memory for it they are not known to be the same. */
static bool same_user(const struct user *a, const struct user *b)
{
	struct buf x = {.secret = true}, y = {.secret = true}; /* (hashes) */
	/* (but when a date was seen ahead of the clock: the service's own note, nobody's change) */
	struct user p = *a, q = *b;
	p.seen_ahead = q.seen_ahead = 0;
	store_user_json(&x, &p);
	store_user_json(&y, &q);
	bool same = !x.oom && !y.oom && x.len == y.len && memcmp(x.p, y.p, x.len) == 0 &&
		    memcmp(a->usb, b->usb, sizeof a->usb) == 0; /* (in a file of their own) */
	buf_free(&x);
	buf_free(&y);
	return same;
}

/* Whether u's entry is known to be good in both. */
static bool clear_of(const struct user *u, struct store *kept)
{
	const struct user *k = kept != NULL ? store_find(kept, u->name) : NULL;
	return k != NULL && same_user(u, k);
}

void refuse_list(struct store *now, struct store *kept, struct buf *refused, struct buf *let_in)
{
	int n;
	const struct user *u = store_users(now, &n);
	bool admin = false; /* one may log in without being let in for that */
	for (int i = 0; i < n; i++)
		admin |= strcmp(u[i].name, "root") == 0 || (u[i].role == ROLE_ADMIN && !store_left_out(now, &u[i]) && clear_of(&u[i], kept));
	for (int i = 0; i < n; i++) {
		if (clear_of(&u[i], kept))
			continue;
		bool let = strcmp(u[i].name, "root") == 0 || (!admin && u[i].role == ROLE_ADMIN);
		struct buf *to = let ? let_in : refused;
		buf_adds(to, u[i].name);
		buf_adds(to, "\n");
	}
}
