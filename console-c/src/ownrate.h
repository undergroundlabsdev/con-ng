/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ownrate: each user's changes of the own password, at most OWNRATE_MAX within OWNRATE_WINDOW_S
 * (Go's auth.ChangeRate): each costs a slow hash, a write of the users' file and a line of the
 * activity record. An administrator's reset is not counted.
 *
 * Used by one thread (the event loop's). now is a monotonic clock in seconds.
 */
#ifndef CONSOLE_C_OWNRATE_H
#define CONSOLE_C_OWNRATE_H

#include <stdbool.h>
#include <time.h>

#define OWNRATE_MAX 5
#define OWNRATE_WINDOW_S 600

struct ownrate;

/* NULL if memory runs out. */
struct ownrate *ownrate_new(void);
void ownrate_free(struct ownrate *r);

/* Whether the user has no change left now. */
bool ownrate_full(struct ownrate *r, const char *name, time_t now);
/* Count a change, before its slow part; false: none is left, or no memory to count it in. */
bool ownrate_take(struct ownrate *r, const char *name, time_t now);
/* Take back the last one of a change that was none: the current password was wrong. */
void ownrate_give(struct ownrate *r, const char *name);

#endif
