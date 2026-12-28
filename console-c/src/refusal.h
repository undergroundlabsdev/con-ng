/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refusal: refusals recorded sparingly, as console/internal/refusal (design 5.4): a
 * mothership looping on a refused request must not push everything else out of a log.
 */
#ifndef CONSOLE_C_REFUSAL_H
#define CONSOLE_C_REFUSAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define REFUSAL_MOST 64       /* bytes of a value mothership sent, in a line */
#define REFUSAL_EVERY_MS 5000 /* at most one line in this time */

/* Whether a line may be written now (now_ms: a monotonic clock) and, if so, what to add to
 * its end in more: " (and N more refused)" or "". All zero to start. */
struct refusal {
	int64_t last_ms;
	bool any;
	int held;
};
bool refusal_let(struct refusal *r, int64_t now_ms, char *more, size_t morelen);

/* s in out, at most REFUSAL_MOST bytes: cut at a character with "..." when longer. */
const char *refusal_clip(const char *s, char out[REFUSAL_MOST + 1]);

#endif
