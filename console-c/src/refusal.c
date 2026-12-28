/* SPDX-License-Identifier: GPL-2.0-only */
/* refusal: see refusal.h. */
#include "refusal.h"

#include <stdio.h>
#include <string.h>

bool refusal_let(struct refusal *r, int64_t now_ms, char *more, size_t morelen)
{
	if (r->any && now_ms - r->last_ms < REFUSAL_EVERY_MS) {
		r->held++;
		return false;
	}
	more[0] = '\0';
	if (r->held > 0)
		snprintf(more, morelen, " (and %d more refused)", r->held);
	r->last_ms = now_ms;
	r->any = true;
	r->held = 0;
	return true;
}

const char *refusal_clip(const char *s, char out[REFUSAL_MOST + 1])
{
	size_t n = strlen(s);
	if (n <= REFUSAL_MOST) {
		memcpy(out, s, n + 1);
		return out;
	}
	size_t cut = REFUSAL_MOST - 3;
	while (cut > 0 && ((unsigned char)s[cut] & 0xc0) == 0x80)
		cut--;
	memcpy(out, s, cut);
	memcpy(out + cut, "...", 4);
	return out;
}
