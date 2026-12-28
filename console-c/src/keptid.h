/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * keptid: the ids of what mothership shows beside the serial ports, the defined systems (sysid.h) and the USB
 * consoles (usbmid.h): Go's package keptid, which has the rules (docs/superpowers/specs/
 * 2026-12-24-mothership-round-design.md, 6 and 14). An id is random, 32 hex digits, and gives no right. It is in the
 * owner's file, and a second time in a file of its own, with a mark of what it belongs to, for a con-ng from before
 * the ids, which drops them from the first.
 */
#ifndef CONSOLE_C_KEPTID_H
#define CONSOLE_C_KEPTID_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

#define KEPTID_LEN 33       /* with the NUL */
#define KEPTID_MARK_LEN 97
#define KEPTID_MAX 16       /* of a kind */
#define KEPTID_FACTS 400    /* the most bytes of a mark's facts, with their lengths */

struct keptid {
	int n;
	char id[KEPTID_LEN], mark[KEPTID_MARK_LEN]; /* mark "": the unit has no id of its own, or it is not known */
};

bool keptid_valid(const char *id);
/* What the facts say, for who knows the unit's id; none can be read in it. */
void keptid_mark(const char *unit, const char *const *facts, int nfacts, char out[KEPTID_MARK_LEN]);
/* What dir/file has under member, of the numbers from first on; 0 for a file that is not as it is written. */
int keptids_read(const char *dir, const char *file, const char *member, int first, struct keptid kept[KEPTID_MAX]);
/* Go's Take, for the n items at v. 1: one is another than before, 0: none is; -1: no random numbers. */
int keptids_take(struct keptid *v, int n, const struct keptid *kept, int nkept, bool restore, char *err, size_t errlen);
/* The file's text for v. */
void keptids_encode(struct buf *b, const char *member, const struct keptid *v, int n);
/* dir/file with that text, written if it has not got it. 0, or -1 with the text. */
int keptids_write(const char *dir, const char *file, const struct buf *text, char *err, size_t errlen);

#endif
