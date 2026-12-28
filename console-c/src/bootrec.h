/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * bootrec: the Opengear's boot record: whether the system in the NOR flash comes up healthy,
 * and when the second image (on the internal USB drive) is started in its place.
 *
 * It is an append-only list in one erase block, the flash partition con-ng-bootrec: an 8-byte
 * header, then entries of 4 bytes {type, arg, ~type, ~arg}. Adding an
 * entry only clears bits of erased words, so nothing is erased (or worn) at a boot; the
 * block is erased only when its 32 766 places are used up (over 15 000 boots), or when it
 * holds something else. con-flash empties it before a new image: an empty record
 * is a fresh start. An entry cut off by a power loss does not hold its own complement and
 * counts for nothing.
 */
#ifndef CONSOLE_C_BOOTREC_H
#define CONSOLE_C_BOOTREC_H

#include <stdbool.h>
#include <stddef.h>

#define BOOTREC_BLOCK 131072
#define BOOTREC_START 'S'     /* the flash's system started (not yet confirmed) */
#define BOOTREC_CONFIRM 'C'   /* ... and came up healthy */
#define BOOTREC_TRIAL 'T'     /* the next start: a drive's image, once (arg: which) */
#define BOOTREC_SECOND 'F'    /* the second image is being started (arg: 1 for a trial) */
#define BOOTREC_HEALTHY 'H'   /* ... and came up healthy (arg: 1 for a trial) */
#define BOOTREC_NOSECOND 'X'  /* ... could not be started (no drive, no whole image): the F
                               * just before it does not count */
#define BOOTREC_FLASH 'N'     /* back to the flash's system: everything before is forgotten */
#define BOOTREC_CHANGED 'U'   /* the settings were changed while a copy was in use (arg: the
                               * change's number, which the copies of it carry) */
#define BOOTREC_SETTLED 'V'   /* ... and the flash's settings have them, or it was decided */

#define BOOTREC_NEXT 0        /* a trial of images/next.bin */
#define BOOTREC_SECONDBIN 1   /* a trial of images/second.bin */

#define BOOTREC_MAX_STARTS 3  /* so many starts in a row unconfirmed: the second image */
#define BOOTREC_MAX_SECOND 2  /* so many starts of it in a row not healthy: from then on only
                               * after BOOTREC_AGAIN further starts of the flash's system */
#define BOOTREC_AGAIN 3
#define BOOTREC_AGAIN_PREFER 1 /* ... or this many, if it was healthy before */
#define BOOTREC_MAX_PREFER 8  /* so many in a row even then: nothing restarts by itself */
#define BOOTREC_COMPACT 64

struct bootrec {
	int starts;       /* the flash's system: starts since the last confirmed one */
	int second_fails; /* the second image: starts since it was last healthy */
	int since;        /* the flash's system: starts since the second image's last one */
	bool last_second; /* the last entry was such a start of the second image */
	bool changed;     /* settings changed on a copy, not yet in the flash's */
	int changed_n;    /* the last such change's number */
	bool trial;       /* a trial is asked for */
	int trial_of;
	bool prefer;      /* the second image took over and was healthy: it goes on */
	int entries, torn;
	size_t next;      /* where the next entry goes; BOOTREC_BLOCK: full */
	bool foreign;     /* the block holds something that is no record */
	bool blank;       /* erased */
};

/* What a block of BOOTREC_BLOCK bytes says. */
void bootrec_read(const unsigned char *block, struct bootrec *r);

enum bootrec_action { BOOTREC_GO_FLASH, BOOTREC_GO_SECOND, BOOTREC_GO_TRIAL };
/* What a start of the flash's system is to do. */
enum bootrec_action bootrec_decide(const struct bootrec *r);
/* Whether a start of the flash's system (counted already) that does not come up is to be
 * ended by a restart: only while that leads to a second image that has not failed too. A
 * power cycle still tries it again after some starts (bootrec_decide); restarts by themselves
 * end. */
bool bootrec_restart_helps(const struct bootrec *r);

bool bootrec_type_ok(int type);
void bootrec_entry(int type, int arg, unsigned char out[4]);
/* The entries that stand for r's state, for a block that was full and is made new (4
 * bytes each); their number. */
int bootrec_compact(const struct bootrec *r, unsigned char out[BOOTREC_COMPACT]);
extern const unsigned char bootrec_header[8];

#endif
