/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sealing: what a store of the service needs to keep its secrets encrypted with the unit's master
 * key, as the Go service's console/internal/masterkey/store.go. con-consoled links no libcrypto:
 * con-key (key/con-key.c), started as a filter, seals and opens.
 *
 * systems, offbox and aaa each have a file that older images know, with the values in clear, and
 * one (or a field) with them sealed. Root's usr/lib/con-ng/key-form says which form is wanted, in
 * RUN/key/form: sealed only while every con-ng image the unit can start reads it. Whoever writes
 * asks at that moment, with the folder's lock held (safefile_lock), so that a change of the form
 * and a change of a value never cross.
 *
 * May be called on any thread but the service's main loop, which carries the serial ports: a question
 * waits for con-key (a fraction of a second at its start; SEALING_ANSWER_MS if it hangs). After one that
 * con-key did not answer, every other fails at once for a while (sealing_pause_ms), so that a start
 * with many logins waits once.
 */
#ifndef CONSOLE_C_SEALING_H
#define CONSOLE_C_SEALING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "gojson.h"

/* Whether secrets are to be written sealed. */
bool sealing_wanted(void);

/* Whether this system was not unpacked whole (S00second's RUN/not-whole): files are missing, so no
 * store of logins is written, in any form; they are read as they are. Then *err says so. */
bool sealing_not_whole(char *err, size_t errlen);

/* con-key at work, started by the first question; {0} to begin with. One seals, or opens. */
struct sealing {
	pid_t pid;
	int fd;
};
/* FAILED: nobody knows whether it can be opened (con-key does not answer, the key's file cannot be read,
 * con-key load has not ended): that passes, and is never taken for a lost login. */
enum sealing_why { SEALING_OK, SEALING_NO_KEY, SEALING_OTHER_KEY, SEALING_DAMAGED, SEALING_FAILED };

/* The text sealed (con-key has opened it again to be sure), or opened: malloc'd; NULL, and *why.
 * kind and the texts of bind (NULL at their end) say what it is and where it belongs. A text of
 * no bytes is itself. */
char *sealing_seal(struct sealing *s, const char *kind, const char *const *bind, const char *text, size_t len);
char *sealing_open(struct sealing *s, const char *kind, const char *const *bind, const char *sealed, size_t *len,
		   enum sealing_why *why);
void sealing_end(struct sealing *s);

#define SEALING_ANSWER_MS 30000 /* con-key's start on a busy unit; past it, it is ended */
extern int64_t sealing_pause_ms; /* changed by the tests alone */

/* The unit's key without asking con-key: SEALING_OK, with what tells its file from a later one in *st;
 * SEALING_NO_KEY; or SEALING_FAILED. */
enum sealing_why sealing_key(struct stat *st);
/* No key only because the chip it is in could not be read, or holds what con-ng does not know (con-key
 * load's state): the key may be there all the same, and no login may count as lost for good. */
bool sealing_unsure(void);

/* Why a sealed value cannot be used, for people: Go's texts. */
const char *sealing_text(enum sealing_why why);

/* The two files of a store in dir, plain and sealed, NULL for one that is not to be there: first the
 * form that is wanted, read back, and only then the other; cut off in between, both hold the value.
 * What a file held before is overwritten once it is replaced. With the lock held; wanted: the form
 * (sealing_wanted), asked for once in a write. */
int sealing_put_both(const char *dir, bool wanted, const char *plain_name, const struct buf *plain, const char *sealed_name,
		     const struct buf *sealed, char *err, size_t errlen);
/* One of them (NULL: removed). */
int sealing_put(const char *path, const struct buf *data, char *err, size_t errlen);

#endif
