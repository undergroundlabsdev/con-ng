/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pushkeep: keeps, for the console service, the users that mothership gives the unit, as
 * console/internal/pushkeep with its texts (sections 3, 4, 7 and 12 of
 * docs/superpowers/specs/2026-12-25-pushed-users-design.md): the switch and the key pair (pushsw.h), the
 * list as it came, encrypted, and the list in use, in the store of users (users.h) and in memory
 * (PUSHED_FILE), where root's half finds it.
 *
 * The files are the truth: con-mothership, con-reset and a leave change them beside the service, which looks
 * at them every second. Nothing here is asked at a login.
 *
 * All that may wait (the flash, con-key, con-uplink's program as the helper that opens a list) is done by
 * one thread of its own; what it finds is handed to the event loop in order. The functions here are the
 * loop's.
 */
#ifndef CONSOLE_C_PUSHKEEP_H
#define CONSOLE_C_PUSHKEEP_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"
#include "loop.h"
#include "pushsw.h"
#include "users.h"

#define PUSHKEEP_HELPER "/usr/bin/con-uplink"
#define PUSHKEEP_EVERY_MS 10000 /* a list is begun at most so often */
#define PUSHKEEP_LOOK_MS 1000
#define PUSHKEEP_HELPER_MS 30000
/* What must be free for a list to be taken: the helper and the list held twice take about 1.5 MB. */
#define PUSHKEEP_LEAST_KB 6144
#define PUSHKEEP_BLOCK_MAX (PUSHED_BYTES_MAX + 6327) /* pushbox.h's overhead */
#define PUSHKEEP_BUSY "busy" /* link.Busy */
#define PUSHKEEP_OFF "this unit takes no users from a mothership"
#define PUSHKEEP_NOT_STORED "not stored"

#define PUSHKEEP_NO_ADMIN "first give this unit an administrator of its own with a password of his own: neither the factory one nor one still to be changed"

struct pushkeep_cfg {
	const char *state;  /* the service's folder */
	const char *run;    /* the list in clear: PUSHED_FILE */
	const char *helper; /* NULL: PUSHKEEP_HELPER */
	const char *ca;     /* PUSHSW_CA in con-uplink's folder */
	struct loop *l;
	struct store *store;
	/* The most that people of mothership get here (struct pushed_list's). On the loop. */
	void (*most)(void *arg, int *ports, int *systems);
	/* All on the loop: an event for the activity record; an alert, whose detail stays in the unit's log. */
	void (*record)(void *arg, const char *text);
	void (*alert)(void *arg, const char *text, const char *detail);
	void *arg;
	long every_ms, look_ms, helper_ms; /* tests; 0: the defaults */
};

struct pushkeep;

/* Looks once, without opening anything, and puts the list in use that is there from the service's last run:
 * local logins wait for nothing more. cfg's texts are kept as they are. NULL: no memory, or no thread. */
struct pushkeep *pushkeep_new(const struct pushkeep_cfg *cfg);
/* The thread ends first (a helper at work is ended). Whoever waits is told that the service ends. NULL: nothing. */
void pushkeep_free(struct pushkeep *k);

/* Take a list (block is malloc'd and pushkeep's from here): done is told the answer for mothership, NULL for
 * ok, once, on the loop. false: there is a list at work and one that waits, or too little memory, and the
 * block is the caller's still. */
/* coming: how many blocks are being read. */
typedef void (*pushkeep_done)(void *arg, const char *err);
bool pushkeep_room(const struct pushkeep *k, int coming);
bool pushkeep_take(struct pushkeep *k, unsigned char *block, size_t len, pushkeep_done done, void *arg);
/* Whoever arg is has gone: a list of his that is not begun yet is dropped, and done not called. */
void pushkeep_drop(struct pushkeep *k, const void *arg);

/* The switch set for the page: done once, with why not. allowed is asked on the loop just before anything is
 * written: false, and nothing is (it has the reason itself, and done is called with ""). */
void pushkeep_set(struct pushkeep *k, enum pushsw_level level, const char *fingerprint, bool (*allowed)(void *arg),
		  pushkeep_done done, void *arg);

/* Go's State as JSON, and with it the CA's fingerprint, if there is one: {"state":{...},"ca":"..."}. */
void pushkeep_json(struct pushkeep *k, struct buf *b);
/* What mothership is told (the link's users-key), and a mark that changes with it. */
#define PUSHKEEP_MARK 17
void pushkeep_told(struct pushkeep *k, struct buf *b, char mark[PUSHKEEP_MARK]);

/* Without the service (con-consoled policy users): the switch set to level. own: pushkeep_own_admin. */
int pushkeep_switch(const char *state, const char *helper, const char *ca, bool own, enum pushsw_level level,
		    const char *fingerprint, char *err, size_t errlen);
/* Whether the unit has an administrator of its own with a password of his own: neither the factory one nor
 * one still to be changed. It takes a password check for each: not on the loop. */
bool pushkeep_own_admin(struct store *s);

#endif
