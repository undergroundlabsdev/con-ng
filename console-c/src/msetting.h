/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * msetting: the unit's settings for its mothership beside the policy (mpolicy.h), each in a file
 * of its own in the console service's state directory, as console/internal/mpolicy (systems.go,
 * switch.go):
 *
 *   systems   how far a mothership may go on the defined systems: none (the default), watch,
 *             use or manage ("" for not set). mothership-systems.json: {"systems": "use"}
 *   restart   a switch: a mothership may restart this unit, off or on (off by default, and
 *             without a file). mothership-restart.json: {"restart":true,"for":"ID"}
 *   usb       a switch: a mothership sees and opens this unit's USB consoles. mothership-usb.json, likewise
 *   take-updates  a switch of three: a mothership may bring this unit updates of con-ng: off, once
 *             (one update, then off by itself) or on. mothership-updates.json:
 *             {"take-updates":"once","for":"ID"}; "off" with "for" as "update JOB" is a once that this
 *             update has used up (msetting_spend)
 *
 * A switch is on only for the mothership it was turned on for. ID is that of the joining: it is
 * in the service's own record that the unit has joined (MSOCK_JOINED: "joined ID", put there when a
 * switch is first turned on), which every leave and every join, an older con-ng's too, removes or
 * writes anew. (The SLC's service has a copy of the enrolment, and names the CA instead.) Nothing
 * con-uplink's account can write has a part in it.
 *
 * What a change lowers is in force at once also while the flash is full: it is held in RAM, in
 * the mothership socket's folder (FILE.held), and saved as soon as there is room (msetting_retry).
 * A file that is damaged is none, or off.
 */
#ifndef CONSOLE_C_MSETTING_H
#define CONSOLE_C_MSETTING_H

#include <stdbool.h>
#include <stddef.h>

#include "users.h" /* enum level */

enum msetting { MSET_SYSTEMS, MSET_RESTART, MSET_USB, MSET_UPDATES, MSET_COUNT };

struct msetting_kind {
	const char *file, *key;
	const char *what; /* a switch: what it lets mothership do; NULL: none */
	bool three; /* off, once, on: words in its file and in a backup's manifest */
};
extern const struct msetting_kind msettings[MSET_COUNT];

#define MSET_VALUE 8 /* of a value, with its NUL */
#define MSET_ID 33
#define MSET_NO_MOTHERSHIP                                                                         \
	"this unit has not joined a mothership: the switch is turned on for the one it has joined"

/* Where they are. */
struct msetting_at {
	const char *dir;     /* the service's state */
	const char *held;    /* the folder in RAM; NULL: nothing is held */
	const char *leaving; /* the mark that the unit leaves its mothership (msockd.h); NULL: none */
};

/* Whether w may have value ("" is a value of systems alone); -1 with Go's text. */
int msetting_valid(enum msetting w, const char *value, char *err, size_t errlen);

/* The value in force, in value: for systems as it is set ("" for not), for a switch "on" or "off" (or "once").
 * 0; -1 with the text (no NULL): the file is damaged, and value none or off; 1: lowered by one that
 * is held. */
int msetting_now(const struct msetting_at *a, enum msetting w, char value[MSET_VALUE], char *err, size_t errlen);
bool msetting_on(const struct msetting_at *a, enum msetting w); /* a switch */
enum level msetting_systems(const struct msetting_at *a);

/* Go's EncodeSystems: the file's text for a value of systems. */
void msetting_systems_text(const char *value, char *out, size_t size);
/* The word for value in a backup's manifest, and how much it allows (0: the least). */
const char *msetting_manifest(enum msetting w, const char *value);
int msetting_rank(enum msetting w, const char *value);
/* As msetting_now, of the file in dir alone, whatever is held (a backup's, a copy's). */
int msetting_file(const char *dir, enum msetting w, char value[MSET_VALUE], char *err, size_t errlen);

/* Whether the unit has joined a mothership, with the joining's id, "" for none yet. */
bool msetting_joined(const char *dir, char id[MSET_ID]);

/* Switch w off (or MSET_UPDATES to once) in dir's file, by one that holds the folder already (a restore). */
int msetting_lower(const char *dir, enum msetting w, const char *value, char *err, size_t errlen);

/* "once" of MSET_UPDATES turned off for the update job, which is about to use it; and put back, nothing
 * having come of that update (not if anybody has set anything since). On file, or -1. As msetting_set,
 * never on the event loop. */
int msetting_spend(const struct msetting_at *a, const char *job, char *err, size_t errlen);
int msetting_unspend(const struct msetting_at *a, const char *job, char *err, size_t errlen);

/* Set it: 0 saved; 1 not saved but what it lowers is held, with the text in err; -1 neither (errno
 * ENOENT: a switch turned on by a unit that has not joined). It writes to the flash and waits for
 * its folder: never on the event loop. */
int msetting_set(const struct msetting_at *a, enum msetting w, const char *value, char *err, size_t errlen);

/* What value lowers is in force from now on, before msetting_set. was: what msetting_unhold needs. */
struct msetting_held {
	bool ours, had;
	char value[MSET_VALUE];
};
void msetting_hold(const struct msetting_at *a, enum msetting w, const char *value, struct msetting_held *was);
/* The change is not to be made after all. */
void msetting_unhold(const struct msetting_at *a, enum msetting w, const struct msetting_held *was);

/* Whether w's file is there, off or on: a unit that joined before there was the switch has none (Go's Unasked). */
bool msetting_asked(const char *dir, enum msetting w);

/* Whether anything is held; and all that is, saved: 1 saved, 0 nothing was held, -1 not yet (the text
 * in err). Never waits. */
bool msetting_waits(const struct msetting_at *a);
int msetting_retry(const struct msetting_at *a, char *err, size_t errlen);

/* The switches' files removed: the unit leaves its mothership, or has joined one. */
void msetting_forget(const struct msetting_at *a);

#endif
