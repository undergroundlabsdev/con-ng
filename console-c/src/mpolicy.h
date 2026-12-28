/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mpolicy: the unit's policy for mothership (design 5.1), as console/internal/mpolicy, with
 * its texts: what mothership may do on this unit, whoever it acts for. It is set on the unit
 * only, and kept in mothership-policy.json in the console service's state directory:
 *
 *   ports none|watch|use|manage, shell|updates|restore|admin off|on; "" is not set
 *
 * A value not set follows the default: ports use, shell on (off while the unit reaches
 * mothership over the Internet), the others off. A file that is damaged gives an error and
 * the closed policy (nothing allowed).
 */
#ifndef CONSOLE_C_MPOLICY_H
#define CONSOLE_C_MPOLICY_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"
#include "users.h" /* enum level */

#define MPOLICY_FILE "mothership-policy.json"
#define MPOLICY_HELD "policy-held.json" /* in the mothership socket's directory */
#define MPOLICY_KEYS 5
#define MPOLICY_ADMIN 4 /* admin's place among them */

/* The keys in the order they are shown: ports, shell, updates, restore, admin. */
extern const char *const mpolicy_keys[MPOLICY_KEYS];

struct mpolicy {
	char v[MPOLICY_KEYS][8]; /* by key; "" for one not set */
};

/* Set key to value ("" unsets it), checked: 0, or -1 with Go's text and *p unchanged. */
int mpolicy_set(struct mpolicy *p, const char *key, const char *value, char *err, size_t errlen);

/* *p with the values not set filled with the defaults. */
struct mpolicy mpolicy_effective(const struct mpolicy *p, bool internet);

/* The closed policy. */
struct mpolicy mpolicy_closed(void);

bool mpolicy_equal(const struct mpolicy *a, const struct mpolicy *b);

/* What the ports value lets mothership do at most (LEVEL_NONE .. LEVEL_MANAGE). */
enum level mpolicy_ports(const struct mpolicy *p);

/* A policy from a file's bytes: Go's Decoder, strict, then
 * Validate. 0, or -1 with the text (no path) and *p unchanged. */
int mpolicy_parse(const char *data, size_t len, struct mpolicy *p, char *err, size_t errlen);

/* The same for a request's body: the decoder's errors as the web UI's requests have them
 * ("not a request this takes: ..."). */
int mpolicy_parse_request(const char *data, size_t len, struct mpolicy *p, char *err,
			  size_t errlen);

/* The policy at path: nothing set without a file. -1 with the text in err and *p the closed
 * policy when it cannot be read; errno then says why (EACCES) or is EINVAL. */
int mpolicy_load(const char *path, struct mpolicy *p, char *err, size_t errlen);

/* The file's bytes for *p (MarshalIndent and a newline), and written at path, 0600; by root,
 * the file is the directory's owner's before it has its name. */
void mpolicy_encode(struct buf *out, const struct mpolicy *p);
int mpolicy_write_owned(const char *path, const char *data, size_t len, char *err, size_t errlen); /* any file so */
int mpolicy_save(const char *path, const struct mpolicy *p, char *err, size_t errlen);

/* A policy set while the settings cannot be saved (their flash is full) must not wait for
 * room: what it lowers is in force at once, from a copy at held, which is in RAM where only
 * the service and root write. The service tries the save again every few seconds
 * (mpolicy_retry), so that what is lowered outlives a restart of the unit too; that, or the next
 * policy that is saved, ends it. held may be NULL: there is no such copy. */

/* The policy in force: mpolicy_load's, lowered by the one held. 0; -1 as mpolicy_load; 1 if
 * one is held, with the text for the administrator in err. */
int mpolicy_now(const char *path, const char *held, struct mpolicy *p, char *err, size_t errlen);

/* The administrator's text for a policy that is held but not saved, for the reason why. */
void mpolicy_not_saved(char *err, size_t errlen, const char *why);

/* Set it: 0 saved; 1 not saved but held, with the text in err; -1 neither, the text in err. */
/* (Changes of anything in path's folder take turns: safefile_lock, waited for at most
 * MPOLICY_LOCK_MS. It writes to the flash: never on the event loop.) */
#define MPOLICY_LOCK_MS 20000
int mpolicy_change(const char *path, const char *held, const struct mpolicy *p, char *err,
		   size_t errlen);

/* One key set to value (mpolicy_set) on top of what is in force when it is its turn: as
 * mpolicy_change, or -1 with mpolicy_set's text. */
int mpolicy_change_key(const char *path, const char *held, const char *key, const char *value, char *err,
		       size_t errlen);

/* What p lowers is in force from now on, before it is saved: held in RAM, with what is held
 * already. 0; 1: *was was held before (to go back to, if p is not to be saved after all); -1. */
int mpolicy_hold(const char *held, const struct mpolicy *p, struct mpolicy *was, char *err, size_t errlen);

/* Save what is in force by the one held: the policy on file, lowered. What the held one raises is
 * not saved: it was never in force, and the file may have changed since. 1 saved, and nothing is
 * held any more; 0 nothing is held; -1 not yet (the text in err). Never waits. Tried again after
 * mpolicy_retry_pause(the pause before, 0 at first) ms: the flash may be full for long. */
#define MPOLICY_RETRY_MS 5000
#define MPOLICY_RETRY_MAX_MS 60000
int64_t mpolicy_retry_pause(int64_t was);
int mpolicy_retry(const char *path, const char *held, char *err, size_t errlen);

/* In words: "ports watch, shell (default), ...". */
void mpolicy_words(struct buf *out, const struct mpolicy *p);

/* As a JSON object on one line: Go's order of the struct's fields, or (sorted) of a map's
 * keys, as the hello has it. */
void mpolicy_json(struct buf *out, const struct mpolicy *p, bool sorted);

#endif
