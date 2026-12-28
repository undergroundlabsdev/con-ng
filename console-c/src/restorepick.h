/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * restorepick: what a restore of the settings takes of the defined systems and of the USB consoles, for
 * each the settings and the rights by a choice of their own
 * (docs/superpowers/specs/2026-12-24-restore-choices-contract.md, sections 1, 2 and 4). A right goes only
 * to the device it was given for: a number is the same device in the backup and on the unit, or it is not.
 *
 * restorepick makes the files as they are to be in the private folder that has the backup's, before
 * anything of the unit's is touched. How far a mothership may go on the systems (mothership-systems.json) is
 * for all of them at once: it is the backup's with both choices, or where all systems are the same, and none
 * with systems it was not given for. What the login servers gave (user-rights.json) is not kept by this make.
 */
#ifndef CONSOLE_C_RESTOREPICK_H
#define CONSOLE_C_RESTOREPICK_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

enum {
	PICK_SYS_SETTINGS = 1 << 0,
	PICK_SYS_RIGHTS = 1 << 1,
	PICK_USB_SETTINGS = 1 << 2,
	PICK_USB_RIGHTS = 1 << 3,
};
#define PICK_SYS (PICK_SYS_SETTINGS | PICK_SYS_RIGHTS)
#define PICK_USB (PICK_USB_SETTINGS | PICK_USB_RIGHTS)
#define PICK_N 4
/* The choices' names, bit by bit, as a request's ("systems_settings") and as a command's words
 * ("systems-settings"). */
extern const char *const pick_fields[PICK_N];
extern const char *const pick_words[PICK_N];

/* users.json without the rights on numbers that change their device: in place before systems.json is */
#define PICK_USERS_FIRST ".users-first"

/* Which unit the backup is from (unitid.h). Not known to be this one's: a USB console told by its socket alone is
 * no same device, for sockets have the same names on every unit. */
enum pick_from { PICK_OURS, PICK_ANOTHER, PICK_UNTOLD };

#define PICK_NOTES 36 /* 18 of them for users left out of the system accounts */
struct picked {
	bool users;       /* users.json is to be put in place */
	bool users_first; /* and PICK_USERS_FIRST before the systems */
	bool defs, keys;  /* systems.json, system-keys.json */
	bool usb;         /* usb-consoles.json */
	bool mship;       /* mothership-systems.json, last of all; "none" is there before the systems change */
	bool mship_its;   /* the backup's own, which counts as restored */
	bool mship_skipped;
	unsigned sys_held, usb_held; /* the numbers that change their device (bit 0: 101, 201) */
	/* The sentences for people: what the backup has and was not chosen ("4 defined systems, ..."),
	 * by kind, NULL for nothing; and the others, each kind's in their order. */
	char *left_sys, *left_usb;
	struct {
		char *text;
		enum { PICK_ON_ALL, PICK_ON_SYS, PICK_ON_USB } on;
	} notes[PICK_NOTES];
	int nnotes;
};

/* The files of the backup are in tmp (missing: not in it), checked already where a choice of their kind is
 * on; the unit's are in state. chosen: PICK_... In tmp afterwards users.json, PICK_USERS_FIRST and
 * usb-consoles.json are as they are to be where *p says that they are put in place. 0, or with the
 * text -1 or, for a refusal, 1; *p is to be freed either way. */
int restorepick(const char *state, const char *tmp, unsigned chosen, enum pick_from from, bool root_is_user, struct picked *p,
		char *err, size_t errlen);
void picked_free(struct picked *p);
/* fn is called for each note: those of the whole, the systems', then the USB consoles', each kind beginning with its own
 * "Not restored: ". -1: no memory. */
/* One more, of what is neither: 0, -1 without memory. */
int picked_note(struct picked *p, const char *text);
int picked_notes(const struct picked *p, void (*fn)(void *arg, const char *note), void *arg);

/* For a copy of the settings that takes the unit's place whole (con-usb settings-to-flash NUMBER), at dir: what is not
 * chosen is made as in state, with the numbers whose log is held. Of a kind that state has no readable file
 * of, a copy of this same unit (same_unit) gives all of it, another's nothing. The unit's id stays. The systems' secrets
 * (systems-secrets.json) and keys go with the systems; another unit's secrets are never taken. */
int restorepick_copy(const char *state, const char *dir, unsigned chosen, bool same_unit, bool root_is_user,
		     struct picked *p, char *err, size_t errlen);

#endif
