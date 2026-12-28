/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * unitid: which unit a settings backup is from (docs/superpowers/specs/2026-12-24-restore-choices-contract.md,
 * section 7). The file unit-id in the service's state directory: 32 lowercase hex digits and a newline, random, made
 * from nothing of the unit. A backup's manifest names it; no archive entry has it, no restore takes it over, and it
 * goes to no mothership, no page and no log.
 */
#ifndef CONSOLE_C_UNITID_H
#define CONSOLE_C_UNITID_H

#include <stdbool.h>
#include <stddef.h>

#define UNITID_FILE "unit-id"
#define UNITID_LEN 33 /* with the terminating NUL */

/* The id of the state directory dir; false: none, or not in that form (id is "" then). */
bool unitid_read(const char *dir, char id[UNITID_LEN]);
/* The id in a manifest, its first line "unit HEX"; false: none. */
bool unitid_in(const char *manifest, size_t len, char id[UNITID_LEN]);
/* A new one: 128 random bits. 0, or -1 with the text. */
int unitid_new(char id[UNITID_LEN], char *err, size_t errlen);
/* At the service's start: one is made if there is none. 0, or -1 with the text. */
int unitid_ensure(const char *dir, char *err, size_t errlen);

#endif
