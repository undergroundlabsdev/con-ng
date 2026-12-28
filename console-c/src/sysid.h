/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysid: the defined systems' permanent ids, by which a mothership knows a system whatever becomes of its number
 * (Go's systems/id.go; keptid.h has the rules). They are in systems.json, and a second time in SYSTEMS_IDS_FILE.
 */
#ifndef CONSOLE_C_SYSID_H
#define CONSOLE_C_SYSID_H

#include <stdbool.h>
#include <stddef.h>

#include "keptid.h"
#include "sysdef.h"

#define SYSTEMS_IDS_FILE "systems-ids.json"
#define SYSID_MARK_LEN KEPTID_MARK_LEN

bool sysid_valid(const char *id);
/* What the system is, for who knows the unit's id. */
void sysid_mark(const char *unit, const struct sysdef *d, char out[SYSID_MARK_LEN]);
/* Those in dir's second file; 0 for a file that is not as it is written. */
int sysids_read(const char *dir, struct keptid kept[SYS_MAX]);
/* Go's TakeIDs, for the systems defs has. 1: one is another than before, 0: none is; -1: no random numbers. */
int sysids_take(struct sysdef defs[SYS_MAX], const bool has[SYS_MAX], const struct keptid *kept, int nkept,
		const char *unit, bool restore, char *err, size_t errlen);
/* dir's second file as defs have them, written if it is not so already. 0, or -1 with the text. */
int sysids_write(const char *dir, const struct sysdef defs[SYS_MAX], const bool has[SYS_MAX], char *err, size_t errlen);

#endif
