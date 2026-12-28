/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portmgr: changing a port's settings while the service runs, as the Go service's
 * portcfg.Manager.Set (contracts C1 §3, W §1.4 PUT /api/ports/{n}), and the activity
 * record's words for it (portops.SettingsRecord).
 *
 * portmgr_set, in Go's order:
 *   1. the settings are checked (portcfg_validate's texts);
 *   2. the port must be one the unit found ("there is no port %d");
 *   3. no two ports, those beyond the ones found included, may have SSH on one TCP port or
 *      the same name (portcfg_check_unique's texts);
 *   4. settings equal to the port's (Go's Config.Equal) change nothing at all;
 *   5. the hub is given them (hub_configure: the line reaches an open port at once, turning
 *      the port off ends its sessions, the people attached are told); a port that refuses
 *      the line: "the port refused the settings: ERR", nothing changed;
 *   6. ports.json is written whole (portcfg_save); if it cannot be: the hub's old settings
 *      put back (nobody told) and "the settings were not kept: ERR";
 *   7. the settings kept in memory, the port's log turned on or off (portlog_set_off), and
 *      the service log's line ("port %d set by %s: name %q, %v, on|off, SSH off|SSH on %d")
 *      given to say.
 * On any error the file, the settings in memory and the hub are as they were. (The plan's
 * brief put the save before the hub; the Go code's order is kept: the hub first, the file
 * second, the hub put back if the file cannot be written.)
 *
 * The listeners for SSH to the ports follow ports.json through root's half (C1 §2): nothing
 * here writes them. The port's alert texts and name go to its watch
 * (alerts.h) when either has changed.
 *
 * A struct portmgr is the event loop's (one thread).
 */
#ifndef CONSOLE_C_PORTMGR_H
#define CONSOLE_C_PORTMGR_H

#include <stddef.h>

#include "alerts.h"
#include "gojson.h"
#include "hub.h"
#include "portcfg.h"
#include "portlog.h"
#include "snapshot.h"

struct portmgr {
	/* port i + 1's settings in cfg[i]: n entries, those of the ports the unit found
	 * (nhubs) first, then those portcfg_load kept for ports beyond them */
	struct portcfg cfg[PORTCFG_MAX_PORTS];
	int n;
	char path[256];     /* ports.json */
	struct hub **hubs;  /* port i + 1 is hubs[i] */
	int nhubs;          /* the ports the unit found: 0 .. n */
	struct portlog *pl; /* NULL: no log storage */
	struct alerts *alerts; /* NULL: none raised */
	struct snapshots *snaps; /* what a port shows around its alerts; NULL: not kept */
	/* the service log (NULL: none) */
	void (*say)(void *arg, const char *line);
	void *say_arg;
};

/* Give port (from 1) the settings c on behalf of by (a user's name), as above. 0, or -1 with
 * the text in err. c is copied (its alert texts too). */
int portmgr_set(struct portmgr *m, int port, const struct portcfg *c, const char *by,
		char *err, size_t errlen);

/* portmgr_set in three parts, so that ports.json is written off the event loop (saver.h):
 *
 *   portmgr_change_new    a change of port to c (copied) on behalf of by; NULL: no memory
 *   portmgr_change_begin  (loop) steps 1 to 5: 0, or -1 with the text and nothing changed
 *   portmgr_change_write  (any thread) step 6's writing; nothing if the settings are the same
 *   portmgr_change_end    (loop; after a begin that gave 0) rc 0: step 7. Else the hub's old
 *                         settings put back, and err (write's text) becomes "the settings
 *                         were not kept: ERR"
 *   portmgr_change_free
 *
 * One change at a time from begin to end. Between them the hub has the new settings already
 * (Go's order), cfg the old ones. */
struct portmgr_change;
struct portmgr_change *portmgr_change_new(struct portmgr *m, int port, const struct portcfg *c,
					  const char *by);
int portmgr_change_begin(struct portmgr_change *ch, char *err, size_t errlen);
int portmgr_change_write(struct portmgr_change *ch, char *err, size_t errlen);
void portmgr_change_end(struct portmgr_change *ch, int rc, char *err, size_t errlen);
void portmgr_change_free(struct portmgr_change *ch);

/* The activity record's words for port given c, appended to out (Go's
 * portops.SettingsRecord: "port %d settings: name %q, %v, %s, SSH %d, log off %v, idle %d
 * min, device %q, %d alert texts"; SSH is ssh_at, 0 when off). */
void portmgr_record(struct buf *out, int port, const struct portcfg *c);

/* Whether two ports' settings are the same (Go's Config.Equal). */
bool portmgr_equal(const struct portcfg *a, const struct portcfg *b);

/* Tell the snapshots of port's settings, and its hub whether its output may be kept. */
void portmgr_snapshots(struct portmgr *m, int port);

#endif
