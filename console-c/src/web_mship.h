/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_mship: the Mothership tab's routes, as console/internal/web/mothership.go, with its
 * texts (all of them administrators' only):
 *
 *   GET  /api/mothership           the status file con-uplink keeps, as it is;
 *                                  {"configured":false} when the unit is not enrolled (no
 *                                  mothership.json in con-uplink's directory), and with
 *                                  "enrolled":true when it is but con-uplink has not said so
 *   POST /api/mothership/join      {address, name, code, fingerprint, internet}: con-uplink
 *                                  join, the code on its standard input (on no command line,
 *                                  in no record)
 *   POST /api/mothership/leave     the mark ctx.leaving: from then on con-uplink's account is
 *                                  served nothing, and root (console-sync, S70console) ends
 *                                  its processes, removes its files and then the mark, which
 *                                  is what is answered. Nothing of that account's is needed
 *                                  or asked: it may have been taken over
 *   POST /api/mothership/internet  {"on": bool}: con-uplink internet on|off
 *   GET  /api/mothership/policy    the unit's policy for mothership (mpolicy.h)
 *   PUT  /api/mothership/policy    sets it, whole; one at a time (else 409). What it lowers is
 *                                  in force at once, held in RAM until it is on the flash
 *   PUT  /api/mothership/users     {"level":off|ordinary|administrators,"fingerprint":of the mothership's CA}: whether
 *                                  people from mothership may log in on this unit (pushkeep.h)
 *   PUT  /api/mothership/systems   refused (409): this unit offers no systems
 *
 * con-uplink runs as its own account (uprun.h), one at a time (else 409), its output read by the
 * event loop, for at most WEB_MSHIP_RUN_MS; then it is killed. A browser that goes away does
 * not stop a join under way (its activity line is written all the same). The service's own files
 * are written by the saver; each of these requests has a place among the calls that wait
 * (web_hold: 429).
 */
#ifndef CONSOLE_C_WEB_MSHIP_H
#define CONSOLE_C_WEB_MSHIP_H

#include "webd.h"

#define WEB_MSHIP_UPLINK "/usr/bin/con-uplink"
#define WEB_MSHIP_STATUS "/run/con-ng/uplink/uplink.json"
#define WEB_MSHIP_RUN_MS 57000 /* under WEBD_DEFER_MS; a join gives up by itself after 30 s */
#define WEB_MSHIP_AGAIN_MS 5000 /* for a runner started again to tell of a command it found waiting */
#define WEB_MSHIP_LEAVE_MS 40000 /* for root to have done it (console-sync looks every 2 s) */
#define WEB_MSHIP_OUT_MAX 4096
#define WEB_MSHIP_BODY_MAX 16384
#define WEB_MSHIP_ROUTE_MAX 65536
#define WEB_MSHIP_STATUS_MAX 65536

extern const struct web_route web_mship_routes[];
extern const int web_mship_nroutes;

/* Stop a con-uplink that runs. Before webd_close and the loop's end; safe if none does. */
void web_mship_close(struct webd_ctx *ctx);

#endif
