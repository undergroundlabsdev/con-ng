/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_power: the restart and the safe shutdown (Settings > Restart and reset), for administrators, as the
 * Go service's console/internal/web/power.go. How it is asked for: power.h.
 *
 *   GET  /api/power  {"name":HOST,"state":S,"action":A,"error":E}: S is "" (nothing asked),
 *                    "asked", "going" or "refused" (the last one, E says why); and "warning" when
 *                    the settings in use are not the flash's (only this make's)
 *   POST /api/power  {"action":"restart"|"shutdown","name":HOST}: the name, typed by a person,
 *                    for a shutdown only. 202 as GET: asked, not done
 *   POST /api/power/hold  no restart by itself for an hour, though this start is not good
 */
#ifndef CONSOLE_C_WEB_POWER_H
#define CONSOLE_C_WEB_POWER_H

#include "webd.h"

#define WEB_POWER_BODY_MAX 1024

/* The unit's restart and shutdown, which its mothership's restart and the UPS's shutdown go through too. */
struct power *web_power_unit(struct webd_ctx *ctx);

/* For the UPS (upsmgr.h): ask for the safe shutdown at its low battery, again: to start again
 * after 30 minutes. 0, or -1 with why not. And how the last request stands: "", "asked", "going",
 * or "refused" with why. */
int web_power_ups(struct webd_ctx *ctx, bool again, char *err, size_t errlen);
const char *web_power_state(struct webd_ctx *ctx, char *why, size_t size);

extern const struct web_route web_power_routes[];
extern const int web_power_nroutes;

/* SEP and "start":{...} for GET /api/status, when boot-confirm has something to say of this start; else false. */
bool web_power_start_json(const struct webd_ctx *ctx, struct buf *b, const char *sep);

#endif
