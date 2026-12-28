/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_alerts: what the page needs of alerts and of finding a port's speed (the Go service's
 * W/control.go findSpeed and ackAlerts, W/web.go's /api/devices):
 *
 *   GET  /api/devices               the device types and their alert texts (devices.h), to
 *                                   anyone logged in
 *   POST /api/ports/{n}/alerts/ack  manage's checks (webd); {"seen":N}, or no body: the first
 *                                   N of the port's alerts are acknowledged (0: all); the
 *                                   activity record "acknowledged K alerts on port N" (none
 *                                   if none waited); 200 the port with access ""
 *   POST /api/ports/{n}/findspeed   manage's checks; hubspeed.h on the port, up to 18 s: 200
 *                                   {"best","probes","line"} and the activity record; 409 if
 *                                   it is being found already, 429 if WEB_SEARCHES ports'
 *                                   are, or no place is left beside what else waits
 *                                   (web_hold; Go has no such limit: here each holds one of
 *                                   webd's 16 connections), 400 with what stopped it. If the browser
 *                                   goes meanwhile the trials stop, the port's own line given
 *                                   back
 */
#ifndef CONSOLE_C_WEB_ALERTS_H
#define CONSOLE_C_WEB_ALERTS_H

#include "hubspeed.h"
#include "webd.h"

#define WEB_SEARCHES WEBD_HOLD_SEARCHES /* the most speed searches at once in the service */

extern const struct web_route web_alerts_routes[];
extern const int web_alerts_nroutes;

/* What findspeed answers (no newline), as Go's encoding/json writes portops.Found. */
void web_found_json(struct buf *out, const struct speed_found *f);

#endif
