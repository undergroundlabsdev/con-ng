/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_panel: the front panel's routes, as the Go service's console/internal/web/panel.go, for
 * the page the two makes share. The Opengear's front panel is its Erase button (erase.h):
 *
 *   GET /api/panel        (administrators) {"factory_reset":B,"reset_users":B}; with a file
 *                         that cannot be used, the defaults in force and "error", why
 *   PUT /api/panel        (administrators) both, whole; kept (STATE/front-panel.json,
 *                         panelcfg.h), recorded ("front panel settings: ..."), 200 as GET; con-consoled
 *                         panel takes them within 2 s
 *   GET /api/panel/event  (anyone logged in: a reset ends every session) {"event":E}: the
 *                         last event con-consoled panel wrote (paneld.h, PANEL_STATUS) while it
 *                         is fresh, else null
 *
 * An event is shown for as long as Go's panelShown says, and the Opengear's own states, "armed"
 * (the first press) while its 30 s last, and "release" (held long enough, to be let go).
 */
#ifndef CONSOLE_C_WEB_PANEL_H
#define CONSOLE_C_WEB_PANEL_H

#include "webd.h"

#define WEB_PANEL_BODY_MAX 16384
#define WEB_PANEL_ROUTE_MAX 65536

extern const struct web_route web_panel_routes[];
extern const int web_panel_nroutes;

#endif
