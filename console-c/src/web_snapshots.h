/* SPDX-License-Identifier: GPL-2.0-only */
/* web_snapshots: the alert snapshots' routes, as the Go service's console/internal/web/snapshots.go:
 * read by those who may read the port's log, deleted by those who manage the port, set by
 * administrators. */
#ifndef CONSOLE_C_WEB_SNAPSHOTS_H
#define CONSOLE_C_WEB_SNAPSHOTS_H

#include "webd.h"

#define WEB_AUTOMATION_BODY_MAX 4096
#define WEB_AUTOMATION_ROUTE_MAX (WEB_AUTOMATION_BODY_MAX * 2)

extern const struct web_route web_snapshots_routes[];
extern const int web_snapshots_nroutes;

#endif
