/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_ups: the UPSes at NUT servers (upsmgr.h), for administrators, as the Go service's
 * console/internal/web/ups.go.
 *
 *   GET  /api/ups                  the setting and what is known (Go's ups.Page)
 *   PUT  /api/ups                  the setting, whole; a certificate in it counts for nothing
 *   PUT  /api/ups/{n}/password     {"password":TEXT}: "" forgets it; never told back
 *   POST /api/ups/{n}/test         connect once and say what came (Go's ups.Tested)
 *   POST /api/ups/{n}/accept       {"fingerprint":HEX}: the certificate that the test showed
 *   POST /api/ups/shutdown/stop    end the wait before a safe shutdown: 409 when there is none
 *   POST /api/ups/shutdown/allow   another one is allowed again
 *
 * The server's address is not in the activity record. ctx->ups NULL: 404.
 */
#ifndef CONSOLE_C_WEB_UPS_H
#define CONSOLE_C_WEB_UPS_H

#include "webd.h"

extern const struct web_route web_ups_routes[];
extern const int web_ups_nroutes;

#endif
