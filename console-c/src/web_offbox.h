/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_offbox: the off-box backup's API (Settings › Backup), as the Go service's
 * console/internal/web/offbox.go, with its texts and statuses; administrators only:
 *
 *   GET    /api/backup/offbox            the setting, and how the last copy went
 *   PUT    /api/backup/offbox            the whole setting (offboxcfg.h)
 *   PUT    /api/backup/offbox/password   the server's password, "" to forget it
 *   POST   /api/backup/offbox/key        a new login key; its public line is in the answer
 *   DELETE /api/backup/offbox/key        forgotten
 *   POST   /api/backup/offbox/hostkey    a server's host key now, not kept
 *   POST   /api/backup/offbox/run        send a copy now: 202, or 409 while one is sent
 *
 * The password and the private key are told to the unit and never told back, in an answer, an
 * error or a record. ctx->offbox NULL: 404, "this unit sends no off-box backups".
 */
#ifndef CONSOLE_C_WEB_OFFBOX_H
#define CONSOLE_C_WEB_OFFBOX_H

#include "webd.h"

extern const struct web_route web_offbox_routes[];
extern const int web_offbox_nroutes;

#endif
