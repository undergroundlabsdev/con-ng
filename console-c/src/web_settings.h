/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_settings: the settings backup and restore routes (contracts W §6; Go's W/settings.go
 * backupSettings, restoreSettings), with the Go service's texts and statuses, behind webd's
 * WRAP_ADMIN, and the plan's ruling R5:
 *
 *   GET /api/settings/backup    settings_backup of the state: 200, Content-Type
 *                               application/gzip, Content-Disposition: attachment;
 *                               filename="con-ng-settings-HOST-YYYYMMDD-HHMMSS.tar.gz" (local
 *                               time), the activity line "settings backup downloaded"; 500
 *                               {"error":TEXT} when it cannot be made
 *   POST /api/settings/restore  the archive (at most 1 MiB, 413 above; its body may take
 *                               WEB_SETTINGS_RESTORE_MS from the connection's start):
 *                               settings_restore with a new trial id (8 random bytes, hex);
 *                               400 {"error":TEXT} for Read's and Prepare's refusals (nothing
 *                               written), 500 when the state cannot be written; else the
 *                               activity line (settings_audit_line: R5's dropped files named),
 *                               200 {"restart":true,"restored":N}, and WEB_SETTINGS_RESTART_MS
 *                               later ctx->restart (the service's: the log line "settings
 *                               restored: starting again", web_settings_start_reason, SIGTERM
 *                               to itself; S70console starts it again)
 *
 * Both run as jobs on the port logs' reader thread (logread_job; ruling R5): one heavy job at
 * a time, never beside a log read, and nothing of them on the event loop; the reader keeps
 * its place until the answer has been taken (as the log reads', ruling C-25). When the
 * reader is full: 429 {"error":"The unit is busy. Try again in a moment."}; so is a restore
 * while another is in hand (queued or running), its upload freed at once (ruling D-11). The
 * upload is taken from the connection (web_body_take), held once, and freed as soon as it is
 * read; an upload over WEBD_BIG_BODY keeps webd's one place for a large body until the job
 * is done (so a second large upload is refused from its head: webd.h). A
 * restore whose connection ends before its files are moved is cancelled (nothing written);
 * one whose files are moved goes on to its activity line and the restart, answered or not.
 */
#ifndef CONSOLE_C_WEB_SETTINGS_H
#define CONSOLE_C_WEB_SETTINGS_H

#include "webd.h"

#define WEB_SETTINGS_RESTORE_MS 70000 /* 1 MiB at 16 KiB/s (ruling R5) */
#define WEB_SETTINGS_RESTART_MS 1000  /* Go's: the answer goes out first */
#define WEB_SETTINGS_REASON_FILE "start-reason"
#define WEB_SETTINGS_REASON "after a settings restore\n"

extern const struct web_route web_settings_routes[];
extern const int web_settings_nroutes;

/* Go's Restart's file: STATE/start-reason holding WEB_SETTINGS_REASON, 0600. */
int web_settings_start_reason(const char *state, char *err, size_t errlen);

/* A session has ended (a logout): a restore it asked for that has moved no file yet is not
 * made. (A password changed or reset, a user removed or demoted: the restore itself looks
 * when its turn comes.) */
void web_settings_recheck(struct webd_ctx *ctx);

/* Cancel a restart not yet made (web_close). */
void web_settings_close(struct webd_ctx *ctx);

#endif
