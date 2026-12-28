/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_recovery: the recovery file server's routes (Go's W/recovery.go), with the Go
 * service's texts and statuses, behind webd's WRAP_ADMIN:
 *
 *   GET    /api/recovery            the setting, without the password's hash, and the store
 *   PUT    /api/recovery            enabled, listen, size_cap_mib, slow_clients, tftp_upload,
 *                                   sftp_enabled: those given
 *   PUT    /api/recovery/sftp-password   {"password"}: the device account's
 *   PUT    /api/recovery/sftp-keys       {"keys"}: its SSH keys, all of them
 *   GET    /api/recovery/files      [{"name","size","mod"}]
 *   POST   /api/recovery/files      an upload (multipart, the part "file")
 *   GET    /api/recovery/files/NAME the file
 *   DELETE /api/recovery/files/NAME
 *
 * con-consoled never touches the store itself: it is on a USB drive, which can make whoever
 * waits for it wait for long. The store's size is what console-sync wrote in a file in RAM
 * (its presence says that the store is mounted), and the last four are each answered by a
 * process of its own (con-recovery web, recovery/webfile.h), which gets the connection: at
 * most WEB_RECOVERY_JOBS, of them WEB_RECOVERY_MOVES that move a file; past that 429, unless
 * one of those moves slowly: it is ended, and the new one takes its place, so that nobody holds
 * them all with files that hardly move. A process's word of what it did goes to the activity
 * record. The session and the right of whoever asked are looked at again every
 * WEB_RECOVERY_LOOK_MS, and once more before an upload is kept (Go: with each read, and under
 * the accounts' lock): gone, the process ends.
 */
#ifndef CONSOLE_C_WEB_RECOVERY_H
#define CONSOLE_C_WEB_RECOVERY_H

#include "webd.h"

#define WEB_RECOVERY_PROG "/usr/libexec/con-ng/con-recovery"
#define WEB_RECOVERY_DIR "/run/con-ng/usb/recovery/files"
#define WEB_RECOVERY_USAGE "/run/con-ng/recovery/usage"
#define WEB_RECOVERY_JOBS 5
#define WEB_RECOVERY_MOVES 2
#define WEB_RECOVERY_LOOK_MS 2000
#define WEB_RECOVERY_ENDED "you are not logged in any more: the change was not made"
#define WEB_RECOVERY_PLACE "it came slowly, and another transfer needed its place: nothing was kept"
#define WEB_RECOVERY_BODY_MAX 65536
#define WEB_RECOVERY_NO_STORE \
	"the store is not mounted (the internal USB drive is not prepared, or the service is off)"

extern const struct web_route web_recovery_routes[];
extern const int web_recovery_nroutes;

/* Let go of the processes still at work (they end by themselves). web_close calls it. */
void web_recovery_close(struct webd_ctx *ctx);

#endif
