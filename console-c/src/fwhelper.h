/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * fwhelper: root's side of the firmware update from the web page (con-consoled update-helper),
 * as Go's sysupdate.Helper is the SLC's. The service (web_update.h), which is not root, asks by
 * making FW_REQUEST in its own folder; console-sync starts one helper for each. A helper waits for
 * the one before it to end (FW_LOCK), listens on FW_SOCKET (for the service's account alone),
 * takes one connection, does one thing and ends.
 *
 * All that touches the flash or the drive's images is con-flash's work, with all its checks. The
 * helper brings the image to where con-flash can read it, and hands on what con-flash says.
 *
 * A request is one line (its words split by a space), and answers are lines:
 *
 *   look                             the state written (FW_STATE); "done"
 *   send SIZE SHA256 EARLY USER ADDR with the browser's connection (SCM_RIGHTS), and EARLY bytes
 *                                    of the image, which came with the request's head, after the
 *                                    line. "got N" now and then; "have" when all of it is here and
 *                                    has that sum; after "go", con-flash stage: "done"
 *   write SHA256 USER ADDR           "begun"; con-flash update --staged, which ends the service
 *                                    and restarts the unit: "done" if the service is still there
 *   try SHA256 USER ADDR             the same with --trial
 *
 * For a mothership's update (mupdate.h), which goes by the internal USB drive only:
 *
 *   take SIZE SHA256 USER FROM       as send, but the connection is con-uplink's: the image in the link's
 *                                    frames (FW_F_), and what is on the drive of it said back in
 *                                    others. Only a confirmed system takes one
 *   trial SHA256 USER FROM           the image staged, if it is that one, started once from the drive:
 *                                    all that can be looked at first is, then "ready"; after "go"
 *                                    con-flash update --trial, and "done" once the unit goes down
 *   final SHA256 TRIED USER FROM     the same with the flash written. TRIED (yes or no): this image
 *                                    has passed its trial on this unit
 *   drop SHA256 USER FROM            the image staged, if it is that one, deleted: "done"
 *   holds SIZE SHA256                whether the flash holds that image: "yes" or "no"
 *
 * What came of a trial or a final is in FW_STATE too, as the service that asked may have been stopped
 * for it: step ("going", "down": the unit restarts; "refused": nothing was changed; "unsure": the
 * flash holds no whole image; "written": the flash is, but the unit did not restart), and step_sha.
 *
 * or "no STATUS TEXT" (an HTTP status) at any point. The connection's end before "go" ends a
 * send; later it changes nothing.
 *
 * Where the image goes: to the internal USB drive when con-usb has it in use. Without it to RAM,
 * only if FW_RAM_LEFT_KB stay available beside it (con-flash needs 8 MB to write, the port logs
 * give way below 9 MB, and people's sessions need their own); that is looked at again while it
 * comes. An image in RAM is dropped after FW_KEEP_MS, by the helper that took it, which
 * waits for that; not while the flash is in doubt (con-flash's flash-unsure): it may be
 * the only whole image left. So another one is taken beside it only, and takes its place once
 * con-flash has checked it; without room for both it is refused. With the flash whole, the one
 * before gives its room if it must, and the answer says so. An image staged on the drive is
 * newer than one in RAM: con-flash stage removes that.
 *
 * FW_STATE is what the page shows, NAME=VALUE lines for everyone to read: con-flash state's (but
 * dir), and ram, ram_sha, ram_size (an image in RAM that is ready), failed (why the last
 * write or trial did not come about).
 */
#ifndef CONSOLE_C_FWHELPER_H
#define CONSOLE_C_FWHELPER_H

#include <stddef.h>
#include <sys/types.h>

/* In root's run-time folder (but the request, in the service's own). */
#define FW_RUN "/run/con-ng"
#define FW_REQUEST "console/update.request"
#define FW_SOCKET "update.sock"
#define FW_LOCK "update.lock"
#define FW_DIR "update"
#define FW_STATE FW_DIR "/state"

/* The largest image: the image partition less its last block, the boot record's (con-flash). */
#define FW_IMAGE_MAX 0xd40000
#define FW_RAM_LEFT_KB 10240
#define FW_RAM_LOW_KB 8192   /* while it comes: below this the image gives way */
#define FW_FRAMES_IDLE 2     /* times idle_ms: a mothership's image may stop so long */
/* The link's frames, as msockd's: a kind byte, a 2-byte big-endian length, the payload. */
#define FW_FRAME_MAX 16384
enum { FW_F_DATA = 0, FW_F_END = 2, FW_F_DONE = 3, FW_F_TAKEN = 4 };
#define FW_LINE_MAX 400      /* a request's line, or an answer */

#define FW_NOT_OURS "this is not an Opengear image of con-ng (image.bin): nothing was changed"
#define FW_SLC_KERNEL "this is a kernel for the SLC, not an Opengear image: nothing was changed"
#define FW_SLC_SYSTEM "this is a system image for the SLC, not an Opengear image: nothing was changed"

#define FW_NO_DRIVE "this unit needs its internal USB drive for an update from mothership"
#define FW_NOT_SOUND "this unit's running system is not confirmed: the other bank may be its only good one"
#define FW_NO_WHOLE "the flash holds no whole image: write one first (con-flash update --staged)"

struct fwhelper {
	const char *run;       /* FW_RUN */
	const char *flash;     /* con-flash */
	const char *power, *keyform; /* con-power, key-form; NULL: not asked */
	const char *sys_mtd, *dev;   /* where the flash is found, and read */
	const char *self;      /* con-consoled, for the activity record */
	const char *state_dir; /* the service's state (the record's) */
	const char *oom;       /* /proc/self/oom_score_adj; NULL: left alone */
	uid_t uid;             /* the service's account: who may ask, but root */
	long connect_ms, lock_ms, idle_ms, floor_ms, go_ms, keep_ms;
	long rate;             /* bytes a second at least, beyond floor_ms */
};
extern const struct fwhelper fwhelper_unit; /* the unit's, uid not set */

/* One request. 0, or -1 with the reason (the log's) when there was none to serve. */
int fwhelper(const struct fwhelper *h, char *err, size_t errlen);

/* Whether s is a SHA-256 as it is taken here: 64 lower-case hexadecimal digits. */
int fw_valid_sha(const char *s);

#endif
