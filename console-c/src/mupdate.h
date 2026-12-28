/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mupdate: a mothership's update of con-ng on the Opengear: the job that the unit holds, its image
 * taken to the internal USB drive, tried from there once and written to the flash, as Go's
 * internal/mupdate is for the SLC's two banks. All that touches the drive or the flash is root's
 * helper's (fwhelper.h), asked through web_update.h, the page's one place for an update.
 *
 *   offer        a job with one part of the kind "image" (state taking)
 *   take         its bytes, from con-uplink's connection straight to the helper: never in this
 *                process, never in a file in memory. ready, once con-flash has staged them
 *   start trial  from ready: the image is started once, from the drive (asked-trial). trial-ok when
 *                that start is confirmed; the start after it is the flash's system again
 *   start final  from ready or trial-ok: the flash is written, and the unit restarts (asked-final). done
 *                when the flash holds the image, runs and is confirmed
 *   drop         the job is forgotten, and the staged image deleted
 *
 * Nothing here has a time limit for a start, or decides about the way back: boot-confirm and S00second
 * do. Mothership can change neither the setting that lets it in (msetting.h, take-updates) nor the
 * policy, and has no way past con-flash's look at the way back.
 *
 * update-job.json, in the service's state, has the job, with the kernel's boot_id at each state,
 * which is written (by the saver) before the act. All else is on the event loop; an answer comes
 * when it is there, never from within the request.
 */
#ifndef CONSOLE_C_MUPDATE_H
#define CONSOLE_C_MUPDATE_H

#include <stdbool.h>

#include "gojson.h"
#include "msetting.h"
#include "webd.h"

#define MUPDATE_FILE "update-job.json"
#define MUPDATE_FAMILY "im42xx" /* the hello's takes */
#define MUPDATE_LABEL 64
#define MUPDATE_LOOK_MS 2000
#define MUPDATE_NO_JOB "no such job here"
#define MUPDATE_NOT_ALLOWED "this unit's setting does not let mothership update it"
#define MUPDATE_NO_POLICY "the unit's policy does not take updates from mothership"

struct mupdate;

/* What it works with; the caller keeps them. The policy, the settings, the saver, the activity record,
 * the settings restore and the restart are web's. */
struct mupdate *mupdate_new(struct loop *l, struct webd_ctx *web, const struct msetting_at *settings,
			    const char *policy, const char *held, void (*log)(const char *line));
void mupdate_free(struct mupdate *u); /* after the saver's drain */

/* A request, as the socket has it (link.Update). */
struct mupdate_req {
	enum mupdate_op { MUP_OFFER, MUP_START, MUP_DROP } op;
	const char *user, *job, *label, *kind, *sha, *step;
	long long size;
	int nparts;
	bool idle;
};
/* err: why not, or NULL; said: where the job is, as JSON, for a drop ("" else). */
typedef void (*mupdate_fn)(void *arg, const char *err, const char *said);
/* fn is told once, later; not after mupdate_forget. -1 (no memory): it is not. */
int mupdate_request(struct mupdate *u, const struct mupdate_req *q, mupdate_fn fn, void *arg);

/* Let the image of the job come on fd (the caller's, which keeps it open until fn): 0, and the caller
 * says so to con-uplink before the loop goes on; or -1 with the reason. fn is told its end. */
int mupdate_take(struct mupdate *u, const char *job, const char *kind, int fd, mupdate_fn fn, void *arg,
		 char *err, size_t errlen);

/* Whoever waits as arg has gone: an image that comes is given up; a step goes on. */
void mupdate_forget(struct mupdate *u, void *arg);

/* Where the unit is with job, or (NULL) with the one it holds, as JSON; false: none. */
bool mupdate_said(const struct mupdate *u, const char *job, struct buf *out);
/* Whether a mothership may bring updates now. */
bool mupdate_allowed(const struct mupdate *u);

/* The page's: the job as a member of GET's answer (u may be NULL), and an administrator's drop. */
void mupdate_page(const struct mupdate *u, struct buf *b);
void mupdate_drop_here(struct mupdate *u, struct web_call *c);

#endif
