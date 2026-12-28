/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_update: the firmware update from the web page, for administrators (webd's WRAP_ADMIN), on
 * the Opengear: one image.bin, not the SLC's kernel and system for a second bank (Go's
 * W/update.go, whose way of asking root this follows). Root's side is fwhelper.h.
 *
 *   GET  /api/update/image            what the unit holds and what is under way (below)
 *   PUT  /api/update/image?sha256=HEX the image as the request's whole body, with its
 *                                     Content-Length; answered once all of it has come and has that
 *                                     SHA-256. con-flash's check goes on after that ("check")
 *   POST /api/update/image/write      {"sha256":HEX}: the image that is ready, if it is that one,
 *                                     to the flash; then the unit restarts
 *   POST /api/update/image/try        the same image started once from the internal USB drive
 *
 * GET's members: busy ("", "send", "check", "write", "try"), size and sent (of the image coming),
 * looking (root is asked again: the rest may be older), booted, trial, confirmed, flash ("con-ng",
 * "unsure": its last write failed; "partial", "other", "none"), flash_version, drive, second,
 * previous, ready ({"version","sha256","size","where":"drive"|"ram"} or null), error (why the
 * last one was refused or failed), restarting.
 *
 * The body is never in this process: the browser's connection is handed to the helper, and only
 * the answer is written here. It does not hold one of webd's places. One update at a time
 * (409). The session and the right of whoever sent it are looked at every WEB_UPDATE_LOOK_MS and
 * once more when all has come; gone, the image is dropped.
 *
 * A mothership's update (mupdate.h) goes through the same place: GET has it as mothership, and
 *   DELETE /api/update/mothership     drops it, until its restart is asked for
 */
#ifndef CONSOLE_C_WEB_UPDATE_H
#define CONSOLE_C_WEB_UPDATE_H

#include "webd.h"

#define WEB_UPDATE_LOOK_MS 2000
#define WEB_UPDATE_WAIT_MS 40000    /* for the helper to be there */
#define WEB_UPDATE_SILENT_MS 900000 /* for its next word */
#define WEB_UPDATE_FRESH_MS 5000    /* what root said is taken as it is for this long */
#define WEB_UPDATE_BODY_MAX 256
#define WEB_UPDATE_BUSY "an update is under way already"
#define WEB_UPDATE_NO_HELPER "the unit's update helper did not start (see the unit's log)"
#define WEB_UPDATE_NO_ANSWER "the unit's update helper ended without an answer"
#define WEB_UPDATE_SILENT "the unit's update helper has not answered for a long time (does the internal USB drive?)"
#define WEB_UPDATE_UNKNOWN \
	"nothing more was heard of it: con-flash may still be at work. Do not restart the unit or switch it off; " \
	"con-flash status, as root, says what the flash holds"
#define WEB_UPDATE_ENDED "you are not logged in any more: the image was dropped"

extern const struct web_route web_update_routes[];
extern const int web_update_nroutes;

/* GET's answer to c. */
void web_update_answer(struct web_call *c);

/* Whether an update is under way, or the restart into one. */
bool web_update_busy(const struct webd_ctx *ctx);

/* A mothership's update (mupdate.h) asks root's helper through this, so that it and the page never
 * cross. One thing at a time; line is the request (fwhelper.h), without its newline. */
enum web_update_what {
	WEB_UPDATE_TAKE,  /* the image from fd, which stays the caller's: may, then over */
	WEB_UPDATE_TRIAL, /* a step: ready, then web_update_go, then over */
	WEB_UPDATE_FINAL,
	WEB_UPDATE_DROP,  /* over */
	WEB_UPDATE_HOLDS, /* over, with text "yes" or "no" */
};
struct web_update_job {
	/* All of the image is there: whether it may still be taken (also asked while it comes). */
	bool (*may)(void *arg);
	/* All has been looked at: web_update_go, now or later (the helper waits for 20 s), does it. */
	void (*ready)(void *arg);
	/* The end: status 0, done (of a step: the unit goes down); -1, nobody knows what came of the step
	 * (its state says it later); else it was refused, with text. Not after web_update_give_up. */
	void (*over)(void *arg, int status, const char *text);
	void *arg;
};
/* 0, or -1 with the text; j is the caller's until over. */
int web_update_ask(struct webd_ctx *ctx, enum web_update_what what, const char *line, int fd,
		   unsigned long long size, const struct web_update_job *j, char *err, size_t errlen);
void web_update_go(struct webd_ctx *ctx);
/* Not to be done after all: nothing of what has not begun is done. */
void web_update_give_up(struct webd_ctx *ctx);
/* Have root look again, if nothing is under way and its last word is older than
 * WEB_UPDATE_FRESH_MS; whether it has looked since this service started, and nothing is under way (nor the restart). */
void web_update_look(struct webd_ctx *ctx);
bool web_update_looked(const struct webd_ctx *ctx);
/* What root said last: the value of name in FW_STATE, "" for none. */
void web_update_value(const struct webd_ctx *ctx, const char *name, char *out, size_t size);

/* Let go of what is under way: an image still coming is dropped by the helper, a write goes on.
 * web_close calls it. */
void web_update_close(struct webd_ctx *ctx);

#endif
