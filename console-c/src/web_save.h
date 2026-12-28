/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_save: a route that keeps a setting, its file written by the saver (saver.h) and the
 * call answered only once it is on the flash. A route's record starts with a struct web_save:
 *
 *   struct my { struct web_save s; struct mycfg cfg; };
 *   static const struct web_save_ops my_ops = {my_begin, my_write, my_kept, NULL, my_free};
 *
 *   struct my *m = calloc(1, sizeof *m);           (NULL: 500, as elsewhere)
 *   web_save_init(&m->s, &my_ops, c, WEB_SAVE_ADMIN);   (who asks, copied from the call)
 *   ... the request checked, m->cfg filled ...
 *   web_save(&m->s);                               (m is web_save's from here)
 *
 * web_save is called from the route's own function or one web_resume runs, once per record; or,
 * for a change that goes on although its call has ended (s->call NULL), from anywhere on the
 * loop's thread. What it does:
 *
 *   - no room (WEBD_HOLD_SAVES calls with a change, webd.h's web_hold; or SAVER_MAX saves in
 *     hand, those whose call has gone included): 429 WEBD_BUSY_TEXT, nothing changed. A route
 *     that waits for something else first asks for the place (WEB_HOLD_SAVE) before that;
 *   - the call waits (web_defer_with; the backstop's text says the change may still be made);
 *   - begin, on the loop, when every save before this one is over (so what they changed is
 *     seen). First everything that allowed the request is looked at again: the session (401
 *     WEB_SAVE_ENDED: logged out, the password changed or reset, the user removed), the role
 *     or the port's rights (403), as if the request had come after those changes;
 *   - write, on the saver's thread;
 *   - kept, on the loop, only when the data is on the flash: takes the change into memory,
 *     records it (s->user, s->addr) and fills s->reply (JSON) or sets s->status;
 *     failed (may be NULL) puts back what begin did, and may change the text;
 *   - the answer: s->reply with s->status (200 unless set; 204: no body), or the error with
 *     s->fail (500 unless set); with ops->answer, that instead, on success and failure both;
 *   - free: the record's own parts and the record (wiping what is secret).
 *
 * A call that ends meanwhile (the browser gone, the backstop) changes nothing of this: the
 * change is made and recorded, only the answer is lost (ruling C-21).
 */
#ifndef CONSOLE_C_WEB_SAVE_H
#define CONSOLE_C_WEB_SAVE_H

#include "saver.h"
#include "webd.h"

#define WEB_SAVE_LATE "the change is still being written: look again in a moment"

/* The session that asked is over when the change's turn comes. */
#define WEB_SAVE_ENDED "you are not logged in any more: the change was not made"
#define WEB_NOT_MANAGER "only someone who manages the port may change it"

/* Who may make the change: checked again when its turn comes. */
enum web_save_by {
	WEB_SAVE_ADMIN, /* an administrator */
	WEB_SAVE_PORT,  /* one who manages the call's port ({n}) */
	WEB_SAVE_OWN,   /* the user's own password: whoever is still logged in */
};

struct web_save;

struct web_save_ops {
	int (*begin)(struct web_save *s, char *err, size_t errlen); /* may be NULL; saver.h's */
	int (*write)(struct web_save *s, char *err, size_t errlen); /* saver.h's: 0, -1, SAVER_AGAIN */
	void (*kept)(struct web_save *s);
	/* begin or write failed (or never ran), err its text */
	void (*failed)(struct web_save *s, char *err, size_t errlen);
	void (*free)(struct web_save *s);
	/* the answer in the call's own way (a page): ok false, s->err is the text */
	void (*answer)(struct web_call *c, struct web_save *s, bool ok);
};

struct web_save {
	struct saver_job job;
	const struct web_save_ops *op;
	struct webd_ctx *ctx;
	struct web_call *call; /* NULL once the call is gone */
	char user[64], addr[64];
	char token[128];  /* the session that asked */
	enum web_save_by by;
	int port;         /* WEB_SAVE_PORT's */
	int status, fail; /* the answer's, on success and on failure */
	struct buf reply;
	bool ok;
	char err[SAVER_ERR];
};

/* s (all zero) for a request of c's; nothing to undo but the record's own memory. by: what
 * the route asks of the user (WRAP_ADMIN: WEB_SAVE_ADMIN). */
void web_save_init(struct web_save *s, const struct web_save_ops *op, struct web_call *c,
		   enum web_save_by by);
void web_save(struct web_save *s);

/* For an administrator's route that starts something else than a save (a helper program): the
 * same look at everything that allowed the request, now that its body is whole. false: the
 * call has been answered (401, 403). */
bool web_still_admin(struct web_call *c);

/* The same look for a save that is not web_save's (s from web_save_init, op NULL): 0, or -1 with
 * the text, s->fail its status. */
int web_save_allowed(struct web_save *s, char *err, size_t errlen);

#endif
