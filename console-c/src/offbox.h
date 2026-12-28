/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * offbox: copies of the unit's own settings (settings.h) sent to a server, by SFTP or SCP, on a
 * schedule and on demand, as the Go service's console/internal/offbox, with its files and texts.
 * The setting is offboxcfg.h's. The server's host key is pinned; the unit logs in with a key of
 * its own (ECDSA P-384, made here by ssh-keygen) or a password. The newest copies this unit sent
 * stay on the server; no other file there is ever touched. A failure is an alert and a line in
 * the activity record; it is tried again at the next scheduled time, not before.
 *
 * Files in the state directory, all 0600: OFFBOXCFG_FILE (in the settings backup),
 * OFFBOX_SECRET_FILE and OFFBOX_STATUS_FILE (not in it). The password is kept with the server it
 * was entered for, its host key included, and is not used for another: a restored setting that
 * names another asks for it again.
 *
 * On this unit, with 48 MB of memory and its settings in slow flash:
 *   - everything runs from the event loop: the conversation (obtalk.h) over the client's pipes
 *     (sysremote.h); the files are written, and the copy is made, by the saver's thread;
 *   - what the files hold is in memory: a file is read at the start and after a failed write;
 *   - a run writes the status twice: before the client is started (what may be left half-sent
 *     is known after a cut) and when it is over;
 *   - a run takes the copy (a few KB; 1 MiB at most) and one client at a time, which is started
 *     only with room for it (sysproc_room). A scheduled copy waits for the room, OFFBOX_WAIT_MIN
 *     looks a minute apart, and is then given up like any other failure; one asked for fails at
 *     once. Nothing else gives way to it.
 */
#ifndef CONSOLE_C_OFFBOX_H
#define CONSOLE_C_OFFBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"
#include "loop.h"
#include "offboxcfg.h"
#include "saver.h"
#include "sshkey.h"

#define OFFBOX_SECRET_FILE "offbox-backup-secret.json"
#define OFFBOX_SEALED_FILE "offbox-backup-sealed.json" /* the same, sealed with the unit's master key (sealing.h) */
#define OFFBOX_STATUS_FILE "offbox-backup-status.json"
#define OFFBOX_BUSY "a backup is being sent already"
#define OFFBOX_KEY_BUSY "a key is being made already"
#define OFFBOX_NO_ROOM \
	"the unit is short of memory: nothing was sent, so that the console ports keep working; try again when a session has been closed"
#define OFFBOX_PARTIAL_MAX 100 /* names of copies that may be left half-sent, the newest */
#define OFFBOX_SENT_MAX 200    /* names of copies on the server (OFFBOXCFG_KEEP_MAX and as many that could not be removed) */
#define OFFBOX_KEYGEN_MS 50000L /* ssh-keygen: P-384 takes the unit a second or two; ends before the web call that waits (WEBD_DEFER_MS) */
#define OFFBOX_RUN_MS (5 * 60 * 1000L) /* the most one copy may take, removing older ones included */
#define OFFBOX_WAIT_MIN 30

struct offbox;

struct offbox_opts {
	struct loop *l;
	struct saver *saver;
	const char *state; /* the service's state directory */
	const char *run;   /* a folder of its own for the client's files (made, and emptied, at the start) */
	const char *client, *askpass, *keygen;
	void (*host)(void *arg, char *out, size_t outlen);  /* the unit's name, for the copies' names */
	void (*record)(void *arg, const char *text);        /* the activity record */
	void (*alert)(void *arg, const char *text, const char *detail); /* detail: the unit's own log only */
	void (*log)(void *arg, const char *line);
	void *arg;
	int64_t (*now)(void);  /* NULL: time() */
	long tick_ms, run_ms, keygen_ms; /* 0: a minute, OFFBOX_RUN_MS, OFFBOX_KEYGEN_MS (tests: less) */
};

/* NULL with the text: the unit sends no copies. Files that cannot be used stop nothing here
 * (offbox_view says so). */
struct offbox *offbox_open(const struct offbox_opts *o, char *err, size_t errlen);
/* con-consoled reform: the secret in the state directory in the form wanted (sealing.h), if it is not in
 * it. *lost: some of it cannot be opened on this unit, and is left as it is. */
int offbox_reform(const char *state, bool *lost, char *err, size_t errlen);
/* No copy is begun any more; a client running is ended. Before the saver's last drain. */
void offbox_stop(struct offbox *o);
/* After offbox_stop and the drain. NULL: nothing. */
void offbox_free(struct offbox *o);

/* What the API shows, as JSON: the setting, whether there is a secret, never the secret. 0, or
 * -1 with the text: a file that cannot be used. */
int offbox_view(const struct offbox *o, struct buf *b, char *err, size_t errlen);

/* A change, in the three steps of a save (saver.h; web_save.h):
 *   ..._begin            (loop) what the files are to hold. NULL with the text: refused.
 *   offbox_change_write  (the saver's thread) the files: the secret first, so that, cut off in
 *                        between, a password is asked for again and never sent to a server it
 *                        was not entered for.
 *   offbox_change_end    (loop) taken over (rc 0), or what is in the files read again; ch freed. */
struct obchange;
/* The setting. The password stays while the server, port and user do (an administrator
 * accepting another host key keeps it); else it is forgotten. While a copy is being sent:
 * refused with OFFBOX_BUSY. */
struct obchange *offbox_set_begin(struct offbox *o, const struct offboxcfg *c, char *err, size_t errlen);
/* The password for the server as set (len bytes); none: forgotten. */
struct obchange *offbox_password_begin(struct offbox *o, const char *pw, size_t len, char *err, size_t errlen);
/* The login key and its public line; NULL: forgotten. */
struct obchange *offbox_key_begin(struct offbox *o, const char *pem, const char *public, char *err, size_t errlen);
int offbox_change_write(struct obchange *ch, char *err, size_t errlen);
void offbox_change_end(struct obchange *ch, int rc);

/* Have ssh-keygen make a login key; nothing is kept. done once, never from here: the private
 * half and the public line, or err. One at a time. 0, or -1 with the text. */
typedef void (*offbox_key_fn)(void *arg, const char *pem, const char *public, const char *err);
int offbox_make_key(struct offbox *o, offbox_key_fn done, void *arg, char *err, size_t errlen);

/* Ask a server for its host key, for an administrator to accept; nothing is kept. done once,
 * never from here: "TYPE BASE64" and its fingerprint, or err. NULL with the text; the handle is
 * for sysfetch_destroy, before done. */
struct sysfetch;
struct sysfetch *offbox_fetch(struct offbox *o, const char *host, int port,
			      void (*done)(void *arg, const char *line, const char *err), void *arg, char *err,
			      size_t errlen);

/* Begin a copy for who ("" for the schedule); offbox_view says how it went. 0, or -1 with
 * OFFBOX_BUSY or the saver's. */
int offbox_send(struct offbox *o, const char *who, char *err, size_t errlen);
bool offbox_running(const struct offbox *o);
/* Whether a scheduled copy is to be sent: its time has come since the last try and since the
 * setting was saved. One missed while the unit was off is sent late, once. (For the tests; the
 * module looks each minute.) */
bool offbox_due(const struct offbox *o);

/* OpenSSH's fingerprint of "TYPE BASE64", "" for none or for what is not one key. */
void offbox_fingerprint(const char *line, char out[SSHKEY_FP_LEN]);

#endif
