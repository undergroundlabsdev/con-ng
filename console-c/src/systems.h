/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * systems: the store of the defined systems, as the Go service's console/internal/systems:
 * their definitions (systems.json), the public halves of the keys they log in with
 * (system-keys.json), and the secrets, passwords and private halves, in
 * systems-secrets.json: 0600, the service's own, never in a backup, an answer of the API, a
 * log or an audit line. The files, the checks and the texts are the Go code's.
 *
 * Everything is called from the loop's thread. What a pasted or made key's public half is,
 * and whether the key is whole, the image's ssh-keygen says (con-consoled links no
 * libcrypto), so adding a key answers later.
 *
 * A change is made in three steps, so that its files are written off the loop (saver.h):
 *
 *   systems_..._begin     (loop) the change on a copy of the store as it is now, and the files
 *                         it takes, in their order; NULL with the text: refused.
 *   systems_change_write  (any thread; it touches the change alone) the files written, a later
 *                         one not begun when the one before it failed. 0, or -1 with the text.
 *   systems_change_end    (loop) the store takes over what was written, the change is recorded
 *                         and told; the change is freed. rc and err are the write's (-1 too when
 *                         it never ran: nothing is changed). 0, or -1 with the text for people:
 *                         also when the change was made but a file after it could not be written.
 *
 * One change at a time: the saver's jobs do not overlap. systems_set and the others without
 * _begin are the three steps at once, for who has no loop to hold up (the tests). A key made or
 * pasted is kept by a job of the store's own, once ssh-keygen has ended.
 */
#ifndef CONSOLE_C_SYSTEMS_H
#define CONSOLE_C_SYSTEMS_H

#include <stdbool.h>

#include "gojson.h"
#include "loop.h"
#include "saver.h"
#include "sshkey.h"
#include "sysdef.h"

#define SYSTEMS_FILE "systems.json"
#define SYSTEMS_KEYS_FILE "system-keys.json"
#define SYSTEMS_SECRETS_FILE "systems-secrets.json"
#define SYSTEMS_SEALED_FILE "systems-sealed.json" /* the same, sealed with the unit's master key (sealing.h) */
#define SYSTEMS_LOGIN_LOST "the saved login cannot be read" /* systems_credentials: how it begins */
#define SYSTEMS_MAX_KEYS 16
#define SYSTEMS_MAX_PASSWORD 1024

#define SYSTEMS_SCREEN_PASSWORD "nothing is saved for a screen on this unit: it opens through mothership, and the password is typed there"

#define SYSTEMS_KEYGEN "/usr/libexec/con-ng/ssh-keygen"
#define SYSTEMS_KEYGEN_MS (20L * 60 * 1000)

#define SYSTEMS_KEY_BUSY "a key is being made: try again when it is done"
#define SYSTEMS_KEY_TOO_LONG "making the key took too long and was stopped"
#define SYSTEMS_IMPORT_BUSY "another key is being read: try again in a moment"
#define SYSTEMS_KEY_CANCELLED "cancelled"
#define SYSTEMS_KEY_ALREADY_MADE "the key was already made"

/* What a line of the activity record is about, for those outside the unit who read it (Go's
 * audit.Mark): the record itself has every line in full. */
struct sysmark {
	int system;       /* 101-116, 0 for none */
	const char *safe; /* the text without the host, the user name, key names and others' words; "":
			     the text holds none of them; NULL: nobody has looked (audit.h, audit_mark) */
	bool unit_only;   /* it never leaves the unit */
	bool log_stop;    /* the system's log stopped for the day */
};
typedef void (*systems_audit_fn)(void *arg, const char *by, const char *text, const struct sysmark *m);

struct systems;

struct systems_opts {
	const char *dir;
	struct loop *l;
	systems_audit_fn audit;
	void *audit_arg;
	void (*log)(const char *line); /* the service's log; NULL: none */
	/* ssh-keygen and the service's own run-time folder it writes to; NULL: no keys are
	 * made or pasted here */
	const char *keygen, *run;
	struct saver *saver; /* writes the keys made and pasted; NULL: at once (tests) */
	long keygen_ms; /* 0: SYSTEMS_KEYGEN_MS */
};

/* Load the systems (Go's OpenMarked). NULL with Go's text in err: the files are as they
 * were, and systems_broken makes the store the service runs with. */
struct systems *systems_open(const struct systems_opts *o, char *err, size_t errlen);
/* A store of no systems that refuses every change, saying why. */
struct systems *systems_broken(const struct systems_opts *o, const char *why);
/* A key being made or pasted is ended (a paste's asker is told); saves in hand are finished
 * first. The changes of others (syschange) must be over. */
void systems_free(struct systems *s);
/* Why the systems could not be loaded; NULL for a store that was. */
const char *systems_err(const struct systems *s);

/* con-consoled reform: the secrets in the form wanted (sealing.h), if they are not in it; what this unit
 * cannot open is left as it is, and lost told of each. */
int systems_reform(struct systems *s, void (*lost)(void *arg, const char *what), void *arg, char *err, size_t errlen);

/* fn is called after every change that succeeds. One function. */
void systems_on_change(struct systems *s, void (*fn)(void *arg), void *arg);

/* System n's definition, NULL if there is none: valid until the next change. */
const struct sysdef *systems_def(const struct systems *s, int n);
int systems_count(const struct systems *s);
/* The definitions as the API shows them: [{...,"password_set":...},...] */
void systems_views(struct systems *s, struct buf *b);
void systems_view(struct systems *s, int n, struct buf *b); /* one of them */

struct syschange;
int systems_change_write(struct syschange *ch, char *err, size_t errlen);
int systems_change_end(struct syschange *ch, int rc, char *err, size_t errlen);
/* Without its end: nothing was written. NULL: nothing. */
void systems_change_free(struct syschange *ch);

/* unpin: the accepted host key is taken away in the same change. */
struct syschange *systems_set_begin(struct systems *s, const struct sysdef *def, bool unpin, const char *by, char *err,
				    size_t errlen);
struct syschange *systems_remove_begin(struct systems *s, int n, const char *by, char *err, size_t errlen);
struct syschange *systems_set_password_begin(struct systems *s, int n, const char *password, char *err, size_t errlen);
struct syschange *systems_pin_begin(struct systems *s, int n, const char *host_key, char *err, size_t errlen);
/* Make cert, as it was shown to an administrator, the certificate that system n's device must
 * have; NULL takes the accepted one away. place is where the device was looked at, and with which
 * strength: SYSTEMS_CHANGED if the system is another by now. */
#define SYSTEMS_CHANGED "this system was changed meanwhile, and nothing was done: look at it again"
struct sysplace {
	const char *protocol, *host;
	int tcp_port;
};
struct syschange *systems_accept_cert_begin(struct systems *s, int n, const struct sysplace *place,
					    const struct syscert *cert, const char *by, char *err, size_t errlen);
struct syschange *systems_remove_key_begin(struct systems *s, const char *name, const char *by, char *err,
					   size_t errlen);

/* Each change: 0, or -1 with Go's text in err. */
/* Define or change def->n (its host_key is not looked at). */
int systems_set(struct systems *s, const struct sysdef *def, const char *by, char *err, size_t errlen);
/* *gone (if not NULL): the definition was removed, whatever is returned. */
int systems_remove(struct systems *s, int n, const char *by, bool *gone, char *err, size_t errlen);
int systems_set_password(struct systems *s, int n, const char *password, char *err, size_t errlen);
int systems_pin(struct systems *s, int n, const char *host_key, char *err, size_t errlen);

/* ---- the TCP ports of the systems reached through one (Go's webport.go) ---- */

/* What has TCP port port of this unit, other than a system: "port 5" in who, "" for nothing. Asked for
 * the port of system n. */
#define SYSTEMS_WHO_LEN 64
typedef void (*systems_taken_fn)(void *arg, int n, int port, char who[SYSTEMS_WHO_LEN]);
void systems_set_taken(struct systems *s, systems_taken_fn fn, void *arg);
/* The same with the systems: true and who for one that is taken. */
bool systems_taken_by(const struct systems *s, int n, int port, char who[SYSTEMS_WHO_LEN]);
/* Give each link whose port something else has (after a restore) another one, at once. Any other
 * system keeps its number, and stays closed while it is taken. 0, or -1 with the text. */
int systems_mend_ports(struct systems *s, char *err, size_t errlen);

/* How often system n's password was set or cleared since the start. */
unsigned systems_password_gen(const struct systems *s, int n);
/* The fingerprint of key name if its private half is here, "" if not. */
const char *systems_key_fingerprint(const struct systems *s, const char *name);

/* What system n's client logs in with, pointing into the store until its next change. */
struct syscreds {
	const char *password;               /* "" for none */
	const char *key;                    /* PEM, "" for none */
	char key_type[SSHKEY_TYPE_LEN];     /* its public line's first word */
};
/* 1, 0 for neither a password nor a key, -1 with the text (a key that is not here). */
int systems_credentials(const struct systems *s, int n, struct syscreds *c, char *err, size_t errlen);

/* ---- the keys ---- */

void systems_keys(struct systems *s, struct buf *b); /* [{...,"private":...,"used_by":[]},...] */
/* The key being made, or the last one, as the API gives it; "null" for none. */
void systems_key_job(struct systems *s, struct buf *b);
bool systems_key_making(const struct systems *s);
/* Start making a key. 0, or -1 with the text. */
int systems_make_key(struct systems *s, const char *name, const char *type, const char *by, char *err,
		     size_t errlen);
int systems_cancel_key(struct systems *s, char *err, size_t errlen);
int systems_remove_key(struct systems *s, const char *name, const char *by, char *err, size_t errlen);
/* Keep a pasted private key. 0: done is told later, once, with the key as the API shows it
 * (err NULL), or the text; -1: refused at once, with the text, and done never told. may (NULL:
 * nobody asks) is called on the loop just before the key is written: whether the asker still
 * may, 0, or -1 with the text. */
typedef int (*systems_may_fn)(void *arg, char *err, size_t errlen);
typedef void (*systems_import_fn)(void *arg, const char *view, const char *err);
int systems_import_key(struct systems *s, const char *name, const char *pem, size_t len, const char *by,
		       systems_may_fn may, systems_import_fn done, void *arg, char *err, size_t errlen);

/* ---- without a store ---- */

/* The definitions on file in dir (nothing of the secrets), for the SSH listeners root makes
 * and a serial port's SSH port check: malloc'd, *n of them (sysdefs_free). 0, or -1. */
int sysdefs_load(const char *dir, struct sysdef **defs, int *n, char *err, size_t errlen);
void sysdefs_free(struct sysdef *defs, int n);
/* The same from a file's bytes; name is what its errors call it (a restore's check). */
int sysdefs_parse(const char *name, const char *data, size_t len, struct sysdef **defs, int *n,
		  char *err, size_t errlen);
/* The keys file's bytes checked (a restore's check). */
int syskeys_check(const char *name, const char *data, size_t len, char *err, size_t errlen);
/* The systems file in dir, about to be restored to state: those of its systems that are there now, and are the same,
 * have the ids they have there. 0, or -1. */
int systems_restored_ids(const char *state, const char *dir, char *err, size_t errlen);
/* Whether serial port n with SSH on TCP port at (0: off) would share it with a system's: -1
 * with the text. s may be NULL or broken: then those on file in dir count. */
int systems_ssh_clash(const struct systems *s, const char *dir, int n, int at, char *err, size_t errlen);

#endif
