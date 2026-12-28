/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * users: the accounts file (STATE/users.json), the users' access to the ports and their
 * passwords, as the Go service's console/internal/auth/store.go (contracts §6), with its
 * texts. The Go service and root's commands on the unit (con-users) write the same file:
 *
 *   - It is read whole and written whole: a temporary file ".users-XXXXXX" beside it, mode
 *     0600 (and, run as root, the owner of its directory), written, flushed, renamed.
 *   - The JSON is Go's json.MarshalIndent with two spaces and a newline: a file the Go
 *     service wrote is saved back byte for byte (its port lists are sorted; this module
 *     keeps a list as a set, so an unsorted list in a hand-made file comes back sorted).
 *   - Every lookup first checks whether the file changed (inode, size, modification time)
 *     and reads it again if so: a change made by another process is seen at the next
 *     lookup. A version that cannot be read leaves the store as it was. A save stamps the
 *     file it wrote (fstat before the rename), so that another writer's rename right after
 *     it is still seen.
 *   - At most USERS_READ_MAX bytes are read ("PATH is over 1048576 bytes"); the Go service
 *     reads up to 16 MiB, which a 64 MB unit could not hold parsed.
 *   - A file others can read, a symbolic link, a file that is not plain, or one that cannot
 *     be understood is refused and left untouched, with Go's texts ("PATH: user \"x\" is not
 *     a valid entry", "PATH: invalid character ..." and so on).
 *
 * A struct store is used by one thread at a time. A pointer to a user that a function
 * returns is good until the next call on the store (any call may read the file again).
 *
 * Every function that can fail takes err (errlen bytes; NULL allowed) for Go's text and
 * returns -1 on failure, the store unchanged (a change that cannot be saved is undone).
 */
#ifndef CONSOLE_C_USERS_H
#define CONSOLE_C_USERS_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "gjdecode.h"
#include "pushed.h"
#include "pwpolicy.h"
#include "syslabel.h"

/* The highest port number a user can be given (three I/O boards of 16). */
#define USERS_MAX_PORTS 48
/* The most of users.json that is read: a bigger file is refused (on a 64 MB unit, the
 * parsed form of a 16 MiB file, the Go service's limit, would not fit). */
#define USERS_READ_MAX ((size_t)1 << 20)
/* Where the unit's own scripts put the list of refused logins (con-usb). */
#define USERS_REFUSED_DEFAULT "/run/con-ng/logins-refused"
/* The uid of the first user; the system's own accounts are all below it. */
#define USERS_FIRST_UID 2000

enum role { ROLE_USER, ROLE_ADMIN };

/* What a user may do on a port, each level including those below it. */
enum level {
	LEVEL_NONE,
	LEVEL_WATCH,  /* see the device's output, type nothing */
	LEVEL_USE,    /* type too */
	LEVEL_MANAGE, /* and the port's settings, its sessions, its speed */
};

/* "none", "watch", "use", "manage" (Go's Level.String). */
const char *level_name(enum level l);
/* "admin", "user". */
const char *role_name(enum role r);

/* A set of port numbers 1..48: bit n for port n. */
struct portset {
	uint64_t bits;
};

static inline bool portset_has(const struct portset *s, int port)
{
	return port >= 1 && port <= USERS_MAX_PORTS && (s->bits >> port & 1);
}

struct user {
	char name[33];
	char hash[128];      /* SHA-512 crypt (the file may hold anything not empty) */
	enum role role;
	unsigned uid;        /* the system account's uid: from 2000 up; root's is 0 (root_is_user) */
	char **keys;         /* SSH public keys, authorized_keys lines */
	int nkeys;
	bool must_change;    /* the password is a default or one an administrator set */
	struct portset use;  /* the ports the user may use, unless use_all */
	struct portset watch, manage; /* ports the user may only watch; ports the user manages */
	bool use_all;        /* "ports" null or absent: every serial port */
	bool refused;        /* no login now (store_opts.refused); never in the file */
	/* The defined systems given, by number ("101", syslabel.h), each with its level: "watch",
	 * "use" or "manage"; sorted. One this release does not know is kept, and gives nothing.
	 * Neither use_all nor the port lists reach a system. */
	struct gjd_pair *systems;
	int nsystems;
	/* The password policy's (pwpolicy.h): when the password was set (0: not known, or by a
	 * clock that was not set); the hashes of the passwords before it, newest first; and when
	 * the date was first seen well ahead of the clock (0: it is not). */
	int64_t password_set, seen_ahead;
	char **old;
	int nold;
	/* The level on each USB console (USB_FIRST + i), of store_opts.grants; never in the file: one
	 * that is there ("201") is ignored when it is read. */
	unsigned char usb[USB_MAX];
	/* A user that mothership gave (store_set_pushed): its name, and the user's permanent id; NULL and
	 * "" for the unit's own. Never in the file, nor in what a browser gets. */
	const char *from;
	char pushed_id[PUSHED_ID_LEN + 1];
};

/* The user's level on device port n (Go's User.Access): manage for an administrator or a
 * port in manage; else use for every port (use_all) or one in use; else watch for one in
 * watch; else none. On a defined system or a USB console: manage for an administrator, else the
 * level the user is given it with, else none. */
enum level user_access(const struct user *u, int port);

/* u as an entry of the accounts file, added to b: everything the file keeps of a user. A new
 * field of struct user is written here, and so is one of those refuse.c compares. */
void store_user_json(struct buf *b, const struct user *u);

struct store_opts {
	/* The Opengear: the name root is a user (not one of the unit's own accounts), with uid
	 * 0, and the factory default administrator is root/default. Without it the store is
	 * the SLC's: root is refused, the default is admin/admin; a file holding a user root is
	 * refused too ("PATH: user \"root\" is not a valid entry: root is the system's own
	 * account (a user only with -root-is-user)"), where the Go code would read it as an
	 * entry from before uids and give it the next uid (ruling R22: a store of the
	 * Opengear's, read without the option, is never renumbered nor saved back). */
	bool root_is_user;
	/* A file of user names, one a line, whose logins are refused for now (refuse.h: it is not
	 * known whether the flash's settings or a changed copy are the newer ones). It is looked at
	 * as the accounts file is, at every lookup; not there: nobody is refused; there but not
	 * readable: everyone but root is. The string stays the caller's. NULL: no such file. */
	const char *refused;
	/* The rights on the USB consoles, kept elsewhere (usbdef.h): fills in usb of the n users at
	 * u, all 0 before. It must not use the store. NULL: nobody has any. */
	void (*grants)(void *arg, struct user *u, int n);
	void *grants_arg;
	int64_t (*now)(void); /* the clock (tests); NULL: the system's */
};

/* Which version of the file: valid false for none. */
struct store_stamp {
	bool valid;
	ino_t ino;
	off_t size;
	struct timespec mtime;
};

struct store_draft;

struct store {
	char *path;
	struct store_opts opts;
	struct user *users;  /* sorted by name */
	int nusers, cap;
	int32_t next;        /* the uid the next new user gets (Go's int on the SLC: 32 bits) */
	bool no_pw;          /* "no_ssh_passwords": SSH to the ports takes keys only */
	bool has_policy;     /* "policy": one is set */
	struct pwpolicy policy;
	struct store_stamp seen; /* the file as last read or written */
	atomic_bool frozen;  /* store_freeze */
	bool draft, dirty;   /* a draft's (store_draft): nothing read or written; changed */
	const struct store_draft *writing; /* the draft in hand, whose file is not a stranger's */
	char *refused;       /* store_opts.refused as last read: "\nname\nname\n"; NULL: none */
	bool refuse_all;
	struct timespec refused_mtime;
	ino_t refused_ino;
	off_t refused_size;
	struct pushed_list *pushed; /* the second list; NULL: none */
	struct user given;   /* the user of it looked up last */
};

/* A change made in two parts, so that the file is written off the event loop (saver.h):
 *
 *   store_draft_begin   (loop) a copy of the store as it is now, in d->d: the store_set_...,
 *                       store_create..., store_delete and lookups work on it as on the store
 *                       and only mark it changed. Runs again on a draft begun before (the
 *                       changes are then to be made again).
 *   store_draft_write   (any thread; it touches the draft alone) the file written whole, as
 *                       a save; nothing if nothing was changed. 1: the file is not the one
 *                       the draft was made from (con-users wrote it meanwhile): begin again.
 *                       The folder is held meanwhile (safefile_lock), as every store_ function
 *                       that changes a store holds it from its look at the file to its save.
 *   store_draft_end     (loop) kept: the store is now what was written. Not kept: as it was.
 *                       The draft is freed (all zero again) either way.
 *
 * One draft of a store at a time. Until the end the store's lookups give the settings before
 * the change (a change another process makes is still seen). */
struct store_draft {
	struct store d;
	struct store_stamp base; /* the file it was made from */
	struct store_stamp made; /* the file written: good once stamped is set */
	atomic_bool stamped;
};
/* The rights on the USB consoles have changed: grants is asked anew. */
void store_regrant(struct store *s);

/* A restore (any thread, before it puts the file in place) has the store go on with the users it has, whatever is in
 * its file, and refuse changes: the restored rights go with ports that the service has at its next start. false:
 * nothing was restored, and the file is read again. */
#define STORE_FROZEN_TEXT "the settings were restored: the service is starting again"
void store_freeze(struct store *s, bool on);
bool store_frozen(const struct store *s);

int store_draft_begin(struct store *s, struct store_draft *d, char *err, size_t errlen);
int store_draft_write(struct store_draft *d, char *err, size_t errlen);
void store_draft_end(struct store *s, struct store_draft *d, bool kept);

/* Read the accounts file at path. A file that does not exist is an empty store. opts may be
 * NULL (the SLC's). On failure the store holds nothing to close. */
int store_open(struct store *s, const char *path, const struct store_opts *opts, char *err,
	       size_t errlen);
void store_close(struct store *s);

/* The users that mothership gives (pushed.h) are a second list behind the unit's own: store_lookup,
 * store_by_uid and store_check look there when the unit has no user of the name. The unit's own always
 * wins, whole: nothing of mothership's user of that name is used, also while the own one's login is
 * refused. Whatever manages users (store_find, store_users, the changes, the drafts, the backup)
 * knows the unit's own only.
 *
 * store_set_pushed puts a copy of l, without the keys, in the place of the one in use; NULL: there is
 * none. It holds from the next lookup on. 0, or -1 (no memory: the one in use stays). */
/* Whether mothership gave the unit that user (Go's FromMothership): who logs in by that name is hers. By what is in
 * memory: no struct user that somebody has is made anew by it. */
bool store_from_mothership(const struct store *s, const char *name);
/* via (of a session of u's) as the ports show it, in out. */
#define USERS_VIA_PUSHED ", user from mothership"
const char *users_via(const struct user *u, const char *via, char out[64]);
/* Who runs a command as root, for the activity record: marked if his system account is one that mothership
 * gave, which its uid says. */
const char *users_by_doas(char out[96]);
int store_set_pushed(struct store *s, const struct pushed_list *l);
/* The same with a list that is the store's from here (malloc'd, without keys): it cannot fail. */
void store_give_pushed(struct store *s, struct pushed_list *made);
enum pushed_state {
	PUSHED_OFF,      /* the unit takes no users from mothership */
	PUSHED_NOT_OPEN, /* it does, but who they are is not known now */
	PUSHED_OPEN,
};
enum pushed_state store_pushed_state(const struct store *s);
/* mothership's name if it too has a user called name with a right on this unit, else NULL: that user
 * counts as soon as the unit's own is gone; and what a person is told of it. */
const char *store_also_pushed(const struct store *s, const char *name);
void users_also_pushed_text(struct buf *b, const char *mothership, const char *name);
/* Whether logins of name are refused (store_opts.refused) for one that mothership gave: its name is on
 * the list, or the list cannot be read. */
bool store_refuses(struct store *s, const char *name);
/* What a web session is bound to: the password; for a user that mothership gave the person too, since
 * the hash would be the same for all who have none. */
#define USERS_STAMP_LEN (PUSHED_ID_LEN + 1 + 128)
void users_stamp(const struct user *u, char out[USERS_STAMP_LEN]);
/* Whether u is still the one with that uid and pushed_id: after a restore on mothership a number may
 * be somebody else's. */
bool users_same(const struct user *u, unsigned uid, const char *pushed_id);
/* How a login of u was decided, as the record says it: how, which speaks of the unit's own password,
 * with "the password from mothership" for a user that it gave. (u may be NULL.) */
void users_how(const struct user *u, const char *how, char *out, size_t len);

/* A user by name who may log in, or NULL: one whose login is refused is as unknown here. A user that
 * mothership gave is made in one place of the store: the next lookup of any name (also store_find and
 * store_by_uid) may put another person there, so copy what is needed longer. */
const struct user *store_lookup(struct store *s, const char *name);
/* A user by name, refused or not (for managing the users), or NULL. */
const struct user *store_find(struct store *s, const char *name);
/* A user by uid who may log in, or NULL. */
const struct user *store_by_uid(struct store *s, unsigned uid);
/* All the users, by name; *n of them. */
const struct user *store_users(struct store *s, int *n);
/* Whether SSH to the device ports takes passwords (as well as keys). */
bool store_ssh_passwords(struct store *s);

/* Whether name and password are right: 1 yes, 0 no. An unknown name costs the same time as a
 * known one (a decoy hash), so that the time a check takes does not tell which names exist.
 * must_change is the caller's to look at (store_lookup). */
int store_check(struct store *s, const char *name, const char *pw);

/* The decoy hash store_check spends the time of an unknown name on ("$6$rounds=2500$...",
 * the cost of a new hash), for a caller that checks a password elsewhere (pamd's worker). */
const char *store_decoy_hash(void);

/* Give an existing user a new password. must_change false: the user's own new password (Go's
 * SetPassword with no role: name checked, "a new user needs a role" for an unknown name);
 * true: one an administrator set, which the user must change (Go's ResetPassword:
 * "no user \"x\"" for an unknown name). */
int store_set_password(struct store *s, const char *name, const char *pw, bool must_change,
		       char *err, size_t errlen);

/* store_set_password with the hash made already (crypt6_hash, by a thread of the caller's:
 * the hashing takes about a second, which the event loop cannot spend): the same checks and
 * texts, but for the password's own ("the password is empty", "the password is too long"),
 * which are the hasher's, and the policy's, which store_policy_check gave. hash must not be
 * empty and is at most 127 bytes ("the password hash is not one the store can keep"). was: the
 * hash the user had then: STORE_PASSWORD_CHANGED if it is another by now; NULL: any. */
int store_set_hash(struct store *s, const char *name, const char *was, const char *hash,
		   bool must_change, char *err, size_t errlen);
#define STORE_PASSWORD_CHANGED "the password was changed by someone else meanwhile: try again"

/* ---- the password policy (pwpolicy.h) ----
 *
 * store_set_password and store_create ask it themselves. Whoever hashes elsewhere asks
 * store_policy_check first, and compares with what it put in look (pwlook_run) before hashing. */

/* The policy in force; false when none was set (PWPOLICY_DEFAULT). */
bool store_policy(struct store *s, struct pwpolicy *p);
/* Set it (Go's SetPolicy; p's since is the store's to say): for passwords set from now on. The
 * hashes beyond the new history are forgotten; dates later than now become now. */
int store_set_policy(struct store *s, const struct pwpolicy *p, char *err, size_t errlen);
/* Whether the policy set (none: anything) takes the n bytes at pw, but for the empty one, which
 * has the hasher's words: 0, or -1 with the text. look (NULL: not wanted): the hashes of name's
 * last passwords a new one may not be (n 0: none, or no such user). */
int store_policy_check(struct store *s, const char *name, const char *pw, size_t n, struct pwlook *look,
		       char *err, size_t errlen);
/* When u's password expires (Unix time), 0: never; and whether it has. */
int64_t store_expires(const struct store *s, const struct user *u);
bool store_expired(const struct store *s, const struct user *u);
/* The same as a day, for the accounts written out (pwpolicy_last_day). */
int64_t store_last_day(const struct store *s, const struct user *u);
/* Go's MustRenew for a login the unit's own password decided: to be changed before anything
 * else, as it is a default or one an administrator set, or has expired. */
bool store_must_renew(const struct store *s, const struct user *u);
/* Go's NoteAhead (each hour): notes for each user when the password's date was first seen well
 * ahead of the clock, and forgets it once it no longer is. 1: the store was changed (saved, or
 * a draft marked); 0: nothing to note; -1. store_ahead: whether there is something to note. */
bool store_ahead(struct store *s);
int store_note_ahead(struct store *s, char *err, size_t errlen);

/* Make a user an administrator ("admin") or an ordinary user ("user"). The last
 * administrator stays one; with root_is_user, root (uid 0) stays one too: "root is the
 * system's superuser (uid 0) and stays an administrator" (a text Go does not have). */
int store_set_role(struct store *s, const char *name, const char *role, char *err,
		   size_t errlen);

/* Remove a user. The last administrator is kept; with root_is_user, root (uid 0) is too:
 * "root is the system's superuser (uid 0) and is kept" (a text Go does not have). */
int store_delete(struct store *s, const char *name, char *err, size_t errlen);

/* Replace a user's SSH keys (nkeys 0: none). Each is one authorized_keys line of type
 * ssh-ed25519 without options (users_clean_key); all are checked before anything changes. */
int store_set_keys(struct store *s, const char *name, const char *const *keys, int nkeys,
		   char *err, size_t errlen);

/* Make a new user whole, in one save, everything checked first (Go's Create). ports NULL:
 * every port; else nports of them (0: none). The new user gets the next uid (root, with
 * root_is_user, gets 0). */
int store_create(struct store *s, const char *name, const char *pw, const char *role,
		 const int *ports, int nports, const char *const *keys, int nkeys,
		 bool must_change, char *err, size_t errlen);

/* store_create's checks before the password is hashed (Go's Create up to HashPassword), with
 * its texts and in its order: the name, the unit's own accounts, the role, the ports, the
 * keys. For a caller that hashes elsewhere (the web's pool) and then calls
 * store_create_hash, which checks them all again. */
int store_create_check(struct store *s, const char *name, const char *role, const int *ports,
		       int nports, const char *const *keys, int nkeys, char *err, size_t errlen);

/* store_create with the hash made already (crypt6_hash, off the event loop): the same checks
 * and texts but for the password's own; hash as store_set_hash takes it. */
int store_create_hash(struct store *s, const char *name, const char *hash, const char *role,
		      const int *ports, int nports, const char *const *keys, int nkeys,
		      bool must_change, char *err, size_t errlen);

/* Give a user the ports they may use (Go's SetPorts): ports NULL every port, else nports of
 * them (0: none), checked first (users_check_ports); "no user \"x\"". */
int store_set_ports(struct store *s, const char *name, const int *ports, int nports, char *err,
		    size_t errlen);

/* Set the ports a user may only watch and those the user manages (Go's SetAccess; NULL or
 * none: none), each list checked first: "watch: ERR", "manage: ERR"; "no user \"x\"". */
int store_set_access(struct store *s, const char *name, const int *watch, int nwatch,
		     const int *manage, int nmanage, char *err, size_t errlen);

/* Go's CheckSystems: whether these systems can be given, each key a system's number (or a
 * USB console's, 201 to 216, which are kept elsewhere) and each value a level:
 * "system \"117\": systems are 101 (NET-A) to 116 (NET-P)", "system NET-A: the level is
 * watch, use or manage, not \"x\"". */
int users_check_systems(const struct gjd_pair *g, int n, char *err, size_t errlen);

/* Go's SetSystems but for the USB consoles among them, which are left out: the systems a user is
 * given, all of them (sorted, each once: gjd_map's), checked first; "no user \"x\"". */
int store_set_systems(struct store *s, const char *name, const struct gjd_pair *g, int n, char *err,
		      size_t errlen);

/* For a restore (restorepick.h), on a store of its own: the systems of the user at place i are these n (sorted
 * by key), in memory alone; and the store written to another file than its own. */
int store_put_systems(struct store *s, int i, const struct gjd_pair *g, int n); /* -1: no memory */
int store_save_to(struct store *s, const char *path, char *err, size_t errlen);

/* Go's DropSystem: take system n away from every user, in one save. */
int store_drop_system(struct store *s, int n, char *err, size_t errlen);

/* A user's systems for the record: "NET-A use, NET-C watch", "none"; and the USB consoles:
 * "USB-1 manage, USB-3 use", false for none. */
void users_systems_text(struct buf *b, const struct user *u);
bool users_usb_text(struct buf *b, const struct user *u);

/* Whether SSH to the device ports takes passwords as well as keys (Go's SetSSHPasswords:
 * the file's "no_ssh_passwords"). */
int store_set_ssh_passwords(struct store *s, bool on, char *err, size_t errlen);

/* Go's CheckPorts: a list of port numbers for a user, checked in sorted order: "there is no
 * port N" (not 1..48), "port N is there twice". */
int users_check_ports(const int *ports, int n, char *err, size_t errlen);

/* If there are no users at all, make the default administrator (admin/admin, uid from 2000;
 * with root_is_user root/default, uid 0), whose password must be changed: 1 if made, 0 if
 * there were users, -1 on failure. The caller logs store_default_notice when made. */
int store_make_default(struct store *s, char *err, size_t errlen);
/* "no users: made the default administrator NAME/PASSWORD, whose password must be changed
 * at the first login" */
const char *store_default_notice(const struct store *s);
/* Whether hash may be the factory password's (store_make_default's): it is, or that cannot be
 * checked. Takes as long as a password check. */
bool store_maybe_factory(const struct store *s, const char *hash);
/* Whether pw is a password every unit of some make begins with. */
bool users_factory_password(const char *pw);

/* Write the file whole (every change above does). */
int store_save(struct store *s, char *err, size_t errlen);

/* Whether name can be a user's name: ^[a-z_][a-z0-9_-]{0,31}$ (system account names). */
bool users_valid_name(const char *name);
/* Whether name is one of the unit's own accounts, which no user can have (Go's ReservedName). */
bool users_reserved_name(const char *name);

/* Go's leftout.go. A user can have the name of one of this unit's own accounts all the same:
 * made before the account was the unit's, or in a backup from another unit. The system has the
 * service account and not that user (accounts_write leaves such a user out): no login by SSH
 * and none at the serial console, while the web UI goes on.
 * users_set_accounts_base says where the unit's own account files are (-accounts-base; before
 * any thread is started; NULL or nothing to read there: nobody is left out here). */
void users_set_accounts_base(const char *dir);
/* Whether u, of s, is such a user (the Opengear's root, uid 0, is not). */
bool store_left_out(const struct store *s, const struct user *u);
/* That said, with what to do, for the log and for administrators. */
void users_left_out_text(const char *name, char *out, size_t len);
#define USERS_LEFT_OUT_LEN 300

/* Check one SSH public key line; *out (malloc'd) is the line with single spaces: type, key,
 * and the comment if there is one (Go's CleanKey, with its texts). */
int users_clean_key(const char *line, char **out, char *err, size_t errlen);

#endif
