/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * accounts: the users written out as the system accounts OpenSSH logs people in against, as
 * the Go service's console/internal/sysacct (Write) and console/cmd/con-consoled's rootHash
 * (contracts §6 "System accounts"), with their texts.
 *
 * accounts_write makes out_dir hold
 *
 *   passwd         the base passwd, then "NAME:x:UID:GID:console user:/var/empty:SHELL" per
 *                  user; GID is the group's (from the base group file); SHELL is /bin/sh for
 *                  an administrator whose password is set, else ACCOUNTS_PORTS_SHELL
 *                  (a user that mothership gave has "mothership user " and the first 16 digits of
 *                  the permanent id in place of "console user": who ends the sessions of those gone
 *                  sees that a name and uid are now somebody else's)
 *   shadow         the base shadow, root's line with root_hash if given, then
 *                  "NAME:HASH::0:99999:7:::DAY" per user (HASH "*" while must_change: no
 *                  password logs in, the SSH keys still do; DAY as Go's lastDay: pam_slc's)
 *   group          the base group, those administrators added to the one wheel line
 *   keys/NAME      each user's SSH keys, one a line; key files of others are removed
 *   ssh-passwords  "yes\n" or "no\n"
 *
 * passwd, group, the key files and ssh-passwords have mode 0644, shadow 0600; keys/ is made with
 * 0755 (less the umask, as Go's os.MkdirAll). Everything is checked before anything is
 * written; each file is replaced by a rename (".new-XXXXXX" beside it, written, chmod,
 * fsync, rename), so a reader sees an old file or a new one.
 *
 * The base files are read as Go's os.ReadFile does (any file, links followed: they are the
 * image's own), and their lines as bufio.Scanner splits them: a CR before the LF is dropped,
 * empty lines are skipped, and a line of 64 KiB or more ends the reading there.
 *
 * The Opengear (root_is_user): the store's user root (uid 0) is the system's root, whose
 * line the base passwd already has. When the users hold root with uid 0 and the base passwd
 * has root, root gets no line of its own: root's shadow line takes the store's hash ("*"
 * while must_change, or with root_closed) in place of root_hash, root is added to wheel unless the base wheel line
 * names it already, and keys/root holds root's keys. Root's hash is checked as every user's
 * is. Otherwise a user named root is as any other (and left out: the base has root).
 *
 * A user with the name of one of the unit's own accounts (the base passwd's, or the device
 * account's when it is given) is left out, whatever else the user has, and left_out is told:
 * the service account stays as it is, and everybody else is written.
 */
#ifndef CONSOLE_C_ACCOUNTS_H
#define CONSOLE_C_ACCOUNTS_H

#include <stdbool.h>
#include <stddef.h>

#include "users.h"

/* The shell of every account but administrators': it runs SSH's forced command (the port
 * attach) and nothing else. */
#define ACCOUNTS_PORTS_SHELL "/usr/lib/con-ng/ports-shell"

/* The base files' directory and root's hash file (con-consoled's -accounts-base and
 * -root-hash defaults). */
#define ACCOUNTS_BASE_DEFAULT "/usr/share/con-ng/accounts-base"
#define ACCOUNTS_ROOT_HASH_DEFAULT "/var/lib/con-ng/root.hash"

/* The recovery store's device account (Go's RecoveryAccount): its scp shell runs in the
 * store, chrooted (con-recovery). */
#define ACCOUNTS_RECOVERY "recovery"
#define ACCOUNTS_RECOVERY_ID 1990
struct accounts_recovery {
	const char *hash; /* a crypt hash; "" or NULL: no password */
	const char *const *keys;
	int nkeys;
};

struct accounts_opts {
	/* root's password hash (a crypt hash, or "*"); NULL or "": root's line as the base has
	 * it. Anything else is refused: "root's password hash is not a crypt hash". */
	const char *root_hash;
	/* whether SSH to the device ports takes passwords: ssh-passwords */
	bool ssh_passwords;
	/* the Opengear's root (struct store_opts) */
	bool root_is_user;
	/* That root's password is the factory one: its shadow line is "*", so that the serial
	 * console's login, which knows only that line, never takes root with it. */
	bool root_closed;
	/* the device account; NULL: there is none */
	const struct accounts_recovery *recovery;
	/* The account the recovery store's group is written with as a member, with or without a
	 * device account: the store's files are that group's, and the console service writes
	 * there too. NULL or "": no store (the group comes with recovery only). */
	const char *store_member;
	/* whose password policy says when the users' passwords expire (store_last_day); NULL: they
	 * do not */
	const struct store *store;
	/* The users that mothership gave, with their keys (pushed_load); NULL: none. They come after all
	 * of the unit's own, by number, and none whose name one of those has. Whatever is wrong with one
	 * leaves out that one: it never keeps the others from being written. left_out_pushed is told of
	 * each, and why. */
	const struct pushed_list *pushed;
	void (*left_out_pushed)(void *arg, const char *name, const char *why);
	/* told of each user left out for the name; NULL: nobody is */
	void (*left_out)(void *arg, const char *name);
	void *left_out_arg;
};

/* Write the accounts of nusers users (users may be NULL when nusers is 0) from base_dir's
 * passwd, group and shadow into out_dir (made if need be), the users' group being group. 0,
 * or -1 with Go's text in err, e.g. "the unit has no group \"console\"",
 * "open BASE/passwd: no such file or directory". */
int accounts_write(const char *base_dir, const char *out_dir, const char *group,
		   const struct user *users, int nusers, const struct accounts_opts *o,
		   char *err, size_t errlen);

/* Root's password hash from root's own file at path (Go's rootHash), and in note (notelen
 * bytes) what the log should be told ("" if all is well). It never fails: the users must be
 * written out whatever happens to root's password.
 *
 *   - a plain file holding a crypt hash (white space around it is dropped): that hash;
 *   - no file, an empty one, or one without a crypt hash: a password of 48 random
 *     characters is made and forgotten, its hash kept at path (".root-hash-XXXXXX" beside
 *     it, mode 0600, renamed into place) and returned; for a file that was there the note is
 *     "root's password hash PATH held no hash: another random password was made";
 *   - a link, or anything but a plain file, is left alone: "*" (no password matches), and
 *     "root's password hash PATH cannot be used (ERR): root takes no password";
 *   - "*" and "root's password could not be made (ERR): root takes no password" if the new
 *     hash cannot be kept.
 *
 * Unlike Go (which reads up to 16 MiB), a file over ACCOUNTS_ROOT_HASH_MAX bytes cannot be
 * used ("PATH is over 65536 bytes"): it is left alone. A file holding a NUL byte holds no hash
 * here (Go's pattern would take one with a NUL in it): it is replaced by a new random hash.
 * The result is malloc'd (the caller frees it); NULL only if memory runs out.
 *
 * con-consoled reads this file only when the store has no root of its own: on the Opengear,
 * that is when users.json cannot be read (or holds no root). The accounts are then written
 * with no users (Go's behaviour) and root's line takes this file's hash, a random one the
 * first time: it fails closed, root's password login is locked until users.json is put
 * right, at the serial console too; the ways in are root's SSH key and the factory reset. */
#define ACCOUNTS_ROOT_HASH_MAX ((size_t)64 << 10)
char *accounts_root_hash(const char *path, char *note, size_t notelen);

#endif
