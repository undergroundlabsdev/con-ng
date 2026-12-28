/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * consoled: the program con-consoled, its flags and its commands, as the Go service's
 * console/cmd/con-consoled (main, command, passwd, listeners, noticeCopy, rootHash), with
 * its texts. src/main.c is its main; the program is here so that the tests can run it in a
 * child of their own (a test binary under qemu-user cannot exec another ARM program).
 *
 *   con-consoled -state DIR [-accounts-out DIR] passwd USER
 *   con-consoled -state DIR [-accounts-out DIR] keys USER     (keys on standard input)
 *   con-consoled -state DIR [-accounts-out DIR] role USER admin|user
 *   con-consoled -state DIR [-accounts-out DIR] deluser USER
 *   con-consoled -state DIR [-accounts-out DIR] password-policy [KEY NUMBER ...]
 *   con-consoled -state DIR -accounts-out DIR accounts
 *   con-consoled -state DIR notice-copy OUT
 *   con-consoled -state DIR -ports PATTERN [-first N] listeners CONF GATEPORTS
 *   con-consoled -state DIR network-files SETTINGS OUTDIR
 *   con-consoled -state DIR crypto-sshd OUT
 *   con-consoled -state DIR crypto-lighttpd OUT
 *   con-consoled -state DIR crypto show|default   (con-crypto; Go's texts)
 *   con-consoled -state DIR panel-settings [factory-reset on|off]
 *   con-consoled [-state DIR] [-panel-line N] panel
 *   con-consoled -state DIR refuse OUT [KEPTDIR]
 *
 * DIR must exist and be private (mode 0700). The commands change the users; with
 * -accounts-out they also write the users out as the system accounts (accounts.h): the base
 * files from -accounts-base with the users added, all in the group -group; root's hash from
 * -root-hash. The store is the Opengear's (users.h root_is_user: root is a user, uid 0),
 * by default (ruling R22): passwd makes root an administrator, root is never removed nor
 * made an ordinary user, and the accounts give root the store's password (accounts.h), so
 * root's hash file is not read while the store has root. -root-is-user=false is the SLC's
 * store, for the tests against the Go code only: there a users.json holding root is refused
 * ("PATH: user \"root\" is not a valid entry: ..."), never renumbered nor written back.
 *
 * passwd reads the password twice without echo from a terminal ("New password for NAME: ",
 * "Again: "; "the two do not match"), else one line ("no password given" if there is none);
 * a new user is an ordinary user, or an administrator if there are no users. The password
 * set is the user's own: must_change ends.
 *
 * network-files writes, from a network settings file (netcfg.h; none: the Opengear's
 * defaults), the files root's half applies the network from, into OUTDIR; settings the
 * Opengear cannot apply write nothing ("con-consoled: SETTINGS: ERR", exit 1).
 *
 * refuse writes the list of the logins refused while it is not known whether DIR's accounts or
 * those in KEPTDIR are the newer ones (refuse.h) to OUT, and says "refused: NAMES" and "let
 * in: NAMES". The service and the commands keep to the list in -refused (by default
 * /run/con-ng/logins-refused).
 *
 * crypto-sshd and crypto-lighttpd write, from the crypto settings (DIR/crypto.json,
 * cryptocfg.h; none: the defaults), the SSH servers' algorithm lines (Go's crypto-sshd) and
 * lighttpd's TLS fragment (ruling R4) to OUT, whole, mode 0644; damaged settings give the
 * defaults and say so on standard error ("the crypto settings are damaged (ERR): SSH gets
 * the defaults", "...: the web UI gets the defaults"), exit 0.
 *
 * panel (root; paneld.h) runs the two system LEDs and the Erase button until SIGTERM or
 * SIGINT; -panel-line is the button's GPIO line (3). panel-settings is con-panel: what the
 * button is allowed (panelcfg.h), shown or set, recorded as root's.
 *
 * -ports' "%d" is replaced by the device number (from -first, in 64 bits); nothing else in
 * the pattern is a format.
 *
 * The flags are read as Go's flag package does: "-name value", "-name=value", "--name", a
 * bool flag alone or "-name=false", ints as strconv.ParseInt(s, 0, 32); "--" or the first
 * word that is not a flag ends them; "-h", "-help" print the usage (exit 0); a flag that is
 * not defined, one without its value, or a value that cannot be read print Go's text and the
 * usage (exit 2). Without -state: the usage, exit 2. A command that fails prints
 * "con-consoled: ERR" (exit 1). Go's texts throughout, except where Go names what this
 * program does not have: the usage's first line (the service's flags here; -root-is-user,
 * on by default, left out) and the list of commands in "unknown command ..." (Go's, less
 * net, cert, crypto and policy); and the texts
 * Go has no case for:
 *   "root is the system's superuser (uid 0) and is kept"                (deluser root)
 *   "root is the system's superuser (uid 0) and stays an administrator" (role root user)
 *   "the password holds a NUL byte"                                     (passwd)
 *
 * With no command it is the service (service.h):
 *
 *   con-consoled -state DIR -ports PATTERN [-first N] [-attach-socket PATH] [-ended FILE] [-pam-socket PATH]
 *                [-web-socket PATH] [-web-files DIR] [-proxy-dir DIR] [-user NAME] [-logs DIR] [-logs-max MB]
 *
 * which runs until SIGTERM or SIGINT (exit 0); what keeps it from starting is printed as
 * "con-consoled: ERR" (exit 1). -web-socket "" (the default) is no web UI; the image passes
 * /run/con-ng/web/web.sock. -web-files is where the shared web files are (the templates in
 * its templates/ folder; default /usr/share/con-ng/web).
 */
#ifndef CONSOLE_C_CONSOLED_H
#define CONSOLE_C_CONSOLED_H

#include "audit.h"

/* The program: what main returns. Reads the descriptor 0, writes 2. */
int con_consoled_main(int argc, char **argv);

/* One line of kind k in the activity record of the state directory dir, for a program run by
 * root: a file this makes is given to the directory's owner. 0, or -1 (no memory). */
int audit_line(const char *dir, enum audit_kind k, const char *who, const char *from, const char *what);

#endif
