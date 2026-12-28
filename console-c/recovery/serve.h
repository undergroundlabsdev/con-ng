/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * serve: the TFTP server's processes, as the Go service's tftp-serve. Started as root, which
 * port 69 needs, it becomes two:
 *
 *   - the server: chrooted to the store's files, as an account of its own (uid 1991, only
 *     the store's group, no new privileges). It is the one that reads the network, and it
 *     can reach the store and nothing else;
 *   - the other, as the owner of the state folder (the console service's account): it writes
 *     the server's log lines to the system log (tag con-tftp) and the uploads to the
 *     activity record (through con-consoled audit, the record's one writer): 10 a minute,
 *     those past it counted ("recovery TFTP: N more uploads not listed").
 *
 * The first's end is the second's, and the other way round; SIGTERM to the second (the one
 * started) stops both.
 */
#ifndef CON_RECOVERY_SERVE_H
#define CON_RECOVERY_SERVE_H

#include <stdbool.h>

#define SERVE_UID 1991
#define SERVE_GID 1990
#define SERVE_UPLOADS 10 /* recorded a minute */
#define SERVE_LOGS 30    /* log lines a minute */

/* Lines a minute: whether one more may be written now; *left: what was left out in the
 * minute before, once it is over, to be said (0: nothing). */
struct rate {
	long minute;
	int most, n, more;
};
bool rate_ok(struct rate *r, long now_s, int *left);

/* argv: -dir DIR -iface eth0[,eth1] -state DIR [-consoled PATH] [-upload] [-slow]
 * [-port N]. The exit status. */
int serve(int argc, char **argv);

#endif
