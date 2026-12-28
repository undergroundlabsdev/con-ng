/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * recovery: whether a login of the recovery store's device account ("recovery": scp and sftp
 * for attached devices) may go on. Asked by pam_slc in sshd's account step, which comes after
 * a password and after a key alike, in sshd's own process (root) for the connection; a refusal
 * ends the connection.
 *
 * sshd takes the account only on the chosen network sockets' addresses, but Linux takes a
 * packet for any of its addresses on every socket: a host on the other network would get in
 * through the chosen one's address. So the connection must have arrived on a chosen socket.
 *
 * The file PATH says which, and how many logins there may be at once (whoever opens the
 * account writes it; without it nobody gets in). A line each:
 *
 *   ifaces eth0 eth1    the sockets it may come in by
 *   most N              logins at once, in all (at most RECOVERY_SLOTS; none given: no limit)
 *   each N              with most: from one source (an IPv4 address, an IPv6 /64)
 *   oom N               the login's oom_score_adj, 1 to 1000: it and what it starts go
 *                       before others when memory runs out (only ever raised)
 *   free KIB            memory that must be available for one more
 *
 * A login is counted for as long as sshd's process for the connection lives: it holds a lock
 * on its place in PATH.held, which the kernel gives back however the process ends.
 */
#ifndef CON_NG_PAM_RECOVERY_H
#define CON_NG_PAM_RECOVERY_H

#include <stddef.h>

#define RECOVERY_USER "recovery"
#define RECOVERY_SLOTS 16

/* 0: it may. Else -1, and why. */
int recovery_gate(const char *path, char *why, size_t whylen);

/* The index of the network interface the TCP connection fd arrived on; 0 if unknown. (Not
 * static: a test under qemu-user, which does not know the socket option, puts its own first.) */
int recovery_arrived(int fd);

#endif
