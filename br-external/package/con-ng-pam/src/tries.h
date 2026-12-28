/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tries: how often a password may be tried while the console service, which counts otherwise,
 * is not there to ask. As its limiter: five wrong ones from one address (an IPv4 address, an
 * IPv6 /64) within a minute, for whatever names, and that address waits 30 s. No name is ever
 * locked, only the address the tries come from; keys and the serial console are not counted.
 *
 * Kept in a file of root's, since sshd has a process for each connection: TRIES_PLACES
 * addresses, about 4 KiB, by the clock that nobody sets.
 */
#ifndef CON_NG_PAM_TRIES_H
#define CON_NG_PAM_TRIES_H

#define TRIES_FILE "/run/con-ng/pam-tries"
#define TRIES_PLACES 64
#define TRIES_FAILS 5
#define TRIES_WINDOW 60 /* seconds */
#define TRIES_LOCK 30
#define TRIES_CHECK 15 /* the slow check takes no longer */
#define TRIES_BUSY 2

/* tries_take counts a try from rhost at now (monotonic seconds) as a wrong one, before the slow
 * check, so that many at once do not all get through; tries_give takes that one back (now: as
 * given to tries_take) when the password was right; the others stay, or whoever has an account
 * could guess at another's for ever. tries_keep: it was wrong. 1: it may be tried; 0: the address
 * has to wait; TRIES_BUSY: it would have to, but some of those counted are still being checked and
 * may be right: ask again in a moment; -1: the file cannot be used. */
int tries_take(const char *path, const char *rhost, long long now);
void tries_give(const char *path, const char *rhost, long long now);
void tries_keep(const char *path, const char *rhost, long long now);

#endif
