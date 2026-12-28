/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * conn: the helpers' connections to the servers. Every wait has a deadline: a server that is
 * slow or gone, or a name that does not resolve, ends it. The error texts are Go's as near as
 * they matter to a reader.
 *
 * The deadlines are on a clock of their own (conn_now), which goes only while this process
 * waits for a server, a tenth of a second at a time: what the setting's
 * seconds limit is the server's silence. The process's own work (a TLS handshake is a second
 * or more of it on the Opengear) and the time it does not get the processor are not the
 * server's, and must not end in "no server answered", which brings the unit's own passwords
 * back. What has arrived is always looked at, also past a deadline. The bound for all of it
 * together is in real time (conn_start); reaching it is no silence either: conn_late.
 */
#ifndef CON_AAA_CONN_H
#define CON_AAA_CONN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "aaawire.h"

#define CONN_ERR_MAX 512

/* Milliseconds waited for servers so far. */
int64_t conn_now(void);
/* All of it may take ms from now, in real time. */
void conn_start(int64_t ms);
/* Whether a wait ended because that was over, not for a server's silence. */
bool conn_late(void);
/* Milliseconds this process has worked so far (of the processor's, others' not among them). */
int64_t conn_work(void);
/* Whether work (milliseconds) and a short wait for the answer would still fit into conn_start's
 * time on a unit with nothing else to do. What others took of the processor does not count: it
 * must not be the reason to leave a server out. (All of it is not quite true: the kernel may
 * charge its interrupts to whoever runs.)
 *
 * Every wait ends when that time does, before its deadline if need be. A server cut short like
 * this counts as silent if nothing at all had come for CONN_QUIET_MS; if it was answering, or
 * its work left no time to hear it, the end is conn_late. */
bool conn_fits(int64_t work);
#define CONN_SHORT_MS AAA_SHORT_MS
#define CONN_QUIET_MS 1000 /* less, as the work is only known afterwards */
/* fork, for a child that does the waiting and the work in this process's place: its counts go on
 * from here. */
pid_t conn_fork(void);
/* The work counted since conn_start (what a child tells, with conn_now and conn_late). */
int64_t conn_used(void);
/* The counts of such a child, once it has ended, are this process's. */
void conn_join(int64_t now, int64_t used, bool was_late);
/* A wait given up for another reason that is not the server's silence: conn_late from here. */
void conn_give_up(void);

/* Connect to HOST:PORT or [HOST]:PORT (a name's addresses in turn, each a fair part of the
 * time left): type SOCK_STREAM or SOCK_DGRAM. A non-blocking descriptor, or -1 with
 * "dial tcp HOST:PORT: connect: connection refused" and the like in err. */
int conn_dial(const char *server, int type, int64_t deadline, char err[CONN_ERR_MAX]);

/* Wait for fd's events (poll's): 0, or -1 when the deadline has passed (or poll failed). */
int conn_wait(int fd, short events, int64_t deadline);

/* A stream: the socket itself, or TLS over it (tls.c's functions). Both move all n bytes or
 * fail with the reason in err. */
struct conn {
	int fd;
	void *tls;
	int (*read)(struct conn *c, void *buf, size_t n, int64_t deadline, char err[CONN_ERR_MAX]);
	int (*write)(struct conn *c, const void *buf, size_t n, int64_t deadline,
		     char err[CONN_ERR_MAX]);
	void (*close)(struct conn *c);
};

/* The plain stream over fd. */
void conn_plain(struct conn *c, int fd);

/* n random bytes, or the process ends (it can ask nothing without them). */
void conn_random(void *out, size_t n);

#endif
