/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * run: the unit's links to its motherships, on the event loop, as uplink.go's Run: it follows
 * the enrolment in the state directory (a look every 10 s), keeps a link to each mothership
 * of the unit's database, relays the terminals, port requests and events of each to the
 * console service's mothership socket, takes the unit's database and the tag database, passes the
 * console service's own requests on to the primary (asks.h), renews the certificate and writes the status file.
 *
 * One thread and nothing that waits, but for a name's lookup, which has a thread of its own.
 */
#ifndef CON_UPLINK_RUN_H
#define CON_UPLINK_RUN_H

#include <sys/types.h>

#include "loop.h"

struct run_cfg {
	const char *dir, *status, *socket;
	const char *asks; /* the uplink socket to listen on; NULL or "": none */
	mode_t asks_mode, db_mode; /* the permissions of that and of the databases' files; 0: 0600 */
	const char *root; /* "/" */
	/* con-usb's directory (/run/con-ng). There uplink-copied has the SHA-256 of the certificate file
	 * in the newest copy of the settings on the internal drive, while copies are made; usb-state is
	 * there once con-usb has looked for a drive. NULL: a renewed certificate waits for no copy. */
	const char *copies;
	int (*ports)(void *arg); /* how many device ports there are, for the hello */
	void *arg;
	void (*log)(const char *line);
	/* tests; 0: the defaults */
	long poll_ms, health_ms, backoff_min_ms, backoff_max_ms, stable_ms, stall_ms, ask_ms, copy_ms;
	long (*waits)(void *arg, long ms); /* told each wait before a link is tried again, says how long to wait (tests) */
};

struct run;

/* NULL with the text. */
struct run *run_new(struct loop *l, const struct run_cfg *cfg, char *err, size_t errlen);

/* Every link closed, then the status written without them. */
void run_free(struct run *r);

#endif
