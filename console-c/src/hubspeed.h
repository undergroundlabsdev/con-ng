/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hubspeed: which speed the device on a port talks at, as the Go service's hub.FindSpeed and
 * portops.FindSpeed, with their texts, on the event loop. At each speed in turn: the open
 * port's line set to it, wait / 4 for what was on its way at the old speed, a Return sent,
 * wait, and what came back scored: the share of it that is text a terminal shows. The best is
 * the most readable speed (at least 90 %, two bytes or more), 0 if none.
 *
 * The people attached see the notices and the trials; the trials' bytes are neither kept in
 * the scrollback nor logged nor looked at for alerts, and what the people type meanwhile is
 * thrown away (it would go out at a trial speed). Nothing is saved.
 *
 * The port has its own line back on every way out:
 *   - the end, a refusal of a speed, the time being up, hubspeed_cancel, the asker gone:
 *     hub_probe_end, before anything is told;
 *   - the port closed meanwhile (turned off, failed, the service stopping: hub_free): the
 *     hub gives it back before the close;
 *   - the service killed or the unit losing power: no trial speed is written anywhere, and
 *     the hub gives a port its settings at every open.
 */
#ifndef CONSOLE_C_HUBSPEED_H
#define CONSOLE_C_HUBSPEED_H

#include <stdbool.h>
#include <stddef.h>

#include "hub.h"

#define HUBSPEED_TAP 4096 /* the most of one speed's output scored (Go's MaxTap) */
#define HUBSPEED_N 7      /* the speeds tried (Go's portops.Speeds) */
#define HUBSPEED_WAIT_MS 1000

extern const int hubspeed_rates[HUBSPEED_N];

/* What one speed gave (Go's hub.Probe). */
struct speed_probe {
	int baud, bytes;
	double readable;
	char sample[41]; /* the start of it, printable */
};

/* Go's portops.Found. */
struct speed_found {
	int best; /* 0: none reads as text */
	struct speed_probe probes[HUBSPEED_N];
	int n;
	struct line line; /* the port's line settings, which are as they were */
};

struct hubspeed;

struct hubspeed_opts {
	void *arg;
	/* The end, once, from a loop timer, the port's line already given back: f, or NULL and
	 * the text of what stopped it. The hubspeed is freed when it returns. */
	void (*done)(void *arg, const struct speed_found *f, const char *err);
	/* Whether whoever asked has gone (looked at between steps; NULL: never): the trials
	 * then stop ("context canceled"). */
	bool (*gone)(void *arg);
	long wait_ms; /* 0: HUBSPEED_WAIT_MS */
};

/* Start on behalf of by. NULL with HUB_ERR_NOT_OPEN, HUB_ERR_BUSY or no memory's text in err. */
struct hubspeed *hubspeed_start(struct loop *l, struct hub *h, const char *by,
				const struct hubspeed_opts *o, char *err, size_t errlen);

/* Stop now, the port's line given back; done is not called, s is freed. */
void hubspeed_cancel(struct hubspeed *s);

/* Go's hub.Readable. */
double hubspeed_readable(const void *data, size_t len);

#endif
