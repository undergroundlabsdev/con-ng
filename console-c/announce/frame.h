/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * frame: the LLDP and CDP frames by which the unit tells a port's neighbours who it is, byte for
 * byte those of the Go service's con-neighbours (console/internal/neigh/send.go; the vectors:
 * tests/fixtures/neigh/frames.txt). All that they tell is listed on the page
 * (static/neighbours.js) and in the user guide: what is added here is added there.
 */
#ifndef CONSOLE_C_ANNOUNCE_FRAME_H
#define CONSOLE_C_ANNOUNCE_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* For how long a neighbour keeps the unit, in seconds, when a frame goes once a minute (Go's
 * LLDPHoldMinute and cdpHold): two lost LLDP frames in a row are outlasted, and one of CDP. */
#define LLDP_HOLD 240
#define CDP_HOLD 180

/* More than a frame ever has: the texts are cut (send.go's limits). */
#define FRAME_MAX 1024

/* What the unit says of itself on a port. A text may be NULL (""). */
struct self {
	uint8_t mac[6];
	const char *port;    /* eth0 */
	const char *name;    /* the host name */
	const char *model;
	const char *version; /* "" unless it was chosen to say it */
	bool has4, has6;     /* the port's own first IPv4 and first IPv6 address, */
	bool six_first;      /* in the kernel's order */
	uint8_t v4[4], v6[16];
};

/* The frame in out; its length. bye: that the unit goes (a TTL of 0). hold: LLDP's TTL. */
size_t lldp_frame(uint8_t out[FRAME_MAX], const struct self *s, unsigned hold, bool bye);
size_t cdp_frame(uint8_t out[FRAME_MAX], const struct self *s, bool bye);

#endif
