/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * msockd: the console service's mothership socket, on the event loop: the local door through
 * which con-uplink reaches the ports for the people mothership sends, as
 * console/internal/msock, with its texts. con-uplink faces the network and has an account of
 * its own (ctx.peer), which may do nothing but what is granted here: whoever takes con-uplink
 * over has this socket and no more. It answers only that account (the kernel's word,
 * SO_PEERCRED); any other connection is closed with nothing said.
 *
 * One request a connection, one JSON line of at most MSOCK_LINE_MAX bytes within
 * MSOCK_HELLO_MS: {"op":...,"user":NAME,"level":watch|use|manage,...}. What is granted is
 * the lower of that level and the unit's own policy (mpolicy.h), read from its file at each
 * request; a damaged file grants nothing. The answer is one line, {"ok":true,...} or
 * {"ok":false,"error":"..."}, and the connection ends, but for attach and events:
 *
 *   ports                the ports, as /api/ports gives them (none under the policy none)
 *   attach port          {"ok":true,"name":...,"access":"watch"|"use"}, then the session
 *   settings port        the port's settings and the port                        (manage)
 *   set port settings    new settings, checked as PUT /api/ports/{n}             (manage)
 *   disconnect port id   ends a session on the port                              (manage)
 *   ack port seen        acknowledges the port's alerts, the first seen of them  (manage)
 *   findspeed port       which speed the device talks at (hubspeed.h), "found":{...}: some
 *                        15 s, MSOCK_SEARCHES at once; given up when con-uplink goes, the
 *                        unit leaves or the policy no longer allows it           (manage)
 *   events run from      {"ok":true}, what the ring holds, then each event (evring.h)
 *   event kind=link text a link event for the ring; the same text once a minute
 *   policy               the unit's policy as it is set, "policy":{...}; for a damaged file
 *                        the closed one, and "error" says why. con-uplink tells mothership
 *                        and enforces nothing: every right is decided here (not in Go's
 *                        msock: there con-uplink reads the file)
 *                        "systems_set" is the setting systems ("systems_error": its file is
 *                        damaged), and "restart":true says that mothership may restart the unit
 *   offers               {"ok":true,"systems":true}: this unit offers its defined systems (at all:
 *                        what the setting allows is another thing); {"ok":true}: it does not
 *   restart              the unit's restart (power.h), when the switch and the policy's admin are
 *                        both on and the unit has run for 10 minutes: answered once con-power has
 *                        said yes or no. A request with any other field is refused   (manage)
 *   update update        takes a job (mupdate.h)                                  (manage)
 *   update-image kind update   {"ok":true}, then the image in the link's frames, whose bytes root's
 *                        helper takes from this connection itself; its end, or why not, from here. No
 *                        person: the job was taken from one
 *   update-start update  the step: answered once it is refused or the unit goes down; the service may
 *                        be stopped for it before that, and update-ask says it then   (manage)
 *   update-drop update   forgets the job; "update":{...} is its end                 (manage)
 *   update-ask update    where the unit is with a job; no person. policy has the one held, and
 *                        "takes", "take_updates"
 *
 *   users-state          "users_mark" and "users_key": what mothership is told of the key for her lists of users
 *                        (pushkeep.h). policy has the mark alone, left out where no users are taken
 *   users                a list of them: the block on a second line, {"users":BASE64}, which is not read before
 *                        there is room ("busy"); answered once it is in use, or refused
 *
 * The defined systems (ports 101 to 116) are offered only on requests that say "systems":true, which
 * con-uplink sends only for a mothership that knows them, and only as the setting systems allows
 * (msetting.h: none, the default, watch, use or manage), whatever the policy's ports: ports lists them
 * after the serial ports, at most at use (the host only where mothership's level and the setting are
 * both manage), attach opens them, and nothing else is done on one. The events follow the same
 * setting (evring.h).
 *
 * The USB consoles (ports 201 to 216) are offered only on requests that say "usb_ok":true, which con-uplink
 * sends only for a mothership that knows them, and only while the switch usb (msetting.h) is on: then as
 * serial ports, as far as the policy's ports goes, but each only while it is plugged in and open, and by
 * its id ("usb", usbmid.h), which follows the adapter. What the adapter is stays on the unit. "usb_known" of
 * the answer to ports is the ids of all of them, there or not; left out where that is not sure.
 *
 * A session is frames both ways: a kind byte (0 data, 1 break towards the port, 2 end with a
 * reason), a 2-byte big-endian length of at most MSOCK_FRAME_MAX, the payload. Every
 * MSOCK_RECHECK_MS the policy is read again: lowered to watch, the person is told and what
 * they type is thrown away from then on; lowered to none, the session ends. A session ends
 * too when the port takes nothing of what was typed, or con-uplink nothing of the port's
 * output, for MSOCK_STALL_MS.
 *
 * The activity log has each session, refusal and change as "NAME via mothership", refusals
 * sparingly (refusal.h).
 *
 * New settings are written by the saver (saver.h), and the policy is looked at again when their
 * turn comes; they are kept and recorded even when con-uplink has gone meanwhile.
 *
 * Nothing here waits: output waits in the hub's client queue, typing in the session (one
 * chunk; nothing more is read meanwhile).
 */
#ifndef CONSOLE_C_MSOCKD_H
#define CONSOLE_C_MSOCKD_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "audit.h"
#include "evring.h"
#include "hub.h"
#include "loop.h"
#include "msetting.h"
#include "mupdate.h"
#include "portmgr.h"
#include "power.h"
#include "pushkeep.h"
#include "saver.h"

#define MSOCK_MODE 0600
#define MSOCK_MODE_PEER 0666 /* with a peer: its folder keeps others out, and SO_PEERCRED */
#define MSOCK_LINE_MAX 8192
/* The longest line with a list of users, for the longest list this unit takes, and the time for it. */
#define MSOCK_USERS_LINE ((PUSHKEEP_BLOCK_MAX + 2) / 3 * 4 + 64)
#define MSOCK_USERS_MS 30000
#define MSOCK_LEAVING "leaving" /* the mark's name (S70console, con-mothership), beside the socket */
#define MSOCK_FAILED_TAIL ".failed" /* the mark's name with it: what a leave could not do, in words */
/* In the state directory: this unit has joined a mothership. The service's own word (a join
 * from the web writes it, or root's con-consoled joined; a leave removes it): mothership.json is
 * con-uplink's account's to make, and that may have been taken over. */
#define MSOCK_JOINED "mothership-joined"
#define MSOCK_HELLO_MS 5000
#define MSOCK_RECHECK_MS 2000
#define MSOCK_STALL_MS 30000
#define MSOCK_LAST_MS 5000    /* for the last frame of a session */
#define MSOCK_FRAME_MAX 16384
#define MSOCK_CHUNK 4096      /* the most of a frame sent, or of typing taken, at once */
#define MSOCK_MAX_CONNS 64    /* connections at once; more are closed */
#define MSOCK_SEARCHES 2      /* speeds being found at once, besides the web UI's */
#define MSOCK_SETS 2          /* settings on their way to the flash at once: the saver's other
			       * places (SAVER_MAX) are the unit's own users' */
#define MSOCK_LINK_TEXTS 256  /* link event texts remembered for the once-a-minute check */

struct msockd;

/* What the server serves; the caller fills it and keeps it while the server runs. */
struct msock_ctx {
	struct hub **hubs; /* port n is hubs[n - 1] */
	int nhubs;
	struct portmgr *ports; /* over the same hubs */
	const struct store *store; /* a restore under way (store_frozen) refuses all; NULL: none ever is */
	/* The defined systems: offered as far as the setting systems (settings) allows, to a mothership
	 * that knows them; none of a store that could not be loaded. Also for a clash of their SSH ports
	 * with one set here (Go's SSHClash). NULL: only the latter, with those on file in state_dir, if
	 * that is set. */
	struct sysmgr *systems;
	/* The unit's settings for its mothership beside the policy: systems and restart; NULL: none. */
	const struct msetting_at *settings;
	/* The unit's restart, the page's too; NULL: it is not offered. */
	struct power *power;
	/* A mothership's updates of the unit; NULL: none are taken. */
	struct mupdate *updates;
	/* The users that mothership gives the unit; NULL: none are taken. */
	struct pushkeep *pushed;
	/* The USB consoles: offered while the switch usb (settings) is on, and for a clash; NULL: a unit
	 * without USB. */
	struct usbmgr *usb;
	bool usb_unsure; /* the settings are not the unit's lasting ones: which consoles it has is not said */
	const char *state_dir;
	const char *policy;    /* the policy file's path */
	const char *held;      /* and the one's that could not be saved (mpolicy_now); NULL: none */
	/* Served only while the unit is enrolled: enrolled, the service's own record of
	 * it (MSOCK_JOINED), is there, and leaving, the mark that an administrator had the unit leave (gone once root
	 * has ended con-uplink's processes and removed its files), is not. Its processes may
	 * outlive the enrolment, or make one up. NULL: not looked at. */
	const char *enrolled, *leaving;
	long users_ms; /* tests; 0: MSOCK_USERS_MS */
	struct audit *audit;
	struct saver *saver; /* writes the ports' settings */
	struct evring *events;
	bool peer_set; /* the account con-uplink runs as is peer; else the service's own */
	uid_t peer;
	long hello_ms, recheck_ms, stall_ms, speed_wait_ms; /* tests; 0: the defaults */
	struct msockd *srv;    /* the server's own */
};

/* Listen at path (unixsock_listen's rules) and serve on l. 0, or -1 with the text in err. */
int msockd_listen(struct loop *l, const char *path, struct msock_ctx *ctx, char *err,
		  size_t errlen);

/* Stop: every connection ends, the socket is closed and its file removed. */
void msockd_close(struct msock_ctx *ctx);

int msockd_conns(const struct msock_ctx *ctx);

#endif
