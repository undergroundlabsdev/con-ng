/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * attachd: the local door into a port's session, as the Go service's
 * console/internal/attach (contracts §2), on the event loop: a Unix socket that con-attach,
 * run by an SSH login, connects to.
 *
 * The exchange: the client sends "ATTACH <port>\n" (ports from 1); the server answers
 * "OK <hub name>\n" ("OK port-03") or "ERR <reason>\n" and closes; after OK, bytes pass both
 * ways until either side closes. The reasons, in the order they are checked:
 *
 *   no request                no line within ATTACH_HELLO_MS, or the connection ended
 *   bad request               a line over 64 bytes, or not "ATTACH" and a number
 *   not allowed               the peer's uid has no account, or the account is no user
 *   no such port              n < 1 or n > the number of ports
 *   not allowed on this port  the user may not even watch the port
 *   the unit already has 16 sessions attached
 *                             ATTACH_MAX_SESSIONS sessions hold a client of a hub, across
 *                             all ports (the C port's own bound, contracts §2: each may
 *                             queue up to HUB_QUEUE_MAX bytes on a 64 MB unit)
 *   (the hub's)               "this port is turned off", "the port already has 8 people
 *                             attached"
 *
 * In place of ATTACH, "BREAK <port>", "SYSRQ <port> <letter>" (a break, then the letter: one of
 * ATTACH_SYSRQ) and "DTR <port>" (dropped for SERIAL_DTR_MS) send that to the device, and
 * "OK sent LABEL" (the port's, if it has one: "OK sent") comes when it has been sent. One more
 * word, the address the person came from or "-", says that it is a command given to an SSH login,
 * for which no session is recorded. The checks are ATTACH's, but for the sessions'
 * number; the reasons then:
 *
 *   you may only watch this port
 *   there is no DTR line on this port      a defined system, a USB device's own console
 *   a system has no break                  one reached by SSH
 *   this port is turned off
 *   other signals to this port are being sent: try again
 *                                          ATTACH_SIGNALS are in hand
 *   the device does not take what is sent (flow control?)
 *                                          SYSRQ: what was typed before it has not gone out
 *                                          within ATTACH_HELD_MS
 *   (hub_break's, hub_dtr's, hub_sysrq's)  "the port is not open"
 *
 * Every one but a BREAK from within a session (without that word) is in the activity log: "SysRq b
 * sent to port 3 by SSH", from that address. It is con-attach's word, as the kernel does not know
 * it: who can run con-attach by hand could give another; the name is the kernel's as ever. A SysRq
 * and a drop of DTR are told to the people attached (hub_sysrq, hub_dtr).
 *
 * A SYSRQ that waits is given up when its connection ends, and before it is sent the person's
 * rights and the port are looked at again.
 *
 * Root (con-answers, for boot-confirm) and the service's own account may send "PEOPLE\n": the
 * answer is "OK N\n", the people on all ports, systems and USB consoles, in the web page, by SSH or
 * through mothership, those who only watch too.
 *
 * "PORTS\n" asks for what the person may open: "OK N\n", then N lines "NUMBER\tNAME\ton|off", with
 * "\twatch" after it for a port that may only be watched. A screen or a proxied page is none.
 *
 * The line is read a byte at a time: nothing after it is taken, it is the session's.
 *
 * Who is asking is not something the client says: the kernel reports the peer's uid
 * (SO_PEERCRED), the uid is named by the system's accounts (getpwuid_r; with the store's
 * root_is_user, uid 0 is root), and that name must be a user in the store whose uid is the
 * peer's (root's is 0). The uid is checked again at each recheck: a user removed and made
 * again under the same name (a new uid) is a removed user to the old session. A user who may
 * use the port types to its device (in reads of up to ATTACH_CHUNK bytes); one who may only
 * watch is told "\r\n[watching only: what you type is not sent]\r\n" after OK, and what they
 * type is read and thrown away. The session is the hub's client "ssh" or "ssh, watching".
 *
 * The activity log gets "ssh session on port N" when a session starts and "ssh session on
 * port N ended" when it ends, whatever ended it.
 *
 * Every ATTACH_RECHECK_MS each session's user is looked up again (the store reads
 * users.json again if it changed); a session whose user is gone, or whose rights have
 * dropped, ends with one of
 *
 *   "\r\n[this user was removed]\r\n"
 *   "\r\n[you may no longer use this port]\r\n"                    (below watch)
 *   "\r\n[you may now only watch this port: attach again]\r\n"     (use, now watch)
 *
 * A session the hub ends gets what the hub queued for it, then the reason as
 * "\r\n[<reason>]\r\n" when the hub's own notice did not already say it: a reader too slow
 * ("dropped: not reading the device's output fast enough") or a port turned off ("this port
 * is turned off"), but not "disconnected by X" or "disconnected: no typing for D", which are
 * in the stream already, nor the hub's end ("detached").
 *
 * The socket is never waited for. Output waits in the hub's client queue (whose limit drops
 * a client that falls too far behind); a socket that takes nothing for ATTACH_WRITE_MS while
 * output waits ends its session (Go's 30 s write deadline). The last line of a connection
 * (an ERR, a recheck's line, the reason) has ATTACH_LAST_MS to go out. While typing waits
 * for the device and nothing is to be sent, the socket is watched for the peer's hangup
 * (POLLRDHUP) only, so that a person who left frees their place among the port's 8.
 */
#ifndef CONSOLE_C_ATTACHD_H
#define CONSOLE_C_ATTACHD_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "audit.h"
#include "hub.h"
#include "loop.h"
#include "users.h"

#define ATTACH_SOCKET "/run/con-ng/console/attach.sock"
#define ATTACH_MODE 0660
#define ATTACH_LINE_MAX 64      /* bytes of the first line before its LF */
#define ATTACH_HELLO_MS 5000    /* for the first line */
#define ATTACH_RECHECK_MS 10000 /* between the checks of the sessions' users */
#define ATTACH_WRITE_MS 30000   /* the socket takes nothing this long while output waits */
#define ATTACH_LAST_MS 2000     /* for the last line of a connection */
#define ATTACH_CHUNK 4096       /* typing is read in this much at most */
#define ATTACH_MAX_SESSIONS 16  /* sessions attached at once, all ports together */
#define ATTACH_ERR_FULL "the unit already has 16 sessions attached"

/* The letters of Linux's SysRq that can be sent: the web page's (logic.js). */
#define ATTACH_SYSRQ "hwtmlfsueiboc"
#define ATTACH_SIGNALS 4      /* signals to one port in hand */
#define ATTACH_HELD_MS 10000  /* a SYSRQ waits this long for what was typed before it */
#define ATTACH_RETRY_MS 50
#define ATTACH_ERR_WATCHING "you may only watch this port"
#define ATTACH_ERR_SIGNALS "other signals to this port are being sent: try again"

#define ATTACH_WATCHING "\r\n[watching only: what you type is not sent]\r\n"

/* Names the peer whose uid (SO_PEERCRED) is uid: its account name into name (len bytes) and
 * the uid the store's user must have into *as (the system's: uid itself). 0, or -1 if it
 * has no account. */
typedef int (*attach_uid_fn)(void *arg, uid_t uid, char *name, size_t len, uid_t *as);

struct attachd;

/* What the server serves; the caller fills it and keeps it while the server runs. */
struct attach_ctx {
	struct hub **hubs; /* port n is hubs[n - 1]: the caller (main) keeps every entry valid
			      while the server runs; a NULL entry is refused, "no such port" */
	int nhubs;
	struct sysmgr *systems; /* the defined systems' ports, 101 to 116; NULL: none */
	struct usbmgr *usb;     /* the USB consoles', 201 to 216; NULL: none */
	const struct portmgr *ports; /* the serial ports' names; NULL: they have none */
	struct store *store;
	struct audit *audit; /* NULL: not recorded */
	/* Names the peer; NULL: attach_uid_name with the store's root_is_user, and *as the
	 * peer's uid. The tests name their own uid as they please here (a store cannot hold a
	 * user with the test's uid, below 2000). */
	attach_uid_fn uid_name;
	void *uid_arg;
	/* How many systems are open through a port of the unit now, one for each person and system,
	 * whether or not a connection is running: PEOPLE counts them too. NULL: none. */
	int (*openings)(void *arg);
	void *openings_arg;
	long hello_ms;   /* 0: ATTACH_HELLO_MS */
	long recheck_ms; /* 0: ATTACH_RECHECK_MS */
	struct attachd *srv; /* the server's own; NULL before attachd_listen */
};

/* Listen at path (mode 0660, unixsock_listen's rules) and serve on l. 0, or -1 with the
 * text in err. */
int attachd_listen(struct loop *l, const char *path, struct attach_ctx *ctx, char *err,
		   size_t errlen);

/* Stop: every session ends (its client detached, its end recorded), the socket is closed and
 * its file removed. Not from a hub's notify function. */
void attachd_close(struct attach_ctx *ctx);

/* How many are on the ports, the systems among them, however they came: PEOPLE's answer, and what an
 * update from mothership waits for. Whatever counts as people is counted here. ctx: a struct attach_ctx. */
int attachd_people(const void *ctx);

/* The connections open, in any state (tests, diagnostics). */
int attachd_sessions(const struct attach_ctx *ctx);

/* The system's name of uid: getpwuid_r; with root_is_user, uid 0 is "root" whatever the
 * accounts say. 0, or -1 if it has none (or it does not fit in len). */
int attach_uid_name(bool root_is_user, uid_t uid, char *name, size_t len);

#endif
