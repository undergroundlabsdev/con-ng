/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_term: the terminal's WebSocket, GET /ws/port/{n} (contracts W §4; Go's web.go socket
 * with coder/websocket v1.8.15): a browser's terminal attached to the port's hub, as an SSH
 * session is by the attach server.
 *
 * The handshake, in Go's order of checks (W §4.1), each refusal a plain-text answer with
 * W §2.6's headers:
 *   1. webd's WRAP_API: 401 "not logged in", 403 "the password must be changed first";
 *   2. {n} not a port: 404 "404 page not found";
 *   3. the user may not watch port n: 403 "you may not use this port";
 *   4. watching when the user may not use it ("web, watching"), else "web";
 *   5. Origin not "https://" + Host: 403 "not from the SLC16's own pages";
 *   6. the cookie's token kept for the checks while open;
 *   7. coder/websocket's Accept: HTTP/1.0 (426), Connection without the token Upgrade (426,
 *      with Upgrade: websocket), Upgrade without websocket (426, likewise), not GET (405),
 *      Sec-WebSocket-Version not 13 (400, with Sec-Websocket-Version: 13), the key missing,
 *      twice, or not 16 bytes of base64 (400); the library's own Origin check cannot fail
 *      after step 5. Then 101 with Connection: Upgrade, Sec-Websocket-Accept and Upgrade:
 *      websocket; no subprotocol, no compression, whatever the browser offers;
 *   8. the connection taken from webd (web_upgrade): from here it is web_term's;
 *   9. at WEB_TERMS_MAX terminals open on the unit (ruling R6; any port, any state): closed
 *      1013 "the unit already has 4 web terminals open" (ruling C-28: 4, for memory; R6 said 8); then hub_attach: closed 1013 with
 *      its text ("this port is turned off", "the port already has 8 people attached"). A
 *      refused connection gets the 101 and the close frame in one write and is closed at
 *      once (Go waits up to 5 s for the browser's close: a deliberate difference, so that
 *      refused connections never add to the R6 bound);
 *  10. the activity record "terminal on port N" (FROM the client's address; no line when it
 *      ends, as Go).
 *
 * While open (W §4.2-§4.5):
 *   - a binary message (at most WS_READ_MAX bytes, fragments joined) goes to the device in
 *     pieces of at most WEB_PIECE bytes (the hub's device queue is sized for these, C1 §2);
 *     when hub_write takes nothing the socket is not read until CLIENT_ROOM;
 *   - the text message "break" exactly is hub_break, "dtr" hub_dtr; any other text is ignored;
 *   - every data message first checks the session (valid(token)): ended, closed 1008
 *     "logged out"; a watcher's messages are then dropped, "break" too;
 *   - the device's output goes out as binary frames, each holding what the hub's queue held
 *     when it began; each frame has WEB_WRITE_MS to be taken whole, else the connection is
 *     dropped without a close frame (Go cancels and closes);
 *   - a ping is answered with a pong of its payload (the socket is not read while a pong
 *     waits to go); pongs are ignored;
 *   - every WEB_PING_MS a ping frame goes to every open terminal (ruling R7: lighttpd closes
 *     an upgraded connection the browser has not sent on for 61 s, W §10; the browser's
 *     pong keeps it open). Go sends none: a deliberate difference;
 *   - every WEB_RECHECK_MS, in order: the session (1008 "logged out"), the right to watch
 *     (1008 "you may no longer use this port"), for a read-write terminal the right to use
 *     (1008 "you may now only watch this port: reconnect");
 *   - the hub ends the client: what it queued goes first, then 1008 with its text
 *     ("disconnected", "disconnected: idle", "this port is turned off", "dropped: not
 *     reading the device's output fast enough"); the hub being freed (con-consoled
 *     stopping): the connection is dropped without a close frame (Go's ErrClosed);
 *   - a protocol error: 1002 (or 1009 "read limited at 65537 bytes", wsproto.h);
 *   - the browser's close frame is answered with its code (and reason), and the connection
 *     closed; the browser's going away detaches the client at once.
 * Closing: no new output frame is begun, the one going out is finished, the client leaves
 * the hub, the close frame goes, and the browser has WEB_CLOSE_MS to answer with its own
 * (its data meanwhile read and dropped) before the connection is closed.
 *
 * Every terminal is the loop's (one thread). Typing is wiped from memory once used.
 */
#ifndef CONSOLE_C_WEB_TERM_H
#define CONSOLE_C_WEB_TERM_H

#include "webd.h"

#define WEB_TERMS_MAX 4        /* web terminals on the unit at once (ruling R6; 4 by C-28) */
#define WEB_RECHECK_MS 10000   /* the login check while open (Go's Recheck) */
#define WEB_PING_MS 50000      /* the server's ping (ruling R7) */
#define WEB_WRITE_MS 30000     /* for an output frame to be taken whole (Go's 30 s) */
#define WEB_CLOSE_MS 5000      /* for the browser's close, after the server's */
#define WEB_PIECE 4096         /* the most bytes given to hub_write at once */
#define WEB_TERMS_FULL "the unit already has 4 web terminals open"

struct web_terms;

extern const struct web_route web_term_routes[];
extern const int web_term_nroutes;

/* The terminals' table on l, its timers started; NULL if memory runs out. ctx is the
 * server's (its store, hubs, audit, session_user), kept. web_open makes it. */
struct web_terms *web_terms_new(struct webd_ctx *ctx, struct loop *l);

/* Close every terminal (each client detached, each connection closed without a close
 * frame) and free the table. NULL: nothing. web_close calls it before webd_close. */
void web_terms_free(struct web_terms *ts);

/* The terminals open, in any state (tests). */
int web_terms_count(const struct web_terms *ts);

#endif
