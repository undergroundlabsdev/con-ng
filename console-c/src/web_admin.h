/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_admin: the administrators' API and the port logs (contracts W §1.4, §5.3; Go's
 * users.go listUsers, createUser, changeUser, deleteUser, getNotice, putNotice, getSSH,
 * putSSH, web.go readAudit, logs.go logDays and logDay), with every text and status of the
 * Go service:
 *
 *   GET    /api/users          the users by name, never a hash ("ports" null: all)
 *   POST   /api/users          a new user, whose password must be changed: 201 the user
 *   PUT    /api/users/{name}   role, ports, watch and manage lists, keys, a password reset,
 *                              in that order (a later failure leaves the earlier ones, as
 *                              Go), in one save: 200 the user
 *   DELETE /api/users/{name}   204
 *   GET    /api/notice         {"text":...}
 *   PUT    /api/notice         the notice as kept: 200 {"text":...}
 *   GET    /api/ssh            {"passwords":BOOL}
 *   PUT    /api/ssh            200 {"passwords":BOOL}
 *   GET    /api/audit[?q=]     the activity log's last AUDIT_TAIL_LINES lines (text)
 *   GET    /api/ports/{n}/logs           {"days":[...],"enabled":B,"storage":B}
 *   GET    /api/ports/{n}/logs/{day}[?q=] the day's log (text), read on the port logs'
 *                              reader thread (logread, ruling C-20): its places taken, 429
 *                              {"error":"The unit is busy. Try again in a moment."}
 *
 * The first nine are behind webd's WRAP_ADMIN (the Origin check for all but GET, then the
 * administrator's role); the logs behind WRAP_API, then their own port checks (404 "no such
 * port", 403 "you may not use this port"). A JSON body is read as Go's decode: at most
 * WEB_USER_BODY_MAX bytes (413), checked after the wrapper (ruling C-10: the routes take up
 * to lighttpd's 64 KiB), one value, no unknown member, nothing but white space, "]" or "}"
 * after it; else 400 "not a request this takes: ERR" with Go's encoding/json texts.
 *
 * A password set here (a new user's, a reset) is hashed by the web's password pool (webauth),
 * never on the event loop: the call waits for it (web_defer). Once the hash is made, the
 * user is made or the password reset and recorded even if the call has gone meanwhile (its
 * connection closed, the backstop): only the answer is lost (ruling C-21). A job the pool's
 * end drops (con-consoled stopping) changes nothing. Deliberate differences from Go,
 * which hashes at once with no limit:
 *   - a request's changes are one save, made off the event loop (web_save.h) and, with a
 *     password, after its hash: all of them reach the file together, answered once they are
 *     on the flash. More than SAVER_MAX saves in hand: 429 with the text below;
 *   - both of the pool's places taken: 429 {"error":"The unit is busy. Try again in a
 *     moment."}, before anything is changed;
 *   - a password holding U+0000: 400 {"error":"the password holds a NUL byte"} (crypt cannot
 *     hash it faithfully; ruling C-16's rule), before anything is changed.
 *
 * The routes need ctx->store, ->audit, ->auth and ->reader (web_open), ->state_dir (the
 * notice), and for the logs ->ports (each port's log_off) and ->logs_dir (NULL or "": no log
 * storage). The
 * activity record's FROM is web_call.addr (ruling R3).
 */
#ifndef CONSOLE_C_WEB_ADMIN_H
#define CONSOLE_C_WEB_ADMIN_H

#include "webd.h"

/* The most bytes of a users, notice or SSH request (Go's maxUserBody); the routes take up to
 * lighttpd's 64 KiB so that the wrapper's refusals come first (ruling C-10). */
#define WEB_USER_BODY_MAX 16384
#define WEB_USER_ROUTE_MAX 65536

/* Whether the call's port has a log that the user may read (404, 403, 409 answered when not). */
bool web_log_port(struct web_call *c);
/* Whether port n's log may be a former port's, and is not shown. */
bool web_log_held(const struct webd_ctx *ctx, int n);

extern const struct web_route web_admin_routes[];
extern const int web_admin_nroutes;

#endif
