/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_login: logging in and out of the web UI and the password page (contracts W §1.4,
 * §2.1-§2.4, Go's web.go loginPage, login, logout, passwordPage, changePassword), with every
 * text and status of the Go service; and the web side's own parts of webd_ctx (sessions,
 * the limiter, the password-check pool, the port logs' reader (logread), the templates),
 * made and ended in their order.
 *
 * The routes (webd's table entries):
 *
 *   GET  /login     a valid session: 303 to /; else login.html, 200
 *   POST /login     Origin (403 text), the form (empty fields for a body over 4096 bytes or
 *                   not application/x-www-form-urlencoded: ruling C-10), a free check slot
 *                   (429 page), the limiter (429 page), the check off the loop (deferred to
 *                   webauth; an unknown name is checked against the decoy hash), then 401
 *                   page, or a session, its cookie and 303 to /password or /
 *   POST /logout    Origin only with a valid session (403 text); the session ended, the
 *                   cookie cleared, 303 to /login
 *   GET  /password  password.html (logged in; a must_change user too)
 *   POST /password  Origin (403 text), the form, a slot, the limiter, the four rules, the
 *                   current password checked and the new one hashed off the loop, the store
 *                   changed, every session of the user ended, a new one, 303 to /
 *
 * The client's address is web_call.addr (ruling R3) for the limiter and the audit's FROM.
 * Passwords are never logged nor recorded; the form buffers holding them are wiped.
 *
 * Differences from Go, by design: a multipart/form-data body gives empty fields (Go reads
 * it; browsers send these forms urlencoded); a field holding a NUL byte: a name with one is
 * no user's, a password with one is never right, and a new password with one is refused
 * (500, "The password was not changed: the password holds a NUL byte"), as con-consoled's
 * own commands refuse it.
 */
#ifndef CONSOLE_C_WEB_LOGIN_H
#define CONSOLE_C_WEB_LOGIN_H

#include <stddef.h>

#include "tmpl.h"
#include "webd.h"

/* The most bytes of a login or password form (Go's MaxBytesReader); the routes take up to
 * lighttpd's 64 KiB so that a bigger one gets Go's answer, not webd's 413 (ruling C-10). */
#define WEB_FORM_MAX 4096
#define WEB_FORM_ROUTE_MAX 65536

extern const struct web_route web_login_routes[];
extern const int web_login_nroutes;

/* Make the web side's parts of ctx: its sessions, its own limiter (ruling: not PAM's), the
 * password-check pool on l, the templates read from ctx->template_dir and checked, the web
 * terminals' table (web_term.h), the tags (tags.h; without them a port has none); and
 * ctx->session_user (ruling C-1). ctx->store, ->audit,
 * ->state_dir and ->template_dir are the caller's, set before. 0, or -1 with the reason in
 * err and nothing made. */
int web_open(struct webd_ctx *ctx, struct loop *l, char *err, size_t errlen);

/* End the web side, in this order: the password checks' threads stopped and joined
 * (webauth_stop; a check running is finished first), the web terminals closed and freed
 * (web_terms_free: each leaves its hub, so the caller frees the hubs after), the server
 * closed (webd_close: the deferred calls' gone hooks run, so no check's result can reach a
 * freed call), the pool freed (the jobs' done functions free their state), then the
 * sessions, the limiter, the templates and the tags. Safe on a ctx web_open did not finish, and after webd_close. */
void web_close(struct webd_ctx *ctx);

/* The session_user hook: sessions_user on ctx's table and store, at the loop's monotonic
 * time. */
const char *web_session_user(struct webd_ctx *ctx, const char *token);
/* The session_outside hook. */
bool web_session_outside(struct webd_ctx *ctx, const char *token);

/* Render page with the values given, and Assets (the static files' version, tmpl_set's
 * assets: Go's render adds it to every page), and answer it with status (text/html); a page
 * that cannot be rendered is 500 with the reason. */
void web_page(struct web_call *c, int status, enum tmpl_page page, const struct tmpl_val *v,
	      int nv);

/* Seconds on the loop's monotonic clock (the sessions' and the limiter's time). */
time_t web_mono_s(const struct webd_ctx *ctx);

#endif
