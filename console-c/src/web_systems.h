/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_systems: the defined systems' API (Settings › Systems), as the Go service's
 * console/internal/web (systems.go, keys.go, connect.go), with its texts and statuses:
 *
 *   GET    /api/systems                       the definitions, by number
 *   GET    /api/systems/catalogue             the algorithms a definition may name
 *   POST   /api/systems                       define one, at its number or the first free
 *   PUT    /api/systems/{n}                   the whole definition
 *   DELETE /api/systems/{n}                   and every user's grant of it
 *   PUT    /api/systems/{n}/secret            its password: a text, "" or null
 *   POST   /api/systems/{n}/hostkey/fetch     its host key now, not accepted
 *   POST   /api/systems/{n}/hostkey/accept    accept the one shown
 *   POST   /api/systems/{n}/connect           the first connection, or a proposal applied
 *   POST   /api/systems/{n}/test              one login with what is saved
 *   GET    /api/system-keys                   the keys, and the one being made
 *   POST   /api/system-keys                   make one, or keep a pasted one
 *   DELETE /api/system-keys/job               stop making one
 *   DELETE /api/system-keys/{name}            remove one
 *
 * Every change is written by the saver (web_save.h): who asked, and that the definition is
 * still the one the change is about, are looked at again when its turn comes.
 *
 * Administrators only, from the unit's own pages only. No answer, error or record holds a
 * password or a key's private half.
 *
 * The answers that wait for a program (a fetch, a probe, a login, a pasted key) hold one of
 * the service's 16 web connections each, a helper's place (webd.h's WEB_HOLD_JOB); without one,
 * 429 "The unit is busy. Try again in a moment." (Go has no such limit).
 *
 * ctx->systems is the ports' manager (sysmgr.h), over the store; NULL: every route says that
 * the systems could not be read.
 */
#ifndef CONSOLE_C_WEB_SYSTEMS_H
#define CONSOLE_C_WEB_SYSTEMS_H

#include "webd.h"

#define WEB_SYSTEMS_KEY_KEPT_MS (10L * 60 * 1000) /* a fetched key may be accepted for this long */
#define WEB_SYSTEMS_IMPORT_MAX 32768

extern const struct web_route web_systems_routes[];
extern const int web_systems_nroutes;

/* For the routes of others: whether the systems are there (false: it has answered); the path's {sys},
 * 0 if it is no system's number; system n as the API shows it (nothing if it is not defined). */
bool web_systems_have(struct web_call *c);
int web_systems_number(const struct web_call *c);
void web_systems_show(struct webd_ctx *ctx, int n, struct buf *b);

/* Free what the routes keep in ctx->systems_web (after webd_close). */
void web_systems_close(struct webd_ctx *ctx);

/* When system n's login was refused, RFC 3339, while it is held for it; "" if it is not. */
#define WEB_SYSTEMS_AT_LEN 24
const char *web_systems_refused(const struct webd_ctx *ctx, int n, char out[WEB_SYSTEMS_AT_LEN]);

#endif
