/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_proxy: the systems that are reached through a TCP port of the unit (openings.h) in the web UI, as
 * the Go service's console/internal/web/proxy.go, with its texts and statuses:
 *
 *   GET    /api/ports/{n}/open                the asker's opening of system n, or why there is none
 *   POST   /api/ports/{n}/open                open it, or for its whole time again
 *   DELETE /api/ports/{n}/open[?all=1]        close the asker's own; everybody's, for who manages it
 *   POST   /api/ports/{n}/open/allow          add an address that was refused
 *   GET    /open/{n}                          the page of the pop-out link: it opens the system
 *   POST   /api/systems/{n}/cert/fetch        look at the device: which certificate, SSL or TLS
 *   POST   /api/systems/{n}/cert/accept       accept the one shown, named with its strength and place
 *
 * No byte of such a device comes through this service, and what is known of it (its certificate's
 * names) is shown as text alone. A device whose certificate is not the accepted one is not connected:
 * a new one is accepted by an administrator alone, never in answer to a click.
 *
 * ctx->openings NULL (web_proxy_start was not called): the unit has none of this, and the routes say so.
 */
#ifndef CONSOLE_C_WEB_PROXY_H
#define CONSOLE_C_WEB_PROXY_H

#include "openings.h"
#include "webd.h"

#define WEB_NO_PROXY "systems reached through a port of the unit are not part of this unit's software"
#define WEB_CERT_KEPT_MS (10L * 60 * 1000) /* how long what a device showed may be accepted */
#define WEB_PROBE_LATE_MS (OPENINGS_START_MS + OPENINGS_PROBE_MS + 5000)

extern const struct web_route web_proxy_routes[];
extern const int web_proxy_nroutes;

struct web_proxy_opts {
	const char *dir; /* of the programs' sockets */
	void (*alert)(void *arg, int n, const char *text);
	void *alert_arg;
	void (*log)(const char *line);
	int most, most_systems; /* openings_opts' (0: the IM4248's) */
	long free_kb;
};
/* After web_open, with ctx->systems there: 0, or -1 without memory. */
int web_proxy_start(struct webd_ctx *ctx, const struct web_proxy_opts *o);
/* web_close's, after webd_close: every opening ends. */
void web_proxy_close(struct webd_ctx *ctx);

/* A request came from session's login with its proof (ctx->session_user). */
void web_proxy_seen(struct webd_ctx *ctx, const char *session, const char *addr);
/* The session has ended by its logout. */
void web_proxy_logout(struct webd_ctx *ctx, const char *session);
/* Whether the call's login has system n open (the ports' list). */
bool web_proxy_opened(struct web_call *c, int n);

#endif
