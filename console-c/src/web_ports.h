/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_ports: the ports page and its API (contracts W §1.4, §3; Go's web.go ports, terminal,
 * portsJSON, putPort, me, control.go disconnect, status.go status), with every text and
 * status of the Go service:
 *
 *   GET  /                    console.html: User, Role, Host (the hostname now, "" when it
 *                             is con-ng in any case), Enrolled, Offers ctx->offers
 *   GET  /port/{n}            port.html (User, N, Name, Settings: the hub's live line,
 *                             Access, Tags); not a port or not watched: 404 text
 *   GET  /api/ports           the ports the user may watch, in order, each as web_port_json
 *                             with the user's access; while the unit is enrolled the
 *                             header Tags-Version names the table (GET /api/tags) the
 *                             tags' ids are in
 *   PUT  /api/ports/{n}       Origin, port, manager, then at most 4096 bytes (413), the body
 *                             (portcfg_decode: 400 "not port settings: ERR", or the
 *                             settings' own text), portmgr_set (400 ERR), the activity
 *                             record, 200 the port with access ""
 *   GET  /api/me              {"host","offers","ports","role","user"}
 *   POST /api/ports/{n}/sessions/{id}/disconnect
 *                             manage's checks (webd); {id} decimal (else 404 "no such
 *                             session"), hub_disconnect (404 HUB_ERR_NO_SESSION), the
 *                             activity record, 200 the port with access ""
 *   GET  /api/status          uptime and mem_used_pct; bank, temp_c and logcard only when
 *                             the unit offers bank, temperature, logcard (ruling R9)
 *
 * The routes need ctx->ports (portmgr.h), ctx->hubs and ctx->nhubs (the same hubs), and
 * ctx->pages (web_open). ctx->offers is the unit's list, words split by one space ("" or
 * NULL: none, the Opengear's for this plan).
 *
 * The activity record's FROM is web_call.addr (ruling R3).
 */
#ifndef CONSOLE_C_WEB_PORTS_H
#define CONSOLE_C_WEB_PORTS_H

#include <stddef.h>
#include <time.h>

#include "alerts.h"
#include "gojson.h"
#include "hub.h"
#include "portcfg.h"
#include "tags.h"
#include "webd.h"

/* The most bytes of a port's new settings (Go's portops.MaxSettings); the route takes up to
 * lighttpd's 64 KiB so that Origin, port and rights are answered first (ruling C-10). */
#define WEB_SETTINGS_MAX 4096
#define WEB_SETTINGS_ROUTE_MAX 65536

extern const struct web_route web_ports_routes[];
extern const int web_ports_nroutes;

/* One port as the API gives it (Go's portops.Of and portJSON): what it is made of. */
struct web_port {
	int n;                         /* from 1 */
	const struct portcfg *cfg;     /* its settings; NULL for a system */
	const struct sysdef *def;      /* a system's definition; NULL for a serial port */
	const struct usbdef *usb;      /* a USB console's (cfg: its settings); NULL for any other */
	bool usb_present, usb_dtr;
	bool opened;                   /* the asker has the system's TCP port open */
	const char *refused;           /* a system held after a refused login: since when, else "" */
	const struct hub_info *info;   /* its hub's state */
	const struct hub_presence *who; /* who is attached, nwho of them */
	int nwho;
	struct timespec now; /* wall clock, for idle_s */
	const char *access;  /* the asker's: "watch", "use", "manage"; "" */
	const struct alerts_pending *alert; /* NULL: nothing waits */
	const char *snapshot, *snap_why; /* the last alert's snapshot ("none": why not); NULL or "": nothing to say */
	const struct tag_table *tags;       /* NULL: not enrolled, no tags member */
	/* For a mothership (Go's msock.systemPort): a system with its id, without the serial line it
	 * does not have and its alert texts, its host only with this; a USB console with its id, without
	 * what the adapter is. */
	bool mothership, host;
};

/* The port as one JSON object (no newline), appended to out, byte for byte as Go's
 * encoding/json writes portops.Port: n, name, label, off, state, settings, line, cts, dsr,
 * attached, bytes_in, bytes_out, idle_s, ssh_off, ssh_port, log_off, alerts, idle_min,
 * access, device, alert (none waiting: count 0, last "", at Go's zero time) and, with a tag
 * table, tags (the ids of the port's, by the tags' names). */
void web_port_json(struct buf *out, const struct web_port *p);

/* The same of the unit's port n, access "". */
void web_port_reply(struct webd_ctx *ctx, int n, struct buf *out);

/* Answer 200 with port n, access "" (Go's writePort). */
void web_reply_port(struct web_call *c, int n);

/* The hostname now (Go's hostName): ctx->host, else gethostname ("" if it fails); out has
 * HOST_NAME_MAX + 1 bytes. */
const char *web_host_name(const struct webd_ctx *ctx, char *out);

/* Go's uptimeText: "3d 4h", "5h 12m", "7m". */
void web_uptime_text(long long sec, char out[48]);

#endif
