/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_net: the network settings in the web UI (contracts W §5.1; Go's W/network.go
 * getNetwork, putNetwork, confirmNetwork), with every text and status of the Go service:
 *
 *   GET  /api/network          {"addresses":{"eth0":[...],"eth1":[...]},"good":CONFIG|null,
 *                              "trial":{"id":S,"seconds_left":N}|null,"undone":B,
 *                              "wanted":CONFIG}
 *   PUT  /api/network          a netcfg.Config (16 KiB, unknown fields refused), checked
 *                              with the unit's offers; given a new trial id (8 random bytes,
 *                              hex) and saved as STATE/network.json: 200
 *                              {"trial_id":ID,"wanted":CONFIG}, or, when the change could cut
 *                              nobody off and was kept at once (web_net_put),
 *                              {"kept":true,"wanted":CONFIG}; without "routes", the static
 *                              routes in force are kept
 *   POST /api/network/confirm  {"id":S}: 409 {"error":"no network change with that id is on
 *                              trial"} unless the trial file reads, network.json loads, and
 *                              the id is not empty and is both's; STATE/network.confirm
 *                              ("ID\n", 0600, written whole): 200 {"confirmed":ID}; too late: 409 (web_net_confirm)
 *
 *   GET  /api/neighbours       on a unit that sends LLDP and CDP and has too little memory to
 *                              listen for them (it offers NETCFG_OFFER_NEIGH_SEND): never a
 *                              neighbour, "state":"send-only" and the reason, in the form of
 *                              the Go service's answer; else its 404
 *
 * All behind webd's WRAP_ADMIN. Nothing is applied here: root's half (console-sync) applies
 * network.json on trial and keeps the trial in ctx->net_trial ("ID DEADLINE", DEADLINE on the
 * uptime clock), the confirmed settings in ctx->net_good.
 *
 *   - wanted: network.json as netcfg_load_for reads it with ctx->offers (a file that does not
 *     load: 500 "PATH: ERR"); no file: the Opengear's defaults (ruling R1; Go's are the
 *     SLC's).
 *   - good: net_good when it is there and loads, else null; the Opengear's defaults stand for
 *     it in the undone rule (Go's Default is the SLC's).
 *   - trial: the trial file holding exactly two fields, the second an integer (Go's
 *     strconv.ParseInt), unless that change is confirmed already; seconds_left = max(0, DEADLINE - whole seconds of /proc/uptime).
 *   - undone (Go's netcfg State): wanted's trial not empty, not good's, the one root's half has
 *     dealt with last (net-taken) and not on trial, or its time is over: it was refused, rolled back
 *     or dropped, and wanted is good. (While the change before it is still on trial, wanted is that one.)
 *   - addresses: each socket's addresses (getifaddrs), link-local unicast left out, as
 *     "ADDR/BITS" in Go's net.IPNet form; [] for a socket that is not there.
 *
 * A PUT without "neighbours" (a page or a script that does not know them) leaves them as they
 * are; one with them is refused where they are not offered (Go's text), and where they are,
 * the audit line says what is sent, "; neighbours (LLDP, CDP): " and netcfg_neigh_text.
 *
 * Audit lines (Go's): "network change applied with rollback ID: host name H, eth0 MODE ADDR,
 * eth1 MODE ADDR, dns [A B]", or "network change saved ID: ...; time servers [A B],
 * syslog server S, rollback time N minutes" for one kept at once (with "; static routes: ..." when there are or were some) and "network change ID confirmed".
 */
#ifndef CONSOLE_C_WEB_NET_H
#define CONSOLE_C_WEB_NET_H

#include "netcfg.h"
#include "webd.h"

/* Where root keeps the trial and the confirmed settings (Go's -net-trial, -net-good). */
#define WEB_NET_TRIAL "/run/con-ng/net-trial"
#define WEB_NET_GOOD "/var/lib/con-ng/network.good.json"

/* The most bytes of a network or confirm request (Go's maxUserBody), and what the routes
 * take so that the wrapper's refusals come first (ruling C-10). */
#define WEB_NET_BODY_MAX 16384
#define WEB_NET_ROUTE_MAX 65536

/* What GET /api/neighbours and con-net neighbours say in the list's place. */
#define WEB_NET_NO_LIST \
	"There is no list of neighbours: this unit has too little memory to listen for them, so it only sends"
#define WEB_NET_NO_NEIGH "this unit does not offer neighbours (LLDP, CDP)"

/* What a next change starts from (Go's State.Running: the settings in force, or the wanted ones
 * while root's half has not taken them up yet), from ctx's state_dir, offers, net_trial and
 * net_good. 0 and *c (netcfg_free it) and the id of the change on trial in id ("" for none), or
 * -1 with the text. */
int web_net_running(const struct webd_ctx *ctx, struct netcfg *c, char *id, size_t idlen, char *err, size_t errlen);

/* The id of the change on trial, and of the one root's half has dealt with last (net-taken, beside the
 * trial's file: applied and on trial, refused, or dropped at a start), "" for none. The first gives the seconds left too. */
long long web_net_trial(const struct webd_ctx *ctx, char *id, size_t idlen);
void web_net_taken(const struct webd_ctx *ctx, char *id, size_t idlen);

/* The change id, which is on trial, confirmed (Go's Files.Confirm): network.confirm written (flags: more
 * of safefile.h's). 0: it is kept. Root's half reads the clock before it looks for a confirmation, so one
 * that is written while there is time left is always seen; one written as the time ended may be or not,
 * and what root's half made of it is waited for, web_net_confirm_ms at most. WEB_NET_UNDONE: too late, the
 * change is undone; -1: anything else; both with the text. */
#define WEB_NET_UNDONE (-2)
extern int web_net_confirm_ms;
int web_net_confirm(const struct webd_ctx *ctx, const char *id, int flags, char *err, size_t errlen);

/* The settings c, with a new trial id, written as the wanted ones. A change that can cut nobody off
 * (netcfg_kept_at_once) is confirmed with it, and *kept: root's half applies it and keeps it. While
 * another change waits to be confirmed it is refused (WEB_NET_BUSY): that one would be kept with it.
 * Any other change goes on trial. One kept a moment ago is waited for first, web_net_confirm_ms at
 * most (then WEB_NET_LATE). flags: more of safefile.h's for network.confirm. 0, or -1 or one of these
 * with the text. */
#define WEB_NET_BUSY (-3)
#define WEB_NET_LATE (-4)
#define WEB_NET_BUSY_TEXT "a network change waits to be confirmed: confirm it first, or wait until it is rolled back"
int web_net_put(const struct webd_ctx *ctx, const struct netcfg *c, int flags, bool *kept, char *err, size_t errlen);

/* What root's half made of the change id: 1, it is among the confirmed settings; -1, it was dealt with and
 * is not; 0, it is not decided yet. */
int web_net_outcome(const struct webd_ctx *ctx, const char *id);

/* Whether a change waits to be confirmed: on trial, or about to be. */
bool web_net_waits(const struct webd_ctx *ctx);

/* Which static routes are not set as things are (netcfg_on_link, the sockets' addresses now). */
void web_net_on_link(const struct webd_ctx *ctx, const struct netcfg *c, struct buf *b);

/* The addresses a socket has now, "10.1.2.3/24, 2001:db8::3/64" (link-local ones left out). */
void web_net_addresses(const struct webd_ctx *ctx, const char *name, struct buf *b);

/* A new trial id: 8 random bytes in hex. -1: no random bytes. */
int web_net_new_trial(char id[17]);

extern const struct web_route web_net_routes[];
extern const int web_net_nroutes;

#endif
