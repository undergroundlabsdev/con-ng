/* SPDX-License-Identifier: GPL-2.0-only */
/* netcmd: see netcmd.h. */
#include "netcmd.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "audit.h"
#include "consoled.h"
#include "netcfg.h"
#include "safefile.h"
#include "web_net.h"

#define NO_SOCKET "the sockets are eth0 (the first one) and eth1"

int netcmd_confirm_ms = NETCMD_CONFIRM_MS;

static int fail(char *err, size_t errlen, const char *text)
{
	snprintf(err, errlen, "%s", text);
	return -1;
}

static void record(const struct webd_ctx *ctx, const char *what)
{
	char who[96];
	audit_line(ctx->state_dir, AUDIT_ADMIN, users_by_doas(who), "", what);
}

/* The trial id in the settings file path, "" for none. */
static int trial_in(const struct webd_ctx *ctx, const char *path, char *id, size_t idlen, char *err, size_t errlen)
{
	struct netcfg c;
	id[0] = '\0';
	if (netcfg_load_for(path, ctx->offers, &c, err, errlen) != 0)
		return -1;
	snprintf(id, idlen, "%s", c.trial != NULL ? c.trial : "");
	netcfg_free(&c);
	return 0;
}

static long long mono_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* The change in network.json confirmed: that one and no other, once root's half has it on trial.
 * While it has not been taken up it is waited for, netcmd_confirm_ms at most (Go's netConfirm). */
static int confirm(const struct webd_ctx *ctx, FILE *msg, char *err, size_t errlen)
{
	char path[PATH_MAX], line[300], id[256], good[256], now[256], trial[256], taken[256];
	safefile_join(path, sizeof path, ctx->state_dir, "network.json");
	if (trial_in(ctx, path, id, sizeof id, err, errlen) != 0)
		return -1;
	trial_in(ctx, ctx->net_good != NULL ? ctx->net_good : WEB_NET_GOOD, good, sizeof good, NULL, 0);
	bool said = false;
	for (long long end = mono_ms() + netcmd_confirm_ms;; nanosleep(&(struct timespec){.tv_nsec = 200000000}, NULL)) {
		/* (in this order: root's half writes the trial before net-taken) */
		web_net_taken(ctx, taken, sizeof taken);
		web_net_trial(ctx, trial, sizeof trial);
		if (trial_in(ctx, path, now, sizeof now, err, errlen) != 0)
			return -1;
		if (strcmp(now, id) != 0)
			return fail(err, errlen, "a newer change was made meanwhile: nothing was confirmed");
		if (id[0] != '\0' && strcmp(trial, id) == 0)
			break;
		if (id[0] == '\0' || strcmp(id, taken) == 0 || strcmp(id, good) == 0) {
			fprintf(msg, "nothing waits to be confirmed\n");
			return 0;
		}
		if (mono_ms() >= end)
			return fail(err, errlen, "the network change is not applied yet: try again");
		if (!said) {
			fprintf(msg, "the change is not applied yet: waiting for it\n");
			fflush(msg);
			said = true;
		}
	}
	if (web_net_confirm(ctx, id, SAFEFILE_DIR_OWNER, err, errlen) != 0)
		return -1;
	snprintf(line, sizeof line, "network change %s confirmed (con-net)", id);
	record(ctx, line);
	fprintf(msg, "confirmed: kept from now on\n");
	return 0;
}

/* A change kept at once (web_net_put): said once root's half has kept it, a few seconds. */
static int saved(const struct webd_ctx *ctx, const char *id, FILE *msg, char *err, size_t errlen)
{
	for (long long end = mono_ms() + netcmd_confirm_ms;; nanosleep(&(struct timespec){.tv_nsec = 200000000}, NULL)) {
		int is = web_net_outcome(ctx, id);
		if (is > 0) {
			fprintf(msg, "saved\n");
			return 0;
		}
		if (is < 0)
			return fail(err, errlen, "the change could not be applied: see the log (tag console)");
		if (mono_ms() >= end)
			return fail(err, errlen, "the change is written down, but not applied yet: look again with con-net show");
	}
}

static const char *S(const char *s)
{
	return s != NULL ? s : "";
}

static const char mode_both[] = "DHCP and a fixed address";

/* A socket's IPv4 setting for people. */
static void iface_text(struct buf *b, const struct netcfg_iface *i)
{
	const char *m = S(i->mode);
	bool both = strcmp(m, "both") == 0;
	if (both || strcmp(m, "static") == 0)
		buf_addf(b, "%s %s", both ? mode_both : "fixed address", S(i->address));
	else
		buf_adds(b, strcmp(m, "dhcp") == 0 ? "DHCP" : m);
	if (S(i->gateway)[0] != '\0')
		buf_addf(b, ", gateway %s", i->gateway);
	if (i->dhcp_server)
		buf_addf(b, ", DHCP server %s to %s", S(i->dhcp_from), S(i->dhcp_to));
}

static void list_text(struct buf *b, const char *what, char *const *l, int n, const char *none)
{
	buf_addf(b, "%s: ", what);
	for (int i = 0; i < n && i < NETCFG_LIST; i++)
		buf_addf(b, "%s%s", i > 0 ? ", " : "", l[i]);
	buf_addf(b, "%s\n", n == 0 ? none : "");
}

static void show(const struct webd_ctx *ctx, const struct netcfg *c, FILE *out)
{
	struct buf b = {0};
	char id[256];
	buf_addf(&b, "host name: %s\n", S(c->hostname));
	for (int k = 0; k < 2; k++) {
		const struct netcfg_iface *i = &c->eth[k];
		const char *name = k == 0 ? "eth0" : "eth1", *v6 = S(i->v6);
		buf_addf(&b, "%s: ", name);
		iface_text(&b, i);
		buf_addf(&b, "\n  IPv6: %s", strcmp(v6, "static") == 0 ? "fixed address "
					     : strcmp(v6, "off") == 0 || (v6[0] == '\0' && strcmp(S(i->mode), "off") == 0) ? "off" : "automatic");
		if (strcmp(v6, "static") == 0)
			buf_addf(&b, "%s%s%s", S(i->v6_address), S(i->v6_gateway)[0] != '\0' ? ", gateway " : "", S(i->v6_gateway));
		buf_addf(&b, "; router advertisements %s\n  address now: ", netcfg_takes_ra(k, i) ? "accepted" : "not accepted");
		size_t before = b.len;
		web_net_addresses(ctx, name, &b);
		buf_adds(&b, b.len == before ? "none\n" : "\n");
	}
	bool dhcp = strcmp(S(c->eth[0].mode), "dhcp") == 0 || strcmp(S(c->eth[0].mode), "both") == 0 ||
		    strcmp(S(c->eth[1].mode), "dhcp") == 0 || strcmp(S(c->eth[1].mode), "both") == 0;
	list_text(&b, "DNS servers", c->dns, c->ndns, dhcp ? "those DHCP gives" : "none");
	list_text(&b, "time servers", c->ntp, c->nntp, dhcp ? "those DHCP gives, else 0, 1 and 2.pool.ntp.org" : "0, 1 and 2.pool.ntp.org");
	buf_addf(&b, "syslog server: %s\nstatic routes: ", S(c->syslog)[0] != '\0' ? c->syslog : "none");
	netcfg_routes_text(&b, &c->routes);
	buf_adds(&b, "\nneighbours: ");
	netcfg_neigh_text(&b, &c->neigh);
	buf_addf(&b, "\nrollback time: %d minutes\n", netcfg_rollback(c));
	long long left = web_net_trial(ctx, id, sizeof id);
	if (web_net_waits(ctx) && id[0] != '\0')
		buf_addf(&b, "a change is on trial: rolled back in %lld seconds unless you run: con-net confirm\n", left);
	else if (web_net_waits(ctx))
		buf_adds(&b, "a change is being applied: rolled back after the rollback time unless you run: con-net confirm\n");
	fputs(buf_str(&b), out);
	buf_free(&b);
}

/* What a change was, for the activity record. */
enum change { CH_ROUTES, CH_NEIGH, CH_ETH0, CH_ETH1 };

/* The change in c, on trial or (web_net_put) kept at once; con-net's words. */
static int apply(const struct webd_ctx *ctx, struct netcfg *c, enum change what, FILE *msg, char *err, size_t errlen)
{
	static const char *const names[] = {"static routes", "neighbours (LLDP, CDP)", "eth0", "eth1"};
	char id[17];
	bool kept;
	c->neigh_set = netcfg_neigh_sends(&c->neigh) || c->neigh.version || c->neigh.eth[0].off || c->neigh.eth[1].off;
	if (netcfg_validate(c, ctx->offers, err, errlen) != 0)
		return -1;
	if (web_net_new_trial(id) != 0)
		return fail(err, errlen, "no random bytes for the trial id");
	free(c->trial);
	if ((c->trial = strdup(id)) == NULL)
		return fail(err, errlen, safefile_errstr(ENOMEM));
	if (web_net_put(ctx, c, SAFEFILE_DIR_OWNER, &kept, err, errlen) != 0)
		return -1;
	struct buf b = {0};
	buf_addf(&b, "network change %s%s: %s: ", kept ? "saved " : "applied with rollback ", id, names[what]);
	if (what == CH_ROUTES)
		netcfg_routes_text(&b, &c->routes);
	else if (what == CH_NEIGH)
		netcfg_neigh_text(&b, &c->neigh);
	else
		iface_text(&b, &c->eth[what - CH_ETH0]);
	buf_adds(&b, " (con-net)");
	record(ctx, buf_str(&b));
	buf_free(&b);
	if (kept)
		return saved(ctx, id, msg, err, errlen);
	/* on trial for the time in the confirmed settings (none: the default) */
	struct netcfg good;
	int minutes = NETCFG_DEFAULT_ROLLBACK;
	if (netcfg_load_for(ctx->net_good != NULL ? ctx->net_good : WEB_NET_GOOD, ctx->offers, &good, NULL, 0) == 0) {
		minutes = netcfg_rollback(&good);
		netcfg_free(&good);
	}
	fprintf(msg, "applied within seconds, with rollback: rolled back after %d minutes unless you run: con-net confirm\n",
		minutes);
	struct buf note = {0};
	web_net_on_link(ctx, c, &note);
	if (note.len > 0)
		fprintf(msg, "%s\n", buf_str(&note));
	buf_free(&note);
	return 0;
}

/* dhcp, both, static, off: 0, or -1 with the text; 1: these words are none of them. */
static int set_iface(struct netcfg *c, int argc, char **argv, FILE *msg, char *err, size_t errlen, enum change *what)
{
	bool both = argc >= 1 && strcmp(argv[0], "both") == 0, fixed = argc >= 1 && strcmp(argv[0], "static") == 0;
	bool plain = argc == 2 && (strcmp(argv[0], "dhcp") == 0 || strcmp(argv[0], "off") == 0);
	if (!plain && !(both && (argc == 2 || argc == 3)) && !(fixed && (argc == 3 || argc == 4)))
		return 1;
	int k = strcmp(argv[1], "eth0") == 0 ? 0 : strcmp(argv[1], "eth1") == 0 ? 1 : -1;
	if (k < 0)
		return fail(err, errlen, NO_SOCKET);
	struct netcfg_iface *i = &c->eth[k];
	const char *address = argc > 2 ? argv[2] : both ? S(i->address) : "";
	if (both && address[0] == '\0') {
		snprintf(err, errlen, "%s has no fixed address yet: con-net both %s ADDRESS/PREFIX", argv[1], argv[1]);
		return -1;
	}
	if (plain && strcmp(argv[0], "dhcp") == 0 && strcmp(S(i->mode), "both") == 0)
		fprintf(msg, "the fixed address %s beside DHCP goes with this (con-net both %s %s has both)\n", i->address, argv[1], i->address);
	struct netcfg_iface n = {.ra_set = i->ra_set, .accept_ra = i->accept_ra, .mode = strdup(argv[0])};
	bool ok = n.mode != NULL && (address[0] == '\0' || (n.address = strdup(address)) != NULL) &&
		  (argc < 4 || (n.gateway = strdup(argv[3])) != NULL);
	struct netcfg_iface was = *i;
	*i = n;
	netcfg_iface_free(&was);
	*what = k == 0 ? CH_ETH0 : CH_ETH1;
	return ok ? 0 : fail(err, errlen, safefile_errstr(ENOMEM));
}

int netcmd(const struct webd_ctx *ctx, int argc, char **argv, FILE *out, FILE *msg, char *err, size_t errlen)
{
	struct netcfg c;
	const char *what = argc > 0 ? argv[0] : "", *last = argc > 1 ? argv[argc - 1] : "";
	bool on = strcmp(last, "on") == 0, onoff = on || strcmp(last, "off") == 0;
	bool lldp = strcmp(what, "lldp") == 0, cdp = strcmp(what, "cdp") == 0, version = strcmp(what, "send-version") == 0;
	enum change ch = CH_ROUTES;
	if (argc == 1 && strcmp(what, "listen") == 0) {
		fputs("listen: off (this unit has too little memory to listen for neighbours: it only sends)\n", out);
		return 0;
	}
	if (strcmp(what, "listen") == 0)
		return fail(err, errlen, "this unit has too little memory to listen for neighbours: it only sends");
	if (argc == 1 && strcmp(what, "confirm") == 0)
		return confirm(ctx, msg, err, errlen);
	if (web_net_running(ctx, &c, NULL, 0, err, errlen) != 0)
		return -1;
	int rc = set_iface(&c, argc, argv, msg, err, errlen, &ch);
	if (rc == 0) {
		rc = apply(ctx, &c, ch, msg, err, errlen);
	} else if (rc < 0) {
	} else if (argc == 1 && strcmp(what, "show") == 0) {
		show(ctx, &c, out);
		rc = 0;
	} else if (argc == 1 && (lldp || cdp)) {
		fprintf(out, "send %s: eth0 %s, eth1 %s\n", lldp ? "LLDP" : "CDP", (lldp ? c.neigh.eth[0].lldp : c.neigh.eth[0].cdp) ? "on" : "off",
			(lldp ? c.neigh.eth[1].lldp : c.neigh.eth[1].cdp) ? "on" : "off");
		rc = 0;
	} else if (argc == 1 && version) {
		fprintf(out, "send the software version: %s\n", c.neigh.version ? "on" : "off");
		rc = 0;
	} else if (argc == 1 && strcmp(what, "neighbours") == 0) {
		struct buf b = {0};
		netcfg_neigh_text(&b, &c.neigh);
		fprintf(out, "%s.\n%s%s\n", WEB_NET_NO_LIST, buf_str(&b), netcfg_neigh_sends(&c.neigh) ? " (every 60 seconds)" : "");
		buf_free(&b);
		rc = 0;
	} else if (argc == 1 && strcmp(what, "route") == 0) {
		struct buf b = {0};
		netcfg_routes_text(&b, &c.routes);
		fprintf(out, "static routes: %s\n", buf_str(&b));
		buf_free(&b);
		rc = 0;
	} else if (argc == 3 && strcmp(what, "route") == 0 && strcmp(last, "off") == 0) {
		if (netcfg_drop_route(&c.routes, argv[1])) {
			rc = apply(ctx, &c, CH_ROUTES, msg, err, errlen);
		} else {
			snprintf(err, errlen, "there is no route to %s", argv[1]);
			rc = -1;
		}
	} else if (argc == 4 && strcmp(what, "route") == 0) {
		char most[64];
		snprintf(most, sizeof most, "at most %d static routes", NETCFG_ROUTES);
		if (netcfg_set_route(&c.routes, argv[1], argv[2], argv[3]) != 0)
			rc = fail(err, errlen, c.routes.n >= NETCFG_ROUTES ? most : safefile_errstr(ENOMEM));
		else
			rc = apply(ctx, &c, CH_ROUTES, msg, err, errlen);
	} else if (argc == 2 && version && onoff) {
		c.neigh.version = on;
		rc = apply(ctx, &c, CH_NEIGH, msg, err, errlen);
	} else if (argc == 3 && (lldp || cdp) && onoff) {
		int k = strcmp(argv[1], "eth0") == 0 ? 0 : strcmp(argv[1], "eth1") == 0 ? 1 : -1;
		if (k < 0) {
			rc = fail(err, errlen, NO_SOCKET);
		} else {
			*(lldp ? &c.neigh.eth[k].lldp : &c.neigh.eth[k].cdp) = on;
			rc = apply(ctx, &c, CH_NEIGH, msg, err, errlen);
		}
	} else {
		rc = fail(err, errlen, "usage: con-net show | dhcp IFACE | both IFACE [ADDRESS/PREFIX] | static IFACE ADDRESS/PREFIX [GATEWAY] | off IFACE | route | route NETWORK GATEWAY IFACE | route NETWORK off | neighbours | lldp|cdp eth0|eth1 on|off | send-version on|off | confirm (the rest of the network is set in the web UI)");
	}
	netcfg_free(&c);
	return rc;
}
