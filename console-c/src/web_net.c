/* SPDX-License-Identifier: GPL-2.0-only */
/* web_net: see web_net.h. The model is W/network.go (trialNow, addresses, getNetwork,
 * putNetwork, confirmNetwork, writeFile, uptime) and console/internal/netcfg's Running. */
#include "web_net.h"

#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>

#include "audit.h"
#include "gjdecode.h"
#include "netcfg.h"
#include "safefile.h"
#include "web_save.h"

#define CONFIRM_409 "no network change with that id is on trial"

static const char *trial_path(const struct webd_ctx *ctx)
{
	return ctx->net_trial != NULL ? ctx->net_trial : WEB_NET_TRIAL;
}

static const char *good_path(const struct webd_ctx *ctx)
{
	return ctx->net_good != NULL ? ctx->net_good : WEB_NET_GOOD;
}

static const char *offers(const struct webd_ctx *ctx)
{
	return ctx->offers != NULL ? ctx->offers : "";
}

/* strconv.ParseInt(s, 10, 64). */
static bool parse_int64(const char *s, long long *out)
{
	const char *d = s + (*s == '+' || *s == '-');
	if (*d == '\0')
		return false;
	for (const char *p = d; *p != '\0'; p++)
		if (*p < '0' || *p > '9')
			return false;
	char *end;
	errno = 0;
	*out = strtoll(s, &end, 10);
	return errno == 0 && *end == '\0';
}

/* Go's uptime(): the whole seconds of /proc/uptime's first field (0 if it cannot be read). */
static long long uptime_s(const struct webd_ctx *ctx)
{
	const char *root = ctx->sys_root != NULL && ctx->sys_root[0] != '\0' ? ctx->sys_root : "/";
	char path[4096];
	safefile_join(path, sizeof path, root, "proc/uptime");
	char *data = NULL;
	size_t len = 0;
	if (safefile_read(path, 4096, &data, &len, NULL, 0) != 0)
		return 0;
	char *dot = strchr(data, '.'); /* strings.Cut at "." */
	if (dot != NULL)
		*dot = '\0';
	long long n;
	if (!parse_int64(data, &n))
		n = 0;
	free(data);
	return n;
}

static bool blank(char ch)
{
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f' || ch == '\r';
}

/* Go's trialNow: true, the id (id_len bytes room) and the seconds left, when the trial file
 * reads and holds exactly two fields, the second an integer. */
static bool trial_now(const struct webd_ctx *ctx, char *id, size_t idlen, long long *left)
{
	char *data = NULL;
	size_t len = 0;
	if (safefile_read(trial_path(ctx), 4096, &data, &len, NULL, 0) != 0)
		return false;
	/* (a NUL byte, which root never writes there, makes it no trial) */
	bool clean = memchr(data, '\0', len) == NULL;
	/* strings.Fields */
	char *f[3] = {0};
	int n = 0;
	char *p = data;
	while (n < 3) {
		while (*p != '\0' && blank(*p))
			p++;
		if (*p == '\0')
			break;
		f[n++] = p;
		while (*p != '\0' && !blank(*p))
			p++;
		if (*p != '\0')
			*p++ = '\0';
	}
	long long deadline;
	bool ok = clean && n == 2 && parse_int64(f[1], &deadline) &&
		  strlen(f[0]) < idlen;
	if (ok) {
		snprintf(id, idlen, "%s", f[0]);
		long long l = deadline - uptime_s(ctx);
		*left = l < 0 ? 0 : l;
	}
	free(data);
	return ok;
}

long long web_net_trial(const struct webd_ctx *ctx, char *id, size_t idlen)
{
	long long left = 0;
	if (!trial_now(ctx, id, idlen, &left))
		id[0] = '\0';
	return left;
}

void web_net_taken(const struct webd_ctx *ctx, char *id, size_t idlen)
{
	char path[4096], *data = NULL;
	size_t len = 0;
	const char *trial = trial_path(ctx), *slash = strrchr(trial, '/');
	id[0] = '\0';
	snprintf(path, sizeof path, "%.*snet-taken", slash != NULL ? (int)(slash - trial) + 1 : 0, trial);
	if (safefile_read(path, 4096, &data, &len, NULL, 0) != 0)
		return;
	data[strcspn(data, " \n")] = '\0';
	snprintf(id, idlen, "%s", data);
	free(data);
}

/* ---- the sockets' addresses (Go's addresses) ---- */

static int bits_of(const unsigned char *m, size_t n)
{
	int bits = 0;
	for (size_t i = 0; i < n; i++)
		for (int k = 7; k >= 0; k--)
			if (m[i] >> k & 1)
				bits++;
	return bits;
}

/* net.IP.IsLinkLocalUnicast: 169.254.0.0/16, fe80::/10 (also as an IPv4-mapped one). */
static bool link_local(int fam, const unsigned char *a)
{
	static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
	if (fam == AF_INET6 && memcmp(a, mapped, 12) == 0)
		return link_local(AF_INET, a + 12);
	if (fam == AF_INET)
		return a[0] == 169 && a[1] == 254;
	return a[0] == 0xfe && (a[1] & 0xc0) == 0x80;
}

/* As a JSON list, or (plain) "A, B". */
static void addresses(const struct ifaddrs *all, const char *name, bool plain, struct buf *b)
{
	const char *quote = plain ? "" : "\"";
	buf_adds(b, plain ? "" : "[");
	const char *sep = "";
	for (const struct ifaddrs *i = all; i != NULL; i = i->ifa_next) {
		if (i->ifa_addr == NULL || i->ifa_netmask == NULL || i->ifa_name == NULL ||
		    strcmp(i->ifa_name, name) != 0)
			continue;
		int fam = i->ifa_addr->sa_family;
		const unsigned char *a, *m;
		size_t n;
		if (fam == AF_INET) {
			a = (const unsigned char *)&((const struct sockaddr_in *)i->ifa_addr)->sin_addr;
			m = (const unsigned char *)&((const struct sockaddr_in *)i->ifa_netmask)->sin_addr;
			n = 4;
		} else if (fam == AF_INET6) {
			a = ((const struct sockaddr_in6 *)i->ifa_addr)->sin6_addr.s6_addr;
			m = ((const struct sockaddr_in6 *)i->ifa_netmask)->sin6_addr.s6_addr;
			n = 16;
		} else {
			continue;
		}
		if (link_local(fam, a))
			continue;
		char t[NETCFG_IP_TEXT];
		netcfg_ip_text(fam, a, t);
		/* net.IPNet.String: an IPv4-mapped address is written as IPv4, its mask's last
		 * four bytes as the IPv4 mask (so ::ffff:192.0.2.1/96 is 192.0.2.1/0) */
		static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
		if (fam == AF_INET6 && memcmp(a, mapped, 12) == 0) {
			m += 12;
			n = 4;
		}
		buf_addf(b, "%s%s%s/%d%s", sep, quote, t, bits_of(m, n), quote);
		sep = plain ? ", " : ",";
	}
	buf_adds(b, plain ? "" : "]");
}

void web_net_addresses(const struct webd_ctx *ctx, const char *name, struct buf *b)
{
	struct ifaddrs *all = NULL;
	if ((ctx->ifaddrs_get != NULL ? ctx->ifaddrs_get : getifaddrs)(&all) != 0)
		return;
	addresses(all, name, true, b);
	if (all != NULL)
		(ctx->ifaddrs_free != NULL ? ctx->ifaddrs_free : freeifaddrs)(all);
}

/* ---- GET /api/network ---- */

static void write_cfg(struct buf *b, const struct netcfg *c)
{
	if (c == NULL)
		buf_adds(b, "null");
	else
		netcfg_json(b, c);
}

static bool same(const char *a, const char *b)
{
	return strcmp(a != NULL ? a : "", b != NULL ? b : "") == 0;
}

/* The settings and what root does with them. */
struct look {
	struct netcfg wanted, good; /* good: the confirmed ones, or the Opengear's defaults */
	struct netcfg *running; /* what a next change starts from: wanted, good or applied */
	struct netcfg applied;	/* the change before it, still on trial */
	bool have_good, on_trial, undone;
	bool unconfirmed; /* running holds a change that nobody has confirmed */
	char id[256]; /* the change on trial */
	long long left;
};

static void look_free(struct look *l)
{
	netcfg_free(&l->wanted);
	netcfg_free(&l->good);
	netcfg_free(&l->applied);
}

/* Whether the change id is confirmed (and root's half may not have looked yet). */
static bool confirmed(const struct webd_ctx *ctx, const char *id)
{
	char path[4096], *data = NULL;
	size_t len = 0;
	safefile_join(path, sizeof path, ctx->state_dir, "network.confirm");
	if (safefile_read(path, 4096, &data, &len, NULL, 0) != 0)
		return false;
	data[strcspn(data, " \n")] = '\0';
	bool is = strcmp(data, id) == 0;
	free(data);
	return is;
}

/* -1 with the text: the wanted settings do not load. */
static int look(const struct webd_ctx *ctx, struct look *l, char *err, size_t errlen)
{
	char path[4096];
	struct stat st;
	memset(l, 0, sizeof *l);
	safefile_join(path, sizeof path, ctx->state_dir, "network.json");
	if (netcfg_load_for(path, offers(ctx), &l->wanted, err, errlen) != 0)
		return -1;
	l->running = &l->wanted;
	char taken[256];
	web_net_taken(ctx, taken, sizeof taken); /* (before the trial: root's half writes that first; the good */
	l->on_trial = trial_now(ctx, l->id, sizeof l->id, &l->left); /* ones after it: it ends a trial once kept) */
	if (!l->on_trial)
		l->id[0] = '\0';
	l->have_good = stat(good_path(ctx), &st) == 0 &&
		       netcfg_load_for(good_path(ctx), offers(ctx), &l->good, NULL, 0) == 0;
	if (!l->have_good && netcfg_default(&l->good) != 0) {
		netcfg_free(&l->wanted);
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	/* Go's State: a change that has not been taken up yet is what a next one starts from, so that
	 * this never drops it; one that was refused, rolled back or dropped never is. */
	const char *trial = l->wanted.trial;
	bool live = l->on_trial && (l->left > 0 || confirmed(ctx, l->id));
	if (trial == NULL || trial[0] == '\0' || same(trial, l->good.trial))
		return 0;
	if (strcmp(trial, taken) != 0 || (live && strcmp(trial, l->id) == 0)) {
		l->unconfirmed = !confirmed(ctx, trial);
		return 0;
	}
	l->running = &l->good;
	l->undone = true;
	const char *at = trial_path(ctx), *slash = strrchr(at, '/');
	snprintf(path, sizeof path, "%.*snet/settings.json", slash != NULL ? (int)(slash - at) + 1 : 0, at);
	if (live && netcfg_load_for(path, offers(ctx), &l->applied, NULL, 0) == 0 && same(l->applied.trial, l->id)) {
		l->running = &l->applied;
		l->undone = false;
		l->unconfirmed = !confirmed(ctx, l->id);
	}
	return 0;
}

int web_net_running(const struct webd_ctx *ctx, struct netcfg *c, char *id, size_t idlen, char *err, size_t errlen)
{
	struct look l;
	if (look(ctx, &l, err, errlen) != 0)
		return -1;
	if (id != NULL)
		snprintf(id, idlen, "%s", l.id);
	*c = *l.running;
	*l.running = (struct netcfg){0};
	look_free(&l);
	return 0;
}

bool web_net_waits(const struct webd_ctx *ctx)
{
	struct look l;
	if (look(ctx, &l, NULL, 0) != 0)
		return false;
	bool waits = l.unconfirmed;
	look_free(&l);
	return waits;
}

void web_net_on_link(const struct webd_ctx *ctx, const struct netcfg *c, struct buf *b)
{
	struct ifaddrs *all = NULL;
	if (c->routes.n == 0 || (ctx->ifaddrs_get != NULL ? ctx->ifaddrs_get : getifaddrs)(&all) != 0)
		return;
	netcfg_on_link(b, c, all);
	if (all != NULL)
		(ctx->ifaddrs_free != NULL ? ctx->ifaddrs_free : freeifaddrs)(all);
}

static void get_network(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	char err[2048];
	struct look l;
	if (look(ctx, &l, err, sizeof err) != 0) {
		web_fail(c, 500, err);
		return;
	}
	struct ifaddrs *all = NULL;
	int (*get)(struct ifaddrs **) = ctx->ifaddrs_get != NULL ? ctx->ifaddrs_get : getifaddrs;
	void (*put)(struct ifaddrs *) = ctx->ifaddrs_free != NULL ? ctx->ifaddrs_free : freeifaddrs;
	if (get(&all) != 0)
		all = NULL;
	struct buf b = {0};
	buf_adds(&b, "{\"addresses\":{\"eth0\":");
	addresses(all, "eth0", false, &b);
	buf_adds(&b, ",\"eth1\":");
	addresses(all, "eth1", false, &b);
	if (all != NULL)
		put(all);
	buf_adds(&b, "},\"good\":");
	write_cfg(&b, l.have_good ? &l.good : NULL);
	buf_adds(&b, ",\"trial\":");
	if (l.on_trial && !confirmed(ctx, l.id)) {
		buf_adds(&b, "{\"id\":");
		gj_quote(&b, l.id, strlen(l.id));
		buf_addf(&b, ",\"seconds_left\":%lld}", l.left);
	} else {
		buf_adds(&b, "null");
	}
	buf_addf(&b, ",\"undone\":%s,\"wanted\":", l.undone ? "true" : "false");
	write_cfg(&b, l.running);
	buf_adds(&b, "}");
	web_json(c, 200, &b);
	buf_free(&b);
	look_free(&l);
}

/* ---- GET /api/neighbours ---- */

static void get_neighbours(struct web_call *c)
{
	if (!netcfg_offered(offers(c->ctx), NETCFG_OFFER_NEIGH_SEND)) {
		web_fail(c, 404, WEB_NET_NO_NEIGH);
		return;
	}
	struct buf b = {0};
	buf_adds(&b, "{\"more\":null,\"neighbours\":[],\"state\":\"send-only\",\"why\":\"" WEB_NET_NO_LIST "\"}");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- PUT /api/network ---- */

/* An Iface's fields, decoded. */
struct iface_in {
	struct gjd_str mode, address, gateway, v6, v6_address, v6_gateway, from, to;
	struct gjd_bool ra;
	struct gjd_obj srv;
	struct gjd_field rf[2], f[8];
};

/* The members of a Config. */
#define CFG_FIELDS 11

struct neigh_in {
	struct gjd_bool p[2][3], version; /* off, send_lldp, send_cdp of each port */
	struct gjd_field pf[2][3], f[3];
	struct gjd_obj port[2];
};

struct cfg_in {
	struct gjd_str hostname, syslog, trial, joined;
	struct iface_in eth[2];
	struct gjd_obj eth_obj[2];
	struct gjd_strs dns, ntp;
	struct neigh_in neigh;
	struct gjd_obj neigh_obj;
	struct gjd_int rollback;
	struct netcfg_routes routes;
	struct gjd_fn routes_fn;
	struct gjd_field f[CFG_FIELDS];
};

static void iface_init(struct iface_in *i)
{
	i->rf[0] = (struct gjd_field){"from", GJD_STR, &i->from};
	i->rf[1] = (struct gjd_field){"to", GJD_STR, &i->to};
	i->srv = (struct gjd_obj){i->rf, 2, "netcfg.DHCPRange", false};
	i->f[0] = (struct gjd_field){"mode", GJD_STR, &i->mode};
	i->f[1] = (struct gjd_field){"address", GJD_STR, &i->address};
	i->f[2] = (struct gjd_field){"gateway", GJD_STR, &i->gateway};
	i->f[3] = (struct gjd_field){"v6", GJD_STR, &i->v6};
	i->f[4] = (struct gjd_field){"v6_address", GJD_STR, &i->v6_address};
	i->f[5] = (struct gjd_field){"v6_gateway", GJD_STR, &i->v6_gateway};
	i->f[6] = (struct gjd_field){"accept_ra", GJD_PBOOL, &i->ra};
	i->f[7] = (struct gjd_field){"dhcp_server", GJD_POBJ, &i->srv};
}

static void neigh_init(struct neigh_in *n)
{
	static const char *const names[] = {"off", "send_lldp", "send_cdp"};
	for (int k = 0; k < 2; k++) {
		for (int i = 0; i < 3; i++)
			n->pf[k][i] = (struct gjd_field){names[i], GJD_BOOL, &n->p[k][i]};
		n->port[k] = (struct gjd_obj){n->pf[k], 3, "netcfg.NeighbourPort", false};
		n->f[k] = (struct gjd_field){k == 0 ? "eth0" : "eth1", GJD_OBJ, &n->port[k]};
	}
	n->f[2] = (struct gjd_field){"send_version", GJD_BOOL, &n->version};
}

static void cfg_init(struct cfg_in *c)
{
	memset(c, 0, sizeof *c);
	for (int k = 0; k < 2; k++) {
		iface_init(&c->eth[k]);
		c->eth_obj[k] = (struct gjd_obj){c->eth[k].f, 8, "netcfg.Iface", false};
	}
	c->f[0] = (struct gjd_field){"hostname", GJD_STR, &c->hostname};
	c->f[1] = (struct gjd_field){"eth0", GJD_OBJ, &c->eth_obj[0]};
	c->f[2] = (struct gjd_field){"eth1", GJD_OBJ, &c->eth_obj[1]};
	c->f[3] = (struct gjd_field){"dns", GJD_STRS, &c->dns};
	c->f[4] = (struct gjd_field){"ntp", GJD_STRS, &c->ntp};
	c->f[5] = (struct gjd_field){"syslog", GJD_STR, &c->syslog};
	c->f[6] = (struct gjd_field){"rollback_minutes", GJD_INT, &c->rollback};
	c->f[7] = (struct gjd_field){"trial", GJD_STR, &c->trial};
	neigh_init(&c->neigh);
	c->neigh_obj = (struct gjd_obj){c->neigh.f, 3, "netcfg.Neighbours", false};
	c->f[8] = (struct gjd_field){"neighbours", GJD_POBJ, &c->neigh_obj};
	c->routes_fn = (struct gjd_fn){netcfg_routes_dec, netcfg_routes_free, &c->routes};
	c->f[9] = (struct gjd_field){"routes", GJD_FN, &c->routes_fn};
	c->f[10] = (struct gjd_field){"joined", GJD_STR, &c->joined};
}

/* A text of the settings (NULL for ""); false if memory ran out. */
static bool text(char **dst, const struct gjd_str *s)
{
	*dst = NULL;
	if (s->len == 0)
		return true;
	*dst = strndup(s->s, s->len);
	return *dst != NULL;
}

static bool list(char **dst, int *n, const struct gjd_strs *l)
{
	*n = l->n;
	for (int i = 0; i < l->n && i < NETCFG_LIST; i++)
		if ((dst[i] = strdup(l->v[i])) == NULL)
			return false;
	return true;
}

/* The decoded request as the settings; false if memory ran out (c then to be freed). */
static bool to_netcfg(const struct cfg_in *in, struct netcfg *c)
{
	memset(c, 0, sizeof *c);
	bool ok = text(&c->hostname, &in->hostname) && text(&c->syslog, &in->syslog) &&
		  text(&c->joined, &in->joined) &&
		  list(c->dns, &c->ndns, &in->dns) && list(c->ntp, &c->nntp, &in->ntp) &&
		  netcfg_routes_copy(&c->routes, &in->routes) == 0;
	c->rollback_minutes = in->rollback.v;
	for (int k = 0; k < 2; k++) {
		c->neigh.eth[k].off = in->neigh.p[k][0].v;
		c->neigh.eth[k].lldp = in->neigh.p[k][1].v;
		c->neigh.eth[k].cdp = in->neigh.p[k][2].v;
	}
	c->neigh.version = in->neigh.version.v;
	/* Go's SetNeighbours: the default is not written */
	c->neigh_set = in->neigh_obj.set && (netcfg_neigh_sends(&c->neigh) || c->neigh.version ||
					     c->neigh.eth[0].off || c->neigh.eth[1].off);
	for (int k = 0; k < 2 && ok; k++) {
		const struct iface_in *i = &in->eth[k];
		struct netcfg_iface *o = &c->eth[k];
		ok = text(&o->mode, &i->mode) && text(&o->address, &i->address) &&
		     text(&o->gateway, &i->gateway) && text(&o->v6, &i->v6) &&
		     text(&o->v6_address, &i->v6_address) && text(&o->v6_gateway, &i->v6_gateway);
		o->ra_set = i->ra.set;
		o->accept_ra = i->ra.v;
		o->dhcp_server = i->srv.set;
		if (ok && o->dhcp_server)
			ok = text(&o->dhcp_from, &i->from) && text(&o->dhcp_to, &i->to);
	}
	return ok;
}

static const char *S(const char *s)
{
	return s != NULL ? s : "";
}

struct net_save {
	struct web_save s;
	struct netcfg cfg;
	bool had_routes; /* the settings before it had some */
	bool kept;	 /* at once */
	struct buf note; /* routes that are not set as things are */
	char id[17];
};

static int net_write(struct web_save *s, char *err, size_t errlen)
{
	struct net_save *k = (struct net_save *)s;
	int rc = web_net_put(s->ctx, &k->cfg, 0, &k->kept, err, errlen);
	if (rc == WEB_NET_BUSY || rc == WEB_NET_LATE)
		s->fail = rc == WEB_NET_BUSY ? 409 : 503;
	return rc == 0 ? 0 : -1;
}

static void net_kept(struct web_save *s)
{
	const struct netcfg *cfg = &((struct net_save *)s)->cfg;
	const char *id = ((struct net_save *)s)->id;
	/* Go's %v of the DNS list: [a b] */
	struct buf dns = {0};
	buf_adds(&dns, "[");
	for (int i = 0; i < cfg->ndns && i < NETCFG_LIST; i++)
		buf_addf(&dns, "%s%s", i > 0 ? " " : "", cfg->dns[i]);
	buf_adds(&dns, "]");
	if (netcfg_offered(offers(s->ctx), NETCFG_OFFER_NEIGH_SEND)) {
		buf_adds(&dns, "; neighbours (LLDP, CDP): ");
		netcfg_neigh_text(&dns, &cfg->neigh);
	}
	bool kept = ((struct net_save *)s)->kept;
	if (kept) {
		buf_adds(&dns, "; time servers [");
		for (int i = 0; i < cfg->nntp && i < NETCFG_LIST; i++)
			buf_addf(&dns, "%s%s", i > 0 ? " " : "", cfg->ntp[i]);
		buf_addf(&dns, "], syslog server %s, rollback time %d minutes", S(cfg->syslog)[0] != '\0' ? cfg->syslog : "none",
			 netcfg_rollback(cfg));
	}
	if (cfg->routes.n > 0 || ((struct net_save *)s)->had_routes) {
		buf_adds(&dns, "; static routes: ");
		netcfg_routes_text(&dns, &cfg->routes);
	}
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr,
		     "network change %s%s: host name %s, eth0 %s %s, eth1 %s %s, dns %s",
		     kept ? "saved " : "applied with rollback ", id, S(cfg->hostname),
		     S(cfg->eth[0].mode), S(cfg->eth[0].address), S(cfg->eth[1].mode),
		     S(cfg->eth[1].address), buf_str(&dns));
	buf_free(&dns);
	const struct buf *note = &((struct net_save *)s)->note;
	buf_adds(&s->reply, kept ? "{\"kept\":true," : "{");
	if (note->len > 0 && !kept) {
		buf_adds(&s->reply, "\"note\":");
		gj_quote(&s->reply, note->p, note->len);
		buf_adds(&s->reply, ",");
	}
	if (!kept)
		buf_addf(&s->reply, "\"trial_id\":\"%s\",", id);
	buf_adds(&s->reply, "\"wanted\":");
	netcfg_json(&s->reply, cfg);
	buf_adds(&s->reply, "}");
}

static void net_free(struct web_save *s)
{
	netcfg_free(&((struct net_save *)s)->cfg);
	buf_free(&((struct net_save *)s)->note);
	free(s);
}

static const struct web_save_ops net_ops = {NULL, net_write, net_kept, NULL, net_free, NULL};

int web_net_new_trial(char id[17])
{
	unsigned char raw[8];
	size_t got = 0;
	while (got < sizeof raw) {
		ssize_t k = getrandom(raw + got, sizeof raw - got, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return -1;
		got += (size_t)k;
	}
	for (int i = 0; i < 8; i++)
		snprintf(id + 2 * i, 3, "%02x", raw[i]);
	return 0;
}

int web_net_outcome(const struct webd_ctx *ctx, const char *id)
{
	char taken[256], now[256];
	struct netcfg good;
	web_net_taken(ctx, taken, sizeof taken);
	web_net_trial(ctx, now, sizeof now);
	bool kept = false;
	if (netcfg_load_for(good_path(ctx), offers(ctx), &good, NULL, 0) == 0) {
		kept = same(good.trial, id);
		netcfg_free(&good);
	}
	return kept ? 1 : strcmp(taken, id) == 0 && strcmp(now, id) != 0 ? -1 : 0;
}

/* A change kept at once is waited for until root's half has taken it up: the next one would put it on
 * trial. */
static int settle(const struct webd_ctx *ctx, const struct look *l, char *err, size_t errlen)
{
	const char *before = S(l->wanted.trial);
	char taken[256];
	if (*before == '\0' || same(before, l->good.trial) || !confirmed(ctx, before))
		return 0;
	for (int waited = 0;; waited += 50) {
		web_net_taken(ctx, taken, sizeof taken);
		if (strcmp(taken, before) == 0)
			return 0;
		if (waited >= web_net_confirm_ms) {
			snprintf(err, errlen, "the network change before this one is not applied yet: try again");
			return WEB_NET_LATE;
		}
		nanosleep(&(struct timespec){.tv_nsec = 50000000}, NULL);
	}
}

int web_net_put(const struct webd_ctx *ctx, const struct netcfg *c, int flags, bool *kept, char *err, size_t errlen)
{
	struct look l;
	char path[4096], line[260];
	*kept = false;
	if (look(ctx, &l, NULL, 0) == 0) { /* (a damaged file is replaced, on trial) */
		/* (what changes nothing goes with a change that waits, on trial) */
		*kept = netcfg_kept_at_once(l.running, c) && !(l.unconfirmed && netcfg_same(l.running, c));
		bool busy = *kept && l.unconfirmed;
		int late = settle(ctx, &l, err, errlen);
		look_free(&l);
		if (late != 0)
			return late;
		if (busy) {
			snprintf(err, errlen, "%s", WEB_NET_BUSY_TEXT);
			return WEB_NET_BUSY;
		}
	}
	safefile_join(path, sizeof path, ctx->state_dir, "network.json");
	if (netcfg_save(path, c, err, errlen) != 0)
		return -1;
	if (!*kept)
		return 0;
	/* After the settings: a confirmation of the change before stands until this one, which has it too. */
	int n = snprintf(line, sizeof line, "%s\n", S(c->trial));
	safefile_join(path, sizeof path, ctx->state_dir, "network.confirm");
	return safefile_replace(path, ".new-", line, (size_t)n, 0600, SAFEFILE_SYNC_DIR | flags, err, errlen);
}

static void put_network(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	struct cfg_in in;
	cfg_init(&in);
	struct gj *doc = NULL;
	struct netcfg cfg = {0};
	bool had_routes = false;
	char err[2048] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_NET_BODY_MAX, in.f, CFG_FIELDS,
			     "netcfg.Config", "Config", &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
		goto out;
	}
	if (!to_netcfg(&in, &cfg)) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	struct netcfg now = {0};
	bool have = web_net_running(ctx, &now, NULL, 0, NULL, 0) == 0; /* (a damaged file is replaced) */
	had_routes = have && now.routes.n > 0;
	/* a page or a script that does not know them: as they are */
	if (have && !cfg.routes.set) {
		struct netcfg_routes t = cfg.routes;
		cfg.routes = now.routes;
		now.routes = t;
	}
	if (have && !in.neigh_obj.set) {
		cfg.neigh_set = now.neigh_set;
		cfg.neigh = now.neigh;
	}
	netcfg_free(&now);
	if (in.neigh_obj.set && cfg.neigh_set && !netcfg_offered(offers(ctx), NETCFG_OFFER_NEIGH_SEND)) {
		web_fail(c, 400, WEB_NET_NO_NEIGH);
		goto out;
	}
	if (netcfg_validate(&cfg, offers(ctx), err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	char id[17];
	if (web_net_new_trial(id) != 0) {
		web_fail(c, 500, "no random bytes for the trial id");
		goto out;
	}
	struct net_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	memcpy(k->id, id, sizeof id);
	free(cfg.trial);
	cfg.trial = strdup(k->id);
	if (cfg.trial == NULL) {
		free(k);
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	web_save_init(&k->s, &net_ops, c, WEB_SAVE_ADMIN);
	k->cfg = cfg;
	k->had_routes = had_routes;
	web_net_on_link(ctx, &k->cfg, &k->note);
	cfg = (struct netcfg){0};
	web_save(&k->s);
out:
	netcfg_free(&cfg);
	gjd_free(in.f, CFG_FIELDS);
	gj_free(doc);
}

/* ---- POST /api/network/confirm ---- */

struct confirm_save {
	struct web_save s;
	char *id; /* as asked, len bytes and a NUL */
	size_t len;
};

int web_net_confirm_ms = 10000;

int web_net_confirm(const struct webd_ctx *ctx, const char *id, int flags, char *err, size_t errlen)
{
	static const char late[] = "the rollback time is over: the change is undone, not confirmed";
	char path[4096], line[260], now[256];
	long long left;
	bool on = trial_now(ctx, now, sizeof now, &left) && strcmp(now, id) == 0;
	if (!on || (left == 0 && !confirmed(ctx, id))) {
		snprintf(err, errlen, "%s", late);
		return WEB_NET_UNDONE;
	}
	int n = snprintf(line, sizeof line, "%s\n", id);
	safefile_join(path, sizeof path, ctx->state_dir, "network.confirm");
	if (safefile_replace(path, ".new-", line, (size_t)n, 0600, SAFEFILE_SYNC_DIR | flags, err, errlen) != 0)
		return -1;
	for (int waited = 0;; waited += 50) {
		on = trial_now(ctx, now, sizeof now, &left) && strcmp(now, id) == 0;
		if (on && left > 0)
			return 0;
		struct netcfg good;
		if (netcfg_load_for(good_path(ctx), offers(ctx), &good, NULL, 0) == 0) {
			bool kept = same(good.trial, id);
			netcfg_free(&good);
			if (kept)
				return 0;
		}
		if (!on) {
			snprintf(err, errlen, "%s", late);
			return WEB_NET_UNDONE;
		}
		if (waited >= web_net_confirm_ms) {
			snprintf(err, errlen, "the rollback time ended at that moment: look whether the change was kept");
			return -1;
		}
		nanosleep(&(struct timespec){.tv_nsec = 50000000}, NULL);
	}
}

/* The check and the file together, on the saver's thread: nothing is written between them (a
 * change of the network waiting before this one is seen, one after it comes after). What it
 * reads of the ctx never changes. */
static int confirm_write(struct web_save *s, char *err, size_t errlen)
{
	const struct confirm_save *k = (const struct confirm_save *)s;
	const struct webd_ctx *ctx = s->ctx;
	struct netcfg wanted = {0};
	char id[256], path[4096];
	long long left;
	bool ok = trial_now(ctx, id, sizeof id, &left);
	safefile_join(path, sizeof path, ctx->state_dir, "network.json");
	bool loaded = netcfg_load_for(path, offers(ctx), &wanted, NULL, 0) == 0;
	ok = ok && loaded && k->len > 0 && k->len == strlen(id) && memcmp(k->id, id, k->len) == 0 &&
	     same(wanted.trial, id);
	netcfg_free(&wanted);
	if (!ok) {
		s->fail = 409;
		snprintf(err, errlen, "%s", CONFIRM_409);
		return -1;
	}
	int rc = web_net_confirm(ctx, id, 0, err, errlen);
	if (rc == WEB_NET_UNDONE)
		s->fail = 409;
	return rc == 0 ? 0 : -1;
}

static void confirm_kept(struct web_save *s)
{
	const char *id = ((struct confirm_save *)s)->id;
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "network change %s confirmed", id);
	buf_adds(&s->reply, "{\"confirmed\":");
	gj_quote(&s->reply, id, strlen(id));
	buf_adds(&s->reply, "}");
}

static void confirm_free(struct web_save *s)
{
	free(((struct confirm_save *)s)->id);
	free(s);
}

static const struct web_save_ops confirm_ops = {NULL, confirm_write, confirm_kept, NULL, confirm_free,
						NULL};

static void confirm_network(struct web_call *c)
{
	struct gjd_str req = {false, "", 0};
	bool one = false; /* (for joined sockets, which this unit does not offer) */
	const struct gjd_field fields[] = {{"id", GJD_STR, &req}, {"one_socket", GJD_BOOL, &one}};
	struct gj *doc = NULL;
	char err[2048] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_NET_BODY_MAX, fields, 2,
			     "struct { ID string \"json:\\\"id\\\"\"; OneSocket bool \"json:\\\"one_socket\\\"\" }", "", &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
		goto out;
	}
	struct confirm_save *k = calloc(1, sizeof *k);
	if (k == NULL || (k->id = malloc(req.len + 1)) == NULL) {
		free(k);
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	web_save_init(&k->s, &confirm_ops, c, WEB_SAVE_ADMIN);
	memcpy(k->id, req.s, req.len);
	k->id[req.len] = '\0';
	k->len = req.len;
	web_save(&k->s);
out:
	gj_free(doc);
}

const struct web_route web_net_routes[] = {
	{"GET", "/api/network", WRAP_ADMIN, false, 0, get_network, 0},
	{"PUT", "/api/network", WRAP_ADMIN, false, WEB_NET_ROUTE_MAX, put_network, 0},
	{"GET", "/api/neighbours", WRAP_ADMIN, false, 0, get_neighbours, 0},
	{"POST", "/api/network/confirm", WRAP_ADMIN, false, WEB_NET_ROUTE_MAX, confirm_network, 0},
};
const int web_net_nroutes = (int)(sizeof web_net_routes / sizeof web_net_routes[0]);
