/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * netcfg: the unit's network settings (STATE/network.json), as the Go service's
 * console/internal/netcfg with its texts: the host name; for each Ethernet socket DHCP, a
 * fixed address, both (the Opengear's eth0 pair, ruling R1) or off, IPv6, and a DHCP server
 * on a fixed-address socket (the emergency port, ruling R2); DNS, time and syslog servers;
 * the rollback time and the id of a change on trial.
 *
 *   - network.json is read as Go's LoadFor reads it (safefile's read: no link, a plain file;
 *     encoding/json's v1 decoder: names matched as Go matches them, unknown members ignored,
 *     Go's syntax and type texts with "PATH: " before them), then checked by netcfg_validate.
 *     No file: the Opengear's defaults (ruling R1), not Go's Default (the SLC's).
 *   - netcfg_validate is Go's ValidateFor: its texts, in its order, the first failure wins.
 *     IP addresses are parsed as Go's net/netip parses them (no leading zeros in IPv4,
 *     IPv4-mapped IPv6 kept apart from IPv4, zones, prefixes without sign or leading zero)
 *     and written as netip writes them (RFC 5952 for IPv6, "::ffff:a.b.c.d" for a mapped one).
 *   - netcfg_save is Go's Save (MarshalIndent with two spaces and a newline; a temporary file
 *     ".network-XXXXXX", mode 0600, flushed, renamed): a file the Go service wrote is saved
 *     back byte for byte. In every file the DHCP servers' ranges are at the top, under
 *     "dhcp_servers" (Go's FileJSON says why); netcfg_json, the web API's form, has each in its
 *     socket, "dhcp_server". Both are read from a file; one at the top wins.
 *
 * A struct netcfg's texts are malloc'd, NULL standing for "" (netcfg_free them). The lists
 * keep their first NETCFG_LIST entries and the count of all: settings with more are refused
 * by netcfg_validate before any entry is looked at ("at most 3 DNS servers"), as Go's.
 *
 * network-files (netcfg_files) makes, from a network settings file checked whole with the
 * Opengear's offers, the files root's half applies (net-apply, Task 3). Settings that cannot
 * be applied write nothing. In OUTDIR:
 *
 *   eth0, eth1     one key=value a line, no quoting, no spaces (every value was checked,
 *                  and is written from its parsed form, never the text as given). Keys, in
 *                  this order; a key that does not apply is not written:
 *                    mode=dhcp|static|both|off          always
 *                    address=ADDR/BITS                  static and both (IPv4, e.g.
 *                                                       192.168.0.1/24)
 *                    gateway=ADDR                       static, when one is set
 *                    v6=auto|static|off                 always, "" resolved (auto while
 *                                                       IPv4 is on, off while it is off)
 *                    v6_address=ADDR/BITS               v6=static (e.g. 2001:db8::10/64)
 *                    v6_gateway=ADDR                    v6=static, when one is set (may
 *                                                       be link-local); none: the routes
 *                                                       come from router advertisements
 *                    accept_ra=yes|no                   always: whether router advertisements
 *                                                       are taken (the setting, else yes for
 *                                                       eth0 or v6 said "auto", no for eth1
 *                                                       otherwise); v6=auto with "no" (only
 *                                                       from v6 "") is link-local only
 *                    dhcp_from=ADDR                     static with a DHCP server: the
 *                    dhcp_to=ADDR                       first and last address handed out
 *   udhcpd-ethN.conf  BusyBox udhcpd's configuration for a socket with a DHCP server (only
 *                  then): interface, start, end, max_leases (the range's size), lease_file
 *                  and pidfile under /run/con-ng, option subnet (the socket's netmask),
 *                  option lease 3600; no router and no DNS are offered (ruling R2)
 *   resolv.conf    "nameserver ADDR" a line for the DNS servers (empty with none); only when
 *                  no socket takes DHCP (dhcp or both): then the DHCP client writes it
 *   hostname       the host name and a newline
 *   routes         the static routes, one a line, "eth0 198.51.100.0/24 192.0.2.254", for
 *                  root's net-routes; only when there are any
 *   ntp            the time servers, one a line (empty: none set; DHCP's are used)
 *   syslog         the syslog server as syslogd -R takes it, HOST:PORT ([IPv6]:PORT), no
 *                  newline; empty for none
 *   neighbours     only when LLDP or CDP is sent (else it is removed): con-announce's options
 *                  for the ports on one line ("-lldp eth0 -cdp eth0,eth1"), and "version" on
 *                  the next if the version is to be sent; what is said of listening is not in
 *                  it, for these units do not listen (usr/lib/con-ng/announce)
 *   settings.json  the settings as checked and applied (netcfg_save's form): what a
 *                  confirmation keeps
 *
 * The files are mode 0644, each written whole (temporary file ".new-XXXXXX", rename); a
 * udhcpd-ethN.conf, routes or resolv.conf left in OUTDIR from before is removed when the settings
 * have none. routes, resolv.conf, ntp, syslog, hostname and settings.json are what the SLC's
 * network-files writes (console/cmd/con-consoled/network.go), byte for byte.
 *
 * Every function that can fail returns -1 with the text in err (errlen bytes, NUL-terminated
 * when errlen > 0; err may be NULL).
 */
#ifndef CONSOLE_C_NETCFG_H
#define CONSOLE_C_NETCFG_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

/* The extensions a unit may offer beyond the SLC's network settings (Go's OfferBoth,
 * OfferDHCPServer, OfferAcceptRA), and the Opengear's list of them (words split by one space). */
#define NETCFG_OFFER_BOTH "net-both"
#define NETCFG_OFFER_DHCP_SERVER "dhcp-server"
#define NETCFG_OFFER_ACCEPT_RA "accept-ra"
/* The two sockets joined as bond0 (Go's OfferJoined). The Opengear does not offer it until its
 * driver tells each socket's link; a file that says it is read without it. network-files does
 * not make bond0's files here before that. */
#define NETCFG_OFFER_JOINED "joined"
/* LLDP and CDP are sent, and never listened for (web_net.h): the units with too little memory
 * for the Go service's con-neighbours, whose word is "neighbours". */
#define NETCFG_OFFER_NEIGH_SEND "neighbours-send"
#define NETCFG_OFFERS_OPENGEAR \
	NETCFG_OFFER_BOTH " " NETCFG_OFFER_DHCP_SERVER " " NETCFG_OFFER_ACCEPT_RA

/* The most DNS and time servers kept (and allowed). */
#define NETCFG_LIST 3

/* The rollback time when none is set (minutes). */
#define NETCFG_DEFAULT_ROLLBACK 2

/* The most of network.json that is read: a bigger file is refused ("PATH is over 1048576
 * bytes"), where Go's safefile.Read reads up to 16 MiB; on a 64 MB unit the parsed form of
 * such a file would not fit, and settings are under 4 KiB (as portcfg's PORTCFG_READ_MAX). */
#define NETCFG_READ_MAX ((size_t)1 << 20)

/* One Ethernet socket's settings (Go's Iface). */
struct netcfg_iface {
	char *mode;        /* "dhcp", "static", "both", "off" */
	char *address;     /* static, both: "192.0.2.10/24" */
	char *gateway;     /* static, optional */
	char *v6;          /* "auto", "static", "off"; "" follows IPv4 */
	char *v6_address;  /* v6 static: "2001:db8::10/64" */
	char *v6_gateway;  /* v6 static, optional */
	bool ra_set;       /* router advertisements said (Go's AcceptRA != nil); not said: */
	bool accept_ra;    /* eth0 takes them, eth1 only with v6 "auto" */
	bool dhcp_server;  /* a DHCP server (Go's DHCPServer != nil) */
	char *dhcp_from;   /* its first and last address */
	char *dhcp_to;
};

/* The most static routes kept (and allowed). */
#define NETCFG_ROUTES 16

/* A static route (Go's Route): the network to by the gateway via on the socket dev. */
struct netcfg_route {
	char *to;  /* "198.51.100.0/24", "2001:db8:1::/48" */
	char *via;
	char *dev; /* "eth0", "eth1" */
};

/* The static routes; as the lists below, the first NETCFG_ROUTES and the count of all. */
struct netcfg_routes {
	bool set; /* said, be it an empty list (Go's non-nil) */
	int n;
	struct netcfg_route v[NETCFG_ROUTES];
};

/* What the unit does with LLDP and CDP (Go's Neighbours). off, that a port is not listened on,
 * means something only on a unit that listens (the SLC): here it is kept as it came, so that a
 * backup goes back whole. */
struct netcfg_neigh {
	struct {
		bool off, lldp, cdp; /* not listened on; sent by each */
	} eth[2];
	bool version; /* what is sent tells the exact version too */
};

/* The unit's network settings (Go's Config). eth[0] is eth0 (the top socket). */
struct netcfg {
	char *hostname;
	struct netcfg_iface eth[2];
	char *joined;      /* the two sockets used as one, with eth0's settings: "failover", "lacp", "" */
	char *dns[NETCFG_LIST];
	int ndns;          /* how many the settings name (more than NETCFG_LIST: refused) */
	char *ntp[NETCFG_LIST];
	int nntp;
	char *syslog;      /* "host", "host:port", "[v6]:port"; "" for none */
	bool neigh_set;    /* LLDP and CDP said (Go's Neighbours != nil); not said: nothing sent */
	struct netcfg_neigh neigh;
	struct netcfg_routes routes;
	int rollback_minutes; /* 2, 4, 6, 8, 10; 0: not set (2) */
	char *trial;       /* the id of a change waiting to be confirmed, "" once it is */
};

/* Free the settings' texts and leave them empty (all zero). */
void netcfg_free(struct netcfg *c);
void netcfg_iface_free(struct netcfg_iface *i); /* one socket's */

/* The Opengear's defaults (ruling R1): host name con-ng, eth0 both with 192.168.0.1/24,
 * eth1 static 192.168.250.1/24 with no DHCP server (the owner, 2026-12-22: an admin turns it
 * on). What c held is not freed. 0, or -1 if memory runs out (c then empty). */
int netcfg_default(struct netcfg *c);

/* A copy of src in dst (whose texts are not freed first). 0, or -1 (dst then empty). */
int netcfg_copy(struct netcfg *dst, const struct netcfg *src);

/* Whether now differs from was only in what can cut nobody off (the host name, the rollback time, the
 * time and syslog servers, what is sent by LLDP and CDP), or in nothing: such a change is kept without
 * a trial (Go's KeptAtOnce; web_net.h's web_net_put). */
bool netcfg_kept_at_once(const struct netcfg *was, const struct netcfg *now);
/* Whether they are the same, their trials left out. */
bool netcfg_same(const struct netcfg *a, const struct netcfg *b);

/* The rollback time in minutes, the default resolved (Go's Rollback). */
int netcfg_rollback(const struct netcfg *c);

/* Whether the settings can be applied on a unit with these offers (words split by one
 * space, "" or NULL for none): Go's ValidateFor. 0, or -1 with its text. */
int netcfg_validate(const struct netcfg *c, const char *offers, char *err, size_t errlen);

/* Read the settings at path (Go's LoadFor with these offers); no file gives the Opengear's
 * defaults. 0 and *c (netcfg_free it), or -1 with Go's text ("PATH: ...") and *c empty. */
int netcfg_load_for(const char *path, const char *offers, struct netcfg *c, char *err,
		    size_t errlen);

/* netcfg_load_for with the Opengear's offers. */
int netcfg_load(const char *path, struct netcfg *c, char *err, size_t errlen);

/* Write the settings whole at path (Go's Save); as root, the directory's owner's. */
int netcfg_save(const char *path, const struct netcfg *c, char *err, size_t errlen);

/* Whether socket k (0: eth0) takes router advertisements, said or by default (Go's AcceptsRA). */
bool netcfg_takes_ra(int k, const struct netcfg_iface *i);

/* Append the settings as Go's json.Marshal writes them (one line, HTML-safe). */
void netcfg_json(struct buf *b, const struct netcfg *c);

/* The static routes from their JSON value as Go decodes a []Route: over what r holds; path is
 * the member's, strict refuses unknown members (a struct gjd_fn's dec, with r its arg). */
int netcfg_routes_dec(void *r, const struct gj *v, const char *root, const char *path, bool strict,
		      char *err, size_t errlen);
void netcfg_routes_free(void *r);
/* A copy of src in dst (not freed first). 0, or -1 (dst then empty). */
int netcfg_routes_copy(struct netcfg_routes *dst, const struct netcfg_routes *src);
/* The route to a network, in place of one there is, at the end (Go's SetRoute). 0, or -1: no
 * memory, or too many to keep. */
int netcfg_set_route(struct netcfg_routes *r, const char *to, const char *via, const char *dev);
/* Remove the route to a network (Go's DropRoute): false, there is none. */
bool netcfg_drop_route(struct netcfg_routes *r, const char *to);
/* The routes for people (Go's RoutesText): "NETWORK via GATEWAY SOCKET, ...", or "none". */
void netcfg_routes_text(struct buf *b, const struct netcfg_routes *r);
struct ifaddrs;
/* Which static routes net-routes will not set as things are, for whoever saves the settings
 * (Go's OnLink): those to a network a socket is on by now, or into one; all is getifaddrs'
 * list. Nothing is written for none. */
void netcfg_on_link(struct buf *b, const struct netcfg *c, const struct ifaddrs *all);
/* Whether the offers (words split by spaces, NULL for none) hold word. */
bool netcfg_offered(const char *offers, const char *word);

/* Whether anything is sent by LLDP or CDP. */
bool netcfg_neigh_sends(const struct netcfg_neigh *n);

/* What is sent, for people (the activity record, con-net): "LLDP sent on eth0, CDP sent on no
 * port, with the exact version": Go's String, less its listening. */
void netcfg_neigh_text(struct buf *b, const struct netcfg_neigh *n);

/* The longest text netcfg_ip_text writes, its NUL included. */
#define NETCFG_IP_TEXT 48

/* An address as Go's net.IP.String writes it (W §5.1's addresses): IPv4 (family AF_INET, 4
 * bytes) dotted, IPv6 (AF_INET6, 16 bytes) as netip writes it (RFC 5952), but an
 * IPv4-mapped one dotted. */
void netcfg_ip_text(int family, const unsigned char *b, char out[NETCFG_IP_TEXT]);

/* network-files SRC OUTDIR: the files above, from the settings at src (netcfg_load). */
int netcfg_files(const char *src, const char *outdir, char *err, size_t errlen);

#endif
