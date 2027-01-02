/* SPDX-License-Identifier: GPL-2.0-only */
/* Sending LLDP and CDP on a unit that does not listen: the API with the offer (without it, as
 * Go: test_web_net's net.txt), the files root's half reads, and con-net. */
#include "t.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "netcmd.h"
#include "web_net.h"

#define OFFERS "accept-ra dhcp-server neighbours-send net-both network"
#define NET "\"hostname\":\"rack-1\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"}"

static char said[4000], err[2048];

static int run(struct tapi *r, int argc, ...)
{
	char *argv[5];
	va_list ap;
	va_start(ap, argc);
	for (int i = 0; i < argc; i++)
		argv[i] = va_arg(ap, char *);
	va_end(ap);
	FILE *o = tmpfile();
	if (!CHECK(o != NULL))
		return -2;
	err[0] = '\0';
	int rc = netcmd(&r->ctx, argc, argv, o, o, err, sizeof err);
	rewind(o);
	said[fread(said, 1, sizeof said - 1, o)] = '\0';
	fclose(o);
	return rc;
}

/* Whether the state's file name holds text. */
static bool holds(struct tapi *r, const char *name, const char *text)
{
	char *s = slurp(path_in(r->dir, name), NULL);
	bool is = s != NULL && strstr(s, text) != NULL;
	if (!is)
		fprintf(stderr, "  %s: %s\n", name, s != NULL ? s : "(not there)");
	free(s);
	return is;
}

/* What is wanted runs and is kept, as root's half leaves it. */
static void taken_up(struct tapi *r)
{
	char *t = slurp(path_in(r->dir, "network.json"), NULL);
	REQUIRE(t != NULL);
	put(r->ctx.net_good, t, strlen(t), 0600);
	free(t);
}

TEST(api)
{
	struct tapi r;
	static struct resp p;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = "network";
	tapi_ask(&r, "GET", "/api/neighbours", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 404);
	CHECK_STR(tapi_body(&p), "{\"error\":\"this unit does not offer neighbours (LLDP, CDP)\"}\n");
	r.ctx.offers = OFFERS;
	tapi_ask(&r, "GET", "/api/neighbours", "bob", NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r, "GET", "/api/neighbours", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "{\"more\":null,\"neighbours\":[],\"state\":\"send-only\",\"why\":\"There is no list of neighbours: this unit has too little memory to listen for them, so it only sends\"}\n");

	tapi_ask(&r, "PUT", "/api/network", "admin", "ok",
		 "{" NET ",\"neighbours\":{\"eth0\":{\"off\":true,\"send_lldp\":true},\"eth1\":{\"send_lldp\":true,\"send_cdp\":true},\"send_version\":true}}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "\"neighbours\":{\"eth0\":{\"off\":true,\"send_lldp\":true},\"eth1\":{\"send_lldp\":true,\"send_cdp\":true},\"send_version\":true},\"trial\":") != NULL);
	CHECK(holds(&r, "audit.log", "eth1 off , dns []; neighbours (LLDP, CDP): LLDP sent on eth0 and eth1, CDP sent on eth1, with the exact version\n"));
	taken_up(&r);
	/* a page that does not know them leaves them; one with the default takes them away */
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok", "{" NET "}", &p);
	CHECK_INT(p.status, 200);
	CHECK(holds(&r, "network.json", "\"send_cdp\": true"));
	taken_up(&r);
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok", "{" NET ",\"neighbours\":{\"eth0\":{}}}", &p);
	CHECK_INT(p.status, 200);
	CHECK(!holds(&r, "network.json", "neighbours") );
	CHECK(holds(&r, "audit.log", "; neighbours (LLDP, CDP): LLDP sent on no port, CDP sent on no port\n"));
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok", "{" NET ",\"neighbours\":{\"eth0\":{\"send\":true}}}", &p);
	CHECK_INT(p.status, 400);
	tapi_down(&r);
}

/* eth0 with a lease's address and one by advertisement. */
static int lease(struct ifaddrs **all)
{
	static struct sockaddr_in a, m;
	static struct sockaddr_in6 a6, m6;
	static struct ifaddrs i[2];
	a.sin_family = m.sin_family = AF_INET;
	a6.sin6_family = m6.sin6_family = AF_INET6;
	inet_pton(AF_INET, "10.1.2.3", &a.sin_addr);
	inet_pton(AF_INET, "255.255.255.0", &m.sin_addr);
	inet_pton(AF_INET6, "2001:db8::3", &a6.sin6_addr);
	inet_pton(AF_INET6, "ffff:ffff:ffff:ffff::", &m6.sin6_addr);
	i[0] = (struct ifaddrs){.ifa_next = &i[1], .ifa_name = "eth0", .ifa_addr = (struct sockaddr *)&a, .ifa_netmask = (struct sockaddr *)&m};
	i[1] = (struct ifaddrs){.ifa_name = "eth0", .ifa_addr = (struct sockaddr *)&a6, .ifa_netmask = (struct sockaddr *)&m6};
	*all = i;
	return 0;
}

static void keep(struct ifaddrs *all) { (void)all; }

#define ON_LINK "{\"note\":\"the route to 10.1.2.0/24 is not set while eth0 is on that network itself (10.1.2.3/24); " \
		"the route to 2001:db8:0:0:1::/80 is not set while eth0 is on that network itself (2001:db8::3/64)\",\"trial_id\":"
#define ROUTE1 ",\"routes\":[{\"to\":\"198.51.100.0/24\",\"via\":\"192.0.2.253\",\"dev\":\"eth0\"}]"

/* A line of the file name, up to a space, "" for none. */
static void word_of(const char *path, char *out, size_t len)
{
	char *t = slurp(path, NULL);
	snprintf(out, len, "%.*s", t != NULL ? (int)strcspn(t, " \n") : 0, t != NULL ? t : "");
	free(t);
}

static void trial_of(const char *path, char *out, size_t len)
{
	struct netcfg c;
	char *t = slurp(path, NULL);
	out[0] = '\0';
	if (t != NULL && netcfg_load(path, &c, NULL, 0) == 0) {
		snprintf(out, len, "%s", c.trial != NULL ? c.trial : "");
		netcfg_free(&c);
	}
	free(t);
}

/* Root's half, a round every 20 ms: network() of console-sync, as far as the files go. */
struct half {
	struct tapi *r;
	pthread_t th;
	volatile bool stop;
};

static void *half_run(void *arg)
{
	struct half *h = arg;
	char json[4200], confirm[4200], tak[4200], id[64], now[64], good[64], yes[64], line[80], *applied = NULL;
	snprintf(json, sizeof json, "%s/network.json", h->r->dir);
	snprintf(confirm, sizeof confirm, "%s/network.confirm", h->r->dir);
	snprintf(tak, sizeof tak, "%s/net-taken", h->r->dir);
	for (; !h->stop; usleep(20000)) {
		word_of(h->r->trial, now, sizeof now);
		word_of(confirm, yes, sizeof yes);
		char *text = slurp(json, NULL);
		trial_of(json, id, sizeof id);
		trial_of(h->r->ctx.net_good, good, sizeof good);
		if (now[0] != '\0' && strcmp(now, yes) == 0) {
			if (applied != NULL)
				put(h->r->ctx.net_good, applied, strlen(applied), 0600);
			unlink(h->r->trial);
		} else if (text != NULL && id[0] != '\0' && strcmp(id, now) != 0 && strcmp(id, good) != 0) {
			int n = snprintf(line, sizeof line, "%s 99999\n", id);
			put(h->r->trial, line, (size_t)n, 0600);
			put(tak, id, strlen(id), 0600);
			free(applied);
			applied = text;
			text = NULL;
		}
		free(text);
	}
	free(applied);
	return NULL;
}

static void *half_late(void *arg)
{
	usleep(400000);
	return half_run(arg);
}

static void half_start(struct half *h, struct tapi *r)
{
	*h = (struct half){.r = r};
	REQUIRE(pthread_create(&h->th, NULL, half_run, h) == 0);
}

static void half_stop(struct half *h)
{
	h->stop = true;
	pthread_join(h->th, NULL);
}

#define ON_TRIAL "applied within seconds, with rollback: rolled back after 2 minutes unless you run: con-net confirm\n"

/* The sockets' addresses, from a serial console alone. */
TEST(addresses)
{
	struct tapi r;
	struct half h;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	unsetenv("DOAS_USER");
	CHECK_INT(run(&r, 1, "show"), 0); /* nothing set: the defaults */
	CHECK_STR(said, "host name: con-ng\n"
			"eth0: DHCP and a fixed address 192.168.0.1/24\n"
			"  IPv6: automatic; router advertisements accepted\n"
			"  address now: none\n"
			"eth1: fixed address 192.168.250.1/24\n"
			"  IPv6: automatic; router advertisements not accepted\n"
			"  address now: none\n"
			"DNS servers: those DHCP gives\n"
			"time servers: those DHCP gives, else 0, 1 and 2.pool.ntp.org\n"
			"syslog server: none\n"
			"static routes: none\n"
			"neighbours: LLDP sent on no port, CDP sent on no port\n"
			"rollback time: 2 minutes\n");
	/* a fixed address, on trial, seen and kept */
	CHECK_INT(run(&r, 4, "static", "eth0", "192.0.2.10/24", "192.0.2.254"), 0);
	CHECK_STR(said, ON_TRIAL);
	CHECK(holds(&r, "audit.log", ": eth0: fixed address 192.0.2.10/24, gateway 192.0.2.254 (con-net)\n"));
	CHECK_INT(run(&r, 1, "show"), 0);
	CHECK(strstr(said, "\na change is being applied: rolled back after the rollback time unless you run: con-net confirm\n") != NULL);
	half_start(&h, &r);
	usleep(200000);
	r.ctx.ifaddrs_get = lease;
	r.ctx.ifaddrs_free = keep;
	CHECK_INT(run(&r, 1, "show"), 0);
	r.ctx.ifaddrs_get = NULL;
	r.ctx.ifaddrs_free = NULL;
	CHECK(strstr(said, "eth0: fixed address 192.0.2.10/24, gateway 192.0.2.254\n") != NULL);
	CHECK(strstr(said, "address now: 10.1.2.3/24, 2001:db8::3/64\n") != NULL);
	if (!CHECK(strstr(said, "\na change is on trial: rolled back in ") != NULL))
		fprintf(stderr, "  %s\n", said);
	CHECK_INT(run(&r, 1, "confirm"), 0);
	usleep(100000);
	CHECK_INT(run(&r, 1, "show"), 0);
	CHECK(strstr(said, "trial") == NULL);
	/* DHCP beside a fixed address: a dhcp says what it takes away */
	CHECK_INT(run(&r, 3, "both", "eth0", "192.168.0.1/24"), 0);
	CHECK_STR(said, ON_TRIAL);
	CHECK(holds(&r, "network.json", "\"mode\": \"both\""));
	CHECK(!holds(&r, "network.json", "192.0.2.254"));
	CHECK_INT(run(&r, 2, "both", "eth0"), 0); /* the one it has: nothing new, on trial with the one that waits */
	CHECK_STR(said, ON_TRIAL);
	CHECK_INT(run(&r, 2, "send-version", "on"), -1); /* it would be kept, and that one with it */
	CHECK_STR(err, "a network change waits to be confirmed: confirm it first, or wait until it is rolled back");
	CHECK(holds(&r, "network.json", "\"address\": \"192.168.0.1/24\""));
	CHECK_INT(run(&r, 2, "dhcp", "eth0"), 0);
	CHECK_STR(said, "the fixed address 192.168.0.1/24 beside DHCP goes with this (con-net both eth0 192.168.0.1/24 has both)\n" ON_TRIAL);
	CHECK(!holds(&r, "network.json", "192.168.0.1"));
	CHECK_INT(run(&r, 2, "off", "eth1"), 0);
	CHECK_STR(said, ON_TRIAL);
	/* refused as the web page does, nothing changed */
	char before[64], after[64];
	half_stop(&h);
	trial_of(path_in(r.dir, "network.json"), before, sizeof before);
	CHECK_INT(run(&r, 3, "static", "eth0", "192.0.2.10"), -1);
	CHECK_INT(run(&r, 4, "static", "eth0", "192.0.2.10/24", "198.51.100.1"), -1);
	CHECK_INT(run(&r, 2, "both", "eth0"), -1);
	CHECK_STR(err, "eth0 has no fixed address yet: con-net both eth0 ADDRESS/PREFIX");
	CHECK_INT(run(&r, 2, "dhcp", "eth2"), -1);
	CHECK_STR(err, "the sockets are eth0 (the first one) and eth1");
	CHECK_INT(run(&r, 1, "dhcp"), -1);
	CHECK_INT(run(&r, 2, "static", "eth0"), -1);
	CHECK(strncmp(err, "usage: con-net show | dhcp IFACE", 32) == 0);
	trial_of(path_in(r.dir, "network.json"), after, sizeof after);
	CHECK_STR(after, before);
	tapi_down(&r);
}

#define PUT_NET(extra) "{\"hostname\":\"rack-1\",\"eth0\":{\"mode\":\"dhcp\",\"accept_ra\":true},\"eth1\":{\"mode\":\"off\",\"accept_ra\":false}" extra "}"

/* What can cut nobody off is kept at once, and never keeps another change with it. */
TEST(kept_at_once)
{
	struct tapi r;
	struct half h;
	static struct resp p;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	put(path_in(r.dir, "network.json"), "{" NET ROUTE1 "}", strlen("{" NET ROUTE1 "}"), 0600);
	half_start(&h, &r);
	/* the page's PUT, which says what the file leaves to the default */
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok",
		 PUT_NET(",\"ntp\":[\"192.0.2.1\"],\"syslog\":\"192.0.2.2\",\"rollback_minutes\":4,\"neighbours\":{\"eth0\":{\"send_lldp\":true},\"send_version\":true}"), &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), "{\"kept\":true,\"wanted\":{", 23) == 0);
	CHECK(holds(&r, "audit.log", "; time servers [192.0.2.1], syslog server 192.0.2.2, rollback time 4 minutes; static routes: "));
	usleep(150000);
	CHECK(holds(&r, "network.good.json", "192.0.2.1"));
	CHECK(holds(&r, "network.good.json", "198.51.100.0/24")); /* the route is left alone */
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"trial\":null,\"undone\":false") != NULL);
	/* by command */
	CHECK_INT(run(&r, 3, "cdp", "eth0", "on"), 0);
	CHECK_STR(said, "saved\n");
	CHECK(holds(&r, "network.good.json", "send_cdp"));
	CHECK(holds(&r, "audit.log", ": neighbours (LLDP, CDP): LLDP sent on eth0, CDP sent on eth0, with the exact version (con-net)\n"));
	CHECK_INT(run(&r, 1, "confirm"), 0); /* the old habit does no harm */
	CHECK_STR(said, "nothing waits to be confirmed\n");
	/* the host name with DNS: all of it on trial */
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok",
		 "{\"hostname\":\"rack-2\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"},\"dns\":[\"192.0.2.53\"]}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), "{\"trial_id\"", 11) == 0);
	usleep(100000);
	CHECK(!holds(&r, "network.good.json", "rack-2"));
	/* while that waits, nothing is kept at once */
	CHECK_INT(run(&r, 2, "send-version", "off"), -1);
	CHECK_STR(err, WEB_NET_BUSY_TEXT);
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok",
		 "{\"hostname\":\"rack-3\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"},\"dns\":[\"192.0.2.53\"]}", &p);
	CHECK_INT(p.status, 409);
	CHECK_STR(tapi_body(&p), "{\"error\":\"" WEB_NET_BUSY_TEXT "\"}\n");
	CHECK(!holds(&r, "network.json", "rack-3"));
	CHECK(!holds(&r, "network.good.json", "rack-2"));
	/* another change of what is on trial is on trial, as ever */
	CHECK_INT(run(&r, 3, "static", "eth1", "203.0.113.9/24"), 0);
	usleep(100000);
	CHECK_INT(run(&r, 1, "confirm"), 0);
	usleep(100000);
	CHECK(holds(&r, "network.good.json", "rack-2"));
	/* once it is over, it is kept again */
	CHECK_INT(run(&r, 2, "send-version", "off"), 0);
	CHECK_STR(said, "saved\n");
	half_stop(&h);
	/* nobody takes it up: not said to be saved */
	netcmd_confirm_ms = 300;
	CHECK_INT(run(&r, 2, "send-version", "on"), -1);
	CHECK(strstr(err, "not applied yet") != NULL);
	CHECK_STR(said, "");
	/* and a change that goes on trial meanwhile does not take it down with it */
	struct half late = {.r = &r};
	pthread_t th;
	REQUIRE(pthread_create(&th, NULL, half_late, &late) == 0);
	CHECK_INT(run(&r, 2, "dhcp", "eth1"), 0);
	usleep(100000);
	late.stop = true;
	pthread_join(th, NULL);
	CHECK(holds(&r, "network.good.json", "send_version"));
	CHECK(holds(&r, "network.good.json", "203.0.113.9/24")); /* eth1's DHCP is still on trial */
	netcmd_confirm_ms = NETCMD_CONFIRM_MS;
	tapi_down(&r);
}

/* con-net route, with the words of the SLC's (console/cmd/con-consoled/routes_test.go). */
TEST(routes)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	unsetenv("DOAS_USER");
	put(path_in(r.dir, "network.json"), "{" NET "}", strlen("{" NET "}"), 0600);
	CHECK_INT(run(&r, 1, "route"), 0);
	CHECK_STR(said, "static routes: none\n");
	CHECK_INT(run(&r, 4, "route", "198.51.100.0/24", "192.0.2.254", "eth0"), 0);
	CHECK_STR(said, "applied within seconds, with rollback: rolled back after 2 minutes unless you run: con-net confirm\n");
	CHECK(holds(&r, "audit.log", ": static routes: 198.51.100.0/24 via 192.0.2.254 eth0 (con-net)\n"));
	CHECK_INT(run(&r, 4, "route", "2001:db8:1::/48", "fe80::1", "eth0"), 0);
	CHECK_INT(run(&r, 4, "route", "198.51.100.0/24", "192.0.2.253", "eth0"), 0); /* in place of the one there */
	CHECK_INT(run(&r, 1, "route"), 0);
	CHECK_STR(said, "static routes: 2001:db8:1::/48 via fe80::1 eth0, 198.51.100.0/24 via 192.0.2.253 eth0\n");
	CHECK_INT(run(&r, 2, "dhcp", "eth1"), 0); /* another change leaves them */
	CHECK_INT(run(&r, 3, "route", "2001:DB8:1:0::/48", "off"), 0);
	CHECK_INT(run(&r, 1, "route"), 0);
	CHECK_STR(said, "static routes: 198.51.100.0/24 via 192.0.2.253 eth0\n");
	/* a network the unit is on by its lease: said, and kept */
	r.ctx.ifaddrs_get = lease;
	r.ctx.ifaddrs_free = keep;
	CHECK_INT(run(&r, 4, "route", "10.1.2.128/25", "10.1.2.9", "eth0"), 0);
	CHECK_STR(said, "applied within seconds, with rollback: rolled back after 2 minutes unless you run: con-net confirm\n"
			"the route to 10.1.2.128/25 is not set while eth0 is on that network itself (10.1.2.3/24)\n");
	struct resp p;
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok",
		 "{\"hostname\":\"rack-1\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"},\"routes\":[{\"to\":\"10.1.2.0/24\",\"via\":\"10.9.9.9\",\"dev\":\"eth0\"},"
		 "{\"to\":\"10.1.0.0/16\",\"via\":\"10.1.2.9\",\"dev\":\"eth0\"},{\"to\":\"2001:db8:0:0:1::/80\",\"via\":\"fe80::1\",\"dev\":\"eth0\"}]}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), ON_LINK, strlen(ON_LINK)) == 0);
	/* the socket is given a fixed address elsewhere: its lease's goes */
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok",
		 "{\"hostname\":\"rack-1\",\"eth0\":{\"mode\":\"static\",\"address\":\"192.0.2.10/24\",\"v6\":\"off\"},\"eth1\":{\"mode\":\"off\"},\"routes\":[{\"to\":\"10.1.2.0/24\",\"via\":\"192.0.2.9\",\"dev\":\"eth0\"}]}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strstr(tapi_body(&p), "note") == NULL);
	r.ctx.ifaddrs_get = NULL;
	r.ctx.ifaddrs_free = NULL;
	put(path_in(r.dir, "network.json"), "{" NET ROUTE1 "}", strlen("{" NET ROUTE1 "}"), 0600);
	/* refused, nothing changed */
	CHECK_INT(run(&r, 3, "route", "203.0.113.0/24", "off"), -1);
	CHECK_STR(err, "there is no route to 203.0.113.0/24");
	CHECK_INT(run(&r, 4, "route", "203.0.113.0/24", "192.168.1.1", "eth1"), -1);
	CHECK_STR(err, "the route to 203.0.113.0/24: eth1 has no IPv4");
	CHECK_INT(run(&r, 3, "route", "203.0.113.0/24", "192.168.1.1"), -1);
	CHECK(strstr(err, "| route | route NETWORK GATEWAY IFACE") != NULL);
	for (int k = 0; k < 16; k++) {
		char net[32];
		snprintf(net, sizeof net, "203.0.113.%d/32", k);
		CHECK_INT(run(&r, 4, "route", net, "192.0.2.254", "eth0"), k < 15 ? 0 : -1);
	}
	CHECK_STR(err, "at most 16 static routes");
	CHECK_INT(run(&r, 3, "route", "198.51.100.0/24", "off"), 0);
	CHECK(!holds(&r, "network.json", "198.51.100.0"));
	CHECK(holds(&r, "network.json", "203.0.113.14/32"));
	tapi_down(&r);
}

/* What is said of listening stays, so that a backup goes back to an SLC as it came; root's
 * half gets what is sent, and no file when nothing is. */
TEST(files)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *in = path_in(d, "network.json"), *out = path_in(d, "neighbours");
	static const struct {
		const char *set, *file; /* NULL: none */
		const char *net;	/* NULL: NET */
	} cases[] = {
		/* the fixed address beside DHCP is the spare one, told only while there is no other */
		{"{\"eth0\":{\"send_lldp\":true},\"eth1\":{\"send_cdp\":true}}", "-lldp eth0 -cdp eth1 -spare 192.168.0.1\n",
		 "\"hostname\":\"u\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.168.0.1/24\"},\"eth1\":{\"mode\":\"static\",\"address\":\"192.0.2.9/24\"}"},
		{"{\"eth0\":{\"send_lldp\":true},\"send_version\":true}", "-lldp eth0 -spare 192.0.2.7\nversion\n",
		 "\"hostname\":\"u\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.0.2.7/28\"},\"eth1\":{\"mode\":\"off\"}"},
		{"{\"eth1\":{\"send_lldp\":true}}", "-lldp eth1\n",
		 "\"hostname\":\"u\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.0.2.7/28\"},\"eth1\":{\"mode\":\"dhcp\"}"},
		{"{\"eth0\":{\"off\":true},\"eth1\":{\"off\":true}}", NULL, NULL},
		{"{\"eth0\":{\"off\":true,\"send_lldp\":true},\"send_version\":true}", "-lldp eth0\nversion\n", NULL},
		{"{\"eth0\":{\"send_lldp\":true,\"send_cdp\":true},\"eth1\":{\"send_lldp\":true,\"send_cdp\":true}}",
		 "-lldp eth0,eth1 -cdp eth0,eth1\n", NULL},
		{"{\"eth1\":{\"send_cdp\":true}}", "-cdp eth1\n", NULL},
		{"{\"send_version\":true}", NULL, NULL},
		{"null", NULL, NULL},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		char json[600];
		int n = snprintf(json, sizeof json, "{%s,\"neighbours\":%s}", cases[i].net ? cases[i].net : NET, cases[i].set);
		put(in, json, (size_t)n, 0600);
		CHECK_INT(netcfg_files(in, d, err, sizeof err), 0);
		char *got = slurp(out, NULL);
		if (cases[i].file == NULL)
			CHECK(got == NULL);
		else if (CHECK(got != NULL))
			CHECK_STR(got, cases[i].file);
		free(got);
	}
}

static void wanted_id(struct tapi *r, char *id, size_t len)
{
	struct netcfg c;
	REQUIRE(netcfg_load(path_in(r->dir, "network.json"), &c, err, sizeof err) == 0);
	snprintf(id, len, "%s", c.trial);
	netcfg_free(&c);
}

/* Root's half has dealt with the change id. */
static void taken(struct tapi *r, const char *id)
{
	char path[4200];
	snprintf(path, sizeof path, "%s", r->trial);
	snprintf(strrchr(path, '/'), 16, "/net-taken");
	put(path, id, strlen(id), 0600);
}

/* Root's half, later. */
struct later {
	struct tapi *r;
	const char *id;
	bool newer; /* another change is made first */
};

static void *root_later(void *arg)
{
	const struct later *l = arg;
	char line[64];
	usleep(700000);
	if (l->newer) {
		static const char other[] = "{" NET ",\"trial\":\"newer\"}";
		put(path_in(l->r->dir, "network.json"), other, strlen(other), 0600);
	}
	int n = snprintf(line, sizeof line, "%s 99999\n", l->id);
	put(l->r->trial, line, (size_t)n, 0600);
	taken(l->r, l->id);
	return NULL;
}

/* The good settings hold the change id. */
static void kept(struct tapi *r, const char *id)
{
	char text[200];
	int n = snprintf(text, sizeof text, "{" NET ",\"trial\":\"%s\"}", id);
	put(r->ctx.net_good, text, (size_t)n, 0600);
}

/* A second change made before root's half has taken the first one up builds on it. */
TEST(second_change)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	kept(&r, "aa");
	put(path_in(r.dir, "network.json"), "{" NET ",\"trial\":\"aa\"}", strlen("{" NET ",\"trial\":\"aa\"}"), 0600);
	taken(&r, "aa\n");
	CHECK_INT(run(&r, 4, "route", "198.51.100.0/24", "192.0.2.254", "eth0"), 0);
	struct timeval old[2] = {{.tv_sec = time(NULL) - 60}, {.tv_sec = time(NULL) - 60}}; /* (a slow round) */
	CHECK_INT(utimes(path_in(r.dir, "network.json"), old), 0);
	CHECK_INT(run(&r, 3, "static", "eth1", "192.0.2.9/24"), 0);
	CHECK(holds(&r, "network.json", "198.51.100.0/24"));
	CHECK(holds(&r, "network.json", "192.0.2.9/24"));
	/* refused: the next one does not start from it */
	char id[64];
	wanted_id(&r, id, sizeof id);
	taken(&r, id);
	CHECK_INT(run(&r, 4, "route", "203.0.113.0/24", "192.0.2.254", "eth0"), 0);
	CHECK(!holds(&r, "network.json", "198.51.100.0/24"));
	tapi_down(&r);
}

/* The moment the rollback time ends: what is said is what root's half made of it. */
static void *root_ends(void *arg)
{
	const struct later *l = arg;
	char path[4200], *got = NULL;
	snprintf(path, sizeof path, "%s/network.confirm", l->r->dir);
	for (int i = 0; i < 5000 && got == NULL; i++) { /* as the confirmation is written, or nearly */
		usleep(1000);
		got = slurp(path, NULL);
	}
	free(got);
	usleep(200000);
	if (l->newer) /* (here: kept) */
		kept(l->r, l->id);
	unlink(l->r->trial);
	return NULL;
}

TEST(confirm_as_the_time_ends)
{
	struct tapi r;
	char id[64], line[64], late[] = "the change is undone, not confirmed";
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	put(path_in(r.dir, "network.json"), "{" NET "}", strlen("{" NET "}"), 0600);
	CHECK_INT(run(&r, 3, "static", "eth1", "192.0.2.9/24"), 0);
	wanted_id(&r, id, sizeof id);
	taken(&r, id);
	int n = snprintf(line, sizeof line, "%s 0\n", id);
	put(r.trial, line, (size_t)n, 0600); /* the rollback is running */
	CHECK_INT(run(&r, 1, "confirm"), -1);
	CHECK(strstr(err, late) != NULL);
	CHECK(strstr(said, "kept") == NULL);
	CHECK_INT(access(path_in(r.dir, "network.confirm"), F_OK), -1);
	/* written in time, as it seems, and root's half is at it */
	for (int won = 0; won < 2; won++) {
		put(path_in(r.dir, "network.confirm"), line, strlen(id), 0600);
		put(r.trial, line, (size_t)n, 0600);
		struct later l = {&r, id, won};
		pthread_t th;
		REQUIRE(pthread_create(&th, NULL, root_ends, &l) == 0);
		CHECK_INT(run(&r, 1, "confirm"), won ? 0 : -1);
		pthread_join(th, NULL);
		CHECK(strstr(won ? said : err, won ? "kept from now on" : late) != NULL);
	}
	tapi_down(&r);
}

/* A confirmation that comes before root's half has taken the change up waits for it. */
TEST(confirm_waits)
{
	struct tapi r;
	char id[64];
	pthread_t th;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	put(path_in(r.dir, "network.json"), "{" NET "}", strlen("{" NET "}"), 0600);
	CHECK_INT(run(&r, 3, "static", "eth1", "192.0.2.9/24"), 0);
	wanted_id(&r, id, sizeof id);
	put(r.trial, "other 9\n", 8, 0600); /* the change before it, confirmed a moment ago */
	taken(&r, "other\n");
	/* (written longer ago than an undone change is told by: root's round was slow) */
	struct timeval old[2] = {{.tv_sec = time(NULL) - 60}, {.tv_sec = time(NULL) - 60}};
	CHECK_INT(utimes(path_in(r.dir, "network.json"), old), 0);
	struct later l = {&r, id, false};
	REQUIRE(pthread_create(&th, NULL, root_later, &l) == 0);
	CHECK_INT(run(&r, 1, "confirm"), 0);
	pthread_join(th, NULL);
	CHECK(strstr(said, "confirmed: kept from now on\n") != NULL);
	CHECK(holds(&r, "network.confirm", id));
	unlink(path_in(r.dir, "network.confirm"));

	/* rolled back or refused: at once */
	time_t begun = time(NULL);
	unlink(r.trial);
	CHECK_INT(run(&r, 1, "confirm"), 0);
	CHECK_STR(said, "nothing waits to be confirmed\n");
	CHECK(time(NULL) - begun <= 5);

	/* never taken up */
	taken(&r, "other\n");
	netcmd_confirm_ms = 300;
	CHECK_INT(run(&r, 1, "confirm"), -1);
	CHECK(strstr(err, "not applied yet: try again") != NULL);
	CHECK(strstr(said, "nothing") == NULL);
	netcmd_confirm_ms = NETCMD_CONFIRM_MS;

	/* another change made meanwhile is not confirmed */
	l = (struct later){&r, "newer", true};
	REQUIRE(pthread_create(&th, NULL, root_later, &l) == 0);
	CHECK_INT(run(&r, 1, "confirm"), -1);
	pthread_join(th, NULL);
	CHECK(strstr(err, "newer change") != NULL);
	CHECK_INT(access(path_in(r.dir, "network.confirm"), F_OK), -1);
	tapi_down(&r);
}

TEST(command)
{
	struct tapi r;
	struct half h;
	REQUIRE(tapi_up(&r) == 0);
	r.ctx.offers = OFFERS;
	unsetenv("DOAS_USER");
	put(path_in(r.dir, "network.json"), "{" NET ",\"neighbours\":{\"eth1\":{\"off\":true}}}", strlen("{" NET ",\"neighbours\":{\"eth1\":{\"off\":true}}}"), 0600);
	CHECK_INT(run(&r, 1, "neighbours"), 0);
	CHECK_STR(said, WEB_NET_NO_LIST ".\nLLDP sent on no port, CDP sent on no port\n");
	CHECK_INT(run(&r, 1, "confirm"), 0);
	CHECK_STR(said, "nothing waits to be confirmed\n");
	half_start(&h, &r);
	CHECK_INT(run(&r, 3, "lldp", "eth1", "on"), 0);
	CHECK_STR(said, "saved\n");
	CHECK(holds(&r, "network.json", "\"off\": true,\n      \"send_lldp\": true"));
	CHECK(holds(&r, "audit.log", "neighbours (LLDP, CDP): LLDP sent on eth1, CDP sent on no port (con-net)\n"));
	setenv("DOAS_USER", "alice", 1);
	CHECK_INT(run(&r, 3, "cdp", "eth0", "on"), 0);
	CHECK_INT(run(&r, 2, "send-version", "on"), 0);
	CHECK(holds(&r, "audit.log", " alice "));
	CHECK_INT(run(&r, 1, "neighbours"), 0);
	CHECK(strstr(said, "\nLLDP sent on eth1, CDP sent on eth0, with the exact version (every 60 seconds)\n") != NULL);
	CHECK_INT(run(&r, 1, "lldp"), 0); /* without a value: asked */
	CHECK_STR(said, "send LLDP: eth0 off, eth1 on\n");
	CHECK_INT(run(&r, 1, "cdp"), 0);
	CHECK_STR(said, "send CDP: eth0 on, eth1 off\n");
	CHECK_INT(run(&r, 1, "send-version"), 0);
	CHECK_STR(said, "send the software version: on\n");
	CHECK_INT(run(&r, 1, "listen"), 0);
	CHECK_STR(said, "listen: off (this unit has too little memory to listen for neighbours: it only sends)\n");
	half_stop(&h);
	CHECK_INT(run(&r, 3, "static", "eth1", "192.0.2.9/24"), 0);
	/* confirmed only when root has this very change on trial */
	char line[64], id[64];
	wanted_id(&r, id, sizeof id);
	put(r.trial, "other 9\n", 8, 0600);
	taken(&r, id); /* undone since */
	CHECK_INT(run(&r, 1, "confirm"), 0);
	CHECK_STR(said, "nothing waits to be confirmed\n");
	int n = snprintf(line, sizeof line, "%s 99999\n", id);
	put(r.trial, line, (size_t)n, 0600);
	CHECK_INT(run(&r, 1, "confirm"), 0);
	CHECK_STR(said, "confirmed: kept from now on\n");
	CHECK(holds(&r, "network.confirm", id));
	/* refused, nothing written */
	unlink(path_in(r.dir, "network.confirm"));
	CHECK_INT(run(&r, 3, "lldp", "eth2", "on"), -1);
	CHECK_STR(err, "the sockets are eth0 (the first one) and eth1");
	CHECK_INT(run(&r, 3, "lldp", "eth0", "yes"), -1);
	CHECK_INT(run(&r, 0), -1);
	CHECK(strstr(err, "neighbours | lldp|cdp") != NULL);
	CHECK_INT(run(&r, 3, "listen", "eth0", "on"), -1);
	CHECK_STR(err, "this unit has too little memory to listen for neighbours: it only sends");
	CHECK(holds(&r, "network.json", id));
	unsetenv("DOAS_USER");
	tapi_down(&r);
}
