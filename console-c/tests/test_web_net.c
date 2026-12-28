/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_net: the network settings' routes (contracts W §5.1; plan 3 Task 4), through webd on a
 * socket in the test's directory. Go's answers are tests/fixtures/web/net.txt (generator
 * tools/opengear/fixture-gen/web, apiRun of netSteps): GET in its states (good, trial, the
 * undone rule, damaged files), PUT's checks, decoding and saved file, the confirmation's 409s
 * and file; the ipnet lines are Go's net.IPNet texts for the addresses. What differs from Go
 * on purpose (the Opengear's defaults where Go has the SLC's) is checked apart.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include "netcfg.h"

/* GET, PUT and the confirmation as Go answers them (network-get-matches-go,
 * network-put-trial, confirm-409-texts, undone-rule): every request of net.txt in order. */
TEST(network_api_matches_go)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	int asks;
	tapi_replay(&r, "net.txt", &asks);
	CHECK(asks > 90);
	tapi_down(&r);
}

/* ---- the addresses ---- */

struct fake_addr {
	struct ifaddrs ifa;
	struct sockaddr_storage a, m;
};

static void fake(struct fake_addr *f, const char *name, const char *addr, int bits,
		 struct ifaddrs *next)
{
	memset(f, 0, sizeof *f);
	f->ifa.ifa_name = (char *)name;
	f->ifa.ifa_next = next;
	f->ifa.ifa_addr = (struct sockaddr *)&f->a;
	f->ifa.ifa_netmask = (struct sockaddr *)&f->m;
	if (strchr(addr, ':') == NULL) {
		struct sockaddr_in *a = (struct sockaddr_in *)&f->a, *m = (struct sockaddr_in *)&f->m;
		a->sin_family = m->sin_family = AF_INET;
		REQUIRE(inet_pton(AF_INET, addr, &a->sin_addr) == 1);
		m->sin_addr.s_addr = bits == 0 ? 0 : htonl(0xffffffffu << (32 - bits));
	} else {
		struct sockaddr_in6 *a = (struct sockaddr_in6 *)&f->a, *m = (struct sockaddr_in6 *)&f->m;
		a->sin6_family = m->sin6_family = AF_INET6;
		REQUIRE(inet_pton(AF_INET6, addr, &a->sin6_addr) == 1);
		for (int i = 0; i < bits; i++)
			m->sin6_addr.s6_addr[i / 8] |= (unsigned char)(0x80 >> (i % 8));
	}
}

/* Each socket's addresses as Go's addresses() writes them: the ipnet lines of net.txt on
 * eth0 (link-local ones left out), one on eth1, another socket's and an address of another
 * family ignored; a socket that is not there is []. */
TEST(addresses_as_go)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	FILE *fx = fopen(fixture("net.txt"), "r");
	REQUIRE(fx != NULL);
	static struct fake_addr fa[64];
	static char names[64][64];
	struct buf want = {0};
	buf_adds(&want, "{\"addresses\":{\"eth0\":[");
	struct ifaddrs *head = NULL;
	int n = 0;
	char line[4096];
	const char *sep = "";
	/* the list is built backwards: the lines in order means the last made first */
	char addr[64][64], text[64][96];
	int bits[64];
	bool ll[64];
	while (fgets(line, sizeof line, fx) != NULL && n < 60) {
		char a[64], l[8], t[96];
		int b;
		if (sscanf(line, "ipnet %63s %d %7s %95s", a, &b, l, t) != 4)
			continue;
		snprintf(addr[n], sizeof addr[n], "%s", a);
		snprintf(text[n], sizeof text[n], "%s", t);
		bits[n] = b;
		ll[n] = strcmp(l, "true") == 0;
		n++;
	}
	fclose(fx);
	REQUIRE(n > 10);
	for (int i = n - 1; i >= 0; i--) {
		snprintf(names[i], sizeof names[i], "eth0");
		fake(&fa[i], names[i], addr[i], bits[i], head);
		head = &fa[i].ifa;
	}
	for (int i = 0; i < n; i++)
		if (!ll[i]) {
			buf_addf(&want, "%s\"%s\"", sep, text[i]);
			sep = ",";
		}
	buf_adds(&want, "],\"eth1\":[\"192.168.250.1/24\"]}");
	fake(&fa[n], "eth2", "192.0.2.99", 24, head);
	fake(&fa[n + 1], "eth1", "192.168.250.1", 24, &fa[n].ifa);
	fake(&fa[n + 2], "eth1", "fe80::1", 64, &fa[n + 1].ifa);
	fa[n + 2].a.ss_family = AF_PACKET; /* not an address Go lists */
	tapi_addrs = &fa[n + 2].ifa;
	static struct resp p;
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), buf_str(&want), want.len) == 0);
	if (strncmp(tapi_body(&p), buf_str(&want), want.len) != 0)
		fprintf(stderr, "  got  %.600s\n  want %s\n", tapi_body(&p), buf_str(&want));
	tapi_addrs = NULL;
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strncmp(tapi_body(&p), "{\"addresses\":{\"eth0\":[],\"eth1\":[]},", 35) == 0);
	buf_free(&want);
	tapi_down(&r);
}

/* ---- the Opengear's defaults (Go has the SLC's) ---- */

static const char *og_defaults(void)
{
	static char out[1024];
	struct netcfg c;
	CHECK(netcfg_default(&c) == 0);
	struct buf b = {0};
	netcfg_json(&b, &c);
	snprintf(out, sizeof out, "%s", buf_str(&b));
	buf_free(&b);
	netcfg_free(&c);
	return out;
}

/* No network.json: wanted is R1's defaults (as Go's Load gives Go's), so the form shows them;
 * no good settings: null. */
TEST(defaults_without_file)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	char want[2048];
	snprintf(want, sizeof want,
		 "{\"addresses\":{\"eth0\":[],\"eth1\":[]},\"good\":null,\"trial\":null,"
		 "\"undone\":false,\"wanted\":%s}\n", og_defaults());
	CHECK_STR(tapi_body(&p), want);
	CHECK(strstr(want, "\"eth0\":{\"mode\":\"both\",\"address\":\"192.168.0.1/24\"}") != NULL);
	CHECK(strstr(want, "dhcp_server") == NULL);
	tapi_down(&r);
}

/* A change undone with no good settings: root went back to the factory settings (R1's
 * defaults), and wanted says so (Go's would be the SLC's Default). */
TEST(undone_without_good)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	const char *w = "{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"},\"trial\":\"0011223344556677\"}";
	char path[4200];
	snprintf(path, sizeof path, "%s/network.json", r.dir);
	put(path, w, strlen(w), 0600);
	char mark[4300];
	snprintf(mark, sizeof mark, "%s", r.trial);
	snprintf(strrchr(mark, '/'), 16, "/net-taken");
	put(mark, "0011223344556677\n", 17, 0644);
	static struct resp p;
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	char want[2048];
	snprintf(want, sizeof want,
		 "{\"addresses\":{\"eth0\":[],\"eth1\":[]},\"good\":null,\"trial\":null,"
		 "\"undone\":true,\"wanted\":%s}\n", og_defaults());
	CHECK_STR(tapi_body(&p), want);
	/* root's half has not taken it up yet, however long ago it was written */
	put(mark, "8899aabbccddeeff\n", 17, 0644);
	struct timeval tv[2];
	gettimeofday(&tv[0], NULL);
	tv[0].tv_sec -= 3600;
	tv[1] = tv[0];
	REQUIRE(utimes(path, tv) == 0);
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"undone\":false,\"wanted\":{\"hostname\":\"x\"") != NULL);
	/* refused, with the change before it still on trial: a next change starts from that one */
	put(mark, "0011223344556677\n", 17, 0644);
	put(r.trial, "8899aabbccddeeff 12400\n", 23, 0644);
	snprintf(strrchr(mark, '/'), 16, "/net");
	mkdir(mark, 0755);
	strcat(mark, "/settings.json");
	const char *b = "{\"hostname\":\"before\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"},\"trial\":\"8899aabbccddeeff\"}";
	put(mark, b, strlen(b), 0644);
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"undone\":false,\"wanted\":{\"hostname\":\"before\"") != NULL);
	/* whose time is over: the good ones */
	put(r.trial, "8899aabbccddeeff 12345\n", 23, 0644);
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"undone\":true") != NULL);
	tapi_down(&r);
}

/* seconds_left: the deadline less the whole seconds of /proc/uptime (12345 here), never below
 * 0; no uptime to be read counts as 0. */
TEST(seconds_left)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	put(r.trial, "t1 12400\n", 9, 0644);
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"trial\":{\"id\":\"t1\",\"seconds_left\":55}") != NULL);
	put(r.trial, "t1 100\n", 7, 0644);
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"trial\":{\"id\":\"t1\",\"seconds_left\":0}") != NULL);
	char up[2300];
	snprintf(up, sizeof up, "%s/proc/uptime", r.sys);
	unlink(up);
	tapi_ask(&r, "GET", "/api/network", "admin", NULL, NULL, &p);
	CHECK(strstr(tapi_body(&p), "\"trial\":{\"id\":\"t1\",\"seconds_left\":100}") != NULL);
	tapi_down(&r);
}

/* A change is given a new trial id (8 random bytes in hex) each time, saved 0600 with it;
 * the confirmation is written whole, 0600, "ID\n". */
TEST(put_trial_and_confirm_files)
{
	struct tapi r;
	REQUIRE(tapi_up(&r) == 0);
	static struct resp p;
	const char *body[] = {"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"}}",
			      "{\"hostname\":\"x\",\"eth0\":{\"mode\":\"off\"},\"eth1\":{\"mode\":\"dhcp\"}}"};
	char ids[2][17];
	char path[4200];
	snprintf(path, sizeof path, "%s/network.json", r.dir);
	for (int i = 0; i < 2; i++) {
		tapi_ask(&r, "PUT", "/api/network", "admin", "ok", body[i], &p);
		REQUIRE(p.status == 200);
		const char *t = strstr(tapi_body(&p), "\"trial_id\":\"");
		REQUIRE(t != NULL);
		snprintf(ids[i], sizeof ids[i], "%.16s", t + 12);
		CHECK_INT(strspn(ids[i], "0123456789abcdef"), 16);
		CHECK(t[12 + 16] == '"');
		struct stat st;
		CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
		char *saved = slurp(path, NULL);
		char want[64];
		snprintf(want, sizeof want, "\"trial\": \"%s\"\n}\n", ids[i]);
		CHECK(saved != NULL && strstr(saved, want) != NULL);
		free(saved);
	}
	CHECK(strcmp(ids[0], ids[1]) != 0);
	char line[64];
	char req[64];
	snprintf(req, sizeof req, "{\"id\":\"%s\"}", ids[1]);
	/* its rollback is running: too late, and said */
	snprintf(line, sizeof line, "%s 12345\n", ids[1]);
	put(r.trial, line, strlen(line), 0644);
	tapi_ask(&r, "POST", "/api/network/confirm", "admin", "ok", req, &p);
	CHECK_INT(p.status, 409);
	CHECK(strstr(tapi_body(&p), "the change is undone, not confirmed") != NULL);
	snprintf(line, sizeof line, "%s 12400\n", ids[1]);
	put(r.trial, line, strlen(line), 0644);
	tapi_ask(&r, "POST", "/api/network/confirm", "admin", "ok", req, &p);
	CHECK_INT(p.status, 200);
	snprintf(path, sizeof path, "%s/network.confirm", r.dir);
	struct stat st;
	CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
	snprintf(line, sizeof line, "%s\n", ids[1]);
	CHECK(same_bytes(path, line, strlen(line), "the confirmation"));
	CHECK_INT(nfiles(r.dir), 8); /* nothing left beside: users, audit and its kept file, sock, sys, json, trial, confirm */
	tapi_down(&r);
}

/* What cannot cut anybody off is kept at once; root's half not having taken it up, the next is refused. */
TEST(kept_at_once)
{
#define ETH "\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"}"
	struct tapi r;
	static struct resp p;
	REQUIRE(tapi_up(&r) == 0);
	put(path_in(r.dir, "network.json"), "{\"hostname\":\"x\"," ETH "}", strlen("{\"hostname\":\"x\"," ETH "}"), 0600);
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok", "{\"hostname\":\"y\"," ETH ",\"ntp\":[\"192.0.2.1\"]}", &p);
	CHECK_INT(p.status, 200);
	CHECK(strncmp(tapi_body(&p), "{\"kept\":true,\"wanted\":{\"hostname\":\"y\"", 36) == 0);
	CHECK(strstr(tapi_body(&p), "trial_id") == NULL);
	web_net_confirm_ms = 0;
	tapi_ask(&r, "PUT", "/api/network", "admin", "ok", "{\"hostname\":\"z\"," ETH "}", &p);
	web_net_confirm_ms = 10000;
	CHECK_INT(p.status, 503);
	CHECK_STR(tapi_body(&p), "{\"error\":\"the network change before this one is not applied yet: try again\"}\n");
	char *s = slurp(path_in(r.dir, "network.json"), NULL);
	CHECK(s != NULL && strstr(s, "\"hostname\": \"y\"") != NULL);
	free(s);
	tapi_down(&r);
}
