/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * netcfg: the network settings against the Go code's own results, and the files
 * network-files makes for the Opengear's root half.
 *
 *   tests/fixtures/web/netcfg.txt   network.json files loaded by netcfg.LoadFor with four
 *                                   lists of offers: the error, or what Save writes, what
 *                                   json.Marshal writes, and NTP, Syslog and Resolv of them
 * Generator: tools/opengear/fixture-gen/web/main.go (its README says how to run it again).
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include <sys/stat.h>
#include <sys/wait.h>

#include "consoled.h"
#include "netcfg.h"

/* The Opengear's defaults (ruling R1, and no DHCP server: the owner, 2026-12-22), as
 * json.Marshal writes them. */
static const char r1_json[] =
	"{\"hostname\":\"con-ng\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.168.0.1/24\"},"
	"\"eth1\":{\"mode\":\"static\",\"address\":\"192.168.250.1/24\"}}";

/* The defaults with eth1's DHCP server turned on, as an admin does it. */
static const char server_json[] =
	"{\"hostname\":\"con-ng\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.168.0.1/24\"},"
	"\"eth1\":{\"mode\":\"static\",\"address\":\"192.168.250.1/24\",\"dhcp_server\":"
	"{\"from\":\"192.168.250.100\",\"to\":\"192.168.250.199\"}}}";

/* eth1's DHCP server turned on in c, with the suggested range. */
static void server_on(struct netcfg *c)
{
	c->eth[1].dhcp_server = true;
	free(c->eth[1].dhcp_from);
	free(c->eth[1].dhcp_to);
	c->eth[1].dhcp_from = strdup("192.168.250.100");
	c->eth[1].dhcp_to = strdup("192.168.250.199");
}

/* The fixture's offers ("-", or words joined by ",") as netcfg takes them. */
static void offers_of(const char *f, char *out, size_t outlen)
{
	snprintf(out, outlen, "%s", strcmp(f, "-") == 0 ? "" : f);
	for (char *p = out; *p; p++)
		if (*p == ',')
			*p = ' ';
}

/* Whether path holds the bytes hex stands for. */
static int same_hex(const char *path, const char *hex, const char *what)
{
	size_t n;
	char *want = unhex_alloc(hex, &n);
	int ok = want != NULL && same_bytes(path, want, n, what);
	free(want);
	return ok;
}

static int exists(const char *path)
{
	struct stat st;
	return lstat(path, &st) == 0;
}

/* The files of an ok line the Opengear's network-files writes as the SLC's: ntp, syslog,
 * resolv.conf (when no socket takes DHCP), hostname, settings.json. */
static void check_files(const char *d, const char *src, const struct netcfg *c, char **f,
			int lineno)
{
	char out[1024], err[4096];
	snprintf(out, sizeof out, "%s/out-%d", d, lineno);
	REQUIRE(mkdir(out, 0700) == 0);
	if (!CHECK_INT(netcfg_files(src, out, err, sizeof err), 0)) {
		fprintf(stderr, "  line %d: %s\n", lineno, err);
		return;
	}
	bool dhcp = false;
	for (int i = 0; i < 2; i++)
		dhcp |= strcmp(c->eth[i].mode, "dhcp") == 0 || strcmp(c->eth[i].mode, "both") == 0;
	int ok = same_hex(path_in(out, "settings.json"), f[3], "Save") &
		 same_hex(path_in(out, "ntp"), f[5], "NTP") &
		 same_hex(path_in(out, "syslog"), f[6], "Syslog");
	if (dhcp)
		ok &= CHECK(!exists(path_in(out, "resolv.conf")));
	else
		ok &= same_hex(path_in(out, "resolv.conf"), f[7], "Resolv");
	if (strcmp(f[8], "-") == 0)
		ok &= CHECK(!exists(path_in(out, "routes")));
	else
		ok &= same_hex(path_in(out, "routes"), f[8], "RoutesFile");
	char host[1024];
	snprintf(host, sizeof host, "%s\n", c->hostname);
	ok &= same_bytes(path_in(out, "hostname"), host, strlen(host), "hostname");
	if (!CHECK(ok))
		fprintf(stderr, "  line %d\n", lineno);
}

/* validate-matches-go: every line of netcfg.txt, byte for byte. */
TEST(validate_matches_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char *all = slurp(fixture("netcfg.txt"), NULL);
	REQUIRE(all != NULL);
	char src[1024], saved[1024];
	snprintf(src, sizeof src, "%s/network.json", d);
	snprintf(saved, sizeof saved, "%s/saved.json", d);
	int lineno = 0, oks = 0, errs = 0;
	for (char *line = all, *next; *line; line = next) {
		next = strchr(line, '\n');
		REQUIRE(next != NULL);
		*next++ = '\0';
		lineno++;
		/* OFFERS HEX err TEXT | OFFERS HEX ok SAVED COMPACT NTP SYSLOG RESOLV ROUTES */
		char *f[9] = {0};
		char *p = line;
		int nf = 0;
		for (; nf < 3; nf++) {
			f[nf] = p;
			p = strchr(p, ' ');
			REQUIRE(p != NULL);
			*p++ = '\0';
		}
		char offers[64];
		offers_of(f[0], offers, sizeof offers);
		size_t blen;
		char *body = unhex_alloc(f[1], &blen);
		REQUIRE(body != NULL);
		put(src, body, blen, 0600);
		free(body);
		struct netcfg c;
		memset(&c, 0xa5, sizeof c); /* load must set it whole */
		char err[4096];
		int rc = netcfg_load_for(src, offers, &c, err, sizeof err);
		if (strcmp(f[2], "err") == 0) {
			char want[4096];
			snprintf(want, sizeof want, "%s: %s", src, p);
			if (!CHECK_INT(rc, -1) || !CHECK_STR(err, want))
				fprintf(stderr, "  line %d\n", lineno);
			if (rc == 0)
				netcfg_free(&c);
			errs++;
			continue;
		}
		REQUIRE(strcmp(f[2], "ok") == 0);
		for (nf = 3; nf < 9; nf++) {
			f[nf] = p;
			p = strchr(p, ' ');
			if (nf < 8) {
				REQUIRE(p != NULL);
				*p++ = '\0';
			}
		}
		if (!CHECK_INT(rc, 0)) {
			fprintf(stderr, "  line %d: %s\n", lineno, err);
			continue;
		}
		oks++;
		unlink(saved);
		CHECK_INT(netcfg_save(saved, &c, err, sizeof err), 0);
		if (!same_hex(saved, f[3], "Save"))
			CHECK(!"line saved differently");
		struct buf j = {0};
		netcfg_json(&j, &c);
		size_t clen;
		char *compact = unhex_alloc(f[4], &clen);
		REQUIRE(compact != NULL);
		if (!CHECK(j.len == clen && memcmp(buf_str(&j), compact, clen) == 0))
			fprintf(stderr, "  line %d:\n  got  %s\n  want %s\n", lineno, buf_str(&j), compact);
		free(compact);
		buf_free(&j);
		/* the file Go wrote is read as the same settings */
		size_t slen;
		char *go = unhex_alloc(f[3], &slen);
		REQUIRE(go != NULL);
		put(saved, go, slen, 0600);
		free(go);
		struct netcfg back;
		if (CHECK_INT(netcfg_load_for(saved, offers, &back, err, sizeof err), 0)) {
			struct buf g = {0}, w = {0};
			netcfg_json(&g, &back);
			netcfg_json(&w, &c);
			CHECK_STR(buf_str(&g), buf_str(&w));
			buf_free(&g);
			buf_free(&w);
			netcfg_free(&back);
		} else {
			fprintf(stderr, "  line %d: %s\n", lineno, err);
		}
		/* a copy is the same settings */
		struct netcfg cp;
		REQUIRE(netcfg_copy(&cp, &c) == 0);
		netcfg_json(&j, &cp);
		struct buf j2 = {0};
		netcfg_json(&j2, &c);
		CHECK_STR(buf_str(&j), buf_str(&j2));
		buf_free(&j);
		buf_free(&j2);
		netcfg_free(&cp);
		if (strcmp(offers, NETCFG_OFFERS_OPENGEAR) == 0)
			check_files(d, src, &c, f, lineno);
		netcfg_free(&c);
		CHECK(c.hostname == NULL && c.ndns == 0);
	}
	free(all);
	/* the table is all there */
	CHECK(oks > 400);
	CHECK(errs > 1000);
}

/* defaults-opengear: no network.json is ruling R1's settings, valid for the Opengear. */
TEST(defaults_opengear)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct netcfg c;
	char err[4096];
	REQUIRE(netcfg_load(path_in(d, "network.json"), &c, err, sizeof err) == 0);
	struct buf j = {0};
	netcfg_json(&j, &c);
	CHECK_STR(buf_str(&j), r1_json);
	buf_free(&j);
	CHECK_INT(netcfg_validate(&c, NETCFG_OFFERS_OPENGEAR, err, sizeof err), 0);
	/* not on the SLC: the mode both is not offered there */
	CHECK_INT(netcfg_validate(&c, "", err, sizeof err), -1);
	CHECK_STR(err, "eth0: \"both\" is not dhcp, static or off");
	CHECK(!c.eth[1].dhcp_server);
	CHECK_INT(netcfg_validate(&c, NETCFG_OFFER_BOTH, err, sizeof err), 0);
	server_on(&c);
	CHECK_INT(netcfg_validate(&c, NETCFG_OFFERS_OPENGEAR, err, sizeof err), 0);
	CHECK_INT(netcfg_validate(&c, NETCFG_OFFER_BOTH, err, sizeof err), -1);
	CHECK_STR(err, "eth1: this unit has no DHCP server");
	CHECK_INT(netcfg_rollback(&c), 2);
	netcfg_free(&c);
	REQUIRE(netcfg_default(&c) == 0);
	netcfg_json(&j, &c);
	CHECK_STR(buf_str(&j), r1_json);
	buf_free(&j);
	netcfg_free(&c);
	/* a file that cannot be read is an error, not the defaults */
	REQUIRE(symlink("elsewhere", path_in(d, "link.json")) == 0);
	CHECK_INT(netcfg_load(path_in(d, "link.json"), &c, err, sizeof err), -1);
	char want[4096];
	snprintf(want, sizeof want, "%s/link.json: too many levels of symbolic links (not a plain file?)", d);
	CHECK_STR(err, want);
	CHECK(c.hostname == NULL);
}

/* save-format: Go's Save, indented by two, a newline, mode 0600, whatever the umask. */
TEST(save_format)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct netcfg c;
	REQUIRE(netcfg_default(&c) == 0);
	server_on(&c);
	free(c.eth[0].v6);
	c.eth[0].v6 = strdup("static");
	c.eth[0].v6_address = strdup("2001:db8::10/64");
	c.dns[0] = strdup("192.0.2.53");
	c.ndns = 1;
	c.syslog = strdup("log.example");
	c.rollback_minutes = 6;
	c.trial = strdup("00ff");
	umask(0);
	char err[4096];
	REQUIRE(netcfg_save(path_in(d, "network.json"), &c, err, sizeof err) == 0);
	static const char want[] =
		"{\n"
		"  \"hostname\": \"con-ng\",\n"
		"  \"eth0\": {\n"
		"    \"mode\": \"both\",\n"
		"    \"address\": \"192.168.0.1/24\",\n"
		"    \"v6\": \"static\",\n"
		"    \"v6_address\": \"2001:db8::10/64\"\n"
		"  },\n"
		"  \"eth1\": {\n"
		"    \"mode\": \"static\",\n"
		"    \"address\": \"192.168.250.1/24\"\n"
		"  },\n"
		"  \"dns\": [\n"
		"    \"192.0.2.53\"\n"
		"  ],\n"
		"  \"syslog\": \"log.example\",\n"
		"  \"rollback_minutes\": 6,\n"
		"  \"trial\": \"00ff\",\n"
		"  \"dhcp_servers\": {\n"
		"    \"eth1\": {\n"
		"      \"from\": \"192.168.250.100\",\n"
		"      \"to\": \"192.168.250.199\"\n"
		"    }\n"
		"  }\n"
		"}\n";
	CHECK(same_bytes(path_in(d, "network.json"), want, strlen(want), "Save"));
	struct stat st;
	REQUIRE(stat(path_in(d, "network.json"), &st) == 0);
	CHECK_INT(st.st_mode & 07777, 0600);
	CHECK_INT(nfiles(d), 1); /* no temporary file left */
	/* and read back the same */
	struct netcfg back;
	REQUIRE(netcfg_load(path_in(d, "network.json"), &back, err, sizeof err) == 0);
	struct buf a = {0}, b = {0};
	netcfg_json(&a, &c);
	netcfg_json(&b, &back);
	CHECK_STR(buf_str(&a), buf_str(&b));
	buf_free(&a);
	buf_free(&b);
	netcfg_free(&back);
	netcfg_free(&c);
}

/* network-files into a fresh directory; 0 or -1 with the text. */
static int files(const char *d, const char *json, char *out, size_t outlen, char *err,
		 size_t errlen)
{
	char src[1024];
	snprintf(src, sizeof src, "%s/network.json", d);
	snprintf(out, outlen, "%s/out", d);
	if (json != NULL)
		put(src, json, strlen(json), 0600);
	mkdir(out, 0700);
	return netcfg_files(src, out, err, errlen);
}

static int holds(const char *path, const char *want)
{
	return same_bytes(path, want, strlen(want), path);
}

/* files-both: eth0's pair (DHCP and a fixed address) and the defaults' files. */
TEST(files_both)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char out[1024], err[4096];
	REQUIRE(files(d, NULL, out, sizeof out, err, sizeof err) == 0); /* no file: R1 */
	CHECK(holds(path_in(out, "eth0"), "mode=both\naddress=192.168.0.1/24\nv6=auto\naccept_ra=yes\n"));
	CHECK(holds(path_in(out, "eth1"),
		    "mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no\n"));
	CHECK(!exists(path_in(out, "udhcpd-eth1.conf"))); /* no DHCP server by default */
	CHECK(!exists(path_in(out, "udhcpd-eth0.conf")));
	CHECK(!exists(path_in(out, "resolv.conf"))); /* eth0 takes DHCP: udhcpc writes it */
	CHECK(holds(path_in(out, "hostname"), "con-ng\n"));
	CHECK(holds(path_in(out, "ntp"), ""));
	CHECK(holds(path_in(out, "syslog"), ""));
	CHECK(exists(path_in(out, "settings.json")));
	CHECK_INT(nfiles(out), 6);
	struct stat st;
	REQUIRE(stat(path_in(out, "eth0"), &st) == 0);
	CHECK_INT(st.st_mode & 07777, 0644);

	/* the other modes, IPv6 written from its parsed form, a gateway; resolv.conf without
	 * DHCP; a server file of before removed */
	static const char other[] =
		"{\"hostname\":\"rack-7\",\"eth0\":{\"mode\":\"static\",\"address\":\"10.1.2.3/16\","
		"\"gateway\":\"10.1.0.1\",\"v6\":\"static\",\"v6_address\":\"2001:DB8:0:0::10/64\","
		"\"v6_gateway\":\"FE80::1\"},\"eth1\":{\"mode\":\"off\",\"v6\":\"static\","
		"\"v6_address\":\"::1.2.3.4/96\"},\"dns\":[\"2001:DB8::53\",\"192.0.2.53\"],"
		"\"ntp\":[\"2001:DB8::123\",\"time.example\"],\"syslog\":\"2001:db8::514\"}";
	REQUIRE(files(d, other, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth0"),
		    "mode=static\naddress=10.1.2.3/16\ngateway=10.1.0.1\nv6=static\n"
		    "v6_address=2001:db8::10/64\nv6_gateway=fe80::1\naccept_ra=yes\n"));
	CHECK(holds(path_in(out, "eth1"), "mode=off\nv6=static\nv6_address=::102:304/96\naccept_ra=no\n"));
	CHECK(!exists(path_in(out, "udhcpd-eth1.conf")));
	CHECK(holds(path_in(out, "resolv.conf"), "nameserver 2001:db8::53\nnameserver 192.0.2.53\n"));
	CHECK(holds(path_in(out, "ntp"), "2001:db8::123\ntime.example\n"));
	CHECK(holds(path_in(out, "syslog"), "[2001:db8::514]:514"));
	CHECK(holds(path_in(out, "hostname"), "rack-7\n"));
	CHECK_INT(nfiles(out), 7);

	/* dhcp and off, IPv6 following IPv4; a resolv.conf of before removed */
	static const char plain[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"}}";
	REQUIRE(files(d, plain, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth0"), "mode=dhcp\nv6=auto\naccept_ra=yes\n"));
	CHECK(holds(path_in(out, "eth1"), "mode=off\nv6=off\naccept_ra=no\n"));
	CHECK(!exists(path_in(out, "resolv.conf")));
	CHECK_INT(nfiles(out), 6);
}

/* files-emergency: the DHCP server's udhcpd configuration (ruling R2). */
TEST(files_emergency)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char out[1024], err[4096];
	REQUIRE(files(d, server_json, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth1"),
		    "mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=no\n"
		    "dhcp_from=192.168.250.100\ndhcp_to=192.168.250.199\n"));
	static const char want[] =
		"# Made by con-consoled network-files from the network settings: eth1's DHCP server.\n"
		"interface eth1\n"
		"start 192.168.250.100\n"
		"end 192.168.250.199\n"
		"max_leases 100\n"
		"lease_file /run/con-ng/udhcpd-eth1.leases\n"
		"pidfile /run/con-ng/udhcpd-eth1.pid\n"
		"option subnet 255.255.255.0\n"
		"option lease 3600\n";
	CHECK(holds(path_in(out, "udhcpd-eth1.conf"), want));
	char *conf = slurp(path_in(out, "udhcpd-eth1.conf"), NULL);
	REQUIRE(conf != NULL);
	CHECK(strstr(conf, "router") == NULL);
	CHECK(strstr(conf, "dns") == NULL);
	free(conf);

	/* a server on eth0, a /23 of 254 addresses */
	static const char wide[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"static\",\"address\":\"10.0.0.1/23\","
		"\"dhcp_server\":{\"from\":\"10.0.1.1\",\"to\":\"10.0.1.254\"}},\"eth1\":{\"mode\":\"off\"}}";
	REQUIRE(files(d, wide, out, sizeof out, err, sizeof err) == 0);
	static const char want0[] =
		"# Made by con-consoled network-files from the network settings: eth0's DHCP server.\n"
		"interface eth0\n"
		"start 10.0.1.1\n"
		"end 10.0.1.254\n"
		"max_leases 254\n"
		"lease_file /run/con-ng/udhcpd-eth0.leases\n"
		"pidfile /run/con-ng/udhcpd-eth0.pid\n"
		"option subnet 255.255.254.0\n"
		"option lease 3600\n";
	CHECK(holds(path_in(out, "udhcpd-eth0.conf"), want0));
	CHECK(!exists(path_in(out, "udhcpd-eth1.conf"))); /* the one of before removed */
	CHECK(holds(path_in(out, "eth0"),
		    "mode=static\naddress=10.0.0.1/23\nv6=auto\naccept_ra=yes\ndhcp_from=10.0.1.1\ndhcp_to=10.0.1.254\n"));
	CHECK(holds(path_in(out, "resolv.conf"), ""));
}

/* accept-ra: router advertisements per socket, on for eth0 and off for eth1 unless the
 * settings say; a setting only where the unit offers it; null is no setting. */
TEST(accept_ra)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char out[1024], err[4096];
	static const char turned[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\",\"accept_ra\":false},"
		"\"eth1\":{\"mode\":\"static\",\"address\":\"192.168.250.1/24\",\"accept_ra\":true}}";
	REQUIRE(files(d, turned, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth0"), "mode=dhcp\nv6=auto\naccept_ra=no\n"));
	CHECK(holds(path_in(out, "eth1"),
		    "mode=static\naddress=192.168.250.1/24\nv6=auto\naccept_ra=yes\n"));
	struct netcfg c, copy;
	REQUIRE(netcfg_load(path_in(d, "network.json"), &c, err, sizeof err) == 0);
	REQUIRE(netcfg_copy(&copy, &c) == 0);
	struct buf j = {0};
	netcfg_json(&j, &copy);
	CHECK_STR(buf_str(&j), turned);
	buf_free(&j);
	CHECK_INT(netcfg_validate(&c, NETCFG_OFFER_BOTH, err, sizeof err), -1);
	CHECK_STR(err, "eth0: this unit has no router advertisement setting");
	netcfg_free(&copy);
	netcfg_free(&c);
	static const char nulls[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\",\"accept_ra\":null},"
		"\"eth1\":{\"mode\":\"dhcp\",\"accept_ra\":true,\"accept_ra\":null}}";
	REQUIRE(files(d, nulls, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth0"), "mode=dhcp\nv6=auto\naccept_ra=yes\n"));
	CHECK(holds(path_in(out, "eth1"), "mode=dhcp\nv6=auto\naccept_ra=no\n"));
}

/* accept-ra-v6: the IPv6 modes with router advertisements off (eth1's default) or on. */
TEST(accept_ra_v6_modes)
{
	static const char refused[] =
		"IPv6 auto needs router advertisements: turn them on, or choose static or off";
	const char *d = t_tmpdir();
	REQUIRE(d);
	char out[1024], err[4096], json[1024];
	/* v6 "auto" said with advertisements turned off: refused */
	static const char *const bad[][2] = {
		{"{\"mode\":\"dhcp\",\"v6\":\"auto\",\"accept_ra\":false}", "{\"mode\":\"off\"}"},
		{"{\"mode\":\"dhcp\"}", "{\"mode\":\"off\",\"v6\":\"auto\",\"accept_ra\":false}"},
	};
	for (size_t k = 0; k < sizeof bad / sizeof *bad; k++) {
		snprintf(json, sizeof json, "{\"hostname\":\"x\",\"eth0\":%s,\"eth1\":%s}", bad[k][0],
			 bad[k][1]);
		err[0] = '\0';
		CHECK_INT(files(d, json, out, sizeof out, err, sizeof err), -1);
		CHECK(strstr(err, refused) != NULL);
	}
	/* a file from before the setting: "auto" said means advertisements on, IPv4 on or off */
	static const char *const older[][2] = {
		{"{\"mode\":\"dhcp\",\"v6\":\"auto\"}", "mode=dhcp\nv6=auto\naccept_ra=yes\n"},
		{"{\"mode\":\"off\",\"v6\":\"auto\"}", "mode=off\nv6=auto\naccept_ra=yes\n"},
	};
	for (size_t k = 0; k < sizeof older / sizeof *older; k++) {
		snprintf(json, sizeof json, "{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":%s}",
			 older[k][0]);
		REQUIRE(files(d, json, out, sizeof out, err, sizeof err) == 0);
		CHECK(holds(path_in(out, "eth1"), older[k][1]));
	}
	/* "" follows IPv4: off while IPv4 is off, whatever advertisements say; static stays */
	static const char ok[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"off\",\"accept_ra\":true},"
		"\"eth1\":{\"mode\":\"dhcp\",\"v6\":\"static\",\"v6_address\":\"2001:db8::1/64\"}}";
	REQUIRE(files(d, ok, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth0"), "mode=off\nv6=off\naccept_ra=yes\n"));
	CHECK(holds(path_in(out, "eth1"),
		    "mode=dhcp\nv6=static\nv6_address=2001:db8::1/64\naccept_ra=no\n"));
	/* auto with advertisements turned on */
	static const char on[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\",\"v6\":\"auto\"},"
		"\"eth1\":{\"mode\":\"off\",\"v6\":\"auto\",\"accept_ra\":true}}";
	REQUIRE(files(d, on, out, sizeof out, err, sizeof err) == 0);
	CHECK(holds(path_in(out, "eth1"), "mode=off\nv6=auto\naccept_ra=yes\n"));
}

/* Run con-consoled with these arguments in a child; its exit status, its stderr in errout. */
static int run(const char *d, char *errout, size_t errlen, char **argv)
{
	char errpath[4096];
	snprintf(errpath, sizeof errpath, "%s/.stderr", d);
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		int e = open(errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (e < 0)
			_exit(99);
		dup2(e, 1);
		dup2(e, 2);
		close(e);
		int argc = 0;
		while (argv[argc] != NULL)
			argc++;
		int rc = con_consoled_main(argc, argv);
		fflush(NULL);
		_exit(rc);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	char *e = slurp(errpath, NULL);
	snprintf(errout, errlen, "%s", e ? e : "");
	free(e);
	unlink(errpath);
	return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
}

/* files-refused-writes-nothing: settings the Opengear cannot apply: exit 1, Go's text,
 * nothing written. */
TEST(files_refused_writes_nothing)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], src[1024], out[1024], err[4096], want[8192];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(src, sizeof src, "%s/network.json", d);
	snprintf(out, sizeof out, "%s/out", d);
	REQUIRE(mkdir(state, 0700) == 0);
	REQUIRE(mkdir(out, 0700) == 0);
	static const char bad[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.168.0.1/24\","
		"\"gateway\":\"192.168.0.254\"},\"eth1\":{\"mode\":\"off\"}}";
	put(src, bad, strlen(bad), 0600);
	char *argv[] = {"con-consoled", "-state", state, "network-files", src, out, NULL};
	CHECK_INT(run(d, err, sizeof err, argv), 1);
	snprintf(want, sizeof want,
		 "con-consoled: %s: eth0: DHCP and a fixed address take no gateway (DHCP gives the route)\n",
		 src);
	CHECK_STR(err, want);
	CHECK_INT(nfiles(out), 0);
	/* damaged JSON likewise, and a file left from before stays as it was */
	put(path_in(out, "eth0"), "mode=dhcp\n", 10, 0644);
	put(src, "{damaged", 8, 0600);
	CHECK_INT(run(d, err, sizeof err, argv), 1);
	snprintf(want, sizeof want, "con-consoled: %s: invalid character 'd' looking for beginning of object key string\n", src);
	CHECK_STR(err, want);
	CHECK_INT(nfiles(out), 1);
	CHECK(holds(path_in(out, "eth0"), "mode=dhcp\n"));
	/* good settings: exit 0, nothing said, the files made */
	static const char good[] =
		"{\"hostname\":\"x\",\"eth0\":{\"mode\":\"dhcp\"},\"eth1\":{\"mode\":\"off\"}}";
	put(src, good, strlen(good), 0600);
	CHECK_INT(run(d, err, sizeof err, argv), 0);
	CHECK_STR(err, "");
	CHECK_INT(nfiles(out), 6);
	CHECK(holds(path_in(out, "eth0"), "mode=dhcp\nv6=auto\naccept_ra=yes\n"));
	/* the command's words */
	char *few[] = {"con-consoled", "-state", state, "network-files", src, NULL};
	CHECK_INT(run(d, err, sizeof err, few), 1);
	CHECK(strncmp(err, "con-consoled: unknown command \"network-files ", 45) == 0);
}
