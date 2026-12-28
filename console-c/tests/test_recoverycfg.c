/* SPDX-License-Identifier: GPL-2.0-only */
/* recoverycfg: reading, checking and writing recovery.json, as the Go package's tests. */
#include "t.h"

#include <stdbool.h>

#include "recoverycfg.h"
#include "safefile.h"

#define KEY "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"

static char err[4096];

static int parse(const char *s, struct recoverycfg *c)
{
	err[0] = '\0';
	return recoverycfg_parse(s, strlen(s), c, err, sizeof err);
}

TEST(no_file)
{
	char p[4400];
	struct recoverycfg c;
	snprintf(p, sizeof p, "%s/recovery.json", t_tmpdir());
	REQUIRE(recoverycfg_load(p, &c, err, sizeof err) == 0);
	CHECK(!c.enabled && !c.sftp && !c.upload && c.slow && c.cap_mib == 256 && c.nlisten == 0);
}

TEST(saved_and_read)
{
	char p[4400], *d;
	size_t n;
	struct recoverycfg c, r;
	snprintf(p, sizeof p, "%s/recovery.json", t_tmpdir());
	recoverycfg_default(&c);
	const char *l[] = {"eth1", "eth0"}, *k[] = {" ", "# note", " " KEY "  one "};
	c.enabled = c.sftp = true;
	strcpy(c.hash, "$6$salt$abc");
	CHECK(recoverycfg_set_listen(&c, l, 2, err, sizeof err) == 0);
	CHECK(recoverycfg_set_keys(&c, k, 3, err, sizeof err) == 0);
	CHECK_INT(c.nkeys, 1);
	REQUIRE(recoverycfg_save(p, &c, err, sizeof err) == 0);
	REQUIRE(safefile_read_private(p, 0, NULL, &d, &n, err, sizeof err) == 0);
	CHECK_STR(d, "{\n  \"enabled\": true,\n  \"listen\": [\n    \"eth1\",\n    \"eth0\"\n  ],\n"
		     "  \"size_cap_mib\": 256,\n  \"slow_clients\": true,\n  \"tftp_upload\": false,\n"
		     "  \"sftp_enabled\": true,\n  \"sftp_hash\": \"$6$salt$abc\",\n  \"sftp_keys\": [\n"
		     "    \"" KEY " one\"\n  ]\n}\n");
	free(d);
	REQUIRE(recoverycfg_load(p, &r, err, sizeof err) == 0);
	char s[24];
	CHECK_STR(recoverycfg_sockets(&r, ", ", s), "eth1, eth0");
	CHECK_STR(r.hash, "$6$salt$abc");
	CHECK_INT(r.nkeys, 1);
	recoverycfg_free(&c);
	recoverycfg_free(&r);
}

TEST(refused)
{
	struct recoverycfg c;
	static const char *const t[][2] = {
		{"{\"size_cap_mib\":15}", "the size is 16 to 4096 MiB, not 15"},
		{"{}", "the size is 16 to 4096 MiB, not 0"},
		{"{\"size_cap_mib\":4097}", "the size is 16 to 4096 MiB, not 4097"},
		{"{\"size_cap_mib\":16,\"listen\":[\"lo\"]}", "\"lo\" is not a network socket ([eth0 eth1])"},
		{"{\"size_cap_mib\":16,\"listen\":[\"eth0\",\"eth0\"]}", "\"eth0\" is listed twice"},
		{"{\"size_cap_mib\":16,\"sftp_hash\":\"plain\"}", "the device account's password hash is not a crypt hash"},
		{"{\"size_cap_mib\":16,\"sftp_hash\":\"$6$a:b\"}", "the device account's password hash is not a crypt hash"},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		CHECK(parse(t[i][0], &c) != 0);
		CHECK_STR(err, t[i][1]);
	}
	CHECK(parse("{\"size_cap_mib\":16,\"sftp_keys\":[\"command=x " KEY "\"]}", &c) != 0);
	CHECK(parse("{\"size_cap_mib\":16", &c) != 0);
	REQUIRE(parse("{\"size_cap_mib\":16,\"new\":1}", &c) == 0);
	recoverycfg_free(&c);
	CHECK(recoverycfg_check_password("1234567", 7, err, sizeof err) != 0);
	CHECK_STR(err, "the password is 8 to 128 characters");
	CHECK(recoverycfg_check_password("\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9", 8, err, sizeof err) != 0);
	CHECK(recoverycfg_check_password("12345678", 8, err, sizeof err) == 0);
}
