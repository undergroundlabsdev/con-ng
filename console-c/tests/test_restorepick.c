/* SPDX-License-Identifier: GPL-2.0-only */
/* What a restore takes of the systems and the USB consoles: the contract's table, for each choice. */
#include "restorepick.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "safefile.h"
#include "t.h"
#include "unitid.h"
#include "usbdef.h"
#include "usbmid.h"
#include "users.h"

static char state[1100], tmp[1100];

static void put(const char *dir, const char *name, const char *text)
{
	char p[1300], err[300];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	REQUIRE(safefile_write(p, text, strlen(text), 0600, 0, err, sizeof err) == 0);
}

static const char *get(const char *dir, const char *name)
{
	static char *text;
	char p[1300], err[300];
	size_t n;
	snprintf(p, sizeof p, "%s/%s", dir, name);
	free(text);
	text = NULL;
	if (safefile_read(p, 1 << 20, &text, &n, err, sizeof err) != 0)
		text = NULL;
	return text != NULL ? text : "none";
}

static void gone(const char *dir, const char *name)
{
	char p[1300];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	unlink(p);
}

#define USER(name, uid, systems) "{\"name\":\"" name "\",\"hash\":\"x\",\"role\":\"user\",\"uid\":" uid ",\"ports\":[1],\"systems\":{" systems "}}"
#define SYS(n, name, host) "{\"n\":" #n ",\"name\":\"" name "\",\"host\":\"" host "\",\"tcp_port\":22,\"username\":\"x\"}"
#define SYSTEMS(list) "{\"systems\":[" list "]}"
#define R(user, uid, level) "{\"user\":\"" user "\",\"uid\":" uid ",\"level\":\"" level "\"}"
#define USB(n, serial, path, by, rights) "{\"n\":" #n ",\"what\":\"x\",\"id\":{\"vendor\":\"0403\",\"product\":\"6001\",\"serial\":\"" serial \
	"\",\"path\":\"" path "\",\"iface\":\"00\"},\"by\":\"" by "\",\"rights\":[" rights "],\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}"
/* (eve is another there, zoe is not there) */
#define GONE "Users who are not in the backup are gone, and their access rights with them: 2|"
#define BY_ADDRESS "Taken for the same device by address alone, as a host key is not known: NET-A|"
#define PORTS(list) "{\"ports\":[" list "]}"

static const char unit_users[] = "{\"users\":[" USER("bob", "2001", "\"101\":\"use\",\"102\":\"use\",\"103\":\"use\"") ","
				 USER("eve", "2002", "\"101\":\"use\"") "," USER("zoe", "2003", "\"101\":\"use\"") "]}";
static const char its_users[] = "{\"users\":[" USER("amy", "2010", "\"104\":\"use\"") ","
				USER("bob", "2001", "\"101\":\"manage\",\"102\":\"manage\",\"104\":\"manage\",\"300\":\"use\"") ","
				USER("eve", "2009", "\"101\":\"watch\"") "]}";
/* the name does not count, the address and TCP port do */
static const char unit_systems[] = SYSTEMS(SYS(101, "a", "192.0.2.1") "," SYS(102, "b", "192.0.2.2") "," SYS(103, "c", "192.0.2.3"));
static const char its_systems[] = SYSTEMS(SYS(101, "z", "192.0.2.1") "," SYS(102, "b", "192.0.2.9") "," SYS(104, "d", "192.0.2.4"));
/* by serial number: another socket is the same; by socket: another socket is not; and 204 is known another way */
static const char unit_usb[] = PORTS(USB(201, "FT0007A1", "1-1", "serial", R("bob", "2001", "use") "," R("eve", "2002", "use") "," R("zoe", "2003", "use")) ","
				     USB(202, "", "1-2", "socket", R("bob", "2001", "use")) ","
				     USB(203, "FT0007C3", "1-3", "serial", R("bob", "2001", "use")) ","
				     USB(204, "FT0007D4", "1-4", "socket", R("bob", "2001", "use")));
static const char its_usb[] = PORTS(USB(201, "FT0007A1", "1-9", "serial", R("bob", "2001", "manage") "," R("eve", "2009", "watch") "," R("max", "2004", "use")) ","
				    USB(202, "", "1-7", "socket", R("bob", "2001", "manage")) ","
				    USB(204, "FT0007D4", "1-4", "serial", R("bob", "2001", "manage")) ","
				    USB(205, "FT0007E5", "1-5", "serial", R("amy", "2010", "use")));

static void up(void)
{
	snprintf(state, sizeof state, "%s/state", t_tmpdir());
	snprintf(tmp, sizeof tmp, "%s/tmp", t_tmpdir());
	REQUIRE(mkdir(state, 0700) == 0 && mkdir(tmp, 0700) == 0);
}

static void files(void)
{
	put(state, "users.json", unit_users);
	put(state, "systems.json", unit_systems);
	put(state, "usb-consoles.json", unit_usb);
	put(tmp, "users.json", its_users);
	put(tmp, "systems.json", its_systems);
	put(tmp, "usb-consoles.json", its_usb);
	gone(tmp, PICK_USERS_FIRST);
}

/* "bob 101 use 102 use, eve -" */
static const char *systems_in(const char *dir, const char *name)
{
	static char out[600];
	char p[1300], err[300];
	struct store st;
	int n;
	size_t k = 0;
	out[0] = '\0';
	snprintf(p, sizeof p, "%s/%s", dir, name);
	if (!CHECK(access(p, F_OK) == 0 && store_open(&st, p, NULL, err, sizeof err) == 0))
		return "?";
	const struct user *u = store_users(&st, &n);
	for (int i = 0; i < n; i++) {
		k += (size_t)snprintf(out + k, sizeof out - k, "%s%s", i > 0 ? ", " : "", u[i].name);
		for (int s = 0; s < u[i].nsystems; s++)
			k += (size_t)snprintf(out + k, sizeof out - k, " %s %s", u[i].systems[s].key, u[i].systems[s].value);
	}
	store_close(&st);
	return out;
}

/* "201 1-1 bob/2001 use" */
static const char *usb_in_dir(const char *dir)
{
	static char out[900];
	char err[300];
	struct usbdef *d;
	int n;
	size_t k = 0;
	out[0] = '\0';
	if (!CHECK(usbdefs_load(dir, &d, &n, err, sizeof err) == 0)) {
		fprintf(stderr, "  %s\n", err);
		return "?";
	}
	for (int i = 0; i < n; i++) {
		k += (size_t)snprintf(out + k, sizeof out - k, "%s%d %s", i > 0 ? ", " : "", d[i].n, d[i].id.path);
		for (int r = 0; r < d[i].nrights; r++)
			k += (size_t)snprintf(out + k, sizeof out - k, " %s/%u %s", d[i].rights[r].user, d[i].rights[r].uid,
					      level_name(d[i].rights[r].level));
	}
	usbdefs_free(d, n);
	return out;
}

static void add_note(void *arg, const char *text)
{
	strcat((char *)arg, text);
	strcat((char *)arg, "|");
}

static const char *notes(const struct picked *p)
{
	static char out[2000];
	out[0] = '\0';
	CHECK_INT(picked_notes(p, add_note, out), 0);
	return out;
}

#define LEFT_S "3 defined systems"
#define LEFT_SR "the access rights to defined systems"
#define LEFT_U "4 USB consoles"
#define LEFT_UR "the access rights to USB consoles"

TEST(the_table)
{
	static const struct {
		unsigned chosen;
		const char *users, *first, *usb, *notes;
		unsigned sys_held, usb_held;
	} c[] = {
		{0, "amy, bob 101 use 102 use 103 use 300 use, eve", NULL,
		 "201 1-1 bob/2001 use, 202 1-2 bob/2001 use, 203 1-3 bob/2001 use, 204 1-4 bob/2001 use",
		 "Not restored: " LEFT_S ", " LEFT_SR "|Not restored: " LEFT_U ", " LEFT_UR "|", 0, 0},
		{PICK_SYS, "amy 104 use, bob 101 manage 102 manage 104 manage 300 use, eve 101 watch",
		 "amy, bob 101 manage 300 use, eve 101 watch", NULL, "Not restored: " LEFT_U ", " LEFT_UR "|", 0xe, 0},
		{PICK_SYS_SETTINGS, "amy, bob 101 use 300 use, eve", "amy, bob 101 use 300 use, eve", NULL,
		 "Not restored: " LEFT_SR "|Nobody but administrators has a right now to: NET-B, NET-D|" BY_ADDRESS "Not restored: " LEFT_U ", " LEFT_UR "|", 0xe, 0},
		{PICK_SYS_RIGHTS, "amy, bob 101 manage 102 use 103 use 300 use, eve 101 watch", NULL, NULL,
		 "Not restored: " LEFT_S
		 "|Access rights not restored, as another device is at the number now: NET-B, NET-D|" BY_ADDRESS "Not restored: " LEFT_U ", " LEFT_UR "|", 0, 0},
		{PICK_USB, NULL, NULL, "201 1-9 bob/2001 manage eve/2009 watch, 202 1-7 bob/2001 manage, 204 1-4 bob/2001 manage, 205 1-5 amy/2010 use",
		 "Not restored: " LEFT_S ", " LEFT_SR "|", 0, 0x1e},
		{PICK_USB_SETTINGS, NULL, NULL, "201 1-9 bob/2001 use, 202 1-7, 204 1-4, 205 1-5",
		 "Not restored: " LEFT_S ", " LEFT_SR "|Not restored: " LEFT_UR "|Nobody but administrators has a right now to: USB-2, USB-4, USB-5|", 0, 0x1e},
		{PICK_USB_RIGHTS, NULL, NULL, "201 1-1 bob/2001 manage eve/2009 watch, 202 1-2 bob/2001 use, 203 1-3 bob/2001 use, 204 1-4 bob/2001 use",
		 "Not restored: " LEFT_S ", " LEFT_SR "|Not restored: " LEFT_U
		 "|Access rights not restored, as another device is at the number now: USB-2, USB-4, USB-5|", 0, 0},
		{PICK_SYS | PICK_USB, NULL, NULL, NULL, "", 0xe, 0x1e},
	};
	up();
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct picked p;
		char err[600] = "";
		int before = t_failed;
		files();
		CHECK_INT(restorepick(state, tmp, c[i].chosen, PICK_OURS, false, &p, err, sizeof err), 0);
		CHECK_STR(err, "");
		CHECK(p.users && p.usb);
		CHECK(p.defs == ((c[i].chosen & PICK_SYS_SETTINGS) != 0) && !p.keys);
		if (c[i].users != NULL)
			CHECK_STR(systems_in(tmp, "users.json"), c[i].users);
		CHECK(p.users_first == (p.sys_held != 0));
		if (c[i].first != NULL)
			CHECK_STR(systems_in(tmp, PICK_USERS_FIRST), c[i].first);
		if (c[i].usb != NULL)
			CHECK_STR(usb_in_dir(tmp), c[i].usb);
		const char *said = notes(&p);
		if (CHECK(strncmp(said, GONE, strlen(GONE)) == 0))
			CHECK_STR(said + strlen(GONE), c[i].notes);
		CHECK_INT(p.sys_held, c[i].sys_held);
		CHECK_INT(p.usb_held, c[i].usb_held);
		CHECK_STR(get(state, "users.json"), unit_users);
		CHECK_STR(get(state, "usb-consoles.json"), unit_usb);
		picked_free(&p);
		if (t_failed != before)
			fprintf(stderr, "  choice %#x\n", c[i].chosen);
	}
}

/* How far a mothership may go on the systems (Go's TestSystemsChosen): the unit has watch, the backup manage. */
TEST(the_mothership_s_right)
{
#define MSHIP(v) "{\n  \"systems\": \"" v "\"\n}\n"
#define MSHIP_NOTE "The mothership's right to the systems was not restored: it is for all of them, and not all are the same|"
	static const struct {
		unsigned chosen;
		bool same, its;      /* the systems, as the unit's; the backup's file is the backup's own */
		const char *value;   /* NULL: the unit's stays */
		bool skipped;
	} c[] = {
		{0, true, false, NULL, false},		     {PICK_SYS_SETTINGS, true, false, NULL, false},
		{PICK_SYS_RIGHTS, true, true, MSHIP("manage"), false}, {PICK_SYS, true, true, MSHIP("manage"), false},
		{0, false, false, NULL, false},		     {PICK_SYS_SETTINGS, false, false, MSHIP("none"), false},
		{PICK_SYS_RIGHTS, false, false, NULL, true}, {PICK_SYS, false, true, MSHIP("manage"), false},
		{PICK_USB, false, false, NULL, false},
	};
	char err[600];
	up();
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct picked p;
		files();
		if (c[i].same)
			put(tmp, "systems.json", unit_systems);
		put(state, "mothership-systems.json", MSHIP("watch"));
		put(tmp, "mothership-systems.json", MSHIP("manage"));
		REQUIRE(restorepick(state, tmp, c[i].chosen, PICK_OURS, false, &p, err, sizeof err) == 0);
		CHECK_INT(p.mship, c[i].value != NULL);
		CHECK_INT(p.mship_its, c[i].its);
		if (c[i].value != NULL)
			CHECK_STR(get(tmp, "mothership-systems.json"), c[i].value);
		CHECK_INT(strstr(notes(&p), MSHIP_NOTE) != NULL, c[i].skipped);
		picked_free(&p);
		/* a copy that takes the unit's place has the file as it is to be */
		files();
		if (c[i].same)
			put(tmp, "systems.json", unit_systems);
		put(tmp, "mothership-systems.json", MSHIP("manage"));
		put(tmp, "mothership-restart.json", "{\"restart\":true,\"for\":\"x\"}");
		put(tmp, "mothership-usb.json", "{\"usb\":true,\"for\":\"x\"}");
		put(tmp, "mothership-users.json", "{\"level\":\"administrators\"}");
		put(tmp, "pushed-users.box", "x");
		REQUIRE(restorepick_copy(state, tmp, c[i].chosen, true, false, &p, err, sizeof err) == 0);
		CHECK_STR(get(tmp, "mothership-systems.json"), c[i].value != NULL ? c[i].value : MSHIP("watch"));
		CHECK_STR(get(tmp, "mothership-restart.json"), "none");
		CHECK_STR(get(tmp, "mothership-usb.json"), "none");
		CHECK_STR(get(tmp, "mothership-users.json"), "none");
		CHECK_STR(get(tmp, "pushed-users.box"), "none");
		picked_free(&p);
	}
	/* a backup without the file has it at none */
	struct picked p;
	files();
	gone(tmp, "mothership-systems.json");
	REQUIRE(restorepick(state, tmp, PICK_SYS, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK(p.mship && !p.mship_its);
	CHECK_STR(get(tmp, "mothership-systems.json"), MSHIP("none"));
	picked_free(&p);
}

/* The systems' notes, then the USB consoles'. */
TEST(notes_by_kind)
{
	struct picked p;
	char err[600];
	up();
	files();
	put(tmp, "systems.json", "{");
	put(tmp, "usb-consoles.json", PORTS(USB(201, "FT0007A1", "1-9", "serial", "")));
	REQUIRE(restorepick(state, tmp, 0, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK_STR(notes(&p), GONE "Not restored: the defined systems (their file is damaged), the access rights to defined systems|"
			     "Not restored: 1 USB console|");
	picked_free(&p);
	put(tmp, "users.json", its_users);
	put(tmp, "systems.json", SYSTEMS(SYS(101, "z", "192.0.2.1")));
	put(tmp, "usb-consoles.json", "{");
	REQUIRE(restorepick(state, tmp, PICK_SYS_RIGHTS, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK_STR(notes(&p), GONE "Not restored: 1 defined system|"
			     "Access rights not restored, as another device is at the number now: NET-B, NET-D|" BY_ADDRESS
			     "Not restored: the USB consoles (their file is damaged)|");
	picked_free(&p);
	/* a backup without either changes nothing there */
	gone(tmp, "systems.json");
	gone(tmp, "usb-consoles.json");
	REQUIRE(restorepick(state, tmp, PICK_SYS | PICK_USB, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK_STR(notes(&p), GONE "The backup has no defined systems: nothing was changed there|"
			     "The backup has no USB consoles: nothing was changed there|");
	CHECK(!p.defs && p.sys_held == 0 && p.usb_held == 0);
	CHECK_STR(systems_in(tmp, "users.json"), "amy, bob 101 use 102 use 103 use 300 use, eve");
	CHECK(p.usb);
	CHECK_STR(usb_in_dir(tmp), "201 1-1 bob/2001 use, 202 1-2 bob/2001 use, 203 1-3 bob/2001 use, 204 1-4 bob/2001 use");
	picked_free(&p);
	/* one with empty lists: the unit has none then */
	put(tmp, "users.json", its_users);
	put(tmp, "systems.json", SYSTEMS(""));
	put(tmp, "usb-consoles.json", PORTS(""));
	REQUIRE(restorepick(state, tmp, PICK_SYS | PICK_USB, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK_STR(notes(&p), GONE);
	CHECK(p.defs && p.sys_held == 7 && p.usb_held == 0xf);
	CHECK_STR(systems_in(tmp, "users.json"), "amy, bob 300 use, eve");
	CHECK_STR(usb_in_dir(tmp), "");
	picked_free(&p);
}

/* Another accepted host key: another device. Accepted on one side only, or on none: the address counts alone. */
TEST(host_keys)
{
#define KEYED(key) "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":22,\"username\":\"x\"" key "}"
#define KEY_A ",\"host_key\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\""
#define KEY_B ",\"host_key\":\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC\""
	static const struct {
		const char *unit, *its;
		bool same;
	} cases[] = {
		{SYSTEMS(KEYED(KEY_A)), SYSTEMS(KEYED(KEY_A)), true}, {SYSTEMS(KEYED("")), SYSTEMS(KEYED(KEY_B)), true},
		{SYSTEMS(KEYED(KEY_A)), SYSTEMS(KEYED("")), true},    {SYSTEMS(KEYED(KEY_A)), SYSTEMS(KEYED(KEY_B)), false},
	};
	char err[300];
	up();
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct picked p = {0};
		files();
		put(state, "systems.json", cases[i].unit);
		put(tmp, "systems.json", cases[i].its);
		REQUIRE(restorepick(state, tmp, PICK_SYS_RIGHTS, PICK_OURS, false, &p, err, sizeof err) == 0);
		CHECK((strstr(systems_in(tmp, "users.json"), "bob 101 manage") != NULL) == cases[i].same);
		CHECK((strstr(notes(&p), BY_ADDRESS) != NULL) == (i == 1 || i == 2));
		CHECK((strstr(notes(&p), "Access rights not restored, as another device is at the number now: NET-A") != NULL) != cases[i].same);
		picked_free(&p);
		/* the log of another device is set aside */
		files();
		put(state, "systems.json", cases[i].unit);
		put(tmp, "systems.json", cases[i].its);
		REQUIRE(restorepick(state, tmp, PICK_SYS_SETTINGS, PICK_OURS, false, &p, err, sizeof err) == 0);
		CHECK_INT((p.sys_held & 1u) == 0, cases[i].same);
		picked_free(&p);
	}
}

/* SSH at the same address and TCP port is another system than Telnet there, however either is written. */
TEST(protocols)
{
#define BY_SSH "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":23,\"username\":\"x\"}"
#define BY_TELNET "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":23,\"username\":\"telnet(no-login)\",\"protocol\":\"telnet\"}"
#define X48(x) X6(X8(x))
#define X8(x) x x x x x x x x
#define X6(x) x x x x x x
#define CERT(sha) ",\"cert\":{\"sha384\":\"" sha "\",\"tls\":\"1.0\",\"at\":\"2026-12-24\"}"
#define BY_WEB(cert) "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":23,\"username\":\"web-oldtls(no-login)\",\"ssh_off\":true,\"ssh_port\":3099,\"protocol\":\"web-oldtls\"" cert "}"
#define BY_NO_CERT(protocol, user, domain) "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":23,\"username\":\"\",\"protocol\":\"" protocol "\",\"screen\":{\"user\":\"" user "\",\"domain\":\"" domain "\"}}"
#define BY_SCREEN(protocol, user, domain, cert) "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":23,\"username\":\"\",\"protocol\":\"" protocol "\",\"cert\":{\"sha384\":\"" cert "\",\"tls\":\"1.3\",\"at\":\"2026-12-25\"},\"screen\":{\"user\":\"" user "\",\"domain\":\"" domain "\",\"sec\":\"x509-vnc\",\"tls\":\"new\"}}"
#define HEX24 "0123456789abcdef01234567"
#define CERT_A HEX24 HEX24 HEX24 HEX24
#define CERT_B HEX24 HEX24 HEX24 "76543210fedcba9876543210"
#define BY_MARK "{\"n\":101,\"name\":\"a\",\"host\":\"192.0.2.1\",\"tcp_port\":23,\"username\":\"telnet(no-login)\"}"
	static const struct {
		const char *unit, *its;
		bool same;
	} cases[] = {{SYSTEMS(BY_TELNET), SYSTEMS(BY_TELNET), true}, {SYSTEMS(BY_TELNET), SYSTEMS(BY_MARK), true},
		     {SYSTEMS(BY_SSH), SYSTEMS(BY_TELNET), false}, {SYSTEMS(BY_TELNET), SYSTEMS(BY_SSH), false},
		     /* reached through a port: another accepted certificate is another device */
		     {SYSTEMS(BY_WEB(CERT(X48("ab")))), SYSTEMS(BY_WEB(CERT(X48("ab")))), true},
		     {SYSTEMS(BY_WEB(CERT(X48("ab")))), SYSTEMS(BY_WEB("")), true},
		     {SYSTEMS(BY_WEB(CERT(X48("ab")))), SYSTEMS(BY_WEB(CERT(X48("cd")))), false},
		     {SYSTEMS(BY_SSH), SYSTEMS(BY_WEB("")), false},
		     /* a screen: its certificate and its login at the device count too */
		     {SYSTEMS(BY_SCREEN("vnc", "op", "", CERT_A)), SYSTEMS(BY_SCREEN("vnc", "op", "", CERT_A)), true},
		     {SYSTEMS(BY_SCREEN("vnc", "op", "", CERT_A)), SYSTEMS(BY_SCREEN("vnc", "op", "", CERT_B)), false},
		     {SYSTEMS(BY_SCREEN("vnc", "op", "", CERT_A)), SYSTEMS(BY_NO_CERT("vnc", "op", "")), true},
		     {SYSTEMS(BY_SCREEN("vnc", "op", "", CERT_A)), SYSTEMS(BY_SCREEN("vnc", "op2", "", CERT_A)), false},
		     {SYSTEMS(BY_NO_CERT("rdp", "op", "d")), SYSTEMS(BY_NO_CERT("rdp", "op", "d")), true},
		     {SYSTEMS(BY_NO_CERT("rdp", "op", "d")), SYSTEMS(BY_NO_CERT("rdp", "op", "e")), false},
		     {SYSTEMS(BY_NO_CERT("rdp", "op", "")), SYSTEMS(BY_NO_CERT("vnc", "op", "")), false}};
	char err[300];
	up();
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct picked p = {0};
		files();
		put(state, "systems.json", cases[i].unit);
		put(tmp, "systems.json", cases[i].its);
		REQUIRE(restorepick(state, tmp, PICK_SYS_RIGHTS, PICK_OURS, false, &p, err, sizeof err) == 0);
		CHECK((strstr(systems_in(tmp, "users.json"), "bob 101 manage") != NULL) == cases[i].same);
		picked_free(&p);
	}
}

/* A backup of another unit, or of none that is known: a socket's name says nothing, a serial number does. */
TEST(from_elsewhere)
{
	static const char here[] = PORTS(USB(201, "FT0007A1", "1-1", "serial", R("bob", "2001", "use")) "," USB(202, "", "1-2", "socket", R("bob", "2001", "use")));
	static const char its[] = PORTS(USB(201, "FT0007A1", "1-1", "serial", R("bob", "2001", "manage")) "," USB(202, "", "1-2", "socket", R("bob", "2001", "manage")));
#define SOCKETS "Access rights not restored, as these are told by their socket alone and the backup is not known to be from this unit: USB-2|"
	static const struct {
		unsigned chosen;
		enum pick_from from;
		const char *usb, *whole, *kind;
		unsigned held;
	} c[] = {
		{PICK_USB_RIGHTS, PICK_OURS, "201 1-1 bob/2001 manage, 202 1-2 bob/2001 manage", "", "Not restored: 2 USB consoles|", 0},
		{PICK_USB_RIGHTS, PICK_ANOTHER, "201 1-1 bob/2001 manage, 202 1-2 bob/2001 use",
		 "This backup is from another unit, or from before a factory reset of this one: check the users and their access rights|",
		 "Not restored: 2 USB consoles|" SOCKETS, 0},
		{PICK_USB, PICK_UNTOLD, "201 1-1 bob/2001 manage, 202 1-2",
		 "It cannot be told which unit this backup is from: check the users and their access rights|", SOCKETS, 2},
		{PICK_USB_SETTINGS, PICK_UNTOLD, "201 1-1 bob/2001 use, 202 1-2",
		 "It cannot be told which unit this backup is from: check the users and their access rights|",
		 "Not restored: the access rights to USB consoles|Nobody but administrators has a right now to: USB-2|", 2},
	};
	up();
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct picked p;
		char err[600], want[900];
		files();
		put(state, "usb-consoles.json", here);
		put(tmp, "usb-consoles.json", its);
		gone(tmp, "systems.json");
		put(tmp, "users.json", "{\"users\":[" USER("bob", "2001", "") "]}");
		REQUIRE(restorepick(state, tmp, c[i].chosen, c[i].from, false, &p, err, sizeof err) == 0);
		CHECK_STR(usb_in_dir(tmp), c[i].usb);
		snprintf(want, sizeof want, "%s%s%s", c[i].whole, GONE, c[i].kind);
		CHECK_STR(notes(&p), want);
		CHECK_INT(p.usb_held, c[i].held);
		picked_free(&p);
	}
}

/* What is missing or cannot be read, on either side. */
TEST(missing_files)
{
	struct picked p;
	char err[600];
	up();
	/* a backup without users: the systems' rights are then as not chosen, and the unit's users keep those that fit */
	files();
	gone(tmp, "users.json");
	REQUIRE(restorepick(state, tmp, PICK_SYS, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK(p.users && p.users_first);
	CHECK_STR(systems_in(tmp, "users.json"), "bob 101 use, eve 101 use, zoe 101 use");
	CHECK_STR(notes(&p), "The backup has no users: no access rights to defined systems were restored|"
			     "Nobody but administrators has a right now to: NET-B, NET-D|" BY_ADDRESS
			     "Not restored: 4 USB consoles, the access rights to USB consoles|");
	picked_free(&p);
	files();
	gone(tmp, "users.json");
	REQUIRE(restorepick(state, tmp, 0, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK(!p.users && !p.users_first && !p.usb && access(tmp, F_OK) == 0);
	CHECK_STR(get(tmp, "users.json"), "none");
	picked_free(&p);
	/* the unit's users cannot be read: no right of theirs stays on a system; on a USB console the restored ones decide */
	files();
	put(state, "users.json", "{");
	REQUIRE(restorepick(state, tmp, 0, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK_STR(systems_in(tmp, "users.json"), "amy, bob 300 use, eve");
	CHECK_STR(usb_in_dir(tmp), "201 1-1 bob/2001 use, 202 1-2 bob/2001 use, 203 1-3 bob/2001 use, 204 1-4 bob/2001 use");
	picked_free(&p);
	/* the unit's systems and USB consoles cannot be read: no number is the same */
	files();
	put(state, "systems.json", "{");
	put(state, "usb-consoles.json", "{");
	REQUIRE(restorepick(state, tmp, PICK_SYS_SETTINGS | PICK_USB_SETTINGS, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK_STR(systems_in(tmp, "users.json"), "amy, bob 300 use, eve");
	CHECK_STR(usb_in_dir(tmp), "201 1-9, 202 1-7, 204 1-4, 205 1-5");
	CHECK(p.sys_held == 0xb && p.usb_held == 0x1b);
	picked_free(&p);
	/* and are left as they are if nothing is chosen */
	files();
	put(state, "usb-consoles.json", "{");
	REQUIRE(restorepick(state, tmp, 0, PICK_OURS, false, &p, err, sizeof err) == 0);
	CHECK(!p.usb);
	picked_free(&p);
}

/* A backup restored, or a copy taken, the USB consoles chosen or not: the ids mothership knows stay (Go's
 * TestRestoreKeepsUSBIDs). */
TEST(usb_ids_stay)
{
#define WAS "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define USB_ID(id, serial) "{\"n\":201,\"mid\":\"" id "\",\"what\":\"x\",\"id\":{\"vendor\":\"0403\",\"product\":\"6001\",\"serial\":\"" serial \
	"\",\"path\":\"1-1\",\"iface\":\"00\"},\"by\":\"serial\",\"rights\":[],\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}"
#define ITS "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	static const struct {
		const char *serial, *id, *want;
		unsigned pick;
	} c[] = {
		{"AAAA1", ITS, WAS, PICK_USB_SETTINGS}, {"AAAA1", "", WAS, PICK_USB_SETTINGS}, {"XXXX1", ITS, ITS, PICK_USB_SETTINGS},
		{"XXXX1", "", "", PICK_USB_SETTINGS},	{"AAAA1", ITS, WAS, PICK_USB_RIGHTS}};
	char err[600] = "", unit[UNITID_LEN], text[700];
	up();
	REQUIRE(unitid_ensure(state, err, sizeof err) == 0 && unitid_read(state, unit));
	for (size_t i = 0; i < 2 * sizeof c / sizeof c[0]; i++) {
		const size_t k = i / 2;
		struct picked p;
		struct usbdef *d;
		struct buf b = {0};
		int n;
		files();
		put(state, "usb-consoles.json", PORTS(USB_ID(WAS, "AAAA1")));
		snprintf(text, sizeof text, PORTS(USB_ID("%s", "%s")), c[k].id, c[k].serial);
		put(tmp, "usb-consoles.json", text);
		REQUIRE(usbdefs_load(state, &d, &n, err, sizeof err) == 0 && n == 1);
		usbmids_encode(&b, unit, d, n);
		CHECK_INT(usbmids_write(state, &b, err, sizeof err), 0);
		buf_free(&b);
		usbdefs_free(d, n);
		REQUIRE((i % 2 == 0 ? restorepick(state, tmp, c[k].pick, PICK_OURS, false, &p, err, sizeof err)
				    : restorepick_copy(state, tmp, c[k].pick, true, false, &p, err, sizeof err)) == 0);
		/* a backup's file is put in place only if it says anything new */
		REQUIRE(usbdefs_load(p.usb || i % 2 != 0 ? tmp : state, &d, &n, err, sizeof err) == 0 && n == 1);
		if (!CHECK_STR(d[0].mid, c[k].want))
			fprintf(stderr, "     row %zu, %s\n", k, i % 2 == 0 ? "a backup" : "a copy");
		usbdefs_free(d, n);
		picked_free(&p);
	}
}

/* A copy that takes the unit's place (con-usb settings-to-flash NUMBER). */
TEST(a_copy)
{
	struct picked p;
	char err[600];
	up();
	files();
	put(state, "system-keys.json", "{\"keys\":[]}");
	put(tmp, "system-keys.json", "{\"keys\":null}");
	put(state, "usb-logs-held.json", "{\"held\":[209]}\n");
	put(tmp, "usb-logs-held.json", "{\"held\":[210]}\n");
	put(tmp, "system-logs-held.json", "{\"held\":[110]}\n");
	put(state, "unit-id", "a");
	put(tmp, "unit-id", "b");
	REQUIRE(restorepick_copy(state, tmp, 0, true, false, &p, err, sizeof err) == 0);
	CHECK_STR(get(tmp, "unit-id"), "a"); /* the unit stays the one it is */
	CHECK_STR(get(tmp, "systems.json"), unit_systems);
	CHECK_STR(get(tmp, "system-keys.json"), "{\"keys\":[]}");
	CHECK_STR(get(tmp, "usb-logs-held.json"), "{\"held\":[209]}\n");
	CHECK_STR(get(tmp, "system-logs-held.json"), "none");
	CHECK_STR(get(tmp, PICK_USERS_FIRST), "none");
	CHECK_STR(systems_in(tmp, "users.json"), "amy, bob 101 use 102 use 103 use 300 use, eve");
	CHECK(strstr(usb_in_dir(tmp), "201 1-1 bob/2001 use, 202") != NULL);
	picked_free(&p);
	files();
	REQUIRE(restorepick_copy(state, tmp, PICK_SYS | PICK_USB, false, false, &p, err, sizeof err) == 0);
	CHECK_STR(get(tmp, "systems.json"), its_systems);
	CHECK_STR(get(tmp, "usb-logs-held.json"), "{\"held\":[202,203,204,205,209]}\n");
	CHECK_STR(get(tmp, "system-logs-held.json"), "{\"held\":[102,103,104]}\n");
	CHECK_STR(get(tmp, PICK_USERS_FIRST), "none");
	picked_free(&p);
	/* the saved passwords and keys go with the systems that they are for */
	for (int k = 0; k < 6; k++) {
		static const struct {
			unsigned chosen;
			bool same, its, unit;
			const char *want;
		} c[] = {{0, true, true, true, "unit"}, {PICK_SYS_SETTINGS, true, true, true, "its"},
			 {PICK_SYS_RIGHTS, true, true, true, "unit"}, {PICK_SYS, true, false, true, "unit"},
			 {PICK_SYS, false, true, true, "unit"}, {0, true, true, false, "none"}};
		files();
		gone(state, "systems-secrets.json");
		gone(tmp, "systems-secrets.json");
		if (c[k].unit)
			put(state, "systems-secrets.json", "unit");
		if (c[k].its)
			put(tmp, "systems-secrets.json", "its");
		REQUIRE(restorepick_copy(state, tmp, c[k].chosen, c[k].same, false, &p, err, sizeof err) == 0);
		CHECK_STR(get(tmp, "systems-secrets.json"), c[k].want);
		picked_free(&p);
	}
	/* (and a key store with them: another's public halves would be without their private ones) */
	files();
	put(state, "system-keys.json", "{\"keys\":[]}");
	gone(tmp, "system-keys.json");
	put(tmp, "systems-secrets.json", "its");
	REQUIRE(restorepick_copy(state, tmp, PICK_SYS, true, false, &p, err, sizeof err) == 0);
	CHECK_STR(get(tmp, "system-keys.json"), "none");
	picked_free(&p);
	gone(state, "systems-secrets.json");
	/* none of the unit's that can be read: this unit's copy gives its own, another's nothing */
	for (int same = 0; same < 2; same++) {
		files();
		put(state, "systems.json", "{");
		gone(state, "usb-consoles.json");
		REQUIRE(restorepick_copy(state, tmp, 0, same, false, &p, err, sizeof err) == 0);
		CHECK_STR(get(tmp, "systems.json"), same ? its_systems : "{");
		CHECK_STR(usb_in_dir(tmp), same ? "201 1-9 bob/2001 manage eve/2009 watch, 202 1-7 bob/2001 manage, 204 1-4 bob/2001 manage, 205 1-5 amy/2010 use" : "");
		picked_free(&p);
	}
	/* chosen, and damaged there */
	files();
	put(tmp, "usb-consoles.json", "{");
	CHECK_INT(restorepick_copy(state, tmp, PICK_USB_RIGHTS, true, false, &p, err, sizeof err), -1);
	CHECK_STR(err, "the copy's USB consoles cannot be read");
	picked_free(&p);
}

