/* SPDX-License-Identifier: GPL-2.0-only */
/* usbdef: the USB consoles' file, the adapters in a made-up sysfs, and which port is which, as
 * console/internal/usbport's usbport_test.go. */
#include "t.h"

#include "safefile.h"
#include "sysdef.h"
#include "tusb.h"
#include "usbdef.h"

static char sys[4096];

static const char *tree(void)
{
	static int k;
	snprintf(sys, sizeof sys, "%s/sys%d", t_tmpdir(), k++);
	tusb_tree(sys);
	return sys;
}

TEST(scan)
{
	const char *s = tree();
	tusb_num = 0;
	tusb_plug(s, "ttyACM0", cisco);
	tusb_plug(s, "ttyUSB10", ftdi);
	struct tusb four = {"1-2", "00", "0403", "6011", "FT4X", NULL, "ftdi_sio"};
	tusb_plug(s, "ttyUSB2", four);
	four.iface = "01";
	tusb_plug(s, "ttyUSB3", four);
	tusb_plug(s, "ttyUSB4", (struct tusb){"1-3", NULL, "1234", "5678", NULL, NULL, "option"});
	tusb_plug(s, "ttyUSB5", (struct tusb){"1-4", NULL, "XYZ", "5678", NULL, NULL, "cp210x"});
	struct usbadapter *a;
	int ignored, n = usb_scan(s, NULL, 0, &a, &ignored);
	struct buf b = {0};
	for (int i = 0; i < n; i++)
		buf_addf(&b, "%s %s %s %d|", a[i].node, a[i].key, a[i].what, a[i].cable);
	CHECK_STR(buf_str(&b), "ttyACM0 1-1.2:00@1 Cisco console 0|ttyUSB2 1-2:00@3 FTDI cable 1|"
			       "ttyUSB3 1-2:01@3 FTDI cable, interface 1 1|ttyUSB10 1-1.4:00@2 FTDI cable 1|");
	CHECK_INT(ignored, 0);
	buf_free(&b);
	/* one that is there still is not asked its texts again */
	tusb_put_dev(s, "1-1.2", "serial", "OTHER1");
	struct usbadapter *again;
	CHECK_INT(usb_scan(s, a, n, &again, &ignored), 4);
	CHECK_STR(again[0].id.serial, "ABC123");
	CHECK_STR(again[0].what, "Cisco console");
	free(again);
	CHECK_INT(usb_scan(s, NULL, 0, &again, &ignored), 4);
	CHECK_STR(again[0].id.serial, "OTHER1");
	/* a serial number that cannot be read is not "none": no adapter for this look */
	if (geteuid() != 0) {
		struct usbadapter *less;
		char p[4300];
		snprintf(p, sizeof p, "%s/devices/pci/usb1/1-1.2/serial", s);
		REQUIRE(chmod(p, 0) == 0);
		CHECK_INT(usb_scan(s, NULL, 0, &less, &ignored), 3);
		CHECK_STR(less[0].node, "ttyUSB2");
		free(less);
		REQUIRE(chmod(p, 0600) == 0);
	}
	CHECK(usb_still(s, "ttyACM0", again[0].key) && !usb_still(s, "ttyACM0", again[1].key) &&
	      !usb_still(s, "ttyACM9", again[0].key));
	free(again);
	free(a);
	CHECK_INT(usb_any(s), 1);
	for (int i = 0; i < 40; i++) {
		char node[16], path[16];
		snprintf(node, sizeof node, "ttyUSB%d", 100 + i);
		snprintf(path, sizeof path, "2-%d", i + 1);
		tusb_plug(s, node, (struct tusb){path, NULL, "0403", "6001", NULL, NULL, "ftdi_sio"});
	}
	CHECK_INT(usb_scan(s, NULL, 0, &a, &ignored), 30); /* 32 looked at, 2 of them no adapters */
	CHECK_INT(ignored, 14);
	free(a);
	CHECK_INT(usb_scan("/nonexistent", NULL, 0, &a, &ignored), 0);
	CHECK(a == NULL);
	s = tree();
	CHECK_INT(usb_any(s), 0);
	CHECK(usb_node("ttyUSB0") && usb_node("ttyACM999") && !usb_node("ttyUSB") && !usb_node("ttyUSB1000") &&
	      !usb_node("ttyS0") && !usb_node("ttyUSB1a"));
}

/* What an adapter says of itself is a stranger's text. */
TEST(hostile_texts)
{
	const char *s = tree();
	char nasty[400] = "\x1b]0;x\a\"\\<script>  a\n2026 admin - user\xe2\x80\xae \xc3\xa9 ", nines[66];
	for (int i = 0; i < 50; i++)
		strcat(nasty, "long ");
	memset(nines, '9', 65);
	nines[65] = '\0';
	tusb_plug(s, "ttyACM0", (struct tusb){"1-1", NULL, "aaaa", "bbbb", "a b\"\x1b", nasty, "cdc_acm"});
	tusb_plug(s, "ttyACM1", (struct tusb){"1-2", NULL, "aaaa", "bbbb", nines, "\x01\x02", "cdc_acm"});
	tusb_plug(s, "ttyACM2", (struct tusb){"1-3", NULL, "aaaa", "bbbb", "q\"x\\y", NULL, "cdc_acm"});
	tusb_plug(s, "ttyACM3", (struct tusb){"../1-5", NULL, "aaaa", "bbbb", NULL, NULL, "cdc_acm"});
	struct usbadapter *a;
	int ignored;
	REQUIRE(usb_scan(s, NULL, 0, &a, &ignored) == 3);
	CHECK_STR(a[0].what, "]0;x<script> a2026 admin - user long lon");
	CHECK_STR(a[0].id.serial, "");
	CHECK_STR(a[1].what, "USB serial");
	CHECK_STR(a[1].id.serial, "");
	CHECK_STR(a[2].id.serial, "");
	free(a);
}

TEST(good_serial)
{
	static const char *const poor[] = {"", "1", "ABC", "0001", "0000", "00000009", "AAAAAA", "12345678",
					   "0123456789abcdef", "ab cd"},
				 *const good[] = {"0010", "ABC123", "A50285BI", "00A1", "0012"};
	for (size_t i = 0; i < sizeof poor / sizeof poor[0]; i++)
		if (!CHECK(!usb_good_serial(poor[i])))
			fprintf(stderr, "%s taken\n", poor[i]);
	for (size_t i = 0; i < sizeof good / sizeof good[0]; i++)
		if (!CHECK(usb_good_serial(good[i])))
			fprintf(stderr, "%s refused\n", good[i]);
}

static struct usbadapter found(struct tusb d)
{
	struct usbadapter a = {.node = "ttyUSB0", .what = "x"};
	snprintf(a.id.vendor, sizeof a.id.vendor, "%s", d.vendor);
	snprintf(a.id.product, sizeof a.id.product, "%s", d.product);
	snprintf(a.id.serial, sizeof a.id.serial, "%s", d.serial != NULL ? d.serial : "");
	snprintf(a.id.path, sizeof a.id.path, "%s", d.path);
	snprintf(a.id.iface, sizeof a.id.iface, "%s", d.iface);
	return a;
}

static struct usbdef def(int n, struct tusb d, bool by_serial)
{
	struct usbdef o = {.n = n, .what = "x", .id = found(d).id, .by_serial = by_serial};
	portcfg_default(&o.cfg);
	return o;
}

static struct tusb at(struct tusb d, const char *path)
{
	d.path = path;
	return d;
}

TEST(match)
{
	struct tusb other = cisco;
	other.serial = "XYZ789";
	struct {
		struct tusb as[2];
		int nas;
		struct tusb def;
		bool by;
		int ports[2];
		bool after, as_by, shared, moved;
	} c[] = {
		{{at(cisco, "2-3")}, 1, cisco, true, {201}, true, true, false, true},
		{{other}, 1, cisco, true, {0}, true, true, false, false},
		{{ftdi}, 1, ftdi, false, {201}, false, false, false, false},
		{{at(ftdi, "1-9")}, 1, ftdi, false, {0}, false, false, false, false},
		/* a twin comes: the one in the known socket keeps the port */
		{{at(cisco, "1-9"), cisco}, 2, cisco, true, {0, 201}, false, false, true, false},
		{{at(cisco, "1-8"), at(cisco, "1-9")}, 2, cisco, true, {0, 0}, false, false, true, false},
		{{other}, 1, cisco, false, {0}, false, true, false, false},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		struct usbadapter as[2] = {found(c[i].as[0])};
		if (c[i].nas > 1)
			as[1] = found(c[i].as[1]);
		struct usbdef d = def(201, c[i].def, c[i].by);
		bool moved;
		unsigned shared = usb_match(as, c[i].nas, &d, 1, &moved);
		if (!CHECK(as[0].n == c[i].ports[0] && (c[i].nas < 2 || as[1].n == c[i].ports[1]) &&
			   d.by_serial == c[i].after && as[0].by_serial == c[i].as_by && shared == (unsigned)c[i].shared &&
			   moved == c[i].moved))
			fprintf(stderr, "case %zu: %d %d by %d/%d shared %u moved %d\n", i, as[0].n, as[1].n, d.by_serial,
				as[0].by_serial, shared, moved);
	}
	struct usbdef d;
	struct usbadapter a;
	/* one set up while a port by socket has its serial number is by socket too */
	a = found(at(cisco, "1-7"));
	a.by_serial = true;
	d = def(201, cisco, false);
	CHECK(!usb_known_by_serial(&a, &d, 1, 0));
	CHECK(usb_known_by_serial(&a, &d, 1, 201));
	d.by_serial = true;
	strcpy(d.id.iface, "01");
	CHECK(usb_known_by_serial(&a, &d, 1, 0));
}

static bool taken(struct usbdef x, struct usbdef y, char *err, size_t errlen)
{
	struct usbdef two[2] = {x, y}, *got;
	struct buf b = {0};
	int n;
	usbdefs_encode(&b, two, 2);
	bool ok = usbdefs_parse(b.p, b.len, &got, &n, err, errlen) == 0;
	if (ok)
		usbdefs_free(got, n);
	buf_free(&b);
	return ok;
}

TEST(file)
{
	struct usbdef *v;
	int n;
	char err[600], path[4200];
	CHECK(usbdefs_load(t_tmpdir(), &v, &n, err, sizeof err) == 0 && v == NULL && n == 0);
	struct usbdef a = def(202, ftdi, false), b = def(201, cisco, true), x;
	strcpy(a.cfg.name, "sw-1");
	a.cable = a.syslog = true;
	a.cfg.alerts[0] = strdup("%SYS-2-");
	a.cfg.nalerts = 1;
	struct usbdef two[2] = {a, b};
	struct buf t = {0}, t2 = {0};
	usbdefs_encode(&t, two, 2);
	snprintf(path, sizeof path, "%s/%s", t_tmpdir(), USB_FILE);
	REQUIRE(safefile_write(path, t.p, t.len, 0600, 0, err, sizeof err) == 0);
	REQUIRE(usbdefs_load(t_tmpdir(), &v, &n, err, sizeof err) == 0 && n == 2);
	CHECK(v[0].n == 201 && v[0].by_serial && v[1].cable && v[1].syslog && v[1].cfg.nalerts == 1);
	CHECK_STR(v[1].cfg.name, "sw-1");
	CHECK_STR(v[1].cfg.alerts[0], "%SYS-2-");
	CHECK_STR(usbdef_label(&v[1]), "sw-1");
	CHECK_STR(usbdef_label(&v[0]), "x");
	usbdefs_encode(&t2, v, 1);
	CHECK_STR(buf_str(&t2), "{\n  \"ports\": [\n    {\n      \"n\": 201,\n      \"what\": \"x\",\n      \"id\": {\n"
		"        \"vendor\": \"05a6\",\n        \"product\": \"0009\",\n        \"serial\": \"ABC123\",\n"
		"        \"path\": \"1-1.2\",\n        \"iface\": \"00\"\n      },\n      \"by\": \"serial\",\n      \"line\": {\n"
		"        \"baud\": 9600,\n        \"data_bits\": 8,\n        \"parity\": \"N\",\n        \"stop_bits\": 1,\n"
		"        \"rtscts\": false\n      }\n    }\n  ]\n}\n");
	usbdefs_free(v, n);
	buf_free(&t);
	buf_free(&t2);
	usbdefs_encode(&t, NULL, 0);
	CHECK_STR(buf_str(&t), "{\n  \"ports\": []\n}\n");
	buf_free(&t);
	chmod(path, 0644);
	CHECK(usbdefs_load(t_tmpdir(), &v, &n, err, sizeof err) != 0);
	CHECK(taken(a, b, err, sizeof err));
#define BAD(change, want)                                         \
	do {                                                      \
		struct usbdef y = b;                              \
		x = a;                                            \
		change;                                           \
		CHECK(!taken(x, y, err, sizeof err));             \
		CHECK_STR(err, want);                             \
	} while (0)
	BAD(x.n = 217, "there is no USB console 217: they are 201 to 216");
	BAD(x.n = 101, "there is no USB console 101: they are 201 to 216");
	BAD(x.n = 201, "USB-1 is there twice");
	BAD(strcpy(y.cfg.name, "sw-1"), "USB-2 and USB-1 are both named \"sw-1\"");
	BAD(x.cfg.ssh_port = 3201, "SSH to USB-2 and USB-1 would both be on TCP port 3201");
	BAD(x.what[0] = '\0', "USB-2: its kind \"\"");
	BAD(strcpy(x.what, "a\"b"), "USB-2: its kind \"a\\\"b\"");
	BAD(strcpy(y.id.serial, "0001"), "USB-1: known by the serial number \"0001\", which others may have");
	BAD(strcpy(x.id.path, "../1-1"), "USB-2: socket \"../1-1\"");
	BAD((x.id = y.id, x.by_serial = true), "USB-2 and USB-1 would be one adapter");
	BAD((x.id = y.id, strcpy(x.id.path, "1-7")), "USB-2 and USB-1 would be one adapter");
	BAD(x.cfg.line.baud = 7, "USB-2: speed 7 is not one the ports have");
	portcfg_free(&a.cfg, 1);
	static const struct {
		const char *text, *want;
	} bad[] = {
		{"{\"ports\":[{\"n\":201}]}", "USB-1: speed 0 is not one the ports have"},
		{"{\"ports\":[{\"n\":201,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}]}", "USB-1: known by \"\""},
		{"{\"ports\":3}", "json: cannot unmarshal number 3 into Go struct field fileJSON.ports of type []usbport.Def"},
		{"[]", "json: cannot unmarshal array into Go value of type usbport.fileJSON"},
		{"{", "unexpected end of JSON input"},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		CHECK(usbdefs_parse(bad[i].text, strlen(bad[i].text), &v, &n, err, sizeof err) != 0);
		CHECK_STR(err, bad[i].want);
	}
	char *big = calloc(1, USB_FILE_MAX + 1);
	CHECK(usbdefs_parse(big, USB_FILE_MAX + 1, &v, &n, err, sizeof err) != 0);
	free(big);
}

static struct user person(const char *name, unsigned uid)
{
	struct user u = {.uid = uid};
	snprintf(u.name, sizeof u.name, "%s", name);
	return u;
}

/* The rights: in the file between "by" and the settings, by name; one counts for the name with that
 * uid only. */
TEST(rights)
{
	struct usbdef d = def(201, cisco, true), *v;
	struct buf t = {0}, t2 = {0};
	char err[600], path[4200];
	int n;
	CHECK_INT(usbdef_give(&d, "zoe", 2005, LEVEL_MANAGE), 0);
	CHECK_INT(usbdef_give(&d, "bob", 2003, LEVEL_WATCH), 0);
	CHECK_INT(usbdef_give(&d, "bob", 2003, LEVEL_USE), 0);
	CHECK_INT(usbdef_give(&d, "max", 2004, LEVEL_USE), 0);
	CHECK_INT(usbdef_give(&d, "max", 2004, LEVEL_NONE), 0);
	CHECK_INT(usbdef_give(&d, "eve", 2004, LEVEL_NONE), 0);
	CHECK(usbdef_level(&d, "bob", 2003) == LEVEL_USE && usbdef_level(&d, "bob", 2004) == LEVEL_NONE &&
	      usbdef_level(&d, "bo", 2003) == LEVEL_NONE && usbdef_level(&d, "zoe", 2005) == LEVEL_MANAGE);
	usbdefs_encode(&t, &d, 1);
	CHECK(strstr(buf_str(&t), "      \"by\": \"serial\",\n      \"rights\": [\n        {\n          \"user\": \"bob\",\n"
				  "          \"uid\": 2003,\n          \"level\": \"use\"\n        },\n        {\n"
				  "          \"user\": \"zoe\",\n          \"uid\": 2005,\n          \"level\": \"manage\"\n"
				  "        }\n      ],\n      \"line\": {\n") != NULL);
	REQUIRE(usbdefs_parse(t.p, t.len, &v, &n, err, sizeof err) == 0 && n == 1);
	usbdefs_encode(&t2, v, n);
	CHECK_STR(buf_str(&t2), buf_str(&t));
	/* who is gone, or somebody else by now */
	struct user now[2] = {person("bob", 2003), person("zoe", 2009)}, then[1] = {person("zoe", 2005)};
	CHECK(!usbdefs_keep(v, n, (struct user[]){now[0], then[0]}, 2, NULL, 0, false));
	CHECK(usbdefs_keep(v, n, now, 2, NULL, 0, false));
	CHECK(v[0].nrights == 1 && strcmp(v[0].rights[0].user, "bob") == 0);
	CHECK(usbdefs_keep(v, n, now, 2, then, 1, true)); /* in both, or gone */
	CHECK(v[0].nrights == 0 && v[0].rights == NULL);
	usbdefs_free(v, n);
	/* the file, with nobody there; one that cannot be used is left alone */
	snprintf(path, sizeof path, "%s/%s", t_tmpdir(), USB_FILE);
	REQUIRE(safefile_write(path, t.p, t.len, 0600, 0, err, sizeof err) == 0);
	CHECK_INT(usbdefs_keep_in(t_tmpdir(), now, 2, NULL, 0, false, err, sizeof err), 0);
	REQUIRE(usbdefs_load(t_tmpdir(), &v, &n, err, sizeof err) == 0 && n == 1);
	CHECK(v[0].nrights == 1 && usbdef_level(&v[0], "bob", 2003) == LEVEL_USE);
	usbdefs_free(v, n);
	CHECK_INT(usbdefs_keep_in(t_tmpdir(), NULL, 0, NULL, 0, false, err, sizeof err), 0);
	REQUIRE(usbdefs_load(t_tmpdir(), &v, &n, err, sizeof err) == 0 && n == 1);
	CHECK(v[0].nrights == 0);
	usbdefs_free(v, n);
	REQUIRE(safefile_write(path, "{", 1, 0600, 0, err, sizeof err) == 0);
	CHECK_INT(usbdefs_keep_in(t_tmpdir(), NULL, 0, NULL, 0, false, err, sizeof err), 0);
	usbdef_free(&d);
	buf_free(&t);
	buf_free(&t2);
#define ONE(rights) "{\"ports\":[{\"n\":201,\"what\":\"x\",\"id\":{\"vendor\":\"05a6\",\"product\":\"0009\",\"path\":\"1-1\",\"iface\":\"00\"},"  \
	"\"by\":\"socket\",\"rights\":" rights ",\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}]}"
	static const struct {
		const char *text, *want; /* NULL: taken */
	} c[] = {
		{ONE("null"), NULL},
		{ONE("[]"), NULL},
		{ONE("[{\"user\":\"b\",\"uid\":2001,\"level\":\"use\"},{\"user\":\"a\",\"uid\":2002,\"level\":\"watch\"}]"), NULL},
		{ONE("[{\"user\":\"root\",\"uid\":0,\"level\":\"use\"}]"), "USB-1: a right of user \"root\" with uid 0"},
		{ONE("[{\"user\":\"B\",\"uid\":2001,\"level\":\"use\"}]"), "USB-1: a right of user \"B\" with uid 2001"},
		{ONE("[{\"user\":\"b\",\"uid\":2001,\"level\":\"none\"}]"), "USB-1: b's right "},
		{ONE("[{\"user\":\"b\\u0000x\",\"uid\":2001,\"level\":\"use\"}]"), "USB-1: a right of user \"b\\x00x\" with uid 2001"},
		{ONE("[null]"), "USB-1: a right of user \"\" with uid 0"},
		{ONE("[{\"user\":\"b\",\"uid\":2001,\"level\":\"use\"},{\"user\":\"b\",\"uid\":2002,\"level\":\"use\"}]"), "USB-1: b has two rights on it"},
		{ONE("3"), "json: cannot unmarshal number"},
		{ONE("[{\"user\":3}]"), "json: cannot unmarshal number"},
	};
	for (size_t i = 0; i < sizeof c / sizeof c[0]; i++) {
		int rc = usbdefs_parse(c[i].text, strlen(c[i].text), &v, &n, err, sizeof err);
		if (!CHECK(c[i].want == NULL ? rc == 0 : rc != 0 && strncmp(err, c[i].want, strlen(c[i].want)) == 0))
			fprintf(stderr, "  %s: %s\n", c[i].text, rc == 0 ? "taken" : err);
		if (rc == 0) {
			CHECK(v[0].nrights < 2 || strcmp(v[0].rights[0].user, "a") == 0);
			usbdefs_free(v, n);
		}
	}
}

TEST(clash)
{
	struct usbdef sock = def(201, ftdi, false);
	struct usbdef d = def(201, cisco, true);
	char err[200];
	CHECK(usbdefs_ssh_clash(&d, 1, 3, 3201, err, sizeof err) != 0);
	CHECK_STR(err, "SSH to port 3 and USB-1 would both be on TCP port 3201");
	CHECK(usbdefs_ssh_clash(&d, 1, 101, 3201, err, sizeof err) != 0);
	CHECK_STR(err, "SSH to USB-1 and NET-A would both be on TCP port 3201");
	CHECK(usbdefs_ssh_clash(&d, 1, 3, 0, err, sizeof err) == 0);
	CHECK(usbdefs_ssh_clash(&d, 1, 3, 3003, err, sizeof err) == 0);
	CHECK(usbdefs_ssh_clash(&d, 1, 201, 3201, err, sizeof err) == 0);
	char say[USB_DESCRIBE];
	CHECK_STR(usb_describe("Cisco console", &d.id, say),
		  "\"Cisco console\" (05a6:0009, serial number \"ABC123\", socket 1-1.2)");
	CHECK_STR(usb_describe("x", &sock.id, say), "\"x\" (0403:6001, no serial number, socket 1-1.4)");
}

/* The listeners: serial before USB before system; the later one has none. */
TEST(listeners)
{
	struct portcfg cfgs[2];
	struct usbdef u[2] = {def(201, cisco, true), def(202, ftdi, false)};
	char conf[4200], gate[4200], err[300], *text, *said = NULL;
	size_t len, slen;
	portcfg_default(&cfgs[0]);
	portcfg_default(&cfgs[1]);
	cfgs[1].ssh_port = 3202;
	struct sysdef sys_[1];
	sysdef_init(&sys_[0]);
	sys_[0].n = 101;
	sys_[0].ssh_port = 3201;
	snprintf(conf, sizeof conf, "%s/inetd.conf", t_tmpdir());
	snprintf(gate, sizeof gate, "%s/ssh-ports", t_tmpdir());
	FILE *msg = open_memstream(&said, &slen);
	REQUIRE(write_listeners_all(conf, gate, cfgs, 2, u, 2, sys_, 1, msg, err, sizeof err) == 0);
	fclose(msg);
	CHECK_STR(said, "listeners: SSH to port 2 and USB-2 would both be on TCP port 3202: the serial port keeps it; USB-2 has no SSH listener\n"
			"listeners: SSH to USB-1 and NET-A would both be on TCP port 3201: USB-1 keeps it; NET-A has no SSH listener\n");
	free(said);
	REQUIRE(safefile_read(gate, 0, &text, &len, err, sizeof err) == 0);
	CHECK_STR(text, "0BB9\n0C82\n0C81\n");
	free(text);
	REQUIRE(safefile_read(conf, 0, &text, &len, err, sizeof err) == 0);
	CHECK(strstr(text, "3201\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 201\n") != NULL);
	free(text);
	sysdef_free(&sys_[0]);
}
