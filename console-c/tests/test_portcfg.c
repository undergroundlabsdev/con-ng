/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portcfg: the cases of console/internal/portcfg/portcfg_test.go and of TestListeners in
 * console/cmd/con-consoled, with the Go code's own results in tests/fixtures/ports (made by
 * the Go code, GOARCH=386; see the files' headers):
 *   load.txt         ports.json files and a port count, and what Load made of each: its
 *                    error, or each port's SSHAt and the file Save writes back (the ports
 *                    beyond the count kept)
 *   special.txt      files Load refuses before reading them (mode, link, not plain)
 *   go-written.json  16 ports set through the Go code
 *   shorts.txt       port.Settings.String()
 *   listeners-NAME.* a ports.json, and the inetd.conf and ssh-ports that con-consoled
 *                    listeners made of it
 * Generator: tools/opengear/fixture-gen/ports (its README says how to run it again).
 */
#include "t.h"

#define TFIX_DIR "ports"
#include "tfix.h"

#include "portcfg.h"
#include "systems.h"

static void defaults(struct portcfg *c, int n)
{
	for (int i = 0; i < n; i++)
		portcfg_default(&c[i]);
}

static int is_default(const struct portcfg *c)
{
	return c->name[0] == '\0' && !c->off && c->line.baud == 9600 && c->line.data_bits == 8 &&
	       c->line.parity == 'N' && c->line.stop_bits == 1 && !c->line.rtscts && !c->ssh_off &&
	       c->ssh_port == 0 && !c->log_off && c->idle_min == 0 && c->device[0] == '\0' &&
	       c->nalerts == 0;
}

/* ---- the Go code's results ---- */

/* Every case of load.txt: the same error, the file untouched and out unchanged; or the same
 * SSH ports and the same file saved back. */
TEST(load_cases_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "ports.json");
	size_t flen;
	char *f = slurp(fixture("load.txt"), &flen);
	REQUIRE(f != NULL);
	size_t cap = flen + 1;
	char *in = malloc(cap), *want = malloc(cap), *werr = malloc(cap + 4096);
	char err[8192];
	int cases = 0, failed = 0, count = -1, got = -1;
	long inlen = -1;
	struct portcfg cfgs[PORTCFG_MAX_PORTS];
	char *save;
	for (char *line = strtok_r(f, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (line[0] == '#')
			continue;
		if (strncmp(line, "in ", 3) == 0) {
			inlen = unquote(line + 3, in, cap);
			REQUIRE(inlen >= 0);
			continue;
		}
		if (strncmp(line, "count ", 6) == 0) {
			count = atoi(line + 6);
			continue;
		}
		if (strncmp(line, "err ", 4) == 0) {
			cases++;
			put(p, in, (size_t)inlen, 0600);
			with_path(line + 4, p, werr, cap + 4096);
			defaults(cfgs, PORTCFG_MAX_PORTS);
			err[0] = '\0';
			int rc = portcfg_load(p, count, cfgs, err, sizeof err);
			if (rc >= 0) {
				portcfg_free(cfgs, rc);
				fprintf(stderr, "  case %d accepted: %.300s\n  want: %s\n", cases, in, werr);
				failed++;
				continue;
			}
			if (strcmp(err, werr) != 0) {
				fprintf(stderr, "  case %d: %.300s\n  got  %s\n  want %s\n", cases, in,
					err, werr);
				failed++;
			}
			for (int i = 0; i < PORTCFG_MAX_PORTS; i++)
				if (!is_default(&cfgs[i])) {
					fprintf(stderr, "  case %d: a refused file changed port %d\n", cases,
						i + 1);
					failed++;
					break;
				}
			size_t n;
			char *after = slurp(p, &n);
			if (!after || n != (size_t)inlen || memcmp(after, in, n) != 0) {
				fprintf(stderr, "  case %d: loading changed the file\n", cases);
				failed++;
			}
			free(after);
			continue;
		}
		if (strcmp(line, "ok") == 0) {
			cases++;
			put(p, in, (size_t)inlen, 0600);
			err[0] = '\0';
			got = portcfg_load(p, count, cfgs, err, sizeof err);
			if (got < 0) {
				fprintf(stderr, "  case %d refused: %s\n  %.300s\n", cases, err, in);
				failed++;
			}
			continue;
		}
		if (strncmp(line, "ssh", 3) == 0 && got >= 0) {
			int i = 0;
			for (char *w = line + 3; *w == ' ';) {
				char *end;
				long tcp = strtol(w + 1, &end, 10);
				if (i >= got || ssh_at(&cfgs[i], i + 1) != tcp) {
					fprintf(stderr, "  case %d: %.300s\n  port %d: SSH at %d, want %ld (%d ports)\n",
						cases, in, i + 1, i < got ? ssh_at(&cfgs[i], i + 1) : -1,
						tcp, got);
					failed++;
					break;
				}
				i++;
				w = end;
			}
			if (i != got && i < got) {
				fprintf(stderr, "  case %d: %d ports, want %d\n", cases, got, i);
				failed++;
			}
			continue;
		}
		if (strncmp(line, "out ", 4) == 0 && got >= 0) {
			long wlen = unquote(line + 4, want, cap);
			REQUIRE(wlen >= 0);
			unlink(p);
			if (portcfg_save(p, cfgs, got, err, sizeof err) != 0) {
				fprintf(stderr, "  case %d: save: %s\n", cases, err);
				failed++;
			} else if (!same_bytes(p, want, (size_t)wlen, "the Go code's")) {
				fprintf(stderr, "  case %d: %.300s\n", cases, in);
				failed++;
			}
			portcfg_free(cfgs, got);
			got = -1;
		}
	}
	CHECK(cases > 200);
	CHECK_INT(failed, 0);
	free(f);
	free(in);
	free(want);
	free(werr);
}

/* Files refused before they are read: others may read them, a link, not a plain file. */
TEST(special_files_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "ports.json");
	char *f = slurp(fixture("special.txt"), NULL);
	REQUIRE(f != NULL);
	int cases = 0;
	char *save;
	for (char *line = strtok_r(f, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (line[0] == '#')
			continue;
		char *tab = strchr(line, '\t');
		REQUIRE(tab != NULL);
		*tab = '\0';
		const char *what = line;
		char want[4096], err[4096];
		with_path(tab + 1, p, want, sizeof want);
		struct stat st;
		if (lstat(p, &st) == 0) {
			if (S_ISDIR(st.st_mode))
				rmdir(p);
			else
				unlink(p);
		}
		if (strncmp(what, "mode ", 5) == 0) {
			put(p, "{}", 2, 0600);
			chmod(p, (mode_t)strtol(what + 5, NULL, 8));
		} else if (strcmp(what, "symlink") == 0) {
			put(path_in(d, "other.json"), "{}", 2, 0600);
			CHECK(symlink(path_in(d, "other.json"), p) == 0);
		} else if (strcmp(what, "directory 0700") == 0) {
			CHECK(mkdir(p, 0700) == 0);
		} else if (strcmp(what, "fifo 0600") == 0) {
			CHECK(mkfifo(p, 0600) == 0);
		} else {
			CHECK(!"a case this test does not know");
			continue;
		}
		cases++;
		struct portcfg cfgs[PORTCFG_MAX_PORTS];
		err[0] = '\0';
		int rc = portcfg_load(p, 4, cfgs, err, sizeof err);
		CHECK_INT(rc, -1);
		if (rc >= 0)
			portcfg_free(cfgs, rc);
		if (!CHECK_STR(err, want))
			fprintf(stderr, "  case %s\n", what);
	}
	CHECK_INT(cases, 6);
	free(f);
}

/* A file the Go service wrote comes back byte for byte, mode 0600, no temporary file left;
 * read with fewer ports, the others are kept. */
TEST(go_written_round_trip)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "ports.json");
	copy_fixture("go-written.json", p);
	struct portcfg c[PORTCFG_MAX_PORTS];
	char err[1024];
	REQUIRE(portcfg_load(p, 16, c, err, sizeof err) == 16);
	CHECK_STR(c[0].name, "rtr-a");
	CHECK_INT(c[0].line.baud, 115200);
	CHECK(c[1].off && c[1].line.data_bits == 7 && c[1].line.parity == 'E' &&
	      c[1].line.stop_bits == 2 && c[1].line.rtscts);
	CHECK_STR(c[1].name, "sw-core.lab_2");
	CHECK_INT(c[2].ssh_port, 2222);
	CHECK_INT(ssh_at(&c[2], 3), 2222);
	CHECK_STR(c[2].device, "cisco-ios");
	REQUIRE(c[2].nalerts == 3);
	CHECK_STR(c[2].alerts[0], "Kernel panic - not syncing");
	CHECK_STR(c[2].alerts[1], "<a>&b \xe2\x80\xa8\xe2\x80\xa9 \" \\ / \xc3\xa9 \xf0\x9f\x98\x80");
	CHECK_STR(c[2].alerts[2], "%SYS-2-");
	CHECK(is_default(&c[3]));
	CHECK(c[4].ssh_off && c[4].log_off && c[4].line.baud == 300 && c[4].line.parity == 'O');
	CHECK_INT(ssh_at(&c[4], 5), 0);
	CHECK_INT(c[6].idle_min, 1440);
	CHECK_STR(c[6].device, "linux");
	CHECK_INT(ssh_at(&c[9], 10), 3016);
	CHECK_INT(c[15].nalerts, 0);
	unlink(p);
	CHECK_INT(portcfg_save(p, c, 16, err, sizeof err), 0);
	portcfg_free(c, 16);
	CHECK(same_as_fixture(p, "go-written.json"));
	struct stat st;
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK_INT(nfiles(d), 1);

	REQUIRE(portcfg_load(p, 8, c, err, sizeof err) == 16);
	CHECK_STR(c[0].name, "rtr-a");
	CHECK_INT(c[15].ssh_port, 3010);
	CHECK_INT(portcfg_save(p, c, 16, err, sizeof err), 0);
	portcfg_free(c, 16);
	CHECK(same_as_fixture(p, "go-written.json"));
}

TEST(line_short_as_go)
{
	char *f = slurp(fixture("shorts.txt"), NULL);
	REQUIRE(f != NULL);
	int cases = 0;
	char *save;
	for (char *line = strtok_r(f, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (line[0] == '#')
			continue;
		struct line l;
		char parity, rts[8], out[32];
		REQUIRE(sscanf(line, "%d %d %c %d %7s", &l.baud, &l.data_bits, &parity, &l.stop_bits,
			       rts) == 5);
		l.parity = parity;
		l.rtscts = strcmp(rts, "true") == 0;
		line_short(&l, out);
		CHECK_STR(out, strchr(line, '\t') + 1);
		cases++;
	}
	CHECK_INT(cases, 6);
	free(f);
}

/* The plan's case: ports 1-3, port 2's SSH off, port 3 on TCP 4000; and others. */
TEST(listeners_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	static const struct {
		const char *name;
		int nports;
	} cases[] = {{"three", 3}, {"all48", 48}, {"none", 2}, {"default16", 16}};
	for (size_t k = 0; k < sizeof cases / sizeof cases[0]; k++) {
		char name[128], conf[4096], gate[4096], err[1024];
		const char *p = path_in(d, "ports.json");
		unlink(p);
		snprintf(name, sizeof name, "listeners-%s.json", cases[k].name);
		size_t n;
		char *json = slurp(fixture(name), &n);
		if (json)
			put(p, json, n, 0600);
		free(json);
		struct portcfg c[PORTCFG_MAX_PORTS];
		int got = portcfg_load(p, cases[k].nports, c, err, sizeof err);
		REQUIRE(got == cases[k].nports);
		snprintf(conf, sizeof conf, "%s/inetd.conf", d);
		snprintf(gate, sizeof gate, "%s/ssh-ports", d);
		CHECK_INT(write_listeners(conf, gate, c, got, err, sizeof err), 0);
		portcfg_free(c, got);
		snprintf(name, sizeof name, "listeners-%s.inetd.conf", cases[k].name);
		CHECK(same_as_fixture(conf, name));
		snprintf(name, sizeof name, "listeners-%s.ssh-ports", cases[k].name);
		CHECK(same_as_fixture(gate, name));
		struct stat st;
		/* 0644 whatever the umask (the tests run with 077). */
		CHECK(stat(conf, &st) == 0 && (st.st_mode & 0777) == 0644);
		CHECK(stat(gate, &st) == 0 && (st.st_mode & 0777) == 0644);
		CHECK_INT(nfiles(d), 2 + (access(p, F_OK) == 0));
	}
}

/* ---- the Go tests' cases, and this port's own ---- */

/* TestLoadMissingGivesDefaults */
TEST(missing_file_gives_defaults)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct portcfg c[PORTCFG_MAX_PORTS];
	char err[512];
	CHECK_INT(portcfg_load(path_in(d, "ports.json"), 16, c, err, sizeof err), 16);
	for (int i = 0; i < 16; i++) {
		CHECK(is_default(&c[i]));
		CHECK_INT(ssh_at(&c[i], i + 1), 3001 + i);
	}
	CHECK_INT(portcfg_load(path_in(d, "ports.json"), 0, c, err, sizeof err), 0);
	CHECK_INT(portcfg_load(path_in(d, "ports.json"), PORTCFG_MAX_PORTS, c, err, sizeof err),
		  PORTCFG_MAX_PORTS);
	CHECK(is_default(&c[47]));
	CHECK_INT(nfiles(d), 0);
	struct portcfg one;
	portcfg_default(&one);
	CHECK(is_default(&one));
	CHECK(memcmp(&line_default, &(struct line){9600, 8, 'N', 1, false}, sizeof line_default) == 0);
}

/* The validation texts of contracts §3, each verbatim. */
TEST(validate_texts)
{
	char err[512];
	struct line l = line_default;
	CHECK_INT(line_validate(&l, err, sizeof err), 0);
	static const int bauds[] = {300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400};
	for (size_t i = 0; i < sizeof bauds / sizeof bauds[0]; i++) {
		l.baud = bauds[i];
		CHECK_INT(line_validate(&l, err, sizeof err), 0);
	}
	l.baud = 9601;
	CHECK_INT(line_validate(&l, err, sizeof err), -1);
	CHECK_STR(err, "speed 9601 is not one the ports have");
	l = line_default;
	l.data_bits = 6;
	CHECK_INT(line_validate(&l, err, sizeof err), -1);
	CHECK_STR(err, "data bits must be 7 or 8");
	l = line_default;
	l.parity = 'n';
	CHECK_INT(line_validate(&l, err, sizeof err), -1);
	CHECK_STR(err, "parity must be N, E or O");
	l = line_default;
	l.stop_bits = 3;
	CHECK_INT(line_validate(&l, err, sizeof err), -1);
	CHECK_STR(err, "stop bits must be 1 or 2");
	l.baud = 1;
	CHECK_INT(line_validate(&l, err, sizeof err), -1);
	CHECK_STR(err, "speed 1 is not one the ports have");
	CHECK_INT(line_validate(&l, NULL, 0), -1);

	struct portcfg c;
	portcfg_default(&c);
	CHECK_INT(portcfg_validate(&c, err, sizeof err), 0);
	static const char *const good[] = {"", "rtr-a.lab_1", "A", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"};
	for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
		snprintf(c.name, sizeof c.name, "%s", good[i]);
		CHECK_INT(portcfg_validate(&c, err, sizeof err), 0);
	}
	snprintf(c.name, sizeof c.name, "a b");
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "the name \"a b\": at most 32 letters, digits, '.', '-' and '_'");
	snprintf(c.name, sizeof c.name, "x\"y\xc3\xa9");
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "the name \"x\\\"y\xc3\xa9\": at most 32 letters, digits, '.', '-' and '_'");
	portcfg_default(&c);
	c.ssh_port = 22;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "TCP port 22 is the unit's own SSH");
	c.ssh_port = 443;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "TCP port 443 is the web UI");
	c.ssh_port = 65536;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "TCP port 65536: a TCP port is 1 to 65535");
	c.ssh_port = -1;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "TCP port -1: a TCP port is 1 to 65535");
	c.ssh_port = 65535;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), 0);
	c.idle_min = 1441;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "idle time 1441 minutes: 0 (never) to 1440");
	c.idle_min = 1440;
	snprintf(c.device, sizeof c.device, "toaster");
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "unknown device type \"toaster\"");
	snprintf(c.device, sizeof c.device, "juniper");
	CHECK_INT(portcfg_validate(&c, err, sizeof err), 0);
	char t[PORTCFG_MAX_ALERTS + 1][8];
	for (int i = 0; i < PORTCFG_MAX_ALERTS; i++) {
		snprintf(t[i], sizeof t[i], "t%d", i);
		c.alerts[i] = t[i];
	}
	c.nalerts = PORTCFG_MAX_ALERTS;
	CHECK_INT(portcfg_validate(&c, err, sizeof err), 0);
	c.alerts[3] = "a\x1b[";
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "a text to alert on holds a control character: \"a\\x1b[\"");
	c.alerts[3] = "";
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "a text to alert on is 1 to 64 characters: \"\"");
	c.nalerts = 0;
	c.line.parity = 'X';
	CHECK_INT(portcfg_validate(&c, err, sizeof err), -1);
	CHECK_STR(err, "parity must be N, E or O");
}

/* TestDuplicateNamesRefused, TestSSHAt */
TEST(unique_and_ssh_at)
{
	char err[512];
	struct portcfg c[3];
	defaults(c, 3);
	CHECK_INT(portcfg_check_unique(c, 3, err, sizeof err), 0);
	snprintf(c[0].name, sizeof c[0].name, "sw");
	snprintf(c[2].name, sizeof c[2].name, "sw");
	CHECK_INT(portcfg_check_unique(c, 3, err, sizeof err), -1);
	CHECK_STR(err, "ports 1 and 3 are both named \"sw\"");
	snprintf(c[2].name, sizeof c[2].name, "SW");
	CHECK_INT(portcfg_check_unique(c, 3, err, sizeof err), 0);
	c[0].ssh_port = 3002;
	CHECK_INT(portcfg_check_unique(c, 3, err, sizeof err), -1);
	CHECK_STR(err, "SSH to ports 1 and 2 would both be on TCP port 3002");
	c[1].ssh_off = true;
	CHECK_INT(portcfg_check_unique(c, 3, err, sizeof err), 0);
	c[2].ssh_port = 3002;
	CHECK_INT(portcfg_check_unique(c, 3, err, sizeof err), -1);
	CHECK_STR(err, "SSH to ports 1 and 3 would both be on TCP port 3002");

	struct portcfg one;
	portcfg_default(&one);
	CHECK_INT(ssh_at(&one, 5), 3005);
	one.ssh_port = 2222;
	CHECK_INT(ssh_at(&one, 5), 2222);
	one.ssh_off = true;
	CHECK_INT(ssh_at(&one, 5), 0);
}

/* Ruling R11: ports.json is read up to 1 MiB; a bigger file is refused with safefile's text. */
TEST(read_cap)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "ports.json");
	size_t n = PORTCFG_READ_MAX;
	char *big = malloc(n + 1);
	REQUIRE(big != NULL);
	memset(big, ' ', n + 1);
	memcpy(big, "{\"ports\":[]}", 12);
	put(p, big, n, 0600);
	struct portcfg c[PORTCFG_MAX_PORTS];
	char err[4096], want[4096];
	CHECK_INT(portcfg_load(p, 4, c, err, sizeof err), 4);
	put(p, big, n + 1, 0600);
	CHECK_INT(portcfg_load(p, 4, c, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is over 1048576 bytes", p);
	CHECK_STR(err, want);
	free(big);
}

/* This port's one difference: a port number above 48 is refused as port 0 is. */
TEST(port_above_48_refused)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "ports.json");
	static const char f[] = "{\"ports\":[{\"n\":49,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}]}";
	put(p, f, sizeof f - 1, 0600);
	struct portcfg c[PORTCFG_MAX_PORTS];
	char err[4096], want[4096];
	CHECK_INT(portcfg_load(p, 4, c, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s: port 49", p);
	CHECK_STR(err, want);
	static const char g[] = "{\"ports\":[{\"n\":2147483647}]}";
	put(p, g, sizeof g - 1, 0600);
	CHECK_INT(portcfg_load(p, 4, c, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s: port 2147483647", p);
	CHECK_STR(err, want);
}

/* A save that cannot be made says so and leaves nothing behind; one that can replaces a
 * symbolic link rather than writing through it. */
TEST(save_failures_and_links)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct portcfg c[2];
	defaults(c, 2);
	char err[4096], want[4096];
	const char *p = path_in(d, "no-such-dir/ports.json");
	CHECK_INT(portcfg_save(p, c, 2, err, sizeof err), -1);
	snprintf(want, sizeof want, "open %s/no-such-dir/.ports-", d);
	CHECK(strstr(err, ": no such file or directory") != NULL);
	if (!CHECK(strncmp(err, want, strlen(want)) == 0))
		fprintf(stderr, "  %s\n", err);

	const char *target = path_in(d, "target");
	put(target, "keep", 4, 0600);
	p = path_in(d, "ports.json");
	CHECK(symlink(target, p) == 0);
	CHECK_INT(portcfg_save(p, c, 2, err, sizeof err), 0);
	struct stat st;
	CHECK(lstat(p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600);
	char *t = slurp(target, NULL);
	CHECK_STR(t, "keep");
	free(t);
	CHECK_INT(nfiles(d), 2);

	/* listeners: the gate's list first, so a failure there changes nothing. */
	const char *conf = path_in(d, "inetd.conf");
	put(conf, "old", 3, 0644);
	CHECK_INT(write_listeners(conf, path_in(d, "no-such-dir/ssh-ports"), c, 2, err, sizeof err), -1);
	snprintf(want, sizeof want, "open %s/no-such-dir/.new-", d);
	CHECK(strncmp(err, want, strlen(want)) == 0);
	t = slurp(conf, NULL);
	CHECK_STR(t, "old");
	free(t);
	/* A link at conf is replaced, not followed. */
	unlink(conf);
	CHECK(symlink(target, conf) == 0);
	CHECK_INT(write_listeners(conf, path_in(d, "ssh-ports"), c, 2, err, sizeof err), 0);
	CHECK(lstat(conf, &st) == 0 && S_ISREG(st.st_mode));
	t = slurp(target, NULL);
	CHECK_STR(t, "keep");
	free(t);
	t = slurp(path_in(d, "ssh-ports"), NULL);
	CHECK_STR(t, "0BB9\n0BBA\n");
	free(t);
}

/* Each port's alert texts are its own: freed with portcfg_free, a load that fails frees what
 * it made (the sanitizers check). */
TEST(alerts_owned)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "ports.json");
	static const char f[] =
		"{\"ports\":[{\"n\":1,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},"
		"\"alerts\":[\"one\",\"two\"]},{\"n\":2,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},"
		"\"alerts\":[\"three\"]},{\"n\":3,\"line\":{}}]}";
	put(p, f, sizeof f - 1, 0600);
	struct portcfg c[PORTCFG_MAX_PORTS];
	char err[4096];
	CHECK_INT(portcfg_load(p, 4, c, err, sizeof err), -1);
	static const char g[] =
		"{\"ports\":[{\"n\":6,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},"
		"\"alerts\":[\"six\"]},{\"n\":2,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},"
		"\"alerts\":[\"two\",\"2\"]},{\"n\":2,\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1},"
		"\"alerts\":[\"again\"]}]}";
	put(p, g, sizeof g - 1, 0600);
	int n = portcfg_load(p, 4, c, err, sizeof err);
	REQUIRE(n == 6);
	REQUIRE(c[1].nalerts == 1);
	CHECK_STR(c[1].alerts[0], "again");
	REQUIRE(c[5].nalerts == 1);
	CHECK_STR(c[5].alerts[0], "six");
	CHECK(is_default(&c[4]));
	portcfg_free(c, n);
	CHECK_INT(c[1].nalerts, 0);
	CHECK(c[1].alerts[0] == NULL);
}

/* Ruling R15: inetd.conf is run by root, so write_listeners checks what it writes even when
 * the settings were never validated: a TCP port outside 1..65535, 22 or 443, or more than 48
 * ports, writes nothing. */
TEST(listeners_refuse_unchecked)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *conf = path_in(d, "inetd.conf");
	const char *gate = path_in(d, "ssh-ports");
	struct portcfg c[PORTCFG_MAX_PORTS + 1];
	for (int i = 0; i <= PORTCFG_MAX_PORTS; i++)
		portcfg_default(&c[i]);
	char err[512];
	static const struct {
		int port;
		const char *want;
	} bad[] = {
		{-1, "port 2: TCP port -1: a TCP port is 1 to 65535"},
		{65536, "port 2: TCP port 65536: a TCP port is 1 to 65535"},
		{22, "port 2: TCP port 22 is the unit's own SSH"},
		{443, "port 2: TCP port 443 is the web UI"},
	};
	for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++) {
		put(conf, "old", 3, 0644);
		put(gate, "old", 3, 0644);
		c[1].ssh_port = bad[k].port;
		CHECK_INT(write_listeners(conf, gate, c, 3, err, sizeof err), -1);
		CHECK_STR(err, bad[k].want);
		CHECK(same_bytes(conf, "old", 3, "conf"));
		CHECK(same_bytes(gate, "old", 3, "gate"));
	}
	/* SSH off: whatever ssh_port holds is not written */
	c[1].ssh_off = true;
	CHECK_INT(write_listeners(conf, gate, c, 3, err, sizeof err), 0);
	CHECK(same_bytes(gate, "0BB9\n0BBB\n", 10, "gate"));
	c[1].ssh_off = false;
	c[1].ssh_port = 65535;
	CHECK_INT(write_listeners(conf, gate, c, 3, err, sizeof err), 0);
	CHECK(same_bytes(gate, "0BB9\nFFFF\n0BBB\n", 15, "gate"));
	c[1].ssh_port = 0;
	CHECK_INT(write_listeners(conf, gate, c, PORTCFG_MAX_PORTS, err, sizeof err), 0);
	put(gate, "old", 3, 0644);
	CHECK_INT(write_listeners(conf, gate, c, PORTCFG_MAX_PORTS + 1, err, sizeof err), -1);
	CHECK_STR(err, "listeners: 49 ports, at most 48");
	CHECK(same_bytes(gate, "old", 3, "gate"));
	CHECK_INT(write_listeners(conf, gate, c, -1, err, sizeof err), -1);
	CHECK_STR(err, "listeners: -1 ports, at most 48");
	portcfg_free(c, PORTCFG_MAX_PORTS + 1);
}

/* The defined systems' listeners after the ports', by number; one on a TCP port already taken
 * has none, and that is said (console/cmd/con-consoled listeners). */
TEST(listeners_of_systems)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *conf = path_in(d, "inetd.conf"), *gate = path_in(d, "ssh-ports");
	struct portcfg c[2];
	portcfg_default(&c[0]);
	portcfg_default(&c[1]);
	c[1].ssh_port = 4103;
	static const char defs[] =
		"{\"systems\":["
		"{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"algorithms\":{}},"
		"{\"n\":102,\"name\":\"b\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"ssh_off\":true,\"algorithms\":{}},"
		"{\"n\":103,\"name\":\"c\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"ssh_port\":4103,\"algorithms\":{}},"
		"{\"n\":116,\"name\":\"d\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"ssh_port\":4999,\"algorithms\":{}}]}";
	struct sysdef *s = NULL;
	int n = 0;
	char err[512] = "";
	CHECK_INT(sysdefs_parse("systems.json", defs, sizeof defs - 1, &s, &n, err, sizeof err), 0);
	CHECK_STR(err, "");
	char *said = NULL;
	size_t len = 0;
	FILE *msg = open_memstream(&said, &len);
	CHECK_INT(write_listeners_systems(conf, gate, c, 2, s, n, msg, err, sizeof err), 0);
	fclose(msg);
	CHECK_STR(said, "listeners: SSH to port 2 and NET-C would both be on TCP port 4103: the serial port keeps it; NET-C has no SSH listener\n");
	free(said);
	static const char want[] =
		"# SSH to the device ports: made by con-consoled listeners from the port settings.\n"
		"3001\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 1\n"
		"4103\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 2\n"
		"3101\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 101\n"
		"4999\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 116\n";
	CHECK(same_bytes(conf, want, sizeof want - 1, "conf"));
	CHECK(same_bytes(gate, "0BB9\n1007\n0C1D\n1387\n", 20, "gate"));
	sysdefs_free(s, n);
	portcfg_free(c, 2);
}
