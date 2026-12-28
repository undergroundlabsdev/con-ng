/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portmgr: a port's settings changed while the service runs (Go's portcfg.Manager.Set,
 * portops.DecodeSettings and SettingsRecord; contracts C1 §3, W §1.4), and portcfg_decode,
 * the body of PUT /api/ports/{n}. The Go results are tests/fixtures/web/settings.txt
 * (generator tools/opengear/fixture-gen/web).
 *
 * The hubs' devices do not exist (the loop is never run, so no open is tried): hub_configure
 * keeps the settings for the open to come, which is what is checked.
 */
#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"

#include <sys/stat.h>

#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "portcfg.h"
#include "portlog.h"
#include "portmgr.h"

#define NHUBS 4

struct rig {
	struct loop *l;
	struct hub *hubs[NHUBS];
	struct portmgr m;
	struct portlog *pl;
	char dir[2048], logs[2200];
	char said[8][512];
	int nsaid;
};

static void say(void *arg, const char *line)
{
	struct rig *r = arg;
	if (r->nsaid < 8)
		snprintf(r->said[r->nsaid++], sizeof r->said[0], "%s", line);
}

/* nbeyond: settings kept for ports beyond the hubs (port NHUBS + 1 ...). */
static int rig_up(struct rig *r, int nbeyond, bool logs)
{
	memset(r, 0, sizeof *r);
	const char *d = t_tmpdir();
	r->l = loop_new(NULL);
	if (d == NULL || r->l == NULL)
		return -1;
	snprintf(r->dir, sizeof r->dir, "%s", d);
	snprintf(r->logs, sizeof r->logs, "%s/logs", d);
	if (logs) {
		mkdir(r->logs, 0700);
		r->pl = portlog_start(r->logs, NHUBS, 0);
		if (r->pl == NULL)
			return -1;
	}
	r->m.n = NHUBS + nbeyond;
	for (int i = 0; i < r->m.n; i++)
		portcfg_default(&r->m.cfg[i]);
	for (int i = 0; i < NHUBS; i++) {
		char dev[2300];
		snprintf(dev, sizeof dev, "%s/ttyM%d", d, i);
		r->hubs[i] = hub_new(r->l, i + 1, dev, &r->m.cfg[i], NULL);
		if (r->hubs[i] == NULL)
			return -1;
	}
	snprintf(r->m.path, sizeof r->m.path, "%s/ports.json", d);
	r->m.hubs = r->hubs;
	r->m.nhubs = NHUBS;
	r->m.pl = r->pl;
	r->m.say = say;
	r->m.say_arg = r;
	return 0;
}

static void rig_down(struct rig *r)
{
	for (int i = 0; i < NHUBS; i++)
		hub_free(r->hubs[i]);
	portlog_stop(r->pl);
	portcfg_free(r->m.cfg, r->m.n);
	loop_free(r->l);
}

static struct line hub_line(struct rig *r, int port)
{
	struct hub_info i;
	hub_info(r->hubs[port - 1], &i);
	return i.line;
}

static bool line_is(struct line a, struct line b)
{
	return a.baud == b.baud && a.data_bits == b.data_bits && a.parity == b.parity &&
	       a.stop_bits == b.stop_bits && a.rtscts == b.rtscts;
}

static const char *record(int port, const struct portcfg *c)
{
	static char out[1024];
	struct buf b = {0};
	portmgr_record(&b, port, c);
	snprintf(out, sizeof out, "%s", buf_str(&b));
	buf_free(&b);
	return out;
}

/* ---- the body, as Go decodes it ---- */

static int unhex(const char *h, char *out, size_t cap)
{
	if (strcmp(h, "-") == 0)
		return 0;
	size_t n = strlen(h) / 2;
	if (n > cap)
		return -1;
	for (size_t i = 0; i < n; i++) {
		unsigned v;
		if (sscanf(h + 2 * i, "%2x", &v) != 1)
			return -1;
		out[i] = (char)v;
	}
	return (int)n;
}

/* Each line of settings.txt: N HEXBODY ok RECORD | decode ERR | invalid ERR. */
TEST(decode_as_go)
{
	char *all = slurp(fixture("settings.txt"), NULL);
	REQUIRE(all != NULL);
	int cases = 0;
	for (char *line = strtok(all, "\n"); line != NULL; line = strtok(NULL, "\n")) {
		int n;
		char hex[8192], kind[16];
		int off = 0;
		if (!CHECK(sscanf(line, "%d %8191s %15s %n", &n, hex, kind, &off) == 3))
			continue;
		const char *want = line + off;
		char body[4096];
		int blen = unhex(hex, body, sizeof body);
		REQUIRE(blen >= 0);
		struct portcfg c;
		memset(&c, 0x5a, sizeof c);
		char err[512] = "";
		int rc = portcfg_decode(body, (size_t)blen, &c, err, sizeof err);
		char got[1100];
		if (rc == 0) {
			snprintf(got, sizeof got, "ok %s", record(n, &c));
			portcfg_free(&c, 1);
		} else {
			snprintf(got, sizeof got, "%s %s", rc == PORTCFG_DECODE_BAD ? "decode" : "invalid",
				 err);
		}
		char wanted[1100];
		snprintf(wanted, sizeof wanted, "%s %s", kind, want);
		if (!CHECK_STR(got, wanted))
			fprintf(stderr, "  the body: %.*s\n", blen, body);
		cases++;
	}
	CHECK(cases >= 40);
	free(all);
}

/* ---- setting ---- */

static void cfg_line(struct portcfg *c, int baud, bool rtscts)
{
	portcfg_default(c);
	c->line.baud = baud;
	c->line.rtscts = rtscts;
}

TEST(set_ok)
{
	struct rig r;
	REQUIRE(rig_up(&r, 1, true) == 0);
	struct portcfg c;
	cfg_line(&c, 115200, true);
	snprintf(c.name, sizeof c.name, "router-7");
	c.log_off = true;
	c.idle_min = 30;
	c.ssh_port = 2222;
	c.alerts[c.nalerts++] = strdup("panic");
	char err[256] = "";
	CHECK_INT(portmgr_set(&r.m, 2, &c, "bob", err, sizeof err), 0);
	CHECK_STR(err, "");
	/* the file: port 2's new settings, the others' (the one beyond the hubs too) kept */
	struct portcfg back[PORTCFG_MAX_PORTS];
	CHECK_INT(portcfg_load(r.m.path, NHUBS, back, err, sizeof err), NHUBS + 1);
	CHECK(portmgr_equal(&back[1], &c));
	CHECK(portmgr_equal(&back[0], &r.m.cfg[0]));
	portcfg_free(back, NHUBS + 1);
	/* in memory: a copy, the alert texts too */
	CHECK(portmgr_equal(&r.m.cfg[1], &c));
	CHECK(r.m.cfg[1].alerts[0] != c.alerts[0]);
	/* the hub */
	CHECK(line_is(hub_line(&r, 2), c.line));
	CHECK(line_is(hub_line(&r, 1), line_default));
	/* the port log: port 2's is off, port 1's still on */
	portlog_data(r.pl, 1, "one\n", 4);
	portlog_data(r.pl, 2, "two\n", 4);
	portlog_sync(r.pl);
	struct stat st;
	CHECK(stat(path_in(r.logs, "port-01"), &st) == 0);
	CHECK(stat(path_in(r.logs, "port-02"), &st) != 0);
	/* the service log */
	CHECK_INT(r.nsaid, 1);
	CHECK_STR(r.said[0], "port 2 set by bob: name \"router-7\", 115200 8N1 RTS/CTS, on, SSH on 2222");
	/* the activity record's words, as Go's (settings.txt's first line is this setting) */
	CHECK_STR(record(2, &c), "port 2 settings: name \"router-7\", 115200 8N1 RTS/CTS, on, SSH 2222, "
				 "log off true, idle 30 min, device \"\", 1 alert texts");
	/* off, SSH off: the hub off, the line Go writes */
	c.off = true;
	c.ssh_off = true;
	CHECK_INT(portmgr_set(&r.m, 2, &c, "bob", err, sizeof err), 0);
	CHECK_STR(r.said[1], "port 2 set by bob: name \"router-7\", 115200 8N1 RTS/CTS, off, SSH off");
	struct hub_info info;
	hub_info(r.hubs[1], &info);
	CHECK(info.off);
	CHECK_STR(info.state, "off");
	/* the log on again */
	c.log_off = false;
	CHECK_INT(portmgr_set(&r.m, 2, &c, "bob", err, sizeof err), 0);
	portlog_data(r.pl, 2, "two\n", 4);
	portlog_sync(r.pl);
	CHECK(stat(path_in(r.logs, "port-02"), &st) == 0);
	portcfg_free(&c, 1);
	rig_down(&r);
}

/* Settings equal to the port's change nothing: no file written, nothing said. */
TEST(set_equal_changes_nothing)
{
	struct rig r;
	REQUIRE(rig_up(&r, 0, false) == 0);
	struct portcfg c;
	portcfg_default(&c);
	char err[256] = "";
	CHECK_INT(portmgr_set(&r.m, 1, &c, "bob", err, sizeof err), 0);
	struct stat st;
	CHECK(stat(r.m.path, &st) != 0);
	CHECK_INT(r.nsaid, 0);
	rig_down(&r);
}

/* Each refusal leaves the file, the settings in memory and the hub as they were. */
static void refused(struct rig *r, int port, const struct portcfg *c, const char *want)
{
	size_t before_len = 0;
	char *before = slurp(r->m.path, &before_len);
	struct portcfg mem = r->m.cfg[port >= 1 && port <= r->m.n ? port - 1 : 0];
	struct line hl = hub_line(r, port >= 1 && port <= NHUBS ? port : 1);
	char err[256] = "";
	CHECK_INT(portmgr_set(&r->m, port, c, "bob", err, sizeof err), -1);
	CHECK_STR(err, want);
	size_t after_len = 0;
	char *after = slurp(r->m.path, &after_len);
	CHECK((before == NULL) == (after == NULL));
	if (before != NULL && after != NULL)
		CHECK(before_len == after_len && memcmp(before, after, before_len) == 0);
	free(before);
	free(after);
	CHECK(portmgr_equal(&mem, &r->m.cfg[port >= 1 && port <= r->m.n ? port - 1 : 0]));
	CHECK(line_is(hl, hub_line(r, port >= 1 && port <= NHUBS ? port : 1)));
}

TEST(set_refused_changes_nothing)
{
	struct rig r;
	REQUIRE(rig_up(&r, 0, false) == 0);
	/* a file there first: it must stay byte for byte */
	struct portcfg c;
	cfg_line(&c, 19200, false);
	char err[256];
	REQUIRE(portmgr_set(&r.m, 3, &c, "bob", err, sizeof err) == 0);
	r.nsaid = 0;

	cfg_line(&c, 9601, false);
	refused(&r, 1, &c, "speed 9601 is not one the ports have");
	cfg_line(&c, 9600, false);
	c.line.data_bits = 6;
	refused(&r, 1, &c, "data bits must be 7 or 8");
	cfg_line(&c, 9600, false);
	c.line.parity = 'X';
	refused(&r, 1, &c, "parity must be N, E or O");
	cfg_line(&c, 9600, false);
	c.line.stop_bits = 3;
	refused(&r, 1, &c, "stop bits must be 1 or 2");
	cfg_line(&c, 9600, false);
	snprintf(c.name, sizeof c.name, "bad name");
	refused(&r, 1, &c, "the name \"bad name\": at most 32 letters, digits, '.', '-' and '_'");
	cfg_line(&c, 9600, false);
	snprintf(c.device, sizeof c.device, "toaster");
	refused(&r, 1, &c, "unknown device type \"toaster\"");
	cfg_line(&c, 9600, false);
	c.idle_min = 1441;
	refused(&r, 1, &c, "idle time 1441 minutes: 0 (never) to 1440");
	cfg_line(&c, 9600, false);
	c.ssh_port = 65536;
	refused(&r, 1, &c, "TCP port 65536: a TCP port is 1 to 65535");
	c.ssh_port = 22;
	refused(&r, 1, &c, "TCP port 22 is the unit's own SSH");
	c.ssh_port = 443;
	refused(&r, 1, &c, "TCP port 443 is the web UI");
	cfg_line(&c, 9600, false);
	char *bad = strdup("a\tb");
	c.alerts[c.nalerts++] = bad;
	refused(&r, 1, &c, "a text to alert on holds a control character: \"a\\tb\"");
	free(bad);
	cfg_line(&c, 9600, false);
	refused(&r, 0, &c, "there is no port 0");
	refused(&r, NHUBS + 1, &c, "there is no port 5");
	snprintf(c.name, sizeof c.name, "same");
	REQUIRE(portmgr_set(&r.m, 1, &c, "bob", err, sizeof err) == 0);
	refused(&r, 2, &c, "ports 1 and 2 are both named \"same\"");
	CHECK_INT(r.nsaid, 1);
	rig_down(&r);
}

TEST(duplicate_ssh_port)
{
	struct rig r;
	REQUIRE(rig_up(&r, 2, false) == 0);
	struct portcfg c;
	cfg_line(&c, 9600, false);
	c.ssh_port = 3001; /* port 1's by default */
	refused(&r, 2, &c, "SSH to ports 1 and 2 would both be on TCP port 3001");
	c.ssh_port = 3006; /* port 6's, a port beyond the hubs whose settings are kept */
	refused(&r, 3, &c, "SSH to ports 3 and 6 would both be on TCP port 3006");
	/* port 1's SSH off: its TCP port is free */
	struct portcfg off;
	cfg_line(&off, 9600, false);
	off.ssh_off = true;
	char err[256];
	CHECK_INT(portmgr_set(&r.m, 1, &off, "bob", err, sizeof err), 0);
	c.ssh_port = 3001;
	CHECK_INT(portmgr_set(&r.m, 2, &c, "bob", err, sizeof err), 0);
	rig_down(&r);
}

/* ports.json cannot be written: the hub gets its old settings back, nobody is told. */
TEST(set_save_fails)
{
	struct rig r;
	REQUIRE(rig_up(&r, 0, false) == 0);
	snprintf(r.m.path, sizeof r.m.path, "%.200s/no-such-dir/ports.json", r.dir);
	struct portcfg c;
	cfg_line(&c, 115200, false);
	char err[512] = "";
	CHECK_INT(portmgr_set(&r.m, 1, &c, "bob", err, sizeof err), -1);
	CHECK(strncmp(err, "the settings were not kept: ", 28) == 0);
	CHECK(line_is(hub_line(&r, 1), line_default));
	CHECK(r.m.cfg[0].line.baud == 9600);
	CHECK_INT(r.nsaid, 0);
	rig_down(&r);
}

/* The hub and the snapshots hear of the settings: with the log off nothing may be kept. */
TEST(tells_the_snapshots)
{
	struct rig r;
	struct hub_span s;
	char err[256];
	REQUIRE(rig_up(&r, 0, false) == 0);
	struct snapshot_opts o = {.l = r.l, .nports = NHUBS, .run = r.dir};
	snapcfg_default(&o.cfg);
	REQUIRE((r.m.snaps = snapshot_new(&o)) != NULL);
	CHECK(snapshot_hub(r.m.snaps, 2) == NULL);
	hub_span(r.hubs[1], 0, &s);
	CHECK(!s.kept);
	portmgr_snapshots(&r.m, 2);
	CHECK(snapshot_hub(r.m.snaps, 2) == r.hubs[1]);
	hub_span(r.hubs[1], 0, &s);
	CHECK(s.kept && !s.over);
	struct portcfg c;
	portcfg_default(&c);
	c.log_off = true;
	CHECK_INT(portmgr_set(&r.m, 2, &c, "bob", err, sizeof err), 0);
	hub_span(r.hubs[1], 0, &s);
	CHECK(!s.kept || s.over);
	snapshot_end(r.m.snaps, 5000);
	snapshot_free(r.m.snaps);
	rig_down(&r);
}
