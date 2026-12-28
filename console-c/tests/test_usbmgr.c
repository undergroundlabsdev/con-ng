/* SPDX-License-Identifier: GPL-2.0-only */
/* usbmgr: the USB consoles, over a made-up sysfs (tusb.h) with pseudo-terminals as adapters: the
 * cases of the Go service's console/internal/usbport (manager_test.go), with its texts. */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include <dirent.h>

#include "gojson.h"
#include "logaside.h"
#include "saver.h"
#include "tusb.h"
#include "unitid.h"
#include "usbmgr.h"
#include "usbmid.h"

static int64_t ahead_ms;

static int now(void *arg, clockid_t id, struct timespec *ts)
{
	(void)arg;
	int rc = clock_gettime(id, ts);
	ts->tv_sec += ahead_ms / 1000;
	return rc;
}

/* The descriptor of the adapter opened last. */
static int last_set(void)
{
	for (int i = t_nioctls - 1; i >= 0; i--)
		if (t_ioctls[i].req == TCSETS)
			return t_ioctls[i].fd;
	return -1;
}

struct unit {
	struct loop *l;
	struct usbmgr *m;
	struct portlog *pl;
	struct alerts *al;
	struct usbmgr_opts o;
	char state[300], sys[310], dev[310], logs[310];
	struct buf events, told, notes, safe;
	char ids[USB_MAX][USB_MID_LEN];
	int left; /* the port whose adapter went last */
	int taken; /* a TCP port another port has */
	struct tpty end[20];
	int status;
	char err[600];
	struct buf line;
	struct client *c;
	struct buf got;
};

static void on_event(void *arg, int n, const char *text, const char *safe)
{
	struct unit *u = arg;
	buf_addf(&u->events, "%s\n", text);
	if (safe != NULL)
		buf_addf(&u->safe, "%d|%s\n", n, safe[0] != '\0' ? safe : text);
}

static void on_named(void *arg, int n, const char *id)
{
	snprintf(((struct unit *)arg)->ids[n - 201], USB_MID_LEN, "%s", id);
}

static void on_left(void *arg, int n)
{
	((struct unit *)arg)->left = n;
}

static void on_note(void *arg, int port, const char *text)
{
	buf_addf(&((struct unit *)arg)->notes, "%d %s\n", port, text);
}

static int on_clash(void *arg, int n, int port, char *err, size_t errlen)
{
	(void)n;
	if (port != ((struct unit *)arg)->taken)
		return 0;
	snprintf(err, errlen, "taken");
	return -1;
}

static void on_log(const char *line)
{
	fprintf(stderr, "     log: %s\n", line);
}

static struct snapshots *snaps; /* what start gives the consoles */

static void start(struct unit *u, bool logs)
{
	char err[300];
	struct hub_hooks own = {.arg = u, .event = on_note}, hooks = own;
	if (logs) {
		const struct portlog_opts po = {.in_ram = -1};
		REQUIRE((u->pl = portlog_start_opts(u->logs, 2, 50, &po)) != NULL);
		portlog_hub_hooks(u->pl, &hooks);
	}
	struct hub_hooks all;
	REQUIRE((u->al = alerts_start(u->l, 2, &(struct alerts_opts){0})) != NULL);
	alerts_hub_hooks(u->al, &hooks, &all);
	u->o = (struct usbmgr_opts){.l = u->l, .state = u->state, .sys = u->sys, .dev = u->dev, .pl = u->pl,
				    .log_dir = logs ? u->logs : NULL, .hooks = &all, .alerts = u->al, .snaps = snaps, .arg = u,
				    .event = on_event, .named = on_named, .clash = on_clash, .log = on_log, .every_ms = 20};
	u->m = usbmgr_new(&u->o, err, sizeof err);
	REQUIRE(u->m != NULL);
	usbmgr_on_left(u->m, on_left, u);
}

static bool stop(struct unit *u)
{
	bool ok = usbmgr_free(u->m);
	if (u->al != NULL)
		alerts_stop(u->al);
	u->al = NULL;
	portlog_stop(u->pl);
	u->m = NULL;
	u->pl = NULL;
	usleep(60000); /* threads' ends */
	return ok;
}

static void up(struct unit *u)
{
	static const struct loop_clock clock = {.now = now};
	memset(u, 0, sizeof *u);
	ahead_ms = 0;
	for (int i = 0; i < 20; i++)
		u->end[i].m = u->end[i].s = -1;
	u->l = loop_new(&clock);
	snprintf(u->state, sizeof u->state, "%s", t_tmpdir());
	snprintf(u->sys, sizeof u->sys, "%s/sys", u->state);
	snprintf(u->dev, sizeof u->dev, "%s/dev", u->state);
	snprintf(u->logs, sizeof u->logs, "%s/logs", u->state);
	mkdir(u->dev, 0755);
	mkdir(u->logs, 0755);
	tusb_tree(u->sys);
}

static void down(struct unit *u)
{
	stop(u);
	loop_free(u->l);
	for (int i = 0; i < 20; i++)
		tpty_close(&u->end[i]);
	buf_free(&u->events);
	buf_free(&u->told);
	buf_free(&u->notes);
	buf_free(&u->safe);
	buf_free(&u->line);
	buf_free(&u->got);
}

/* Plugged in, with a device at end i. */
static void put_in(struct unit *u, int i, const char *node, struct tusb d)
{
	char p[400];
	tpty_close(&u->end[i]);
	REQUIRE(tpty_open(&u->end[i]) == 0);
	snprintf(p, sizeof p, "%s/%s", u->dev, node);
	unlink(p);
	REQUIRE(symlink(u->end[i].path, p) == 0);
	tusb_plug(u->sys, node, d);
}

static void pull(struct unit *u, int i, const char *node, const char *path)
{
	char p[400];
	snprintf(p, sizeof p, "%s/%s", u->dev, node);
	unlink(p);
	tusb_pull(u->sys, node, path);
	tpty_close(&u->end[i]);
}

static void drain(struct unit *u)
{
	const void *p;
	size_t n;
	while (u->c != NULL && (n = client_peek(u->c, &p)) > 0) {
		buf_add(&u->got, p, n);
		client_consumed(u->c, n);
	}
}

static void rounds(struct unit *u, int ms)
{
	int64_t end = t_mono_ms() + ms;
	while (t_mono_ms() < end)
		loop_once(u->l, 5);
	drain(u);
}

static const char *state(struct unit *u, int n)
{
	static char s[300];
	struct hub_info i;
	if (usbmgr_hub(u->m, n) == NULL)
		return "none";
	hub_info(usbmgr_hub(u->m, n), &i);
	snprintf(s, sizeof s, "%s", i.state);
	return s;
}

static bool until(struct unit *u, int n, const char *want)
{
	int64_t end = t_mono_ms() + 4000;
	while (strcmp(state(u, n), want) != 0) {
		if (t_mono_ms() > end) {
			fprintf(stderr, "     USB-%d: %s, not %s\n", n - 200, state(u, n), want);
			return false;
		}
		loop_once(u->l, 5);
	}
	drain(u);
	return true;
}

static int count_in(const struct buf *b, const char *text)
{
	int n = 0;
	for (const char *s = b->len > 0 ? strstr(buf_str((struct buf *)b), text) : NULL; s != NULL; s = strstr(s + 1, text))
		n++;
	return n;
}

static bool event(struct unit *u, const char *text)
{
	int64_t end = t_mono_ms() + 4000;
	while (count_in(&u->events, text) == 0 && t_mono_ms() < end)
		loop_once(u->l, 5);
	if (count_in(&u->events, text) != 1)
		fprintf(stderr, "     events: %s\n", buf_str(&u->events));
	return count_in(&u->events, text) == 1;
}

static const char *view(struct unit *u)
{
	buf_free(&u->told);
	u->told = (struct buf){0};
	usbmgr_view(u->m, &u->told);
	return buf_str(&u->told);
}

/* The key of the new adapter at path; waits for it. */
static const char *key_at(struct unit *u, const char *path)
{
	static char key[64];
	char want[80];
	int64_t end = t_mono_ms() + 4000;
	snprintf(want, sizeof want, "{\"key\":\"%s:", path);
	for (;;) {
		const char *s = strstr(view(u), want);
		if (s != NULL) {
			snprintf(key, sizeof key, "%.*s", (int)strcspn(s + 8, "\""), s + 8);
			return key;
		}
		if (t_mono_ms() > end)
			return "never";
		loop_once(u->l, 5);
	}
}

static int make(struct unit *u, enum usbchange_of what, int n, const char *key, const char *name,
		const struct portcfg *cfg)
{
	struct usbchange *c = usbchange_new(u->m, what, n, key, name, cfg, "alice");
	int port = 0;
	u->err[0] = '\0';
	u->status = 0;
	buf_free(&u->line);
	u->line = (struct buf){0};
	int rc = usbchange_begin(c, &u->status, u->err, sizeof u->err);
	if (rc == 0) {
		u->status = 0;
		rc = usbchange_write(c, u->err, sizeof u->err);
	}
	usbchange_end(c, rc, &u->line, u->err, sizeof u->err);
	if (rc == 0)
		port = usbchange_port(c);
	usbchange_free(c);
	return port;
}

static int setup(struct unit *u, const char *path)
{
	return make(u, USB_SETUP, 0, key_at(u, path), "", NULL);
}

static void attach(struct unit *u, int n)
{
	char err[200];
	CHECK_INT(hub_attach(usbmgr_hub(u->m, n), "bob", "web", false, &u->c, err, sizeof err), 0);
	drain(u);
}

static struct tusb elsewhere(struct tusb d, const char *path)
{
	d.path = path;
	return d;
}

#define CISCO "\"Cisco console\" (05a6:0009, serial number \"ABC123\", socket 1-1.2)"
#define GONE "[USB-1 is unplugged: this goes on when it is plugged in again]"
#define BACK "[USB-1 is plugged in again]"

/* The life of a port: new and closed, set up, used, unplugged with somebody in the terminal, back
 * in another socket. */
TEST(life)
{
	static struct unit u;
	up(&u);
	start(&u, false);
	CHECK_STR(view(&u), "{\"max\":16,\"ignored\":0,\"ports\":[],\"new\":[]}");
	put_in(&u, 0, "ttyACM0", cisco);
	CHECK(event(&u, "new USB adapter: " CISCO));
	CHECK(strstr(view(&u), "\"what\":\"Cisco console\",\"cable\":false,\"by\":\"serial\",\"unsteady\":false,"
			       "\"vendor\":\"05a6\",\"product\":\"0009\",\"serial\":\"ABC123\",\"path\":\"1-1.2\",\"iface\":\"00\"}]}") != NULL);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	CHECK_STR(buf_str(&u.line), "USB-1 set up: " CISCO);
	CHECK(until(&u, 201, "open"));
	CHECK(strstr(view(&u), "\"ports\":[{\"n\":201,\"label\":\"USB-1\",\"name\":\"\",\"what\":\"Cisco console\",\"cable\":false,"
			       "\"present\":true,\"by\":\"serial\",\"state\":\"open\",\"off\":false,\"vendor\":\"05a6\","
			       "\"product\":\"0009\",\"serial\":\"ABC123\",\"path\":\"1-1.2\",\"iface\":\"00\"}],\"new\":[]}") != NULL);
	CHECK_STR(hub_name(usbmgr_hub(u.m, 201)), "usb-1");
	attach(&u, 201);
	REQUIRE(write(u.end[0].m, "login: ", 7) == 7);
	rounds(&u, 100);
	CHECK_STR(buf_str(&u.got), "login: ");
	pull(&u, 0, "ttyACM0", "1-1.2");
	CHECK(until(&u, 201, "unplugged"));
	rounds(&u, 100);
	CHECK_INT(count_in(&u.got, GONE), 1);
	CHECK(!usbmgr_present(u.m, 201));
	put_in(&u, 0, "ttyACM0", elsewhere(cisco, "2-4"));
	CHECK(until(&u, 201, "open"));
	CHECK_INT(count_in(&u.got, GONE), 1);
	CHECK_INT(count_in(&u.got, BACK), 1);
	CHECK_INT(count_in(&u.got, "port error"), 0);
	CHECK(event(&u, "USB-1 unplugged\n") && event(&u, "USB-1 plugged in\n"));
	CHECK_STR(usbmgr_def(u.m, 201)->id.path, "2-4");
	struct usbdef *f;
	int n;
	char err[300];
	CHECK_INT(usbdefs_load(u.state, &f, &n, err, sizeof err), 0);
	CHECK(n == 1); /* the new socket: at once, or a minute after the last writing */
	usbdefs_free(f, n);
	ahead_ms += USBMGR_PATHS_MS + 1000;
	rounds(&u, 100);
	CHECK_INT(usbdefs_load(u.state, &f, &n, err, sizeof err), 0);
	CHECK(n == 1 && strcmp(f[0].id.path, "2-4") == 0);
	usbdefs_free(f, n);
	hub_detach(u.c);
	u.c = NULL;
	down(&u);
}

/* ---- the ids (Go's id_test.go) ---- */

#define FOREIGN "abababababababababababababababab"

static const char *mid(struct unit *u, int n)
{
	const struct usbdef *d = usbmgr_def(u->m, n);
	return d != NULL && keptid_valid(d->mid) ? d->mid : "none";
}

/* The file as a con-ng from before the ids writes it, with what of text replaced by to ("": nothing). */
static void older(struct unit *u, const char *what, const char *to)
{
	char p[400], *s, *at;
	struct buf b = {0};
	stop(u);
	snprintf(p, sizeof p, "%s/usb-consoles.json", u->state);
	REQUIRE((s = slurp(p, NULL)) != NULL);
	while ((at = strstr(s, "\"mid\"")) != NULL)
		memmove(at, strchr(at, ',') + 1, strlen(strchr(at, ',') + 1) + 1);
	at = what[0] != '\0' ? strstr(s, what) : NULL;
	CHECK((at != NULL) == (what[0] != '\0'));
	if (at != NULL)
		buf_addf(&b, "%.*s%s%s", (int)(at - s), s, to, at + strlen(what));
	else
		buf_adds(&b, s);
	put(p, b.p, b.len, 0600);
	buf_free(&b);
	free(s);
	start(u, false);
}

TEST(an_id_follows_the_adapter)
{
	static struct unit u;
	char err[300], id[USB_MID_LEN], second[USB_MID_LEN], ids[400], *s;
	struct portcfg cfg;
	struct stat st;
	up(&u);
	unlink(path_in(u.state, "usb-consoles.json"));
	snprintf(ids, sizeof ids, "%s/" USB_IDS_FILE, u.state);
	unlink(ids);
	REQUIRE(unitid_ensure(u.state, err, sizeof err) == 0);
	start(&u, false);
	CHECK(stat(ids, &st) != 0); /* no port: no file */
	put_in(&u, 0, "ttyACM0", cisco);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	CHECK(until(&u, 201, "open"));
	snprintf(id, sizeof id, "%s", mid(&u, 201));
	CHECK(keptid_valid(id));
	CHECK_STR(u.ids[0], id);
	CHECK(usbmgr_reach(u.m, 201, id) && !usbmgr_reach(u.m, 201, FOREIGN) && !usbmgr_reach(u.m, 201, "") && !usbmgr_reach(u.m, 202, id));
	CHECK(strstr(view(&u), id) == NULL);
	CHECK(stat(ids, &st) == 0 && (st.st_mode & 0777) == 0600);
	s = slurp(ids, NULL);
	CHECK(s != NULL && strstr(s, id) != NULL && strstr(s, "ABC123") == NULL && strstr(s, "1-1.2") == NULL);
	free(s);
	pull(&u, 0, "ttyACM0", "1-1.2");
	CHECK(until(&u, 201, "unplugged"));
	CHECK_INT(u.left, 201);
	CHECK(!usbmgr_reach(u.m, 201, id));
	CHECK_STR(mid(&u, 201), id);
	put_in(&u, 0, "ttyACM0", elsewhere(cisco, "2-4"));
	CHECK(until(&u, 201, "open"));
	CHECK(usbmgr_reach(u.m, 201, id));
	portcfg_default(&cfg);
	snprintf(cfg.name, sizeof cfg.name, "core");
	cfg.line.baud = 115200;
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 201);
	CHECK_STR(mid(&u, 201), id);
	CHECK_STR(buf_str(&u.safe), "201|USB-1 unplugged\n201|USB-1 plugged in\n");
	CHECK(strstr(buf_str(&u.events), id) == NULL);
	stop(&u);
	start(&u, false);
	CHECK_STR(mid(&u, 201), id);
	older(&u, "\"core\"", "\"renamed\"");
	CHECK_STR(mid(&u, 201), id);
	older(&u, "\"2-4\"", "\"1-3\"");
	CHECK_STR(mid(&u, 201), id);
	stop(&u);
	put(ids, "{", 1, 0600);
	start(&u, false);
	CHECK_STR(mid(&u, 201), id);
	older(&u, "", ""); /* the second copy was written again */
	CHECK_STR(mid(&u, 201), id);
	pull(&u, 0, "ttyACM0", "2-4");
	CHECK(until(&u, 201, "unplugged"));
	struct tusb other = elsewhere(cisco, "1-1.3");
	other.serial = "XYZ789";
	put_in(&u, 1, "ttyACM1", other);
	CHECK_INT(make(&u, USB_ASSIGN, 201, key_at(&u, "1-1.3"), NULL, NULL), 201);
	snprintf(second, sizeof second, "%s", mid(&u, 201));
	CHECK(keptid_valid(second) && strcmp(second, id) != 0);
	CHECK_STR(u.ids[0], second);
	older(&u, "", "");
	CHECK_STR(mid(&u, 201), second);
	older(&u, "XYZ789", "OTHER99");
	CHECK(strcmp(mid(&u, 201), second) != 0 && keptid_valid(mid(&u, 201)));
	pull(&u, 1, "ttyACM1", "1-1.3");
	CHECK(until(&u, 201, "unplugged"));
	snprintf(second, sizeof second, "%s", mid(&u, 201));
	CHECK_INT(make(&u, USB_FORGET, 201, NULL, NULL, NULL), 201);
	CHECK_STR(u.ids[0], "");
	s = slurp(ids, NULL);
	CHECK_STR(s, "{\"ports\":[]}\n");
	free(s);
	put_in(&u, 1, "ttyACM1", other);
	CHECK_INT(setup(&u, "1-1.3"), 201);
	CHECK(keptid_valid(mid(&u, 201)) && strcmp(mid(&u, 201), second) != 0);
	down(&u);
}

/* Another adapter has its serial number: known by its socket from now on, still the same one. */
TEST(an_id_kept_by_the_socket)
{
	static struct unit u;
	char err[300], id[USB_MID_LEN];
	up(&u);
	unlink(path_in(u.state, "usb-consoles.json"));
	unlink(path_in(u.state, USB_IDS_FILE));
	REQUIRE(unitid_ensure(u.state, err, sizeof err) == 0);
	start(&u, false);
	put_in(&u, 0, "ttyACM0", cisco);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	snprintf(id, sizeof id, "%s", mid(&u, 201));
	put_in(&u, 1, "ttyACM1", elsewhere(cisco, "1-1.3"));
	CHECK(event(&u, "USB-1 is known by its socket from now on: another adapter has its serial number\n"));
	CHECK_STR(buf_str(&u.safe), "201|USB-1: another adapter says it is the same one\n");
	older(&u, "", "");
	CHECK_STR(mid(&u, 201), id);
	older(&u, "\"1-1.2\"", "\"2-1\"");
	CHECK(keptid_valid(mid(&u, 201)) && strcmp(mid(&u, 201), id) != 0);
	/* a restore: the second copy wins for the same adapter, a backup's id where there is none */
	struct usbdef d = *usbmgr_def(u.m, 201);
	snprintf(id, sizeof id, "%s", d.mid);
	d.mid[0] = '\0';
	CHECK(usbmids_take(u.state, &d, 1, true, err, sizeof err) >= 0);
	CHECK_STR(d.mid, id);
	strcpy(d.mid, FOREIGN);
	CHECK(usbmids_take(u.state, &d, 1, true, err, sizeof err) >= 0);
	CHECK_STR(d.mid, id);
	unlink(path_in(u.state, USB_IDS_FILE));
	strcpy(d.mid, FOREIGN);
	CHECK(usbmids_take(u.state, &d, 1, true, err, sizeof err) >= 0);
	CHECK_STR(d.mid, FOREIGN);
	d.mid[0] = '\0';
	CHECK(usbmids_take(u.state, &d, 1, true, err, sizeof err) >= 0);
	CHECK_STR(d.mid, "");
	down(&u);
}

/* Two adapters with one serial number, and adapters without one: known by the socket, and no
 * adapter gets another's port. */
TEST(same_serial)
{
	static struct unit u;
	struct usbdef *f;
	int n;
	char err[300];
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyACM0", cisco);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	CHECK(until(&u, 201, "open"));
	put_in(&u, 1, "ttyACM1", elsewhere(cisco, "1-1.3"));
	CHECK(event(&u, "USB-1 is known by its socket from now on: another adapter has its serial number\n"));
	CHECK_STR(state(&u, 201), "open");
	CHECK_INT(usbdefs_load(u.state, &f, &n, err, sizeof err), 0);
	CHECK(n == 1 && !f[0].by_serial);
	usbdefs_free(f, n);
	pull(&u, 0, "ttyACM0", "1-1.2");
	CHECK(until(&u, 201, "unplugged"));
	rounds(&u, 100);
	CHECK_STR(state(&u, 201), "unplugged");
	CHECK_INT(setup(&u, "1-1.3"), 202);
	CHECK(!usbmgr_def(u.m, 202)->by_serial);
	put_in(&u, 2, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 203);
	CHECK(until(&u, 203, "open"));
	REQUIRE(write(u.end[2].m, "the former one", 14) == 14);
	rounds(&u, 100);
	t_slow_close_ms = 700;
	atomic_store(&t_slow_close_fd, last_set());
	pull(&u, 2, "ttyUSB0", "1-1.4");
	put_in(&u, 2, "ttyUSB0", elsewhere(ftdi, "1-1.5"));
	const char *key = key_at(&u, "1-1.5");
	CHECK_STR(state(&u, 203), "unplugged");
	CHECK_INT(make(&u, USB_ASSIGN, 203, key, NULL, NULL), 0);
	CHECK_INT(u.status, 409);
	CHECK_STR(u.err, "USB-3's former adapter is still open: try again in a moment");
	rounds(&u, 900);
	attach(&u, 203);
	CHECK_INT(count_in(&u.got, "the former one"), 1);
	CHECK_INT(make(&u, USB_ASSIGN, 202, key, NULL, NULL), 0);
	CHECK_STR(u.err, "USB-2 is plugged in: only the settings of an unplugged one can be used");
	CHECK_INT(u.status, 409);
	CHECK_INT(make(&u, USB_ASSIGN, 204, key, NULL, NULL), 0);
	CHECK_INT(u.status, 404);
	CHECK_STR(u.err, "no such USB console");
	CHECK_INT(make(&u, USB_ASSIGN, 203, "nope", NULL, NULL), 0);
	CHECK_INT(u.status, 409);
	CHECK_INT(make(&u, USB_ASSIGN, 203, key, NULL, NULL), 203);
	CHECK_STR(buf_str(&u.line), "USB-3 uses another adapter: \"FTDI cable\" (0403:6001, no serial number, socket 1-1.5), "
				    "before: \"FTDI cable\" (0403:6001, no serial number, socket 1-1.4)");
	CHECK(until(&u, 203, "open"));
	CHECK_INT(count_in(&u.got, "[USB-3 is plugged in again]"), 1);
	hub_detach(u.c);
	u.got.len = 0;
	attach(&u, 203); /* who comes now is not shown the other adapter's lines */
	rounds(&u, 50);
	CHECK_INT(count_in(&u.got, "the former one"), 0);
	hub_detach(u.c);
	u.c = NULL;
	down(&u);
}

/* What was in at the start is not told; settings hold over it. */
TEST(at_the_start)
{
	static struct unit u;
	struct portcfg cfg;
	up(&u);
	put_in(&u, 0, "ttyACM0", cisco);
	put_in(&u, 1, "ttyUSB0", ftdi);
	start(&u, false);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	CHECK_INT(setup(&u, "1-1.4"), 202);
	portcfg_default(&cfg);
	snprintf(cfg.name, sizeof cfg.name, "core-sw");
	cfg.line.baud = 115200;
	cfg.ssh_port = 4000;
	CHECK_INT(make(&u, USB_SET, 202, NULL, NULL, &cfg), 202);
	CHECK(until(&u, 201, "open") && until(&u, 202, "open"));
	CHECK_INT(u.events.len, 0);
	stop(&u);
	pull(&u, 0, "ttyACM0", "1-1.2");
	buf_free(&u.notes);
	u.notes = (struct buf){0};
	start(&u, false);
	CHECK(until(&u, 202, "open"));
	struct hub_info i;
	hub_info(usbmgr_hub(u.m, 202), &i);
	CHECK_INT(i.line.baud, 115200);
	CHECK_STR(usbdef_label(usbmgr_def(u.m, 202)), "core-sw");
	CHECK_STR(state(&u, 201), "unplugged");
	CHECK_STR(usbdef_label(usbmgr_def(u.m, 201)), "Cisco console");
	CHECK_INT(u.events.len, 0);
	CHECK_INT(u.notes.len, 0); /* the serial console that is away: nothing */
	down(&u);
}

TEST(broken_file)
{
	static struct unit u;
	up(&u);
	tusb_put(u.state, USB_FILE, "{\"ports\":[{\"n\":7}]}");
	put_in(&u, 0, "ttyACM0", cisco);
	start(&u, false);
	CHECK(usbmgr_err(u.m) != NULL);
	rounds(&u, 60);
	CHECK_INT(make(&u, USB_SETUP, 0, "1-1.2:00@1", "", NULL), 0);
	CHECK_INT(u.status, 503);
	CHECK(strncmp(u.err, "the USB consoles could not be loaded: ", 38) == 0);
	CHECK(usbmgr_hub(u.m, 201) == NULL && usbmgr_hub(NULL, 201) == NULL && !usbmgr_log_held(NULL, 201));
	char *text = NULL, p[400];
	size_t len;
	snprintf(p, sizeof p, "%s/%s", u.state, USB_FILE);
	FILE *f = fopen(p, "r");
	CHECK(getdelim(&text, &len, 0, f) > 0 && strcmp(text, "{\"ports\":[{\"n\":7}]}\n") == 0);
	fclose(f);
	free(text);
	down(&u);
}

TEST(seventeenth)
{
	static struct unit u;
	char node[16], path[17][16];
	up(&u);
	start(&u, false);
	for (int i = 0; i < 17; i++) {
		snprintf(node, sizeof node, "ttyUSB%d", i);
		snprintf(path[i], sizeof path[i], "1-1.%d", i + 1);
		put_in(&u, i, node, elsewhere(ftdi, path[i]));
	}
	for (int i = 0; i < 16; i++)
		CHECK_INT(setup(&u, path[i]), 201 + i);
	CHECK_INT(setup(&u, path[16]), 0);
	CHECK_STR(u.err, "16 USB consoles are remembered already: forget one first");
	CHECK_INT(u.status, 409);
	CHECK_INT(make(&u, USB_FORGET, 205, NULL, NULL, NULL), 0);
	CHECK_STR(u.err, "USB-5 is in use: unplug it or turn it off first");
	pull(&u, 4, "ttyUSB4", path[4]);
	CHECK(until(&u, 205, "unplugged"));
	alerts_event(u.al, 205, "port error: x");
	CHECK_INT(make(&u, USB_FORGET, 205, NULL, NULL, NULL), 205);
	CHECK_STR(buf_str(&u.line), "USB-5 forgotten: name \"\", \"FTDI cable\" (0403:6001, no serial number, socket 1-1.5)");
	CHECK_STR(state(&u, 205), "none");
	struct alerts_pending ap;
	alerts_get(u.al, 205, &ap);
	CHECK_INT(ap.count, 0);
	CHECK_INT(setup(&u, path[16]), 205);
	CHECK_INT(make(&u, USB_FORGET, 217, NULL, NULL, NULL), 0);
	CHECK_INT(u.status, 404);
	const char *s = view(&u); /* by number still */
	CHECK(strstr(s, "\"n\":204") < strstr(s, "\"n\":205") && strstr(s, "\"n\":205") < strstr(s, "\"n\":206"));
	down(&u);
}

/* Refusals change nothing. */
TEST(refusals)
{
	static struct unit u;
	struct portcfg cfg;
	char p[400];
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyACM0", cisco);
	char key[64];
	snprintf(key, sizeof key, "%s", key_at(&u, "1-1.2"));
	CHECK_INT(make(&u, USB_SETUP, 0, "1-9:00@7", "", NULL), 0);
	CHECK_STR(u.err, "that adapter is not there any more: look again");
	CHECK_INT(u.status, 409);
	CHECK_INT(make(&u, USB_SETUP, 0, key, "bad name", NULL), 0);
	CHECK_INT(u.status, 400);
	snprintf(p, sizeof p, "%s/%s", u.state, USB_FILE); /* the file cannot be written */
	mkdir(p, 0755);
	CHECK_INT(make(&u, USB_SETUP, 0, key, "", NULL), 0);
	CHECK(strncmp(u.err, "the USB console was not kept: ", 30) == 0);
	rmdir(p);
	CHECK(usbmgr_hub(u.m, 201) == NULL && u.line.len == 0);
	u.taken = 3201;
	CHECK_INT(make(&u, USB_SETUP, 0, key, "sw", NULL), 201);
	CHECK(usbmgr_def(u.m, 201)->cfg.ssh_off);
	portcfg_default(&cfg);
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 0);
	CHECK_STR(u.err, "taken");
	CHECK_INT(u.status, 400);
	CHECK_INT(make(&u, USB_SETUP, 0, key, "", NULL), 0);
	CHECK_STR(u.err, "that adapter is USB-1 already");
	CHECK_INT(make(&u, USB_SET, 202, NULL, NULL, &cfg), 0);
	CHECK_INT(u.status, 404);
	/* settings that are not kept: the port has its old ones */
	CHECK(until(&u, 201, "open"));
	unlink(p);
	mkdir(p, 0755);
	cfg.ssh_off = true;
	cfg.line.baud = 1200;
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 0);
	CHECK(strncmp(u.err, "the settings were not kept: ", 28) == 0);
	CHECK_INT(usbmgr_def(u.m, 201)->cfg.line.baud, 9600);
	rmdir(p);
	down(&u);
}

/* An adapter that comes and goes: told once, closed until it stays; the record has a bound. */
static void no_line(void *arg, const char *err)
{
	(void)arg;
	(void)err;
}

TEST(unsteady)
{
	static struct unit u;
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	CHECK(until(&u, 201, "open"));
	for (int i = 0; i < 15; i++) {
		pull(&u, 0, "ttyUSB0", "1-1.4");
		rounds(&u, 60);
		put_in(&u, 0, "ttyUSB0", ftdi);
		rounds(&u, 60);
	}
	CHECK(until(&u, 201, "unsteady"));
	CHECK(event(&u, "the USB adapter in socket 1-1.4 comes and goes: it is opened when it has stayed 30 s\n"));
	CHECK_INT(count_in(&u.events, "plugged") + count_in(&u.events, "new USB"), USBMGR_BUDGET);
	CHECK(strstr(view(&u), "\"state\":\"unsteady\"") != NULL);
	rounds(&u, 100);
	CHECK_STR(state(&u, 201), "unsteady");
	ahead_ms += USBMGR_UNSTEADY_MS;
	CHECK(until(&u, 201, "open"));
	ahead_ms += USBMGR_BUDGET_MS;
	pull(&u, 0, "ttyUSB0", "1-1.4");
	CHECK(event(&u, " more pluggings in and out were not recorded\n"));
	CHECK(until(&u, 201, "unplugged"));
	/* nothing there: nothing known any more */
	ahead_ms += USBMGR_UNSTEADY_IN_MS;
	rounds(&u, 60);
	down(&u);
}

/* Once unsteady, only having stayed 30 s ends it, not that the first pluggings are a minute ago. */
TEST(unsteady_until_it_stayed)
{
	static struct unit u;
	static const int64_t between[] = {14000, 14000, 14000, 16000};
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	CHECK(until(&u, 201, "open"));
	for (int i = 0; i < 4; i++) {
		pull(&u, 0, "ttyUSB0", "1-1.4");
		rounds(&u, 60);
		ahead_ms += between[i];
		put_in(&u, 0, "ttyUSB0", ftdi);
		rounds(&u, 60);
	}
	CHECK(until(&u, 201, "unsteady"));
	ahead_ms += 5000;
	rounds(&u, 200);
	CHECK_STR(state(&u, 201), "unsteady");
	ahead_ms += USBMGR_UNSTEADY_MS - 5000;
	CHECK(until(&u, 201, "open"));
	down(&u);
}

/* The end waits for no adapter: neither for its open settings nor for a change of them; and a port whose
 * Speed? hangs is forgotten, and turned off, at once. */
static struct hub *probed;

static void end_probe(void *arg)
{
	(void)arg;
	char err[200];
	hub_probe_end(probed, err, sizeof err);
}

static void nobody_waits(int what)
{
	static struct unit u;
	up(&u);
	start(&u, false);
	t_slow_req_ms = 1500;
	if (what == 0)
		atomic_store(&t_slow_req, TCSETS); /* the open's */
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	if (what == 0) {
		int64_t end = t_mono_ms() + 4000;
		while (atomic_load(&t_slow_req) != 0 && t_mono_ms() < end)
			loop_once(u.l, 5);
	} else {
		struct line l = {.baud = 19200, .data_bits = 8, .parity = 'N', .stop_bits = 1};
		struct hub_probe p = {.line = no_line, .closing = end_probe};
		CHECK(until(&u, 201, "open"));
		atomic_store(&t_slow_req, TCSETS);
		probed = usbmgr_hub(u.m, 201);
		CHECK_INT(hub_probe_begin(probed, &p, u.err, sizeof u.err), 0);
		CHECK_INT(hub_probe_line(usbmgr_hub(u.m, 201), &l, u.err, sizeof u.err), 1);
		rounds(&u, 100);
	}
	CHECK(atomic_load(&t_slow_req) == 0);
	int64_t t0 = t_mono_ms();
	if (what == 2) {
		pull(&u, 0, "ttyUSB0", "1-1.4");
		CHECK(until(&u, 201, "unplugged"));
		CHECK_INT(make(&u, USB_FORGET, 201, NULL, NULL, NULL), 201);
		CHECK_STR(u.err, "");
	} else if (what == 3) {
		struct portcfg c;
		portcfg_default(&c);
		c.off = true;
		CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &c), 201);
		CHECK_STR(state(&u, 201), "off");
	}
	usbmgr_free(u.m);
	u.m = NULL;
	CHECK(t_mono_ms() - t0 < 700);
	usleep(1700000); /* the adapter's thread ends by itself */
	down(&u);
}

TEST(the_end_during_an_open)
{
	nobody_waits(0);
}

TEST(the_end_during_a_setting)
{
	nobody_waits(1);
}

TEST(forgotten_during_a_setting)
{
	nobody_waits(2);
}

TEST(off_during_a_setting)
{
	nobody_waits(3);
}

/* A new socket not on file yet is written at the end: at the next start another adapter in the one
 * that is on file must not get the port. */
TEST(the_last_socket_is_kept)
{
	static struct unit u;
	struct usbdef *f;
	int n;
	char err[300];
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyACM0", cisco);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	pull(&u, 0, "ttyACM0", "1-1.2");
	CHECK(until(&u, 201, "unplugged"));
	put_in(&u, 0, "ttyACM0", elsewhere(cisco, "2-4"));
	CHECK(until(&u, 201, "open"));
	pull(&u, 0, "ttyACM0", "2-4");
	CHECK(until(&u, 201, "unplugged"));
	put_in(&u, 0, "ttyACM0", elsewhere(cisco, "2-3"));
	CHECK(until(&u, 201, "open"));
	CHECK(stop(&u));
	CHECK_INT(usbdefs_load(u.state, &f, &n, err, sizeof err), 0);
	CHECK(n == 1 && strcmp(f[0].id.path, "2-3") == 0);
	usbdefs_free(f, n);
	/* if it cannot be written then, the service hears of it */
	start(&u, false);
	CHECK(until(&u, 201, "open"));
	char path[400];
	snprintf(path, sizeof path, "%s/usb-consoles.json", u.state);
	CHECK_INT(unlink(path), 0);
	CHECK_INT(mkdir(path, 0700), 0);
	pull(&u, 0, "ttyACM0", "2-3");
	CHECK(until(&u, 201, "unplugged"));
	put_in(&u, 0, "ttyACM0", elsewhere(cisco, "2-1"));
	CHECK(until(&u, 201, "open"));
	CHECK(!stop(&u));
	CHECK_INT(rmdir(path), 0);
	down(&u);
}

/* A settings change begun on settings that somebody has changed meanwhile is refused. */
TEST(a_change_undoes_no_other)
{
	static struct unit u;
	struct portcfg c;
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	portcfg_default(&c);
	c.idle_min = 5;
	struct usbchange *mo = usbchange_new(u.m, USB_SET, 201, NULL, NULL, &c, "mo");
	CHECK_INT(usbchange_begin(mo, &u.status, u.err, sizeof u.err), 0);
	portcfg_default(&c);
	c.off = true;
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &c), 201);
	CHECK_INT(usbchange_begin(mo, &u.status, u.err, sizeof u.err), -1);
	CHECK_INT(u.status, 409);
	CHECK_STR(u.err, "USB-1's settings are being changed: try again in a moment");
	usbchange_end(mo, -1, &u.line, u.err, sizeof u.err);
	usbchange_free(mo);
	CHECK_STR(state(&u, 201), "off");
	down(&u);
}

/* A held list still to be written when a restore has put its own there adds to it. */
TEST(held_after_a_restore)
{
	static struct unit u;
	char path[400], text[64] = "";
	up(&u);
	struct saver *sv = saver_new(u.l);
	REQUIRE(sv != NULL);
	snprintf(path, sizeof path, "%s/usb-logs-held.json", u.state);
	const struct logaside_opts o = {.l = u.l, .first = 201, .count = 16, .held_path = path, .saver = sv, .log = on_log};
	struct logaside *a = logaside_new(&o);
	REQUIRE(a != NULL);
	saver_lock(sv);
	logaside_gone(a, 203);
	CHECK_INT(logaside_hold_file(path, 201, 1u << 4, u.err, sizeof u.err), 0);
	saver_unlock(sv, true);
	saver_drain(sv);
	FILE *f = fopen(path, "r");
	REQUIRE(f != NULL);
	CHECK(fgets(text, sizeof text, f) != NULL);
	fclose(f);
	CHECK_STR(text, "{\"held\":[203,205]}\n");
	logaside_free(a);
	saver_free(sv);
	loop_free(u.l);
}

static void on_aside(void *arg, int n, const char *text)
{
	on_event(arg, n, text, NULL);
}

static void no_relog(void *arg, int n)
{
	(void)arg;
	(void)n;
}

static void wr(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	REQUIRE(f != NULL);
	fputs(text, f);
	fclose(f);
}

static const char *text_of(const char *path)
{
	static char text[200];
	text[0] = '\0';
	FILE *f = fopen(path, "r");
	if (f != NULL) {
		(void)!fgets(text, sizeof text, f);
		fclose(f);
	}
	return text;
}

/* A damaged list is not "nothing held": every number with a log is held (its folder set aside at once),
 * all of them without a storage, and administrators are told. */
TEST(damaged_held_list)
{
	static const char *const bad[] = {"", "{", "{}", "null", "{\"held\":null}", "{\"held\":[\"201\"]}", "{\"held\":[201,101]}", "{\"held\":[201]}x"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		static struct unit u;
		char path[400], dir[600], to[700];
		up(&u);
		snprintf(path, sizeof path, "%s/usb-logs-held.json", u.state);
		struct logaside_opts o = {.l = u.l, .first = 201, .count = 16, .held_path = path, .log = on_log, .arg = &u, .event = on_aside, .relog = no_relog};
		wr(path, bad[i]);
		CHECK_INT(logaside_hold_file(path, 201, 1u << 4, u.err, sizeof u.err), 0);
		wr(path, bad[i]);
		struct logaside *a = logaside_new(&o); /* no storage */
		REQUIRE(a != NULL);
		CHECK(logaside_held(a, 201) && logaside_held(a, 216));
		CHECK_STR(text_of(path), "{\"held\":[201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216]}\n");
		logaside_free(a);
		snprintf(dir, sizeof dir, "%s/port-203", u.logs);
		REQUIRE(mkdir(dir, 0755) == 0);
		snprintf(to, sizeof to, "%s/2026-12-01.log", dir);
		wr(to, "a former one's\n");
		wr(path, bad[i]);
		o.dir = u.logs;
		u.events.len = 0;
		REQUIRE((a = logaside_new(&o)) != NULL);
		CHECK(strncmp(buf_str(&u.events), "the list of the USB consoles' held logs is damaged: every log kept at a USB console's number is taken for a former one's, set aside and not shown there\nUSB-3: a former log at its number is kept aside as port-203.removed-", 215) == 0);
		CHECK(access(dir, F_OK) != 0);
		CHECK(!logaside_held(a, 203) && !logaside_held(a, 201));
		CHECK_STR(text_of(path), "{\"held\":[]}\n");
		logaside_free(a);
		loop_free(u.l);
		buf_free(&u.events);
	}
}

static struct user people[3];
static int npeople, told_rights;

static const struct user *on_users(void *arg, int *n)
{
	(void)arg;
	*n = npeople;
	return people;
}

static void on_rights(void *arg)
{
	(void)arg;
	told_rights++;
}

static struct usbchange *rights(struct unit *u, const char *user, unsigned uid, int n, enum level l)
{
	unsigned char usb[USB_MAX] = {0};
	struct usbchange *c = usbchange_new(u->m, USB_RIGHTS, 0, NULL, NULL, NULL, "alice");
	if (n != 0)
		usb[n - USB_FIRST] = (unsigned char)l;
	usbchange_rights(c, user, uid, usb);
	u->err[0] = '\0';
	return c;
}

static int kept_level(struct unit *u, const char *user, unsigned uid)
{
	struct usbdef *f;
	int n;
	char err[300];
	if (usbdefs_load(u->state, &f, &n, err, sizeof err) != 0 || n != 1)
		return -1;
	int l = usbdef_level(&f[0], user, uid);
	usbdefs_free(f, n);
	return l;
}

/* The rights are the ports': kept in their file, gone with the port and with the user. */
TEST(the_rights_are_with_the_ports)
{
	static struct unit u;
	up(&u);
	start(&u, false);
	stop(&u);
	u.o.users = on_users;
	u.o.rights = on_rights;
	char err[300];
	people[0] = (struct user){.name = "bob", .uid = 2001};
	people[1] = (struct user){.name = "zoe", .uid = 2002};
	npeople = 2;
	told_rights = 0;
	REQUIRE((u.al = alerts_start(u.l, 2, &(struct alerts_opts){0})) != NULL);
	struct hub_hooks none = {0};
	u.o.alerts = u.al;
	u.o.hooks = &none;
	REQUIRE((u.m = usbmgr_new(&u.o, err, sizeof err)) != NULL);
	put_in(&u, 0, "ttyACM0", cisco);
	CHECK_INT(setup(&u, "1-1.2"), 201);
	/* on no port, none */
	struct usbchange *c = rights(&u, "bob", 2001, 205, LEVEL_USE);
	CHECK(usbchange_begin(c, &u.status, u.err, sizeof u.err) != 0 && u.status == 400);
	CHECK_STR(u.err, "there is no USB console USB-5");
	usbchange_end(c, -1, NULL, u.err, sizeof u.err);
	CHECK_STR(u.err, "there is no USB console USB-5");
	usbchange_free(c);
	/* given; the same again writes nothing */
	int was = told_rights;
	for (int i = 0; i < 2; i++) {
		c = rights(&u, "bob", 2001, 201, LEVEL_MANAGE);
		CHECK_INT(usbchange_begin(c, &u.status, u.err, sizeof u.err), 0);
		CHECK(usbchange_same(c) == (i == 1));
		CHECK_INT(usbchange_write(c, u.err, sizeof u.err), 0);
		usbchange_end(c, 0, NULL, NULL, 0);
		usbchange_free(c);
	}
	CHECK_INT(told_rights, was + 1);
	unsigned char usb[USB_MAX] = {0};
	usbmgr_level(u.m, "bob", 2001, usb);
	CHECK(usb[0] == LEVEL_MANAGE && usb[1] == LEVEL_NONE);
	CHECK_INT(kept_level(&u, "bob", 2001), LEVEL_MANAGE);
	/* what goes with it could not be written: the file is as it was */
	c = rights(&u, "zoe", 2002, 201, LEVEL_USE);
	CHECK_INT(usbchange_begin(c, &u.status, u.err, sizeof u.err), 0);
	CHECK_INT(usbchange_write(c, u.err, sizeof u.err), 0);
	CHECK_INT(kept_level(&u, "zoe", 2002), LEVEL_USE);
	usbchange_undo(c);
	usbchange_end(c, -1, NULL, NULL, 0);
	usbchange_free(c);
	CHECK(kept_level(&u, "zoe", 2002) == LEVEL_NONE && kept_level(&u, "bob", 2001) == LEVEL_MANAGE);
	/* nor could it be put back: the next look does it */
	c = rights(&u, "zoe", 2002, 201, LEVEL_USE);
	CHECK_INT(usbchange_begin(c, &u.status, u.err, sizeof u.err), 0);
	CHECK_INT(usbchange_write(c, u.err, sizeof u.err), 0);
	if (geteuid() != 0) {
		chmod(u.state, 0500);
		usbchange_undo(c);
		chmod(u.state, 0700);
		CHECK_INT(kept_level(&u, "zoe", 2002), LEVEL_USE);
	}
	usbchange_end(c, -1, NULL, NULL, 0);
	usbchange_free(c);
	rounds(&u, 200);
	CHECK(geteuid() == 0 || kept_level(&u, "zoe", 2002) == LEVEL_NONE);
	/* settings and another adapter leave them, a look too */
	struct portcfg cfg;
	portcfg_default(&cfg);
	snprintf(cfg.name, sizeof cfg.name, "edge");
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 201);
	CHECK_INT(kept_level(&u, "bob", 2001), LEVEL_MANAGE);
	/* somebody else with the name, by con-users: gone for good */
	people[0].uid = 2003;
	rounds(&u, 100);
	CHECK_INT(kept_level(&u, "bob", 2001), LEVEL_NONE);
	people[0].uid = 2001;
	usb[0] = LEVEL_NONE;
	usbmgr_level(u.m, "bob", 2001, usb);
	CHECK_INT(usb[0], LEVEL_NONE);
	down(&u);
}

/* All a port's log files' text. */
static const char *log_text(struct unit *u)
{
	static char *text;
	char cmd[500];
	free(text);
	text = NULL;
	size_t n = 0;
	portlog_sync(u->pl);
	snprintf(cmd, sizeof cmd, "cat '%s'/port-201/*.log 2>/dev/null", u->logs);
	FILE *f = popen(cmd, "r");
	ssize_t k = getdelim(&text, &n, 0, f);
	pclose(f);
	return k > 0 ? text : "";
}

/* The log follows the port, is set aside with it, and never shows a former port's. */
TEST(logs)
{
	static struct unit u;
	struct portcfg cfg;
	char p[400];
	up(&u);
	snprintf(p, sizeof p, "%s/port-201", u.logs);
	mkdir(p, 0750);
	tusb_put(p, "2026-01-01.log", "a former port's");
	start(&u, true);
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	CHECK(event(&u, "USB-1: a former log at its number is kept aside as port-201.removed-"));
	CHECK(until(&u, 201, "open"));
	REQUIRE(write(u.end[0].m, "early\r\n", 7) == 7);
	rounds(&u, 100);
	CHECK(strstr(log_text(&u), "early") != NULL && strstr(log_text(&u), "former") == NULL);
	pull(&u, 0, "ttyUSB0", "1-1.4");
	CHECK(until(&u, 201, "unplugged"));
	CHECK(strstr(log_text(&u), "[USB-1 is unplugged: this goes on when it is plugged in again]") != NULL);
	put_in(&u, 0, "ttyUSB0", elsewhere(ftdi, "1-1.7"));
	CHECK_INT(make(&u, USB_ASSIGN, 201, key_at(&u, "1-1.7"), NULL, NULL), 201);
	CHECK(strstr(log_text(&u), "[another adapter by alice: \"FTDI cable\" (0403:6001, no serial number, socket 1-1.7)]") != NULL);
	CHECK(until(&u, 201, "open"));
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 201);
	CHECK_STR(state(&u, 201), "off");
	CHECK_INT(make(&u, USB_FORGET, 201, NULL, NULL, NULL), 201);
	CHECK(event(&u, "USB-1: its log is kept aside as port-201.removed-"));
	CHECK_STR(log_text(&u), "");
	CHECK(!usbmgr_log_held(u.m, 201));
	stop(&u);
	/* without a storage the number is held */
	start(&u, false);
	CHECK_INT(setup(&u, "1-1.7"), 201);
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 201);
	CHECK_INT(make(&u, USB_FORGET, 201, NULL, NULL, NULL), 201);
	CHECK(usbmgr_log_held(u.m, 201));
	stop(&u);
	start(&u, true);
	CHECK(!usbmgr_log_held(u.m, 201));
	down(&u);
}

/* While the file is written: the adapter goes, or changes its socket. */
TEST(looks_meanwhile)
{
	static struct unit u;
	int status;
	char err[300];
	struct buf line = {0};
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyUSB0", ftdi);
	struct usbchange *c = usbchange_new(u.m, USB_SETUP, 0, key_at(&u, "1-1.4"), "fw", NULL, "alice");
	CHECK_INT(usbchange_begin(c, &status, err, sizeof err), 0);
	CHECK_INT(usbchange_write(c, err, sizeof err), 0);
	pull(&u, 0, "ttyUSB0", "1-1.4");
	rounds(&u, 100);
	usbchange_end(c, 0, &line, err, sizeof err);
	usbchange_free(c);
	rounds(&u, 60);
	CHECK_STR(state(&u, 201), "unplugged");
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK(until(&u, 201, "open"));
	put_in(&u, 1, "ttyACM0", cisco);
	CHECK_INT(setup(&u, "1-1.2"), 202);
	CHECK(until(&u, 202, "open"));
	/* a setting, and the socket's change between its begin and its end */
	struct portcfg cfg;
	portcfg_default(&cfg);
	snprintf(cfg.name, sizeof cfg.name, "edge");
	c = usbchange_new(u.m, USB_SET, 202, NULL, NULL, &cfg, "alice");
	CHECK_INT(usbchange_begin(c, &status, err, sizeof err), 0);
	pull(&u, 1, "ttyACM0", "1-1.2");
	rounds(&u, 60);
	ahead_ms += 1000;
	put_in(&u, 1, "ttyACM0", elsewhere(cisco, "2-4"));
	CHECK(until(&u, 202, "open"));
	CHECK_INT(usbchange_write(c, err, sizeof err), 0);
	usbchange_end(c, 0, &line, err, sizeof err);
	usbchange_free(c);
	CHECK_STR(usbmgr_def(u.m, 202)->id.path, "2-4");
	CHECK_STR(usbmgr_def(u.m, 202)->cfg.name, "edge");
	ahead_ms += USBMGR_PATHS_MS + 1000;
	rounds(&u, 100);
	struct usbdef *f;
	int n;
	CHECK_INT(usbdefs_load(u.state, &f, &n, err, sizeof err), 0);
	CHECK(n == 2 && strcmp(f[1].id.path, "2-4") == 0 && strcmp(f[1].cfg.name, "edge") == 0);
	usbdefs_free(f, n);
	buf_free(&line);
	down(&u);
}

/* Another adapter takes the node of one that is being opened, or was pulled between two looks: the
 * port never talks to it. */
TEST(another_at_the_node)
{
	static struct unit u;
	up(&u);
	start(&u, false);
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	CHECK(until(&u, 201, "open"));
	attach(&u, 201);
	pull(&u, 0, "ttyUSB0", "1-1.4");
	put_in(&u, 0, "ttyUSB0", (struct tusb){"1-1.6", "00", "1a86", "7523", NULL, NULL, "ch341"});
	key_at(&u, "1-1.6");
	(void)!write(u.end[0].m, "secret", 6);
	rounds(&u, 100);
	CHECK_STR(state(&u, 201), "unplugged");
	CHECK_INT(count_in(&u.got, "secret"), 0);
	CHECK_INT(count_in(&u.got, "port error"), 0);
	/* out and in between two looks: told as such, and open again */
	pull(&u, 0, "ttyUSB0", "1-1.6");
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK(until(&u, 201, "open"));
	pull(&u, 0, "ttyUSB0", "1-1.4");
	put_in(&u, 0, "ttyUSB0", ftdi);
	rounds(&u, 150);
	CHECK(until(&u, 201, "open"));
	CHECK_INT(count_in(&u.got, GONE), 2);
	CHECK_INT(count_in(&u.got, BACK), 2);
	hub_detach(u.c);
	u.c = NULL;
	down(&u);
}

static bool any(void *arg, int n)
{
	(void)arg;
	(void)n;
	return true;
}

static int snapshots(struct unit *u)
{
	struct buf b = {0};
	int n = 0;
	snapshot_list_json(u->o.snaps, &b, any, NULL);
	for (const char *s = buf_str(&b); (s = strstr(s, "\"id\":")) != NULL; s++)
		n++;
	buf_free(&b);
	return n;
}

/* A console's snapshots go to the adapter that takes its place, and away with it when it is forgotten. */
TEST(snapshots_of_a_console)
{
	static struct unit u;
	struct portcfg cfg;
	struct hub_span s;
	up(&u);
	struct snapshot_opts o = {.l = u.l, .nports = 2, .run = u.state, .every_ms = 5};
	snapcfg_default(&o.cfg);
	REQUIRE((snaps = snapshot_new(&o)) != NULL);
	start(&u, true);
	snapshot_start(snaps);
	put_in(&u, 0, "ttyUSB0", ftdi);
	CHECK_INT(setup(&u, "1-1.4"), 201);
	CHECK(until(&u, 201, "open"));
	REQUIRE(write(u.end[0].m, "early\r\n", 7) == 7);
	rounds(&u, 100);
	snapshot_alert(u.o.snaps, 201, 0, "early", 5);
	for (int i = 0; i < 1000 && snapshots(&u) == 0; i++)
		rounds(&u, 5);
	CHECK_INT(snapshots(&u), 1);
	pull(&u, 0, "ttyUSB0", "1-1.4");
	CHECK(until(&u, 201, "unplugged"));
	put_in(&u, 0, "ttyUSB0", elsewhere(ftdi, "1-1.7"));
	CHECK_INT(make(&u, USB_ASSIGN, 201, key_at(&u, "1-1.7"), NULL, NULL), 201);
	CHECK_INT(snapshots(&u), 1); /* the console's still */
	hub_span(usbmgr_hub(u.m, 201), 0, &s);
	CHECK(s.over); /* but nothing of the new device in it */
	portcfg_default(&cfg);
	cfg.off = true;
	CHECK_INT(make(&u, USB_SET, 201, NULL, NULL, &cfg), 201);
	CHECK_INT(snapshots(&u), 1);
	CHECK_INT(make(&u, USB_FORGET, 201, NULL, NULL, NULL), 201);
	CHECK_INT(snapshots(&u), 0);
	CHECK(snapshot_hub(u.o.snaps, 201) == NULL);
	snapshot_end(snaps, 5000);
	down(&u);
	snapshot_free(snaps);
	snaps = NULL;
}
