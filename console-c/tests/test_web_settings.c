/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_settings: the settings backup and restore routes (contracts W §6; plan 3 Task 5,
 * ruling R5) through webd on a socket in the test's directory (tapi.h's rig, the Opengear's
 * offers), the texts Go's (test_settings.c checks them all against Go's): the download's
 * headers and archive, a restore written and answered, refusals that write nothing, the
 * restart a second after the answer, the reader's one place shared with the log reads.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include <dirent.h>
#include <zlib.h>

#include "logread.h"
#include "safefile.h"
#include "settings.h"
#include "web_settings.h"

static int restarts;

static void count_restart(struct webd_ctx *ctx)
{
	(void)ctx;
	restarts++;
}

static time_t fixed_now(void)
{
	return (time_t)1796289300; /* 2026-12-03 09:15:00 UTC */
}

static int up(struct tapi *r)
{
	setenv("TZ", "UTC", 1);
	tzset();
	restarts = 0;
	if (tapi_up(r) != 0)
		return -1;
	const char *o = getenv("T_OPENSSL");
	r->ctx.openssl = o != NULL && *o != '\0' ? o : "/usr/bin/openssl";
	r->ctx.restart = count_restart;
	r->ctx.now = fixed_now;
	return 0;
}

static char *gunzip(const char *gz, size_t len, size_t *n)
{
	z_stream zs;
	memset(&zs, 0, sizeof zs);
	if (inflateInit2(&zs, 16 + 15) != Z_OK)
		abort();
	size_t cap = 1 << 20;
	char *out = malloc(cap);
	zs.next_in = (Bytef *)(uintptr_t)gz;
	zs.avail_in = (uInt)len;
	zs.next_out = (Bytef *)out;
	zs.avail_out = (uInt)cap;
	inflate(&zs, Z_FINISH);
	*n = cap - zs.avail_out;
	inflateEnd(&zs);
	return out;
}

/* An archive of good settings (a backup of a folder holding them), malloc'd. */
/* (the unit of these tests has no id) */
#define UNTOLD "\"It cannot be told which unit this backup is from: check the users and their access rights\""

static char *good_archive(size_t *len, bool with_skipped)
{
	char d[3000];
	snprintf(d, sizeof d, "%s/src", t_tmpdir());
	mkdir(d, 0700);
	const char *net = "{\"hostname\":\"core-rack\",\"eth0\":{\"mode\":\"both\",\"address\":\"192.168.0.1/24\"},"
			  "\"eth1\":{\"mode\":\"static\",\"address\":\"192.168.250.1/24\"}}";
	put(path_in(d, "network.json"), net, strlen(net), 0600);
	put(path_in(d, "notice.txt"), "Restored.\n", 10, 0600);
	const char *ports = "{\"ports\":[{\"n\":2,\"name\":\"router\",\"line\":{\"baud\":9600,"
			    "\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1,\"rtscts\":false}}]}";
	put(path_in(d, "ports.json"), ports, strlen(ports), 0600);
	if (with_skipped)
		put(path_in(d, "snmp.json"), "x", 1, 0600);
	struct buf out = {0};
	char err[512] = "";
	struct timespec at = {1800000000, 0};
	if (!CHECK(settings_backup(d, "elsewhere", at, &out, err, sizeof err) == 0))
		abort();
	*len = out.len;
	return out.p;
}

static void run_for(struct tapi *r, int ms)
{
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	do {
		loop_once(r->l, 5);
		clock_gettime(CLOCK_MONOTONIC, &b);
	} while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}

/* GET /api/settings/backup: Go's headers, the archive of the state (the manifest names this
 * unit), the activity line; a user who is no administrator is refused. */
TEST(backup_route)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	put(path_in(r.dir, "notice.txt"), "Hi.\n", 4, 0600);
	static struct resp p;
	tapi_ask(&r, "GET", "/api/settings/backup", "admin", NULL, NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Type"), "application/gzip");
	CHECK_STR(hval(&p, "Content-Disposition"),
		  "attachment; filename=\"con-ng-settings-unit-7-20261203-091500.tar.gz\"");
	check_common(&p, true);
	size_t n = 0;
	char *tar = gunzip(p.body, p.body_len, &n);
	CHECK(n > 1024 && strcmp(tar, SETTINGS_MANIFEST) == 0);
	CHECK(memmem(tar, n, "con-ng settings 1\nhost unit-7\nmade 2026-12-03T09:15:00Z\n", 56) != NULL);
	CHECK(memmem(tar, n, "users.json", 10) != NULL && memmem(tar, n, "Hi.\n", 4) != NULL);
	free(tar);
	char *audit = tapi_audit_text(&r);
	CHECK(strstr(audit, "admin 192.0.2.7 settings backup downloaded\n") != NULL);
	free(audit);
	tapi_ask(&r, "GET", "/api/settings/backup", "bob", NULL, NULL, &p);
	CHECK_INT(p.status, 403);
	CHECK_STR(tapi_body(&p), "{\"error\":\"only an administrator may manage users\"}\n");
	tapi_down(&r);
}

/* restore-roundtrip, restore-restarts: written, recorded, answered with Go's body; the
 * restart comes a second after the answer, once. */
TEST(restore_route)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	size_t len;
	char *gz = good_archive(&len, true);
	static struct resp p;
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "ok", gz, len, &p);
	CHECK_INT(p.status, 200);
	CHECK_STR(hval(&p, "Content-Type"), "application/json");
	CHECK_STR(tapi_body(&p), "{\"notes\":[" UNTOLD "],\"restart\":true,\"restored\":3}\n");
	char *audit = tapi_audit_text(&r);
	CHECK(strstr(audit, "admin 192.0.2.7 settings restored (3 files; skipped: snmp.json); "
			    "the service starts again\n") != NULL);
	free(audit);
	char *notice = slurp(path_in(r.dir, "notice.txt"), NULL);
	CHECK_STR(notice, "Restored.\n");
	free(notice);
	char *net = slurp(path_in(r.dir, "network.json"), NULL);
	CHECK(net != NULL && strstr(net, "\"trial\": \"") != NULL && strstr(net, "core-rack") != NULL);
	free(net);
	CHECK(access(path_in(r.dir, "snmp.json"), F_OK) != 0);
	CHECK_INT(restarts, 0);
	run_for(&r, 600);
	CHECK_INT(restarts, 0);
	run_for(&r, 700);
	CHECK_INT(restarts, 1);
	run_for(&r, 1200);
	CHECK_INT(restarts, 1);
	free(gz);
	tapi_down(&r);
}

/* The choices of the systems and USB consoles, in the query: off unless "1"; what was left out is answered, and
 * recorded for the unit alone, the systems and the USB consoles apart. */
TEST(restore_choices)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	char d[3000], err[512] = "";
	free(good_archive(&(size_t){0}, false));
	snprintf(d, sizeof d, "%s/src", t_tmpdir());
	static const char sys[] = "{\"systems\":[{\"n\":102,\"name\":\"core\",\"host\":\"192.0.2.2\",\"tcp_port\":22,\"username\":\"x\"}]}";
	static const char usb[] = "{\"ports\":[{\"n\":201,\"what\":\"x\",\"id\":{\"vendor\":\"05a6\",\"product\":\"0009\",\"path\":\"1-1\",\"iface\":\"00\"},"
				  "\"by\":\"socket\",\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}]}";
	put(path_in(d, "systems.json"), sys, sizeof sys - 1, 0600);
	put(path_in(d, "usb-consoles.json"), usb, sizeof usb - 1, 0600);
	struct buf out = {0};
	struct timespec at = {1800000000, 0};
	REQUIRE(settings_backup(d, "x", at, &out, err, sizeof err) == 0);
	static const struct {
		const char *query, *body;
	} bad[] = {
		{"systems_settings=yes", "{\"error\":\"systems_settings: 1 or 0\"}\n"},
		{"systems_rights=10", "{\"error\":\"systems_rights: 1 or 0\"}\n"},
		{"usb_settings=1&usb_settings=1", "{\"error\":\"usb_settings: 1 or 0\"}\n"},
		{"systems_settings=5&systems_rights=5", "{\"error\":\"systems_rights: 1 or 0\"}\n"},
		{"systems_settings=1&usb_rights=2", "{\"error\":\"usb_rights: 1 or 0\"}\n"},
	};
	char path[200];
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		snprintf(path, sizeof path, "/api/settings/restore?%s", bad[i].query);
		tapi_ask_n(&r, "POST", path, "admin", "ok", out.p, out.len, &p);
		CHECK_INT(p.status, 400);
		CHECK_STR(tapi_body(&p), bad[i].body);
	}
	CHECK(access(path_in(r.dir, "network.json"), F_OK) != 0);
	tapi_ask_n(&r, "POST", "/api/settings/restore?systems_settings=0&systems_rights=&usb_settings=1&other=5", "admin", "ok", out.p, out.len, &p);
	CHECK_INT(p.status, 200);
	/* (this rig's unit has no USB consoles) */
	CHECK_STR(tapi_body(&p), "{\"notes\":[" UNTOLD ",\"Not restored: 1 defined system\",\"Not restored: 1 USB console\"],\"restart\":true,\"restored\":3}\n");
	CHECK(access(path_in(r.dir, "systems.json"), F_OK) != 0 && access(path_in(r.dir, "usb-consoles.json"), F_OK) != 0);
	char *audit = tapi_audit_text(&r);
	CHECK(strstr(audit, "settings restored (3 files); the service starts again\n") != NULL);
	CHECK(strstr(audit, "admin 192.0.2.7 settings restored: Not restored: 1 defined system\n") != NULL);
	CHECK(strstr(audit, "admin 192.0.2.7 settings restored: Not restored: 1 USB console\n") != NULL);
	free(audit);
	buf_free(&out);
	tapi_down(&r);
}

/* With the systems' settings asked for. */
TEST(restore_systems_chosen)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	char d[3000], err[512] = "";
	free(good_archive(&(size_t){0}, false));
	snprintf(d, sizeof d, "%s/src", t_tmpdir());
	static const char sys[] = "{\"systems\":[{\"n\":102,\"name\":\"core\",\"host\":\"192.0.2.2\",\"tcp_port\":22,\"username\":\"x\"}]}";
	put(path_in(d, "systems.json"), sys, sizeof sys - 1, 0600);
	struct buf out = {0};
	struct timespec at = {1800000000, 0};
	REQUIRE(settings_backup(d, "x", at, &out, err, sizeof err) == 0);
	tapi_ask_n(&r, "POST", "/api/settings/restore?systems_settings=1", "admin", "ok", out.p, out.len, &p);
	CHECK_STR(tapi_body(&p), "{\"notes\":[" UNTOLD ",\"Nobody but administrators has a right now to: NET-B\"],\"restart\":true,\"restored\":4}\n");
	CHECK(access(path_in(r.dir, "systems.json"), F_OK) == 0);
	buf_free(&out);
	tapi_down(&r);
}

/* Until the service starts again it goes on with the users it had: the restored rights go with ports that it does
 * not have yet. And it changes none. */
TEST(restored_users_wait_for_the_start)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	char d[3000], err[512] = "";
	free(good_archive(&(size_t){0}, false));
	snprintf(d, sizeof d, "%s/src", t_tmpdir());
	static const char users[] = "{\"users\":[{\"name\":\"admin\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
				    "{\"name\":\"bob\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2001,\"ports\":null}]}";
	put(path_in(d, "users.json"), users, sizeof users - 1, 0600);
	struct buf out = {0};
	struct timespec at = {1800000000, 0};
	REQUIRE(settings_backup(d, "x", at, &out, err, sizeof err) == 0);
	/* refused: nothing is held back */
	put(path_in(d, "ports.json"), "{", 1, 0600);
	struct buf bad = {0};
	REQUIRE(settings_backup(d, "x", at, &bad, err, sizeof err) == 0);
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "ok", bad.p, bad.len, &p);
	CHECK_INT(p.status, 400);
	CHECK_INT(store_set_role(&r.st, "bob", "user", err, sizeof err), 0);
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "ok", out.p, out.len, &p);
	CHECK_INT(p.status, 200);
	char *text = slurp(path_in(r.dir, "users.json"), NULL);
	CHECK(text != NULL && strstr(text, "\"x\"") != NULL);
	free(text);
	CHECK(store_lookup(&r.st, "bob") != NULL && store_lookup(&r.st, "bob")->role == ROLE_USER);
	CHECK(store_set_role(&r.st, "bob", "admin", err, sizeof err) != 0);
	CHECK_STR(err, "the settings were restored: the service is starting again");
	buf_free(&out);
	buf_free(&bad);
	tapi_down(&r);
}

/* A refused restore: 400 with Go's text, nothing written, nothing recorded, no restart; an
 * upload over 1 MiB is 413 before it is read; the wrappers come first. */
TEST(restore_refused)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	put(path_in(r.dir, "notice.txt"), "Kept.\n", 6, 0600);
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "ok", "hello", 5, &p);
	CHECK_INT(p.status, 400);
	CHECK_STR(tapi_body(&p), "{\"error\":\"not a settings backup (not gzip)\"}\n");
	size_t len;
	char *gz = good_archive(&len, false);
	char d[3000];
	snprintf(d, sizeof d, "%s/src", t_tmpdir());
	put(path_in(d, "ports.json"), "{\"ports\":[{\"n\":9}]}", 19, 0600);
	free(gz);
	struct buf out = {0};
	char err[256];
	struct timespec at = {1800000000, 0};
	REQUIRE(settings_backup(d, "x", at, &out, err, sizeof err) == 0);
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "ok", out.p, out.len, &p);
	CHECK_INT(p.status, 400);
	CHECK(strstr(tapi_body(&p), "{\"error\":\"the port settings: ") == tapi_body(&p));
	CHECK(strstr(tapi_body(&p), "port 9:") != NULL);
	char *notice = slurp(path_in(r.dir, "notice.txt"), NULL);
	CHECK_STR(notice, "Kept.\n");
	free(notice);
	CHECK(access(path_in(r.dir, "network.json"), F_OK) != 0);
	/* too large: 413, the body not read */
	tapi_ask(&r, "POST", "/api/settings/restore", "admin", "ok", NULL, &p);
	struct buf req = {0};
	buf_addf(&req, "POST /api/settings/restore HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
		       "=%s\r\n" TAPI_ORIGIN "Content-Length: %d\r\n\r\n",
		 tapi_login(&r, "admin"), SETTINGS_MAX_ARCHIVE + 1);
	tweb_exchange(&r.w, req.p, req.len, &p);
	CHECK_INT(p.status, 413);
	CHECK_STR(tapi_body(&p), "{\"error\":\"too large\"}\n");
	buf_free(&req);
	/* not an administrator, not our pages */
	tapi_ask_n(&r, "POST", "/api/settings/restore", "bob", "ok", out.p, out.len, &p);
	CHECK_INT(p.status, 403);
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "bad", out.p, out.len, &p);
	CHECK_INT(p.status, 403);
	CHECK_STR(tapi_body(&p), "{\"error\":\"not from the SLC16's own pages\"}\n");
	char *audit = tapi_audit_text(&r);
	CHECK_STR(audit, "");
	free(audit);
	run_for(&r, 1200);
	CHECK_INT(restarts, 0);
	buf_free(&out);
	tapi_down(&r);
}

/* The reader's thread held before each job until the test lets it go (a byte on a pipe). */
static int gate[2];

static void hold(void *arg)
{
	(void)arg;
	char c;
	while (read(gate[0], &c, 1) < 0 && errno == EINTR)
		;
}

static void request(struct tapi *r, struct cli *c, const char *method, const char *path,
		    const char *body, size_t len)
{
	struct buf req = {0}, head = {0};
	buf_addf(&head, "%s %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n" TAPI_ORIGIN
		       TAPI_XFF "Content-Length: %zu\r\n\r\n",
		 method, path, tapi_login(r, "admin"), len);
	tg_request(&req, head.p, head.len);
	buf_free(&head);
	buf_add(&req, body, len);
	cli_open(&r->w, c);
	/* the socket does not wait: what it does not take now is sent as the server reads */
	for (size_t off = 0; off < req.len;) {
		ssize_t k = send(c->fd, req.p + off, req.len - off, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (k > 0)
			off += (size_t)k;
		else if (k < 0 && (errno == EAGAIN || errno == EINTR))
			loop_once(r->l, 2);
		else
			break;
	}
	buf_free(&req);
}

/* restore-uses-reader-slot: a restore waits behind a log read (here the activity view)
 * that holds the reader, and runs after it; nothing is written meanwhile. With the reader
 * full, a restore is 429. */
TEST(restore_uses_reader_slot)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	REQUIRE(pipe(gate) == 0);
	logread_set_hold(r.ctx.reader, hold, NULL);
	size_t len;
	char *gz = good_archive(&len, false);
	struct cli a, b;
	request(&r, &a, "GET", "/api/audit", "", 0);
	for (int i = 0; i < 50; i++)
		cli_pump(&r.w, &a);
	request(&r, &b, "POST", "/api/settings/restore", gz, len);
	for (int i = 0; i < 200; i++) {
		cli_pump(&r.w, &a);
		cli_pump(&r.w, &b);
	}
	CHECK_INT(logread_busy(r.ctx.reader), 2);
	CHECK(a.got.len == 0 && b.got.len == 0);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	/* three more fill the reader: the next restore is refused */
	struct cli more[3], last;
	for (int i = 0; i < 3; i++) {
		request(&r, &more[i], "GET", "/api/audit", "", 0);
		for (int k = 0; k < 50; k++)
			cli_pump(&r.w, &more[i]);
	}
	CHECK_INT(logread_busy(r.ctx.reader), 5);
	request(&r, &last, "POST", "/api/settings/restore", gz, len);
	CLI_UNTIL(&r.w, &last, last.eof);
	static struct resp p;
	take_apart(&p, &last.got, last.eof);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
	cli_close(&last);
	/* the activity view first, then the restore */
	CHECK(write(gate[1], "a", 1) == 1);
	CLI_UNTIL(&r.w, &a, a.eof);
	take_apart(&p, &a.got, a.eof);
	CHECK_INT(p.status, 200);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	CHECK(write(gate[1], "b", 1) == 1);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 200);
	CHECK_STR(tapi_body(&p), "{\"notes\":[" UNTOLD "],\"restart\":true,\"restored\":3}\n");
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) == 0);
	CHECK(write(gate[1], "cde", 3) == 3);
	for (int i = 0; i < 3; i++) {
		CLI_UNTIL(&r.w, &more[i], more[i].eof);
		cli_close(&more[i]);
	}
	cli_close(&a);
	cli_close(&b);
	free(gz);
	logread_set_hold(r.ctx.reader, NULL, NULL);
	tapi_down(&r);
}

/* A restore whose call ends before it runs (webd's backstop: a connection that waits is not
 * watched, so the backstop is what ends it) is cancelled: nothing written, nothing recorded,
 * no restart; the reader's place is let go. */
TEST(restore_gone_cancelled)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	REQUIRE(pipe(gate) == 0);
	r.ctx.defer_ms = 300;
	logread_set_hold(r.ctx.reader, hold, NULL);
	size_t len;
	char *gz = good_archive(&len, false);
	struct cli b;
	request(&r, &b, "POST", "/api/settings/restore", gz, len);
	CLI_UNTIL(&r.w, &b, b.eof);
	static struct resp p;
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 500);
	CHECK_STR(tapi_body(&p), "the restore did not answer in time, and it is not known whether it was done: look again in a minute\n");
	CHECK_INT(logread_busy(r.ctx.reader), 1);
	cli_close(&b);
	CHECK(write(gate[1], "b", 1) == 1);
	for (int i = 0; i < 2000 && logread_busy(r.ctx.reader) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(logread_busy(r.ctx.reader), 0);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	char *audit = tapi_audit_text(&r);
	CHECK_STR(audit, "");
	free(audit);
	run_for(&r, 1200);
	CHECK_INT(restarts, 0);
	free(gz);
	logread_set_hold(r.ctx.reader, NULL, NULL);
	tapi_down(&r);
}

/* A backup that takes longer than the backstop says so: it has nothing to do with a password. */
TEST(backup_late)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	REQUIRE(pipe(gate) == 0);
	r.ctx.defer_ms = 300;
	logread_set_hold(r.ctx.reader, hold, NULL);
	struct cli b;
	request(&r, &b, "GET", "/api/settings/backup", "", 0);
	CLI_UNTIL(&r.w, &b, b.eof);
	static struct resp p;
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 500);
	CHECK_STR(tapi_body(&p), "the backup was not made in time: try again in a moment\n");
	cli_close(&b);
	CHECK(write(gate[1], "b", 1) == 1);
	for (int i = 0; i < 2000 && logread_busy(r.ctx.reader) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(logread_busy(r.ctx.reader), 0);
	logread_set_hold(r.ctx.reader, NULL, NULL);
	tapi_down(&r);
}

/* A restore that waits for its turn while its asker's password is reset, or they log out: not
 * made (401), nothing written, no restart. */
enum out { RESET, DEMOTED, LOGOUT };

static void asker_out(enum out how)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	REQUIRE(pipe(gate) == 0);
	logread_set_hold(r.ctx.reader, hold, NULL);
	size_t len;
	char *gz = good_archive(&len, false), err[512];
	struct cli b, o;
	static struct resp p;
	REQUIRE(store_set_role(&r.st, "bob", "admin", err, sizeof err) == 0);
	char tok[SESSION_TOKEN_LEN + 1];
	snprintf(tok, sizeof tok, "%s", tapi_login(&r, "bob"));
	struct buf req = {0};
	buf_addf(&req, "POST /api/settings/restore HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: "
		       WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF "Content-Length: %zu\r\n\r\n",
		 tok, len);
	buf_add(&req, gz, len);
	cli_open(&r.w, &b);
	cli_send(&b, req.p, req.len);
	buf_free(&req);
	for (int i = 0; i < 2000 && logread_busy(r.ctx.reader) == 0; i++)
		loop_once(r.l, 2);
	REQUIRE(logread_busy(r.ctx.reader) == 1);
	if (how != LOGOUT) {
		tapi_ask(&r, "PUT", "/api/users/bob", "admin", "ok",
			 how == RESET ? "{\"password\":\"reset by admin\"}" : "{\"role\":\"user\"}", &p);
		CHECK_INT(p.status, 200);
	} else {
		buf_addf(&req, "POST /logout HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
			       "=%s\r\n" TAPI_ORIGIN TAPI_XFF "Connection: close\r\n\r\n", tok);
		cli_open(&r.w, &o);
		cli_send(&o, req.p, req.len);
		buf_free(&req);
		CLI_UNTIL(&r.w, &o, o.eof);
		cli_close(&o);
	}
	CHECK(write(gate[1], "b", 1) == 1);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, how == DEMOTED ? 403 : 401);
	cli_close(&b);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	run_for(&r, 1200);
	CHECK_INT(restarts, 0);
	/* the settings can still be changed */
	tapi_ask(&r, "PUT", "/api/notice", "admin", "ok", "{\"text\":\"x\"}", &p);
	CHECK_INT(p.status, 200);
	free(gz);
	logread_set_hold(r.ctx.reader, NULL, NULL);
	tapi_down(&r);
}

TEST(restore_password_reset_meanwhile)
{
	asker_out(RESET);
}

TEST(restore_demoted_meanwhile)
{
	asker_out(DEMOTED);
}

TEST(restore_logout_meanwhile)
{
	asker_out(LOGOUT);
}

static bool restore_begun(const char *dir)
{
	bool yes = false;
	/* (open, not opendir, whose own open ThreadSanitizer does not see: it took the number for
	 * one the reader's thread still had open) */
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	DIR *d = fd >= 0 ? fdopendir(fd) : NULL;
	struct dirent *e;
	while (d != NULL && (e = readdir(d)) != NULL)
		yes = yes || strncmp(e->d_name, SETTINGS_RESTORE_PREFIX, strlen(SETTINGS_RESTORE_PREFIX)) == 0;
	if (d != NULL)
		closedir(d);
	return yes;
}

/* As asker_out, but the restore is under way already and waits for the folder, which con-users
 * holds: it resets the password (or takes the role) itself, or the asker logs out. */
static void asker_out_late(enum out how)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	size_t len, ulen;
	char *gz = good_archive(&len, false), err[512];
	struct cli b;
	static struct resp p;
	REQUIRE(store_set_role(&r.st, "bob", "admin", err, sizeof err) == 0);
	char tok[SESSION_TOKEN_LEN + 1];
	snprintf(tok, sizeof tok, "%s", tapi_login(&r, "bob"));
	/* what con-users will write, made beside it before the folder is held */
	char *users = slurp(path_in(r.dir, "users.json"), &ulen);
	REQUIRE(users != NULL);
	put(path_in(r.dir, "shell.json"), users, ulen, 0600);
	free(users);
	struct store st;
	REQUIRE(store_open(&st, path_in(r.dir, "shell.json"), NULL, err, sizeof err) == 0);
	CHECK(how == RESET ? store_set_password(&st, "bob", "from the shell", false, err, sizeof err) == 0
			   : store_set_role(&st, "bob", "user", err, sizeof err) == 0);
	store_close(&st);
	users = slurp(path_in(r.dir, "shell.json"), &ulen);
	REQUIRE(users != NULL);

	int lock = safefile_lock(path_in(r.dir, "users.json"), 0, err, sizeof err);
	REQUIRE(lock >= 0);
	struct buf req = {0};
	buf_addf(&req, "POST /api/settings/restore HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: "
		       WEB_COOKIE "=%s\r\n" TAPI_ORIGIN TAPI_XFF "Content-Length: %zu\r\n\r\n",
		 tok, len);
	buf_add(&req, gz, len);
	cli_open(&r.w, &b);
	cli_send(&b, req.p, req.len);
	buf_free(&req);
	for (int i = 0; i < 5000 && !restore_begun(r.dir); i++)
		loop_once(r.l, 2);
	REQUIRE(restore_begun(r.dir));
	run_for(&r, 1000); /* the archive read and checked: it waits for the folder */
	if (how == LOGOUT) {
		struct cli o;
		buf_addf(&req, "POST /logout HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
			       "=%s\r\n" TAPI_ORIGIN TAPI_XFF "Connection: close\r\n\r\n", tok);
		cli_open(&r.w, &o);
		cli_send(&o, req.p, req.len);
		buf_free(&req);
		CLI_UNTIL(&r.w, &o, o.eof);
		cli_close(&o);
	} else {
		REQUIRE(safefile_write(path_in(r.dir, "users.json"), users, ulen, 0600, 1, err, sizeof err) == 0);
	}
	safefile_unlock(lock);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, how == DEMOTED ? 403 : 401);
	cli_close(&b);
	CHECK(access(path_in(r.dir, "notice.txt"), F_OK) != 0);
	CHECK(!restore_begun(r.dir));
	run_for(&r, 1200);
	CHECK_INT(restarts, 0);
	tapi_ask(&r, "PUT", "/api/notice", "admin", "ok", "{\"text\":\"x\"}", &p);
	CHECK_INT(p.status, 200);
	free(users);
	free(gz);
	tapi_down(&r);
}

TEST(restore_password_reset_late)
{
	asker_out_late(RESET);
}

TEST(restore_demoted_late)
{
	asker_out_late(DEMOTED);
}

TEST(restore_logout_late)
{
	asker_out_late(LOGOUT);
}

/* A restore that fails after some files are replaced: 500, no later save writes over them from
 * the old memory, the line in the activity log, and the service starts again. */
TEST(restore_half_way_seals)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	size_t len;
	char *gz = good_archive(&len, false);
	static struct resp p;
	REQUIRE(mkdir(path_in(r.dir, "notice.txt"), 0700) == 0); /* cannot be replaced */
	put(path_in(r.dir, "notice.txt/x"), "x", 1, 0600);
	struct cli b;
	request(&r, &b, "POST", "/api/settings/restore", gz, len);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 500);
	CHECK(strstr(tapi_body(&p), "; the service starts again with what was written\"}") != NULL);
	cli_close(&b);
	char *ports = slurp(path_in(r.dir, "ports.json"), NULL);
	CHECK(ports != NULL && strstr(ports, "router") != NULL);
	tapi_ask(&r, "PUT", "/api/ports/1", "admin", "ok",
		 "{\"name\":\"old\",\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}",
		 &p);
	CHECK_INT(p.status, 400);
	char *after = slurp(path_in(r.dir, "ports.json"), NULL);
	CHECK(ports != NULL && after != NULL && strcmp(ports, after) == 0);
	free(ports);
	free(after);
	char *audit = tapi_audit_text(&r);
	CHECK(strstr(audit, "settings restore failed half way") != NULL);
	free(audit);
	run_for(&r, 1300);
	CHECK_INT(restarts, 1);
	free(gz);
	tapi_down(&r);
}

/* The head of a POST of n bytes to path as user (NULL: none), and first bytes of its body. */
static void head_only(struct tapi *r, struct cli *c, const char *path, const char *user, size_t n,
		      size_t first)
{
	struct buf req = {0};
	buf_addf(&req, "POST %s HTTP/1.1\r\nHost: " TAPI_HOST "\r\n", path);
	if (user != NULL)
		buf_addf(&req, "Cookie: " WEB_COOKIE "=%s\r\n", tapi_login(r, user));
	buf_addf(&req, TAPI_ORIGIN TAPI_XFF "Content-Length: %zu\r\n\r\n", n);
	char *junk = calloc(1, first);
	buf_add(&req, junk, first);
	free(junk);
	cli_open(&r->w, c);
	cli_send(c, req.p, req.len);
	buf_free(&req);
}

/* Ruling D-11 (a): the wrappers answer from the head: a 1 MiB upload from someone not logged
 * in (401, Go's api text) or not an administrator (403) is refused while most of it is still
 * unsent, and nothing is held for it. */
TEST(restore_refused_from_head)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	const char *who[] = {NULL, "bob"};
	const char *want[] = {"not logged in\n", "{\"error\":\"only an administrator may manage users\"}\n"};
	int status[] = {401, 403};
	for (int i = 0; i < 2; i++) {
		struct cli c;
		head_only(&r, &c, "/api/settings/restore", who[i], SETTINGS_MAX_ARCHIVE, 1000);
		for (int k = 0; k < 4000 && strstr(buf_str(&c.got), "\r\n\r\n") == NULL; k++) {
			cli_pump(&r.w, &c);
			CHECK_INT(r.ctx.big_held, 0);
		}
		static struct resp p;
		take_apart(&p, &c.got, false);
		CHECK_INT(p.status, status[i]);
		CHECK(strstr(buf_str(&c.got), want[i]) != NULL);
		cli_close(&c);
	}
	tapi_down(&r);
}

/* Ruling D-11 (b), (c): one body over 64 KiB at a time (a second is 429 from its head, while
 * the first is still being sent); one restore in hand at a time (a second is 429 and its
 * upload let go at once), the hold lasting until the first is done. */
TEST(one_large_body_one_restore)
{
	struct tapi r;
	REQUIRE(up(&r) == 0);
	static struct resp p;
	struct cli a, b;
	head_only(&r, &a, "/api/settings/restore", "admin", 200000, 1000);
	for (int k = 0; k < 100; k++)
		cli_pump(&r.w, &a);
	CHECK_INT(r.ctx.big_held, 1);
	head_only(&r, &b, "/api/settings/restore", "admin", 100000, 0);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
	cli_close(&b);
	/* the first ends: its hold with it */
	cli_close(&a);
	for (int k = 0; k < 500 && webd_conns(&r.ctx) > 0; k++)
		loop_once(r.l, 2);
	CHECK_INT(r.ctx.big_held, 0);

	/* a restore held in the reader: a second (small) restore is 429, a large one too (from
	 * its head), and the first's large upload keeps the hold until it is done */
	REQUIRE(pipe(gate) == 0);
	logread_set_hold(r.ctx.reader, hold, NULL);
	size_t len;
	char *gz = good_archive(&len, false);
	char *big = calloc(1, 300000);
	memcpy(big, gz, len); /* an archive padded past 64 KiB: Read stops at the tar's end */
	request(&r, &a, "POST", "/api/settings/restore", big, 300000);
	for (int k = 0; k < 400 && r.ctx.restores == 0; k++)
		cli_pump(&r.w, &a);
	CHECK_INT(r.ctx.restores, 1);
	CHECK_INT(r.ctx.big_held, 1);
	tapi_ask_n(&r, "POST", "/api/settings/restore", "admin", "ok", gz, len, &p);
	CHECK_INT(p.status, 429);
	CHECK_STR(tapi_body(&p), "{\"error\":\"The unit is busy. Try again in a moment.\"}\n");
	head_only(&r, &b, "/api/settings/restore", "admin", 300000, 0);
	CLI_UNTIL(&r.w, &b, b.eof);
	take_apart(&p, &b.got, b.eof);
	CHECK_INT(p.status, 429);
	cli_close(&b);
	CHECK_INT(r.ctx.big_held, 1);
	CHECK_INT(r.ctx.restores, 1);
	CHECK(write(gate[1], "a", 1) == 1);
	CLI_UNTIL(&r.w, &a, a.eof);
	take_apart(&p, &a.got, a.eof);
	CHECK_INT(p.status, 200);
	CHECK_INT(r.ctx.big_held, 0);
	CHECK_INT(r.ctx.restores, 0);
	cli_close(&a);
	free(big);
	free(gz);
	logread_set_hold(r.ctx.reader, NULL, NULL);
	tapi_down(&r);
}

/* The service's restart leaves Go's reason for the next start. */
TEST(start_reason)
{
	const char *d = t_tmpdir();
	char err[256] = "";
	CHECK(web_settings_start_reason(d, err, sizeof err) == 0);
	char *s = slurp(path_in(d, "start-reason"), NULL);
	CHECK_STR(s, "after a settings restore\n");
	free(s);
	struct stat st;
	CHECK(stat(path_in(d, "start-reason"), &st) == 0 && (st.st_mode & 0777) == 0600);
}
