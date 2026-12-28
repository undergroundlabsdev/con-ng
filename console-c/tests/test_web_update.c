/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_update and fwhelper: the firmware update from the web page, both sides: the routes through
 * webd on a socket in the test's directory, and root's helper in a process of its own, started as
 * console-sync does it (the request file looked for). con-flash is a script that notes how it was
 * called; the real one, on a flash made of files, is in tests/opengear/test_con_flash.sh and test_web_update.sh.
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "fwhelper.h"
#include "sha256.h"
#include "sysproc.h"

#include <sys/file.h>
#include <sys/mman.h>

#define SIZE 700000

/* A full drive: in libc's place, for the helper's process too (the switch is shared with it).
 * 1: no room is seen; 2: room was seen, but is gone when it is taken. */
static int *full;

int fstatvfs(int fd, struct statvfs *v)
{
	(void)fd;
	memset(v, 0, sizeof *v);
	v->f_frsize = v->f_bsize = 4096;
	v->f_bavail = full != NULL && *full == 1 ? 1000 : 1000000;
	return 0;
}

int posix_fallocate(int fd, off_t at, off_t n)
{
	(void)at;
	return full != NULL && *full == 2 ? ENOSPC : ftruncate(fd, n) == 0 ? 0 : errno;
}

/* con-flash: "state" says state.txt; "stage" keeps the file as next.bin and changes the state;
 * RC.stage, RC.update: refused with that text. */
static const char SCRIPT[] =
	"#!/bin/sh\n"
	"T=${0%/*}\n"
	"echo \"$* user=$DOAS_USER from=$SSH_CLIENT in=${PWD##*/}\" >> $T/calls\n"
	"case $1 in\n"
	"state) [ ! -f $T/RC.state ] || exit 1; cat $T/state.txt; [ -z \"$2\" ] || echo \"file=1.0-ram\" ;;\n"
	"stage|check) for f; do :; done; cp \"$f\" $T/got.bin\n"
	"    [ ! -f $T/slow ] || sleep 1\n"
	"    [ ! -f $T/RC.stage ] || { echo \"con-flash: $f: $(cat $T/RC.stage)\" >&2; exit 1; }\n"
	"    [ $1 = check ] || printf 'next=1.0-new\\nnext_sha=%s\\nnext_size=%s\\n' \"$3\" $(wc -c < \"$f\") >> $T/state.txt ;;\n"
	"update) [ ! -f $T/hang ] || sleep 4\n"
	"    sed -n 's/^SigIgn:[^0-9a-f]*//p' /proc/self/status > $T/sigign\n"
	"    [ ! -f $T/RC.update ] || { echo \"con-flash: $(cat $T/RC.update)\" >&2; exit 1; } ;;\n"
	"esac\n";

struct rig {
	struct tapi t;
	pid_t helper;
	char *image, sha[65], drive[2100], mem[2100];
	const char *mem_was;
};

static void text_file(struct rig *r, const char *name, const char *s)
{
	char p[2400];
	snprintf(p, sizeof p, "%s/%s", r->t.dir, name);
	put(p, s, strlen(s), 0644);
}

static bool there(struct rig *r, const char *name)
{
	char p[2400];
	snprintf(p, sizeof p, "%s/%s", r->t.dir, name);
	return access(p, F_OK) == 0;
}

static const char *file(struct rig *r, const char *name)
{
	static char out[9000];
	char p[2400];
	size_t n = 0;
	snprintf(p, sizeof p, "%s/%s", r->t.dir, name);
	char *s = slurp(p, &n);
	snprintf(out, sizeof out, "%s", s != NULL ? s : "");
	free(s);
	return out;
}

static void free_kb(struct rig *r, long kb)
{
	char s[80];
	snprintf(s, sizeof s, "MemTotal: 46000 kB\nMemAvailable:  %ld kB\n", kb);
	put(r->mem, s, strlen(s), 0644);
}

/* con-flash's state: from the flash, with the drive in use or not. */
static void unit(struct rig *r, bool drive)
{
	char s[2600];
	snprintf(s, sizeof s, "booted=flash\nconfirmed=yes\nflash=con-ng\nflash_version=1.0-old\ndrive=%s\ndir=%s\n",
		 drive ? "yes" : "no", drive ? r->drive : "");
	text_file(r, "state.txt", s);
}

/* console-sync and the helpers it starts, until it is killed with its group. */
static void sync_loop(struct rig *r, const struct fwhelper *h)
{
	char req[2300], err[600];
	setpgid(0, 0);
	snprintf(req, sizeof req, "%s/%s", r->t.dir, FW_REQUEST);
	signal(SIGCHLD, SIG_DFL);
	for (;;) {
		if (unlink(req) == 0 && fork() == 0) {
			int rc = fwhelper(h, err, sizeof err);
			if (rc != 0)
				text_file(r, "helper.err", err);
			_exit(0);
		}
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
		usleep(3000);
	}
}

static int up(struct rig *r, const struct fwhelper *change)
{
	char p[2400];
	static struct fwhelper h;
	memset(r, 0, sizeof *r);
	if (tapi_up(&r->t) != 0)
		return -1;
	snprintf(p, sizeof p, "%s/console", r->t.dir);
	mkdir(p, 0700);
	snprintf(r->drive, sizeof r->drive, "%s/drive", r->t.dir);
	mkdir(r->drive, 0700);
	snprintf(r->mem, sizeof r->mem, "%s/meminfo", r->t.dir);
	r->mem_was = sysproc_meminfo;
	sysproc_meminfo = r->mem;
	free_kb(r, 21000);
	unit(r, true);
	r->t.ctx.update_wait_ms = 5000;
	r->image = malloc(SIZE);
	if (r->image == NULL)
		return -1;
	for (int i = 0; i < SIZE; i++)
		r->image[i] = (char)(i * 7 + i / 251);
	memcpy(r->image, "\x45\x3d\xcd\x28", 4);
	sha256_hex(r->image, SIZE, r->sha);
	snprintf(p, sizeof p, "%s/con-flash", r->t.dir);
	put(p, SCRIPT, sizeof SCRIPT - 1, 0755);
	chmod(p, 0755);
	h = change != NULL ? *change : fwhelper_unit;
	h.run = r->t.dir;
	h.flash = strdup(p);
	h.self = h.flash; /* its "audit" is noted with the calls */
	h.state_dir = r->t.dir;
	h.oom = NULL;
	h.uid = getuid();
	fflush(NULL);
	r->helper = fork();
	if (r->helper == 0) {
		sync_loop(r, &h);
		_exit(0);
	}
	setpgid(r->helper, r->helper);
	free((char *)(uintptr_t)h.flash);
	return r->helper > 0 ? 0 : -1;
}

static void down(struct rig *r)
{
	kill(-r->helper, SIGKILL);
	waitpid(r->helper, NULL, 0);
	sysproc_meminfo = r->mem_was;
	free(r->image);
	tapi_down(&r->t);
}

static void turn(struct rig *r, int ms)
{
	for (int i = 0; i < ms; i++)
		loop_once(r->t.l, 1);
}

static void send_head(struct rig *r, struct cli *c, const char *user, const char *sha, unsigned long long n)
{
	char q[1200];
	int k = snprintf(q, sizeof q,
			 "PUT /api/update/image?sha256=%s HTTP/1.1\r\nHost: " TAPI_HOST "\r\nCookie: " WEB_COOKIE
			 "=%s\r\n" TAPI_ORIGIN TAPI_XFF "Content-Length: %llu\r\nConnection: close\r\n\r\n",
			 sha, tapi_login(&r->t, user), n);
	cli_open(&r->t.w, c);
	cli_send(c, q, (size_t)k);
}

/* n bytes of the image from at, as fast as they are taken, until the answer. */
static void send_image(struct rig *r, struct cli *c, const char *data, size_t at, size_t n)
{
	for (int i = 0; i < 20000 && at < n && !c->eof; i++) {
		ssize_t k = send(c->fd, data + at, n - at < 40000 ? n - at : 40000, MSG_NOSIGNAL);
		if (k > 0)
			at += (size_t)k;
		cli_pump(&r->t.w, c);
	}
}

static void answered(struct rig *r, struct cli *c, struct resp *p)
{
	for (int i = 0; i < 10000 && !c->eof; i++)
		cli_pump(&r->t.w, c);
	CHECK(c->eof);
	take_apart(p, &c->got, c->eof);
	cli_close(c);
}

static void upload(struct rig *r, const char *data, size_t n, const char *sha, struct resp *p)
{
	struct cli c;
	send_head(r, &c, "admin", sha, n);
	send_image(r, &c, data, 0, n);
	answered(r, &c, p);
}

/* What GET says, once nothing is under way and root has been asked. */
static const char *state(struct rig *r, struct resp *p)
{
	for (int i = 0; i < 400; i++) {
		tapi_ask(&r->t, "GET", "/api/update/image", "admin", NULL, NULL, p);
		if (strstr(tapi_body(p), "\"busy\":\"\",\"looking\":false") != NULL)
			break;
		turn(r, 10);
	}
	return tapi_body(p);
}

static bool has(const char *s, const char *what)
{
	if (strstr(s, what) != NULL)
		return true;
	fprintf(stderr, "no \"%s\" in: %s\n", what, s);
	return false;
}

/* Nothing of an image is left anywhere, and con-flash was asked for nothing but the state. */
static void nothing_left(struct rig *r)
{
	turn(r, 50);
	CHECK(!there(r, "drive/upload.bin"));
	CHECK(!there(r, "update/image.new"));
	CHECK(!there(r, "update/image.bin"));
	CHECK(strstr(file(r, "calls"), "stage") == NULL && strstr(file(r, "calls"), "check") == NULL &&
	      strstr(file(r, "calls"), "update ") == NULL);
}

static struct resp p;

TEST(to_the_drive_then_the_flash)
{
	struct rig r;
	char body[200], want[400];
	REQUIRE(up(&r, NULL) == 0);
	const char *s = state(&r, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(s, "\"booted\":\"flash\",\"flash\":\"con-ng\",\"flash_version\":\"1.0-old\""));
	CHECK(has(s, "\"confirmed\":true,\"drive\":true,\"ready\":null,\"error\":\"\"}"));
	CHECK(strstr(s, r.drive) == NULL);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(p.head, "Content-Type: application/json"));
	CHECK(has(tapi_body(&p), "\"busy\":\"check\""));
	s = state(&r, &p);
	snprintf(want, sizeof want, "\"ready\":{\"sha256\":\"%s\",\"size\":%d,\"where\":\"drive\",\"version\":\"1.0-new\"}", r.sha, SIZE);
	CHECK(has(s, want));
	size_t n = 0;
	char path[2300];
	snprintf(path, sizeof path, "%s/got.bin", r.t.dir);
	char *got = slurp(path, &n);
	CHECK(got != NULL && n == SIZE && memcmp(got, r.image, SIZE) == 0);
	free(got);
	snprintf(want, sizeof want, "stage --sha256 %s upload.bin user=admin from=192.0.2.7 in=drive\n", r.sha);
	CHECK(has(file(&r, "calls"), want));
	CHECK(!there(&r, "drive/upload.bin"));
	/* the image that was looked at, or none */
	snprintf(body, sizeof body, "{\"sha256\":\"%064d\"}", 0);
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "another image is ready by now"));
	CHECK(strstr(file(&r, "calls"), "update ") == NULL);
	snprintf(body, sizeof body, "{\"sha256\":\"%s\"}", r.sha);
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(tapi_body(&p), "\"busy\":\"write\""));
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 409);
	turn(&r, 1500);
	snprintf(want, sizeof want, "update -y --sha256 %s --staged user=admin from=192.0.2.7", r.sha);
	CHECK(has(file(&r, "calls"), want));
	tapi_ask(&r.t, "GET", "/api/update/image", "admin", NULL, NULL, &p);
	CHECK(has(tapi_body(&p), "\"restarting\":true"));
	s = file(&r, "audit.log");
	CHECK(has(s, "update: an image is being sent, 700000 bytes"));
	CHECK(has(s, "update: the image is checked and ready"));
	CHECK(has(s, "update: writing the image to the flash"));
	down(&r);
}

TEST(tried_and_refused_by_con_flash)
{
	struct rig r;
	char body[200];
	REQUIRE(up(&r, NULL) == 0);
	snprintf(body, sizeof body, "{\"sha256\":\"%s\"}", r.sha);
	tapi_ask(&r.t, "POST", "/api/update/image/try", "admin", "ok", body, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "no image is ready"));
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	text_file(&r, "RC.update", "the drive\tdid not \"keep\" it\ncon-flash: written no more. Do not restart.\nand more of it");
	tapi_ask(&r.t, "POST", "/api/update/image/try", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	const char *s = state(&r, &p);
	CHECK(has(s, "\"error\":\"the drive did not \\\"keep\\\" it; written no more. Do not restart.\""));
	CHECK_INT(strtoul(file(&r, "sigign"), NULL, 16) & 1, 0); /* SIGHUP: the services started after it have it */
	CHECK(has(s, "\"restarting\":false"));
	CHECK(has(file(&r, "calls"), "--trial --staged"));
	CHECK(has(file(&r, "audit.log"), "update: the trial was not started: the drive did not"));
	/* the service gone meanwhile (con-flash stops it): the helper records it, and it is kept */
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	web_update_close(&r.t.ctx);
	for (int i = 0; i < 300 && strstr(file(&r, "calls"), " audit ") == NULL; i++)
		usleep(10000);
	CHECK(has(file(&r, "calls"), "audit admin 192.0.2.7 update: the flash was not written: the drive did not"));
	CHECK(has(state(&r, &p), "\"error\":\"the drive did not"));
	/* an image con-flash refuses */
	text_file(&r, "RC.stage", "its kernel cannot start");
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(state(&r, &p), "\"error\":\"its kernel cannot start\""));
	CHECK(!there(&r, "drive/upload.bin"));
	down(&r);
}

/* No way back (con-flash's word): the image is not taken, and one that is there is not written, but tried. */
TEST(no_way_back)
{
	struct rig r;
	char body[200], text[2600];
	REQUIRE(up(&r, NULL) == 0);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(state(&r, &p), "\"refuse\":\"\""));
	snprintf(text, sizeof text, "%srefuse=this start is not confirmed yet\n", file(&r, "state.txt"));
	text_file(&r, "state.txt", text);
	text_file(&r, "calls", "");
	snprintf(body, sizeof body, "{\"sha256\":\"%s\"}", r.sha);
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "this start is not confirmed yet: nothing was changed"));
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "this start is not confirmed yet: nothing was changed"));
	CHECK(has(state(&r, &p), "\"refuse\":\"this start is not confirmed yet\""));
	CHECK(strstr(file(&r, "calls"), "update ") == NULL && strstr(file(&r, "calls"), "stage") == NULL);
	tapi_ask(&r.t, "POST", "/api/update/image/try", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

TEST(what_is_no_image_for_it)
{
	struct rig r;
	char sha[65];
	REQUIRE(up(&r, NULL) == 0);
	static const struct {
		const char *magic, *text;
	} bad[] = {{"\x27\x05\x19\x56", FW_SLC_KERNEL}, {"hsqs", FW_SLC_SYSTEM}, {"PK\x03\x04", FW_NOT_OURS}};
	for (int i = 0; i < 3; i++) {
		memcpy(r.image, bad[i].magic, 4);
		sha256_hex(r.image, SIZE, sha);
		upload(&r, r.image, SIZE, sha, &p);
		CHECK_INT(p.status, 400);
		CHECK(has(tapi_body(&p), bad[i].text));
	}
	/* damaged on the way */
	memcpy(r.image, "\x45\x3d\xcd\x28", 4);
	r.image[SIZE - 1] ^= 1;
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 400);
	CHECK(has(tapi_body(&p), "not the one given"));
	nothing_left(&r);
	/* the request itself */
	upload(&r, "x", 1, "", &p);
	CHECK_INT(p.status, 400);
	struct cli c;
	send_head(&r, &c, "admin", r.sha, FW_IMAGE_MAX + 1);
	answered(&r, &c, &p);
	CHECK_INT(p.status, 413);
	send_head(&r, &c, "admin", r.sha, 0);
	answered(&r, &c, &p);
	CHECK_INT(p.status, 411);
	nothing_left(&r);
	down(&r);
}

TEST(cut_off_slow_and_two_at_once)
{
	struct fwhelper h = fwhelper_unit;
	struct rig r;
	struct cli c, d;
	h.idle_ms = 400;
	REQUIRE(up(&r, &h) == 0);
	/* the browser gone half way */
	send_head(&r, &c, "admin", r.sha, SIZE);
	send_image(&r, &c, r.image, 0, SIZE / 2);
	/* another one meanwhile */
	send_head(&r, &d, "admin", r.sha, SIZE);
	answered(&r, &d, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), WEB_UPDATE_BUSY));
	tapi_ask(&r.t, "GET", "/api/update/image", "admin", NULL, NULL, &p);
	CHECK(has(tapi_body(&p), "\"busy\":\"send\""));
	cli_close(&c);
	CHECK(has(state(&r, &p), "\"error\":\"the image ended after "));
	nothing_left(&r);
	/* one that stops coming */
	send_head(&r, &c, "admin", r.sha, SIZE);
	send_image(&r, &c, r.image, 0, SIZE / 2);
	answered(&r, &c, &p);
	CHECK_INT(p.status, 408);
	nothing_left(&r);
	/* the service gone: the helper drops it */
	send_head(&r, &c, "admin", r.sha, SIZE);
	send_image(&r, &c, r.image, 0, SIZE / 2);
	web_update_close(&r.t.ctx);
	cli_close(&c);
	turn(&r, 100);
	nothing_left(&r);
	/* and after all that, one that is taken */
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

TEST(who_may)
{
	struct rig r;
	struct cli c;
	REQUIRE(up(&r, NULL) == 0);
	static const char *const asks[][2] = {{"GET", "/api/update/image"}, {"PUT", "/api/update/image"},
					      {"POST", "/api/update/image/write"}, {"POST", "/api/update/image/try"}};
	for (int i = 0; i < 4; i++) {
		tapi_ask(&r.t, asks[i][0], asks[i][1], "bob", "ok", i > 1 ? "{}" : NULL, &p);
		CHECK_INT(p.status, 403);
		tapi_ask(&r.t, asks[i][0], asks[i][1], NULL, "ok", i > 1 ? "{}" : NULL, &p);
		CHECK_INT(p.status, 401);
		if (i > 0) {
			tapi_ask(&r.t, asks[i][0], asks[i][1], "admin", "bad", i > 1 ? "{}" : NULL, &p);
			CHECK_INT(p.status, 403);
		}
	}
	CHECK(!there(&r, "calls"));
	/* logged out while it comes: dropped before con-flash sees it */
	send_head(&r, &c, "admin", r.sha, SIZE);
	send_image(&r, &c, r.image, 0, SIZE / 2);
	sessions_end_user(r.t.ctx.sessions, "admin");
	send_image(&r, &c, r.image, SIZE / 2, SIZE);
	answered(&r, &c, &p);
	CHECK_INT(p.status, 401);
	CHECK(has(tapi_body(&p), WEB_UPDATE_ENDED));
	nothing_left(&r);
	down(&r);
}

TEST(without_the_drive)
{
	struct fwhelper h = fwhelper_unit;
	struct rig r;
	struct cli c;
	char body[200];
	h.keep_ms = 700;
	REQUIRE(up(&r, &h) == 0);
	unit(&r, false);
	/* too little memory for it: con-flash's 8 MB and more must be left */
	free_kb(&r, SIZE / 1024 + FW_RAM_LEFT_KB - 1);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "the internal USB drive is not prepared (con-usb prepare)"));
	nothing_left(&r);
	/* memory that goes while it comes */
	free_kb(&r, 21000);
	send_head(&r, &c, "admin", r.sha, SIZE);
	send_image(&r, &c, r.image, 0, SIZE / 2);
	for (int i = 0; i < 300 && strstr(tapi_body(&p), "\"sent\":2") == NULL; i++) {
		tapi_ask(&r.t, "GET", "/api/update/image", "admin", NULL, NULL, &p);
		turn(&r, 5);
	}
	free_kb(&r, FW_RAM_LOW_KB - 1);
	send_image(&r, &c, r.image, SIZE / 2, SIZE);
	answered(&r, &c, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "short of memory"));
	nothing_left(&r);
	/* room */
	free_kb(&r, 21000);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(state(&r, &p), "\"size\":700000,\"where\":\"ram\",\"version\":\"1.0-ram\"}"));
	CHECK(has(file(&r, "calls"), "check --sha256 "));
	snprintf(body, sizeof body, "{\"sha256\":\"%s\"}", r.sha);
	tapi_ask(&r.t, "POST", "/api/update/image/try", "admin", "ok", body, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "a trial needs the internal USB drive"));
	/* not dropped while the flash is in doubt; then it is */
	text_file(&r, "flash-unsure", "");
	turn(&r, 1200);
	CHECK(there(&r, "update/image.bin"));
	char path[2300];
	snprintf(path, sizeof path, "%s/flash-unsure", r.t.dir);
	unlink(path);
	turn(&r, 300);
	CHECK(!there(&r, "update/image.bin"));
	CHECK(has(state(&r, &p), "\"ready\":null"));
	/* written from there */
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	turn(&r, 1500);
	CHECK(has(file(&r, "calls"), " image.bin user=admin from=192.0.2.7 in=update"));
	down(&r);
}

/* The flash in doubt, the image in RAM the only whole one: it stays until another is checked. */
TEST(the_only_whole_image_stays)
{
	struct rig r;
	char first[65], body[200], old[65];
	REQUIRE(up(&r, NULL) == 0);
	unit(&r, false);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	snprintf(old, sizeof old, "%s", r.sha);
	text_file(&r, "flash-unsure", "");
	/* no room for two: refused, and what to do */
	free_kb(&r, SIZE / 1024 + FW_RAM_LEFT_KB - 1);
	r.image[SIZE - 1] ^= 1;
	sha256_hex(r.image, SIZE, first);
	upload(&r, r.image, SIZE, first, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "Write the image that is ready, or prepare the internal USB drive (con-usb prepare)"));
	CHECK(has(file(&r, "update/image.sha256"), old));
	/* room for two: a wrong file, a cut one and one con-flash refuses leave it */
	free_kb(&r, 21000);
	upload(&r, "not an image of ours", 20, old, &p);
	CHECK_INT(p.status, 400);
	upload(&r, r.image, SIZE, old, &p);
	CHECK_INT(p.status, 400);
	text_file(&r, "RC.stage", "its kernel cannot start");
	upload(&r, r.image, SIZE, first, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(state(&r, &p), "its kernel cannot start"));
	CHECK(has(file(&r, "update/image.sha256"), old));
	CHECK(there(&r, "update/image.bin"));
	CHECK(!there(&r, "update/image.new"));
	/* and it can be written */
	snprintf(body, sizeof body, "{\"sha256\":\"%s\"}", old);
	text_file(&r, "RC.update", "no");
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	/* a good one takes its place */
	char path[2300];
	snprintf(path, sizeof path, "%s/RC.stage", r.t.dir);
	unlink(path);
	upload(&r, r.image, SIZE, first, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	CHECK(has(file(&r, "update/image.sha256"), first));
	down(&r);
}

/* The flash is whole: an image in RAM may go for the next one, if both do not fit; it is said. */
TEST(the_one_before_dropped_and_said)
{
	struct rig r;
	char other[65];
	REQUIRE(up(&r, NULL) == 0);
	unit(&r, false);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	r.image[SIZE - 1] ^= 1;
	sha256_hex(r.image, SIZE, other);
	/* not even without the one before: that one stays */
	free_kb(&r, FW_RAM_LEFT_KB - 1);
	upload(&r, r.image, SIZE, other, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "nothing was changed"));
	CHECK(there(&r, "update/image.bin"));
	free_kb(&r, FW_RAM_LEFT_KB + 100);
	upload(&r, r.image, SIZE, other, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "the image that was ready in RAM was dropped; the flash was not changed"));
	CHECK(strstr(tapi_body(&p), "nothing was changed") == NULL);
	CHECK(!there(&r, "update/image.bin"));
	CHECK(strstr(file(&r, "update/state"), "ram=") == NULL);
	down(&r);
}

/* Another con-flash or con-usb prepare has the lock: no image goes to a drive that may go. */
TEST(the_drive_is_being_made)
{
	struct rig r;
	char path[2300];
	REQUIRE(up(&r, NULL) == 0);
	snprintf(path, sizeof path, "%s/con-flash.lock", r.t.dir);
	int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	REQUIRE(fd >= 0 && flock(fd, LOCK_EX) == 0);
	/* both locks found with a mode that lets others hold them (an older version's) */
	char mine[2300];
	struct stat st;
	snprintf(mine, sizeof mine, "%s/" FW_LOCK, r.t.dir);
	int own = open(mine, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	REQUIRE(own >= 0 && fchmod(own, 0644) == 0 && fchmod(fd, 0644) == 0);
	close(own);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "con-flash or con-usb is at work"));
	CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK(stat(mine, &st) == 0 && (st.st_mode & 0777) == 0600);
	nothing_left(&r);
	close(fd);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

/* Nothing more is heard of a write that has begun: not "the flash was not written". */
TEST(a_write_nobody_hears_of)
{
	struct rig r;
	char body[200];
	REQUIRE(up(&r, NULL) == 0);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	state(&r, &p);
	text_file(&r, "hang", "");
	r.t.ctx.update_silent_ms = 1500;
	snprintf(body, sizeof body, "{\"sha256\":\"%s\"}", r.sha);
	tapi_ask(&r.t, "POST", "/api/update/image/write", "admin", "ok", body, &p);
	CHECK_INT(p.status, 200);
	turn(&r, 2500);
	tapi_ask(&r.t, "GET", "/api/update/image", "admin", NULL, NULL, &p);
	CHECK(has(tapi_body(&p), "con-flash may still be at work"));
	CHECK(has(file(&r, "audit.log"), "it is not known whether the flash was written"));
	CHECK(strstr(file(&r, "audit.log"), "the flash was not written") == NULL);
	down(&r);
}

TEST(a_full_drive)
{
	struct rig r;
	full = mmap(NULL, sizeof *full, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	REQUIRE(full != MAP_FAILED);
	REQUIRE(up(&r, NULL) == 0);
	*full = 1;
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "the internal USB drive has too little room for the image (28 MB are needed)"));
	nothing_left(&r);
	*full = 2;
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 507);
	CHECK(has(tapi_body(&p), "no room for the image: "));
	nothing_left(&r);
	*full = 0;
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 200);
	down(&r);
}

TEST(no_helper_and_no_state)
{
	struct rig r;
	REQUIRE(up(&r, NULL) == 0);
	text_file(&r, "RC.state", "");
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 500);
	CHECK(has(tapi_body(&p), "con-flash does not say"));
	unit(&r, true);
	char path[2300];
	snprintf(path, sizeof path, "%s/RC.state", r.t.dir);
	unlink(path);
	text_file(&r, "state.txt", "booted=ram\ndrive=no\n");
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 409);
	CHECK(has(tapi_body(&p), "runs from RAM"));
	/* a drive that has gone */
	unit(&r, true);
	rmdir(r.drive);
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 500);
	CHECK(has(tapi_body(&p), "the internal USB drive"));
	nothing_left(&r);
	kill(-r.helper, SIGSTOP);
	r.t.ctx.update_wait_ms = 300;
	upload(&r, r.image, SIZE, r.sha, &p);
	CHECK_INT(p.status, 503);
	CHECK(has(tapi_body(&p), WEB_UPDATE_NO_HELPER));
	CHECK(!there(&r, FW_REQUEST));
	down(&r);
}

/* The sum of what comes in pieces is that of the whole, whatever the pieces. */
TEST(sha256_in_pieces)
{
	char d[400], a[65], b[65];
	for (size_t i = 0; i < sizeof d; i++)
		d[i] = (char)(i * 31);
	sha256_hex("abc", 3, a);
	CHECK_STR(a, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	for (size_t n = 0; n <= sizeof d; n += 7)
		for (size_t k = 1; k < 140; k += 9) {
			struct sha256 s;
			sha256_start(&s);
			for (size_t at = 0; at < n; at += k)
				sha256_add(&s, d + at, n - at < k ? n - at : k);
			sha256_end(&s, b);
			sha256_hex(d, n, a);
			REQUIRE(strcmp(a, b) == 0);
		}
}
