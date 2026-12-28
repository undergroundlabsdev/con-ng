/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mupdate: a mothership's update on the Opengear, from the mothership socket to con-flash: the
 * socket's requests as console/internal/msock/update_test.go has them, the job as
 * console/internal/mupdate/mupdate_test.go, and root's helper in a process of its own, started as
 * console-sync does it. con-flash is a script that notes how it was called and keeps two images in a
 * directory, as the drive's; the real one is in tests/opengear.
 */
#include <errno.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"
#include "tapi.h"

#include "fwhelper.h"
#include "mpolicy.h"
#include "msetting.h"
#include "msockd.h"
#include "mupdate.h"
#include "saver.h"
#include "sha256.h"
#include "upsmgr.h"

#define SIZE 300000
#define J1 "11111111111111111111111111111111"
#define J2 "22222222222222222222222222222222"

static const char SCRIPT[] =
	"#!/bin/sh\n"
	"T=${0%/*} I=${0%/*}/drive/images\n"
	"[ $1 = state ] || echo \"${0##*/} $* user=$DOAS_USER from=$SSH_CLIENT\" >> $T/calls\n"
	"no() { [ ! -f $T/RC.$1 ] || { echo \"con-flash: $(cat $T/RC.$1)\" >&2; exit 1; }; }\n"
	"case ${0##*/}:$1 in\n"
	"con-power:check) [ ! -f $T/RC.power ] || { echo \"con-power: $(cat $T/RC.power)\" >&2; exit 1; } ;;\n"
	"con-flash:state) cat $T/state.txt\n"
	"    [ ! -f $I/next.sha256 ] || printf 'next=2.0\\nnext_sha=%s\\nnext_size=%s\\n' \"$(cat $I/next.sha256)\" $(wc -c < $I/next.bin) ;;\n"
	"con-flash:stage) for f; do :; done; no stage; cp \"$f\" $I/next.bin; echo $3 > $I/next.sha256 ;;\n"
	"con-flash:check) no check ;;\n"
	"con-flash:update) [ ! -f $T/slow ] || sleep $(cat $T/slow); no update ;;\n"
	"esac\n";

struct rig {
	struct tapi t;
	struct msetting_at set;
	struct msock_ctx mc;
	pid_t helper;
	char state[2100], policy[2200], held[2200], sock[2200];
	char *image, sha[65];
};

static void text_file(struct rig *r, const char *name, const char *s)
{
	char p[2500];
	snprintf(p, sizeof p, "%s/%s", r->t.dir, name);
	put(p, s, strlen(s), 0644);
}

static void gone(struct rig *r, const char *name)
{
	char p[2500];
	snprintf(p, sizeof p, "%s/%s", r->t.dir, name);
	unlink(p);
}

static const char *file(struct rig *r, const char *name)
{
	static char out[20000];
	char p[2500];
	snprintf(p, sizeof p, "%s/%s", r->t.dir, name);
	char *s = slurp(p, NULL);
	snprintf(out, sizeof out, "%s", s != NULL ? s : "");
	free(s);
	return out;
}

static bool has(const char *s, const char *what)
{
	if (strstr(s, what) != NULL)
		return true;
	fprintf(stderr, "no \"%s\" in: %s\n", what, s);
	return false;
}

static void say(const char *line)
{
	(void)line;
}

static void setting(struct rig *r, const char *v)
{
	char err[600];
	CHECK_INT(msetting_set(&r->set, MSET_UPDATES, v, err, sizeof err), 0);
}

static void is_set(struct rig *r, const char *want)
{
	char v[MSET_VALUE], err[600];
	msetting_now(&r->set, MSET_UPDATES, v, err, sizeof err);
	CHECK_STR(v, want);
}

/* What runs: flash or trial, confirmed or not, with the drive in use or not. */
static void runs(struct rig *r, const char *what, bool confirmed, bool drive)
{
	char s[2600];
	snprintf(s, sizeof s, "%s\n", what);
	text_file(r, "image-running", s);
	if (confirmed)
		text_file(r, "boot-confirmed", "");
	else
		gone(r, "boot-confirmed");
	snprintf(s, sizeof s, "booted=%s\nconfirmed=%s\nflash=con-ng\ndrive=%s\ndir=%s\n", strcmp(what, "flash") == 0 ? "flash" : "second", confirmed ? "yes" : "no",
		 drive ? "yes" : "no", drive ? file(r, "drive.path") : "");
	text_file(r, "state.txt", s);
}

static void second(struct rig *r, const char *data, size_t n)
{
	char p[2500], sha[65];
	sha256_hex(data, n, sha);
	snprintf(p, sizeof p, "%s/drive/images/second.bin", r->t.dir);
	put(p, data, n, 0600);
	text_file(r, "drive/images/second.sha256", sha);
}

static void sync_loop(struct rig *r, const struct fwhelper *h)
{
	char req[2300], err[600];
	setpgid(0, 0);
	prctl(PR_SET_PDEATHSIG, SIGKILL); /* a test that stops at a failure does not end it */
	snprintf(req, sizeof req, "%s/%s", r->t.dir, FW_REQUEST);
	signal(SIGCHLD, SIG_DFL);
	for (;;) {
		if (unlink(req) == 0 && fork() == 0) {
			if (fwhelper(h, err, sizeof err) != 0)
				text_file(r, "helper.err", err);
			_exit(0);
		}
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
		usleep(3000);
	}
}

static void unit_up(struct rig *r)
{
	char err[600];
	r->t.ctx.mupdate = mupdate_new(r->t.l, &r->t.ctx, &r->set, r->policy, r->held, say);
	r->mc = (struct msock_ctx){.hubs = r->t.hubs, .nhubs = TAPI_NHUBS, .ports = &r->t.pm, .settings = &r->set,
				   .updates = r->t.ctx.mupdate, .policy = r->policy, .audit = r->t.audit, .saver = r->t.ctx.saver};
	unlink(r->sock);
	if (!CHECK(msockd_listen(r->t.l, r->sock, &r->mc, err, sizeof err) == 0))
		fprintf(stderr, "%s\n", err);
}

static void unit_down(struct rig *r)
{
	msockd_close(&r->mc);
	web_update_close(&r->t.ctx);
	saver_drain(r->t.ctx.saver);
	mupdate_free(r->t.ctx.mupdate);
	r->t.ctx.mupdate = NULL;
}

/* The service starts again; boot: and the unit has. */
static void again(struct rig *r, const char *boot)
{
	unit_down(r);
	if (boot != NULL)
		text_file(r, "sys/proc/sys/kernel/random/boot_id", boot);
	unit_up(r);
}

static int up(struct rig *r, const char *value, const struct fwhelper *change)
{
	static const char *const dirs[] = {"console", "drive", "drive/images", "sys/proc/sys", "sys/proc/sys/kernel",
					   "sys/proc/sys/kernel/random", "mtd", "mtd/mtd3", "dev"};
	static struct fwhelper h;
	static char flash[2400], power[2400], mtd[2400], dev[2400];
	char p[2400];
	memset(r, 0, sizeof *r);
	if (getenv("T_QEMU_USER") != NULL)
		unsetenv("LD_PRELOAD"); /* the stand-ins are the VM's own shell, whose complaint about it would be their answer */
	if (tapi_up(&r->t) != 0)
		return -1;
	for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
		snprintf(p, sizeof p, "%s/%s", r->t.dir, dirs[i]);
		mkdir(p, 0700);
	}
	snprintf(p, sizeof p, "%s/drive", r->t.dir);
	text_file(r, "drive.path", p);
	snprintf(r->state, sizeof r->state, "%s", r->t.dir);
	snprintf(r->policy, sizeof r->policy, "%s/" MPOLICY_FILE, r->t.dir);
	snprintf(r->sock, sizeof r->sock, "%s/ms.sock", r->t.dir);
	snprintf(r->held, sizeof r->held, "%s/" MPOLICY_HELD, r->t.dir);
	r->set = (struct msetting_at){.dir = r->state, .held = r->state};
	r->t.ctx.update_wait_ms = 5000;
	text_file(r, "mothership.json", "{}");
	text_file(r, "mothership-ca.pem", "ca");
	text_file(r, "mothership-joined", "joined 0123456789abcdef0123456789abcdef\n");
	text_file(r, MPOLICY_FILE, "{\"updates\":\"on\"}");
	text_file(r, "sys/proc/sys/kernel/random/boot_id", "boot-1");
	text_file(r, "mtd/mtd3/name", "con-ng-image\n");
	runs(r, "flash", true, true);
	second(r, "the one before", 14);
	setting(r, value);
	r->image = malloc(SIZE);
	if (r->image == NULL)
		return -1;
	for (int i = 0; i < SIZE; i++)
		r->image[i] = (char)(i * 7 + i / 251);
	memcpy(r->image, "\x45\x3d\xcd\x28", 4);
	sha256_hex(r->image, SIZE, r->sha);
	snprintf(flash, sizeof flash, "%s/con-flash", r->t.dir);
	snprintf(power, sizeof power, "%s/con-power", r->t.dir);
	snprintf(mtd, sizeof mtd, "%s/mtd", r->t.dir);
	snprintf(dev, sizeof dev, "%s/dev", r->t.dir);
	put(flash, SCRIPT, sizeof SCRIPT - 1, 0755);
	put(power, SCRIPT, sizeof SCRIPT - 1, 0755);
	chmod(flash, 0755);
	chmod(power, 0755);
	h = change != NULL ? *change : fwhelper_unit;
	h.run = r->t.dir;
	h.flash = h.self = flash;
	h.power = power;
	h.keyform = NULL;
	h.sys_mtd = mtd;
	h.dev = dev;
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
	unit_up(r);
	return r->helper > 0 ? 0 : -1;
}

static void down(struct rig *r)
{
	if (t_failed)
		fprintf(stderr, "calls: %s\nhelper.err: %s\n", file(r, "calls"), "");
	unit_down(r);
	kill(-r->helper, SIGKILL);
	waitpid(r->helper, NULL, 0);
	free(r->image);
	tapi_down(&r->t);
}

static void turn(struct rig *r, int ms)
{
	for (int64_t by = t_mono_ms() + ms; t_mono_ms() < by;)
		loop_once(r->t.l, 2);
}

/* ---- con-uplink ---- */

static void open_(struct rig *r, struct cli *c, const char *req)
{
	struct tweb w = {r->t.l, r->sock};
	cli_open(&w, c);
	CHECK(send(c->fd, req, strlen(req), MSG_NOSIGNAL) == (ssize_t)strlen(req));
	CHECK(send(c->fd, "\n", 1, MSG_NOSIGNAL) == 1);
}

static const char *ask(struct rig *r, const char *req)
{
	static char out[5000];
	struct cli c;
	open_(r, &c, req);
	for (int64_t by = t_mono_ms() + 15000; t_mono_ms() < by && !c.eof;)
		cli_pump(&(struct tweb){r->t.l, r->sock}, &c);
	CHECK(c.eof);
	snprintf(out, sizeof out, "%.*s", (int)c.got.len, c.got.len > 0 ? c.got.p : "");
	out[strcspn(out, "\n")] = '\0';
	cli_close(&c);
	return out;
}

static const char *offer(struct rig *r, const char *job)
{
	char q[700];
	snprintf(q, sizeof q, "{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"%s\",\"label\":\"2.0\","
		 "\"parts\":[{\"kind\":\"image\",\"size\":%d,\"sha256\":\"%s\"}]}}", job, SIZE, r->sha);
	return ask(r, q);
}

static const char *start(struct rig *r, const char *job, const char *step, bool idle)
{
	char q[300];
	snprintf(q, sizeof q, "{\"op\":\"update-start\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"%s\",\"step\":\"%s\"%s}}",
		 job, step, idle ? ",\"idle\":true" : "");
	return ask(r, q);
}

static const char *drop(struct rig *r, const char *job)
{
	char q[300];
	snprintf(q, sizeof q, "{\"op\":\"update-drop\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"%s\"}}", job);
	return ask(r, q);
}

static const char *state(struct rig *r, const char *job)
{
	char q[200];
	snprintf(q, sizeof q, "{\"op\":\"update-ask\",\"update\":{\"job\":\"%s\"}}", job);
	return ask(r, q);
}

#define OK "{\"ok\":true}"

static bool no(const char *got, const char *why)
{
	if (strncmp(got, "{\"ok\":false,\"error\":\"", 21) == 0 && strstr(got, why) != NULL)
		return true;
	fprintf(stderr, "not refused with \"%s\": %s\n", why, got);
	return false;
}

/* The state of J1 comes to be word, with why in its reason. */
static bool comes(struct rig *r, const char *word, const char *why)
{
	char want[60];
	const char *s = "";
	snprintf(want, sizeof want, "\"state\":\"%s\"", word);
	for (int64_t by = t_mono_ms() + 12000; t_mono_ms() < by; turn(r, 50)) {
		s = state(r, J1);
		if (strstr(s, want) != NULL && (why[0] == '\0' ? strstr(s, "\"why\"") == NULL : strstr(s, why) != NULL))
			return true;
	}
	fprintf(stderr, "not %s (%s): %s\n", word, why, s);
	return false;
}

enum how { WHOLE, CUT, ENDED, LONG, KIND, SILENT, EMPTIES, NO_END };

/* The image over the socket in frames, no more than 64 KiB of it not confirmed; the last frame's
 * text ("done" for the one that says so). */
static const char *image(struct rig *r, const char *job, const char *data, enum how how)
{
	static char out[700];
	char q[300], h[3];
	struct cli c;
	struct buf b = {0};
	size_t sent = 0, at = 0, taken = 0, k = 0;
	snprintf(q, sizeof q, "{\"op\":\"update-image\",\"kind\":\"image\",\"update\":{\"job\":\"%s\"}}", job);
	open_(r, &c, q);
	struct tweb w = {r->t.l, r->sock};
	for (int i = 0; i < 4000 && !c.eof && c.got.len == 0; i++)
		cli_pump(&w, &c);
	snprintf(out, sizeof out, "%.*s", (int)c.got.len, c.got.len > 0 ? c.got.p : "");
	if (strncmp(out, OK "\n", sizeof OK) != 0) {
		cli_close(&c);
		return out;
	}
	at = sizeof OK;
	strcpy(out, "nothing");
	const size_t all = how == WHOLE ? SIZE : how == LONG || how == NO_END ? SIZE : 100000;
	bool last = false;
	for (int64_t by = t_mono_ms() + 15000; t_mono_ms() < by;) {
		while (sent < all && sent - taken + 16384 <= 65536) {
			size_t n = all - sent < 16384 ? all - sent : 16384;
			h[0] = 0, h[1] = (char)(n >> 8), h[2] = (char)n;
			buf_add(&b, h, 3);
			buf_add(&b, data + sent, n);
			sent += n;
		}
		if (sent == all && !last) {
			last = true;
			if (how == LONG)
				buf_add(&b, "\0\0\1x", 4);
			if (how == WHOLE || how == LONG)
				buf_add(&b, "\3\0\0", 3);
			if (how == ENDED)
				buf_add(&b, "\2\0\3why", 6);
			if (how == KIND)
				buf_add(&b, "\1\0\1x", 4);
		}
		if (last && k == b.len && (how == EMPTIES || how == NO_END)) { /* frames of no bytes, on and on */
			b.len = k = 0;
			for (int i = 0; i < 1000; i++)
				buf_add(&b, "\0\0\0", 3);
		}
		if (k < b.len) {
			ssize_t n = send(c.fd, b.p + k, b.len - k, MSG_NOSIGNAL | MSG_DONTWAIT);
			if (n > 0)
				k += (size_t)n;
		}
		if (how == CUT && k == b.len && last)
			break;
		cli_pump(&w, &c);
		while (c.got.len >= at + 3) {
			const unsigned char *f = (const unsigned char *)c.got.p + at;
			size_t n = (size_t)f[1] << 8 | f[2];
			if (c.got.len < at + 3 + n)
				break;
			at += 3 + n;
			if (f[0] == FW_F_TAKEN && CHECK_INT(n, 4))
				taken += (size_t)f[3] << 24 | (size_t)f[4] << 16 | (size_t)f[5] << 8 | f[6];
			else if (f[0] == FW_F_DONE)
				strcpy(out, "done");
			else if (f[0] == FW_F_END)
				snprintf(out, sizeof out, "%.*s", (int)n, f + 3);
			else
				CHECK(!"a frame of another kind");
		}
		if (c.eof)
			break;
	}
	if (strcmp(out, "done") == 0)
		CHECK_INT(taken, SIZE);
	buf_free(&b);
	cli_close(&c);
	return out;
}

static void ready(struct rig *r, const char *job)
{
	CHECK_STR(offer(r, job), OK);
	CHECK_STR(image(r, job, r->image, WHOLE), "done");
}

static void flash_has(struct rig *r, const char *data, size_t n)
{
	char p[2500];
	snprintf(p, sizeof p, "%s/dev/mtd3", r->t.dir);
	put(p, data, n, 0600);
}

/* ---- */

static struct resp p;

TEST(trial_then_flash)
{
	struct rig r;
	char want[600];
	REQUIRE(up(&r, "on", NULL) == 0);
	CHECK(has(ask(&r, "{\"op\":\"policy\"}"), ",\"takes\":\"im42xx\",\"take_updates\":true"));
	ready(&r, J1);
	CHECK(has(ask(&r, "{\"op\":\"policy\"}"), "\"update\":{\"job\":\"" J1 "\",\"state\":\"ready\"}"));
	tapi_ask(&r.t, "GET", "/api/update/image", "admin", NULL, NULL, &p);
	CHECK(has(tapi_body(&p), "\"mothership\":{\"id\":\"" J1 "\",\"label\":\"2.0\""));
	CHECK(has(tapi_body(&p), "\"state\":\"ready\",\"why\":\"\",\"by\":\"mary\"}"));
	CHECK(no(offer(&r, J1), "has this image already"));
	CHECK(no(image(&r, J1, r.image, WHOLE), "waits for no image"));
	CHECK_STR(start(&r, J1, "trial", false), OK);
	snprintf(want, sizeof want, "con-flash update -y --sha256 %s --staged --trial user=mary from=mothership", r.sha);
	CHECK(has(file(&r, "calls"), want));
	CHECK(comes(&r, "asked-trial", ""));
	CHECK(no(drop(&r, J1), "asked for already"));
	again(&r, "boot-2");
	runs(&r, "trial", false, true);
	CHECK(comes(&r, "asked-trial", "not confirmed yet"));
	runs(&r, "trial", true, true);
	CHECK(comes(&r, "trial-ok", ""));
	/* the start after it is the flash's again: the trial counts */
	again(&r, "boot-3");
	runs(&r, "flash", true, true);
	turn(&r, 2500);
	CHECK(comes(&r, "trial-ok", ""));
	CHECK(no(start(&r, J1, "trial", false), "its state is trial-ok"));
	text_file(&r, "calls", "");
	CHECK_STR(start(&r, J1, "final", false), OK);
	snprintf(want, sizeof want, "con-flash update -y --sha256 %s --staged user=mary from=mothership", r.sha);
	CHECK(has(file(&r, "calls"), want));
	flash_has(&r, r.image, SIZE);
	again(&r, "boot-4");
	runs(&r, "flash", false, true);
	CHECK(comes(&r, "asked-final", "not confirmed yet"));
	runs(&r, "flash", true, true);
	CHECK(comes(&r, "done", ""));
	const char *log = file(&r, "audit.log");
	CHECK(has(log, "mary via mothership: an update to \"2.0\" (" J1 ") is offered and taken"));
	CHECK(has(log, "is on the internal USB drive and verified"));
	CHECK(has(log, "from the internal USB drive, once, is asked for"));
	CHECK(has(log, "the restart into it are asked for"));
	CHECK(has(log, "has ended: done"));
	CHECK(has(drop(&r, J1), "\"update\":{\"job\":\"" J1 "\",\"state\":\"done\"}}"));
	CHECK(strstr(ask(&r, "{\"op\":\"policy\"}"), "\"update\"") == NULL);
	again(&r, "boot-5");
	CHECK(no(offer(&r, J1), "has ended here already"));
	CHECK(comes(&r, "done", ""));
	CHECK(no(state(&r, J2), MUPDATE_NO_JOB));
	down(&r);
}

static bool is_busy(void *arg) { return web_update_busy(arg); }

/* A UPS, read by a program that says what the file "ups.says" holds. */
static int gave_way;
static void ups_says(void *arg, const char *line)
{
	(void)arg;
	gave_way += strstr(line, "not read: an update is being written") != NULL;
}

static void ups_begin(struct rig *r, const char *status)
{
	static const char prog[] = "#!/bin/sh\nwhile :; do cat \"${0%/*}/ups.says\"; sleep 0.2; done\n";
	static char p[2500]; /* upsmgr keeps the pointer */
	char line[100];
	snprintf(line, sizeof line, "r 0 1 60 900 %s\n", status);
	text_file(r, "ups.says", line);
	text_file(r, "ups.json", "{\"entries\":[{\"server\":\"192.0.2.7\",\"port\":3493,\"name\":\"ups\",\"link\":\"clear\",\"cert\":\"\",\"user\":\"\",\"clear_password\":false,\"feeds\":true}],"
		  "\"alerts\":{\"battery\":true}}");
	snprintf(p, sizeof p, "%s/con-ups", r->t.dir);
	put(p, prog, sizeof prog - 1, 0755);
	chmod(p, 0755);
	const struct upsmgr_opts o = {.l = r->t.l, .saver = r->t.ctx.saver, .state = r->state, .run = r->t.dir, .alert = ups_says,
				      .record = ups_says, .log = ups_says, .updating = is_busy, .arg = &r->t.ctx, .prog = p, .prog_tls = p};
	r->t.ctx.ups = upsmgr_open(&o);
	REQUIRE(r->t.ctx.ups != NULL);
}

static bool ups_is(struct rig *r, bool battery)
{
	for (int i = 0; i < 200; i++, turn(r, 50))
		if ((upsmgr_on_battery(r->t.ctx.ups) != NULL) == battery)
			return true;
	return false;
}

static void ups_end(struct rig *r)
{
	upsmgr_stop(r->t.ctx.ups);
	saver_drain(r->t.ctx.saver);
	upsmgr_free(r->t.ctx.ups);
	r->t.ctx.ups = NULL;
}

/* The UPS's program gives its memory to a mothership's image too, before the helper looks at it. */
TEST(the_ups_gives_way)
{
	struct rig r;
	REQUIRE(up(&r, "on", NULL) == 0);
	gave_way = 0;
	ups_begin(&r, "OL");
	ready(&r, J1);
	CHECK_INT(gave_way, 1);
	ups_end(&r);
	down(&r);
}

/* On battery no image is taken and no step asked for; what the unit holds stays. */
TEST(on_battery)
{
	struct rig r;
	REQUIRE(up(&r, "on", NULL) == 0);
	ups_begin(&r, "OB");
	REQUIRE(ups_is(&r, true));
	CHECK(no(offer(&r, J1), "the unit's UPS is on battery"));
	text_file(&r, "ups.says", "r 0 1 60 900 OL\n");
	REQUIRE(ups_is(&r, false));
	CHECK_STR(offer(&r, J1), OK);
	text_file(&r, "ups.says", "r 0 1 60 900 OB\n");
	REQUIRE(ups_is(&r, true));
	CHECK(no(image(&r, J1, r.image, WHOLE), "the unit's UPS is on battery"));
	text_file(&r, "ups.says", "r 0 1 60 900 OL\n");
	REQUIRE(ups_is(&r, false));
	CHECK_STR(image(&r, J1, r.image, WHOLE), "done");
	text_file(&r, "ups.says", "r 0 1 60 900 OB\n");
	REQUIRE(ups_is(&r, true));
	text_file(&r, "calls", "");
	CHECK(no(start(&r, J1, "trial", false), "the unit's UPS is on battery"));
	CHECK(comes(&r, "ready", ""));
	CHECK(strstr(file(&r, "calls"), "update") == NULL);
	text_file(&r, "ups.says", "r 0 1 60 900 OL\n");
	REQUIRE(ups_is(&r, false));
	CHECK_STR(start(&r, J1, "trial", false), OK);
	ups_end(&r);
	down(&r);
}

TEST(what_is_refused)
{
	struct rig r;
	REQUIRE(up(&r, "off", NULL) == 0);
	CHECK(strstr(ask(&r, "{\"op\":\"policy\"}"), "take_updates") == NULL);
	CHECK(no(offer(&r, J1), MUPDATE_NOT_ALLOWED));
	setting(&r, "on");
	text_file(&r, MPOLICY_FILE, "{}");
	CHECK(no(offer(&r, J1), MUPDATE_NO_POLICY));
	text_file(&r, MPOLICY_FILE, "{");
	CHECK(no(offer(&r, J1), MUPDATE_NO_POLICY));
	text_file(&r, MPOLICY_FILE, "{\"updates\":\"on\"}");
	static const struct {
		const char *req, *why;
	} bad[] = {
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"use\",\"update\":{\"job\":\"" J1 "\"}}", "only an administrator"},
		{"{\"op\":\"update\",\"user\":\"\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\"}}", ""},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\"}", "not a request about an update"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"port\":1,\"update\":{\"job\":\"" J1 "\"}}", "not a request about an update"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"idle\":true}}", "an offer has no other fields"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"x\"}}", "the job has no id"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"label\":\"a\\nb\"}}", "name is not one"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\"}}", "takes one image"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"parts\":[{\"kind\":\"kernel\",\"size\":9}]}}", "takes one image"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"parts\":[{\"kind\":\"image\"},{\"kind\":\"image\"}]}}", "takes one image"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"parts\":[{\"kind\":\"image\",\"size\":9,\"sha256\":\"x\"}]}}", "size or SHA-256"},
		{"{\"op\":\"update\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"parts\":[{\"kind\":\"image\",\"size\":99999999,"
		 "\"sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]}}", "size or SHA-256"},
		{"{\"op\":\"update-start\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"step\":\"final\",\"label\":\"x\"}}", "a step has no other fields"},
		{"{\"op\":\"update-start\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"step\":\"final\"}}", MUPDATE_NO_JOB},
		{"{\"op\":\"update-drop\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\"}}", MUPDATE_NO_JOB},
		{"{\"op\":\"update-ask\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\"}}", "not a request about an update"},
		{"{\"op\":\"update-image\",\"kind\":\"image\",\"update\":{\"job\":\"" J1 "\"}}", MUPDATE_NO_JOB},
		{"{\"op\":\"update-image\",\"kind\":\"image\",\"update\":{\"job\":7}}", "not a request about an update"},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		if (!CHECK(no(ask(&r, bad[i].req), bad[i].why)))
			fprintf(stderr, "  %s\n", bad[i].req);
	runs(&r, "flash", false, true);
	CHECK(no(offer(&r, J1), FW_NOT_SOUND));
	runs(&r, "flash", true, false);
	turn(&r, 5500); /* (root's last word is taken for 5 s) */
	CHECK(no(offer(&r, J1), FW_NO_DRIVE));
	CHECK(strstr(file(&r, "calls"), "con-flash") == NULL);
	CHECK(has(file(&r, "audit.log"), "mary via mothership: refused: an update of the unit: " MUPDATE_NOT_ALLOWED));
	down(&r);
}

TEST(bad_images)
{
	struct fwhelper h = fwhelper_unit;
	struct rig r;
	h.idle_ms = 300;
	REQUIRE(up(&r, "on", &h) == 0);
	CHECK_STR(offer(&r, J1), OK);
	CHECK(no(image(&r, J2, r.image, WHOLE), MUPDATE_NO_JOB));
	r.image[SIZE - 1] ^= 1;
	CHECK(has(image(&r, J1, r.image, WHOLE), "not the one given"));
	r.image[SIZE - 1] ^= 1;
	CHECK(has(image(&r, J1, r.image, LONG), "more came"));
	CHECK(has(image(&r, J1, r.image, ENDED), "mothership gave it up"));
	CHECK(has(image(&r, J1, r.image, KIND), "a frame of kind 1"));
	CHECK(strcmp(image(&r, J1, r.image, SILENT), "nothing") != 0);
	CHECK(has(image(&r, J1, r.image, EMPTIES), "stopped coming"));
	CHECK(has(image(&r, J1, r.image, NO_END), "did not end"));
	image(&r, J1, r.image, CUT);
	turn(&r, 300);
	/* gone before root's helper is there: the way is free at once */
	struct cli c;
	open_(&r, &c, "{\"op\":\"update-image\",\"kind\":\"image\",\"update\":{\"job\":\"" J1 "\"}}");
	for (int i = 0; i < 1000 && c.got.len == 0; i++)
		cli_pump(&(struct tweb){r.t.l, r.sock}, &c);
	cli_close(&c);
	turn(&r, 10);
	CHECK(!web_update_busy(&r.t.ctx));
	text_file(&r, "RC.stage", "its kernel cannot start");
	CHECK(has(image(&r, J1, r.image, WHOLE), "its kernel cannot start"));
	gone(&r, "RC.stage");
	CHECK(access(file(&r, "drive.path"), F_OK) == 0);
	CHECK(comes(&r, "taking", ""));
	CHECK(no(start(&r, J1, "final", false), "its state is taking"));
	/* and the whole one is taken all the same */
	CHECK_STR(image(&r, J1, r.image, WHOLE), "done");
	CHECK(comes(&r, "ready", ""));
	down(&r);
}

/* Frames of no bytes, on and on, do not keep root's helper from its limits, or from seeing that the
 * update was dropped: its lock is free again soon. */
static void empties(const struct fwhelper *change, bool drops)
{
	static const char none[3 * 1000];
	struct rig r;
	struct cli c;
	REQUIRE(up(&r, "on", change) == 0);
	CHECK_STR(offer(&r, J1), OK);
	open_(&r, &c, "{\"op\":\"update-image\",\"kind\":\"image\",\"update\":{\"job\":\"" J1 "\"}}");
	struct tweb w = {r.t.l, r.sock};
	for (int i = 0; i < 4000 && !c.eof && c.got.len == 0; i++)
		cli_pump(&w, &c);
	CHECK(has(buf_str(&c.got), OK));
	fflush(NULL);
	pid_t p = fork(); /* so that they come however busy this process is */
	if (p == 0) {
		for (size_t at = 0;;) {
			ssize_t n = send(c.fd, none + at, sizeof none - at, MSG_NOSIGNAL);
			if (n <= 0 && errno != EAGAIN)
				_exit(0);
			at = n > 0 ? (at + (size_t)n) % sizeof none : at;
		}
	}
	turn(&r, 500);
	if (drops)
		CHECK(has(drop(&r, J1), "\"ok\":true"));
	bool is_free = false;
	for (int i = 0; i < 80 && !is_free; i++) {
		char path[2500];
		snprintf(path, sizeof path, "%s/" FW_LOCK, r.t.dir);
		int fd = open(path, O_RDWR | O_CLOEXEC);
		is_free = fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0;
		if (fd >= 0)
			close(fd);
		turn(&r, 50);
	}
	CHECK(is_free);
	kill(p, SIGKILL);
	waitpid(p, NULL, 0);
	cli_close(&c);
	down(&r);
}

TEST(empty_frames_end_at_the_limit)
{
	struct fwhelper h = fwhelper_unit;
	h.idle_ms = h.floor_ms = 1000;
	h.rate = 1000000;
	empties(&h, false);
}

TEST(empty_frames_and_a_drop)
{
	empties(NULL, true);
}

static int counted(const void *n)
{
	return *(const int *)n;
}

TEST(steps_refused)
{
	struct rig r;
	int people = 1;
	REQUIRE(up(&r, "on", NULL) == 0);
	ready(&r, J1);
	/* the service's one count of people (attachd_people) */
	r.t.ctx.people = counted;
	r.t.ctx.people_arg = &people;
	CHECK(no(start(&r, J1, "final", true), "busy: 1 person"));
	people = 3;
	CHECK(no(start(&r, J1, "trial", true), "busy: 3 people"));
	people = 0;
	CHECK(no(start(&r, J1, "sideways", false), "the step is not one"));
	CHECK(no(start(&r, J2, "final", false), MUPDATE_NO_JOB));
	runs(&r, "flash", false, true);
	CHECK(no(start(&r, J1, "final", false), FW_NOT_SOUND));
	runs(&r, "flash", true, true);
	text_file(&r, "sys/proc/uptime", "599.9 1\n");
	CHECK(no(start(&r, J1, "final", false), "10 minutes"));
	text_file(&r, "sys/proc/uptime", "601 1\n");
	/* the way back: none, damaged, the new one itself */
	gone(&r, "drive/images/second.sha256");
	CHECK(no(start(&r, J1, "final", false), "no second image"));
	second(&r, "the one before", 14);
	text_file(&r, "drive/images/second.bin", "the one befory");
	CHECK(no(start(&r, J1, "final", false), "is damaged"));
	second(&r, "the one before", 14);
	text_file(&r, "RC.check", "its kernel cannot start");
	CHECK(no(start(&r, J1, "final", false), "its kernel cannot start"));
	gone(&r, "RC.check");
	text_file(&r, "RC.power", "the settings are being copied");
	CHECK(no(start(&r, J1, "trial", false), "the settings are being copied"));
	gone(&r, "RC.power");
	CHECK(strstr(file(&r, "calls"), "con-flash update") == NULL);
	CHECK(comes(&r, "ready", ""));
	/* con-flash itself: nothing was changed, and why is kept with the state */
	text_file(&r, "RC.update", "the flash is busy");
	CHECK(no(start(&r, J1, "final", false), "the flash is busy"));
	CHECK(comes(&r, "ready", "the flash is busy"));
	/* written, and not restarted: it is not undone */
	text_file(&r, "RC.update", "2.0 is written to the flash, but the unit did not restart");
	CHECK(no(start(&r, J1, "final", false), "did not restart"));
	CHECK(comes(&r, "asked-final", "did not restart"));
	/* the flash holds nothing whole */
	again(&r, "boot-1");
	turn(&r, 3000);
	CHECK(comes(&r, "asked-final", "did not restart"));
	down(&r);
}

TEST(a_flash_in_doubt)
{
	struct rig r;
	REQUIRE(up(&r, "on", NULL) == 0);
	ready(&r, J1);
	text_file(&r, "flash-unsure", "");
	CHECK(no(start(&r, J1, "trial", false), "no whole image"));
	text_file(&r, "RC.power", "refused while the flash is in doubt"); /* not asked: the update is the repair */
	text_file(&r, "RC.update", "a block could not be written");
	CHECK(no(start(&r, J1, "final", false), "a block could not be written"));
	CHECK(comes(&r, "failed", FW_NO_WHOLE));
	down(&r);
}

TEST(once)
{
	struct rig r;
	REQUIRE(up(&r, "once", NULL) == 0);
	ready(&r, J1);
	is_set(&r, "once");
	text_file(&r, "RC.update", "the settings are being restored");
	CHECK(no(start(&r, J1, "final", false), "settings are being restored"));
	is_set(&r, "once"); /* put back */
	CHECK(no(offer(&r, J2), "takes one update"));
	gone(&r, "RC.update");
	CHECK_STR(start(&r, J1, "trial", false), OK);
	is_set(&r, "once"); /* the trial is the job's own */
	again(&r, "boot-2");
	runs(&r, "trial", true, true);
	CHECK(comes(&r, "trial-ok", ""));
	again(&r, "boot-3");
	runs(&r, "flash", true, true);
	CHECK_STR(start(&r, J1, "final", false), OK);
	is_set(&r, "off");
	CHECK(comes(&r, "asked-final", ""));
	again(&r, "boot-4");
	r.image[9] ^= 1; /* the version before */
	flash_has(&r, r.image, SIZE);
	CHECK(comes(&r, "fell-back", "the version before is running"));
	CHECK(no(offer(&r, J2), MUPDATE_NOT_ALLOWED));
	down(&r);
}

TEST(once_bound_then_dropped)
{
	struct rig r;
	REQUIRE(up(&r, "once", NULL) == 0);
	ready(&r, J1);
	tapi_ask(&r.t, "DELETE", "/api/update/mothership", "bob", "ok", NULL, &p);
	CHECK_INT(p.status, 403);
	tapi_ask(&r.t, "DELETE", "/api/update/mothership", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 200);
	CHECK(has(tapi_body(&p), "dropped by admin at the unit"));
	CHECK(has(file(&r, "audit.log"), "update: the one from mothership is dropped"));
	is_set(&r, "once"); /* it was not bound */
	/* the image goes from the drive */
	for (int i = 0; i < 100 && file(&r, "drive/images/next.sha256")[0] != '\0'; i++)
		turn(&r, 50);
	CHECK_STR(file(&r, "drive/images/next.sha256"), "");
	tapi_ask(&r.t, "DELETE", "/api/update/mothership", "admin", "ok", NULL, &p);
	CHECK_INT(p.status, 409);
	ready(&r, J2);
	text_file(&r, "RC.power", "no");
	CHECK(no(start(&r, J2, "final", false), "no"));
	CHECK(has(drop(&r, J2), "dropped by mary on mothership"));
	is_set(&r, "off");
	down(&r);
}

/* Somebody drops it at the unit while its image comes. */
TEST(dropped_while_it_comes)
{
	struct rig r;
	struct cli c;
	REQUIRE(up(&r, "on", NULL) == 0);
	CHECK_STR(offer(&r, J1), OK);
	open_(&r, &c, "{\"op\":\"update-image\",\"kind\":\"image\",\"update\":{\"job\":\"" J1 "\"}}");
	struct tweb w = {r.t.l, r.sock};
	for (int i = 0; i < 300; i++)
		cli_pump(&w, &c);
	CHECK(no(image(&r, J1, r.image, WHOLE), "under way"));
	CHECK(no(offer(&r, J1), "under way"));
	setting(&r, "off");
	for (int i = 0; i < 3000 && !c.eof; i++)
		cli_pump(&w, &c);
	CHECK(c.eof && memmem(c.got.p, c.got.len, "dropped", 7) != NULL);
	cli_close(&c);
	CHECK(comes(&r, "dropped", MUPDATE_NOT_ALLOWED));
	down(&r);
}

TEST(after_a_restart)
{
	struct rig r;
	static const struct {
		const char *name, *state, *boot, *run;
		char next, second; /* n: the job's image, x: another, -: none */
		const char *want, *why;
	} t[] = {
		{"taking, the service", "taking", "boot-1", "flash", '-', 'x', "again", "started again"},
		{"ready, the unit", "ready", "boot-0", "flash", 'n', 'x', "ready", ""},
		{"ready, the image gone", "ready", "boot-0", "flash", '-', 'x', "again", "not on the internal USB drive"},
		{"ready, by hand", "ready", "boot-0", "flash", '-', 'n', "dropped", "by hand"},
		{"ready, another staged", "ready", "boot-1", "flash", 'x', 'x', "dropped", "changed by hand"},
		{"the trial fell back", "asked-trial", "boot-0", "flash", 'n', 'x', "failed", "the trial did not start well"},
		{"the final fell back", "asked-final", "boot-0", "failover", 'n', 'x', "fell-back", "the version before"},
		{"asked, not taken up", "asked-final", "boot-1", "flash", 'n', 'x', "ready", "did not take it up"},
	};
	REQUIRE(up(&r, "on", NULL) == 0);
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		char s[900];
		unit_down(&r);
		gone(&r, "drive/images/next.sha256");
		text_file(&r, "drive/images/second.sha256", "");
		snprintf(s, sizeof s, "{\"job\":{\"id\":\"" J1 "\",\"label\":\"2.0\",\"parts\":[{\"kind\":\"image\",\"size\":%d,\"sha256\":\"%s\"}],"
			 "\"state\":\"%s\",\"why\":\"\",\"by\":\"mary\",\"for\":\"0123456789abcdef0123456789abcdef\",\"boot\":\"%s\",\"bound\":false,"
			 "\"spent\":false,\"tried\":false},\"litter\":\"\",\"ends\":[]}", SIZE, r.sha, t[i].state, t[i].boot);
		text_file(&r, MUPDATE_FILE, s);
		if (t[i].next != '-') {
			text_file(&r, "drive/images/next.bin", "x");
			text_file(&r, "drive/images/next.sha256", t[i].next == 'n' ? r.sha : "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
		}
		if (t[i].second == 'n')
			text_file(&r, "drive/images/second.sha256", r.sha);
		runs(&r, t[i].run, true, true);
		unit_up(&r);
		turn(&r, 2600);
		if (!CHECK(comes(&r, t[i].want, t[i].why)))
			fprintf(stderr, "  %s\n", t[i].name);
	}
	down(&r);
}

TEST(a_damaged_file)
{
	static const char *const bad[] = {"{", "{\"job\":{\"id\":\"x\"}}", "{\"job\":{\"id\":\"" J1 "\",\"state\":\"asked-final\"},\"litter\":\"\",\"ends\":[]}"};
	struct rig r;
	REQUIRE(up(&r, "once", NULL) == 0);
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		setting(&r, "once");
		unit_down(&r);
		text_file(&r, MUPDATE_FILE, bad[i]);
		unit_up(&r);
		CHECK(no(state(&r, J1), MUPDATE_NO_JOB));
		is_set(&r, "off");
	}
	down(&r);
}

TEST(the_unit_leaves)
{
	struct rig r;
	REQUIRE(up(&r, "on", NULL) == 0);
	ready(&r, J1);
	gone(&r, MUPDATE_FILE); /* S70console leave */
	turn(&r, 2600);
	CHECK(no(state(&r, J1), MUPDATE_NO_JOB));
	ready(&r, J2);
	text_file(&r, "mothership-joined", "joined ffffffffffffffffffffffffffffffff\n");
	CHECK(no(start(&r, J2, "final", false), MUPDATE_NO_JOB));
	CHECK(strstr(file(&r, "calls"), "con-flash update") == NULL);
	down(&r);
}

/* On the second image, as the flash's did not start well: this update is the repair. And the drive is
 * taken out while the job waits: nothing goes into RAM. */
TEST(from_the_second_image_and_no_drive)
{
	struct rig r;
	char ram[2500];
	REQUIRE(up(&r, "on", NULL) == 0);
	runs(&r, "failover", true, true);
	ready(&r, J1);
	snprintf(ram, sizeof ram, "%s/update/image.bin", r.t.dir);
	CHECK(access(ram, F_OK) != 0);
	runs(&r, "failover", true, false);
	turn(&r, 5500);
	CHECK(no(start(&r, J1, "final", false), FW_NO_DRIVE));
	CHECK(comes(&r, "ready", ""));
	CHECK(strstr(file(&r, "calls"), "con-flash update") == NULL);
	runs(&r, "failover", true, true);
	CHECK_STR(start(&r, J1, "final", false), OK);
	down(&r);
}

/* The unit leaves while its last step runs, and then the step does not come about: there is no job to
 * put back, and no record without a name. */
TEST(leaves_during_the_last_step)
{
	struct rig r;
	struct cli c;
	REQUIRE(up(&r, "on", NULL) == 0);
	ready(&r, J1);
	text_file(&r, "slow", "4");
	text_file(&r, "RC.update", "the flash is busy");
	open_(&r, &c, "{\"op\":\"update-start\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"step\":\"final\"}}");
	for (int i = 0; i < 200 && strstr(file(&r, "calls"), "con-flash update") == NULL; i++)
		turn(&r, 50);
	gone(&r, MUPDATE_FILE);
	struct tweb w = {r.t.l, r.sock};
	for (int64_t by = t_mono_ms() + 15000; t_mono_ms() < by && !c.eof;)
		cli_pump(&w, &c);
	CHECK(has(buf_str(&c.got), "the flash is busy"));
	turn(&r, 2600);
	CHECK(strstr(file(&r, "audit.log"), "no restart into") == NULL);
	CHECK(strstr(file(&r, "audit.log"), "\"\" ()") == NULL);
	CHECK(no(state(&r, J1), MUPDATE_NO_JOB));
	cli_close(&c);
	down(&r);
}

/* The person who waits for the step's answer is gone: the step goes on, and its state says the end. */
TEST(nobody_waits_for_the_answer)
{
	struct rig r;
	struct cli c;
	REQUIRE(up(&r, "on", NULL) == 0);
	ready(&r, J1);
	text_file(&r, "slow", "1");
	text_file(&r, "RC.update", "the flash is busy");
	open_(&r, &c, "{\"op\":\"update-start\",\"user\":\"mary\",\"level\":\"manage\",\"update\":{\"job\":\"" J1 "\",\"step\":\"final\"}}");
	for (int i = 0; i < 200 && strstr(file(&r, "calls"), "con-flash update") == NULL; i++)
		turn(&r, 50);
	CHECK(no(offer(&r, J2), "under way"));
	CHECK(no(drop(&r, J1), "asked for already"));
	cli_close(&c);
	CHECK(comes(&r, "ready", "the flash is busy"));
	down(&r);
}
