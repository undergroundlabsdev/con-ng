/* SPDX-License-Identifier: GPL-2.0-only */
/* paneld: the loop on hooks of the test's own (a clock, a button, LEDs), then what it says and
 * the program itself on files in the test's directory. */
#include "paneld.h"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>

#include "t.h"

#include "panelcfg.h"

/* ---- the loop ---- */

struct rig {
	int64_t now, end;
	const struct { int64_t from; int raw; } *script; /* the button from each time on */
	int nscript;
	int64_t up_from, up_to, busy_from, busy_to, off_from;
	int resets, reset_rc, outcome, outcome_after;
	int64_t reset_at;
	enum leds_pattern shown[64];
	int64_t shown_at[64];
	int nshown;
	enum erase_kind said[64];
	int nsaid;
	int64_t looked; /* the last info */
	int held, nheld; /* what was last said of the button, how often */
	char last[200];
};
#define S(...) (const void *)(const struct { int64_t from; int raw; }[]){__VA_ARGS__}

static int r_button(void *a)
{
	struct rig *r = a;
	int raw = 0;
	for (int i = 0; i < r->nscript; i++)
		if (r->now >= r->script[i].from)
			raw = r->script[i].raw;
	return raw;
}
static void r_info(void *a, struct panel_info *i)
{
	struct rig *r = a;
	i->service = r->now >= r->up_from && r->now < r->up_to;
	i->in.busy = r->now >= r->busy_from && r->now < r->busy_to;
	i->in.off = r->off_from != 0 && r->now >= r->off_from;
	r->looked = r->now;
}
static void r_held(void *a, bool held)
{
	struct rig *r = a;
	r->held = held;
	r->nheld++;
}
static void r_leds(void *a, enum leds_pattern p, int64_t now)
{
	struct rig *r = a;
	if ((r->nshown == 0 || r->shown[r->nshown - 1] != p) && r->nshown < 64) {
		r->shown_at[r->nshown] = now;
		r->shown[r->nshown++] = p;
	}
}
static void r_event(void *a, const struct erase_event *ev)
{
	struct rig *r = a;
	if (r->nsaid < 64)
		r->said[r->nsaid++] = ev->kind;
	snprintf(r->last, sizeof r->last, "%s", ev->text);
}
static int r_reset(void *a, char *why, size_t len)
{
	struct rig *r = a;
	r->resets++;
	r->reset_at = r->now;
	CHECK(r->now - r->looked <= 300); /* the settings as they are now */
	CHECK_INT(r->held, 0);
	/* said before it starts */
	CHECK(r->nsaid > 0 && r->said[r->nsaid - 1] == ERASE_STARTED);
	if (r->reset_rc != 0)
		snprintf(why, len, "the flash is being written");
	return r->reset_rc;
}
static int r_outcome(void *a)
{
	struct rig *r = a;
	return r->now - r->reset_at >= r->outcome_after ? r->outcome : 0;
}
static bool r_wait(void *a)
{
	struct rig *r = a;
	r->now += ERASE_SAMPLE_MS;
	return r->now < r->end;
}
static int64_t r_now(void *a)
{
	return ((struct rig *)a)->now;
}
static void go(struct rig *r)
{
	const struct panel_hooks h = {r, r_button, r_info, r_held, r_leds, r_event, r_reset, r_outcome, r_wait, r_now};
	panel_run(&h);
}
static void check_shown(const struct rig *r, const enum leds_pattern *want, int n)
{
	CHECK_INT(r->nshown, n);
	for (int i = 0; i < n && i < r->nshown; i++)
		CHECK_INT(r->shown[i], want[i]);
}
#define SHOWN(r, ...) check_shown((r), (const enum leds_pattern[]){__VA_ARGS__}, \
	(int)(sizeof((const enum leds_pattern[]){__VA_ARGS__}) / sizeof(enum leds_pattern)))

TEST(boot_then_normal)
{
	struct rig r = {.end = 200000, .up_from = 40000, .up_to = INT64_MAX};
	go(&r);
	SHOWN(&r, LEDS_STARTING, LEDS_NORMAL, LEDS_STARTING); /* the last: going down */
	CHECK(r.shown_at[1] >= 40000 && r.shown_at[1] <= 42100);
	CHECK_INT(r.nsaid, 0);
}

TEST(service_never_up_and_service_lost)
{
	struct rig r = {.end = 400000, .up_from = INT64_MAX, .up_to = INT64_MAX};
	go(&r);
	SHOWN(&r, LEDS_STARTING, LEDS_FAILED, LEDS_STARTING);
	CHECK(r.shown_at[1] >= PANEL_START_MS && r.shown_at[1] <= PANEL_START_MS + 100);
	/* lost for longer than its restart takes */
	r = (struct rig){.end = 400000, .up_from = 1, .up_to = 100000};
	go(&r);
	SHOWN(&r, LEDS_STARTING, LEDS_NORMAL, LEDS_FAILED, LEDS_STARTING);
	CHECK(r.shown_at[2] >= 100000 + PANEL_DOWN_MS && r.shown_at[2] <= 102100 + PANEL_DOWN_MS);
	/* stopped by con-flash: not a failure */
	r = (struct rig){.end = 390000, .up_from = 0, .up_to = 100000, .busy_from = 99000, .busy_to = 380000};
	go(&r);
	SHOWN(&r, LEDS_NORMAL, LEDS_STARTING, LEDS_NORMAL, LEDS_STARTING);
}

TEST(reset_runs_and_the_unit_restarts)
{
	struct rig r = {.end = 40000, .up_to = INT64_MAX, .outcome = 1, .outcome_after = 3000,
			.script = S({5000, 1}, {5500, 0}, {7000, 1}, {19000, 0}), .nscript = 4};
	go(&r);
	CHECK_INT(r.resets, 1);
	CHECK(r.reset_at >= 19500 && r.reset_at <= 19700); /* let go for half a second */
	SHOWN(&r, LEDS_NORMAL, LEDS_ARMED, LEDS_HOLD, LEDS_LETGO, LEDS_STARTING);
	CHECK_INT(r.nsaid, 14); /* armed, held, nine seconds, let go, started, done */
	CHECK_INT(r.nheld, 4); /* pressed and let go, twice: each said once */
	CHECK_INT(r.said[0], ERASE_ARMED);
	CHECK_INT(r.said[1], ERASE_HELD);
	CHECK_INT(r.said[11], ERASE_LETGO);
	CHECK_INT(r.said[12], ERASE_STARTED);
	CHECK_INT(r.said[13], ERASE_DONE);
}

TEST(reset_fails)
{
	/* con-reset ends badly */
	struct rig r = {.end = 40000, .up_to = INT64_MAX, .outcome = -1, .outcome_after = 1000,
			.script = S({5000, 1}, {5500, 0}, {7000, 1}, {19000, 0}), .nscript = 4};
	go(&r);
	CHECK_INT(r.resets, 1);
	SHOWN(&r, LEDS_NORMAL, LEDS_ARMED, LEDS_HOLD, LEDS_LETGO, LEDS_STARTING, LEDS_FAILED, LEDS_STARTING);
	CHECK_STR(r.last, "Factory reset failed: see the log");
	/* it does not start */
	r = (struct rig){.end = 40000, .up_to = INT64_MAX, .reset_rc = -1,
			 .script = S({5000, 1}, {5500, 0}, {7000, 1}, {19000, 0}), .nscript = 4};
	go(&r);
	CHECK_INT(r.resets, 1);
	CHECK_STR(r.last, "Factory reset failed: the flash is being written");
}

TEST(a_dead_button_leaves_the_leds)
{
	struct rig r = {.end = 100000, .up_to = INT64_MAX, .script = S({0, -1}), .nscript = 1};
	go(&r);
	SHOWN(&r, LEDS_NORMAL, LEDS_STARTING);
	CHECK_INT(r.resets, 0);
	CHECK_INT(r.nsaid, 1);
	CHECK_INT(r.said[0], ERASE_UNREAD);
	/* pressed from the start to the end */
	r = (struct rig){.end = 1000000, .up_to = INT64_MAX, .script = S({0, 1}), .nscript = 1};
	go(&r);
	SHOWN(&r, LEDS_NORMAL, LEDS_STARTING);
	CHECK_INT(r.resets, 0);
	CHECK_INT(r.nsaid, 1);
	CHECK_INT(r.said[0], ERASE_STUCK);
}

TEST(turned_off_while_held)
{
	struct rig r = {.end = 40000, .up_to = INT64_MAX, .off_from = 12000,
			.script = S({5000, 1}, {5500, 0}, {7000, 1}), .nscript = 3};
	go(&r);
	CHECK_INT(r.resets, 0);
	CHECK_INT(r.said[r.nsaid - 1], ERASE_REFUSED);
}

TEST(turned_off_at_the_last_moment)
{
	/* half a second before the reset would start */
	struct rig r = {.end = 40000, .up_to = INT64_MAX, .off_from = 19200,
			.script = S({5000, 1}, {5500, 0}, {7000, 1}, {19000, 0}), .nscript = 4};
	go(&r);
	CHECK_INT(r.resets, 0);
	CHECK_INT(r.said[r.nsaid - 1], ERASE_REFUSED);
}

/* ---- what it says ---- */

static char dir[4200];
static const char *at(const char *name)
{
	static char p[4][4500];
	static int next;
	char *o = p[next++ % 4];
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(o, sizeof p[0], "%s/%s", dir, name);
	return o;
}
static const char *text_of(const char *path)
{
	static char out[4096];
	size_t n = 0;
	FILE *f = fopen(path, "r");
	if (f == NULL)
		return NULL;
	n = fread(out, 1, sizeof out - 1, f);
	fclose(f);
	out[n] = '\0';
	return out;
}
static void make(const char *path, const char *text, mode_t mode)
{
	FILE *f = fopen(path, "w");
	if (CHECK(f != NULL)) {
		fputs(text, f);
		fclose(f);
		chmod(path, mode);
	}
}
static char recorded[4096];
static void record(const char *state, const char *who, const char *from, const char *what)
{
	(void)state;
	size_t n = strlen(recorded);
	snprintf(recorded + n, sizeof recorded - n, "[%s|%s|%s]", who, from, what);
}

TEST(said_everywhere)
{
	char console[4500], status[4500];
	snprintf(console, sizeof console, "%s", at("console"));
	snprintf(status, sizeof status, "%s", at("status.json"));
	make(console, "", 0600);
	struct panel_opts o = {.state = dir, .console = console, .status = status, .record = record};
	struct erase_event ev = {ERASE_ARMED, 30, "Erase button pressed."};
	panel_say(&o, &ev);
	CHECK_STR(text_of(console), "panel: Erase button pressed.\n");
	CHECK_STR(recorded, "[|panel|front panel: Erase button pressed.]");
	const char *s = text_of(status);
	REQUIRE(s != NULL);
	const char *head = "{\"action\":\"factory reset\",\"state\":\"armed\",\"text\":\"Erase button pressed.\",\"left\":30,\"at\":\"20";
	CHECK(strncmp(s, head, strlen(head)) == 0);
	struct stat st;
	CHECK(stat(status, &st) == 0 && (st.st_mode & 0777) == 0644);
	/* the window over: quietly (the log only), the banner gone */
	recorded[0] = '\0';
	make(console, "", 0600);
	panel_say(&o, &(struct erase_event){ERASE_DISARMED, 0, "disarmed"});
	CHECK_STR(text_of(console), "");
	CHECK_STR(recorded, "");
	CHECK(access(status, F_OK) != 0);
	/* the countdown: the console and the banner */
	panel_say(&o, &(struct erase_event){ERASE_COUNTDOWN, 7, "Factory reset in 7 s"});
	CHECK_STR(text_of(console), "panel: Factory reset in 7 s\n");
	CHECK_STR(recorded, "");
	CHECK(strstr(text_of(status), "\"state\":\"holding\"") != NULL);
	panel_say(&o, &(struct erase_event){ERASE_STARTED, 0, "Factory reset: x"});
	CHECK_STR(recorded, "[|panel|factory reset started from the Erase button (con-reset -y): Factory reset: x]");
	CHECK(strstr(text_of(status), "\"left\"") == NULL);
	recorded[0] = '\0';
	panel_say(&o, &(struct erase_event){ERASE_DONE, 0, "done"});
	CHECK_STR(recorded, ""); /* con-reset made the new record */
	panel_say(&o, &(struct erase_event){ERASE_STUCK, 0, "stuck"});
	CHECK_STR(recorded, "");
	CHECK(strstr(text_of(status), "\"state\":\"done\"") != NULL);
}

TEST(flash_lock)
{
	const char *lock = at("lock");
	CHECK(!panel_flash_busy(lock));
	make(lock, "", 0600);
	CHECK(!panel_flash_busy(lock));
	int fd = open(lock, O_RDWR);
	REQUIRE(fd >= 0 && flock(fd, LOCK_EX) == 0);
	CHECK(panel_flash_busy(lock));
	close(fd);
	CHECK(!panel_flash_busy(lock));
}

TEST(listening)
{
	const char *list = at("unix");
	make(list, "Num       RefCount Protocol Flags    Type St Inode Path\n"
		   "c1a2b3c4: 00000003 00000000 00000000 0001 03   812 /run/x/attach.sock\n"
		   "c1a2b3c5: 00000002 00000000 00010000 0001 01   813 /run/y/attach.sock\n"
		   "c1a2b3c6: 00000002 00000000 00010000 0001 01   814\n", 0600);
	CHECK(!panel_listening(list, "/run/x/attach.sock"));
	CHECK(panel_listening(list, "/run/y/attach.sock"));
	CHECK(!panel_listening(list, "/run/y/attach"));
	CHECK(!panel_listening("/nonexistent", "/run/y/attach.sock"));
	/* and the kernel's own list */
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	snprintf(sa.sun_path, sizeof sa.sun_path, "%.100s", at("s"));
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	REQUIRE(fd >= 0 && bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0);
	CHECK(!panel_listening("/proc/net/unix", sa.sun_path));
	CHECK(listen(fd, 1) == 0);
	CHECK(panel_listening("/proc/net/unix", sa.sun_path));
	close(fd);
}

/* The program with no GPIO chip and no LEDs: it says so once, goes on, and stops when told. */
TEST(program_without_hardware)
{
	char status[4500], chips[4500], leds[4500], errs[4500];
	snprintf(status, sizeof status, "%s", at("status.json"));
	snprintf(chips, sizeof chips, "%s", at("gpiochip"));
	snprintf(leds, sizeof leds, "%s", at("leds"));
	snprintf(errs, sizeof errs, "%s", at("errs"));
	make(status, "{}", 0644);
	pid_t pid = fork();
	if (pid == 0) {
		dup2(open(errs, O_WRONLY | O_CREAT | O_TRUNC, 0600), 2);
		struct panel_opts o = {.state = dir, .console = "/dev/null", .status = status, .leds = leds,
				       .chips = chips, .line = -1, .reset = "/nonexistent", .lock = "/nonexistent/l"};
		_exit(panel_main(&o));
	}
	struct timespec ts = {.tv_nsec = 700000000};
	nanosleep(&ts, NULL);
	int st = -1;
	kill(pid, SIGTERM);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
	CHECK(access(status, F_OK) != 0);
	const char *t = text_of(errs);
	REQUIRE(t != NULL);
	const char *a = strstr(t, "the Erase button: no GPIO chip \"KS8695\"");
	CHECK(a != NULL && strstr(a + 25, "no GPIO chip") == NULL);
	CHECK(strstr(t, "the LEDs: ") != NULL);
}

static char slow_log[4500];
static void slow_record(const char *state, const char *who, const char *from, const char *what)
{
	(void)state, (void)who, (void)from;
	struct timespec ts = {.tv_nsec = 1500000000L - 1000000000L, .tv_sec = 1};
	nanosleep(&ts, NULL); /* the flash erases a block */
	FILE *f = fopen(slow_log, "a");
	if (f != NULL) {
		fprintf(f, "%.40s\n", what);
		fclose(f);
	}
}

/* The whole program in real time (14 s), its button played, each line of the
 * record 1.5 s on its way to the flash (longer than a hold may go unwatched): con-reset is run once, as
 * con-reset -y, told where it comes from, holding con-flash's lock; its failure is said. */
static int64_t t0;
static int played(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	int64_t t = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	if (t0 == 0)
		t0 = t;
	t -= t0;
	return (t > 1500 && t < 1900) || (t > 2300 && t < 13200);
}

TEST(program_resets)
{
	char status[4500], reset[4500], lock[4500], out[4500], held[4500], text[19000];
	snprintf(status, sizeof status, "%s", at("status.json"));
	snprintf(reset, sizeof reset, "%s", at("con-reset"));
	snprintf(lock, sizeof lock, "%s", at("lock"));
	snprintf(out, sizeof out, "%s", at("out"));
	snprintf(held, sizeof held, "%s", at("erase-pressed"));
	snprintf(slow_log, sizeof slow_log, "%s", at("record"));
	snprintf(text, sizeof text, "#!/bin/sh\n{ echo \"args $*\"; echo \"from $CON_NG_RESET_FROM\"\n"
				    "[ /proc/self/fd/$CON_NG_FLASH_LOCK_FD -ef %s ] && flock -n $CON_NG_FLASH_LOCK_FD && echo handed\n"
				    "grep -q ' FLOCK .* WRITE .*:'$(stat -c %%i %s)' ' /proc/locks && echo locked\n} >> %s\nexit 3\n", lock, lock, out);
	make(reset, text, 0700);
	make(lock, "", 0644); /* found so: it becomes root's alone */
	int errs[2];
	REQUIRE(pipe2(errs, O_NONBLOCK) == 0);
	while (write(errs[1], "x", 1) == 1) /* the log takes nothing: nothing waits for it */
		;
	fcntl(errs[1], F_SETFL, 0);
	pid_t pid = fork();
	if (pid == 0) {
		/* (on the emulated CPU: the VM's own shell would say on the full log that it
		 * cannot load the library, and wait there for ever) */
		unsetenv("LD_PRELOAD");
		dup2(errs[1], 2);
		close(errs[0]);
		struct panel_opts o = {.state = dir, .console = "/dev/null", .status = status, .leds = "/nonexistent",
				       .line = -1, .reset = reset, .lock = lock, .held = held, .record = slow_record, .button = played};
		_exit(panel_main(&o));
	}
	close(errs[1]);
	for (int i = 0; i < 200 && (text_of(status) == NULL || strstr(text_of(status), "\"failed\"") == NULL); i++) {
		struct timespec ts = {.tv_nsec = 100000000};
		nanosleep(&ts, NULL);
	}
	int st = -1;
	kill(pid, SIGTERM);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
	CHECK_STR(text_of(out), "args -y\nfrom panel\nhanded\nlocked\n");
	CHECK(access(held, F_OK) != 0);
	/* the record whole and in order, the last line written as it ended */
	CHECK_STR(text_of(slow_log), "front panel: Erase button pressed. To re\n"
				     "front panel: Factory reset in 10 s: Eras\n"
				     "front panel: Held long enough. Let go of\n"
				     "factory reset started from the Erase but\n"
				     "front panel: Factory reset failed: see t\n");
	CHECK(strstr(text_of(status), "Factory reset failed: see the log") != NULL);
	CHECK(!panel_flash_busy(lock));
	struct stat ls;
	CHECK(stat(lock, &ls) == 0 && (ls.st_mode & 0777) == 0600);
	close(errs[0]);
}

/* A settings file that cannot be read for a moment is not one that allows the reset: the last
 * good one stays in force; damaged content is the way back in (allowed). */
TEST(settings_kept_over_a_read_error)
{
	struct panelcfg c = {.factory_reset = true, .reset_users = true};
	bool known = false;
	char err[1024], p[4500];
	snprintf(p, sizeof p, "%s", at("front-panel.json"));
	make(p, "{\"factory_reset\":false,\"reset_users\":true}", 0600);
	CHECK_INT(panel_settings(p, &c, &known, err, sizeof err), 0);
	CHECK(!c.factory_reset && known);
	unlink(p);
	mkdir(p, 0700); /* not a file: a read error */
	CHECK_INT(panel_settings(p, &c, &known, err, sizeof err), -1);
	CHECK(!c.factory_reset);
	known = false; /* at start: nothing better is known */
	CHECK_INT(panel_settings(p, &c, &known, err, sizeof err), -1);
	CHECK(c.factory_reset);
	rmdir(p);
	known = true;
	c.factory_reset = false;
	make(p, "{\"factory_res", 0600);
	CHECK_INT(panel_settings(p, &c, &known, err, sizeof err), -1);
	CHECK(c.factory_reset);
}
