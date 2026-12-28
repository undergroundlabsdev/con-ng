/* SPDX-License-Identifier: GPL-2.0-only */
/* upsmgr with a stand-in for con-ups (this program again, that tells what the test puts into a pipe
 * and keeps what it was given): starting it, its end, giving way, the shutdown and its count, the
 * passwords by the real con-key ($CON_KEY). The program itself: ups/tests/test_ups_run.c; the rules:
 * test_upsrules.c. */
#include "t.h"
#define TFIX_DIR "ups"
#include "tfix.h"

#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "sealing.h"
#include "sysproc.h"
#include "upsmgr.h"

/* con-ups-tls or con-ups, by the script that rig() writes: DIR what. */
__attribute__((constructor)) static void helper(void)
{
	/* (musl gives a constructor no arguments) */
	static char line[3000];
	char p[1200], b[4096], *argv[6];
	int argc = 0, c = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
	ssize_t got = c >= 0 ? read(c, line, sizeof line - 1) : 0;
	if (c >= 0)
		close(c);
	for (char *s = line; s < line + got && argc < 6; s += strlen(s) + 1)
		argv[argc++] = s;
	if (argc != 5 || strcmp(argv[1], "--con-ups") != 0)
		return;
	snprintf(p, sizeof p, "%s/%s-in", argv[2], argv[4]);
	int log = open(p, O_WRONLY | O_CREAT | O_APPEND, 0600);
	snprintf(p, sizeof p, "%s/%s-say", argv[2], argv[4]);
	int say = open(p, O_RDWR);
	snprintf(b, sizeof b, "[%s %d]\n", argv[3], (int)getpid());
	(void)!write(log, b, strlen(b));
	for (;;) {
		struct pollfd f[2] = {{.fd = 0, .events = POLLIN}, {.fd = say, .events = POLLIN}};
		poll(f, 2, -1);
		if (f[0].revents != 0) {
			ssize_t n = read(0, b, sizeof b);
			if (n <= 0)
				_exit(0);
			(void)!write(log, b, (size_t)n);
		}
		if (f[1].revents != 0) {
			ssize_t n = read(say, b, sizeof b);
			char *end = n > 0 ? memmem(b, (size_t)n, "exit\n", 5) : NULL;
			(void)!write(1, b, end != NULL ? (size_t)(end - b) : (size_t)n);
			if (end != NULL)
				_exit(3);
		}
	}
}

/* ---- the rig ---- */

static struct loop *l;
static struct saver *saver;
static struct upsmgr *m;
static char dir[900], state[960], run_dir[960];
static struct buf told; /* alerts "A: ", record "R: ", log "L: ", power "P: " */
static const char *power_state, *power_why;
static int64_t extra; /* seconds the clock is ahead */
static long room_kb;
static int people;
static bool updating;

static void add(const char *what, const char *text)
{
	buf_addf(&told, "%s: %s\n", what, text);
}

static void on_alert(void *arg, const char *text) { (void)arg; add("A", text); }
static void on_record(void *arg, const char *text) { (void)arg; add("R", text); }
static void on_log(void *arg, const char *text) { (void)arg; add("L", text); }

static int on_power(void *arg, bool again, char *err, size_t errlen)
{
	(void)arg;
	/* the count is on the flash before the unit is asked to go down */
	char *n = slurp(path_in(state, UPS_AGAIN_FILE), NULL);
	buf_addf(&told, "P: %s, %s", again ? "again" : "no more", n != NULL ? n : "none\n");
	free(n);
	if (power_why != NULL)
		snprintf(err, errlen, "%s", power_why);
	return power_why != NULL ? -1 : 0;
}

static const char *on_state(void *arg, char *why, size_t size)
{
	(void)arg;
	snprintf(why, size, "%s", strcmp(power_state, "refused") == 0 ? "the flash is being written" : "");
	return power_state;
}

static bool on_updating(void *arg) { (void)arg; return updating; }
static int64_t uptime(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return 100000 + extra + t.tv_sec;
}
static long on_room(void) { return room_kb; }
static int on_people(void) { return people; }

static void begin_mgr(void)
{
	static char a[1000], b[1000];
	snprintf(a, sizeof a, "%s/con-ups", dir);
	snprintf(b, sizeof b, "%s/con-ups-tls", dir);
	const struct upsmgr_opts o = {.l = l, .saver = saver, .state = state, .run = run_dir, .prog = a, .prog_tls = b, .alert = on_alert,
				      .record = on_record, .log = on_log, .power = on_power, .power_state = on_state,
				      .updating = on_updating, .uptime = uptime, .room = on_room, .people = on_people, .tick_ms = 20};
	m = upsmgr_open(&o);
	REQUIRE(m != NULL);
}

static void end_mgr(void)
{
	upsmgr_stop(m);
	saver_drain(saver);
	upsmgr_free(m);
	m = NULL;
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD); /* the program is gone with it */
}

static void rig(const char *setting)
{
	char exe[PATH_MAX] = "", s[PATH_MAX + 1200];
	static int nth;
	snprintf(dir, sizeof dir, "%s/%d", t_tmpdir(), nth++);
	REQUIRE(mkdir(dir, 0700) == 0);
	snprintf(state, sizeof state, "%s/state", dir);
	snprintf(run_dir, sizeof run_dir, "%s/run", dir);
	REQUIRE(mkdir(state, 0700) == 0 && mkdir(run_dir, 0750) == 0 && mkdir(path_in(run_dir, "key"), 0755) == 0);
	setenv("CON_NG_RUN", run_dir, 1);
	put(path_in(run_dir, "key/state"), "", 0, 0644);
	put(path_in(run_dir, "key/form"), "sealed\n\n", 8, 0600);
	if (getenv("T_UPS_STUB") != NULL) /* under qemu-user: this program by a script (test_units_qemu.sh) */
		snprintf(exe, sizeof exe, "%s", getenv("T_UPS_STUB"));
	else
		REQUIRE(readlink("/proc/self/exe", exe, sizeof exe - 1) > 0);
	for (int i = 0; i < 2; i++) {
		const char *name = i == 0 ? "con-ups" : "con-ups-tls";
		int n = snprintf(s, sizeof s, "#!/bin/sh\nexec '%s' --con-ups '%s' \"$1\" %s\n", exe, dir, name);
		put(path_in(dir, name), s, (size_t)n, 0755);
	}
	for (int i = 0; i < 2; i++)
		for (int k = 0; k < 2; k++) {
			snprintf(s, sizeof s, "%s/con-ups%s-say", dir, i == 0 ? "" : "-tls");
			if (k == 0)
				REQUIRE(mkfifo(s, 0600) == 0);
		}
	if (setting != NULL)
		put(path_in(state, UPSCFG_FILE), setting, strlen(setting), 0600);
	signal(SIGPIPE, SIG_IGN);
	sysproc_min_kb = 0;
	sysproc_max_data = (size_t)-1 / 2; /* AddressSanitizer's shadow */
	l = loop_new(NULL);
	saver = saver_new(l);
	told = (struct buf){0};
	power_state = "";
	power_why = NULL;
	extra = 0;
	room_kb = 20000;
	people = 0;
	updating = false;
	begin_mgr();
}

static void unrig(void)
{
	end_mgr();
	saver_free(saver);
	loop_free(l);
	buf_free(&told);
	unsetenv("CON_NG_RUN");
}

static void turn(int ms)
{
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	do {
		loop_once(l, 5);
		clock_gettime(CLOCK_MONOTONIC, &b);
	} while ((b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 < ms);
}

/* Until the file in the folder has the text (NULL: until there is no file). */
static bool has(const char *in, const char *name, const char *text)
{
	char *s = NULL;
	for (int i = 0; i < 600; i++) {
		free(s);
		s = slurp(path_in(in, name), NULL);
		if (text == NULL ? s == NULL : s != NULL && strstr(s, text) != NULL) {
			free(s);
			return true;
		}
		turn(10);
	}
	fprintf(stderr, "  %s: %s\n  is not: %s\n", name, s != NULL ? s : "(none)", text != NULL ? text : "(none)");
	free(s);
	return false;
}

static bool tells(const char *text)
{
	for (int i = 0; i < 600; i++) {
		if (strstr(buf_str(&told), text) != NULL)
			return true;
		turn(10);
	}
	fprintf(stderr, "  %s\n  is not in:\n%s", text, buf_str(&told));
	return false;
}

static char *page(void)
{
	static char s[8000];
	struct buf b = {0};
	upsmgr_page(m, &b);
	snprintf(s, sizeof s, "%s", buf_str(&b));
	buf_free(&b);
	return s;
}

static bool shows(const char *text)
{
	for (int i = 0; i < 600; i++) {
		if (strstr(page(), text) != NULL)
			return true;
		turn(10);
	}
	fprintf(stderr, "  %s\n  is not in: %s\n", text, page());
	return false;
}

/* con-ups (tls: con-ups-tls) says this. */
static void say(bool tls, const char *text)
{
	int fd = open(path_in(dir, tls ? "con-ups-tls-say" : "con-ups-say"), O_RDWR);
	REQUIRE(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text));
	/* it reads it before this end is closed */
	for (int i = 0; i < 300; i++) {
		struct pollfd f = {.fd = fd, .events = POLLIN};
		if (poll(&f, 1, 0) == 0)
			break;
		turn(10);
	}
	close(fd);
}

static int starts(bool tls)
{
	char *s = slurp(path_in(dir, tls ? "con-ups-tls-in" : "con-ups-in"), NULL);
	int n = 0;
	for (char *p = s; p != NULL && (p = strstr(p, "[watch ")) != NULL; p++)
		n++;
	free(s);
	return n;
}

#define CERT "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define ENTRY(server, link, cert) "{\"server\":\"" server "\",\"port\":3493,\"name\":\"ups\",\"link\":\"" link "\",\"cert\":\"" cert \
	"\",\"user\":\"mon\",\"clear_password\":false,\"feeds\":true}"
#define CLEAR1 "{\"entries\":[" ENTRY("192.0.2.7", "clear", "") "],\"alerts\":{\"battery\":true}"
#define TLS1 "{\"entries\":[" ENTRY("192.0.2.7", "tls", CERT) "],\"alerts\":{\"battery\":true}"

/* ---- the tests ---- */

TEST(none)
{
	rig(NULL);
	turn(200);
	CHECK(access(path_in(dir, "con-ups-in"), F_OK) != 0 && access(path_in(dir, "con-ups-tls-in"), F_OK) != 0);
	CHECK(access(path_in(run_dir, UPS_TEXT_FILE), F_OK) != 0);
	struct buf b = {0};
	CHECK(!upsmgr_status(m, &b));
	CHECK(strstr(page(), "\"entries\":[],\"down\":{\"on\":false") != NULL);
	CHECK_STR(buf_str(&told), "");
	unrig();
}

TEST(readings)
{
	rig(CLEAR1 "}");
	CHECK(has(dir, "con-ups-in", "[watch "));
	CHECK(has(dir, "con-ups-in", "]\n0\n192.0.2.7\n3493\nups\nclear\n\nmon\n\n00\ngo\n"));
	say(false, "o 0 1\nl 0 \na 0 20\tACME\tP1\nr 0 1 97 1380 OL RB\n");
	CHECK(shows("\"text\":\"on mains, 97 %, 23 min\""));
	CHECK(shows("\"maker\":\"ACME\",\"model\":\"P1\",\"low_at\":20,\"password_set\":false,\"password_lost\":\"\",\"login\":\"\",\"offers_tls\":true}"));
	CHECK(shows("\"low_memory\":\"0.9 MB\"}"));
	CHECK(has(run_dir, UPS_TEXT_FILE, "UPS 1 (ups): on mains, 97 %, 23 min; battery to be replaced (link not encrypted)\n"));
	/* half a line, and the rest later */
	say(false, "r 0 0 60 6");
	turn(50);
	say(false, "00 OB DISCHRG\n");
	CHECK(shows("\"text\":\"on battery, 60 %, 10 min\""));
	CHECK(has(dir, "con-ups-in", "go\nevery 0 ")); /* on battery it is asked more often */
	/* what is no line of it does nothing */
	say(false, "\nr\nr 9 0 1 1 OL\nr 0 x\nz 0 1\na 0 1\nr 0 1 60\n");
	turn(50);
	CHECK(shows("\"text\":\"on battery, 60 %, 10 min\""));
	struct buf b = {0};
	CHECK(upsmgr_status(m, &b));
	CHECK(strncmp(buf_str(&b), "{\"text\":\"on battery, 60 %, 10 min (not encrypted)\",\"list\":[{\"n\":1,", 60) == 0);
	buf_free(&b);
	CHECK_INT(starts(false), 1);
	unrig();
}

/* The program that dies comes back, later each time; the page says so. */
TEST(killed)
{
	rig(TLS1 "}");
	CHECK(has(dir, "con-ups-tls-in", "ups\ntls\n" CERT "\nmon\n\n00\ngo\n"));
	CHECK_INT(starts(false), 0);
	say(true, "r 0 1 97 1380 OL\n");
	CHECK(shows("on mains"));
	char *s = slurp(path_in(dir, "con-ups-tls-in"), NULL);
	int pid = atoi(strstr(s, "[watch ") + 7);
	free(s);
	CHECK(pid > 1 && kill(pid, SIGKILL) == 0);
	CHECK(tells("L: the UPS's program ended by itself (status 0x9): started again in 10 s"));
	turn(200);
	CHECK_INT(starts(true), 1);
	extra += 11;
	CHECK(has(dir, "con-ups-tls-in", "go\n[watch "));
	say(true, "exit\n");
	CHECK(tells("(status 0x300): started again in 20 s"));
	extra += 21;
	turn(200);
	CHECK_INT(starts(true), 3);
	say(true, "r 0 1 97 1380 OL\nexit\n");
	CHECK(tells("in 20 s\nL: the UPS's program ended by itself (status 0x300): started again in 10 s")); /* after a reading */
	unrig();
	/* no program at all */
	rig(CLEAR1 "}");
	end_mgr();
	unlink(path_in(dir, "con-ups"));
	begin_mgr();
	CHECK(tells("L: the UPS's program did not start: no such file or directory"));
	CHECK(shows("this unit's program for it did not start"));
	unrig();
}

TEST(gives_way)
{
	rig(TLS1 "}");
	CHECK(has(dir, "con-ups-tls-in", "go\n"));
	say(true, "r 0 1 97 1380 OL\n");
	CHECK(shows("on mains"));
	/* short, but nobody is there */
	room_kb = 7000;
	turn(1500);
	CHECK_INT(starts(true), 1);
	CHECK(strstr(buf_str(&told), "needed") == NULL);
	people = 1;
	CHECK(tells("L: the UPS is not read: the memory is needed for sessions"));
	extra += 60; /* silent for that long would be an alert */
	CHECK(shows("\"text\":\"not read: the memory is needed for sessions\""));
	extra += 600;
	turn(400);
	CHECK(strstr(buf_str(&told), "A: ") == NULL);
	CHECK_INT(starts(true), 1);
	room_kb = 8500; /* not enough more */
	turn(400);
	CHECK_INT(starts(true), 1);
	room_kb = 9000;
	turn(400);
	CHECK_INT(starts(true), 2);
	/* an update: at once, and until it is over */
	updating = true;
	upsmgr_give_way(m);
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
	CHECK(shows("not read: an update is being written"));
	turn(300);
	CHECK_INT(starts(true), 2);
	updating = false;
	turn(200);
	CHECK_INT(starts(true), 3);
	unrig();
	/* never for sessions with the safe shutdown on: a power cut would go unseen */
	rig(TLS1 ",\"shutdown\":true}");
	people = 5;
	room_kb = 5000;
	turn(1500);
	CHECK_INT(starts(true), 1);
	say(true, "r 0 1 97 1380 OB\n");
	turn(1500);
	CHECK_INT(starts(true), 1);
	unrig();
	/* nor the one without encryption, which takes next to nothing */
	rig(CLEAR1 "}");
	people = 5;
	room_kb = 5000;
	turn(1500);
	CHECK_INT(starts(false), 1);
	CHECK(strstr(buf_str(&told), "needed") == NULL);
	unrig();
}

TEST(shutdown)
{
	rig(CLEAR1 ",\"shutdown\":true,\"again\":true,\"wait\":30}");
	CHECK(has(dir, "con-ups-in", "go\n"));
	say(false, "r 0 1 97 1380 OL\n");
	CHECK(shows("on mains"));
	say(false, "r 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\n");
	CHECK(shows("\"phase\":\"wait\""));
	CHECK(has(run_dir, UPS_TEXT_FILE, "safe shutdown: it is under way, unless the mains comes back\n"));
	CHECK(strstr(buf_str(&told), "P: ") == NULL);
	power_why = "the settings are being restored; wait until that has ended";
	extra += 31;
	CHECK(tells("P: again, 1\n"));
	/* refused: counted once, for it is asked for again */
	CHECK(shows("\"refused\":\"the settings are being restored; wait until that has ended\""));
	CHECK(has(state, UPS_AGAIN_FILE, "1\n"));
	power_why = NULL;
	power_state = "asked";
	buf_free(&told);
	extra += 61;
	CHECK(tells("P: again, 1\n"));
	turn(100);
	CHECK(shows("\"starts\":1"));
	power_state = "going";
	CHECK(shows("\"phase\":\"going\""));
	CHECK(has(run_dir, UPS_TEXT_FILE, "safe shutdown: now\n"));
	/* the unit starts again: the count is there, and mains takes it away */
	end_mgr();
	CHECK(has(state, UPS_AGAIN_FILE, "1\n"));
	unlink(path_in(run_dir, UPS_STATE_FILE));
	power_state = "";
	begin_mgr();
	CHECK(shows("\"starts\":1"));
	CHECK(has(dir, "con-ups-in", "go\n"));
	turn(100);
	say(false, "r 0 1 9 100 OL CHRG\nr 0 0 9 100 OL CHRG\nr 0 0 9 100 OL CHRG\n");
	CHECK(shows("\"starts\":0"));
	CHECK(has(state, UPS_AGAIN_FILE, NULL));
	/* three were enough */
	end_mgr();
	put(path_in(state, UPS_AGAIN_FILE), "3\n", 2, 0600);
	unlink(path_in(run_dir, UPS_STATE_FILE));
	begin_mgr();
	buf_free(&told);
	turn(100);
	say(false, "r 0 1 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\n");
	turn(100);
	extra += 700; /* it counts from the start, too */
	turn(100);
	say(false, "r 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\n");
	turn(100);
	extra += 31;
	CHECK(tells("P: no more, 3\n"));
	unrig();
}

#define LOW4 "r 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\n"

/* A fourth start does not come by way of a refusal either. */
TEST(refused_at_the_third)
{
	rig(CLEAR1 ",\"shutdown\":true,\"again\":true,\"wait\":30}");
	end_mgr();
	put(path_in(state, UPS_AGAIN_FILE), "3\n", 2, 0600);
	begin_mgr();
	CHECK(has(dir, "con-ups-in", "go\n"));
	turn(100);
	say(false, "r 0 1 9 100 OB LB\n" LOW4);
	CHECK(shows("\"phase\":\"wait\""));
	power_why = "an update is under way";
	extra += 31;
	CHECK(tells("P: no more, 3\n"));
	power_why = NULL;
	power_state = "asked";
	buf_free(&told);
	extra += 31;
	CHECK(tells("P: no more, 3\n"));
	CHECK(strstr(buf_str(&told), "P: again") == NULL);
	/* it is out: too late to stop it */
	CHECK(strstr(upsmgr_no_shutdown(m), "just been asked for") != NULL);
	unrig();
	/* one that was counted and called off is taken off */
	rig(CLEAR1 ",\"shutdown\":true,\"again\":true,\"wait\":30}");
	CHECK(has(dir, "con-ups-in", "go\n"));
	say(false, "r 0 1 9 100 OB LB\n" LOW4);
	CHECK(shows("\"phase\":\"wait\""));
	power_why = "an update is under way";
	extra += 31;
	CHECK(tells("P: again, 1\n"));
	buf_free(&told);
	extra += 31;
	CHECK(tells("P: again, 1\n"));
	CHECK(upsmgr_no_shutdown(m) == NULL);
	CHECK(has(state, UPS_AGAIN_FILE, NULL));
	unrig();
}

/* The service, or the reading, was away in the wait: no shutdown on what was known before. */
TEST(away_in_the_wait)
{
	for (int away = 20; away <= 3600; away += 3580) {
		rig(CLEAR1 ",\"shutdown\":true}");
		CHECK(has(dir, "con-ups-in", "go\n"));
		say(false, "r 0 1 9 100 OB LB\n" LOW4);
		CHECK(shows("\"phase\":\"wait\""));
		end_mgr();
		power_state = "asked";
		extra += 120 + away;
		begin_mgr();
		turn(300);
		CHECK(strstr(buf_str(&told), "P: ") == NULL);
		if (away > 600) {
			CHECK(tells("A: the safe shutdown is called off: contact lost, nothing has come for 10 minutes (UPS 1 (ups))"));
		} else { /* and after that minute it comes, if nothing is heard */
			extra += 61;
			CHECK(tells("P: no more, none\n"));
		}
		unrig();
	}
	rig(CLEAR1 ",\"shutdown\":true}");
	CHECK(has(dir, "con-ups-in", "go\n"));
	say(false, "r 0 1 9 100 OB LB\n" LOW4);
	CHECK(shows("\"phase\":\"wait\""));
	updating = true;
	upsmgr_give_way(m);
	power_why = "an update is under way";
	extra += 130;
	CHECK(tells("P: "));
	power_why = NULL;
	power_state = "asked";
	updating = false; /* it failed */
	buf_free(&told);
	extra += 31;
	turn(300);
	CHECK(strstr(buf_str(&told), "P: ") == NULL);
	say(false, "r 0 1 9 100 OL\nr 0 0 9 100 OL\n");
	CHECK(tells("called off: the mains is back"));
	CHECK(strstr(buf_str(&told), "P: ") == NULL);
	unrig();
}

TEST(stopped_by_a_person)
{
	rig(CLEAR1 ",\"shutdown\":true}");
	CHECK_STR(upsmgr_no_shutdown(m), "no safe shutdown is waiting");
	CHECK(!upsmgr_allow(m));
	CHECK(has(dir, "con-ups-in", "go\n"));
	say(false, "r 0 1 97 1380 OL\n");
	CHECK(shows("on mains"));
	say(false, "r 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\nr 0 0 9 100 OB LB\n");
	CHECK(shows("\"phase\":\"wait\""));
	CHECK(upsmgr_no_shutdown(m) == NULL);
	CHECK(has(run_dir, UPS_TEXT_FILE, "safe shutdown: stopped by an administrator\n"));
	extra += 100;
	turn(100);
	CHECK(strstr(buf_str(&told), "P: ") == NULL);
	/* the service started again in the same outage: still stopped */
	end_mgr();
	begin_mgr();
	CHECK(shows("\"stopped\":true"));
	CHECK(upsmgr_allow(m));
	unrig();
}

/* A change, its three steps at once. */
static bool change(struct upschange *ch, char *err)
{
	if (ch == NULL)
		return false;
	int rc = upsmgr_change_write(ch, err, 600);
	upsmgr_change_end(ch, rc);
	return rc == 0;
}

static void key(int b)
{
	char k[40];
	memset(k, b, sizeof k);
	k[0] = 0;
	k[1] = 1;
	unlink(path_in(run_dir, "key/settings"));
	if (b != 0)
		put(path_in(run_dir, "key/settings"), k, sizeof k, 0600);
}

TEST(settings)
{
	char err[600] = "";
	struct upscfg c;
	if (getenv("CON_KEY") == NULL) {
		t_skip("no con-key to start");
		return;
	}
	rig(CLEAR1 "}");
	/* without a master key none is kept, in no form */
	CHECK(!change(upsmgr_password_begin(m, 1, "hush-hush", 9, err, sizeof err), err));
	CHECK_STR(err, "the password was not kept: this unit has no master key that can be used (con-key status), and it is never written in clear. Reading the UPS needs none");
	CHECK(access(path_in(state, UPS_SEALED_FILE), F_OK) != 0);
	key(7);
	CHECK(!change(upsmgr_password_begin(m, 2, "x", 1, err, sizeof err), err));
	CHECK_STR(err, "there is no such UPS in the setting");
	CHECK(!change(upsmgr_password_begin(m, 1, "a\nb", 3, err, sizeof err), err));
	CHECK_STR(err, "the password has at most 128 bytes and no control character");
	CHECK(change(upsmgr_password_begin(m, 1, "hush-hush", 9, err, sizeof err), err));
	CHECK(shows("\"password_set\":true"));
	CHECK(strstr(page(), "hush") == NULL);
	CHECK(has(state, UPS_SEALED_FILE, "\"server\": \"192.0.2.7\""));
	char *s = slurp(path_in(state, UPS_SEALED_FILE), NULL);
	CHECK(s != NULL && strstr(s, "hush") == NULL);
	free(s);
	/* not given to the program while it is not to log in */
	turn(200);
	s = slurp(path_in(dir, "con-ups-in"), NULL);
	CHECK(s != NULL && strstr(s, "hush") == NULL);
	free(s);
	/* with the safe shutdown it is */
	c = *upsmgr_cfg(m);
	c.shutdown = true;
	CHECK(change(upsmgr_set_begin(m, &c, err, sizeof err), err));
	CHECK(has(dir, "con-ups-in", "mon\nhush-hush\n10\ngo\n"));
	/* the same after a start */
	end_mgr();
	begin_mgr();
	CHECK(shows("\"password_set\":true,\"password_lost\":\"\""));
	/* another key: lost, and said */
	end_mgr();
	key(8);
	buf_free(&told);
	begin_mgr();
	CHECK(shows("\"password_set\":false,\"password_lost\":\"it was encrypted by another unit"));
	CHECK(tells("R: the password for UPS 1 cannot be read: it was encrypted by another unit"));
	key(7);
	end_mgr();
	begin_mgr();
	/* a certificate only by being shown and accepted */
	CHECK(!change(upsmgr_accept_begin(m, 1, CERT, err, sizeof err), err));
	CHECK_STR(err, "that is not the certificate the server showed: test the connection again");
	c = *upsmgr_cfg(m);
	snprintf(c.e[0].link, sizeof c.e[0].link, "tls");
	snprintf(c.e[0].cert, sizeof c.e[0].cert, CERT);
	CHECK(change(upsmgr_set_begin(m, &c, err, sizeof err), err));
	CHECK(shows("\"cert\":\"\""));
	CHECK(shows("not answering: the server's certificate has not been accepted yet"));
	CHECK(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD); /* nothing to connect for */
	CHECK(shows("\"password_set\":true"));
	/* another user: the password is not that one's */
	snprintf(c.e[0].user, sizeof c.e[0].user, "other");
	CHECK(change(upsmgr_set_begin(m, &c, err, sizeof err), err));
	CHECK(shows("\"password_set\":false"));
	CHECK(access(path_in(state, UPS_SEALED_FILE), F_OK) != 0);
	/* a setting that is none */
	c.wait = 5;
	CHECK(upsmgr_set_begin(m, &c, err, sizeof err) == NULL && err[0] != '\0');
	unrig();
}

/* con-key did not answer at the start: that passes, and the password is there a minute later. */
TEST(a_password_that_could_not_be_opened)
{
	char err[600] = "";
	const char *k = getenv("CON_KEY");
	if (k == NULL) {
		t_skip("no con-key to start");
		return;
	}
	char real[PATH_MAX];
	snprintf(real, sizeof real, "%s", k);
	rig(CLEAR1 "}");
	key(7);
	CHECK(change(upsmgr_password_begin(m, 1, "hush-hush", 9, err, sizeof err), err));
	end_mgr();
	sealing_pause_ms = 0;
	setenv("CON_KEY", "/nonexistent", 1);
	begin_mgr();
	CHECK(shows("\"password_set\":false,\"password_lost\":\""));
	setenv("CON_KEY", real, 1);
	turn(60 * 20 + 200);
	CHECK(shows("\"password_set\":true,\"password_lost\":\"\""));
	unrig();
}

static struct buf tested;
static int ntested;

static void on_tested(void *arg, struct buf *json)
{
	(void)arg;
	buf_free(&tested);
	tested = *json;
	*json = (struct buf){0};
	ntested++;
}

static bool test_told(int n)
{
	for (int i = 0; i < 600 && ntested < n; i++)
		turn(10);
	return ntested == n;
}

TEST(tests)
{
	char err[600] = "";
	rig("{\"entries\":[" ENTRY("192.0.2.7", "tls", "") "]}");
	ntested = 0;
	CHECK_INT(upsmgr_test(m, 2, on_tested, NULL, err, sizeof err), -1);
	CHECK_INT(upsmgr_test(m, 1, on_tested, NULL, err, sizeof err), 0);
	CHECK_INT(upsmgr_test(m, 1, on_tested, NULL, err, sizeof err), -1);
	CHECK_STR(err, UPS_TEST_BUSY);
	CHECK(has(dir, "con-ups-tls-in", "[test "));
	CHECK(has(dir, "con-ups-tls-in", "]\n0\n192.0.2.7\n3493\nups\ntls\n\nmon\n\n00\ngo\n"));
	say(true, "c 0 " CERT " 2036-01-02\tRSA 2048\tthe \"nas\"\nf 0 the server's certificate has not been accepted yet\nexit\n");
	CHECK(test_told(1));
	CHECK_STR(buf_str(&tested), "{\"error\":\"the server's certificate has not been accepted yet\",\"encrypted\":false,\"certificate\":{\"fingerprint\":\"" CERT
		  "\",\"subject\":\"the \\\"nas\\\"\",\"until\":\"2036-01-02\",\"key\":\"RSA 2048\"},\"accepted\":false,\"text\":\"\",\"login\":\"\",\"names\":[],\"maker\":\"\",\"model\":\"\",\"low_at\":-1}");
	/* now it can be accepted, and is followed */
	CHECK(change(upsmgr_accept_begin(m, 1, CERT, err, sizeof err), err));
	CHECK(has(dir, "con-ups-tls-in", "[watch "));
	say(true, "r 0 1 97 1380 OL\n");
	CHECK(shows("on mains"));
	/* one that has all, beside the connection there is */
	upsmgr_give_way(m); /* (one reader of the test's pipe) */
	updating = true;
	CHECK_INT(upsmgr_test(m, 1, on_tested, NULL, err, sizeof err), 0);
	say(true, "c 0 " CERT " 2036-01-02\tRSA 2048\tnas\ns 0\no 0 0\nl 0 ok\nn 0 ups\nn 0 other\na 0 20\tACME\tP1\nr 0 1 97 1380 OL\nexit\n");
	CHECK(test_told(2));
	CHECK(strncmp(buf_str(&tested), "{\"error\":\"\",\"encrypted\":true,\"certificate\":{", 40) == 0);
	CHECK(strstr(buf_str(&tested), "\"accepted\":true,\"text\":\"on mains, 97 %, 23 min\",\"login\":\"ok\",\"names\":[\"ups\",\"other\"],\"maker\":\"ACME\",\"model\":\"P1\",\"low_at\":20}") != NULL);
	/* one that dies, one nobody waits for any more, and one under way at the end */
	CHECK_INT(upsmgr_test(m, 1, on_tested, NULL, err, sizeof err), 0);
	say(true, "exit\n");
	CHECK(test_told(3));
	CHECK(strstr(buf_str(&tested), "{\"error\":\"this unit's program for it ended (see the unit's log)\",") != NULL);
	CHECK_INT(upsmgr_test(m, 1, on_tested, NULL, err, sizeof err), 0);
	upsmgr_test_forget(m);
	say(true, "exit\n");
	turn(200);
	CHECK_INT(ntested, 3);
	CHECK_INT(upsmgr_test(m, 1, on_tested, NULL, err, sizeof err), 0);
	unrig();
	CHECK_INT(ntested, 3);
	buf_free(&tested);
}

TEST(a_file_that_cannot_be_used)
{
	rig("{\"entries\":7}");
	CHECK(tells("L: the UPS's setting: "));
	CHECK(tells("; no UPS is followed"));
	CHECK(strstr(page(), "\"entries\":[]") != NULL);
	unrig();
}
