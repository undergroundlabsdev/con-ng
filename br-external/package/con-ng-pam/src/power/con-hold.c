/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-hold: the unit shut down (docs/superpowers/specs/2026-12-24-power-actions-design.md §3).
 *
 *   con-hold          as process 1: init has run the shutdown, ended every process and put this
 *                     in its own place (inittab's ::restart:, asked for by con-power with
 *                     SIGQUIT). What is still mounted is put away, then it is said on the
 *                     console and the panel whether the unit can be unplugged, and the watchdog
 *                     is fed until it is. "restart" and Enter on the console restarts the unit;
 *                     and so does the end of the time in power-again (con-power: a shutdown by the
 *                     UPS, if that is chosen), but never one that is not safely shut down.
 *   con-hold watch    beside that shutdown, from before its first script: feeds the watchdog once
 *                     its feeder has gone, and after WATCH_LIMIT seconds ends by force what hangs.
 *   con-hold console  what a Ctrl-S holds on the console goes on (con-power and con-reset, before
 *                     the stop scripts and init write to it; BusyBox's stty would wait for the held text).
 *
 * All of it is locked into memory. It ends only as a restart: process 1 ending is a panic, which
 * restarts the unit.
 *
 * With HOLD_TEST (tests/test_con_hold.c) the paths and the system calls that change the machine are
 * the test's own: the real program has no way to be pointed elsewhere.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/watchdog.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef HOLD_TEST
#define P_CONSOLE "/dev/console"
#define P_PANEL "/dev/x15-panel"
#define P_DOG "/dev/watchdog"
#define P_MOUNTS "/proc/self/mounts"
#define P_RUN "/run/con-ng"
#define P_OOM "/proc/self/oom_score_adj"
#define PUT_LIMIT 120  /* for what is still mounted to be put away */
#define PUT_TRIES 20   /* a second apart */
#define WATCH_LIMIT 240 /* the ordinary shutdown takes 90 s at most */
#define WATCH_MORE 60  /* from ending what hangs to saying that it still does */
#define do_umount(dir) umount2(dir, 0)
#define do_readonly(dir) mount(NULL, dir, NULL, MS_REMOUNT | MS_RDONLY, NULL)
#define do_mount_proc() mount("proc", "/proc", "proc", 0, NULL)
#define do_reboot() reboot(RB_AUTOBOOT)
#define do_kill_all() kill(-1, SIGKILL)
#define do_net_down() net_down()
#endif

#define DUE P_RUN "/power-due" /* read_notes */
#define AGAIN P_RUN "/power-again" /* seconds */
#define AGAIN_MAX 86400
#define DOG_S 60    /* the watchdog's time */
#define FEED_S 5
#define AGAIN_S 600 /* the message is said again */
#define MOUNTS_MAX 64

static int dog = -1, con = -1;

static long now_s(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long)t.tv_sec;
}

/* The watchdog: opened once nobody else has it, and fed. Never the 'V' that would let it stop. */
static void feed(void)
{
	static long last = -FEED_S;
	if (dog < 0) {
		int s = DOG_S;
		dog = open(P_DOG, O_WRONLY | O_CLOEXEC);
		if (dog < 0)
			return;
		ioctl(dog, WDIOC_SETTIMEOUT, &s);
	} else if (now_s() - last < FEED_S) {
		return;
	}
	last = now_s();
	(void)!write(dog, "", 1);
}

/* The console as a line that is typed on, whatever a login or a shell left it as. */
static void con_open(void)
{
	struct termios t;
	con = open(P_CONSOLE, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (con < 0 || tcgetattr(con, &t) != 0)
		return;
	t.c_iflag = ICRNL;
	t.c_oflag = OPOST | ONLCR;
	t.c_lflag = ICANON | ECHO | ECHOE;
	t.c_cflag |= CREAD | CLOCAL;
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;
	tcsetattr(con, TCSANOW, &t);
}

/* Ctrl-S taken off the console: what it held goes on (n_tty starts a line whose IXON is taken away), and
 * no later one holds it. The rest stays as it is: somebody may be logged in there. */
static int con_go_on(void)
{
	struct termios t;
	int fd = open(P_CONSOLE, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0 || tcgetattr(fd, &t) != 0)
		return 1;
	t.c_iflag &= ~(tcflag_t)IXON;
	return tcsetattr(fd, TCSANOW, &t) != 0;
}

/* A line that is held (flow control) loses the text after a few seconds, and holds nothing up. */
static void say(const char *text)
{
	size_t n = strlen(text);
	long end = now_s() + 5;
	if (con < 0)
		con_open();
	while (con >= 0 && n > 0 && now_s() <= end) {
		ssize_t w = write(con, text, n);
		if (w > 0) {
			text += w;
			n -= (size_t)w;
		} else if (w < 0 && errno == EAGAIN) {
			struct pollfd p = {con, POLLOUT, 0};
			poll(&p, 1, 500);
		} else if (w == 0 || errno != EINTR) {
			close(con);
			con = -1;
		}
		feed();
	}
}

/* The SLC's front panel, two lines of 24, the display started again first; nothing without one. */
static void panel(const char *lines)
{
	int fd = open(P_PANEL, O_WRONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return;
	(void)!write(fd, lines, strlen(lines));
	close(fd);
}

static void steady(void)
{
	static const int off[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE, SIGALRM, SIGUSR1, SIGUSR2,
				  SIGTSTP, SIGTTIN, SIGTTOU};
	for (size_t i = 0; i < sizeof off / sizeof off[0]; i++)
		signal(off[i], SIG_IGN);
	signal(SIGCHLD, SIG_DFL);
	mlockall(MCL_CURRENT | MCL_FUTURE);
}

/* ---- what is still mounted ---- */

/* In memory, or no files of anybody's. Every other kind must be unmounted or read only. */
static bool in_memory(const char *type)
{
	static const char *const t[] = {"rootfs", "ramfs", "tmpfs", "devtmpfs", "proc", "sysfs", "devpts", "cgroup",
					"cgroup2", "debugfs", "tracefs", "securityfs", "configfs", "pstore", "mqueue",
					"bpf", "fusectl", "binfmt_misc", "rpc_pipefs", "nfsd", "autofs"};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
		if (strcmp(t[i], type) == 0)
			return true;
	return false;
}

/* The mounts file's \040 and such, back to what they stand for. */
static void unescape(char *s)
{
	char *o = s;
	for (; *s != '\0'; s++)
		if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
			*o++ = (char)((s[1] - '0') * 64 + (s[2] - '0') * 8 + s[3] - '0');
			s += 3;
		} else {
			*o++ = *s;
		}
	*o = '\0';
}

/* One look at everything mounted, the last first: each put away, or read only. How many are
 * neither (the first of them in left); -1 if that cannot be told. */
static int put_round(char *left, size_t size)
{
	static char dirs[MOUNTS_MAX][256];
	char line[1024], dir[256], type[64];
	int n = 0, bad = 0;
	FILE *f = fopen(P_MOUNTS, "re");
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof line, f) != NULL) {
		if (strchr(line, '\n') == NULL || sscanf(line, "%*s %255s %63s", dir, type) != 2 || n == MOUNTS_MAX) {
			fclose(f);
			return -1;
		}
		if (in_memory(type))
			continue;
		unescape(dir);
		strcpy(dirs[n++], dir);
	}
	bool all = !ferror(f);
	fclose(f);
	if (!all)
		return -1;
	while (n-- > 0)
		if (do_umount(dirs[n]) != 0 && do_readonly(dirs[n]) != 0) {
			if (bad++ == 0)
				snprintf(left, size, "%s", dirs[n]);
		}
	return bad;
}

#ifndef HOLD_TEST
/* Without this the kernel goes on answering pings, for a unit that is off. */
static void net_down(void)
{
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct if_nameindex *all = s >= 0 ? if_nameindex() : NULL;
	for (struct if_nameindex *i = all; i != NULL && i->if_index != 0; i++) {
		struct ifreq r;
		memset(&r, 0, sizeof r);
		strncpy(r.ifr_name, i->if_name, sizeof r.ifr_name - 1);
		if (ioctl(s, SIOCGIFFLAGS, &r) == 0 && (r.ifr_flags & IFF_UP) != 0) {
			r.ifr_flags &= (short)~IFF_UP;
			ioctl(s, SIOCSIFFLAGS, &r);
		}
	}
	if (all != NULL)
		if_freenameindex(all);
	if (s >= 0)
		close(s);
}
#endif

/* All put away: "" in why, or what is not. */
static void put_away(char *why, size_t size)
{
	char left[256] = "";
	int bad = -1;
	why[0] = '\0';
	if (access(P_MOUNTS, R_OK) != 0)
		(void)!do_mount_proc();
	for (int i = 0; i < PUT_TRIES; i++) {
		if (i > 0)
			sleep(1);
		if ((bad = put_round(left, sizeof left)) == 0)
			break;
	}
	sync();
	do_net_down();
	if (bad < 0)
		snprintf(why, size, "it cannot be told what is still mounted");
	else if (bad > 0)
		snprintf(why, size, "%s is still in use and could not be put away", left);
}

/* What was not saved on the way here, one line; "" when all was. con-power has made a file in DUE for
 * each part that must save something, saying what is lost without it, and the part takes it away
 * when it has: what is left was not saved. No folder: nobody can tell. (Root's, in memory.) */
static void read_notes(char *notes, size_t size)
{
	struct dirent **all = NULL;
	int n = scandir(DUE, &all, NULL, alphasort);
	size_t at = 0;
	notes[0] = '\0';
	if (n < 0) {
		snprintf(notes, size, "it cannot be told whether everything was saved");
		return;
	}
	for (int i = 0; i < n; i++) {
		char path[sizeof DUE + 260], text[256] = "";
		if (all[i]->d_name[0] != '.') {
			snprintf(path, sizeof path, "%s/%s", DUE, all[i]->d_name);
			int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
			ssize_t r = fd >= 0 ? read(fd, text, sizeof text - 1) : 0;
			if (fd >= 0)
				close(fd);
			while (r > 0 && (unsigned char)text[r - 1] <= ' ')
				r--;
			text[r > 0 ? r : 0] = '\0';
			at += (size_t)snprintf(notes + at, size - at, "%s%s", at > 0 ? "; " : "", text[0] != '\0' ? text : all[i]->d_name);
			if (at >= size)
				at = size - 1;
		}
		free(all[i]);
	}
	free(all);
	for (char *c = notes; *c != '\0'; c++)
		if ((unsigned char)*c < ' ')
			*c = ' ';
}

/* put_away in a child, which a drive may hang for ever: with a limit, and the watchdog fed. */
static void put_away_timed(char *why, size_t size)
{
	int p[2];
	size_t n = 0;
	long end = now_s() + PUT_LIMIT;
	pid_t pid = -1;
	if (pipe2(p, O_CLOEXEC) == 0) {
		if ((pid = fork()) == 0) {
			char w[320];
			close(p[0]);
			put_away(w, sizeof w - 1);
			strcat(w, "\n"); /* the end: without it the child has not come through */
			_exit(write(p[1], w, strlen(w)) == (ssize_t)strlen(w) ? 0 : 1);
		}
		close(p[1]);
	}
	snprintf(why, size, "a drive or the card does not answer");
	if (pid < 0) {
		snprintf(why, size, "there was no memory to look at what is mounted");
		return;
	}
	char got[320];
	while (now_s() < end) {
		struct pollfd f = {p[0], POLLIN, 0};
		feed();
		if (poll(&f, 1, 1000) <= 0)
			continue;
		ssize_t r = read(p[0], got + n, sizeof got - 1 - n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			snprintf(why, size, "the look at what is mounted did not come to its end");
			break;
		}
		n += (size_t)r;
		got[n] = '\0';
		if (got[n - 1] == '\n') {
			got[n - 1] = '\0';
			snprintf(why, size, "%s", got);
			break;
		}
		if (n == sizeof got - 1)
			break;
	}
	close(p[0]);
}

/* ---- the state itself ---- */

struct verdict {
	char text[1900];
	char panel[64];
};

/* After how many seconds the unit is to start again by itself; 0: not. */
static long read_again(void)
{
	char b[16] = "", *end;
	int fd = open(AGAIN, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	ssize_t r = fd >= 0 ? read(fd, b, sizeof b - 1) : 0;
	if (fd >= 0)
		close(fd);
	if (r <= 0)
		return 0;
	long s = strtol(b, &end, 10);
	return end != b && *end == '\n' && s > 0 && s <= AGAIN_MAX ? s : 0;
}

static void judge(struct verdict *v, const char *name, const char *why, const char *notes, long after)
{
	char when[8] = "", self[100] = "";
	time_t at = time(NULL) + after;
	struct tm tm;
	if (after > 0 && localtime_r(&at, &tm) != NULL)
		strftime(when, sizeof when, "%H:%M", &tm);
	if (after > 0)
		snprintf(self, sizeof self, "It starts again at %s if the power is still there (in %ld minutes).\n", when, (after + 59) / 60);
	/* (no line of this may be the word that restarts the unit: a line that echoes would do it) */
	static const char again[] = "To start it again, unplug the power and plug it in again, or type  restart  here and press Enter.\n\n";
	if (why[0] != '\0') {
		snprintf(v->text, sizeof v->text,
			 "\n%s has stopped, but it is NOT safely shut down: %s.\n"
			 "Unplugged now, what was last saved there may be lost or damaged. Nothing more will be done about it.\n%s%s%s%s",
			 name, why, notes[0] != '\0' ? "And NOT EVERYTHING WAS SAVED: " : "", notes, notes[0] != '\0' ? ".\n" : "", again);
		strcpy(v->panel, "\fNOT safely shut down:\nsee the serial console");
	} else if (notes[0] != '\0') {
		snprintf(v->text, sizeof v->text,
			 "\n%s is shut down.\nIT IS SAFE TO UNPLUG IT NOW: nothing is being written any more.\n"
			 "But NOT EVERYTHING WAS SAVED: %s.\n%s%s", name, notes, self, again);
		if (after > 0)
			snprintf(v->panel, sizeof v->panel, "\fNOT all saved. Unplug OK\nStarts again at %s", when);
		else
			strcpy(v->panel, "\fNOT all was saved.\nSafe to unplug now.");
	} else {
		snprintf(v->text, sizeof v->text,
			 "\n%s is shut down. Everything is saved.\nIT IS SAFE TO UNPLUG IT NOW.\n%s%s", name, self, again);
		if (after > 0)
			snprintf(v->panel, sizeof v->panel, "\fSafe to unplug now.\nStarts again at %s", when);
		else
			strcpy(v->panel, "\fShut down.\nSafe to unplug now.");
	}
}

/* What was typed on the console: 1 for the word that restarts, 0 for any other line, -1 for none. */
static int typed(void)
{
	static char line[64];
	static size_t n;
	char b[64];
	int what = -1;
	ssize_t r = con >= 0 ? read(con, b, sizeof b) : 0;
	if (con >= 0 && (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR))) {
		close(con); /* hung up: opened again by the next say or tick */
		con = -1;
	}
	for (ssize_t i = 0; i < r; i++) {
		if (b[i] != '\n' && b[i] != '\r') {
			if (n < sizeof line)
				line[n++] = b[i];
			continue;
		}
		what = n == 7 && memcmp(line, "restart", 7) == 0;
		n = 0;
		if (what == 1)
			break;
	}
	return what;
}

static void restart(void)
{
	/* (nothing is waiting to be written, or it cannot be: only a little time for it) */
	pid_t pid = fork();
	if (pid == 0) {
		sync();
		_exit(0);
	}
	for (int i = 0; pid > 0 && i < 50 && waitpid(pid, NULL, WNOHANG) == 0; i++) {
		struct timespec t = {0, 100000000};
		nanosleep(&t, NULL);
	}
	do_reboot();
}

static void hold(void)
{
	char name[65] = "", why[320], notes[800];
	struct verdict v;
	(void)!chdir("/");
	steady();
	feed();
	panel("\fShutting down:\ndo not unplug yet");
	gethostname(name, sizeof name - 1);
	read_notes(notes, sizeof notes);
	long after = read_again();
	put_away_timed(why, sizeof why);
	if (why[0] != '\0')
		after = 0; /* what is wrong there is for a person to see */
	judge(&v, name[0] != '\0' ? name : "The unit", why, notes, after);
	if (con < 0)
		con_open();
	if (con >= 0)
		tcflush(con, TCIFLUSH); /* what was typed before the question */
	say(v.text);
	panel(v.panel);
	long said = now_s(), began = said;
	for (;;) {
		struct pollfd p = {con, POLLIN, 0};
		feed();
		if (con < 0) {
			sleep(1);
			con_open();
		} else {
			poll(&p, 1, 1000);
		}
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
		int t = typed();
		bool due = after > 0 && now_s() - began >= after;
		if (t == 1 || due) {
			say("\nThe unit starts again now.\n");
			panel("\fRestarting\n");
			restart();
			return;
		}
		/* (not at every line: noise on the line must not keep it printing) */
		if ((t == 0 && now_s() - said >= 3) || now_s() - said >= AGAIN_S) {
			say(v.text);
			panel(v.panel);
			said = now_s();
		}
	}
}

/* ---- beside the shutdown ---- */

static void put_text(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0)
		return;
	(void)!write(fd, text, strlen(text));
	close(fd);
}

static void watch(void)
{
	long t0 = now_s(), said = 0;
	bool forced = false;
	steady();
	put_text(P_OOM, "-1000");
	(void)!chdir(P_RUN); /* so that it stays mounted, with the notes in it */
	for (;;) {
		long t = now_s() - t0;
		feed();
		if (!forced && t >= WATCH_LIMIT) {
			forced = true;
			put_text(DUE "/forced", "a service did not end by itself and was ended by force");
			say("\nThe shutdown hangs: what still runs is ended by force.\n");
			do_kill_all();
		} else if (forced && t >= WATCH_LIMIT + WATCH_MORE && (said == 0 || t - said >= AGAIN_S)) {
			said = t;
			say("\nThe unit is NOT safely shut down: the shutdown hangs, a drive or the card does not answer.\n"
			    "If this does not change within a few minutes, only unplugging helps; what was last saved may then be lost.\n");
			panel("\fNOT safely shut down:\nsee the serial console");
		}
#ifdef HOLD_TEST
		if (test_over())
			return;
#endif
		sleep(1);
	}
}

int main(int argc, char **argv)
{
	if (argc == 2 && strcmp(argv[1], "watch") == 0) {
		watch();
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "console") == 0) {
		return con_go_on();
	}
#ifndef HOLD_TEST
	if (argc != 1 || getpid() != 1) {
		fprintf(stderr, "con-hold: init's last program at a shutdown: con-power shutdown\n");
		return 2;
	}
#endif
	hold();
	return 1;
}
