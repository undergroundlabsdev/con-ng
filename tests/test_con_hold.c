/* SPDX-License-Identifier: GPL-2.0-only */
/* con-hold (br-external/package/con-ng-pam/src/power/con-hold.c) with everything that changes the
 * machine replaced: tests/test_con_hold.sh builds it with T, a folder of its own, and small limits.
 * The console is a pseudo-terminal, the mounts file and the watchdog are plain files. */
#define _GNU_SOURCE
#define HOLD_TEST
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define P_CONSOLE T "/console"
#define P_PANEL T "/panel"
#define P_DOG T "/dog"
#define P_MOUNTS T "/mounts"
#define P_RUN T "/run"
#define P_OOM T "/oom"
#define PUT_LIMIT 4
#define PUT_TRIES 2
#define WATCH_LIMIT 2
#define WATCH_MORE 2

static void calls(const char *what, const char *arg);
static int do_umount(const char *dir);
static int do_readonly(const char *dir);
static int do_mount_proc(void) { calls("mount-proc", ""); return 0; }
static void do_reboot(void) { calls("reboot", ""); }
static void do_kill_all(void) { calls("kill-all", ""); }
static void do_net_down(void) { calls("net-down", ""); }
static bool test_over(void);
/* (the real one waits for every disk of the machine the test runs on: past the limits below, if it is busy) */
#define sync() calls("sync", "")

#define main hold_main
#include "../br-external/package/con-ng-pam/src/power/con-hold.c"
#undef main

static int failures;
#define CHECK(x) do { if (!(x)) { failures++; printf("FAIL: line %d: %s\n", __LINE__, #x); } } while (0)

static void calls(const char *what, const char *arg)
{
	char l[400];
	snprintf(l, sizeof l, "%s %s\n", what, arg);
	int fd = open(T "/calls", O_WRONLY | O_CREAT | O_APPEND, 0600);
	(void)!write(fd, l, strlen(l));
	close(fd);
}
static bool named(const char *dir, const char *word) { return strstr(dir, word) != NULL; }
static int do_umount(const char *dir)
{
	calls("umount", dir);
	if (named(dir, "hangs"))
		sleep(60);
	return named(dir, "busy") || strcmp(dir, "/") == 0 ? -1 : 0;
}
static int do_readonly(const char *dir)
{
	calls("ro", dir);
	return named(dir, "written") ? -1 : 0;
}
static void put(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	fputs(text, f);
	fclose(f);
}
static char *get(const char *path)
{
	static char b[8192];
	FILE *f = fopen(path, "r");
	size_t n = f != NULL ? fread(b, 1, sizeof b - 1, f) : 0;
	if (f != NULL)
		fclose(f);
	b[n] = '\0';
	return b;
}
static bool test_over(void) { return access(T "/over", F_OK) == 0; }

static int master;
/* notes: what a part has not said to be saved (power-due/copy); NULL: all of them have. */
static void fresh(const char *mounts, const char *notes)
{
	(void)!system("rm -rf " T "/calls " T "/run " T "/over " T "/console; mkdir -p " T "/run/power-due");
	put(T "/panel", "");
	put(T "/dog", "");
	put(T "/oom", "");
	if (mounts != NULL)
		put(T "/mounts", mounts);
	else
		unlink(T "/mounts");
	if (notes != NULL)
		put(T "/run/power-due/copy", notes);
	master = posix_openpt(O_RDWR | O_NOCTTY | O_NONBLOCK);
	grantpt(master);
	unlockpt(master);
	CHECK(symlink(ptsname(master), T "/console") == 0);
}
/* What the console has said, until WORD or the time is over. */
static char said[20000];
static size_t nsaid;
static bool until(const char *word, int s)
{
	long end = now_s() + s;
	for (;;) {
		ssize_t r = read(master, said + nsaid, sizeof said - 1 - nsaid);
		if (r > 0)
			nsaid += (size_t)r;
		said[nsaid] = '\0';
		if (strstr(said, word) != NULL)
			return true;
		if (now_s() > end)
			return false;
		usleep(50000);
	}
}
static pid_t start(const char *arg)
{
	nsaid = 0;
	said[0] = '\0';
	int keep = open(T "/console", O_RDWR | O_NOCTTY); /* a pty with no slave open reads as an error */
	(void)keep;
	fflush(stdout);
	pid_t pid = fork();
	if (pid == 0) {
		char *argv[] = {(char *)"con-hold", (char *)arg, NULL};
		_exit(hold_main(arg != NULL ? 2 : 1, argv));
	}
	return pid;
}
static void type(const char *s) { CHECK(write(master, s, strlen(s)) == (ssize_t)strlen(s)); }
static void end(pid_t pid)
{
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	close(master);
}
static bool echoes_restart(void)
{
	/* no line con-hold prints may be the word that restarts the unit */
	for (char *l = said; l != NULL && *l != '\0'; l = strpbrk(l, "\r\n"), l = l != NULL ? l + 1 : NULL)
		if (strncmp(l, "restart", 7) == 0 && (l[7] == '\r' || l[7] == '\n'))
			return true;
	return false;
}

#define MEMORY "proc /proc proc rw 0 0\ntmpfs /run tmpfs rw 0 0\ndevtmpfs /dev devtmpfs rw 0 0\n"

int main(void)
{
	pid_t p;

	/* All put away, the last mounted first; what is in memory is left alone; "/" read only. */
	fresh("/dev/sda5 / squashfs ro 0 0\n" MEMORY "/dev/sda2 /var/lib/con-ng ext4 rw 0 0\n/dev/sdb1 /media/a\\040b vfat rw 0 0\n", NULL);
	p = start(NULL);
	CHECK(until("IT IS SAFE TO UNPLUG IT NOW", 10));
	CHECK(until("press Enter.", 3));
	CHECK(strstr(said, "Everything is saved.") != NULL && strstr(said, "NOT") == NULL);
	CHECK(strcmp(get(T "/calls"), "umount /media/a b\numount /var/lib/con-ng\numount /\nro /\nsync \nnet-down \n") == 0);
	CHECK(until("\n", 1));
	usleep(300000);
	CHECK(strstr(get(T "/panel"), "Safe to unplug now.") != NULL);
	CHECK(strlen(get(T "/dog")) == 0); /* (zeros: length below) */
	FILE *f = fopen(T "/dog", "r");
	fseek(f, 0, SEEK_END);
	CHECK(ftell(f) >= 1); /* fed */
	fclose(f);
	CHECK(!echoes_restart());
	/* Anything but the whole word only says it again; TERM does nothing. */
	kill(p, SIGTERM);
	type("xrestart\nrestart now\nreboot\n\n");
	sleep(4);
	CHECK(strstr(get(T "/calls"), "reboot") == NULL && waitpid(p, NULL, WNOHANG) == 0);
	nsaid = 0;
	type("\r");
	CHECK(until("IT IS SAFE TO UNPLUG IT NOW", 5));
	type("restart\r");
	CHECK(until("starts again now", 5));
	for (int i = 0; i < 40 && strstr(get(T "/calls"), "reboot") == NULL; i++)
		usleep(100000);
	CHECK(strstr(get(T "/calls"), "reboot \n") != NULL);
	end(p);

	/* Not put away: said, and never "safe". */
	fresh(MEMORY "/dev/sdb1 /mnt/busy-written ext4 rw 0 0\n", NULL);
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	CHECK(strstr(said, "NOT safely shut down: /mnt/busy-written is still in use") != NULL && strstr(said, "SAFE TO") == NULL);
	usleep(300000);
	CHECK(strstr(get(T "/panel"), "NOT safely shut down:") != NULL);
	end(p);

	/* A drive that never answers: the limit, the watchdog fed meanwhile. */
	fresh(MEMORY "/dev/sdb1 /mnt/hangs ext4 rw 0 0\n", NULL);
	p = start(NULL);
	CHECK(until("does not answer", 10));
	CHECK(strstr(said, "NOT safely") != NULL && strstr(said, "SAFE TO") == NULL);
	end(p);

	/* What was not saved on the way is told, and it can be unplugged. */
	fresh(MEMORY, "the copy failed\n");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	CHECK(strstr(said, "IT IS SAFE TO UNPLUG IT NOW: nothing is being written any more.\r\n") != NULL);
	CHECK(strstr(said, "But NOT EVERYTHING WAS SAVED: the copy failed.\r\n") != NULL && strstr(said, "Everything is saved") == NULL);
	usleep(300000);
	CHECK(strstr(get(T "/panel"), "NOT all was saved.\nSafe to unplug now.") != NULL);
	end(p);

	/* By the UPS, with the start after a time: said on both, and done. */
	fresh(MEMORY, NULL);
	put(T "/run/power-again", "5\n");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	CHECK(strstr(said, "Everything is saved.") != NULL && strstr(said, "It starts again at ") != NULL && strstr(said, " if the power is still there (in 1 minutes).\r\n") != NULL);
	usleep(300000);
	CHECK(strstr(get(T "/panel"), "Safe to unplug now.\nStarts again at ") != NULL && strstr(get(T "/calls"), "reboot") == NULL);
	CHECK(until("starts again now", 10));
	usleep(500000);
	CHECK(strstr(get(T "/calls"), "reboot \n") != NULL);
	end(p);
	/* Never what is not safely shut down; and nothing but a number counts. */
	fresh(MEMORY "/dev/sdb1 /mnt/busy-written ext4 rw 0 0\n", NULL);
	put(T "/run/power-again", "1\n");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	sleep(3);
	CHECK(strstr(said, "starts again") == NULL && strstr(get(T "/calls"), "reboot") == NULL);
	end(p);
	fresh(MEMORY, NULL);
	put(T "/run/power-again", "1x\n");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	sleep(3);
	CHECK(strstr(said, "starts again") == NULL && strstr(get(T "/calls"), "reboot") == NULL);
	end(p);

	/* Several parts; what one says cannot break the lines. */
	fresh(MEMORY, "the copy failed\nrestart\n");
	put(T "/run/power-due/service", "the service was killed\n");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	CHECK(strstr(said, "SAVED: the copy failed restart; the service was killed.\r\n") != NULL);
	end(p);

	/* An empty line, or no list at all (nobody has noted who must save): never "saved". */
	fresh(MEMORY, "");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	CHECK(strstr(said, "NOT EVERYTHING WAS SAVED: copy.") != NULL);
	end(p);
	fresh(MEMORY, NULL);
	rmdir(T "/run/power-due");
	p = start(NULL);
	CHECK(until("press Enter.", 10));
	CHECK(strstr(said, "IT IS SAFE TO UNPLUG IT NOW") != NULL && strstr(said, "it cannot be told whether everything was saved") != NULL &&
	      strstr(said, "Everything is saved") == NULL);
	end(p);

	/* No mounts file, or a line that is none: nothing is said to be safe. */
	fresh(NULL, NULL);
	p = start(NULL);
	CHECK(until("cannot be told what is still mounted", 10));
	CHECK(strstr(get(T "/calls"), "mount-proc") != NULL);
	end(p);
	fresh(MEMORY "nonsense\n", NULL);
	p = start(NULL);
	CHECK(until("cannot be told what is still mounted", 10));
	end(p);

	/* No console and no panel: the watchdog is fed all the same. */
	fresh(MEMORY, NULL);
	unlink(T "/console");
	unlink(T "/panel");
	p = start(NULL);
	sleep(7);
	CHECK(waitpid(p, NULL, WNOHANG) == 0);
	f = fopen(T "/dog", "r");
	fseek(f, 0, SEEK_END);
	CHECK(ftell(f) >= 2);
	fclose(f);
	CHECK(access(T "/panel", F_OK) != 0);
	end(p);

	/* Beside the shutdown: what hangs is ended once, noted, then said not to be safe. */
	fresh(MEMORY, NULL);
	p = start("watch");
	usleep(500000);
	CHECK(strcmp(get(T "/oom"), "-1000") == 0 && get(T "/calls")[0] == '\0');
	kill(p, SIGTERM);
	kill(p, SIGHUP);
	CHECK(until("ended by force", 5));
	CHECK(until("NOT safely shut down", 6));
	CHECK(strcmp(get(T "/calls"), "kill-all \n") == 0);
	CHECK(strstr(get(T "/run/power-due/forced"), "ended by force") != NULL);
	put(T "/over", "");
	sleep(2);
	CHECK(waitpid(p, NULL, WNOHANG) == p);
	close(master);

	/* A console held by Ctrl-S, with text waiting: let go, what waited comes, and writing goes on. */
	fresh(MEMORY, NULL);
	int line = open(T "/console", O_RDWR | O_NOCTTY | O_NONBLOCK);
	struct termios was, is;
	tcgetattr(line, &was);
	type("\023");
	usleep(200000);
	CHECK(write(line, "held\n", 5) != 5); /* (the test's own premise) */
	p = start("console");
	int st = -1;
	for (int i = 0; i < 50 && waitpid(p, &st, WNOHANG) != p; i++)
		usleep(100000);
	CHECK(st == 0);
	CHECK(write(line, "goes on\n", 8) == 8 && until("goes on", 2));
	tcgetattr(line, &is);
	CHECK(is.c_iflag == (was.c_iflag & ~(tcflag_t)IXON) && is.c_lflag == was.c_lflag && is.c_oflag == was.c_oflag);
	CHECK(get(T "/calls")[0] == '\0');
	close(line);
	close(master);

	if (failures == 0)
		puts("PASS");
	return failures != 0;
}
