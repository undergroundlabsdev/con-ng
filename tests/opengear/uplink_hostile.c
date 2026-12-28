// SPDX-License-Identifier: GPL-2.0-only
/*
 * uplink_hostile: whoever has taken con-uplink's account over, for test_uplink_account.sh.
 *
 *   uplink_hostile DIR VICTIM SAID
 *
 * In DIR (con-uplink's) it makes a directory with many files, among them the names it wants
 * gone from VICTIM, and a link to VICTIM; and directories in directories, 3000 deep. Then, for
 * two minutes, it is a process that forks and ends all the time, so that no list of processes
 * has a number of its that still lives: each one swaps the directory for the link once somebody
 * has begun to empty it, lets
 * every process of the account go on, and makes an enrolment of its own when there is none.
 * SAID is made once all is ready.
 *
 *   uplink_hostile kill
 *
 * kills every process of the account but itself, all the time, for a minute: also the one by
 * which root ends it.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void file(int dir, const char *name, const char *text)
{
	int fd = openat(dir, name, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	if (fd < 0)
		return;
	if (write(fd, text, strlen(text)) < 0)
		perror(name);
	close(fd);
}

int main(int argc, char **argv)
{
	if (argc == 2 && getuid() != 0) {
		for (time_t t = time(NULL); time(NULL) < t + 60;)
			for (int i = 0; i < 1000; i++)
				kill(-1, SIGKILL);
		return 0;
	}
	if (argc != 4 || getuid() == 0)
		return 2;
	int top = open(argv[1], O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	if (top < 0 || mkdirat(top, "many", 0700) != 0 || symlinkat(argv[2], top, "other") != 0)
		return perror(argv[1]), 1;
	int many = openat(top, "many", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
	file(many, "users.json", ""); /* a listing has them last (tmpfs: the newest first) */
	file(many, "mothership-policy.json", "");
	for (int i = 0; i < 3000; i++) {
		char n[40];
		snprintf(n, sizeof n, "x%d", i);
		file(many, n, "");
	}
	close(many);
	for (int i = 0, at = dup(top); i < 3000 && at >= 0; i++) {
		if (mkdirat(at, "deep", 0700) != 0 && errno != EEXIST)
			return perror("deep"), 1;
		int next = openat(at, "deep", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
		close(at);
		at = next;
	}
	for (int s = 1; s < 32; s++)
		signal(s, SIG_IGN);
	file(AT_FDCWD, argv[3], "");
	struct timespec now, end;
	clock_gettime(CLOCK_MONOTONIC, &end);
	for (;;) {
		pid_t p = fork();
		if (p > 0)
			_exit(0);
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (p < 0 || now.tv_sec > end.tv_sec + 120)
			_exit(0);
		struct stat st;
		if (fstatat(top, "many", &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode) && faccessat(top, "many/x2999", F_OK, 0) != 0)
			syscall(SYS_renameat2, top, "many", top, "other", 2u /* RENAME_EXCHANGE */);
		kill(-1, SIGCONT);
		if (faccessat(top, "mothership.json", F_OK, 0) != 0)
			file(top, "mothership.json", "{\"address\":\"127.0.0.1:1\",\"name\":\"mine\"}\n");
		usleep(300);
	}
}
