/* SPDX-License-Identifier: GPL-2.0-only */
/* uprun: see uprun.h. */
#include "uprun.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "modest.h"
#include "safefile.h"

#define LOOK_MS 20 /* how often a running command is looked at */

extern char **environ;

/* One packet each way. A request is a struct ask and the words; without words it is "kill". */
struct ask {
	uint32_t id;
};

struct told {
	uint32_t id;
	int32_t error, status;
};

/* ---- the process ---- */

/* Nothing of the service's stays open in it, its output (a pipe to logger) neither: its
 * account may stop this process, and whoever waits for that pipe's end, S70console, would
 * wait for good. *fd, the one it keeps, becomes 3. */
static int alone(int *fd)
{
	int null = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (null < 0)
		return errno;
	if (*fd < 4) { /* out of the way of 0 to 3 */
		int up = fcntl(*fd, F_DUPFD_CLOEXEC, 4);
		if (up < 0)
			return errno;
		*fd = up;
	}
	if (dup2(null, 0) < 0 || dup2(null, 1) < 0 || dup2(null, 2) < 0 || dup3(*fd, 3, O_CLOEXEC) < 0 || chdir("/") != 0)
		return errno;
	*fd = 3;
	modest_apart(); /* the service may have been started from an administrator's terminal */
	modest_close(4);
	if (modest_environ() != 0)
		return errno;
	return 0;
}

static int become(const struct uprun_as *as)
{
	if (as != NULL && geteuid() == 0)
		modest(as->limits != NULL ? as->limits : &MODEST_LIMITS);
	if (as != NULL && (setgroups(1, &as->gid) != 0 || setgid(as->gid) != 0 || setuid(as->uid) != 0))
		return errno;
	if (as != NULL && (getuid() != as->uid || geteuid() != as->uid || getegid() != as->gid))
		return EPERM;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
		return errno;
	return 0;
}

static void end_child(pid_t *pid)
{
	if (*pid <= 0)
		return;
	kill(*pid, SIGKILL);
	while (waitpid(*pid, NULL, 0) < 0 && errno == EINTR)
		;
	*pid = 0;
}

static int spawn(char *words, size_t n, int in, int out, pid_t *pid)
{
	char *argv[UPRUN_ARGS + 1];
	int argc = 0;
	for (size_t i = 0; i < n && argc < UPRUN_ARGS; i += strlen(words + i) + 1)
		argv[argc++] = words + i;
	argv[argc] = NULL;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	sigset_t def, none;
	sigemptyset(&def);
	sigaddset(&def, SIGPIPE);
	sigemptyset(&none);
	if (posix_spawn_file_actions_init(&fa) != 0)
		return ENOMEM;
	if (posix_spawnattr_init(&at) != 0) {
		posix_spawn_file_actions_destroy(&fa);
		return ENOMEM;
	}
	posix_spawnattr_setsigdefault(&at, &def);
	posix_spawnattr_setsigmask(&at, &none);
	posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
	int e = ENOMEM;
	if (posix_spawn_file_actions_adddup2(&fa, in, 0) == 0 && posix_spawn_file_actions_adddup2(&fa, out, 1) == 0 &&
	    posix_spawn_file_actions_adddup2(&fa, out, 2) == 0)
		e = posix_spawn(pid, argv[0], &fa, &at, argv, environ);
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&at);
	return e;
}

static _Noreturn void serve(int fd)
{
	char b[sizeof(struct ask) + UPRUN_MOST];
	union {
		struct cmsghdr h;
		char room[CMSG_SPACE(2 * sizeof(int))];
	} ctl;
	struct told t = {0};
	pid_t pid = 0;
	for (;;) {
		struct pollfd p = {.fd = fd, .events = POLLIN};
		int k = poll(&p, 1, pid > 0 ? LOOK_MS : -1);
		if (pid > 0 && waitpid(pid, &t.status, WNOHANG) == pid) {
			pid = 0;
			send(fd, &t, sizeof t, MSG_NOSIGNAL | MSG_DONTWAIT);
		}
		if (k <= 0)
			continue;
		struct iovec v = {b, sizeof b};
		struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &ctl, .msg_controllen = sizeof ctl};
		ssize_t n = recvmsg(fd, &m, MSG_CMSG_CLOEXEC);
		if (n < 0 && errno == EINTR)
			continue;
		end_child(&pid); /* the service has ended, says so, or has another */
		if (n <= 0)
			_exit(0);
		struct cmsghdr *h = CMSG_FIRSTHDR(&m);
		if ((size_t)n <= sizeof(struct ask) || b[n - 1] != '\0' || h == NULL || h->cmsg_len != CMSG_LEN(2 * sizeof(int)))
			continue;
		int io[2];
		memcpy(io, CMSG_DATA(h), sizeof io);
		memcpy(&t.id, b, sizeof t.id);
		t.status = 0;
		t.error = spawn(b + sizeof(struct ask), (size_t)n - sizeof(struct ask), io[0], io[1], &pid);
		explicit_bzero(b, sizeof b);
		close(io[0]);
		close(io[1]);
		if (t.error != 0) {
			pid = 0;
			send(fd, &t, sizeof t, MSG_NOSIGNAL | MSG_DONTWAIT);
		}
	}
}

void uprun_serve(int fd, const struct uprun_as *as)
{
	int32_t e = alone(&fd);
	if (e == 0)
		e = become(as);
	if (send(fd, &e, sizeof e, MSG_NOSIGNAL) != sizeof e || e != 0)
		_exit(1);
	serve(fd);
}

static void on_child(int sig)
{
	(void)sig;
}

static int64_t clock_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

void uprun_keep(int fd, const struct uprun_as *as)
{
	int32_t e = alone(&fd);
	if (e != 0) {
		send(fd, &e, sizeof e, MSG_NOSIGNAL);
		_exit(1);
	}
	sigset_t child, was;
	sigemptyset(&child);
	sigaddset(&child, SIGCHLD);
	sigprocmask(SIG_BLOCK, &child, &was);
	sigdelset(&was, SIGCHLD);
	sigaction(SIGCHLD, &(struct sigaction){.sa_handler = on_child, .sa_flags = SA_NOCLDSTOP}, NULL);
	int64_t pause = 1000, next = 0, began = 0;
	pid_t pid = 0;
	for (;;) {
		int64_t now = clock_ms();
		if (pid == 0 && now >= next) {
			pid = fork();
			if (pid == 0) {
				sigaction(SIGCHLD, &(struct sigaction){.sa_handler = SIG_DFL}, NULL);
				sigprocmask(SIG_SETMASK, &was, NULL);
				uprun_serve(fd, as);
			}
			if (pid < 0) {
				pid = 0;
				next = now + 1000;
			}
			began = now;
		}
		struct pollfd p = {.fd = fd};
		int64_t ms = next > now ? next - now : 0;
		const struct timespec t = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000};
		if (ppoll(&p, 1, pid > 0 ? NULL : &t, &was) > 0) {
			/* The service has ended. The runner sees that too and ends its command, which would
			 * go on alone if it were killed first; then it is killed, if that takes it long. */
			for (int i = 0; pid > 0 && waitpid(pid, NULL, WNOHANG) == 0; i++) {
				kill(pid, i < 100 ? SIGCONT : SIGKILL); /* it may be stopped, again and again */
				poll(NULL, 0, 10);
			}
			_exit(0);
		}
		if (pid > 0 && waitpid(pid, NULL, WNOHANG) == pid) {
			pid = 0;
			now = clock_ms();
			if (now - began >= 60000)
				pause = 1000;
			next = now + pause;
			pause = pause * 2 < 60000 ? pause * 2 : 60000;
		}
	}
}

/* ---- the service's side ---- */

int uprun_start(struct uprun *u, const struct uprun_as *as, char *err, size_t errlen)
{
	int s[2];
	*u = (struct uprun){.fd = -1};
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, s) != 0) {
		snprintf(err, errlen, "socketpair: %s", safefile_errstr(errno));
		return -1;
	}
	pid_t pid = fork();
	if (pid < 0) {
		snprintf(err, errlen, "fork: %s", safefile_errstr(errno));
		close(s[0]);
		close(s[1]);
		return -1;
	}
	if (pid == 0)
		uprun_keep(s[1], as);
	close(s[1]);
	int32_t e = ETIMEDOUT;
	struct pollfd p = {.fd = s[0], .events = POLLIN};
	int k;
	while ((k = poll(&p, 1, UPRUN_START_MS)) < 0 && errno == EINTR)
		;
	if (k > 0 && recv(s[0], &e, sizeof e, MSG_DONTWAIT) != sizeof e)
		e = ECHILD;
	u->fd = s[0];
	u->pid = pid;
	if (e == 0)
		return 0;
	uprun_stop(u);
	snprintf(err, errlen, "its account: %s", safefile_errstr(e));
	return -1;
}

int uprun_run(struct uprun *u, const char *const *argv, int in, int out, uint32_t id)
{
	char b[sizeof(struct ask) + UPRUN_MOST];
	size_t n = sizeof(struct ask);
	memcpy(b, &(struct ask){id}, n);
	int argc = 0;
	for (; argv[argc] != NULL; argc++) {
		size_t k = strlen(argv[argc]) + 1;
		if (argc == UPRUN_ARGS || k > sizeof b - n) {
			errno = E2BIG;
			return -1;
		}
		memcpy(b + n, argv[argc], k);
		n += k;
	}
	union {
		struct cmsghdr h;
		char room[CMSG_SPACE(2 * sizeof(int))];
	} ctl;
	memset(&ctl, 0, sizeof ctl);
	struct iovec v = {b, n};
	struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = &ctl, .msg_controllen = sizeof ctl};
	struct cmsghdr *h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(2 * sizeof(int));
	memcpy(CMSG_DATA(h), (int[2]){in, out}, 2 * sizeof(int));
	if (u->fd < 0) {
		errno = ECHILD;
		return -1;
	}
	/* What was said before is of runs given up, or that the runner was started again. */
	char old[sizeof(struct told)];
	while (recv(u->fd, old, sizeof old, MSG_DONTWAIT) > 0)
		;
	u->again = false;
	return sendmsg(u->fd, &m, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)n ? 0 : -1;
}

void uprun_kill(const struct uprun *u)
{
	if (u->fd >= 0)
		send(u->fd, &(struct ask){0}, sizeof(struct ask), MSG_NOSIGNAL | MSG_DONTWAIT);
}

int uprun_ended(struct uprun *u, uint32_t id, int *error, int *status)
{
	for (int i = 0; i < 16; i++) { /* what is left comes at the next look */
		struct told t;
		ssize_t n = recv(u->fd, &t, sizeof t, MSG_DONTWAIT);
		if (n < 0 && (errno == EAGAIN || errno == EINTR))
			return 0;
		if (n <= 0)
			return -1;
		if (n == sizeof(int32_t))
			u->again = true;
		if (n != sizeof t || t.id != id)
			continue;
		*error = t.error;
		*status = t.status;
		return 1;
	}
	return 0;
}

void uprun_stop(struct uprun *u)
{
	if (u->fd < 0)
		return;
	close(u->fd); /* it ends by this */
	u->fd = -1;
	/* not waited for without end: its account may have stopped it (SIGSTOP), and this one may
	 * not kill it. One that is left is init's once the service has ended. */
	for (int i = 0; i < 120 && waitpid(u->pid, NULL, WNOHANG) == 0; i++)
		poll(NULL, 0, 10);
}
