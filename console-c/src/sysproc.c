/* SPDX-License-Identifier: GPL-2.0-only */
/* sysproc: see sysproc.h. */
#include "sysproc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK_MS 100 /* how often a child is looked at when the kernel gives no pidfd */

size_t sysproc_max_data = 8u << 20;
long sysproc_min_kb = 6 * 1024;
const char *sysproc_meminfo = "/proc/meminfo";
const char *sysproc_proc = "/proc";

struct sysproc {
	struct loop *l;
	pid_t pid;
	int pidfd, outfd; /* -1: none */
	int64_t limit, killer, check;
	struct buf out;
	size_t max_out;
	int status;
	bool timed_out;
	void (*ended)(struct sysproc *, void *), (*wrote)(struct sysproc *, void *);
	void *arg;
	int64_t started; /* CLOCK_MONOTONIC, ms */
	struct sysproc *next;
};

static struct sysproc *running; /* all of them */

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

long sysproc_available_kb(void)
{
	char b[2048];
	int fd = open(sysproc_meminfo, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	ssize_t n = read(fd, b, sizeof b - 1);
	close(fd);
	if (n <= 0)
		return -1;
	b[n] = '\0';
	const char *at = strstr(b, "MemAvailable:");
	return at != NULL ? strtol(at + 13, NULL, 10) : -1;
}

/* The start of /proc/PID/NAME, its NULs as spaces; false if there is none (any more). */
static bool proc_text(long pid, const char *name, char *b, size_t size)
{
	char path[PATH_MAX];
	if (snprintf(path, sizeof path, "%s/%ld/%s", sysproc_proc, pid, name) >= (int)sizeof path)
		return false;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, b, size - 1);
	close(fd);
	if (n <= 0)
		return false;
	for (ssize_t i = 0; i < n; i++)
		if (b[i] == '\0')
			b[i] = ' ';
	b[n] = '\0';
	return true;
}

/* A process' name (15 bytes at most) and its parent; false for one that has ended and waits for
 * its parent (every login over the ports' SSH leaves an "sshd" like that): it holds nothing. The
 * name may hold anything but is within the first '(' and the last ')'. */
static bool proc_stat(long pid, char name[16], long *ppid)
{
	char b[256];
	if (!proc_text(pid, "stat", b, sizeof b))
		return false;
	char *from = strchr(b, '('), *to = strrchr(b, ')');
	char state;
	if (from == NULL || to == NULL || to < from || to[1] == '\0' || sscanf(to + 1, " %c %ld", &state, ppid) != 2 || state == 'Z')
		return false;
	*to = '\0';
	snprintf(name, 16, "%s", from + 1);
	return true;
}

/* Whether pid is the SSH server's own side of a login that is done. */
static bool logged_in(long pid)
{
	char name[16], title[128];
	long ppid;
	return proc_stat(pid, name, &ppid) && strcmp(name, "sshd-session") == 0 &&
	       proc_text(pid, "cmdline", title, sizeof title) && strstr(title, " [postauth]") != NULL;
}

/* Whether pid serves somebody who has not logged in, or may. */
static bool is_stranger(long pid, const char *name, long ppid)
{
	if (strcmp(name, "sshd") == 0) /* the listener is init's; its children are named so for a moment */
		return ppid != 1;
	if (strcmp(name, "sshd-session") == 0)
		return !logged_in(pid) && !logged_in(ppid);
	return strcmp(name, "sshd-auth") == 0 || strcmp(name, "ssh-gate") == 0 ||
	       strcmp(name, "con-recovery") == 0 || strncmp(name, "con-aaa", 7) == 0;
}

/* What the web server pid has beyond its own. */
static long web_kb(long pid)
{
	char b[128];
	long all, files;
	if (!proc_text(pid, "statm", b, sizeof b) || sscanf(b, "%*d %ld %ld", &all, &files) != 2)
		return 0;
	long kb = (all - files) * (sysconf(_SC_PAGESIZE) / 1024) - SYSPROC_WEB_KB;
	return kb > 0 ? kb : 0;
}

long sysproc_strangers_kb(long *least)
{
	*least = 0;
	DIR *d = opendir(sysproc_proc);
	if (d == NULL)
		return -1;
	long web = 0, n = 0;
	bool any = false;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		char *end, name[16];
		long pid = isdigit((unsigned char)e->d_name[0]) ? strtol(e->d_name, &end, 10) : 0, ppid;
		if (pid <= 0 || *end != '\0')
			continue;
		any = true;
		if (!proc_stat(pid, name, &ppid))
			continue;
		if (strcmp(name, "lighttpd") == 0)
			web += web_kb(pid);
		else if (is_stranger(pid, name, ppid))
			n++;
	}
	closedir(d);
	if (!any)
		return -1;
	*least = n * SYSPROC_STRANGER_LEAST_KB + web;
	return n * SYSPROC_STRANGER_KB + web;
}

bool sysproc_room(void)
{
	long kb = sysproc_available_kb();
	/* What was started a moment ago has not taken its memory yet: promised already. */
	long promised = 0;
	int64_t now = mono_ms();
	for (const struct sysproc *p = running; p != NULL; p = p->next)
		if (now - p->started < SYSPROC_YOUNG_MS)
			promised += SYSPROC_EACH_KB;
	return kb >= 0 && kb >= sysproc_min_kb + promised;
}

bool sysproc_session_room(bool admin)
{
	long kb = sysproc_available_kb();
	return kb < 0 || kb >= (admin ? SYSPROC_ADMIN_KB : SYSPROC_SESSION_KB);
}

/* The parent's write: a child of a service that has given up root's rights may write its own
 * only after its exec (until then /proc/self is root's, as the service's is). */
static void set_oom(pid_t pid, const char *score)
{
	char path[48];
	snprintf(path, sizeof path, "/proc/%ld/oom_score_adj", (long)pid);
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return;
	ssize_t w = write(fd, score, strlen(score));
	(void)w;
	close(fd);
}

void sysproc_ordinary(pid_t pid)
{
	set_oom(pid, "0");
}

void sysproc_transfer(pid_t pid)
{
	set_oom(pid, "500"); /* recovery-store's OOM */
}

static void close_fd(struct sysproc *p, int *fd)
{
	if (*fd >= 0) {
		loop_del_fd(p->l, *fd);
		close(*fd);
		*fd = -1;
	}
}

/* Read what the program wrote; false once there is no more to come. */
static bool drain(struct sysproc *p)
{
	char b[1024];
	for (int i = 0; i < 16; i++) { /* a bounded share of the loop's turn */
		ssize_t n = read(p->outfd, b, sizeof b);
		if (n < 0)
			return errno == EAGAIN || errno == EINTR;
		if (n == 0)
			return false;
		size_t room = p->max_out - p->out.len;
		buf_add(&p->out, b, (size_t)n < room ? (size_t)n : room);
	}
	return true;
}

static void on_output(struct loop *l, int fd, short revents, void *arg)
{
	struct sysproc *p = arg;
	(void)l, (void)fd, (void)revents;
	size_t had = p->out.len;
	if (!drain(p))
		close_fd(p, &p->outfd);
	if (p->wrote != NULL && p->out.len > had)
		p->wrote(p, p->arg);
}

static void release(struct sysproc *p)
{
	for (struct sysproc **at = &running; *at != NULL; at = &(*at)->next)
		if (*at == p) {
			*at = p->next;
			break;
		}
	close_fd(p, &p->pidfd);
	close_fd(p, &p->outfd);
	loop_timer_cancel(p->l, p->limit);
	loop_timer_cancel(p->l, p->killer);
	loop_timer_cancel(p->l, p->check);
	if (p->out.p != NULL)
		explicit_bzero(p->out.p, p->out.len);
	buf_free(&p->out);
	free(p);
}

/* The program may have ended: if so, tell its owner and free it. */
static void look(struct sysproc *p)
{
	pid_t r = waitpid(p->pid, &p->status, WNOHANG);
	if (r == 0 || (r < 0 && errno == EINTR))
		return;
	if (r < 0)
		p->status = 0x7f00;
	if (p->outfd >= 0)
		drain(p); /* what it wrote last; what a child of its own still writes is not waited for */
	close_fd(p, &p->pidfd);
	close_fd(p, &p->outfd);
	if (p->ended != NULL)
		p->ended(p, p->arg);
	release(p);
}

static void on_pidfd(struct loop *l, int fd, short revents, void *arg)
{
	(void)l, (void)fd, (void)revents;
	look(arg);
}

static void on_check(struct loop *l, void *arg)
{
	(void)l;
	look(arg);
}

static void on_kill(struct loop *l, void *arg)
{
	struct sysproc *p = arg;
	(void)l;
	p->killer = 0;
	kill(p->pid, SIGKILL);
}

static void on_limit(struct loop *l, void *arg)
{
	struct sysproc *p = arg;
	(void)l;
	p->limit = 0;
	p->timed_out = true;
	kill(p->pid, SIGKILL);
}

/* After the fork: system calls alone. */
static _Noreturn void child(const struct sysproc_spec *s, int out_w, int report)
{
	int std[3] = {s->in, s->out, s->err};
	int null = open("/dev/null", O_RDWR);
	for (int i = 0; i < 3; i++) {
		int fd = std[i] == SYSPROC_KEEP ? out_w : std[i] < 0 ? null : std[i];
		if ((std[i] = fcntl(fd, F_DUPFD_CLOEXEC, 10)) < 0)
			goto fail;
	}
	for (int i = 0; i < 3; i++)
		if (dup2(std[i], i) < 0)
			goto fail;
	if (null > 2)
		close(null);
	if (s->tty && (setsid() < 0 || ioctl(0, TIOCSCTTY, 0) != 0))
		goto fail;
	struct sigaction dfl = {.sa_handler = SIG_DFL};
	for (int sig = 1; sig < 32; sig++)
		sigaction(sig, &dfl, NULL);
	sigset_t none;
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	struct rlimit data = {sysproc_max_data, sysproc_max_data}, core = {0, 0};
	setrlimit(RLIMIT_DATA, &data);
	setrlimit(RLIMIT_CORE, &core); /* its memory holds a password or a key */
	int oom = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (oom >= 0) {
		ssize_t w = write(oom, "1000", 4);
		(void)w;
		close(oom);
	}
	if (s->nice != 0)
		setpriority(PRIO_PROCESS, 0, s->nice);
	if (chdir("/") != 0)
		goto fail;
	execve(s->path, s->argv, s->envp);
fail:;
	int e = errno;
	ssize_t w = write(report, &e, sizeof e);
	(void)w;
	_exit(127);
}

struct sysproc *sysproc_start(struct loop *l, const struct sysproc_spec *s)
{
	int out[2] = {-1, -1}, report[2] = {-1, -1}, e = 0;
	struct sysproc *p = calloc(1, sizeof *p);
	if (p == NULL)
		return NULL;
	*p = (struct sysproc){.l = l, .pidfd = -1, .outfd = -1, .max_out = s->max_out, .ended = s->ended, .wrote = s->wrote, .arg = s->arg};
	bool keep = s->out == SYSPROC_KEEP || s->err == SYSPROC_KEEP;
	if (pipe2(report, O_CLOEXEC) != 0 || (keep && pipe2(out, O_CLOEXEC) != 0) ||
	    (keep && fcntl(out[0], F_SETFL, O_NONBLOCK) != 0) || (p->pid = fork()) < 0) {
		e = errno;
	} else if (p->pid == 0) {
		child(s, out[1], report[1]);
	} else {
		close(report[1]);
		report[1] = -1;
		/* until its exec (or its failure): a few milliseconds */
		ssize_t n;
		while ((n = read(report[0], &e, sizeof e)) < 0 && errno == EINTR)
			;
		if (n != sizeof e)
			e = 0;
		else
			while (waitpid(p->pid, NULL, 0) < 0 && errno == EINTR)
				;
	}
	for (int i = 0; i < 2; i++)
		if (report[i] >= 0)
			close(report[i]);
	if (out[1] >= 0)
		close(out[1]);
	if (e == 0) {
		set_oom(p->pid, "1000"); /* where the child could not itself */
		if (keep && loop_add_fd(l, out[0], POLLIN, on_output, p) == 0)
			p->outfd = out[0];
#ifdef SYS_pidfd_open
		p->pidfd = (int)syscall(SYS_pidfd_open, p->pid, 0);
		if (p->pidfd >= 0 && loop_add_fd(l, p->pidfd, POLLIN, on_pidfd, p) != 0) {
			close(p->pidfd);
			p->pidfd = -1;
		}
#endif
		p->check = p->pidfd < 0 ? loop_timer(l, CHECK_MS, true, on_check, p) : 0;
		p->limit = s->timeout_ms > 0 ? loop_timer(l, s->timeout_ms, false, on_limit, p) : 0;
		if ((keep && p->outfd < 0) || p->check < 0 || p->limit < 0) {
			e = ENOMEM;
			kill(p->pid, SIGKILL);
			while (waitpid(p->pid, NULL, 0) < 0 && errno == EINTR)
				;
		}
	}
	if (e != 0) {
		if (out[0] >= 0 && p->outfd < 0)
			close(out[0]);
		p->limit = p->limit > 0 ? p->limit : 0;
		p->check = p->check > 0 ? p->check : 0;
		release(p);
		errno = e;
		return NULL;
	}
	p->started = mono_ms();
	p->next = running;
	running = p;
	return p;
}

pid_t sysproc_pid(const struct sysproc *p)
{
	return p->pid;
}

void sysproc_stop(struct sysproc *p, long grace_ms)
{
	if (p->killer != 0)
		return; /* asked already */
	kill(p->pid, SIGTERM);
	if ((p->killer = loop_timer(p->l, grace_ms, false, on_kill, p)) < 0) {
		p->killer = 0;
		kill(p->pid, SIGKILL);
	}
}

int sysproc_status(const struct sysproc *p)
{
	return p->status;
}

bool sysproc_timed_out(const struct sysproc *p)
{
	return p->timed_out;
}

struct buf *sysproc_read(struct sysproc *p)
{
	if (p->outfd >= 0)
		drain(p); /* its end, if it has come, is seen by the loop */
	return &p->out;
}

struct buf *sysproc_output(struct sysproc *p)
{
	return &p->out;
}

void sysproc_destroy(struct sysproc *p)
{
	kill(p->pid, SIGKILL);
	while (waitpid(p->pid, NULL, 0) < 0 && errno == EINTR)
		;
	release(p);
}
