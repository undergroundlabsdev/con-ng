/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * uplink-files: what root has to do to con-uplink's account and in its directory, done as that
 * account (upfiles.h says why). For S70console, console-sync, con-mothership, con-reset and
 * con-flash; root only.
 *
 *   uplink-files [-user uplink] [-service consoled] [-limit SECONDS] [-most KIB] COMMAND
 *     end WHICH        end the account's processes. WHICH: all; leave: but the service's runner
 *                      (uprun.h: a child of -service's); others: nor a join under way (the
 *                      runner's child, or that of ask); runner: only a runner whose
 *                      service has ended
 *     look DIR         "KIB NAMES": what is in DIR (upfiles_look)
 *     tidy DIR         remove what is not of an enrolment
 *     empty DIR        remove everything
 *     put DIR NAME     standard input as the enrolment's file NAME
 *     copy FROM DIR    the enrolment's files in FROM, copied to DIR
 *     give DIR         the enrolment in DIR, whole, to standard output (upfiles_give)
 *     take DIR         what give wrote, from standard input, in place of the enrolment in DIR
 *     run DATA PROCS PROGRAM [ARGUMENT...]
 *                      PROGRAM as the account, with the limits of serve, in this one's place and
 *                      without a terminal: for the link itself
 *     ask DATA PROCS PROGRAM [ARGUMENT...]
 *                      the same for an administrator, whose terminal stays here, with root:
 *                      PROGRAM is in a session of its own and has pipes; what it says is shown
 *                      without its control characters. It gets no input, but for -prompt
 *     serve DATA PROCS the SLC's runner (uprun_serve), on descriptor 3: as the account, with DATA
 *                      MiB of data and PROCS processes at most, for as long as the service runs;
 *                      started again when the account has ended it
 *
 * -prompt TEXT (ask): one line of standard input is PROGRAM's input; a terminal is asked for it
 * with TEXT and does not show it.
 *
 * -most: the largest file of an enrolment (256; the SLC's databases are larger).
 *
 * 0; 1 with the text; 3 when it could not be done in the time (-limit, 10 s): the account may
 * kill or stop the process that works as it, which is then made again; 4 when there was no memory
 * for that process all that time.
 *
 * end: one kill(-1, SIGSTOP) as the account reaches every process of it at once, in the kernel,
 * and a fork under way does not come about. A list of processes would not do: one that forks
 * and ends all the time is never in it. Stopped, they are listed and killed; again, until twice
 * nothing is left. Those spared go on (SIGCONT), whoever had stopped them.
 */
#include <dirent.h>
#include <errno.h>
#include <grp.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "gojson.h"
#include "safefile.h"
#include "upfiles.h"
#include "uprun.h"

#define SPARED_MAX 16

enum which { ALL, LEAVE, OTHERS, RUNNER };

static uid_t uid, service;
static gid_t gid;

/* halt: with the account comes the word to all others of it to stop, at once: one of them may
 * be killing whatever appears. */
static int become(bool halt)
{
	umask(077);
	setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});
	if (chdir("/") != 0 || setgroups(0, NULL) != 0 || setgid(gid) != 0 || setuid(uid) != 0 ||
	    getuid() != uid || geteuid() != uid || getuid() == 0)
		return -1; /* before the kill below: as root it would stop the whole unit */
	if ((halt && kill(-1, SIGSTOP) != 0 && errno != ESRCH) || getgid() != gid || getegid() != gid || setuid(0) == 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
	    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 || prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0)
		return -1;
	return 0;
}

/* ---- the processes ---- */

struct proc {
	uid_t uid;
	pid_t parent;
	char state;
};

static bool proc(pid_t pid, struct proc *p)
{
	char path[64], line[256];
	snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
	FILE *f = fopen(path, "re");
	if (f == NULL)
		return false;
	int got = 0;
	while (got < 3 && fgets(line, sizeof line, f) != NULL) {
		unsigned long v;
		if (sscanf(line, "State: %c", &p->state) == 1) {
			got++;
		} else if (sscanf(line, "PPid: %lu", &v) == 1) {
			p->parent = (pid_t)v;
			got++;
		} else if (sscanf(line, "Uid: %lu", &v) == 1) {
			p->uid = (uid_t)v;
			got++;
		}
	}
	fclose(f);
	return got == 3;
}

/* Whether pid's command line has text in it, its words ended by blanks. */
static bool says(pid_t pid, const char *text)
{
	char path[64], b[2048];
	snprintf(path, sizeof path, "/proc/%d/cmdline", (int)pid);
	FILE *f = fopen(path, "re");
	if (f == NULL)
		return false;
	size_t n = fread(b, 1, sizeof b - 1, f);
	fclose(f);
	for (size_t i = 0; i < n; i++)
		if (b[i] == '\0')
			b[i] = ' ';
	b[n] = '\0';
	return strstr(b, text) != NULL;
}

/* Whether p, process pid, is what the runner belongs to: the service, or root's
 * uprun_keep (the SLC's uplink-files serve; the Opengear's is the service's fork), or the SLC's
 * service while it is still root, some seconds before it has its own account. */
static bool the_service(pid_t pid, const struct proc *p)
{
	return p->uid == service || (p->uid == 0 && ((says(pid, "con-consoled ") && says(pid, " -attach-socket ")) ||
						     (says(pid, "uplink-files ") && says(pid, " serve "))));
}

/* A process's parent is the kernel's word: nobody becomes another account's child. */
static bool spared(pid_t pid, const struct proc *p, enum which w)
{
	struct proc up, upper;
	if (w == ALL)
		return false;
	bool parent = p->parent > 1 && proc(p->parent, &up);
	bool runner = parent && the_service(p->parent, &up);
	if (w == RUNNER)
		return runner || !(says(pid, " -attach-socket ") || says(pid, " serve "));
	if (runner || w == LEAVE)
		return runner;
	return parent && ((up.uid == 0 && says(p->parent, "uplink-files ") && says(p->parent, " ask ")) ||
			  (up.uid == uid && up.parent > 1 && proc(up.parent, &upper) && the_service(up.parent, &upper)));
}

static int end(enum which w, int64_t until)
{
	pid_t left[SPARED_MAX];
	int nleft = 0, clean = 0;
	while (clean < 2) {
		if (w != RUNNER)
			kill(-1, SIGSTOP); /* everyone of the account but this process */
		DIR *d = opendir("/proc");
		if (d == NULL)
			return -1;
		int found = 0;
		nleft = 0;
		for (const struct dirent *e; (e = readdir(d)) != NULL;) {
			struct proc p;
			pid_t pid = (pid_t)atoi(e->d_name);
			if (pid <= 1 || pid == getpid() || !proc(pid, &p) || p.uid != uid || p.state == 'Z' || p.state == 'X')
				continue;
			if (spared(pid, &p, w)) {
				if (nleft < SPARED_MAX)
					left[nleft++] = pid;
				continue;
			}
			found++;
			kill(pid, SIGKILL);
		}
		closedir(d);
		clean = found == 0 ? clean + 1 : 0;
		if (clean < 2 && upfiles_now() >= until)
			break;
		if (found > 0)
			poll(NULL, 0, 10);
	}
	for (int i = 0; i < nleft && w != RUNNER; i++)
		kill(left[i], SIGCONT);
	return clean < 2 ? -1 : 0;
}

/* wake: root's half, when the one that stops and wakes failed, or was killed to the end of its
 * time: the service's runner is not left stopped. */
static void wake(void)
{
	DIR *d = opendir("/proc");
	if (d == NULL)
		return;
	for (const struct dirent *e; (e = readdir(d)) != NULL;) {
		struct proc p;
		pid_t pid = (pid_t)atoi(e->d_name);
		if (pid > 1 && proc(pid, &p) && p.uid == uid && spared(pid, &p, LEAVE))
			kill(pid, SIGCONT);
	}
	closedir(d);
}

/* ---- the command, in a process of the account's ---- */

static int work(char **a, int64_t until, char *err, size_t errlen)
{
	static const char *const whom[] = {"all", "leave", "others", "runner", NULL};
	if (strcmp(a[0], "end") == 0) {
		for (int i = 0; whom[i] != NULL; i++)
			if (strcmp(a[1], whom[i]) == 0) {
				if (end((enum which)i, until) == 0)
					return 0;
				snprintf(err, errlen, "not all of the account's processes ended in the time there is");
				return -1;
			}
		snprintf(err, errlen, "end %s: all, leave, others or runner", a[1]);
		return -1;
	}
	if (strcmp(a[0], "look") == 0) {
		unsigned long kb;
		int names;
		if (upfiles_look(a[1], &kb, &names, err, errlen) != 0)
			return -1;
		printf("%lu %d\n", kb, names);
		return fflush(stdout) == 0 ? 0 : -1;
	}
	if (strcmp(a[0], "put") == 0)
		return upfiles_put(a[1], a[2], 0, err, errlen);
	if (strcmp(a[0], "give") == 0)
		return upfiles_give(a[1], 1, err, errlen);
	if (strcmp(a[0], "take") == 0)
		return upfiles_take(a[1], 0, err, errlen);
	if (strcmp(a[0], "copy") == 0)
		return upfiles_copy(a[1], a[2], err, errlen);
	return upfiles_clear(a[1], strcmp(a[0], "empty") == 0, until, err, errlen);
}

/* ---- programs run as the account ---- */

/* To the account, for good, with its limits: 0, or -1 with errno. */
static int turn_into(const struct modest_limits *lim)
{
	modest(lim);
	modest_apart();
	modest_close(3);
	if (chdir("/") != 0 || setgroups(1, &gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
		return -1;
	if (getuid() != uid || geteuid() != uid) {
		errno = EPERM;
		return -1;
	}
	if (modest_environ() != 0) /* the administrator's is not that account's to read */
		return -1;
	return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

static struct termios term;
static bool quiet;
static volatile sig_atomic_t stopped, asking;

static void on_stop(int sig)
{
	stopped = sig;
	if (quiet) { /* at the prompt */
		tcsetattr(0, TCSANOW, &term);
		if (write(2, "\n", 1) < 0)
			_exit(1);
	}
	if (asking) /* there is no program yet; a pipe may never say anything */
		_exit(128 + sig);
}

/* One line of standard input, its newline with it; its length. */
static size_t line_of(const char *prompt, char *b, size_t most)
{
	if (tcgetattr(0, &term) == 0) {
		struct termios t = term;
		t.c_lflag &= ~(tcflag_t)ECHO;
		t.c_lflag |= ICANON;
		t.c_cc[VSUSP] = _POSIX_VDISABLE; /* Ctrl-Z would stop the script too, and leave the echo off */
		quiet = true;
		if (tcsetattr(0, TCSANOW, &t) != 0) /* shown, it would be on the screen */
			return 0;
		fprintf(stderr, "%s", prompt);
	}
	size_t n = 0;
	while (n < most) {
		ssize_t k = read(0, b + n, 1);
		if (k < 0 && errno == EINTR)
			continue;
		if (k > 0 && quiet && b[n] == 0x1a)
			continue;
		if (k <= 0 || b[n++] == '\n')
			break;
	}
	if (quiet) {
		tcsetattr(0, TCSANOW, &term);
		quiet = false;
		fputc('\n', stderr);
	}
	return n;
}

/* What the account says, for a terminal: ASCII without control characters, and ? for all
 * else, one for a letter in UTF-8. (Of the rest some turn the direction of a line, or are not
 * seen, or are controls to one terminal or the other. con-uplink says nothing that needs it.) */
struct shown {
	int from, to;
};

static void show(const struct shown *s, char *b, size_t n)
{
	size_t k0 = 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)b[i];
		if (c >= 0x80 && c < 0xc0)
			continue; /* the rest of a letter */
		b[k0++] = (c < 0x20 && c != '\n' && c != '\t') || c >= 0x7f ? '?' : (char)c;
	}
	n = k0;
	for (size_t at = 0; at < n;) {
		ssize_t k = write(s->to, b + at, n - at);
		if (k < 0 && errno == EINTR && stopped == 0)
			continue;
		if (k <= 0)
			break;
		at += (size_t)k;
	}
}

static int ask(const struct modest_limits *lim, const char *prompt, char **argv)
{
	char line[1025], b[4096];
	int in[2], out[2], errs[2];
	for (int i = 0; i < 3; i++) /* so that 0 to 2 are not a pipe's, below */
		if (fcntl(i, F_GETFD) < 0 && open("/dev/null", O_RDWR) < 0)
			return 1;
	const struct sigaction sa = {.sa_handler = on_stop};
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGQUIT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	asking = 1;
	signal(SIGTSTP, SIG_IGN); /* from elsewhere: the same */
	size_t n = prompt != NULL ? line_of(prompt, line, sizeof line - 1) : 0;
	signal(SIGTSTP, SIG_DFL);
	asking = 0;
	if (pipe2(in, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0 || pipe2(errs, O_CLOEXEC) != 0) {
		fprintf(stderr, "uplink-files: pipe: %s\n", safefile_errstr(errno));
		return 1;
	}
	pid_t pid = fork();
	if (pid < 0) {
		fprintf(stderr, "uplink-files: fork: %s\n", safefile_errstr(errno));
		return 4;
	}
	if (pid == 0) {
		static const int sigs[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGPIPE};
		for (int i = 0; i < 5; i++)
			signal(sigs[i], SIG_DFL);
		explicit_bzero(line, sizeof line);
		if (dup2(in[0], 0) >= 0 && dup2(out[1], 1) >= 0 && dup2(errs[1], 2) >= 0 && turn_into(lim) == 0 &&
		    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) == 0)
			execv(argv[0], argv);
		fprintf(stderr, "uplink-files: %s: %s\n", argv[0], safefile_errstr(errno));
		_exit(1);
	}
	close(in[0]);
	close(out[1]);
	close(errs[1]);
	/* (the line is shorter than a pipe's room: this does not wait) */
	bool fed = write(in[1], line, n) == (ssize_t)n;
	explicit_bzero(line, sizeof line);
	close(in[1]);
	struct shown s[2] = {{.from = out[0], .to = 1}, {.from = errs[0], .to = 2}};
	int st = 0;
	bool ended = false;
	int64_t ended_at = 0;
	while (stopped == 0) {
		struct pollfd p[2] = {{s[0].from, POLLIN, 0}, {s[1].from, POLLIN, 0}};
		/* once it has ended, what is there is read, and no more waited for: another process of
		 * the account may hold the pipes */
		int k = poll(p, 2, ended ? 0 : 100);
		if (ended && k <= 0)
			break;
		int got = 0;
		for (int i = 0; i < 2 && k > 0; i++) {
			if (p[i].revents == 0)
				continue;
			ssize_t r = read(s[i].from, b, sizeof b);
			if (r > 0) {
				show(&s[i], b, (size_t)r);
				got++;
			} else if (r == 0) {
				close(s[i].from);
				s[i].from = -1;
			}
		}
		if (ended && (got == 0 || upfiles_now() > ended_at))
			break;
		if (!ended && waitpid(pid, &st, WNOHANG) == pid) {
			ended = true;
			ended_at = upfiles_now() + 2000;
		}
		if (!ended && s[0].from < 0 && s[1].from < 0)
			poll(NULL, 0, 20);
	}
	if (!ended) {
		kill(pid, SIGKILL);
		waitpid(pid, &st, 0);
		return 128 + stopped;
	}
	if (WIFSIGNALED(st)) {
		fprintf(stderr, "uplink-files: %s was ended by signal %d\n", argv[0], WTERMSIG(st));
		return 1;
	}
	return !fed && WEXITSTATUS(st) == 0 ? 1 : WEXITSTATUS(st);
}

static int usage(void)
{
	fputs("usage: uplink-files [-user NAME] [-service NAME] [-limit SECONDS] [-most KIB] [-prompt TEXT] end all|leave|others|runner | look DIR | tidy DIR | empty DIR | put DIR NAME | copy FROM DIR | give DIR | take DIR | serve DATA PROCS | run|ask DATA PROCS PROGRAM [ARGUMENT...]\n", stderr);
	return 2;
}

int main(int argc, char **argv)
{
	static const struct {
		const char *name;
		int words;
	} cmds[] = {{"end", 1}, {"look", 1}, {"tidy", 1}, {"empty", 1}, {"put", 2}, {"copy", 2}, {"give", 1}, {"take", 1}, {"serve", 2}, {"run", 3}, {"ask", 3}};
	const char *user = "uplink", *serv = "consoled", *prompt = NULL;
	int i = 1, limit = 10, most = UPFILES_MOST >> 10, data = 0, procs = 0;
	for (; i + 1 < argc && argv[i][0] == '-'; i += 2) {
		if (strcmp(argv[i], "-user") == 0)
			user = argv[i + 1];
		else if (strcmp(argv[i], "-service") == 0)
			serv = argv[i + 1];
		else if (strcmp(argv[i], "-prompt") == 0)
			prompt = argv[i + 1];
		else if (strcmp(argv[i], "-most") == 0) {
			if (go_atoi(argv[i + 1], &most) != 0 || most < 1 || most > 16384)
				return usage();
		} else if (strcmp(argv[i], "-limit") != 0 || go_atoi(argv[i + 1], &limit) != 0 || limit < 1 || limit > 600)
			return usage();
	}
	size_t k = 0;
	while (i < argc && k < sizeof cmds / sizeof cmds[0] && strcmp(argv[i], cmds[k].name) != 0)
		k++;
	if (i >= argc || k == sizeof cmds / sizeof cmds[0] || argc - i < 1 + cmds[k].words)
		return usage();
	upfiles_most = (size_t)most << 10;
	bool asks = strcmp(argv[i], "ask") == 0, run = asks || strcmp(argv[i], "run") == 0, serve = run || strcmp(argv[i], "serve") == 0;
	if (!run && argc - i != 1 + cmds[k].words)
		return usage();
	if (serve && (go_atoi(argv[i + 1], &data) != 0 || go_atoi(argv[i + 2], &procs) != 0 || data < 1 || data > 1024 || procs < 1 || procs > 1024))
		return usage();
	/* "end" stops every process of the account it becomes: never one that a person works as */
	const struct passwd *p = getpwnam(serv);
	service = p != NULL ? p->pw_uid : 0;
	p = getpwnam(user);
	/* the service has give and take run by its runner, which has the account already */
	if (p != NULL && p->pw_uid != 0 && geteuid() == p->pw_uid && getuid() == p->pw_uid &&
	    (strcmp(argv[i], "give") == 0 || strcmp(argv[i], "take") == 0)) {
		char err[1400] = "";
		if (work(argv + i, 0, err, sizeof err) == 0)
			return 0;
		fprintf(stderr, "uplink-files: %s\n", err);
		return 1;
	}
	if (geteuid() != 0 || p == NULL || service == 0 || p->pw_uid == 0 || p->pw_gid == 0 || p->pw_uid == service || p->pw_uid >= 1000) {
		fprintf(stderr, "uplink-files: %s\n", geteuid() != 0 ? "root only" : "-user and -service must be two accounts of the system's own");
		return 1;
	}
	uid = p->pw_uid;
	gid = p->pw_gid;
	if (serve) {
		umask(077);
		const struct modest_limits lim = {(unsigned long)data << 20, upfiles_most, (unsigned long)procs, MODEST_FILES};
		if (!run)
			uprun_keep(3, &(struct uprun_as){uid, gid, &lim});
		if (asks)
			return ask(&lim, prompt, argv + i + 3);
		int null = -1;
		for (int k = 0; k < 3; k++)
			if (isatty(k) && ((null < 0 && (null = open("/dev/null", O_RDWR | O_CLOEXEC)) < 0) || dup2(null, k) < 0))
				return 1;
		if (turn_into(&lim) == 0)
			execv(argv[i + 3], argv + i + 3);
		fprintf(stderr, "uplink-files: %s as %s: %s\n", argv[i + 3], user, safefile_errstr(errno));
		return 1;
	}
	int64_t until = upfiles_now() + (int64_t)limit * 1000;
	/* its input cannot be read twice, nor what it has written be taken back */
	bool once = strcmp(argv[i], "put") == 0 || strcmp(argv[i], "take") == 0 || strcmp(argv[i], "give") == 0;
	pid_t pid;
	do {
		pid = fork();
		if (pid < 0) { /* no memory just now: that may pass */
			int e = errno;
			if (upfiles_now() < until) {
				poll(NULL, 0, 100);
				continue;
			}
			fprintf(stderr, "uplink-files: fork: %s\n", safefile_errstr(e));
			return 4;
		}
		if (pid == 0) {
			char err[1400] = "";
			if (become(strcmp(argv[i], "end") == 0 && strcmp(argv[i + 1], "runner") != 0) != 0) {
				fprintf(stderr, "uplink-files: becoming %s: %s\n", user, safefile_errstr(errno));
				_exit(1);
			}
			if (work(argv + i, until, err, sizeof err) == 0)
				_exit(0);
			fprintf(stderr, "uplink-files: %s\n", err);
			_exit(1);
		}
		int st = 0;
		pid_t got;
		while ((got = waitpid(pid, &st, WNOHANG | WUNTRACED)) == 0 || (got == pid && WIFSTOPPED(st)) || (got < 0 && errno == EINTR)) {
			if (got == pid)
				kill(pid, SIGCONT);
			if (upfiles_now() >= until + 1000)
				kill(pid, SIGKILL);
			poll(NULL, 0, 5);
		}
		if (got == pid && WIFEXITED(st)) {
			if (WEXITSTATUS(st) != 0 && strcmp(argv[i], "end") == 0)
				wake();
			return WEXITSTATUS(st);
		}
	} while ((!once || pid < 0) && upfiles_now() < until);
	if (strcmp(argv[i], "end") == 0)
		wake();
	fprintf(stderr, "uplink-files: %s: the process that did it was killed each time\n", argv[i]);
	return 3;
}
