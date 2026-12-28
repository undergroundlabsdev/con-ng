/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * service: con-consoled as the service (no command), run in a child process with stderr to
 * a file; the ports are pseudo-terminals (DIR/ttyN links to their slaves), the test plays
 * the devices on the masters. tests/opengear/test_e2e.sh runs the image's program as root
 * under qemu-user (other uids, -user, the sessions); these are what a test that is not root
 * can see.
 *
 *   start_and_term   the default administrator root/default, the notice, the sockets' modes,
 *                    the activity line, the log's lines; a port-log line still in progress is
 *                    ended at SIGTERM, which ends the service with 0 and removes the sockets
 *   alerts           each alert is in the service's log; the activity log has the first of
 *                    a port's, and at SIGTERM the number of the others
 *   log_off          a port whose settings say log_off is not logged
 *   sigint           SIGINT ends it too, even one ignored when it was started, sent as soon
 *                    as the start line is there
 *   attach_refused   the test's uid is no user: "ERR not allowed" (the attach socket is the
 *                    service's)
 *   no_ports         none at the pattern: "no serial ports (none at DEV)"; no log storage
 *   start_errors     what keeps it from starting, with its text (exit 1)
 *   folder_not_locked  a state folder that cannot be held against con-users: the service runs,
 *                    and its log says so once; nothing is said of one that can
 *   user_self        -user naming the account it runs as already: nothing to give up
 *   web              -web-socket: the web UI answers there (0666), the routes wired to the
 *                    store, the activity log, the password checks and the sessions; the
 *                    log's line names it; SIGTERM removes it
 *   web_errors       no templates in -web-files, a socket path that is a plain file: exit 1
 */
#include "t.h"
#define TFIX_DIR "service" /* none: the tests make their own files */
#include "tfix.h"

#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>

#include "consoled.h"
#include "gojson.h"
#include "service.h"
#include "syslabel.h"
#include "tusb.h"
#include "unitid.h"
#include "users.h"

/* snprintf whose output must fit (the test's paths are short). */
#define SNP(buf, ...)                                                          \
	do {                                                                   \
		if (snprintf((buf), sizeof(buf), __VA_ARGS__) >= (int)sizeof(buf)) \
			abort();                                               \
	} while (0)

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sleep_ms(long ms)
{
	struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
	nanosleep(&ts, NULL);
}

/* A pty pair: the master's descriptor, the slave's name in slave. */
static int open_pty(char *slave, size_t len)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0 || ptsname_r(m, slave, len) != 0)
		return -1;
	return m;
}

#define WAIT_MS 20000

struct svc {
	char dir[1024], state[1100], logs[1100], errpath[1100], pattern[1100];
	char slave[SERVICE_MAX_PORTS][256];
	int master[SERVICE_MAX_PORTS];
	int nports;
	pid_t pid;
};

/* A test's surroundings: nports ptys as DIR/tty1.. (the pattern DIR/tty%d, -first 1), the
 * state (0700) and the log storage. */
static void svc_setup(struct svc *s, int nports)
{
	memset(s, 0, sizeof *s);
	const char *d = t_tmpdir();
	REQUIRE(d != NULL);
	SNP(s->dir, "%s", d);
	SNP(s->state, "%s/state", d);
	SNP(s->logs, "%s/logs", d);
	SNP(s->errpath, "%s/stderr", d);
	SNP(s->pattern, "%s/tty%%d", d);
	REQUIRE(mkdir(s->state, 0700) == 0);
	REQUIRE(mkdir(s->logs, 0750) == 0);
	s->nports = nports;
	for (int i = 0; i < nports; i++) {
		char link[1200];
		s->master[i] = open_pty(s->slave[i], sizeof s->slave[i]);
		REQUIRE(s->master[i] >= 0);
		SNP(link, "%s/tty%d", d, i + 1);
		REQUIRE(symlink(s->slave[i], link) == 0);
	}
}

/* The service running, killed when the test ends however it ends (a failed REQUIRE
 * returns early). */
static pid_t live_pid;

static void kill_live(void)
{
	if (live_pid > 0)
		kill(live_pid, SIGKILL);
}

/* In the service's child: only 0, 1 and 2 stay open (the harness's pipe would keep it
 * waiting), and the child dies with the test. */
static void child_setup(void)
{
	for (int fd = 3; fd < 1024; fd++)
		close(fd);
	prctl(PR_SET_PDEATHSIG, SIGKILL);
}

/* Start the service with the arguments after "-state STATE -ports PATTERN -first 1"
 * (NULL-terminated). */
static int full_log = -1; /* the services' stderr: a pipe that takes nothing */

static void svc_start(struct svc *s, ...)
{
	char *argv[32];
	int n = 0;
	argv[n++] = "con-consoled";
	argv[n++] = "-state";
	argv[n++] = s->state;
	argv[n++] = "-ports";
	argv[n++] = s->pattern;
	argv[n++] = "-first";
	argv[n++] = "1";
	va_list ap;
	va_start(ap, s);
	for (char *a; (a = va_arg(ap, char *)) != NULL && n < 31;)
		argv[n++] = a;
	va_end(ap);
	argv[n] = NULL;
	fflush(NULL);
	atexit(kill_live);
	(void)!truncate(s->errpath, 0); /* here: or what a former run said is taken for this one's */
	s->pid = fork();
	REQUIRE(s->pid >= 0);
	live_pid = s->pid;
	if (s->pid == 0) {
		int e = open(s->errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		int i = open("/dev/null", O_RDONLY);
		if (e < 0 || i < 0)
			_exit(99);
		dup2(i, 0);
		dup2(e, 1);
		dup2(full_log >= 0 ? full_log : e, 2);
		child_setup();
		umask(022);
		_exit(con_consoled_main(n, argv));
	}
}

/* Whether the file holds text, waiting up to ms. */
static bool wait_text(const char *path, const char *text, long ms)
{
	int64_t end = now_ms() + ms;
	do {
		size_t n;
		char *b = slurp(path, &n);
		bool hit = b != NULL && memmem(b, n, text, strlen(text)) != NULL;
		free(b);
		if (hit)
			return true;
		sleep_ms(20);
	} while (now_ms() < end);
	return false;
}

/* Whether the service has the slave open, waiting up to ms (it opens the ports in its
 * loop's first round; what the device sends before that is flushed at the open). */
static bool wait_open(const struct svc *s, int port, long ms)
{
	int64_t end = now_ms() + ms;
	char fddir[64];
	SNP(fddir, "/proc/%d/fd", (int)s->pid);
	do {
		DIR *d = opendir(fddir);
		if (d != NULL) {
			struct dirent *e;
			while ((e = readdir(d)) != NULL) {
				char p[600], to[300];
				SNP(p, "%s/%s", fddir, e->d_name);
				ssize_t n = readlink(p, to, sizeof to - 1);
				if (n > 0) {
					to[n] = '\0';
					if (strcmp(to, s->slave[port - 1]) == 0) {
						closedir(d);
						/* Opening throws away what waits on the line, a moment after the file is
						 * there: what is typed before that is lost, on a slow machine. */
						sleep_ms(getenv("T_QEMU_USER") != NULL ? 1500 : 100);
						return true;
					}
				}
			}
			closedir(d);
		}
		sleep_ms(20);
	} while (now_ms() < end);
	return false;
}

/* The exit status of the service, waiting up to ms; -1 if it has not ended (it is killed). */
static int svc_wait(struct svc *s, long ms)
{
	int64_t end = now_ms() + ms;
	int st;
	do {
		pid_t r = waitpid(s->pid, &st, WNOHANG);
		if (r == s->pid) {
			live_pid = 0;
			return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
		}
		sleep_ms(20);
	} while (now_ms() < end);
	kill(s->pid, SIGKILL);
	waitpid(s->pid, &st, 0);
	live_pid = 0;
	return -1;
}

/* The path of port's day file (the only one), or "" if there is none. */
static void day_file(const struct svc *s, int port, char *out, size_t len)
{
	char dir[1200];
	SNP(dir, "%s/port-%02d", s->logs, port);
	out[0] = '\0';
	DIR *d = opendir(dir);
	if (d == NULL)
		return;
	struct dirent *e;
	while ((e = readdir(d)) != NULL)
		if (strstr(e->d_name, ".log") != NULL)
			if (snprintf(out, len, "%s/%s", dir, e->d_name) >= (int)len)
				out[0] = '\0';
	closedir(d);
}

static bool wait_log(const struct svc *s, int port, const char *text, long ms)
{
	int64_t end = now_ms() + ms;
	do {
		char f[1400];
		day_file(s, port, f, sizeof f);
		if (f[0] != '\0' && wait_text(f, text, 0))
			return true;
		sleep_ms(20);
	} while (now_ms() < end);
	return false;
}

/* Whether the service started (its activity line holds text); if not, what it said. */
static bool started(const struct svc *s, const char *text)
{
	if (wait_text(path_in(s->state, "audit.log"), text, WAIT_MS))
		return true;
	size_t n;
	char *b = slurp(s->errpath, &n);
	fprintf(stderr, "  the service did not start; it said: %s\n", b ? b : "(nothing)");
	free(b);
	return false;
}

static mode_t mode_of(const char *path)
{
	struct stat st;
	if (lstat(path, &st) != 0)
		return (mode_t)-1;
	return st.st_mode & 07777;
}


TEST(folder_not_locked)
{
	struct svc s;
	svc_setup(&s, 1);
	char err[512];
	struct store st;
	struct store_opts so = {.root_is_user = true};
	REQUIRE(store_open(&st, path_in(s.state, "users.json"), &so, err, sizeof err) == 0);
	REQUIRE(store_make_default(&st, err, sizeof err) == 1);
	store_close(&st);
	if (geteuid() == 0)
		return; /* root opens any folder */
	/* files in it can be used, the folder itself not opened */
	REQUIRE(chmod(s.state, 0300) == 0);
	svc_start(&s, NULL);
	bool up = started(&s, " the service started: ");
	size_t n;
	char *log = slurp(s.errpath, &n);
	chmod(s.state, 0700);
	char want[1300];
	SNP(want, "the settings folder cannot be locked (open %s: permission denied): a change made with "
		  "con-users during a save can be lost\n", s.state);
	CHECK(up && log != NULL && strstr(log, want) != NULL);
	free(log);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

TEST(start_and_term)
{
	struct svc s;
	svc_setup(&s, 2);
	svc_start(&s, "-logs", s.logs, NULL);
	char start[1300];
	SNP(start, " - - the service started: 2 ports on %s\n", s.pattern);
	REQUIRE(started(&s, start));
	CHECK(wait_open(&s, 1, WAIT_MS));
	CHECK(wait_open(&s, 2, WAIT_MS));
	char unit[UNITID_LEN]; /* for its backups */
	CHECK(unitid_read(s.state, unit));

	/* the default administrator, the Opengear's (root-as-user is the default) */
	struct store st;
	char err[512];
	struct store_opts so = {.root_is_user = true};
	REQUIRE(store_open(&st, path_in(s.state, "users.json"), &so, err, sizeof err) == 0);
	const struct user *root = store_lookup(&st, "root");
	CHECK(root != NULL && root->uid == 0 && root->role == ROLE_ADMIN && root->must_change);
	CHECK(store_check(&st, "root", "default") == 1);
	store_close(&st);
	CHECK(mode_of(path_in(s.state, "notice.txt")) == 0600);
	CHECK_INT(mode_of(path_in(s.state, "attach.sock")), 0660);
	CHECK_INT(mode_of(path_in(s.state, "pam.sock")), 0600);

	/* the log: Go's prefix and stamp, the lines in order */
	size_t n;
	char *log = slurp(s.errpath, &n);
	REQUIRE(log != NULL);
	char want[2600];
	SNP(want,
		 "no users: made the default administrator root/default, whose password must be changed at the first login\n"
		 "port logs in %s, at most 512 MB\n"
		 "attach socket %s/attach.sock, PAM socket %s/pam.sock, 2 ports on %s\n",
		 s.logs, s.state, s.state, s.pattern);
	/* each line is "con-consoled: YYYY/MM/DD HH:MM:SS TEXT" */
	struct buf texts = {0};
	int lines = 0;
	for (char *p = log; p < log + n;) {
		char *e = memchr(p, '\n', (size_t)(log + n - p));
		if (e == NULL)
			break;
		CHECK(e - p > 34 && memcmp(p, "con-consoled: ", 14) == 0 && p[18] == '/' && p[21] == '/' &&
		      p[24] == ' ' && p[27] == ':' && p[30] == ':' && p[33] == ' ');
		if (e - p > 34)
			buf_add(&texts, p + 34, (size_t)(e + 1 - (p + 34)));
		lines++;
		p = e + 1;
	}
	CHECK_STR(buf_str(&texts), want);
	CHECK_INT(lines, 3);
	buf_free(&texts);
	free(log);

	/* a line still in progress at the end */
	CHECK(write(s.master[0], "first line\r\n", 12) == 12);
	CHECK(write(s.master[1], "pending", 7) == 7);
	CHECK(wait_log(&s, 1, "first line\n", WAIT_MS));
	CHECK(wait_log(&s, 2, "pending", WAIT_MS));
	char f2[1400];
	day_file(&s, 2, f2, sizeof f2);
	char *b = slurp(f2, &n);
	CHECK(b != NULL && n >= 7 && memcmp(b + n - 7, "pending", 7) == 0);
	free(b);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	b = slurp(f2, &n);
	CHECK(b != NULL && n == 17 && b[2] == ':' && b[5] == ':' && memcmp(b + 8, " pending\n", 9) == 0);
	free(b);
	CHECK(mode_of(path_in(s.state, "attach.sock")) == (mode_t)-1);
	CHECK(mode_of(path_in(s.state, "pam.sock")) == (mode_t)-1);
	/* the log has nothing more */
	log = slurp(s.errpath, &n);
	CHECK(log != NULL && memmem(log, n, "pending", 7) == NULL);
	int nl = 0;
	for (size_t i = 0; log != NULL && i < n; i++)
		nl += log[i] == '\n';
	CHECK_INT(nl, 3);
	free(log);
}

TEST(alerts)
{
	struct svc s;
	svc_setup(&s, 1);
	static const char ports[] =
		"{\"ports\": [{\"n\": 1, \"name\": \"core\", \"alerts\": [\"e1\", \"e2\", \"e3\", \"e4\", \"e5\"],"
		" \"line\": {\"baud\": 9600, \"data_bits\": 8, \"parity\": \"N\", \"stop_bits\": 1}}]}\n";
	put(path_in(s.state, "ports.json"), ports, strlen(ports), 0600);
	svc_start(&s, NULL);
	REQUIRE(started(&s, "the service started: 1 ports"));
	REQUIRE(wait_open(&s, 1, WAIT_MS));
	CHECK(write(s.master[0], "e1\r\ne2\r\ne3\r\ne4\r\ne5\r\n", 20) == 20);
	CHECK(wait_text(s.errpath, "ALERT port 1 (core): the device sent: e5\n", WAIT_MS));
	CHECK(wait_text(s.errpath, "ALERT port 1 (core): the device sent: e1\n", 0));
	const char *log = path_in(s.state, "audit.log");
	CHECK(wait_text(log, " - - ALERT port 1 (core): [more from this port within the hour: only counted] the device sent: e3\n", WAIT_MS));
	CHECK(!wait_text(log, "sent: e4", 0));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	CHECK(wait_text(log, " - - ALERT not recorded one by one in the last 1 min: 2 from port 1\n", 0));
	CHECK(!wait_text(log, "sent: e4", 0) && !wait_text(log, "sent: e5", 0));
}

TEST(log_off)
{
	struct svc s;
	svc_setup(&s, 2);
	static const char ports[] =
		"{\"ports\": [{\"n\": 1, \"line\": {\"baud\": 9600, \"data_bits\": 8, \"parity\": \"N\", \"stop_bits\": 1}},\n"
		"{\"n\": 2, \"log_off\": true, \"line\": {\"baud\": 9600, \"data_bits\": 8, \"parity\": \"N\", \"stop_bits\": 1}}]}\n";
	put(path_in(s.state, "ports.json"), ports, strlen(ports), 0600);
	svc_start(&s, "-logs", s.logs, "-logs-max", "7", NULL);
	REQUIRE(started(&s, "the service started: 2 ports"));
	REQUIRE(wait_open(&s, 1, WAIT_MS) && wait_open(&s, 2, WAIT_MS));
	CHECK(write(s.master[1], "port two\r\n", 10) == 10);
	CHECK(write(s.master[0], "port one\r\n", 10) == 10);
	CHECK(wait_log(&s, 1, "port one\n", WAIT_MS));
	sleep_ms(300);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	char f2[1400];
	day_file(&s, 2, f2, sizeof f2);
	CHECK_STR(f2, "");
	CHECK(wait_text(s.errpath, "port logs in ", 0) && wait_text(s.errpath, ", at most 7 MB\n", 0));
}

/* The service says that it has ended (-ended) only once all is written; never when killed or failed. */
TEST(says_it_has_ended)
{
	struct svc s;
	svc_setup(&s, 1);
	char file[1200];
	SNP(file, "%s/ended", s.dir);
	put(file, "", 0, 0600); /* an earlier service's */
	/* so is the folder of a restore it was cut off in */
	char stale[1300], key[1400];
	SNP(stale, "%s/.restore-abcdef", s.state);
	SNP(key, "%s/tls.key", stale);
	REQUIRE(mkdir(stale, 0700) == 0);
	put(key, "secret", 6, 0600);
	svc_start(&s, "-ended", file, NULL);
	REQUIRE(started(&s, "the service started: 1 ports on "));
	CHECK(access(file, F_OK) != 0);
	CHECK(access(stale, F_OK) != 0);
	pid_t first = s.pid;
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	size_t n;
	char want[32], *got = slurp(file, &n);
	snprintf(want, sizeof want, "%d\n", (int)first); /* who has ended */
	CHECK(got != NULL && strcmp(got, want) == 0);
	free(got);
	svc_start(&s, "-ended", file, NULL);
	CHECK(wait_open(&s, 1, WAIT_MS));
	kill(s.pid, SIGKILL);
	svc_wait(&s, WAIT_MS);
	CHECK(access(file, F_OK) != 0);
}

/* What a port sent last and its log could not take is said with it. */
TEST(says_what_the_logs_miss)
{
	struct svc s;
	svc_setup(&s, 1);
	char file[1200];
	SNP(file, "%s/ended", s.dir);
	put(path_in(s.logs, "port-01"), "", 0, 0600); /* no folder can be made there */
	CHECK_INT(mkdir(path_in(s.state, "audit.log"), 0700), 0); /* nor a file here */
	svc_start(&s, "-ended", file, "-logs", s.logs, NULL);
	REQUIRE(wait_open(&s, 1, WAIT_MS));
	CHECK(write(s.master[0], "last words\r\n", 12) == 12);
	sleep_ms(300);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	size_t n;
	char want[300], *got = slurp(file, &n);
	snprintf(want, sizeof want, "%d\nthe last lines of the activity record could not be written, nor those of these port logs, as the log storage reported an error: 1\n", (int)s.pid);
	CHECK(got != NULL && strcmp(got, want) == 0);
	free(got);
}

/* The log takes nothing (syslogd hangs, and so does the logger behind stderr): the service
 * starts, serves its ports and ends all the same. */
TEST(the_log_takes_nothing)
{
	int p[2];
	REQUIRE(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0);
	while (write(p[1], "x", 1) == 1)
		;
	fcntl(p[1], F_SETFL, 0);
	struct svc s;
	svc_setup(&s, 1);
	full_log = p[1];
	svc_start(&s, "-logs", s.logs, NULL);
	full_log = -1;
	CHECK(wait_open(&s, 1, WAIT_MS));
	CHECK(write(s.master[0], "a line\r\n", 8) == 8);
	CHECK(wait_log(&s, 1, "a line\n", WAIT_MS));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	close(p[0]);
	close(p[1]);
}

TEST(sigint)
{
	struct svc s;
	svc_setup(&s, 1);
	/* Started with SIGINT ignored (from a background shell, as make runs the tests on the
	 * build VM): the service catches it all the same, from before its start line. */
	signal(SIGINT, SIG_IGN);
	svc_start(&s, NULL);
	REQUIRE(started(&s, "the service started: 1 ports on "));
	kill(s.pid, SIGINT);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	/* without -logs nothing is said of them */
	CHECK(!wait_text(s.errpath, "port logs", 0) && !wait_text(s.errpath, "log storage", 0));
}

TEST(attach_refused)
{
	struct svc s;
	svc_setup(&s, 1);
	char sock[1200];
	SNP(sock, "%s/a.sock", s.dir);
	svc_start(&s, "-attach-socket", sock, NULL);
	REQUIRE(started(&s, "the service started: 1 ports on "));
	CHECK_INT(mode_of(sock), 0660);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	SNP(a.sun_path, "%s", sock);
	REQUIRE(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
	CHECK(write(fd, "ATTACH 1\n", 9) == 9);
	char got[64] = "";
	size_t have = 0;
	int64_t end = now_ms() + WAIT_MS;
	while (have < sizeof got - 1 && now_ms() < end) {
		struct pollfd p = {fd, POLLIN, 0};
		if (poll(&p, 1, 100) <= 0)
			continue;
		ssize_t r = read(fd, got + have, sizeof got - 1 - have);
		if (r <= 0)
			break;
		have += (size_t)r;
	}
	got[have] = '\0';
	if (getuid() == 0) /* a user of the Opengear's, as on the unit */
		CHECK(strncmp(got, "OK ", 3) == 0);
	else
		CHECK_STR(got, "ERR not allowed\n");
	close(fd);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	CHECK(mode_of(sock) == (mode_t)-1);
}

TEST(no_ports)
{
	struct svc s;
	svc_setup(&s, 0);
	char nowhere[1200];
	SNP(nowhere, "%s/nowhere", s.dir);
	svc_start(&s, "-logs", nowhere, NULL);
	char want[1300];
	SNP(want, " - - the service started: no serial ports (none at %s/tty1)\n", s.dir);
	CHECK(wait_text(path_in(s.state, "audit.log"), want, WAIT_MS));
	SNP(want, "no log storage at %s: the ports are not logged\n", nowhere);
	CHECK(wait_text(s.errpath, want, WAIT_MS));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

/* Whether a line of text starts with prefix. */
static bool has_line(const char *text, const char *prefix)
{
	for (const char *p = text; p != NULL; p = strchr(p, '\n'), p = p ? p + 1 : NULL)
		if (strncmp(p, prefix, strlen(prefix)) == 0)
			return true;
	return false;
}

/* Run the service with these arguments (NULL-terminated) and expect exit 1 with text. */
static void refused(struct svc *s, const char *text, ...)
{
	char *argv[32];
	int n = 0;
	argv[n++] = "con-consoled";
	va_list ap;
	va_start(ap, text);
	for (char *a; (a = va_arg(ap, char *)) != NULL && n < 31;)
		argv[n++] = a;
	va_end(ap);
	argv[n] = NULL;
	fflush(NULL);
	atexit(kill_live);
	s->pid = fork();
	REQUIRE(s->pid >= 0);
	live_pid = s->pid;
	if (s->pid == 0) {
		int e = open(s->errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (e < 0)
			_exit(99);
		dup2(e, 2);
		child_setup();
		_exit(con_consoled_main(n, argv));
	}
	CHECK_INT(svc_wait(s, WAIT_MS), 1);
	if (text != NULL) {
		size_t len;
		char *got = slurp(s->errpath, &len);
		CHECK_STR(got ? got : "", text);
		free(got);
	}
}

TEST(start_errors)
{
	struct svc s;
	svc_setup(&s, 1);
	char want[2600], bad[1200];
	refused(&s, "con-consoled: say which ports: -ports PATTERN (the serial ports)\n", "-state", s.state, NULL);
	refused(&s, "con-consoled: -ports \"/dev/tty%d%d\": the pattern needs one %d for the port number\n",
		"-state", s.state, "-ports", "/dev/tty%d%d", NULL);
	refused(&s, "con-consoled: -ports \"/dev/ttyS\": the pattern needs one %d for the port number\n",
		"-state", s.state, "-ports", "/dev/ttyS", NULL);
	refused(&s, "con-consoled: -user no-such-account-x: user: unknown user no-such-account-x\n",
		"-state", s.state, "-ports", s.pattern, "-user", "no-such-account-x", NULL);
	SNP(bad, "%s/open", s.dir);
	REQUIRE(mkdir(bad, 0700) == 0 && chmod(bad, 0755) == 0);
	SNP(want,
		 "con-consoled: %s has mode 0755: it holds the TLS key and the users, and must be 0700\n", bad);
	refused(&s, want, "-state", bad, "-ports", s.pattern, NULL);
	/* the port settings cannot be read */
	put(path_in(s.state, "ports.json"), "{", 1, 0600);
	refused(&s, NULL, "-state", s.state, "-ports", s.pattern, NULL);
	size_t len;
	char *got = slurp(s.errpath, &len);
	CHECK(has_line(got, "con-consoled: the port settings: "));
	free(got);
	unlink(path_in(s.state, "ports.json"));
	/* the attach socket's path is a plain file */
	SNP(bad, "%s/plain", s.dir);
	put(bad, "x", 1, 0600);
	refused(&s, NULL, "-state", s.state, "-ports", s.pattern, "-attach-socket", bad, NULL);
	got = slurp(s.errpath, &len);
	CHECK(has_line(got, "con-consoled: the attach socket: "));
	free(got);
	/* nothing was left listening, and the start line was written once only */
	CHECK(mode_of(path_in(s.state, "pam.sock")) == (mode_t)-1);
}

/* The web files as the image installs them (-web-files: its templates/ folder): the
 * repository's console/internal/web, from console-c (where the tests run). */
static const char *web_files(void)
{
	const char *d = getenv("T_WEB_FILES");
	return d != NULL && *d != '\0' ? d : "../console/internal/web";
}

/* One request on the web socket at sock (lighttpd's way: one request, Connection: close);
 * the whole answer, head and body, into out ("" if there is none within WAIT_MS). */
static void ask(const char *sock, const char *req, char *out, size_t len)
{
	out[0] = '\0';
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	SNP(a.sun_path, "%s", sock);
	if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
	    write(fd, req, strlen(req)) != (ssize_t)strlen(req)) {
		if (fd >= 0)
			close(fd);
		return;
	}
	size_t have = 0;
	int64_t end = now_ms() + WAIT_MS;
	while (have < len - 1 && now_ms() < end) {
		struct pollfd p = {fd, POLLIN, 0};
		if (poll(&p, 1, 100) <= 0)
			continue;
		ssize_t r = read(fd, out + have, len - 1 - have);
		if (r <= 0)
			break;
		have += (size_t)r;
	}
	out[have] = '\0';
	close(fd);
}

/* The value of the first header line name (with its ": ") of an answer, into out. */
static void header_of(const char *answer, const char *name, char *out, size_t len)
{
	out[0] = '\0';
	const char *p = strstr(answer, name);
	if (p == NULL)
		return;
	p += strlen(name);
	size_t n = strcspn(p, "\r\n");
	if (n < len) {
		memcpy(out, p, n);
		out[n] = '\0';
	}
}

/* -web-socket: the web UI on the event loop, as lighttpd reaches it (0666 in a folder only
 * lighttpd and the service may enter); the routes, the store, the activity log, the password
 * checks and the sessions wired; the log's line names the socket; SIGTERM removes it. */
TEST(web)
{
	struct svc s;
	svc_setup(&s, 2);
	char sock[1200], want[2600], got[16384], v[256];
	SNP(sock, "%s/web.sock", s.dir);
	svc_start(&s, "-web-socket", sock, "-web-files", web_files(), "-logs", s.logs, NULL);
	REQUIRE(started(&s, "the service started: 2 ports on "));
	SNP(want, "attach socket %s/attach.sock, PAM socket %s/pam.sock, web socket %s, 2 ports on %s\n",
	    s.state, s.state, sock, s.pattern);
	REQUIRE(wait_text(s.errpath, want, WAIT_MS));
	CHECK_INT(mode_of(sock), 0666);

	ask(sock, "GET /login HTTP/1.1\r\nHost: unit\r\nConnection: close\r\n\r\n", got, sizeof got);
	CHECK(strncmp(got, "HTTP/1.1 200 OK\r\n", 17) == 0);
	CHECK(strstr(got, "\r\nCache-Control: no-store\r\n") != NULL);
	CHECK(strstr(got, "<input name=\"password\" type=\"password\"") != NULL);
	ask(sock, "GET /api/ports HTTP/1.1\r\nHost: unit\r\nConnection: close\r\n\r\n", got, sizeof got);
	CHECK(strncmp(got, "HTTP/1.1 401 Unauthorized\r\n", 27) == 0);
	CHECK(strstr(got, "\r\n\r\nnot logged in\n") != NULL);

	/* root/default, the default administrator: logged in, sent to change the password; the
	 * client's address is X-Forwarded-For's last element */
	static const char login[] =
		"POST /login HTTP/1.1\r\nHost: unit\r\nOrigin: https://unit\r\n"
		"X-Forwarded-For: 192.0.2.1, 192.0.2.9\r\nContent-Type: application/x-www-form-urlencoded\r\n"
		"Content-Length: 30\r\nConnection: close\r\n\r\nname=root&password=default&x=1";
	ask(sock, login, got, sizeof got);
	CHECK(strncmp(got, "HTTP/1.1 200 OK\r\n", 17) == 0);
	CHECK(strstr(got, "\" data-next=\"/password\"></script>") != NULL);
	char key[128];
	header_of(got, "\r\nX-Con-Ng-Key: ", key, sizeof key);
	header_of(got, "\r\nSet-Cookie: __Host-con-ng=", v, sizeof v);
	CHECK(strlen(v) == 64 + strlen("; Path=/; HttpOnly; Secure; SameSite=Strict"));
	CHECK(wait_text(path_in(s.state, "audit.log"), " root 192.0.2.9 web login (the unit's own password)\n", WAIT_MS));
	char req[512];
	SNP(req, "GET /api/ports HTTP/1.1\r\nHost: unit\r\nCookie: __Host-con-ng=%.64s\r\nX-Con-Ng-Key: %s\r\nConnection: close\r\n\r\n", v, key);
	ask(sock, req, got, sizeof got);
	CHECK(strncmp(got, "HTTP/1.1 403 Forbidden\r\n", 24) == 0);
	CHECK(strstr(got, "\r\n\r\nthe password must be changed first\n") != NULL);

	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	CHECK(mode_of(sock) == (mode_t)-1);
}

/* What keeps the web side from starting, with its text (exit 1); without -web-socket there
 * is no web side at all (start_and_term's log line). */
TEST(web_errors)
{
	struct svc s;
	svc_setup(&s, 1);
	char sock[1200], bad[1200], want[2600];
	SNP(sock, "%s/web.sock", s.dir);
	/* no templates there */
	refused(&s, NULL, "-state", s.state, "-ports", s.pattern, "-web-socket", sock, "-web-files", s.dir, NULL);
	size_t len;
	char *got = slurp(s.errpath, &len);
	SNP(want, "con-consoled: the web UI: %s/templates/login.html: ", s.dir);
	CHECK(has_line(got, want));
	free(got);
	CHECK(mode_of(sock) == (mode_t)-1);
	/* the socket's path is a plain file */
	SNP(bad, "%s/plain", s.dir);
	put(bad, "x", 1, 0600);
	refused(&s, NULL, "-state", s.state, "-ports", s.pattern, "-web-socket", bad, "-web-files", web_files(), NULL);
	got = slurp(s.errpath, &len);
	CHECK(has_line(got, "con-consoled: the web socket: "));
	free(got);
}

TEST(user_self)
{
	struct passwd *pw = getpwuid(getuid());
	if (pw == NULL) {
		fprintf(stderr, "  (skipped: this uid has no account here)\n");
		return;
	}
	char name[64];
	SNP(name, "%s", pw->pw_name);
	struct svc s;
	svc_setup(&s, 1);
	svc_start(&s, "-user", name, NULL);
	REQUIRE(started(&s, "the service started: 1 ports on "));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

/* The USB consoles: what is plugged in and out is in the activity log; a file that cannot be used
 * stops nothing, and is said. */
TEST(usb_consoles)
{
	struct svc s;
	char root[1200], sys[1300], dev[1300];
	svc_setup(&s, 1);
	snprintf(root, sizeof root, "%s/usbroot", s.state);
	snprintf(sys, sizeof sys, "%s/sys", root);
	snprintf(dev, sizeof dev, "%s/dev", root);
	mkdir(root, 0755);
	mkdir(dev, 0755);
	tusb_tree(sys);
	svc_start(&s, "-usb-root", root, NULL);
	REQUIRE(started(&s, "the service started: 1 ports on "));
	usleep(2500000); /* its first look: what is there at the start is no event */
	tusb_plug(sys, "ttyUSB0", ftdi);
	CHECK(wait_text(path_in(s.state, "audit.log"), " - - new USB adapter: \"FTDI cable\" (0403:6001, ", WAIT_MS));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	/* a right of who is no user any more goes at the start, before anyone gets a uid */
	static const char gone[] = "{\"ports\":[{\"n\":201,\"what\":\"x\",\"id\":{\"vendor\":\"05a6\",\"product\":\"0009\",\"path\":\"1-7\",\"iface\":\"00\"},"
				   "\"by\":\"socket\",\"rights\":[{\"user\":\"admin\",\"uid\":2077,\"level\":\"use\"}],"
				   "\"line\":{\"baud\":9600,\"data_bits\":8,\"parity\":\"N\",\"stop_bits\":1}}]}";
	put(path_in(s.state, "usb-consoles.json"), gone, sizeof gone - 1, 0600);
	svc_start(&s, "-usb-root", root, NULL);
	CHECK(wait_open(&s, 1, WAIT_MS));
	char *text = slurp(path_in(s.state, "usb-consoles.json"), NULL);
	CHECK(text != NULL && strstr(text, "2077") == NULL && strstr(text, "1-7") != NULL);
	free(text);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	put(path_in(s.state, "usb-consoles.json"), "{", 1, 0600);
	svc_start(&s, "-usb-root", root, NULL);
	CHECK(wait_text(s.errpath, "ALERT: the USB consoles could not be loaded: ", WAIT_MS));
	CHECK(wait_text(path_in(s.state, "audit.log"), " - - ALERT: the USB consoles could not be loaded: ", WAIT_MS));
	CHECK(wait_open(&s, 1, WAIT_MS));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

/* The defined systems: counted in the log, each a port; files that cannot be used stop
 * nothing, and are said. */
TEST(defined_systems)
{
	static const char defs[] = "{\"systems\":[{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\",\"algorithms\":{}},"
				   "{\"n\":103,\"name\":\"c\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\",\"algorithms\":{}}]}";
	struct svc s;
	struct stat st;
	svc_setup(&s, 1);
	put(path_in(s.state, "systems.json"), defs, sizeof defs - 1, 0600);
	svc_start(&s, "-logs", s.logs, NULL);
	REQUIRE(started(&s, "the service started: 1 ports on "));
	CHECK(wait_text(s.errpath, "defined systems: 101, 103\n", WAIT_MS));
	CHECK(stat(path_in(s.state, "systems"), &st) == 0 && (st.st_mode & 07777) == 0700);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	put(path_in(s.state, "systems.json"), "{", 1, 0600);
	svc_start(&s, "-logs", s.logs, NULL);
	CHECK(wait_text(s.errpath, "/systems.json: unexpected end of JSON input\n", WAIT_MS));
	CHECK(wait_text(path_in(s.state, "audit.log"), " - - ALERT: the defined systems could not be loaded: ", WAIT_MS));
	CHECK(wait_open(&s, 1, WAIT_MS));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

/* The systems reached through a TCP port of the unit: a link's port that a serial port has (after a
 * restore, say) is another one; the file that has the two programs run is there while there is such a
 * system, and only with -proxy-dir. */
TEST(proxied_systems)
{
	static const char defs[] = "{\"systems\":[{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\",\"algorithms\":{}},"
				   "{\"n\":103,\"name\":\"c\",\"host\":\"h\",\"tcp_port\":80,\"username\":\"web-tcp(no-login)\",\"protocol\":\"web-tcp\","
				   "\"ssh_port\":3001,\"ssh_off\":true,\"algorithms\":{}}]}";
	struct svc s;
	char sock[1100], mark[1200], run[1200], attach[1200];
	svc_setup(&s, 1);
	SNP(sock, "%s/web.sock", s.dir);
	SNP(run, "%s/run", s.dir);
	SNP(attach, "%s/attach.sock", run);
	SNP(mark, "%s/proxied", run);
	mkdir(run, 0700);
	put(path_in(s.state, "systems.json"), defs, sizeof defs - 1, 0600);
	svc_start(&s, "-attach-socket", attach, "-web-socket", sock, "-web-files", web_files(), "-proxy-dir", run, NULL);
	CHECK(wait_text(s.errpath, "attach socket ", WAIT_MS));
	CHECK_INT(mode_of(mark), 0600);
	char *text = slurp(path_in(s.state, "systems.json"), NULL);
	const char *at = text != NULL ? strstr(text, "\"ssh_port\":") : NULL;
	int port = at != NULL ? atoi(at + 11) : 0;
	if (!CHECK(port >= 3300 && port <= 3999))
		fprintf(stderr, "  %s\n", text != NULL ? text : "");
	free(text);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	/* the last one is gone (taken away while the service was not there) */
	put(path_in(s.state, "systems.json"), "{\"systems\":[]}", 14, 0600);
	svc_start(&s, "-attach-socket", attach, "-web-socket", sock, "-web-files", web_files(), "-proxy-dir", run, NULL);
	CHECK(wait_text(s.errpath, "attach socket ", WAIT_MS));
	CHECK(mode_of(mark) == (mode_t)-1);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	put(path_in(s.state, "systems.json"), defs, sizeof defs - 1, 0600);
	svc_start(&s, "-attach-socket", attach, "-web-socket", sock, "-web-files", web_files(), NULL);
	CHECK(wait_text(s.errpath, "attach socket ", WAIT_MS));
	CHECK(mode_of(mark) == (mode_t)-1);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

/* A stand-in for con-proxyd and con-proxydial, on their sockets in dir: it agrees to all. Its process id. */
static pid_t programs(const char *dir)
{
	int l[2];
	for (int i = 0; i < 2; i++) {
		struct sockaddr_un a = {.sun_family = AF_UNIX};
		SNP(a.sun_path, "%s/%s", dir, i == 0 ? "front.sock" : "dev.sock");
		l[i] = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (l[i] < 0 || bind(l[i], (struct sockaddr *)&a, sizeof a) != 0 || listen(l[i], 8) != 0)
			abort();
	}
	fflush(NULL);
	pid_t pid = fork();
	if (pid < 0)
		abort();
	if (pid > 0) {
		close(l[0]);
		close(l[1]);
		return pid;
	}
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	alarm(120);
	struct pollfd p[16] = {{l[0], POLLIN, 0}, {l[1], POLLIN, 0}};
	FILE *in[16] = {0};
	char line[8192], a[200];
	for (int n = 2; poll(p, (nfds_t)n, -1) > 0;) {
		for (int i = 0; i < 2; i++)
			if (p[i].revents != 0 && n < 16) {
				p[n] = (struct pollfd){accept(l[i], NULL, NULL), POLLIN, 0};
				in[n] = fdopen(p[n].fd, "r");
				if (in[n] == NULL)
					_exit(1);
				setvbuf(in[n++], NULL, _IONBF, 0);
			}
		for (int i = 2; i < n; i++) {
			if (p[i].fd < 0 || p[i].revents == 0)
				continue;
			if (fgets(line, sizeof line, in[i]) == NULL) {
				fclose(in[i]);
				p[i].fd = -1;
				continue;
			}
			const char *id = strstr(line, "\"id\":"), *req = strstr(line, "\"req\":");
			int what = id != NULL ? atoi(id + 5) : 0, r = req != NULL ? atoi(req + 6) : 0;
			if (strstr(line, "\"op\":\"tls\"") != NULL)
				SNP(a, "{\"tls\":true,\"req\":%d}\n", r);
			else if (strstr(line, "\"op\":\"open\"") != NULL)
				SNP(a, "{\"ok\":%d,\"req\":%d}\n", what, r);
			else if (strstr(line, "\"op\":\"close\"") != NULL)
				SNP(a, "{\"closed\":%d,\"open\":0,\"all\":0,\"in\":0,\"out\":0}\n", what);
			else
				SNP(a, "{\"ok\":true,\"ssl3\":true,\"req\":%d}\n", r);
			(void)!send(p[i].fd, a, strlen(a), MSG_NOSIGNAL);
		}
	}
	_exit(1);
}

/* A request of a login, whose cookie and key are kept from the answers; the status. */
static int request(const char *sock, char cookie[128], char key[128], const char *method, const char *path, const char *form, char *got, size_t len)
{
	char req[1024], v[256];
	SNP(req, "%s %s HTTP/1.1\r\nHost: unit\r\nOrigin: https://unit\r\nX-Forwarded-For: 192.0.2.9\r\nCookie: __Host-con-ng=%s\r\n"
		 "X-Con-Ng-Key: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
	    method, path, cookie, key, strlen(form), form);
	ask(sock, req, got, len);
	header_of(got, "\r\nX-Con-Ng-Key: ", v, sizeof v);
	if (v[0] != '\0')
		snprintf(key, 128, "%.127s", v);
	header_of(got, "\r\nSet-Cookie: __Host-con-ng=", v, sizeof v);
	if (v[0] != '\0')
		snprintf(cookie, 128, "%.64s", v);
	return strncmp(got, "HTTP/1.1 ", 9) == 0 ? atoi(got + 9) : 0;
}

/* What boot-confirm asks before it restarts the unit by itself: the attach socket is told of the web UI's openings. */
TEST(open_systems_are_people)
{
	static const char defs[] = "{\"systems\":[{\"n\":103,\"name\":\"c\",\"host\":\"h\",\"tcp_port\":80,\"username\":\"web-tcp(no-login)\","
				   "\"protocol\":\"web-tcp\",\"ssh_port\":3301,\"ssh_off\":true,\"algorithms\":{}}]}";
	struct svc s;
	char sock[1100], run[1100], attach[1200], got[16384], cookie[128] = "", key[128] = "";
	svc_setup(&s, 1);
	SNP(sock, "%s/web.sock", s.dir);
	SNP(run, "%s/run", s.dir);
	SNP(attach, "%s/attach.sock", run);
	mkdir(run, 0700);
	put(path_in(s.state, "systems.json"), defs, sizeof defs - 1, 0600);
	put(path_in(s.state, "tls-cert.pem"), "C", 1, 0600);
	put(path_in(s.state, "tls-key.pem"), "K", 1, 0600);
	pid_t with = programs(run);
	svc_start(&s, "-attach-socket", attach, "-web-socket", sock, "-web-files", web_files(), "-proxy-dir", run, NULL);
	CHECK(wait_text(s.errpath, "attach socket ", WAIT_MS));
	CHECK_INT(request(sock, cookie, key, "POST", "/login", "name=root&password=default", got, sizeof got), 200);
	CHECK_INT(request(sock, cookie, key, "POST", "/password", "current=default&new=a+password+here&again=a+password+here", got, sizeof got), 200);
	ask(attach, "PEOPLE\n", got, sizeof got);
	CHECK_STR(got, "OK 0\n");
	if (!CHECK_INT(request(sock, cookie, key, "POST", "/api/ports/103/open", "", got, sizeof got), 200))
		fprintf(stderr, "%s\n", got);
	ask(attach, "PEOPLE\n", got, sizeof got);
	CHECK_STR(got, "OK 1\n");
	int st = request(sock, cookie, key, "DELETE", "/api/ports/103/open", "", got, sizeof got);
	CHECK(st == 200 || st == 204);
	ask(attach, "PEOPLE\n", got, sizeof got);
	CHECK_STR(got, "OK 0\n");
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	kill(with, SIGKILL);
	waitpid(with, NULL, 0);
}

/* As full as a unit can be, every port and every defined system, with the logs and the web UI:
 * it starts (the loop's LOOP_MAX_WAKE, WEB_ROUTES_MAX and the like are enough). */
TEST(every_port_and_system)
{
	struct svc s;
	char sock[1100];
	struct buf defs = {0};
	svc_setup(&s, SERVICE_MAX_PORTS);
	buf_adds(&defs, "{\"systems\":[");
	for (int n = SYS_FIRST; n <= SYS_LAST; n++)
		buf_addf(&defs, "%s{\"n\":%d,\"name\":\"s%d\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"u\",\"algorithms\":{}}",
			 n > SYS_FIRST ? "," : "", n, n);
	buf_adds(&defs, "]}");
	put(path_in(s.state, "systems.json"), defs.p, defs.len, 0600);
	buf_free(&defs);
	SNP(sock, "%s/web.sock", s.dir);
	svc_start(&s, "-web-socket", sock, "-web-files", web_files(), "-logs", s.logs, NULL);
	CHECK(wait_text(s.errpath, "attach socket ", WAIT_MS));
	size_t len;
	char *log = slurp(s.errpath, &len);
	if (!CHECK(log != NULL && strstr(log, "101, 102, 103") != NULL && strstr(log, "116\n") != NULL && strstr(log, "cannot") == NULL &&
		   strstr(log, "ALERT") == NULL && strstr(log, "No space") == NULL))
		fprintf(stderr, "%s", log != NULL ? log : "");
	free(log);
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
}

/* A user with the name of one of the unit's own accounts: said at each start, to the
 * administrators (the activity record) and in the log. */
TEST(left_out_user_is_said)
{
	static const char users[] = "{\"users\":[{\"name\":\"lighttpd\",\"hash\":\"$6$x$y\",\"role\":\"user\",\"uid\":2000},"
				    "{\"name\":\"root\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":0}],\"next_uid\":2001}";
	static const char passwd[] = "root:x:0:0::/:/bin/sh\nlighttpd:x:103:103::/:/bin/false\n";
	struct svc s;
	svc_setup(&s, 1);
	put(path_in(s.state, "users.json"), users, sizeof users - 1, 0600);
	put(path_in(s.logs, "passwd"), passwd, sizeof passwd - 1, 0644);
	svc_start(&s, "-accounts-base", s.logs, NULL);
	char text[USERS_LEFT_OUT_LEN], line[USERS_LEFT_OUT_LEN + 20];
	users_left_out_text("lighttpd", text, sizeof text);
	SNP(line, " - - %s\n", text);
	CHECK(started(&s, line));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	size_t n;
	char *b = slurp(path_in(s.state, "audit.log"), &n);
	CHECK(b != NULL && strstr(b, "\"root\" has the name") == NULL);
	free(b);
	CHECK(wait_text(s.errpath, text, 0));
}

/* An alert's snapshot, whole though the service ends within its minute; nothing was sent to the device. */
TEST(alert_snapshot)
{
	struct svc s;
	char b[64], cmd[2400], text[4096] = "";
	svc_setup(&s, 1);
	static const char ports[] =
		"{\"ports\": [{\"n\": 1, \"name\": \"core\", \"alerts\": [\"panic\"],"
		" \"line\": {\"baud\": 9600, \"data_bits\": 8, \"parity\": \"N\", \"stop_bits\": 1}}]}\n";
	put(path_in(s.state, "ports.json"), ports, strlen(ports), 0600);
	svc_start(&s, "-logs", s.logs, "-logs-max", "7", NULL);
	REQUIRE(started(&s, "the service started: 1 ports"));
	REQUIRE(wait_open(&s, 1, WAIT_MS));
	CHECK(write(s.master[0], "before\r\nkernel panic\r\nafter\r\n", 29) == 29);
	CHECK(wait_text(s.errpath, "ALERT port 1 (core): the device sent: kernel panic\n", WAIT_MS));
	kill(s.pid, SIGTERM);
	CHECK_INT(svc_wait(&s, WAIT_MS), 0);
	/* the folder of the tests is in memory: then they are in the service's */
	snprintf(cmd, sizeof cmd, "cat %s/snapshots/*.txt %s/snapshots/*.txt 2>/dev/null", s.logs, s.state);
	FILE *f = popen(cmd, "r");
	REQUIRE(f != NULL);
	text[fread(text, 1, sizeof text - 1, f)] = '\0';
	pclose(f);
	static const char *const want[] = {"con-ng-snapshot 1 1 - ", " the device sent: kernel panic\n", "port:      port 1 (core), 9600 8N1\n", "before\r\n--- the alert",
					   " kernel panic\r\n", " after\r\n[end: the console service ended]\n"};
	const char *at = text;
	for (size_t i = 0; i < sizeof want / sizeof want[0] && at != NULL; i++) {
		at = strstr(at, want[i]);
		if (at == NULL)
			fprintf(stderr, "no \"%s\" in its turn in: %s\n", want[i], text);
		CHECK(at != NULL);
	}
	CHECK(read(s.master[0], b, sizeof b) <= 0);
}
