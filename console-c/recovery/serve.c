/* SPDX-License-Identifier: GPL-2.0-only */
/* serve: see serve.h. The model is console/cmd/con-consoled/recovery.go (tftpServe). */
#include "serve.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "../src/logq.h"
#include "tftp.h"

static bool to_stderr; /* tests: the log lines */

__attribute__((format(printf, 1, 2)))
static int fail(const char *fmt, ...)
{
	char l[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(l, sizeof l, fmt, ap);
	va_end(ap);
	logq_warn("recovery TFTP: %s", l);
	logq_end(1000);
	fprintf(stderr, "con-recovery: %s\n", l);
	return 1;
}

static void say(const char *l)
{
	if (to_stderr)
		fprintf(stderr, "%s\n", l);
	else
		logq_line(l);
}

/* ---- the sockets ---- */

/* The address, if the server answers on it: IPv4, or IPv6 that is not link-local. */
static bool answers_on(const struct sockaddr *a)
{
	if (a == NULL)
		return false;
	if (a->sa_family == AF_INET)
		return true;
	if (a->sa_family != AF_INET6)
		return false;
	const struct in6_addr *i = &((const struct sockaddr_in6 *)(const void *)a)->sin6_addr;
	return !IN6_IS_ADDR_LINKLOCAL(i) && !IN6_IS_ADDR_LOOPBACK(i) && !IN6_IS_ADDR_MULTICAST(i) &&
	       !IN6_IS_ADDR_UNSPECIFIED(i);
}

/* On the interface and its address: Linux takes a packet for any of the unit's addresses on
 * every interface, and a host on the other network must not get in by this one's address. */
static int listen_on(const char *iface, const struct sockaddr *a, int port, char *shown, size_t n)
{
	struct sockaddr_storage s = {0};
	const int one = 1;
	socklen_t len;
	if (a->sa_family == AF_INET6) {
		struct sockaddr_in6 *v = (struct sockaddr_in6 *)&s;
		len = sizeof *v;
		memcpy(v, a, len);
		v->sin6_port = htons((uint16_t)port);
		inet_ntop(AF_INET6, &v->sin6_addr, shown, (socklen_t)n);
	} else {
		struct sockaddr_in *v = (struct sockaddr_in *)&s;
		len = sizeof *v;
		memcpy(v, a, len);
		v->sin_port = htons((uint16_t)port);
		inet_ntop(AF_INET, &v->sin_addr, shown, (socklen_t)n);
	}
	int fd = socket(a->sa_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	/* an IPv6 address still being checked (DAD) can be bound at once */
	setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &one, sizeof one);
	if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface)) != 0 ||
	    tftp_want_iface(fd, a->sa_family) != 0 || bind(fd, (struct sockaddr *)&s, len) != 0) {
		int e = errno;
		close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

/* The chosen sockets' addresses bound: their number; 0 none, -1 an error (told). */
static int bind_all(char *ifaces, int port, int fds[TFTP_LISTEN_MAX], char *where, size_t wlen)
{
	struct ifaddrs *all;
	int n = 0, more = 0;
	if (getifaddrs(&all) != 0) {
		fail("the network sockets: %s", strerror(errno));
		return -1;
	}
	char *save = NULL;
	for (char *i = strtok_r(ifaces, ",", &save); i != NULL; i = strtok_r(NULL, ",", &save)) {
		if (strcmp(i, "eth0") != 0 && strcmp(i, "eth1") != 0 && !to_stderr) {
			fail("\"%s\" is not a network socket ([eth0 eth1])", i);
			n = -1;
			break;
		}
		int before = n;
		for (struct ifaddrs *a = all; a != NULL; a = a->ifa_next) {
			char h[INET6_ADDRSTRLEN] = "";
			if (strcmp(a->ifa_name, i) != 0 || !answers_on(a->ifa_addr))
				continue;
			if (n == TFTP_LISTEN_MAX) {
				more++;
				continue;
			}
			fds[n] = listen_on(i, a->ifa_addr, port, h, sizeof h);
			if (fds[n] < 0) {
				fail("listen udp %s port %d: %s", h, port, strerror(errno));
				freeifaddrs(all);
				return -1;
			}
			n++;
			size_t k = strlen(where);
			snprintf(where + k, wlen - k, "%s%s", k > 0 ? ", " : "", h);
		}
		if (n == before && more == 0)
			fail("%s has no address: not answered on", i);
	}
	freeifaddrs(all);
	if (more > 0)
		fail("%d more addresses are not answered on: at most %d", more, TFTP_LISTEN_MAX);
	return n;
}

/* ---- the server's process ---- */

/* A line to the other: at most PIPE_BUF, so whole; one it has no room for is lost. */
static void tell(int fd, const char *l, size_t n)
{
	(void)!write(fd, l, n);
}

static void on_log(void *arg, const char *line)
{
	char l[700];
	int n = snprintf(l, sizeof l, "L%s\n", line);
	tell(*(int *)arg, l, (size_t)n);
}

static void on_uploaded(void *arg, const char *name, const char *host, int64_t size)
{
	char l[400];
	int n = snprintf(l, sizeof l, "U%s %s %lld\n", host, name, (long long)size);
	tell(*(int *)arg, l, (size_t)n);
}

/* Root given up for good, with everything else but the store. */
static int confine(int dir)
{
	const gid_t g = SERVE_GID;
	if (fchdir(dir) != 0 || chroot(".") != 0)
		return fail("chroot: %s", strerror(errno));
	if (setgroups(1, &g) != 0 || setresgid(g, g, g) != 0 ||
	    setresuid(SERVE_UID, SERVE_UID, SERVE_UID) != 0)
		return fail("becoming uid %d: %s", SERVE_UID, strerror(errno));
	if (geteuid() != SERVE_UID || setuid(0) == 0)
		return fail("becoming uid %d: still root", SERVE_UID);
	return 0;
}

static int server(const struct tftp_cfg *c, const int *fds, int n, int stop)
{
	struct rlimit none = {0, 0};
	if (geteuid() == 0 && confine(c->dir) != 0)
		return 1;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return fail("no_new_privs: %s", strerror(errno));
	setrlimit(RLIMIT_CORE, &none);
	umask(0002);
	struct tftp *t = tftp_new(c, fds, n);
	if (t == NULL)
		return fail("cannot allocate memory");
	int rc = tftp_run(t, stop);
	if (rc != 0)
		fail("%s", strerror(errno));
	tftp_free(t); /* the uploads under way leave nothing */
	return rc != 0;
}

/* ---- the other ---- */

bool rate_ok(struct rate *r, long now_s, int *left)
{
	*left = 0;
	if (now_s / 60 != r->minute) {
		*left = r->more;
		r->minute = now_s / 60;
		r->n = r->more = 0;
	}
	if (r->n >= r->most) {
		r->more++;
		return false;
	}
	r->n++;
	return true;
}

static long now_s(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long)t.tv_sec;
}

__attribute__((format(printf, 4, 5)))
static void record(const char *consoled, const char *state, const char *from, const char *fmt, ...)
{
	char l[400];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(l, sizeof l, fmt, ap);
	va_end(ap);
	pid_t p = fork();
	if (p == 0) {
		sigset_t none;
		sigemptyset(&none);
		sigprocmask(SIG_SETMASK, &none, NULL);
		execl(consoled, consoled, "-state", state, "audit", "-", from, l, (char *)NULL);
		_exit(127);
	}
	int st = -1;
	if (p > 0)
		while (waitpid(p, &st, 0) < 0 && errno == EINTR)
			;
	if (st != 0)
		logq_warn("not recorded: %s", l);
}

static void uploads_left(const char *consoled, const char *state, int left)
{
	if (left > 0)
		record(consoled, state, "-", "recovery TFTP: %d more uploads not listed", left);
}

static void logs_left(int left)
{
	char l[80];
	if (left <= 0)
		return;
	snprintf(l, sizeof l, "%d more lines not logged", left);
	say(l);
}

static void one_line(char *l, const char *consoled, const char *state, struct rate *up, struct rate *lg)
{
	int left;
	if (l[0] == 'L') {
		bool ok = rate_ok(lg, now_s(), &left);
		logs_left(left);
		if (ok)
			say(l + 1);
		return;
	}
	char *name = strchr(l, ' '), *size = name != NULL ? strchr(name + 1, ' ') : NULL;
	if (l[0] != 'U' || size == NULL)
		return;
	*name++ = *size++ = '\0';
	if (!rstore_name_ok(name) || size[strspn(size, "0123456789")] != '\0')
		return;
	bool ok = rate_ok(up, now_s(), &left);
	uploads_left(consoled, state, left);
	if (ok)
		record(consoled, state, l + 1, "recovery TFTP: uploaded %s (%s bytes)", name, size);
}

/* The server's words written down until it has ended, or a signal stops both. */
static int keep(int from, int stop, int sigs, const char *consoled, const char *state)
{
	struct rate up = {.minute = -1, .most = SERVE_UPLOADS}, lg = {.minute = -1, .most = SERVE_LOGS};
	static char b[8192];
	size_t n = 0;
	int left;
	for (;;) {
		struct pollfd p[2] = {{.fd = from, .events = POLLIN}, {.fd = sigs, .events = POLLIN}};
		if (poll(p, 2, (int)logq_wait(60000)) < 0 && errno != EINTR)
			return 1;
		logq_tick();
		if (p[1].revents != 0 && stop >= 0) {
			close(stop); /* the server ends, and with it its pipe */
			stop = -1;
			struct signalfd_siginfo s;
			(void)!read(sigs, &s, sizeof s);
		}
		/* the counts of a minute that is over */
		if (up.more > 0 && now_s() / 60 != up.minute) {
			rate_ok(&up, now_s(), &left);
			up.n--;
			uploads_left(consoled, state, left);
		}
		if (lg.more > 0 && now_s() / 60 != lg.minute) {
			rate_ok(&lg, now_s(), &left);
			lg.n--;
			logs_left(left);
		}
		if (p[0].revents == 0)
			continue;
		ssize_t r = read(from, b + n, sizeof b - 1 - n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			break;
		n += (size_t)r;
		char *s = b, *e;
		while ((e = memchr(s, '\n', n - (size_t)(s - b))) != NULL) {
			*e = '\0';
			one_line(s, consoled, state, &up, &lg);
			s = e + 1;
		}
		n -= (size_t)(s - b);
		memmove(b, s, n);
		if (n == sizeof b - 1)
			n = 0; /* no line of the server's is this long */
	}
	uploads_left(consoled, state, up.more);
	logs_left(lg.more);
	return stop < 0 ? 0 : 1; /* it ended by itself: started again */
}

int serve(int argc, char **argv)
{
	const char *dir = NULL, *state = NULL, *consoled = "/usr/sbin/con-consoled";
	char *ifaces = NULL, where[TFTP_LISTEN_MAX * (INET6_ADDRSTRLEN + 2)] = "", l[1200];
	int port = 69, fds[TFTP_LISTEN_MAX], out[2], stop[2];
	struct tftp_cfg c = {0};
	logq_syslog("con-tftp", LOG_USER | LOG_INFO);
	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "-upload") == 0)
			c.upload = true;
		else if (strcmp(argv[i], "-slow") == 0)
			c.slow = true;
		else if (i + 1 < argc && strcmp(argv[i], "-dir") == 0)
			dir = argv[++i];
		else if (i + 1 < argc && strcmp(argv[i], "-iface") == 0)
			ifaces = argv[++i];
		else if (i + 1 < argc && strcmp(argv[i], "-state") == 0)
			state = argv[++i];
		else if (i + 1 < argc && strcmp(argv[i], "-consoled") == 0)
			consoled = argv[++i];
		else if (i + 1 < argc && strcmp(argv[i], "-port") == 0) {
			port = atoi(argv[++i]); /* the tests' */
			to_stderr = true;
		} else
			return fail("tftp: what is %s?", argv[i]);
	}
	if (dir == NULL || ifaces == NULL || state == NULL)
		return fail("say tftp -dir DIR -iface eth0[,eth1] -state DIR [-upload] [-slow]");
	struct stat st;
	if (stat(state, &st) != 0 || !S_ISDIR(st.st_mode))
		return fail("the state: %s: %s", state, strerror(errno));
	if (geteuid() == 0 && st.st_uid == 0)
		return fail("%s is root's: no account to write the record as", state);
	c.dir = rstore_dir(dir);
	if (c.dir < 0)
		return fail("the store: %s: %s", dir, strerror(errno));
	int n = bind_all(ifaces, port, fds, where, sizeof where);
	if (n <= 0)
		return n < 0 ? 1 : fail("no address to answer on");
	if (pipe2(out, O_CLOEXEC | O_NONBLOCK) != 0 || pipe2(stop, O_CLOEXEC) != 0)
		return fail("%s", strerror(errno));
	sigset_t s;
	sigemptyset(&s);
	sigaddset(&s, SIGTERM);
	sigaddset(&s, SIGINT);
	sigaddset(&s, SIGHUP);
	sigprocmask(SIG_BLOCK, &s, NULL);
	signal(SIGPIPE, SIG_IGN);
	pid_t pid = fork();
	if (pid < 0)
		return fail("%s", strerror(errno));
	if (pid == 0) {
		close(out[0]);
		close(stop[1]);
		c.log = on_log;
		c.uploaded = on_uploaded;
		c.arg = &out[1];
		_exit(server(&c, fds, n, stop[0]));
	}
	for (int i = 0; i < n; i++)
		close(fds[i]);
	close(c.dir);
	close(out[1]);
	close(stop[0]);
	if (geteuid() == 0 && (setgroups(0, NULL) != 0 || setresgid(st.st_gid, st.st_gid, st.st_gid) != 0 ||
			       setresuid(st.st_uid, st.st_uid, st.st_uid) != 0 || setuid(0) == 0))
		return fail("becoming uid %u: %s", (unsigned)st.st_uid, strerror(errno));
	prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	snprintf(l, sizeof l, "recovery TFTP: serving %s on %s", dir, where);
	say(l);
	int rc = keep(out[0], stop[1], signalfd(-1, &s, SFD_CLOEXEC), consoled, state);
	while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
		;
	logq_end(1000);
	return rc;
}
