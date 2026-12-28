/* SPDX-License-Identifier: GPL-2.0-only */
/* logq: see logq.h. */
#include "logq.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

enum to {
	TO_STDERR, /* stderr is no pipe: written to as ever */
	TO_PIPE,   /* fd: the pipe of stderr */
	TO_SYSLOG, /* fd: a socket to syslogd, or -1 */
};

static struct {
	pthread_mutex_t mu; /* never held over a call that waits (but TO_STDERR's) */
	enum to to;
	int fd;
	bool own;   /* fd was opened here */
	bool heads; /* the lines have syslog's head already */
	int pri;
	char tag[24], prefix[32];
	bool stamp;
	const char *path;
	char kept[LOGQ_BYTES]; /* a ring: each line's length in two bytes, then the line */
	size_t first, used;
	unsigned n;
	unsigned long lost;  /* since the last line kept */
	_Atomic bool waits;  /* something is kept, or was lost */
} q = {.mu = PTHREAD_MUTEX_INITIALIZER, .fd = STDERR_FILENO, .path = "/dev/log"};

/* ---- the lines ---- */

static size_t head(char *out, size_t cap, int pri)
{
	char when[32] = "";
	time_t now = time(NULL);
	struct tm tm;
	if (localtime_r(&now, &tm) != NULL) {
		static const char mon[12][4] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
		snprintf(when, sizeof when, "%s %2d %02d:%02d:%02d", mon[tm.tm_mon], tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
	}
	return (size_t)snprintf(out, cap, "<%d>%s %s: ", pri, when, q.tag);
}

/* The line of text as it is written, into out (LOGQ_LINE bytes); its length. */
static size_t compose(char *out, const char *text, int pri)
{
	size_t n = 0;
	if (q.heads) {
		n = head(out, LOGQ_LINE, pri);
	} else {
		n = (size_t)snprintf(out, LOGQ_LINE, "%s", q.prefix);
		time_t now = time(NULL);
		struct tm tm;
		if (q.stamp && localtime_r(&now, &tm) != NULL)
			n += strftime(out + n, LOGQ_LINE - n, "%Y/%m/%d %H:%M:%S ", &tm);
	}
	size_t len = strlen(text);
	if (len > 0 && text[len - 1] == '\n')
		len--;
	if (len > LOGQ_LINE - 1 - n)
		len = LOGQ_LINE - 1 - n;
	memcpy(out + n, text, len);
	n += len;
	if (!q.heads)
		out[n++] = '\n';
	return n;
}

/* ---- the log ---- */

static void shut(void)
{
	if (q.own)
		close(q.fd);
	q.own = false;
	q.fd = -1;
}

static bool reach(void)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	if (q.fd >= 0)
		return true;
	if (strlen(q.path) >= sizeof a.sun_path)
		return false;
	strcpy(a.sun_path, q.path);
	int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return false;
	if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
		close(fd);
		return false;
	}
	q.fd = fd;
	q.own = true;
	return true;
}

static bool to_syslogd(const char *p, size_t n)
{
	char l[LOGQ_LINE];
	if (!q.heads) { /* a line made for stderr */
		size_t h = head(l, sizeof l, q.pri);
		if (n > 0 && p[n - 1] == '\n')
			n--;
		if (n > sizeof l - h)
			n = sizeof l - h;
		memcpy(l + h, p, n);
		p = l;
		n += h;
	}
	for (int again = 0; again < 2; again++) { /* a syslogd started again has a new socket */
		if (!reach())
			return false;
		ssize_t r;
		while ((r = send(q.fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL)) < 0 && errno == EINTR)
			;
		if (r >= 0 || errno == EMSGSIZE)
			return true;
		if (errno == EAGAIN || errno == ENOBUFS || errno == ENOMEM)
			return false;
		shut();
	}
	return false;
}

/* Write one line if the log takes it now. */
static bool give(const char *p, size_t n)
{
	if (q.to == TO_STDERR) {
		while (n > 0) {
			ssize_t r = write(q.fd, p, n);
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0)
				break;
			p += r;
			n -= (size_t)r;
		}
		return true;
	}
	if (q.to == TO_PIPE) {
		struct pollfd f = {.fd = q.fd, .events = POLLOUT};
		if (!q.own && poll(&f, 1, 0) == 0)
			return false;
		ssize_t r;
		while ((r = write(q.fd, p, n)) < 0 && errno == EINTR)
			;
		if (r >= 0)
			return true;
		if (errno != EPIPE)
			return false;
		shut(); /* logger has gone (SIGPIPE is ignored) */
		q.to = TO_SYSLOG;
	}
	return to_syslogd(p, n);
}

/* ---- what is kept ---- */

static bool keep(const char *p, size_t n)
{
	if (q.n == LOGQ_LINES || q.used + n + 2 > LOGQ_BYTES)
		return false;
	size_t at = q.first + q.used;
	q.kept[at++ % LOGQ_BYTES] = (char)(n >> 8);
	q.kept[at++ % LOGQ_BYTES] = (char)n;
	for (size_t i = 0; i < n; i++)
		q.kept[at++ % LOGQ_BYTES] = p[i];
	q.used += n + 2;
	q.n++;
	return true;
}

static size_t missing(char *out)
{
	char text[80];
	snprintf(text, sizeof text, "%lu line%s missing here: the system's log took none", q.lost, q.lost == 1 ? " is" : "s are");
	return compose(out, text, q.pri);
}

/* Whether nothing is kept any more. */
static bool drain(void)
{
	char l[LOGQ_LINE];
	while (q.n > 0) {
		size_t n = (size_t)(uint8_t)q.kept[q.first] << 8 | (uint8_t)q.kept[(q.first + 1) % LOGQ_BYTES];
		for (size_t i = 0; i < n; i++)
			l[i] = q.kept[(q.first + 2 + i) % LOGQ_BYTES];
		if (!give(l, n))
			return false;
		q.first = (q.first + n + 2) % LOGQ_BYTES;
		q.used -= n + 2;
		q.n--;
	}
	if (q.lost > 0) {
		if (!give(l, missing(l)))
			return false;
		q.lost = 0;
	}
	q.waits = false;
	return true;
}

/* warn: of the level LOG_WARNING, not q's. */
static void line(const char *text, bool warn)
{
	char l[LOGQ_LINE];
	int e = errno;
	pthread_mutex_lock(&q.mu);
	size_t n = compose(l, text, warn ? (q.pri & ~7) | LOG_WARNING : q.pri);
	if ((q.waits && !drain()) || !give(l, n)) {
		q.waits = true;
		if (q.lost > 0) { /* there is room again: first what is missing */
			char m[LOGQ_LINE];
			size_t k = missing(m);
			if (q.n + 2 <= LOGQ_LINES && q.used + k + n + 4 <= LOGQ_BYTES && keep(m, k))
				q.lost = 0;
		}
		if (q.lost > 0 || !keep(l, n))
			q.lost++;
	}
	pthread_mutex_unlock(&q.mu);
	errno = e;
}

void logq_line(const char *text)
{
	line(text, false);
}

void logq_printf(const char *fmt, ...)
{
	char l[LOGQ_LINE];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(l, sizeof l, fmt, ap);
	va_end(ap);
	line(l, false);
}

void logq_warn(const char *fmt, ...)
{
	char l[LOGQ_LINE];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(l, sizeof l, fmt, ap);
	va_end(ap);
	line(l, true);
}

void logq_tick(void)
{
	if (!q.waits)
		return;
	int e = errno;
	pthread_mutex_lock(&q.mu);
	drain();
	pthread_mutex_unlock(&q.mu);
	errno = e;
}

long logq_wait(long max)
{
	return q.waits && (max < 0 || max > LOGQ_AGAIN) ? LOGQ_AGAIN : max;
}

void logq_end(int ms)
{
	for (logq_tick(); q.waits && ms > 0; ms -= 20) {
		nanosleep(&(struct timespec){.tv_nsec = 20000000}, NULL);
		logq_tick();
	}
	pthread_mutex_lock(&q.mu);
	if (q.to == TO_PIPE) { /* give the pipe back: its reader sees when stderr is closed */
		shut();
		q.fd = STDERR_FILENO;
	}
	pthread_mutex_unlock(&q.mu);
}

/* ---- where to ---- */

static void start(enum to to, const char *tag, const char *prefix, bool stamp, int pri)
{
	shut();
	q.to = to;
	q.heads = to == TO_SYSLOG;
	q.pri = pri;
	q.stamp = stamp;
	snprintf(q.tag, sizeof q.tag, "%s", tag);
	snprintf(q.prefix, sizeof q.prefix, "%s", prefix);
	q.first = q.used = q.n = 0;
	q.lost = 0;
	q.waits = false;
}

void logq_syslog(const char *tag, int pri)
{
	pthread_mutex_lock(&q.mu);
	start(TO_SYSLOG, tag, "", false, pri);
	reach();
	pthread_mutex_unlock(&q.mu);
}

void logq_stderr(const char *tag, const char *prefix, bool stamp)
{
	struct stat st;
	bool pipe = fstat(STDERR_FILENO, &st) == 0 && S_ISFIFO(st.st_mode);
	pthread_mutex_lock(&q.mu);
	start(pipe ? TO_PIPE : TO_STDERR, tag, prefix, stamp, LOG_USER | LOG_NOTICE);
	q.fd = STDERR_FILENO;
	/* the pipe opened anew: O_NONBLOCK on stderr itself would be the other programs' too that
	 * have it. Where that cannot be, give asks before it writes. */
	int fd = pipe ? open("/proc/self/fd/2", O_WRONLY | O_NONBLOCK | O_CLOEXEC) : -1;
	if (fd >= 0) {
		q.fd = fd;
		q.own = true;
	}
	pthread_mutex_unlock(&q.mu);
}

void logq_stamp(bool stamp)
{
	pthread_mutex_lock(&q.mu);
	q.stamp = stamp;
	pthread_mutex_unlock(&q.mu);
}

void logq_path(const char *path)
{
	pthread_mutex_lock(&q.mu);
	q.path = path != NULL ? path : "/dev/log";
	pthread_mutex_unlock(&q.mu);
}
