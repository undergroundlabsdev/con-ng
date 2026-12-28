/* SPDX-License-Identifier: GPL-2.0-only */
/* webfile: see webfile.h. The model is console/internal/web/recovery.go. */
#include "webfile.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "rstore.h"

#define BUF 16384
#define HEAD_MAX 8192    /* a part's headers */
#define BOUNDARY_MAX 70  /* RFC 2046 */

struct webfile_times webfile_times = {
	.idle_ms = 60000, .floor_ms = 60000, .rate = 16384, .look_ms = 30000, .slow_rate = 65536, .ask_ms = 20000,
};

/* ---- the time a file takes ---- */

static struct {
	int64_t until;    /* the file's time is over; 0: none */
	int64_t look;     /* since when, */
	int64_t moved;    /* and how many bytes, for whether it is slow */
	bool slow;
} pace;

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void tell(const char *l)
{
	(void)!write(1, l, strlen(l));
}

static void pace_start(int64_t size)
{
	pace.look = now_ms();
	pace.until = pace.look + webfile_times.floor_ms + size * 1000 / webfile_times.rate;
}

/* n bytes moved. */
static void pace_look(size_t n)
{
	int64_t now = now_ms(), took = now - pace.look;
	pace.moved += (int64_t)n;
	if (pace.until == 0 || took < webfile_times.look_ms)
		return;
	bool slow = pace.moved * 1000 / took < webfile_times.slow_rate;
	if (slow != pace.slow)
		tell(slow ? "=slow\n" : "=fast\n");
	pace.slow = slow;
	pace.look = now;
	pace.moved = 0;
}

/* How long to wait for a byte, idle since since: 0 when the time is over. */
static int pace_wait(int64_t since)
{
	int64_t now = now_ms(), by = since + webfile_times.idle_ms;
	if (pace.until != 0 && pace.until < by)
		by = pace.until;
	if (by <= now)
		return 0;
	if (pace.until != 0 && pace.look + webfile_times.look_ms < by)
		by = pace.look + webfile_times.look_ms;
	return by <= now ? 1 : (int)(by - now);
}

/* ---- the answer ---- */

static bool out(const void *p, size_t n)
{
	const char *s = p;
	int64_t since = now_ms();
	while (n > 0) {
		struct pollfd f = {.fd = 0, .events = POLLOUT};
		int wait = pace_wait(since);
		int r = wait == 0 ? 0 : poll(&f, 1, wait);
		if (r < 0 && errno == EINTR)
			continue;
		if (r == 0 && wait != 0) {
			pace_look(0);
			continue;
		}
		if (r <= 0)
			return false;
		ssize_t w = send(0, s, n, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (w < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (w <= 0)
			return false;
		s += w;
		n -= (size_t)w;
		since = now_ms();
		pace_look((size_t)w);
	}
	return true;
}

static const char *status_text(int s)
{
	switch (s) {
	case 200: return "OK";
	case 201: return "Created";
	case 204: return "No Content";
	case 400: return "Bad Request";
	case 401: return "Unauthorized";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 408: return "Request Timeout";
	case 409: return "Conflict";
	case 503: return "Service Unavailable";
	case 507: return "Insufficient Storage";
	default: return "Internal Server Error";
	}
}

static bool head(int status, const char *type, long long len, const char *more)
{
	/* the headers of every answer of con-consoled's (http_head) */
	char h[1000];
	int n = snprintf(h, sizeof h,
			 "HTTP/1.1 %d %s\r\nContent-Security-Policy: default-src 'self'; style-src 'self' "
			 "'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"
			 "X-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\n"
			 "Cache-Control: no-store\r\n",
			 status, status_text(status));
	if (status != 204)
		n += snprintf(h + n, sizeof h - (size_t)n, "Content-Type: %s\r\nContent-Length: %lld\r\n",
			      type, len);
	n += snprintf(h + n, sizeof h - (size_t)n, "%sConnection: close\r\n\r\n", more);
	return out(h, (size_t)n);
}

/* s as a JSON string, quotes included, appended to b (which has room: 6 bytes a byte). Bytes
 * past ASCII (sftp could make such a name; the sweep removes it) show as U+FFFD. */
static size_t quote(char *b, const char *s)
{
	size_t o = 0;
	b[o++] = '"';
	for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
		if (*p == '"' || *p == '\\') {
			b[o++] = '\\';
			b[o++] = (char)*p;
		} else if (*p >= 0x80) {
			memcpy(b + o, "\\ufffd", 6);
			o += 6;
		} else if (*p < ' ' || *p == 0x7f || *p == '<' || *p == '>' || *p == '&') {
			o += (size_t)sprintf(b + o, "\\u%04x", *p);
		} else {
			b[o++] = (char)*p;
		}
	}
	b[o++] = '"';
	b[o] = '\0';
	return o;
}

__attribute__((format(printf, 2, 3)))
static int fail(int status, const char *fmt, ...)
{
	char t[800], q[6 * sizeof t + 32];
	va_list ap;
	pace.until = 0; /* the file's time is over, the answer's is not */
	va_start(ap, fmt);
	vsnprintf(t, sizeof t, fmt, ap);
	va_end(ap);
	size_t n = (size_t)sprintf(q, "{\"error\":");
	n += quote(q + n, t);
	n += (size_t)sprintf(q + n, "}\n");
	if (head(status, "application/json", (long long)n, ""))
		out(q, n);
	return 1;
}

/* What was done, for the activity record. */
__attribute__((format(printf, 1, 2)))
static void done(const char *fmt, ...)
{
	char l[400];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(l, sizeof l, fmt, ap);
	va_end(ap);
	dprintf(1, "%s\n", l);
}

/* The rest of the request taken for a moment: a connection closed with bytes unread is reset,
 * and the answer lost with it. */
static void drain(void)
{
	static char b[BUF];
	struct timespec t0, t;
	shutdown(0, SHUT_WR);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	do {
		struct pollfd f = {.fd = 0, .events = POLLIN};
		if (poll(&f, 1, 1000) <= 0 || recv(0, b, sizeof b, MSG_DONTWAIT) <= 0)
			return;
		clock_gettime(CLOCK_MONOTONIC, &t);
	} while (t.tv_sec - t0.tv_sec < 5);
}

/* ---- list, get, rm ---- */

static int one(char *b, const struct rstore_file *f, bool first)
{
	size_t n = (size_t)sprintf(b, "%s{\"name\":", first ? "" : ",");
	n += quote(b + n, f->name);
	struct tm tm;
	time_t s = f->mod.tv_sec;
	gmtime_r(&s, &tm);
	n += (size_t)sprintf(b + n, ",\"size\":%lld,\"mod\":\"", (long long)f->size);
	n += strftime(b + n, 32, "%Y-%m-%dT%H:%M:%S", &tm);
	if (f->mod.tv_nsec != 0) {
		n += (size_t)sprintf(b + n, ".%09ld", (long)f->mod.tv_nsec);
		while (b[n - 1] == '0')
			n--;
	}
	n += (size_t)sprintf(b + n, "Z\"}");
	return (int)n;
}

static int list(int dir)
{
	struct rstore_file *f;
	char b[6 * 256 + 200];
	int n = rstore_list(dir, &f);
	if (n < 0)
		return fail(500, "the store: %s", strerror(errno));
	long long len = 3;
	for (int i = 0; i < n; i++)
		len += one(b, &f[i], i == 0);
	bool ok = head(200, "application/json", len, "") && out("[", 1);
	for (int i = 0; ok && i < n; i++) {
		int k = one(b, &f[i], i == 0);
		ok = out(b, (size_t)k);
	}
	ok = ok && out("]\n", 2);
	rstore_list_free(f, n);
	return ok ? 0 : 1;
}

static int get(int dir, const char *name, bool body)
{
	int64_t left;
	char h[RSTORE_NAME_MAX + 80];
	static char b[BUF];
	if (!rstore_name_ok(name))
		return fail(400, "%s", RSTORE_NAME_TEXT);
	int fd = rstore_open(dir, name, &left);
	if (fd < 0)
		return errno == EACCES ? fail(500, "open %s: permission denied", name) : fail(404, "no such file");
	pace_start((int64_t)left);
	snprintf(h, sizeof h, "Content-Disposition: attachment; filename=\"%s\"\r\n", name);
	if (!head(200, "application/octet-stream", (long long)left, h))
		return 1;
	while (body && left > 0) {
		ssize_t r = read(fd, b, left < BUF ? (size_t)left : BUF);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0 || !out(b, (size_t)r))
			return 1; /* a file cut short shows as less than the Content-Length */
		left -= r;
	}
	return 0;
}

static int rm(int dir, const char *name)
{
	struct stat st;
	bool isdir = fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode);
	if (rstore_remove(dir, name) != 0) {
		if (errno == EINVAL)
			return fail(400, "\"%s\" is not a file of the store", name);
		if (errno == ENOENT || isdir)
			return fail(404, "no such file");
		return fail(500, "remove %s: %s", name, strerror(errno));
	}
	done("deleted %s", name);
	return head(204, "", 0, "") ? 0 : 1;
}

/* ---- the upload ---- */

/* The body: what came with the head (fd 3), then the connection, body bytes in all. b[at,n)
 * is what is held. */
static struct {
	char b[BUF];
	size_t at, n;
	long long left; /* of the body, not read yet */
	bool early;
	int status;     /* what to answer when con-consoled or the time ended it; 0: neither */
	char why[200];
} in;

/* What con-consoled says: 1 go, 0 nothing yet, -1 no (in.status and in.why say what to answer). */
static int hear(void)
{
	static char l[256];
	static size_t n;
	ssize_t r = recv(1, l + n, sizeof l - 1 - n, MSG_DONTWAIT);
	if (r < 0 && (errno == EAGAIN || errno == EINTR))
		return 0;
	n += r > 0 ? (size_t)r : 0;
	l[n] = '\0';
	char *e = strchr(l, '\n');
	if (r > 0 && e == NULL && n < sizeof l - 1)
		return 0;
	if (e != NULL) {
		*e = '\0';
		n = 0; /* one line at a time: nothing is said before the last was answered */
		if (strcmp(l, "go") == 0)
			return 1;
		if (sscanf(l, "no %d %199[^\n]", &in.status, in.why) == 2)
			return -1;
	}
	in.status = 503; /* the service ended */
	snprintf(in.why, sizeof in.why, "the service is restarting: nothing was kept");
	return -1;
}

static bool may_be_kept(void)
{
	int64_t by = now_ms() + webfile_times.ask_ms;
	tell("=ask\n");
	for (;;) {
		int64_t left = by - now_ms();
		struct pollfd f = {.fd = 1, .events = POLLIN};
		if (left <= 0) {
			in.status = 503;
			snprintf(in.why, sizeof in.why, "the service did not answer: nothing was kept");
			return false;
		}
		if (poll(&f, 1, (int)left) <= 0)
			continue;
		int h = hear();
		if (h != 0)
			return h > 0;
	}
}

/* More of the body behind what is held. false: there is no more, or it stopped coming. */
static bool more(void)
{
	if (in.at > 0) {
		memmove(in.b, in.b + in.at, in.n - in.at);
		in.n -= in.at;
		in.at = 0;
	}
	size_t room = sizeof in.b - in.n;
	int64_t since = now_ms();
	if (in.status != 0)
		return false;
	if ((long long)room > in.left)
		room = (size_t)in.left;
	while (room > 0) {
		if (!in.early) {
			struct pollfd f[2] = {{.fd = 0, .events = POLLIN}, {.fd = 1, .events = POLLIN}};
			int wait = pace_wait(since);
			if (wait == 0) {
				in.status = 408;
				snprintf(in.why, sizeof in.why, "%s", WEBFILE_SLOW_TEXT);
				break;
			}
			int p = poll(f, 2, wait);
			if (p > 0 && f[1].revents != 0 && hear() < 0)
				break;
			if (p <= 0 || f[0].revents == 0) {
				pace_look(0);
				continue;
			}
		}
		ssize_t r = read(in.early ? 3 : 0, in.b + in.n, room);
		if (r < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (r <= 0 && in.early) {
			in.early = false;
			continue;
		}
		if (r <= 0)
			break;
		in.n += (size_t)r;
		in.left -= r;
		pace_look((size_t)r);
		return true;
	}
	return false;
}

static char delim[4 + BOUNDARY_MAX + 1]; /* CR LF -- BOUNDARY */
static size_t ndelim;

/* The bytes up to the next delimiter to the upload (NULL: nowhere), the delimiter taken.
 * 0; 1: the body ended first; -1: the store failed (errno). */
static int part_data(struct rstore_up *u, int64_t *size)
{
	for (;;) {
		char *s = in.b + in.at;
		size_t n = in.n - in.at, take;
		char *d = memmem(s, n, delim, ndelim);
		bool end = d != NULL && (size_t)(d - s) + ndelim < n;
		if (end && strchr(" \t\r\n-", d[ndelim]) != NULL && d[ndelim] != '\0') {
			take = (size_t)(d - s);
		} else if (end) { /* no delimiter: only begins like one */
			take = (size_t)(d - s) + 1;
			end = false;
		} else { /* it may begin in the last bytes held */
			take = d != NULL ? (size_t)(d - s) : n > ndelim ? n - ndelim : 0;
		}
		if (take > 0 && u != NULL && rstore_write(u, s, take) != 0)
			return -1;
		*size += (int64_t)take;
		in.at += take;
		if (end) {
			in.at += ndelim;
			return 0;
		}
		if (take == 0 && !more())
			return 1;
	}
}

/* The next line, its CR LF taken and dropped, in b. false: too long, or the body ended. */
static bool head_line(char b[HEAD_MAX])
{
	for (;;) {
		char *s = in.b + in.at, *e = memchr(s, '\n', in.n - in.at);
		if (e != NULL) {
			size_t n = (size_t)(e - s);
			if (n >= HEAD_MAX || memchr(s, 0, n) != NULL)
				return false;
			in.at += n + 1;
			n -= n > 0 && s[n - 1] == '\r';
			memcpy(b, s, n);
			b[n] = '\0';
			return true;
		}
		if (in.n - in.at >= HEAD_MAX || !more())
			return false;
	}
}

/* The parameter key of a header's value ("form-data; name=\"file\"; filename=\"x\"") in v. */
static bool param(const char *s, const char *key, char *v, size_t vlen)
{
	while ((s = strchr(s, ';')) != NULL) {
		s++;
		s += strspn(s, " \t");
		size_t k = strcspn(s, "=; \t");
		bool ours = k == strlen(key) && strncasecmp(s, key, k) == 0;
		s += k;
		if (*s != '=')
			continue;
		s++;
		size_t o = 0;
		if (*s == '"') {
			for (s++; *s && *s != '"'; s++) {
				if (*s == '\\' && s[1] != '\0')
					s++;
				if (ours && o + 1 < vlen)
					v[o++] = *s;
			}
			if (*s != '"')
				return false;
			s++;
		} else {
			size_t n = strcspn(s, "; \t");
			for (size_t i = 0; ours && i < n && o + 1 < vlen; i++)
				v[o++] = s[i];
			s += n;
		}
		if (ours) {
			v[o] = '\0';
			return true;
		}
	}
	return false;
}

/* A part's headers: 1: it is the file, its name in name; 0: another; -1: broken. */
static int part_head(char *name, size_t nlen)
{
	static char l[HEAD_MAX];
	size_t all = 0;
	bool file = false;
	name[0] = '\0';
	while (head_line(l)) {
		all += strlen(l) + 2;
		if (l[0] == '\0')
			return file;
		if (all > HEAD_MAX)
			return -1;
		char v[16];
		if (strncasecmp(l, "Content-Disposition:", 20) != 0)
			continue;
		file = param(l, "name", v, sizeof v) && strcmp(v, "file") == 0;
		if (!param(l, "filename", name, nlen))
			name[0] = '\0';
	}
	return -1;
}

static int not_taken(const char *why)
{
	if (in.status != 0)
		fail(in.status, "%s", in.why);
	else
		fail(400, "not an upload this takes: %s", why);
	drain();
	return 1;
}

static int store_failed(int e)
{
	if (e == ENOSPC)
		fail(507, "%s", RSTORE_FULL_TEXT);
	else
		fail(500, "the store: %s", strerror(e));
	drain();
	return 1;
}

static struct rstore_up up = {.fd = -1};

static void on_stop(int sig)
{
	(void)sig;
	if (up.fd >= 0)
		unlinkat(up.dir, up.tmp, 0);
	_exit(1);
}

static int put(int dir, const char *length, const char *type)
{
	int64_t used, avail, total, size = 0;
	char b[BOUNDARY_MAX + 2], given[1024], name[RSTORE_NAME_MAX + 1], j[RSTORE_NAME_MAX * 6 + 80];
	in.left = strtoll(length, NULL, 10);
	in.early = true;
	if (rstore_usage(dir, &used, &avail, &total) != 0)
		return store_failed(errno);
	if (in.left < 0 || in.left > avail + WEBFILE_OVERHEAD)
		return store_failed(ENOSPC);
	pace_start(in.left);
	if (strncasecmp(type, "multipart/form-data", 19) != 0 || strchr("; \t", type[19]) == NULL)
		return not_taken("request Content-Type isn't multipart/form-data");
	if (!param(type, "boundary", b, sizeof b) || b[0] == '\0' || strlen(b) > BOUNDARY_MAX)
		return not_taken("no multipart boundary param in Content-Type");
	ndelim = (size_t)sprintf(delim, "\r\n--%s", b);
	memcpy(in.b, "\r\n", 2); /* the first delimiter has no line before it */
	in.n = 2;
	int64_t skipped = 0;
	for (;;) {
		if (part_data(NULL, &skipped) != 0)
			return not_taken("unexpected EOF");
		while (in.n - in.at < 2)
			if (!more())
				return not_taken("unexpected EOF");
		if (memcmp(in.b + in.at, "--", 2) == 0)
			return not_taken("no part named \"file\"");
		static char rest[HEAD_MAX];
		if (!head_line(rest) || rest[strspn(rest, " \t")] != '\0')
			return not_taken("a malformed part");
		int k = part_head(given, sizeof given);
		if (k < 0)
			return not_taken("a malformed part");
		if (k == 1)
			break;
		/* a part without content: its delimiter's CR LF is the blank line's */
		if (in.at >= 2)
			in.at -= 2;
	}
	if (rstore_clean(given, strlen(given), name) == NULL) {
		fail(400, "%s", RSTORE_NAME_TEXT);
		drain();
		return 1;
	}
	if (rstore_create(dir, &up) != 0)
		return store_failed(errno);
	int r = part_data(&up, &size);
	if (r != 0) {
		int e = errno;
		rstore_abort(&up);
		return r > 0 ? not_taken("unexpected EOF") : store_failed(e);
	}
	if (rstore_flush(&up) != 0)
		return store_failed(errno);
	pace.until = 0;
	if (!may_be_kept()) { /* looked at when it is kept, not only when it began */
		rstore_abort(&up);
		return not_taken("");
	}
	if (rstore_commit(&up, name) != 0)
		return store_failed(errno);
	done("uploaded %s (%lld bytes)", name, (long long)size);
	size_t n = (size_t)sprintf(j, "{\"name\":");
	n += quote(j + n, name);
	n += (size_t)sprintf(j + n, ",\"size\":%lld}\n", (long long)size);
	bool ok = head(201, "application/json", (long long)n, "") && out(j, n);
	drain();
	return ok ? 0 : 1;
}

int webfile(int argc, char **argv)
{
	static const int sigs[] = {SIGTERM, SIGHUP, SIGINT};
	if (argc < 2)
		return 2;
	struct sigaction sa = {.sa_handler = on_stop};
	for (int i = 0; i < 3; i++)
		sigaction(sigs[i], &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	const char *op = argv[1];
	int dir = rstore_dir(argv[0]);
	if (dir < 0)
		return fail(409, "the store is not mounted (the internal USB drive is not prepared, or the service is off)");
	if (argc == 2 && strcmp(op, "list") == 0)
		return list(dir);
	if (argc == 3 && (strcmp(op, "get") == 0 || strcmp(op, "head") == 0))
		return get(dir, argv[2], op[0] == 'g');
	if (argc == 3 && strcmp(op, "rm") == 0)
		return rm(dir, argv[2]);
	if (argc == 4 && strcmp(op, "put") == 0)
		return put(dir, argv[2], argv[3]);
	return 2;
}
