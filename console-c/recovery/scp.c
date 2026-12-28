/* SPDX-License-Identifier: GPL-2.0-only */
/* scp: see scp.h. The model is console/cmd/con-recovery-shell/main.go. */
#include "scp.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "rstore.h"

#define REFUSAL "this account only takes scp and sftp to the recovery store\n"
#define BUF 8192

static struct {
	unsigned char b[BUF];
	size_t at, n;
} in;
static struct rstore_up up = {.fd = -1};
static int dir = -1;
/* Handled between a file's making and its commit: the upload is dropped. */
static sigset_t stops;

static void on_stop(int sig)
{
	(void)sig;
	if (up.fd >= 0)
		unlinkat(up.dir, up.tmp, 0);
	_exit(1);
}

static bool out(const void *p, size_t n)
{
	const char *s = p;
	while (n > 0) {
		struct pollfd f = {.fd = 1, .events = POLLOUT};
		if (poll(&f, 1, SCP_IDLE_S * 1000) == 0)
			return false;
		ssize_t w = write(1, s, n);
		if (w < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		if (w <= 0)
			return false;
		s += w;
		n -= (size_t)w;
	}
	return true;
}

/* More input in the empty buffer: false at the end, an error, or a client gone quiet. */
static bool fill(void)
{
	for (;;) {
		struct pollfd f = {.fd = 0, .events = POLLIN};
		int r = poll(&f, 1, SCP_IDLE_S * 1000);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return false;
		ssize_t n = read(0, in.b, sizeof in.b);
		if (n < 0 && (errno == EINTR || errno == EAGAIN))
			continue;
		in.at = 0;
		in.n = n > 0 ? (size_t)n : 0;
		return n > 0;
	}
}

static int byte(void)
{
	return in.at < in.n || fill() ? in.b[in.at++] : -1;
}

static bool ack(void)
{
	return out("", 1);
}

/* An error the client shows; the session goes on. */
__attribute__((format(printf, 1, 2)))
static bool warn(const char *fmt, ...)
{
	char b[4 * SCP_LINE_MAX + 300] = "\001scp: ";
	size_t n = strlen(b);
	va_list ap;
	va_start(ap, fmt);
	int k = vsnprintf(b + n, sizeof b - n - 1, fmt, ap);
	va_end(ap);
	n += k < 0 ? 0 : (size_t)k < sizeof b - n - 1 ? (size_t)k : sizeof b - n - 2;
	b[n++] = '\n';
	return out(b, n);
}

static int protocol_error(const char *why)
{
	warn("protocol error: %s", why);
	return 1;
}

/* A name the client gave, fit for a message: quoted if it holds more than printable ASCII. */
static const char *show(const char *name)
{
	static char q[4 * SCP_LINE_MAX + 8];
	bool plain = true;
	for (const char *s = name; *s; s++)
		plain = plain && *s > ' ' && *s <= '~';
	if (plain)
		return name;
	size_t o = 0;
	q[o++] = '"';
	for (const unsigned char *s = (const unsigned char *)name; *s && o < sizeof q - 8; s++) {
		if (*s == '"' || *s == '\\')
			o += (size_t)snprintf(q + o, sizeof q - o, "\\%c", *s);
		else if (*s >= ' ' && *s <= '~')
			q[o++] = (char)*s;
		else
			o += (size_t)snprintf(q + o, sizeof q - o, "\\x%02x", *s);
	}
	q[o++] = '"';
	q[o] = '\0';
	return q;
}

/* Up to the next newline, which is not kept; NULL or why not. A NUL in it becomes another
 * control character, which no name or number has either: it must not cut the text short. */
static const char *line(char b[SCP_LINE_MAX + 1])
{
	for (size_t n = 0;; n++) {
		int c = byte();
		if (c < 0)
			return "lost connection";
		if (n >= SCP_LINE_MAX)
			return "line too long";
		if (c == '\n') {
			b[n] = '\0';
			return NULL;
		}
		b[n] = c == 0 ? '\001' : (char)c;
	}
}

static bool is_store(const char *t)
{
	static const char *const s[] = {".", "./", "/", "files", "files/", "/files", "/files/"};
	for (size_t i = 0; i < sizeof s / sizeof s[0]; i++)
		if (strcmp(t, s[i]) == 0)
			return true;
	return false;
}

/* The store's name for the file a client names: a plain name, one leading "/" dropped, or
 * one under "files/" or "/files/". */
static const char *client_name(const char *n, char o[RSTORE_NAME_MAX + 1])
{
	static const char *const pre[] = {"/files/", "files/"};
	for (int i = 0; i < 2; i++)
		if (strncmp(n, pre[i], strlen(pre[i])) == 0) {
			n += strlen(pre[i]);
			return *n == '/' ? NULL : rstore_clean(n, strlen(n), o);
		}
	return rstore_clean(n, strlen(n), o);
}

/* A file that could not be stored: 1; a full store ends the session (*over). */
static int failed(const char *name, int e, bool *over)
{
	*over = !(e == ENOSPC ? warn(RSTORE_FULL_TEXT) : warn("%s: %s", name, strerror(e))) || e == ENOSPC;
	return 1;
}

/* The signals wait while the upload changes hands. */
static int create(void)
{
	sigprocmask(SIG_BLOCK, &stops, NULL);
	int r = rstore_create(dir, &up), e = errno;
	sigprocmask(SIG_UNBLOCK, &stops, NULL);
	errno = e;
	return r;
}

static int commit(const char *name)
{
	sigprocmask(SIG_BLOCK, &stops, NULL);
	int r = rstore_commit(&up, name), e = errno;
	sigprocmask(SIG_UNBLOCK, &stops, NULL);
	errno = e;
	return r;
}

/* One file, its C record's line given: 1 if it was not stored; *over: the session is over. */
static int receive_file(const char *target, const char *l, bool *over)
{
	char own[RSTORE_NAME_MAX + 1];
	*over = true;
	if (strlen(l) < 5 || strspn(l, "01234567") < 4)
		return protocol_error("bad mode");
	if (l[4] != ' ')
		return protocol_error("mode not delimited");
	const char *size = l + 5, *name = strchr(size, ' ');
	if (name == NULL)
		return protocol_error("size not delimited");
	size_t digits = strspn(size, "0123456789");
	errno = 0;
	long long left = strtoll(size, NULL, 10);
	if (digits == 0 || size + digits != name || errno != 0)
		return protocol_error("bad size");
	name++;
	if (target[0] != '\0') {
		name = target;
	} else if (rstore_clean(name, strlen(name), own) == NULL) {
		/* no go-ahead: the sender sends no data and goes on to its next file */
		*over = !warn("%s: %s", show(name), RSTORE_NAME_TEXT);
		return 1;
	} else {
		name = own;
	}
	if (create() != 0)
		return failed(name, errno, over);
	if (!ack())
		return 1;
	/* all of the data is read even once a write fails: the sender sends it anyway */
	int werr = 0;
	while (left > 0) {
		if (in.at == in.n && !fill())
			return 1;
		size_t k = in.n - in.at;
		if ((long long)k > left)
			k = (size_t)left;
		if (werr == 0 && rstore_write(&up, in.b + in.at, k) != 0)
			werr = errno;
		in.at += k;
		left -= (long long)k;
	}
	int end = byte();
	if (end < 0)
		return 1;
	if (end == 1 || end == 2) { /* the sender could not read all of it */
		char t[SCP_LINE_MAX + 1];
		line(t);
		rstore_abort(&up);
		*over = !warn("%s: the sender failed, not stored", name) || end == 2;
		return 1;
	}
	if (end != 0)
		return protocol_error("no end of data");
	if (werr != 0) {
		rstore_abort(&up);
		return failed(name, werr, over);
	}
	if (commit(name) != 0)
		return failed(name, errno, over);
	*over = !ack();
	return *over;
}

static bool times_ok(const char *l)
{
	for (int i = 0; i < 4; i++) {
		size_t n = strspn(l, "0123456789");
		if (n == 0 || l[n] != (i < 3 ? ' ' : '\0'))
			return false;
		l += n + 1;
	}
	return true;
}

/* The sink: files sent to the store. */
static int receive(const char *operand, bool dir_only)
{
	char target[RSTORE_NAME_MAX + 1] = ""; /* the one name every file is stored as, or "" */
	if (!is_store(operand)) {
		if (dir_only) {
			warn("%s: not a directory", show(operand));
			return 1;
		}
		if (client_name(operand, target) == NULL) {
			warn("%s: %s", show(operand), RSTORE_NAME_TEXT);
			return 1;
		}
	}
	if (!ack())
		return 1;
	for (int errs = 0;;) {
		char l[SCP_LINE_MAX + 1];
		int kind = byte();
		if (kind < 0)
			return errs;
		if (kind != 1 && kind != 2 && kind != 'T' && kind != 'C' && kind != 'D' && kind != 'E')
			return protocol_error("expected control record");
		const char *why = line(l);
		if (why != NULL)
			return protocol_error(why);
		switch (kind) {
		case 2: /* the sender's error, which it has shown */
			return 1;
		case 1:
			errs = 1;
			break;
		case 'T':
			if (!times_ok(l))
				return protocol_error("bad times");
			if (!ack())
				return 1;
			break;
		case 'C': {
			bool over;
			if (receive_file(target, l, &over) != 0)
				errs = 1;
			if (over)
				return errs;
			break;
		}
		default:
			if (!warn("directories are not taken"))
				return 1;
			errs = 1;
		}
	}
}

/* The source: one file of the store to the client. */
static int send_file(const char *operand)
{
	char name[RSTORE_NAME_MAX + 1], head[RSTORE_NAME_MAX + 40];
	int64_t left;
	if (byte() != 0)
		return 1;
	if (client_name(operand, name) == NULL) {
		warn("%s: %s", show(operand), RSTORE_NAME_TEXT);
		return 1;
	}
	int fd = rstore_open(dir, name, &left);
	if (fd < 0) {
		warn("%s: %s", name, errno == ENOENT ? "no such file" : "not a file of the store");
		return 1;
	}
	snprintf(head, sizeof head, "C0644 %lld %s\n", (long long)left, name);
	if (!out(head, strlen(head)) || byte() != 0)
		return 1;
	/* the size sent is kept to: if the file got shorter, the rest is zeros and the
	 * receiver is told instead of the end of data */
	bool cut = false;
	static char b[BUF];
	while (left > 0) {
		size_t k = left < BUF ? (size_t)left : BUF;
		ssize_t r = cut ? 0 : read(fd, b, k);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			cut = true;
			memset(b, 0, k);
			r = (ssize_t)k;
		}
		if (!out(b, (size_t)r))
			return 1;
		left -= r;
	}
	if (cut) {
		warn("%s: the file changed while it was sent", name);
		byte();
		return 1;
	}
	return ack() && byte() == 0 ? 0 : 1;
}

/* Exactly -c "scp [-v] [-p] [-d] -t|-f [--] OPERAND"; the flags may be run together. The
 * command is split on white space: no name the store takes has any, or a quote. */
static bool parse(int argc, char **argv, bool *sink, bool *dir_only, const char **operand)
{
	if (argc != 3 || strcmp(argv[1], "-c") != 0)
		return false;
	bool t = false, f = false;
	char *save = NULL, *w = strtok_r(argv[2], " \t\n\v\f\r", &save);
	if (w == NULL || strcmp(w, "scp") != 0)
		return false;
	while ((w = strtok_r(NULL, " \t\n\v\f\r", &save)) != NULL && w[0] == '-' && w[1] != '\0') {
		if (strcmp(w, "--") == 0) {
			w = strtok_r(NULL, " \t\n\v\f\r", &save);
			break;
		}
		for (const char *c = w + 1; *c; c++) {
			if (*c == 'd')
				*dir_only = true;
			else if (*c == 't')
				t = true;
			else if (*c == 'f')
				f = true;
			else if (*c != 'v' && *c != 'p')
				return false;
		}
	}
	*sink = t;
	*operand = w;
	return t != f && w != NULL && strtok_r(NULL, " \t\n\v\f\r", &save) == NULL;
}

int scp_shell(int argc, char **argv, const char *files)
{
	bool sink = false, dir_only = false;
	const char *operand = NULL;
	if (!parse(argc, argv, &sink, &dir_only, &operand)) {
		(void)!write(2, REFUSAL, strlen(REFUSAL));
		return 1;
	}
	sigemptyset(&stops);
	sigaddset(&stops, SIGTERM);
	sigaddset(&stops, SIGHUP);
	sigaddset(&stops, SIGINT);
	struct sigaction sa = {.sa_handler = on_stop, .sa_mask = stops};
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN); /* a client gone is a failed write */
	dir = rstore_dir(files);
	if (dir < 0) {
		warn("the store is not there");
		return 1;
	}
	int rc = sink ? receive(operand, dir_only) : send_file(operand);
	rstore_abort(&up);
	return rc;
}
