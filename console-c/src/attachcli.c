/* SPDX-License-Identifier: GPL-2.0-only */
/* attachcli: see attachcli.h. The model is console/cmd/con-attach/main.go and attach.Dial;
 * the copies' goroutines become one poll loop. */
#include "attachcli.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "attachd.h"
#include "gojson.h"
#include "safefile.h"
#include "syslabel.h"
#include "users.h"

#define DIAL_MS 5000    /* Go's DialTimeout */
#define ANSWER_MS 10000 /* the read deadline for the answer */
#define SIGNAL_MS 25000 /* the same for a signal's: it comes when that has been sent */
#define ANSWER_MAX 256
#define LEAVE_KEY 0x1d  /* Ctrl-] */
#define COPY_SIZE 32768 /* io.Copy's buffer */

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* ---- SSH_CONNECTION ---- */

/* strings.Fields: the next field of s from *pos (Go's unicode.IsSpace between), as [*start,
 * *end); false when there is none. */
static bool next_field(const char *s, size_t len, size_t *pos, size_t *start, size_t *end)
{
	const unsigned char *u = (const unsigned char *)s;
	size_t i = *pos, w;
	while (i < len && go_is_space(go_utf8_rune(u + i, len - i, &w)))
		i += w;
	if (i >= len)
		return false;
	*start = i;
	while (i < len && !go_is_space(go_utf8_rune(u + i, len - i, &w)))
		i += w;
	*end = *pos = i;
	return true;
}

int attach_ssh_port(const char *conn, int *port, char *err, size_t errlen)
{
	size_t len = strlen(conn), pos = 0, st[5], en[5];
	int nf = 0;
	while (nf < 5 && next_field(conn, len, &pos, &st[nf], &en[nf]))
		nf++;
	if (nf != 4) {
		struct buf q = {0};
		go_quote_bytes(&q, conn, len);
		fail(err, errlen, "not an SSH connection to a port (SSH_CONNECTION is %s)",
		     q.oom ? "\"?\"" : buf_str(&q));
		buf_free(&q);
		return -1;
	}
	char f3[64];
	size_t n = en[3] - st[3];
	int p;
	bool ok = n < sizeof f3;
	if (ok) {
		memcpy(f3, conn + st[3], n);
		f3[n] = '\0';
		ok = go_atoi(f3, &p) == 0 && p >= ATTACH_FIRST_SSH_PORT &&
		     p < ATTACH_FIRST_SSH_PORT + USERS_MAX_PORTS;
	}
	if (!ok)
		return fail(err, errlen, "TCP port %.*s is not one of the device ports' (%d to %d)",
			    (int)n, conn + st[3], ATTACH_FIRST_SSH_PORT,
			    ATTACH_FIRST_SSH_PORT + USERS_MAX_PORTS - 1);
	*port = p - ATTACH_FIRST_SSH_PORT + 1;
	return 0;
}

/* ---- attach.Dial ---- */

static int64_t mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Wait until fd has events, until the monotonic time deadline: 1, 0 on the deadline, -1. */
static int wait_fd(int fd, short events, int64_t deadline)
{
	for (;;) {
		int64_t left = deadline - mono_ms();
		if (left <= 0)
			return 0;
		struct pollfd p = {fd, events, 0};
		int r = poll(&p, 1, left > 60000 ? 60000 : (int)left);
		if (r > 0)
			return 1;
		if (r < 0 && errno != EINTR)
			return -1;
	}
}

/* Connect to the service at path and send it the line req: a non-blocking descriptor, or -1. */
static int ask(const char *path, const char *req, char *err, size_t errlen)
{
	/* Go's net errors name the connection's ends: "dial unix PATH", "read unix @->PATH"
	 * (an unnamed local end is "@") */
	struct sockaddr_un sa = {.sun_family = AF_UNIX};
	if (strlen(path) >= sizeof sa.sun_path)
		return fail(err, errlen, "cannot reach the console service: dial unix %s: %s", path,
			    safefile_errstr(EINVAL));
	memcpy(sa.sun_path, path, strlen(path));
	int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return fail(err, errlen, "cannot reach the console service: dial unix %s: socket: %s",
			    path, safefile_errstr(errno));
	if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
		int e = errno;
		if (e == EINPROGRESS || e == EINTR) {
			int w = wait_fd(fd, POLLOUT, mono_ms() + DIAL_MS);
			socklen_t sl = sizeof e;
			if (w == 0) {
				close(fd);
				return fail(err, errlen, "cannot reach the console service: dial unix %s: "
					    "i/o timeout", path);
			}
			if (w < 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &sl) != 0)
				e = errno;
		}
		if (e != 0) {
			close(fd);
			return fail(err, errlen, "cannot reach the console service: dial unix %s: "
				    "connect: %s", path, safefile_errstr(e));
		}
	}
	for (size_t off = 0, k = strlen(req); off < k;) {
		ssize_t w = send(fd, req + off, k - off, MSG_NOSIGNAL);
		if (w > 0) {
			off += (size_t)w;
		} else if (w < 0 && errno == EAGAIN && wait_fd(fd, POLLOUT, mono_ms() + DIAL_MS) > 0) {
			continue;
		} else if (!(w < 0 && errno == EINTR)) {
			int e = w < 0 ? errno : EIO;
			close(fd);
			return fail(err, errlen, "write unix @->%s: write: %s", path, safefile_errstr(e));
		}
	}
	return fd;
}

/* The service's answer, as far as it has come. */
struct answer {
	char line[ANSWER_MAX + 2];
	size_t len;
};

/* Read on: 1 when it is there and "OK" (a->line is what follows "OK "), 0 if there is more to
 * come, -1 with the service's reason, or what went wrong, in err. */
static int answer_read(int fd, const char *path, struct answer *a, char *err, size_t errlen)
{
	for (;;) {
		char ch; /* a byte at a time: what follows it is the device's */
		ssize_t r = recv(fd, &ch, 1, 0);
		if (r == 1) {
			if (ch == '\n')
				break;
			a->line[a->len++] = ch;
			if (a->len > ANSWER_MAX)
				return fail(err, errlen, "the console service's answer makes no sense");
			continue;
		}
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0 && errno == EAGAIN)
			return 0;
		if (r == 0)
			return fail(err, errlen, "no answer from the console service: EOF");
		return fail(err, errlen, "no answer from the console service: read unix @->%s: "
			    "read: %s", path, safefile_errstr(errno));
	}
	a->line[a->len] = '\0';
	if (a->len >= 3 && memcmp(a->line, "OK ", 3) == 0) {
		memmove(a->line, a->line + 3, a->len - 2);
		return 1;
	}
	if (a->len >= 4 && memcmp(a->line, "ERR ", 4) == 0)
		return fail(err, errlen, "%.*s", (int)(a->len - 4), a->line + 4);
	return fail(err, errlen, "the console service's answer makes no sense");
}

static int no_answer(const char *path, char *err, size_t errlen)
{
	return fail(err, errlen, "no answer from the console service: read unix @->%s: i/o timeout",
		    path);
}

/* As wait_fd for the answer, while somebody is there: -1 too when the other end of stdout has gone
 * (sshd's, when the connection ends: without a terminal it sends no signal). */
static int wait_attended(int fd, int64_t deadline)
{
	for (;;) {
		int64_t left = deadline - mono_ms();
		if (left <= 0)
			return 0;
		struct pollfd p[2] = {{fd, POLLIN, 0}, {1, 0, 0}};
		int r = poll(p, 2, (int)left);
		if (r < 0 && errno != EINTR)
			return -1;
		if (r > 0 && p[0].revents != 0)
			return 1;
		if (r > 0 && (p[1].revents & (POLLERR | POLLHUP))) {
			errno = EPIPE;
			return -1;
		}
		if (r > 0) { /* no stdout at all */
			return wait_fd(fd, POLLIN, deadline);
		}
	}
}

/* Ask req and wait ms for the answer: the descriptor with the "OK" in *a, or -1. */
static int ask_wait(const char *path, const char *req, long ms, bool attended, struct answer *a, char *err,
		    size_t errlen)
{
	int fd = ask(path, req, err, errlen);
	if (fd < 0)
		return -1;
	int64_t deadline = mono_ms() + ms;
	int r;
	while ((r = answer_read(fd, path, a, err, errlen)) == 0) {
		int w = attended ? wait_attended(fd, deadline) : wait_fd(fd, POLLIN, deadline);
		if (w > 0)
			continue;
		r = w == 0 ? no_answer(path, err, errlen)
			   : fail(err, errlen, "no answer from the console service: read unix @->%s: "
				  "read: %s", path, safefile_errstr(errno));
		break;
	}
	if (r < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int attach_dial(const char *path, int n, char *name, size_t namelen, char *err,
		size_t errlen)
{
	char req[32];
	struct answer a = {.len = 0};
	snprintf(req, sizeof req, "ATTACH %d\n", n);
	int fd = ask_wait(path, req, ANSWER_MS, false, &a, err, errlen);
	if (fd < 0)
		return -1;
	fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
	snprintf(name, namelen, "%s", a.line);
	return fd;
}

/* The ports that the person may open, on stdout. */
static void list_ports(const char *path)
{
	char err[1024], line[256];
	struct answer a = {.len = 0};
	int fd = ask_wait(path, "PORTS\n", ANSWER_MS, false, &a, err, sizeof err), count = 0, got = 0;
	struct buf b = {0};
	if (fd >= 0) {
		fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
		setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &(struct timeval){.tv_sec = ANSWER_MS / 1000}, sizeof(struct timeval));
		FILE *f = fdopen(fd, "r");
		bool ok = f != NULL && go_atoi(a.line, &count) == 0;
		while (ok && got < count && fgets(line, sizeof line, f) != NULL) {
			char *p[4] = {line}, label[SYSLABEL_LEN];
			line[strcspn(line, "\n")] = '\0';
			int k = 1, n;
			for (char *t = line; k < 4 && (t = strchr(t, '\t')) != NULL; p[k++] = t)
				*t++ = '\0';
			if (k < 3 || go_atoi(p[0], &n) != 0)
				break;
			char state[24], text[256];
			snprintf(state, sizeof state, "%.4s%s", p[2], k > 3 ? ", watch only" : "");
			snprintf(text, sizeof text, "  %-7s %-4s %s", sys_label(n, label), state, p[1]);
			for (size_t end = strlen(text); end > 0 && text[end - 1] == ' ';)
				text[--end] = '\0';
			buf_addf(&b, "%s\n", text);
			got++;
		}
		if (f != NULL)
			fclose(f);
		else
			close(fd);
		if (!ok || got != count)
			fd = fail(err, sizeof err, "the console service's answer makes no sense");
	}
	if (fd < 0)
		fprintf(stderr, "no list of your ports: %s\n", err);
	else
		printf("%s%s", count > 0 ? "the ports you may open:\n" : "you may open no port\n", buf_str(&b));
	buf_free(&b);
}

/* ---- a command given to the SSH login ---- */

/* Go's attach.CommandHelp. */
static const char command_help[] =
	"con-ng: this port takes these commands:\n"
	"  break          send a break\n"
	"  sysrq LETTER   send a break, then LETTER (Linux's Magic SysRq):\n"
	"                 h help, w blocked tasks, t all tasks, m memory, l backtraces, f OOM killer,\n"
	"                 s sync, u remount read-only, e terminate all, i kill all, b reboot,\n"
	"                 o power off, c crash\n"
	"  dtr            drop DTR for a second (hang up)\n"
	"Nothing was sent to the device. Without a command you get the port's terminal.\n";

/* The address of SSH_CONNECTION, without a zone, or "-". */
static void ssh_from(char out[INET6_ADDRSTRLEN])
{
	const char *conn = getenv("SSH_CONNECTION");
	size_t n = conn != NULL ? strcspn(conn, " %") : 0;
	unsigned char a[16];
	if (n > 0 && n < INET6_ADDRSTRLEN) {
		memcpy(out, conn, n);
		out[n] = '\0';
		if (inet_pton(AF_INET, out, a) == 1 || inet_pton(AF_INET6, out, a) == 1)
			return;
	}
	strcpy(out, "-");
}

/* Go's attach.Command: the request for port n that words are, and what it is called; or false. */
static bool command_request(const char *words, int n, char *req, size_t len, char what[16])
{
	char from[INET6_ADDRSTRLEN];
	ssh_from(from);
	size_t all = strlen(words), pos = 0, st[3], en[3];
	int nf = 0;
	while (nf < 3 && next_field(words, all, &pos, &st[nf], &en[nf]))
		nf++;
#define FIELD_IS(i, s) (en[i] - st[i] == sizeof(s) - 1 && memcmp(words + st[i], s, sizeof(s) - 1) == 0)
	if (nf == 1 && FIELD_IS(0, "break")) {
		snprintf(what, 16, "break");
		snprintf(req, len, "BREAK %d %s\n", n, from);
	} else if (nf == 1 && FIELD_IS(0, "dtr")) {
		snprintf(what, 16, "DTR dropped");
		snprintf(req, len, "DTR %d %s\n", n, from);
	} else if (nf == 2 && FIELD_IS(0, "sysrq") && en[1] - st[1] == 1 &&
		   strchr(ATTACH_SYSRQ, words[st[1]]) != NULL) {
		snprintf(what, 16, "SysRq %c", words[st[1]]);
		snprintf(req, len, "SYSRQ %d %c %s\n", n, words[st[1]], from);
	} else {
		return false;
	}
#undef FIELD_IS
	return true;
}

/* Do what was given to the SSH login for port n: the exit status. */
static int command(const char *path, int n, const char *words)
{
	char req[ATTACH_LINE_MAX + 2], what[16], err[1024], called[SYSLABEL_LEN];
	struct answer a = {.len = 0};
	if (!command_request(words, n, req, sizeof req, what)) {
		fputs(command_help, stderr);
		return 2;
	}
	int fd = ask_wait(path, req, SIGNAL_MS, true, &a, err, sizeof err);
	if (fd < 0) {
		fprintf(stderr, "con-attach: %s: %s\n", sys_called(n, called), err);
		return 1;
	}
	close(fd);
	const char *label = strncmp(a.line, "sent ", 5) == 0 ? a.line + 5 : "";
	fprintf(stderr, "sent to %s%s%s: %s\n", sys_called(n, called), label[0] != '\0' ? ", " : "", label, what);
	return 0;
}

/* ---- the terminal ---- */

static struct termios saved;
static volatile sig_atomic_t armed; /* saved is to be put back */

static void restore(void)
{
	if (armed)
		(void)tcsetattr(0, TCSANOW, &saved); /* async-signal-safe */
}

static void on_signal(int sig)
{
	(void)sig;
	restore();
	_exit(0);
}

/* ---- the copies ---- */

/* Write all of b to fd; -1 if it cannot be. */
static int write_all(int fd, const unsigned char *b, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, b, n);
		if (w > 0) {
			b += w;
			n -= (size_t)w;
		} else if (w < 0 && errno == EAGAIN) {
			struct pollfd p = {fd, POLLOUT, 0};
			if (poll(&p, 1, -1) < 0 && errno != EINTR)
				return -1;
		} else if (!(w < 0 && errno == EINTR)) {
			return -1;
		}
	}
	return 0;
}

static volatile sig_atomic_t break_wanted;

static void on_break(int sig)
{
	(void)sig;
	break_wanted = 1;
}

/* The socket to stdout and stdin to the socket, until either ends; and the breaks SIGUSR1 asks
 * for (blocked but in the wait), each on a connection of its own. While one is being sent, no
 * typing is read or passed on. With leave, the second of two LEAVE_KEYs in a row ends it: true. The
 * first goes to the device at once. */
static bool copy(int fd, const char *path, int n, bool leave)
{
	bool last = false, left_it = false; /* the byte before was the key; the second has come */
	static unsigned char out[COPY_SIZE], in[4096];
	size_t in_off = 0, in_len = 0;
	int brk = -1; /* the break in hand, its answer and deadline */
	struct answer a = {.len = 0};
	int64_t deadline = 0;
	char req[32], err[1024];
	sigset_t usr1, open;
	snprintf(req, sizeof req, "BREAK %d\n", n);
	sigemptyset(&usr1);
	sigaddset(&usr1, SIGUSR1);
	sigprocmask(SIG_BLOCK, NULL, &open);
	sigdelset(&open, SIGUSR1);
	for (;;) {
		/* one that came before what was just read: looked for before that is passed on */
		static const struct timespec now;
		if (sigtimedwait(&usr1, NULL, &now) == SIGUSR1)
			break_wanted = 1;
		int r = 0;
		if (brk < 0 && break_wanted) {
			break_wanted = 0;
			a.len = 0;
			deadline = mono_ms() + SIGNAL_MS;
			r = brk = ask(path, req, err, sizeof err);
		} else if (brk >= 0) {
			r = answer_read(brk, path, &a, err, sizeof err);
			if (r == 0 && mono_ms() >= deadline)
				r = no_answer(path, err, sizeof err);
			if (r != 0) {
				close(brk);
				brk = -1;
			}
		}
		if (r < 0) {
			fprintf(stderr, "\r\n[no break sent: %s]\r\n", err);
			fflush(stderr);
		}
		if (brk < 0 && break_wanted)
			continue;
		if (brk < 0 && in_len > 0) {
			ssize_t w = send(fd, in + in_off, in_len, MSG_NOSIGNAL | MSG_DONTWAIT);
			if (w > 0) {
				in_off += (size_t)w;
				in_len -= (size_t)w;
			} else if (w < 0 && errno != EAGAIN && errno != EINTR) {
				return false;
			}
		}
		if (left_it && in_len == 0)
			return true;
		struct pollfd p[3] = {
			{fd, (short)(POLLIN | (brk < 0 && in_len > 0 ? POLLOUT : 0)), 0},
			{brk < 0 && in_len == 0 ? 0 : -1, POLLIN, 0},
			{brk, POLLIN, 0},
		};
		int64_t left = deadline - mono_ms();
		if (left < 0)
			left = 0;
		struct timespec t = {.tv_sec = left / 1000, .tv_nsec = left % 1000 * 1000000};
		if (ppoll(p, 3, brk >= 0 ? &t : NULL, &open) < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		if (p[0].revents & ~POLLOUT) {
			ssize_t k = read(fd, out, sizeof out);
			if (k == 0 || (k < 0 && errno != EINTR && errno != EAGAIN))
				return left_it;
			if (k > 0 && write_all(1, out, (size_t)k) != 0)
				return left_it;
		}
		if (p[1].revents != 0) {
			ssize_t k = read(0, in, sizeof in);
			if (k == 0 || (k < 0 && errno != EINTR && errno != EAGAIN))
				return false;
			in_off = 0;
			in_len = k > 0 ? (size_t)k : 0;
			for (size_t i = 0; leave && i < in_len; i++) {
				if (last && in[i] == LEAVE_KEY) {
					left_it = true;
					in_len = i;
				}
				last = in[i] == LEAVE_KEY;
			}
		}
	}
}

/* ---- the program ---- */

static const char usage_text[] =
	"usage: con-attach [-no-leave] PORT\n"
	"       con-attach [-no-leave] -ssh\n"
	"       con-attach        (the ports you may open)\n"
	"PORT: a serial port's number (3), or a defined system's label (NET-A to NET-P,\n"
	"any letter case) or number (101 to 116), or a USB console's (USB-1 to USB-16,\n"
	"201 to 216). Ctrl-] typed twice in a row leaves the port; with -no-leave it does\n"
	"not (what starts con-attach for an SSH login gives that). -ssh: the port of the\n"
	"SSH connection's TCP port.\n";

static void usage(void)
{
	fputs(usage_text, stderr);
}

/* Go's flag package's failf: its line, then the usage; exit 2. */
__attribute__((format(printf, 1, 2)))
static int flag_fail(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	usage();
	return 2;
}

/* strconv.ParseBool */
static int parse_bool(const char *s, bool *v)
{
	static const char *const yes[] = {"1", "t", "T", "TRUE", "true", "True"};
	static const char *const no[] = {"0", "f", "F", "FALSE", "false", "False"};
	for (int i = 0; i < 6; i++) {
		if (strcmp(s, yes[i]) == 0)
			return *v = true, 0;
		if (strcmp(s, no[i]) == 0)
			return *v = false, 0;
	}
	return -1;
}

int con_attach_main(int argc, char **argv)
{
	const char *socket_path = ATTACH_SOCKET;
	bool via_ssh = false, no_leave = false;
	if (argc > 1 && (strcmp(argv[1], "help") == 0 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
		fputs(usage_text, stdout);
		return 0;
	}
	/* flag.Parse */
	int i = 1;
	while (i < argc) {
		const char *s = argv[i];
		if (strlen(s) < 2 || s[0] != '-')
			break;
		int minuses = 1;
		if (s[1] == '-') {
			minuses = 2;
			if (s[2] == '\0') {
				i++;
				break;
			}
		}
		const char *name = s + minuses;
		if (name[0] == '\0' || name[0] == '-' || name[0] == '=')
			return flag_fail("bad flag syntax: %s", s);
		i++;
		const char *eq = strchr(name + 1, '=');
		size_t nlen = eq != NULL ? (size_t)(eq - name) : strlen(name);
		const char *value = eq != NULL ? eq + 1 : NULL;
		if (nlen == 6 && strncmp(name, "socket", 6) == 0) {
			if (value == NULL && i < argc)
				value = argv[i++];
			if (value == NULL)
				return flag_fail("flag needs an argument: -socket");
			socket_path = value;
		} else if ((nlen == 3 && strncmp(name, "ssh", 3) == 0) || (nlen == 8 && strncmp(name, "no-leave", 8) == 0)) {
			bool *flag = nlen == 3 ? &via_ssh : &no_leave;
			if (value == NULL) {
				*flag = true;
			} else if (parse_bool(value, flag) != 0) {
				struct buf q = {0};
				go_quote_bytes(&q, value, strlen(value));
				int rc = flag_fail("invalid boolean value %s for -%.*s: parse error",
						   q.oom ? "\"?\"" : buf_str(&q), (int)nlen, name);
				buf_free(&q);
				return rc;
			}
		} else if ((nlen == 1 && name[0] == 'h') || (nlen == 4 && strncmp(name, "help", 4) == 0)) {
			usage();
			return 0; /* flag.ErrHelp */
		} else {
			return flag_fail("flag provided but not defined: -%.*s", (int)nlen, name);
		}
	}
	int nargs = argc - i, n;
	char err[1024];
	if (via_ssh && nargs == 0) {
		const char *conn = getenv("SSH_CONNECTION");
		if (attach_ssh_port(conn != NULL ? conn : "", &n, err, sizeof err) != 0) {
			fprintf(stderr, "con-attach: %s\n", err);
			return 1;
		}
	} else if (!via_ssh && nargs == 1) {
		if (!sys_parse(argv[i], &n) || n < 1 || (n > USERS_MAX_PORTS && !port_own(n))) {
			struct buf q = {0};
			char a[SYSLABEL_LEN], z[SYSLABEL_LEN];
			go_quote_bytes(&q, argv[i], strlen(argv[i]));
			fprintf(stderr, "con-attach: %s is not a port: 1 to %d, a USB console, USB-1 to USB-%d (%d to %d), or a system, %s to %s (%d to %d)\n",
				q.oom ? "\"?\"" : buf_str(&q), USERS_MAX_PORTS, USB_MAX, USB_FIRST, USB_LAST, sys_label(SYS_FIRST, a),
				sys_label(SYS_LAST, z), SYS_FIRST, SYS_LAST);
			buf_free(&q);
			usage();
			return 2;
		}
	} else {
		usage();
		if (!via_ssh && nargs == 0)
			list_ports(socket_path);
		return 2;
	}

	const char *words = getenv("SSH_ORIGINAL_COMMAND");
	size_t pos = 0, from, to;
	if (words != NULL && next_field(words, strlen(words), &pos, &from, &to))
		return command(socket_path, n, words);

	/* a break asked for from here on waits for the session */
	sigset_t usr1;
	sigemptyset(&usr1);
	sigaddset(&usr1, SIGUSR1);
	sigprocmask(SIG_BLOCK, &usr1, NULL);
	struct sigaction brk = {.sa_handler = on_break};
	sigemptyset(&brk.sa_mask);
	sigaction(SIGUSR1, &brk, NULL);

	char name[ANSWER_MAX + 1], called[SYSLABEL_LEN];
	int fd = attach_dial(socket_path, n, name, sizeof name, err, sizeof err);
	if (fd < 0) {
		fprintf(stderr, "con-attach: %s: %s\n", sys_called(n, called), err);
		return 1;
	}

	/* A terminal is put in raw mode, so that every key goes to the device as it is, and
	 * put back whatever way this ends. */
	struct termios raw;
	bool tty = tcgetattr(0, &saved) == 0;
	if (tty) {
		raw = saved;
		raw.c_iflag &= ~(tcflag_t)(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
		raw.c_oflag &= ~(tcflag_t)OPOST;
		raw.c_lflag &= ~(tcflag_t)(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
		raw.c_cflag &= ~(tcflag_t)(CSIZE | PARENB);
		raw.c_cflag |= CS8;
		raw.c_cc[VMIN] = 1;
		raw.c_cc[VTIME] = 0;
		fprintf(stderr, "[%s: %s. %s]\r\n", sys_called(n, called), name,
			no_leave ? "To leave, close the connection (with ssh: Enter, then ~.)" : "Ctrl-] twice: leave");
		fflush(stderr);
	}
	struct sigaction sa = {.sa_handler = on_signal};
	sigemptyset(&sa.sa_mask);
	sigaddset(&sa.sa_mask, SIGHUP);
	sigaddset(&sa.sa_mask, SIGTERM);
	sigaddset(&sa.sa_mask, SIGINT);
	sigaction(SIGHUP, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);
	/* armed first: a signal between the two still puts the terminal back */
	if (tty) {
		armed = 1;
		if (tcsetattr(0, TCSANOW, &raw) != 0)
			armed = 0;
	}

	bool left = copy(fd, socket_path, n, tty && !no_leave);
	close(fd);
	restore();
	if (left)
		fputc('\n', stderr);
	return 0;
}
