/* SPDX-License-Identifier: GPL-2.0-only */
/* telnet: see telnet.h. The model is console/internal/telnet/telnet.go. */
#include "telnet.h"

#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "sysfetch.h"

enum { IAC = 255, DONT = 254, DO = 253, WONT = 252, WILL = 251, SB = 250, BRK = 243, SE = 240 };
enum { O_BINARY = 0, O_ECHO = 1, O_SGA = 3, O_TTYPE = 24, O_NAWS = 31 };
enum { IN_DATA, IN_COMMAND, IN_OPTION, IN_SUB, IN_SUB_IAC };

/* The options taken on this side, and on the device's. */
static bool ours(unsigned char o)
{
	return o == O_BINARY || o == O_SGA || o == O_TTYPE || o == O_NAWS;
}

static bool theirs(unsigned char o)
{
	return o == O_BINARY || o == O_ECHO || o == O_SGA;
}

/* The answer being put together. */
struct out {
	unsigned char *p;
	size_t n;
};

static int reply(struct telnet *t, struct out *a, const unsigned char *b, size_t n)
{
	if (t->answers == TELNET_MAX_ANSWERS)
		return -1;
	t->answers++;
	memcpy(a->p + a->n, b, n);
	a->n += n;
	return 0;
}

static int reply3(struct telnet *t, struct out *a, unsigned char verb, unsigned char o)
{
	const unsigned char b[] = {IAC, verb, o};
	return reply(t, a, b, sizeof b);
}

static int option(struct telnet *t, struct out *a, unsigned char verb, unsigned char o)
{
	static const unsigned char size[] = {IAC, WILL, O_NAWS, IAC, SB, O_NAWS, 0, 80, 0, 24, IAC, SE};
	bool on = verb == WILL || verb == DO, his = verb == WILL || verb == WONT;
	if (his ? !theirs(o) : !ours(o)) /* a request is refused; what is off already needs no word */
		return on ? reply3(t, a, his ? DONT : WONT, o) : 0;
	bool *now = his ? &t->him[o] : &t->us[o];
	if (*now == on)
		return 0;
	*now = on;
	if (his)
		return reply3(t, a, on ? DO : DONT, o);
	if (on && o == O_NAWS)
		return reply(t, a, size, sizeof size);
	return reply3(t, a, on ? WILL : WONT, o);
}

/* A subnegotiation's end: the terminal's type is told, once it was agreed to. */
static int subnegotiated(struct telnet *t, struct out *a)
{
	static const unsigned char type[] = {IAC, SB, O_TTYPE, 0, 'x', 't', 'e', 'r', 'm', IAC, SE};
	if (t->sub_long || t->nsub != 2 || t->sub[0] != O_TTYPE || t->sub[1] != 1 || !t->us[O_TTYPE])
		return 0;
	return reply(t, a, type, sizeof type);
}

static void keep(struct telnet *t, unsigned char x)
{
	if (t->nsub == sizeof t->sub)
		t->sub_long = true;
	else
		t->sub[t->nsub++] = x;
}

long telnet_in(struct telnet *t, const unsigned char *b, size_t n, unsigned char *data, size_t *ndata,
	       unsigned char *answer, size_t cap, size_t *nanswer)
{
	struct out a = {answer, 0};
	size_t d = 0, i;
	int rc = 0;
	for (i = 0; i < n && rc == 0 && cap - a.n >= TELNET_ANSWER_MAX; i++) {
		unsigned char x = b[i];
		switch (t->state) {
		case IN_DATA:
			if (x == IAC) {
				t->state = IN_COMMAND;
				break;
			}
			if (x != 0 || !t->cr || t->him[O_BINARY])
				data[d++] = x;
			t->cr = x == '\r';
			break;
		case IN_OPTION:
			t->state = IN_DATA;
			rc = option(t, &a, t->verb, x);
			break;
		case IN_SUB:
			if (x == IAC)
				t->state = IN_SUB_IAC;
			else
				keep(t, x);
			break;
		case IN_SUB_IAC:
			if (x == IAC) {
				t->state = IN_SUB;
				keep(t, x);
				break;
			}
			if (x == SE) {
				t->state = IN_DATA;
				rc = subnegotiated(t, &a);
				break;
			}
			/* cut off by another command */
			/* fall through */
		default:
			t->state = IN_DATA;
			if (x == IAC) {
				data[d++] = x;
				t->cr = false;
			} else if (x >= WILL && x <= DONT) {
				t->state = IN_OPTION;
				t->verb = x;
			} else if (x == SB) {
				t->state = IN_SUB;
				t->nsub = 0;
				t->sub_long = false;
			}
		}
	}
	*ndata = d;
	*nanswer = a.n;
	return rc != 0 ? -1 : (long)i;
}

size_t telnet_out(const struct telnet *t, const unsigned char *b, size_t n, unsigned char *sent)
{
	size_t k = 0;
	for (size_t i = 0; i < n; i++) {
		sent[k++] = b[i];
		if (b[i] == IAC)
			sent[k++] = IAC;
		else if (b[i] == '\r' && !t->us[O_BINARY] && (i + 1 == n || b[i + 1] != '\n'))
			sent[k++] = 0;
	}
	return k;
}

/* ---- the program ---- */

long telnet_dial_ms = 15000;

#define PIECE 1024 /* read at once, from either side */

static volatile sig_atomic_t breaks;

static void on_break(int sig)
{
	(void)sig;
	breaks = 1;
}

static int64_t now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Connect: the descriptor (O_NONBLOCK), or -1 with why said. */
static int reach(const char *host, const char *port)
{
	struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV}, *res = NULL;
	const int64_t until = now_ms() + telnet_dial_ms;
	int fd = -1, left = 0, e = 0, r = getaddrinfo(host, port, &hints, &res);
	if (r != 0 || res == NULL) {
		fprintf(stderr, "%s: %s\n", host, gai_strerror(r));
		return -1;
	}
	for (struct addrinfo *a = res; a != NULL; a = a->ai_next)
		left++;
	for (struct addrinfo *a = res; a != NULL && fd < 0; a = a->ai_next, left--) {
		int64_t now = now_ms();
		fd = sysfetch_dial(a, now + (until > now ? (until - now) / left : 0));
		if (fd < 0 && e == 0)
			e = errno;
	}
	freeaddrinfo(res);
	if (fd < 0) {
		fprintf(stderr, "connect to %s, TCP port %s: %s\n", host, port, strerror(e));
		return -1;
	}
	/* A device that is gone is found out: asked after a minute without a word, given up after
	 * another. Its urgent byte (the Synch's DM) stays in its place among the others. */
	static const int on = 1, idle = 60, every = 15, count = 4;
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &every, sizeof every);
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof count);
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
	setsockopt(fd, SOL_SOCKET, SO_OOBINLINE, &on, sizeof on);
	return fd;
}

/* All of b to the terminal. */
static bool tell(const unsigned char *b, size_t n)
{
	while (n > 0) {
		ssize_t w = write(STDOUT_FILENO, b, n);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return false;
		b += w;
		n -= (size_t)w;
	}
	return true;
}

struct session {
	int fd;
	struct telnet t;
	bool heard;
	unsigned char out[4 * PIECE]; /* for the device, not sent yet */
	size_t nout;
};

/* Send what the device takes now. */
static bool sent(struct session *s)
{
	if (s->nout == 0)
		return true;
	ssize_t w = send(s->fd, s->out, s->nout, MSG_NOSIGNAL);
	if (w < 0)
		return errno == EAGAIN || errno == EINTR;
	s->nout -= (size_t)w;
	memmove(s->out, s->out + w, s->nout);
	return true;
}

/* What the device sent: -1 to go on, else how it ended. */
static int from_device(struct session *s)
{
	unsigned char b[PIECE], data[PIECE];
	/* As much is read as there is room to answer, whatever it holds: an answer is at most
	 * TELNET_ANSWER_MAX bytes for at least 3, and telnet_in wants room for one more. */
	size_t room = ((sizeof s->out - s->nout) / TELNET_ANSWER_MAX - 1) * 3;
	ssize_t n = recv(s->fd, b, room < sizeof b ? room : sizeof b, 0);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return -1;
	if (n < 0)
		perror("read");
	if (n <= 0)
		return n < 0 ? TELNET_END_LOST : TELNET_END_CLOSED;
	s->heard = true;
	for (size_t at = 0; at < (size_t)n;) {
		size_t nd, na;
		long k = telnet_in(&s->t, b + at, (size_t)n - at, data, &nd, s->out + s->nout, sizeof s->out - s->nout, &na);
		s->nout += na;
		if (!tell(data, nd))
			return TELNET_END_CLOSED;
		if (k <= 0) {
			(void)sent(s);
			return TELNET_END_NEGOTIATING;
		}
		at += (size_t)k;
	}
	return -1;
}

static int session(struct session *s, const sigset_t *open)
{
	static const unsigned char brk[] = {IAC, BRK};
	for (;;) {
		if (breaks && s->nout + sizeof brk <= sizeof s->out) {
			breaks = 0;
			memcpy(s->out + s->nout, brk, sizeof brk);
			s->nout += sizeof brk;
		}
		if (!sent(s)) {
			perror("write");
			return TELNET_END_LOST;
		}
		/* What is typed waits in the terminal while the device takes nothing; what the
		 * device sends does not wait for that, while there is room to answer it. */
		bool hear = sizeof s->out - s->nout >= 2 * TELNET_ANSWER_MAX;
		struct pollfd p[2] = {{s->fd, (short)((hear ? POLLIN : 0) | (s->nout > 0 ? POLLOUT : 0)), 0},
				      {STDIN_FILENO, s->nout == 0 ? POLLIN : 0, 0}};
		if (ppoll(p, 2, NULL, open) < 0) { /* the break comes only here */
			if (errno == EINTR)
				continue;
			return TELNET_END_LOST;
		}
		if (p[1].revents != 0) {
			unsigned char typed[PIECE];
			ssize_t n = p[1].revents & POLLIN ? read(STDIN_FILENO, typed, sizeof typed) : 0;
			if (n == 0 || (n < 0 && errno != EINTR && errno != EAGAIN))
				return TELNET_END_CLOSED; /* the service has gone, or is done with it */
			if (n > 0)
				s->nout = telnet_out(&s->t, typed, (size_t)n, s->out);
		}
		if (p[0].revents != 0 && hear) {
			int how = from_device(s);
			if (how >= 0)
				return how;
		} else if (p[0].revents & (POLLERR | POLLHUP)) {
			return TELNET_END_LOST;
		}
	}
}

int telnet_serve(int fd)
{
	static struct session s;
	struct sigaction sa = {.sa_handler = on_break};
	sigset_t held, open;
	s = (struct session){.fd = fd};
	sigemptyset(&held);
	sigaddset(&held, TELNET_BREAK_SIGNAL);
	sigprocmask(SIG_BLOCK, &held, &open);
	sigdelset(&open, TELNET_BREAK_SIGNAL);
	sigaction(TELNET_BREAK_SIGNAL, &sa, NULL);
	int how = session(&s, &open);
	close(fd);
	return how | (s.heard ? TELNET_HEARD : 0);
}

int telnet_main(const char *host, const char *port)
{
	int fd = reach(host, port);
	if (fd < 0)
		return TELNET_END_NO_ANSWER;
	signal(TELNET_BREAK_SIGNAL, on_break); /* one asked for from now on is sent */
	(void)!write(STDERR_FILENO, TELNET_CONNECTED, sizeof TELNET_CONNECTED - 1);
	return telnet_serve(fd);
}
