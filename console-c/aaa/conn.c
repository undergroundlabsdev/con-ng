/* SPDX-License-Identifier: GPL-2.0-only */
/* conn: see conn.h. */
#include "conn.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "aaawire.h"
#include "safefile.h"

/* One wait: short, so that a process that was not running meanwhile (it cannot tell when)
 * counts no more than this as the server's silence. */
#define SLICE_MS 100

static int64_t waited;              /* conn_now */
static int64_t over = INT64_MAX;    /* conn_start's end, in real time */
static bool late;
static int64_t whole = INT64_MAX, worked; /* conn_start's ms, and conn_work then */
static int64_t quiet;               /* how long nothing has come, in the wait under way */
static bool cut;                    /* spare has come to its end in a wait */

static int64_t real_now(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int64_t conn_now(void)
{
	return waited;
}

void conn_start(int64_t ms)
{
	over = real_now() + ms;
	late = cut = false;
	whole = ms;
	worked = conn_work();
}

int64_t conn_work(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int64_t conn_used(void)
{
	return conn_work() - worked;
}

pid_t conn_fork(void)
{
	const int64_t used = conn_used();
	pid_t pid = fork();
	if (pid == 0)
		worked = conn_work() - used; /* its processor clock starts at nothing */
	return pid;
}

void conn_join(int64_t now, int64_t used, bool was_late)
{
	waited = now;
	worked = conn_work() - used;
	late = late || was_late;
}

/* What is left of conn_start's time on a unit with nothing else to do; a twentieth is kept for
 * its everyday work. */
static int64_t spare(void)
{
	return whole - whole / 20 - waited - conn_used();
}

bool conn_fits(int64_t work)
{
	return work + CONN_SHORT_MS <= spare();
}

bool conn_late(void)
{
	return late;
}

void conn_give_up(void)
{
	late = true;
}

/* The milliseconds to wait at once, from now, for a deadline, 0 when there are none; *t: now. */
static int64_t may_wait(int64_t deadline, int64_t *t)
{
	int64_t left = deadline - waited;
	*t = real_now();
	if (left <= 0)
		return 0;
	if (*t >= over) {
		late = true;
		return 0;
	}
	int64_t room = spare();
	if (room <= 0) {
		/* cut short: silent only if nothing at all came for a while */
		if (!cut && quiet < CONN_QUIET_MS)
			late = true;
		cut = true;
		return 0;
	}
	if (left > room)
		left = room;
	if (left > over - *t)
		left = over - *t;
	return left < SLICE_MS ? left : SLICE_MS;
}

/* A wait of at most ms that began at t is over. */
static void have_waited(int64_t t, int64_t ms)
{
	int64_t took = real_now() - t;
	took = took < ms ? took : ms;
	waited += took;
	quiet += took;
}

void conn_random(void *out, size_t n)
{
	uint8_t *p = out;
	while (n > 0) {
		ssize_t k = getrandom(p, n, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			_exit(1);
		p += k;
		n -= (size_t)k;
	}
}

int conn_wait(int fd, short events, int64_t deadline)
{
	quiet = 0;
	for (;;) {
		int64_t t, left = may_wait(deadline, &t);
		struct pollfd p = {.fd = fd, .events = events};
		int r = poll(&p, 1, (int)left);
		int e = errno;
		have_waited(t, left);
		if (r > 0)
			return 0;
		if (r < 0 && e != EINTR)
			return -1;
		if (r == 0 && left == 0)
			return -1; /* looked at once more, all the same */
	}
}

/* ---- names ---- */

/* A lookup that may outlive its deadline (the resolver has timeouts of its own): on a
 * thread that is left behind then, with what it uses; the process ends soon after. */
struct lookup {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	int done, rc;
	char host[AAA_SERVER_MAX + 1], port[AAA_SERVER_MAX + 1];
	struct addrinfo hints, *res;
};

static void *look(void *arg)
{
	struct lookup *l = arg;
	struct addrinfo *res = NULL;
	int rc = getaddrinfo(l->host, l->port, &l->hints, &res);
	pthread_mutex_lock(&l->mu);
	l->rc = rc;
	l->res = res;
	l->done = 1;
	pthread_cond_signal(&l->cv);
	pthread_mutex_unlock(&l->mu);
	return NULL;
}

/* Whether the unit lacks the descriptors a lookup takes (a file and two sockets at most: Go's
 * noRoom): the C library then says "no such host", or another thing that is not so. */
static bool no_room(void)
{
	int fd[3], n = 0, e = 0;
	while (n < 3 && e == 0) {
		fd[n] = open("/dev/null", O_RDONLY | O_CLOEXEC);
		if (fd[n] < 0)
			e = errno;
		else
			n++;
	}
	while (n > 0)
		close(fd[--n]);
	return e == EMFILE || e == ENFILE || e == ENOMEM;
}

/* 0 and *res; an EAI_ code; or -1000 when the deadline came first. */
static int lookup(const char *host, const char *port, int type, int64_t deadline,
		  struct addrinfo **res)
{
	struct addrinfo h = {.ai_socktype = type, .ai_flags = AI_NUMERICHOST};
	int rc = getaddrinfo(host, port, &h, res);
	if (rc == EAI_MEMORY)
		conn_give_up();
	if (rc != EAI_NONAME)
		return rc;
	struct lookup *l = calloc(1, sizeof *l);
	if (l == NULL) {
		conn_give_up(); /* the unit's want, not the server's silence */
		return EAI_MEMORY;
	}
	l->hints = h;
	l->hints.ai_flags = 0;
	snprintf(l->host, sizeof l->host, "%s", host);
	snprintf(l->port, sizeof l->port, "%s", port);
	pthread_condattr_t ca;
	pthread_condattr_init(&ca);
	pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	pthread_mutex_init(&l->mu, NULL);
	pthread_cond_init(&l->cv, &ca);
	pthread_attr_t at;
	pthread_attr_init(&at);
	pthread_attr_setstacksize(&at, 128 * 1024);
	pthread_t th;
	if (pthread_create(&th, &at, look, l) != 0) {
		free(l);
		conn_give_up();
		return EAI_MEMORY;
	}
	pthread_mutex_lock(&l->mu);
	int64_t t, left;
	quiet = 0;
	while (!l->done && (left = may_wait(deadline, &t)) > 0) {
		int64_t end = t + left;
		struct timespec ts = {.tv_sec = (time_t)(end / 1000), .tv_nsec = (long)(end % 1000) * 1000000};
		int w = 0;
		while (!l->done && w == 0)
			w = pthread_cond_timedwait(&l->cv, &l->mu, &ts);
		have_waited(t, left);
	}
	rc = l->done ? l->rc : -1000;
	*res = l->done ? l->res : NULL;
	const bool done = l->done != 0;
	pthread_mutex_unlock(&l->mu);
	if (done) {
		pthread_join(th, NULL); /* ldap.c's fence is for the threads there are: none is left */
		free(l);
	} else {
		pthread_detach(th); /* l is the thread's too: left */
	}
	return rc;
}

static int connect_one(const struct addrinfo *a, int64_t deadline)
{
	int fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
	if (fd < 0) {
		if (errno == ENOMEM || errno == ENOBUFS || errno == ENFILE || errno == EMFILE)
			conn_give_up();
		return -1;
	}
	int e = 0;
	if (connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
		e = errno;
		if (e == EINPROGRESS) {
			socklen_t n = sizeof e;
			if (conn_wait(fd, POLLOUT, deadline) != 0)
				e = ETIMEDOUT;
			else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n) != 0)
				e = errno;
		}
	}
	if (e == 0)
		return fd;
	close(fd);
	errno = e;
	return -1;
}

int conn_dial(const char *server, int type, int64_t deadline, char err[CONN_ERR_MAX])
{
	const char *net = type == SOCK_DGRAM ? "udp" : "tcp", *port;
	char host[AAA_SERVER_MAX + 1];
	if (strlen(server) > AAA_SERVER_MAX || !aaa_split(server, host, &port)) {
		snprintf(err, CONN_ERR_MAX, "dial %s: address %.300s: missing port in address", net, server);
		return -1;
	}
	struct addrinfo *res = NULL;
	int rc = conn_now() >= deadline ? -1000 : lookup(host, port, type, deadline, &res);
	if (rc != 0) {
		if (rc == EAI_MEMORY || no_room())
			conn_give_up();
		snprintf(err, CONN_ERR_MAX, "dial %s: lookup %.253s: %s", net, host,
			 rc == -1000 ? "i/o timeout" : rc == EAI_NONAME ? "no such host"
			 : rc == EAI_SERVICE ? "unknown port" : gai_strerror(rc));
		return -1;
	}
	int n = 0, fd = -1;
	for (const struct addrinfo *a = res; a != NULL; a = a->ai_next)
		n++;
	for (const struct addrinfo *a = res; a != NULL && fd < 0; a = a->ai_next, n--) {
		int64_t now = conn_now();
		if (now >= deadline)
			break;
		errno = ETIMEDOUT;
		fd = connect_one(a, now + (deadline - now + n - 1) / n);
	}
	int e = fd < 0 && conn_now() >= deadline ? ETIMEDOUT : errno;
	freeaddrinfo(res);
	if (fd >= 0)
		return fd;
	if (e == ETIMEDOUT)
		snprintf(err, CONN_ERR_MAX, "dial %s %.300s: i/o timeout", net, server);
	else
		snprintf(err, CONN_ERR_MAX, "dial %s %.300s: connect: %s", net, server, safefile_errstr(e));
	return -1;
}

/* ---- the plain stream ---- */

static int plain_read(struct conn *c, void *buf, size_t n, int64_t deadline, char err[CONN_ERR_MAX])
{
	size_t at = 0;
	while (at < n) {
		ssize_t k = recv(c->fd, (char *)buf + at, n - at, 0);
		if (k > 0) {
			at += (size_t)k;
			continue;
		}
		if (k == 0) {
			snprintf(err, CONN_ERR_MAX, "%s", at == 0 ? "EOF" : "unexpected EOF");
			return -1;
		}
		if (errno == EINTR)
			continue;
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			snprintf(err, CONN_ERR_MAX, "read: %s", safefile_errstr(errno));
			return -1;
		}
		if (conn_wait(c->fd, POLLIN, deadline) != 0) {
			snprintf(err, CONN_ERR_MAX, "i/o timeout");
			return -1;
		}
	}
	return 0;
}

static int plain_write(struct conn *c, const void *buf, size_t n, int64_t deadline,
		       char err[CONN_ERR_MAX])
{
	size_t at = 0;
	while (at < n) {
		ssize_t k = send(c->fd, (const char *)buf + at, n - at, MSG_NOSIGNAL);
		if (k >= 0) {
			at += (size_t)k;
			continue;
		}
		if (errno == EINTR)
			continue;
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			snprintf(err, CONN_ERR_MAX, "write: %s", safefile_errstr(errno));
			return -1;
		}
		if (conn_wait(c->fd, POLLOUT, deadline) != 0) {
			snprintf(err, CONN_ERR_MAX, "i/o timeout");
			return -1;
		}
	}
	return 0;
}

static void plain_close(struct conn *c)
{
	close(c->fd);
}

void conn_plain(struct conn *c, int fd)
{
	*c = (struct conn){.fd = fd, .read = plain_read, .write = plain_write, .close = plain_close};
}
