/* SPDX-License-Identifier: GPL-2.0-only */
/* tftp: see tftp.h. The model is console/internal/recovery/tftp.go and confirm.go: a
 * goroutine's transfer is one entry of the table, its exchange the states below. */
#include "tftp.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum state {
	FREE,
	GAP,    /* the DATA goes out once the pause is over */
	ANSWER, /* the packet is out, its answer waited for */
	COMMIT, /* the child flushes the upload */
	DALLY,  /* done; a resent last DATA is answered once more */
};

struct xfer {
	enum state st;
	int op;
	int fd;   /* the transfer's own socket */
	int iface; /* the network interface the request came by: the peer's packets must too */
	int file; /* RRQ: what is read; COMMIT: the child's pipe */
	pid_t child;
	struct rstore_up up;
	struct sockaddr_storage peer;
	socklen_t peerlen;
	bool established; /* the peer has answered from its address: what we send confirms it */
	bool first;       /* the first exchange */
	bool last;        /* RRQ: the block out is the last */
	int sent;
	uint16_t block;
	int64_t total, start, until;
	int64_t out; /* the first exchange: when its packet went out last */
	size_t len;
	unsigned char pkt[4 + TFTP_BLOCK];
	char name[RSTORE_NAME_MAX + 1];
	char shown[RSTORE_NAME_MAX + 1];
};

struct tftp {
	struct tftp_cfg c;
	int n;
	int fds[TFTP_LISTEN_MAX];
	struct xfer x[TFTP_MAX_TRANSFERS];
};

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static unsigned be16(const unsigned char *p)
{
	return (unsigned)p[0] << 8 | p[1];
}

static void put16(unsigned char *p, unsigned v)
{
	p[0] = (unsigned char)(v >> 8);
	p[1] = (unsigned char)v;
}

/* ---- the request ---- */

/* A name the store does not take, for the log: quoted, at most 64 bytes of it. */
static void show(const unsigned char *s, size_t n, char *out, size_t outlen)
{
	size_t o = 0;
	out[o++] = '"';
	for (size_t i = 0; i < n && i < 64 && o + 6 < outlen; i++) {
		if (s[i] == '"' || s[i] == '\\') {
			out[o++] = '\\';
			out[o++] = (char)s[i];
		} else if (s[i] >= ' ' && s[i] <= '~') {
			out[o++] = (char)s[i];
		} else {
			o += (size_t)snprintf(out + o, outlen - o, "\\x%02x", s[i]);
		}
	}
	out[o++] = '"';
	out[o] = '\0';
}

static bool word_is(const unsigned char *s, size_t n, const char *w)
{
	return n == strlen(w) && strncasecmp((const char *)s, w, n) == 0;
}

bool tftp_parse(const unsigned char *p, size_t len, bool upload, struct tftp_req *r)
{
	if (len < 2 || (be16(p) != TFTP_RRQ && be16(p) != TFTP_WRQ))
		return false;
	*r = (struct tftp_req){.op = (int)be16(p), .code = 4};
	p += 2;
	len -= 2;
	const unsigned char *z = len > 0 ? memchr(p, 0, len) : NULL;
	size_t nl = z != NULL ? (size_t)(z - p) : len;
	const char *name = rstore_clean((const char *)p, nl, r->name);
	if (name != NULL)
		snprintf(r->shown, sizeof r->shown, "%s", name);
	else
		show(p, nl, r->shown, sizeof r->shown);
	/* name, 0, mode, 0, and options in pairs, which are ignored */
	const unsigned char *mode = z != NULL ? z + 1 : NULL;
	size_t rest = z != NULL ? len - nl - 1 : 0;
	z = rest > 0 ? memchr(mode, 0, rest) : NULL;
	if (z == NULL || p[len - 1] != 0) {
		r->error = "malformed request";
		return true;
	}
	size_t ml = (size_t)(z - mode);
	if (!word_is(mode, ml, "octet") && !word_is(mode, ml, "netascii")) {
		r->error = "transfer mode not supported"; /* netascii is sent as it is */
	} else if (r->op == TFTP_WRQ && !upload) {
		r->code = 2;
		r->error = "uploads are off";
	} else if (name == NULL) {
		r->code = 2;
		r->error = "bad file name";
	}
	return true;
}

/* ---- sending ---- */

static ssize_t send_confirm(int fd, const void *p, size_t len, const struct sockaddr *to,
			    socklen_t tolen)
{
	/* The peer has just answered us, so the kernel may keep its neighbour entry fresh. UDP
	 * gives the kernel no such sign, and it would probe with a unicast ARP in the middle
	 * of a transfer, which some old boot loaders cannot take. */
	return sendto(fd, p, len, MSG_CONFIRM | MSG_DONTWAIT | MSG_NOSIGNAL, to, tolen);
}

/* The transfer's packet to its peer. 0; -1 with errno for one that will never go (a full
 * socket is a lost packet, which is sent again). */
static int xsend(struct tftp *t, struct xfer *x, const void *p, size_t len)
{
	const struct sockaddr *to = (const struct sockaddr *)&x->peer;
	ssize_t r;
	do {
		r = -1;
		errno = EINVAL;
		if (x->established)
			r = (t->c.confirm != NULL ? t->c.confirm : send_confirm)(x->fd, p, len, to,
										  x->peerlen);
		if (r < 0 && (errno == EINVAL || errno == EOPNOTSUPP)) /* the flag is refused */
			r = sendto(x->fd, p, len, MSG_DONTWAIT | MSG_NOSIGNAL, to, x->peerlen);
	} while (r < 0 && errno == EINTR);
	return r >= 0 || errno == EAGAIN || errno == ENOBUFS || errno == ENOMEM ? 0 : -1;
}

static size_t error_packet(unsigned char out[128], int code, const char *msg)
{
	put16(out, TFTP_ERROR);
	put16(out + 2, (unsigned)code);
	size_t n = strlen(msg);
	memcpy(out + 4, msg, n + 1);
	return 4 + n + 1;
}

static void send_error(int fd, const struct sockaddr_storage *to, socklen_t tolen, int code,
		       const char *msg)
{
	unsigned char p[128];
	size_t n = error_packet(p, code, msg);
	(void)!sendto(fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL, (const struct sockaddr *)to, tolen);
}

/* ---- a transfer's end ---- */

static const char *host_of(const struct sockaddr_storage *a, char out[INET6_ADDRSTRLEN])
{
	const void *p = a->ss_family == AF_INET6
				? (const void *)&((const struct sockaddr_in6 *)a)->sin6_addr
				: (const void *)&((const struct sockaddr_in *)a)->sin_addr;
	if (inet_ntop(a->ss_family, p, out, INET6_ADDRSTRLEN) == NULL)
		strcpy(out, "?");
	return out;
}

__attribute__((format(printf, 5, 6)))
static void note(struct tftp *t, int op, const char *shown, const struct sockaddr_storage *peer,
		 const char *fmt, ...)
{
	char line[600], h[INET6_ADDRSTRLEN];
	if (t->c.log == NULL)
		return;
	int n = snprintf(line, sizeof line, "tftp %s %s %s %s: ", op == TFTP_WRQ ? "put" : "get",
			 shown, op == TFTP_WRQ ? "from" : "to", host_of(peer, h));
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line + n, sizeof line - (size_t)n, fmt, ap);
	va_end(ap);
	t->c.log(t->c.arg, line);
}

static void drop(struct xfer *x)
{
	if (x->st == COMMIT) {
		rstore_forget(&x->up); /* the child's to finish; its pipe is no longer read */
	} else if (x->op == TFTP_WRQ) {
		rstore_abort(&x->up);
	}
	if (x->file >= 0)
		close(x->file);
	if (x->fd >= 0)
		close(x->fd);
	x->fd = x->file = -1;
	x->st = FREE;
}

/* The transfer fails with an ERROR to the peer. */
static void refuse(struct tftp *t, struct xfer *x, int code, const char *msg)
{
	unsigned char p[128];
	xsend(t, x, p, error_packet(p, code, msg));
	note(t, x->op, x->shown, &x->peer, "%s", msg);
	drop(x);
}

static void store_error(struct tftp *t, struct xfer *x, int e)
{
	if (e == ENOSPC)
		refuse(t, x, 3, "disk full");
	else
		refuse(t, x, 0, "cannot store the file");
}

static void quit(struct tftp *t, struct xfer *x, const char *why)
{
	note(t, x->op, x->shown, &x->peer, "%s", why);
	drop(x);
}

/* ---- the exchange ---- */

static int give_up(const struct tftp *t)
{
	return t->c.give_up_ms > 0 ? t->c.give_up_ms : TFTP_GIVE_UP_MS;
}

static int retransmit(const struct tftp *t)
{
	return t->c.slow ? TFTP_SLOW_RETRANSMIT_MS : TFTP_RETRANSMIT_MS;
}

/* The packet goes out (now, or after the slow clients' pause) and its answer is waited for. */
static void put_out(struct tftp *t, struct xfer *x, bool paused)
{
	int64_t now = now_ms();
	if (t->c.slow && be16(x->pkt) == TFTP_DATA && !paused) {
		x->st = GAP;
		x->until = now + TFTP_SLOW_GAP_MS + 1; /* the clock's own step: never less */
		return;
	}
	if (xsend(t, x, x->pkt, x->len) != 0) {
		quit(t, x, strerror(errno));
		return;
	}
	x->st = ANSWER;
	x->out = now;
	x->until = now + (x->first ? (int64_t)retransmit(t) << x->sent : retransmit(t));
	x->sent++;
	if (x->until > x->start + give_up(t))
		x->until = x->start + give_up(t);
}

static void exchange(struct tftp *t, struct xfer *x)
{
	x->start = now_ms();
	x->sent = 0;
	put_out(t, x, false);
}

/* RRQ: the next block read and sent. */
static void next_block(struct tftp *t, struct xfer *x)
{
	size_t n = 0;
	while (n < TFTP_BLOCK) {
		ssize_t r = read(x->file, x->pkt + 4 + n, TFTP_BLOCK - n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			refuse(t, x, 0, "read error");
			return;
		}
		if (r == 0)
			break;
		n += (size_t)r;
	}
	x->block++; /* wraps 65535 -> 0 */
	put16(x->pkt, TFTP_DATA);
	put16(x->pkt + 2, x->block);
	x->len = 4 + n;
	x->last = n < TFTP_BLOCK;
	exchange(t, x);
}

/* ---- the upload's end ---- */

static void committed(struct tftp *t, struct xfer *x, int e)
{
	if (e != 0) {
		x->st = ANSWER;
		store_error(t, x, e);
		return;
	}
	char h[INET6_ADDRSTRLEN];
	if (t->c.uploaded != NULL)
		t->c.uploaded(t->c.arg, x->name, host_of(&x->peer, h), x->total);
	put16(x->pkt + 2, x->block); /* the last ACK */
	x->st = DALLY;
	x->until = now_ms() + retransmit(t);
	if (xsend(t, x, x->pkt, x->len) != 0) {
		quit(t, x, strerror(errno));
		return;
	}
	note(t, x->op, x->shown, &x->peer, "%lld bytes", (long long)x->total);
}

static void commit(struct tftp *t, struct xfer *x)
{
	int p[2];
	if (pipe2(p, O_CLOEXEC) == 0) {
		pid_t pid = fork();
		if (pid == 0) {
			unsigned char e = 0;
			if (rstore_commit(&x->up, x->name) != 0)
				e = errno == ENOSPC ? 1 : 2;
			ssize_t w = write(p[1], &e, 1);
			_exit(w == 1 ? 0 : 1);
		}
		close(p[1]);
		if (pid > 0) {
			x->st = COMMIT;
			x->child = pid;
			x->file = p[0];
			return;
		}
		close(p[0]);
	}
	committed(t, x, rstore_commit(&x->up, x->name) == 0 ? 0 : errno); /* no process: here */
}

static void commit_done(struct tftp *t, struct xfer *x)
{
	unsigned char e = 2;
	ssize_t r;
	do
		r = read(x->file, &e, 1);
	while (r < 0 && errno == EINTR);
	while (waitpid(x->child, NULL, 0) < 0 && errno == EINTR)
		;
	close(x->file);
	x->file = -1;
	if (r == 1)
		rstore_forget(&x->up);
	else
		rstore_abort(&x->up); /* it died: nothing is left behind */
	committed(t, x, r != 1 ? EIO : e == 0 ? 0 : e == 1 ? ENOSPC : EIO);
}

/* ---- the peer's packets ---- */

static bool same_peer(const struct sockaddr_storage *a, const struct sockaddr_storage *b, bool port)
{
	if (a->ss_family != b->ss_family)
		return false;
	if (a->ss_family == AF_INET6) {
		const struct sockaddr_in6 *x = (const void *)a, *y = (const void *)b;
		return memcmp(&x->sin6_addr, &y->sin6_addr, sizeof x->sin6_addr) == 0 &&
		       x->sin6_scope_id == y->sin6_scope_id && (!port || x->sin6_port == y->sin6_port);
	}
	const struct sockaddr_in *x = (const void *)a, *y = (const void *)b;
	return x->sin_addr.s_addr == y->sin_addr.s_addr && (!port || x->sin_port == y->sin_port);
}

/* A transfer's socket cannot be tied to its interface with SO_BINDTODEVICE as the listening
 * ones are (serve.c): before Linux 5.7 that takes root, which is gone by then. */
int tftp_want_iface(int fd, int family)
{
	const int on = 1;
	return family == AF_INET6 ? setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof on)
				  : setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof on);
}

/* recvfrom that also tells the interface (0: not known). */
static ssize_t take(int fd, void *p, size_t len, struct sockaddr_storage *from, socklen_t *fl, int *iface)
{
	union {
		struct cmsghdr h;
		char b[CMSG_SPACE(sizeof(struct in6_pktinfo)) + 64];
	} c;
	struct iovec v = {.iov_base = p, .iov_len = len};
	struct msghdr m = {.msg_name = from, .msg_namelen = *fl, .msg_iov = &v, .msg_iovlen = 1,
			   .msg_control = c.b, .msg_controllen = sizeof c.b};
	*iface = 0;
	ssize_t r = recvmsg(fd, &m, MSG_DONTWAIT);
	if (r < 0)
		return r;
	*fl = m.msg_namelen;
	for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h != NULL; h = CMSG_NXTHDR(&m, h)) {
		if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO) {
			struct in_pktinfo i;
			memcpy(&i, CMSG_DATA(h), sizeof i);
			*iface = i.ipi_ifindex;
		} else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo i;
			memcpy(&i, CMSG_DATA(h), sizeof i);
			*iface = (int)i.ipi6_ifindex;
		}
	}
	return r;
}

/* One packet on a transfer's socket. */
static void on_packet(struct tftp *t, struct xfer *x)
{
	int iface;
	unsigned char p[4 + TFTP_BLOCK + 1]; /* one more than a DATA may have */
	struct sockaddr_storage from = {0};
	socklen_t fl = sizeof from;
	ssize_t r = take(x->fd, p, sizeof p, &from, &fl, &iface);
	if (r < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && x->st != DALLY)
			quit(t, x, strerror(errno));
		return;
	}
	if (iface != x->iface)
		return; /* from the other network, by an address of this one: no answer */
	if (!same_peer(&from, &x->peer, true)) {
		send_error(x->fd, &from, fl, 5, "unknown transfer ID");
		return;
	}
	if (r < 4)
		return;
	unsigned op = be16(p), block = be16(p + 2);
	if (x->st == DALLY) {
		if (op == TFTP_ERROR)
			drop(x);
		else if (op == TFTP_DATA && block == x->block)
			xsend(t, x, x->pkt, x->len);
		return;
	}
	if (op == TFTP_ERROR) {
		quit(t, x, "the client ended the transfer");
		return;
	}
	if (x->st != ANSWER)
		return; /* not asked yet: the pause before a DATA */
	if (x->op == TFTP_RRQ) {
		/* An ACK of an earlier block is a late duplicate: answering it would double
		 * every block after (the sorcerer's apprentice). */
		if (op != TFTP_ACK || block != x->block)
			return;
		x->established = true;
		x->first = false;
		x->total += (int64_t)x->len - 4;
		if (x->last) {
			note(t, x->op, x->shown, &x->peer, "%lld bytes", (long long)x->total);
			drop(x);
			return;
		}
		next_block(t, x);
		return;
	}
	/* A repeated DATA gets no answer, for the same reason; a lost ACK is sent again by
	 * the timer. */
	if (op != TFTP_DATA || block != (uint16_t)(x->block + 1))
		return;
	x->established = true;
	x->first = false;
	size_t n = (size_t)r - 4;
	if (n > TFTP_BLOCK) {
		refuse(t, x, 4, "block over 512 bytes");
		return;
	}
	if (rstore_write(&x->up, p + 4, n) != 0) {
		store_error(t, x, errno);
		return;
	}
	x->total += (int64_t)n;
	x->block++; /* wraps 65535 -> 0 */
	if (n < TFTP_BLOCK) {
		commit(t, x);
		return;
	}
	put16(x->pkt + 2, x->block);
	exchange(t, x);
}

static void on_time(struct tftp *t, struct xfer *x, int64_t now)
{
	if (x->st == GAP) {
		put_out(t, x, true);
	} else if (x->st == DALLY) {
		drop(x);
	} else if (now - x->start >= give_up(t) ||
		   (x->first && x->sent >= TFTP_FIRST_TRIES)) {
		quit(t, x, "timed out");
	} else {
		put_out(t, x, false);
	}
}

/* ---- the requests ---- */

static int transfer_socket(int listener)
{
	struct sockaddr_storage a = {0};
	socklen_t al = sizeof a;
	if (getsockname(listener, (struct sockaddr *)&a, &al) != 0)
		return -1;
	if (a.ss_family == AF_INET6)
		((struct sockaddr_in6 *)&a)->sin6_port = 0;
	else
		((struct sockaddr_in *)&a)->sin_port = 0;
	int fd = socket(a.ss_family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (fd < 0)
		return -1;
	if (tftp_want_iface(fd, a.ss_family) != 0 || bind(fd, (struct sockaddr *)&a, al) != 0) {
		int e = errno;
		close(fd);
		errno = e;
		return -1;
	}
	return fd;
}

/* One packet on a listening socket: 1 there was one, 0 none, -1 the socket failed. */
static int on_request(struct tftp *t, int fd)
{
	unsigned char p[2048];
	struct sockaddr_storage peer = {0};
	socklen_t pl = sizeof peer;
	int iface;
	ssize_t r = take(fd, p, sizeof p, &peer, &pl, &iface);
	if (r < 0)
		return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : errno == EINTR ? 1 : -1;
	struct tftp_req q;
	if (iface == 0)
		return 1; /* by which interface is not known: asked again, it will be */
	if (!tftp_parse(p, (size_t)r, t->c.upload, &q))
		return 1;
	int all = 0, host = 0;
	struct xfer *x = NULL;
	for (int i = 0; i < TFTP_MAX_TRANSFERS; i++) {
		/* a client that asks from the port of its last transfer: that one's last ACK may be
		 * here, not read yet */
		if (t->x[i].st != FREE && t->x[i].st != COMMIT && same_peer(&t->x[i].peer, &peer, true))
			on_packet(t, &t->x[i]);
		if (t->x[i].st == FREE) {
			x = x != NULL ? x : &t->x[i];
			continue;
		}
		all++;
		if (same_peer(&t->x[i].peer, &peer, true)) {
			/* asked again before the first answer came. (Another request gets nothing: the
			 * packet would be taken for its answer.) */
			struct xfer *a = &t->x[i];
			int64_t now = now_ms();
			if (a->first && a->st == ANSWER && q.error == NULL && q.op == a->op && strcmp(q.name, a->name) == 0 &&
			    now - a->out >= TFTP_ASKED_AGAIN_MS) {
				a->out = now;
				(void)xsend(t, a, a->pkt, a->len);
			}
			return 1;
		}
		host += same_peer(&t->x[i].peer, &peer, false);
	}
	if (x == NULL || all >= (t->c.max_all > 0 ? t->c.max_all : TFTP_MAX_TRANSFERS) ||
	    host >= (t->c.max_host > 0 ? t->c.max_host : TFTP_MAX_PER_CLIENT)) {
		/* not logged: a flood of requests would flood the log too */
		send_error(fd, &peer, pl, 0, "busy: too many transfers, try again later");
		return 1;
	}
	int xfd = transfer_socket(fd);
	if (xfd < 0) {
		int e = errno;
		send_error(fd, &peer, pl, 0, "no socket for the transfer");
		note(t, q.op, q.shown, &peer, "%s", strerror(e));
		return 1;
	}
	if (q.error != NULL) {
		send_error(xfd, &peer, pl, q.code, q.error);
		note(t, q.op, q.shown, &peer, "%s", q.error);
		close(xfd);
		return 1;
	}
	*x = (struct xfer){.st = ANSWER, .op = q.op, .fd = xfd, .iface = iface, .file = -1, .up = {.fd = -1},
			   .peer = peer, .peerlen = pl, .first = true};
	strcpy(x->name, q.name);
	strcpy(x->shown, q.name);
	if (q.op == TFTP_RRQ) {
		int64_t size;
		x->file = rstore_open(t->c.dir, q.name, &size);
		if (x->file < 0)
			refuse(t, x, errno == ENOENT ? 1 : 2,
			       errno == ENOENT ? "file not found" : "access violation");
		else
			next_block(t, x);
		return 1;
	}
	if (rstore_create(t->c.dir, &x->up) != 0) {
		store_error(t, x, errno);
		return 1;
	}
	put16(x->pkt, TFTP_ACK);
	put16(x->pkt + 2, 0);
	x->len = 4;
	exchange(t, x);
	return 1;
}

/* ---- the loop ---- */

struct tftp *tftp_new(const struct tftp_cfg *cfg, const int *fds, int n)
{
	struct tftp *t = n > TFTP_LISTEN_MAX ? NULL : calloc(1, sizeof *t);
	if (t == NULL)
		return NULL;
	t->c = *cfg;
	t->n = n;
	memcpy(t->fds, fds, (size_t)n * sizeof *fds);
	return t;
}

int tftp_run(struct tftp *t, int stop_fd)
{
	for (;;) {
		struct pollfd p[1 + TFTP_LISTEN_MAX + TFTP_MAX_TRANSFERS];
		int64_t now = now_ms(), next = -1;
		int n = 0;
		p[n++] = (struct pollfd){.fd = stop_fd, .events = POLLIN};
		for (int i = 0; i < t->n; i++)
			p[n++] = (struct pollfd){.fd = t->fds[i], .events = POLLIN};
		for (int i = 0; i < TFTP_MAX_TRANSFERS; i++) {
			struct xfer *x = &t->x[i];
			/* a descriptor of -1 is left out by poll */
			p[n++] = (struct pollfd){.fd = x->st == FREE ? -1 : x->st == COMMIT ? x->file : x->fd,
						 .events = POLLIN};
			if (x->st != FREE && x->st != COMMIT && (next < 0 || x->until < next))
				next = x->until;
		}
		int wait = next < 0 ? -1 : next <= now ? 0 : (int)(next - now);
		if (poll(p, (nfds_t)n, wait) < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (p[0].revents != 0)
			return 0;
		now = now_ms();
		for (int i = 0; i < TFTP_MAX_TRANSFERS; i++) {
			struct xfer *x = &t->x[i];
			if (x->st == FREE)
				continue;
			if (x->st == COMMIT) {
				if (p[1 + t->n + i].revents != 0)
					commit_done(t, x);
				continue;
			}
			if (p[1 + t->n + i].revents != 0)
				on_packet(t, x);
			if (x->st != FREE && x->st != COMMIT && now >= x->until)
				on_time(t, x, now);
		}
		for (int i = 0; i < t->n; i++) {
			if (p[1 + i].revents == 0)
				continue;
			int r = 1;
			for (int k = 0; k < 8 && r > 0; k++) /* a flood leaves the transfers their turn */
				r = on_request(t, t->fds[i]);
			if (r < 0)
				return -1;
		}
	}
}

void tftp_free(struct tftp *t)
{
	for (int i = 0; i < TFTP_MAX_TRANSFERS; i++)
		if (t->x[i].st != FREE)
			drop(&t->x[i]);
	for (int i = 0; i < t->n; i++)
		close(t->fds[i]);
	free(t);
}
