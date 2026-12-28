/* SPDX-License-Identifier: GPL-2.0-only */
/* recovery: see recovery.h. */
#define _GNU_SOURCE /* struct in6_pktinfo */
#include "recovery.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef IP_PKTOPTIONS
#define IP_PKTOPTIONS 9
#endif
#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 6
#endif

#define PLACE 64           /* bytes of a login's place in PATH.held: its source */
#define TURN (1024 * 1024) /* the byte locked while places are looked at */

struct gate {
	char ifaces[200];
	long most, each, free, oom;
};

static int read_gate(const char *path, struct gate *g)
{
	char l[200];
	struct stat st;
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0) {
		close(fd);
		return -1;
	}
	FILE *f = fdopen(fd, "r");
	if (f == NULL) {
		close(fd);
		return -1;
	}
	while (fgets(l, sizeof l, f) != NULL) {
		l[strcspn(l, "\n")] = '\0';
		if (strncmp(l, "ifaces ", 7) == 0)
			snprintf(g->ifaces, sizeof g->ifaces, "%s", l + 7);
		else if (strncmp(l, "most ", 5) == 0)
			g->most = strtol(l + 5, NULL, 10);
		else if (strncmp(l, "each ", 5) == 0)
			g->each = strtol(l + 5, NULL, 10);
		else if (strncmp(l, "oom ", 4) == 0)
			g->oom = strtol(l + 4, NULL, 10);
		else if (strncmp(l, "free ", 5) == 0)
			g->free = strtol(l + 5, NULL, 10);
	}
	fclose(f);
	return 0;
}

/* The connection sshd's process is for: its only connected TCP socket. */
static int connection(struct sockaddr_storage *peer)
{
	for (int fd = 0; fd < 256; fd++) {
		int type = 0;
		socklen_t n = sizeof type, pl = sizeof *peer;
		if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) == 0 && type == SOCK_STREAM &&
		    getpeername(fd, (struct sockaddr *)peer, &pl) == 0 &&
		    (peer->ss_family == AF_INET || peer->ss_family == AF_INET6))
			return fd;
	}
	return -1;
}

int recovery_arrived(int fd)
{
	const int on = 1;
	char b[512];
	struct sockaddr_storage a = {0};
	socklen_t n = sizeof a;
	struct msghdr m = {.msg_control = b};
	if (getsockname(fd, (struct sockaddr *)&a, &n) != 0)
		return 0;
	/* The kernel keeps the interface the connection was made on; it tells it with these. */
	n = sizeof b;
	const struct in6_addr *l = &((const struct sockaddr_in6 *)(const void *)&a)->sin6_addr;
	if (a.ss_family == AF_INET || (a.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(l))) {
		if (setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof on) != 0 ||
		    getsockopt(fd, IPPROTO_IP, IP_PKTOPTIONS, b, &n) != 0)
			return 0;
	} else if (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof on) != 0 ||
		   getsockopt(fd, IPPROTO_IPV6, IPV6_2292PKTOPTIONS, b, &n) != 0) {
		return 0;
	}
	m.msg_controllen = n;
	for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c != NULL; c = CMSG_NXTHDR(&m, c)) {
		if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
			struct in_pktinfo i;
			memcpy(&i, CMSG_DATA(c), sizeof i);
			return i.ipi_ifindex;
		}
		if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
			struct in6_pktinfo i;
			memcpy(&i, CMSG_DATA(c), sizeof i);
			return (int)i.ipi6_ifindex;
		}
	}
	return 0;
}

static int listed(const char *names, const char *name)
{
	size_t n = strlen(name);
	for (const char *s = names; *s != '\0'; s += strcspn(s, " ")) {
		s += strspn(s, " ");
		if (n > 0 && strncmp(s, name, n) == 0 && (s[n] == ' ' || s[n] == '\0'))
			return 1;
	}
	return 0;
}

/* Who a login counts for: the IPv4 address, or the IPv6 /64. */
static void source(const struct sockaddr_storage *peer, char s[PLACE])
{
	char h[INET6_ADDRSTRLEN] = "?";
	memset(s, 0, PLACE);
	if (peer->ss_family == AF_INET) {
		inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)peer)->sin_addr, h, sizeof h);
	} else {
		struct in6_addr a = ((const struct sockaddr_in6 *)(const void *)peer)->sin6_addr;
		if (IN6_IS_ADDR_V4MAPPED(&a)) {
			inet_ntop(AF_INET, &a.s6_addr[12], h, sizeof h);
		} else {
			memset(&a.s6_addr[8], 0, 8);
			inet_ntop(AF_INET6, &a, h, sizeof h);
		}
	}
	snprintf(s, PLACE, "%s", h);
}

static int lock(int fd, int cmd, int type, off_t at, off_t len, struct flock *l)
{
	*l = (struct flock){.l_type = (short)type, .l_whence = SEEK_SET, .l_start = at, .l_len = len};
	int r;
	do
		r = fcntl(fd, cmd, l);
	while (r != 0 && errno == EINTR);
	return r;
}

static long available(void)
{
	char l[100];
	long k = -1;
	FILE *f = fopen("/proc/meminfo", "re");
	if (f == NULL)
		return -1;
	while (fgets(l, sizeof l, f) != NULL && sscanf(l, "MemAvailable: %ld", &k) != 1)
		;
	fclose(f);
	return k;
}

/* A place taken, on a descriptor kept for as long as the process lives (these locks go to no
 * child, and any close of the file would give them back). */
static int take_place(const char *path, const struct gate *g, const char me[PLACE], char *why, size_t n)
{
	static int held = -1;
	char p[256], s[PLACE];
	struct flock l;
	long all = 0, mine = 0, most = g->most > RECOVERY_SLOTS ? RECOVERY_SLOTS : g->most;
	int at = -1;
	if (held >= 0)
		return 0; /* asked again for the same connection */
	if (snprintf(p, sizeof p, "%s.held", path) >= (int)sizeof p)
		p[0] = '\0';
	int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0 || lock(fd, F_SETLKW, F_WRLCK, TURN, 1, &l) != 0) {
		snprintf(why, n, "the logins cannot be counted: %s", strerror(errno));
		goto no;
	}
	for (int i = 0; i < RECOVERY_SLOTS; i++) {
		if (lock(fd, F_GETLK, F_WRLCK, (off_t)i * PLACE, PLACE, &l) != 0) {
			snprintf(why, n, "the logins cannot be counted: %s", strerror(errno));
			goto no;
		}
		if (l.l_type == F_UNLCK) {
			at = at < 0 ? i : at;
			continue;
		}
		all++;
		if (pread(fd, s, PLACE, (off_t)i * PLACE) == PLACE && memcmp(s, me, PLACE) == 0)
			mine++;
	}
	if (at < 0 || all >= most) {
		snprintf(why, n, "%ld logins at once, at most %ld", all, most);
		goto no;
	}
	if (g->each > 0 && mine >= g->each) {
		snprintf(why, n, "%ld logins from there at once, at most %ld", mine, g->each);
		goto no;
	}
	if (pwrite(fd, me, PLACE, (off_t)at * PLACE) != PLACE ||
	    lock(fd, F_SETLK, F_WRLCK, (off_t)at * PLACE, PLACE, &l) != 0) {
		snprintf(why, n, "the logins cannot be counted: %s", strerror(errno));
		goto no;
	}
	lock(fd, F_SETLK, F_UNLCK, TURN, 1, &l);
	held = fd;
	return 0;
no:
	if (fd >= 0)
		close(fd);
	return -1;
}

/* The score of sshd's process for the connection, which its children take over. */
static void score(long n)
{
	const char *p = "/proc/self/oom_score_adj";
	long now = 0;
	FILE *f = fopen(p, "re");
	int ok = f != NULL && fscanf(f, "%ld", &now) == 1;
	if (f != NULL)
		fclose(f);
	if (!ok || n > 1000 || n <= now || (f = fopen(p, "we")) == NULL)
		return;
	fprintf(f, "%ld", n);
	fclose(f);
}

int recovery_gate(const char *path, char *why, size_t whylen)
{
	struct gate g = {0};
	struct sockaddr_storage peer = {0};
	char name[IF_NAMESIZE] = "", me[PLACE];
	if (read_gate(path, &g) != 0) {
		snprintf(why, whylen, "the account is closed");
		return -1;
	}
	int fd = connection(&peer);
	int i = fd < 0 ? 0 : recovery_arrived(fd);
	if (i <= 0 || if_indextoname((unsigned)i, name) == NULL) {
		snprintf(why, whylen, "which network socket it came in by cannot be told");
		return -1;
	}
	if (!listed(g.ifaces, name)) {
		snprintf(why, whylen, "it came in by %s, which is not chosen for the recovery server", name);
		return -1;
	}
	if (g.free > 0) {
		long k = available();
		if (k >= 0 && k < g.free) {
			snprintf(why, whylen, "too little memory is free (%ld KiB)", k);
			return -1;
		}
	}
	source(&peer, me);
	if (g.most > 0 && take_place(path, &g, me, why, whylen) != 0)
		return -1;
	if (g.oom > 0)
		score(g.oom);
	return 0;
}
