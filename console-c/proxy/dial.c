/* SPDX-License-Identifier: GPL-2.0-only */
#include "dial.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SMALL (16 * 1024) /* what may be on its way at this socket (the design's section 9) */

static bool refused4(uint32_t a)
{
	return a >> 24 == 0 || a >> 24 == 127 || a >> 28 >= 14; /* multicast, reserved, broadcast */
}

/* The IPv4 address inside a, if it is one: 4 bytes, or NULL. */
static const uint8_t *inside(const struct sockaddr *a)
{
	static const uint8_t mapped[12] = { [10] = 0xff, [11] = 0xff }, compat[12] = { 0 }, nat64[12] = { 0, 0x64, 0xff, 0x9b };
	const uint8_t *b;
	if (a->sa_family == AF_INET)
		return (const uint8_t *)&((const struct sockaddr_in *)(const void *)a)->sin_addr;
	if (a->sa_family != AF_INET6)
		return NULL;
	b = ((const struct sockaddr_in6 *)(const void *)a)->sin6_addr.s6_addr;
	if (memcmp(b, mapped, 12) == 0 || memcmp(b, compat, 12) == 0 || memcmp(b, nat64, 12) == 0)
		return b + 12;
	return b[0] == 0x20 && b[1] == 0x02 ? b + 2 : NULL; /* 6to4 */
}

bool dial_refused(const struct sockaddr *a)
{
	const uint8_t *v4 = inside(a); /* :: and ::1 too: 0.0.0.0 and 0.0.0.1 */
	if (v4)
		return refused4((uint32_t)v4[0] << 24 | (uint32_t)v4[1] << 16 | (uint32_t)v4[2] << 8 | v4[3]);
	if (a->sa_family != AF_INET6)
		return true;
	return ((const struct sockaddr_in6 *)(const void *)a)->sin6_addr.s6_addr[0] == 0xff;
}

bool dial_same(const struct sockaddr *a, const struct sockaddr *b)
{
	const uint8_t *x = inside(a), *y = inside(b);
	if (x && y)
		return memcmp(x, y, 4) == 0;
	return a->sa_family == AF_INET6 && b->sa_family == AF_INET6 &&
	       memcmp(&((const struct sockaddr_in6 *)(const void *)a)->sin6_addr, &((const struct sockaddr_in6 *)(const void *)b)->sin6_addr, 16) == 0;
}

static bool ours(const struct sockaddr *a)
{
	struct ifaddrs *all, *i;
	bool yes = false;
	if (getifaddrs(&all))
		return true; /* not known: not taken */
	for (i = all; i && !yes; i = i->ifa_next)
		yes = i->ifa_addr && dial_same(a, i->ifa_addr);
	freeifaddrs(all);
	return yes;
}

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int one(const struct addrinfo *a, int64_t end)
{
	const int small = SMALL, yes = 1, sixty = 60;
	int fd = socket(a->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), e = 0;
	socklen_t n = sizeof e;
	struct sockaddr_storage me = { 0 }, it = { 0 };
	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof small); /* before connect: it is told to the other side there */
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
	setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof yes);
	setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &sixty, sizeof sixty);
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof yes);
	if (connect(fd, a->ai_addr, a->ai_addrlen)) {
		if (errno != EINPROGRESS)
			goto bad;
		struct pollfd p = { .fd = fd, .events = POLLOUT };
		int r;
		do {
			int64_t left = end - now_ms();
			r = poll(&p, 1, left > 0 ? (int)left : 0);
		} while (r < 0 && errno == EINTR);
		if (r == 0)
			errno = ETIMEDOUT;
		if (r <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n))
			goto bad;
		if (e) {
			errno = e;
			goto bad;
		}
	}
	/* One's own address, whatever it looked like: both ends have it. */
	n = sizeof me;
	socklen_t m = sizeof it;
	if (getsockname(fd, (struct sockaddr *)&me, &n) || getpeername(fd, (struct sockaddr *)&it, &m))
		goto bad;
	if (dial_same((struct sockaddr *)&me, (struct sockaddr *)&it)) {
		errno = EPERM;
		goto bad;
	}
	return fd;
bad:
	e = errno;
	close(fd);
	errno = e;
	return -1;
}

int dial_device(const char *host, int port, int ms, char *err, size_t errlen)
{
	const struct addrinfo hint = { .ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV };
	struct addrinfo *all, *a;
	char service[8];
	int64_t end = now_ms() + ms;
	bool own = false;
	int fd = -1, why = 0;

	snprintf(service, sizeof service, "%d", port);
	int r = getaddrinfo(host, service, &hint, &all);
	if (r) {
		snprintf(err, errlen, "The device's name or address was not found (%s).", gai_strerror(r));
		return -1;
	}
	for (a = all; a && fd < 0; a = a->ai_next) {
		if (dial_refused(a->ai_addr) || ours(a->ai_addr)) {
			own = true;
			continue;
		}
		fd = one(a, end);
		if (fd < 0 && errno == EPERM)
			own = true;
		else if (fd < 0)
			why = errno;
	}
	freeaddrinfo(all);
	if (fd < 0 && !why && own)
		snprintf(err, errlen, "This address is the unit's own, or no device's: con-ng does not connect to it.");
	else if (fd < 0)
		snprintf(err, errlen, "The device does not answer (%s).", strerror(why ? why : ETIMEDOUT));
	return fd;
}
