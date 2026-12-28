/* SPDX-License-Identifier: GPL-2.0-only */
/* net: see net.h. */
#include "net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "safefile.h"

int net_resolve(const char *hostport, bool numeric, struct net_addrs *out, char *err, size_t errlen)
{
	char host[LNK_ADDR_MAX], port[LNK_ADDR_MAX];
	struct addrinfo hint = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV}, *all = NULL;
	out->n = 0;
	if (lnk_split(hostport, host, sizeof host, port, sizeof port) != 0 || host[0] == '\0') {
		snprintf(err, errlen, "dial tcp: address %s: not HOST:PORT", hostport);
		return -1;
	}
	if (numeric)
		hint.ai_flags |= AI_NUMERICHOST;
	int e = getaddrinfo(host, port, &hint, &all);
	if (e == EAI_NONAME && numeric)
		return 1;
	if (e != 0) {
		snprintf(err, errlen, "dial tcp: lookup %s: %s", host,
			 e == EAI_NONAME ? "no such host" : e == EAI_SYSTEM ? safefile_errstr(errno) : gai_strerror(e));
		return -1;
	}
	for (struct addrinfo *a = all; a != NULL && out->n < NET_ADDRS; a = a->ai_next) {
		if (a->ai_addrlen > sizeof out->a[0])
			continue;
		memcpy(&out->a[out->n], a->ai_addr, a->ai_addrlen);
		out->len[out->n++] = a->ai_addrlen;
	}
	freeaddrinfo(all);
	if (out->n > 0)
		return 0;
	snprintf(err, errlen, "dial tcp: lookup %s: no such host", host);
	return -1;
}

static void say(const struct net_addrs *a, int i, const char *why, char *err, size_t errlen)
{
	char h[INET6_ADDRSTRLEN + 20] = "?", p[8] = "?";
	getnameinfo((const struct sockaddr *)&a->a[i], a->len[i], h, sizeof h, p, sizeof p, NI_NUMERICHOST | NI_NUMERICSERV);
	snprintf(err, errlen, strchr(h, ':') != NULL ? "dial tcp [%s]:%s: %s" : "dial tcp %s:%s: %s", h, p, why);
}

void net_timeout(const struct net_addrs *a, int i, char *err, size_t errlen)
{
	say(a, i, "i/o timeout", err, errlen);
}

static void failed(const struct net_addrs *a, int i, int e, char *err, size_t errlen)
{
	char why[120];
	snprintf(why, sizeof why, "connect: %s", safefile_errstr(e));
	say(a, i, why, err, errlen);
}

int net_start(const struct net_addrs *a, int i, char *err, size_t errlen)
{
	int fd = socket(a->a[i].ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1;
	if (fd >= 0) {
		setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
		if (connect(fd, (const struct sockaddr *)&a->a[i], a->len[i]) == 0 || errno == EINPROGRESS)
			return fd;
	}
	failed(a, i, errno, err, errlen);
	if (fd >= 0)
		close(fd);
	return -1;
}

int net_done(int fd, const struct net_addrs *a, int i, char *err, size_t errlen)
{
	int e = 0;
	socklen_t n = sizeof e;
	if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n) != 0)
		e = errno;
	if (e == 0)
		return 0;
	failed(a, i, e, err, errlen);
	return -1;
}
