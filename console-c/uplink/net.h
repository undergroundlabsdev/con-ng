/* SPDX-License-Identifier: GPL-2.0-only */
/* net: a TCP connection made without blocking, with the texts of Go's net.Dial. */
#ifndef CON_UPLINK_NET_H
#define CON_UPLINK_NET_H

#include <stddef.h>
#include <sys/socket.h>

#include "lnk.h"

#define NET_ADDRS 4

struct net_addrs {
	struct sockaddr_storage a[NET_ADDRS];
	socklen_t len[NET_ADDRS];
	int n;
};

/* The addresses of "HOST:PORT". With numeric, only a host that is an address (no waiting: 1
 * when it is a name); without, a name is looked up, which may take long. 0, or -1 with the
 * text. */
int net_resolve(const char *hostport, bool numeric, struct net_addrs *out, char *err, size_t errlen);

/* A connection begun to address i: a non-blocking descriptor, or -1 with the text. Once it
 * can be written, net_done says how it went. */
int net_start(const struct net_addrs *a, int i, char *err, size_t errlen);
int net_done(int fd, const struct net_addrs *a, int i, char *err, size_t errlen);

/* "dial tcp ADDRESS: i/o timeout" */
void net_timeout(const struct net_addrs *a, int i, char *err, size_t errlen);

#endif
