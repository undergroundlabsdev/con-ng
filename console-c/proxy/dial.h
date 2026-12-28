/* SPDX-License-Identifier: GPL-2.0-only */
/* dial: a connection to a device, never to this unit itself. Runs in a process of its own. */
#ifndef CON_NG_PROXY_DIAL_H
#define CON_NG_PROXY_DIAL_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>

/* Whether an address is one that no device can have, or this unit's own by its form (loopback,
 * nothing, multicast ...; an IPv4 one inside IPv6 is taken out first). */
bool dial_refused(const struct sockaddr *a);
/* The same address, whatever the port. */
bool dial_same(const struct sockaddr *a, const struct sockaddr *b);

/* Look the name up, take the first address that may be taken and answers, within ms. The
 * socket (non-blocking, close-on-exec, small buffers), or -1 with a text for people in err. */
int dial_device(const char *host, int port, int ms, char *err, size_t errlen);

#endif
