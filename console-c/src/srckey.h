/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * srckey: the source something is counted for, as Go's srckey.Of: an IPv4 address (also when
 * mapped into IPv6) as it is, any other IPv6 address as its /64 (one subscriber has a whole
 * /64), a link-local one with its interface (every link has the same /64).
 */
#ifndef CONSOLE_C_SRCKEY_H
#define CONSOLE_C_SRCKEY_H

#include <stddef.h>

/* The source of addr, an address without a port: put into buf, or addr itself if it is counted
 * as given (IPv4, or no address). */
const char *srckey_of(const char *addr, char *buf, size_t size);

#endif
