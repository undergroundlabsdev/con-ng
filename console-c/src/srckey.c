/* SPDX-License-Identifier: GPL-2.0-only */
/* srckey: see srckey.h. */
#include "srckey.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

const char *srckey_of(const char *addr, char *buf, size_t size)
{
	char host[INET6_ADDRSTRLEN];
	const char *zone = strchr(addr, '%');
	size_t n = zone != NULL ? (size_t)(zone - addr) : strlen(addr);
	struct in6_addr a;
	if (n >= sizeof host || (zone != NULL && zone[1] == '\0'))
		return addr;
	memcpy(host, addr, n);
	host[n] = '\0';
	if (inet_pton(AF_INET6, host, &a) != 1)
		return addr;
	if (IN6_IS_ADDR_V4MAPPED(&a))
		return inet_ntop(AF_INET, a.s6_addr + 12, buf, (socklen_t)size) != NULL ? buf : addr;
	memset(a.s6_addr + 8, 0, 8);
	if (inet_ntop(AF_INET6, &a, host, sizeof host) == NULL)
		return addr;
	int len = snprintf(buf, size, "%s/64%s", host, IN6_IS_ADDR_LINKLOCAL(&a) && zone != NULL ? zone : "");
	return len > 0 && (size_t)len < size ? buf : addr;
}
