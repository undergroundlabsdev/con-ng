/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapdump: what ldapmsg reads in each message on standard input (four bytes of length, then
 * its bytes), a line each, for the comparison with the second reader (Go's
 * TestTwoReaders, console/internal/aaa/ldapwire_test.go). make BUILD/ldapdump
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "ldapmsg.h"

static void hex(struct bytes b)
{
	for (size_t i = 0; i < b.n; i++)
		printf("%02x", ((const uint8_t *)b.p)[i]);
}

int main(void)
{
	static struct ldap_msg m;
	uint8_t h[4];
	while (fread(h, 1, 4, stdin) == 4) {
		size_t n = (size_t)h[0] << 24 | (size_t)h[1] << 16 | (size_t)h[2] << 8 | h[3];
		uint8_t *p = malloc(n > 0 ? n : 1); /* its own, for the sanitizers */
		if (p == NULL || fread(p, 1, n, stdin) != n)
			return 1;
		enum ldap_kind k = ldap_read(p, n, &m);
		printf("%d", (int)k);
		if (k != LDAP_BAD && k != LDAP_BIG) {
			printf(" %d %d ", (int)m.id, (int)m.code);
			hex(m.text);
			printf(" ");
			hex(m.dn);
			for (int a = 0; a < m.nattr; a++) {
				printf(" ");
				hex(m.attr[a].name);
				for (int v = 0; v < m.attr[a].n; v++) {
					printf(",");
					hex(m.attr[a].v[v]);
				}
			}
		}
		printf("\n");
		fflush(stdout);
		free(p);
	}
	return 0;
}
