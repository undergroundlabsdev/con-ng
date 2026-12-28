/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gate: who may connect to which port now. An opening is one person's: a system, its port, up to four
 * addresses, a time (the design's B3). No sockets here, and the time is the caller's.
 */
#ifndef CON_NG_WEBPROXY_GATE_H
#define CON_NG_WEBPROXY_GATE_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>

#define GATE_OPENINGS 64
#define GATE_ADDRS 4

struct opening {
	int id; /* 0: free */
	int n, port;
	int who; /* the person: one may have several */
	struct in6_addr addr[GATE_ADDRS]; /* an IPv4 address as ::ffff:a.b.c.d */
	int naddr;
	int64_t until;
	uint64_t made; /* the order in which they were opened, or opened again */
	/* what went through it */
	int open;
	uint64_t all, in, out;
	bool said; /* the numbers were told since they changed */
};

struct gate {
	struct opening o[GATE_OPENINGS];
	uint64_t count;
};

/* "192.0.2.7", "2001:db8::1", "::ffff:192.0.2.7"; false: not an address. */
bool gate_addr(const char *text, struct in6_addr *a);
void gate_text(const struct in6_addr *a, char text[INET6_ADDRSTRLEN]);

/* Make opening id, or change its addresses and time. NULL: no room, or it is another system's or port's. */
struct opening *gate_open(struct gate *g, int id, int n, int port, const struct in6_addr *a, int naddr, int64_t until);
struct opening *gate_at(struct gate *g, int id);
void gate_close(struct gate *g, int id);
/* The opening that lets an address in at a port: the latest of those that do, NULL for none. */
struct opening *gate_let(struct gate *g, int port, const struct in6_addr *from, int64_t now);
/* The next time one ends, -1 for none; one that has ended by now, NULL for none. */
int64_t gate_next(const struct gate *g);
struct opening *gate_over(struct gate *g, int64_t now);
/* The system at a port, 0 for none. */
int gate_system(const struct gate *g, int port);

#endif
