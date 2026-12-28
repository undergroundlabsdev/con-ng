/* SPDX-License-Identifier: GPL-2.0-only */
#include "gate.h"

#include <arpa/inet.h>
#include <string.h>

bool gate_addr(const char *text, struct in6_addr *a)
{
	struct in_addr v4;
	if (inet_pton(AF_INET, text, &v4) == 1) {
		memset(a, 0, sizeof *a);
		a->s6_addr[10] = a->s6_addr[11] = 0xff;
		memcpy(a->s6_addr + 12, &v4, 4);
		return true;
	}
	return inet_pton(AF_INET6, text, a) == 1;
}

void gate_text(const struct in6_addr *a, char text[INET6_ADDRSTRLEN])
{
	if (IN6_IS_ADDR_V4MAPPED(a))
		inet_ntop(AF_INET, a->s6_addr + 12, text, INET6_ADDRSTRLEN);
	else
		inet_ntop(AF_INET6, a, text, INET6_ADDRSTRLEN);
}

struct opening *gate_at(struct gate *g, int id)
{
	for (int i = 0; id && i < GATE_OPENINGS; i++)
		if (g->o[i].id == id)
			return &g->o[i];
	return NULL;
}

struct opening *gate_open(struct gate *g, int id, int n, int port, const struct in6_addr *a, int naddr, int64_t until)
{
	struct opening *o = gate_at(g, id);
	if (naddr < 1 || naddr > GATE_ADDRS || id <= 0 || (o && (o->n != n || o->port != port)))
		return NULL;
	for (int i = 0; !o && i < GATE_OPENINGS; i++)
		if (!g->o[i].id)
			o = &g->o[i];
	if (!o || (gate_system(g, port) && gate_system(g, port) != n))
		return NULL;
	if (!o->id)
		*o = (struct opening){ .id = id, .n = n, .port = port, .said = true };
	memcpy(o->addr, a, (size_t)naddr * sizeof *a);
	o->naddr = naddr;
	o->until = until;
	o->made = ++g->count;
	return o;
}

void gate_close(struct gate *g, int id)
{
	struct opening *o = gate_at(g, id);
	if (o)
		memset(o, 0, sizeof *o);
}

struct opening *gate_let(struct gate *g, int port, const struct in6_addr *from, int64_t now)
{
	struct opening *best = NULL;
	for (int i = 0; i < GATE_OPENINGS; i++) {
		struct opening *o = &g->o[i];
		if (!o->id || o->port != port || now >= o->until || (best && best->made > o->made))
			continue;
		for (int k = 0; k < o->naddr; k++)
			if (memcmp(&o->addr[k], from, sizeof *from) == 0)
				best = o;
	}
	return best;
}

int64_t gate_next(const struct gate *g)
{
	int64_t t = -1;
	for (int i = 0; i < GATE_OPENINGS; i++)
		if (g->o[i].id && (t < 0 || g->o[i].until < t))
			t = g->o[i].until;
	return t;
}

struct opening *gate_over(struct gate *g, int64_t now)
{
	for (int i = 0; i < GATE_OPENINGS; i++)
		if (g->o[i].id && now >= g->o[i].until)
			return &g->o[i];
	return NULL;
}

int gate_system(const struct gate *g, int port)
{
	for (int i = 0; i < GATE_OPENINGS; i++)
		if (g->o[i].id && g->o[i].port == port)
			return g->o[i].n;
	return 0;
}
