/* SPDX-License-Identifier: GPL-2.0-only */
/* gate: whom an opening lets in, and for how long. */
#include "t.h"

#include "gate.h"

static struct gate g;

static struct in6_addr at(const char *t)
{
	struct in6_addr a = { 0 };
	CHECK(gate_addr(t, &a));
	return a;
}

static int let(int port, const char *from, int64_t now)
{
	struct in6_addr a = at(from);
	struct opening *o = gate_let(&g, port, &a, now);
	return o ? o->id : 0;
}

static bool add(int id, int n, int port, const char *from, int64_t until)
{
	struct in6_addr a = at(from);
	return gate_open(&g, id, n, port, &a, 1, until) != NULL;
}

TEST(two_people)
{
	CHECK_INT(let(3099, "192.0.2.7", 0), 0);
	CHECK(add(1, 103, 3099, "192.0.2.7", 1000));
	CHECK(add(2, 103, 3099, "192.0.2.8", 2000));
	CHECK_INT(let(3099, "192.0.2.7", 0), 1);
	CHECK_INT(let(3099, "192.0.2.8", 0), 2);
	CHECK_INT(let(3099, "192.0.2.9", 0), 0);
	CHECK_INT(let(3098, "192.0.2.7", 0), 0);
	CHECK_INT(let(3099, "192.0.2.7", 999), 1);
	CHECK_INT(let(3099, "192.0.2.7", 1000), 0); /* over, also before it is taken away */
	CHECK_INT(gate_next(&g), 1000);
	CHECK(!gate_over(&g, 999));
	CHECK(gate_over(&g, 1000) == gate_at(&g, 1));
	gate_close(&g, 1);
	CHECK_INT(gate_system(&g, 3099), 103);
	gate_close(&g, 2);
	CHECK_INT(gate_system(&g, 3099), 0);
	CHECK_INT(gate_next(&g), -1);
}

TEST(the_same_address_twice)
{
	CHECK(add(1, 103, 3099, "192.0.2.7", 1000) && add(2, 103, 3099, "192.0.2.7", 1000));
	CHECK_INT(let(3099, "192.0.2.7", 0), 2); /* the later one */
	CHECK(add(1, 103, 3099, "192.0.2.7", 5000)); /* made longer: now it is that one */
	CHECK_INT(let(3099, "192.0.2.7", 0), 1);
	gate_close(&g, 1);
	CHECK_INT(let(3099, "192.0.2.7", 0), 2);
}

TEST(addresses)
{
	char t[INET6_ADDRSTRLEN];
	struct in6_addr a = at("::ffff:192.0.2.7");
	CHECK(add(1, 103, 3099, "192.0.2.7", 1000));
	CHECK_INT(let(3099, "::ffff:192.0.2.7", 0), 1);
	CHECK_INT(let(3099, "::192.0.2.7", 0), 0);
	gate_text(&a, t);
	CHECK_STR(t, "192.0.2.7");
	CHECK(add(2, 103, 3099, "2001:db8:1:2::7", 1000));
	CHECK_INT(let(3099, "2001:db8:1:2::7", 0), 2);
	CHECK_INT(let(3099, "2001:db8:1:2::8", 0), 0); /* not its /64 */
	static const char *const bad[] = { "", "192.0.2", "192.0.2.256", "192.0.2.7 ", "fe80::1%eth0", "name", "2001:db8::/64" };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
		CHECK(!gate_addr(bad[i], &a));
}

TEST(what_is_refused)
{
	struct in6_addr five[5] = { at("::1"), at("::2"), at("::3"), at("::4"), at("::5") };
	CHECK(!gate_open(&g, 1, 103, 3099, five, 5, 10) && !gate_open(&g, 1, 103, 3099, five, 0, 10) && !gate_open(&g, 0, 103, 3099, five, 1, 10));
	CHECK(gate_open(&g, 1, 103, 3099, five, 4, 10));
	CHECK(!gate_open(&g, 1, 104, 3099, five, 1, 10)); /* an opening stays its system's and port's */
	CHECK(!gate_open(&g, 1, 103, 3100, five, 1, 10));
	CHECK(!gate_open(&g, 2, 104, 3099, five, 1, 10)); /* and a port one system's */
	CHECK_INT(let(3099, "::4", 0), 1);
	for (int id = 2; id <= GATE_OPENINGS; id++)
		CHECK(gate_open(&g, id, 103, 3099, five, 1, 10));
	CHECK(!gate_open(&g, 1000, 103, 3099, five, 1, 10));
}
