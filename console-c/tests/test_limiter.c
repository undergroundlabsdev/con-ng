/* SPDX-License-Identifier: GPL-2.0-only */
/* limiter: the cases of console/internal/auth/store_test.go (TestLimiter,
 * TestTryCountsFirst), with a fake clock (seconds), and the bound on the keys. */
#include "t.h"

#include "limiter.h"

/* Go's TestLimiter, step by step. */
TEST(five_in_a_minute_lock_30s)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	time_t now = 1000;
	for (int i = 0; i < 4; i++) {
		if (!CHECK(limiter_allow(l, "admin", "192.0.2.1", now)))
			fprintf(stderr, "  attempt %d was refused\n", i + 1);
		limiter_fail(l, "admin", "192.0.2.1", now);
	}
	CHECK(limiter_allow(l, "admin", "192.0.2.1", now)); /* the fifth */
	limiter_fail(l, "admin", "192.0.2.1", now);
	CHECK(!limiter_allow(l, "admin", "192.0.2.1", now)); /* a sixth, after five failures */
	/* The name from that address is locked, and the address for any name; the name from
	 * elsewhere is not (or anyone could lock the administrator out). */
	CHECK(limiter_allow(l, "admin", "192.0.2.99", now));
	CHECK(!limiter_allow(l, "other", "192.0.2.1", now));
	CHECK(limiter_allow(l, "other", "192.0.2.99", now));
	/* 30 s: still locked at 29, free at 30 (Go: locked while now is before the end) */
	CHECK(!limiter_allow(l, "admin", "192.0.2.1", now + 29));
	CHECK(limiter_allow(l, "admin", "192.0.2.1", now + 30));
	now += 31;
	CHECK(limiter_allow(l, "admin", "192.0.2.1", now));
	/* A success clears the count. */
	for (int i = 0; i < 4; i++)
		limiter_fail(l, "carol", "192.0.2.5", now);
	limiter_success(l, "carol", "192.0.2.5");
	limiter_fail(l, "carol", "192.0.2.5", now);
	CHECK(limiter_allow(l, "carol", "192.0.2.5", now));
	/* Failures older than a minute do not count. */
	for (int i = 0; i < 4; i++)
		limiter_fail(l, "dave", "192.0.2.6", now);
	now += 61;
	limiter_fail(l, "dave", "192.0.2.6", now);
	CHECK(limiter_allow(l, "dave", "192.0.2.6", now));
	/* ... and those within it do: 59 s apart */
	for (int i = 0; i < 4; i++)
		limiter_fail(l, "erin", "192.0.2.7", now);
	limiter_fail(l, "erin", "192.0.2.7", now + 59);
	CHECK(!limiter_allow(l, "erin", "192.0.2.7", now + 59));
	limiter_free(l);
}

/* After a lock ends, the count starts again from nothing. */
TEST(count_starts_again_after_a_lock)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	for (int i = 0; i < 5; i++)
		limiter_fail(l, "bob", "192.0.2.2", 100);
	CHECK(!limiter_allow(l, "bob", "192.0.2.2", 100));
	CHECK(limiter_allow(l, "bob", "192.0.2.2", 130));
	for (int i = 0; i < 4; i++)
		limiter_fail(l, "bob", "192.0.2.2", 130);
	CHECK(limiter_allow(l, "bob", "192.0.2.2", 130));
	limiter_fail(l, "bob", "192.0.2.2", 130);
	CHECK(!limiter_allow(l, "bob", "192.0.2.2", 130));
	limiter_free(l);
}

/* Go's TestTryCountsFirst: Try counts the attempt before the (slow) password check, so many
 * at once from one address cannot all get past the limit. */
TEST(try_counts_first)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	int allowed = 0;
	for (int i = 0; i < 20; i++)
		allowed += limiter_try(l, "admin", "192.0.2.1", 1000);
	CHECK_INT(allowed, 5);
	limiter_free(l);
	l = limiter_new();
	REQUIRE(l != NULL);
	limiter_try(l, "bob", "192.0.2.2", 1000);
	limiter_success(l, "bob", "192.0.2.2");
	for (int i = 0; i < 5; i++)
		if (!CHECK(limiter_try(l, "bob", "192.0.2.2", 1000)))
			fprintf(stderr, "  try %d after a success was refused\n", i + 1);
	limiter_free(l);
}

/* The keys are "p:" ADDR NUL NAME and "a:" ADDR: a name and an address that run together the
 * same are still two keys. */
TEST(keys_are_name_and_address_apart)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	/* five for name "c" from "ab" lock "ab" (any name) and "c" from "ab" */
	for (int i = 0; i < 5; i++)
		limiter_fail(l, "c", "ab", 1000);
	CHECK(!limiter_allow(l, "c", "ab", 1000));
	CHECK(!limiter_allow(l, "x", "ab", 1000));
	/* "bc" from "a" is neither */
	CHECK(limiter_allow(l, "bc", "a", 1000));
	CHECK(limiter_allow(l, "c", "a", 1000));
	CHECK_INT(limiter_size(l), 2);
	/* the empty address is an address like any other */
	for (int i = 0; i < 5; i++)
		limiter_fail(l, "", "", 1000);
	CHECK(!limiter_allow(l, "someone", "", 1000));
	CHECK(limiter_allow(l, "", "a", 1000));
	limiter_free(l);
}

/* Go: "It does not grow without bound under a flood of made-up names." Here the bound is
 * LIMITER_KEYS exactly. */
TEST(flood_of_names)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	char name[64];
	for (int i = 0; i < 20000; i++) {
		int n = i % 40;
		memset(name, 'x', (size_t)n);
		name[n] = (char)('a' + i % 26);
		name[n + 1] = '\0';
		limiter_fail(l, name, "198.51.100.7", 1000);
	}
	CHECK(limiter_size(l) <= LIMITER_KEYS);
	CHECK(limiter_size(l) > 0);
	/* the address itself stays locked through the flood (it is locked, so never dropped) */
	CHECK(!limiter_allow(l, "anyone", "198.51.100.7", 1000));
	limiter_free(l);
}

/* At the bound, a new key first drops those that no longer matter (no lock, no failure
 * within the minute): the locked and the recent are kept. */
TEST(full_drops_the_stale_first)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	char addr[32];
	/* one locked address, and one with a recent failure */
	for (int i = 0; i < 5; i++)
		limiter_fail(l, "u", "203.0.113.1", 1000);
	limiter_fail(l, "u", "203.0.113.2", 1000 + 100);
	/* fill to the bound with keys whose failures are old by then */
	for (int i = 0; limiter_size(l) < LIMITER_KEYS; i++) {
		snprintf(addr, sizeof addr, "10.%d.%d.%d", i >> 16 & 255, i >> 8 & 255, i & 255);
		limiter_fail(l, "u", addr, 1000);
	}
	CHECK_INT(limiter_size(l), LIMITER_KEYS);
	/* at 1000 + 100: the fill's failures are over a minute old; 203.0.113.1's lock has
	 * ended too, its failures cleared at the lock: all stale but .2's two keys */
	limiter_fail(l, "v", "198.51.100.1", 1000 + 100);
	CHECK_INT(limiter_size(l), 4);
	/* .2 keeps its failure: four more lock it */
	for (int i = 0; i < 4; i++)
		limiter_fail(l, "w", "203.0.113.2", 1000 + 101);
	CHECK(!limiter_allow(l, "x", "203.0.113.2", 1000 + 101));
	limiter_free(l);
}

/* At the bound with nothing stale, every key not locked now goes (Go's second pass); with
 * every key locked, the lock that ends first gives way (Go's map would grow). */
TEST(full_of_recent_and_locked)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	char addr[32];
	/* a locked address at 1000 (until 1030) */
	for (int i = 0; i < 5; i++)
		limiter_fail(l, "u", "203.0.113.1", 1000);
	/* recent failures, not locked */
	for (int i = 0; limiter_size(l) < LIMITER_KEYS; i++) {
		snprintf(addr, sizeof addr, "10.%d.%d.%d", i >> 16 & 255, i >> 8 & 255, i & 255);
		limiter_fail(l, "u", addr, 1001);
	}
	limiter_fail(l, "v", "198.51.100.1", 1001);
	/* the two locked keys, and the newcomer's two */
	CHECK_INT(limiter_size(l), 4);
	CHECK(!limiter_allow(l, "u", "203.0.113.1", 1001));
	limiter_free(l);

	/* every key locked: fill with locked addresses, the first locked earliest */
	l = limiter_new();
	REQUIRE(l != NULL);
	for (int i = 0; limiter_size(l) < LIMITER_KEYS; i++) {
		snprintf(addr, sizeof addr, "10.%d.%d.%d", i >> 16 & 255, i >> 8 & 255, i & 255);
		for (int k = 0; k < 5; k++)
			limiter_fail(l, "u", addr, 2000 + i);
	}
	CHECK_INT(limiter_size(l), LIMITER_KEYS);
	CHECK(!limiter_allow(l, "z", "10.0.0.0", 2010));
	CHECK(!limiter_allow(l, "z", "10.0.0.5", 2010));
	/* a newcomer at 2010: room is made by the two earliest locks (10.0.0.0's keys) */
	limiter_fail(l, "v", "198.51.100.1", 2010);
	CHECK_INT(limiter_size(l), LIMITER_KEYS);
	CHECK(limiter_allow(l, "z", "10.0.0.0", 2010));
	CHECK(!limiter_allow(l, "z", "10.0.0.5", 2010));
	/* the newcomer is counted */
	for (int i = 0; i < 4; i++)
		limiter_fail(l, "v", "198.51.100.1", 2010);
	CHECK(!limiter_allow(l, "y", "198.51.100.1", 2010));
	CHECK(limiter_size(l) <= LIMITER_KEYS);
	limiter_free(l);
}

/* Long names and addresses (the PAM fields go to 400 bytes) are keys like the others. */
TEST(long_fields)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	char name[401], addr[401];
	memset(name, 'n', 400);
	name[400] = '\0';
	memset(addr, 'a', 400);
	addr[400] = '\0';
	for (int i = 0; i < 5; i++)
		limiter_fail(l, name, addr, 1000);
	CHECK(!limiter_allow(l, name, addr, 1000));
	name[399] = 'm';
	CHECK(!limiter_allow(l, name, addr, 1000)); /* the address */
	addr[399] = 'b';
	CHECK(limiter_allow(l, name, addr, 1000));
	limiter_success(l, "n", addr); /* nothing to clear: no harm */
	CHECK_INT(limiter_size(l), 2);
	limiter_free(l);
	limiter_free(NULL);
}

/* Go's TestLimiterCountsSources: an IPv6 sender has a whole /64, its addresses are one
 * source; IPv4 in IPv6 is IPv4; a link's own addresses are one source for each link. */
TEST(counts_sources)
{
	struct limiter *l = limiter_new();
	REQUIRE(l != NULL);
	char addr[64];
	for (int i = 0; i < 5; i++) {
		snprintf(addr, sizeof addr, "2001:db8:1:2::%x", i + 1);
		limiter_fail(l, "admin", addr, 1000);
	}
	CHECK(!limiter_allow(l, "admin", "2001:db8:1:2:ffff::9", 1000));
	CHECK(!limiter_allow(l, "other", "2001:db8:1:2::77", 1000));
	CHECK(limiter_allow(l, "admin", "2001:db8:1:3::1", 1000));
	limiter_success(l, "admin", "2001:db8:1:2::8");
	CHECK(limiter_allow(l, "admin", "2001:db8:1:2::1", 1000));
	for (int i = 0; i < 3; i++)
		limiter_fail(l, "bob", "192.0.2.7", 1000);
	for (int i = 0; i < 2; i++)
		limiter_fail(l, "bob", "::ffff:192.0.2.7", 1000);
	CHECK(!limiter_allow(l, "bob", "192.0.2.7", 1000));
	CHECK(!limiter_allow(l, "bob", "::ffff:192.0.2.7", 1000));
	CHECK(limiter_allow(l, "bob", "::ffff:192.0.2.8", 1000));
	for (int i = 0; i < 5; i++) {
		snprintf(addr, sizeof addr, "fe80::%x%%eth0", i + 1);
		limiter_fail(l, "eve", addr, 1000);
	}
	CHECK(!limiter_allow(l, "eve", "fe80::99%eth0", 1000));
	CHECK(limiter_allow(l, "eve", "fe80::1%eth1", 1000));
	limiter_free(l);
}
