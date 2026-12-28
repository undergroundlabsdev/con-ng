/* SPDX-License-Identifier: GPL-2.0-only */
/* ownrate: Go's TestChangeRate. */
#include "t.h"

#include "ownrate.h"

TEST(change_rate)
{
	struct ownrate *r = ownrate_new();
	REQUIRE(r != NULL);
	time_t now = 1000;
	for (int i = 0; i < OWNRATE_MAX; i++, now += 60)
		CHECK(!ownrate_full(r, "bob", now) && ownrate_take(r, "bob", now));
	CHECK(ownrate_full(r, "bob", now) && !ownrate_take(r, "bob", now));
	CHECK(!ownrate_full(r, "eve", now) && ownrate_take(r, "eve", now));
	ownrate_give(r, "bob");
	CHECK(ownrate_take(r, "bob", now) && !ownrate_take(r, "bob", now));
	now += OWNRATE_WINDOW_S - 300; /* the first is over */
	CHECK(ownrate_take(r, "bob", now) && !ownrate_take(r, "bob", now));
	now += 2 * OWNRATE_WINDOW_S;
	CHECK(ownrate_take(r, "bob", now));
	ownrate_give(r, "bob");
	ownrate_give(r, "bob");
	CHECK(!ownrate_full(r, "bob", now));
	ownrate_free(r);
	ownrate_free(NULL);
}
