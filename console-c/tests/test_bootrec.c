/* SPDX-License-Identifier: GPL-2.0-only */
/* bootrec and sha256: the record's reading, the policy (three unconfirmed starts, two of the
 * second image, no loop), torn entries, and SHA-256 against FIPS 180-4's examples. */
#include "t.h"

#include "bootrec.h"
#include "sha256.h"

static unsigned char blk[BOOTREC_BLOCK];

static void fresh(void)
{
	memset(blk, 0xff, sizeof blk);
	memcpy(blk, bootrec_header, 8);
}

/* add: as con-second does, bits only cleared. */
static void add(int type, int arg)
{
	struct bootrec r;
	unsigned char e[4];
	bootrec_read(blk, &r);
	bootrec_entry(type, arg, e);
	for (int i = 0; i < 4; i++)
		blk[r.next + (size_t)i] &= e[i];
}

static enum bootrec_action decide(void)
{
	struct bootrec r;
	bootrec_read(blk, &r);
	return bootrec_decide(&r);
}

TEST(sha256_examples)
{
	char h[65];
	sha256_hex("", 0, h);
	CHECK_STR(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	sha256_hex("abc", 3, h);
	CHECK_STR(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, h);
	CHECK_STR(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
	char *m = malloc(1000000);
	REQUIRE(m != NULL);
	memset(m, 'a', 1000000);
	sha256_hex(m, 1000000, h);
	CHECK_STR(h, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
	free(m);
}

TEST(erased_is_a_fresh_start)
{
	struct bootrec r;
	memset(blk, 0xff, sizeof blk);
	bootrec_read(blk, &r);
	CHECK(r.blank && !r.foreign);
	CHECK_INT((int)r.next, 8);
	CHECK_INT(bootrec_decide(&r), BOOTREC_GO_FLASH);
}

TEST(foreign_bytes_are_no_record)
{
	struct bootrec r;
	memset(blk, 0xff, sizeof blk);
	for (int i = 0; i < 4096; i++)
		blk[i] = (unsigned char)(i * 7 + 1);
	bootrec_read(blk, &r);
	CHECK(r.foreign);
	CHECK_INT(r.entries, 0);
	CHECK_INT(bootrec_decide(&r), BOOTREC_GO_FLASH);
}

TEST(three_unconfirmed_starts_then_the_second)
{
	fresh();
	for (int i = 0; i < 3; i++) {
		CHECK_INT(decide(), BOOTREC_GO_FLASH);
		add('S', 0);
	}
	CHECK_INT(decide(), BOOTREC_GO_SECOND);
	/* one confirmed start in between: the count starts again */
	fresh();
	add('S', 0);
	add('S', 0);
	add('C', 0);
	add('S', 0);
	add('S', 0);
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
}

static bool guarded(void)
{
	struct bootrec r;
	bootrec_read(blk, &r);
	return bootrec_restart_helps(&r);
}

TEST(no_loop_when_the_preferred_image_cannot_be_started)
{
	/* the second image was healthy once; now the drive is away or its image damaged: each
	 * start tries it (F), takes the try back (X) and goes on with the flash's system, which
	 * is not healthy either */
	fresh();
	for (int i = 0; i < 3; i++)
		add('S', 0);
	add('F', 0);
	add('H', 0);
	int restarts = 0;
	while (restarts < 100) {
		if (decide() == BOOTREC_GO_SECOND) {
			add('F', 0);
			add('X', 0);
		}
		add('S', 0);
		if (!guarded())
			break;
		restarts++;
	}
	CHECK(restarts >= 3 && restarts <= BOOTREC_MAX_PREFER);
	/* healthy once: the limit starts anew */
	add('C', 0);
	add('S', 0);
	CHECK(guarded());
}

TEST(no_loop_between_two_bad_images)
{
	fresh();
	int second = 0, alone = 0;
	char seen[41] = "";
	for (int i = 0; i < 40; i++) { /* neither ever comes up */
		if (decide() == BOOTREC_GO_SECOND) {
			second++;
			seen[i] = 'F';
			add('F', 0);
		} else {
			seen[i] = 'S';
			add('S', 0);
			alone += !guarded();
		}
	}
	/* two tries, then one after every third start of the flash's system */
	CHECK(strncmp(seen, "SSSFFSSSFSSSFSSSF", 17) == 0);
	CHECK_INT(second, 10);
	/* from the first failure of both on, no start of the flash's restarts by itself */
	CHECK_INT(alone, 40 - 10 - 3);
	add('C', 0);
	for (int i = 0; i < 3; i++) {
		CHECK_INT(decide(), BOOTREC_GO_FLASH);
		add('S', 0);
		CHECK(guarded());
	}
	CHECK_INT(decide(), BOOTREC_GO_SECOND);
}

TEST(power_cuts_do_not_lose_a_healthy_second)
{
	fresh();
	for (int i = 0; i < 3; i++)
		add('S', 0);
	add('F', 0);
	add('H', 0);
	/* two short power cuts, each before the second image was confirmed */
	add('F', 0);
	add('F', 0);
	/* one start of the flash's system, then the second again */
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
	add('S', 0);
	CHECK(guarded());
	CHECK_INT(decide(), BOOTREC_GO_SECOND);
	add('F', 0);
	add('H', 0);
	CHECK_INT(decide(), BOOTREC_GO_SECOND);
	/* it went bad for good: the restarts by themselves end */
	int restarts = 0;
	for (int i = 0; i < 60; i++) {
		if (decide() == BOOTREC_GO_SECOND) {
			add('F', 0);
			continue;
		}
		add('S', 0);
		restarts += guarded();
	}
	CHECK(restarts > 0 && restarts < 10);
}

TEST(a_second_that_could_not_be_started_is_no_try)
{
	struct bootrec r;
	fresh();
	for (int i = 0; i < 3; i++)
		add('S', 0);
	for (int i = 0; i < 6; i++) { /* the drive is not there */
		CHECK_INT(decide(), BOOTREC_GO_SECOND);
		add('F', 0);
		add('X', 0);
		add('S', 0);
	}
	bootrec_read(blk, &r);
	CHECK_INT(r.second_fails, 0);
	/* X takes back only the entry before it, and never a trial's */
	add('F', 0);
	add('S', 0);
	add('X', 0);
	add('F', 1);
	add('X', 0);
	bootrec_read(blk, &r);
	CHECK_INT(r.second_fails, 1);
}

TEST(settings_changed_on_a_copy)
{
	struct bootrec r;
	fresh();
	bootrec_read(blk, &r);
	CHECK(!r.changed);
	add('U', 1);
	add('U', 2);
	add('S', 0);
	add('C', 0);
	add('N', 0);
	bootrec_read(blk, &r);
	CHECK(r.changed);
	CHECK_INT(r.changed_n, 2);
	add('V', 0);
	bootrec_read(blk, &r);
	CHECK(!r.changed);
}

TEST(a_healthy_second_goes_on_until_told)
{
	fresh();
	for (int i = 0; i < 3; i++)
		add('S', 0);
	for (int i = 0; i < 10; i++) {
		CHECK_INT(decide(), BOOTREC_GO_SECOND);
		add('F', 0);
		add('H', 0);
	}
	/* it goes bad too: two more, then a start of the flash's */
	add('F', 0);
	CHECK_INT(decide(), BOOTREC_GO_SECOND);
	add('F', 0);
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
	add('S', 0);
	add('H', 0);
	CHECK_INT(decide(), BOOTREC_GO_SECOND);
	add('N', 0);
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
}

TEST(a_trial_is_used_once_and_decides_nothing)
{
	struct bootrec r;
	fresh();
	add('T', BOOTREC_SECONDBIN);
	bootrec_read(blk, &r);
	CHECK_INT(bootrec_decide(&r), BOOTREC_GO_TRIAL);
	CHECK_INT(r.trial_of, BOOTREC_SECONDBIN);
	add('F', 1);
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
	add('H', 1);
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
	bootrec_read(blk, &r);
	CHECK_INT(r.second_fails, 0);
	add('T', BOOTREC_NEXT);
	add('X', 0); /* it could not be started */
	CHECK_INT(decide(), BOOTREC_GO_FLASH);
}

TEST(torn_entries_count_for_nothing)
{
	struct bootrec r;
	fresh();
	add('S', 0);
	bootrec_read(blk, &r);
	blk[r.next] = 'S'; /* power lost after the first byte */
	bootrec_read(blk, &r);
	CHECK_INT(r.starts, 1);
	CHECK_INT(r.torn, 1);
	CHECK_INT((int)r.next, 16);
	add('S', 0);
	bootrec_read(blk, &r);
	CHECK_INT(r.starts, 2);
	/* a hole of erased words before the last entry is not the end */
	fresh();
	bootrec_entry('S', 0, blk + 400);
	bootrec_read(blk, &r);
	CHECK_INT((int)r.next, 404);
	CHECK_INT(r.starts, 1);
}

TEST(full_and_compacted)
{
	struct bootrec r, c;
	fresh();
	for (size_t i = 8; i < sizeof blk; i += 8) {
		bootrec_entry('S', 0, blk + i);
		if (i + 4 < sizeof blk)
			bootrec_entry(i + 24 > sizeof blk ? 'S' : 'C', 0, blk + i + 4);
	}
	bootrec_read(blk, &r);
	CHECK_INT((int)r.next, BOOTREC_BLOCK);
	r.second_fails = 9;
	r.since = 2;
	r.changed = true;
	r.changed_n = 77;
	r.prefer = true;
	r.trial = true;
	r.trial_of = 1;
	unsigned char e[BOOTREC_COMPACT];
	int n = bootrec_compact(&r, e);
	CHECK(n * 4 <= BOOTREC_COMPACT);
	fresh();
	memcpy(blk + 8, e, (size_t)n * 4);
	bootrec_read(blk, &c);
	CHECK_INT(c.starts, r.starts < 3 ? r.starts : 3);
	CHECK_INT(c.second_fails, 8);
	CHECK_INT(c.since, 2);
	CHECK(c.changed && c.changed_n == 77);
	CHECK(c.prefer && c.trial && c.trial_of == 1);
}
