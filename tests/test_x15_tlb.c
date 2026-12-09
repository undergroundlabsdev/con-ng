// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the X15 TLB clean-up plan. The kernel source file is
 * included directly, so the code tested is the code that goes into the kernel.
 * Built and run by tests/test_x15_tlb.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-tlb.c"
#include "x15_uboot_tlb.h"

static int failures;

#define CHECK(cond, ...) do { \
	if (!(cond)) { \
		printf("FAIL: %s: ", name); printf(__VA_ARGS__); printf("\n"); \
		failures++; return; \
	} } while (0)

/*
 * The test's own statement of "these two entries can answer for the same
 * address": every VPN2 bit that neither page mask excludes is equal. The ASID
 * and the global bit are ignored on purpose, which is the strictest reading.
 */
static int same_address(unsigned int hi_a, unsigned int mask_a,
			unsigned int hi_b, unsigned int mask_b)
{
	unsigned int care = 0xffffe000u & ~mask_a & ~mask_b;

	return ((hi_a ^ hi_b) & care) == 0;
}

/*
 * Plan for CUR and check the plan: no new value is an address that an entry of
 * CUR answers for, and no two new values are the same.
 */
static void expect_safe(const char *name, const struct x15_tlb_entry *cur, unsigned int n)
{
	unsigned int new_hi[X15_TLB_MAX];
	unsigned int i, j;

	CHECK(x15_tlb_plan(cur, n, new_hi) == 0, "no plan for %u entries", n);
	for (i = 0; i < n; i++) {
		CHECK(new_hi[i] >= 0x80000000u && new_hi[i] <= 0xbfffe000u,
		      "entry %u gets %08x, outside KSEG0/KSEG1", i, new_hi[i]);
		CHECK((new_hi[i] & 0x1fff) == 0,
		      "entry %u gets %08x: ASID or low bits set", i, new_hi[i]);
		for (j = 0; j < n; j++)
			CHECK(!same_address(new_hi[i], 0, cur[j].entryhi, cur[j].pagemask),
			      "the value for entry %u (%08x) matches entry %u (%08x mask %08x)",
			      i, new_hi[i], j, cur[j].entryhi, cur[j].pagemask);
		for (j = 0; j < i; j++)
			CHECK(new_hi[i] != new_hi[j],
			      "entries %u and %u both get %08x", j, i, new_hi[i]);
	}
}

static void test_uboot_state(void)
{
	const char *name = "the TLB U-Boot leaves";
	struct x15_tlb_entry cur[X15_UBOOT_TLB_SIZE];
	unsigned int new_hi[X15_UBOOT_TLB_SIZE];
	unsigned int i;

	for (i = 0; i < X15_UBOOT_TLB_SIZE; i++) {
		cur[i].entryhi = x15_uboot_tlb[i].hi;
		cur[i].pagemask = x15_uboot_tlb[i].mask;
	}
	expect_safe(name, cur, X15_UBOOT_TLB_SIZE);
	/* Nothing there is in the way, so the plan is the plain sequence. */
	CHECK(x15_tlb_plan(cur, X15_UBOOT_TLB_SIZE, new_hi) == 0, "no plan");
	for (i = 0; i < X15_UBOOT_TLB_SIZE; i++)
		CHECK(new_hi[i] == 0x80000000u + (i << 13),
		      "entry %u gets %08x, want %08x", i, new_hi[i], 0x80000000u + (i << 13));
}

/* Firmware that already left the very values the plan would start with. */
static void test_values_already_present(void)
{
	const char *name = "first values already in the TLB";
	struct x15_tlb_entry cur[8];
	unsigned int new_hi[8];
	unsigned int i;

	/* In reverse, so that entry 0 cannot simply take the first value. */
	for (i = 0; i < 8; i++) {
		cur[i].entryhi = 0x80000000u + ((7 - i) << 13);
		cur[i].pagemask = 0;
	}
	expect_safe(name, cur, 8);
	CHECK(x15_tlb_plan(cur, 8, new_hi) == 0, "no plan");
	CHECK(new_hi[0] != 0x80000000u, "entry 0 took %08x while entry 7 still held it", new_hi[0]);
}

/* A large or malformed page mask makes one entry answer for many addresses. */
static void test_wide_masks(void)
{
	const char *name = "entries with wide page masks";
	struct x15_tlb_entry cur[32];
	unsigned int new_hi[32];
	unsigned int i;

	/*
	 * Entries 1 to 31, of 2 x 16 MiB each, tile KSEG0 and KSEG1 upwards from
	 * the bottom; every new value has to go above them.
	 */
	cur[0].entryhi = 0;
	cur[0].pagemask = 0;
	for (i = 1; i < 32; i++) {
		cur[i].entryhi = 0x80000000u + ((i - 1) << 25);
		cur[i].pagemask = 0x01ffe000;
	}
	expect_safe(name, cur, 32);
	CHECK(x15_tlb_plan(cur, 32, new_hi) == 0, "no plan");
	CHECK(new_hi[0] >= 0x80000000u + (31u << 25),
	      "entry 0 gets %08x, inside the span the other entries cover", new_hi[0]);

	/* A mask with holes: bits 24 and 13 only. */
	cur[0].entryhi = 0x80000000u;
	cur[0].pagemask = 0x01002000;
	cur[1].entryhi = 0x12340000;
	cur[1].pagemask = 0;
	expect_safe("an entry whose page mask has holes", cur, 2);
}

static void test_cannot_plan(void)
{
	const char *name = "cases with no plan";
	struct x15_tlb_entry cur[X15_TLB_MAX + 1];
	unsigned int new_hi[X15_TLB_MAX + 1];
	unsigned int i;

	memset(cur, 0, sizeof(cur));
	for (i = 0; i < X15_TLB_MAX + 1; i++)
		new_hi[i] = 0xdeadbeef;

	CHECK(x15_tlb_plan(cur, 0, new_hi) == -1, "accepted 0 entries");
	CHECK(x15_tlb_plan(cur, X15_TLB_MAX + 1, new_hi) == -1, "accepted more than X15_TLB_MAX entries");
	CHECK(x15_tlb_plan(NULL, 4, new_hi) == -1, "accepted a NULL table");
	CHECK(x15_tlb_plan(cur, 4, NULL) == -1, "accepted a NULL result");

	/* An entry that answers for every address leaves nothing to choose. */
	cur[1].entryhi = 0;
	cur[1].pagemask = 0xffffe000;
	CHECK(x15_tlb_plan(cur, 2, new_hi) == -1, "found a value although entry 1 matches everything");
	for (i = 0; i < X15_TLB_MAX + 1; i++)
		CHECK(new_hi[i] == 0xdeadbeef, "wrote result %u although there is no plan", i);
}

static void test_sizes(void)
{
	struct x15_tlb_entry cur[X15_TLB_MAX];
	unsigned int i;

	for (i = 0; i < X15_TLB_MAX; i++) {
		cur[i].entryhi = 0;
		cur[i].pagemask = 0;
	}
	cur[0].entryhi = 0x80000000u;
	expect_safe("one entry, holding the first value", cur, 1);
	cur[0].entryhi = 0;
	expect_safe("all entries identical", cur, 32);
	expect_safe("the largest table", cur, X15_TLB_MAX);
}

/* Any contents the Au1500 can hold: page mask bits 24..13 only. */
static void test_random_contents(void)
{
	struct x15_tlb_entry cur[32];
	unsigned int seed = 12345, round, i;
	int failures_before = failures;
	char name[64];

	for (round = 0; round < 20000; round++) {
		for (i = 0; i < 32; i++) {
			seed = seed * 1103515245u + 12345u;
			cur[i].entryhi = seed;
			seed = seed * 1103515245u + 12345u;
			cur[i].pagemask = seed & 0x01ffe000;
			/* Often inside the range the plan draws from. */
			if (round & 1)
				cur[i].entryhi = 0x80000000u | (cur[i].entryhi & 0x003fffff);
		}
		snprintf(name, sizeof(name), "random contents, round %u", round);
		expect_safe(name, cur, 32);
		if (failures != failures_before)
			return;
	}
}

/* A TLB for x15_tlb_clean(): a table that checks every write the way the CPU would. */
static struct x15_tlb_entry fake_tlb[X15_TLB_MAX];
static unsigned int fake_n, fake_reads, fake_writes;
static int fake_clash = -1, fake_read_after_write;

static void fake_read(unsigned int index, struct x15_tlb_entry *e)
{
	if (fake_writes)
		fake_read_after_write = 1;
	fake_reads++;
	*e = fake_tlb[index];
}

static void fake_write(unsigned int index, unsigned int entryhi)
{
	unsigned int j;

	for (j = 0; j < fake_n; j++)
		if (j != index && fake_clash < 0 &&
		    same_address(entryhi, 0, fake_tlb[j].entryhi, fake_tlb[j].pagemask))
			fake_clash = (int)index;
	fake_tlb[index].entryhi = entryhi;
	fake_tlb[index].pagemask = 0;
	fake_writes++;
}

static const struct x15_tlb_ops fake_ops = { fake_read, fake_write };

static void fake_load(const struct x15_uboot_tlb *src, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		fake_tlb[i].entryhi = src[i].hi;
		fake_tlb[i].pagemask = src[i].mask;
	}
	fake_n = n;
	fake_reads = fake_writes = 0;
	fake_clash = -1;
	fake_read_after_write = 0;
}

static void expect_clean(const char *name, const struct x15_uboot_tlb *src)
{
	unsigned int i, j;

	fake_load(src, X15_UBOOT_TLB_SIZE);
	CHECK(x15_tlb_clean(&fake_ops, fake_n) == (int)fake_n, "did not report %u entries", fake_n);
	CHECK(fake_reads == fake_n, "%u reads for %u entries", fake_reads, fake_n);
	CHECK(fake_writes == fake_n, "%u writes for %u entries", fake_writes, fake_n);
	CHECK(!fake_read_after_write, "read the TLB again after starting to write");
	CHECK(fake_clash < 0, "the write of entry %d matched another entry", fake_clash);
	for (i = 0; i < fake_n; i++) {
		CHECK(fake_tlb[i].entryhi >= 0x80000000u && fake_tlb[i].entryhi <= 0xbfffe000u,
		      "entry %u ends as %08x", i, fake_tlb[i].entryhi);
		for (j = 0; j < i; j++)
			CHECK(fake_tlb[i].entryhi != fake_tlb[j].entryhi,
			      "entries %u and %u both end as %08x", j, i, fake_tlb[i].entryhi);
	}
}

static void test_clean(void)
{
	const char *name = "cleaning a TLB with no plan";
	struct x15_uboot_tlb all[2] = { { 0, 0, 0, 0 }, { 0, 0, 0, 0xffffe000 } };

	expect_clean("cleaning the TLB U-Boot leaves", x15_uboot_tlb);
	expect_clean("cleaning the TLB U-Boot leaves, second sample", x15_uboot_tlb_b);
	expect_clean("cleaning the TLB U-Boot leaves after a restart from Linux", x15_uboot_tlb_c);

	/* No plan: report it and write nothing. */
	fake_load(all, 2);
	CHECK(x15_tlb_clean(&fake_ops, 2) == -1, "reported success although entry 1 matches everything");
	CHECK(fake_writes == 0, "wrote %u entries without a plan", fake_writes);
	fake_load(all, 2);
	CHECK(x15_tlb_clean(&fake_ops, X15_TLB_MAX + 1) == -1, "accepted more than X15_TLB_MAX entries");
	CHECK(fake_reads == 0 && fake_writes == 0, "touched the TLB for a size it cannot handle");
	CHECK(x15_tlb_clean(NULL, 2) == -1, "accepted NULL operations");
}

int main(void)
{
	test_uboot_state();
	test_clean();
	test_values_already_present();
	test_wide_masks();
	test_cannot_plan();
	test_sizes();
	test_random_contents();
	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
