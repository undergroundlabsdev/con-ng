// SPDX-License-Identifier: GPL-2.0-only
/*
 * The pinned kernel's TLB clean-up, run on a simulated Au1500 TLB.
 *
 * What the simulation takes from the hardware (SLC16, 2026-12-02): entries left
 * by the boot loader or by reset are live, and a TLB write that matches another
 * entry raises a machine check instead of being carried out.
 *
 * kernel_uniquify.inc is cut out of the kernel's arch/mips/mm/tlb-r4k.c by
 * tests/test_tlb_uniquify_sim.sh; everything it needs from the kernel is
 * stood in for below.
 */
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-tlb.c"
#include "x15_uboot_tlb.h"

#define TLBSIZE X15_UBOOT_TLB_SIZE

/* ---- the simulated CPU ---- */

static struct x15_uboot_tlb sim_tlb[TLBSIZE];
static unsigned int r_index, r_entryhi, r_entrylo0, r_entrylo1, r_pagemask;
static jmp_buf sim_trap;
static struct {
	int write_no;		/* how many writes had succeeded */
	unsigned int index;	/* the entry being written */
	unsigned int entryhi;	/* with this value */
	unsigned int other;	/* the entry it matched */
} sim_mcheck;
static int sim_writes, sim_warned;

/* Start one step of a boot: nothing written, no machine check yet. */
static void sim_begin(void)
{
	sim_writes = 0;
	sim_warned = 0;
	sim_mcheck.write_no = -1;
}

/* Why the last step did not finish, for a failure message. */
static const char *sim_why(void)
{
	static char buf[128];

	if (sim_mcheck.write_no < 0)
		return "it gave up without a machine check";
	snprintf(buf, sizeof(buf), "machine check at write #%d: entry %u, EntryHi %08x, matches entry %u",
		 sim_mcheck.write_no, sim_mcheck.index, sim_mcheck.entryhi, sim_mcheck.other);
	return buf;
}

static void tlb_read(void)
{
	r_entryhi = sim_tlb[r_index].hi;
	r_entrylo0 = sim_tlb[r_index].lo0;
	r_entrylo1 = sim_tlb[r_index].lo1;
	r_pagemask = sim_tlb[r_index].mask;
}

/*
 * Would the entry in the registers and entry E both answer for some address?
 * How the Au1500 treats an entry whose two G bits differ (seen in entries not
 * written since reset) is not known; the strictest reading is used: an
 * entry is global if either bit is set.
 */
static bool sim_match(const struct x15_uboot_tlb *e)
{
	unsigned int care = 0xffffe000u & ~r_pagemask & ~e->mask;

	if ((r_entryhi ^ e->hi) & care)
		return false;
	if ((r_entrylo0 & r_entrylo1 & 1) || ((e->lo0 | e->lo1) & 1))
		return true;
	return (r_entryhi & 0xff) == (e->hi & 0xff);
}

static void tlb_write_indexed(void)
{
	unsigned int j;

	for (j = 0; j < TLBSIZE; j++) {
		if (j == r_index || !sim_match(&sim_tlb[j]))
			continue;
		sim_mcheck.write_no = sim_writes;
		sim_mcheck.index = r_index;
		sim_mcheck.entryhi = r_entryhi;
		sim_mcheck.other = j;
		longjmp(sim_trap, 1);
	}
	sim_tlb[r_index].hi = r_entryhi;
	sim_tlb[r_index].lo0 = r_entrylo0;
	sim_tlb[r_index].lo1 = r_entrylo1;
	sim_tlb[r_index].mask = r_pagemask;
	sim_writes++;
}

/* ---- what the kernel's code uses ---- */

#define __ref
#define VPN2_SHIFT		13
#define PM_4K			0
#define PM_DEFAULT_MASK		PM_4K
#define ENTRYLO_G		1
#define GENMASK(h, l)		((((1ULL << ((h) - (l) + 1)) - 1)) << (l))
#define ilog2(x)		(63 - __builtin_clzll((unsigned long long)(x)))
#define max(a, b)		((a) > (b) ? (a) : (b))
#define cpu_has_64bits		0
#define cpu_asid_mask(c)	0xffULL
#define WARN_ON(c)		({ int warn_ = !!(c); if (warn_) sim_warned = 1; warn_; })
#define mtc0_tlbr_hazard()	((void)0)
#define tlb_read_hazard()	((void)0)
#define mtc0_tlbw_hazard()	((void)0)

static struct { int vmbits; } current_cpu_data = { 31 };	/* a 32-bit CPU */

static int num_wired_entries(void) { return 0; }	/* r4k_tlb_configure() clears Wired first */
static void dump_tlb_all(void) { }
static void write_c0_index(unsigned int v) { r_index = v; }
static void write_c0_pagemask(unsigned int v) { r_pagemask = v; }
static void write_c0_entrylo0(unsigned int v) { r_entrylo0 = v; }
static void write_c0_entrylo1(unsigned int v) { r_entrylo1 = v; }
static void write_c0_entryhi_native(unsigned long long v) { r_entryhi = (unsigned int)v; }
static unsigned long long read_c0_entryhi_native(void) { return r_entryhi; }
static unsigned int read_c0_entrylo0(void) { return r_entrylo0; }
static unsigned int read_c0_pagemask(void) { return r_pagemask; }

#include "kernel_uniquify.inc"

/* ---- the three steps of a boot ---- */

/* r4k_tlb_uniquify(): returns true if it finished, false on a machine check. */
static bool kernel_uniquify(void)
{
	struct tlbent table[TLBSIZE];

	sim_begin();
	if (setjmp(sim_trap))
		return false;
	r4k_tlb_uniquify_read(table, TLBSIZE);
	qsort(table, TLBSIZE, sizeof(table[0]), r4k_entry_cmp);
	r4k_tlb_uniquify_write(table, TLBSIZE);
	return true;
}

/* local_flush_tlb_all() on a CPU without EHINV, which always follows. */
static bool kernel_flush(void)
{
	unsigned int entry;

	sim_begin();
	if (setjmp(sim_trap))
		return false;
	r_entrylo0 = r_entrylo1 = 0;
	r_pagemask = PM_DEFAULT_MASK;
	for (entry = 0; entry < TLBSIZE; entry++) {
		r_entryhi = 0x80000000u + (entry << (12 + 1));	/* UNIQUE_ENTRYHI(entry) */
		r_index = entry;
		tlb_write_indexed();
	}
	return true;
}

/* x15_tlb_setup() in board-x15.c, with the simulated TLB behind the same calls. */
static void board_read(unsigned int index, struct x15_tlb_entry *e)
{
	r_index = index;
	tlb_read();
	e->entryhi = r_entryhi;
	e->pagemask = r_pagemask;
}

static void board_write(unsigned int index, unsigned int entryhi)
{
	r_pagemask = PM_4K;
	r_entrylo0 = r_entrylo1 = 0;
	r_entryhi = entryhi;
	r_index = index;
	tlb_write_indexed();
}

static const struct x15_tlb_ops board_ops = { board_read, board_write };

static bool board_clean(void)
{
	sim_begin();
	if (setjmp(sim_trap))
		return false;
	return x15_tlb_clean(&board_ops, TLBSIZE) == TLBSIZE;
}

/* ---- the checks ---- */

static int failures;

#define CHECK(cond, ...) do { \
	if (!(cond)) { \
		printf("FAIL: %s: ", name); printf(__VA_ARGS__); printf("\n"); \
		failures++; return; \
	} } while (0)

/* What the hardware did on the first boots: the first write, EntryHi 0, into INDEX. */
static void expect_first_boot(const char *name, const struct x15_uboot_tlb *left, unsigned int index)
{
	memcpy(sim_tlb, left, sizeof(sim_tlb));
	CHECK(!kernel_uniquify(), "the kernel's clean-up finished; on the hardware it raised a machine check");
	CHECK(sim_mcheck.write_no == 0 && sim_mcheck.index == index && sim_mcheck.entryhi == 0,
	      "%s; the hardware stopped at write #0, entry %u, EntryHi 00000000", sim_why(), index);
	CHECK(sim_mcheck.other == 3, "matched entry %u; expected U-Boot's entry 3", sim_mcheck.other);
}

/* With the board's clean-up first, nothing may raise a machine check. */
static void expect_clean_boot(const char *name, const struct x15_uboot_tlb *left)
{
	unsigned int i, j;

	memcpy(sim_tlb, left, sizeof(sim_tlb));
	CHECK(board_clean(), "the board's clean-up: %s", sim_why());
	CHECK(sim_writes == TLBSIZE, "the board's clean-up wrote %d entries", sim_writes);
	CHECK(kernel_uniquify(), "the kernel's clean-up after the board's: %s", sim_why());
	CHECK(sim_writes == TLBSIZE && !sim_warned,
	      "the kernel's clean-up wrote %d entries%s", sim_writes, sim_warned ? " and warned" : "");
	CHECK(kernel_flush(), "local_flush_tlb_all() after both: %s", sim_why());
	for (i = 0; i < TLBSIZE; i++)
		for (j = 0; j < i; j++)
			CHECK(sim_tlb[i].hi != sim_tlb[j].hi, "entries %u and %u end up equal", j, i);
}

static void test_random_leftovers(void)
{
	struct x15_uboot_tlb left[TLBSIZE];
	static const unsigned int uboot[] = { 0, 1, 2, 3, 22 };
	unsigned int seed = 2026, round, i;
	int failures_before = failures;
	char name[80];

	for (round = 0; round < 5000; round++) {
		for (i = 0; i < TLBSIZE; i++) {
			seed = seed * 1103515245u + 12345u; left[i].hi = seed;
			seed = seed * 1103515245u + 12345u; left[i].lo0 = seed >> 2;
			seed = seed * 1103515245u + 12345u; left[i].lo1 = seed >> 2;
			seed = seed * 1103515245u + 12345u; left[i].mask = seed & 0x01ffe000;
			/* Often where the clean-ups put their own values. */
			if (round % 3 == 1)
				left[i].hi = 0x80000000u | (left[i].hi & 0x003fffff);
			if (round % 3 == 2)
				left[i].hi &= 0x003fffff;
		}
		for (i = 0; i < sizeof(uboot) / sizeof(uboot[0]); i++)
			left[uboot[i]] = x15_uboot_tlb[uboot[i]];
		snprintf(name, sizeof(name), "U-Boot's entries with random leftovers, round %u", round);
		expect_clean_boot(name, left);
		if (failures != failures_before)
			return;
	}
}

int main(void)
{
	expect_first_boot("first boot, as recorded", x15_uboot_tlb, 22);
	expect_first_boot("second power-on, as recorded", x15_uboot_tlb_b, 5);
	expect_first_boot("after a restart from Linux, as recorded", x15_uboot_tlb_c, 22);
	expect_clean_boot("first boot with the board's clean-up", x15_uboot_tlb);
	expect_clean_boot("second power-on with the board's clean-up", x15_uboot_tlb_b);
	expect_clean_boot("after a restart from Linux, with the board's clean-up", x15_uboot_tlb_c);
	test_random_leftovers();
	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
