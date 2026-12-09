/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_TLB_H
#define __X15_TLB_H

/* The two registers of a TLB entry that decide which addresses it matches. */
struct x15_tlb_entry {
	unsigned int entryhi;	/* VPN2 in bits 31..13, ASID in bits 7..0 */
	unsigned int pagemask;	/* a set bit takes that address bit out of the match */
};

#define X15_TLB_MAX	64

/*
 * Choose a new EntryHi for each of the N entries of a TLB whose present
 * contents are CUR. No new value is an address that any present entry answers
 * for, whatever that entry's ASID and global bit, and no two are equal: the
 * entries can then be rewritten as 4 KiB pages, in any order, without a write
 * ever matching another entry that is in the TLB at that moment.
 *
 * The values are 8 KiB apart in KSEG0 and KSEG1, addresses the CPU never
 * looks up in the TLB, with ASID 0.
 *
 * Returns 0 and fills NEW_HI[0..N-1]; or -1, leaving NEW_HI alone, if N is 0
 * or above X15_TLB_MAX, a pointer is NULL, or no such values exist.
 */
int x15_tlb_plan(const struct x15_tlb_entry *cur, unsigned int n,
		 unsigned int *new_hi);

/* How x15_tlb_clean() reaches the TLB: the CPU in the kernel, a table in tests. */
struct x15_tlb_ops {
	/* Fill E from TLB entry INDEX. */
	void (*read)(unsigned int index, struct x15_tlb_entry *e);
	/* Write entry INDEX as a pair of invalid 4 KiB pages at ENTRYHI. */
	void (*write)(unsigned int index, unsigned int entryhi);
};

/*
 * Replace all N entries of the TLB: read them all, plan, then write them all.
 * Returns N, or -1 if there is no plan, in which case nothing has been
 * written.
 */
int x15_tlb_clean(const struct x15_tlb_ops *ops, unsigned int n);

#endif
