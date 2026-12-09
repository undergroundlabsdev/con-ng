// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15: plan the replacement of the TLB entries U-Boot leaves.
 *
 * U-Boot 1.1.5.L10 starts the kernel with its own mappings still in the TLB
 * (PCI, CompactFlash) and with the entries it never wrote as they came out of
 * reset. On the Au1500 all of them are live, and writing an entry that matches
 * another one raises a machine check. The kernel's own clean-up at boot
 * (r4k_tlb_uniquify() in 6.18) does exactly that on this board, before it can
 * report anything. See board-x15.c.
 *
 * This file has no kernel dependencies so that it can be tested on the build
 * host (tests/test_x15_tlb.c).
 */
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#include "x15-tlb.h"

#define X15_TLB_VPN2_MASK	0xffffe000u
#define X15_TLB_FIRST		0x80000000u	/* KSEG0 */
#define X15_TLB_STEP_SHIFT	13		/* one entry maps 2 x 4 KiB */
#define X15_TLB_VALUES		0x20000u	/* KSEG0 and KSEG1 in 8 KiB steps */

/* Does entry E answer for the address in HI, whatever the ASID? */
static int x15_tlb_matches(unsigned int hi, const struct x15_tlb_entry *e)
{
	return ((hi ^ e->entryhi) & X15_TLB_VPN2_MASK & ~e->pagemask) == 0;
}

int x15_tlb_plan(const struct x15_tlb_entry *cur, unsigned int n,
		 unsigned int *new_hi)
{
	unsigned int out[X15_TLB_MAX];
	unsigned int i, j, k = 0;

	if (!cur || !new_hi || n == 0 || n > X15_TLB_MAX)
		return -1;

	for (i = 0; i < n; i++) {
		unsigned int hi = 0;

		/*
		 * Take the next value that none of the present entries answers
		 * for. No value is used twice, so the new entries cannot match
		 * each other either. One entry can rule out many values (a
		 * 16 MiB page mask covers 4096 of them), hence the long list.
		 */
		for (; k < X15_TLB_VALUES; k++) {
			hi = X15_TLB_FIRST + (k << X15_TLB_STEP_SHIFT);
			for (j = 0; j < n; j++)
				if (x15_tlb_matches(hi, &cur[j]))
					break;
			if (j == n)
				break;
		}
		if (k == X15_TLB_VALUES)
			return -1;
		k++;
		out[i] = hi;
	}

	memcpy(new_hi, out, n * sizeof(*out));
	return 0;
}

int x15_tlb_clean(const struct x15_tlb_ops *ops, unsigned int n)
{
	struct x15_tlb_entry cur[X15_TLB_MAX];
	unsigned int new_hi[X15_TLB_MAX];
	unsigned int i;

	if (!ops || n == 0 || n > X15_TLB_MAX)
		return -1;
	for (i = 0; i < n; i++)
		ops->read(i, &cur[i]);
	if (x15_tlb_plan(cur, n, new_hi))
		return -1;
	for (i = 0; i < n; i++)
		ops->write(i, new_hi[i]);
	return n;
}
