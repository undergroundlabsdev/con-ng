/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_HANDOVER_H
#define __X15_HANDOVER_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#endif

/*
 * One page just below the kernel's load address (0x00100000), kept out of the
 * allocator, in which a kernel leaves the boot arguments for a kernel it
 * starts with kexec.
 */
#define X15_HANDOVER_PHYS	0x000ff000UL
#define X15_HANDOVER_SIZE	0x1000

struct x15_handover {
	unsigned long argc, argv, envp;
};

/*
 * The command line for the next kernel: the text of SEGMENT after its "kexec "
 * prefix (kexec-tools hands the command line over that way), then each of the
 * words "ethaddr=..." and "eth1addr=..." of FW_CMDLINE that the new text has no
 * word of the same key for. Words are separated by single spaces in DST.
 * Returns 0, or -1 if SEGMENT lacks the prefix, an argument is NULL, or DST
 * (SIZE bytes) is too small; DST is then an empty string.
 */
int x15_handover_cmdline(char *dst, size_t size, const char *segment, const char *fw_cmdline);

/*
 * Lay out in BUF (SIZE bytes), for a reader that sees BUF at address BASE,
 * what the Alchemy start-up code takes from the firmware:
 *   argv[] = { NULL, word 1, word 2, ..., NULL }	the words of CMDLINE
 *   envp[] = { "memsize=<MEMSIZE in decimal>", NULL }
 * The tables are arrays of 32-bit addresses. Fills OUT with the word count
 * plus 1 and the addresses of the two tables. Returns 0, or -1 if it does not
 * fit or an argument is NULL; BUF is then all zeros. Never writes outside BUF.
 */
int x15_handover_build(char *buf, size_t size, unsigned long base, const char *cmdline,
		       unsigned long memsize, struct x15_handover *out);

/* A complete hand-over: the page as it will be copied, and where its tables are. */
struct x15_handover_state {
	char page[X15_HANDOVER_SIZE];
	struct x15_handover args;
	int valid;
};

/*
 * Work out the hand-over for the command line in SEGMENT (see
 * x15_handover_cmdline()) and put it in ST, all or nothing: when this returns -1,
 * ST is exactly as it was, so the hand-over of an earlier call stays in force.
 * WORK is space to build in. CMDLINE (CMDLINE_SIZE bytes) receives the command
 * line that was built.
 */
int x15_handover_prepare(struct x15_handover_state *st, struct x15_handover_state *work,
			 char *cmdline, size_t cmdline_size, const char *segment,
			 const char *fw_cmdline, unsigned long memsize, unsigned long base);

#endif
