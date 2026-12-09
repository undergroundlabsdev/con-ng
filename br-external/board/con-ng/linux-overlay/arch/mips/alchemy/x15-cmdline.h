/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_CMDLINE_H
#define __X15_CMDLINE_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stddef.h>
#endif

/*
 * Rewrite, in place, the command line the Lantronix U-Boot passes so that a
 * current kernel can use it. SIZE is the size of the buffer holding CMDLINE.
 */
void x15_fixup_cmdline(char *cmdline, size_t size);

/*
 * Find the word KEY<aa:bb:cc:dd:ee:ff> in CMDLINE (KEY includes the '=', as in
 * "eth1addr=") and store the six bytes in MAC. Returns 0, or -1 if there is no
 * such word; MAC is then left as it was.
 */
int x15_cmdline_get_mac(const char *cmdline, const char *key, unsigned char mac[6]);

#endif
