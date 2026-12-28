/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_KEYFLASH_CORE_H
#define __X15_KEYFLASH_CORE_H

/*
 * The two places in the X15's board flash that hold the unit's master key
 * (con-ng project, 2026-12-24-master-key-design.md).
 *
 * The flash is what the boot loader runs from, and nothing resets it at a
 * restart. So: reading sends the chip nothing; a command sequence is one call
 * here, which the caller makes with interrupts off; and each ends with the
 * chip reading again, on every path. There is no erase command.
 *
 * Window 0 is the 64 KiB from the chip's 0x200000, window 1 those from
 * 0x300000. The chip's command addresses are low bits only, so they fall inside
 * the windows, and nothing here can reach any other part of the chip. Data is
 * in the order the CPU sees the bytes: a word's low byte is the even address.
 */
#define X15_KF_WINDOWS		2
#define X15_KF_AREA		0x10000		/* a window, in bytes */
#define X15_KF_CHIP_SIZE	0x400000	/* the only size known */

struct x15_kf_io {
	unsigned int (*read)(void *ctx, unsigned int win, unsigned int word);
	void (*write)(void *ctx, unsigned int win, unsigned int word, unsigned int val);
	void (*delay_us)(void *ctx, unsigned int us);
	void *ctx;
	unsigned int began, ended;	/* sequences: they differ while the chip may not be reading */
};

struct x15_kf_chip {			/* what the chip says of itself */
	unsigned int cmdset, size, block;	/* block: at both places, 0 if not known */
};

#define X15_KF_ENOCFI	(-1)	/* no answer to the query */
#define X15_KF_ESET	(-2)	/* another command set than AMD's (2) */
#define X15_KF_ESIZE	(-3)	/* not 4 MiB */
#define X15_KF_EBLOCK	(-4)	/* the places are not blocks of 64 or 128 KiB */
#define X15_KF_EPLACE	(-5)	/* outside the places, or a place in other use */
#define X15_KF_EUSED	(-6)	/* not erased, nor to become zero */
#define X15_KF_ETIME	(-7)	/* the word was not stored in time, or refused */
#define X15_KF_EVERIFY	(-8)	/* it reads back otherwise */
#define X15_KF_ESTUCK	(-9)	/* the chip did not come back to reading */

/* Asks the chip; chip is filled as far as it answered. 0 if it is one we may write. */
int x15_kf_identify(struct x15_kf_io *io, struct x15_kf_chip *chip);

/*
 * Whether window WIN may be written: it begins with a con-ng record's mark
 * ("con-ng was here"), or is erased but for a mark cut off while it was
 * written. Reads only.
 */
int x15_kf_ours(struct x15_kf_io *io, unsigned int win);

/*
 * One word (its number in the window) stored: over 0xffff, or any word made 0,
 * or the mark's own words at the start completed.
 */
int x15_kf_program(struct x15_kf_io *io, unsigned int win, unsigned int word, unsigned int val);

/* Before a restart: the read command, if a sequence has not ended well; else nothing. */
void x15_kf_quiet(struct x15_kf_io *io);

const char *x15_kf_why(int err);

#endif
