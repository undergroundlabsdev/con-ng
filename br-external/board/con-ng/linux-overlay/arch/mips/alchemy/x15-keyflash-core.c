// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): identify the board flash and store
 * words in the master key's two places. See x15-keyflash-core.h.
 *
 * No kernel dependencies, so the same source is tested on the build host
 * against a model of the chip (tests/test_x15_keyflash.c).
 */
#include "x15-keyflash-core.h"

#define CMD_1		0x555		/* the unlock addresses, in words */
#define CMD_2		0x2aa
#define CFI_AT		0x55
#define CFI_MAX_REGIONS	8
#define PROGRAM_US	1000		/* the data sheets of such chips: 0.4 ms at most */

static void put(struct x15_kf_io *io, unsigned int win, unsigned int word, unsigned int val)
{
	io->write(io->ctx, win, word, val);
}

static unsigned int get(struct x15_kf_io *io, unsigned int win, unsigned int word)
{
	return io->read(io->ctx, win, word) & 0xffff;
}

/* Whether the chip reads: while it programs or has failed to, two reads differ (DQ6). */
static int steady(struct x15_kf_io *io, unsigned int win, unsigned int word)
{
	return get(io, win, word) == get(io, win, word);
}

/*
 * The block that starts at byte AT of the chip, 0 if none does. The query's
 * table is in address order for some chips, and for others with their small
 * blocks at the top it is the other way round: DOWN reads it so.
 */
static unsigned int block_at(const unsigned int *n, const unsigned int *size,
			     unsigned int regions, int down, unsigned int at)
{
	unsigned int i, r, pos = 0;

	for (i = 0; i < regions; i++) {
		r = down ? regions - 1 - i : i;
		if (at < pos + n[r] * size[r])
			return (at - pos) % size[r] ? 0 : size[r];
		pos += n[r] * size[r];
	}
	return 0;
}

static int judge(struct x15_kf_chip *chip, const unsigned int *n, const unsigned int *size,
		 unsigned int regions)
{
	unsigned int i, total = 0, b;

	if (chip->cmdset != 2)
		return X15_KF_ESET;
	if (chip->size != X15_KF_CHIP_SIZE)
		return X15_KF_ESIZE;
	if (!regions || regions > CFI_MAX_REGIONS)
		return X15_KF_EBLOCK;
	for (i = 0; i < regions; i++) {
		if (!size[i] || size[i] > X15_KF_CHIP_SIZE || n[i] > X15_KF_CHIP_SIZE / size[i])
			return X15_KF_EBLOCK;
		total += n[i] * size[i];
	}
	b = block_at(n, size, regions, 0, 0x200000);
	if (total != X15_KF_CHIP_SIZE || (b != 0x10000 && b != 0x20000) ||
	    block_at(n, size, regions, 1, 0x200000) != b ||
	    block_at(n, size, regions, 0, 0x300000) != b ||
	    block_at(n, size, regions, 1, 0x300000) != b)
		return X15_KF_EBLOCK;
	chip->block = b;
	return 0;
}

int x15_kf_identify(struct x15_kf_io *io, struct x15_kf_chip *chip)
{
	unsigned int n[CFI_MAX_REGIONS], size[CFI_MAX_REGIONS], before[3], q[3];
	unsigned int regions = 0, bits, i, b[4], k;
	int found, back;

	chip->cmdset = chip->size = chip->block = 0;
	for (i = 0; i < 3; i++)
		before[i] = get(io, 0, 0x10 + i);

	io->began++;
	put(io, 0, CFI_AT, 0x98);
	io->delay_us(io->ctx, 1);
	for (i = 0; i < 3; i++)
		q[i] = get(io, 0, 0x10 + i);
	found = q[0] == 'Q' && q[1] == 'R' && q[2] == 'Y';
	if (found) {
		chip->cmdset = (get(io, 0, 0x13) & 0xff) | (get(io, 0, 0x14) & 0xff) << 8;
		bits = get(io, 0, 0x27) & 0xff;
		chip->size = bits < 31 ? 1u << bits : 0;
		regions = get(io, 0, 0x2c) & 0xff;
		for (i = 0; i < regions && i < CFI_MAX_REGIONS; i++) {
			for (k = 0; k < 4; k++)
				b[k] = get(io, 0, 0x2d + 4 * i + k) & 0xff;
			n[i] = (b[0] | b[1] << 8) + 1;
			size[i] = (b[2] | b[3] << 8) * 256;
			if (!size[i])
				size[i] = 128;
		}
	}
	/* AMD's reset; Intel's too, unless the chip has said that it is AMD's. */
	put(io, 0, 0, 0xf0);
	if (chip->cmdset != 2)
		put(io, 0, 0, 0xff);
	io->delay_us(io->ctx, 1);

	back = 1;
	for (i = 0; i < 3; i++)
		if (get(io, 0, 0x10 + i) != before[i])
			back = 0;
	if (!back)
		return X15_KF_ESTUCK;
	io->ended = io->began;
	if (!found)
		return X15_KF_ENOCFI;
	return judge(chip, n, size, regions);
}

/* "con-ng was here" and a NUL, as words. */
static const unsigned short mark[8] = {
	0x6f63, 0x2d6e, 0x676e, 0x7720, 0x7361, 0x6820, 0x7265, 0x0065,
};

int x15_kf_ours(struct x15_kf_io *io, unsigned int win)
{
	unsigned int i, v, whole = 1;

	if (win >= X15_KF_WINDOWS)
		return 0;
	for (i = 0; i < 8; i++) {
		v = get(io, win, i);
		if ((v & mark[i]) != mark[i])
			return 0;
		if (v != mark[i])
			whole = 0;
	}
	if (whole)
		return 1;
	for (; i < X15_KF_AREA / 2; i++)
		if (get(io, win, i) != 0xffff)
			return 0;
	return 1;
}

int x15_kf_program(struct x15_kf_io *io, unsigned int win, unsigned int word, unsigned int val)
{
	unsigned int was, us;

	if (win >= X15_KF_WINDOWS || word >= X15_KF_AREA / 2 || val > 0xffff)
		return X15_KF_EPLACE;
	was = get(io, win, word);
	if (was == val)
		return 0;
	if (was != 0xffff && val != 0 &&
	    !(word < 8 && val == mark[word] && (was & val) == val))
		return X15_KF_EUSED;

	io->began++;
	put(io, win, CMD_1, 0xaa);
	put(io, win, CMD_2, 0x55);
	put(io, win, CMD_1, 0xa0);
	put(io, win, word, val);
	/* Until it is done the chip answers with DQ7 inverted and DQ6 changing. */
	for (us = 0; us < PROGRAM_US; us++) {
		io->delay_us(io->ctx, 1);
		if (get(io, win, word) == val && get(io, win, word) == val)
			break;
	}
	/* Also after a word that was stored: it costs nothing, and ends whatever it was. */
	put(io, win, 0, 0xf0);
	io->delay_us(io->ctx, 1);
	if (!steady(io, win, word))
		return X15_KF_ESTUCK;
	io->ended = io->began;
	if (us == PROGRAM_US)
		return X15_KF_ETIME;
	return get(io, win, word) == val ? 0 : X15_KF_EVERIFY;
}

void x15_kf_quiet(struct x15_kf_io *io)
{
	if (io->began == io->ended)
		return;
	io->delay_us(io->ctx, PROGRAM_US);
	put(io, 0, 0, 0xf0);
	io->delay_us(io->ctx, 1);
}

const char *x15_kf_why(int err)
{
	switch (err) {
	case 0: return "ok";
	case X15_KF_ENOCFI: return "the chip does not answer the CFI query";
	case X15_KF_ESET: return "the chip is not of the AMD command set";
	case X15_KF_ESIZE: return "the chip is not 4 MiB";
	case X15_KF_EBLOCK: return "the places are not blocks of 64 or 128 KiB";
	case X15_KF_EPLACE: return "outside the key's places";
	case X15_KF_EUSED: return "the word is in use";
	case X15_KF_ETIME: return "the chip did not store a word";
	case X15_KF_EVERIFY: return "a word does not read back as written";
	case X15_KF_ESTUCK: return "the chip did not come back to reading";
	}
	return "unknown";
}
