// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the master key's flash core. The kernel source file is
 * included directly, and runs against a model of an AMD-type chip: 4 MiB as
 * the board sees it, its command states, chips of other kinds, words that do
 * not take and a chip that hangs. The model polices the rules itself: no
 * command outside the two windows' own addresses is possible (the core has no
 * other), anything below 0x200000 changed is a failure, and so is an erase.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-keyflash-core.c"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

#define WORDS (0x400000 / 2)
enum mode { READING, QUERY, UNLOCK1, UNLOCK2, PROGRAM, BUSY, FAILED };

static struct {
	unsigned short cell[WORDS], before[WORDS];
	enum mode mode;
	int cmdset;			/* 0: no CFI */
	unsigned int bits, regions, n[4], size[4];
	unsigned int at, val;
	int busy;			/* us left */
	int takes;			/* us a word takes */
	int bad;			/* a word that never stores: its number in the chip, or -1 */
	int hang;			/* the reset command is ignored once busy */
	int weak;			/* a bit that stays 1 */
	int toggle;
	unsigned long writes;
} c;

static unsigned int where(unsigned int win, unsigned int word)
{
	CHECK(win < 2 && word < 0x10000);
	return (win ? 0x300000 : 0x200000) / 2 + word;
}

static unsigned int query(unsigned int w)
{
	unsigned int r;

	switch (w) {
	case 0x10: return 'Q';
	case 0x11: return 'R';
	case 0x12: return 'Y';
	case 0x13: return c.cmdset & 0xff;
	case 0x14: return c.cmdset >> 8;
	case 0x27: return c.bits;
	case 0x2c: return c.regions;
	}
	if (w >= 0x2d && w < 0x2d + 4 * c.regions && w < 0x2d + 16) {
		r = (w - 0x2d) / 4;
		switch ((w - 0x2d) % 4) {
		case 0: return (c.n[r] - 1) & 0xff;
		case 1: return (c.n[r] - 1) >> 8;
		case 2: return (c.size[r] / 256) & 0xff;
		case 3: return (c.size[r] / 256) >> 8;
		}
	}
	return 0;
}

static unsigned int m_read(void *ctx, unsigned int win, unsigned int word)
{
	unsigned int a = where(win, word);

	(void)ctx;
	if (c.mode == QUERY)
		return query(word & 0xff);
	if (c.mode == BUSY || c.mode == FAILED) {
		c.toggle ^= 0x40;
		return (~c.val & 0x80) | c.toggle | (c.mode == FAILED ? 0x20 : 0);
	}
	return c.cell[a];
}

static void m_write(void *ctx, unsigned int win, unsigned int word, unsigned int v)
{
	unsigned int a = where(win, word);

	(void)ctx;
	c.writes++;
	if (c.mode == BUSY)
		return;				/* ignored, a reset too */
	if (c.mode == PROGRAM) {
		c.at = a;
		c.val = v;
		c.busy = c.takes;
		c.mode = BUSY;
		return;
	}
	if (v == 0xf0) {
		if (!(c.hang && c.mode != READING))
			c.mode = READING;
	} else if (c.mode == READING && c.cmdset && (word & 0xff) == 0x55 && v == 0x98) {
		c.mode = QUERY;
	} else if (c.mode == READING && (word & 0x7ff) == 0x555 && v == 0xaa) {
		c.mode = UNLOCK1;
	} else if (c.mode == UNLOCK1 && (word & 0x7ff) == 0x2aa && v == 0x55) {
		c.mode = UNLOCK2;
	} else if (c.mode == UNLOCK2 && (word & 0x7ff) == 0x555) {
		CHECK(v == 0xa0);		/* never an erase's 0x80, nor autoselect */
		c.mode = v == 0xa0 ? PROGRAM : READING;
	} else if (c.mode != QUERY) {
		c.mode = READING;
	} else if (v == 0xff && c.cmdset != 2) {
		c.mode = READING;		/* Intel's way back */
	}
}

static void m_delay(void *ctx, unsigned int us)
{
	(void)ctx;
	if (c.mode != BUSY)
		return;
	c.busy -= (int)us;
	if (c.busy > 0)
		return;
	if ((int)c.at == c.bad) {
		c.mode = FAILED;
		return;
	}
	c.cell[c.at] &= (unsigned short)(c.val | c.weak);
	c.mode = READING;
}

static struct x15_kf_io io;

static void chip(int cmdset, unsigned int bits)
{
	unsigned int i;

	memset(&c, 0, sizeof c);
	for (i = 0; i < WORDS; i++)
		c.cell[i] = i < 0x70000 / 2 ? (unsigned short)(i * 40503u >> 3) : 0xffff;
	memcpy(c.before, c.cell, sizeof c.cell);
	c.cmdset = cmdset;
	c.bits = bits;
	c.takes = 9;
	c.bad = -1;
	io = (struct x15_kf_io){ .read = m_read, .write = m_write, .delay_us = m_delay };
}

static void blocks(unsigned int regions, unsigned int n0, unsigned int s0, unsigned int n1, unsigned int s1)
{
	c.regions = regions;
	c.n[0] = n0; c.size[0] = s0;
	c.n[1] = n1; c.size[1] = s1;
}

/* After every test: the chip reads, and all but the words expected is as it was. */
static void whole(void)
{
	CHECK(c.mode == READING);
	CHECK(io.began == io.ended);
	CHECK(!memcmp(c.cell, c.before, sizeof c.cell));
}

static int ask(struct x15_kf_chip *k)
{
	int e = x15_kf_identify(&io, k);

	whole();
	return e;
}

static void test_chips(void)
{
	struct x15_kf_chip k;

	chip(2, 22); blocks(1, 64, 0x10000, 0, 0);
	CHECK(ask(&k) == 0 && k.block == 0x10000 && k.size == 0x400000 && k.cmdset == 2);
	chip(2, 22); blocks(1, 32, 0x20000, 0, 0);
	CHECK(ask(&k) == 0 && k.block == 0x20000);
	/* small blocks at the bottom, and at the top (the table may be either way round) */
	chip(2, 22); blocks(2, 8, 0x2000, 63, 0x10000);
	CHECK(ask(&k) == 0 && k.block == 0x10000);
	chip(2, 22); blocks(2, 63, 0x10000, 8, 0x2000);
	CHECK(ask(&k) == 0 && k.block == 0x10000);
	/* refused */
	chip(0, 0);
	CHECK(ask(&k) == X15_KF_ENOCFI);
	chip(1, 22); blocks(1, 64, 0x10000, 0, 0);
	CHECK(ask(&k) == X15_KF_ESET);
	chip(3, 22); blocks(1, 64, 0x10000, 0, 0);
	CHECK(ask(&k) == X15_KF_ESET);
	chip(2, 21); blocks(1, 32, 0x10000, 0, 0);	/* its boot loader shows at 0x200000 again */
	CHECK(ask(&k) == X15_KF_ESIZE);
	chip(2, 23); blocks(1, 128, 0x10000, 0, 0);
	CHECK(ask(&k) == X15_KF_ESIZE);
	chip(2, 22); blocks(1, 1024, 0x1000, 0, 0);
	CHECK(ask(&k) == X15_KF_EBLOCK);
	chip(2, 22); blocks(1, 16, 0x40000, 0, 0);
	CHECK(ask(&k) == X15_KF_EBLOCK);
	chip(2, 22); blocks(1, 63, 0x10000, 0, 0);	/* a table that is not the chip's size */
	CHECK(ask(&k) == X15_KF_EBLOCK);
	chip(2, 22); blocks(2, 40, 0x10000, 24, 0x8000);
	CHECK(ask(&k) == X15_KF_EBLOCK);
	chip(2, 22); blocks(2, 24, 0x10000, 20, 0x20000); /* whole, but another block one way round */
	CHECK(ask(&k) == X15_KF_EBLOCK);
	chip(2, 22); c.regions = 0;
	CHECK(ask(&k) == X15_KF_EBLOCK);
	chip(2, 22); c.regions = 200;
	CHECK(x15_kf_identify(&io, &k) == X15_KF_EBLOCK);
	/* a chip that stays in its query mode */
	chip(2, 22); blocks(1, 64, 0x10000, 0, 0); c.hang = 1;
	CHECK(x15_kf_identify(&io, &k) == X15_KF_ESTUCK && io.began != io.ended);
	c.hang = 0;
	x15_kf_quiet(&io);
	CHECK(c.mode == READING);
}

static void test_words(void)
{
	unsigned int a = 0x200000 / 2, b = 0x300000 / 2;

	chip(2, 22); blocks(1, 64, 0x10000, 0, 0);
	CHECK(x15_kf_program(&io, 0, 0, 0x1234) == 0);
	CHECK(x15_kf_program(&io, 1, 0x7fff, 0x00f0) == 0);
	CHECK(x15_kf_program(&io, 0, 0x555, 0xaaaa) == 0);	/* the unlock addresses are places too */
	CHECK(x15_kf_program(&io, 0, 0x2aa, 0x5555) == 0);
	c.before[a] = 0x1234; c.before[b + 0x7fff] = 0x00f0;
	c.before[a + 0x555] = 0xaaaa; c.before[a + 0x2aa] = 0x5555;
	whole();
	/* in use: only the same again (nothing sent), or zero */
	c.writes = 0;
	CHECK(x15_kf_program(&io, 0, 0, 0x1234) == 0 && c.writes == 0);
	CHECK(x15_kf_program(&io, 0, 0, 0x1230) == X15_KF_EUSED && c.writes == 0);
	CHECK(x15_kf_program(&io, 0, 0, 0xffff) == X15_KF_EUSED && c.writes == 0);
	whole();
	CHECK(x15_kf_program(&io, 0, 0, 0) == 0);
	c.before[a] = 0;
	whole();
	/* outside the places: nothing sent */
	c.writes = 0;
	CHECK(x15_kf_program(&io, 2, 0, 0) == X15_KF_EPLACE);
	CHECK(x15_kf_program(&io, 0, 0x8000, 0) == X15_KF_EPLACE);
	CHECK(x15_kf_program(&io, 0, ~0u, 0) == X15_KF_EPLACE);
	CHECK(x15_kf_program(&io, 0, 9, 0x10000) == X15_KF_EPLACE);
	CHECK(c.writes == 0);
	whole();
}

static void test_ours(void)
{
	unsigned int a = 0x200000 / 2, b = 0x300000 / 2, i;
	static const char text[16] = "con-ng was here";

	chip(2, 22);
	CHECK(x15_kf_ours(&io, 0) && x15_kf_ours(&io, 1) && !x15_kf_ours(&io, 2));
	c.cell[b + 0x7fff] = 0xfffe;		/* one bit at the end of the other */
	CHECK(x15_kf_ours(&io, 0) && !x15_kf_ours(&io, 1));
	for (i = 0; i < 8; i++) {		/* the mark, cut after every word */
		CHECK(x15_kf_ours(&io, 0));
		CHECK(x15_kf_program(&io, 0, i, (unsigned char)text[2 * i] |
				     (unsigned int)(unsigned char)text[2 * i + 1] << 8) == 0);
	}
	c.cell[a + 100] = 1;			/* a whole mark: whatever follows is ours */
	CHECK(x15_kf_ours(&io, 0));
	c.cell[a] = 0;				/* anything else at the start is not */
	CHECK(!x15_kf_ours(&io, 0));
	/* a word of the mark half stored is completed, and becomes nothing else */
	chip(2, 22);
	c.cell[a] = 0x6f63 | 0x9000;
	CHECK(x15_kf_ours(&io, 0));
	CHECK(x15_kf_program(&io, 0, 0, 0x6f62) == X15_KF_EUSED);
	CHECK(x15_kf_program(&io, 0, 0, 0x6f63) == 0 && c.cell[a] == 0x6f63);
	c.cell[a + 9] = 0x9fff;
	CHECK(x15_kf_program(&io, 0, 9, 0x1fff) == X15_KF_EUSED);
	/* reading sent nothing */
	c.writes = 0;
	x15_kf_ours(&io, 0);
	x15_kf_ours(&io, 1);
	CHECK(c.writes == 0);
}

static void test_faults(void)
{
	unsigned int a = 0x200000 / 2;

	/* a word the chip refuses (DQ5): given up, reading again */
	chip(2, 22); c.bad = (int)a + 5;
	CHECK(x15_kf_program(&io, 0, 5, 0x1111) == X15_KF_ETIME);
	whole();
	CHECK(x15_kf_program(&io, 0, 6, 0x1111) == 0);
	/* a bit that stays 1 */
	chip(2, 22); c.weak = 1;
	CHECK(x15_kf_program(&io, 0, 5, 0x1110) == X15_KF_ETIME);
	CHECK(c.mode == READING && io.began == io.ended);
	/* slow, inside and past the limit */
	chip(2, 22); c.takes = 900;
	CHECK(x15_kf_program(&io, 0, 5, 0x1111) == 0);
	chip(2, 22); c.takes = 1500;
	CHECK(x15_kf_program(&io, 0, 5, 0x1111) == X15_KF_ESTUCK);
	CHECK(io.began != io.ended);
	/* the restart waits for it and leaves the chip reading */
	x15_kf_quiet(&io);
	CHECK(c.mode == READING);
}

/* Nothing is sent to a chip that nobody asked or wrote. */
static void test_quiet(void)
{
	chip(2, 22);
	x15_kf_quiet(&io);
	CHECK(c.writes == 0);
	CHECK(x15_kf_program(&io, 0, 5, 0x1111) == 0);
	c.writes = 0;
	x15_kf_quiet(&io);
	CHECK(c.writes == 0);
}

int main(void)
{
	int e;

	test_chips();
	test_words();
	test_ours();
	test_faults();
	test_quiet();
	for (e = -9; e <= 0; e++)
		CHECK(strcmp(x15_kf_why(e), "unknown"));
	return failures != 0;
}
