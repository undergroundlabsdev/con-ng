/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * A model of the ACM7000's SPI flash (Micron N25Q256A), byte by byte as it is clocked, for
 * tests/test_acm_keyflash.c and, in a kernel, tools/opengear/acm-key-rehearsal/acm-keyflash-model.c. What it does
 * was asked of the unit's own chip on 2026-12-31, or is in the data sheet:
 *
 *  - 02 and D8 take three or four address bytes, by the mode. With four in the 3-byte mode the
 *    write goes to the first three: into the boot loader. 12 and DC are ignored;
 *  - the protection bits refuse 02 and D8, and set error flags that stay until the power goes;
 *  - while it is at work it answers 05 and 70 only; the write enable latch is found set;
 *  - a write only clears bits, and wraps within its page;
 *  - a cut leaves a page half written, and a block in any state between what it was and erased.
 *
 * "left" counts what changes cells: when it comes to 0 the power goes in the middle.
 */
#ifndef ACM_SPI_MODEL_H
#define ACM_SPI_MODEL_H

#define MODEL_SIZE 0x2000000u

enum { CUT_NOTHING, CUT_HALF, CUT_MIXED, CUT_WHOLE, CUT_KINDS };

static struct acm_model {
	unsigned char *cell;
	unsigned int (*random)(void);
	void (*off)(void);		/* the power is gone; does not come back here */
	unsigned char id[20], sr, errors;
	int four;			/* the 4-byte address mode */
	int selected;
	unsigned int n;			/* bytes since it was selected */
	unsigned char code, got[4 + 256];
	unsigned int ngot;
	int busy;			/* us left */
	int program_us, erase_us;
	unsigned int at, len;		/* what is going on */
	unsigned char data[256];
	int erasing;
	int hang, fail, ignore_wren;	/* never ready; the next change fails; 06 does nothing */
	int bad;			/* a byte that is not stored: its address, or -1 */
	int left, kind;			/* the cut, -1: none */
	unsigned long changes, sent[256];
	unsigned long outside;		/* changes outside the two places, and commands that must never be sent */
} m;

static void model_power_on(void)	/* and the boot loader, which sets the 4-byte mode at every start */
{
	m.errors = 0;
	m.busy = 0;
	m.selected = 0;
	m.four = 1;
	m.sr |= 2;
	m.left = -1;
}

static void model_new(unsigned char *cell)
{
	static const unsigned char id[] = { 0x20, 0xba, 0x19, 0x10 };
	unsigned int i;

	for (i = 0; i < sizeof(m); i++)
		((unsigned char *)&m)[i] = 0;
	m.cell = cell;
	for (i = 0; i < sizeof(id); i++)
		m.id[i] = id[i];
	m.sr = 0x1c;			/* BP 0111, TB 0: the top 4 MiB */
	m.program_us = 500;
	m.erase_us = 700000;
	m.bad = -1;
	model_power_on();
}

static int model_alen(void) { return m.four ? 4 : 3; }

static unsigned int model_addr(unsigned int bytes)
{
	unsigned int a = 0, i;

	for (i = 0; i < bytes; i++)
		a = a << 8 | m.got[i];
	return a % MODEL_SIZE;
}

static int model_protected(unsigned int a)
{
	static const unsigned int blocks[16] = { 0, 1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 512, 512, 512, 512, 512 };
	unsigned int b = blocks[(m.sr >> 2 & 7) + (m.sr & 0x40 ? 8 : 0)] * 65536;

	return m.sr & 0x20 ? a < b : a >= MODEL_SIZE - b;
}

static void model_cells(int kind)
{
	unsigned int i, a;

	for (i = 0; i < m.len; i++) {
		unsigned char will;

		a = m.erasing ? m.at + i : (m.at & ~255u) + ((m.at + i) & 255);
		will = m.erasing ? 0xff : m.cell[a] & m.data[i];
		if (kind == CUT_NOTHING || (kind == CUT_HALF && i >= m.len / 2) || (int)a == m.bad)
			continue;
		if (kind == CUT_MIXED)	/* each bit as it was, or as it will be */
			will ^= (will ^ m.cell[a]) & m.random();
		m.cell[a] = will;
	}
}

/* Time goes by. */
static void model_time(unsigned int us)
{
	if (m.busy <= 0 || m.hang)
		return;
	m.busy -= (int)us;
	if (m.busy > 0)
		return;
	if (m.fail) {
		m.fail = 0;
		m.errors |= m.erasing ? 0x20 : 0x10;
		return;			/* (the latch stays set) */
	}
	model_cells(CUT_WHOLE);
	m.sr &= ~2;
}

static void model_change(int erasing, unsigned int at, unsigned int len)
{
	if (!(m.sr & 2))
		return;
	if (model_protected(at)) {
		m.errors |= erasing ? 0x22 : 0x12;
		return;
	}
	m.changes++;
	m.erasing = erasing;
	m.at = at;
	m.len = len;
	if ((at & ~0xffffu) != 0x1800000 && (at & ~0xffffu) != 0x1b00000)
		m.outside++;
	if (m.left == 0) {
		model_cells(m.kind);
		m.left = -1;
		m.off();
	}
	if (m.left > 0)
		m.left--;
	m.busy = erasing ? m.erase_us : m.program_us;
}

static void model_select(void)
{
	m.selected = 1;
	m.n = m.ngot = 0;
}

static unsigned char model_byte(unsigned char b)
{
	unsigned int i = m.n++, alen;

	if (!m.selected)
		return 0xff;
	if (!i) {
		m.code = b;
		m.sent[b]++;
		return 0xff;
	}
	i--;
	switch (m.code) {
	case 0x05: return m.sr | (m.busy > 0);
	case 0x70: return m.errors | (m.busy > 0 ? 0 : 0x80) | m.four;
	}
	if (m.busy > 0)
		return 0xff;
	switch (m.code) {
	case 0x9f:
		return i < sizeof(m.id) ? m.id[i] : 0;
	case 0x03:
	case 0x13:
		alen = m.code == 0x13 ? 4 : model_alen();
		if (i < alen) {
			m.got[i] = b;
			return 0xff;
		}
		return m.cell[(model_addr(alen) + i - alen) % MODEL_SIZE];
	}
	if (m.ngot < sizeof(m.got))
		m.got[m.ngot++] = b;
	return 0xff;
}

static void model_deselect(void)
{
	unsigned int alen = model_alen(), i;

	if (!m.selected)
		return;
	m.selected = 0;
	if (!m.n || m.busy > 0)
		return;
	switch (m.code) {
	case 0x9f: case 0x05: case 0x70: case 0x03: case 0x13: case 0x12: case 0xdc:
		return;
	case 0x06:
		if (!m.ignore_wren)
			m.sr |= 2;
		return;
	case 0x04:
		m.sr &= ~2;
		return;
	case 0x02:
		if (m.ngot <= alen)
			return;
		for (i = 0; i < m.ngot - alen; i++)
			m.data[i % 256] = m.got[alen + i];
		model_change(0, model_addr(alen), m.ngot - alen > 256 ? 256 : m.ngot - alen);
		return;
	case 0xd8:
		if (m.ngot >= alen)
			model_change(1, model_addr(alen) & ~0xffffu, 0x10000);
		return;
	}
	m.outside++;			/* a command the driver must not have */
}

#endif
