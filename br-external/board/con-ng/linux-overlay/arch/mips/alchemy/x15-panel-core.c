// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the front panel's display and keys.
 *
 * The display takes HD44780 commands, but not on the usual wiring: a command
 * and a character both go to one byte slot (offset 6), and the byte written to
 * the control slot (offset 2) around it says which, and strobes it. Every
 * sequence here is the stock driver's, as read instruction by instruction
 * (con-ng project, docs/handoffs/005-results): the start in display-init.txt,
 * the character strobe of display_putc, the busy poll of while_busy. Only
 * offsets 2 and 6 are written; offset 0 (the keys and the supplies) and, inside the busy poll
 * only, offset 4 are read. The other slots have no known use and are never
 * touched.
 *
 * No kernel dependencies, so the same source is unit-tested on the build host
 * (tests/test_x15_panel.c in the con-ng project). The device side is x15-panel.c.
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <errno.h>
#endif

#include "x15-panel-core.h"

static void ctrl(const struct x15_panel_io *io, unsigned char v)
{
	io->write8(io->ctx, X15_PANEL_CTRL, v);
}

/* Wait while the display says it is busy: at most X15_PANEL_BUSY_TRIES samples. */
static void wait_ready(const struct x15_panel_io *io)
{
	unsigned int i;

	for (i = 0; i < X15_PANEL_BUSY_TRIES; i++) {
		unsigned int st;

		ctrl(io, 0x8a);
		ctrl(io, 0x8a);
		ctrl(io, 0x8b);
		ctrl(io, 0x8b);
		ctrl(io, 0x8b);
		st = io->read16(io->ctx, X15_PANEL_STATUS);
		ctrl(io, 0x8e);
		if (!(st & 0x80))
			break;
	}
	ctrl(io, 0x88);
}

/*
 * A command. With a delay, the display is not polled first and the delay
 * follows (the start, before the busy flag can be trusted); without, the
 * display is polled first.
 */
static void command(const struct x15_panel_io *io, unsigned char c, unsigned int delay_us)
{
	if (!delay_us)
		wait_ready(io);
	ctrl(io, 0x80);
	io->write8(io->ctx, X15_PANEL_DATA, c);
	ctrl(io, 0x81);
	ctrl(io, 0x81);
	ctrl(io, 0x81);
	ctrl(io, 0x81);
	ctrl(io, 0x88);
	if (delay_us)
		io->delay_us(io->ctx, delay_us);
}

static void putc_(const struct x15_panel_io *io, unsigned char c)
{
	wait_ready(io);
	ctrl(io, 0x84);
	io->write8(io->ctx, X15_PANEL_DATA, c);
	ctrl(io, 0x84);
	ctrl(io, 0x85);
	ctrl(io, 0x85);
	ctrl(io, 0x85);
	ctrl(io, 0x84);
	ctrl(io, 0x88);
}

void x15_panel_init(const struct x15_panel_io *io)
{
	ctrl(io, 0x88);
	command(io, 0x3f, 4100);	/* function set, three times to wake it */
	command(io, 0x3f, 100);
	command(io, 0x3f, 100);
	command(io, 0x3c, 100);		/* 8 bits, 2 lines */
	command(io, 0x08, 40);		/* display off */
	command(io, 0x01, 1500);	/* clear */
	command(io, 0x06, 0);		/* entry mode: the address goes up */
	command(io, 0x0c, 0);		/* display on, no cursor */
	command(io, 0x0c, 0);
}

void x15_panel_show(const struct x15_panel_io *io, const char line[2][X15_PANEL_COLS])
{
	unsigned int l, i;

	for (l = 0; l < 2; l++) {
		command(io, l ? 0xc0 : 0x80, 0);	/* DDRAM 0x00 or 0x40 */
		for (i = 0; i < X15_PANEL_COLS; i++) {
			putc_(io, (unsigned char)line[l][i]);
			if (io->pause)
				io->pause(io->ctx);	/* a display stuck busy costs a full poll each */
		}
	}
}

unsigned int x15_panel_keys(const struct x15_panel_io *io)
{
	return ~io->read16(io->ctx, X15_PANEL_KEYS) & X15_PANEL_KEY_MASK;
}

unsigned int x15_panel_supplies(const struct x15_panel_io *io)
{
	return ~io->read16(io->ctx, X15_PANEL_KEYS) & X15_PANEL_SUPPLY_MASK;
}

/*
 * The two lines of a write: "LINE0\nLINE1" (the newline and the second line
 * may be left out, and one newline at the end is taken, as echo adds one),
 * each padded with spaces and cut at X15_PANEL_COLS. Bytes outside printable
 * ASCII become spaces: the display's own character set is not ASCII there.
 * A form feed as the first byte sets *reinit: the display is to be started
 * again first (as the stock driver's ioctl 0x20004604, for a display that has
 * lost its state). More newlines, or more than X15_PANEL_TEXT_MAX bytes, are
 * refused.
 */
int x15_panel_text(const char *buf, unsigned int n, char line[2][X15_PANEL_COLS], int *reinit)
{
	unsigned int i, l = 0, col = 0;

	*reinit = 0;
	if (n > X15_PANEL_TEXT_MAX)
		return -EINVAL;
	if (n > 0 && buf[0] == '\f') {
		*reinit = 1;
		buf++;
		n--;
	}
	if (n > 0 && buf[n - 1] == '\n')
		n--;
	for (l = 0; l < 2; l++)
		for (i = 0; i < X15_PANEL_COLS; i++)
			line[l][i] = ' ';
	l = 0;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)buf[i];

		if (c == '\n') {
			if (++l > 1)
				return -EINVAL;
			col = 0;
			continue;
		}
		if (col < X15_PANEL_COLS)
			line[l][col++] = (c >= 0x20 && c < 0x7f) ? (char)c : ' ';
	}
	return 0;
}
