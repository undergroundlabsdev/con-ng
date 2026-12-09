/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Lantronix X15 (SLC console servers): the front panel, a 2-line, 24-column
 * character display (HD44780 commands) and five keys, on the static bus at
 * physical 0x0C000000. See x15-panel-core.c.
 */
#ifndef X15_PANEL_CORE_H
#define X15_PANEL_CORE_H

#define X15_PANEL_COLS		24
#define X15_PANEL_TEXT_MAX	64	/* the most one write takes: two lines and a newline */

/* The bus offsets, from the window's start. Nothing else is read or written. */
#define X15_PANEL_KEYS		0x0	/* read: the keys, active-low */
#define X15_PANEL_CTRL		0x2	/* write: the control strobes */
#define X15_PANEL_STATUS	0x4	/* read, only inside the busy poll: bit 7 busy */
#define X15_PANEL_DATA		0x6	/* write: a command or a character */

/* The keys, as x15_panel_keys gives them: set while held. */
#define X15_PANEL_UP		0x01
#define X15_PANEL_LEFT		0x02
#define X15_PANEL_RIGHT		0x04
#define X15_PANEL_DOWN		0x08
#define X15_PANEL_SELECT	0x10
#define X15_PANEL_KEY_MASK	0x1f

#define X15_PANEL_BUSY_TRIES	2501	/* as the stock driver: then it goes on regardless */

struct x15_panel_io {
	void *ctx;
	void (*write8)(void *ctx, unsigned int off, unsigned char v);
	unsigned int (*read16)(void *ctx, unsigned int off);
	void (*delay_us)(void *ctx, unsigned int us);
	void (*pause)(void *ctx);	/* between characters, if not NULL: let others run */
};

void x15_panel_init(const struct x15_panel_io *io);
void x15_panel_show(const struct x15_panel_io *io, const char line[2][X15_PANEL_COLS]);
unsigned int x15_panel_keys(const struct x15_panel_io *io);
int x15_panel_text(const char *buf, unsigned int n, char line[2][X15_PANEL_COLS], int *reinit);

#endif
