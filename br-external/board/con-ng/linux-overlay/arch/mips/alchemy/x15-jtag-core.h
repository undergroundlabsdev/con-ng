/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_JTAG_CORE_H
#define __X15_JTAG_CORE_H

/*
 * Clocking the JTAG port of the X15's I/O board FPGA (con-ng project). One
 * step is one TCK cycle, given as a byte:
 */
#define X15_JTAG_TDI		0x01	/* level of TDI for this cycle */
#define X15_JTAG_TMS		0x02	/* level of TMS for this cycle */
#define X15_JTAG_STEP_MASK	(X15_JTAG_TDI | X15_JTAG_TMS)
#define X15_JTAG_MAX_STEPS	4096	/* most steps in one call */

/*
 * The I/O board's identity registers, at the start of the FPGA's window: 16-bit
 * reads of which only the low byte is the register (on the unit the high byte
 * reads c0 whether the FPGA is loaded or not).
 */
#define X15_FPGA_REG_BOARD_ID	0
#define X15_FPGA_REG_REVISION	2
#define X15_FPGA_BOARD_RS232_16	1	/* the 16-port RS232 board */
#define X15_FPGA_BOARD_RS232_8	2	/* the 8-port RS232 board (SLC8) */
#define X15_FPGA_BOARD_AC_POWER	20	/* an AC power board: no ports */

/*
 * Up to three I/O boards (SLC32: two, SLC48: three), each with its FPGA on the one JTAG
 * chain and its 16 KB window after the one before: A at the window's start, B 0x4000 on,
 * C 0x8000 on (the stock firmware's layout; boards B and C untested on this project).
 */
#define X15_FPGA_MAX_BOARDS	3
#define X15_FPGA_BOARD_STRIDE	0x4000

static inline unsigned int x15_fpga_id_byte(unsigned int word)
{
	return word & 0xff;
}

/* The serial ports a board with this id has: the stock kernel's board table. */
static inline unsigned int x15_fpga_board_ports(unsigned int id)
{
	switch (id) {
	case X15_FPGA_BOARD_RS232_16:
		return 16;
	case X15_FPGA_BOARD_RS232_8:
		return 8;
	default:
		return 0;	/* none, no design (15), an AC power board, or one not known */
	}
}

struct x15_jtag_io {
	void *ctx;
	void (*set)(void *ctx, int tck, int tms, int tdi);
	int (*get_tdo)(void *ctx);	/* 0 or 1 */
};

/*
 * Run n steps. If tdo is not NULL, tdo[i] receives the level of TDO in cycle
 * i (0 or 1). Returns 0, or -EINVAL when n is 0 or above X15_JTAG_MAX_STEPS
 * or a step has a bit outside X15_JTAG_STEP_MASK; then no line was driven.
 */
int x15_jtag_run(const struct x15_jtag_io *io, const unsigned char *steps,
		 unsigned int n, unsigned char *tdo);

#endif
