// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the clocking loop for the JTAG port of
 * the I/O board's FPGA.
 *
 * This knows nothing of the FPGA or of what is being sent: the program that
 * configures the chip (slc-fpga) decides every bit. It only turns a list of
 * steps into edges on three lines, the same way for every step.
 *
 * No kernel dependencies, so the same source is unit-tested on the build host
 * (tests/test_x15_jtag.c in the con-ng project). The device side is x15-jtag.c.
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <errno.h>
#endif

#include "x15-jtag-core.h"

int x15_jtag_run(const struct x15_jtag_io *io, const unsigned char *steps,
		 unsigned int n, unsigned char *tdo)
{
	unsigned int i;
	int tms = 0, tdi = 0;

	if (n == 0 || n > X15_JTAG_MAX_STEPS)
		return -EINVAL;
	for (i = 0; i < n; i++)
		if (steps[i] & ~X15_JTAG_STEP_MASK)
			return -EINVAL;

	for (i = 0; i < n; i++) {
		tms = !!(steps[i] & X15_JTAG_TMS);
		tdi = !!(steps[i] & X15_JTAG_TDI);
		/*
		 * TMS and TDI change while TCK is low, so they are steady
		 * before the rising edge on which the chip takes them. The
		 * chip changes TDO on the falling edge, so this cycle's bit
		 * is there once TCK is low.
		 */
		io->set(io->ctx, 0, tms, tdi);
		if (tdo)
			tdo[i] = io->get_tdo(io->ctx) ? 1 : 0;
		io->set(io->ctx, 1, tms, tdi);
	}
	io->set(io->ctx, 0, tms, tdi);		/* TCK rests low */
	return 0;
}
