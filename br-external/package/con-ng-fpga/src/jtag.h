/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Configuring the SLC16's FPGA (Altera Cyclone EP1C12) over JTAG.
 *
 * The sequence is the one the stock design file's CONFIGURE action comes down to for this
 * one device (docs/superpowers/specs/2026-12-02-slc16-phase3-fpga-loader-design.md). It is
 * written against "run these clock cycles", which on the unit is the kernel's X15 JTAG
 * driver and in the tests a model of the chip.
 */
#ifndef CON_NG_FPGA_JTAG_H
#define CON_NG_FPGA_JTAG_H

#include <stddef.h>
#include <stdint.h>

/* One step is one TCK cycle, a byte: the levels of TDI and TMS for that cycle. */
#define JTAG_STEP_TDI 0x01
#define JTAG_STEP_TMS 0x02
#define JTAG_MAX_STEPS 4096	/* most steps in one cycles() call */

struct jtag_pins {
	void *ctx;
	/*
	 * Run n cycles (1 to JTAG_MAX_STEPS). In each, TMS and TDI are set while TCK is
	 * low, TDO is read, and TCK goes high; TCK is left low at the end. If tdo is not
	 * NULL, tdo[i] receives TDO's level (0 or 1) in cycle i. 0, or -1 on I/O error.
	 */
	int (*cycles)(void *ctx, const uint8_t *steps, size_t n, uint8_t *tdo);
	void (*delay_us)(void *ctx, unsigned us);
};

#define FPGA_IDCODE 0x020830DDu

enum fpga_err { FPGA_OK = 0, FPGA_EIO, FPGA_EIDCODE, FPGA_ECONFDONE, FPGA_EIDCODE_AFTER };

/* Reset the TAP and read the IDCODE. Changes nothing in the chip. FPGA_EIDCODE if the
 * answer is all zeros or all ones (nothing is answering); *idcode is set either way. */
int fpga_read_idcode(const struct jtag_pins *p, uint32_t *idcode);

/* Make the chip drop its design: the PROGRAM instruction with no data. Only given to a
 * chip whose IDCODE is FPGA_IDCODE. */
int fpga_clear(const struct jtag_pins *p);

/* Load the design (JAM_DESIGN_BITS bits; bit k is bit (k & 7) of byte (k >> 3)). Nothing
 * past the first IDCODE read is driven unless the IDCODE is FPGA_IDCODE. *idcode is the
 * first IDCODE read. */
int fpga_configure(const struct jtag_pins *p, const uint8_t *design, uint32_t *idcode);

/* The most I/O boards a unit has (SLC48: three), one FPGA each, on one JTAG chain. */
#define FPGA_MAX_CHIPS 3

/* Count the FPGAs on the chain (*count, 1 to FPGA_MAX_CHIPS): FPGA_EIDCODE if none answers,
 * if a chip is not the EP1C12, or if there are more. Changes nothing. */
int fpga_count(const struct jtag_pins *p, int *count);

/* Give every FPGA on the chain the design, one after the other (*count: how many). Nothing
 * is programmed unless every chip is the EP1C12. */
int fpga_configure_all(const struct jtag_pins *p, const uint8_t *design, int *count);

const char *fpga_strerror(int err);

#endif
