// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the kernel's JTAG clocking loop
 * (br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-jtag-core.c), run against
 * the model of the FPGA's JTAG port (tests/tap_model.c). The kernel source file is
 * included directly. Built and run by tests/test_x15_jtag.sh.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "tap_model.h"
#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-jtag-core.c"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

static void io_set(void *ctx, int tck, int tms, int tdi) { tap_model_set(ctx, tck, tms, tdi); }
static int io_get(void *ctx) { return tap_model_get(ctx); }

static const uint8_t design[4];

#define TMS X15_JTAG_TMS
#define TDI X15_JTAG_TDI

static void test_idcode_by_hand(void)
{
	struct tap_model m;
	struct x15_jtag_io io = { &m, io_set, io_get };
	unsigned char steps[64], tdo[64];
	unsigned int n = 0, first, i;
	uint32_t id = 0;

	tap_model_init(&m, design, 32);
	for (i = 0; i < 5; i++)
		steps[n++] = TMS;		/* Test-Logic-Reset: the instruction is IDCODE */
	steps[n++] = 0;				/* Run-Test/Idle */
	steps[n++] = TMS;			/* Select-DR */
	steps[n++] = 0;				/* Capture-DR */
	steps[n++] = 0;				/* Shift-DR */
	first = n;
	for (i = 0; i < 32; i++)
		steps[n++] = (i == 31 ? TMS : 0) | (i & 1 ? TDI : 0);
	steps[n++] = TMS;			/* Update-DR */
	steps[n++] = 0;				/* Idle */
	memset(tdo, 0xee, sizeof(tdo));

	CHECK(x15_jtag_run(&io, steps, n, tdo) == 0);
	for (i = 0; i < 32; i++)
		id |= (uint32_t)tdo[first + i] << i;
	CHECK(id == 0x020830DD);
	for (i = 0; i < n; i++)
		CHECK(tdo[i] == 0 || tdo[i] == 1);
	CHECK(tdo[n] == 0xee);			/* nothing past the steps is written */
	CHECK(m.clocks == n && m.drive_errors == 0 && m.tck == 0);
	CHECK(m.state == TAP_IDLE);

	/* TDO may be left out */
	CHECK(x15_jtag_run(&io, steps, n, NULL) == 0);
	CHECK(m.clocks == 2 * n && m.drive_errors == 0 && m.tck == 0);
}

static void test_refusals(void)
{
	static unsigned char many[X15_JTAG_MAX_STEPS + 1];
	struct tap_model m;
	struct x15_jtag_io io = { &m, io_set, io_get };
	unsigned char steps[4] = { 0, TMS, 0x04, 0 }, tdo[4] = { 9, 9, 9, 9 };

	tap_model_init(&m, design, 32);
	CHECK(x15_jtag_run(&io, steps, 0, tdo) == -EINVAL);
	CHECK(x15_jtag_run(&io, many, X15_JTAG_MAX_STEPS + 1, NULL) == -EINVAL);
	/* an unknown bit anywhere: nothing is driven, not even the steps before it */
	CHECK(x15_jtag_run(&io, steps, 4, tdo) == -EINVAL);
	steps[2] = 0x80;
	CHECK(x15_jtag_run(&io, steps, 4, tdo) == -EINVAL);
	CHECK(m.clocks == 0 && m.tck == 0 && tdo[0] == 9);
	CHECK(x15_jtag_run(&io, many, X15_JTAG_MAX_STEPS, NULL) == 0);
	CHECK(m.clocks == X15_JTAG_MAX_STEPS && m.tck == 0);
}

static void test_stuck_tdo(void)
{
	struct tap_model m;
	struct x15_jtag_io io = { &m, io_set, io_get };
	unsigned char steps[8] = { 0 }, tdo[8];

	tap_model_init(&m, design, 32);
	m.tdo_stuck = 1;
	CHECK(x15_jtag_run(&io, steps, 8, tdo) == 0);
	for (int i = 0; i < 8; i++)
		CHECK(tdo[i] == 1);
}

/* Measured on the unit: c001 and c00f with the design loaded, c00f and c00f without. */
static void test_id_byte(void)
{
	CHECK(x15_fpga_id_byte(0xc001) == X15_FPGA_BOARD_RS232_16);
	CHECK(x15_fpga_id_byte(0xc00f) == 15);
	CHECK(x15_fpga_id_byte(0xff14) == 0x14);
}

/*
 * The board types the stock kernel names (its table: 1 "LTX FPGA 16 port RS232 I/O board",
 * 2 "LTX FPGA 8 port RS232 I/O board", 20 "LTX AC POWER 0 port board"), and their ports.
 * 15 is what the register reads with no design loaded; 0 and the rest: no serial board.
 */
static void test_board_ports(void)
{
	CHECK(x15_fpga_board_ports(1) == 16);
	CHECK(x15_fpga_board_ports(2) == 8);
	CHECK(x15_fpga_board_ports(20) == 0);
	CHECK(x15_fpga_board_ports(15) == 0);
	CHECK(x15_fpga_board_ports(0) == 0);
	CHECK(x15_fpga_board_ports(255) == 0);
	CHECK(X15_FPGA_MAX_BOARDS * 16 == 48 && X15_FPGA_BOARD_STRIDE == 0x4000);
}

int main(void)
{
	test_id_byte();
	test_board_ports();
	test_idcode_by_hand();
	test_refusals();
	test_stuck_tdo();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
