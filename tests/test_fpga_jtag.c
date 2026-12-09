// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the FPGA loader's JTAG sequence
 * (br-external/package/con-ng-fpga/src/jtag.c) against tests/tap_model.c.
 * Built and run by tests/test_fpga_jtag.sh.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tap_model.h"
#include "../br-external/package/con-ng-fpga/src/jam.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

static uint8_t design[JAM_DESIGN_BYTES], other[JAM_DESIGN_BYTES];

static void make_design(void)
{
	uint32_t x = 0x2545f491;

	for (size_t i = 0; i < sizeof(design); i++) {
		x ^= x << 13; x ^= x >> 17; x ^= x << 5;
		design[i] = (uint8_t)x;
	}
	memset(design, 0xff, 32);	/* the preamble of 1s the real design begins with */
}

static void test_idcode(void)
{
	struct tap_model m;
	struct jtag_pins p;
	uint32_t id = 0;

	tap_model_init(&m, design, JAM_DESIGN_BITS);
	p = tap_model_pins(&m);
	CHECK(fpga_read_idcode(&p, &id) == FPGA_OK && id == 0x020830DD);
	CHECK(m.configured == 0 && m.programs == 0 && m.drive_errors == 0 && m.tck == 0);

	m.configured = 1;
	CHECK(fpga_read_idcode(&p, &id) == FPGA_OK && id == 0x020830DD);
	CHECK(m.configured == 1 && m.programs == 0);
}

static void test_configure(void)
{
	struct tap_model m;
	struct jtag_pins p;
	uint32_t id = 0;

	tap_model_init(&m, design, JAM_DESIGN_BITS);
	p = tap_model_pins(&m);
	CHECK(fpga_configure(&p, design, &id) == FPGA_OK);
	CHECK(id == 0x020830DD);
	CHECK(m.configured && m.started && m.programs == 1);
	CHECK(m.drive_errors == 0 && m.tck == 0);
	CHECK(m.state == TAP_IDLE);
}

static void test_wrong_idcode(void)
{
	struct tap_model m;
	struct jtag_pins p;
	uint32_t id = 0;

	tap_model_init(&m, design, JAM_DESIGN_BITS);
	m.idcode = 0x020840DD;
	p = tap_model_pins(&m);
	CHECK(fpga_configure(&p, design, &id) == FPGA_EIDCODE && id == 0x020840DD);
	CHECK(m.programs == 0 && !m.configured && m.tck == 0);
	CHECK(fpga_clear(&p) == FPGA_EIDCODE && m.programs == 0);
	/* the other chip is there and answers: reading its IDCODE is not an error */
	CHECK(fpga_read_idcode(&p, &id) == FPGA_OK && id == 0x020840DD);
}

static void test_stuck_tdo(void)
{
	for (int v = 0; v <= 1; v++) {
		struct tap_model m;
		struct jtag_pins p;
		uint32_t id = 5;

		tap_model_init(&m, design, JAM_DESIGN_BITS);
		m.tdo_stuck = v;
		p = tap_model_pins(&m);
		CHECK(fpga_read_idcode(&p, &id) == FPGA_EIDCODE);
		CHECK(id == (v ? 0xffffffffu : 0));
		CHECK(m.clocks < 200);
		m.clocks = 0;
		CHECK(fpga_configure(&p, design, &id) == FPGA_EIDCODE);
		CHECK(m.clocks < 200 && m.programs == 0);
		m.clocks = 0;
		CHECK(fpga_clear(&p) == FPGA_EIDCODE);
		CHECK(m.clocks < 200 && m.programs == 0);
	}
}

static void test_wrong_design(void)
{
	static const uint32_t at[] = { 0, JAM_DESIGN_BITS / 2, JAM_DESIGN_BITS - 1 };

	for (unsigned i = 0; i < 3; i++) {
		struct tap_model m;
		struct jtag_pins p;
		uint32_t id;

		memcpy(other, design, sizeof(other));
		other[at[i] >> 3] ^= 1u << (at[i] & 7);
		tap_model_init(&m, design, JAM_DESIGN_BITS);
		p = tap_model_pins(&m);
		CHECK(fpga_configure(&p, other, &id) == FPGA_ECONFDONE);
		CHECK(!m.configured && !m.started && m.programs == 1 && m.tck == 0);
	}
}

static void test_clear(void)
{
	struct tap_model m;
	struct jtag_pins p;
	uint32_t id;

	tap_model_init(&m, design, JAM_DESIGN_BITS);
	m.configured = m.started = 1;
	p = tap_model_pins(&m);
	CHECK(fpga_clear(&p) == FPGA_OK);
	CHECK(!m.configured && !m.started && m.programs == 1 && m.tck == 0 && m.drive_errors == 0);
	CHECK(fpga_configure(&p, design, &id) == FPGA_OK && m.configured && m.started);
}

static void test_from_any_state(void)
{
	for (int s = 0; s < TAP_STATES; s++) {
		struct tap_model m;
		struct jtag_pins p;
		uint32_t id;

		tap_model_init(&m, design, JAM_DESIGN_BITS);
		m.state = (enum tap_state)s;
		p = tap_model_pins(&m);
		CHECK(fpga_configure(&p, design, &id) == FPGA_OK && m.configured && m.started);
	}
}

/* Pins that pass through to a model, count what they are asked, and fail after a number
 * of calls. */
struct counting {
	struct jtag_pins inner;
	long calls_left;
	unsigned long calls, steps, most_steps, delays;
};

static int c_cycles(void *ctx, const uint8_t *steps, size_t n, uint8_t *tdo)
{
	struct counting *c = ctx;

	if (c->calls_left-- <= 0)
		return -1;
	c->calls++;
	c->steps += n;
	if (n > c->most_steps)
		c->most_steps = n;
	return c->inner.cycles(c->inner.ctx, steps, n, tdo);
}

static void c_delay(void *ctx, unsigned us)
{
	struct counting *c = ctx;

	(void)us;
	c->delays++;
}

static void test_io_errors(void)
{
	static const long calls_n[] = { 0, 1, 2, 3, 5, 50, 300 };
	struct tap_model m;
	struct counting c;
	struct jtag_pins p = { &c, c_cycles, c_delay };
	uint32_t id;

	for (unsigned i = 0; i < sizeof(calls_n) / sizeof(*calls_n); i++) {
		tap_model_init(&m, design, JAM_DESIGN_BITS);
		memset(&c, 0, sizeof(c));
		c.inner = tap_model_pins(&m);
		c.calls_left = calls_n[i];
		CHECK(fpga_configure(&p, design, &id) == FPGA_EIO);
		CHECK(!m.started);
	}
	tap_model_init(&m, design, JAM_DESIGN_BITS);
	memset(&c, 0, sizeof(c));
	c.inner = tap_model_pins(&m);
	c.calls_left = 0;
	CHECK(fpga_read_idcode(&p, &id) == FPGA_EIO);
	CHECK(fpga_clear(&p) == FPGA_EIO);
}

/* What the kernel driver takes: at most 4096 steps a call. And the point of it: a load is
 * a few hundred calls, not millions. */
static void test_call_sizes(void)
{
	struct tap_model m;
	struct counting c;
	struct jtag_pins p = { &c, c_cycles, c_delay };
	uint32_t id;

	tap_model_init(&m, design, JAM_DESIGN_BITS);
	memset(&c, 0, sizeof(c));
	c.inner = tap_model_pins(&m);
	c.calls_left = 1L << 40;
	CHECK(fpga_configure(&p, design, &id) == FPGA_OK && m.configured && m.started);
	CHECK(c.most_steps <= 4096);
	CHECK(c.calls < 700);
	CHECK(c.steps == m.clocks && c.steps > JAM_DESIGN_BITS);
	CHECK(c.delays >= 5);		/* one after each instruction, one after the start-up clocks */
	CHECK(m.drive_errors == 0 && m.tck == 0);
}

static void test_strerror(void)
{
	for (int e = FPGA_OK; e <= FPGA_EIDCODE_AFTER; e++)
		CHECK(fpga_strerror(e) && fpga_strerror(e)[0]);
	CHECK(fpga_strerror(99) && fpga_strerror(99)[0]);
	CHECK(strcmp(fpga_strerror(FPGA_ECONFDONE), fpga_strerror(FPGA_EIDCODE)) != 0);
}


/* The I/O boards' FPGAs on one chain (SLC32, SLC48): counted by their IDCODEs, each given
 * the one design in turn while the others are in BYPASS. */
static void test_chain(void)
{
	for (int n = 1; n <= 3; n++) {
		struct tap_chain c;
		struct jtag_pins p;
		int count = -1;

		tap_chain_init(&c, n, design, JAM_DESIGN_BITS);
		p = tap_chain_pins(&c);
		CHECK(fpga_count(&p, &count) == FPGA_OK && count == n);
		for (int d = 0; d < n; d++)
			CHECK(c.dev[d].programs == 0);
		count = -1;
		CHECK(fpga_configure_all(&p, design, &count) == FPGA_OK && count == n);
		for (int d = 0; d < n; d++) {
			CHECK(c.dev[d].configured && c.dev[d].started && c.dev[d].programs == 1);
			CHECK(c.dev[d].drive_errors == 0 && c.dev[d].state == TAP_IDLE);
		}
	}
}

/* A chip on the chain that is not the EP1C12: nothing is programmed. */
static void test_chain_stranger(void)
{
	struct tap_chain c;
	struct jtag_pins p;
	int count = -1;

	tap_chain_init(&c, 3, design, JAM_DESIGN_BITS);
	c.dev[1].idcode = 0x020840DD;
	p = tap_chain_pins(&c);
	CHECK(fpga_count(&p, &count) == FPGA_EIDCODE);
	CHECK(fpga_configure_all(&p, design, &count) == FPGA_EIDCODE);
	for (int d = 0; d < 3; d++)
		CHECK(c.dev[d].programs == 0);
}

/* No chip answers (the lines read all 1s, or all 0s): no board. */
static void test_chain_nothing(void)
{
	struct tap_model m;
	struct jtag_pins p;
	int count = -1;

	tap_model_init(&m, design, JAM_DESIGN_BITS);
	m.tdo_stuck = 1;
	p = tap_model_pins(&m);
	CHECK(fpga_count(&p, &count) == FPGA_EIDCODE && count == 0);
	m.tdo_stuck = 0;
	CHECK(fpga_count(&p, &count) == FPGA_EIDCODE && count == 0);
}

/* idcode on a chain: the first chip's IDCODE, read after a reset (no instruction is loaded,
 * nothing changes); clear: every chip drops its design. */
static void test_chain_idcode_clear(void)
{
	struct tap_chain c;
	struct jtag_pins p;
	uint32_t id = 0;
	int count = 0;

	tap_chain_init(&c, 2, design, JAM_DESIGN_BITS);
	p = tap_chain_pins(&c);
	CHECK(fpga_configure_all(&p, design, &count) == FPGA_OK && count == 2);
	CHECK(fpga_read_idcode(&p, &id) == FPGA_OK && id == 0x020830DD);
	CHECK(c.dev[0].programs == 1 && c.dev[1].programs == 1 && c.dev[0].configured && c.dev[1].configured);
	CHECK(fpga_clear(&p) == FPGA_OK);
	CHECK(c.dev[0].programs == 2 && c.dev[1].programs == 2 && !c.dev[0].configured && !c.dev[1].configured);
}

/* A design the second chip refuses (CONF_DONE low): an error, and the chips after it are
 * not given it. */
static void test_chain_refused(void)
{
	struct tap_chain c;
	struct jtag_pins p;
	int count = -1;

	tap_chain_init(&c, 3, design, JAM_DESIGN_BITS);
	c.dev[1].design = other;
	p = tap_chain_pins(&c);
	CHECK(fpga_configure_all(&p, design, &count) == FPGA_ECONFDONE);
	CHECK(c.dev[0].configured && !c.dev[1].configured && c.dev[2].programs == 0);
}

int main(void)
{
	make_design();
	test_idcode();
	test_configure();
	test_wrong_idcode();
	test_stuck_tdo();
	test_wrong_design();
	test_clear();
	test_from_any_state();
	test_io_errors();
	test_call_sizes();
	test_strerror();
	test_chain();
	test_chain_stranger();
	test_chain_nothing();
	test_chain_refused();
	test_chain_idcode_clear();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
