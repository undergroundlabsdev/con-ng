// SPDX-License-Identifier: GPL-2.0-only
/* See jtag.h. */
#include <stddef.h>
#include <string.h>

#include "jam.h"
#include "jtag.h"

#define IR_LEN 10
#define IR_PROGRAM 0x002
#define IR_STARTUP 0x003
#define IR_STATUS  0x004
#define IR_IDCODE  0x006
#define IR_BYPASS  0x3FF
#define STATUS_LEN 774		/* the register read under IR_STATUS */
#define CONF_DONE_BIT 286	/* the CONF_DONE pin in it */

struct tap {
	const struct jtag_pins *p;
	int failed;
	/* The chain: chips, counted from the TDO end; the one spoken to is target (the others
	 * are in BYPASS: one bit each), or none if target < 0. Zero chips means one. */
	int chips, target;
	size_t n;			/* steps waiting in steps[] */
	uint8_t steps[JTAG_MAX_STEPS];
	uint8_t tdo[JTAG_MAX_STEPS];
};

/* Run the steps that are waiting; with want_tdo, t->tdo[] has TDO for each of them. */
static void flush(struct tap *t, int want_tdo)
{
	if (t->n && !t->failed && t->p->cycles(t->p->ctx, t->steps, t->n, want_tdo ? t->tdo : NULL) < 0)
		t->failed = 1;
	t->n = 0;
}

/* One clock, queued. */
static void clock(struct tap *t, int tms, int tdi)
{
	if (t->n == JTAG_MAX_STEPS)
		flush(t, 0);
	t->steps[t->n++] = (uint8_t)((tms ? JTAG_STEP_TMS : 0) | (tdi ? JTAG_STEP_TDI : 0));
}

static void delay(struct tap *t, unsigned us)
{
	flush(t, 0);
	if (!t->failed)
		t->p->delay_us(t->p->ctx, us);
}

/* From any state to Run-Test/Idle, through Test-Logic-Reset. */
static void reset(struct tap *t)
{
	for (int i = 0; i < 5; i++)
		clock(t, 1, 0);
	clock(t, 0, 0);
}

static void idle_clocks(struct tap *t, unsigned n)
{
	while (n--)
		clock(t, 0, 0);
}

/* From Idle: give the chip spoken to an instruction (the others BYPASS), wait 5 us in
 * Pause-IR, return to Idle, 3 clocks there. The bits shifted first end in the chip nearest
 * TDO. */
static void instruction(struct tap *t, unsigned ir)
{
	int n = t->chips > 0 ? t->chips : 1;

	clock(t, 1, 0);	/* Select-DR */
	clock(t, 1, 0);	/* Select-IR */
	clock(t, 0, 0);	/* Capture-IR */
	clock(t, 0, 0);	/* Shift-IR */
	for (int d = 0; d < n; d++) {
		unsigned v = d == t->target ? ir : IR_BYPASS;

		for (int i = 0; i < IR_LEN; i++)	/* the last bit leaves for Exit1-IR */
			clock(t, d == n - 1 && i == IR_LEN - 1, v >> i & 1);
	}
	clock(t, 0, 0);	/* Pause-IR */
	delay(t, 5);
	clock(t, 1, 0);	/* Exit2-IR */
	clock(t, 1, 0);	/* Update-IR */
	clock(t, 0, 0);	/* Idle */
	idle_clocks(t, 3);
}

/*
 * From Idle: shift nbits through the data register of the chip spoken to and return to
 * Idle. in gives the bits to send (zeros if NULL), then come one bit for each chip between
 * TDI and it (their BYPASS bits, as Altera's own chain files do: POSTDR). out receives what
 * the chip gives back, after the one bit of each chip between it and TDO (if not NULL; whole
 * bytes are written, unused high bits zero; nbits is then at most JTAG_MAX_STEPS - 3 less
 * those bits).
 */
static void data(struct tap *t, uint32_t nbits, const uint8_t *in, uint8_t *out)
{
	size_t first = 0;
	uint32_t before = out && t->target > 0 ? (uint32_t)t->target : 0;	/* to TDO: read past them */
	uint32_t after = !out && t->chips > 1 && t->target >= 0 ? (uint32_t)(t->chips - 1 - t->target) : 0;
	uint32_t total = nbits + before + after;

	if (out && total > JTAG_MAX_STEPS - 3) {	/* would not fit one run: a bug in the caller */
		t->failed = 1;
		return;
	}
	if (out)
		flush(t, 0);	/* so that the bits to read back are all in one run */
	clock(t, 1, 0);	/* Select-DR */
	clock(t, 0, 0);	/* Capture-DR */
	clock(t, 0, 0);	/* Shift-DR */
	if (out)
		first = t->n;
	for (uint32_t k = 0; k < total && !t->failed; k++)	/* the last bit leaves for Exit1-DR */
		clock(t, k == total - 1, in && k < nbits ? in[k >> 3] >> (k & 7) & 1 : 0);
	if (out) {
		flush(t, 1);
		for (uint32_t k = 0; k < nbits; k++) {
			if ((k & 7) == 0)
				out[k >> 3] = 0;
			if (!t->failed)
				out[k >> 3] |= (uint8_t)((t->tdo[first + before + k] & 1) << (k & 7));
		}
	}
	clock(t, 1, 0);	/* Update-DR */
	clock(t, 0, 0);	/* Idle */
}

static uint32_t idcode(struct tap *t)
{
	uint8_t b[4] = { 0, 0, 0, 0 };

	instruction(t, IR_IDCODE);
	data(t, 32, NULL, b);
	return b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

/* Run what is still waiting. The lines are left with TCK, TMS and TDI low. */
static int finish(struct tap *t, int err)
{
	flush(t, 0);
	return t->failed ? FPGA_EIO : err;
}

int fpga_read_idcode(const struct jtag_pins *p, uint32_t *id)
{
	struct tap t = { .p = p };
	uint8_t b[4] = { 0, 0, 0, 0 };

	/* After a reset each chip holds its IDCODE: read the first (nearest TDO) without
	 * loading any instruction, so that a chain of several is read as safely as one. */
	reset(&t);
	data(&t, 32, NULL, b);
	*id = b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
	if (!t.failed && (*id == 0 || *id == 0xffffffffu))
		return finish(&t, FPGA_EIDCODE);
	return finish(&t, FPGA_OK);
}

int fpga_clear(const struct jtag_pins *p)
{
	int count = 0, e = fpga_count(p, &count);
	struct tap t = { .p = p, .chips = count };

	if (e != FPGA_OK)
		return e;
	reset(&t);
	for (t.target = 0; t.target < count; t.target++)	/* every chip on the chain */
		instruction(&t, IR_PROGRAM);
	reset(&t);
	return finish(&t, FPGA_OK);
}

int fpga_configure(const struct jtag_pins *p, const uint8_t *design, uint32_t *id)
{
	struct tap t = { .p = p };
	uint8_t status[(STATUS_LEN + 7) / 8];

	reset(&t);
	*id = idcode(&t);
	if (t.failed || *id != FPGA_IDCODE)
		return finish(&t, FPGA_EIDCODE);

	instruction(&t, IR_PROGRAM);
	data(&t, JAM_DESIGN_BITS, design, NULL);

	instruction(&t, IR_STATUS);
	data(&t, STATUS_LEN, NULL, status);
	if (t.failed || !(status[CONF_DONE_BIT >> 3] >> (CONF_DONE_BIT & 7) & 1)) {
		/* Leave the chip with a harmless instruction before reporting. */
		instruction(&t, IR_BYPASS);
		return finish(&t, FPGA_ECONFDONE);
	}

	instruction(&t, IR_STARTUP);
	idle_clocks(&t, 256);
	delay(&t, 10);

	if (idcode(&t) != FPGA_IDCODE) {
		instruction(&t, IR_BYPASS);
		return finish(&t, FPGA_EIDCODE_AFTER);
	}
	instruction(&t, IR_BYPASS);
	return finish(&t, FPGA_OK);
}

/*
 * Count the chips on the chain: after a reset each one holds its IDCODE in its data
 * register, so shifting 1s through gives their IDCODEs (the one nearest TDO first), then
 * the 1s back. Each must be the EP1C12's; at most FPGA_MAX_CHIPS.
 */
int fpga_count(const struct jtag_pins *p, int *count)
{
	struct tap t = { .p = p };
	uint8_t ones[4 * (FPGA_MAX_CHIPS + 1)], got[sizeof(ones)];

	*count = 0;
	memset(ones, 0xff, sizeof(ones));
	reset(&t);
	data(&t, 8 * sizeof(ones), ones, got);
	if (t.failed)
		return finish(&t, FPGA_EIO);
	for (int d = 0; d <= FPGA_MAX_CHIPS; d++) {
		const uint8_t *w = got + 4 * d;
		uint32_t id = w[0] | (uint32_t)w[1] << 8 | (uint32_t)w[2] << 16 | (uint32_t)w[3] << 24;

		if (id == 0xffffffffu)
			return finish(&t, *count ? FPGA_OK : FPGA_EIDCODE);	/* the 1s: the end */
		if (id != FPGA_IDCODE || d == FPGA_MAX_CHIPS)
			return finish(&t, FPGA_EIDCODE);
		(*count)++;
	}
	return finish(&t, FPGA_EIDCODE);
}

/*
 * Every chip on the chain gets the design, one after the other, the others in BYPASS: an
 * I/O board each (SLC32: two, SLC48: three). Altera's own files for two and three boards
 * hold the same design once for each chip, and shift it so.
 */
int fpga_configure_all(const struct jtag_pins *p, const uint8_t *design, int *count)
{
	uint8_t status[(STATUS_LEN + 7) / 8];
	int e = fpga_count(p, count);
	struct tap t = { .p = p, .chips = *count, .target = -1 };

	if (e != FPGA_OK)
		return e;
	reset(&t);
	for (t.target = 0; t.target < *count; t.target++) {
		instruction(&t, IR_PROGRAM);
		data(&t, JAM_DESIGN_BITS, design, NULL);
		instruction(&t, IR_STATUS);
		data(&t, STATUS_LEN, NULL, status);
		if (t.failed || !(status[CONF_DONE_BIT >> 3] >> (CONF_DONE_BIT & 7) & 1)) {
			t.target = -1;
			instruction(&t, IR_BYPASS);
			return finish(&t, FPGA_ECONFDONE);
		}
		instruction(&t, IR_STARTUP);
		idle_clocks(&t, 256);
		delay(&t, 10);
	}
	for (t.target = 0; t.target < *count; t.target++) {
		if (idcode(&t) != FPGA_IDCODE) {
			t.target = -1;
			instruction(&t, IR_BYPASS);
			return finish(&t, FPGA_EIDCODE_AFTER);
		}
	}
	t.target = -1;
	instruction(&t, IR_BYPASS);
	return finish(&t, FPGA_OK);
}

const char *fpga_strerror(int err)
{
	switch (err) {
	case FPGA_OK:
		return "no error";
	case FPGA_EIO:
		return "cannot drive or read the JTAG lines";
	case FPGA_EIDCODE:
		return "the chip's IDCODE is not that of the EP1C12 (020830DD)";
	case FPGA_ECONFDONE:
		return "the chip did not accept the design (CONF_DONE stayed low)";
	case FPGA_EIDCODE_AFTER:
		return "the chip stopped answering after the design was loaded";
	default:
		return "unknown error";
	}
}
