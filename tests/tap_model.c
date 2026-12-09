// SPDX-License-Identifier: GPL-2.0-only
/* See tap_model.h. */
#include <string.h>

#include "tap_model.h"
#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-jtag-core.h"

#define IR_LEN 10
#define IR_IDCODE  0x006
#define IR_PROGRAM 0x002
#define IR_STATUS  0x004
#define IR_STARTUP 0x003
#define STATUS_LEN 774
#define CONF_DONE_BIT 286

static const unsigned char next_state[TAP_STATES][2] = {
	[TAP_RESET]      = { TAP_IDLE,       TAP_RESET },
	[TAP_IDLE]       = { TAP_IDLE,       TAP_SELECT_DR },
	[TAP_SELECT_DR]  = { TAP_CAPTURE_DR, TAP_SELECT_IR },
	[TAP_CAPTURE_DR] = { TAP_SHIFT_DR,   TAP_EXIT1_DR },
	[TAP_SHIFT_DR]   = { TAP_SHIFT_DR,   TAP_EXIT1_DR },
	[TAP_EXIT1_DR]   = { TAP_PAUSE_DR,   TAP_UPDATE_DR },
	[TAP_PAUSE_DR]   = { TAP_PAUSE_DR,   TAP_EXIT2_DR },
	[TAP_EXIT2_DR]   = { TAP_SHIFT_DR,   TAP_UPDATE_DR },
	[TAP_UPDATE_DR]  = { TAP_IDLE,       TAP_SELECT_DR },
	[TAP_SELECT_IR]  = { TAP_CAPTURE_IR, TAP_RESET },
	[TAP_CAPTURE_IR] = { TAP_SHIFT_IR,   TAP_EXIT1_IR },
	[TAP_SHIFT_IR]   = { TAP_SHIFT_IR,   TAP_EXIT1_IR },
	[TAP_EXIT1_IR]   = { TAP_PAUSE_IR,   TAP_UPDATE_IR },
	[TAP_PAUSE_IR]   = { TAP_PAUSE_IR,   TAP_EXIT2_IR },
	[TAP_EXIT2_IR]   = { TAP_SHIFT_IR,   TAP_UPDATE_IR },
	[TAP_UPDATE_IR]  = { TAP_IDLE,       TAP_SELECT_DR },
};

/* The register between TDI and TDO is a ring: the bit at reg_pos goes out next. */
static void reg_load(struct tap_model *m, unsigned len)
{
	memset(m->reg, 0, sizeof(m->reg));
	m->reg_len = len;
	m->reg_pos = 0;
}

static int reg_shift(struct tap_model *m, int in)
{
	int out = m->reg[m->reg_pos];

	m->reg[m->reg_pos] = (uint8_t)in;
	m->reg_pos = (m->reg_pos + 1) % m->reg_len;
	return out;
}

static unsigned reg_value(const struct tap_model *m)
{
	unsigned v = 0;

	for (unsigned i = 0; i < m->reg_len && i < 32; i++)
		v |= (unsigned)m->reg[(m->reg_pos + i) % m->reg_len] << i;
	return v;
}

static void rising_edge(struct tap_model *m)
{
	m->clocks++;
	/* what the state we are in does at this edge */
	switch (m->state) {
	case TAP_RESET:
		m->ir = IR_IDCODE;
		break;
	case TAP_IDLE:
		if (m->ir == IR_STARTUP && m->configured && ++m->idle_clocks >= 256)
			m->started = 1;
		break;
	case TAP_CAPTURE_IR:
		reg_load(m, IR_LEN);
		m->reg[0] = 1;
		break;
	case TAP_CAPTURE_DR:
		m->in_program_scan = 0;
		if (m->ir == IR_IDCODE) {
			reg_load(m, 32);
			for (unsigned i = 0; i < 32; i++)
				m->reg[i] = m->idcode >> i & 1;
		} else if (m->ir == IR_STATUS) {
			reg_load(m, STATUS_LEN);
			m->reg[CONF_DONE_BIT] = (uint8_t)m->configured;
		} else if (m->ir == IR_PROGRAM) {
			reg_load(m, 1);
			m->in_program_scan = 1;
			m->got = 0;
			m->mismatch = 0;
		} else {
			reg_load(m, 1);		/* bypass, and everything this model does not know */
		}
		break;
	case TAP_SHIFT_IR:
		reg_shift(m, m->tdi);
		break;
	case TAP_SHIFT_DR:
		reg_shift(m, m->tdi);
		/* The chip takes its design from the preamble of 1s on: 0s before it (the bypass
		 * bits of the chips nearer TDI, on a chain) are not part of it. */
		if (m->in_program_scan && m->got == 0 && !m->tdi && m->design && (m->design[0] & 1))
			break;
		if (m->in_program_scan) {
			if (m->got >= m->nbits ||
			    (m->design[m->got >> 3] >> (m->got & 7) & 1) != m->tdi)
				m->mismatch = 1;
			m->got++;
		}
		break;
	case TAP_UPDATE_IR:
		break;
	default:
		break;
	}
	/* things that happen on arriving somewhere */
	m->state = (enum tap_state)next_state[m->state][m->tms];
	switch (m->state) {
	case TAP_UPDATE_IR:
		m->ir = reg_value(m);
		m->idle_clocks = 0;
		if (m->ir == IR_PROGRAM) {
			m->programs++;
			m->configured = 0;
			m->started = 0;
		}
		break;
	case TAP_UPDATE_DR:
		if (m->in_program_scan) {
			m->configured = m->got == m->nbits && !m->mismatch;
			m->in_program_scan = 0;
		}
		break;
	case TAP_RESET:
		m->ir = IR_IDCODE;
		m->in_program_scan = 0;
		break;
	default:
		break;
	}
}

static void falling_edge(struct tap_model *m)
{
	if (m->state == TAP_SHIFT_DR || m->state == TAP_SHIFT_IR)
		m->tdo = m->reg[m->reg_pos];
}

void tap_model_set(struct tap_model *m, int tck, int tms, int tdi)
{
	if (m->tck && tck && (tms != m->tms || tdi != m->tdi))
		m->drive_errors++;
	if (!m->tck && tck && (tms != m->tms || tdi != m->tdi))
		m->drive_errors++;	/* data must be set before the edge, not with it */
	m->tms = tms;
	m->tdi = tdi;
	if (!m->tck && tck)
		rising_edge(m);
	else if (m->tck && !tck)
		falling_edge(m);
	m->tck = tck;
}

int tap_model_get(const struct tap_model *m)
{
	return m->tdo_stuck >= 0 ? m->tdo_stuck : m->tdo;
}

/* The loader's "run these clock cycles", done by the kernel's own loop on the model's lines. */
static void io_set(void *ctx, int tck, int tms, int tdi) { tap_model_set(ctx, tck, tms, tdi); }
static int io_get(void *ctx) { return tap_model_get(ctx); }

static int model_cycles(void *ctx, const uint8_t *steps, size_t n, uint8_t *tdo)
{
	struct x15_jtag_io io = { ctx, io_set, io_get };

	return x15_jtag_run(&io, steps, (unsigned int)n, tdo) ? -1 : 0;
}

static void model_delay(void *ctx, unsigned us)
{
	(void)ctx;
	(void)us;
}

void tap_model_init(struct tap_model *m, const uint8_t *design, uint32_t nbits)
{
	memset(m, 0, sizeof(*m));
	m->design = design;
	m->nbits = nbits;
	m->idcode = FPGA_IDCODE;
	m->tdo_stuck = -1;
	m->state = TAP_RESET;
	m->ir = IR_IDCODE;
	m->reg_len = 1;
}

struct jtag_pins tap_model_pins(struct tap_model *m)
{
	struct jtag_pins p = { m, model_cycles, model_delay };

	return p;
}

static void chain_set(void *ctx, int tck, int tms, int tdi)
{
	struct tap_chain *c = ctx;

	/* From the TDI end down: each takes the output of the one before (as it is now: a
	 * TDO changes only at a falling edge). */
	for (int d = c->n - 1; d >= 0; d--)
		tap_model_set(&c->dev[d], tck, tms, d == c->n - 1 ? tdi : tap_model_get(&c->dev[d + 1]));
}

static int chain_get(void *ctx)
{
	struct tap_chain *c = ctx;

	return tap_model_get(&c->dev[0]);
}

static int chain_cycles(void *ctx, const uint8_t *steps, size_t n, uint8_t *tdo)
{
	struct x15_jtag_io io = { ctx, chain_set, chain_get };

	return x15_jtag_run(&io, steps, (unsigned int)n, tdo) ? -1 : 0;
}

void tap_chain_init(struct tap_chain *c, int n, const uint8_t *design, uint32_t nbits)
{
	memset(c, 0, sizeof(*c));
	c->n = n;
	for (int d = 0; d < n; d++)
		tap_model_init(&c->dev[d], design, nbits);
}

struct jtag_pins tap_chain_pins(struct tap_chain *c)
{
	struct jtag_pins p = { c, chain_cycles, model_delay };

	return p;
}
