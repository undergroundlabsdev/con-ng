/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * A software model of the EP1C12's JTAG port, for tests/test_fpga_jtag.c: the 16-state TAP
 * machine, a 10-bit instruction register, and the five instructions the loader uses.
 */
#ifndef TAP_MODEL_H
#define TAP_MODEL_H

#include <stdint.h>

#include "../br-external/package/con-ng-fpga/src/jtag.h"

enum tap_state {
	TAP_RESET, TAP_IDLE, TAP_SELECT_DR, TAP_CAPTURE_DR, TAP_SHIFT_DR, TAP_EXIT1_DR, TAP_PAUSE_DR,
	TAP_EXIT2_DR, TAP_UPDATE_DR, TAP_SELECT_IR, TAP_CAPTURE_IR, TAP_SHIFT_IR, TAP_EXIT1_IR,
	TAP_PAUSE_IR, TAP_EXIT2_IR, TAP_UPDATE_IR, TAP_STATES
};

struct tap_model {
	/* what the tests set */
	const uint8_t *design;
	uint32_t nbits;
	uint32_t idcode;
	int tdo_stuck;			/* -1 normal, 0 or 1 forced */
	enum tap_state state;

	/* what the tests read */
	int configured;			/* the whole design arrived and was equal: CONF_DONE high */
	int started;			/* STARTUP after that, then 256 clocks in Run-Test/Idle */
	unsigned programs;		/* times PROGRAM became the instruction */
	unsigned drive_errors;		/* TMS or TDI changed while TCK was high */
	unsigned long clocks;
	int tck;

	/* inside */
	int tms, tdi, tdo;
	unsigned ir;
	uint8_t reg[800];
	unsigned reg_len, reg_pos;
	uint32_t got;			/* design bits received in this scan */
	int mismatch, in_program_scan;
	unsigned idle_clocks;
};

/* The model's three input lines, and its output line (which honours tdo_stuck). */
void tap_model_set(struct tap_model *m, int tck, int tms, int tdi);
int tap_model_get(const struct tap_model *m);

void tap_model_init(struct tap_model *m, const uint8_t *design, uint32_t nbits);
struct jtag_pins tap_model_pins(struct tap_model *m);

/*
 * A chain of models, as the I/O boards' FPGAs are wired: the loader's TDI goes into dev[n-1],
 * each one's TDO into the next one down, and dev[0]'s TDO back to the loader. TCK and TMS go
 * to all of them.
 */
#define TAP_CHAIN_MAX 4
struct tap_chain {
	int n;
	struct tap_model dev[TAP_CHAIN_MAX];
};

void tap_chain_init(struct tap_chain *c, int n, const uint8_t *design, uint32_t nbits);
struct jtag_pins tap_chain_pins(struct tap_chain *c);

#endif
