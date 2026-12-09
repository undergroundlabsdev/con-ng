/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * A model of the registers of the SLC16's serial FPGA, for tests/test_x15_serial.c: the
 * board registers and 16 ports, behaving as the stock driver's analysis and the trials on
 * the unit (docs/handoffs/002-results/unit-trials-2026-12-02.md) say the chip does.
 */
#ifndef UART_MODEL_H
#define UART_MODEL_H

#define UM_PORTS 16
#define UM_RX_DEPTH 256
#define UM_TX_DEPTH 256
#define UM_TX_LOW 52

enum um_wiring { UM_OPEN, UM_PLUG };	/* nothing in the socket, or a loopback plug */

struct um_port {
	enum um_wiring wiring;
	int configured;
	unsigned line, baud, baud_const, enable, modem_out;
	unsigned resets;			/* 0x40 commands seen */
	unsigned char rx[UM_RX_DEPTH], tx[UM_TX_DEPTH];
	unsigned rx_len, rx_head, tx_len, tx_head;
	unsigned long rx_dropped, tx_dropped, sent;
	/*
	 * A count register read at the wrong moment: the next count_glitches reads of the
	 * count give count_glitch[] instead of the truth (seen on the unit at 230400, where
	 * a read now and then gave too high a count, or 0).
	 */
	unsigned count_glitch[4], count_glitches;
	int rx_stuck;				/* the receive event shows although nothing is waiting */
};

struct uart_model {
	struct um_port port[UM_PORTS];
	unsigned mask, gate;
	unsigned stuck;				/* summary bits that never go away */
	unsigned long gate_errors;		/* data read with the gate closed */
	unsigned long empty_reads;		/* data read with nothing waiting */
	unsigned long wild;			/* accesses to offsets that are not registers */
	unsigned long reads, writes;
};

void uart_model_init(struct uart_model *m);
unsigned int uart_model_rd(void *ctx, unsigned int off);	/* the high byte is rubbish, as on the unit */
void uart_model_wr(void *ctx, unsigned int off, unsigned int val);
/* Let up to n bytes leave each port's transmitter, to wherever its wiring sends them. */
void uart_model_step(struct uart_model *m, unsigned n);
/* A byte arriving from outside on a port's receive line. */
void uart_model_receive(struct uart_model *m, int port, unsigned char byte);

#endif
