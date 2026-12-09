// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the UARTs in the I/O board's FPGA, the
 * register work. See x15-serial-core.h for the registers and where the facts
 * come from.
 *
 * No kernel dependencies, so the same source is unit-tested on the build host
 * against a model of the registers (tests/test_x15_serial.c in the SLC16
 * project). The tty side is x15-serial.c.
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#else
#include <errno.h>
#endif

#include "x15-serial-core.h"

static unsigned int rd(struct x15_serial *s, unsigned int off)
{
	return s->io.rd(s->io.ctx, off) & 0xff;		/* only the low byte is a register */
}

static void wr(struct x15_serial *s, unsigned int off, unsigned int val)
{
	s->io.wr(s->io.ctx, off, val);
}

/*
 * The ports sit in two banks, 14 bytes apart. The even ports (0, 2, ...) are
 * the high bank, from 0x7e, with summary bits 8 to 15; the odd ports are the
 * low bank, from 0x0e, with bits 0 to 7.
 */
unsigned int x15_serial_port_offset(int port)
{
	return (port & 1 ? 0x00e : 0x07e) + 14 * (port >> 1);
}

unsigned int x15_serial_port_bit(int port)
{
	return (port & 1 ? 0x0001u : 0x0100u) << (port >> 1);
}

int x15_serial_baud(unsigned int baud, unsigned int *index, unsigned int *constant)
{
	static const struct {
		unsigned int baud;
		unsigned char index, constant;
	} table[] = {
		{ 300, 9, 150 }, { 600, 10, 150 }, { 1200, 0, 150 }, { 2400, 1, 150 },
		{ 4800, 2, 150 }, { 9600, 3, 150 }, { 19200, 4, 150 }, { 38400, 5, 150 },
		{ 57600, 6, 64 }, { 115200, 7, 10 }, { 230400, 8, 5 },
	};
	unsigned int i;

	for (i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
		if (table[i].baud == baud) {
			*index = table[i].index;
			*constant = table[i].constant;
			return 0;
		}
	}
	return -EINVAL;
}

unsigned int x15_serial_line_control(int bits, int parity, int stop2, int cts_flow,
				     int loopback, int brk)
{
	unsigned int v = 0;

	if (bits != 7)
		v |= X15_LINE_8BITS;
	if (parity != 1)
		v |= X15_LINE_NOT_ODD;
	if (parity == 0)
		v |= X15_LINE_NO_PARITY;
	if (stop2)
		v |= X15_LINE_STOP2;
	if (cts_flow)
		v |= X15_LINE_CTS_FLOW;
	if (loopback)
		v |= X15_LINE_LOOPBACK;
	if (brk)
		v |= X15_LINE_BREAK;
	return v;
}

unsigned int x15_serial_modem_out(int rts, int dtr)
{
	return X15_MODEM_WRITE_ONES | (rts ? 0 : X15_MODEM_RTS_OFF) | (dtr ? 0 : X15_MODEM_DTR_OFF);
}

unsigned int x15_serial_modem_in(unsigned int reg)
{
	return (reg & X15_MODEM_CTS_OFF ? 0 : X15_SERIAL_CTS) |
	       (reg & X15_MODEM_DSR_OFF ? 0 : X15_SERIAL_DSR);
}

void x15_serial_board_mask(struct x15_serial *s, int on)
{
	wr(s, X15_BOARD_SUMMARY_LO, on ? 0xff : 0);
	wr(s, X15_BOARD_SUMMARY_HI, on ? 0xff : 0);
}

void x15_serial_port_setup(struct x15_serial *s, int port, unsigned int index,
			   unsigned int constant, unsigned int line, unsigned int modem)
{
	unsigned int base = x15_serial_port_offset(port);
	int i;

	wr(s, base + X15_PORT_BAUD, X15_BAUD_RESET);
	/* The stock driver spins briefly here; a few reads of the port take longer than its spin. */
	for (i = 0; i < 16; i++)
		rd(s, base + X15_PORT_STATUS);
	x15_serial_port_config(s, port, index, constant, line);
	wr(s, base + X15_PORT_MODEM, modem);
}

void x15_serial_port_config(struct x15_serial *s, int port, unsigned int index,
			    unsigned int constant, unsigned int line)
{
	unsigned int base = x15_serial_port_offset(port);

	wr(s, base + X15_PORT_BAUD, X15_BAUD_SET | index);
	wr(s, base + X15_PORT_BAUD_CONST, constant);
	wr(s, base + X15_PORT_LINE, line);
}

void x15_serial_port_enable(struct x15_serial *s, int port, unsigned int on, unsigned int off)
{
	s->enable[port] = (s->enable[port] & ~off) | on;
	wr(s, x15_serial_port_offset(port) + X15_PORT_ENABLE, s->enable[port]);
}

/*
 * How many received bytes may be taken now. The count register is read while
 * the FPGA may be changing it, and on the unit a read now and then gave too
 * many (seen at 230400: the bytes read beyond what was there came out as
 * repeats). So a count is believed only when two reads in a row agree. If no
 * two agree in a few tries, or the agreed count is 0, one byte is taken: the
 * receive event says there is at least one, and too few is harmless, since
 * the caller looks again.
 *
 * (The count is 8 bits, so a full buffer of 256 reads as 0. A 0 is never taken
 * to mean 256: after one byte the next look finds 255.)
 */
static unsigned int rx_count(struct x15_serial *s, unsigned int base)
{
	unsigned int a = rd(s, base + X15_PORT_RX_COUNT), b = rd(s, base + X15_PORT_RX_COUNT);
	int tries;

	for (tries = 0; a != b && tries < 3; tries++) {
		a = b;
		b = rd(s, base + X15_PORT_RX_COUNT);
	}
	return a == b && a ? a : 1;
}

/* Take n waiting bytes out of a port, to the sink or (sink_port < 0) to nowhere. */
static void rx_take(struct x15_serial *s, unsigned int base, unsigned int n, int sink_port)
{
	wr(s, X15_BOARD_RX_GATE, 1);
	while (n--) {
		unsigned int byte = rd(s, base + X15_PORT_DATA);

		if (sink_port >= 0)
			s->sink->rx(s->sink_ctx, sink_port, byte);
	}
	wr(s, X15_BOARD_RX_GATE, 0);
}

void x15_serial_port_flush(struct x15_serial *s, int port)
{
	unsigned int base = x15_serial_port_offset(port);
	int round;

	/* A full buffer goes in two rounds (1, then 255); the bound is for a port whose
	 * receive event never goes away. */
	for (round = 0; round < X15_RX_ROUNDS * 2; round++) {
		if (!(rd(s, base + X15_PORT_STATUS) & X15_ST_RX))
			break;
		rx_take(s, base, rx_count(s, base), -1);
	}
}

int x15_serial_service_port(struct x15_serial *s, int port)
{
	unsigned int base = x15_serial_port_offset(port);
	unsigned int status = rd(s, base + X15_PORT_STATUS);
	int worked = 0, round;

	/*
	 * Receive, looking again after each lot: a buffer that was full gives one
	 * byte on the first look and the rest on the second, and a busy port must
	 * be emptied in this one visit or it stays full and goes on losing.
	 */
	for (round = 0; (status & X15_ST_RX) && round < X15_RX_ROUNDS; round++) {
		rx_take(s, base, rx_count(s, base), port);
		worked = 1;
		status = rd(s, base + X15_PORT_STATUS);
	}

	/*
	 * Send only when the tty side has asked (the transmit event is enabled)
	 * and the FPGA's buffer is low: it then has room for a whole burst.
	 */
	if ((s->enable[port] & X15_EN_TX) && (status & X15_ST_READY) && (status & X15_ST_TX_LOW)) {
		int sent;

		for (sent = 0; sent < X15_TX_BURST; sent++) {
			int c = s->sink->tx_next(s->sink_ctx, port);

			if (c < 0) {
				/* Nothing more: no transmit event until the tty side asks again. */
				x15_serial_port_enable(s, port, 0, X15_EN_TX);
				break;
			}
			wr(s, base + X15_PORT_DATA, (unsigned int)c);
		}
		worked = 1;
	}

	s->sink->modem(s->sink_ctx, port, x15_serial_modem_in(rd(s, base + X15_PORT_MODEM)));
	return worked;
}

int x15_serial_service(struct x15_serial *s, unsigned int open_mask)
{
	int pass, port, err = 0;

	s->named = 0;
	for (pass = 0; pass < X15_SERVICE_PASSES; pass++) {
		unsigned int summary = rd(s, X15_BOARD_SUMMARY_LO) | rd(s, X15_BOARD_SUMMARY_HI) << 8;
		int named = 0;

		for (port = 0; port < X15_SERIAL_PORTS; port++) {
			if (!(summary & x15_serial_port_bit(port)) || (s->stuck & 1u << port))
				continue;
			named = 1;
			s->named++;
			s->sink->lock(s->sink_ctx, port);
			if (!(open_mask & 1u << port)) {
				/* Nobody has it open: shut it out, leave its data alone. */
				x15_serial_port_enable(s, port, 0, 0xff);
			} else if (x15_serial_service_port(s, port)) {
				s->idle[port] = 0;
			} else if (++s->idle[port] >= X15_IDLE_LIMIT) {
				/* Named again and again with nothing to do: shut it out for good. */
				x15_serial_port_enable(s, port, 0, 0xff);
				s->stuck |= 1u << port;
				err = -EIO;
			}
			s->sink->unlock(s->sink_ctx, port);
		}
		if (!named)
			break;
	}
	return err;
}

void x15_serial_poll(struct x15_serial *s, unsigned int open_mask)
{
	int port;

	for (port = 0; port < X15_SERIAL_PORTS; port++) {
		if (!(open_mask & 1u << port))
			continue;
		s->sink->lock(s->sink_ctx, port);
		x15_serial_service_port(s, port);
		s->sink->unlock(s->sink_ctx, port);
	}
}
