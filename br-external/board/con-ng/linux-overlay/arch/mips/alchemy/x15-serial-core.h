/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_SERIAL_CORE_H
#define __X15_SERIAL_CORE_H

/*
 * The UARTs in the FPGA of the Lantronix X15's I/O board (con-ng project):
 * the register work, free of kernel interfaces. Where each fact comes from:
 * docs/handoffs/002-results/ in the con-ng project (the stock driver's analysis
 * and the trials on the unit of 2026-12-02).
 *
 * Every access is 16 bits wide and only the low byte of a read is a register.
 *
 * Board registers (offset from the window's base):
 */
#define X15_BOARD_ID		0	/* r: 1 = 16-port RS232 board */
#define X15_BOARD_REV		2	/* r */
#define X15_BOARD_SUMMARY_LO	4	/* r: ports with an event (bits 0-7); w: which ports may show */
#define X15_BOARD_SUMMARY_HI	6	/* the same for bits 8-15 */
#define X15_BOARD_RX_GATE	8	/* w: 1 around reads of a port's data register */

/* Port registers (offset from the port's base, x15_serial_port_offset()): */
#define X15_PORT_DATA		0	/* w: byte to send; r: next received byte (gate open) */
#define X15_PORT_STATUS		2	/* r */
#define X15_PORT_LINE		2	/* w: line control */
#define X15_PORT_BAUD		4	/* w: commands */
#define X15_PORT_RX_COUNT	6	/* r: bytes waiting (8 bits: 256 reads as 0); can misread, see rx_count() */
#define X15_PORT_ENABLE		6	/* w: which events reach the summary */
#define X15_PORT_MODEM		8	/* rw, active-low */
#define X15_PORT_BAUD_CONST	10	/* w: goes with the baud index */

#define X15_ST_READY		0x01	/* may be written to */
#define X15_ST_RX		0x02	/* bytes are waiting */
#define X15_ST_TX_LOW		0x04	/* the transmit buffer is at or below its low-water mark */
#define X15_ST_TX_IDLE		0x20	/* nothing is being sent */

#define X15_LINE_8BITS		0x01	/* 0: 7 data bits */
#define X15_LINE_NOT_ODD	0x02
#define X15_LINE_NO_PARITY	0x04
#define X15_LINE_STOP2		0x08
#define X15_LINE_CTS_FLOW	0x10	/* the FPGA holds transmission while CTS is off */
#define X15_LINE_LOOPBACK	0x40	/* internal: transmit to receive, RTS to CTS, DTR to DSR */
#define X15_LINE_BREAK		0x80

#define X15_BAUD_RESET		0x40	/* written before a speed, as the stock driver does */
#define X15_BAUD_SET		0x80	/* | index */

#define X15_EN_RX		0x02
#define X15_EN_TX		0x04

#define X15_MODEM_RTS_OFF	0x01	/* w and r */
#define X15_MODEM_DTR_OFF	0x02
#define X15_MODEM_CTS_OFF	0x04	/* r */
#define X15_MODEM_DSR_OFF	0x08	/* r */
#define X15_MODEM_WRITE_ONES	0x0c	/* the stock driver always writes these two as 1 */

#define X15_SERIAL_PORTS	16
#define X15_RX_BUFFER		256	/* what the FPGA holds per port before it drops */
#define X15_TX_BURST		128	/* most bytes written in one service of a port */
#define X15_RX_ROUNDS		4	/* most looks at the receive buffer in one service of a port */
#define X15_SERVICE_PASSES	4	/* most walks over the summary in one call */
#define X15_IDLE_LIMIT		100	/* a port named this often in a row with nothing to do is stuck */

/* Modem inputs, as given to the sink and returned by x15_serial_modem_in(). */
#define X15_SERIAL_CTS		0x1
#define X15_SERIAL_DSR		0x2

struct x15_serial_io {		/* 16-bit accesses, offset from the window's base */
	void *ctx;
	unsigned int (*rd)(void *ctx, unsigned int off);
	void (*wr)(void *ctx, unsigned int off, unsigned int val);
};

struct x15_serial_sink {	/* the tty side, per port */
	void (*rx)(void *ctx, int port, unsigned char byte);
	int (*tx_next)(void *ctx, int port);	/* the next byte to send, or -1 if there is none */
	void (*modem)(void *ctx, int port, unsigned int lines);	/* X15_SERIAL_CTS | X15_SERIAL_DSR */
	/*
	 * x15_serial_service() and x15_serial_poll() hold a port's lock around
	 * everything they do to that port: its registers, its enable shadow,
	 * the three calls above.
	 */
	void (*lock)(void *ctx, int port);
	void (*unlock)(void *ctx, int port);
};

struct x15_serial {
	struct x15_serial_io io;
	const struct x15_serial_sink *sink;
	void *sink_ctx;
	unsigned char enable[X15_SERIAL_PORTS];		/* what was last written to each port's enables */
	unsigned char idle[X15_SERIAL_PORTS];		/* times in a row the summary named a port with nothing to do */
	unsigned int stuck;				/* ports shut out for that, one bit each */
	unsigned int named;				/* ports the summary named in the last x15_serial_service() */
};

unsigned int x15_serial_port_offset(int port);	/* 0x07e for port 0, 0x00e for port 1, ... */
unsigned int x15_serial_port_bit(int port);	/* its bit in the summary: 0x0100, 0x0001, ... */

/* The index and constant for a speed. 0, or -EINVAL for a speed the FPGA does not have. */
int x15_serial_baud(unsigned int baud, unsigned int *index, unsigned int *constant);

/* bits: 7 or 8. parity: 0 none, 1 odd, 2 even. */
unsigned int x15_serial_line_control(int bits, int parity, int stop2, int cts_flow,
				     int loopback, int brk);
unsigned int x15_serial_modem_out(int rts, int dtr);
unsigned int x15_serial_modem_in(unsigned int reg);

/* Let the ports into the interrupt summary (on) or shut them all out. */
void x15_serial_board_mask(struct x15_serial *s, int on);

/* Give a port its speed, format and modem outputs: the stock driver's full sequence. */
void x15_serial_port_setup(struct x15_serial *s, int port, unsigned int index,
			   unsigned int constant, unsigned int line, unsigned int modem);

/*
 * Throw away what a port has received (the caller holds its lock and nothing
 * else is using the receive gate): done when a port is opened, so that the
 * opener does not get what the device sent while nobody was listening.
 */
void x15_serial_port_flush(struct x15_serial *s, int port);

/* Change a port's speed and format only. */
void x15_serial_port_config(struct x15_serial *s, int port, unsigned int index,
			    unsigned int constant, unsigned int line);

/* Change a port's enables (the caller holds its lock): first clear the bits in off, then set those in on. */
void x15_serial_port_enable(struct x15_serial *s, int port, unsigned int on, unsigned int off);

/*
 * Serve one port (the caller holds its lock): take what has been received, send what is waiting (when the
 * transmit buffer is low and the transmit event is enabled), report the modem
 * inputs. Returns non-zero if a byte went either way.
 */
int x15_serial_service_port(struct x15_serial *s, int port);

/*
 * Serve the ports the summary names. Ports not in open_mask are shut out
 * instead (their enables are cleared). Returns 0, or -EIO when a port kept
 * being named with nothing to do and was shut out (s->stuck says which); the
 * caller reports it.
 */
int x15_serial_service(struct x15_serial *s, unsigned int open_mask);

/* Serve every port in open_mask, whatever the summary says (for a timer). */
void x15_serial_poll(struct x15_serial *s, unsigned int open_mask);

#endif
