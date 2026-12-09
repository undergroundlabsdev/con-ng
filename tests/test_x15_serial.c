// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the serial driver's core
 * (br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-serial-core.c) against a
 * model of the FPGA's UART registers (tests/uart_model.c). The kernel source file is
 * included directly. Built and run by tests/test_x15_serial.sh.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "uart_model.h"
#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-serial-core.c"

/* The tty side: what each port received, what each port still has to send. */
struct side {
	unsigned char got[X15_SERIAL_PORTS][2048];
	unsigned ngot[X15_SERIAL_PORTS];
	unsigned char out[X15_SERIAL_PORTS][2048];
	unsigned nout[X15_SERIAL_PORTS], pos[X15_SERIAL_PORTS];
	unsigned lines[X15_SERIAL_PORTS], modem_calls[X15_SERIAL_PORTS];
	int locked[X15_SERIAL_PORTS];		/* how deep each port's lock is held */
	unsigned lock_calls[X15_SERIAL_PORTS];
	int direct;				/* the test calls x15_serial_service_port itself, as a lock holder would */
};

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

/* Every callback for a port runs with that port's lock held, once. */
#define HELD(sd, port) CHECK((sd)->direct || (sd)->locked[port] == 1)

static void s_lock(void *ctx, int port)
{
	struct side *sd = ctx;

	CHECK(sd->locked[port] == 0);
	sd->locked[port]++;
	sd->lock_calls[port]++;
}

static void s_unlock(void *ctx, int port)
{
	struct side *sd = ctx;

	CHECK(sd->locked[port] == 1);
	sd->locked[port]--;
}

static void s_rx(void *ctx, int port, unsigned char b)
{
	struct side *sd = ctx;

	HELD(sd, port);
	if (sd->ngot[port] < sizeof(sd->got[port]))
		sd->got[port][sd->ngot[port]] = b;
	sd->ngot[port]++;
}

static int s_tx_next(void *ctx, int port)
{
	struct side *sd = ctx;

	HELD(sd, port);
	return sd->pos[port] < sd->nout[port] ? sd->out[port][sd->pos[port]++] : -1;
}

static void s_modem(void *ctx, int port, unsigned int lines)
{
	struct side *sd = ctx;

	HELD(sd, port);
	sd->lines[port] = lines;
	sd->modem_calls[port]++;
}

static const struct x15_serial_sink sink = { s_rx, s_tx_next, s_modem, s_lock, s_unlock };

static struct uart_model m;
static struct side sd;
static struct x15_serial s;

static void fresh(void)
{
	uart_model_init(&m);
	memset(&sd, 0, sizeof(sd));
	memset(&s, 0, sizeof(s));
	s.io.ctx = &m;
	s.io.rd = uart_model_rd;
	s.io.wr = uart_model_wr;
	s.sink = &sink;
	s.sink_ctx = &sd;
}

/* A port as the driver opens it: 9600 8N1, RTS and DTR on, receive enabled. */
static void open_port(int port, unsigned line)
{
	unsigned idx, k;

	CHECK(x15_serial_baud(9600, &idx, &k) == 0);
	x15_serial_port_setup(&s, port, idx, k, line, x15_serial_modem_out(1, 1));
	x15_serial_port_enable(&s, port, X15_EN_RX, 0);
}

static void test_table(void)
{
	static const unsigned off[16] = { 0x07e, 0x00e, 0x08c, 0x01c, 0x09a, 0x02a, 0x0a8, 0x038,
					  0x0b6, 0x046, 0x0c4, 0x054, 0x0d2, 0x062, 0x0e0, 0x070 };
	static const unsigned bit[16] = { 0x0100, 0x0001, 0x0200, 0x0002, 0x0400, 0x0004, 0x0800, 0x0008,
					  0x1000, 0x0010, 0x2000, 0x0020, 0x4000, 0x0040, 0x8000, 0x0080 };

	for (int p = 0; p < 16; p++) {
		CHECK(x15_serial_port_offset(p) == off[p]);
		CHECK(x15_serial_port_bit(p) == bit[p]);
	}
}

static void test_baud(void)
{
	static const struct { unsigned baud, idx, k; } t[] = {
		{ 300, 9, 150 }, { 600, 10, 150 }, { 1200, 0, 150 }, { 2400, 1, 150 }, { 4800, 2, 150 },
		{ 9600, 3, 150 }, { 19200, 4, 150 }, { 38400, 5, 150 }, { 57600, 6, 64 },
		{ 115200, 7, 10 }, { 230400, 8, 5 },
	};
	unsigned idx = 99, k = 99;

	for (unsigned i = 0; i < sizeof(t) / sizeof(*t); i++) {
		CHECK(x15_serial_baud(t[i].baud, &idx, &k) == 0);
		CHECK(idx == t[i].idx && k == t[i].k);
	}
	idx = k = 77;
	CHECK(x15_serial_baud(0, &idx, &k) == -EINVAL);
	CHECK(x15_serial_baud(14400, &idx, &k) == -EINVAL);
	CHECK(x15_serial_baud(460800, &idx, &k) == -EINVAL);
	CHECK(idx == 77 && k == 77);
}

static void test_words(void)
{
	CHECK(x15_serial_line_control(8, 0, 0, 0, 0, 0) == 0x07);
	CHECK(x15_serial_line_control(7, 2, 0, 0, 0, 0) == 0x02);
	CHECK(x15_serial_line_control(8, 1, 0, 0, 0, 0) == 0x01);
	CHECK(x15_serial_line_control(7, 1, 0, 0, 0, 0) == 0x00);
	CHECK(x15_serial_line_control(8, 2, 0, 0, 0, 0) == 0x03);
	CHECK(x15_serial_line_control(8, 0, 1, 0, 0, 0) == 0x0f);
	CHECK(x15_serial_line_control(8, 0, 0, 1, 0, 0) == 0x17);
	CHECK(x15_serial_line_control(8, 0, 0, 0, 1, 0) == 0x47);
	CHECK(x15_serial_line_control(8, 0, 0, 0, 0, 1) == 0x87);
	CHECK(x15_serial_line_control(8, 0, 0, 1, 1, 1) == 0xd7);

	CHECK(x15_serial_modem_out(1, 1) == 0x0c);
	CHECK(x15_serial_modem_out(0, 1) == 0x0d);
	CHECK(x15_serial_modem_out(1, 0) == 0x0e);
	CHECK(x15_serial_modem_out(0, 0) == 0x0f);

	CHECK(x15_serial_modem_in(0xc000) == (X15_SERIAL_CTS | X15_SERIAL_DSR));
	CHECK(x15_serial_modem_in(0xc004) == X15_SERIAL_DSR);
	CHECK(x15_serial_modem_in(0xc008) == X15_SERIAL_CTS);
	CHECK(x15_serial_modem_in(0xc00c) == 0);
	CHECK(x15_serial_modem_in(0xc04f) == 0);	/* other bits do not matter */
}

static void test_setup(void)
{
	fresh();
	open_port(0, 0x07);
	CHECK(m.port[0].resets == 1 && m.port[0].configured && m.port[0].baud == 3);
	CHECK(m.port[0].baud_const == 150 && m.port[0].line == 0x07);
	CHECK(m.port[0].modem_out == 0x0c && m.port[0].enable == X15_EN_RX);
	CHECK(s.enable[0] == X15_EN_RX);
	CHECK(m.port[1].configured == 0 && m.port[1].enable == 0);

	/* a change of speed and format alone: no reset command, modem outputs untouched */
	x15_serial_port_config(&s, 0, 7, 10, 0x02);
	CHECK(m.port[0].resets == 1 && m.port[0].baud == 7 && m.port[0].baud_const == 10);
	CHECK(m.port[0].line == 0x02 && m.port[0].modem_out == 0x0c);

	x15_serial_port_enable(&s, 0, X15_EN_TX, 0);
	CHECK(m.port[0].enable == (X15_EN_RX | X15_EN_TX));
	x15_serial_port_enable(&s, 0, 0, X15_EN_RX | X15_EN_TX);
	CHECK(m.port[0].enable == 0 && s.enable[0] == 0);

	x15_serial_board_mask(&s, 1);
	CHECK(m.mask == 0xffff);
	x15_serial_board_mask(&s, 0);
	CHECK(m.mask == 0);
	CHECK(m.wild == 0);
}

/* n bytes are waiting on a port: exactly those arrive, in order, and nothing twice. */
static void receive_n(int port, unsigned n)
{
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(port, 0x07);
	for (unsigned i = 0; i < n; i++)
		uart_model_receive(&m, port, (unsigned char)(i * 7 + 3));
	CHECK(x15_serial_service(&s, 1u << port) == 0);
	CHECK(sd.ngot[port] == n);
	for (unsigned i = 0; i < n && i < sizeof(sd.got[port]); i++)
		CHECK(sd.got[port][i] == (unsigned char)(i * 7 + 3));
	CHECK(m.port[port].rx_len == 0 && m.gate == 0);
	CHECK(m.gate_errors == 0 && m.empty_reads == 0 && m.wild == 0);
	/* and a second look finds nothing more */
	CHECK(x15_serial_service(&s, 1u << port) == 0);
	CHECK(sd.ngot[port] == n);
}

static void test_receive(void)
{
	receive_n(0, 1);
	receive_n(0, 3);
	receive_n(15, 255);
	receive_n(1, 256);	/* the count register reads 0 */
	receive_n(8, 0);

	/* more than the FPGA holds: the first 256 arrive, the model counts the rest as dropped */
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(4, 0x07);
	for (unsigned i = 0; i < 300; i++)
		uart_model_receive(&m, 4, (unsigned char)i);
	CHECK(x15_serial_service(&s, 1u << 4) == 0);
	CHECK(sd.ngot[4] == 256 && m.port[4].rx_dropped == 44);
	CHECK(sd.got[4][0] == 0 && sd.got[4][255] == 255);
}

/*
 * The count register is read while the FPGA may be changing it. On the unit, at 230400,
 * a read now and then gave too many (or 0, which would mean a full buffer), and the bytes
 * read beyond what was there came out as repeats. A count is believed only when two reads
 * in a row agree.
 */
static void glitch_case(unsigned truth, unsigned g0, unsigned g1, unsigned nglitch)
{
	unsigned rounds = 0;

	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(6, 0x07);
	for (unsigned i = 0; i < truth; i++)
		uart_model_receive(&m, 6, (unsigned char)(i + 1));
	m.port[6].count_glitch[0] = g0;
	m.port[6].count_glitch[1] = g1;
	m.port[6].count_glitches = nglitch;
	while (sd.ngot[6] < truth && rounds++ < 10)
		CHECK(x15_serial_service(&s, 1u << 6) == 0);
	CHECK(sd.ngot[6] == truth);
	for (unsigned i = 0; i < truth && i < sizeof(sd.got[6]); i++)
		CHECK(sd.got[6][i] == (unsigned char)(i + 1));
	CHECK(m.empty_reads == 0 && m.gate_errors == 0 && m.port[6].rx_len == 0);
}

static void test_count_glitch(void)
{
	glitch_case(3, 9, 0, 1);	/* one read too high */
	glitch_case(5, 0, 0, 1);	/* one read of 0: not a full buffer */
	glitch_case(9, 3, 0, 1);	/* one read too low: nothing lost, at worst served in two goes */
	glitch_case(7, 200, 131, 2);	/* two bad reads in a row, different */
	glitch_case(256, 17, 0, 1);	/* really full, with one bad read */
	glitch_case(256, 0, 0, 0);	/* really full: 0 twice */
	glitch_case(1, 0, 0, 2);	/* 0 twice by mischance with one byte waiting */
	glitch_case(40, 9, 77, 4);	/* four bad reads in a row: no two agree (count_glitch[2..3] are 0, 0... */

	/* A really full buffer is emptied in one service, not a byte a time: a busy port
	 * that has fallen behind must catch up at once or it stays full and keeps losing. */
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(6, 0x07);
	for (unsigned i = 0; i < 256; i++)
		uart_model_receive(&m, 6, (unsigned char)i);
	sd.direct = 1;
	x15_serial_service_port(&s, 6);
	CHECK(sd.ngot[6] == 256 && m.port[6].rx_len == 0 && m.empty_reads == 0);

	/* No two reads agree: nothing is taken on trust. One byte at most this time (the
	 * receive event says there is one), the rest on later looks, and never a read of
	 * an empty buffer. */
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(6, 0x07);
	for (unsigned i = 0; i < 3; i++)
		uart_model_receive(&m, 6, (unsigned char)(i + 1));
	m.port[6].count_glitch[0] = 200; m.port[6].count_glitch[1] = 100;
	m.port[6].count_glitch[2] = 50; m.port[6].count_glitch[3] = 25;
	m.port[6].count_glitches = 4;
	sd.direct = 1;
	x15_serial_service_port(&s, 6);
	CHECK(m.empty_reads == 0);
	x15_serial_service_port(&s, 6);
	x15_serial_service_port(&s, 6);
	CHECK(sd.ngot[6] == 3 && m.empty_reads == 0 && m.gate_errors == 0);
}

/* What a device sent while nobody had its port open is thrown away at the open: the
 * opener sees the device from now on, not up to 256 bytes of its past. */
static void test_flush_at_open(void)
{
	fresh();
	for (unsigned i = 0; i < 300; i++)
		uart_model_receive(&m, 9, (unsigned char)i);	/* 256 are kept, the buffer is full */
	x15_serial_port_flush(&s, 9);
	CHECK(m.port[9].rx_len == 0 && sd.ngot[9] == 0);
	CHECK(m.gate == 0 && m.gate_errors == 0 && m.empty_reads == 0);
	/* an empty buffer: nothing happens, and it ends */
	x15_serial_port_flush(&s, 9);
	CHECK(m.empty_reads == 0 && m.gate_errors == 0);
	/* with misreads of the count it still ends with the buffer empty and no empty read */
	for (unsigned i = 0; i < 20; i++)
		uart_model_receive(&m, 9, (unsigned char)i);
	m.port[9].count_glitch[0] = 255; m.port[9].count_glitch[1] = 0;
	m.port[9].count_glitches = 2;
	x15_serial_port_flush(&s, 9);
	CHECK(m.port[9].rx_len == 0 && m.empty_reads == 0);
	/* a port whose receive event never goes away does not hold the open for ever */
	open_port(9, 0x07);
	m.port[9].rx_stuck = 1;
	unsigned long before = m.reads;
	x15_serial_port_flush(&s, 9);
	CHECK(m.reads - before < 5000);
}

static void test_two_ports(void)
{
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(0, 0x07);
	open_port(1, 0x07);
	open_port(9, 0x07);
	for (unsigned i = 0; i < 40; i++) {
		uart_model_receive(&m, 0, (unsigned char)(0x10 + i));
		uart_model_receive(&m, 9, (unsigned char)(0x80 + i));
	}
	CHECK(x15_serial_service(&s, 1u << 0 | 1u << 1 | 1u << 9) == 0);
	CHECK(s.named == 2);		/* how many ports the summary named: the interrupt was ours */
	CHECK(x15_serial_service(&s, 1u << 0 | 1u << 1 | 1u << 9) == 0);
	CHECK(s.named == 0);		/* nothing pending: not ours */
	CHECK(sd.ngot[0] == 40 && sd.ngot[9] == 40 && sd.ngot[1] == 0);
	for (unsigned i = 0; i < 40; i++) {
		CHECK(sd.got[0][i] == 0x10 + i);
		CHECK(sd.got[9][i] == 0x80 + i);
	}
	CHECK(m.gate_errors == 0 && m.empty_reads == 0);
	/* a port the summary did not name is not touched at all */
	CHECK(sd.modem_calls[1] == 0);
	CHECK(sd.modem_calls[0] > 0 && sd.lines[0] == 0);	/* no plug: CTS and DSR off */
}

/* A port that is not open but has events: it is shut out, and nothing is read from it. */
static void test_closed_port(void)
{
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(3, 0x07);
	uart_model_receive(&m, 3, 0x55);
	CHECK(x15_serial_service(&s, 0) == 0);
	CHECK(sd.ngot[3] == 0 && m.port[3].enable == 0 && s.enable[3] == 0);
	CHECK(m.port[3].rx_len == 1 && m.gate_errors == 0);
	CHECK(uart_model_rd(&m, 4) % 256 == 0 && uart_model_rd(&m, 6) % 256 == 0);
}

/* n bytes to send through a plug: all arrive back whole and in order. */
static void transmit_n(unsigned n)
{
	unsigned rounds = 0;

	fresh();
	m.port[2].wiring = UM_PLUG;
	x15_serial_board_mask(&s, 1);
	open_port(2, 0x07);
	for (unsigned i = 0; i < n; i++)
		sd.out[2][i] = (unsigned char)(i * 13 + 1);
	sd.nout[2] = n;
	x15_serial_port_enable(&s, 2, X15_EN_TX, 0);	/* what start_tx does */
	while ((sd.ngot[2] < n || m.port[2].tx_len) && rounds++ < 10000) {
		CHECK(x15_serial_service(&s, 1u << 2) == 0);
		uart_model_step(&m, 7);
	}
	CHECK(x15_serial_service(&s, 1u << 2) == 0);
	CHECK(sd.ngot[2] == n && sd.pos[2] == n);
	for (unsigned i = 0; i < n; i++)
		CHECK(sd.got[2][i] == (unsigned char)(i * 13 + 1));
	CHECK(m.port[2].tx_dropped == 0 && m.port[2].rx_dropped == 0);
	CHECK(m.gate_errors == 0 && m.empty_reads == 0 && m.wild == 0);
	/* with nothing left to send the transmit event is switched off again */
	CHECK(!(m.port[2].enable & X15_EN_TX) && (m.port[2].enable & X15_EN_RX));
	CHECK(sd.lines[2] == (X15_SERIAL_CTS | X15_SERIAL_DSR));	/* the plug: RTS and DTR are on */
}

static void test_transmit(void)
{
	transmit_n(1);
	transmit_n(128);
	transmit_n(129);
	transmit_n(300);
	transmit_n(2000);

	/* one service never writes more than the burst, and not when the buffer is not low */
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(5, 0x07);
	sd.nout[5] = 1000;
	sd.direct = 1;
	x15_serial_port_enable(&s, 5, X15_EN_TX, 0);
	x15_serial_service_port(&s, 5);
	CHECK(m.port[5].tx_len == X15_TX_BURST && sd.pos[5] == X15_TX_BURST);
	x15_serial_service_port(&s, 5);
	CHECK(m.port[5].tx_len == X15_TX_BURST);	/* above the low-water mark: left alone */
	CHECK(m.port[5].enable & X15_EN_TX);		/* more to send: still wanted */

	/* without the transmit event enabled nothing is sent (the tty has not asked) */
	fresh();
	open_port(6, 0x07);
	sd.nout[6] = 5;
	sd.direct = 1;
	x15_serial_service_port(&s, 6);
	CHECK(m.port[6].tx_len == 0 && sd.pos[6] == 0);
}

/* Internal loopback, 7 data bits, and the FPGA's own flow control, through the model. */
static void test_modes(void)
{
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(7, x15_serial_line_control(7, 2, 0, 0, 1, 0));
	sd.out[7][0] = 0xff; sd.out[7][1] = 0x41; sd.nout[7] = 2;
	x15_serial_port_enable(&s, 7, X15_EN_TX, 0);
	x15_serial_service(&s, 1u << 7);
	uart_model_step(&m, 10);
	x15_serial_service(&s, 1u << 7);
	CHECK(sd.ngot[7] == 2 && sd.got[7][0] == 0x7f && sd.got[7][1] == 0x41);
	CHECK(sd.lines[7] == (X15_SERIAL_CTS | X15_SERIAL_DSR));

	/* CTS flow control with RTS off on a plug: held until RTS comes on */
	fresh();
	m.port[0].wiring = UM_PLUG;
	x15_serial_board_mask(&s, 1);
	open_port(0, x15_serial_line_control(8, 0, 0, 1, 0, 0));
	uart_model_wr(&m, x15_serial_port_offset(0) + X15_PORT_MODEM, x15_serial_modem_out(0, 1));
	sd.nout[0] = 5;
	x15_serial_port_enable(&s, 0, X15_EN_TX, 0);
	x15_serial_service(&s, 1);
	uart_model_step(&m, 10);
	x15_serial_service(&s, 1);
	CHECK(sd.ngot[0] == 0 && m.port[0].tx_len == 5);
	CHECK(sd.lines[0] == X15_SERIAL_DSR);
	uart_model_wr(&m, x15_serial_port_offset(0) + X15_PORT_MODEM, x15_serial_modem_out(1, 1));
	uart_model_step(&m, 10);
	x15_serial_service(&s, 1);
	CHECK(sd.ngot[0] == 5);
}

/* A summary bit that never goes away: the port is shut out after a while and reported once. */
static void test_stuck(void)
{
	int rc = 0, calls = 0;

	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(0, 0x07);
	open_port(10, 0x07);
	m.stuck = x15_serial_port_bit(10);
	while (!rc && calls++ < 1000)
		rc = x15_serial_service(&s, 1u << 0 | 1u << 10);
	CHECK(rc == -EIO);
	CHECK(calls <= X15_IDLE_LIMIT + 2);
	CHECK(s.stuck == 1u << 10);
	CHECK(m.port[10].enable == 0);
	/* the other port still works, and the stuck one is not reported again */
	uart_model_receive(&m, 0, 0x42);
	CHECK(x15_serial_service(&s, 1u << 0 | 1u << 10) == 0);
	CHECK(sd.ngot[0] == 1 && sd.got[0][0] == 0x42);
	/* every call returns: none of them loops for ever on the stuck bit */
	CHECK(m.reads < 100000);

	/* a busy port is not mistaken for a stuck one: work resets the count */
	fresh();
	x15_serial_board_mask(&s, 1);
	open_port(0, 0x07);
	for (int i = 0; i < 1000; i++) {
		uart_model_receive(&m, 0, (unsigned char)i);
		CHECK(x15_serial_service(&s, 1) == 0);
	}
	CHECK(sd.ngot[0] == 1000 && s.stuck == 0);
}

/* The timer's path: every open port is served whatever the summary says, each under its lock. */
static void test_poll(void)
{
	fresh();
	m.port[1].wiring = UM_PLUG;
	open_port(1, 0x07);
	open_port(2, 0x07);
	open_port(3, 0x07);
	uart_model_receive(&m, 1, 0x61);
	uart_model_receive(&m, 3, 0x63);	/* port 3 is not in the mask below */
	x15_serial_poll(&s, 1u << 1 | 1u << 2);	/* the board mask is off: the summary reads 0 */
	CHECK(sd.ngot[1] == 1 && sd.got[1][0] == 0x61);
	CHECK(sd.modem_calls[1] == 1 && sd.modem_calls[2] == 1 && sd.modem_calls[3] == 0);
	CHECK(sd.lines[1] == (X15_SERIAL_CTS | X15_SERIAL_DSR) && sd.lines[2] == 0);
	CHECK(sd.lock_calls[1] == 1 && sd.lock_calls[2] == 1 && sd.lock_calls[3] == 0);
	CHECK(sd.ngot[3] == 0 && m.gate_errors == 0);
	for (int p = 0; p < X15_SERIAL_PORTS; p++)
		CHECK(sd.locked[p] == 0);
}

int main(void)
{
	test_poll();
	test_table();
	test_baud();
	test_words();
	test_setup();
	test_receive();
	test_count_glitch();
	test_flush_at_open();
	test_two_ports();
	test_closed_port();
	test_transmit();
	test_modes();
	test_stuck();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
