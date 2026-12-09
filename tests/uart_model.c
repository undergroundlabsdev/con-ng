// SPDX-License-Identifier: GPL-2.0-only
/* See uart_model.h. */
#include <string.h>

#include "uart_model.h"

/* The stock driver's table (driver-findings.md, section 2), written out, not computed. */
static const unsigned um_offset[UM_PORTS] = {
	0x07e, 0x00e, 0x08c, 0x01c, 0x09a, 0x02a, 0x0a8, 0x038,
	0x0b6, 0x046, 0x0c4, 0x054, 0x0d2, 0x062, 0x0e0, 0x070,
};
static const unsigned um_bit[UM_PORTS] = {
	0x0100, 0x0001, 0x0200, 0x0002, 0x0400, 0x0004, 0x0800, 0x0008,
	0x1000, 0x0010, 0x2000, 0x0020, 0x4000, 0x0040, 0x8000, 0x0080,
};

void uart_model_init(struct uart_model *m)
{
	memset(m, 0, sizeof(*m));
	for (int i = 0; i < UM_PORTS; i++)
		m->port[i].modem_out = 0x03;	/* RTS and DTR off */
}

static int looped(const struct um_port *p)
{
	return p->wiring == UM_PLUG || (p->line & 0x40);
}

static unsigned summary(const struct uart_model *m)
{
	unsigned s = 0;

	for (int i = 0; i < UM_PORTS; i++) {
		const struct um_port *p = &m->port[i];

		if ((p->enable & 0x02 && p->rx_len) || (p->enable & 0x04 && p->tx_len <= UM_TX_LOW))
			s |= um_bit[i];
	}
	return (s & m->mask) | m->stuck;
}

static unsigned modem_in(const struct um_port *p)
{
	unsigned v = p->modem_out & 0x03;

	if (!looped(p) || !p->configured)
		return v | 0x0c;
	if (p->modem_out & 0x01)
		v |= 0x04;	/* RTS off: CTS off */
	if (p->modem_out & 0x02)
		v |= 0x08;	/* DTR off: DSR off */
	return v;
}

static void rx_push(struct um_port *p, unsigned char b)
{
	if (p->rx_len == UM_RX_DEPTH) {
		p->rx_dropped++;
		return;
	}
	p->rx[(p->rx_head + p->rx_len++) % UM_RX_DEPTH] = b;
}

static struct um_port *find(struct uart_model *m, unsigned off, unsigned *reg)
{
	for (int i = 0; i < UM_PORTS; i++)
		if (off >= um_offset[i] && off < um_offset[i] + 12 && !((off - um_offset[i]) & 1)) {
			*reg = off - um_offset[i];
			return &m->port[i];
		}
	return NULL;
}

unsigned int uart_model_rd(void *ctx, unsigned int off)
{
	struct uart_model *m = ctx;
	struct um_port *p;
	unsigned reg, v = 0;

	m->reads++;
	if (off == 0)
		v = 1;
	else if (off == 2)
		v = 15;
	else if (off == 4)
		v = summary(m) & 0xff;
	else if (off == 6)
		v = summary(m) >> 8;
	else if (off == 8)
		v = 0;
	else if ((p = find(m, off, &reg))) {
		switch (reg) {
		case 0:
			if (!m->gate)
				m->gate_errors++;
			if (!p->rx_len) {
				if (!p->rx_stuck)
					m->empty_reads++;
			} else {
				v = p->rx[p->rx_head];
				p->rx_head = (p->rx_head + 1) % UM_RX_DEPTH;
				p->rx_len--;
			}
			break;
		case 2:
			v = 0x01 | (p->rx_len || p->rx_stuck ? 0x02 : 0) | (p->tx_len <= UM_TX_LOW ? 0x04 : 0) |
			    (p->tx_len ? 0 : 0x20);
			break;
		case 6:
			if (p->count_glitches) {
				v = p->count_glitch[0];
				memmove(p->count_glitch, p->count_glitch + 1, sizeof(p->count_glitch) - sizeof(p->count_glitch[0]));
				p->count_glitches--;
			} else {
				v = p->rx_len & 0xff;	/* 256 reads as 0 */
			}
			break;
		case 8:
			v = modem_in(p);
			break;
		default:
			m->wild++;
		}
	} else {
		m->wild++;
	}
	return 0xc000 | (m->reads * 0x100 & 0x3f00) | (v & 0xff);	/* rubbish above the low byte */
}

void uart_model_wr(void *ctx, unsigned int off, unsigned int val)
{
	struct uart_model *m = ctx;
	struct um_port *p;
	unsigned reg;

	m->writes++;
	val &= 0xffff;
	if (off == 4)
		m->mask = (m->mask & 0xff00) | (val & 0xff);
	else if (off == 6)
		m->mask = (m->mask & 0x00ff) | (val & 0xff) << 8;
	else if (off == 8)
		m->gate = val & 1;
	else if ((p = find(m, off, &reg))) {
		switch (reg) {
		case 0:
			if (p->tx_len == UM_TX_DEPTH)
				p->tx_dropped++;
			else
				p->tx[(p->tx_head + p->tx_len++) % UM_TX_DEPTH] = (unsigned char)val;
			break;
		case 2:
			p->line = val;
			break;
		case 4:
			if (val == 0x40)
				p->resets++;
			else if (val & 0x80) {
				p->baud = val & 0x7f;
				p->configured = 1;
			} else
				m->wild++;
			break;
		case 6:
			p->enable = val & 0xff;
			break;
		case 8:
			p->modem_out = val & 0x0f;
			break;
		case 10:
			p->baud_const = val;
			break;
		}
	} else {
		m->wild++;
	}
}

void uart_model_step(struct uart_model *m, unsigned n)
{
	for (int i = 0; i < UM_PORTS; i++) {
		struct um_port *p = &m->port[i];

		for (unsigned k = 0; k < n && p->tx_len; k++) {
			unsigned char b;

			/* the FPGA's own flow control: hold while CTS is off */
			if ((p->line & 0x30) == 0x10 && (modem_in(p) & 0x04))
				break;
			b = p->tx[p->tx_head];
			p->tx_head = (p->tx_head + 1) % UM_TX_DEPTH;
			p->tx_len--;
			p->sent++;
			if (!(p->line & 0x01))
				b &= 0x7f;	/* 7 data bits */
			if (looped(p))
				rx_push(p, b);
		}
	}
}

void uart_model_receive(struct uart_model *m, int port, unsigned char byte)
{
	rx_push(&m->port[port], byte);
}
