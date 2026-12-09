// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the 16 serial ports of the I/O board,
 * /dev/ttyM0 to /dev/ttyM15 (device ports 1 to 16 on the panel).
 *
 * The UARTs are inside an FPGA and are Lantronix's own design, not 16550s.
 * What is known of their registers, and how, is in x15-serial-core.h; all the
 * register work is in x15-serial-core.c, which is tested on the build host.
 * This file is the tty side: serial_core's operations, the interrupt, and a
 * timer.
 *
 * The device (x15-serial) exists only while the FPGA holds its design: the
 * x15-jtag driver creates it when told the design is in (fpga_online) and
 * removes it before the FPGA is touched again. Removing it hangs up every
 * open port.
 *
 * Locks: the board lock covers the interrupt summary, the receive gate and
 * which ports are open; each port's own lock (uart_port.lock) covers that
 * port's registers and its enable shadow. Order: board, then port.
 * serial_core calls start_tx and friends with the port lock held; they touch
 * only that port.
 *
 * Limits of the hardware as far as it is known: no parity, framing or overrun
 * errors are reported, and bytes that arrive while a port's 256-byte buffer
 * is full are dropped without a sign. Carrier is taken from DSR.
 *
 * x15_serial.poll=1 on the command line serves the ports from the timer alone,
 * without the interrupt. The driver does the same by itself, and says so, if
 * the interrupt line turns out not to be trustworthy.
 */
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irq.h>
#include <linux/kfifo.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/serial.h>
#include <linux/serial_core.h>
#include <linux/spinlock.h>
#include <linux/timer.h>
#include <linux/tty.h>
#include <linux/tty_flip.h>

#include "x15.h"
#include "x15-jtag-core.h"
#include "x15-serial-core.h"

#define X15_SERIAL_LINES	(X15_SERIAL_PORTS * X15_FPGA_MAX_BOARDS)	/* ttyM0 to ttyM47 */

#define PORT_X15		200			/* not a type any other driver uses */
#define X15_UARTCLK		(230400 * 16)		/* for serial_core's arithmetic only */
#define X15_TIMER_IDLE		(HZ / 10)		/* modem lines of open ports */
#define X15_TIMER_POLLED	1			/* everything, when there is no interrupt */

static bool poll;
module_param(poll, bool, 0444);
MODULE_PARM_DESC(poll, "serve the ports from a timer, without the interrupt");

struct x15_board;

struct x15_port {
	struct uart_port port;
	struct x15_board *board;
	unsigned int index;		/* the port on its board, 0 to 15 (port.line is the ttyM number) */
	unsigned int line;		/* the line-control word last written, without break */
	unsigned int lines;		/* modem inputs as last reported */
	bool lines_known;
	bool loopback;
	bool cread;			/* the tty wants what is received */
	bool rx_pushed, tx_taken;	/* what the service in progress has done */
	unsigned long irqflags;		/* of the port lock, while the core holds it */
};

struct x15_board {
	struct device *dev;
	void __iomem *base;
	spinlock_t lock;
	unsigned int open_mask;
	int irq;			/* 0: none, the timer does it all */
	bool polled;			/* the interrupt was given up: the timer does it all */
	unsigned int unclaimed;		/* interrupts in a row that found nothing to do */
	struct timer_list timer;
	struct x15_serial core;
	unsigned int nports;		/* of this board: 16, or 8 on the SLC8's */
	struct x15_port ports[X15_SERIAL_PORTS];
};

static struct x15_port *to_x15(struct uart_port *port)
{
	return container_of(port, struct x15_port, port);
}

/* --- the core's view of the window ------------------------------------- */

static unsigned int x15_rd(void *ctx, unsigned int off)
{
	struct x15_board *b = ctx;

	return readw(b->base + off);
}

static void x15_wr(void *ctx, unsigned int off, unsigned int val)
{
	struct x15_board *b = ctx;

	writew(val, b->base + off);
}

/* --- the core's view of the tty side ----------------------------------- */

static void x15_sink_lock(void *ctx, int line)
{
	struct x15_board *b = ctx;
	struct x15_port *p = &b->ports[line];

	uart_port_lock_irqsave(&p->port, &p->irqflags);
	p->rx_pushed = p->tx_taken = false;
}

static void x15_sink_unlock(void *ctx, int line)
{
	struct x15_board *b = ctx;
	struct x15_port *p = &b->ports[line];
	bool pushed = p->rx_pushed;

	if (p->tx_taken && kfifo_len(&p->port.state->port.xmit_fifo) < WAKEUP_CHARS)
		uart_write_wakeup(&p->port);
	uart_port_unlock_irqrestore(&p->port, p->irqflags);
	if (pushed)
		tty_flip_buffer_push(&p->port.state->port);
}

static void x15_sink_rx(void *ctx, int line, unsigned char byte)
{
	struct x15_board *b = ctx;
	struct x15_port *p = &b->ports[line];

	if (!p->cread)
		return;			/* taken out of the FPGA all the same, so nothing piles up */
	p->port.icount.rx++;
	if (tty_insert_flip_char(&p->port.state->port, byte, TTY_NORMAL) == 0)
		p->port.icount.buf_overrun++;
	p->rx_pushed = true;
}

static int x15_sink_tx_next(void *ctx, int line)
{
	struct x15_board *b = ctx;
	struct uart_port *port = &b->ports[line].port;
	unsigned char ch;

	if (port->x_char) {
		ch = port->x_char;
		port->x_char = 0;
		port->icount.tx++;
		return ch;
	}
	if (uart_tx_stopped(port) || !uart_fifo_get(port, &ch))
		return -1;
	b->ports[line].tx_taken = true;
	return ch;
}

static void x15_sink_modem(void *ctx, int line, unsigned int lines)
{
	struct x15_board *b = ctx;
	struct x15_port *p = &b->ports[line];
	unsigned int changed = p->lines_known ? p->lines ^ lines : 0;

	p->lines = lines;
	p->lines_known = true;
	if (!changed)
		return;
	if (changed & X15_SERIAL_CTS)
		uart_handle_cts_change(&p->port, lines & X15_SERIAL_CTS);
	if (changed & X15_SERIAL_DSR) {
		p->port.icount.dsr++;
		uart_handle_dcd_change(&p->port, lines & X15_SERIAL_DSR);	/* carrier is DSR here */
	}
	wake_up_interruptible(&p->port.state->port.delta_msr_wait);
}

static const struct x15_serial_sink x15_sink = {
	.rx		= x15_sink_rx,
	.tx_next	= x15_sink_tx_next,
	.modem		= x15_sink_modem,
	.lock		= x15_sink_lock,
	.unlock		= x15_sink_unlock,
};

/* --- interrupt and timer ------------------------------------------------ */

/*
 * Give the interrupt up and serve the ports from the timer from now on. Called
 * with the board lock held when the line cannot be trusted: a port keeps asking
 * with nothing to do, or the line is asserted and no port owns up. Left alone,
 * a level interrupt in that state fires without end until the kernel itself
 * switches the line off and says "nobody cared".
 */
static void x15_serial_give_up_irq(struct x15_board *b)
{
	if (b->polled)
		return;
	b->polled = true;
	disable_irq_nosync(b->irq);
	mod_timer(&b->timer, jiffies + X15_TIMER_POLLED);
}

static irqreturn_t x15_serial_irq(int irq, void *dev_id)
{
	struct x15_board *b = dev_id;
	unsigned long flags;
	unsigned int stuck = 0;
	bool silent = false;
	int err;

	spin_lock_irqsave(&b->lock, flags);
	err = x15_serial_service(&b->core, b->open_mask);
	if (err) {
		stuck = b->core.stuck;
		x15_serial_give_up_irq(b);
	} else if (b->core.named) {
		b->unclaimed = 0;
	} else if (++b->unclaimed >= 1000) {
		silent = true;
		x15_serial_give_up_irq(b);
	}
	spin_unlock_irqrestore(&b->lock, flags);
	if (stuck)
		dev_err(b->dev, "ports %#x kept asking for service with nothing to do; serving all ports from a timer from now on\n", stuck);
	if (silent)
		dev_err(b->dev, "the interrupt fired 1000 times with no port asking; serving all ports from a timer from now on\n");
	return IRQ_HANDLED;
}

static void x15_serial_timer(struct timer_list *t)
{
	struct x15_board *b = timer_container_of(b, t, timer);
	unsigned long flags;

	spin_lock_irqsave(&b->lock, flags);
	x15_serial_poll(&b->core, b->open_mask);
	spin_unlock_irqrestore(&b->lock, flags);
	mod_timer(&b->timer, jiffies + (b->irq && !b->polled ? X15_TIMER_IDLE : X15_TIMER_POLLED));
}

/* --- serial_core's operations ------------------------------------------- */

static unsigned int x15_tx_empty(struct uart_port *port)
{
	return readw(port->membase + X15_PORT_STATUS) & X15_ST_TX_IDLE ? TIOCSER_TEMT : 0;
}

static void x15_set_mctrl(struct uart_port *port, unsigned int mctrl)
{
	struct x15_port *p = to_x15(port);
	bool loopback = mctrl & TIOCM_LOOP;

	writew(x15_serial_modem_out(mctrl & TIOCM_RTS, mctrl & TIOCM_DTR),
	       port->membase + X15_PORT_MODEM);
	if (loopback != p->loopback) {
		p->loopback = loopback;
		p->line = (p->line & ~X15_LINE_LOOPBACK) | (loopback ? X15_LINE_LOOPBACK : 0);
		writew(p->line, port->membase + X15_PORT_LINE);
	}
}

static unsigned int x15_get_mctrl(struct uart_port *port)
{
	unsigned int lines = x15_serial_modem_in(readw(port->membase + X15_PORT_MODEM));

	return (lines & X15_SERIAL_CTS ? TIOCM_CTS : 0) |
	       (lines & X15_SERIAL_DSR ? TIOCM_DSR | TIOCM_CAR : 0);
}

static void x15_stop_tx(struct uart_port *port)
{
	x15_serial_port_enable(&to_x15(port)->board->core, to_x15(port)->index, 0, X15_EN_TX);
}

/* The transmit event then brings the interrupt (or the timer finds the port), which sends. */
static void x15_start_tx(struct uart_port *port)
{
	x15_serial_port_enable(&to_x15(port)->board->core, to_x15(port)->index, X15_EN_TX, 0);
}

static void x15_stop_rx(struct uart_port *port)
{
	x15_serial_port_enable(&to_x15(port)->board->core, to_x15(port)->index, 0, X15_EN_RX);
}

static void x15_break_ctl(struct uart_port *port, int on)
{
	struct x15_port *p = to_x15(port);
	unsigned long flags;

	uart_port_lock_irqsave(port, &flags);
	writew(p->line | (on ? X15_LINE_BREAK : 0), port->membase + X15_PORT_LINE);
	uart_port_unlock_irqrestore(port, flags);
}

static int x15_startup(struct uart_port *port)
{
	struct x15_port *p = to_x15(port);
	struct x15_board *b = p->board;
	unsigned long bflags, flags;
	unsigned int index, constant;

	x15_serial_baud(9600, &index, &constant);	/* set_termios follows with the real ones */
	spin_lock_irqsave(&b->lock, bflags);
	uart_port_lock_irqsave(port, &flags);
	p->lines_known = false;
	p->loopback = false;
	p->cread = true;
	p->line = x15_serial_line_control(8, 0, 0, 0, 0, 0);
	x15_serial_port_enable(&b->core, to_x15(port)->index, 0, 0xff);
	x15_serial_port_setup(&b->core, to_x15(port)->index, index, constant, p->line,
			      x15_serial_modem_out(0, 0));
	/* What the device sent while nobody had the port open is not the opener's. */
	x15_serial_port_flush(&b->core, to_x15(port)->index);
	/* A port that was shut out for asking with nothing to do gets another chance. */
	b->core.stuck &= ~(1u << to_x15(port)->index);
	b->core.idle[to_x15(port)->index] = 0;
	x15_serial_port_enable(&b->core, to_x15(port)->index, X15_EN_RX, 0);
	b->open_mask |= 1u << to_x15(port)->index;
	uart_port_unlock_irqrestore(port, flags);
	spin_unlock_irqrestore(&b->lock, bflags);
	return 0;
}

static void x15_shutdown(struct uart_port *port)
{
	struct x15_port *p = to_x15(port);
	struct x15_board *b = p->board;
	unsigned long bflags, flags;

	spin_lock_irqsave(&b->lock, bflags);
	uart_port_lock_irqsave(port, &flags);
	b->open_mask &= ~(1u << to_x15(port)->index);
	x15_serial_port_enable(&b->core, to_x15(port)->index, 0, 0xff);
	p->line &= ~X15_LINE_LOOPBACK;
	p->loopback = false;
	/* serial_core keeps the modem bits across a close; a loopback left on by one
	 * program must not come back for the next one to open the port. */
	port->mctrl &= ~TIOCM_LOOP;
	writew(p->line, port->membase + X15_PORT_LINE);		/* and no break left on */
	uart_port_unlock_irqrestore(port, flags);
	spin_unlock_irqrestore(&b->lock, bflags);
}

static void x15_set_termios(struct uart_port *port, struct ktermios *new,
			    const struct ktermios *old)
{
	struct x15_port *p = to_x15(port);
	unsigned int baud, index, constant;
	unsigned long flags;
	int bits, parity;
	bool hangup;

	/* The FPGA has 7 and 8 data bits, no stick parity, and a fixed list of speeds. */
	if ((new->c_cflag & CSIZE) != CS7)
		new->c_cflag = (new->c_cflag & ~CSIZE) | CS8;
	new->c_cflag &= ~CMSPAR;
	bits = (new->c_cflag & CSIZE) == CS7 ? 7 : 8;
	parity = !(new->c_cflag & PARENB) ? 0 : new->c_cflag & PARODD ? 1 : 2;

	/*
	 * Speed 0 ("hang up") is serial_core's business: it drops DTR and RTS. The
	 * line keeps a real speed meanwhile and the request is left as it is.
	 */
	hangup = tty_termios_baud_rate(new) == 0;
	baud = uart_get_baud_rate(port, new, old, 300, 230400);
	if (x15_serial_baud(baud, &index, &constant)) {
		baud = old ? tty_termios_baud_rate(old) : 9600;
		if (x15_serial_baud(baud, &index, &constant)) {
			baud = 9600;
			x15_serial_baud(baud, &index, &constant);
		}
	}
	if (!hangup)
		tty_termios_encode_baud_rate(new, baud, baud);

	uart_port_lock_irqsave(port, &flags);
	p->line = x15_serial_line_control(bits, parity, new->c_cflag & CSTOPB,
					  new->c_cflag & CRTSCTS, p->loopback, 0);
	/* With CRTSCTS the FPGA itself holds transmission while CTS is off. */
	if (new->c_cflag & CRTSCTS)
		port->status |= UPSTAT_AUTOCTS;
	else
		port->status &= ~UPSTAT_AUTOCTS;
	p->cread = new->c_cflag & CREAD;
	uart_update_timeout(port, new->c_cflag, baud);
	x15_serial_port_config(&p->board->core, to_x15(port)->index, index, constant, p->line);
	uart_port_unlock_irqrestore(port, flags);
}

static const char *x15_type(struct uart_port *port)
{
	return port->type == PORT_X15 ? "X15 FPGA UART" : NULL;
}

static void x15_release_port(struct uart_port *port)
{
}

static int x15_request_port(struct uart_port *port)
{
	return 0;	/* the window was claimed whole when the device was bound */
}

static void x15_config_port(struct uart_port *port, int flags)
{
	if (flags & UART_CONFIG_TYPE)
		port->type = PORT_X15;
}

static int x15_verify_port(struct uart_port *port, struct serial_struct *ser)
{
	/* Nothing about these ports is the user's to change: not the type, the interrupt or the clock. */
	if (ser->type != PORT_UNKNOWN && ser->type != PORT_X15)
		return -EINVAL;
	if (ser->irq != port->irq || ser->baud_base != port->uartclk / 16)
		return -EINVAL;
	return 0;
}

static const struct uart_ops x15_uart_ops = {
	.tx_empty	= x15_tx_empty,
	.set_mctrl	= x15_set_mctrl,
	.get_mctrl	= x15_get_mctrl,
	.stop_tx	= x15_stop_tx,
	.start_tx	= x15_start_tx,
	.stop_rx	= x15_stop_rx,
	.break_ctl	= x15_break_ctl,
	.startup	= x15_startup,
	.shutdown	= x15_shutdown,
	.set_termios	= x15_set_termios,
	.type		= x15_type,
	.release_port	= x15_release_port,
	.request_port	= x15_request_port,
	.config_port	= x15_config_port,
	.verify_port	= x15_verify_port,
};

static struct uart_driver x15_uart_driver = {
	.owner		= THIS_MODULE,
	.driver_name	= "x15-serial",
	.dev_name	= "ttyM",
	.nr		= X15_SERIAL_LINES,
};

/* --- the device --------------------------------------------------------- */

static int x15_serial_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	const struct x15_serial_platform_data *pd = dev_get_platdata(dev);
	unsigned int first = pd ? pd->first_line : 0;
	unsigned int nports = pd ? pd->nports : X15_SERIAL_PORTS;
	struct resource *res;
	struct x15_board *b;
	int i, irq, err;

	if (!nports || nports > X15_SERIAL_PORTS || first + nports > X15_SERIAL_LINES)
		return -EINVAL;
	b = devm_kzalloc(dev, sizeof(*b), GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	b->nports = nports;
	/* The core looks at all sixteen of the design's ports; those a board does not offer
	 * are never added, so their locks are made here. */
	for (i = 0; i < X15_SERIAL_PORTS; i++)
		spin_lock_init(&b->ports[i].port.lock);
	b->dev = dev;
	spin_lock_init(&b->lock);
	b->base = devm_platform_get_and_ioremap_resource(pdev, 0, &res);
	if (IS_ERR(b->base))
		return PTR_ERR(b->base);
	irq = platform_get_irq(pdev, 0);
	if (irq < 0)
		return irq;

	b->core.io.ctx = b;
	b->core.io.rd = x15_rd;
	b->core.io.wr = x15_wr;
	b->core.sink = &x15_sink;
	b->core.sink_ctx = b;

	/* Quiet first: no port may raise anything until it is opened (all sixteen the design
	 * has, also on a board that offers fewer). */
	x15_serial_board_mask(&b->core, 0);
	for (i = 0; i < X15_SERIAL_PORTS; i++)
		x15_serial_port_enable(&b->core, i, 0, 0xff);

	for (i = 0; i < (int)nports; i++) {
		struct uart_port *port = &b->ports[i].port;

		b->ports[i].board = b;
		b->ports[i].index = i;
		port->dev = dev;
		port->line = first + i;
		port->type = PORT_X15;
		port->iotype = UPIO_MEM;
		port->mapbase = res->start + x15_serial_port_offset(i);
		port->membase = b->base + x15_serial_port_offset(i);
		port->irq = irq;
		port->uartclk = X15_UARTCLK;
		port->fifosize = X15_TX_BURST;
		port->ops = &x15_uart_ops;
		err = uart_add_one_port(&x15_uart_driver, port);
		if (err)
			goto remove_ports;
	}

	if (!poll) {
		irq_set_irq_type(irq, IRQ_TYPE_LEVEL_LOW);
		err = request_irq(irq, x15_serial_irq, 0, "x15-serial", b);
		if (err)
			dev_warn(dev, "no interrupt %d (%d): serving the ports from a timer\n", irq, err);
		else
			b->irq = irq;
	}
	if (!b->irq)
		dev_info(dev, "serving the ports from a timer\n");
	x15_serial_board_mask(&b->core, 1);
	timer_setup(&b->timer, x15_serial_timer, 0);
	mod_timer(&b->timer, jiffies + X15_TIMER_IDLE);
	platform_set_drvdata(pdev, b);
	dev_info(dev, "%u ports, ttyM%u to ttyM%u\n", nports, first, first + nports - 1);
	return 0;

remove_ports:
	while (i--)
		uart_remove_one_port(&x15_uart_driver, &b->ports[i].port);
	return err;
}

static void x15_serial_remove(struct platform_device *pdev)
{
	struct x15_board *b = platform_get_drvdata(pdev);
	unsigned long flags;
	int i;

	/* Nothing may ask for service any more; then the ports go, hanging up whoever has one open. */
	spin_lock_irqsave(&b->lock, flags);
	x15_serial_board_mask(&b->core, 0);
	spin_unlock_irqrestore(&b->lock, flags);
	if (b->irq)
		free_irq(b->irq, b);
	timer_shutdown_sync(&b->timer);
	for (i = 0; i < (int)b->nports; i++)
		uart_remove_one_port(&x15_uart_driver, &b->ports[i].port);
}

/* The system is going down or handing over to another kernel: no port may ask for service. */
static void x15_serial_shutdown(struct platform_device *pdev)
{
	struct x15_board *b = platform_get_drvdata(pdev);
	unsigned long flags;

	spin_lock_irqsave(&b->lock, flags);
	x15_serial_board_mask(&b->core, 0);
	spin_unlock_irqrestore(&b->lock, flags);
	if (b->irq && !b->polled)
		disable_irq(b->irq);
}

static struct platform_driver x15_serial_driver = {
	.probe	= x15_serial_probe,
	.remove	= x15_serial_remove,
	.shutdown = x15_serial_shutdown,
	.driver	= {
		.name = "x15-serial",
		.suppress_bind_attrs = true,	/* the x15-jtag driver creates and removes the device */
	},
};

static int __init x15_serial_init(void)
{
	int err = uart_register_driver(&x15_uart_driver);

	if (err)
		return err;
	err = platform_driver_register(&x15_serial_driver);
	if (err)
		uart_unregister_driver(&x15_uart_driver);
	return err;
}
device_initcall(x15_serial_init);

MODULE_DESCRIPTION("Lantronix X15 FPGA serial ports");
MODULE_LICENSE("GPL");
