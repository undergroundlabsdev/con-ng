// SPDX-License-Identifier: GPL-2.0-only
/*
 * The SL811HS driver (drivers/usb/host/sl811-hcd.c, included whole) on a chip made of software,
 * with a device plugged into it, by the parameter "device": 0 an FTDI FT232R that sends back what
 * it gets, 1 a USB stick (bulk-only, 8 MB), 2 a CDC-ACM device that does the same as 0 and has an
 * interrupt endpoint, 3 the stick with a hub as its second interface, as no proper device has it,
 * 4 and 5 a stick with eight configurations of 4 KB that refuses every command, so that usb-storage
 * resets it, and then sends 17 of the 18 bytes of its device descriptor; 5 sends, before that, 18
 * that are not one, with 255 as the last (the number of configurations).
 * qemu has no SL811HS. For tests/usb_serial/run.sh. It shows the driver's own logic (enumeration, reads that wait, unplug
 * at any moment); it says nothing of the real chip's timing, signals or errata.
 *
 * What the model takes from the data sheet and the driver: registers behind an address and a data
 * register that counts up; a transfer runs when it is armed, or at the next start of frame
 * (AFTERSOF), and only while start of frames are on; DONE_A, INSRMV and SOF interrupts, a level
 * that stays until acknowledged; no device: RD set.
 *
 * Pulled (plugged = 0, or after pull_after more packets to the bulk endpoints), by "order":
 * 0 the unplug interrupt comes first, while a transfer is under way; 1 the transfer fails three
 * times first, the unplug interrupt comes some frames later; 2 the third failure and the unplugging
 * are in one interrupt. Which the real chip does is not known.
 *
 * /sys/module/sl811_model/parameters: plugged (write 0 or 1); queued2 (pulls with two URBs or more
 * queued on the active endpoint); hold (1: the adapter takes no data,
 * as when its line is held by RTS/CTS); slow (1: it never answers the driver's own control
 * requests, each ends with the driver's time limit); notes (device 2: so many of the
 * notifications in notify() have been sent, up to notes_to); naks, frames, irqs, outs, repeats, halts, shorts (device 4 and 5: descriptors cut short) (counters).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/hrtimer.h>
#include <linux/platform_device.h>
#include <linux/io.h>
#include <linux/usb/ch9.h>
#include <linux/vmalloc.h>
#include <asm/unaligned.h>

static void model_writeb(u8 v, void __iomem *reg);
static u8 model_readb(void __iomem *reg);
#undef writeb
#undef readb
#define writeb(v, reg) model_writeb(v, reg)
#define readb(reg) model_readb(reg)
#undef module_platform_driver
#define module_platform_driver(d) /* registered below */
#include "sl811-hcd.c"

#define ADDR_REG 0x100
#define DATA_REG 0x104

static unsigned long naks, frames, irqs;
module_param(naks, ulong, 0444);
module_param(frames, ulong, 0444);
module_param(irqs, ulong, 0444);
static unsigned long outs, repeats, halts;
module_param(outs, ulong, 0444);
module_param(repeats, ulong, 0444);
module_param(halts, ulong, 0444);
static unsigned long shorts;
module_param(shorts, ulong, 0444);
static unsigned long queued2;
module_param(queued2, ulong, 0444);
static unsigned int device, order, pull_after;
module_param(device, uint, 0644);
module_param(order, uint, 0644);
module_param(pull_after, uint, 0644);
static unsigned int notes, notes_to;
module_param(notes, uint, 0644);
module_param(notes_to, uint, 0644);
static bool slow;
module_param(slow, bool, 0644);
static bool hold;
module_param(hold, bool, 0644);

static struct {
	u8 r[256];		/* as written */
	u8 stat, count;		/* PKTSTAT and XFERCNT as read */
	u8 irqstat, at;
	bool plugged, armed, configured;
	bool quiet;		/* pulled, and the chip has not said so yet */
	unsigned int misses, quiet_frames;
	struct hrtimer frame, packet;
	struct platform_device *dev;
	/* the adapter */
	u8 addr, new_addr;
	bool own;		/* the request is the driver's, not the USB core's */
	bool known;		/* configured once since it was plugged in */
	bool bad_sent;
	u8 ctl[4096];		/* the answer to a control request */
	unsigned int ctl_len, ctl_at;
	u8 fifo[4096];
	unsigned int head, tail;
	u8 toggle_out;
	/* the stick */
	enum {CBW, DATA_IN, DATA_OUT, CSW} phase;
	u8 *disk, small[64], csw[13];
	u8 *data;		/* the data phase: from or to here, */
	unsigned int len, pos;	/* so much of it, so far */
	unsigned int want;	/* what the host expects in all */
} c;
#define SECTORS 16384u

static const u8 device_desc[18] = {18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x03, 0x04, 0x01, 0x60, 0x00, 0x06, 1, 2, 3, 1};
static const u8 config_desc[32] = {9, 2, 32, 0, 1, 1, 0, 0x80, 45, 9, 4, 0, 0, 2, 0xff, 0xff, 0xff, 0,
				   7, 5, 0x81, 2, 64, 0, 0, 7, 5, 0x02, 2, 64, 0, 0};

static const u8 stick_device[18] = {18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x09, 0x12, 0x01, 0x00, 0x00, 0x01, 1, 2, 3, 1};
static const u8 stick_config[32] = {9, 2, 32, 0, 1, 1, 0, 0x80, 45, 9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0,
				    7, 5, 0x81, 2, 64, 0, 0, 7, 5, 0x02, 2, 64, 0, 0};
static const u8 acm_device[18] = {18, 1, 0x00, 0x02, 2, 0, 0, 64, 0x09, 0x12, 0x02, 0x00, 0x00, 0x01, 1, 2, 3, 1};
static const u8 acm_config[67] = {9, 2, 67, 0, 2, 1, 0, 0x80, 45, 9, 4, 0, 0, 1, 2, 2, 1, 0,
				  5, 0x24, 0, 0x10, 0x01, 5, 0x24, 1, 0, 1, 4, 0x24, 2, 2, 5, 0x24, 6, 0, 1,
				  7, 5, 0x83, 3, 64, 0, 10, 9, 4, 1, 0, 2, 10, 0, 0, 0,
				  7, 5, 0x81, 2, 64, 0, 0, 7, 5, 0x02, 2, 64, 0, 0};

static const u8 hub_config[48] = {9, 2, 48, 0, 2, 1, 0, 0x80, 45, 9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0,
				  7, 5, 0x81, 2, 64, 0, 0, 7, 5, 0x02, 2, 64, 0, 0,
				  9, 4, 1, 0, 1, 9, 0, 0, 0, 7, 5, 0x83, 3, 1, 0, 255};
static const u8 hub_desc[9] = {9, 0x29, 4, 0, 0, 50, 0, 0, 0xff};
#define IS_STICK (device == 1 || device >= 3)
#define REFUSES (device == 4 || device == 5)
#define CONFIGS 8

static void raise_irqs(void)
{
	struct usb_hcd *hcd = platform_get_drvdata(c.dev);
	int n = 0;
	while (hcd && (c.irqstat & c.r[SL11H_IRQ_ENABLE] & 0x7f)) {
		irqs++;
		if (usb_hcd_irq(0, hcd) == IRQ_NONE || ++n > 20)
			break;
	}
}

static void answer(const void *d, unsigned int n)
{
	memcpy(c.ctl, d, n);
	c.ctl_len = n;
}

static u8 setup(const struct usb_ctrlrequest *q)
{
	u8 s[64];
	c.ctl_len = c.ctl_at = 0;
	c.own = q->bRequestType & 0x60;
	switch (q->bRequestType << 8 | q->bRequest) {
	case 0x8006:
		switch (le16_to_cpu(q->wValue) >> 8) {
		case 1:
			if (REFUSES) {
				memcpy(s, stick_device, 18);
				s[17] = CONFIGS;
				answer(s, 18);
				if (!c.known || le16_to_cpu(q->wLength) != 18)
					break;
				if (device == 5 && !c.bad_sent) {
					c.bad_sent = true;
					c.ctl[1] = 0;
					c.ctl[17] = 255;
					break;
				}
				c.bad_sent = false;
				c.ctl_len = 17;
				shorts++;
				break;
			}
			answer(IS_STICK ? stick_device : device == 2 ? acm_device : device_desc, 18);
			break;
		case 2:
			if (device == 2)
				answer(acm_config, sizeof acm_config);
			else if (device == 3)
				answer(hub_config, sizeof hub_config);
			else if (REFUSES) {
				memset(c.ctl, 0, sizeof c.ctl);
				answer(stick_config, sizeof stick_config);
				put_unaligned_le16(sizeof c.ctl, c.ctl + 2);
				c.ctl[5] = 1 + (le16_to_cpu(q->wValue) & 0xff);
				c.ctl_len = sizeof c.ctl;
			}
			else
				answer(device == 1 ? stick_config : config_desc, sizeof config_desc);
			break;
		case 3: {
			static const char *const str[] = {"", "FTDI", "FT232R USB UART", "MODEL1"};
			unsigned int i = le16_to_cpu(q->wValue) & 0xff, n = 0;
			if (i > 3)
				return SL11H_STATMASK_STALL;
			if (i == 0) {
				s[2] = 9;
				s[3] = 4;
				n = 1;
			} else {
				for (; str[i][n]; n++) {
					s[2 + 2 * n] = str[i][n];
					s[3 + 2 * n] = 0;
				}
			}
			s[0] = 2 + 2 * n;
			s[1] = 3;
			answer(s, s[0]);
			break;
		}
		default:
			return SL11H_STATMASK_STALL;
		}
		break;
	case 0xa006: /* the hub's own descriptor: four ports, none in use */
		answer(hub_desc, sizeof hub_desc);
		break;
	case 0x8000:
		memset(s, 0, 2);
		answer(s, 2);
		break;
	case 0x0005:
		c.new_addr = le16_to_cpu(q->wValue);
		return SL11H_STATMASK_ACK;
	case 0x0009:
		c.configured = c.known = true;
		c.toggle_out = 0;
		c.phase = CBW;
		c.head = c.tail = 0;
		break;
	case 0x0201: /* clear halt: the toggle starts again */
		halts++;
		if (le16_to_cpu(q->wIndex) == 2)
			c.toggle_out = 0;
		break;
	case 0x21ff: /* the stick: reset */
		c.phase = CBW;
		break;
	case 0xc005: /* the FTDI's modem status; all sent, unless the line is held */
		s[0] = 0x01;
		s[1] = hold ? 0x00 : 0x60;
		answer(s, 2);
		break;
	default: /* the FTDI's own: taken, or read as zeros */
		if (q->bRequestType & 0x80) {
			memset(s, 0, sizeof s);
			answer(s, min_t(unsigned int, le16_to_cpu(q->wLength), sizeof s));
		}
	}
	c.ctl_len = min_t(unsigned int, c.ctl_len, le16_to_cpu(q->wLength));
	return SL11H_STATMASK_ACK;
}

static void command(const u8 *cbw)
{
	const u8 *cb = cbw + 15;
	unsigned int lba = get_unaligned_be32(cb + 2), n = get_unaligned_be16(cb + 7);
	bool in = cbw[12] & 0x80, good = true;
	c.want = get_unaligned_le32(cbw + 8);
	c.data = c.small;
	c.len = c.pos = 0;
	memset(c.small, 0, sizeof c.small);
	switch (cb[0]) {
	case 0x12: /* INQUIRY */
		memcpy(c.small, "\0\x80\x04\x02\x1f\0\0\0SOFTWARESTICK           1.0 ", 36);
		c.len = 36;
		break;
	case 0x03: /* REQUEST SENSE: illegal request */
		c.small[0] = 0x70;
		c.small[2] = 5;
		c.small[7] = 10;
		c.small[12] = 0x20;
		c.len = 18;
		break;
	case 0x25: /* READ CAPACITY */
		put_unaligned_be32(SECTORS - 1, c.small);
		put_unaligned_be32(512, c.small + 4);
		c.len = 8;
		break;
	case 0x1a: /* MODE SENSE(6) */
		c.small[0] = 3;
		c.len = 4;
		break;
	case 0x28: case 0x2a: /* READ, WRITE */
		if (lba + n > SECTORS) {
			good = false;
			break;
		}
		c.data = c.disk + lba * 512;
		c.len = n * 512;
		break;
	case 0x00: case 0x1b: case 0x1e: case 0x35:
		break;
	default:
		good = false;
	}
	c.len = min(c.len, c.want);
	memcpy(c.csw, "USBS", 4);
	memcpy(c.csw + 4, cbw + 4, 4);
	put_unaligned_le32(c.want - c.len, c.csw + 8);
	c.csw[12] = !good;
	c.phase = c.want == 0 ? CSW : in ? DATA_IN : DATA_OUT;
}

static u8 stick(u8 pid, u8 *buf, u8 len)
{
	unsigned int n;
	if (pid == SL_OUT && c.phase == CBW) {
		if (len != 31 || memcmp(buf, "USBC", 4) != 0)
			return SL11H_STATMASK_STALL;
		command(buf);
		return SL11H_STATMASK_ACK;
	}
	if (pid == SL_OUT && c.phase == DATA_OUT) {
		if (c.pos + len <= c.len)
			memcpy(c.data + c.pos, buf, len);
		c.pos += len;
		if (c.pos >= c.want)
			c.phase = CSW;
		return SL11H_STATMASK_ACK;
	}
	if (pid == SL_IN && c.phase == DATA_IN) {
		n = min_t(unsigned int, len, c.len - c.pos);
		memcpy(buf, c.data + c.pos, n);
		c.pos += n;
		c.count = len - n;
		if (n < len || c.pos == c.want)
			c.phase = CSW;
		return SL11H_STATMASK_ACK;
	}
	if (pid == SL_IN && c.phase == CSW) {
		memcpy(buf, c.csw, 13);
		c.count = len - 13;
		c.phase = CBW;
		return SL11H_STATMASK_ACK;
	}
	naks++;
	return SL11H_STATMASK_NAK;
}

/*
 * The CDC-ACM device's notifications, as a device made to do harm sends them: 0 and 1 one of ten
 * bytes in two pieces, the second longer than what is missing (DCD); 2 half a header; 3 a proper
 * one (DCD, DSR); 4 and 5 one of 64 bytes, 6 to 8 pieces that change the length in what has been
 * put together so far, so that a driver without the check writes past the end of its 64 bytes.
 */
static unsigned int notify(u8 *buf, unsigned int n)
{
	static const u8 head[8] = {0xa1, 0x20, 0, 0, 0, 0, 2, 0};
	static const u8 len[] = {8, 64, 4, 10, 8, 56, 2, 61, 7};
	memset(buf, 0, 64);
	if (n != 1 && n != 5 && n < 7)
		memcpy(buf, head, 8);
	if (n == 1)
		buf[0] = 0x01;
	if (n == 3)
		buf[8] = 0x03;
	if (n == 4 || n == 5) {
		buf[1] = 0;
		buf[6] = 56;
	}
	return n < sizeof len ? len[n] : 0;
}

/* One transfer on the wire: the packet status. */
static u8 transfer(void)
{
	u8 pid = c.r[SL11H_PIDEPREG] & 0xf0, ep = c.r[SL11H_PIDEPREG] & 0xf;
	u8 *buf = &c.r[c.r[SL11H_BUFADDRREG]], len = c.r[SL11H_BUFLNTHREG];
	unsigned int n;
	c.count = len;
	if (!c.plugged || c.r[SL11H_DEVADDRREG] != c.addr)
		return SL11H_STATMASK_TMOUT;
	if (pid == SL_SETUP)
		return setup((const struct usb_ctrlrequest *)buf);
	if (ep == 0 && slow && c.own)
		goto nak;
	if (ep == 0 && pid == SL_IN) {
		if (c.ctl_at == c.ctl_len && c.new_addr) { /* the status of SET_ADDRESS */
			c.addr = c.new_addr;
			c.new_addr = 0;
		}
		n = min_t(unsigned int, len, c.ctl_len - c.ctl_at);
		memcpy(buf, c.ctl + c.ctl_at, n);
		c.ctl_at += n;
		c.count = len - n;
		return SL11H_STATMASK_ACK;
	}
	if (ep == 0)
		return SL11H_STATMASK_ACK;
	if (!c.configured)
		return SL11H_STATMASK_STALL;
	if (REFUSES)
		return SL11H_STATMASK_STALL;
	if (ep == 3) {
		if (notes >= notes_to)
			goto nak;
		c.count = len - notify(buf, notes++);
		return SL11H_STATMASK_ACK;
	}
	if (ep == 2 && pid == SL_OUT) {
		bool t = c.r[SL11H_HOSTCTLREG] & SL11H_HCTLMASK_TOGGLE;
		if (t != c.toggle_out) { /* sent again: taken once */
			repeats++;
			return SL11H_STATMASK_ACK;
		}
		if (IS_STICK) {
			u8 st = stick(pid, buf, len);
			if (st == SL11H_STATMASK_ACK) {
				c.toggle_out ^= 1;
				outs++;
			}
			return st;
		}
		if (hold || sizeof c.fifo - (c.head - c.tail) < len)
			goto nak;
		c.toggle_out ^= 1;
		outs++;
		for (n = 0; n < len; n++)
			c.fifo[c.head++ % sizeof c.fifo] = buf[n];
		return SL11H_STATMASK_ACK;
	}
	if (ep == 1 && pid == SL_IN && IS_STICK)
		return stick(pid, buf, len);
	if (ep == 1 && pid == SL_IN) {
		if (c.head == c.tail)
			goto nak;
		n = 0;
		if (device == 0) { /* the FTDI's two status bytes before the data */
			buf[n++] = 0x01;
			buf[n++] = 0x60;
		}
		for (; n < len && c.head != c.tail; n++)
			buf[n] = c.fifo[c.tail++ % sizeof c.fifo];
		c.count = len - n;
		return SL11H_STATMASK_ACK;
	}
	return SL11H_STATMASK_STALL;
nak:
	naks++;
	return SL11H_STATMASK_NAK;
}

/* The device is pulled now. */
static void pull(void)
{
	struct usb_hcd *hcd = c.dev ? platform_get_drvdata(c.dev) : NULL;
	struct sl811h_ep *ep = hcd ? hcd_to_sl811(hcd)->active_a : NULL;
	if (ep && !list_empty(&ep->hep->urb_list) && !list_is_singular(&ep->hep->urb_list))
		queued2++;
	pull_after = 0;
	c.plugged = false;
	c.addr = c.new_addr = 0;
	c.configured = false;
	c.quiet = order != 0;
	c.misses = c.quiet_frames = 0;
	if (order == 0)
		c.irqstat |= SL11H_INTMASK_INSRMV;
}

static void run_transfer(void)
{
	if (pull_after && c.plugged && (c.r[SL11H_PIDEPREG] & 0xf) && --pull_after == 0) {
		pull();
		if (!c.quiet) { /* cut off: it does not end */
			c.armed = false;
			return;
		}
	}
	c.armed = false;
	c.r[SL11H_HOSTCTLREG] &= ~SL11H_HCTLMASK_ARM;
	c.stat = transfer();
	c.irqstat |= SL11H_INTMASK_DONE_A;
	if (c.quiet && c.stat == SL11H_STATMASK_TMOUT && ++c.misses == 3 && order == 2) {
		c.quiet = false;
		c.irqstat |= SL11H_INTMASK_INSRMV;
	}
}

static enum hrtimer_restart on_packet(struct hrtimer *t)
{
	if (c.armed)
		run_transfer();
	raise_irqs();
	return HRTIMER_NORESTART;
}

static enum hrtimer_restart on_frame(struct hrtimer *t)
{
	hrtimer_forward_now(t, ms_to_ktime(1));
	if (c.r[SL11H_CTLREG1] & SL11H_CTL1MASK_SOF_ENA) {
		frames++;
		c.irqstat |= SL11H_INTMASK_SOFINTR;
		if (c.armed && (c.r[SL11H_HOSTCTLREG] & SL11H_HCTLMASK_AFTERSOF))
			run_transfer();
	}
	/* told at last: 5 ms after the third failure, or if nothing was under way */
	if (c.quiet && ++c.quiet_frames >= (c.misses >= 3 ? 5 : 100)) {
		c.quiet = false;
		c.irqstat |= SL11H_INTMASK_INSRMV;
	} else if (c.quiet && c.misses == 3) {
		c.misses++;
		c.quiet_frames = 0;
	}
	raise_irqs();
	return HRTIMER_RESTART;
}

static void model_writeb(u8 v, void __iomem *reg)
{
	u8 at = c.at;
	if ((unsigned long)reg == ADDR_REG) {
		c.at = v;
		return;
	}
	c.at++;
	if (at == SL11H_IRQ_STATUS) {
		c.irqstat &= ~v;
		return;
	}
	if (at == SL11H_CTLREG1 && (v & SL11H_CTL1MASK_FORCE) == SL11H_CTL1MASK_SE0) { /* a reset */
		c.addr = c.new_addr = 0;
		c.configured = false;
	}
	c.r[at] = v;
	if (at == SL11H_HOSTCTLREG) {
		c.armed = v & SL11H_HCTLMASK_ARM;
		if (c.armed && !(v & SL11H_HCTLMASK_AFTERSOF))
			hrtimer_start(&c.packet, ns_to_ktime(60 * NSEC_PER_USEC), HRTIMER_MODE_REL);
	}
}

static u8 model_readb(void __iomem *reg)
{
	u8 at = c.at++;
	u32 left;
	switch (at) {
	case SL11H_PKTSTATREG:
		return c.stat;
	case SL11H_XFERCNTREG:
		return c.count;
	case SL11H_IRQ_STATUS:
		return c.irqstat | (c.plugged || c.quiet ? SL11H_INTMASK_DP : SL11H_INTMASK_RD);
	case SL11H_HWREVREG:
		return 0x20;
	case SL11H_SOFTMRREG:
		left = clamp_t(s64, ktime_to_ns(hrtimer_get_remaining(&c.frame)), 0, 1000000);
		return left * 12 / 1000 / 64;
	}
	return c.r[at];
}

static int set_plugged(const char *val, const struct kernel_param *kp)
{
	unsigned long flags;
	bool on;
	int e = kstrtobool(val, &on);
	if (e)
		return e;
	local_irq_save(flags);
	if (on != c.plugged && !(on && c.quiet)) {
		if (on) {
			c.plugged = true;
			c.known = c.bad_sent = false;
			c.addr = c.new_addr = 0;
			c.configured = false;
			c.irqstat |= SL11H_INTMASK_INSRMV;
		} else {
			pull();
		}
		if (c.dev)
			raise_irqs();
	}
	local_irq_restore(flags);
	return 0;
}
static const struct kernel_param_ops plugged_ops = {.set = set_plugged, .get = param_get_bool};
module_param_cb(plugged, &plugged_ops, &c.plugged, 0644);

static struct sl811_platform_data pdata = {.potpg = 10, .power = 250};
static const struct resource res[] = {
	DEFINE_RES_IO(ADDR_REG, 1),
	DEFINE_RES_IO(DATA_REG, 1),
	DEFINE_RES_IRQ(0), /* none: raise_irqs calls the handler */
};

static int __init model_start(void)
{
	struct platform_device *d;
	int e;
	if (IS_ENABLED(CONFIG_SMP))
		return -EINVAL;
	c.disk = vzalloc(SECTORS * 512);
	if (!c.disk)
		return -ENOMEM;
	hrtimer_init(&c.frame, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	hrtimer_init(&c.packet, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	c.frame.function = on_frame;
	c.packet.function = on_packet;
	e = platform_driver_register(&sl811h_driver);
	if (e)
		return e;
	d = platform_device_register_resndata(NULL, "sl811-hcd", 0, res, ARRAY_SIZE(res), &pdata, sizeof pdata);
	if (IS_ERR(d))
		return PTR_ERR(d);
	c.dev = d;
	hrtimer_start(&c.frame, ms_to_ktime(1), HRTIMER_MODE_REL);
	return 0;
}
module_init(model_start); /* no exit: never unloaded */
