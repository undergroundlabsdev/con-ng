// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Opengear ACM7000: /dev/acm-keyflash, the two places in the boot loader's SPI flash that hold
 * the unit's master key (2 x 64 KiB, one after the other; root alone). Used as
 * /dev/x15-keyflash is, with two more requests: what the chip says, and the erase of one place.
 *
 * It has the SPI controller for itself (the controller's own driver stays off in the device tree, and
 * MTD knows nothing of the chip). The chip is sent nothing at a start: only when somebody reads,
 * writes or asks. What may be sent, and when, is in acm-keyflash-core.c.
 *
 * The boot loader runs from this chip and a restart does not reset it: a restart waits for a write or
 * an erase to end.
 */
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/ioctl.h>
#include <linux/miscdevice.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/panic_notifier.h>
#include <linux/platform_device.h>
#include <linux/printk.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "acm-keyflash-core.h"

#define ACM_KF_SIZE	(ACM_KF_PLACES * ACM_KF_AREA)
#define ACM_KF_ONCE	512	/* the most one call reads or writes */

/* As X15_KF_IOCCHIP: cmdset is the chip's number, and why is place 1's. */
struct acm_kf_answer {
	__u32 cmdset, size, block;
	char why[52];
};
#define ACM_KF_IOCCHIP	_IOR('x', 1, struct acm_kf_answer)

struct acm_kf_state {
	__u8 id[20], status, flags, pad[2];
	char why[ACM_KF_PLACES][52];	/* "ok", or why the place is not to be written */
};
#define ACM_KF_IOCSTATE	_IOR('x', 2, struct acm_kf_state)

/* A place's number (from 0), and ACM_KF_RESUME if con-key had begun to erase it before, and was cut off. */
#define ACM_KF_RESUME	0x100
#define ACM_KF_IOCERASE	_IOW('x', 3, __u32)

/* The controller. */
#define CTRL		0x00
#define CONF		0x04
#define DOUT		0x08
#define DIN		0x0c
#define CAUSE		0x10
#define CTRL_SELECT	BIT(0)
#define CTRL_CS		(7 << 2)
#define CONF_RATE	0x1f
#define CONF_MODE	(BIT(5) | 3 << 11)	/* 16 bits at once; clock polarity and phase */

/* The board's watchdog chip wants an edge here every second or so; its timer (board-v7.c) stands still in a panic. */
#define WATCHDOG_GPIO	0xd0018140
#define WATCHDOG_BIT	BIT(29)

static DEFINE_MUTEX(acm_kf_lock);
static void __iomem *acm_kf_watchdog;
static void __iomem *acm_kf_regs;
static bool acm_kf_closing;		/* the unit restarts: nothing new is begun */
static bool acm_kf_atomic;		/* ... and nothing may sleep any more */

static int acm_kf_byte(u8 out, u8 *in)
{
	int i;

	writel(0, acm_kf_regs + CAUSE);
	writel(out, acm_kf_regs + DOUT);
	for (i = 0; !(readl(acm_kf_regs + CAUSE) & 1); i++) {
		if (i == 2000)
			return -EIO;
		udelay(1);
	}
	*in = readl(acm_kf_regs + DIN);
	return 0;
}

static int acm_kf_cmd(void *ctx, const unsigned char *out, unsigned int nout, unsigned char *in, unsigned int nin)
{
	u32 ctrl = readl(acm_kf_regs + CTRL), conf = readl(acm_kf_regs + CONF);
	unsigned int i;
	int err = 0;
	u8 b;

	if (ctrl & CTRL_SELECT) {
		if (!acm_kf_atomic)
			return -EBUSY;	/* somebody else's, and nobody knows how far it went */
		ctrl &= ~CTRL_SELECT;	/* our own command, which a panic ended */
		writel(ctrl, acm_kf_regs + CTRL);
		udelay(2);
	}
	writel((conf & ~(CONF_RATE | CONF_MODE)) | CONF_RATE, acm_kf_regs + CONF);	/* the slowest clock */
	writel(ctrl & ~CTRL_CS, acm_kf_regs + CTRL);
	writel((ctrl & ~CTRL_CS) | CTRL_SELECT, acm_kf_regs + CTRL);
	for (i = 0; !err && i < nout; i++)
		err = acm_kf_byte(out[i], &b);
	for (i = 0; !err && i < nin; i++)
		err = acm_kf_byte(0, &in[i]);
	writel(ctrl & ~CTRL_CS, acm_kf_regs + CTRL);
	udelay(2);
	writel(ctrl, acm_kf_regs + CTRL);
	writel(conf, acm_kf_regs + CONF);
	return err;
}

static void acm_kf_delay(void *ctx, unsigned int us)
{
	if (!acm_kf_atomic && us >= 20) {
		usleep_range(us, us + us / 4);
		return;
	}
	if (acm_kf_atomic && acm_kf_watchdog)
		writel(readl(acm_kf_watchdog) ^ WATCHDOG_BIT, acm_kf_watchdog);
	if (us >= 1000)
		mdelay(us / 1000);
	udelay(us % 1000);
}

static struct acm_kf_io acm_kf_io = {
	.cmd = acm_kf_cmd,
	.delay_us = acm_kf_delay,
};

static bool acm_kf_stuck(void)
{
	return acm_kf_io.began != acm_kf_io.ended;
}

/*
 * What a write or an erase came to, as an errno. ENOTRECOVERABLE: con-key notes it, and con-power and con-reset
 * then refuse a restart. Under the lock.
 */
static int acm_kf_errno(int err, const char *what, unsigned int place, unsigned int off)
{
	if (!err)
		return 0;
	pr_err("acm-keyflash: %s, place %u, 0x%x: %s\n", what, place + 1, off, acm_kf_why(err));
	if (acm_kf_stuck()) {
		pr_alert("acm-keyflash: the flash chip does not become ready. Do not restart: switch the unit off and on.\n");
		return -ENOTRECOVERABLE;
	}
	switch (err) {
	case ACM_KF_EFAIL:
	case ACM_KF_EVERIFY:
	case ACM_KF_EBUS:
		return -EIO;
	}
	return -EPERM;			/* nothing was sent */
}

static ssize_t acm_kf_fread(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	unsigned char out[ACM_KF_ONCE];
	loff_t pos = *ppos;
	unsigned int place, off;
	bool stuck;
	int err;

	if (pos < 0 || pos >= ACM_KF_SIZE)
		return 0;
	place = (unsigned int)pos / ACM_KF_AREA;
	off = (unsigned int)pos % ACM_KF_AREA;
	count = min3(count, (size_t)ACM_KF_ONCE, (size_t)(ACM_KF_AREA - off));
	mutex_lock(&acm_kf_lock);
	stuck = acm_kf_stuck();
	err = stuck ? 0 : acm_kf_read(&acm_kf_io, place, off, out, count);
	mutex_unlock(&acm_kf_lock);
	if (stuck)
		return -ENOTRECOVERABLE;
	if (err) {
		memzero_explicit(out, sizeof(out));
		pr_err_ratelimited("acm-keyflash: not read: %s\n", acm_kf_why(err));
		return -EIO;
	}
	err = copy_to_user(buf, out, count) ? -EFAULT : 0;
	memzero_explicit(out, sizeof(out));
	if (err)
		return err;
	*ppos = pos + count;
	return count;
}

static ssize_t acm_kf_fwrite(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	unsigned char in[ACM_KF_ONCE];
	loff_t pos = *ppos;
	unsigned int place, off, i, n;
	int is, err = 0;

	if (!count)
		return 0;
	if (pos < 0 || pos >= ACM_KF_SIZE)
		return -EINVAL;
	place = (unsigned int)pos / ACM_KF_AREA;
	off = (unsigned int)pos % ACM_KF_AREA;
	count = min3(count, (size_t)ACM_KF_ONCE, (size_t)(ACM_KF_AREA - off));
	if (copy_from_user(in, buf, count))
		return -EFAULT;

	mutex_lock(&acm_kf_lock);
	if (acm_kf_closing) {
		err = -ESHUTDOWN;
	} else if (acm_kf_stuck()) {
		err = -ENOTRECOVERABLE;
	} else {
		is = acm_kf_holds(&acm_kf_io, place);
		if (is < 0)
			err = acm_kf_errno(is, "not written", place, off);
		else if (is != ACM_KF_OURS && is != ACM_KF_BEGUN && is != ACM_KF_ERASED)
			err = acm_kf_errno(ACM_KF_EUSED, "not written", place, off);
	}
	for (i = 0; !err && i < count; i += n) {	/* page by page */
		n = min_t(unsigned int, count - i, ACM_KF_PAGE - (off + i) % ACM_KF_PAGE);
		err = acm_kf_errno(acm_kf_program(&acm_kf_io, place, off + i, in + i, n), "stopped", place, off + i);
		cond_resched();
	}
	mutex_unlock(&acm_kf_lock);
	memzero_explicit(in, sizeof(in));
	if (err)
		return err;
	*ppos = pos + count;
	return count;
}

static long acm_kf_erase_place(unsigned int arg)
{
	unsigned int place = arg & ~ACM_KF_RESUME;
	long err;

	if (place >= ACM_KF_PLACES)
		return -EINVAL;
	mutex_lock(&acm_kf_lock);
	if (acm_kf_closing)
		err = -ESHUTDOWN;
	else if (acm_kf_stuck())
		err = -ENOTRECOVERABLE;
	else
		err = acm_kf_errno(acm_kf_erase(&acm_kf_io, place, !!(arg & ACM_KF_RESUME)), "not erased", place, 0);
	mutex_unlock(&acm_kf_lock);
	if (!err)
		pr_info("acm-keyflash: place %u erased\n", place + 1);
	return err;
}

static long acm_kf_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct acm_kf_answer a = { };
	struct acm_kf_state s = { };
	struct acm_kf_chip chip = { };
	unsigned int i;
	__u32 what;
	int err;

	switch (cmd) {
	case ACM_KF_IOCERASE:
		if (!(file->f_mode & FMODE_WRITE))
			return -EBADF;
		if (get_user(what, (__u32 __user *)arg))
			return -EFAULT;
		return acm_kf_erase_place(what);
	case ACM_KF_IOCCHIP:
	case ACM_KF_IOCSTATE:
		break;
	default:
		return -ENOTTY;
	}
	mutex_lock(&acm_kf_lock);
	for (i = 0; i < ACM_KF_PLACES; i++) {
		err = acm_kf_stuck() ? ACM_KF_ESTUCK : acm_kf_check(&acm_kf_io, i, &chip);
		strscpy(s.why[i], acm_kf_why(err), sizeof(s.why[i]));
	}
	mutex_unlock(&acm_kf_lock);
	memcpy(s.id, chip.id, sizeof(s.id));
	s.status = chip.status;
	s.flags = chip.flags;
	if (cmd == ACM_KF_IOCSTATE)
		return copy_to_user((void __user *)arg, &s, sizeof(s)) ? -EFAULT : 0;
	a.cmdset = chip.id[0] << 16 | chip.id[1] << 8 | chip.id[2];
	a.size = chip.id[2] >= 16 && chip.id[2] < 32 ? 1u << chip.id[2] : 0;
	a.block = ACM_KF_AREA;
	strscpy(a.why, s.why[0], sizeof(a.why));
	return copy_to_user((void __user *)arg, &a, sizeof(a)) ? -EFAULT : 0;
}

static loff_t acm_kf_llseek(struct file *file, loff_t off, int whence)
{
	return fixed_size_llseek(file, off, whence, ACM_KF_SIZE);
}

static const struct file_operations acm_kf_fops = {
	.owner		= THIS_MODULE,
	.read		= acm_kf_fread,
	.write		= acm_kf_fwrite,
	.llseek		= acm_kf_llseek,
	.unlocked_ioctl	= acm_kf_ioctl,
};

static struct miscdevice acm_kf_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "acm-keyflash",
	.fops	= &acm_kf_fops,
	.mode	= 0600,
};

/* A restart or a shutdown in order: what goes on ends first (6 s at most), and nothing new begins. */
static int acm_kf_reboot(struct notifier_block *nb, unsigned long action, void *data)
{
	mutex_lock(&acm_kf_lock);
	acm_kf_closing = true;
	if (acm_kf_settle(&acm_kf_io))
		pr_alert("acm-keyflash: the flash chip did not become ready\n");
	mutex_unlock(&acm_kf_lock);
	return NOTIFY_DONE;
}

/* One that nobody ordered: a panic, or a restart with interrupts off. No lock: its holder may be what stopped. */
static int acm_kf_last(struct notifier_block *nb, unsigned long action, void *data)
{
	if (!acm_kf_stuck())
		return NOTIFY_DONE;
	acm_kf_atomic = true;
	if (acm_kf_settle(&acm_kf_io))
		pr_alert("acm-keyflash: the flash chip did not become ready\n");
	return NOTIFY_DONE;
}

static struct notifier_block acm_kf_reboot_nb = { .notifier_call = acm_kf_reboot };
static struct notifier_block acm_kf_panic_nb = { .notifier_call = acm_kf_last, .priority = INT_MAX };
static struct notifier_block acm_kf_restart_nb = { .notifier_call = acm_kf_last, .priority = 255 };

/* Sends the chip nothing. */
static int acm_kf_start(void __iomem *regs)
{
	int err;

	acm_kf_regs = regs;
	err = misc_register(&acm_kf_misc);
	if (err) {
		pr_err("acm-keyflash: cannot register the device: %d\n", err);
		return err;
	}
	register_reboot_notifier(&acm_kf_reboot_nb);
	atomic_notifier_chain_register(&panic_notifier_list, &acm_kf_panic_nb);
	register_restart_handler(&acm_kf_restart_nb);
	return 0;
}

#ifndef ACM_KF_MODEL	/* (the rehearsal has a model of the controller and the chip instead) */
static int acm_kf_probe(struct platform_device *pdev)
{
	void __iomem *regs = devm_platform_ioremap_resource(pdev, 0);

	if (IS_ERR(regs))
		return PTR_ERR(regs);
	acm_kf_watchdog = devm_ioremap(&pdev->dev, WATCHDOG_GPIO, 4);
	if (!acm_kf_watchdog)
		return -ENOMEM;
	return acm_kf_start(regs);
}

static const struct of_device_id acm_kf_of[] = {
	{ .compatible = "opengear,acm7000-keyflash" },
	{ }
};

static struct platform_driver acm_kf_driver = {
	.probe	= acm_kf_probe,
	.driver	= {
		.name = "acm-keyflash",
		.of_match_table = acm_kf_of,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(acm_kf_driver);
#endif
