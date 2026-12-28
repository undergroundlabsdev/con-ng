// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): /dev/x15-keyflash, the two places in
 * the board flash that hold the unit's master key (2 x 64 KiB, one after the
 * other; root alone).
 *
 * The boot loader runs from this chip, and a restart does not reset it. So
 * only the two windows are mapped, there is no erase, and the chip is sent
 * nothing at all until somebody writes (or asks what it is, with the ioctl):
 * not at start, not on opening and not on reading. Every command sequence is
 * made with interrupts off, and ends with the chip reading
 * (x15-keyflash-core.c); should one ever end badly, nothing more is written
 * until the next start, and the restart puts the chip back first.
 *
 * CONFIG_MTD stays off: nothing else in this kernel knows the chip.
 */
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/ioctl.h>
#include <linux/irqflags.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/reboot.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "x15.h"
#include "x15-keyflash-core.h"

/* Below 512 MiB, so these are KSEG1 addresses: good without the TLB, in x15_restart too. */
#define X15_KF_PHYS_A	0x1FE00000
#define X15_KF_PHYS_B	0x1FF00000
#define X15_KF_SIZE	(X15_KF_WINDOWS * X15_KF_AREA)
#define X15_KF_ONCE	512	/* the most one call reads or writes */

struct x15_kf_answer {
	__u32 cmdset, size, block;
	char why[52];		/* "ok", or why the chip is not written */
};
#define X15_KF_IOCCHIP	_IOR('x', 1, struct x15_kf_answer)

static DEFINE_MUTEX(x15_kf_lock);
static void __iomem *x15_kf_base[X15_KF_WINDOWS];

static unsigned int x15_kf_read16(void *ctx, unsigned int win, unsigned int word)
{
	return __raw_readw(x15_kf_base[win] + 2 * word);
}

static void x15_kf_write16(void *ctx, unsigned int win, unsigned int word, unsigned int val)
{
	__raw_writew(val, x15_kf_base[win] + 2 * word);
	wmb();
}

static void x15_kf_delay(void *ctx, unsigned int us)
{
	udelay(us);
}

static struct x15_kf_io x15_kf_io = {
	.read = x15_kf_read16,
	.write = x15_kf_write16,
	.delay_us = x15_kf_delay,
};

/* Called by x15_restart() too, with interrupts off. Sends nothing to a chip that reads. */
void x15_keyflash_quiet(void)
{
	if (x15_kf_base[0])
		x15_kf_quiet(&x15_kf_io);
}

static int x15_kf_reboot(struct notifier_block *nb, unsigned long action, void *data)
{
	x15_keyflash_quiet();
	return NOTIFY_DONE;
}

static struct notifier_block x15_kf_reboot_nb = { .notifier_call = x15_kf_reboot };

/* What the chip is, and why it is not to be written (NULL if it may be). Under the lock. */
static const char *x15_kf_ask(struct x15_kf_chip *chip)
{
	unsigned long flags;
	int err;

	memset(chip, 0, sizeof(*chip));
	if (x15_kf_io.began != x15_kf_io.ended)
		return x15_kf_why(X15_KF_ESTUCK);
	local_irq_save(flags);
	err = x15_kf_identify(&x15_kf_io, chip);
	local_irq_restore(flags);
	if (err)
		return x15_kf_why(err);
	if (!x15_fw_flash_4m())
		return "the boot loader did not say 4 MiB at 0xBFC00000";
	return NULL;
}

static ssize_t x15_kf_fread(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	unsigned char out[X15_KF_ONCE];
	loff_t pos = *ppos;
	unsigned int i, v;
	bool stuck;

	if (pos < 0 || pos >= X15_KF_SIZE)
		return 0;
	count = min3(count, (size_t)X15_KF_ONCE, (size_t)(X15_KF_SIZE - pos));
	mutex_lock(&x15_kf_lock);
	stuck = x15_kf_io.began != x15_kf_io.ended;
	for (i = 0; !stuck && i < count; i++) {
		v = x15_kf_read16(NULL, (pos + i) / X15_KF_AREA, (pos + i) % X15_KF_AREA / 2);
		out[i] = (pos + i) & 1 ? v >> 8 : v;
	}
	mutex_unlock(&x15_kf_lock);
	if (stuck)
		return -ENOTRECOVERABLE;	/* it answers with its state, not with what it holds */
	i = copy_to_user(buf, out, count) ? 1 : 0;
	memzero_explicit(out, sizeof(out));
	if (i)
		return -EFAULT;
	*ppos = pos + count;
	return count;
}

static ssize_t x15_kf_fwrite(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	unsigned char in[X15_KF_ONCE];
	struct x15_kf_chip chip;
	loff_t pos = *ppos;
	unsigned long flags;
	unsigned int i, win;
	const char *why;
	int err = 0;

	if (!count)
		return 0;
	if (pos < 0 || pos >= X15_KF_SIZE || (pos & 1) || (count & 1))
		return -EINVAL;
	win = (unsigned int)pos / X15_KF_AREA;
	count = min3(count, (size_t)X15_KF_ONCE, (size_t)((win + 1) * X15_KF_AREA - pos));
	if (copy_from_user(in, buf, count))
		return -EFAULT;

	mutex_lock(&x15_kf_lock);
	why = x15_kf_ask(&chip);
	if (!why && !x15_kf_ours(&x15_kf_io, win))
		why = "the place is in other use";
	if (why) {
		pr_err("x15-keyflash: nothing written: %s\n", why);
		err = x15_kf_io.began != x15_kf_io.ended ? -ENOTRECOVERABLE : -EPERM;
	}
	for (i = 0; !err && i < count; i += 2) {
		local_irq_save(flags);
		err = x15_kf_program(&x15_kf_io, win, ((unsigned int)pos % X15_KF_AREA + i) / 2,
				     in[i] | in[i + 1] << 8);
		local_irq_restore(flags);
		if (err) {
			pr_err("x15-keyflash: stopped at 0x%x of place %u: %s\n",
			       (unsigned int)pos % X15_KF_AREA + i, win + 1, x15_kf_why(err));
			err = -EIO;
			if (x15_kf_io.began != x15_kf_io.ended) {
				err = -ENOTRECOVERABLE;	/* con-key notes it for con-power and con-reset */
				pr_alert("x15-keyflash: the flash chip does not answer as memory. Do not restart: switch the unit off and on.\n");
			}
		}
		cond_resched();
	}
	mutex_unlock(&x15_kf_lock);
	memzero_explicit(in, sizeof(in));
	if (err)
		return err;
	*ppos = pos + count;
	return count;
}

static long x15_kf_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct x15_kf_answer a = { };
	struct x15_kf_chip chip;
	const char *why;

	if (cmd != X15_KF_IOCCHIP)
		return -ENOTTY;
	mutex_lock(&x15_kf_lock);
	why = x15_kf_ask(&chip);
	mutex_unlock(&x15_kf_lock);
	a.cmdset = chip.cmdset;
	a.size = chip.size;
	a.block = chip.block;
	strscpy(a.why, why ? why : "ok", sizeof(a.why));
	return copy_to_user((void __user *)arg, &a, sizeof(a)) ? -EFAULT : 0;
}

static loff_t x15_kf_llseek(struct file *file, loff_t off, int whence)
{
	return fixed_size_llseek(file, off, whence, X15_KF_SIZE);
}

static const struct file_operations x15_kf_fops = {
	.owner		= THIS_MODULE,
	.read		= x15_kf_fread,
	.write		= x15_kf_fwrite,
	.llseek		= x15_kf_llseek,
	.unlocked_ioctl	= x15_kf_ioctl,
};

static struct miscdevice x15_kf_misc = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "x15-keyflash",
	.fops	= &x15_kf_fops,
	.mode	= 0600,
};

static int __init x15_kf_init(void)
{
	static const phys_addr_t phys[X15_KF_WINDOWS] __initconst = { X15_KF_PHYS_A, X15_KF_PHYS_B };
	void __iomem *base[X15_KF_WINDOWS];
	int i, err;

	for (i = 0; i < X15_KF_WINDOWS; i++) {
		base[i] = ioremap(phys[i], X15_KF_AREA);
		if (!base[i])
			return -ENOMEM;	/* KSEG1: nothing to undo */
	}
	memcpy(x15_kf_base, base, sizeof(base));
	register_reboot_notifier(&x15_kf_reboot_nb);
	err = misc_register(&x15_kf_misc);
	if (err)
		pr_err("x15-keyflash: cannot register the device: %d\n", err);
	return err;
}
device_initcall(x15_kf_init);
