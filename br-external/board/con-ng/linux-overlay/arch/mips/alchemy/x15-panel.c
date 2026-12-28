// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the front panel, as /dev/x15-panel.
 *
 * A write is the whole display: "LINE0\nLINE1", each line up to 24 characters
 * (shorter ones are padded with spaces, longer ones cut); a form feed first
 * starts the display again before the text. A read gives one
 * byte: the keys held now (X15_PANEL_UP, LEFT, RIGHT, DOWN, SELECT; see
 * x15-panel-core.h). It does not wait: a program polls it, and debounces.
 *
 * The display is started once, at probe, as the stock driver starts it.
 *
 * The keys' byte also holds the state of the two power supplies on the models that have
 * two: x15-info.c offers it in /sys/firmware/x15 through x15_panel_supplies_failed(). The
 * keys' read never gives those bits.
 *
 * The bus sequences are in x15-panel-core.c. The window is the static bus at
 * physical 0x0C000000; only its first 8 bytes are used.
 */
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "x15.h"
#include "x15-panel-core.h"

struct x15_panel {
	struct miscdevice misc;
	void __iomem *base;
	struct mutex lock;		/* one display write at a time */
	struct x15_panel_io io;
};

/* The unit's one panel, set once it is ready: for x15_panel_supplies_failed(). */
static struct x15_panel *x15_the_panel;

static void x15_panel_write8(void *ctx, unsigned int off, unsigned char v)
{
	struct x15_panel *p = ctx;

	writeb(v, p->base + off);
}

static unsigned int x15_panel_read16(void *ctx, unsigned int off)
{
	struct x15_panel *p = ctx;

	return readw(p->base + off);
}

static void x15_panel_delay(void *ctx, unsigned int us)
{
	fsleep(us);
}

static void x15_panel_pause(void *ctx)
{
	cond_resched();
}

static struct x15_panel *x15_panel_of(struct file *file)
{
	return container_of(file->private_data, struct x15_panel, misc);
}

static ssize_t x15_panel_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct x15_panel *p = x15_panel_of(file);
	unsigned char keys;

	if (!count)
		return 0;
	mutex_lock(&p->lock);		/* never in the middle of a strobe */
	keys = x15_panel_keys(&p->io);
	mutex_unlock(&p->lock);
	if (put_user(keys, buf))
		return -EFAULT;
	return 1;
}

int x15_panel_supplies_failed(void)
{
	struct x15_panel *p = smp_load_acquire(&x15_the_panel);
	int failed;

	if (!p)
		return -ENODEV;
	mutex_lock(&p->lock);		/* as the keys: never in the middle of a strobe */
	failed = x15_panel_supplies(&p->io);
	mutex_unlock(&p->lock);
	return failed;
}

static ssize_t x15_panel_write(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	struct x15_panel *p = x15_panel_of(file);
	char text[X15_PANEL_TEXT_MAX];
	char line[2][X15_PANEL_COLS];
	int err, reinit;

	if (count > X15_PANEL_TEXT_MAX)
		return -EINVAL;
	if (copy_from_user(text, buf, count))
		return -EFAULT;
	err = x15_panel_text(text, count, line, &reinit);
	if (err)
		return err;
	mutex_lock(&p->lock);
	if (reinit)
		x15_panel_init(&p->io);
	x15_panel_show(&p->io, line);
	mutex_unlock(&p->lock);
	return count;
}

static const struct file_operations x15_panel_fops = {
	.owner	= THIS_MODULE,
	.read	= x15_panel_read,
	.write	= x15_panel_write,
	.llseek	= noop_llseek,
};

static int x15_panel_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct x15_panel *p;
	int err;

	p = devm_kzalloc(dev, sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	p->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(p->base))
		return PTR_ERR(p->base);
	mutex_init(&p->lock);
	p->io = (struct x15_panel_io){
		.ctx = p,
		.write8 = x15_panel_write8,
		.read16 = x15_panel_read16,
		.delay_us = x15_panel_delay,
		.pause = x15_panel_pause,
	};
	x15_panel_init(&p->io);

	p->misc.minor = MISC_DYNAMIC_MINOR;
	p->misc.name = "x15-panel";
	p->misc.fops = &x15_panel_fops;
	p->misc.mode = 0600;
	p->misc.parent = dev;
	err = misc_register(&p->misc);
	if (err)
		return dev_err_probe(dev, err, "cannot register /dev/x15-panel\n");
	smp_store_release(&x15_the_panel, p);	/* never unbound, so it stays */
	return 0;
}

/* Built in and never unbound, as x15-jtag: no remove, no unbind in sysfs. */
static struct platform_driver x15_panel_driver = {
	.probe	= x15_panel_probe,
	.driver	= {
		.name = "x15-panel",
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(x15_panel_driver);

MODULE_DESCRIPTION("Lantronix X15 front panel");
MODULE_LICENSE("GPL");
