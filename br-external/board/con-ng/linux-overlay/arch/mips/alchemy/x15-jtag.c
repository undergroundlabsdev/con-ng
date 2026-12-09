// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the JTAG port of the I/O board's FPGA.
 *
 * The FPGA that holds the serial ports forgets its design at power-off and is
 * given it again at every start, over JTAG, on four lines of the Au1500's
 * second GPIO block. A user program (slc-fpga in the con-ng project) knows
 * the chip and the design; this driver owns the lines and clocks them, so
 * that a load is a few hundred system calls and not several million.
 *
 *   /dev/x15-jtag (root only, one holder at a time)
 *     write: 1 to 4096 steps, one byte per TCK cycle (x15-jtag-core.h)
 *     read:  TDO's level in each cycle of the last write, one byte each,
 *            given out once
 *
 * The outputs are driven low from the start and stay driven.
 *
 * The driver also keeps the FPGA's state, in its sysfs directory:
 *
 *   board_id, fpga_rev   board A's identity registers (decimal)
 *   fpga_boards          how many I/O boards the FPGA loader found on the JTAG
 *                        chain (1 to 3; set by it while the ports are offline).
 *                        Only those boards' windows are read.
 *   board_ids            their board ids, A first (decimal, a space between)
 *   fpga_online          1 while the serial ports exist. Writing 1 checks that
 *                        board A is a serial board (16 or 8 ports) and creates
 *                        a ports' device (x15-serial) for each board that has
 *                        ports, numbered on from the board before; writing 0
 *                        removes them.
 *
 * While the ports are online /dev/x15-jtag cannot be opened, and while it is
 * open the ports cannot be brought online: nothing can empty or reload the
 * chip under running ports.
 */
#include <linux/device.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/kstrtox.h>
#include <linux/fs.h>
#include <linux/gpio/consumer.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "x15.h"
#include "x15-jtag-core.h"

struct x15_jtag {
	struct miscdevice misc;
	struct gpio_desc *tck, *tms, *tdi, *tdo;
	struct mutex state;		/* held, serial */
	bool held;			/* a program has the device open */
	struct platform_device *serial[X15_FPGA_MAX_BOARDS];	/* the boards' ports' devices while online */
	void __iomem *ids[X15_FPGA_MAX_BOARDS];	/* each board's identity registers */
	int boards;			/* on the chain, as the loader found (1 to 3) */
	struct mutex lock;		/* one write or read at a time */
	int tms_now, tdi_now;		/* what the two data lines are driven to */
	unsigned int tdo_len, tdo_pos;	/* results of the last write not yet read */
	unsigned char steps[X15_JTAG_MAX_STEPS];
	unsigned char results[X15_JTAG_MAX_STEPS];
};

/*
 * TCK falls before the data lines change and rises after them, so a data line
 * never moves while TCK is high or together with its rising edge.
 */
static void x15_jtag_set(void *ctx, int tck, int tms, int tdi)
{
	struct x15_jtag *j = ctx;

	if (!tck)
		gpiod_set_value(j->tck, 0);
	if (tms != j->tms_now) {
		gpiod_set_value(j->tms, tms);
		j->tms_now = tms;
	}
	if (tdi != j->tdi_now) {
		gpiod_set_value(j->tdi, tdi);
		j->tdi_now = tdi;
	}
	if (tck)
		gpiod_set_value(j->tck, 1);
}

static int x15_jtag_get(void *ctx)
{
	struct x15_jtag *j = ctx;

	return gpiod_get_value(j->tdo) > 0;
}

static struct x15_jtag *x15_jtag_of(struct file *file)
{
	return container_of(file->private_data, struct x15_jtag, misc);
}

static int x15_jtag_open(struct inode *inode, struct file *file)
{
	struct x15_jtag *j = x15_jtag_of(file);	/* misc_open() left the miscdevice here */

	mutex_lock(&j->state);
	if (j->held || j->serial[0]) {
		mutex_unlock(&j->state);
		return -EBUSY;
	}
	j->held = true;
	mutex_unlock(&j->state);
	return nonseekable_open(inode, file);
}

static int x15_jtag_release(struct inode *inode, struct file *file)
{
	struct x15_jtag *j = x15_jtag_of(file);

	mutex_lock(&j->lock);
	j->tdo_len = j->tdo_pos = 0;	/* the next holder reads nothing of ours */
	mutex_unlock(&j->lock);
	mutex_lock(&j->state);
	j->held = false;
	mutex_unlock(&j->state);
	return 0;
}

static ssize_t x15_jtag_write(struct file *file, const char __user *buf, size_t count,
			      loff_t *ppos)
{
	struct x15_jtag *j = x15_jtag_of(file);
	struct x15_jtag_io io = { j, x15_jtag_set, x15_jtag_get };
	int err;

	if (count == 0 || count > X15_JTAG_MAX_STEPS)
		return -EINVAL;
	err = mutex_lock_killable(&j->lock);
	if (err)
		return err;
	j->tdo_len = j->tdo_pos = 0;
	if (copy_from_user(j->steps, buf, count)) {
		err = -EFAULT;			/* nothing was driven */
		goto out;
	}
	err = x15_jtag_run(&io, j->steps, count, j->results);
	if (!err)
		j->tdo_len = count;
out:
	mutex_unlock(&j->lock);
	return err ? err : (ssize_t)count;
}

static ssize_t x15_jtag_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct x15_jtag *j = x15_jtag_of(file);
	size_t n;
	int err;

	err = mutex_lock_killable(&j->lock);
	if (err)
		return err;
	n = min_t(size_t, count, j->tdo_len - j->tdo_pos);
	if (n && copy_to_user(buf, j->results + j->tdo_pos, n)) {
		mutex_unlock(&j->lock);
		return -EFAULT;
	}
	j->tdo_pos += n;
	mutex_unlock(&j->lock);
	return n;
}

static const struct file_operations x15_jtag_fops = {
	.owner		= THIS_MODULE,
	.open		= x15_jtag_open,
	.release	= x15_jtag_release,
	.read		= x15_jtag_read,
	.write		= x15_jtag_write,
};

static ssize_t board_id_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_jtag *j = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n", x15_fpga_id_byte(readw(j->ids[0] + X15_FPGA_REG_BOARD_ID)));
}
static DEVICE_ATTR_RO(board_id);

static unsigned int x15_jtag_board_id(struct x15_jtag *j, int k)
{
	return x15_fpga_id_byte(readw(j->ids[k] + X15_FPGA_REG_BOARD_ID));
}

static ssize_t board_ids_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_jtag *j = dev_get_drvdata(dev);
	int k, n = 0;

	mutex_lock(&j->state);
	for (k = 0; k < j->boards; k++)
		n += sysfs_emit_at(buf, n, "%s%u", k ? " " : "", x15_jtag_board_id(j, k));
	mutex_unlock(&j->state);
	return n + sysfs_emit_at(buf, n, "\n");
}
static DEVICE_ATTR_RO(board_ids);

static ssize_t fpga_boards_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_jtag *j = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%d\n", j->boards);
}

static ssize_t fpga_boards_store(struct device *dev, struct device_attribute *attr,
				 const char *buf, size_t count)
{
	struct x15_jtag *j = dev_get_drvdata(dev);
	int n, err;

	err = kstrtoint(buf, 10, &n);
	if (err)
		return err;
	if (n < 1 || n > X15_FPGA_MAX_BOARDS)
		return -EINVAL;
	mutex_lock(&j->state);
	if (j->serial[0])
		err = -EBUSY;		/* not under running ports */
	else
		j->boards = n;
	mutex_unlock(&j->state);
	return err ? err : (ssize_t)count;
}
static DEVICE_ATTR_RW(fpga_boards);

static ssize_t fpga_rev_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_jtag *j = dev_get_drvdata(dev);

	return sysfs_emit(buf, "%u\n", x15_fpga_id_byte(readw(j->ids[0] + X15_FPGA_REG_REVISION)));
}
static DEVICE_ATTR_RO(fpga_rev);

static ssize_t fpga_online_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_jtag *j = dev_get_drvdata(dev);
	bool online;

	mutex_lock(&j->state);
	online = j->serial[0] != NULL;
	mutex_unlock(&j->state);
	return sysfs_emit(buf, "%d\n", online);
}

/* Remove the ports' devices (hanging up whoever has a port open). Called with j->state held. */
static void x15_jtag_take_offline(struct x15_jtag *j)
{
	int k;

	for (k = X15_FPGA_MAX_BOARDS - 1; k >= 0; k--) {
		if (j->serial[k]) {
			platform_device_unregister(j->serial[k]);
			j->serial[k] = NULL;
		}
	}
}

/*
 * Create a ports' device for each board with ports: its window and interrupt (board k's
 * window is k strides on, its interrupt k on), ttyM numbered on from the board before.
 * Called with j->state held.
 */
static int x15_jtag_bring_online(struct device *dev, struct x15_jtag *j)
{
	const struct x15_fpga_platform_data *pd = dev_get_platdata(dev);
	unsigned int first = 0;
	int k;

	if (j->held)
		return -EBUSY;
	if (!x15_fpga_board_ports(x15_jtag_board_id(j, 0)))
		return -ENODEV;		/* no design in the FPGA, or not a serial board */
	for (k = 0; k < j->boards; k++) {
		unsigned int id = x15_jtag_board_id(j, k);
		struct x15_serial_platform_data sd = { .first_line = first, .nports = x15_fpga_board_ports(id) };
		struct resource res[] = {
			DEFINE_RES_MEM(pd->window + k * X15_FPGA_BOARD_STRIDE, pd->window_size),
			DEFINE_RES_IRQ(pd->irq + k),
		};
		struct platform_device *serial;

		if (!sd.nports) {
			dev_warn(dev, "board %c: id %u, no serial ports on it\n", 'A' + k, id);
			continue;
		}
		serial = platform_device_register_resndata(dev, "x15-serial", k, res, ARRAY_SIZE(res),
							   &sd, sizeof(sd));
		if (IS_ERR(serial)) {
			x15_jtag_take_offline(j);
			return PTR_ERR(serial);
		}
		j->serial[k] = serial;
		first += sd.nports;
	}
	return 0;
}

static ssize_t fpga_online_store(struct device *dev, struct device_attribute *attr,
				 const char *buf, size_t count)
{
	struct x15_jtag *j = dev_get_drvdata(dev);
	bool online;
	int err;

	err = kstrtobool(buf, &online);
	if (err)
		return err;
	mutex_lock(&j->state);
	if (online && !j->serial[0]) {
		err = x15_jtag_bring_online(dev, j);
	} else if (!online && j->serial[0]) {
		/* The ports' driver hangs up whoever has a port open and lets go of the window. */
		x15_jtag_take_offline(j);
	}
	mutex_unlock(&j->state);
	return err ? err : (ssize_t)count;
}
static DEVICE_ATTR_RW(fpga_online);

static struct attribute *x15_jtag_attrs[] = {
	&dev_attr_board_id.attr,
	&dev_attr_board_ids.attr,
	&dev_attr_fpga_boards.attr,
	&dev_attr_fpga_rev.attr,
	&dev_attr_fpga_online.attr,
	NULL
};
ATTRIBUTE_GROUPS(x15_jtag);

static int x15_jtag_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	const struct x15_fpga_platform_data *pd = dev_get_platdata(dev);
	struct x15_jtag *j;
	int err;

	if (!pd)
		return -EINVAL;
	j = devm_kzalloc(dev, sizeof(*j), GFP_KERNEL);
	if (!j)
		return -ENOMEM;
	mutex_init(&j->lock);
	mutex_init(&j->state);
	/* Only the identity registers: the windows as a whole are the ports' driver's to claim.
	 * Board B's and C's are read only once the loader has found those boards. */
	j->boards = 1;
	for (err = 0; err < X15_FPGA_MAX_BOARDS; err++) {
		j->ids[err] = devm_ioremap(dev, pd->window + err * X15_FPGA_BOARD_STRIDE, 4);
		if (!j->ids[err])
			return -ENOMEM;
	}
	err = 0;
	platform_set_drvdata(pdev, j);

	/* The input first: if a line cannot be had, none has been driven. */
	j->tdo = devm_gpiod_get(dev, "tdo", GPIOD_IN);
	if (IS_ERR(j->tdo))
		return dev_err_probe(dev, PTR_ERR(j->tdo), "no TDO line\n");
	j->tck = devm_gpiod_get(dev, "tck", GPIOD_OUT_LOW);
	if (IS_ERR(j->tck))
		return dev_err_probe(dev, PTR_ERR(j->tck), "no TCK line\n");
	j->tms = devm_gpiod_get(dev, "tms", GPIOD_OUT_LOW);
	if (IS_ERR(j->tms))
		return dev_err_probe(dev, PTR_ERR(j->tms), "no TMS line\n");
	j->tdi = devm_gpiod_get(dev, "tdi", GPIOD_OUT_LOW);
	if (IS_ERR(j->tdi))
		return dev_err_probe(dev, PTR_ERR(j->tdi), "no TDI line\n");

	j->misc.minor = MISC_DYNAMIC_MINOR;
	j->misc.name = "x15-jtag";
	j->misc.fops = &x15_jtag_fops;
	j->misc.mode = 0600;
	j->misc.parent = dev;
	err = misc_register(&j->misc);
	if (err)
		return dev_err_probe(dev, err, "cannot register /dev/x15-jtag\n");
	return 0;
}

/*
 * Built in and never unbound: the device's memory and its lines live as long
 * as the system, so a program that has the device open can never be left
 * holding something that was freed. Hence no remove and no unbind in sysfs.
 */
static struct platform_driver x15_jtag_driver = {
	.probe	= x15_jtag_probe,
	.driver	= {
		.name = "x15-jtag",
		.suppress_bind_attrs = true,
		.dev_groups = x15_jtag_groups,
	},
};
builtin_platform_driver(x15_jtag_driver);

MODULE_DESCRIPTION("Lantronix X15 FPGA JTAG port");
MODULE_LICENSE("GPL");
