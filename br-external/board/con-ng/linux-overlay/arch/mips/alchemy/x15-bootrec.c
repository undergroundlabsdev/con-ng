// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): I2C driver for the boot loader's boot
 * record, on the 24c01 EEPROM at address 0x57.
 *
 * It shows the current boot bank and the boot count, and it can set the count
 * to 0, which is how a system tells U-Boot 1.1.5.L10 that it started, and
 * select the bank the boot loader starts next, as its "bootsel" does, and
 * show the chip's last 36 bytes, which the boot loader does not use (see
 * x15-bootrec-core.c). That is all: the chip also holds the boot loader's
 * passwords, which this driver never reads or writes, and the generic EEPROM
 * driver is deliberately not bound to this address, so nothing else on the
 * chip can be written from here.
 *
 *   /sys/bus/i2c/devices/0-0057/bank         1 or 2
 *   /sys/bus/i2c/devices/0-0057/boot_count   starts since the last confirmation
 *   /sys/bus/i2c/devices/0-0057/confirm      write "1" to set the count to 0
 *   /sys/bus/i2c/devices/0-0057/select       write "1" or "2": the bank started
 *                                            next, with the count set to 0
 *   /sys/bus/i2c/devices/0-0057/spare        bytes 92-127 as 72 hex digits (read only)
 */
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/i2c.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/sysfs.h>

#include "x15-bootrec-core.h"

struct x15_bootrec_dev {
	struct mutex lock;		/* one transaction with the chip at a time */
	struct x15_bootrec_io io;
};

static int x15_bootrec_i2c_read(void *ctx, unsigned int off, unsigned char *buf,
				unsigned int len)
{
	struct i2c_client *client = ctx;
	u8 addr = off;
	struct i2c_msg msgs[] = {
		{ .addr = client->addr, .len = 1, .buf = &addr },
		{ .addr = client->addr, .flags = I2C_M_RD, .len = len, .buf = buf },
	};

	return i2c_transfer(client->adapter, msgs, 2) == 2 ? 0 : -EIO;
}

/* Four bytes at OFF (the bank word or the count), in one transfer; then waits for the chip. */
static int x15_bootrec_i2c_write4(struct i2c_client *client, unsigned int off,
				  const unsigned char *buf)
{
	u8 out[5], probe;
	struct i2c_msg msg = { .addr = client->addr, .len = sizeof(out), .buf = out };
	int tries;

	out[0] = off;
	memcpy(out + 1, buf, 4);
	if (i2c_transfer(client->adapter, &msg, 1) != 1)
		return -EIO;

	/* The chip does not answer while it stores the bytes, 10 ms at most. */
	for (tries = 0; tries < 25; tries++) {
		usleep_range(2000, 2500);
		if (!x15_bootrec_i2c_read(client, X15_BOOTREC_COUNT_OFF, &probe, 1))
			return 0;
	}
	return -EIO;
}

static int x15_bootrec_i2c_write(void *ctx, unsigned int off, const unsigned char *buf,
				 unsigned int len)
{
	static const u8 zero[4];
	struct i2c_client *client = ctx;
	int err;

	/*
	 * The core asks for these two writes only, and this checks the bytes too:
	 * confirm (offset 60: four zero bytes) and select (offset 56: 1 or 2 as a
	 * little-endian word, then four zero bytes). Nothing else leaves this
	 * function.
	 */
	if (off == X15_BOOTREC_COUNT_OFF && len == 4) {
		if (memcmp(buf, zero, 4))
			return -EINVAL;
		return x15_bootrec_i2c_write4(client, off, buf);
	}
	if (off != X15_BOOTREC_BANK_OFF || len != 8)
		return -EINVAL;
	if ((buf[0] != 1 && buf[0] != 2) || memcmp(buf + 1, zero, 3) || memcmp(buf + 4, zero, 4))
		return -EINVAL;

	/*
	 * Select goes out as two aligned 4-byte writes, as the boot loader's own
	 * writer sends everything: a 24c01's page can be as small as four bytes,
	 * and eight bytes in one transfer would then wrap onto the bank word. The
	 * count first: cut off between the two, the chip holds the old bank with a
	 * count of 0, which is a confirm, not a half-made choice.
	 */
	err = x15_bootrec_i2c_write4(client, X15_BOOTREC_COUNT_OFF, buf + 4);
	if (!err)
		err = x15_bootrec_i2c_write4(client, X15_BOOTREC_BANK_OFF, buf);
	return err;
}

static int x15_bootrec_get(struct device *dev, struct x15_bootrec *rec)
{
	struct x15_bootrec_dev *br = dev_get_drvdata(dev);
	int err;

	mutex_lock(&br->lock);
	err = x15_bootrec_read(&br->io, rec);
	mutex_unlock(&br->lock);
	return err;
}

static ssize_t bank_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_bootrec rec;

	if (x15_bootrec_get(dev, &rec))
		return -EIO;
	return sysfs_emit(buf, "%u\n", rec.bank);
}
static DEVICE_ATTR_RO(bank);

static ssize_t boot_count_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_bootrec rec;

	if (x15_bootrec_get(dev, &rec))
		return -EIO;
	return sysfs_emit(buf, "%u\n", rec.count);
}
static DEVICE_ATTR_RO(boot_count);

static ssize_t spare_show(struct device *dev, struct device_attribute *attr, char *buf)
{
	struct x15_bootrec_dev *br = dev_get_drvdata(dev);
	unsigned char spare[X15_BOOTREC_SPARE_LEN];
	char hex[2 * X15_BOOTREC_SPARE_LEN + 1];
	int err;

	mutex_lock(&br->lock);
	err = x15_bootrec_read_spare(&br->io, spare);
	mutex_unlock(&br->lock);
	if (err)
		return -EIO;
	x15_bootrec_spare_hex(spare, hex);
	return sysfs_emit(buf, "%s\n", hex);
}
static DEVICE_ATTR_RO(spare);

static ssize_t confirm_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct x15_bootrec_dev *br = dev_get_drvdata(dev);
	struct x15_bootrec rec = { 0, 0 };
	int err;

	if (!sysfs_streq(buf, "1"))
		return -EINVAL;

	mutex_lock(&br->lock);
	err = x15_bootrec_read(&br->io, &rec);
	if (!err)
		err = x15_bootrec_confirm(&br->io);
	mutex_unlock(&br->lock);

	switch (err) {
	case 0:
		dev_info(dev, "boot count cleared (was %u)\n", rec.count);
		return count;
	case X15_BOOTREC_EFORMAT:
		dev_err(dev, "boot count not cleared: record not recognised, nothing written\n");
		break;
	case X15_BOOTREC_EVERIFY:
		dev_err(dev, "boot count not cleared: it did not read back as 0\n");
		break;
	default:
		dev_err(dev, "boot count not cleared: transfer failed\n");
		break;
	}
	return -EIO;
}
static DEVICE_ATTR_WO(confirm);

static ssize_t select_store(struct device *dev, struct device_attribute *attr,
			    const char *buf, size_t count)
{
	struct x15_bootrec_dev *br = dev_get_drvdata(dev);
	struct x15_bootrec rec = { 0, 0 };
	unsigned int bank;
	int err;

	if (sysfs_streq(buf, "1"))
		bank = 1;
	else if (sysfs_streq(buf, "2"))
		bank = 2;
	else
		return -EINVAL;

	mutex_lock(&br->lock);
	err = x15_bootrec_read(&br->io, &rec);
	if (!err)
		err = x15_bootrec_select(&br->io, bank);
	mutex_unlock(&br->lock);

	switch (err) {
	case 0:
		dev_info(dev, "next start: bank %u (was %u, count %u)\n", bank, rec.bank, rec.count);
		return count;
	case X15_BOOTREC_EFORMAT:
		dev_err(dev, "bank %u not selected: record not recognised, nothing written\n", bank);
		break;
	case X15_BOOTREC_EVERIFY:
		dev_err(dev, "bank %u not selected: the record did not read back as written\n", bank);
		break;
	default:
		dev_err(dev, "bank %u not selected: transfer failed\n", bank);
		break;
	}
	return -EIO;
}
static DEVICE_ATTR_WO(select);

static struct attribute *x15_bootrec_attrs[] = {
	&dev_attr_bank.attr,
	&dev_attr_boot_count.attr,
	&dev_attr_confirm.attr,
	&dev_attr_select.attr,
	&dev_attr_spare.attr,
	NULL
};
ATTRIBUTE_GROUPS(x15_bootrec);

static int x15_bootrec_probe(struct i2c_client *client)
{
	struct x15_bootrec_dev *br;
	struct x15_bootrec rec;

	br = devm_kzalloc(&client->dev, sizeof(*br), GFP_KERNEL);
	if (!br)
		return -ENOMEM;
	mutex_init(&br->lock);
	br->io.read = x15_bootrec_i2c_read;
	br->io.write = x15_bootrec_i2c_write;
	br->io.ctx = client;
	i2c_set_clientdata(client, br);

	if (!x15_bootrec_read(&br->io, &rec))
		dev_info(&client->dev, "bank %u, boot count %u\n", rec.bank, rec.count);
	else
		dev_warn(&client->dev, "record not recognised\n");
	return 0;
}

static const struct i2c_device_id x15_bootrec_ids[] = {
	{ "x15-bootrec" },
	{ }
};

static struct i2c_driver x15_bootrec_driver = {
	.driver = {
		.name = "x15-bootrec",
		.dev_groups = x15_bootrec_groups,
	},
	.probe = x15_bootrec_probe,
	.id_table = x15_bootrec_ids,
};
builtin_i2c_driver(x15_bootrec_driver);
