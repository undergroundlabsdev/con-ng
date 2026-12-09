// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15: the product block (con-ng project, handoffs 004 and 007). The stock
 * firmware keeps the unit's name, model, MAC addresses and port count in 112 bytes of
 * NOR flash at 0xBFC60004. It is read once at start and trusted only when its first
 * MAC is the one the boot loader gave for eth0 (x15-info-core.c); then the model, the
 * port count and the hardware revision are offered in /sys/firmware/x15/. Without a
 * block that matches, nothing is offered, and the system takes the unit for the
 * original hardware (an SLC with PC-card slots, as the stock firmware does for any
 * model outside 49-97).
 */
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>

#include "x15.h"
#include "x15-cmdline.h"
#include "x15-info-core.h"

#define X15_INFO_PHYS	0x1FC60004

static struct x15_info info;

static ssize_t model_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return sysfs_emit(buf, "%u\n", info.model);
}
static ssize_t nports_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return sysfs_emit(buf, "%u\n", info.nports);
}
static ssize_t hardware_revision_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return sysfs_emit(buf, "%u\n", info.hardware_revision);
}
static struct kobj_attribute model_attr = __ATTR_RO(model);
static struct kobj_attribute nports_attr = __ATTR_RO(nports);
static struct kobj_attribute hardware_revision_attr = __ATTR_RO(hardware_revision);
static struct attribute *x15_info_attrs[] = {
	&model_attr.attr, &nports_attr.attr, &hardware_revision_attr.attr, NULL,
};
static const struct attribute_group x15_info_group = { .attrs = x15_info_attrs };

static int __init x15_info_init(void)
{
	unsigned char blk[X15_INFO_LEN], mac[6];
	const unsigned char *m = NULL;
	struct kobject *kobj;
	void __iomem *p;
	unsigned int i;

	p = ioremap(X15_INFO_PHYS, X15_INFO_LEN);
	if (!p)
		return 0;
	for (i = 0; i < X15_INFO_LEN; i++)
		blk[i] = __raw_readb(p + i);
	iounmap(p);
	if (!x15_cmdline_get_mac(x15_fw_cmdline(), "ethaddr=", mac))
		m = mac;
	if (x15_info_parse(blk, m, &info)) {
		pr_info("X15: no product block that matches this unit: taken for the original hardware\n");
		return 0;
	}
	pr_info("X15: model %u, %u ports, hardware revision %u%s\n", info.model, info.nports,
		info.hardware_revision, x15_info_newhw(&info) ? " (newer board)" :
		x15_info_usb(&info) ? " (USB port)" : "");
	kobj = kobject_create_and_add("x15", firmware_kobj);
	if (!kobj || sysfs_create_group(kobj, &x15_info_group))
		pr_warn("X15: the product block could not be offered in /sys/firmware/x15\n");
	return 0;
}
device_initcall(x15_info_init);
