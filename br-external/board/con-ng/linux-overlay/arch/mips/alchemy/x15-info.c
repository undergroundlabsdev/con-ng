// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15: the product block (con-ng project, handoffs 004 and 007). The stock
 * firmware keeps the unit's name, model, MAC addresses and port count in 112 bytes of
 * NOR flash at 0xBFC60004. It is read once at start and trusted only when its first
 * MAC is the one the boot loader gave for eth0 (x15-info-core.c); then the model, the
 * port count and the hardware revision are offered in /sys/firmware/x15/. Without a
 * block that matches, nothing is offered, and the system takes the unit for the
 * original hardware (an SLC with PC-card slots, as the stock firmware does for any
 * model outside 49-97). The board code asks for the block earlier, to pick the clock it
 * registers (x15-devices.c): it is read on that first use and kept.
 *
 * On the newer board (model 97) the stock kernel also reads two inputs, GPIO1 pins 7 and 8,
 * which tell a FAILED AC inlet: 1 means that the inlet has failed, 0 that it is good. Pin 7
 * (ac_inlet1) is the secondary inlet, pin 8 (ac_inlet2) the primary one (the stock driver
 * puts them where the other models' supplies B and A are). They are offered as they read,
 * on that board only, made inputs as the stock reader makes them and never driven.
 *
 * The power supplies, the same way on every model (x15_info_supplies): "supplies" says what
 * the model has, "ac" or "dc" (two supplies, read from the front panel's key byte), "inlets"
 * (model 97) or "single" (one supply, which nothing watches: the SLC16); on all but the last,
 * supply_a_failed and supply_b_failed are 1 while that supply has failed (on model 97 A is
 * the primary inlet and B the secondary). Read once per read of the file: a program that
 * watches them debounces. From the stock firmware's code; not checked on a unit with two
 * supplies.
 */
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <asm/mach-au1x00/au1000.h>
#include <asm/mach-au1x00/gpio-au1000.h>

#include "x15.h"
#include "x15-cmdline.h"
#include "x15-info-core.h"
#include "x15-panel-core.h"

#define X15_INFO_PHYS	0x1FC60004

#define X15_AC_INLET1_GPIO	7	/* the secondary inlet: 1 = failed */
#define X15_AC_INLET2_GPIO	8	/* the primary inlet: 1 = failed */

static struct x15_info info;
static bool info_read, info_ok;

const struct x15_info *x15_info_get(void)
{
	unsigned char blk[X15_INFO_LEN], mac[6];
	const unsigned char *m = NULL;
	void __iomem *p;
	unsigned int i;

	if (info_read)
		return info_ok ? &info : NULL;
	info_read = true;
	p = ioremap(X15_INFO_PHYS, X15_INFO_LEN);
	if (!p)
		return NULL;
	for (i = 0; i < X15_INFO_LEN; i++)
		blk[i] = __raw_readb(p + i);
	iounmap(p);
	if (!x15_cmdline_get_mac(x15_fw_cmdline(), "ethaddr=", mac))
		m = mac;
	info_ok = !x15_info_parse(blk, m, &info);
	return info_ok ? &info : NULL;
}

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

static ssize_t supplies_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	static const char *const names[] = {
		[X15_SUPPLIES_SINGLE] = "single",
		[X15_SUPPLIES_AC] = "ac",
		[X15_SUPPLIES_DC] = "dc",
		[X15_SUPPLIES_INLETS] = "inlets",
	};

	return sysfs_emit(buf, "%s\n", names[x15_info_supplies(&info)]);
}
static struct kobj_attribute supplies_attr = __ATTR_RO(supplies);

static struct attribute *x15_info_attrs[] = {
	&model_attr.attr, &nports_attr.attr, &hardware_revision_attr.attr, &supplies_attr.attr, NULL,
};
static const struct attribute_group x15_info_group = { .attrs = x15_info_attrs };

static ssize_t ac_inlet1_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return sysfs_emit(buf, "%d\n", alchemy_gpio1_get_value(X15_AC_INLET1_GPIO) ? 1 : 0);
}
static ssize_t ac_inlet2_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return sysfs_emit(buf, "%d\n", alchemy_gpio1_get_value(X15_AC_INLET2_GPIO) ? 1 : 0);
}
static struct kobj_attribute ac_inlet1_attr = __ATTR_RO(ac_inlet1);
static struct kobj_attribute ac_inlet2_attr = __ATTR_RO(ac_inlet2);
static struct attribute *x15_inlet_attrs[] = { &ac_inlet1_attr.attr, &ac_inlet2_attr.attr, NULL };
static const struct attribute_group x15_inlet_group = { .attrs = x15_inlet_attrs };

/* A supply's failure: from the inlet's pin on model 97, else the panel's bit. */
static ssize_t supply_failed(char *buf, unsigned int pin, unsigned int bit)
{
	int v;

	if (x15_info_supplies(&info) == X15_SUPPLIES_INLETS)
		return sysfs_emit(buf, "%d\n", alchemy_gpio1_get_value(pin) ? 1 : 0);
	v = x15_panel_supplies_failed();
	if (v < 0)
		return v;
	return sysfs_emit(buf, "%d\n", v & bit ? 1 : 0);
}
static ssize_t supply_a_failed_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return supply_failed(buf, X15_AC_INLET2_GPIO, X15_PANEL_SUPPLY_A);
}
static ssize_t supply_b_failed_show(struct kobject *k, struct kobj_attribute *a, char *buf)
{
	return supply_failed(buf, X15_AC_INLET1_GPIO, X15_PANEL_SUPPLY_B);
}
static struct kobj_attribute supply_a_failed_attr = __ATTR_RO(supply_a_failed);
static struct kobj_attribute supply_b_failed_attr = __ATTR_RO(supply_b_failed);
static struct attribute *x15_supply_attrs[] = { &supply_a_failed_attr.attr, &supply_b_failed_attr.attr, NULL };
static const struct attribute_group x15_supply_group = { .attrs = x15_supply_attrs };

static int __init x15_info_init(void)
{
	struct kobject *kobj;

	if (!x15_info_get()) {
		pr_info("X15: no product block that matches this unit: taken for the original hardware\n");
		return 0;
	}
	pr_info("X15: model %u, %u ports, hardware revision %u%s\n", info.model, info.nports,
		info.hardware_revision, x15_info_newhw(&info) ? " (newer board)" :
		x15_info_usb(&info) ? " (USB port)" : "");
	kobj = kobject_create_and_add("x15", firmware_kobj);
	if (!kobj || sysfs_create_group(kobj, &x15_info_group))
		pr_warn("X15: the product block could not be offered in /sys/firmware/x15\n");
	if (kobj && x15_info_newhw(&info)) {
		alchemy_gpio1_direction_input(X15_AC_INLET1_GPIO);
		alchemy_gpio1_direction_input(X15_AC_INLET2_GPIO);
		if (sysfs_create_group(kobj, &x15_inlet_group))
			pr_warn("X15: the AC inlet inputs could not be offered\n");
	}
	/* After the pins are inputs: the files read them. */
	if (kobj && x15_info_supplies(&info) != X15_SUPPLIES_SINGLE && sysfs_create_group(kobj, &x15_supply_group))
		pr_warn("X15: the power supplies' state could not be offered\n");
	return 0;
}
device_initcall(x15_info_init);
