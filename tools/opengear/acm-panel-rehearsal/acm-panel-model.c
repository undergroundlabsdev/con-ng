// SPDX-License-Identifier: GPL-2.0-only
/*
 * For the rehearsal in QEMU only (tools/opengear/acm-flash-rehearsal): the ACM7000's Erase button and lights, which
 * QEMU's machine has not. The button is an input device as gpio-keys makes it, held or not as the parameter
 * "pressed" says (on the kernel's command line: from the start). Another device has the same key and is always
 * pressed: a USB keyboard with something resting on it. The lights count how often they are set.
 */
#include <linux/input.h>
#include <linux/leds.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/platform_device.h>

static struct input_dev *button;
static bool pressed;

static int pressed_set(const char *val, const struct kernel_param *kp)
{
	int err = param_set_bool(val, kp);

	if (!err && button) {
		input_report_key(button, KEY_RESTART, pressed);
		input_sync(button);
	}
	return err;
}
static const struct kernel_param_ops pressed_ops = { .set = pressed_set, .get = param_get_bool };
module_param_cb(pressed, &pressed_ops, &pressed, 0600);

static unsigned int sets;
module_param(sets, uint, 0400);

static void light(struct led_classdev *c, enum led_brightness b)
{
	sets++;
}

static struct led_classdev lights[] = {
	{ .name = "acm7000:green:power", .brightness = 1 },
	{ .name = "acm7000:green:heartbeat", .default_trigger = "heartbeat" },
	{ .name = "acm7000:green:serial", .default_trigger = "serial" },
	{ .name = "acm7000:green:service" },
};

static struct input_dev *key(struct device *dev, const char *name, const char *phys, int bus)
{
	struct input_dev *i = devm_input_allocate_device(dev);

	if (!i)
		return NULL;
	i->name = name;
	i->phys = phys;
	i->id.bustype = bus;
	input_set_capability(i, EV_KEY, KEY_RESTART);
	return input_register_device(i) ? NULL : i;
}

static int __init model_init(void)
{
	struct platform_device *p = platform_device_register_simple("acm-panel-model", -1, NULL, 0);
	struct input_dev *other;
	int i;

	if (IS_ERR(p))
		return PTR_ERR(p);
	other = key(&p->dev, "gpio-keys", "usb-1/input0", BUS_USB);
	button = key(&p->dev, "gpio-keys", "gpio-keys/input0", BUS_HOST);
	if (!other || !button)
		return -ENOMEM;
	input_report_key(other, KEY_RESTART, 1);
	input_sync(other);
	input_report_key(button, KEY_RESTART, pressed);
	input_sync(button);
	for (i = 0; i < ARRAY_SIZE(lights); i++) {
		lights[i].brightness_set = light;
		lights[i].max_brightness = 1;
		if (led_classdev_register(&p->dev, &lights[i]))
			return -ENODEV;
	}
	return 0;
}
late_initcall(model_init);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("The ACM7000's Erase button and lights, for a rehearsal");
