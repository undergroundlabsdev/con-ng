/* SPDX-License-Identifier: GPL-2.0-only */
/* tusb.h: a made-up sysfs with USB adapters in it, as the kernel lays it out (Go's tree in
 * usbport_test.go). After t.h. */
#ifndef CONSOLE_C_TESTS_TUSB_H
#define CONSOLE_C_TESTS_TUSB_H

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct tusb {
	const char *path, *iface, *vendor, *product, *serial, *text, *driver;
};

static __attribute__((unused)) const struct tusb
	cisco = {"1-1.2", "00", "05a6", "0009", "ABC123", "Cisco USB Console", "cdc_acm"},
	ftdi = {"1-1.4", "00", "0403", "6001", NULL, "FT232R USB UART", "ftdi_sio"};

static int tusb_num;

/* snprintf, the end of a text too long for p cut off (noinline: gcc guesses at the lengths). */
static __attribute__((unused, noinline)) void tusb_path(char *p, size_t len, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(p, len, fmt, ap);
	va_end(ap);
}

static __attribute__((unused)) void tusb_mkdirs(const char *path)
{
	char p[4096];
	tusb_path(p, sizeof p, "%s", path);
	for (char *s = p + 1; *s != '\0'; s++) {
		if (*s == '/') {
			*s = '\0';
			mkdir(p, 0755);
			*s = '/';
		}
	}
	mkdir(p, 0755);
}

static __attribute__((unused)) void tusb_put(const char *dir, const char *name, const char *text)
{
	char p[4200];
	tusb_path(p, sizeof p, "%s/%s", dir, name);
	FILE *f = fopen(p, "w");
	if (f != NULL) {
		fprintf(f, "%s\n", text);
		fclose(f);
	}
}

static __attribute__((unused)) void tusb_put_dev(const char *sys, const char *path, const char *name, const char *text)
{
	char dir[4200];
	tusb_path(dir, sizeof dir, "%s/devices/pci/usb1/%s", sys, path);
	tusb_put(dir, name, text);
}

/* An empty sysfs at sys, with a tty that is no adapter. */
static __attribute__((unused)) void tusb_tree(const char *sys)
{
	char p[4096];
	tusb_path(p, sizeof p, "%s/devices/virtual/tty/ttyS0", sys);
	tusb_mkdirs(p);
	tusb_path(p, sizeof p, "%s/class/tty", sys);
	tusb_mkdirs(p);
	tusb_path(p, sizeof p, "%s/class/tty/ttyS0", sys);
	(void)!symlink("../../devices/virtual/tty/ttyS0", p);
}

/* Plug it in as node ("ttyUSB0"). */
static __attribute__((unused)) void tusb_plug(const char *sys, const char *node, struct tusb d)
{
	char dev[1024], ifc[1200], dir[1300], p[1500], q[1500], t[64];
	const char *iface = d.iface != NULL ? d.iface : "00";
	struct stat st;
	tusb_num++;
	tusb_path(dev, sizeof dev, "%s/devices/pci/usb1/%s", sys, d.path);
	tusb_path(ifc, sizeof ifc, "%s/%s:1.%s", dev, d.path, iface);
	tusb_path(dir, sizeof dir, "%s%s%s", ifc, strncmp(node, "ttyUSB", 6) == 0 ? "/" : "",
		 strncmp(node, "ttyUSB", 6) == 0 ? node : "");
	tusb_path(p, sizeof p, "%s/tty/%s", dir, node);
	tusb_mkdirs(p);
	tusb_path(q, sizeof q, "%s/device", p);
	(void)!symlink(dir, q);
	tusb_path(q, sizeof q, "%s/devnum", dev);
	if (stat(q, &st) != 0) {
		tusb_path(t, sizeof t, "%d", tusb_num);
		tusb_put(dev, "devnum", t);
	}
	tusb_put(dev, "idVendor", d.vendor);
	tusb_put(dev, "idProduct", d.product);
	if (d.serial != NULL)
		tusb_put(dev, "serial", d.serial);
	if (d.text != NULL)
		tusb_put(dev, "product", d.text);
	tusb_put(ifc, "bInterfaceNumber", iface);
	tusb_path(q, sizeof q, "%s/driver", ifc);
	tusb_path(t, sizeof t, "../../../bus/usb/drivers/%s", d.driver);
	(void)!symlink(t, q);
	tusb_path(q, sizeof q, "%s/class/tty/%s", sys, node);
	(void)!symlink(p, q);
}

static __attribute__((unused)) void tusb_pull(const char *sys, const char *node, const char *path)
{
	char p[4096], cmd[4200];
	tusb_path(p, sizeof p, "%s/class/tty/%s", sys, node);
	unlink(p);
	tusb_path(cmd, sizeof cmd, "rm -r '%s/devices/pci/usb1/%s'", sys, path);
	(void)!system(cmd);
}

#endif
