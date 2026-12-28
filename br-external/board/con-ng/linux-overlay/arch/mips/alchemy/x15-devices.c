// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the board's devices.
 *
 * The values are the ones the vendor's 2.6.34 kernel uses, read from its
 * binary (con-ng project, handoffs 002 and 003), and each was tried on the
 * hardware with a current kernel before it was put here:
 *
 *  - the internal CompactFlash card, a pata_platform device on the Au1500's
 *    36-bit PC-card window, with no interrupt (the driver polls);
 *  - one I2C bus, bit-banged on GPIO2 lines 1 (SDA) and 2 (SCL), with an
 *    AD7414 temperature sensor, a clock and four 24c01 EEPROMs. The clock is a
 *    MAX6900 at 0x50 on the original boards and a DS1337 at 0x68 on the newer
 *    one (model 97, handoff 007): the product block's model says which, and only
 *    that one is registered;
 *  - the front panel (display and keys) on the static bus at 0x0C000000
 *    (handoff 005; x15-panel.c). Only its first 8 bytes are used.
 *
 * The EEPROMs at 0x54 to 0x56 belong to the I/O board slots and are
 * registered read-only. The one at 0x57 holds the boot loader's record and
 * its passwords: it gets the x15-bootrec driver, which can read the boot bank
 * and count, clear the count and select the bank started next, and
 * deliberately not the generic EEPROM driver.
 *
 * The NOR flash is not registered at all.
 *
 * With PCI: the Au1500's PCI host, for the TI PCI1520 CardBus bridge behind the
 * external PC-card slot (handoff 006: the stock kernel's IRQ map, which is the
 * DB1500's, and its two configuration writes to the bridge).
 */
#include <linux/types.h>
#include <linux/ata_platform.h>	/* needs types.h before it */
#include <linux/etherdevice.h>
#include <linux/gpio/machine.h>
#include <linux/i2c.h>
#include <linux/init.h>
#include <linux/ioport.h>
#include <linux/kernel.h>
#include <linux/platform_data/i2c-gpio.h>
#include <linux/platform_device.h>
#include <linux/printk.h>
#include <linux/property.h>
#include <linux/string.h>
#include <asm/mach-au1x00/au1000.h>
#include <asm/mach-au1x00/au1xxx_eth.h>

#include "x15.h"
#include "x15-cmdline.h"
#include "x15-info-core.h"

#ifdef CONFIG_PCI
#include <linux/pci.h>

/* Slot 12 is the PCI1520 (pin A only); slot 13 has a full row in the stock map. */
static int x15_map_pci_irq(const struct pci_dev *d, u8 slot, u8 pin)
{
	if (slot == 12)
		return pin == 1 ? AU1500_PCI_INTA : -1;
	if (slot == 13) {
		switch (pin) {
		case 1: return AU1500_PCI_INTA;
		case 2: return AU1500_PCI_INTB;
		case 3: return AU1500_PCI_INTC;
		case 4: return AU1500_PCI_INTD;
		}
	}
	return -1;
}

static struct resource x15_pci_resources[] = {
	DEFINE_RES_MEM(AU1500_PCI_PHYS_ADDR, 0x1000),
};

static struct alchemy_pci_platdata x15_pci_info = {
	.board_map_irq = x15_map_pci_irq,
};

static struct platform_device x15_pci_device = {
	.name		= "alchemy-pci",
	.id		= 0,
	.num_resources	= ARRAY_SIZE(x15_pci_resources),
	.resource	= x15_pci_resources,
	.dev		= {
		.platform_data = &x15_pci_info,
	},
};

/*
 * The bridge as the stock kernel leaves it (ti1520_x15_init, handoff 006): two
 * read-modify-writes, System Control (0x80) OR 0x08000000 and Multifunction
 * Routing (0x8C) OR 0x00c00d22. The board's wiring of the multifunction pins is
 * not otherwise known, so the same values are kept.
 *
 * And INTRTIE (System Control bit 29): the second socket (function 1, the top
 * slot) has no interrupt line in the stock map, so a card there got no IRQ and
 * did not work. Tied, both sockets interrupt on INTA (IRQ 9, shared); yenta
 * gives function 1 function 0's IRQ when it finds the tie set.
 */
#define X15_TI_SCR_P2CCLK	0x08000000
#define X15_TI_SCR_INTRTIE	0x20000000
static void x15_ti1520_setup(struct pci_dev *dev)
{
	u32 v;

	pci_read_config_dword(dev, 0x80, &v);
	pci_write_config_dword(dev, 0x80, v | X15_TI_SCR_P2CCLK | X15_TI_SCR_INTRTIE);
	pci_read_config_dword(dev, 0x8c, &v);
	pci_write_config_dword(dev, 0x8c, v | 0x00c00d22);
	dev_info(&dev->dev, "X15: PCI1520 set up as the stock firmware does, interrupts tied\n");
}

/*
 * Not a PCI fixup: those run only with CONFIG_PCI_QUIRKS, which is off for room.
 * The bus is scanned when the PCI host is registered (arch_initcall, above); the
 * socket driver (yenta) is a module loaded much later, so a late initcall comes
 * between the two.
 */
static int __init x15_ti1520_init(void)
{
	struct pci_dev *dev = NULL;

	while ((dev = pci_get_device(PCI_VENDOR_ID_TI, PCI_DEVICE_ID_TI_1520, dev)))
		x15_ti1520_setup(dev);
	return 0;
}
late_initcall(x15_ti1520_init);
#endif

static struct resource x15_cf_resources[] = {
	DEFINE_RES_MEM(0xf00000000ULL, 0x39),	/* command block */
	DEFINE_RES_MEM(0xf00000206ULL, 1),	/* control */
};

static struct pata_platform_info x15_cf_info = {
	.ioport_shift = 0,
};

static struct platform_device x15_cf_device = {
	.name		= "pata_platform",
	.id		= -1,
	.resource	= x15_cf_resources,
	.num_resources	= ARRAY_SIZE(x15_cf_resources),
	.dev		= {
		.platform_data = &x15_cf_info,
	},
};

#if IS_ENABLED(CONFIG_I2C)
static struct gpiod_lookup_table x15_i2c_gpios = {
	.dev_id = "i2c-gpio.0",
	.table = {
		GPIO_LOOKUP_IDX("alchemy-gpio2", 1, NULL, 0, GPIO_ACTIVE_HIGH | GPIO_OPEN_DRAIN),
		GPIO_LOOKUP_IDX("alchemy-gpio2", 2, NULL, 1, GPIO_ACTIVE_HIGH | GPIO_OPEN_DRAIN),
		{ }
	},
};

static struct i2c_gpio_platform_data x15_i2c_data = {
	.udelay		= 5,		/* 100 kHz */
	.timeout	= HZ / 10,
};

static struct platform_device x15_i2c_device = {
	.name	= "i2c-gpio",
	.id	= 0,
	.dev	= {
		.platform_data = &x15_i2c_data,
	},
};

#endif /* CONFIG_I2C */

#ifdef CONFIG_X15_FPGA
/*
 * The JTAG port of the I/O board's FPGA, on four more lines of the same GPIO
 * block (x15-jtag.c). Line 4 is the chip's output; 5, 6 and 7 are driven.
 */
static struct gpiod_lookup_table x15_jtag_gpios = {
	.dev_id = "x15-jtag",
	.table = {
		GPIO_LOOKUP("alchemy-gpio2", 4, "tdo", GPIO_ACTIVE_HIGH),
		GPIO_LOOKUP("alchemy-gpio2", 5, "tdi", GPIO_ACTIVE_HIGH),
		GPIO_LOOKUP("alchemy-gpio2", 6, "tck", GPIO_ACTIVE_HIGH),
		GPIO_LOOKUP("alchemy-gpio2", 7, "tms", GPIO_ACTIVE_HIGH),
		{ }
	},
};

/* The FPGA's register window (one I/O board) and its interrupt, the Au1500's GPIO 0 input. */
static struct x15_fpga_platform_data x15_fpga_data = {
	.window		= 0x0d000000,
	.window_size	= 0x4000,
	.irq		= AU1000_INTC1_INT_BASE,
};

static struct platform_device x15_jtag_device = {
	.name	= "x15-jtag",
	.id	= -1,
	.dev	= {
		.platform_data = &x15_fpga_data,
	},
};
#endif /* CONFIG_X15_FPGA */


#if IS_ENABLED(CONFIG_I2C)
static const struct property_entry x15_slot_eeprom_props[] = {
	PROPERTY_ENTRY_BOOL("read-only"),
	{ }
};

/* One node per device: a software node belongs to a single device. */
static const struct software_node x15_slot_eeprom_nodes[] = {
	{ .properties = x15_slot_eeprom_props },
	{ .properties = x15_slot_eeprom_props },
	{ .properties = x15_slot_eeprom_props },
};

static struct i2c_board_info x15_i2c_chips[] __initdata = {
	{ I2C_BOARD_INFO("ad7414", 0x48) },
	{ I2C_BOARD_INFO("24c01", 0x54), .swnode = &x15_slot_eeprom_nodes[0] },
	{ I2C_BOARD_INFO("24c01", 0x55), .swnode = &x15_slot_eeprom_nodes[1] },
	{ I2C_BOARD_INFO("24c01", 0x56), .swnode = &x15_slot_eeprom_nodes[2] },
	{ I2C_BOARD_INFO("x15-bootrec", 0x57) },
};

/* The clock: one of the two, by the board (x15_info_rtc_ds1337). */
static struct i2c_board_info x15_rtc_max6900 __initdata = { I2C_BOARD_INFO("max6900", 0x50) };
static struct i2c_board_info x15_rtc_ds1337 __initdata = { I2C_BOARD_INFO("ds1337", 0x68) };
#endif /* CONFIG_I2C */


static struct resource x15_panel_res[] = {
	DEFINE_RES_MEM_NAMED(0x0c000000, 0x8, "x15-panel"),
};

static struct platform_device x15_panel_device = {
	.name		= "x15-panel",
	.id		= -1,
	.num_resources	= ARRAY_SIZE(x15_panel_res),
	.resource	= x15_panel_res,
};

static struct platform_device *x15_devices[] __initdata = {
	&x15_cf_device,
#if IS_ENABLED(CONFIG_I2C)
	&x15_i2c_device,
#endif
#ifdef CONFIG_X15_FPGA
	&x15_jtag_device,
#endif
	&x15_panel_device,
#ifdef CONFIG_PCI
	&x15_pci_device,
#endif
};

/*
 * The common Alchemy code gives the second Ethernet port the first port's
 * address plus one. U-Boot passes the real one as eth1addr=. Called from
 * board_setup(): the common code registers both ports in an arch_initcall
 * that runs before any initcall of the board.
 */
void __init x15_eth_setup(void)
{
	static struct au1000_eth_platform_data cfg __initdata = {
		.phy1_search_mac0 = 1,		/* the default this replaces */
	};
	unsigned char mac[ETH_ALEN];

	if (x15_cmdline_get_mac(x15_fw_cmdline(), "eth1addr=", mac) || !is_valid_ether_addr(mac))
		return;
	memcpy(cfg.mac, mac, ETH_ALEN);
	au1xxx_override_eth_cfg(1, &cfg);
	pr_info("X15: second port address from eth1addr=%pM\n", mac);
}

static int __init x15_devices_init(void)
{
#if IS_ENABLED(CONFIG_I2C)
	gpiod_add_lookup_table(&x15_i2c_gpios);
	i2c_register_board_info(0, x15_i2c_chips, ARRAY_SIZE(x15_i2c_chips));
	if (x15_info_rtc_ds1337(x15_info_get())) {
		i2c_register_board_info(0, &x15_rtc_ds1337, 1);
		pr_info("X15: clock: DS1337 at I2C 0x68 (newer board)\n");
	} else {
		i2c_register_board_info(0, &x15_rtc_max6900, 1);
		pr_info("X15: clock: MAX6900 at I2C 0x50\n");
	}
#endif
#ifdef CONFIG_X15_FPGA
	gpiod_add_lookup_table(&x15_jtag_gpios);
#endif
	return platform_add_devices(x15_devices, ARRAY_SIZE(x15_devices));
}
arch_initcall(x15_devices_init);
