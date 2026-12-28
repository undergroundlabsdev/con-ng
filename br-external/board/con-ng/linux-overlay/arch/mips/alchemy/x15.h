/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_H
#define __X15_H

/* The command line as the firmware (or the kernel that ran kexec) passed it. */
const char *x15_fw_cmdline(void);

/* Whether the firmware said that its flash is 4 MiB at 0xBFC00000 (flash_start=, flash_size=). */
bool x15_fw_flash_4m(void);

/*
 * The board flash back to reading, if a write of the master key was cut short
 * (x15-keyflash.c); nothing is sent to it otherwise. Any context.
 */
#ifdef CONFIG_X15_KEYFLASH
void x15_keyflash_quiet(void);
#else
static inline void x15_keyflash_quiet(void) { }
#endif

/* Give the second Ethernet port the address from eth1addr= (x15-devices.c). */
void x15_eth_setup(void);

/*
 * The product block (x15-info.c), read once on first use: NULL when no block matches this
 * unit, which is then taken for the original hardware.
 */
struct x15_info;
const struct x15_info *x15_info_get(void);

/*
 * The power supplies' bits in the front panel's key byte (x15-panel.c): X15_PANEL_SUPPLY_A
 * and _B while that supply has failed, or -ENODEV without a panel. For the models with two
 * supplies alone: the caller asks x15_info_supplies() first. May sleep.
 */
int x15_panel_supplies_failed(void);

/*
 * The I/O board's FPGA, for the x15-jtag driver: where its register window is
 * and which interrupt it raises. The serial ports' device is made from these
 * once the FPGA holds its design.
 */
struct x15_fpga_platform_data {
	unsigned long window;		/* physical address, of board A */
	unsigned long window_size;
	int irq;			/* board A's; board k's is irq + k */
};

/* One I/O board's ports, for the x15-serial driver: ttyM(first_line) on, nports of them. */
struct x15_serial_platform_data {
	unsigned int first_line;
	unsigned int nports;
};

#endif
