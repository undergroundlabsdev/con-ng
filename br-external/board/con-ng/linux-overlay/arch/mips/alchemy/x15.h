/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_H
#define __X15_H

/* The command line as the firmware (or the kernel that ran kexec) passed it. */
const char *x15_fw_cmdline(void);

/* Give the second Ethernet port the address from eth1addr= (x15-devices.c). */
void x15_eth_setup(void);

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
