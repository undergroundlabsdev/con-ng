/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The FPGA's state as the kernel keeps it: files of the X15 JTAG driver in sysfs.
 *   board_id, fpga_rev   the I/O board's identity registers, read from the FPGA window
 *   fpga_online          1 while the serial ports exist; written to bring them up or down
 */
#ifndef CON_NG_FPGA_BOARDID_H
#define CON_NG_FPGA_BOARDID_H

#define BOARD_ID_RS232_16 1	/* "LTX FPGA 16 port RS232 I/O board" */
#define BOARD_ID_RS232_8  2	/* "LTX FPGA 8 port RS232 I/O board" (SLC8) */

/* Read the board id and the FPGA revision. 0, or -1 with *err set. */
int boardid_read(unsigned *board_id, unsigned *fpga_rev, const char **err);

/* 1 if the serial ports are online, 0 if not or if it cannot be told. */
int fpga_is_online(void);

/* Tell the kernel how many I/O boards (FPGAs) the chain has: 0, or -1 with *err (-2 if
 * this kernel has no such file: one that knows one board only). */
int boardid_set_boards(int n, const char **err);

/* The kernel's board count and the boards' ids, with commas ("1,1"): 0, or -1 if this
 * kernel has no such files. */
int boardid_read_boards(unsigned *n, char *ids, size_t cap);

/* Bring the serial ports online (1) or take them offline (0). 0, or -1 with *err set. */
int fpga_set_online(int online, const char **err);

#endif
