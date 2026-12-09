/* SPDX-License-Identifier: GPL-2.0-only */
/* The JTAG lines through the X15 kernel's JTAG driver, /dev/x15-jtag. */
#ifndef CON_NG_FPGA_PINS_X15JTAG_H
#define CON_NG_FPGA_PINS_X15JTAG_H

#include <signal.h>

#include "jtag.h"

/* Set (by a signal handler) to make every later operation fail. */
extern volatile sig_atomic_t pins_x15jtag_stop;

/* Take the device: one holder at a time. 0, or -1 with *err set. */
int pins_x15jtag_open(struct jtag_pins *p, const char **err);

/* Give it back. The kernel keeps the lines driven at their last levels (TCK low). */
void pins_x15jtag_close(struct jtag_pins *p);

#endif
