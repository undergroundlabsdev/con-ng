/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * syslabel: what a person sees a port called by, as the Go service's
 * console/internal/portlabel: a serial port's number, a defined system's NET-A to NET-P
 * (numbers 101 to 116), a USB console's USB-1 to USB-16 (201 to 216). Files, URLs, the JSON and the SSH gate keep the number.
 */
#ifndef CONSOLE_C_SYSLABEL_H
#define CONSOLE_C_SYSLABEL_H

#include <stdbool.h>

#define SYS_FIRST 101
#define SYS_LAST 116
#define SYS_MAX (SYS_LAST - SYS_FIRST + 1)
#define USB_FIRST 201
#define USB_LAST 216
#define USB_MAX (USB_LAST - USB_FIRST + 1)
/* The places after the serial ports' in a table by sys_slot. */
#define PORT_EXTRA (SYS_MAX + USB_MAX)
#define SYSLABEL_LEN 24

/* Whether n is a system's number. */
bool sys_is(int n);
/* Whether n is a USB console's number. */
bool usb_is(int n);
/* Whether port n is one that no mothership learns of: a system or a USB console. */
bool port_own(int n);
/* The place of port n in a table of nports serial ports, then the SYS_MAX systems, then the
 * USB_MAX USB consoles, -1 for a number that is none of them; and the number at place i. */
int sys_slot(int n, int nports);
int sys_slot_port(int i, int nports);
/* The ports in the order people see them: n's next, the serial ports 1 to nports, the USB
 * consoles, the systems; 0 after the last (and 0's next is the first). */
int port_next(int n, int nports);
/* "3", or "NET-A" for 101, "USB-1" for 201. Returns out. */
const char *sys_label(int n, char out[SYSLABEL_LEN]);
/* "port 3", or "NET-A". Returns out. */
const char *sys_called(int n, char out[SYSLABEL_LEN]);
/* "ports 1 and 2", or "port 2 and NET-E". Returns out. */
const char *sys_pair(int a, int b, char out[2 * SYSLABEL_LEN + 8]);
/* The port a person named: "NET-A" to "NET-P" or "USB-1" to "USB-16" in any letter case, or a plain decimal number
 * (no sign, leading zero or space). Whether the unit has it is the caller's to say. */
bool sys_parse(const char *s, int *n);

#endif
