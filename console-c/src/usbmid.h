/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * usbmid: the USB consoles' ids, by which a mothership knows one (Go's usbport/id.go; keptid.h has the rules). An id
 * follows the adapter and not the number: it stays when the adapter is pulled and plugged in again and through new
 * settings; a port that is given to another adapter has a new one, and so has a number that is set up again. They are
 * in usb-consoles.json, and a second time in USB_IDS_FILE, which is in no backup. They are not in the unit's API.
 */
#ifndef CONSOLE_C_USBMID_H
#define CONSOLE_C_USBMID_H

#include "keptid.h"
#include "usbdef.h"

#define USB_IDS_FILE "usb-consoles-ids.json"

/* What the port is, for who knows the unit's id: its socket only where it knows its adapter by that. */
void usbmid_mark(const char *unit, const struct usbdef *d, char out[KEPTID_MARK_LEN]);
/* Go's takeIDs, for the n ports at defs, with dir's second file. 1: one is another than before, 0: none is; -1: no
 * random numbers. */
int usbmids_take(const char *dir, struct usbdef *defs, int n, bool restore, char *err, size_t errlen);
/* The second file's text for defs; nothing without the unit's id (unit ""). */
void usbmids_encode(struct buf *b, const char *unit, const struct usbdef *defs, int n);
/* dir's second file with that text, if it is not so already; none before there is a port. 0, or -1 with the text. */
int usbmids_write(const char *dir, const struct buf *text, char *err, size_t errlen);

#endif
