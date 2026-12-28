/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_usb: the USB consoles' API, as the Go service's console/internal/web (usb.go), with its
 * texts and statuses:
 *
 *   GET    /api/usb-consoles              the ports, and the adapters that are none yet
 *   POST   /api/usb-consoles              {"key", "name"}: make a new adapter a port
 *   PUT    /api/usb-consoles/{n}/adapter  {"key"}: give it an unplugged port's settings
 *   DELETE /api/usb-consoles/{n}          forget the port, with everybody's rights on it
 *
 * Administrators only, from the unit's own pages only. ctx->usb NULL (a unit without USB): 404.
 * A port's settings are PUT /api/ports/{n}'s (web_ports.c), which hands them to web_usb_set.
 *
 * Every change is written by the saver (web_save.h). Where a line that is open gets other
 * settings, the adapter is asked first, off the loop (hub_usb_line), with the save's place held:
 * it may take TTYLINE's 10 s. A person who has gone by then changes nothing (ruling; Go goes on).
 */
#ifndef CONSOLE_C_WEB_USB_H
#define CONSOLE_C_WEB_USB_H

#include "portcfg.h"
#include "webd.h"

struct systems;

extern const struct web_route web_usb_routes[];
extern const int web_usb_nroutes;

/* PUT /api/ports/{n}, the settings read: cfg is copied. The call is answered. */
void web_usb_set(struct web_call *c, int n, const struct portcfg *cfg);

/* usbmgr_opts.clash's answer: whether SSH to USB console n on TCP port at (0: off) would share it
 * with one of the nports serial ports cfg or with a system (s, or those on file in dir). -1 with the text. */
int web_usb_clash(const struct portcfg *cfg, int nports, const struct systems *s, const char *dir, int n, int at,
		  char *err, size_t errlen);

#endif
