/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * usbdef: what a USB console is (usb-consoles.json) and which adapter it is, as the Go
 * service's console/internal/usbport (usbport.go, find.go: the file, the rules, scan and match),
 * with its texts; and who may use it: the rights on USB consoles are here, not in users.json, for
 * they are the unit's own as the ports are: in no backup, and as they were after a restore.
 * docs/superpowers/specs/2026-12-24-usb-consoles-contract.md, sections 2 to 4.
 */
#ifndef CONSOLE_C_USBDEF_H
#define CONSOLE_C_USBDEF_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"
#include "portcfg.h"
#include "syslabel.h"
#include "users.h"

#define USB_FILE "usb-consoles.json"
#define USB_LOGS_HELD "usb-logs-held.json"
#define USB_FILE_MAX ((size_t)256 << 10)

#define USB_MID_LEN 33 /* with the NUL */

/* What tells an adapter from others: a stranger's words, checked. */
struct usbid {
	char vendor[5], product[5];
	char serial[65]; /* "" for none that can be used */
	char path[33];   /* the socket: the USB device's name in sysfs */
	char iface[3];
};

/* What a user may do on a port. Nobody's when the name has another uid by now (one is not given twice). */
struct usbright {
	char user[33];
	unsigned uid;
	enum level level;
};

struct usbdef {
	int n; /* 201 to 216 */
	char mid[USB_MID_LEN]; /* tells a mothership which one it is (usbmid.h); "" for none yet */
	char what[61];
	bool cable, by_serial;
	bool syslog; /* kept for the other make */
	struct usbid id;
	struct usbright *rights; /* by user name */
	int nrights;
	struct portcfg cfg;
};

#define USB_LABEL_LEN 61 /* of what the adapter is; a name is shorter */
/* The label people see: the name, or what the adapter is. */
const char *usbdef_label(const struct usbdef *d);
/* The TCP port of its SSH; 0 when off. */
int usbdef_ssh_at(const struct usbdef *d);
void usbdef_free(struct usbdef *d);
/* A list of them, malloc'd (NULL when n is 0). */
void usbdefs_free(struct usbdef *defs, int n);
/* 0, or -1: no memory. */
int usbdefs_copy(struct usbdef **to, const struct usbdef *from, int n);
struct usbdef *usbdefs_find(struct usbdef *defs, int n, int number);

/* Whether they may be together, each and all: 0, or -1 with Go's text. */
int usbdefs_check(const struct usbdef *defs, int n, char *err, size_t errlen);
/* The file's bytes, checked, by number. *defs is malloc'd. */
int usbdefs_parse(const char *data, size_t len, struct usbdef **defs, int *n, char *err, size_t errlen);
/* The file in dir; no file: none of them. */
int usbdefs_load(const char *dir, struct usbdef **defs, int *n, char *err, size_t errlen);
void usbdefs_encode(struct buf *b, const struct usbdef *defs, int n);
/* The rights on d of the user with that name and uid. */
enum level usbdef_level(const struct usbdef *d, const char *user, unsigned uid);
/* The user is given level on d in place of what the name had; LEVEL_NONE (it cannot fail): nothing.
 * -1: no memory, and d as it was. */
int usbdef_give(struct usbdef *d, const char *user, unsigned uid, enum level level);
/* The rights of everybody taken away who is not, by name and uid, among the na users at a and (both)
 * the nthen at then; whether there were any. */
bool usbdefs_keep(struct usbdef *defs, int n, const struct user *a, int na, const struct user *then, int nthen, bool both);
/* The same with the file in dir, while no usbmgr has it: 0 (also for a file that cannot be used,
 * which gives nobody a right), or -1 with the text: it could not be written. */
int usbdefs_keep_in(const char *dir, const struct user *a, int na, const struct user *then, int nthen, bool both,
		    char *err, size_t errlen);
/* Whether port n with SSH on TCP port at (0: off) would share it with one of defs: -1 with the
 * text. */
int usbdefs_ssh_clash(const struct usbdef *defs, int ndefs, int n, int at, char *err, size_t errlen);

/* An adapter: a serial interface that is plugged in now. */
struct usbadapter {
	char node[12];          /* "ttyUSB0" */
	struct usbid id;
	char key[48];           /* PATH:IFACE@DEVNUM: another one after each plugging in */
	char what[61];
	bool cable;
	bool by_serial;         /* how it is known among those present (usb_match) */
	int n;                  /* the port it is; 0 for none (usb_match) */
	bool unsteady;
};
#define USB_LOOK_MAX 32 /* adapters looked at; more are only counted */

/* Whether name is an adapter's node, "ttyUSB0" to "ttyACM999". */
bool usb_node(const char *name);
/* What sysfs at sys says of node; false: no adapter (any more). Its serial number and product text
 * are asked only of an adapter that is not among was (nwas of them, NULL for none): the kernel
 * gives them under the device's lock, which a close may hold for long. Not in the loop. */
bool usb_look(const char *sys, const char *node, const struct usbadapter *was, int nwas, struct usbadapter *out);
/* Whether node is the adapter with that key still. Takes no lock of the device's. */
bool usb_still(const char *sys, const char *node, const char *key);
/* The adapters in sysfs, malloc'd, by kind and number of their nodes; *ignored: how many more
 * nodes there are. Their number, or -1: no memory. Not in the loop. */
int usb_scan(const char *sys, const struct usbadapter *was, int nwas, struct usbadapter **out, int *ignored);
/* Whether there is any node at all, or -1. For the loop: one folder's names. */
int usb_any(const char *sys);

/* Which port each adapter is. defs (by number) become as they are to be kept: one known by a
 * serial number that a second device has now is known by its socket from now on (bit
 * n - USB_FIRST in the result), and one found in another socket has that (*moved). */
unsigned usb_match(struct usbadapter *as, int nas, struct usbdef *defs, int ndefs, bool *moved);
/* Whether a port of a, set up now beside defs (but skip), knows it by its serial number. */
bool usb_known_by_serial(const struct usbadapter *a, const struct usbdef *defs, int ndefs, int skip);

/* An adapter as the records name it: "Cisco console" (05a6:0009, serial number "A1", socket 1-1.2) */
#define USB_DESCRIBE 220
const char *usb_describe(const char *what, const struct usbid *id, char out[USB_DESCRIBE]);

bool usb_good_serial(const char *s);

#endif
