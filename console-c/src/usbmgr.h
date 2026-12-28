/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * usbmgr: the USB consoles, as the Go service's console/internal/usbport (manager.go, change.go):
 * it follows the adapters that are plugged in, and gives each port that is set up its hub
 * (hub_new_usb). docs/superpowers/specs/2026-12-24-usb-consoles-contract.md.
 *
 * Every USBMGR_EVERY_MS the loop reads the names in /sys/class/tty, nothing more; only while there
 * is an adapter, a thread that ends with the look reads the rest of sysfs (its serial numbers wait
 * for the device's lock, which a slow close may hold for long). Nothing else is allocated while
 * no adapter is there and no port is set up.
 *
 * A change goes to usb-consoles.json as portmgr's do: usbchange_begin (loop), _write (the saver's
 * thread), _end (loop), so that what a look finds meanwhile (another socket) is kept too.
 */
#ifndef CONSOLE_C_USBMGR_H
#define CONSOLE_C_USBMGR_H

#include "alerts.h"
#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "portlog.h"
#include "saver.h"
#include "snapshot.h"
#include "usbdef.h"

#define USBMGR_EVERY_MS 2000
#define USBMGR_UNSTEADY_IN_MS 60000  /* plugged in more often than USBMGR_UNSTEADY_MAX times in it ... */
#define USBMGR_UNSTEADY_MAX 4
#define USBMGR_UNSTEADY_MS 30000     /* ... it is opened when it has stayed so long */
#define USBMGR_BUDGET_MS 600000      /* USBMGR_BUDGET plug events are recorded in it */
#define USBMGR_BUDGET 20
#define USBMGR_PATHS_MS 60000        /* between two writings of the file for a new socket alone */

#define USBMGR_NO_PORT "no such USB console"

struct usbmgr;

struct usbmgr_opts {
	struct loop *l;
	const char *state;             /* the state directory */
	const char *sys, *dev;         /* NULL: "/sys", "/dev" */
	struct portlog *pl;            /* NULL: nothing is logged */
	const char *log_dir;           /* NULL or "": none */
	struct saver *saver;           /* NULL: at once (tests) */
	const struct hub_hooks *hooks;
	struct alerts *alerts;
	struct snapshots *snaps;       /* what a port shows around its alerts; NULL: not kept */
	void *arg;
	/* the activity record: what happened by itself, to port n (0: to none). safe: the text for a mothership that is
	 * shown the port; NULL: it is for the unit alone */
	void (*event)(void *arg, int n, const char *text, const char *safe);
	/* port n's id (usbmid.h) from now on, "": there is no such port; NULL: nobody asks */
	void (*named)(void *arg, int n, const char *id);
	/* whether SSH to port n on TCP port at (0: off) would share it with a serial port or a
	 * system: -1 with the text; NULL: never */
	int (*clash)(void *arg, int n, int at, char *err, size_t errlen);
	/* the users there are (to take the rights away of who is gone); NULL: nobody is looked for */
	const struct user *(*users)(void *arg, int *n);
	void (*rights)(void *arg); /* somebody's rights have changed, or the ports have; may be NULL */
	void (*log)(const char *line); /* the service's log */
	long every_ms;                 /* 0: USBMGR_EVERY_MS */
};

/* NULL: no memory, or no timer (err). With a file that cannot be used there are no USB consoles
 * and every change is refused: usbmgr_err says why. */
struct usbmgr *usbmgr_new(const struct usbmgr_opts *o, char *err, size_t errlen);
/* Their hubs' clients end (CLIENT_CLOSED); no adapter is waited for. False: the
 * file could not be written at the end. */
bool usbmgr_free(struct usbmgr *m);
const char *usbmgr_err(const struct usbmgr *m);

/* m NULL: a unit without USB, no such port. What they give is good until the next change. */
struct hub *usbmgr_hub(const struct usbmgr *m, int n);
const struct usbdef *usbmgr_def(const struct usbmgr *m, int n);
const struct usbdef *usbmgr_defs(const struct usbmgr *m, int *n);
bool usbmgr_present(const struct usbmgr *m, int n);
/* Whether its adapter is there and has a DTR line. */
bool usbmgr_dtr(const struct usbmgr *m, int n);
/* For a mothership's person at port n, known there by id: whether that is the one it is now, plugged in and open. */
bool usbmgr_reach(const struct usbmgr *m, int n, const char *id);
/* fn (NULL: nobody) is told on the loop each time an adapter leaves its port n; it changes nothing of m's. */
void usbmgr_on_left(struct usbmgr *m, void (*fn)(void *arg, int n), void *arg);
/* Whether port n's log may hold a former port's sessions, and is not to be shown. */
bool usbmgr_log_held(struct usbmgr *m, int n);

/* The API's list (GET /api/usb-consoles), and its element of ports. */
void usbmgr_view(struct usbmgr *m, struct buf *b);
void usbmgr_port_json(struct usbmgr *m, int n, struct buf *b);

/* A user's level on each port, into usb (store_opts.grants). */
void usbmgr_level(const struct usbmgr *m, const char *user, unsigned uid, unsigned char usb[USB_MAX]);
/* The rights of who is no user any more go, now and for good (opts.users). */
void usbmgr_gone(struct usbmgr *m);

enum usbchange_of { USB_SETUP, USB_ASSIGN, USB_FORGET, USB_SET, USB_RIGHTS };

struct usbchange;
/* key: the adapter's (USB_SETUP, USB_ASSIGN); name: the new port's; cfg: USB_SET's. All copied.
 * NULL: no memory. */
struct usbchange *usbchange_new(struct usbmgr *m, enum usbchange_of what, int n, const char *key, const char *name,
				const struct portcfg *cfg, const char *by);
/* USB_RIGHTS, before _begin: whose, and all that the user is to have. */
void usbchange_rights(struct usbchange *c, const char *user, unsigned uid, const unsigned char usb[USB_MAX]);
/* After _write, when what goes with it could not be written: the file as it was. _end is still owed. */
void usbchange_undo(struct usbchange *c);
/* Whether it may be made as things are, and what is to be written. -1 with the text, *status the
 * answer's (400, 404, 409, 500). It may run again before _write. */
int usbchange_begin(struct usbchange *c, int *status, char *err, size_t errlen);
/* The port; after _begin also a new one's. */
int usbchange_port(const struct usbchange *c);
/* USB_SET: whether these are the settings the port has. */
bool usbchange_same(const struct usbchange *c);
int usbchange_write(struct usbchange *c, char *err, size_t errlen);
/* rc: _write's, or -1 when it or _begin failed. After 0 the change holds; the activity line of the
 * administrator's change is in line ("USB-1 set up: ..."; USB_SET has none). */
void usbchange_end(struct usbchange *c, int rc, struct buf *line, char *err, size_t errlen);
void usbchange_free(struct usbchange *c);

#endif
