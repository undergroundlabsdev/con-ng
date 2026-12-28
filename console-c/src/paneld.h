/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * paneld: "con-consoled panel", run by root (S75panel): the Opengear's front panel, which is
 * its two system LEDs and its Erase button (panelhw.h), as the Go service's "con-consoled
 * panel" is the SLC's display and keys (console/cmd/con-consoled/panel.go). A sample of the
 * button every 50 ms goes through the state machine (erase.h); a reset that is due runs
 * con-reset -y, told it is the panel's (CON_NG_RESET_FROM=panel).
 *
 * What the button says goes, as the SLC's panel says it:
 *   - to the unit's console (/dev/console, "panel: TEXT"): all of it, the countdown too;
 *     never waited for (a console that cannot take a line now loses it);
 *   - to the log (standard error, which S75panel gives to the system log, tag panel): all
 *     but the countdown;
 *   - to the activity record, from "panel", by a program of its own (a flash that erases a
 *     block meanwhile would keep this one from watching the button, which cancels a hold): the press, the hold, its end, a refusal, the
 *     reset started, a failure (a reset that went well emptied the record: con-reset starts
 *     the new one with its line);
 *   - to the web UI's banner: PANEL_STATUS, {"action","state","text","left","at"}, readable
 *     by all, the last event whole; web_panel.h gives it to the page while it is fresh. The
 *     states are the SLC's, "armed" for the first press, and "release" for the wait until the
 *     button, held long enough, is let go. The window over: removed.
 *
 * The LEDs, when the button has nothing to show: both solid until the console service first
 * listens (at most PANEL_START_MS) and while the flash is written; then as in normal running;
 * and the failure pattern while the service has not listened for PANEL_DOWN_MS.
 *
 * con-flash's lock: no reset begins while it is held, and the reset holds it itself (con-reset
 * inherits it), so that no restart cuts a flash being written. con-reset has it as descriptor
 * CON_NG_FLASH_LOCK_FD, so that a con-flash it runs itself (format-settings) can take it over.
 *
 * PANEL_HELD is there while the button reads pressed: U-Boot reads the button at every restart,
 * and pressed it starts its network recovery, so con-reset waits a while for the release.
 */
#ifndef CONSOLE_C_PANELD_H
#define CONSOLE_C_PANELD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "erase.h"
#include "panelcfg.h"
#include "panelhw.h"

#define PANEL_STATUS "/run/con-ng/front-panel-status.json"
#define PANEL_HELD "/run/con-ng/erase-pressed"
#define PANEL_LOCK_FD 8       /* con-flash's lock in con-reset (a shell can name it: below 10) */
#define PANEL_INFO_SOON_MS 200 /* while the reset waits only for the release */
#define PANEL_INFO_MS 2000    /* the settings, the flash's lock and the service looked at every */
#define PANEL_START_MS 300000 /* for the service to come up at boot */
#define PANEL_DOWN_MS 30000   /* the service restarts by itself within seconds */

/* What is looked at every PANEL_INFO_MS. */
struct panel_info {
	struct erase_in in;
	bool service; /* the console service listens */
};

/* What the loop does with the unit (the tests give their own). */
struct panel_hooks {
	void *arg;
	int (*button)(void *arg); /* 1 pressed, 0 let go, -1 not readable */
	void (*info)(void *arg, struct panel_info *i);
	void (*held)(void *arg, bool held); /* the button reads pressed, or no longer */
	void (*leds)(void *arg, enum leds_pattern p, int64_t now);
	void (*event)(void *arg, const struct erase_event *ev);
	/* Start the reset: 0, or -1 with why in why ("": see the log). */
	int (*reset)(void *arg, char *why, size_t len);
	int (*outcome)(void *arg); /* of the reset: 0 it runs, 1 it ended well, -1 it failed */
	bool (*wait)(void *arg);   /* until the next sample; false: stop */
	int64_t (*now)(void *arg); /* milliseconds, never going back */
};

/* The loop, until wait says stop (the LEDs then both solid: the unit is going down, or this
 * program starts again). An event is given before the reset it announces starts. */
void panel_run(const struct panel_hooks *h);

#define PANEL_LINE "front panel: "

/* Where everything is; NULL (line -1): the unit's own. */
struct panel_opts {
	const char *state;     /* the console service's state: the settings, the record */
	const char *console;   /* /dev/console */
	const char *status;    /* PANEL_STATUS */
	const char *held;      /* PANEL_HELD */
	const char *leds;      /* PANELHW_LEDS */
	const char *chips;     /* PANELHW_CHIPS */
	int line;              /* PANELHW_LINE */
	const char *reset;     /* /usr/sbin/con-reset */
	const char *lock;      /* con-flash's: /run/con-ng/con-flash.lock */
	const char *socket;    /* the service's: /run/con-ng/console/attach.sock */
	const char *unix_list; /* /proc/net/unix */
	/* A line in the activity record (NULL: none): PANEL_LINE and the event, or a reset's start. */
	void (*record)(const char *state, const char *who, const char *from, const char *what);
	int (*button)(void); /* a button of the test's own; NULL: the GPIO line */
};

/* con-consoled panel: runs until SIGTERM or SIGINT, then returns 0. */
int panel_main(const struct panel_opts *o);

/* The parts, for the tests. */
void panel_say(const struct panel_opts *o, const struct erase_event *ev);
/* The settings into c, whose last good value stays (known: it has one) when they cannot be
 * read; damaged content is the defaults (panelcfg.h). -1: why in err. */
int panel_settings(const char *path, struct panelcfg *c, bool *known, char *err, size_t errlen);
bool panel_flash_busy(const char *lock);
bool panel_listening(const char *unix_list, const char *socket);

#endif
