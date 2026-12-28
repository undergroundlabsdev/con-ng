/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * upsmgr: follows one or two UPSes at NUT servers, as the Go service's console/internal/ups
 * (manager.go), with its files and texts. The setting is upscfg.h's, the rules are upsrules.h's.
 *
 * The connections are not this process's: con-ups does them (ups/run.h), or con-ups-tls as soon as
 * one link is encrypted, started only while a UPS is set. It takes 0.85 MB with encryption, so it
 * is the first to give way on a unit with 48 MB:
 *   - it ends with the service, and for an update from the web page before the memory is looked at;
 *   - while people's sessions leave less than PORTLOG_RAM_SESSION_KB, and the port logs' giving way
 *     (portlog.h) was not enough. The page says so; that is no alert. It comes back after a minute with
 *     1 MB more. Never with the safe shutdown on: a power cut would go unseen;
 *   - by the kernel's choice, before anything else.
 *
 * Files: UPSCFG_FILE, UPS_SEALED_FILE (the passwords, by the unit's master key: without one none is
 * kept) and UPS_AGAIN_FILE in the state directory, written by the saver's thread; in the run-time
 * folder what a service started again in the same outage goes on with, and what the command con-ups
 * prints.
 */
#ifndef CONSOLE_C_UPSMGR_H
#define CONSOLE_C_UPSMGR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"
#include "loop.h"
#include "saver.h"
#include "upscfg.h"

#define UPS_SEALED_FILE "ups-sealed.json"
#define UPS_SEALED_KIND "ups-password"
#define UPS_AGAIN_FILE "ups-again" /* the starts after a shutdown by the UPS, without mains since */
#define UPS_AGAIN_MOST 3
#define UPS_STATE_FILE "ups-state.json"
#define UPS_TEXT_FILE "ups.txt"
#define UPS_PROG "/usr/lib/con-ng/con-ups"
#define UPS_PROG_TLS "/usr/lib/con-ng/con-ups-tls"
#define UPS_LOW_MEMORY "0.9 MB" /* what the page says an encrypted link takes, measured */
#define UPS_TEST_MS 50000L      /* a test ends before the web call that waits for it (WEBD_DEFER_MS) */
#define UPS_TEST_BUSY "a test is under way already"

struct upsmgr;

struct upsmgr_opts {
	struct loop *l;
	struct saver *saver;
	const char *state, *run;
	const char *prog, *prog_tls; /* NULL: UPS_PROG, UPS_PROG_TLS */
	void (*alert)(void *arg, const char *text);
	void (*record)(void *arg, const char *text); /* the activity record */
	void (*log)(void *arg, const char *line);
	/* Ask for the shutdown; again: to start again after 30 minutes. 0, or -1 with why not. */
	int (*power)(void *arg, bool again, char *err, size_t errlen);
	/* How that stands: "asked", "going", "refused" with why, or "". */
	const char *(*power_state)(void *arg, char *why, size_t size);
	bool (*updating)(void *arg); /* an image comes, or is written */
	void *arg;
	int64_t (*uptime)(void); /* seconds; NULL: the unit's (tests) */
	long (*room)(void);      /* kB available, strangers' counted as available (tests); NULL: sysproc's */
	int (*people)(void);     /* sessions (tests); NULL: hub_sessions */
	long tick_ms;            /* 0: a second (tests: less, and the program is told) */
};

/* NULL: no memory. A setting that cannot be used is said in the log, and no UPS is followed. */
struct upsmgr *upsmgr_open(const struct upsmgr_opts *o);
/* The program ended, nothing begun any more. Before the saver's last drain. */
void upsmgr_stop(struct upsmgr *m);
/* After upsmgr_stop and the drain. NULL: nothing. */
void upsmgr_free(struct upsmgr *m);

/* An update from the web page begins: the program ends now, until opts.updating says no. */
void upsmgr_give_way(struct upsmgr *m);

/* The three steps of a change, as offbox.h's: begin (loop; NULL with the text: refused), write (the
 * saver's thread), end (loop; ch freed). */
struct upschange;
struct upschange *upsmgr_set_begin(struct upsmgr *m, const struct upscfg *c, char *err, size_t errlen);
/* The password of UPS n (from 1), len bytes; none: forgotten. */
struct upschange *upsmgr_password_begin(struct upsmgr *m, int n, const char *pw, size_t len, char *err, size_t errlen);
/* The certificate that the last test of UPS n showed. */
struct upschange *upsmgr_accept_begin(struct upsmgr *m, int n, const char *fingerprint, char *err, size_t errlen);
int upsmgr_change_write(struct upschange *ch, char *err, size_t errlen);
void upsmgr_change_end(struct upschange *ch, int rc);

/* Connect to UPS n once, beside the connection there is. done once, never from here, with Go's
 * Tested as JSON. 0, or -1 with why not. */
typedef void (*upsmgr_tested)(void *arg, struct buf *json);
int upsmgr_test(struct upsmgr *m, int n, upsmgr_tested done, void *arg, char *err, size_t errlen);
void upsmgr_test_forget(struct upsmgr *m); /* nobody waits for it any more */

/* The wait before a safe shutdown ended: NULL, or why not. Another allowed; false: there was nothing. */
const char *upsmgr_no_shutdown(struct upsmgr *m);
bool upsmgr_allow(struct upsmgr *m);

/* upsrules_on_battery now; m NULL: no UPS. */
const char *upsmgr_on_battery(const struct upsmgr *m);

const struct upscfg *upsmgr_cfg(const struct upsmgr *m);
/* Go's Page and Status as JSON; upsmgr_status false: no UPS is set. */
void upsmgr_page(struct upsmgr *m, struct buf *b);
bool upsmgr_status(struct upsmgr *m, struct buf *b);

#endif
