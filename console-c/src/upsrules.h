/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * upsrules: what of a UPS's readings is an alert, and when a safe shutdown begins; Go's
 * console/internal/ups/rules.go in C, tested with the same cases (tests/fixtures/ups/rules.json).
 * No more than a function of readings and time: now is the unit's uptime in seconds.
 */
#ifndef CONSOLE_C_UPSRULES_H
#define CONSOLE_C_UPSRULES_H

#include <stdbool.h>
#include <stdint.h>

#include "gojson.h"
#include "upscfg.h"

#define UPS_STATUS_MAX 256
#define UPS_WHY_MAX 256

enum upsphase { UPS_IDLE, UPS_WAITING, UPS_ASKING, UPS_GOING };

struct upsreading {
	char status[UPS_STATUS_MAX];
	int charge, runtime; /* percent, seconds; -1: not told */
};

struct upswords {
	bool ol, ob, lb, fsd, cal, rb, over;
};

enum upsfsd { UPS_FSD_NONE, UPS_FSD_FRESH, UPS_FSD_OLD };

struct upsone {
	struct upsentry cfg;
	char name[80];
	bool heard, silent;
	int64_t at, seen; /* seen: the last answer, also of the service that ran before */
	char why[UPS_WHY_MAX];
	struct upsreading last;
	struct upswords w;
	bool without;
	enum upsfsd fsd;
	int64_t fsd_at;
	struct {
		int mains, battery, low, crit, not_crit, cut, over, no_over, no_replace;
	} row;
	bool down;
	const char *up_why;
	bool from_start, told_battery, told_low, told_rb, told_over, told_quiet, told_fsd, told_goes;
	int64_t credit, credit_at;
};

struct upsloud {
	int64_t at[3];
	int n, skipped;
};

struct upsrules {
	struct upscfg cfg;
	struct upsone e[UPS_MOST];
	enum upsphase phase;
	int64_t due, retry, hold;
	char refused[600];
	bool stopped;
	struct upsloud begun, off, end, no;
	void (*say)(void *arg, const char *text);
	void *arg;
};

/* g all zero but say and arg. */
void upsrules_start(struct upsrules *g, int64_t now, const struct upscfg *c);
void upsrules_set(struct upsrules *g, int64_t now, const struct upscfg *c);
void upsrules_take(struct upsrules *g, int64_t now, int i, const struct upsreading *r, bool conn);
void upsrules_fail(struct upsrules *g, int64_t now, int i, const char *why);
/* This unit does not read it for now, and says so on the page alone: no alert comes of it. */
void upsrules_rest(struct upsrules *g, int64_t now, int i, const char *why);
/* The end of a silence that was this unit's own: before a shutdown there is time for two readings. */
void upsrules_resume(struct upsrules *g, int64_t now);
void upsrules_tick(struct upsrules *g, int64_t now);
void upsrules_asked(struct upsrules *g, int64_t now, const char *refused);
bool upsrules_stop(struct upsrules *g, int64_t now);
bool upsrules_allow(struct upsrules *g, int64_t now);
bool upsrules_mains_seen(const struct upsrules *g);
int upsrules_every(const struct upsrules *g, int i);
/* The most seconds between two attempts to reach UPS i. */
int upsrules_apart(const struct upsrules *g, int i);
bool upsrules_watching(const struct upsrules *g);

/* What a mothership is told; it learns no more of the UPS. */
#define UPS_ON_BATTERY "the unit's UPS is on battery"
#define UPS_GOING_DOWN "the unit is about to shut down: its UPS's battery is low"
/* Why no update and no restart of a mothership's may begin: a UPS runs on its battery now (one that is
 * only tested does not), or a safe shutdown is under way; NULL for neither. One that does not answer, or
 * is not read, says nothing. */
const char *upsrules_on_battery(const struct upsrules *g);

/* What a service started again in the same outage goes on with, as JSON. */
void upsrules_save(const struct upsrules *g, struct buf *b);
void upsrules_restore(struct upsrules *g, int64_t now, const char *data, size_t len);

struct upsview {
	const char *state;
	char text[UPS_WHY_MAX + 160];
	const char *notes[10];
	int nnotes;
};
void upsrules_view(const struct upsrules *g, int i, struct upsview *v);
/* Go's View, ShutdownView and Views as JSON. */
void upsrules_view_json(struct buf *b, const struct upsrules *g, int i);
void upsrules_down_json(struct buf *b, const struct upsrules *g, int64_t now);
int64_t upsrules_left(const struct upsrules *g, int64_t now);

#endif
