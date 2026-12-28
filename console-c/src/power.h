/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * power: the unit's restart and shutdown, as console/internal/power. The service is not root: it
 * asks by a file in its own run-time folder (console/power.request), which console-sync, root's
 * half, gives to con-power within 2 s; con-power refuses while the flash, the drive or the settings
 * are being written, and answers in power.answer. Its mark, power-now, is there while the unit goes
 * down, whoever asked for it. The unit's page, the UPS and a mothership ask through the same struct power, so
 * that two requests never cross. All of it on the event loop.
 */
#ifndef CONSOLE_C_POWER_H
#define CONSOLE_C_POWER_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#define POWER_RUN "/run/con-ng"
#define POWER_WAIT_S 30 /* for con-power's answer */
/* How long the unit runs before a mothership may restart it: one that does so again and again
 * leaves the administrator time to turn that off. */
#define POWER_MIN_UP_S 600
#define POWER_UNDER_WAY "the unit is restarting or shutting down already"
#define POWER_NO_ANSWER "the unit did not take it up (see its log)"
#define POWER_UNKNOWN "it is not known whether the unit goes down: its restart program has not answered yet (see its log)"
#define POWER_NOT_DONE "it was begun but did not come about (see the unit's log)"
#define POWER_NO_UPTIME "the unit's uptime cannot be read"
#define POWER_TOO_SOON "the unit started less than 10 minutes ago"

struct power {
	const char *run;      /* root's run-time folder; NULL: POWER_RUN */
	const char *sys_root; /* where proc is; NULL or "": the root */
	time_t (*now)(void);  /* tests; NULL: the monotonic clock */
	/* What con-power cannot see: why nothing may be asked now, or NULL. NULL: nothing. */
	const char *(*blocked)(void *arg);
	/* Why a mothership may not restart the unit now: its UPS is on battery, and mains may not be there for
	 * the start. NULL: nothing. */
	const char *(*battery)(void *arg);
	void *arg;
	/* the last one asked for (id "": none), and why it was not done */
	char id[17];
	bool shutdown;
	long long at;
	char refused[512];
};

enum power_state { POWER_NONE, POWER_ASKED, POWER_GOING, POWER_REFUSED };
/* How it stands now, with the action ("restart", "shutdown" or "") in *action; p->refused is why it
 * was refused. */
enum power_state power_state(struct power *p, const char **action);

/* Ask for a restart, or a shutdown, for user at from. about, if not NULL, runs just before it is
 * asked (the activity's line). 0; else nothing was asked, with why in err: 1, something is under way;
 * -1, a failure of the unit's own; -2, the same after about ran. */
int power_ask(struct power *p, bool shutdown, const char *user, const char *from, void (*about)(void *arg),
	      void *arg, char *err, size_t errlen);

/* The safe shutdown at a low battery of the UPS, nobody's request (the caller records it); again: to
 * start again after 30 minutes. As power_ask. */
int power_for_ups(struct power *p, bool again, char *err, size_t errlen);

/* A mothership's restart, the only thing it may ask for: as power_ask (0, or not), once the unit has run
 * for POWER_MIN_UP_S. id is the request's, for power_look: 1, the unit goes down; 0, not known yet, ask
 * again; -1, it does not, with why. */
int power_from_mothership(struct power *p, const char *user, void (*about)(void *arg), void *arg, char id[17],
			  char *err, size_t errlen);
int power_look(struct power *p, const char *id, char *err, size_t errlen);

/* name in root's run-time folder; the unit's uptime in whole seconds, as the kernel writes them. */
const char *power_path(const struct power *p, const char *name, char out[PATH_MAX]);
bool power_uptime(const struct power *p, char *out, size_t size);

#endif
