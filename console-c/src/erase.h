/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * erase: what the Opengear's Erase button does while con-ng runs (owner, 2026-12-22): a
 * factory reset in two steps. The first press arms the button for 30 s and changes nothing;
 * a second press, held for 10 s, all of them inside that window, and then let go, resets. As the SLC's front
 * panel (console/internal/panel, whose events and texts these follow), but with one button
 * and two LEDs. This is the state machine alone: samples and the time come in, events and
 * "reset now" go out (paneld.h does the rest), so that the tests have a clock and a button
 * of their own.
 *
 * A reset is never the button's hardware's doing (a pin stuck, floating, noisy or not
 * readable; the GPIO is not confirmed on the unit yet):
 *   - a state counts only once it reads the same in ERASE_DEBOUNCE samples in a row;
 *   - nothing counts before the button has read let go, without a break, for
 *     ERASE_CLEAN_MS: at start (a button found pressed is said once, then ignored until it is
 *     let go), after a window that ended unused, a reading that failed, an unsteady hold, a
 *     reset that failed;
 *   - a press, a release, and a second press are all needed: a button that goes down and
 *     stays there arms once and never resets;
 *   - in the hold, a sample that reads let go now and then is a contact's; more than
 *     ERASE_BREAKS of them, or no sample at all for ERASE_GAP_MS (the program did not run:
 *     nobody knows what the button did), cancels it;
 *   - the reset starts only once the button, held long enough, has read let go without a
 *     break for ERASE_RELEASE_MS. U-Boot reads the same pin at every restart, and pressed it
 *     starts its network recovery instead of con-ng: nobody may still be holding it then.
 *     Held for more than ERASE_HELD_MS in all, it counts as stuck: nothing is reset;
 *   - more than ERASE_PRESSES presses in ERASE_PRESSES_MS with no reset: ignored until it has
 *     read let go for a whole ERASE_QUIET_MS (a contact that chatters would otherwise fill the
 *     record, and the flash it is on; and one that opens and closes slowly by itself, which
 *     no rule can tell from a hand, gets those few tries and then no more).
 * A second press with less than 10 s of the window left could not be held to the end inside
 * it: it counts as a first press again (armed for a new 30 s).
 */
#ifndef CONSOLE_C_ERASE_H
#define CONSOLE_C_ERASE_H

#include <stdbool.h>
#include <stdint.h>

#define ERASE_SAMPLE_MS 50    /* the time between samples (paneld's) */
#define ERASE_DEBOUNCE 3      /* samples in a row for a state to count */
#define ERASE_WINDOW_MS 30000 /* armed for */
#define ERASE_HOLD_MS 10000   /* the hold that resets */
#define ERASE_CLEAN_MS 1000   /* let go, unbroken, before the first press counts */
#define ERASE_GAP_MS 1000     /* longer than this without a sample: not watched */
#define ERASE_BREAKS 2        /* breaks a hold may have */
#define ERASE_RELEASE_MS 500  /* let go, unbroken, after the hold, for the reset to start */
#define ERASE_HELD_MS 60000   /* the longest hold, to its release */
#define ERASE_PRESSES 6       /* three whole tries */
#define ERASE_PRESSES_MS 600000
#define ERASE_QUIET_MS 180000
#define ERASE_FAILED_MS 60000    /* a failed reset is shown for */
#define ERASE_RESTART_MS 120000  /* after con-reset has ended, for the unit to restart */

enum erase_kind {
	ERASE_ARMED = 1, /* the first press */
	ERASE_DISARMED,  /* the window is over (the log only) */
	ERASE_HELD,      /* the second press: the hold has begun (left) */
	ERASE_COUNTDOWN, /* a second less to go (left) */
	ERASE_CANCELLED, /* let go, not steady or not watched before the time */
	ERASE_LETGO,     /* held long enough: the reset waits for the release */
	ERASE_STARTED,   /* let go after it: the reset runs */
	ERASE_DONE,      /* con-reset ended well: the unit restarts */
	ERASE_FAILED,    /* it failed, or the unit did not restart */
	ERASE_REFUSED,   /* turned off by the administrator, or the flash is being written */
	ERASE_STUCK,     /* pressed at start: ignored until it is let go */
	ERASE_UNSTUCK,   /* a button said ignored (these three) has been let go */
	ERASE_UNSTEADY,  /* too many presses: ignored until it has been let go for a while */
	ERASE_UNREAD,    /* the button cannot be read: ignored until it reads let go */
};

struct erase_event {
	enum erase_kind kind;
	int left;       /* whole seconds to go: ERASE_ARMED (the window's), _HELD, _COUNTDOWN */
	char text[200]; /* what is said, in words */
};

/* What the button is allowed now. */
struct erase_in {
	bool off;  /* turned off by the administrator (panelcfg.h) */
	bool busy; /* the flash is being written (con-flash): no reset now */
};

/* What the LEDs are to show for the button. LETGO: held long enough, or pressed again while
 * the reset runs. */
enum erase_show { ERASE_SHOW_NONE, ERASE_SHOW_ARMED, ERASE_SHOW_HOLD, ERASE_SHOW_LETGO, ERASE_SHOW_RESET, ERASE_SHOW_FAILED };

#define ERASE_EVENTS 4 /* the most one call says */

struct erase {
	int state;
	bool begun;               /* a sample has been taken */
	int64_t last;             /* the last sample's time */
	int raw, same;            /* the last reading, and how many in a row were the same */
	int stable;               /* the reading that counts: 1 pressed, 0 let go, -1 none yet */
	bool stuck, starting;     /* said pressed at start; no clean state since the start */
	bool unread;              /* said not readable */
	int64_t clean_need;       /* to read let go for, before a press counts */
	int64_t clean_since;      /* let go since (-1: not); after the hold too */
	int64_t until;            /* the window's end */
	int64_t held;             /* the hold's start */
	int breaks, left;
	int presses;              /* since presses_from */
	int64_t presses_from;
	int64_t ended;            /* con-reset has ended well at (-1: it runs) */
	int64_t failed;           /* shown as failed since (-1: not) */
	int nev;
	struct erase_event ev[ERASE_EVENTS];
};

void erase_init(struct erase *e);

/* One sample at now (milliseconds, a clock that never goes back): raw 1 pressed, 0 let go,
 * -1 not readable. True once, the moment a reset is due (after its ERASE_STARTED). The events
 * are e->ev[0 .. e->nev), good until the next call. */
bool erase_step(struct erase *e, int64_t now, int raw, const struct erase_in *in);

/* The reset's outcome: con-reset ended well, or failed (why: what to say; NULL: "see the
 * log"). They say it (the events as erase_step's). */
void erase_done(struct erase *e, int64_t now);
void erase_failed(struct erase *e, int64_t now, const char *why);

enum erase_show erase_show(const struct erase *e, int64_t now);

#endif
