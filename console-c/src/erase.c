/* SPDX-License-Identifier: GPL-2.0-only */
/* erase: see erase.h. The model is console/internal/panel (Go), its resets' hold. */
#include "erase.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum {
	CLEAN,   /* nothing counts until the button has read let go for clean_need */
	IDLE,    /* let go, or a press that has been dealt with */
	PRESSED, /* armed, the first press not let go yet */
	ARMED,   /* armed, let go: a press begins the hold */
	HOLD,
	LETGO,   /* held long enough: the release starts the reset */
	RUN,     /* con-reset runs, or has ended and the unit restarts */
};

void erase_init(struct erase *e)
{
	memset(e, 0, sizeof *e);
	e->state = CLEAN;
	e->raw = e->stable = -1;
	e->starting = true;
	e->clean_need = ERASE_CLEAN_MS;
	e->clean_since = e->ended = e->failed = -1;
}

__attribute__((format(printf, 4, 5)))
static void say(struct erase *e, enum erase_kind kind, int left, const char *fmt, ...)
{
	if (e->nev == ERASE_EVENTS)
		return;
	struct erase_event *ev = &e->ev[e->nev++];
	ev->kind = kind;
	ev->left = left;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(ev->text, sizeof ev->text, fmt, ap);
	va_end(ap);
}

/* Nothing counts until the button has read let go for need. */
static void clean(struct erase *e, int64_t need)
{
	e->state = CLEAN;
	e->clean_need = need;
	e->clean_since = -1;
}

static void cancel(struct erase *e, const char *why)
{
	say(e, ERASE_CANCELLED, 0, "%s: factory reset cancelled", why);
}

/* The hold's whole seconds to go, up. */
static int secs_left(const struct erase *e, int64_t now)
{
	return (int)((ERASE_HOLD_MS - (now - e->held) + 999) / 1000);
}

/* A press refused: said, and the button idle until the next one. */
static bool refused(struct erase *e, const struct erase_in *in)
{
	if (in->off)
		say(e, ERASE_REFUSED, 0, "Factory reset is disabled by the administrator: Erase button ignored");
	else if (in->busy)
		say(e, ERASE_REFUSED, 0, "The flash is being written: no factory reset now, Erase button ignored");
	else
		return false;
	e->state = IDLE;
	return true;
}

/* A press that counts, outside a hold: count it. */
static void count_press(struct erase *e, int64_t now)
{
	if (e->presses == 0 || now - e->presses_from > ERASE_PRESSES_MS) {
		e->presses = 0;
		e->presses_from = now;
	}
	e->presses++;
}

/* The first press. */
static void first_press(struct erase *e, int64_t now, const struct erase_in *in)
{
	e->failed = -1; /* seen */
	if (e->presses > ERASE_PRESSES) {
		say(e, ERASE_UNSTEADY, 0,
		    "Erase button pressed more than %d times with no reset: ignored until it has been let go for %d minutes",
		    ERASE_PRESSES, ERASE_QUIET_MS / 60000);
		e->presses = 0;
		clean(e, ERASE_QUIET_MS);
		return;
	}
	if (refused(e, in))
		return;
	e->state = PRESSED;
	e->until = now + ERASE_WINDOW_MS;
	say(e, ERASE_ARMED, ERASE_WINDOW_MS / 1000,
	    "Erase button pressed. To reset to factory settings, press and hold it for %d seconds within the next %d seconds.",
	    ERASE_HOLD_MS / 1000, ERASE_WINDOW_MS / 1000);
}

bool erase_step(struct erase *e, int64_t now, int raw, const struct erase_in *in)
{
	e->nev = 0;
	bool gap = e->begun && now - e->last > ERASE_GAP_MS;
	int before = e->raw, was = e->stable;
	e->begun = true;
	e->last = now;
	if (raw == before && !gap)
		e->same += e->same < ERASE_DEBOUNCE;
	else
		e->same = 1;
	e->raw = raw;

	if (e->state == RUN) {
		/* The button does nothing now, but is still looked at: nobody may hold it when the
		 * unit restarts. */
		if (raw < 0)
			e->stable = -1;
		else if (e->same >= ERASE_DEBOUNCE)
			e->stable = raw;
		if (e->ended >= 0 && now - e->ended > ERASE_RESTART_MS) {
			erase_failed(e, now, "the unit has not restarted");
		}
		return false;
	}
	if (raw < 0) {
		if (e->state == HOLD || e->state == LETGO)
			cancel(e, "Erase button cannot be read");
		if (!e->unread)
			say(e, ERASE_UNREAD, 0, "Erase button cannot be read: ignored until it reads let go");
		e->unread = true;
		e->stable = -1;
		clean(e, e->clean_need);
		return false;
	}
	if (e->same >= ERASE_DEBOUNCE)
		e->stable = raw;
	bool pressed = e->stable == 1 && was != 1, released = e->stable == 0 && was == 1;
	if (pressed && e->state != CLEAN)
		count_press(e, now);

	switch (e->state) {
	case CLEAN:
		if (raw == 1 || gap)
			e->clean_since = -1;
		if (pressed && e->starting && !e->stuck && !e->unread) {
			e->stuck = true;
			say(e, ERASE_STUCK, 0,
			    "Erase button reads pressed at start (stuck, or something resting on it?): ignored until it is let go");
		}
		if (raw == 1)
			break;
		if (e->clean_since < 0)
			e->clean_since = now;
		if (now - e->clean_since < e->clean_need || e->stable != 0)
			break;
		if (e->stuck || e->unread || e->clean_need == ERASE_QUIET_MS)
			say(e, ERASE_UNSTUCK, 0, "Erase button let go: it works again");
		e->stuck = e->unread = e->starting = false;
		e->clean_need = ERASE_CLEAN_MS;
		e->state = IDLE;
		break;
	case IDLE:
		if (pressed)
			first_press(e, now, in);
		break;
	case PRESSED:
	case ARMED:
		if (in->off) {
			refused(e, in);
			break;
		}
		if (now >= e->until) {
			say(e, ERASE_DISARMED, 0, "Erase button: not held within %d seconds, disarmed",
			    ERASE_WINDOW_MS / 1000);
			clean(e, ERASE_CLEAN_MS);
			break;
		}
		if (e->state == PRESSED) {
			if (released)
				e->state = ARMED;
			break;
		}
		if (!pressed)
			break;
		if (e->until - now < ERASE_HOLD_MS) { /* too late for this window */
			first_press(e, now, in);
			break;
		}
		if (refused(e, in))
			break;
		e->state = HOLD;
		e->held = now;
		e->breaks = 0;
		e->left = secs_left(e, now);
		say(e, ERASE_HELD, e->left, "Factory reset in %d s: Erase button held; let go to cancel", e->left);
		break;
	case HOLD:
		if (gap) {
			cancel(e, "Erase button not watched for a moment");
			clean(e, ERASE_CLEAN_MS);
			break;
		}
		if (released) {
			cancel(e, "Released");
			e->state = IDLE;
			break;
		}
		if (raw == 0 && before == 1 && ++e->breaks > ERASE_BREAKS) {
			cancel(e, "Erase button does not read steadily");
			clean(e, ERASE_CLEAN_MS);
			break;
		}
		if (refused(e, in))
			break;
		if (raw != 1)
			break;
		if (now - e->held >= ERASE_HOLD_MS) {
			e->state = LETGO;
			e->clean_since = -1;
			say(e, ERASE_LETGO, 0,
			    "Held long enough. Let go of the Erase button now: the factory reset starts when it is let go.");
			break;
		}
		if (secs_left(e, now) < e->left) {
			e->left = secs_left(e, now);
			say(e, ERASE_COUNTDOWN, e->left, "Factory reset in %d s", e->left);
		}
		break;
	case LETGO:
		if (gap) {
			cancel(e, "Erase button not watched for a moment");
			clean(e, ERASE_CLEAN_MS);
			break;
		}
		if (refused(e, in))
			break;
		if (raw == 1)
			e->clean_since = -1;
		else if (e->clean_since < 0)
			e->clean_since = now;
		if (e->clean_since >= 0 && now - e->clean_since >= ERASE_RELEASE_MS) {
			e->state = RUN;
			e->ended = -1;
			e->presses = 0;
			say(e, ERASE_STARTED, 0, "Factory reset: restarting with factory settings. Do not power off.");
			return true;
		}
		if (now - e->held > ERASE_HELD_MS) {
			say(e, ERASE_CANCELLED, 0,
			    "Erase button held for more than %d seconds (stuck?): nothing is reset, and it is ignored until it is let go",
			    ERASE_HELD_MS / 1000);
			clean(e, ERASE_CLEAN_MS);
			e->stuck = true;
		}
		break;
	}
	return false;
}

void erase_done(struct erase *e, int64_t now)
{
	e->nev = 0;
	e->ended = now;
	say(e, ERASE_DONE, 0, "Factory reset: done; the unit restarts now.");
}

void erase_failed(struct erase *e, int64_t now, const char *why)
{
	e->nev = 0;
	e->failed = now;
	e->ended = -1;
	clean(e, ERASE_CLEAN_MS);
	say(e, ERASE_FAILED, 0, "Factory reset failed: %s", why != NULL ? why : "see the log");
}

enum erase_show erase_show(const struct erase *e, int64_t now)
{
	switch (e->state) {
	case PRESSED:
	case ARMED:
		return ERASE_SHOW_ARMED;
	case HOLD:
		return ERASE_SHOW_HOLD;
	case LETGO:
		return ERASE_SHOW_LETGO;
	case RUN:
		return e->stable == 1 ? ERASE_SHOW_LETGO : ERASE_SHOW_RESET;
	}
	return e->failed >= 0 && now - e->failed < ERASE_FAILED_MS ? ERASE_SHOW_FAILED : ERASE_SHOW_NONE;
}
