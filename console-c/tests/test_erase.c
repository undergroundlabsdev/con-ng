/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * erase: the Erase button's state machine, with a clock and a button of the test's own: a
 * sample every 50 ms (ERASE_SAMPLE_MS) unless the test says otherwise.
 */
#include "erase.h"

#include "t.h"

struct bench {
	struct erase e;
	struct erase_in in;
	int64_t now;
	int resets;
	int count[ERASE_UNREAD + 1]; /* events, by kind */
	struct erase_event last;     /* the last one but countdowns */
	int lefts[64], nlefts;       /* the countdown's seconds, the hold's first too */
};

static void take(struct bench *b)
{
	for (int i = 0; i < b->e.nev; i++) {
		const struct erase_event *ev = &b->e.ev[i];
		b->count[ev->kind]++;
		if (ev->kind == ERASE_HELD || ev->kind == ERASE_COUNTDOWN) {
			if (b->nlefts < 64)
				b->lefts[b->nlefts++] = ev->left;
		}
		if (ev->kind != ERASE_COUNTDOWN)
			b->last = *ev;
	}
}

static void sample(struct bench *b, int raw)
{
	b->now += ERASE_SAMPLE_MS;
	if (erase_step(&b->e, b->now, raw, &b->in))
		b->resets++;
	take(b);
}

/* raw for ms milliseconds */
static void run(struct bench *b, int raw, int ms)
{
	for (int t = 0; t < ms; t += ERASE_SAMPLE_MS)
		sample(b, raw);
}

static void start(struct bench *b)
{
	memset(b, 0, sizeof *b);
	b->now = 1000000;
	erase_init(&b->e);
	run(b, 0, 2000);
	CHECK_INT(b->last.kind, 0);
}

static void arm(struct bench *b)
{
	run(b, 1, 300);
	CHECK_INT(b->last.kind, ERASE_ARMED);
	run(b, 0, 500);
}

TEST(two_steps_reset)
{
	struct bench b;
	start(&b);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	arm(&b);
	CHECK_STR(b.last.text, "Erase button pressed. To reset to factory settings, press and hold it for 10 seconds within the next 30 seconds.");
	CHECK_INT(b.last.left, 30);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_ARMED);
	run(&b, 1, 9900);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.last.kind, ERASE_HELD);
	CHECK_STR(b.last.text, "Factory reset in 10 s: Erase button held; let go to cancel");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_HOLD);
	CHECK_INT(b.nlefts, 10);
	for (int i = 0; i < b.nlefts; i++)
		CHECK_INT(b.lefts[i], 10 - i);
	/* held long enough: said, and shown, but nothing starts before it is let go */
	run(&b, 1, 300);
	CHECK_INT(b.last.kind, ERASE_LETGO);
	CHECK_STR(b.last.text, "Held long enough. Let go of the Erase button now: the factory reset starts when it is let go.");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_LETGO);
	run(&b, 1, 30000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_LETGO], 1);
	/* a release that bounces is no steady one */
	for (int i = 0; i < 10; i++) {
		run(&b, 0, 300);
		run(&b, 1, 100);
	}
	CHECK_INT(b.resets, 0);
	run(&b, 0, 400);
	CHECK_INT(b.resets, 0);
	run(&b, 0, 200);
	CHECK_INT(b.resets, 1);
	CHECK_INT(b.last.kind, ERASE_STARTED);
	CHECK_STR(b.last.text, "Factory reset: restarting with factory settings. Do not power off.");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_RESET);
	/* once: whatever the button does while it runs; pressed again, the LEDs ask to let go
	 * (con-reset waits for it before the restart) */
	run(&b, 1, 60000);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_LETGO);
	run(&b, 0, 5000);
	run(&b, 1, 300);
	run(&b, 0, 300);
	run(&b, 1, 20000);
	CHECK_INT(b.resets, 1);
	CHECK_INT(b.last.kind, ERASE_STARTED);
	erase_done(&b.e, b.now);
	take(&b);
	CHECK_INT(b.last.kind, ERASE_DONE);
	CHECK_STR(b.last.text, "Factory reset: done; the unit restarts now.");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_LETGO);
	run(&b, 0, 300);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_RESET);
}

/* Held on for a minute in all: stuck. Nothing is reset, now or when it comes free. */
TEST(held_on_is_stuck)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 1, 59500);
	CHECK_INT(b.last.kind, ERASE_LETGO);
	run(&b, 1, 1000);
	CHECK_INT(b.last.kind, ERASE_CANCELLED);
	CHECK_STR(b.last.text, "Erase button held for more than 60 seconds (stuck?): nothing is reset, and it is ignored until it is let go");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	run(&b, 1, 3600000);
	run(&b, 0, 1200);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.last.kind, ERASE_UNSTUCK);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
}

/* While it waits for the release, everything that cancels a hold still does. */
TEST(let_go_can_be_cancelled)
{
	for (int i = 0; i < 4; i++) {
		struct bench b;
		start(&b);
		arm(&b);
		run(&b, 1, 11000);
		CHECK_INT(b.last.kind, ERASE_LETGO);
		if (i == 0)
			b.in.off = true;
		else if (i == 1)
			b.in.busy = true;
		else if (i == 2)
			b.now += 5000;
		else
			sample(&b, -1);
		run(&b, 0, 5000);
		CHECK_INT(b.resets, 0);
		CHECK_INT(b.count[i < 2 ? ERASE_REFUSED : ERASE_CANCELLED], 1);
	}
}

/* The hold is ten whole seconds from the moment the press counts. */
TEST(hold_is_not_short)
{
	struct bench b;
	start(&b);
	arm(&b);
	int64_t from = b.now;
	while (b.last.kind != ERASE_LETGO && b.now < from + 20000)
		sample(&b, 1);
	CHECK(b.now - from >= ERASE_HOLD_MS);
	CHECK(b.now - from <= ERASE_HOLD_MS + 200);
}

TEST(first_press_held_never_resets)
{
	struct bench b;
	start(&b);
	run(&b, 1, 3600000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_ARMED], 1);
	CHECK_INT(b.count[ERASE_HELD], 0);
	CHECK_INT(b.last.kind, ERASE_DISARMED);
	CHECK_STR(b.last.text, "Erase button: not held within 30 seconds, disarmed");
	/* let go, it works again */
	run(&b, 0, 1200);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
}

TEST(release_cancels_and_disarms)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 1, 9000);
	run(&b, 0, 200);
	CHECK_INT(b.last.kind, ERASE_CANCELLED);
	CHECK_STR(b.last.text, "Released: factory reset cancelled");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	/* the next press is a first one: held, it only arms */
	run(&b, 1, 15000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_ARMED], 2);
}

TEST(window_ends_quietly)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 0, 28000);
	CHECK_INT(b.last.kind, ERASE_ARMED);
	run(&b, 0, 1500);
	CHECK_INT(b.last.kind, ERASE_DISARMED);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	run(&b, 1, 15000);
	CHECK_INT(b.resets, 0);
}

/* A second press too late for ten seconds inside the window arms again; it never resets. */
TEST(late_press_arms_again)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 0, 21000);
	run(&b, 1, 15000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_HELD], 0);
	CHECK_INT(b.count[ERASE_ARMED], 2);
	/* and the new window is a whole one */
	run(&b, 0, 500);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
}

TEST(pressed_at_start_is_ignored)
{
	struct bench b;
	memset(&b, 0, sizeof b);
	erase_init(&b.e);
	run(&b, 1, 3600000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_STUCK], 1);
	CHECK_INT(b.last.kind, ERASE_STUCK);
	CHECK_STR(b.last.text, "Erase button reads pressed at start (stuck, or something resting on it?): ignored until it is let go");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	/* a moment let go is not enough */
	run(&b, 0, 500);
	run(&b, 1, 60000);
	CHECK_INT(b.last.kind, ERASE_STUCK);
	run(&b, 0, 1200);
	CHECK_INT(b.last.kind, ERASE_UNSTUCK);
	CHECK_STR(b.last.text, "Erase button let go: it works again");
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
}

TEST(bounces_do_not_count)
{
	struct bench b;
	start(&b);
	for (int i = 0; i < 1000; i++) {
		sample(&b, 1);
		sample(&b, 1);
		sample(&b, 0);
	}
	CHECK_INT(b.last.kind, 0);
	/* one press with contacts that bounce is one press, and its bouncing release no second */
	for (int i = 0; i < 4; i++)
		sample(&b, i % 2);
	run(&b, 1, 300);
	for (int i = 0; i < 4; i++)
		sample(&b, i % 2);
	run(&b, 0, 300);
	CHECK_INT(b.count[ERASE_ARMED], 1);
	CHECK_INT(b.count[ERASE_HELD], 0);
	CHECK_INT(b.count[ERASE_CANCELLED], 0);
}

TEST(hold_with_breaks)
{
	/* a contact that misses now and then */
	struct bench b;
	start(&b);
	arm(&b);
	for (int i = 0; i < ERASE_BREAKS; i++) {
		run(&b, 1, 2000);
		sample(&b, 0);
	}
	run(&b, 1, 6500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
	/* one that is not steady: cancelled, and a clean release needed */
	start(&b);
	arm(&b);
	for (int i = 0; i < 30; i++) {
		run(&b, 1, 500);
		sample(&b, 0);
	}
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_CANCELLED], 1);
	CHECK_STR(b.last.text, "Erase button does not read steadily: factory reset cancelled");
	run(&b, 1, 60000);
	CHECK_INT(b.count[ERASE_ARMED], 1);
}

/* A floating pin, whatever its odds: a million samples of noise reset nothing. */
TEST(noise_never_resets)
{
	unsigned seed = 1;
	for (int pct = 5; pct <= 95; pct += 10) {
		struct bench b;
		start(&b);
		for (int i = 0; i < 100000; i++) {
			seed = seed * 1103515245u + 12345u;
			sample(&b, (int)(seed >> 16) % 100 < pct);
		}
		CHECK_INT(b.resets, 0);
	}
}

TEST(not_watched_cancels)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 1, 1000);
	b.now += 9500; /* the program did not run */
	run(&b, 1, 60000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_CANCELLED], 1);
	CHECK_STR(b.last.text, "Erase button not watched for a moment: factory reset cancelled");
	/* a gap over the release between the two presses: no second press either */
	start(&b);
	run(&b, 1, 300);
	b.now += 5000;
	run(&b, 1, 60000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_HELD], 0);
}

TEST(not_readable_cancels)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 1, 5000);
	sample(&b, -1);
	CHECK_INT(b.count[ERASE_CANCELLED], 1);
	CHECK_INT(b.last.kind, ERASE_UNREAD);
	run(&b, -1, 60000);
	run(&b, 1, 60000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.count[ERASE_UNREAD], 1);
	run(&b, 0, 1200);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
	/* never readable: said once, nothing else */
	memset(&b, 0, sizeof b);
	erase_init(&b.e);
	run(&b, -1, 600000);
	CHECK_INT(b.count[ERASE_UNREAD], 1);
	CHECK_STR(b.last.text, "Erase button cannot be read: ignored until it reads let go");
	CHECK_INT(b.resets, 0);
}

TEST(turned_off)
{
	struct bench b;
	start(&b);
	b.in.off = true;
	run(&b, 1, 60000);
	CHECK_INT(b.count[ERASE_REFUSED], 1);
	CHECK_STR(b.last.text, "Factory reset is disabled by the administrator: Erase button ignored");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	/* turned off while armed, and while held */
	for (int held = 0; held < 2; held++) {
		start(&b);
		arm(&b);
		if (held)
			run(&b, 1, 5000);
		b.in.off = true;
		run(&b, held, 60000);
		CHECK_INT(b.count[ERASE_REFUSED], 1);
		CHECK_INT(b.resets, 0);
		b.in.off = false;
		run(&b, held, 60000);
		CHECK_INT(b.resets, 0);
	}
}

TEST(flash_being_written)
{
	struct bench b;
	start(&b);
	b.in.busy = true;
	run(&b, 1, 300);
	CHECK_INT(b.last.kind, ERASE_REFUSED);
	CHECK_STR(b.last.text, "The flash is being written: no factory reset now, Erase button ignored");
	b.in.busy = false;
	run(&b, 0, 1000);
	arm(&b);
	run(&b, 1, 9000);
	b.in.busy = true;
	run(&b, 1, 3000);
	CHECK_INT(b.resets, 0);
	CHECK_INT(b.last.kind, ERASE_REFUSED);
}

TEST(chatter_is_shut_out)
{
	struct bench b;
	start(&b);
	for (int i = 0; i < 1000; i++) {
		run(&b, 1, 300);
		run(&b, 0, 300);
	}
	CHECK_INT(b.count[ERASE_UNSTEADY], 1);
	CHECK(b.count[ERASE_ARMED] <= ERASE_PRESSES);
	CHECK_STR(b.last.text, "Erase button pressed more than 6 times with no reset: ignored until it has been let go for 3 minutes");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	run(&b, 0, 181000);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 1);
	/* a person's three whole tries, one after the other, are not chatter */
	start(&b);
	for (int i = 0; i < 3; i++) {
		run(&b, 0, 1000);
		arm(&b);
		run(&b, 1, i < 2 ? 8000 : 10500);
		run(&b, 0, 700);
	}
	CHECK_INT(b.resets, 1);
	/* a few presses now and then are fine */
	start(&b);
	for (int i = 0; i < 100; i++) {
		run(&b, 1, 300);
		run(&b, 0, 120000);
	}
	CHECK_INT(b.count[ERASE_UNSTEADY], 0);
	CHECK_INT(b.count[ERASE_ARMED], 100);
}

TEST(reset_failed)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	REQUIRE(b.resets == 1);
	erase_failed(&b.e, b.now, NULL);
	take(&b);
	CHECK_INT(b.last.kind, ERASE_FAILED);
	CHECK_STR(b.last.text, "Factory reset failed: see the log");
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_FAILED);
	/* still held: nothing starts again by itself */
	run(&b, 1, 59000);
	CHECK_INT(b.resets, 1);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_FAILED);
	run(&b, 1, 2000);
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_NONE);
	run(&b, 0, 1200);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	CHECK_INT(b.resets, 2);
	erase_failed(&b.e, b.now, "the flash is being written");
	take(&b);
	CHECK_STR(b.last.text, "Factory reset failed: the flash is being written");
	run(&b, 0, 1200);
	run(&b, 1, 300); /* a press: the failure has been seen */
	CHECK_INT(erase_show(&b.e, b.now), ERASE_SHOW_ARMED);
}

TEST(no_restart_is_a_failure)
{
	struct bench b;
	start(&b);
	arm(&b);
	run(&b, 1, 10500);
	run(&b, 0, 700);
	erase_done(&b.e, b.now);
	take(&b);
	run(&b, 0, 119000);
	CHECK_INT(b.last.kind, ERASE_DONE);
	run(&b, 0, 2000);
	CHECK_INT(b.last.kind, ERASE_FAILED);
	CHECK_STR(b.last.text, "Factory reset failed: the unit has not restarted");
}

/* A contact that opens and closes by itself, slowly (ten seconds on average, as a wet one
 * might): no rule can tell it from a hand for ever, but it gets six presses, then needs three
 * quiet minutes: those six may reset, a day of it does no more. */
TEST(slow_toggling)
{
	unsigned seed = 7;
	int resets = 0;
	for (int day = 0; day < 20; day++) {
		struct bench b;
		start(&b);
		for (int64_t end = b.now + 86400000; b.now < end && b.resets == 0;) {
			int level = b.e.raw != 1, more = 1;
			while (more) { /* an exponential length, mean 10 s */
				sample(&b, level);
				seed = seed * 1103515245u + 12345u;
				more = (seed >> 16) % 200 != 0;
			}
		}
		resets += b.resets > 0;
	}
	CHECK(resets <= 14);
}
