/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * panelhw: the IM42xx's two system LEDs and its Erase button, as the kernel gives them.
 *
 * The LEDs are the kernel's leds-gpio devices (patch 0016), both green: "con-ng:green:power",
 * the top one, and "con-ng:green:heartbeat", the bottom one. A pattern is set once, when it
 * changes, and the blinking is the kernel's (the timer trigger), so that it goes on whatever
 * becomes of this program; only the hold's and the release's are written here at each turn.
 *
 *   pattern          top                  bottom
 *   LEDS_STARTING    on                   on                 starting, resetting, flash being
 *                                                            written: do not power off
 *   LEDS_NORMAL      on                   500 ms on and off  as the stock firmware
 *   LEDS_ARMED       on                   100 ms on and off
 *   LEDS_HOLD        in turn, 250 ms each
 *   LEDS_LETGO       both together, 250 ms on and off        held long enough: let go
 *   LEDS_FAILED      500 ms on and off    on                 the console service does not
 *                                                            run, or a reset failed
 * (And without this program: a kernel panic, the top one 200 ms on and off; restarting, off.)
 *
 * The button is a line of the KS8695's GPIO chip read through the GPIO character device: the
 * chip is found by its label, never by its number alone, and the line is asked for as an
 * input, active low (pressed reads 1).
 */
#ifndef CONSOLE_C_PANELHW_H
#define CONSOLE_C_PANELHW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PANELHW_LEDS "/sys/class/leds"
#define PANELHW_CHIPS "/dev/gpiochip"
#define PANELHW_LABEL "KS8695"
#define PANELHW_LINE 3 /* the Erase button: EXTERN3 (U-Boot and the stock kernel read it) */
#define PANELHW_TOP "con-ng:green:power"
#define PANELHW_BOTTOM "con-ng:green:heartbeat"
#define PANELHW_TURN_MS 250

enum leds_pattern { LEDS_UNKNOWN, LEDS_STARTING, LEDS_NORMAL, LEDS_ARMED, LEDS_HOLD, LEDS_LETGO, LEDS_FAILED };

struct leds {
	const char *dir;         /* PANELHW_LEDS */
	enum leds_pattern shown; /* zero to start: the first call writes */
	int turn;
};

/* Show pattern p at now (milliseconds). Writes only what changes. 0, or -1 with why in err (said
 * once a change: the pattern is not tried again until it changes). */
int leds_show(struct leds *l, enum leds_pattern p, int64_t now, char *err, size_t errlen);

/* Open the button: a descriptor for button_read, or -1 with why in err. */
int button_open(const char *chips, const char *label, int line, char *err, size_t errlen);

/* 1 pressed, 0 let go, -1 with errno. */
int button_read(int fd);

#endif
