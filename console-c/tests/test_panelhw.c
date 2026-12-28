/* SPDX-License-Identifier: GPL-2.0-only */
/* panelhw: the LEDs' patterns on a stand-in for /sys/class/leds (plain files), and the button's
 * refusals (a GPIO chip cannot be stood in for here). */
#include "panelhw.h"

#include "t.h"

static const char *files[] = {"trigger", "brightness", "delay_on", "delay_off"};
static char dir[4300];

static void make(void)
{
	snprintf(dir, sizeof dir, "%s/leds", t_tmpdir());
	mkdir(dir, 0700);
	for (int i = 0; i < 2; i++) {
		char p[4500];
		snprintf(p, sizeof p, "%s/%s", dir, i ? PANELHW_BOTTOM : PANELHW_TOP);
		mkdir(p, 0700);
		for (int k = 0; k < 4; k++) {
			snprintf(p, sizeof p, "%s/%s/%s", dir, i ? PANELHW_BOTTOM : PANELHW_TOP, files[k]);
			FILE *f = fopen(p, "w");
			if (CHECK(f != NULL))
				fclose(f);
		}
	}
}

/* What a file was last given (then emptied): the program does not truncate, as sysfs has no
 * need of it. */
static const char *got(const char *led, const char *file)
{
	static char out[4][32];
	static int next;
	char *o = out[next++ % 4], p[4500];
	memset(o, 0, 32);
	snprintf(p, sizeof p, "%s/%s/%s", dir, led, file);
	FILE *f = fopen(p, "r");
	if (f != NULL) {
		if (fread(o, 1, 31, f) == 0)
			o[0] = '\0';
		fclose(f);
	}
	if (truncate(p, 0) != 0)
		CHECK(0);
	return o;
}

#define LED(led, trig, bright, on, off)                                                       \
	do {                                                                                  \
		CHECK_STR(got(led, "trigger"), trig);                                         \
		CHECK_STR(got(led, "brightness"), bright);                                    \
		CHECK_STR(got(led, "delay_on"), on);                                          \
		CHECK_STR(got(led, "delay_off"), off);                                        \
	} while (0)

TEST(patterns)
{
	make();
	struct leds l = {.dir = dir};
	char err[512] = "";
	CHECK_INT(leds_show(&l, LEDS_STARTING, 0, err, sizeof err), 0);
	LED(PANELHW_TOP, "none", "255", "", "");
	LED(PANELHW_BOTTOM, "none", "255", "", "");
	CHECK_INT(leds_show(&l, LEDS_NORMAL, 0, err, sizeof err), 0);
	LED(PANELHW_TOP, "none", "255", "", "");
	LED(PANELHW_BOTTOM, "timer", "", "500", "500");
	/* nothing written while nothing changes */
	for (int t = 0; t < 10000; t += 50)
		CHECK_INT(leds_show(&l, LEDS_NORMAL, t, err, sizeof err), 0);
	LED(PANELHW_TOP, "", "", "", "");
	LED(PANELHW_BOTTOM, "", "", "", "");
	CHECK_INT(leds_show(&l, LEDS_ARMED, 0, err, sizeof err), 0);
	LED(PANELHW_TOP, "none", "255", "", "");
	LED(PANELHW_BOTTOM, "timer", "", "100", "100");
	CHECK_INT(leds_show(&l, LEDS_FAILED, 0, err, sizeof err), 0);
	LED(PANELHW_TOP, "timer", "", "500", "500");
	LED(PANELHW_BOTTOM, "none", "255", "", "");
}

TEST(let_go_flashes_together)
{
	make();
	struct leds l = {.dir = dir};
	char err[512] = "";
	CHECK_INT(leds_show(&l, LEDS_LETGO, 1000, err, sizeof err), 0);
	LED(PANELHW_TOP, "none", "255", "", "");
	LED(PANELHW_BOTTOM, "none", "255", "", "");
	CHECK_INT(leds_show(&l, LEDS_LETGO, 1250, err, sizeof err), 0);
	LED(PANELHW_TOP, "", "0", "", "");
	LED(PANELHW_BOTTOM, "", "0", "", "");
	/* from the hold's turns: both set again */
	CHECK_INT(leds_show(&l, LEDS_HOLD, 1250, err, sizeof err), 0);
	got(PANELHW_TOP, "brightness"), got(PANELHW_BOTTOM, "brightness");
	CHECK_INT(leds_show(&l, LEDS_LETGO, 1500, err, sizeof err), 0);
	CHECK_STR(got(PANELHW_TOP, "brightness"), "255");
	CHECK_STR(got(PANELHW_BOTTOM, "brightness"), "255");
}

TEST(hold_takes_turns)
{
	make();
	struct leds l = {.dir = dir};
	char err[512] = "";
	CHECK_INT(leds_show(&l, LEDS_HOLD, 1000, err, sizeof err), 0);
	LED(PANELHW_TOP, "none", "255", "", "");
	LED(PANELHW_BOTTOM, "none", "0", "", "");
	CHECK_INT(leds_show(&l, LEDS_HOLD, 1200, err, sizeof err), 0);
	LED(PANELHW_TOP, "", "", "", "");
	CHECK_INT(leds_show(&l, LEDS_HOLD, 1250, err, sizeof err), 0);
	LED(PANELHW_TOP, "", "0", "", "");
	LED(PANELHW_BOTTOM, "", "255", "", "");
}

TEST(no_leds_is_said_once_a_change)
{
	struct leds l = {.dir = "/nonexistent/leds"};
	char err[512] = "";
	CHECK_INT(leds_show(&l, LEDS_NORMAL, 0, err, sizeof err), -1);
	CHECK(strstr(err, "/nonexistent/leds/con-ng:green:") != NULL);
	CHECK(strstr(err, "no such file or directory") != NULL);
	CHECK_INT(leds_show(&l, LEDS_NORMAL, 50, err, sizeof err), 0);
}

TEST(button_not_there)
{
	char err[512] = "", chips[4300];
	snprintf(chips, sizeof chips, "%s/gpiochip", t_tmpdir());
	CHECK_INT(button_open(chips, PANELHW_LABEL, 3, err, sizeof err), -1);
	CHECK(strstr(err, "no GPIO chip \"KS8695\" at ") != NULL);
	/* a file that is no GPIO chip */
	char p[4400];
	snprintf(p, sizeof p, "%s0", chips);
	FILE *f = fopen(p, "w");
	REQUIRE(f != NULL);
	fclose(f);
	CHECK_INT(button_open(chips, PANELHW_LABEL, 3, err, sizeof err), -1);
	int fd = fileno(stdin);
	CHECK_INT(button_read(fd), -1);
}
