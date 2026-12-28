/* SPDX-License-Identifier: GPL-2.0-only */
/* panelhw: see panelhw.h. */
#include "panelhw.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/gpio.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "safefile.h"

#define CHIPS_MAX 8

static int put(const struct leds *l, const char *led, const char *file, const char *value, char *err,
	       size_t errlen)
{
	char path[PATH_MAX];
	snprintf(path, sizeof path, "%s/%s/%s", l->dir, led, file);
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n = -1;
	if (fd >= 0)
		n = write(fd, value, strlen(value));
	int e = errno;
	if (fd >= 0)
		close(fd);
	if (n == (ssize_t)strlen(value))
		return 0;
	snprintf(err, errlen, "%s: %s", path, fd >= 0 && n >= 0 ? "short write" : safefile_errstr(e));
	return -1;
}

static int solid(const struct leds *l, const char *led, bool on, char *err, size_t errlen)
{
	return put(l, led, "trigger", "none", err, errlen) == 0 &&
	       put(l, led, "brightness", on ? "255" : "0", err, errlen) == 0 ? 0 : -1;
}

/* The trigger's delays are the last ones set, not its defaults: both are always written. */
static int blink(const struct leds *l, const char *led, const char *ms, char *err, size_t errlen)
{
	return put(l, led, "trigger", "timer", err, errlen) == 0 &&
	       put(l, led, "delay_on", ms, err, errlen) == 0 &&
	       put(l, led, "delay_off", ms, err, errlen) == 0 ? 0 : -1;
}

int leds_show(struct leds *l, enum leds_pattern p, int64_t now, char *err, size_t errlen)
{
	int turn = p == LEDS_HOLD || p == LEDS_LETGO ? (int)(now / PANELHW_TURN_MS % 2) : 0;
	bool changed = p != l->shown;
	if (!changed && turn == l->turn)
		return 0;
	l->shown = p;
	l->turn = turn;
	int top = 0, bottom = 0;
	switch (p) {
	case LEDS_UNKNOWN:
		break;
	case LEDS_STARTING:
		top = solid(l, PANELHW_TOP, true, err, errlen);
		bottom = solid(l, PANELHW_BOTTOM, true, err, errlen);
		break;
	case LEDS_NORMAL:
		top = solid(l, PANELHW_TOP, true, err, errlen);
		bottom = blink(l, PANELHW_BOTTOM, "500", err, errlen);
		break;
	case LEDS_ARMED:
		top = solid(l, PANELHW_TOP, true, err, errlen);
		bottom = blink(l, PANELHW_BOTTOM, "100", err, errlen);
		break;
	case LEDS_HOLD:
	case LEDS_LETGO: {
		bool on = turn == 0, low = p == LEDS_LETGO ? on : !on;
		if (changed) {
			top = solid(l, PANELHW_TOP, on, err, errlen);
			bottom = solid(l, PANELHW_BOTTOM, low, err, errlen);
		} else { /* no trigger now: the brightness alone */
			top = put(l, PANELHW_TOP, "brightness", on ? "255" : "0", err, errlen);
			bottom = put(l, PANELHW_BOTTOM, "brightness", low ? "255" : "0", err, errlen);
		}
		break;
	}
	case LEDS_FAILED:
		top = blink(l, PANELHW_TOP, "500", err, errlen);
		bottom = solid(l, PANELHW_BOTTOM, true, err, errlen);
		break;
	}
	return top == 0 && bottom == 0 ? 0 : -1;
}

int button_open(const char *chips, const char *label, int line, char *err, size_t errlen)
{
	snprintf(err, errlen, "no GPIO chip \"%s\" at %s0 to %d", label, chips, CHIPS_MAX - 1);
	for (int i = 0; i < CHIPS_MAX; i++) {
		char path[PATH_MAX];
		snprintf(path, sizeof path, "%s%d", chips, i);
		int fd = open(path, O_RDWR | O_CLOEXEC);
		if (fd < 0)
			continue;
		struct gpiochip_info info;
		memset(&info, 0, sizeof info);
		if (ioctl(fd, GPIO_GET_CHIPINFO_IOCTL, &info) != 0 ||
		    strncmp(info.label, label, sizeof info.label) != 0 || line < 0 ||
		    (unsigned)line >= info.lines) {
			close(fd);
			continue;
		}
		struct gpiohandle_request req;
		memset(&req, 0, sizeof req);
		req.lineoffsets[0] = (unsigned)line;
		req.lines = 1;
		req.flags = GPIOHANDLE_REQUEST_INPUT | GPIOHANDLE_REQUEST_ACTIVE_LOW;
		snprintf(req.consumer_label, sizeof req.consumer_label, "con-ng Erase button");
		int rc = ioctl(fd, GPIO_GET_LINEHANDLE_IOCTL, &req), e = errno;
		close(fd);
		if (rc == 0 && req.fd >= 0) {
			fcntl(req.fd, F_SETFD, FD_CLOEXEC);
			return req.fd;
		}
		snprintf(err, errlen, "GPIO%d of %s: %s", line, path, safefile_errstr(e));
		return -1;
	}
	return -1;
}

int button_read(int fd)
{
	struct gpiohandle_data d;
	memset(&d, 0, sizeof d);
	if (ioctl(fd, GPIOHANDLE_GET_LINE_VALUES_IOCTL, &d) != 0)
		return -1;
	return d.values[0] != 0;
}
