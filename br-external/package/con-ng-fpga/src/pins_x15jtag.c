// SPDX-License-Identifier: GPL-2.0-only
/*
 * See pins_x15jtag.h. The kernel's driver (arch/mips/alchemy/x15-jtag.c in this project's
 * kernel overlay) owns GPIO2 lines 4 to 7 and clocks them: a write is a run of steps, one
 * byte per TCK cycle, and a read gives back TDO's level in each cycle of the last write.
 * The step bits here (JTAG_STEP_TDI, JTAG_STEP_TMS) are the driver's.
 */
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include "pins_x15jtag.h"

#define DEVICE "/dev/x15-jtag"

volatile sig_atomic_t pins_x15jtag_stop;

static int fd = -1;

static int x15_cycles(void *ctx, const uint8_t *steps, size_t n, uint8_t *tdo)
{
	(void)ctx;
	if (pins_x15jtag_stop || n == 0 || n > JTAG_MAX_STEPS)
		return -1;
	if (write(fd, steps, n) != (ssize_t)n)
		return -1;
	if (tdo && read(fd, tdo, n) != (ssize_t)n)
		return -1;
	return 0;
}

static void x15_delay(void *ctx, unsigned us)
{
	struct timespec ts = { us / 1000000, (long)(us % 1000000) * 1000 };

	(void)ctx;
	while (nanosleep(&ts, &ts) < 0 && errno == EINTR && !pins_x15jtag_stop)
		;
}

int pins_x15jtag_open(struct jtag_pins *p, const char **err)
{
	fd = open(DEVICE, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		if (errno == EBUSY)
			*err = "JTAG lines are in use";
		else if (errno == ENOENT || errno == ENODEV || errno == ENXIO)
			*err = "no " DEVICE " (this kernel has no X15 JTAG driver)";
		else
			*err = "cannot open " DEVICE;
		return -1;
	}
	p->ctx = NULL;
	p->cycles = x15_cycles;
	p->delay_us = x15_delay;
	return 0;
}

void pins_x15jtag_close(struct jtag_pins *p)
{
	(void)p;
	if (fd >= 0)
		close(fd);
	fd = -1;
}
