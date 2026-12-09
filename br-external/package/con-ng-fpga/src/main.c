// SPDX-License-Identifier: GPL-2.0-only
/*
 * slc-fpga: load the stock design into the SLC16's FPGA, and look at the result.
 *
 *   slc-fpga idcode      read the chip's IDCODE over JTAG (changes nothing)
 *   slc-fpga load FILE   load the design from the stock file into every I/O board's FPGA
 *                        on the JTAG chain (one, two or three), then read the board id
 *   slc-fpga clear       make the chip drop its design
 *   slc-fpga id          show board id and FPGA revision (read by the kernel)
 *   slc-fpga online      bring the serial ports up (the kernel checks the board id)
 *   slc-fpga offline     take the serial ports down
 *
 * While the ports are online the kernel refuses the JTAG device, so load and clear need
 * an offline first: a running set of ports is never emptied by accident.
 *
 * Exit status: 0 done, 1 failed (one line on stderr), 2 wrong usage.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "boardid.h"
#include "jam.h"
#include "jtag.h"
#include "pins_x15jtag.h"

#define MAX_FILE (1024 * 1024)

static int fail(const char *what, const char *detail)
{
	if (detail)
		fprintf(stderr, "slc-fpga: %s %s\n", what, detail);
	else
		fprintf(stderr, "slc-fpga: %s\n", what);
	return 1;
}

static int usage(void)
{
	fputs("usage: slc-fpga idcode | load FILE | clear | id | online | offline\n", stderr);
	return 2;
}

static void on_signal(int sig)
{
	(void)sig;
	pins_x15jtag_stop = 1;
}

static void catch_signals(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
}

/* The whole file in a malloc'd buffer; NULL with *err set if it cannot be read whole. */
static uint8_t *read_file(const char *path, size_t *len, const char **err)
{
	uint8_t *buf = malloc(MAX_FILE + 1);
	size_t n = 0;
	int fd;

	*err = "cannot read";
	if (!buf)
		return NULL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		free(buf);
		return NULL;
	}
	for (;;) {
		ssize_t r = read(fd, buf + n, MAX_FILE + 1 - n);

		if (r < 0) {
			close(fd);
			free(buf);
			return NULL;
		}
		if (r == 0)
			break;
		n += (size_t)r;
		if (n > MAX_FILE) {
			close(fd);
			free(buf);
			*err = "too large to be the design file:";
			return NULL;
		}
	}
	close(fd);
	*len = n;
	return buf;
}

static int jtag_failed(int e)
{
	/* A signal shows as an I/O error from the pins; any other error is the chip's own. */
	return fail(e == FPGA_EIO && pins_x15jtag_stop ? "interrupted" : fpga_strerror(e), NULL);
}

static int print_id(void)
{
	unsigned board_id, fpga_rev;
	const char *err;

	if (boardid_read(&board_id, &fpga_rev, &err))
		return fail(err, NULL);
	printf("board_id=%u\nfpga_rev=%u\n", board_id, fpga_rev);
	{
		unsigned n;
		char ids[64];

		if (boardid_read_boards(&n, ids, sizeof(ids)) == 0)
			printf("boards=%u\nboard_ids=%s\n", n, ids);
	}
	return 0;
}

/* Why the JTAG device could not be had: the usual reason is that the ports are online. */
static int no_pins(const char *err)
{
	if (fpga_is_online())
		return fail("the serial ports are online (run: slc-fpga offline)", NULL);
	return fail(err, NULL);
}

static int cmd_online(int online)
{
	const char *err;

	if (fpga_set_online(online, &err))
		return fail(err, NULL);
	puts(online ? "online" : "offline");
	return 0;
}

static int cmd_idcode(void)
{
	struct jtag_pins pins;
	const char *err;
	uint32_t id = 0;
	int e;

	if (pins_x15jtag_open(&pins, &err))
		return no_pins(err);
	e = fpga_read_idcode(&pins, &id);
	pins_x15jtag_close(&pins);
	if (e == FPGA_EIO)
		return jtag_failed(e);
	printf("idcode=%08lX\n", (unsigned long)id);
	if (e)
		return fail("nothing answers on the JTAG lines", NULL);
	return 0;
}

static int cmd_clear(void)
{
	struct jtag_pins pins;
	const char *err;
	int e;

	if (pins_x15jtag_open(&pins, &err))
		return no_pins(err);
	e = fpga_clear(&pins);
	pins_x15jtag_close(&pins);
	if (e)
		return jtag_failed(e);
	puts("cleared");
	return 0;
}

static int cmd_load(const char *path)
{
	struct jtag_pins pins;
	struct timespec t0, t1;
	const char *err;
	uint8_t *file, *design;
	size_t len;
	unsigned board_id, fpga_rev;
	int e, boards = 0;

	/* The file is judged first: no line is touched for a file that is not the design. */
	file = read_file(path, &len, &err);
	if (!file)
		return fail(err, path);
	e = jam_load_design(file, len, &design, &err);
	free(file);
	if (e)
		return fail(err, NULL);

	if (pins_x15jtag_open(&pins, &err)) {
		free(design);
		return no_pins(err);
	}
	clock_gettime(CLOCK_MONOTONIC, &t0);
	e = fpga_configure_all(&pins, design, &boards);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	if (e == FPGA_EIDCODE) {	/* what answered, for whoever reads the log */
		uint32_t first = 0;

		if (fpga_read_idcode(&pins, &first) != FPGA_EIO)
			printf("idcode=%08lX\n", (unsigned long)first);
	}
	pins_x15jtag_close(&pins);
	free(design);
	if (e)
		return jtag_failed(e);
	printf("idcode=%08lX\n", (unsigned long)FPGA_IDCODE);
	printf("boards=%d\n", boards);
	printf("load_ms=%ld\n", (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000));

	/* The kernel reads the windows of the boards found, and no others. */
	e = boardid_set_boards(boards, &err);
	if (e == -1 || (e == -2 && boards > 1))	/* a kernel that knows one board: fine for one */
		return fail(err, NULL);
	if (boardid_read(&board_id, &fpga_rev, &err))
		return fail(err, NULL);
	printf("board_id=%u\nfpga_rev=%u\n", board_id, fpga_rev);
	if (board_id != BOARD_ID_RS232_16 && board_id != BOARD_ID_RS232_8)
		return fail("the design is loaded but board A's id is not 1 or 2 (a 16- or 8-port RS232 board)", NULL);
	return 0;
}

int main(int argc, char **argv)
{
	const char *cmd = argc > 1 ? argv[1] : "";

	setvbuf(stdout, NULL, _IOLBF, 0);
	catch_signals();
	if (!strcmp(cmd, "idcode") && argc == 2)
		return cmd_idcode();
	if (!strcmp(cmd, "clear") && argc == 2)
		return cmd_clear();
	if (!strcmp(cmd, "id") && argc == 2)
		return print_id();
	if (!strcmp(cmd, "online") && argc == 2)
		return cmd_online(1);
	if (!strcmp(cmd, "offline") && argc == 2)
		return cmd_online(0);
	if (!strcmp(cmd, "load") && argc == 3)
		return cmd_load(argv[2]);
	return usage();
}
