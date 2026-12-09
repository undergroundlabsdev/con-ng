// SPDX-License-Identifier: GPL-2.0-only
/* See boardid.h. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "boardid.h"

/* Where the kernel's files are; the environment can name another place, for tests. */
static const char *sysfs_dir(void)
{
	const char *d = getenv("CON_NG_FPGA_SYSFS");

	return d && *d ? d : "/sys/devices/platform/x15-jtag";
}

/* A small decimal number from one of the files. 0, or -1 (errno ENOENT if the file is absent). */
static int read_number(const char *name, unsigned *value)
{
	char path[512], text[32], *end;
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "%s/%s", sysfs_dir(), name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, text, sizeof(text) - 1);
	close(fd);
	if (n <= 0) {
		errno = EIO;
		return -1;
	}
	text[n] = '\0';
	errno = 0;
	*value = (unsigned)strtoul(text, &end, 10);
	if (end == text || (*end != '\n' && *end != '\0') || errno) {
		errno = EIO;
		return -1;
	}
	return 0;
}

static const char *why(void)
{
	return errno == ENOENT ? "no FPGA state in this kernel" : "cannot read the FPGA state";
}

int boardid_read(unsigned *board_id, unsigned *fpga_rev, const char **err)
{
	if (read_number("board_id", board_id) || read_number("fpga_rev", fpga_rev)) {
		*err = why();
		return -1;
	}
	return 0;
}

int fpga_is_online(void)
{
	unsigned v;

	return read_number("fpga_online", &v) == 0 && v == 1;
}

int fpga_set_online(int online, const char **err)
{
	char path[512];
	ssize_t n;
	int fd, e;

	snprintf(path, sizeof(path), "%s/fpga_online", sysfs_dir());
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		*err = errno == ENOENT ? "no FPGA state in this kernel" : "cannot change the FPGA state";
		return -1;
	}
	n = write(fd, online ? "1\n" : "0\n", 2);
	e = errno;
	close(fd);
	if (n == 2)
		return 0;
	if (e == ENODEV)
		*err = "board A is not a serial board (board id not 1 or 2: no design in the FPGA?)";
	else if (e == EBUSY)
		*err = "the JTAG device is in use";
	else
		*err = "cannot change the FPGA state";
	return -1;
}

int boardid_set_boards(int n, const char **err)
{
	char path[512], text[8];
	ssize_t w;
	int fd, len;

	snprintf(path, sizeof(path), "%s/fpga_boards", sysfs_dir());
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT) {
			*err = "this kernel does not know more than one I/O board";
			return -2;
		}
		*err = "cannot tell the kernel the boards";
		return -1;
	}
	len = snprintf(text, sizeof(text), "%d\n", n);
	w = write(fd, text, (size_t)len);
	close(fd);
	if (w != len) {
		*err = "the kernel refused the board count";
		return -1;
	}
	return 0;
}

int boardid_read_boards(unsigned *n, char *ids, size_t cap)
{
	char path[512];
	ssize_t r;
	int fd;

	if (read_number("fpga_boards", n))
		return -1;
	snprintf(path, sizeof(path), "%s/board_ids", sysfs_dir());
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	r = read(fd, ids, cap - 1);
	close(fd);
	if (r <= 0)
		return -1;
	ids[r] = '\0';
	for (char *c = ids; *c; c++) {
		if (*c == ' ')
			*c = ',';
		else if (*c == '\n')
			*c = '\0';
	}
	return 0;
}
