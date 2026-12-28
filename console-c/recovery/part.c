/* SPDX-License-Identifier: GPL-2.0-only */
/* part: see part.h. */
#include "part.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/blkpg.h>
#include <linux/fs.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define ENTRY(i) (446 + 16 * (i))
#define TYPE_LINUX 0x83

static uint32_t le32(const unsigned char *p)
{
	return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put32(unsigned char *p, uint32_t v)
{
	for (int i = 0; i < 4; i++)
		p[i] = (unsigned char)(v >> 8 * i);
}

static bool is(const unsigned char *e, uint32_t start, uint32_t size)
{
	return e[4] == TYPE_LINUX && le32(e + 8) == start && le32(e + 12) == size;
}

static bool blank(const unsigned char *e, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (e[i] != 0)
			return false;
	return true;
}

static int no(char *why, size_t n, int fd, const char *text)
{
	snprintf(why, n, "%s", text);
	close(fd);
	return -1;
}

int part_make(const char *dev, char *why, size_t whylen)
{
	unsigned char t[512];
	static const unsigned char zero[65536];
	struct stat st;
	int fd = open(dev, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0 || fstat(fd, &st) != 0) {
		snprintf(why, whylen, "%s: %s", dev, strerror(errno));
		if (fd >= 0)
			close(fd);
		return -1;
	}
	if (pread(fd, t, sizeof t, 0) != (ssize_t)sizeof t)
		return no(why, whylen, fd, "the drive's partition table cannot be read");
	if (t[510] != 0x55 || t[511] != 0xaa || !is(t + ENTRY(0), PART1_START, PART1_SIZE) ||
	    !is(t + ENTRY(1), PART2_START, PART2_SIZE) || !blank(t + ENTRY(3), 16))
		return no(why, whylen, fd, "the drive's partitions are not as con-usb prepare makes them");
	int made = 0;
	if (!is(t + ENTRY(2), PART3_START, PART3_SIZE)) {
		if (!blank(t + ENTRY(2), 16))
			return no(why, whylen, fd, "the drive has a third partition that is not con-ng's");
		if (lseek(fd, 0, SEEK_END) < ((off_t)PART3_START + PART3_SIZE) * 512)
			return no(why, whylen, fd, "the drive has no room for the store");
		/* What was there before must not look like a file system of the store's. */
		if (pwrite(fd, zero, sizeof zero, (off_t)PART3_START * 512) != (ssize_t)sizeof zero ||
		    fsync(fd) != 0)
			return no(why, whylen, fd, "the drive cannot be written");
		unsigned char *e = t + ENTRY(2);
		memcpy(e, "\0\376\377\377\203\376\377\377", 8);
		put32(e + 8, PART3_START);
		put32(e + 12, PART3_SIZE);
		if (pwrite(fd, t, sizeof t, 0) != (ssize_t)sizeof t || fsync(fd) != 0)
			return no(why, whylen, fd, "the drive's partition table cannot be written");
		made = 1;
	}
	if (S_ISBLK(st.st_mode)) {
		/* Only this one is told of: the others are in use, and BLKRRPART would refuse. */
		struct blkpg_partition p = {.start = (long long)PART3_START * 512,
					    .length = (long long)PART3_SIZE * 512, .pno = 3};
		struct blkpg_ioctl_arg a = {.op = BLKPG_ADD_PARTITION, .datalen = sizeof p, .data = &p};
		if (ioctl(fd, BLKPG, &a) != 0 && errno != EBUSY)
			return no(why, whylen, fd, "the kernel did not take the new partition: restart the unit");
	}
	close(fd);
	return made;
}
