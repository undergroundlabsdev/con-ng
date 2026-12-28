/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mtd: the master key's places on the Opengear, the partition "con-ng-key" (chip 0xF80000, two
 * blocks of 128 KiB; kernel patch 0014). Nothing else is ever opened for writing. Before it
 * is, the kernel's own description must say that this is that partition, at that offset, of
 * that size and block size, and that the boot loader's two partitions cannot be written.
 *
 * Each write is read back at once, before anything else is done: the chip's driver leaves the
 * chip answering with its status after a write, until the next read, and the boot loader runs
 * from this chip.
 */
#ifndef CON_KEY_MTD_H
#define CON_KEY_MTD_H

#include "record.h"

#define KM_NAME "con-ng-key"
#define KM_OFFSET 0xF80000L
#define KM_BLOCK 0x20000L

struct mtd {
	int fd;                   /* -1: not open; err says why */
	bool writable, regular;   /* regular: a test's stand-in, a file */
	char err[128];
	struct kr_flash flash;
};

/* sys and dev: /sys/class/mtd and /dev. A partition that is not as it must be is not opened:
 * every read then fails with the reason. Always 0 or -1, and m usable either way. */
int mtd_open(struct mtd *m, const char *sys, const char *dev, bool write);
void mtd_close(struct mtd *m);

/* What a place's whole block holds. */
enum mtd_holds {
	MTD_UNREAD, MTD_OURS,
	MTD_PADDING,              /* zeros, as the stock firmware leaves it */
	MTD_RECORD,               /* somewhere in it, something like a con-ng record or key */
	MTD_OTHER,
};
enum mtd_holds mtd_look(struct mtd *m, int place);

/* Erases a place's block, if it holds padding, or other bytes and clear is set: never one with
 * anything like a record. Then every byte reads FF. 0, or -1 with err. */
int mtd_erase(struct mtd *m, int place, bool clear, char *err, size_t errlen);

#endif
