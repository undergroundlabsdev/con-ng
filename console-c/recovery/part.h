/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * part: the recovery store's partition on the internal USB drive: the third, behind the two
 * that con-usb prepare makes (the second image with the settings copies; the port logs), in
 * the space it leaves free. Made only on a drive whose table is con-usb's to the sector,
 * with nothing in the third and fourth places: any other is left as it is.
 */
#ifndef CON_RECOVERY_PART_H
#define CON_RECOVERY_PART_H

#include <stddef.h>

/* In sectors of 512 bytes; the first two are con-usb's (P1_START ...). */
#define PART1_START 8192u
#define PART1_SIZE 1048576u
#define PART2_START 1056768u
#define PART2_SIZE 8388608u
#define PART3_START 9445376u
#define PART3_SIZE 8388608u /* 4 GiB: the largest store */

/* The third partition is on the drive dev and known to the kernel. 0: it was there; 1: made
 * now, its first 64 KiB zeroed before the table named it; -1 with why. */
int part_make(const char *dev, char *why, size_t whylen);

#endif
