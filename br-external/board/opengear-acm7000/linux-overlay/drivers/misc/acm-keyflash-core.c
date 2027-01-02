// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Opengear ACM7000: read, write and erase the master key's two places in the boot
 * loader's SPI flash, and nothing else there. See acm-keyflash-core.h.
 *
 * No kernel dependencies, so the same source is tested on the build host against a
 * model of the chip (tests/test_acm_keyflash.c).
 */
#include "acm-keyflash-core.h"

#define RDID	0x9f
#define RDSR	0x05
#define RDFSR	0x70
#define READ4	0x13	/* always with four address bytes */
#define WREN	0x06
#define WRDI	0x04
#define PP	0x02
#define SE	0xd8

#define SR_WIP		0x01
#define SR_WEL		0x02
#define FSR_READY	0x80
#define FSR_PAUSED	0x44	/* an erase or a write suspended */
#define FSR_ERRORS	0x3a	/* erase, write, voltage, protection */
#define FSR_4BYTE	0x01

#define PROGRAM_US	20000		/* the data sheet: 5 ms at most */
#define ERASE_US	6000000		/* 3 s at most */
#define CHUNK		64u

/* In the factory's "reserved" area (0x17A0000 to the end), below the 4 MiB at the top that the chip protects. */
static const unsigned int place_at[ACM_KF_PLACES] = { 0x1800000, 0x1b00000 };

static const unsigned char mark[16] = "con-ng was here";

static int ask(struct acm_kf_io *io, unsigned char code, unsigned char *in, unsigned int n)
{
	return io->cmd(io->ctx, &code, 1, in, n) ? ACM_KF_EBUS : 0;
}

static void address(unsigned char *out, unsigned char code, unsigned int place, unsigned int off)
{
	unsigned int at = place_at[place] + off;

	out[0] = code;
	out[1] = at >> 24;
	out[2] = at >> 16;
	out[3] = at >> 8;
	out[4] = at;
}

/* The protected part: 2^(BP-1) blocks at the top, or at the bottom with TB. */
static int protected(unsigned char status, unsigned int place)
{
	unsigned int bp = (status >> 2 & 7) | (status >> 3 & 8), n = bp > 10 ? ACM_KF_CHIP : bp ? ACM_KF_AREA << (bp - 1) : 0;
	unsigned int from = status & 0x20 ? 0 : ACM_KF_CHIP - n;

	return n && place_at[place] < from + n && place_at[place] + ACM_KF_AREA > from;
}

static int present(struct acm_kf_io *io, struct acm_kf_chip *chip)
{
	int err = ask(io, RDID, chip->id, sizeof(chip->id));

	if (err)
		return err;
	return chip->id[0] == 0x20 && chip->id[1] == 0xba && chip->id[2] == 0x19 ? 0 : ACM_KF_EID;
}

int acm_kf_check(struct acm_kf_io *io, unsigned int place, struct acm_kf_chip *chip)
{
	int err;

	chip->status = chip->flags = 0;
	if (place >= ACM_KF_PLACES)
		return ACM_KF_EPLACE;
	err = present(io, chip);
	if (err)
		return err;
	err = ask(io, RDSR, &chip->status, 1);
	if (!err)
		err = ask(io, RDFSR, &chip->flags, 1);
	if (err)
		return err;
	if (!(chip->flags & FSR_READY) || (chip->flags & FSR_PAUSED) || (chip->status & SR_WIP))
		return ACM_KF_EBUSY;
	if (chip->flags & FSR_ERRORS)
		return ACM_KF_EFLAGS;
	if (!(chip->flags & FSR_4BYTE))
		return ACM_KF_EMODE;
	return protected(chip->status, place) ? ACM_KF_EPROT : 0;
}

int acm_kf_read(struct acm_kf_io *io, unsigned int place, unsigned int off, unsigned char *buf, unsigned int n)
{
	struct acm_kf_chip chip;
	unsigned char out[5];
	int err;

	if (place >= ACM_KF_PLACES || off > ACM_KF_AREA || n > ACM_KF_AREA - off)
		return ACM_KF_EPLACE;
	err = present(io, &chip);
	if (!err)
		err = ask(io, RDFSR, &chip.flags, 1);
	if (err)
		return err;
	if (!(chip.flags & FSR_READY))	/* it would answer with anything */
		return ACM_KF_EBUSY;
	address(out, READ4, place, off);
	return io->cmd(io->ctx, out, sizeof(out), buf, n) ? ACM_KF_EBUS : 0;
}

int acm_kf_holds(struct acm_kf_io *io, unsigned int place)
{
	unsigned char b[CHUNK];
	unsigned int off, i;
	int zeros = 1, ff = 1, begun = 1, ours = 1, err;

	for (off = 0; off < ACM_KF_AREA; off += CHUNK) {
		err = acm_kf_read(io, place, off, b, CHUNK);
		if (err)
			return err;
		for (i = 0; i < CHUNK; i++) {
			int in_mark = off + i < sizeof(mark);

			if (b[i])
				zeros = 0;
			if (b[i] != 0xff)
				ff = 0;
			if (in_mark ? (b[i] & mark[i]) != mark[i] : b[i] != 0xff)
				begun = 0;
			if (in_mark && b[i] != mark[i])
				ours = 0;
		}
		if (!off && ours)
			return ACM_KF_OURS;
		if (!zeros && !begun)
			return ACM_KF_OTHER;
	}
	return zeros ? ACM_KF_ZEROS : ff ? ACM_KF_ERASED : ACM_KF_BEGUN;
}

/* Until the chip is ready: 0, what it says of the command, or ACM_KF_ESTUCK. */
static int ready(struct acm_kf_io *io, unsigned int limit, unsigned int step)
{
	unsigned char flags;
	unsigned int us;

	for (us = 0; us <= limit; us += step) {
		if (!ask(io, RDFSR, &flags, 1) && (flags & FSR_READY)) {
			io->ended = io->began;
			return flags & FSR_ERRORS ? ACM_KF_EFAIL : 0;
		}
		io->delay_us(io->ctx, step);
	}
	return ACM_KF_ESTUCK;
}

/* One 02 or D8, with every look at the chip right before it. */
static int change(struct acm_kf_io *io, unsigned int place, const unsigned char *out, unsigned int n,
		  unsigned int limit, unsigned int step)
{
	struct acm_kf_chip chip;
	int err;

	if (io->began != io->ended)
		return ACM_KF_ESTUCK;
	err = acm_kf_check(io, place, &chip);
	if (err)
		return err;
	err = ask(io, WREN, 0, 0);
	if (!err)
		err = acm_kf_check(io, place, &chip);
	if (!err && !(chip.status & SR_WEL))
		err = ACM_KF_EWEL;
	if (!err) {
		io->began++;
		/* (should the controller fail in the middle, the chip may have taken it: it is waited for all the same) */
		err = io->cmd(io->ctx, out, n, 0, 0) ? ACM_KF_EBUS : 0;
		io->delay_us(io->ctx, 1);
		n = ready(io, limit, step);
		if (n)
			err = (int)n;
	}
	if (err && err != ACM_KF_ESTUCK)
		ask(io, WRDI, 0, 0);
	return err;
}

int acm_kf_program(struct acm_kf_io *io, unsigned int place, unsigned int off, const unsigned char *buf, unsigned int n)
{
	unsigned char out[5 + ACM_KF_PAGE], was[ACM_KF_PAGE];
	unsigned int i, same = 1;
	int err;

	if (place >= ACM_KF_PLACES || off >= ACM_KF_AREA || !n || n > ACM_KF_PAGE - off % ACM_KF_PAGE)
		return ACM_KF_EPLACE;
	err = acm_kf_read(io, place, off, was, n);
	if (err)
		return err;
	for (i = 0; i < n; i++) {
		if (was[i] == buf[i])
			continue;
		same = 0;
		if (was[i] != 0xff && buf[i] &&
		    !(off + i < sizeof(mark) && buf[i] == mark[off + i] && (was[i] & buf[i]) == buf[i]))
			return ACM_KF_EUSED;
	}
	if (same)
		return 0;
	address(out, PP, place, off);
	for (i = 0; i < n; i++)
		out[5 + i] = buf[i];
	err = change(io, place, out, 5 + n, PROGRAM_US, 20);
	for (i = 0; i < n; i++)		/* (a key, perhaps) */
		((volatile unsigned char *)out)[5 + i] = 0;
	if (err)
		return err;
	err = acm_kf_read(io, place, off, was, n);
	for (i = 0; i < n; i++) {
		if (!err && was[i] != buf[i])
			err = ACM_KF_EVERIFY;
		((volatile unsigned char *)was)[i] = 0;
	}
	return err;
}

int acm_kf_erase(struct acm_kf_io *io, unsigned int place, int resume)
{
	unsigned char out[5];
	int is, err;

	if (place >= ACM_KF_PLACES)
		return ACM_KF_EPLACE;
	is = acm_kf_holds(io, place);
	if (is < 0)
		return is;
	if (is == ACM_KF_OURS || (is == ACM_KF_OTHER && !resume))
		return ACM_KF_EUSED;
	address(out, SE, place, 0);
	err = change(io, place, out, sizeof(out), ERASE_US, 10000);
	if (err)
		return err;
	is = acm_kf_holds(io, place);
	return is < 0 ? is : is == ACM_KF_ERASED ? 0 : ACM_KF_EVERIFY;
}

int acm_kf_settle(struct acm_kf_io *io)
{
	if (io->began == io->ended)
		return 0;
	return ready(io, ERASE_US, 1000) == ACM_KF_ESTUCK ? ACM_KF_ESTUCK : 0;
}

const char *acm_kf_why(int err)
{
	switch (err) {
	case 0: return "ok";
	case ACM_KF_EBUS: return "the SPI controller does not answer";
	case ACM_KF_EID: return "not the flash chip expected";
	case ACM_KF_EBUSY: return "the chip is at work";
	case ACM_KF_EFLAGS: return "the chip reports an earlier error";
	case ACM_KF_EMODE: return "the chip is in its 3-byte address mode";
	case ACM_KF_EPROT: return "the chip's protection covers the place";
	case ACM_KF_EPLACE: return "outside the key's places";
	case ACM_KF_EUSED: return "the place is in other use";
	case ACM_KF_EWEL: return "the chip does not take writes";
	case ACM_KF_EFAIL: return "the chip says that it failed";
	case ACM_KF_EVERIFY: return "it does not read back as written";
	case ACM_KF_ESTUCK: return "the chip did not become ready again";
	}
	return "unknown";
}
