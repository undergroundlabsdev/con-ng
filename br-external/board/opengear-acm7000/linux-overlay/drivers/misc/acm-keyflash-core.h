/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ACM_KEYFLASH_CORE_H
#define ACM_KEYFLASH_CORE_H
/*
 * Opengear ACM7000: the master key's two places in the boot loader's SPI flash (con-ng
 * project, docs/superpowers/specs/2026-12-31-acm7004-flash-install-design.md, "The
 * master key's place", and 2026-12-24-master-key-design.md).
 *
 * The chip (Micron N25Q256A, 32 MiB, blocks of 64 KiB) holds the boot loader, its
 * settings and the factory's image, and a restart does not reset it. So:
 *
 *  - the commands here are all there are: 9F 05 70 13 (reads), 06 02 D8 04. None
 *    changes the chip's mode or one of its registers;
 *  - 02 and D8 take as many address bytes as the chip's mode says. In the 3-byte mode
 *    the four sent here would write into the boot loader. The boot loader sets the 4-byte
 *    mode at every start, and nobody changes it after that; all the same it is looked at
 *    right before each 02 and D8, with the chip's number, its state and its protection;
 *  - an address is made from a place's number and an offset within it, nowhere else;
 *  - nothing is erased but zeros (as the factory left the places), what is erased already, and an
 *    unfinished beginning of con-ng's own. Never a place that begins with con-ng's mark.
 *
 * No kernel dependencies: tests/test_acm_keyflash.c runs it against a model of the chip.
 */
#define ACM_KF_PLACES	2
#define ACM_KF_AREA	0x10000u	/* a place: one erase block */
#define ACM_KF_PAGE	256u
#define ACM_KF_CHIP	0x2000000u

struct acm_kf_io {
	/* One command: NOUT bytes out, then NIN in, with the chip selected all the while. 0, or not 0 if the
	 * controller did not do it. */
	int (*cmd)(void *ctx, const unsigned char *out, unsigned int nout, unsigned char *in, unsigned int nin);
	void (*delay_us)(void *ctx, unsigned int us);
	void *ctx;
	unsigned int began, ended;	/* writes and erases: they differ while one may be going on */
};

struct acm_kf_chip {			/* what the chip says of itself */
	unsigned char id[20];
	unsigned char status, flags;
};

/* What a place holds. */
enum acm_kf_holds {
	ACM_KF_ZEROS,			/* nothing but zeros: as the factory left it */
	ACM_KF_ERASED,			/* nothing but FF */
	ACM_KF_BEGUN,			/* FF but for a part of con-ng's mark */
	ACM_KF_OURS,			/* begins with con-ng's mark */
	ACM_KF_OTHER
};

#define ACM_KF_EBUS	(-1)	/* the controller did not answer */
#define ACM_KF_EID	(-2)	/* another chip, or none */
#define ACM_KF_EBUSY	(-3)	/* the chip is at work, or in a pause of it */
#define ACM_KF_EFLAGS	(-4)	/* it reports an error of an earlier command */
#define ACM_KF_EMODE	(-5)	/* the 3-byte address mode */
#define ACM_KF_EPROT	(-6)	/* its protection covers the place */
#define ACM_KF_EPLACE	(-7)	/* outside the places */
#define ACM_KF_EUSED	(-8)	/* not erased, nor to become zero; or not to be erased */
#define ACM_KF_EWEL	(-9)	/* it does not take the write enable command */
#define ACM_KF_EFAIL	(-10)	/* it says that a write or an erase failed */
#define ACM_KF_EVERIFY	(-11)	/* it reads back otherwise */
#define ACM_KF_ESTUCK	(-12)	/* it did not become ready again */

/* Asks what it is and how it stands (reads only). 0 if PLACE could be written now. */
int acm_kf_check(struct acm_kf_io *io, unsigned int place, struct acm_kf_chip *chip);

/* Reads, in either address mode. */
int acm_kf_read(struct acm_kf_io *io, unsigned int place, unsigned int off, unsigned char *buf, unsigned int n);

/* What the place holds, or an error (negative). */
int acm_kf_holds(struct acm_kf_io *io, unsigned int place);

/*
 * N bytes stored, all in one page. As on the SLC: over FF, or any byte made 0, or the mark's own bytes
 * at the start completed; else nothing is sent. Read back.
 */
int acm_kf_program(struct acm_kf_io *io, unsigned int place, unsigned int off, const unsigned char *buf, unsigned int n);

/*
 * The place erased, and found to be FF all over. RESUME: con-key has noted that it began to erase this place
 * and did not end: whatever a cut left there may go then. Con-ng's mark never.
 */
int acm_kf_erase(struct acm_kf_io *io, unsigned int place, int resume);

/* Waits until no write or erase goes on (before a restart). Sends nothing if none was begun. 0: ready. */
int acm_kf_settle(struct acm_kf_io *io);

const char *acm_kf_why(int err);

#endif
