/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef __X15_BOOTREC_CORE_H
#define __X15_BOOTREC_CORE_H

/*
 * The boot loader's record on the EEPROM at I2C address 0x57 (con-ng project,
 * handoff 004). Only these parts are ever read or written:
 *
 *   bytes  0-19   the text "Boot 1.1.5.L10", padded with zeros (read only)
 *   bytes 20-51   the boot loader's passwords: never read or written here
 *   bytes 56-59   current bank, 1 or 2, little-endian (written by select)
 *   bytes 60-63   boot count, little-endian (written by confirm and select)
 *   bytes 92-127  past the boot loader's 92-byte record, which the boot loader
 *                 neither reads nor writes: read only, by read_spare, and
 *                 never written here
 *
 * The record's CRC (byte 88) covers bytes 20-51 only, so neither write needs it.
 */
#define X15_BOOTREC_TEXT_LEN	20
#define X15_BOOTREC_BANK_OFF	56
#define X15_BOOTREC_COUNT_OFF	60
#define X15_BOOTREC_SPARE_OFF	92
#define X15_BOOTREC_SPARE_LEN	36

struct x15_bootrec {
	unsigned int bank, count;
};

struct x15_bootrec_io {		/* each returns 0, or non-zero on failure */
	int (*read)(void *ctx, unsigned int off, unsigned char *buf, unsigned int len);
	int (*write)(void *ctx, unsigned int off, const unsigned char *buf, unsigned int len);
	void *ctx;
};

#define X15_BOOTREC_EIO		(-1)	/* a transfer failed */
#define X15_BOOTREC_EFORMAT	(-2)	/* not the record this code knows */
#define X15_BOOTREC_EVERIFY	(-3)	/* the bytes written did not read back */
#define X15_BOOTREC_EBANK	(-4)	/* a bank other than 1 or 2 was asked for */

/*
 * Reads bytes 0-19 and 56-63, nothing else. EFORMAT unless the text is
 * "Boot 1.1.5.L10" followed by zeros and the bank is 1 or 2.
 */
int x15_bootrec_read(const struct x15_bootrec_io *io, struct x15_bootrec *rec);

/*
 * Sets the count to 0. Reads the record first; writes only if it is recognised
 * and the count is not 0 already; the one write is offset 60, four zero bytes;
 * then reads bytes 60-63 back. Returns 0 when the count is 0 afterwards.
 */
int x15_bootrec_confirm(const struct x15_bootrec_io *io);

/*
 * Makes the boot loader start BANK (1 or 2) next, as its own "bootsel" does:
 * the bank word and a count of 0. EBANK for another bank, before anything is
 * read. Reads the record first; writes only if it is recognised; the one write
 * is offset 56, eight bytes (BANK little-endian, then four zero bytes), also
 * when BANK is already the current one (the count then goes to 0, as a confirm
 * does); then reads bytes 56-63 back. Returns 0 when they hold what was written.
 */
int x15_bootrec_select(const struct x15_bootrec_io *io, unsigned int bank);

/*
 * Reads the spare bytes 92-127 into OUT, in one read of 36 bytes, and nothing
 * else. The record need not be recognised. EIO when the transfer fails.
 */
int x15_bootrec_read_spare(const struct x15_bootrec_io *io,
			   unsigned char out[X15_BOOTREC_SPARE_LEN]);

/* The spare bytes as 72 lower-case hexadecimal digits and a terminating NUL. */
void x15_bootrec_spare_hex(const unsigned char spare[X15_BOOTREC_SPARE_LEN],
			   char hex[2 * X15_BOOTREC_SPARE_LEN + 1]);

#endif
