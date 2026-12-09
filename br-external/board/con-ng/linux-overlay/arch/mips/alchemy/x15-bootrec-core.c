// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): the boot loader's boot record.
 *
 * U-Boot 1.1.5.L10 counts every start in this record and goes back to the
 * other boot bank on the fourth start in a row that nothing confirmed. The
 * vendor's firmware confirms by setting the count to 0; this does the same.
 * It can also select the bank started next, as the boot loader's "bootsel"
 * does (the bank word, then a count of 0), and read the 36 spare bytes after
 * the boot loader's record. It can do nothing else to the chip.
 *
 * No kernel dependencies beyond string functions, so the same source is
 * unit-tested on the build host (tests/test_x15_bootrec.c in the SLC16
 * project). The I2C side is x15-bootrec.c.
 */
#ifdef __KERNEL__
#include <linux/string.h>
#else
#include <string.h>
#endif

#include "x15-bootrec-core.h"

static const char x15_bootrec_text[] = "Boot 1.1.5.L10";

static unsigned int x15_le32(const unsigned char *b)
{
	return b[0] | b[1] << 8 | b[2] << 16 | (unsigned int)b[3] << 24;
}

int x15_bootrec_read(const struct x15_bootrec_io *io, struct x15_bootrec *rec)
{
	unsigned char text[X15_BOOTREC_TEXT_LEN], words[8];
	unsigned int i, bank;

	if (!io || !io->read || !rec)
		return X15_BOOTREC_EIO;
	if (io->read(io->ctx, 0, text, sizeof(text)) ||
	    io->read(io->ctx, X15_BOOTREC_BANK_OFF, words, sizeof(words)))
		return X15_BOOTREC_EIO;

	if (memcmp(text, x15_bootrec_text, sizeof(x15_bootrec_text) - 1))
		return X15_BOOTREC_EFORMAT;
	for (i = sizeof(x15_bootrec_text) - 1; i < sizeof(text); i++)
		if (text[i])
			return X15_BOOTREC_EFORMAT;
	bank = x15_le32(words);
	if (bank != 1 && bank != 2)
		return X15_BOOTREC_EFORMAT;

	rec->bank = bank;
	rec->count = x15_le32(words + 4);
	return 0;
}

int x15_bootrec_confirm(const struct x15_bootrec_io *io)
{
	static const unsigned char zero[4];
	unsigned char back[4];
	struct x15_bootrec rec;
	int err;

	if (!io || !io->write)
		return X15_BOOTREC_EIO;
	err = x15_bootrec_read(io, &rec);
	if (err)
		return err;
	if (!rec.count)
		return 0;

	if (io->write(io->ctx, X15_BOOTREC_COUNT_OFF, zero, sizeof(zero)))
		return X15_BOOTREC_EIO;
	if (io->read(io->ctx, X15_BOOTREC_COUNT_OFF, back, sizeof(back)))
		return X15_BOOTREC_EIO;
	return x15_le32(back) ? X15_BOOTREC_EVERIFY : 0;
}

int x15_bootrec_select(const struct x15_bootrec_io *io, unsigned int bank)
{
	unsigned char words[8] = { 0 }, back[8];
	struct x15_bootrec rec;
	int err;

	if (!io || !io->write)
		return X15_BOOTREC_EIO;
	if (bank != 1 && bank != 2)
		return X15_BOOTREC_EBANK;
	err = x15_bootrec_read(io, &rec);
	if (err)
		return err;

	words[0] = bank;		/* bank, little-endian; then the count, 0 */
	if (io->write(io->ctx, X15_BOOTREC_BANK_OFF, words, sizeof(words)))
		return X15_BOOTREC_EIO;
	if (io->read(io->ctx, X15_BOOTREC_BANK_OFF, back, sizeof(back)))
		return X15_BOOTREC_EIO;
	return memcmp(back, words, sizeof(words)) ? X15_BOOTREC_EVERIFY : 0;
}

int x15_bootrec_read_spare(const struct x15_bootrec_io *io,
			   unsigned char out[X15_BOOTREC_SPARE_LEN])
{
	if (!io || !io->read || !out)
		return X15_BOOTREC_EIO;
	if (io->read(io->ctx, X15_BOOTREC_SPARE_OFF, out, X15_BOOTREC_SPARE_LEN))
		return X15_BOOTREC_EIO;
	return 0;
}

void x15_bootrec_spare_hex(const unsigned char spare[X15_BOOTREC_SPARE_LEN],
			   char hex[2 * X15_BOOTREC_SPARE_LEN + 1])
{
	static const char digits[] = "0123456789abcdef";
	unsigned int i;

	for (i = 0; i < X15_BOOTREC_SPARE_LEN; i++) {
		hex[2 * i] = digits[spare[i] >> 4];
		hex[2 * i + 1] = digits[spare[i] & 15];
	}
	hex[2 * X15_BOOTREC_SPARE_LEN] = '\0';
}
