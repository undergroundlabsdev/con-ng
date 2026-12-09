// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the boot record core: reading the boot loader's record on
 * the EEPROM at 0x57, clearing its boot count, selecting the bank it starts
 * next, and reading the spare bytes 92-127. The kernel source file is included directly. Built and run by
 * tests/test_x15_bootrec.sh.
 *
 * The fake chip polices the rules itself: any read or write that touches the
 * password bytes (20-51), and any write other than the two allowed (four zero
 * bytes at offset 60; at offset 56 a bank of 1 or 2 then four zero bytes),
 * fails the test whatever the code under test returns. A test can narrow the
 * window of bytes any access may touch (window_lo, window_hi).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-bootrec-core.c"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

static unsigned char chip[128], before[128];
static int writes, reads, read_fail, write_fail, write_ignored, write_half, read_fail_after_write;
static unsigned int write_off, write_len, window_lo, window_hi = 128;

static int touches_passwords(unsigned int off, unsigned int len)
{
	return off < 52 && off + len > 20;
}

static int fake_read(void *ctx, unsigned int off, unsigned char *buf, unsigned int len)
{
	(void)ctx;
	reads++;
	CHECK(len > 0 && off + len <= 128);
	CHECK(!touches_passwords(off, len));		/* never the password bytes 20-51 */
	CHECK(off >= window_lo && off + len <= window_hi);
	if (read_fail || (read_fail_after_write && writes))
		return 1;
	if (off + len <= 128)
		memcpy(buf, chip + off, len);
	return 0;
}

/* The two writes allowed: confirm (four zero bytes at 60), select (bank 1 or 2, then 0, at 56). */
static int write_allowed(unsigned int off, const unsigned char *buf, unsigned int len)
{
	static const unsigned char zero[4];

	if (touches_passwords(off, len))
		return 0;
	if (off == 60 && len == 4)
		return memcmp(buf, zero, 4) == 0;
	if (off == 56 && len == 8)
		return (buf[0] == 1 || buf[0] == 2) && !buf[1] && !buf[2] && !buf[3] &&
		       memcmp(buf + 4, zero, 4) == 0;
	return 0;
}

static int fake_write(void *ctx, unsigned int off, const unsigned char *buf, unsigned int len)
{
	(void)ctx;
	writes++;
	write_off = off;
	write_len = len;
	CHECK(!touches_passwords(off, len));		/* never the password bytes 20-51 */
	CHECK(off >= window_lo && off + len <= window_hi);
	CHECK(write_allowed(off, buf, len));
	if (write_fail || !write_allowed(off, buf, len))
		return 1;
	if (write_half)				/* only the first four bytes stored */
		len = 4;
	if (!write_ignored)
		memcpy(chip + off, buf, len);
	return 0;
}

static const struct x15_bootrec_io io = { fake_read, fake_write, NULL };

/* A record as the boot loader writes it, with junk wherever this code must not look. */
static void record(unsigned int bank, unsigned int count)
{
	memset(chip, 0xa5, sizeof(chip));
	memset(chip, 0, 20);
	memcpy(chip, "Boot 1.1.5.L10", 14);
	chip[56] = bank; chip[57] = chip[58] = chip[59] = 0;
	chip[60] = count; chip[61] = count >> 8; chip[62] = count >> 16; chip[63] = count >> 24;
	memcpy(before, chip, sizeof(chip));
	writes = reads = read_fail = write_fail = write_ignored = write_half = read_fail_after_write = 0;
	write_off = write_len = 0;
	window_lo = 0;
	window_hi = 128;
}

static int others_unchanged(void)	/* everything except bytes 60-63 */
{
	return memcmp(chip, before, 60) == 0 && memcmp(chip + 64, before + 64, 64) == 0;
}

static int count_is_zero(void)
{
	return !chip[60] && !chip[61] && !chip[62] && !chip[63];
}

static void test_good_record(void)
{
	struct x15_bootrec rec = { 99, 99 };

	record(2, 3);
	CHECK(x15_bootrec_read(&io, &rec) == 0 && rec.bank == 2 && rec.count == 3);
	CHECK(writes == 0);
	CHECK(x15_bootrec_confirm(&io) == 0);
	CHECK(writes == 1 && count_is_zero() && others_unchanged());
	CHECK(x15_bootrec_read(&io, &rec) == 0 && rec.bank == 2 && rec.count == 0);

	record(1, 0x12345678);				/* little-endian, all four bytes */
	CHECK(x15_bootrec_read(&io, &rec) == 0 && rec.bank == 1 && rec.count == 0x12345678);
	CHECK(x15_bootrec_confirm(&io) == 0);
	CHECK(writes == 1 && count_is_zero() && others_unchanged());

	record(2, 0x01000000);				/* only the top byte set: still not zero */
	CHECK(x15_bootrec_confirm(&io) == 0 && writes == 1 && count_is_zero());
}

static void test_already_zero(void)
{
	record(2, 0);
	CHECK(x15_bootrec_confirm(&io) == 0);
	CHECK(writes == 0 && memcmp(chip, before, 128) == 0);
}

static void expect_refused(const char *what)
{
	struct x15_bootrec rec = { 99, 99 };

	memcpy(before, chip, sizeof(chip));
	if (x15_bootrec_read(&io, &rec) != X15_BOOTREC_EFORMAT ||
	    x15_bootrec_confirm(&io) != X15_BOOTREC_EFORMAT ||
	    x15_bootrec_select(&io, 1) != X15_BOOTREC_EFORMAT ||
	    x15_bootrec_select(&io, 2) != X15_BOOTREC_EFORMAT ||
	    writes != 0 || memcmp(chip, before, 128) != 0) {
		printf("FAIL: not refused untouched: %s\n", what);
		failures++;
	}
}

static void test_unknown_record(void)
{
	record(2, 3); memcpy(chip, "Boot 1.1.6.L10", 14); expect_refused("another loader version");
	record(2, 3); chip[14] = 'x'; expect_refused("text not followed by zeros (byte 14)");
	record(2, 3); chip[19] = 1; expect_refused("text not followed by zeros (byte 19)");
	record(2, 3); memset(chip, 0xff, 20); expect_refused("erased chip");
	record(2, 3); memset(chip, 0, 20); expect_refused("no text");
	record(0, 3); expect_refused("bank 0");
	record(3, 3); expect_refused("bank 3");
	record(2, 3); chip[57] = 1; expect_refused("bank 0x102");
	record(2, 3); chip[59] = 0x80; expect_refused("bank with the top byte set");
}

static void test_transfer_errors(void)
{
	struct x15_bootrec rec;

	record(2, 3); read_fail = 1;
	CHECK(x15_bootrec_read(&io, &rec) == X15_BOOTREC_EIO);
	CHECK(x15_bootrec_confirm(&io) == X15_BOOTREC_EIO);
	CHECK(writes == 0 && memcmp(chip, before, 128) == 0);

	record(2, 3); write_fail = 1;
	CHECK(x15_bootrec_read(&io, &rec) == 0);
	CHECK(x15_bootrec_confirm(&io) == X15_BOOTREC_EIO && writes == 1);

	record(2, 3); write_ignored = 1;		/* the chip took the write and kept its bytes */
	CHECK(x15_bootrec_confirm(&io) == X15_BOOTREC_EVERIFY && writes == 1);

	CHECK(x15_bootrec_read(NULL, &rec) == X15_BOOTREC_EIO);
	CHECK(x15_bootrec_read(&io, NULL) == X15_BOOTREC_EIO);
	CHECK(x15_bootrec_confirm(NULL) == X15_BOOTREC_EIO);
}

/* Everything outside bytes 56-63 as it was. */
static int outside_select_unchanged(void)
{
	return memcmp(chip, before, 56) == 0 && memcmp(chip + 64, before + 64, 64) == 0;
}

static void test_select_bytes(void)
{
	static const unsigned char bank2[8] = { 2, 0, 0, 0, 0, 0, 0, 0 };
	static const unsigned char bank1[8] = { 1, 0, 0, 0, 0, 0, 0, 0 };
	struct x15_bootrec rec = { 99, 99 };

	record(1, 3);
	CHECK(x15_bootrec_select(&io, 2) == 0);
	CHECK(writes == 1 && write_off == 56 && write_len == 8);
	CHECK(memcmp(chip + 56, bank2, 8) == 0 && outside_select_unchanged());
	CHECK(x15_bootrec_read(&io, &rec) == 0 && rec.bank == 2 && rec.count == 0);

	record(2, 0x01020304);				/* every byte of the count cleared */
	CHECK(x15_bootrec_select(&io, 1) == 0);
	CHECK(writes == 1 && memcmp(chip + 56, bank1, 8) == 0 && outside_select_unchanged());

	/* The bank already selected: written anyway, which sets the count to 0 (harmless). */
	record(2, 2);
	CHECK(x15_bootrec_select(&io, 2) == 0);
	CHECK(writes == 1 && memcmp(chip + 56, bank2, 8) == 0 && outside_select_unchanged());
}

static void test_select_writes_only_56_63(void)
{
	unsigned int b;

	for (b = 1; b <= 2; b++) {
		record(3 - b, 1);
		CHECK(x15_bootrec_select(&io, b) == 0);
		CHECK(writes == 1 && write_off == 56 && write_len == 8);
		CHECK(outside_select_unchanged());
	}
}

static void test_select_refuses_bank(void)
{
	static const unsigned int bad[] = { 0, 3, 4, 0x101, 0x80000001u, 0xffffffffu };
	unsigned int i;

	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		record(1, 3);
		CHECK(x15_bootrec_select(&io, bad[i]) == X15_BOOTREC_EBANK);
		CHECK(reads == 0 && writes == 0 && memcmp(chip, before, 128) == 0);
	}
}

static void test_select_errors(void)
{
	static const struct x15_bootrec_io no_write = { fake_read, NULL, NULL };

	record(1, 3); write_ignored = 1;		/* the chip took the write and kept its bytes */
	CHECK(x15_bootrec_select(&io, 2) == X15_BOOTREC_EVERIFY && writes == 1);

	record(1, 3); write_half = 1;			/* the bank stored, the count not */
	CHECK(x15_bootrec_select(&io, 2) == X15_BOOTREC_EVERIFY && writes == 1);

	record(1, 3); write_fail = 1;
	CHECK(x15_bootrec_select(&io, 2) == X15_BOOTREC_EIO && writes == 1);

	record(1, 3); read_fail = 1;			/* the record cannot be read: nothing written */
	CHECK(x15_bootrec_select(&io, 2) == X15_BOOTREC_EIO && writes == 0);
	CHECK(memcmp(chip, before, 128) == 0);

	record(1, 3); read_fail_after_write = 1;	/* written, but cannot be read back */
	CHECK(x15_bootrec_select(&io, 2) == X15_BOOTREC_EIO && writes == 1);

	record(1, 3);
	CHECK(x15_bootrec_select(NULL, 2) == X15_BOOTREC_EIO);
	CHECK(x15_bootrec_select(&no_write, 2) == X15_BOOTREC_EIO);
	CHECK(writes == 0 && memcmp(chip, before, 128) == 0);
}

/* The spare bytes 92-127 as a pattern that has 00, ff and letters in it. */
static void spare_pattern(void)
{
	unsigned int i;

	for (i = 92; i < 128; i++)
		chip[i] = (unsigned char)((i - 92) * 37 + 0xa0);
	chip[92] = 0x00;
	chip[127] = 0xff;
	memcpy(before, chip, sizeof(chip));
}

static void test_spare_reads_only_92_127(void)
{
	unsigned char out[X15_BOOTREC_SPARE_LEN];

	CHECK(X15_BOOTREC_SPARE_OFF == 92 && X15_BOOTREC_SPARE_LEN == 36);

	record(2, 3); spare_pattern(); window_lo = 92; window_hi = 128;
	memset(out, 0x55, sizeof(out));
	CHECK(x15_bootrec_read_spare(&io, out) == 0);
	CHECK(reads == 1 && writes == 0 && memcmp(chip, before, 128) == 0);
	CHECK(memcmp(out, chip + 92, 36) == 0);

	/* The record need not be recognised: an erased chip is read all the same. */
	record(2, 3); memset(chip, 0xff, sizeof(chip)); memcpy(before, chip, sizeof(chip));
	window_lo = 92; window_hi = 128;
	CHECK(x15_bootrec_read_spare(&io, out) == 0 && reads == 1 && writes == 0);
	CHECK(memcmp(out, chip + 92, 36) == 0 && memcmp(chip, before, 128) == 0);
}

static void test_spare_hex_contents(void)
{
	unsigned char out[X15_BOOTREC_SPARE_LEN];
	char hex[2 * X15_BOOTREC_SPARE_LEN + 1], want[2 * X15_BOOTREC_SPARE_LEN + 1];
	unsigned int i;

	record(1, 0); spare_pattern();
	for (i = 0; i < 36; i++)
		snprintf(want + 2 * i, 3, "%02x", chip[92 + i]);
	CHECK(x15_bootrec_read_spare(&io, out) == 0);
	memset(hex, 'X', sizeof(hex));
	x15_bootrec_spare_hex(out, hex);
	CHECK(strlen(hex) == 72 && strcmp(hex, want) == 0);
	CHECK(strncmp(hex, "00", 2) == 0 && strcmp(hex + 70, "ff") == 0);
	for (i = 0; i < 72; i++)
		CHECK((hex[i] >= '0' && hex[i] <= '9') || (hex[i] >= 'a' && hex[i] <= 'f'));
}

static void test_spare_transfer_error(void)
{
	unsigned char out[X15_BOOTREC_SPARE_LEN];

	record(2, 3); spare_pattern(); read_fail = 1;
	CHECK(x15_bootrec_read_spare(&io, out) == X15_BOOTREC_EIO && writes == 0);
	CHECK(memcmp(chip, before, 128) == 0);
	record(2, 3);
	CHECK(x15_bootrec_read_spare(NULL, out) == X15_BOOTREC_EIO);
	CHECK(x15_bootrec_read_spare(&io, NULL) == X15_BOOTREC_EIO);
	CHECK(reads == 0 && writes == 0);
}

int main(void)
{
	test_good_record();
	test_already_zero();
	test_unknown_record();
	test_transfer_errors();
	test_select_bytes();
	test_select_writes_only_56_63();
	test_select_refuses_bank();
	test_select_errors();
	test_spare_reads_only_92_127();
	test_spare_hex_contents();
	test_spare_transfer_error();
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
