// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the FPGA loader's file reader (br-external/package/con-ng-fpga/src):
 * SHA-256, the text form of a packed array, the unpacker, and the whole path on the stock
 * design file when one is given as the first argument. Built and run by
 * tests/test_fpga_jam.sh.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/package/con-ng-fpga/src/sha256.h"
#include "../br-external/package/con-ng-fpga/src/jam.h"

static int failures;

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

static const char *hex(const uint8_t *d, size_t n)
{
	static char s[129];
	size_t i;

	for (i = 0; i < n && i < 64; i++)
		sprintf(s + 2 * i, "%02x", d[i]);
	return s;
}

static void test_sha256(void)
{
	uint8_t h[32];
	char *m = malloc(1000000);

	sha256((const uint8_t *)"abc", 3, h);
	CHECK(!strcmp(hex(h, 32), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	sha256((const uint8_t *)"", 0, h);
	CHECK(!strcmp(hex(h, 32), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
	memset(m, 'a', 1000000);
	sha256((const uint8_t *)m, 1000000, h);
	CHECK(!strcmp(hex(h, 32), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
	/* lengths around the padding boundary: 55 is the last that fits one block with its
	 * length, 56 to 63 need a second block, 64 is a whole block and then padding only */
	sha256((const uint8_t *)m, 55, h);
	CHECK(!strcmp(hex(h, 32), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"));
	sha256((const uint8_t *)m, 56, h);
	CHECK(!strcmp(hex(h, 32), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"));
	sha256((const uint8_t *)m, 63, h);
	CHECK(!strcmp(hex(h, 32), "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"));
	sha256((const uint8_t *)m, 64, h);
	CHECK(!strcmp(hex(h, 32), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"));
	free(m);
}

static void test_text(void)
{
	uint8_t out[8];
	size_t n = 99;

	CHECK(jam_text_to_bytes("0", 1, out, sizeof(out), &n) == 0 && n == 0);
	CHECK(jam_text_to_bytes("@@", 2, out, sizeof(out), &n) == 0 && n == 1 && out[0] == 0xff);
	CHECK(jam_text_to_bytes("A0", 2, out, sizeof(out), &n) == 0 && n == 1 && out[0] == 0x0a);
	/* '0' = 0, '@' = 63, '_' = 62: bits 000000 111111 011111 -> bytes c0, ef */
	CHECK(jam_text_to_bytes("0\r\n@_", 5, out, sizeof(out), &n) == 0 && n == 2 &&
	      out[0] == 0xc0 && out[1] == 0xef);
	CHECK(jam_text_to_bytes("z9", 2, out, sizeof(out), &n) == 0 && n == 1 && out[0] == (61 | (9 << 6 & 0xff)));
	CHECK(jam_text_to_bytes("0-", 2, out, sizeof(out), &n) == -1);
	CHECK(jam_text_to_bytes("@@@@", 4, out, 2, &n) == -1);
	CHECK(jam_text_to_bytes("@@@@", 4, out, 3, &n) == 0 && n == 3);
}

/* A writer for packed input: bits go in low bit first. */
static uint8_t pk[64];
static unsigned pkbits;

static void put(unsigned v, unsigned nbits)
{
	for (unsigned i = 0; i < nbits; i++, pkbits++)
		if (v >> i & 1)
			pk[pkbits >> 3] |= 1u << (pkbits & 7);
}

static void pk_start(unsigned len)
{
	memset(pk, 0, sizeof(pk));
	pkbits = 0;
	put(len, 32);
}

static size_t pk_len(void) { return (pkbits + 7) / 8; }

static void test_unpack(void)
{
	uint8_t out[16];
	size_t n = 99;

	pk_start(3);
	put(0, 1); put(0x11, 8); put(0x22, 8); put(0x33, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == 0 && n == 3 &&
	      !memcmp(out, "\x11\x22\x33", 3));

	/* three literals, then a match: 3 bytes are out, so the offset takes 2 bits */
	pk_start(5);
	put(0, 1); put(0xab, 8); put(0xcd, 8); put(0xef, 8);
	put(1, 1); put(3, 2); put(2, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == 0 && n == 5 &&
	      !memcmp(out, "\xab\xcd\xef\xab\xcd", 5));

	/* the copy stops at the declared length */
	pk_start(4);
	put(0, 1); put(0x10, 8); put(0x20, 8); put(0x30, 8);
	put(1, 1); put(1, 2); put(200, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == 0 && n == 4 &&
	      !memcmp(out, "\x10\x20\x30\x30", 4));

	/* a literal group is cut short at the declared length */
	pk_start(2);
	put(0, 1); put(0x55, 8); put(0x66, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == 0 && n == 2 &&
	      !memcmp(out, "\x55\x66", 2));

	/* declared length 0 */
	pk_start(0);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == 0 && n == 0);

	/* declared length above the room there is */
	pk_start(17);
	put(0, 1); put(1, 8); put(2, 8); put(3, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == -1);

	/* the input ends before the declared length is reached */
	pk_start(6);
	put(0, 1); put(1, 8); put(2, 8); put(3, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == -1);

	/* no room for the length itself */
	CHECK(jam_unpack(pk, 3, out, sizeof(out), &n) == -1);

	/* a match with offset 0, and one that reaches before the start */
	pk_start(5);
	put(0, 1); put(1, 8); put(2, 8); put(3, 8);
	put(1, 1); put(0, 2); put(2, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == -1);
	pk_start(4);
	put(0, 1); put(1, 8); put(2, 8);	/* only 2 of the 3 literals: i = 2 next, wrong on purpose */
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == -1);
	/* a match as the very first item: nothing to copy from (offset field is 1 bit) */
	pk_start(2);
	put(1, 1); put(1, 1); put(2, 8);
	CHECK(jam_unpack(pk, pk_len(), out, sizeof(out), &n) == -1);
}

static const char prefix[] = "BOOLEAN A42[2323096] = @";

static void test_small_files(void)
{
	uint8_t *design = (uint8_t *)1;
	const char *err = NULL;
	static const char junk[] = "NOTE \"DEVICE\" \"EP1C12\";\r\nBOOLEAN A42[2323096] = @000;\r\n";

	CHECK(jam_load_design((const uint8_t *)junk, sizeof(junk) - 1, &design, &err) == -1);
	CHECK(design == NULL && err && strstr(err, "not the known design file"));
	CHECK(jam_load_design((const uint8_t *)"", 0, &design, &err) == -1);
}

static void test_real_file(const char *path)
{
	FILE *f = fopen(path, "rb");
	static uint8_t buf[400000];
	uint8_t *design = NULL, h[32];
	const char *err = NULL;
	size_t n;

	CHECK(f != NULL);
	if (!f)
		return;
	n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	CHECK(n == 298728);
	sha256(buf, n, h);
	CHECK(!memcmp(h, jam_known_sha256, 32));

	CHECK(jam_load_design(buf, n, &design, &err) == 0);
	CHECK(design != NULL);
	if (design) {
		sha256(design, JAM_DESIGN_BYTES, h);
		CHECK(!strcmp(hex(h, 32), "8f6440caf37946a172611e2790a26b4fb98f046f15a05dd806a266426df14181"));
		free(design);
	}

	/* a short read of the file, and one changed byte, are refused */
	design = NULL;
	CHECK(jam_load_design(buf, n - 1, &design, &err) == -1 && design == NULL);
	CHECK(err && strstr(err, "not the known design file"));
	buf[n / 2] ^= 1;
	CHECK(jam_load_design(buf, n, &design, &err) == -1 && design == NULL);
	buf[n / 2] ^= 1;

	/* with the hash check out of the way, damage inside the array is still caught */
	{
		uint8_t *p = memmem(buf, n, prefix, sizeof(prefix) - 1);

		CHECK(p != NULL);
		if (p) {
			size_t at = (size_t)(p - buf) + sizeof(prefix) - 1;

			CHECK(jam_extract_design(buf, n, &design, &err) == 0);
			free(design);
			design = NULL;
			buf[at + 2] = buf[at + 2] == '@' ? '0' : '@';	/* the length field */
			CHECK(jam_extract_design(buf, n, &design, &err) == -1 && design == NULL);
			buf[at + 2] = buf[at + 2] == '@' ? '0' : '@';
			CHECK(jam_extract_design(buf, at + 5000, &design, &err) == -1 && design == NULL);
			buf[at + 9000] = '-';
			CHECK(jam_extract_design(buf, n, &design, &err) == -1 && design == NULL);
		}
	}
}

int main(int argc, char **argv)
{
	test_sha256();
	test_text();
	test_unpack();
	test_small_files();
	if (argc > 1)
		test_real_file(argv[1]);
	else
		printf("SKIP real file (no inside-con-ng.img)\n");
	if (failures) {
		printf("%d check(s) failed\n", failures);
		return 1;
	}
	return 0;
}
