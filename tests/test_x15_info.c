// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the product block core (x15-info-core.c): the 112 bytes the
 * stock firmware keeps in NOR flash at 0xBFC60004 (handoffs 004 and 007). It is
 * trusted only when its first MAC is the one the boot loader gave for eth0 and its
 * port count is one an SLC has; then it gives the model, the port count and the
 * hardware revision. The kernel source file is included directly. Built and run by
 * tests/test_x15_info.sh.
 */
#include <stdio.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-info-core.c"

static int failures;
#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

static const unsigned char mac[6] = { 0x00, 0x80, 0xa3, 0x89, 0x53, 0xa5 };

static void put32(unsigned char *b, unsigned int off, unsigned int v)
{
	b[off] = v & 0xff; b[off + 1] = (v >> 8) & 0xff; b[off + 2] = (v >> 16) & 0xff; b[off + 3] = v >> 24;
}

/* The owner's SLC16 as its stock boot names it: name slc, model 1, 16 ports. */
static void block(unsigned char *b)
{
	memset(b, 0xa5, X15_INFO_LEN);		/* everything else: bytes the parser must not care about */
	memcpy(b + 20, "slc\0", 4);
	put32(b, 56, 1);
	memcpy(b + 60, mac, 6);
	memcpy(b + 68, "\x00\x80\xa3\x89\x53\xa6", 6);
	put32(b, 76, 3);
	put32(b, 80, 16);
}

int main(void)
{
	unsigned char b[X15_INFO_LEN];
	struct x15_info in;

	block(b);
	CHECK(x15_info_parse(b, mac, &in) == 0);
	CHECK(in.model == 1 && in.nports == 16 && in.hardware_revision == 3);

	block(b); put32(b, 56, 97); put32(b, 80, 8);	/* the SLB882: model 97, 8 ports */
	CHECK(x15_info_parse(b, mac, &in) == 0 && in.model == 97 && in.nports == 8);
	CHECK(x15_info_usb(&in) && x15_info_newhw(&in));
	block(b); put32(b, 56, 49);
	CHECK(x15_info_parse(b, mac, &in) == 0 && x15_info_usb(&in) && !x15_info_newhw(&in));
	block(b);
	CHECK(x15_info_parse(b, mac, &in) == 0 && !x15_info_usb(&in) && !x15_info_newhw(&in));
	block(b); put32(b, 56, 48);
	CHECK(x15_info_parse(b, mac, &in) == 0 && !x15_info_usb(&in));
	block(b); put32(b, 56, 98);
	CHECK(x15_info_parse(b, mac, &in) == 0 && !x15_info_usb(&in) && !x15_info_newhw(&in));

	/* Not this unit's block: another MAC, or no MAC from the boot loader. */
	block(b); b[65] = 0xa6;
	CHECK(x15_info_parse(b, mac, &in) != 0);
	block(b);
	CHECK(x15_info_parse(b, NULL, &in) != 0);
	/* Erased or foreign flash, a port count no SLC has. */
	memset(b, 0xff, sizeof(b));
	CHECK(x15_info_parse(b, mac, &in) != 0);
	block(b); put32(b, 80, 17);
	CHECK(x15_info_parse(b, mac, &in) != 0);
	for (unsigned int n = 0; n < 64; n++) {
		block(b); put32(b, 80, n);
		CHECK((x15_info_parse(b, mac, &in) == 0) == (n == 8 || n == 16 || n == 32 || n == 48));
	}
	/* A refused block leaves nothing that looks like a model. */
	block(b); b[60] = 0x02;
	in.model = 7;
	CHECK(x15_info_parse(b, mac, &in) != 0 && in.model == 0 && in.nports == 0);

	if (failures) {
		printf("%d failure(s)\n", failures);
		return 1;
	}
	return 0;
}
