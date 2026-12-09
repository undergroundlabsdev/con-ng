// SPDX-License-Identifier: GPL-2.0-only
/*
 * Host unit test for the X15 command-line rewrite. The kernel source file is
 * included directly, so the code tested is the code that goes into the kernel.
 * Built and run by tests/test_x15_cmdline.sh.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../br-external/board/con-ng/linux-overlay/arch/mips/alchemy/x15-cmdline.c"

static int failures;

/*
 * Run the rewrite on INPUT held in a heap buffer of exactly SIZE bytes, so the
 * address sanitizer reports any access beyond the size the function was given.
 */
static void expect(const char *input, size_t size, const char *want)
{
	char *buf = malloc(size);

	if (!buf || strlen(input) >= size) {
		fprintf(stderr, "bad test case: \"%s\" does not fit %zu bytes\n", input, size);
		exit(2);
	}
	strcpy(buf, input);
	x15_fixup_cmdline(buf, size);
	if (strcmp(buf, want) != 0) {
		printf("FAIL: \"%s\" (size %zu)\n  got  \"%s\"\n  want \"%s\"\n", input, size, buf, want);
		failures++;
	}
	free(buf);
}

#define MAC "ethaddr=00:80:a3:00:00:01"
#define MAC1 "eth1addr=00:80:a3:00:00:02"

#define CHECK(cond) do { \
	if (!(cond)) { printf("FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
} while (0)

static void test_get_mac(void)
{
	unsigned char mac[6] = { 9, 9, 9, 9, 9, 9 };
	const char *fw = "root=/dev/hda root=/dev/hda5 console=ttyAU0,9600 "
			 "ethaddr=00:80:a3:00:00:01  eth1addr=00:80:A3:00:00:02";

	CHECK(x15_cmdline_get_mac(fw, "eth1addr=", mac) == 0);
	CHECK(memcmp(mac, "\x00\x80\xa3\x00\x00\x02", 6) == 0);
	/* "ethaddr=" must not match inside "eth1addr=", nor at the tail of another word */
	CHECK(x15_cmdline_get_mac(fw, "ethaddr=", mac) == 0 && mac[5] == 0x01);
	CHECK(x15_cmdline_get_mac("xethaddr=00:80:a3:00:00:01", "ethaddr=", mac) == -1);
	/* the word may be first, last, or the only one */
	CHECK(x15_cmdline_get_mac("eth1addr=02:00:00:00:00:0a quiet", "eth1addr=", mac) == 0 && mac[5] == 0x0a);
	CHECK(x15_cmdline_get_mac("eth1addr=02:00:00:00:00:0b", "eth1addr=", mac) == 0 && mac[5] == 0x0b);
	/* a first word that only looks like the key does not hide a later real one */
	CHECK(x15_cmdline_get_mac("xeth1addr=02:00:00:00:00:0c eth1addr=02:00:00:00:00:0d", "eth1addr=", mac) == 0 &&
	      mac[5] == 0x0d);
	memset(mac, 9, 6);
	CHECK(x15_cmdline_get_mac("eth1addr=00:80:a3:00:00", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("eth1addr=00:80:a3:00:00:0g", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("eth1addr=00:80:a3:00:00:021", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("eth1addr=00:80:a3:00:00:2", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("eth1addr=00-80-a3-00-00-02", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("eth1addr=", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("console=ttyS1,9600", "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac(NULL, "eth1addr=", mac) == -1);
	CHECK(x15_cmdline_get_mac("eth1addr=00:80:a3:00:00:02", NULL, mac) == -1);
	CHECK(mac[0] == 9 && mac[5] == 9);          /* untouched on failure */
}

/* A kernel started by kexec passes words the rewrite must keep. */
static void test_fixup_keeps_unknown_words(void)
{
	char buf[256] = "console=ttyS1,9600 x15.rescue ethaddr=00:80:a3:00:00:01";

	x15_fixup_cmdline(buf, sizeof(buf));
	CHECK(strstr(buf, "x15.rescue") != NULL);
	CHECK(strstr(buf, "console=ttyS1,9600") != NULL);
	CHECK(strstr(buf, "ttyAU0") == NULL);
}

int main(void)
{
	/* what U-Boot passes for bank 2, and for bank 1: the bank is kept (x15.bank) */
	expect("root=/dev/hda root=/dev/hda5 console=ttyAU0,9600 " MAC "  " MAC1, 256,
	       "x15.bank=2 console=ttyS1,9600 " MAC " " MAC1);
	expect("root=/dev/hda root=/dev/hda1 console=ttyAU0,9600 " MAC "  " MAC1, 256,
	       "x15.bank=1 console=ttyS1,9600 " MAC " " MAC1);
	/* any other hd root says no bank */
	expect("root=/dev/hda3 root=/dev/hda15 root=/dev/hdb5 quiet", 256, "quiet console=ttyS1,9600");
	/* U-Boot's short format: no console at all */
	expect("root=/dev/hda " MAC "  " MAC1, 256, MAC " " MAC1 " console=ttyS1,9600");
	expect("", 256, "console=ttyS1,9600");
	expect("   ", 256, "console=ttyS1,9600");
	expect("console=ttyAU0", 256, "console=ttyS1");
	/* a command line of our own (kexec) is left alone */
	expect("console=ttyS1,115200 root=/dev/sda5 quiet", 256, "console=ttyS1,115200 root=/dev/sda5 quiet");
	/* only whole tokens with the exact prefix are touched */
	expect("xroot=/dev/hda1 myconsole=ttyAU0", 256, "xroot=/dev/hda1 myconsole=ttyAU0 console=ttyS1,9600");
	/* no room to append: content is cleaned, nothing is appended, nothing overflows */
	expect("quiet", 6, "quiet");
	/* applying it twice changes nothing more */
	expect("console=ttyS1,9600 " MAC " " MAC1, 256, "console=ttyS1,9600 " MAC " " MAC1);
	x15_fixup_cmdline(NULL, 16);		/* must not crash */

	/* the append fits only when there is room for all of it and the terminator */
	expect("", 19, "console=ttyS1,9600");
	expect("", 18, "");
	expect("quiet", 25, "quiet console=ttyS1,9600");
	expect("quiet", 24, "quiet");
	/* leading, trailing and repeated spaces */
	expect("  quiet   console=ttyAU0,9600  ", 64, "quiet console=ttyS1,9600");
	/* a removed token at the end leaves no trailing space */
	expect("console=ttyS1 root=/dev/hda5", 64, "console=ttyS1 x15.bank=2");
	expect("console=ttyS1 root=/dev/hda", 64, "console=ttyS1");

	test_get_mac();
	test_fixup_keeps_unknown_words();

	if (failures) {
		printf("%d case(s) failed\n", failures);
		return 1;
	}
	return 0;
}
