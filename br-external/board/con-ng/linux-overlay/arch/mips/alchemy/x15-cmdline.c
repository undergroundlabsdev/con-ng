// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): make the command line passed by the
 * stock U-Boot usable.
 *
 * U-Boot 1.1.5.L10 passes
 *   root=/dev/hda root=/dev/hda<N> console=ttyAU0,9600 ethaddr=<mac>  eth1addr=<mac>
 * or, for old images, the same without the second root= and without a console.
 * The vendor's 2.6.34 kernel patched "hda" and "ttyAU0" in place. Neither name
 * exists in a current kernel: the console UART is ttyS1 and IDE disks are sd*.
 *
 * This file has no kernel dependencies beyond string functions, so the same
 * source is unit-tested on the build host (tests/test_x15_cmdline.c in the
 * con-ng project).
 */
#ifdef __KERNEL__
#include <linux/string.h>
#include <linux/types.h>
#else
#include <stddef.h>
#include <string.h>
#endif

#include "x15-cmdline.h"

#define X15_OLD_CONSOLE		"console=ttyAU0"
#define X15_NEW_CONSOLE		"console=ttyS1"
#define X15_OLD_ROOT		"root=/dev/hd"
#define X15_DEFAULT_CONSOLE	"console=ttyS1,9600"

static int x15_token_begins(const char *token, size_t len, const char *prefix)
{
	size_t plen = strlen(prefix);

	return len >= plen && memcmp(token, prefix, plen) == 0;
}

/*
 * Tokens are separated by spaces. The rules:
 *  - "console=ttyAU0<rest>" becomes "console=ttyS1<rest>";
 *  - "root=/dev/hda1" becomes "x15.bank=1" and "root=/dev/hda5" "x15.bank=2" (the
 *    bank U-Boot started: the system takes its root filesystem from that bank's
 *    partition); any other token beginning "root=/dev/hd" is dropped;
 *  - runs of spaces collapse to one, and none are left at either end;
 *  - if no console= token remains, "console=ttyS1,9600" is appended when it fits.
 * Nothing at or beyond cmdline[size] is touched.
 */
void x15_fixup_cmdline(char *cmdline, size_t size)
{
	size_t len, rd = 0, wr = 0;
	int have_console = 0;

	if (!cmdline || !size)
		return;

	len = strnlen(cmdline, size);
	if (len == size)		/* not terminated inside the buffer */
		len = size - 1;

	/*
	 * One pass. Every token kept is written at or before the place it was
	 * read from: output never grows here, and each earlier token was
	 * followed by at least one space, which pays for the separator.
	 */
	while (rd < len) {
		size_t start, tok;

		while (rd < len && cmdline[rd] == ' ')
			rd++;
		if (rd == len)
			break;
		start = rd;
		while (rd < len && cmdline[rd] != ' ')
			rd++;
		tok = rd - start;

		if (x15_token_begins(cmdline + start, tok, X15_OLD_ROOT)) {
			const char *bank = NULL;

			if (tok == 14 && memcmp(cmdline + start, "root=/dev/hda1", 14) == 0)
				bank = "x15.bank=1";
			else if (tok == 14 && memcmp(cmdline + start, "root=/dev/hda5", 14) == 0)
				bank = "x15.bank=2";
			if (!bank)
				continue;
			/* 10 characters for 14: the output still never grows */
			if (wr)
				cmdline[wr++] = ' ';
			memcpy(cmdline + wr, bank, 10);
			wr += 10;
			continue;
		}

		if (wr)
			cmdline[wr++] = ' ';

		if (x15_token_begins(cmdline + start, tok, X15_OLD_CONSOLE)) {
			size_t old = strlen(X15_OLD_CONSOLE);
			size_t new = strlen(X15_NEW_CONSOLE);

			memcpy(cmdline + wr, X15_NEW_CONSOLE, new);
			memmove(cmdline + wr + new, cmdline + start + old, tok - old);
			wr += new + tok - old;
			have_console = 1;
			continue;
		}

		if (x15_token_begins(cmdline + start, tok, "console="))
			have_console = 1;
		memmove(cmdline + wr, cmdline + start, tok);
		wr += tok;
	}
	cmdline[wr] = '\0';

	if (!have_console) {
		size_t add = strlen(X15_DEFAULT_CONSOLE);

		if (wr + (wr ? 1 : 0) + add + 1 <= size) {
			if (wr)
				cmdline[wr++] = ' ';
			memcpy(cmdline + wr, X15_DEFAULT_CONSOLE, add + 1);
		}
	}
}

static int x15_hex_digit(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

/*
 * A word is KEY followed by exactly six two-digit hexadecimal groups with ':'
 * between them, and it starts at the start of the line or after a space. The
 * first such word wins; a word with the key and anything else after it is
 * not an address.
 */
int x15_cmdline_get_mac(const char *cmdline, const char *key, unsigned char mac[6])
{
	size_t klen;
	const char *p;

	if (!cmdline || !key || !mac)
		return -1;
	klen = strlen(key);

	p = cmdline;
	while (*p) {
		const char *word, *v;
		unsigned char out[6];
		int i;

		while (*p == ' ')
			p++;
		word = p;
		while (*p && *p != ' ')
			p++;
		if ((size_t)(p - word) != klen + 17 || memcmp(word, key, klen) != 0)
			continue;

		v = word + klen;
		for (i = 0; i < 6; i++, v += 3) {
			int hi = x15_hex_digit(v[0]), lo = x15_hex_digit(v[1]);

			if (hi < 0 || lo < 0 || (i < 5 && v[2] != ':'))
				break;
			out[i] = (unsigned char)(hi << 4 | lo);
		}
		if (i == 6) {
			memcpy(mac, out, 6);
			return 0;
		}
	}
	return -1;
}
