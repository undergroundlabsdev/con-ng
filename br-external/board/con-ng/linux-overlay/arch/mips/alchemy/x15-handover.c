// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 (SLC console servers): boot arguments for a kernel started by
 * kexec.
 *
 * The Alchemy start-up code takes argc, argv and envp from the registers the
 * boot loader sets, skips argv[0], and reads the memory size from the
 * environment word "memsize=" (it assumes 64 MB without one). A kernel started
 * by kexec gets whatever the board puts in kexec_args[]; this file builds it.
 *
 * No kernel dependencies beyond string functions, so the same source is
 * unit-tested on the build host (tests/test_x15_handover.c in the SLC16
 * project).
 */
#ifdef __KERNEL__
#include <linux/string.h>
#include <linux/types.h>
#else
#include <stddef.h>
#include <string.h>
#endif

#include "x15-handover.h"

#define X15_KEXEC_PREFIX	"kexec "

/* The first word of LINE that begins with KEY, and its length; NULL if none. */
static const char *x15_find_word(const char *line, const char *key, size_t *len)
{
	size_t klen = strlen(key);

	while (*line) {
		const char *word;

		while (*line == ' ')
			line++;
		word = line;
		while (*line && *line != ' ')
			line++;
		if ((size_t)(line - word) >= klen && klen && memcmp(word, key, klen) == 0) {
			*len = line - word;
			return word;
		}
	}
	return NULL;
}

/* Append WORD to the string in DST, after a space if DST is not empty. */
static int x15_append_word(char *dst, size_t size, size_t *used, const char *word, size_t len)
{
	size_t sep = *used ? 1 : 0;

	if (len + sep + 1 > size - *used)
		return -1;
	if (sep)
		dst[(*used)++] = ' ';
	memcpy(dst + *used, word, len);
	*used += len;
	dst[*used] = '\0';
	return 0;
}

int x15_handover_cmdline(char *dst, size_t size, const char *segment, const char *fw_cmdline)
{
	static const char *const carried[] = { "ethaddr=", "eth1addr=" };
	size_t used = 0, len, i;
	const char *p;

	if (!dst || !size)
		return -1;
	dst[0] = '\0';
	if (!segment || !fw_cmdline ||
	    strncmp(segment, X15_KEXEC_PREFIX, strlen(X15_KEXEC_PREFIX)) != 0)
		return -1;

	p = segment + strlen(X15_KEXEC_PREFIX);
	while (*p) {
		const char *word;

		while (*p == ' ')
			p++;
		word = p;
		while (*p && *p != ' ')
			p++;
		if (p != word && x15_append_word(dst, size, &used, word, p - word) < 0)
			goto too_small;
	}

	for (i = 0; i < sizeof(carried) / sizeof(carried[0]); i++) {
		const char *word;

		if (x15_find_word(dst, carried[i], &len))
			continue;
		word = x15_find_word(fw_cmdline, carried[i], &len);
		if (word && x15_append_word(dst, size, &used, word, len) < 0)
			goto too_small;
	}
	return 0;

too_small:
	dst[0] = '\0';
	return -1;
}

static void x15_put32(char *at, unsigned long value)
{
	unsigned int v = (unsigned int)value;

	memcpy(at, &v, sizeof(v));
}

int x15_handover_build(char *buf, size_t size, unsigned long base, const char *cmdline,
		       unsigned long memsize, struct x15_handover *out)
{
	static const char memkey[] = "memsize=";
	char digits[3 * sizeof(unsigned long) + 1];
	size_t ndigits = 0, nwords = 0, strbytes = 0, tables, off, i;
	const char *p;

	if (!buf || !size)
		return -1;
	if (!cmdline || !out)
		goto fail;

	for (p = cmdline; *p; ) {
		const char *word;

		while (*p == ' ')
			p++;
		word = p;
		while (*p && *p != ' ')
			p++;
		if (p != word) {
			nwords++;
			strbytes += (size_t)(p - word) + 1;
		}
	}
	do {				/* least significant digit first */
		digits[ndigits++] = (char)('0' + memsize % 10);
		memsize /= 10;
	} while (memsize);
	strbytes += sizeof(memkey) - 1 + ndigits + 1;

	/* argv: NULL, the words, NULL. envp: one string, NULL. */
	tables = (nwords + 2 + 2) * 4;
	if (tables > size || strbytes > size - tables)
		goto fail;

	memset(buf, 0, size);
	off = tables;
	i = 1;
	for (p = cmdline; *p; ) {
		const char *word;

		while (*p == ' ')
			p++;
		word = p;
		while (*p && *p != ' ')
			p++;
		if (p != word) {
			x15_put32(buf + 4 * i++, base + off);
			memcpy(buf + off, word, p - word);
			off += (size_t)(p - word) + 1;
		}
	}
	x15_put32(buf + 4 * (nwords + 2), base + off);
	memcpy(buf + off, memkey, sizeof(memkey) - 1);
	off += sizeof(memkey) - 1;
	while (ndigits)
		buf[off++] = digits[--ndigits];

	out->argc = nwords + 1;
	out->argv = base;
	out->envp = base + 4 * (nwords + 2);
	return 0;

fail:
	memset(buf, 0, size);
	return -1;
}

int x15_handover_prepare(struct x15_handover_state *st, struct x15_handover_state *work,
			 char *cmdline, size_t cmdline_size, const char *segment,
			 const char *fw_cmdline, unsigned long memsize, unsigned long base)
{
	if (!st || !work || !cmdline)
		return -1;
	if (x15_handover_cmdline(cmdline, cmdline_size, segment, fw_cmdline) < 0 ||
	    x15_handover_build(work->page, sizeof(work->page), base, cmdline, memsize,
			       &work->args) < 0)
		return -1;
	work->valid = 1;
	memcpy(st, work, sizeof(*st));
	return 0;
}
