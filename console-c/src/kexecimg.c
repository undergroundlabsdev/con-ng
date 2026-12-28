/* SPDX-License-Identifier: GPL-2.0-only */
/* kexecimg: see kexecimg.h. */
#include "kexecimg.h"

#include <stdio.h>
#include <string.h>

#define CRAMFS_MAGIC 0x28cd3d45u
#define STUB_MAGIC 0x42534e43u
#define ZIMAGE_MAGIC 0x016f2818u
#define WINDOW 0x00800000u
#define KPART_MAX 0x00200000u
#define ATAG_CORE 0x54410001u
#define ATAG_INITRD 0x54410005u
#define ATAG_INITRD2 0x54420005u
#define ATAG_CMDLINE 0x54410009u

static uint32_t rd(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void wr(unsigned char *p, uint32_t v)
{
	for (int i = 0; i < 4; i++)
		p[i] = (unsigned char)(v >> (8 * i));
}

static int bad(char *err, size_t errlen, const char *why)
{
	snprintf(err, errlen, "%s", why);
	return -1;
}

int kexecimg_parse(const unsigned char *img, size_t len, struct kexecimg *k, char *err, size_t errlen)
{
	memset(k, 0, sizeof *k);
	if (len < 256 || len % 4 != 0 || rd(img) != CRAMFS_MAGIC)
		return bad(err, errlen, "no image.bin header");
	if (len > KEXECIMG_LIMIT - KEXECIMG_AT)
		return bad(err, errlen, "the image is too long to start from RAM");
	size_t h = rd(img + 4);
	if (h <= 8 || h % 4 != 0 || h - 8 > WINDOW || h > len - 148)
		return bad(err, errlen, "the header's payload length is wrong");
	const unsigned char *s = img + h;
	size_t kpart = len - h;
	if (rd(s + 4) != STUB_MAGIC)
		return bad(err, errlen, "no con-ng boot stub after the payload");
	if (kpart > KPART_MAX || rd(s + 24) != kpart)
		return bad(err, errlen, "the stub's kernel length is not the image's");
	size_t zoff = rd(s + 16);
	if (zoff < 148 || zoff % 4 != 0 || zoff > kpart - 48 || rd(s + zoff + 36) != ZIMAGE_MAGIC)
		return bad(err, errlen, "no zImage after the stub");
	k->kernel_off = h;
	k->kernel_len = kpart;
	for (size_t i = 0; i < 64 && s[84 + i] >= ' ' && s[84 + i] <= '~'; i++)
		k->version[i] = (char)s[84 + i];
	return 0;
}

/* The words of the running command line the next one keeps. */
static int keep(const char *w, size_t n)
{
	static const char *const drop[] = {"con-ng.boot=", "con-ng.image=", "con-ng.second=", "initrd="};
	for (size_t i = 0; i < sizeof drop / sizeof drop[0]; i++)
		if (n >= strlen(drop[i]) && memcmp(w, drop[i], strlen(drop[i])) == 0)
			return 0;
	return 1;
}

int kexecimg_atags(const unsigned char *atags, size_t alen, const char *cmdline, const char *mode,
		   unsigned char *out, size_t outlen, char *err, size_t errlen)
{
	size_t at = 0, o = 0;
	int first = 1;
	for (;;) {
		if (alen - at < 8)
			break; /* the end was not in the file: as if it were here */
		uint32_t n = rd(atags + at), tag = rd(atags + at + 4);
		if (n == 0)
			break;
		if (n < 2 || n > (alen - at) / 4 || (first && tag != ATAG_CORE))
			return bad(err, errlen, "the running system's ATAG list is not one");
		first = 0;
		if (tag != ATAG_CMDLINE && tag != ATAG_INITRD && tag != ATAG_INITRD2) {
			if (o + n * 4 > outlen)
				return bad(err, errlen, "the running system's ATAG list is too long");
			memcpy(out + o, atags + at, n * 4);
			o += n * 4;
		}
		at += n * 4;
	}
	if (first)
		return bad(err, errlen, "the running system's ATAG list is empty");
	char line[KEXECIMG_CMDLINE_MAX + 1];
	size_t l = 0;
	const char *p = cmdline;
	for (;;) {
		p += strspn(p, " \t\r\n");
		size_t n = strcspn(p, " \t\r\n");
		if (n == 0)
			break;
		if (keep(p, n)) {
			if (l + n + 1 > KEXECIMG_CMDLINE_MAX - 40)
				return bad(err, errlen, "the running command line is too long");
			memcpy(line + l, p, n);
			l += n;
			line[l++] = ' ';
		}
		p += n;
	}
	int m = snprintf(line + l, sizeof line - l, "con-ng.second=%s", mode);
	if (m < 0 || (size_t)m >= sizeof line - l)
		return bad(err, errlen, "the running command line is too long");
	l += (size_t)m;
	size_t words = 2 + (l + 1 + 3) / 4;
	if (o + words * 4 + 8 > outlen)
		return bad(err, errlen, "the ATAG list is too long");
	memset(out + o, 0, words * 4 + 8); /* the end mark too */
	wr(out + o, (uint32_t)words);
	wr(out + o + 4, ATAG_CMDLINE);
	memcpy(out + o + 8, line, l);
	return (int)(o + words * 4 + 8);
}
