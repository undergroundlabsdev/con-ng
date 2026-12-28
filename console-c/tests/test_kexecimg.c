/* SPDX-License-Identifier: GPL-2.0-only */
/* kexecimg: what an image must hold, and the ATAG list a second image is started with. */
#include "t.h"

#include "kexecimg.h"

static void w(unsigned char *p, uint32_t v)
{
	for (int i = 0; i < 4; i++)
		p[i] = (unsigned char)(v >> (8 * i));
}
static uint32_t r(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static unsigned char img[8 + 400 + 0x800 + 1024];

static void good(void)
{
	memset(img, 0x11, sizeof img);
	unsigned char *s = img + 408;
	w(img, 0x28cd3d45);
	w(img + 4, 408);
	w(s + 4, 0x42534e43);
	w(s + 16, 0x800);
	w(s + 24, sizeof img - 408);
	memset(s + 84, 0, 64);
	strcpy((char *)s + 84, "con-ng 0123456789abcdef");
	w(s + 0x800 + 36, 0x016f2818);
}

TEST(parse)
{
	struct kexecimg k;
	char err[200] = "";
	good();
	CHECK_INT(kexecimg_parse(img, sizeof img, &k, err, sizeof err), 0);
	CHECK_INT((int)k.kernel_off, 408);
	CHECK_INT((int)k.kernel_len, 0x800 + 1024);
	CHECK_STR(k.version, "con-ng 0123456789abcdef");
	img[0] ^= 1;
	CHECK_INT(kexecimg_parse(img, sizeof img, &k, err, sizeof err), -1);
	CHECK_STR(err, "no image.bin header");
	good();
	CHECK_INT(kexecimg_parse(img, sizeof img - 4, &k, err, sizeof err), -1);
	CHECK_STR(err, "the stub's kernel length is not the image's");
	good();
	w(img + 4, 0xfffffff8);
	CHECK_INT(kexecimg_parse(img, sizeof img, &k, err, sizeof err), -1);
	good();
	w(img + 408 + 4, 0);
	CHECK_INT(kexecimg_parse(img, sizeof img, &k, err, sizeof err), -1);
	CHECK_STR(err, "no con-ng boot stub after the payload");
	good();
	w(img + 408 + 16, 0xfffffffc);
	CHECK_INT(kexecimg_parse(img, sizeof img, &k, err, sizeof err), -1);
	CHECK_STR(err, "no zImage after the stub");
}

/* U-Boot's list as the running kernel saved it (the stub's command line in it). */
static size_t running(unsigned char *a)
{
	memset(a, 0, 512);
	w(a, 5); w(a + 4, 0x54410001);
	w(a + 20, 4); w(a + 24, 0x54410002); w(a + 28, 0x04000000); w(a + 32, 0);
	w(a + 36, 4); w(a + 40, 0x54420005); w(a + 44, 0x400000); w(a + 48, 0x800000);
	w(a + 52, 2 + 5); w(a + 56, 0x54410009); strcpy((char *)a + 60, "console=null");
	return 52 + 28 + 8;
}

TEST(atags)
{
	unsigned char a[512], o[KEXECIMG_ATAGS_MAX];
	char err[200] = "";
	size_t n = running(a);
	int l = kexecimg_atags(a, n, "console=null console=ttyAM0,115200 mem=48M con-ng.boot=flash con-ng.settings=ram con-ng.image=0x01800000,0x1 con-ng.second=trial initrd=0x01000000,8M\n",
			       "failover", o, sizeof o, err, sizeof err);
	REQUIRE(l > 0);
	CHECK_INT((int)r(o + 4), 0x54410001);
	CHECK_INT((int)r(o + 24), 0x54410002);
	CHECK_INT((int)r(o + 28), 0x04000000);
	/* the initrd tag is gone; the command line is the last tag, then the end */
	CHECK_INT((int)r(o + 40), 0x54410009);
	CHECK_STR((char *)o + 44, "console=null console=ttyAM0,115200 mem=48M con-ng.settings=ram con-ng.second=failover");
	CHECK_INT(l, (int)(36 + 4 * r(o + 36) + 8));
	CHECK_INT((int)r(o + l - 8), 0);
	CHECK_INT((int)r(o + l - 4), 0);
}

TEST(atags_refused)
{
	unsigned char a[512], o[KEXECIMG_ATAGS_MAX];
	char err[200] = "", big[1200];
	size_t n = running(a);
	CHECK_INT(kexecimg_atags(a, 0, "x", "trial", o, sizeof o, err, sizeof err), -1);
	w(a, 5000);
	CHECK_INT(kexecimg_atags(a, n, "x", "trial", o, sizeof o, err, sizeof err), -1);
	n = running(a);
	w(a + 4, 0x54410002);
	CHECK_INT(kexecimg_atags(a, n, "x", "trial", o, sizeof o, err, sizeof err), -1);
	n = running(a);
	memset(big, 'x', sizeof big);
	big[sizeof big - 1] = '\0';
	CHECK_INT(kexecimg_atags(a, n, big, "trial", o, sizeof o, err, sizeof err), -1);
	CHECK_STR(err, "the running command line is too long");
}
