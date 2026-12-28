/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kexecimg: an image.bin (board/opengear-im42xx/make-imagebin.sh) as the pieces a kexec
 * needs. The system it starts sees just what a network recovery gives: the whole image.bin at
 * 0x00400000 (the first place its boot stub looks, so never the flash's image by mistake),
 * the stub and zImage at 0x8000, and an ATAG list at 0x1000 (where the kernel's
 * machine_kexec_prepare points r2 for a kernel at 0x8000). The stub takes it from there,
 * unchanged.
 */
#ifndef CONSOLE_C_KEXECIMG_H
#define CONSOLE_C_KEXECIMG_H

#include <stddef.h>
#include <stdint.h>

#define KEXECIMG_AT 0x00400000u
#define KEXECIMG_LIMIT 0x00f00000u /* the stub's limit for that place */
#define KEXECIMG_KERNEL_AT 0x00008000u
#define KEXECIMG_ATAGS_AT 0x00001000u
#define KEXECIMG_ATAGS_MAX 3072 /* the stub adds to the command line in the same page */
#define KEXECIMG_CMDLINE_MAX 700

struct kexecimg {
	size_t kernel_off, kernel_len; /* the stub and the zImage in the image */
	char version[65];              /* "con-ng COMMIT" */
};

/* Check an image and find its kernel part. 0, or -1 with the reason in err. */
int kexecimg_parse(const unsigned char *img, size_t len, struct kexecimg *k, char *err, size_t errlen);

/* The ATAG list for it: the running system's own (/proc/atags: core, memory), less its
 * command line and initrd, then a command line: the running one's (/proc/cmdline) less the
 * words a boot stub added (con-ng.boot=, con-ng.image=, con-ng.second=, initrd=) and with
 * "con-ng.second=MODE". Its length, or -1 with the reason in err. */
int kexecimg_atags(const unsigned char *atags, size_t alen, const char *cmdline, const char *mode,
		   unsigned char *out, size_t outlen, char *err, size_t errlen);

#endif
