/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-second: the C half of the Opengear's second image (root's; the policy around it is
 * /etc/init.d/S00second's, usr/lib/con-ng/boot-confirm's and con-flash's):
 *
 *   con-second show             the boot record, as words NAME=VALUE
 *   con-second decide           what this start of the flash's system is to do: "flash",
 *                               "second", "trial next" or "trial second"
 *   con-second add TYPE [ARG]   one entry (bootrec.h's letters)
 *   con-second clear            the record emptied (con-flash, before it erases the image: a
 *                               new image starts afresh)
 *   con-second check IMAGE SHA256
 *                               the image's version, if it is whole; else the reason and 1
 *   con-second load IMAGE SHA256 MODE
 *                               the image read into memory, checked there (SHA-256, its
 *                               parts) and given to the kernel (kexec_load) from the very
 *                               bytes checked; its system will find con-ng.second=MODE
 *   con-second exec             start what was loaded, now (no shutdown: init's first
 *                               script calls it, before anything runs)
 *
 * The record is the flash partition con-ng-bootrec, one block, and nothing else is ever
 * written: it must be the kernel's of that name at its exact offset, size and block size, and
 * an entry is added only while con-ng-image, found the same way and only read, holds a con-ng
 * image. (Before the master key had its place the record was the last block of a longer
 * con-ng-image: the same address, so a system from then and this one read each other's.)
 * CON_NG_SYS_MTD, CON_NG_DEV,
 * CON_NG_PROC and CON_NG_KEXEC_DUMP (load writes its pieces there and loads nothing) are for
 * tests.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "bootrec.h"
#include "kexecimg.h"
#include "sha256.h"

struct part {
	const char *name;
	long offset, size;
};
#define IMAGE_SIZE 0xd40000L /* (con-flash's IMAGE_MAX) */
static const struct part image_part = {"con-ng-image", 0x240000L, IMAGE_SIZE};
static const struct part record_part = {"con-ng-bootrec", 0xfc0000L, BOOTREC_BLOCK};

struct erase_info {
	uint32_t start, length;
};
#define MEM_ERASE _IOW('M', 2, struct erase_info) /* <mtd/mtd-abi.h>'s MEMERASE */

static int fail(const char *what, const char *why)
{
	fprintf(stderr, "con-second: %s%s%s\n", what, why != NULL ? ": " : "", why != NULL ? why : "");
	return 1;
}

static const char *env(const char *name, const char *def)
{
	const char *v = getenv(name);
	return v != NULL && v[0] != '\0' ? v : def;
}

static long attr(const char *dir, const char *name)
{
	char path[600], text[64] = "";
	snprintf(path, sizeof path, "%s/%s", dir, name);
	FILE *f = fopen(path, "r");
	if (f == NULL)
		return -1;
	if (fgets(text, sizeof text, f) == NULL)
		text[0] = '\0';
	fclose(f);
	char *end;
	long v = strtol(text, &end, 0);
	return end == text ? -1 : v;
}

/* The partition, opened, or -1 (said). */
static int open_part(const struct part *part, int flags)
{
	const char *sys = env("CON_NG_SYS_MTD", "/sys/class/mtd");
	DIR *d = opendir(sys);
	if (d == NULL) {
		fail("no flash", sys);
		return -1;
	}
	char dir[400] = "", name[64], dev[400];
	int num = -1;
	for (struct dirent *e; num < 0 && (e = readdir(d)) != NULL;) {
		int n, used = 0;
		if (sscanf(e->d_name, "mtd%d%n", &n, &used) != 1 || e->d_name[used] != '\0')
			continue;
		char path[500];
		snprintf(dir, sizeof dir, "%s/mtd%d", sys, n);
		snprintf(path, sizeof path, "%s/name", dir);
		FILE *f = fopen(path, "r");
		if (f == NULL)
			continue;
		if (fgets(name, sizeof name, f) != NULL) {
			name[strcspn(name, "\n")] = '\0';
			if (strcmp(name, part->name) == 0)
				num = n;
		}
		fclose(f);
	}
	closedir(d);
	if (num < 0) {
		fail("the kernel has no flash partition", part->name);
		return -1;
	}
	if (attr(dir, "offset") != part->offset || attr(dir, "size") != part->size ||
	    attr(dir, "erasesize") != BOOTREC_BLOCK) {
		fail("the flash partition is not at its place", part->name);
		return -1;
	}
	snprintf(dev, sizeof dev, "%s/mtd%d", env("CON_NG_DEV", "/dev"), num);
	int fd = open(dev, flags | O_CLOEXEC);
	if (fd < 0)
		fail(dev, strerror(errno));
	return fd;
}

static int read_at(int fd, void *buf, size_t len, off_t at)
{
	unsigned char *p = buf;
	while (len > 0) {
		ssize_t n = pread(fd, p, len, at);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		p += n;
		len -= (size_t)n;
		at += n;
	}
	return 0;
}

static uint32_t word_at(int fd, off_t at)
{
	unsigned char b[4];
	if (read_at(fd, b, 4, at) != 0)
		return 0xffffffffu;
	return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

/* The image partition holds a con-ng image that ends inside it. */
static bool image_there(void)
{
	int fd = open_part(&image_part, O_RDONLY);
	if (fd < 0)
		return false;
	uint32_t h = word_at(fd, 4);
	bool ok = word_at(fd, 0) == 0x28cd3d45u && h > 8 && h <= (uint32_t)IMAGE_SIZE - 148 && h % 4 == 0;
	if (ok) {
		uint32_t k = word_at(fd, (off_t)h + 24);
		ok = word_at(fd, (off_t)h + 4) == 0x42534e43u && k >= 148 && k <= (uint32_t)IMAGE_SIZE - h;
	}
	close(fd);
	return ok;
}

static unsigned char block[BOOTREC_BLOCK];

/* Write a few bytes to erased places; what the chip reports as failed is written again (the
 * same bits: on NOR that needs no erase), then all read back. */
static int program(int fd, const unsigned char *b, size_t len, off_t at)
{
	for (int t = 0; t < 3; t++) {
		unsigned char got[64];
		if (pwrite(fd, b, len, at) == (ssize_t)len && len <= sizeof got &&
		    read_at(fd, got, len, at) == 0 && memcmp(got, b, len) == 0)
			return 0;
	}
	return -1;
}

static int erase_record(int fd)
{
	struct stat st;
	if (fstat(fd, &st) != 0)
		return -1;
	if (S_ISREG(st.st_mode)) { /* a test's */
		memset(block, 0xff, sizeof block);
		return pwrite(fd, block, sizeof block, 0) == (ssize_t)sizeof block ? 0 : -1;
	}
	struct erase_info e = {.start = 0, .length = BOOTREC_BLOCK};
	return ioctl(fd, MEM_ERASE, &e);
}

static int load_record(int fd, struct bootrec *r)
{
	if (read_at(fd, block, sizeof block, 0) != 0)
		return fail("the boot record cannot be read", strerror(errno));
	bootrec_read(block, r);
	return 0;
}

static int cmd_add(int type, int arg)
{
	struct bootrec r;
	if (!bootrec_type_ok(type))
		return fail("no such entry", NULL);
	if (!image_there())
		return fail("the flash holds no con-ng image: nothing written", NULL);
	int fd = open_part(&record_part, O_RDWR);
	if (fd < 0)
		return 1;
	int rc = 1;
	unsigned char e[4], old[BOOTREC_COMPACT];
	if (load_record(fd, &r) != 0)
		goto out;
	if (r.foreign || r.next + 4 > BOOTREC_BLOCK) {
		int n = r.foreign ? 0 : bootrec_compact(&r, old);
		if (erase_record(fd) != 0) {
			fail("the boot record's block cannot be erased", strerror(errno));
			goto out;
		}
		r.blank = true;
		r.next = sizeof bootrec_header;
		if (n > 0 && (program(fd, bootrec_header, sizeof bootrec_header, 0) != 0 ||
			      program(fd, old, (size_t)n * 4, (off_t)r.next) != 0))
			goto wfail;
		if (n > 0) {
			r.blank = false;
			r.next += (size_t)n * 4;
		}
	}
	if (r.blank && program(fd, bootrec_header, sizeof bootrec_header, 0) != 0)
		goto wfail;
	bootrec_entry(type, arg, e);
	if (program(fd, e, sizeof e, (off_t)r.next) != 0)
		goto wfail;
	rc = 0;
	goto out;
wfail:
	fail("the boot record was not written", errno != 0 ? strerror(errno) : NULL);
out:
	close(fd);
	return rc;
}

/* The record emptied; an empty one is left alone. */
static int cmd_clear(void)
{
	struct bootrec r;
	int fd = open_part(&record_part, O_RDWR), rc = 1;
	if (fd < 0)
		return 1;
	if (load_record(fd, &r) == 0) {
		rc = r.blank ? 0 : erase_record(fd);
		if (rc != 0)
			rc = fail("the boot record's block cannot be erased", strerror(errno));
		else if (load_record(fd, &r) != 0 || !r.blank)
			rc = fail("the boot record's block is not empty after its erase", NULL);
	}
	close(fd);
	return rc;
}

static int cmd_show(bool decide)
{
	struct bootrec r;
	int fd = open_part(&record_part, O_RDONLY);
	if (fd < 0)
		return 1;
	int rc = load_record(fd, &r);
	close(fd);
	if (rc != 0)
		return rc;
	enum bootrec_action a = bootrec_decide(&r);
	const char *what = a == BOOTREC_GO_SECOND ? "second"
			   : a == BOOTREC_GO_FLASH ? "flash"
			   : r.trial_of == BOOTREC_SECONDBIN ? "trial second" : "trial next";
	char changed[16] = "no";
	if (r.changed)
		snprintf(changed, sizeof changed, "%d", r.changed_n);
	if (decide)
		puts(what);
	else
		printf("starts=%d\nsecond_fails=%d\nrestart_helps=%s\nprefer=%s\nchanged=%s\ntrial=%s\nentries=%d\ntorn=%d\nused=%zu\nnext=%s\n",
		       r.starts, r.second_fails, bootrec_restart_helps(&r) ? "yes" : "no",
		       r.prefer ? "yes" : "no", changed,
		       !r.trial ? "no" : r.trial_of == BOOTREC_SECONDBIN ? "second" : "next",
		       r.entries, r.torn, r.foreign ? (size_t)0 : r.next, what);
	return 0;
}

/* The image in memory of its own (never the page cache's: what is checked is what is
 * loaded), its checksum and parts checked. */
static unsigned char *take_image(const char *path, const char *sha, size_t *len, struct kexecimg *k)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	struct stat st;
	if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
		fail(path, fd < 0 ? strerror(errno) : "not a plain file");
		if (fd >= 0)
			close(fd);
		return NULL;
	}
	if (st.st_size < 256 || st.st_size > (off_t)(KEXECIMG_LIMIT - KEXECIMG_AT)) {
		close(fd);
		fail(path, "not an image's length");
		return NULL;
	}
	*len = (size_t)st.st_size;
	unsigned char *m = mmap(NULL, *len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (m == MAP_FAILED) {
		close(fd);
		fail("no memory for the image", NULL);
		return NULL;
	}
	char err[200] = "", hex[65];
	/* 256 KiB at a time, each given back by the page cache: 48 MB hold the image once. */
	for (size_t at = 0; at < *len; at += 262144) {
		size_t n = *len - at < 262144 ? *len - at : 262144;
		if (read_at(fd, m + at, n, (off_t)at) != 0) {
			snprintf(err, sizeof err, "it cannot be read whole");
			break;
		}
		posix_fadvise(fd, (off_t)at, (off_t)n, POSIX_FADV_DONTNEED);
	}
	close(fd);
	if (err[0] == '\0') {
		sha256_hex(m, *len, hex);
		if (strcmp(hex, sha) != 0)
			snprintf(err, sizeof err, "its sha256 is %s, not %.64s", hex, sha);
		else if (kexecimg_parse(m, *len, k, err, sizeof err) == 0)
			return m;
	}
	munmap(m, *len);
	fail(path, err);
	return NULL;
}

static ssize_t slurp(const char *path, unsigned char *buf, size_t len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	size_t have = 0;
	if (fd < 0)
		return -1;
	while (have < len) {
		ssize_t n = read(fd, buf + have, len - have);
		if (n < 0) {
			close(fd);
			return -1;
		}
		if (n == 0)
			break;
		have += (size_t)n;
	}
	close(fd);
	return (ssize_t)have;
}

struct segment {
	const void *buf;
	size_t bufsz;
	unsigned long mem;
	size_t memsz;
};

static size_t pages(size_t n)
{
	return (n + 4095) & ~(size_t)4095;
}

static int cmd_load(const char *path, const char *sha, const char *mode)
{
	if (strspn(mode, "abcdefghijklmnopqrstuvwxyz-") != strlen(mode) || strlen(mode) > 20)
		return fail("not a mode", mode);
	const char *proc = env("CON_NG_PROC", "/proc");
	static unsigned char atags[4096], tags[KEXECIMG_ATAGS_MAX];
	char p[400], cmdline[2048], err[200];
	snprintf(p, sizeof p, "%s/atags", proc);
	ssize_t alen = slurp(p, atags, sizeof atags);
	snprintf(p, sizeof p, "%s/cmdline", proc);
	ssize_t clen = slurp(p, (unsigned char *)cmdline, sizeof cmdline - 1);
	if (alen < 0 || clen < 0)
		return fail("the running system's ATAG list or command line cannot be read", NULL);
	cmdline[clen] = '\0';
	int tlen = kexecimg_atags(atags, (size_t)alen, cmdline, mode, tags, sizeof tags, err, sizeof err);
	if (tlen < 0)
		return fail(err, NULL);
	size_t len;
	struct kexecimg k;
	unsigned char *img = take_image(path, sha, &len, &k);
	if (img == NULL)
		return 1;
	struct segment seg[3] = {
		{tags, (size_t)tlen, KEXECIMG_ATAGS_AT, 4096},
		{img + k.kernel_off, k.kernel_len, KEXECIMG_KERNEL_AT, pages(k.kernel_len)},
		{img, len, KEXECIMG_AT, pages(len)},
	};
	const char *dump = getenv("CON_NG_KEXEC_DUMP");
	if (dump != NULL) {
		for (int i = 0; i < 3; i++) {
			snprintf(p, sizeof p, "%s/%08lx", dump, seg[i].mem);
			FILE *f = fopen(p, "w");
			if (f == NULL || fwrite(seg[i].buf, 1, seg[i].bufsz, f) != seg[i].bufsz || fclose(f) != 0)
				return fail(p, "not written");
		}
	} else if (syscall(SYS_kexec_load, KEXECIMG_KERNEL_AT, 3UL, seg, 0UL) != 0) {
		return fail("the kernel did not take the image (kexec_load)", strerror(errno));
	}
	printf("%s\n", k.version);
	return 0;
}

static int cmd_check(const char *path, const char *sha)
{
	size_t len;
	struct kexecimg k;
	if (take_image(path, sha, &len, &k) == NULL)
		return 1;
	printf("%s\n", k.version);
	return 0;
}

static int cmd_exec(void)
{
	sync();
	/* reboot(2) with LINUX_REBOOT_CMD_KEXEC: the C libraries' reboot() has no name for it. */
	syscall(SYS_reboot, 0xfee1dead, 672274793, 0x45584543, NULL);
	return fail("the loaded image was not started", strerror(errno));
}

static int usage(void)
{
	fputs("usage: con-second show | decide | add TYPE [ARG] | clear | check IMAGE SHA256 | load IMAGE SHA256 MODE | exec\n",
	      stderr);
	return 2;
}

int main(int argc, char **argv)
{
	const char *c = argc > 1 ? argv[1] : "";
	if (strcmp(c, "show") == 0 && argc == 2)
		return cmd_show(false);
	if (strcmp(c, "decide") == 0 && argc == 2)
		return cmd_show(true);
	if (strcmp(c, "add") == 0 && (argc == 3 || argc == 4) && strlen(argv[2]) == 1)
		return cmd_add(argv[2][0], argc == 4 ? atoi(argv[3]) & 0xff : 0);
	if (strcmp(c, "clear") == 0 && argc == 2)
		return cmd_clear();
	if (strcmp(c, "check") == 0 && argc == 4)
		return cmd_check(argv[2], argv[3]);
	if (strcmp(c, "load") == 0 && argc == 5)
		return cmd_load(argv[2], argv[3], argv[4]);
	if (strcmp(c, "exec") == 0 && argc == 2)
		return cmd_exec();
	return usage();
}
