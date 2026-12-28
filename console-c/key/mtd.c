/* SPDX-License-Identifier: GPL-2.0-only */
#include "mtd.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define MTD_CAN_WRITE 0x400

/* /sys/class/mtd/mtdN/ATTR: its first line. */
static int attr(const char *sys, int n, const char *name, char *out, size_t len)
{
	char path[512];
	snprintf(path, sizeof path, "%s/mtd%d/%s", sys, n, name);
	FILE *f = fopen(path, "re");
	if (f == NULL)
		return -1;
	int ok = fgets(out, (int)len, f) != NULL;
	fclose(f);
	if (ok)
		out[strcspn(out, "\n")] = '\0';
	return ok ? 0 : -1;
}

static long number(const char *sys, int n, const char *name)
{
	char v[32], *end;
	if (attr(sys, n, name, v, sizeof v) != 0)
		return -1;
	long x = strtol(v, &end, 0); /* the flags are hex, with 0x */
	return end != v && *end == '\0' ? x : -1;
}

/* The number of the one partition of this name; -1: none, or two. */
static int find(const char *sys, const char *name)
{
	DIR *d = opendir(sys);
	int found = -1, count = 0;
	if (d == NULL)
		return -1;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		int n, used = 0;
		char v[64];
		if (sscanf(e->d_name, "mtd%d%n", &n, &used) != 1 || e->d_name[used] != '\0')
			continue;
		if (attr(sys, n, "name", v, sizeof v) == 0 && strcmp(v, name) == 0) {
			found = n;
			count++;
		}
	}
	closedir(d);
	return count == 1 ? found : -1;
}

/* Which mtd device is the key's, or -1 with why nothing may be written. */
static int guard(const char *sys, char *err, size_t errlen)
{
	static const struct { const char *name; long offset; } boot[] = {
		{ "u-boot", 0 }, { "boot-config", KM_BLOCK },
	};
	int n = find(sys, KM_NAME);
	if (n < 0) {
		snprintf(err, errlen, "this kernel has no partition %s", KM_NAME);
		return -1;
	}
	if (number(sys, n, "offset") != KM_OFFSET || number(sys, n, "size") != KR_PLACES * KM_BLOCK ||
	    number(sys, n, "erasesize") != KM_BLOCK) {
		snprintf(err, errlen, "the partition %s is not at its place in the chip", KM_NAME);
		return -1;
	}
	for (size_t i = 0; i < sizeof boot / sizeof boot[0]; i++) {
		int b = find(sys, boot[i].name);
		long flags = b < 0 ? -1 : number(sys, b, "flags");
		if (flags < 0 || (flags & MTD_CAN_WRITE) || number(sys, b, "offset") != boot[i].offset ||
		    number(sys, b, "size") != KM_BLOCK) {
			snprintf(err, errlen, "the boot loader's partition %s is not protected as it must be", boot[i].name);
			return -1;
		}
	}
	return n;
}

static int whole(int fd, void *b, size_t n, off_t at)
{
	for (size_t done = 0; done < n;) {
		ssize_t r = pread(fd, (char *)b + done, n - done, at + (off_t)done);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0) {
			if (r == 0)
				errno = EIO;
			return -1;
		}
		done += (size_t)r;
	}
	return 0;
}

/* The offset in the partition; -1 unless [at, at+n) is in the part of the place that is used,
 * and in the chip between 0xF80000 and 0xFC0000. */
static off_t span(int place, size_t at, size_t n)
{
	if (place < 0 || place >= KR_PLACES || at > KR_AREA || n > KR_AREA - at)
		return -1;
	long off = place * KM_BLOCK + (long)at, chip = KM_OFFSET + off;
	return chip >= 0xF80000L && chip + (long)n <= 0xFC0000L ? off : -1;
}

static int mread(void *ctx, int place, size_t at, void *b, size_t n, char *err, size_t errlen)
{
	struct mtd *m = ctx;
	off_t off = span(place, at, n);
	if (m->fd < 0)
		snprintf(err, errlen, "%s", m->err);
	else if (off < 0)
		snprintf(err, errlen, "outside the key's places");
	else if (whole(m->fd, b, n, off) != 0)
		snprintf(err, errlen, "%s", strerror(errno));
	else
		return 0;
	return -1;
}

static int mprogram(void *ctx, int place, size_t at, const void *b, size_t n, char *err, size_t errlen)
{
	struct mtd *m = ctx;
	off_t off = span(place, at, n);
	unsigned char was[KR_SLOT], now[KR_SLOT];
	const unsigned char *p = b;
	if (m->fd < 0 || !m->writable || off < 0 || n > sizeof was) {
		snprintf(err, errlen, "%s", m->fd < 0 ? m->err : !m->writable ? "not opened to be written" :
			 "outside the key's places");
		return -1;
	}
	if (mtd_look(m, place) != MTD_OURS) {
		snprintf(err, errlen, "the place is in other use");
		return -1;
	}
	if (whole(m->fd, was, n, off) != 0) {
		snprintf(err, errlen, "%s", strerror(errno));
		return -1;
	}
	for (size_t i = 0; i < n; i++)
		if ((was[i] & p[i]) != p[i] ||
		    (was[i] != 0xff && p[i] != 0 && was[i] != p[i] && at + i >= 16)) {
			snprintf(err, errlen, "the bytes are in use");
			return -1;
		}
	ssize_t w = pwrite(m->fd, b, n, off);
	int e = w < 0 ? errno : EIO;
	/* Whatever became of it: a read, which puts the chip back into its read mode. */
	int r = whole(m->fd, now, n, off);
	if (w != (ssize_t)n) {
		snprintf(err, errlen, "%s", strerror(e));
		return -1;
	}
	if (r != 0 || memcmp(now, b, n) != 0) {
		snprintf(err, errlen, "the chip did not take the bytes");
		return -1;
	}
	return 0;
}

int mtd_open(struct mtd *m, const char *sys, const char *dev, bool write)
{
	char path[512];
	struct stat st;
	*m = (struct mtd){ .fd = -1, .writable = write,
			   .flash = { .read = mread, .program = mprogram, .ctx = m } };
	int n = guard(sys, m->err, sizeof m->err);
	if (n < 0)
		return -1;
	snprintf(path, sizeof path, "%s/mtd%d", dev, n);
	m->fd = open(path, (write ? O_RDWR : O_RDONLY) | O_CLOEXEC | O_NOFOLLOW);
	if (m->fd < 0 || fstat(m->fd, &st) != 0) {
		snprintf(m->err, sizeof m->err, "%.60s: %s", path, strerror(errno));
		mtd_close(m);
		return -1;
	}
	m->regular = S_ISREG(st.st_mode);
	if (!m->regular && !S_ISCHR(st.st_mode)) {
		snprintf(m->err, sizeof m->err, "%.60s is not a flash device", path);
		mtd_close(m);
		return -1;
	}
	return 0;
}

void mtd_close(struct mtd *m)
{
	if (m->fd >= 0)
		close(m->fd);
	m->fd = -1;
}

enum mtd_holds mtd_look(struct mtd *m, int place)
{
	enum mtd_holds is = MTD_UNREAD;
	unsigned char *b = malloc(KM_BLOCK);
	if (b != NULL && m->fd >= 0 && place >= 0 && place < KR_PLACES &&
	    whole(m->fd, b, KM_BLOCK, place * KM_BLOCK) == 0) {
		long zeros = 0;
		while (zeros < KM_BLOCK && b[zeros] == 0)
			zeros++;
		if (kr_ours(b, KR_AREA))
			is = MTD_OURS;
		else if (zeros == KM_BLOCK)
			is = MTD_PADDING;
		else if (memmem(b, KM_BLOCK, "con-ng was", 10) || memmem(b, KM_BLOCK, "CONNGKEY", 8))
			is = MTD_RECORD;
		else
			is = MTD_OTHER;
	}
	if (b != NULL)
		explicit_bzero(b, KM_BLOCK);
	free(b);
	return is;
}

int mtd_erase(struct mtd *m, int place, bool clear, char *err, size_t errlen)
{
	enum mtd_holds is = mtd_look(m, place);
	if (is == MTD_UNREAD || !m->writable || !(is == MTD_PADDING || (is == MTD_OTHER && clear))) {
		snprintf(err, errlen, "place %d is not erased: %s", place + 1,
			 is == MTD_UNREAD ? "it cannot be read" : !m->writable ? "not opened to be written" :
			 is == MTD_OTHER ? "it holds something else" : "it may hold a key");
		return -1;
	}
	int rc;
	unsigned char *b = malloc(KM_BLOCK);
	if (b == NULL) {
		snprintf(err, errlen, "no memory");
		return -1;
	}
	if (m->regular) {
		memset(b, 0xff, KM_BLOCK);
		rc = pwrite(m->fd, b, KM_BLOCK, place * KM_BLOCK) == KM_BLOCK ? 0 : -1;
	} else {
		struct erase_info_user e = { .start = (unsigned)(place * KM_BLOCK), .length = KM_BLOCK };
		rc = ioctl(m->fd, MEMERASE, &e);
	}
	int e = errno;
	long n = 0;
	if (whole(m->fd, b, KM_BLOCK, place * KM_BLOCK) == 0) /* and the chip reads again */
		while (n < KM_BLOCK && b[n] == 0xff)
			n++;
	free(b);
	if (rc == 0 && n == KM_BLOCK)
		return 0;
	snprintf(err, errlen, "place %d could not be erased: %s", place + 1,
		 rc != 0 ? strerror(e) : "bytes are left");
	return -1;
}
