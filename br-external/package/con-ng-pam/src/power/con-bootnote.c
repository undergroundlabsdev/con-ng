/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-bootnote (an SLC only): what boot-confirm keeps about the system of a bank, over restarts:
 * whether a start of exactly this kernel and system was good once ("proven"), and how many restarts
 * have been made because one was not.
 *
 *   con-bootnote get [BANK]     bank= tries= mixed= good=yes|no lack= seq=   (BANK: default the running one;
 *                               all zero and "no" when there is no note, or one of another image)
 *   con-bootnote try LACK       the running bank: one more restart, for want of LACK (letters)
 *   con-bootnote mixed          ... one of a start with another bank's kernel
 *   con-bootnote good           ... it is proven
 *   con-bootnote void BANK      BANK was written: its tries begin anew (its image, if proven, stays so)
 *
 * A change is made only when it is read back in at least one of two places, else exit 1:
 *
 *   - DIR/boot-note.BANK on the settings, if they are mounted;
 *   - the last 512-byte sector of the bank's own system partition, for the running bank alone. It lies in the
 *     partition's last 4096 bytes, which con-update never writes, the installer leaves free, and
 *     where the one-shot RAM mark is (ram-once: it clears the note, which is then no note).
 *
 * Both hold the same block; the newer one (seq) counts. Before the sector is written, each time anew: the
 * partition table is one this project knows; the partition is one of ours there (never the
 * stock firmware's); the device is the kernel's of that name; and the filesystem in it, by its own superblock,
 * ends before those 4096 bytes. One sector is written, past the page cache, and read back from the card.
 *
 * The block: magic, the image's identity (the first 64 bytes of the bank's kernel: U-Boot's header, with
 * its time and checksums; and the 96 of the system's superblock, with its time and tables), the
 * counters, CRC-32. A block cut off by a power cut does not have its CRC: no note.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define SECTOR 512
#define TAIL 4096 /* of a system partition: no image reaches into it */
#define ID_LEN 160
#define LACK_LEN 16

static const char magic[16] = {'C', 'O', 'N', '-', 'N', 'G', ' ', 'B', 'O', 'O', 'T', 'N', 'O', 'T', 'E', '1'};

struct note {
	unsigned char id[ID_LEN];
	uint32_t seq, tries, mixed, good;
	char lack[LACK_LEN];
};

static const char *env(const char *name, const char *def)
{
	const char *v = getenv(name);
	return v != NULL && v[0] != '\0' ? v : def;
}
/* A test's: plain files in place of the card. */
static bool testing(void) { return getenv("CON_NG_SYSFS") != NULL; }

static void put32(unsigned char *p, uint32_t v)
{
	for (int i = 0; i < 4; i++)
		p[i] = (unsigned char)(v >> (8 * i));
}
static uint32_t get32(const unsigned char *p)
{
	return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint32_t crc32(const unsigned char *p, size_t n)
{
	uint32_t c = 0xffffffffu;
	while (n-- > 0) {
		c ^= *p++;
		for (int i = 0; i < 8; i++)
			c = c >> 1 ^ (0xedb88320u & (0u - (c & 1)));
	}
	return ~c;
}

static void pack(const struct note *n, unsigned char b[SECTOR])
{
	memset(b, 0, SECTOR);
	memcpy(b, magic, sizeof magic);
	memcpy(b + 16, n->id, ID_LEN);
	put32(b + 176, n->seq);
	put32(b + 180, n->tries);
	put32(b + 184, n->mixed);
	put32(b + 188, n->good);
	memcpy(b + 192, n->lack, LACK_LEN);
	put32(b + SECTOR - 4, crc32(b, SECTOR - 4));
}
static bool unpack(const unsigned char b[SECTOR], const unsigned char id[ID_LEN], struct note *n)
{
	if (memcmp(b, magic, sizeof magic) != 0 || get32(b + SECTOR - 4) != crc32(b, SECTOR - 4) ||
	    memcmp(b + 16, id, ID_LEN) != 0)
		return false;
	memcpy(n->id, id, ID_LEN);
	n->seq = get32(b + 176);
	n->tries = get32(b + 180);
	n->mixed = get32(b + 184);
	n->good = get32(b + 188);
	memcpy(n->lack, b + 192, LACK_LEN);
	n->lack[LACK_LEN - 1] = '\0';
	return true;
}

static bool read_at(int fd, void *buf, size_t len, off_t at)
{
	unsigned char *p = buf;
	while (len > 0) {
		ssize_t n = pread(fd, p, len, at);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return false;
		p += n, len -= (size_t)n, at += n;
	}
	return true;
}

/* ---- the card ---- */

static long part_attr(int n, const char *name)
{
	char path[400], b[32] = "";
	snprintf(path, sizeof path, "%s/class/block/sda%d/%s", env("CON_NG_SYSFS", "/sys"), n, name);
	FILE *f = fopen(path, "r");
	if (f == NULL)
		return -1;
	char *got = fgets(b, sizeof b, f), *end;
	fclose(f);
	if (got == NULL)
		return -1;
	long v = strtol(b, &end, 10);
	return end == b ? -1 : v;
}

enum layout { OTHER, OLD, NEW };
static enum layout card_layout(void)
{
	static const int parts[5] = {1, 2, 3, 5, 6};
	static const struct {
		enum layout l;
		long at[5], size[5];
	} known[3] = { /* as usr/lib/con-ng/card-layout, which the test compares */
		{OLD, {32, 143360, 327680, 342048, 485408}, {143328, 184320, 14336, 143328, 16352}},
		{NEW, {32, 131072, 294912, 327712, 458784}, {131040, 163840, 32768, 131040, 32768}},
		{NEW, {32, 131072, 792576, 825376, 956448}, {131040, 661504, 32768, 131040, 32768}},
	};
	for (int k = 0; k < 3; k++) {
		int same = 0;
		for (int i = 0; i < 5; i++)
			same += part_attr(parts[i], "start") == known[k].at[i] &&
				part_attr(parts[i], "size") == known[k].size[i];
		if (same == 5)
			return known[k].l;
	}
	return OTHER;
}

static int running_bank(void)
{
	char b[4096];
	FILE *f = fopen(env("CON_NG_CMDLINE", "/proc/cmdline"), "r");
	if (f == NULL)
		return 0;
	size_t n = fread(b, 1, sizeof b - 1, f);
	fclose(f);
	b[n] = '\0';
	for (char *w = strtok(b, " \n"); w != NULL; w = strtok(NULL, " \n"))
		if (strcmp(w, "x15.bank=1") == 0)
			return 1;
	return 2;
}

static int kernel_part(int bank) { return bank == 1 ? 3 : 6; }
static int system_part(int bank) { return bank == 1 ? 1 : 5; }

/* sdaN opened, and that it is the kernel's sdaN. */
static int open_part(int n, int flags)
{
	char path[400], want[32] = "", have[32];
	struct stat st;
	snprintf(path, sizeof path, "%s/sda%d", env("CON_NG_DEVDIR", "/dev"), n);
	int fd = open(path, flags | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0 && testing() && (flags & O_DIRECT) != 0)
		fd = open(path, (flags & ~O_DIRECT) | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (testing())
		return fd;
	snprintf(path, sizeof path, "/sys/class/block/sda%d/dev", n);
	FILE *f = fopen(path, "r");
	if (f != NULL) {
		if (fgets(want, sizeof want, f) != NULL)
			want[strcspn(want, "\n")] = '\0';
		fclose(f);
	}
	if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
		snprintf(have, sizeof have, "%u:%u", major(st.st_rdev), minor(st.st_rdev));
		if (strcmp(have, want) == 0)
			return fd;
	}
	close(fd);
	return -1;
}

static bool identity(int bank, unsigned char id[ID_LEN])
{
	int k = open_part(kernel_part(bank), O_RDONLY), s = open_part(system_part(bank), O_RDONLY);
	bool ok = k >= 0 && s >= 0 && read_at(k, id, 64, 0) && read_at(s, id + 64, 96, 0);
	if (k >= 0)
		close(k);
	if (s >= 0)
		close(s);
	return ok;
}

/* The bytes of the filesystem at the start of fd; 0: none of the kinds a system image is; -1: not told. */
static long long fs_bytes(int fd)
{
	unsigned char b[96], e[60];
	if (!read_at(fd, b, sizeof b, 0) || !read_at(fd, e, sizeof e, 1024))
		return -1;
	if (memcmp(b, "hsqs", 4) == 0) {
		uint64_t n = get32(b + 40) | (uint64_t)get32(b + 44) << 32;
		return n < 96 || n > 1ull << 40 ? -1 : (long long)n;
	}
	if (e[56] == 0x53 && e[57] == 0xef) {
		uint32_t lg = get32(e + 24);
		return lg > 6 ? -1 : (long long)get32(e + 4) * (1024ll << lg);
	}
	return 0;
}

static bool sector_ok(int fd, int bank, enum layout l, off_t *at)
{
	long size = part_attr(system_part(bank), "size");
	if (l == OTHER || (l == OLD && bank == 1) || size < 1024)
		return false;
	uint64_t bytes = 0;
	if (testing()) {
		struct stat st;
		if (fstat(fd, &st) != 0)
			return false;
		bytes = (uint64_t)st.st_size;
	} else if (ioctl(fd, BLKGETSIZE64, &bytes) != 0) {
		return false;
	}
	*at = (off_t)size * SECTOR - SECTOR;
	return bytes == (uint64_t)size * SECTOR;
}

static bool sector_get(int bank, unsigned char out[SECTOR])
{
	off_t at;
	void *b = NULL;
	bool ok = false;
	int fd = open_part(system_part(bank), O_RDONLY | O_DIRECT);
	if (fd >= 0 && sector_ok(fd, bank, card_layout(), &at) && posix_memalign(&b, 4096, SECTOR) == 0 &&
	    pread(fd, b, SECTOR, at) == SECTOR) {
		memcpy(out, b, SECTOR);
		ok = true;
	}
	free(b);
	if (fd >= 0)
		close(fd);
	return ok;
}

static bool sector_put(int bank, const unsigned char in[SECTOR])
{
	enum layout l = card_layout();
	off_t at;
	void *b = NULL;
	unsigned char back[SECTOR];
	int ro = 0, unit = 0, fd;
	if (bank != running_bank())
		return false;
	int rd = open_part(system_part(bank), O_RDONLY);
	if (rd < 0)
		return false;
	long long fs = fs_bytes(rd);
	bool may = sector_ok(rd, bank, l, &at) && fs >= 0 && fs <= (long long)at + SECTOR - TAIL &&
		   (fs > 0 || l == NEW) && posix_memalign(&b, 4096, SECTOR) == 0;
	/* (what is no filesystem of an image's kind may be anything on the old layout) */
	if (may && !testing())
		may = ioctl(rd, BLKSSZGET, &unit) == 0 && unit == SECTOR && ioctl(rd, BLKROGET, &ro) == 0;
	if (!may) {
		close(rd);
		free(b);
		return false;
	}
	memcpy(b, in, SECTOR);
	/* bank 1 is read-only in the kernel (/init): lifted for this one write */
	int off = 0, on = 1;
	if (ro)
		ioctl(rd, BLKROSET, &off);
	fd = open_part(system_part(bank), O_WRONLY | O_DIRECT | O_SYNC);
	bool ok = fd >= 0 && pwrite(fd, b, SECTOR, at) == SECTOR && fsync(fd) == 0;
	if (fd >= 0)
		close(fd);
	if (ro)
		ioctl(rd, BLKROSET, &on);
	close(rd);
	free(b);
	return ok && sector_get(bank, back) && memcmp(back, in, SECTOR) == 0;
}

/* ---- the settings ---- */

static const char *dir(void) { return env("CON_NG_NOTE_DIR", "/var/lib/con-ng"); }

/* The settings are mounted there (else the folder is in memory, or read-only). */
static bool mounted(void)
{
	char up[400];
	struct stat a, b;
	if (getenv("CON_NG_NOTE_MOUNTED") != NULL)
		return strcmp(getenv("CON_NG_NOTE_MOUNTED"), "yes") == 0;
	snprintf(up, sizeof up, "%s/..", dir());
	return stat(dir(), &a) == 0 && stat(up, &b) == 0 && a.st_dev != b.st_dev;
}

static bool file_get(int bank, unsigned char out[SECTOR])
{
	char path[400];
	struct stat st;
	snprintf(path, sizeof path, "%s/boot-note.%d", dir(), bank);
	int fd = mounted() ? open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK) : -1;
	if (fd < 0)
		return false;
	bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && read_at(fd, out, SECTOR, 0);
	close(fd);
	return ok;
}

static bool file_put(int bank, const unsigned char in[SECTOR])
{
	char path[400], new[420];
	unsigned char back[SECTOR];
	if (!mounted())
		return false;
	snprintf(path, sizeof path, "%s/boot-note.%d", dir(), bank);
	snprintf(new, sizeof new, "%s.new", path);
	unlink(new);
	int fd = open(new, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0)
		return false;
	bool ok = write(fd, in, SECTOR) == SECTOR && fsync(fd) == 0;
	ok = close(fd) == 0 && ok && rename(new, path) == 0;
	int d = open(dir(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ok = ok && d >= 0 && fsync(d) == 0;
	if (d >= 0)
		close(d);
	if (!ok)
		unlink(new);
	return ok && file_get(bank, back) && memcmp(back, in, SECTOR) == 0;
}

/* The note of bank's present image: the newer of the two. All zero when there is none. */
static bool get(int bank, struct note *n)
{
	unsigned char id[ID_LEN], b[SECTOR];
	struct note s;
	memset(n, 0, sizeof *n);
	if (!identity(bank, id))
		return false;
	memcpy(n->id, id, ID_LEN);
	if (file_get(bank, b) && unpack(b, id, &s))
		*n = s;
	if (sector_get(bank, b) && unpack(b, id, &s) && s.seq >= n->seq)
		*n = s;
	return true;
}

static int put(int bank, struct note *n, bool sector)
{
	unsigned char b[SECTOR];
	n->seq++;
	pack(n, b);
	bool f = file_put(bank, b), s = sector && sector_put(bank, b);
	if (f || s)
		return 0;
	fputs("con-bootnote: neither the settings nor the bank's own partition took the note\n", stderr);
	return 1;
}

static int usage(void)
{
	fputs("usage: con-bootnote get [BANK] | try LACK | mixed | good | void BANK\n", stderr);
	return 2;
}

int main(int argc, char **argv)
{
	const char *c = argc > 1 ? argv[1] : "";
	bool is_get = strcmp(c, "get") == 0, is_void = strcmp(c, "void") == 0, is_try = strcmp(c, "try") == 0;
	int bank = running_bank();
	struct note n;
	if ((is_get && argc == 3) || (is_void && argc == 3)) {
		if (strcmp(argv[2], "1") != 0 && strcmp(argv[2], "2") != 0)
			return usage();
		bank = argv[2][0] - '0';
	} else if (!(is_get && argc == 2) && !(is_try && argc == 3) &&
		   !(argc == 2 && (strcmp(c, "mixed") == 0 || strcmp(c, "good") == 0))) {
		return usage();
	}
	if (is_try && (strlen(argv[2]) >= LACK_LEN ||
		       strspn(argv[2], "abcdefghijklmnopqrstuvwxyz") != strlen(argv[2])))
		return usage();
	if (bank == 0 || !get(bank, &n)) {
		fputs("con-bootnote: the bank's kernel and system cannot be read\n", stderr);
		return 1;
	}
	if (is_get) {
		printf("bank=%d\ntries=%u\nmixed=%u\ngood=%s\nlack=%s\nseq=%u\n", bank, (unsigned)n.tries,
		       (unsigned)n.mixed, n.good ? "yes" : "no", n.lack, (unsigned)n.seq);
		return 0;
	}
	if (is_void) {
		if (n.good || (n.tries == 0 && n.mixed == 0))
			return 0;
		n.tries = n.mixed = 0;
		memset(n.lack, 0, sizeof n.lack);
		return put(bank, &n, bank == running_bank());
	}
	if (is_try) {
		n.tries++;
		memset(n.lack, 0, sizeof n.lack);
		strcpy(n.lack, argv[2]);
	} else if (strcmp(c, "mixed") == 0) {
		n.mixed++;
	} else {
		if (n.good && n.mixed == 0)
			return 0;
		n.good = 1;
		n.tries = n.mixed = 0;
		memset(n.lack, 0, sizeof n.lack);
	}
	return put(bank, &n, true);
}
