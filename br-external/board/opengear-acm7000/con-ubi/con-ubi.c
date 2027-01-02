// SPDX-License-Identifier: GPL-2.0-only
/*
 * con-ubi: con-ng's volumes on the ACM7000's flash (UBI), and the choice of the system at a start.
 *
 * The boot loader starts the volume called "image_1", whatever its number. con-ng's two copies are volumes 3
 * and 5; Opengear's own system stays in volume 2 (factory_1 while con-ng is installed). "Choosing" a system is a
 * rename of the volumes in one step, nothing is copied.
 *
 * Volumes 0, 1, 2 and 4 are Opengear's: nothing here ever writes to, makes or removes them. Their
 * names (2's) are all that changes.
 *
 * As /init of the small file system beside the kernel (process 1) it counts the start, falls back to
 * the other copy after TRIES starts that nobody confirmed, mounts the system out of its volume
 * and goes on with that system's own /init. As a program it is what con-update, boot-confirm, con-reset and
 * the installer use. Design: docs/superpowers/specs/2026-12-31-acm7004-flash-install-design.md.
 *
 *   con-ubi list                      ID NAME LEBS MAPPED UPDATING of each volume
 *   con-ubi free                      LEBs that are free, and a LEB's size
 *   con-ubi bad MTD                   how many blocks UBI may not use, and how many of the last N are among them, and N:
 *                                     the chip's last 8 are the bad block tables', whatever is in them
 *   con-ubi trial                     writes, compares and erases a block's worth in the last LEB of volume 3, which is empty
 *   con-ubi trial-left                was that cut short? (nothing but that LEB is in volume 3)
 *   con-ubi attach MTD | detach       (the installer; a system started from the flash has it attached)
 *   con-ubi mkvol ID NAME LEBS        5 and up only
 *   con-ubi rmvol ID                  5 and up only
 *   con-ubi clear ID                  empties a volume of con-ng's
 *   con-ubi write ID SIZE < FILE      an image into volume 3 or 5, never the one called image_1
 *   con-ubi read ID OFFSET LENGTH     to standard output
 *   con-ubi used ID                   the LEBs that hold something, each after its number: to compare
 *   con-ubi head ID                   what the image there says of itself
 *   con-ubi leb-put ID LEB < FILE     replaces one LEB in one step (the old one stays until the new one is whole)
 *   con-ubi leb-get ID LEB
 *   con-ubi use ID                    the next start runs volume ID (2, 3 or 5): the rename
 *   con-ubi take | give               volume 3, empty and called image_2, becomes con-ng's (con-ng_a); and back
 *   con-ubi record                    the record of starts, as NAME VALUE lines
 *   con-ubi set NAME VALUE ...        changes it
 *   con-ubi active                    the number of the volume called image_1
 *   con-ubi way                       where the start after TRIES bad ones would go; fails if nowhere
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/loop.h>
#include <linux/watchdog.h>
#include <mtd/mtd-user.h>
#include <mtd/ubi-user.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define TRIES	3		/* starts that nobody confirmed, before another system is chosen */
#define COPY_A	3
#define COPY_B	5
#define FACTORY	2
#define SYSOFF	4096		/* the SquashFS in an image */
#define WATCHDOG 240		/* s, until S98watchdog takes it over (the chip takes at most 258) */
#define CHIPBLOCKS 2048		/* the NAND chip's; the last CHIPLAST are its bad block tables' */
#define CHIPLAST 8
#define BOOTVOL	"con-ng_boot"

static int early;		/* process 1 of a start */

static void say(const char *f, ...)
{
	char b[400];
	va_list a;
	int fd;

	va_start(a, f);
	vsnprintf(b, sizeof(b), f, a);
	va_end(a);
	if (!early) {
		fprintf(stderr, "con-ubi: %s\n", b);
		return;
	}
	fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		dprintf(fd, "<5>con-ng start: %s\n", b);
		close(fd);
	}
}
#define FAIL(...) do { say(__VA_ARGS__); return -1; } while (0)

/* ---- the volumes ---- */
struct vol {
	int id, there, lebs, upd;
	char name[UBI_MAX_VOLUME_NAME + 1];
};
#define MAXVOL	16

static int text(const char *path, char *b, size_t n)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t r;

	if (fd < 0)
		return -1;
	r = read(fd, b, n - 1);
	close(fd);
	if (r < 0)
		return -1;
	b[r] = 0;
	b[strcspn(b, "\n")] = 0;
	return 0;
}
static int number(const char *path)
{
	char b[32];

	return text(path, b, sizeof(b)) ? -1 : atoi(b);
}
static int look(struct vol *v)
{
	char p[80];
	int i, n = 0;

	for (i = 0; i < MAXVOL; i++) {
		memset(&v[i], 0, sizeof(v[i]));
		v[i].id = i;
		snprintf(p, sizeof(p), "/sys/class/ubi/ubi0_%d/name", i);
		if (text(p, v[i].name, sizeof(v[i].name)))
			continue;
		snprintf(p, sizeof(p), "/sys/class/ubi/ubi0_%d/reserved_ebs", i);
		v[i].lebs = number(p);
		snprintf(p, sizeof(p), "/sys/class/ubi/ubi0_%d/upd_marker", i);
		v[i].upd = number(p) != 0;
		v[i].there = 1;
		n++;
	}
	return n;
}
static int named(const struct vol *v, const char *name)
{
	int i;

	for (i = 0; i < MAXVOL; i++)
		if (v[i].there && !strcmp(v[i].name, name))
			return i;
	return -1;
}
static int lebsize(void)
{
	return number("/sys/class/ubi/ubi0/eraseblock_size");
}
static int mine(int id)
{
	return id == COPY_A || (id >= COPY_B && id < MAXVOL);
}
static int openvol(int id, int flags)
{
	char p[40];

	if (flags != O_RDONLY && !mine(id)) {
		say("volume %d is Opengear's: never written", id);
		return -1;
	}
	snprintf(p, sizeof(p), "/dev/ubi0_%d", id);
	return open(p, flags | O_CLOEXEC);
}
static ssize_t pread_all(int fd, void *b, size_t n, off_t at)
{
	size_t got = 0;

	while (got < n) {
		ssize_t r = pread(fd, (char *)b + got, n - got, at + got);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return r < 0 ? -1 : (ssize_t)got;
		got += r;
	}
	return got;
}
static ssize_t read_all(int fd, void *b, size_t n)
{
	size_t got = 0;

	while (got < n) {
		ssize_t r = read(fd, (char *)b + got, n - got);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return r < 0 ? -1 : (ssize_t)got;
		got += r;
	}
	return got;
}
static int write_all(int fd, const void *b, size_t n)
{
	while (n) {
		ssize_t r = write(fd, b, n);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return -1;
		b = (const char *)b + r;
		n -= r;
	}
	return 0;
}

/* ---- an image ---- */
struct head {
	uint32_t sys_off, sys_len, total;
	char version[100];
};
/* The first 4 KB of an image for the flash (make-image.py flash): 0 if it is one. */
static int image_head(const uint8_t *b, struct head *h)
{
	static const char mark[] = "con-ng ACM7000 flash image 1\n";
	char t[257];

	if (memcmp(b, "\x45\x3d\xcd\x28", 4) || memcmp(b + 512, mark, sizeof(mark) - 1))
		return -1;
	memcpy(t, b + 512 + sizeof(mark) - 1, 256);
	t[256] = 0;
	memset(h, 0, sizeof(*h));
	if (sscanf(t, "version %99[^\n]\nsystem %u %u\nsize %u\n", h->version, &h->sys_off, &h->sys_len, &h->total) != 4)
		return -1;
	return h->sys_off == SYSOFF && h->sys_len && h->total > h->sys_len ? 0 : -1;
}
static int vol_head(int id, struct head *h)
{
	uint8_t b[SYSOFF + 4];
	int fd = openvol(id, O_RDONLY), ok;

	if (fd < 0)
		return -1;
	ok = pread_all(fd, b, sizeof(b), 0) == sizeof(b) && !image_head(b, h) && !memcmp(b + SYSOFF, "hsqs", 4);
	close(fd);
	return ok ? 0 : -1;
}
/* A copy of con-ng that the boot loader would take, and that says what it is. */
static int startable(const struct vol *v, int id)
{
	struct head h;

	return v[id].there && !v[id].upd && !vol_head(id, &h);
}

/* ---- the record of starts: LEB 0 of con-ng_boot, always replaced as a whole ---- */
struct rec {
	int tries[2], good[2];	/* of copy A and B: starts since the last good one; ever a good one */
	int fell;		/* the volume a start fell back from by itself; 0: none */
	char mac[18];		/* port 1's address, as the installer saw it; "-": not known */
};
static int ix(int id)
{
	return id == COPY_B;
}
static uint32_t crc(const char *b, size_t n)
{
	uint32_t c = ~0u;
	int k;

	while (n--)
		for (c ^= (uint8_t)*b++, k = 0; k < 8; k++)
			c = c >> 1 ^ (c & 1 ? 0xedb88320 : 0);
	return ~c;
}
static int rec_text(const struct rec *r, char *b, size_t n)
{
	return snprintf(b, n, "con-ng-starts 1\ntries3 %d\ngood3 %d\ntries5 %d\ngood5 %d\nfell %d\nmac %s\n",
			r->tries[0], r->good[0], r->tries[1], r->good[1], r->fell, r->mac[0] ? r->mac : "-");
}
static int rec_get(const struct vol *v, struct rec *r)
{
	char b[512], *e;
	unsigned int c;
	int id = named(v, BOOTVOL), fd, ok = 0;

	memset(r, 0, sizeof(*r));
	fd = id < 0 ? -1 : openvol(id, O_RDONLY);
	if (fd < 0)
		return -1;
	if (pread_all(fd, b, sizeof(b) - 1, 0) == sizeof(b) - 1) {
		b[sizeof(b) - 1] = 0;
		e = strstr(b, "crc ");
		ok = e && sscanf(e, "crc %x", &c) == 1 && crc(b, e - b) == c &&
			sscanf(b, "con-ng-starts 1\ntries3 %d\ngood3 %d\ntries5 %d\ngood5 %d\nfell %d\nmac %17s\n",
			       &r->tries[0], &r->good[0], &r->tries[1], &r->good[1], &r->fell, r->mac) == 6;
	}
	close(fd);
	if (!ok)
		memset(r, 0, sizeof(*r));
	return ok ? 0 : -1;
}
static int leb_put(int id, int leb, const void *b, size_t n)
{
	struct ubi_leb_change_req q = { .lnum = leb, .bytes = n, .dtype = 3 };
	int fd = openvol(id, O_RDWR), bad;

	if (fd < 0)
		return -1;
	bad = ioctl(fd, UBI_IOCEBCH, &q) || write_all(fd, b, n);
	if (close(fd))
		bad = 1;
	return bad ? -1 : 0;
}
static int rec_put(const struct vol *v, const struct rec *r)
{
	char b[512] = "";
	int id = named(v, BOOTVOL), n;
	struct rec back;

	if (id < 0)
		return -1;
	n = rec_text(r, b, sizeof(b));
	snprintf(b + n, sizeof(b) - n, "crc %08x\n", crc(b, n));
	if (leb_put(id, 0, b, sizeof(b)))
		return -1;
	if (rec_get(v, &back))
		return -1;
	{
		char was[512] = "", is[512] = "";

		rec_text(r, was, sizeof(was));
		rec_text(&back, is, sizeof(is));
		return strcmp(was, is) ? -1 : 0;
	}
}

/* ---- the choice ---- */
static const char *parked(int id)
{
	return id == FACTORY ? "factory_1" : id == COPY_A ? "con-ng_a" : "con-ng_b";
}
/* use_vol ID: ID is called image_1 from now on, and the one that was goes by its own name. One step. */
static int use_vol(struct vol *v, int id)
{
	struct ubi_rnvol_req q = { 0 };
	int was = named(v, "image_1"), fd, bad;

	if (id != FACTORY && id != COPY_A && id != COPY_B)
		FAIL("volume %d is no system", id);
	if (!v[id].there)
		FAIL("there is no volume %d", id);
	if (was == id)
		return 0;
	if (was != FACTORY && was != COPY_A && was != COPY_B)
		FAIL("the volume called image_1 (%d) is not one this program knows", was);
	q.count = 2;
	q.ents[0].vol_id = id;
	strcpy(q.ents[0].name, "image_1");
	q.ents[0].name_len = 7;
	q.ents[1].vol_id = was;
	strcpy(q.ents[1].name, parked(was));
	q.ents[1].name_len = strlen(q.ents[1].name);
	fd = open("/dev/ubi0", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		FAIL("/dev/ubi0: %s", strerror(errno));
	bad = ioctl(fd, UBI_IOCRNVOL, &q);
	if (bad)
		say("the rename failed: %s", strerror(errno));
	close(fd);
	look(v);
	if (bad || named(v, "image_1") != id)
		return -1;
	return 0;
}
/* fallback: where to go when volume ACT has had its tries; 0: nowhere. */
static int fallback(const struct vol *v, const struct rec *r, int act)
{
	int other = act == COPY_A ? COPY_B : COPY_A;

	if (startable(v, other) && (r->tries[ix(other)] < TRIES || r->good[ix(other)]))
		return other;
	/* Never a good start of con-ng on this unit: Opengear's system, which was there before. */
	if (!r->good[0] && !r->good[1] && v[FACTORY].there && !v[FACTORY].upd && !strcmp(v[FACTORY].name, "factory_1"))
		return FACTORY;
	return 0;
}

/* ---- process 1 ---- */
static void restart_unit(int wait)
{
	sync();
	sleep(wait);
	reboot(RB_AUTOBOOT);
	for (;;)
		pause();
}
static int block_of(int id)
{
	struct ubi_blkcreate_req q = { 0 };
	char p[40];
	int fd = openvol(id, O_RDONLY), n;

	if (fd < 0)
		return -1;
	if (ioctl(fd, UBI_IOCVOLCRBLK, &q) && errno != EEXIST)
		say("no block device of volume %d: %s", id, strerror(errno));
	close(fd);
	snprintf(p, sizeof(p), "/dev/ubiblock0_%d", id);
	for (n = 0; n < 50; n++, usleep(100000)) {
		fd = open(p, O_RDONLY | O_CLOEXEC);
		if (fd >= 0)
			return fd;
	}
	return -1;
}
/* system_of ID: its SquashFS mounted on /new, and looked at: 0 if it can run. */
static int system_of(int id)
{
	struct loop_config c = { 0 };
	struct head h;
	int fd, lo, st, bad;
	pid_t p;

	if (vol_head(id, &h))
		FAIL("volume %d holds no con-ng image", id);
	fd = block_of(id);
	lo = open("/dev/loop7", O_RDONLY | O_CLOEXEC);
	if (fd < 0 || lo < 0)
		FAIL("no block device (%d) or loop device (%d)", fd, lo);
	c.fd = fd;
	c.info.lo_offset = h.sys_off;
	c.info.lo_sizelimit = (h.sys_len + 4095) & ~4095;
	c.info.lo_flags = LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR;
	bad = ioctl(lo, LOOP_CONFIGURE, &c) || mount("/dev/loop7", "/new", "squashfs", MS_RDONLY, NULL);
	if (bad)
		say("volume %d's system does not mount: %s", id, strerror(errno));
	close(fd);
	close(lo);
	if (bad)
		return -1;
	if (!access("/new/etc/con-ng-root", R_OK) && !access("/new/init", X_OK) && !access("/new/sbin/init", X_OK)) {
		p = fork();
		if (!p) {
			if (!chroot("/new") && !chdir("/"))
				execl("/bin/busybox", "busybox", "true", NULL);
			_exit(99);
		}
		if (p > 0 && waitpid(p, &st, 0) == p && WIFEXITED(st) && !WEXITSTATUS(st)) {
			say("volume %d: con-ng %s", id, h.version);
			return 0;
		}
	}
	say("volume %d's system cannot run", id);
	umount2("/new", MNT_DETACH);
	return -1;
}
static void arm_watchdog(void)
{
	int fd = open("/dev/watchdog", O_WRONLY | O_CLOEXEC), t = WATCHDOG;

	if (fd < 0)
		return;		/* (it goes on without; the board's own chip is the kernel's to feed) */
	if (ioctl(fd, WDIOC_SETTIMEOUT, &t))
		say("the watchdog's time could not be set: %s", strerror(errno));
	ioctl(fd, WDIOC_KEEPALIVE, 0);
	close(fd);		/* (NOWAYOUT: it goes on, and restarts the unit unless S98watchdog feeds it) */
}
static void go_to(struct vol *v, struct rec *r, int act, int to)
{
	r->fell = act;
	if (to != FACTORY)
		r->tries[ix(to)] = 0;
	r->tries[ix(act)] = TRIES;
	if (rec_put(v, r))
		say("the record of starts could not be written");
	say("volume %d is given up: the unit restarts with volume %d", act, to);
	if (!use_vol(v, to))
		restart_unit(1);
}
static int start(void)
{
	static char runs[] = "CON_NG_VOLUME=?", mac[40];
	static char *env[] = { "PATH=/sbin:/bin:/usr/sbin:/usr/bin", "HOME=/", "TERM=vt100", "CON_NG_START=flash", runs, mac, NULL };
	struct vol v[MAXVOL];
	struct rec r;
	int i, act, to, norec;

	early = 1;
	umask(022);
	mkdir("/dev", 0755), mkdir("/proc", 0755), mkdir("/sys", 0755), mkdir("/new", 0755);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	i = open("/dev/console", O_RDWR);
	if (i >= 0) {
		dup2(i, 0), dup2(i, 1), dup2(i, 2);
		if (i > 2)
			close(i);
	}
	arm_watchdog();
	for (i = 0; i < 100 && (!look(v) || access("/dev/ubi0", F_OK)); i++)
		usleep(100000);
	act = named(v, "image_1");
	if (act != COPY_A && act != COPY_B) {
		say("no volume of con-ng's is called image_1 (%d)", act);
		restart_unit(20);
	}
	norec = rec_get(v, &r);
	if (norec)
		say("no record of starts could be read: a new one begins");
	/* (one that cannot be written counts nothing: the start goes on, and nothing falls back) */
	if (r.tries[ix(act)] >= TRIES) {
		to = fallback(v, &r, act);
		say("%d starts of volume %d in a row were not confirmed", r.tries[ix(act)], act);
		if (to)
			go_to(v, &r, act, to);
		else
			say("there is no other system to go to");
		r.tries[ix(act)] = 0;
	}
	r.tries[ix(act)]++;
	if (rec_put(v, &r))
		say("the start could not be counted");
	else
		say("volume %d, start %d of %d", act, r.tries[ix(act)], TRIES);
	if (system_of(act)) {
		to = fallback(v, &r, act);
		if (to)
			go_to(v, &r, act, to);
		restart_unit(20);
	}
	if (mount("/dev", "/new/dev", NULL, MS_MOVE, NULL) || mount("/proc", "/new/proc", NULL, MS_MOVE, NULL) ||
	    mount("/sys", "/new/sys", NULL, MS_MOVE, NULL)) {
		say("the mounts could not be moved: %s", strerror(errno));
		restart_unit(20);
	}
	runs[sizeof(runs) - 2] = '0' + act;
	snprintf(mac, sizeof(mac), "CON_NG_MAC=%s", r.mac);
	unlink("/init");
	if (chdir("/new") || mount(".", "/", NULL, MS_MOVE, NULL) || chroot(".") || chdir("/"))
		restart_unit(20);
	execle("/init", "init", NULL, env);
	restart_unit(20);
	return 1;
}

/* ---- the commands ---- */
static int mapped(const struct vol *v);
static int cmd_list(void)
{
	struct vol v[MAXVOL];
	int i;

	if (!look(v))
		FAIL("no volumes: is the flash attached?");
	for (i = 0; i < MAXVOL; i++) {
		if (v[i].there)
			printf("%d %s %d %d %d\n", i, v[i].name, v[i].lebs, mapped(&v[i]), v[i].upd);
	}
	return 0;
}
static int ubictl(int cmd, void *arg)
{
	int fd = open("/dev/ubi_ctrl", O_RDONLY | O_CLOEXEC), r;

	if (fd < 0)
		FAIL("/dev/ubi_ctrl: %s", strerror(errno));
	r = ioctl(fd, cmd, arg);
	if (r)
		say("the kernel refuses: %s", strerror(errno));
	close(fd);
	return r;
}
static int dev_ioctl(int cmd, void *arg)
{
	int fd = open("/dev/ubi0", O_RDONLY | O_CLOEXEC), r;

	if (fd < 0)
		FAIL("/dev/ubi0: %s", strerror(errno));
	r = ioctl(fd, cmd, arg);
	if (r)
		say("the kernel refuses: %s", strerror(errno));
	close(fd);
	return r;
}
static int cmd_mkvol(int id, const char *name, int lebs)
{
	struct ubi_mkvol_req q = { 0 };

	if (id < COPY_B || id >= MAXVOL || lebs < 1 || strlen(name) > 100)
		FAIL("volume %d is not one to make", id);
	q.vol_id = id;
	q.alignment = 1;
	q.bytes = (int64_t)lebs * lebsize();
	q.vol_type = UBI_DYNAMIC_VOLUME;
	q.name_len = strlen(name);
	strcpy(q.name, name);
	return dev_ioctl(UBI_IOCMKVOL, &q);
}
static int cmd_clear(int id)
{
	struct vol v[MAXVOL];
	int64_t none = 0;
	int fd, bad;

	look(v);
	if (named(v, "image_1") == id)
		FAIL("volume %d is the system that starts", id);
	fd = openvol(id, O_RDWR);
	if (fd < 0)
		return -1;
	bad = ioctl(fd, UBI_IOCVOLUP, &none);
	if (bad)
		say("volume %d: %s", id, strerror(errno));
	close(fd);
	return bad;
}
static int cmd_write(int id, long long size)
{
	struct vol v[MAXVOL];
	struct head h;
	uint8_t *b = malloc(65536);
	int64_t bytes = size, left = size;
	struct rec r;
	int fd, first = 1;
	ssize_t n;

	look(v);
	if (id != COPY_A && id != COPY_B)
		FAIL("volume %d holds no system of con-ng's", id);
	if (!b || !v[id].there || named(v, "image_1") == id)
		FAIL("volume %d is not there, or is the system that starts", id);
	if (size < 65536 || size > (long long)v[id].lebs * lebsize())
		FAIL("the image is %lld bytes: volume %d has room for %lld", size, id, (long long)v[id].lebs * lebsize());
	n = read_all(0, b, 65536);
	if (n != 65536 || image_head(b, &h) || h.total != size || memcmp(b + SYSOFF, "hsqs", 4))
		FAIL("this is no con-ng image for this unit's flash, or it is not whole");
	/* What is known of the old image there does not count for the new one. */
	if (named(v, BOOTVOL) >= 0) {
		rec_get(v, &r);
		r.tries[ix(id)] = r.good[ix(id)] = 0;
		if (rec_put(v, &r))
			FAIL("the record of starts could not be written");
	}
	fd = openvol(id, O_RDWR);
	if (fd < 0 || ioctl(fd, UBI_IOCVOLUP, &bytes))
		FAIL("volume %d cannot be written: %s", id, strerror(errno));
	/* (until the last byte is there the volume is marked: neither the boot loader nor we take it) */
	while (left) {
		if (!first)
			n = read_all(0, b, left < 65536 ? left : 65536);
		first = 0;
		if (n <= 0)
			FAIL("the image ended %lld bytes early: volume %d cannot be started", (long long)left, id);
		if (n > left)
			n = left;
		if (write_all(fd, b, n))
			FAIL("the write to volume %d failed: %s", id, strerror(errno));
		left -= n;
	}
	if (close(fd))
		FAIL("the write to volume %d failed: %s", id, strerror(errno));
	look(v);
	if (v[id].upd)
		FAIL("volume %d is still marked as being written", id);
	return 0;
}
static int cmd_read(int id, long long at, long long n)
{
	char *b = malloc(65536);
	int fd = openvol(id, O_RDONLY);

	if (fd < 0 || !b)
		FAIL("volume %d: %s", id, strerror(errno));
	while (n) {
		ssize_t k = n < 65536 ? n : 65536;

		if (pread_all(fd, b, k, at) != k)
			FAIL("volume %d cannot be read at %lld: %s", id, at, strerror(errno));
		if (write_all(1, b, k))
			return -1;
		at += k;
		n -= k;
	}
	close(fd);
	free(b);
	return 0;
}
static int cmd_used(int id)
{
	int fd = openvol(id, O_RDONLY), size = lebsize(), r;
	int32_t l;

	if (fd < 0)
		FAIL("volume %d: %s", id, strerror(errno));
	/* (past the last LEB the kernel says no) */
	for (l = 0; (r = ioctl(fd, UBI_IOCEBISMAP, &l)) >= 0; l++) {
		if (!r)
			continue;
		printf("LEB %d\n", l);
		fflush(stdout);
		if (cmd_read(id, (long long)l * size, size))
			return -1;
	}
	close(fd);
	return !l;
}
static int cmd_leb_put(int id, int leb)
{
	int max = lebsize();
	char *b = max > 0 ? malloc(max + 1) : NULL;
	ssize_t n = b ? read_all(0, b, max + 1) : -1;

	if (n < 1 || n > max)
		FAIL("%zd bytes do not go into a LEB (%d)", n, max);
	return leb_put(id, leb, b, n) ? (say("LEB %d of volume %d: %s", leb, id, strerror(errno)), -1) : 0;
}
/* mapped: how many LEBs of a volume hold something; -1: it cannot be told. */
static int mapped(const struct vol *v)
{
	int m = 0, l, fd = openvol(v->id, O_RDONLY);

	if (fd < 0)
		return -1;
	for (l = 0; l < v->lebs; l++) {
		int32_t n = l;
		int r = ioctl(fd, UBI_IOCEBISMAP, &n);

		if (r < 0) {
			m = -1;
			break;
		}
		m += r;
	}
	close(fd);
	return m;
}
static int cmd_take(int give)
{
	const char *is = give ? "con-ng_a" : "image_2", *will = give ? "image_2" : "con-ng_a";
	struct ubi_rnvol_req q = { .count = 1 };
	struct vol v[MAXVOL];

	look(v);
	if (v[COPY_A].there && !strcmp(v[COPY_A].name, will))
		return 0;
	if (!v[COPY_A].there || strcmp(v[COPY_A].name, is))
		FAIL("volume %d is not called %s", COPY_A, is);
	if (v[COPY_A].upd || mapped(&v[COPY_A]))
		FAIL("volume %d (%s) is not empty: it is left as it is", COPY_A, is);
	q.ents[0].vol_id = COPY_A;
	strcpy(q.ents[0].name, will);
	q.ents[0].name_len = strlen(will);
	return dev_ioctl(UBI_IOCRNVOL, &q);
}
/* The blocks UBI may not use, before it is attached. */
static int cmd_bad(int mtd)
{
	struct mtd_info_user q;
	char p[32];
	int fd, all = 0, last = 0, n, k, i;

	snprintf(p, sizeof(p), "/dev/mtd%d", mtd);
	fd = open(p, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || ioctl(fd, MEMGETINFO, &q))
		FAIL("%s: %s", p, strerror(errno));
	n = q.size / q.erasesize;
	k = CHIPLAST - (CHIPBLOCKS - n);	/* the partition may end before the chip does */
	if (n > CHIPBLOCKS || k < 0)
		FAIL("%s: %d blocks, not this chip", p, n);
	for (i = 0; i < n; i++) {
		loff_t at = (loff_t)i * q.erasesize;
		int r = ioctl(fd, MEMGETBADBLOCK, &at);

		if (r < 0)
			FAIL("%s: block %d: %s", p, i, strerror(errno));
		all += r > 0;
		last += r > 0 && i >= n - k;
	}
	close(fd);
	printf("%d %d %d\n", all, last, k);
	return 0;
}
/* Volume 3 holds nothing, or only what a trial left. */
static int trial_only(const struct vol *v)
{
	int fd = openvol(v->id, O_RDONLY), n = mapped(v);
	int32_t l = v->lebs - 1;

	if (fd < 0 || n < 0)
		return 0;
	if (n == 1)
		n = ioctl(fd, UBI_IOCEBISMAP, &l) == 1 ? 0 : 1;
	close(fd);
	return !n;
}
/* The first write to a flash must not be the one of UBI's volume table: does what is written come back? */
static int cmd_trial(void)
{
	int max = lebsize(), i, fd, rnd;
	char *b = malloc(max), *c = malloc(max);
	struct vol v[MAXVOL], *t = &v[COPY_A];
	int32_t l;

	look(v);
	if (!t->there || t->upd || !strcmp(t->name, "image_1") || !trial_only(t))
		FAIL("volume %d is not empty: it is left as it is", COPY_A);
	l = t->lebs - 1;
	rnd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (!b || !c || rnd < 0)
		FAIL("no trial: %s", strerror(errno));
	for (i = 0; i < 3; i++) {
		if (read_all(rnd, b, max) != max || leb_put(COPY_A, l, b, max))
			FAIL("trial %d: the flash cannot be written: %s", i + 1, strerror(errno));
		fd = openvol(COPY_A, O_RDWR);	/* (one writer at a time) */
		if (fd < 0 || pread_all(fd, c, max, (long long)l * max) != max || memcmp(b, c, max))
			FAIL("trial %d: what was written does not come back", i + 1);
		if (ioctl(fd, UBI_IOCEBER, &l) || ioctl(fd, UBI_IOCEBISMAP, &l))
			FAIL("trial %d: the flash cannot be erased: %s", i + 1, strerror(errno));
		close(fd);
	}
	close(rnd);
	return 0;
}
static int cmd_set(int n, char **a)
{
	struct vol v[MAXVOL];
	struct rec r;

	look(v);
	rec_get(v, &r);
	for (; n >= 2; n -= 2, a += 2) {
		int x = atoi(a[1]);

		if (!strcmp(a[0], "tries3"))
			r.tries[0] = x;
		else if (!strcmp(a[0], "tries5"))
			r.tries[1] = x;
		else if (!strcmp(a[0], "good3"))
			r.good[0] = x;
		else if (!strcmp(a[0], "good5"))
			r.good[1] = x;
		else if (!strcmp(a[0], "fell"))
			r.fell = x;
		else if (!strcmp(a[0], "mac") && strlen(a[1]) == 17 && strspn(a[1], "0123456789abcdef:") == 17)
			strcpy(r.mac, a[1]);
		else
			FAIL("no such line: %s", a[0]);
	}
	if (rec_put(v, &r))
		FAIL("the record of starts could not be written");
	return 0;
}
static int usage(void)
{
	fputs("usage: con-ubi list|free|bad MTD|trial|trial-left|attach MTD|detach|mkvol ID NAME LEBS|rmvol ID|clear ID|write ID SIZE|read ID AT LENGTH|used ID|\n"
	      "       head ID|take|give|leb-put ID LEB|leb-get ID LEB|use ID|record|set NAME VALUE...|active|way\n", stderr);
	return 2;
}

int main(int n, char **a)
{
	struct vol v[MAXVOL];
	struct head h;
	struct rec r;
	char b[512];
	int i, id;
	const char *c;

	if (getpid() == 1)
		return start();
	if (n < 2)
		return usage();
	c = a[1];
	id = n > 2 && isdigit((unsigned char)a[2][0]) ? atoi(a[2]) : -1;
	signal(SIGPIPE, SIG_IGN);
	if (!strcmp(c, "list"))
		return !!cmd_list();
	if (!strcmp(c, "free")) {
		printf("%d %d\n", number("/sys/class/ubi/ubi0/avail_eraseblocks"), lebsize());
		return 0;
	}
	if (!strcmp(c, "bad") && id >= 0)
		return !!cmd_bad(id);
	if (!strcmp(c, "trial"))
		return !!cmd_trial();
	if (!strcmp(c, "trial-left"))
		return !look(v) || !trial_only(&v[COPY_A]);
	if (!strcmp(c, "attach") && id >= 0) {
		struct ubi_attach_req q = { .ubi_num = 0, .mtd_num = id };

		return !!ubictl(UBI_IOCATT, &q);
	}
	if (!strcmp(c, "detach")) {
		int32_t zero = 0;

		return !!ubictl(UBI_IOCDET, &zero);
	}
	if (!strcmp(c, "mkvol") && n == 5)
		return !!cmd_mkvol(id, a[3], atoi(a[4]));
	if (!strcmp(c, "rmvol") && n == 3) {
		int32_t x = id;

		look(v);
		if (id < COPY_B || named(v, "image_1") == id) {
			say("volume %d is not one to remove", id);
			return 1;
		}
		return !!dev_ioctl(UBI_IOCRMVOL, &x);
	}
	if (!strcmp(c, "take") || !strcmp(c, "give"))
		return !!cmd_take(c[0] == 'g');
	if (!strcmp(c, "clear") && n == 3)
		return !!cmd_clear(id);
	if (!strcmp(c, "write") && n == 4)
		return !!cmd_write(id, atoll(a[3]));
	if (!strcmp(c, "read") && n == 5)
		return !!cmd_read(id, atoll(a[3]), atoll(a[4]));
	if (!strcmp(c, "used") && n == 3)
		return !!cmd_used(id);
	if (!strcmp(c, "leb-put") && n == 4)
		return !!cmd_leb_put(id, atoi(a[3]));
	if (!strcmp(c, "leb-get") && n == 4)
		return !!cmd_read(id, (long long)atoi(a[3]) * lebsize(), lebsize());
	if (!strcmp(c, "head") && n == 3) {
		look(v);
		if (id < 0 || id >= MAXVOL || !startable(v, id))
			return 1;
		vol_head(id, &h);
		printf("%u %s\n", h.total, h.version);
		return 0;
	}
	if (!look(v)) {
		say("no volumes: is the flash attached?");
		return 1;
	}
	if (!strcmp(c, "use") && n == 3) {
		if (id != FACTORY && (id != COPY_A && id != COPY_B)) {
			say("volume %d is no system", id);
			return 1;
		}
		if (id != FACTORY && !startable(v, id)) {
			say("volume %d holds no whole con-ng image", id);
			return 1;
		}
		return !!use_vol(v, id);
	}
	if (!strcmp(c, "record")) {
		i = rec_get(v, &r);
		rec_text(&r, b, sizeof(b));
		fputs(strchr(b, '\n') + 1, stdout);
		return !!i;
	}
	if (!strcmp(c, "set") && n >= 4 && !(n & 1))
		return !!cmd_set(n - 2, a + 2);
	id = named(v, "image_1");
	if (!strcmp(c, "active")) {
		printf("%d\n", id);
		return id < 0;
	}
	if (!strcmp(c, "way") && (id == COPY_A || id == COPY_B)) {
		rec_get(v, &r);
		i = fallback(v, &r, id);
		printf("%d\n", i);
		return !i;
	}
	return usage();
}
