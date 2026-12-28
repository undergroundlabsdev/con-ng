/* SPDX-License-Identifier: GPL-2.0-only */
/* con-key's side of the flash (key/mtd.h), each guard alone, and the program itself, against a
 * file in the place of the chip's partition. */
#include "mtd.h"
#include "t.h"

#include <stdarg.h>
#include <sys/file.h>
#include <time.h>

static char dir[256], sys[300], dev[300];

static void put_file(const char *path, const void *b, size_t n)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	CHECK(fd >= 0 && write(fd, b, n) == (ssize_t)n);
	close(fd);
}

static void attr_is(int n, const char *name, const char *value)
{
	char p[400];
	snprintf(p, sizeof p, "%s/mtd%d", sys, n);
	mkdir(p, 0700);
	snprintf(p, sizeof p, "%s/mtd%d/%s", sys, n, name);
	put_file(p, value, strlen(value));
}

static void part(int n, const char *name, const char *off, const char *size, const char *flags)
{
	attr_is(n, "name", name);
	attr_is(n, "offset", off);
	attr_is(n, "size", size);
	attr_is(n, "erasesize", "131072\n");
	attr_is(n, "flags", flags);
}

/* The kernel's partitions as patch 0014 will have them; the key's holds v. */
static void unit(int v)
{
	static unsigned char b[2 * KM_BLOCK];
	char p[400];
	snprintf(dir, sizeof dir, "%s", t_tmpdir());
	snprintf(sys, sizeof sys, "%s/sys", dir);
	snprintf(dev, sizeof dev, "%s/dev", dir);
	mkdir(sys, 0700);
	mkdir(dev, 0700);
	part(0, "u-boot\n", "0\n", "131072\n", "0x800\n");
	part(1, "boot-config\n", "131072\n", "131072\n", "0x800\n");
	part(2, "con-ng-settings\n", "262144\n", "2097152\n", "0xc00\n");
	part(4, "con-ng-key\n", "16252928\n", "262144\n", "0xc00\n");
	memset(b, v, sizeof b);
	snprintf(p, sizeof p, "%s/mtd4", dev);
	put_file(p, b, sizeof b);
	setenv("CON_NG_SYS_MTD", sys, 1);
	setenv("CON_NG_DEV", dev, 1);
	snprintf(p, sizeof p, "%s/run", dir);
	setenv("CON_NG_RUN", p, 1);
	snprintf(p, sizeof p, "%s/state", dir);
	mkdir(p, 0700);
	setenv("CON_NG_STATE_DIR", p, 1);
}

static void poke(long at, const void *b, size_t n)
{
	char p[400];
	snprintf(p, sizeof p, "%s/mtd4", dev);
	int fd = open(p, O_WRONLY);
	CHECK(pwrite(fd, b, n, at) == (ssize_t)n);
	close(fd);
}

static bool is_all(long at, long n, unsigned char v)
{
	char p[400];
	unsigned char *b = malloc((size_t)n);
	snprintf(p, sizeof p, "%s/mtd4", dev);
	int fd = open(p, O_RDONLY);
	CHECK(pread(fd, b, (size_t)n, at) == n);
	close(fd);
	bool ok = true;
	for (long i = 0; i < n; i++)
		ok &= b[i] == v;
	free(b);
	return ok;
}

static void refused(const char *want)
{
	struct mtd m;
	unsigned char b[2] = { 0, 0 };
	char err[160] = "";
	CHECK_INT(mtd_open(&m, sys, dev, true), -1);
	CHECK_STR(m.err, want);
	CHECK_INT(m.fd, -1);
	CHECK_INT(m.flash.program(&m, 0, 0, b, 2, err, sizeof err), -1);
	CHECK_STR(err, want);
	CHECK_INT(m.flash.read(&m, 0, 0, b, 2, err, sizeof err), -1);
	CHECK_INT(mtd_erase(&m, 0, true, err, sizeof err), -1);
}

TEST(partition_guards)
{
	struct mtd m;
	unit(0xff);
	CHECK_INT(mtd_open(&m, sys, dev, true), 0);
	mtd_close(&m);
	const char *place = "the partition con-ng-key is not at its place in the chip";
	attr_is(4, "offset", "0\n");
	refused(place);
	attr_is(4, "offset", "16121856\n");
	refused(place);
	attr_is(4, "offset", "16252928\n");
	attr_is(4, "size", "131072\n");
	refused(place);
	attr_is(4, "size", "262144\n");
	attr_is(4, "erasesize", "65536\n");
	refused(place);
	attr_is(4, "erasesize", "131072\n");
	attr_is(0, "flags", "0xc00\n");
	refused("the boot loader's partition u-boot is not protected as it must be");
	attr_is(0, "flags", "0x800\n");
	attr_is(1, "flags", "0xc00\n");
	refused("the boot loader's partition boot-config is not protected as it must be");
	attr_is(1, "flags", "what\n");
	refused("the boot loader's partition boot-config is not protected as it must be");
	attr_is(1, "flags", "0x800\n");
	attr_is(1, "offset", "262144\n");
	refused("the boot loader's partition boot-config is not protected as it must be");
	attr_is(1, "offset", "131072\n");
	attr_is(2, "name", "con-ng-key\n"); /* two of the name */
	refused("this kernel has no partition con-ng-key");
	attr_is(2, "name", "con-ng-settings\n");
	attr_is(4, "name", "con-ng-image\n"); /* today's kernel */
	refused("this kernel has no partition con-ng-key");
	CHECK(is_all(0, 2 * KM_BLOCK, 0xff));
}

TEST(write_guards)
{
	struct mtd m;
	char err[160];
	unsigned char b[KR_SLOT + 2] = { 0 };
	unit(0xff);
	REQUIRE(mtd_open(&m, sys, dev, false) == 0); /* to read only */
	CHECK_INT(m.flash.program(&m, 0, 0, b, 2, err, sizeof err), -1);
	CHECK_STR(err, "not opened to be written");
	CHECK_INT(mtd_erase(&m, 0, true, err, sizeof err), -1);
	mtd_close(&m);
	REQUIRE(mtd_open(&m, sys, dev, true) == 0);
	CHECK_INT(m.flash.program(&m, 2, 0, b, 2, err, sizeof err), -1);
	CHECK_INT(m.flash.program(&m, -1, 0, b, 2, err, sizeof err), -1);
	CHECK_INT(m.flash.program(&m, 0, KR_AREA - 1, b, 2, err, sizeof err), -1);
	CHECK_INT(m.flash.program(&m, 1, (size_t)-1, b, 2, err, sizeof err), -1);
	CHECK_INT(m.flash.program(&m, 1, 0, b, KR_SLOT + 2, err, sizeof err), -1);
	CHECK_STR(err, "outside the key's places");
	CHECK(is_all(0, 2 * KM_BLOCK, 0xff));
	CHECK_INT(m.flash.program(&m, 0, 0, "con-ng was here", 16, err, sizeof err), 0);
	CHECK_INT(m.flash.program(&m, 0, 100, "ab", 2, err, sizeof err), 0);
	CHECK_INT(m.flash.program(&m, 0, 100, "ab", 2, err, sizeof err), 0);
	CHECK_INT(m.flash.program(&m, 0, 100, "a`", 2, err, sizeof err), -1); /* bits cleared, but in use */
	CHECK_STR(err, "the bytes are in use");
	CHECK_INT(m.flash.program(&m, 0, 100, b, 2, err, sizeof err), 0);     /* zero is always taken */
	/* a place in other use is not written, not even an erased byte of it */
	poke(KM_BLOCK, "stock", 5);
	CHECK_INT(m.flash.program(&m, 1, 512, b, 2, err, sizeof err), -1);
	CHECK_STR(err, "the place is in other use");
	/* the erase: padding, or with clear something unknown; never a record */
	CHECK_INT(mtd_erase(&m, 0, true, err, sizeof err), -1);
	CHECK_STR(err, "place 1 is not erased: it may hold a key");
	CHECK_INT(mtd_erase(&m, 1, false, err, sizeof err), -1);
	CHECK_STR(err, "place 2 is not erased: it holds something else");
	poke(2 * KM_BLOCK - 8, "CONNGKEY", 8);
	CHECK_INT(mtd_erase(&m, 1, true, err, sizeof err), -1);
	CHECK_STR(err, "place 2 is not erased: it may hold a key");
	poke(2 * KM_BLOCK - 8, "CONNGkey", 8);
	CHECK_INT(mtd_erase(&m, 1, true, err, sizeof err), 0);
	CHECK(is_all(KM_BLOCK, KM_BLOCK, 0xff));
	CHECK_INT(mtd_erase(&m, 2, true, err, sizeof err), -1);
	mtd_close(&m);
}

/* con-key ARGS with in as its input; its output, both kinds, holds want. */
static const char *run(int code, const char *want, const char *in, const char *args)
{
	static char out[8192];
	char cmd[1024], inp[400];
	const char *prog = getenv("CON_KEY");
	snprintf(inp, sizeof inp, "%s/in", dir);
	put_file(inp, in, strlen(in));
	snprintf(cmd, sizeof cmd, "%s %s < %s 2>&1", prog, args, inp);
	FILE *p = popen(cmd, "r");
	size_t n = fread(out, 1, sizeof out - 1, p);
	out[n] = '\0';
	int rc = pclose(p);
	if (!CHECK_INT(WEXITSTATUS(rc), code) || !CHECK(strstr(out, want) != NULL))
		fprintf(stderr, "  con-key %s: \"%s\" lacks \"%s\"\n", args, out, want);
	return out;
}

static size_t slurp(const char *name, char *b, size_t cap)
{
	char p[400];
	snprintf(p, sizeof p, "%s/%s", dir, name);
	FILE *f = fopen(p, "r");
	size_t n = f ? fread(b, 1, cap, f) : 0;
	if (f)
		fclose(f);
	return n;
}

TEST(program)
{
	char a[1024], b[1024], line[1200], p[400], cut[400];
	struct stat st;
	if (getenv("CON_KEY") == NULL)
		t_skip("CON_KEY is not set (make check sets it)");
	unsetenv("LD_PRELOAD"); /* qemu's (test_units_qemu.sh): the shell's own loader complains of it */
	unit(0xff);
	snprintf(p, sizeof p, "%s/key-form", dir);
	put_file(p, "#!/bin/sh\necho \"key-form $*\"\n", strlen("#!/bin/sh\necho \"key-form $*\"\n"));
	chmod(p, 0755);
	setenv("CON_NG_KEYFORM", p, 1);
	run(0, "key-form encrypt", "", "encrypt");
	run(2, "usage", "", "");
	run(2, "usage", "", "status --clear");
	run(0, "master key: none", "", "status");
	run(0, "master key: none", "", "load"); /* birth is off: a start writes nothing */
	run(1, "nothing written", "\n", "create");
	run(1, "nothing written", "y\n", "create");
	run(1, "nothing written", "", "create");
	run(0, "master key: none", "", "reset");
	CHECK(is_all(0, 2 * KM_BLOCK, 0xff));
	snprintf(cut, sizeof cut, "%s/run/not-whole", dir); /* S00second's word: files are missing */
	put_file(cut, "x\n", 2);
	run(1, "not unpacked whole", "yes\n", "create");
	run(1, "not unpacked whole", "yes\n", "create --clear");
	CHECK(is_all(0, 2 * KM_BLOCK, 0xff));
	unlink(cut);
	CHECK(strstr(run(0, "master key: ok\n", "yes\n", "create"), "\nkey-form created\n") != NULL); /* (qemu's loader may speak in between) */
	run(1, "the unit has a master key", "yes\n", "create");
	run(1, "the unit has a master key", "yes\n", "create --clear");
	run(0, "encrypted with it: nothing yet", "", "status");
	CHECK_INT(slurp("run/key/settings", a, sizeof a), 40);
	snprintf(p, sizeof p, "%s/run/key/settings", dir);
	CHECK(stat(p, &st) == 0 && (st.st_mode & 07777) == 0400);
	slurp("run/key/state", b, sizeof b);
	CHECK(strncmp(b, "ok 0001", 7) == 0);

	/* the filter: "text" bound to "x" and "" */
	const char *s = run(0, "con-ng:1:0001", "aaa-secret dGV4dA== eA== -\n", "seal");
	snprintf(line, sizeof line, "aaa-secret %.*s eA== -\n", (int)strcspn(s, "\n"), s);
	snprintf(b, sizeof b, "{\"secret_sealed\":\"%.*s\"}", (int)strcspn(s, "\n"), s);
	CHECK_STR(run(0, "", line, "open"), "= dGV4dA==\n");
	line[strlen(line) - 3] = '\0';
	strcat(line, "\n");
	CHECK_STR(run(0, "", line, "open"), "damaged\n");
	CHECK_STR(run(0, "", "k con-ng:1:0009000000000000:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n", "open"), "other-key\n");
	s = run(0, "", "k -\n", "seal");
	snprintf(line, sizeof line, "k %s", s);
	CHECK_STR(run(0, "", line, "open"), "= -\n");
	run(1, "a line that is not", "k\n", "seal");
	run(1, "a line that is not", "k AA== a b c d e f g h i j\n", "seal");
	run(1, "a line that is not", "k notbase64\n", "seal");
	run(1, "a line that is not", "k AA== AA==\n", "seal"); /* a NUL in a text it is bound to */
	run(1, "a line that is not", "k AA==", "seal");        /* cut off */

	/* what is sealed is known, and holds a reset up */
	snprintf(p, sizeof p, "%s/state/aaa.json", dir);
	put_file(p, b, strlen(b));
	run(0, "encrypted with it: aaa.json", "", "status");
	run(1, "still stored", "", "reset");
	CHECK_INT(slurp("run/key/stored", b, sizeof b), 0);
	run(0, "master key: ok", "", "load");
	CHECK(slurp("run/key/stored", b, sizeof b) == 8 && memcmp(b, "aaa.json", 8) == 0);
	snprintf(line, sizeof line, "%s/run/key/form", dir);
	put_file(line, "clear\nthe second image is con-ng x, which could not read them\n", strlen("clear\nthe second image is con-ng x, which could not read them\n"));
	run(0, "are not encrypted: the second image is con-ng x, which could not read them\n", "", "status");
	put_file(line, "sealed\n\n", strlen("sealed\n\n"));
	snprintf(line, sizeof line, "%s/run/key/unread", dir);
	put_file(line, "the key LAB\n", strlen("the key LAB\n"));
	run(0, "devices are encrypted\nthese cannot be read, and must be entered again:\n  the key LAB\n", "", "status");

	/* a start repairs, with the same key */
	static const unsigned char zero[160];
	poke(KR_IDENTITY, zero, sizeof zero);
	put_file(cut, "x\n", 2); /* but not one that was not unpacked whole: it only reads */
	CHECK(strstr(run(0, "master key: weak", "", "load"), "two places") == NULL);
	CHECK(slurp("run/key/settings", b, sizeof b) == 40 && memcmp(a, b, 40) == 0);
	run(1, "not unpacked whole", "", "reset");
	unlink(cut);
	run(0, "missing from one of its two places", "", "load");
	CHECK(slurp("run/key/settings", b, sizeof b) == 40 && memcmp(a, b, 40) == 0);
	run(0, "master key: ok", "", "status");

	/* the chip's places lost (stock's padding there): an alert, and no key by itself */
	static unsigned char stock[2 * KM_BLOCK];
	poke(0, stock, sizeof stock);
	run(0, "ALERT: this unit's master key is lost", "", "load");
	CHECK_INT(slurp("run/key/settings", b, sizeof b), 0);
	run(1, "nothing written", "no\n", "create");
	CHECK(is_all(0, 2 * KM_BLOCK, 0));
	run(0, "The block at 0xFA0000 is erased first: it holds nothing but zeros", "yes\n", "create");
	run(0, "master key: ok", "", "status");
	unlink(p);
	/* the reserved kinds, each in its own file: no stored login, and they hold nothing up */
	static const char *const kinds[][2] = {{"users-key", "mothership-users.json"}, {"ups-password", "ups-sealed.json"},
						 {"wifi-password", "wifi-sealed.json"}};
	for (int i = 0; i < 3; i++) {
		snprintf(line, sizeof line, "%s dGV4dA== eA==\n", kinds[i][0]);
		s = run(0, "con-ng:1:", line, "seal");
		snprintf(line, sizeof line, "{\"sealed\":\"%.*s\"}", (int)strcspn(s, "\n"), s);
		snprintf(p, sizeof p, "%s/state/%s", dir, kinds[i][1]);
		put_file(p, line, strlen(line));
	}
	run(0, "master key: ok", "", "load");
	CHECK_INT(slurp("run/key/stored", b, sizeof b), 0);
	run(0, "encrypted with it: nothing yet", "", "status");
	slurp("run/key/settings", a, sizeof a);
	run(0, "the master key was renewed", "", "reset");
	CHECK(slurp("run/key/settings", b, sizeof b) == 40 && memcmp(a, b, 40) != 0);

	/* something unknown there: only with --clear */
	stock[5] = 'x';
	poke(0, stock, sizeof stock);
	run(1, "con-key create --clear erases it", "yes\n", "create");
	run(1, "nothing written", "n\n", "create --clear");
	run(0, "SOMETHING UNKNOWN", "yes\n", "create --clear");
	run(0, "master key: ok", "", "status");

	/* today's kernel, without the partition: everything goes on without a key */
	attr_is(4, "name", "con-ng-image\n");
	run(0, "master key: unusable", "", "load");
	run(1, "this kernel has no partition con-ng-key", "yes\n", "create");
}

/* A question that nobody answers holds no start, reset or update up; and what it was asked about is
 * looked at again before anything is written. Whoever waits for the lock does so for a while only. */
TEST(asks_before_it_locks)
{
	char p[400], cmd[1100], text[2048];
	struct timespec t0, t1;
	if (getenv("CON_KEY") == NULL)
		t_skip("CON_KEY is not set (make check sets it)");
	unsetenv("LD_PRELOAD");
	unit(0xff);
	setenv("CON_NG_KEYFORM", "/bin/true", 1);
	setenv("CON_NG_KEY_WAIT", "1", 1);
	run(0, "master key: none", "", "load");
	snprintf(cmd, sizeof cmd, "%s create > %s/asked 2>&1", getenv("CON_KEY"), dir);
	FILE *ask = popen(cmd, "w");
	size_t n = 0;
	for (int i = 0; i < 400; i++) {
		n = slurp("asked", text, sizeof text - 1);
		text[n] = '\0';
		if (strstr(text, "Type yes") != NULL)
			break;
		usleep(50000);
	}
	CHECK(strstr(text, "Type yes") != NULL);
	run(0, "master key: none", "", "load");
	run(0, "master key: ok", "yes\n", "create");
	fputs("yes\n", ask);
	CHECK_INT(WEXITSTATUS(pclose(ask)), 1);
	n = slurp("asked", text, sizeof text - 1);
	text[n] = '\0';
	CHECK(strstr(text, "the unit has a master key") != NULL);

	snprintf(p, sizeof p, "%s/run/con-key.lock", dir);
	int fd = open(p, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	run(1, "is at work", "", "load");
	run(1, "is at work", "", "reset");
	clock_gettime(CLOCK_MONOTONIC, &t1);
	CHECK(t1.tv_sec - t0.tv_sec < 30); /* (qemu) */
	close(fd);
	unsetenv("CON_NG_KEY_WAIT");
}

/* The chip or its partition not to be read says nothing of the key: it is not called lost. */
TEST(not_read_is_not_lost)
{
	char p[400];
	if (getenv("CON_KEY") == NULL)
		t_skip("CON_KEY is not set (make check sets it)");
	unsetenv("LD_PRELOAD");
	unit(0xff);
	snprintf(p, sizeof p, "%s/state/aaa.json", dir);
	put_file(p, "{\"secret_sealed\":\"con-ng:1:0001a1b2c3d4e5f6:AAAA\"}", 50);
	run(0, "master key: lost", "", "status");
	snprintf(p, sizeof p, "%s/mtd4", dev);
	unlink(p);
	CHECK(strstr(run(0, "ALERT: this unit's master key cannot be read", "", "load"), "lost") == NULL);
	snprintf(p, sizeof p, "%s/run/key/unread", dir);
	put_file(p, "the key LAB\n", 12);
	CHECK(strstr(run(0, "these cannot be read now:\n  the key LAB\n", "", "status"), "entered again") == NULL);
}
