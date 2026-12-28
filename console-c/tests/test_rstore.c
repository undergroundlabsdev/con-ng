/* SPDX-License-Identifier: GPL-2.0-only */
/* rstore: names, uploads, lists, links and modes, as console/internal/recovery's tests. */
#include "t.h"

#include <fcntl.h>

#include "rstore.h"

static char *at(const char *d, const char *n)
{
	static char p[8][4400];
	static int k;
	k = (k + 1) % 8;
	snprintf(p[k], sizeof p[k], "%s/%s", d, n);
	return p[k];
}

static void put(const char *path, const char *text, mode_t m)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	REQUIRE(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text));
	fchmod(fd, m);
	close(fd);
}

TEST(names)
{
	char o[RSTORE_NAME_MAX + 1], l[200];
	static const char *const good[][2] = {{"a", "a"}, {"/image.bin", "image.bin"}, {"A-b_c+d.0", "A-b_c+d.0"}};
	static const char *const bad[] = {"", "/", "//a", "../x", ".hid", "/.hid", "a/b", "a b", "a\\b", "caf\xc3\xa9", "a\n"};
	for (int i = 0; i < 3; i++)
		CHECK_STR(rstore_clean(good[i][0], strlen(good[i][0]), o), good[i][1]);
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK(rstore_clean(bad[i], strlen(bad[i]), o) == NULL);
	CHECK(rstore_clean("a\0b", 3, o) == NULL);
	memset(l, 'x', sizeof l);
	CHECK(rstore_clean(l, 128, o) != NULL);
	CHECK(rstore_clean(l, 129, o) == NULL);
	CHECK(!rstore_name_ok("/a"));
}

TEST(upload)
{
	const char *d = t_tmpdir();
	int dir = rstore_dir(d);
	REQUIRE(dir >= 0);
	struct rstore_up u;
	put(at(d, "f"), "old", 0600);
	REQUIRE(rstore_create(dir, &u) == 0);
	CHECK(rstore_write(&u, "new", 3) == 0);
	struct rstore_file *l;
	CHECK_INT(rstore_list(dir, &l), 1); /* the upload does not show */
	CHECK_INT(l[0].size, 3);
	rstore_list_free(l, 1);
	CHECK(rstore_commit(&u, "f") == 0);
	rstore_abort(&u); /* nothing after a commit */
	int64_t n;
	int fd = rstore_open(dir, "f", &n);
	char b[4] = "";
	CHECK(read(fd, b, 3) == 3);
	CHECK_STR(b, "new");
	struct stat st;
	CHECK(fstat(fd, &st) == 0 && (st.st_mode & 07777) == 0664); /* umask 077 */
	close(fd);
	REQUIRE(rstore_create(dir, &u) == 0);
	CHECK(access(at(d, u.tmp), F_OK) == 0);
	rstore_abort(&u);
	CHECK(access(at(d, u.tmp), F_OK) != 0);
	/* more than one piece pushed out */
	static char big[700000];
	memset(big, 7, sizeof big);
	REQUIRE(rstore_create(dir, &u) == 0);
	for (int i = 0; i < 3; i++)
		CHECK(rstore_write(&u, big, sizeof big) == 0);
	CHECK(rstore_commit(&u, "big") == 0);
	fd = rstore_open(dir, "big", &n);
	CHECK_INT(n, 2100000);
	close(fd);
	/* a folder of the name: not replaced, nothing left */
	mkdir(at(d, "dir"), 0700);
	REQUIRE(rstore_create(dir, &u) == 0);
	CHECK(rstore_commit(&u, "dir") != 0);
	CHECK(access(at(d, u.tmp), F_OK) != 0);
}

TEST(full)
{
	if (access("/dev/full", W_OK) != 0)
		return;
	struct rstore_up u = {.dir = -1, .fd = open("/dev/full", O_WRONLY), .tmp = "none"};
	CHECK(rstore_write(&u, "x", 1) != 0);
	CHECK_INT(errno, ENOSPC);
	CHECK(rstore_commit(&u, "f") != 0);
	CHECK_INT(errno, ENOSPC);
}

TEST(links)
{
	const char *d = t_tmpdir();
	int dir = rstore_dir(d);
	int64_t n;
	put(at(d, "real"), "x", 0600);
	REQUIRE(symlink("real", at(d, "ln")) == 0 && mkfifo(at(d, "pipe"), 0600) == 0);
	mkdir(at(d, "dir"), 0700);
	CHECK(rstore_open(dir, "ln", &n) < 0 && errno == ELOOP);
	CHECK(rstore_open(dir, "pipe", &n) < 0 && errno == EINVAL);
	CHECK(rstore_open(dir, "dir", &n) < 0 && errno == EINVAL);
	CHECK(rstore_open(dir, "gone", &n) < 0 && errno == ENOENT);
	CHECK(rstore_open(dir, "../real", &n) < 0 && errno == EINVAL);
	REQUIRE(symlink(d, at(d, "store")) == 0);
	CHECK(rstore_dir(at(d, "store")) < 0);
	/* modes: the plain file with one name only */
	CHECK_INT(rstore_fix_mode(dir, "real"), 1);
	CHECK_INT(rstore_fix_mode(dir, "real"), 0);
	chmod(at(d, "real"), 0600);
	CHECK_INT(rstore_fix_mode(dir, "ln"), 0);
	CHECK_INT(rstore_fix_mode(dir, "pipe"), 0);
	REQUIRE(link(at(d, "real"), at(d, "hard")) == 0);
	CHECK_INT(rstore_fix_mode(dir, "hard"), 0);
	struct stat st;
	CHECK(stat(at(d, "real"), &st) == 0 && (st.st_mode & 07777) == 0600);
}

TEST(removes)
{
	const char *d = t_tmpdir();
	int dir = rstore_dir(d);
	put(at(d, "a b"), "", 0600);
	put(at(d, ".tmp-1"), "", 0600);
	mkdir(at(d, "dir"), 0700);
	CHECK(rstore_remove(dir, "a b") == 0);
	CHECK(rstore_remove(dir, "a b") != 0 && errno == ENOENT);
	CHECK(rstore_remove(dir, "dir") != 0 && errno == EISDIR);
	static const char *const bad[] = {"", ".", "..", "x/y", "../a", ".tmp-1"};
	for (int i = 0; i < 6; i++)
		CHECK(rstore_remove(dir, bad[i]) != 0 && errno == EINVAL);
}

TEST(lists)
{
	const char *d = t_tmpdir();
	int dir = rstore_dir(d);
	struct rstore_file *l;
	CHECK_INT(rstore_list(dir, &l), 0);
	rstore_list_free(l, 0);
	for (int i = 2 * RSTORE_LIST_MAX + 10; i > 0; i--) {
		char n[32];
		snprintf(n, sizeof n, "f%05d", i);
		put(at(d, n), "", 0600);
	}
	REQUIRE(symlink("f00001", at(d, "a")) == 0);
	int n = rstore_list(dir, &l);
	REQUIRE(n == RSTORE_LIST_MAX);
	CHECK_STR(l[0].name, "f00001");
	CHECK_STR(l[n - 1].name, "f02048");
	rstore_list_free(l, n);
	int64_t u, f, t;
	CHECK(rstore_usage(dir, &u, &f, &t) == 0 && t > 0);
}
