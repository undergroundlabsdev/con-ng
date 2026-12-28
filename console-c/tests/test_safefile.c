/* SPDX-License-Identifier: GPL-2.0-only */
/* safefile: the cases of console/internal/safefile/safefile_test.go, and the brief's. */
#include "t.h"

#include <dirent.h>
#include <fcntl.h>

#include "safefile.h"

static char *path_in(const char *dir, const char *name)
{
	static char buf[8][4096];
	static int next;
	char *p = buf[next++ % 8];
	snprintf(p, sizeof buf[0], "%s/%s", dir, name);
	return p;
}

static void put(const char *path, const char *data, mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	CHECK(fd >= 0);
	if (fd < 0)
		return;
	CHECK(write(fd, data, strlen(data)) == (ssize_t)strlen(data));
	fchmod(fd, mode);
	close(fd);
}

/* The file's content as a string ("" if it cannot be read); the caller frees it. */
static char *slurp(const char *path)
{
	char *s = calloc(1, 4097);
	int fd = open(path, O_RDONLY);
	if (fd >= 0) {
		ssize_t n = read(fd, s, 4096);
		if (n > 0)
			s[n] = '\0';
		close(fd);
	}
	return s;
}

/* The names in dir, sorted, joined with spaces. */
static void names(const char *dir, char *out, size_t outlen)
{
	struct dirent **es;
	int n = scandir(dir, &es, NULL, alphasort);
	out[0] = '\0';
	for (int i = 0; i < n; i++) {
		if (strcmp(es[i]->d_name, ".") != 0 && strcmp(es[i]->d_name, "..") != 0) {
			if (out[0] != '\0')
				strncat(out, " ", outlen - strlen(out) - 1);
			strncat(out, es[i]->d_name, outlen - strlen(out) - 1);
		}
		free(es[i]);
	}
	if (n >= 0)
		free(es);
}

TEST(write_then_read)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "state.json");
	static const struct {
		const char *data;
		mode_t mode;
	} cases[] = {{"one\n", 0600}, {"two, longer\n", 0644}, {"3\n", 0600}, {"", 0600}};
	char err[512];
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		CHECK_INT(safefile_write(p, cases[i].data, strlen(cases[i].data), cases[i].mode, 1,
					 err, sizeof err), 0);
		char *b = NULL;
		size_t len = 99;
		CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), 0);
		REQUIRE(b != NULL);
		CHECK_INT(len, strlen(cases[i].data));
		CHECK_STR(b, cases[i].data);
		free(b);
		struct stat st;
		CHECK_INT(stat(p, &st), 0);
		CHECK_INT(st.st_mode & 07777, cases[i].mode);
	}
	/* Without fsync: the same content and mode. */
	CHECK_INT(safefile_write(p, "no sync", 7, 0640, 0, err, sizeof err), 0);
	char *s = slurp(p);
	CHECK_STR(s, "no sync");
	free(s);
	char list[512];
	names(d, list, sizeof list);
	CHECK_STR(list, "state.json");
}

/* Binary data, longer than one read, comes back byte for byte. */
TEST(read_binary)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "bin");
	size_t n = 300000;
	unsigned char *data = malloc(n);
	REQUIRE(data);
	for (size_t i = 0; i < n; i++)
		data[i] = (unsigned char)(i * 7 + i / 251);
	char err[512];
	CHECK_INT(safefile_write(p, data, n, 0600, 1, err, sizeof err), 0);
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), 0);
	CHECK_INT(len, n);
	CHECK(b && memcmp(b, data, n) == 0);
	CHECK(b && b[n] == '\0');
	free(b);
	free(data);
}

TEST(symlink_refused)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *secret = path_in(d, "secret"), *link = path_in(d, "link.json");
	put(secret, "root's", 0600);
	CHECK_INT(symlink(secret, link), 0);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	errno = 0;
	CHECK_INT(safefile_read(link, 0, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	CHECK_INT(errno, ELOOP);
	snprintf(want, sizeof want, "%s: too many levels of symbolic links (not a plain file?)", link);
	CHECK_STR(err, want);
	CHECK_INT(safefile_open(link, 0, err, sizeof err), -1);
	CHECK_STR(err, want);
}

TEST(fifo_refused)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *fifo = path_in(d, "fifo");
	CHECK_INT(mkfifo(fifo, 0600), 0);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	/* With no writer, a blocking open would hang here: the test's timeout would fail it. */
	errno = 0;
	CHECK_INT(safefile_read(fifo, 0, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	CHECK_INT(errno, EINVAL);
	snprintf(want, sizeof want, "%s is not a plain file", fifo);
	CHECK_STR(err, want);
}

TEST(directory_refused)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read(d, 0, &b, &len, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is not a plain file", d);
	CHECK_STR(err, want);
}

TEST(missing_file)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "missing");
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	errno = 0;
	CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), -1);
	CHECK_INT(errno, ENOENT);
	/* Go: &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}. */
	snprintf(want, sizeof want, "open %s: file does not exist", p);
	CHECK_STR(err, want);
	/* err may be NULL; errno still tells. */
	errno = 0;
	CHECK_INT(safefile_read(p, 0, &b, &len, NULL, 0), -1);
	CHECK_INT(errno, ENOENT);
}

/* A file of the limit is read whole; a longer one is refused rather than cut. */
TEST(over_max_refused)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "db.json");
	put(p, "12345", 0600);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read(p, 5, &b, &len, err, sizeof err), 0);
	CHECK_STR(b, "12345");
	free(b);
	b = NULL;
	errno = 0;
	CHECK_INT(safefile_read(p, 4, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	CHECK_INT(errno, EFBIG);
	snprintf(want, sizeof want, "%s is over 4 bytes", p);
	CHECK_STR(err, want);
}

/* Without a max, the limit is 16 MiB (a sparse file: nothing is written to disk). */
TEST(default_max_16mib)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "big");
	int fd = open(p, O_WRONLY | O_CREAT, 0600);
	REQUIRE(fd >= 0);
	CHECK_INT(ftruncate(fd, (off_t)SAFEFILE_MAX_DEFAULT), 0);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), 0);
	CHECK_INT(len, SAFEFILE_MAX_DEFAULT);
	free(b);
	b = NULL;
	CHECK_INT(ftruncate(fd, (off_t)SAFEFILE_MAX_DEFAULT + 1), 0);
	close(fd);
	CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	snprintf(want, sizeof want, "%s is over 16777216 bytes", p);
	CHECK_STR(err, want);
}

/* A crash between the temporary file's write and the rename leaves that file behind: the
 * target keeps its old content, and the next write is not disturbed by the leftover. */
TEST(crash_before_rename_keeps_target)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json"), *left = path_in(d, ".users.json-AbC123");
	char err[512];
	CHECK_INT(safefile_write(p, "old\n", 4, 0600, 1, err, sizeof err), 0);
	put(left, "new, half writ", 0600);
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), 0);
	CHECK_STR(b, "old\n");
	free(b);
	CHECK_INT(safefile_write(p, "newer\n", 6, 0600, 1, err, sizeof err), 0);
	char *s = slurp(p);
	CHECK_STR(s, "newer\n");
	free(s);
	s = slurp(left);
	CHECK_STR(s, "new, half writ");
	free(s);
}

/* The temporary file is ".BASE-XXXXXX" in the target's directory: a failed rename (over a
 * directory) shows it is created there, and that it is removed again. */
TEST(write_failures_leave_nothing)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[512], want[1024];
	const char *missing = path_in(d, "missing/f");
	errno = 0;
	CHECK_INT(safefile_write(missing, "x", 1, 0600, 1, err, sizeof err), -1);
	CHECK_INT(errno, ENOENT);
	/* As os.CreateTemp: the open's error, with the name tried. */
	snprintf(want, sizeof want, "open %s/missing/.f-", d);
	CHECK(strncmp(err, want, strlen(want)) == 0);
	CHECK_STR(err + strlen(want) + 6, ": no such file or directory");

	const char *adir = path_in(d, "adir");
	CHECK_INT(mkdir(adir, 0700), 0);
	put(path_in(d, "adir/x"), "", 0600);
	CHECK_INT(safefile_write(adir, "x", 1, 0600, 1, err, sizeof err), -1);
	snprintf(want, sizeof want, "rename %s/.adir-", d);
	CHECK(strncmp(err, want, strlen(want)) == 0);
	/* As os.Rename: a directory at the path is "file exists". */
	snprintf(want, sizeof want, " %s: file exists", adir);
	CHECK(strlen(err) > strlen(want) && strcmp(err + strlen(err) - strlen(want), want) == 0);
	CHECK_INT(strlen(err) - strlen(want), strlen("rename ") + strlen(d) + strlen("/.adir-XXXXXX"));
	char list[512];
	names(d, list, sizeof list);
	CHECK_STR(list, "adir");
	names(adir, list, sizeof list);
	CHECK_STR(list, "x");
}

/* A symbolic link at the path is replaced by a plain file; its target is untouched. */
TEST(write_replaces_symlink)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *target = path_in(d, "target"), *link = path_in(d, "link");
	put(target, "keep", 0600);
	CHECK_INT(symlink(target, link), 0);
	char err[512];
	CHECK_INT(safefile_write(link, "new", 3, 0600, 1, err, sizeof err), 0);
	char *s = slurp(target);
	CHECK_STR(s, "keep");
	free(s);
	struct stat st;
	CHECK_INT(lstat(link, &st), 0);
	CHECK(S_ISREG(st.st_mode));
	s = slurp(link);
	CHECK_STR(s, "new");
	free(s);
}

TEST(read_private)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	put(p, "{}", 0600);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read_private(p, 0, NULL, &b, &len, err, sizeof err), 0);
	CHECK_STR(b, "{}");
	free(b);
	b = NULL;

	CHECK_INT(chmod(p, 0640), 0);
	errno = 0;
	CHECK_INT(safefile_read_private(p, 0, NULL, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	CHECK_INT(errno, EACCES);
	snprintf(want, sizeof want, "%s can be read by others (mode 0640); want 0600", p);
	CHECK_STR(err, want);
	CHECK_INT(safefile_read_private(p, 0, ": it holds password hashes; want 0600", &b, &len,
					err, sizeof err), -1);
	snprintf(want, sizeof want,
		 "%s can be read by others (mode 0640): it holds password hashes; want 0600", p);
	CHECK_STR(err, want);
	CHECK_INT(chmod(p, 0604), 0);
	CHECK_INT(safefile_read_private(p, 0, NULL, &b, &len, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s can be read by others (mode 0604); want 0600", p);
	CHECK_STR(err, want);

	/* As the Go code: the link's own mode (lstat) is checked first. */
	const char *secret = path_in(d, "secret"), *link = path_in(d, "link.json");
	put(secret, "root's", 0600);
	CHECK_INT(symlink(secret, link), 0);
	CHECK_INT(safefile_read_private(link, 0, NULL, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	snprintf(want, sizeof want, "%s can be read by others (mode 0777); want 0600", link);
	CHECK_STR(err, want);

	const char *missing = path_in(d, "missing");
	errno = 0;
	CHECK_INT(safefile_read_private(missing, 0, NULL, &b, &len, err, sizeof err), -1);
	CHECK_INT(errno, ENOENT);
	snprintf(want, sizeof want, "lstat %s: no such file or directory", missing);
	CHECK_STR(err, want);

	/* The limit and the plain-file checks still apply. */
	CHECK_INT(chmod(p, 0600), 0);
	CHECK_INT(safefile_read_private(p, 1, NULL, &b, &len, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is over 1 bytes", p);
	CHECK_STR(err, want);
	const char *fifo = path_in(d, "fifo");
	CHECK_INT(mkfifo(fifo, 0600), 0);
	CHECK_INT(safefile_read_private(fifo, 0, NULL, &b, &len, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is not a plain file", fifo);
	CHECK_STR(err, want);
}

/* read_alone refuses a file with another name (a hard link to root's file). */
TEST(read_alone)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "notice.txt"), *other = path_in(d, "other");
	put(p, "hello", 0600);
	char err[512], want[1024];
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read_alone(p, 0, &b, &len, err, sizeof err), 0);
	CHECK_STR(b, "hello");
	free(b);
	b = NULL;
	CHECK_INT(link(p, other), 0);
	errno = 0;
	CHECK_INT(safefile_read_alone(p, 0, &b, &len, err, sizeof err), -1);
	CHECK(b == NULL);
	CHECK_INT(errno, EINVAL);
	snprintf(want, sizeof want, "%s has other names (a hard link)", p);
	CHECK_STR(err, want);
	/* safefile_read does not mind. */
	CHECK_INT(safefile_read(p, 0, &b, &len, err, sizeof err), 0);
	free(b);
}

/* Rename puts a written file in place; a failed rename is an error and leaves the file. */
TEST(rename)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *tmp = path_in(d, ".new-1"), *dst = path_in(d, "settings.json");
	put(tmp, "new\n", 0600);
	put(dst, "old\n", 0600);
	char err[512], want[1024];
	CHECK_INT(safefile_rename(tmp, dst, 1, err, sizeof err), 0);
	char *s = slurp(dst);
	CHECK_STR(s, "new\n");
	free(s);
	CHECK(access(tmp, F_OK) != 0 && errno == ENOENT);
	put(tmp, "x", 0600);
	const char *bad = path_in(d, "missing/f");
	CHECK_INT(safefile_rename(tmp, bad, 1, err, sizeof err), -1);
	snprintf(want, sizeof want, "rename %s %s: no such file or directory", tmp, bad);
	CHECK_STR(err, want);
	CHECK_INT(access(tmp, F_OK), 0);
	/* A directory at the path, even an empty one (which rename(2) would replace). */
	const char *empty = path_in(d, "empty");
	CHECK_INT(mkdir(empty, 0700), 0);
	CHECK_INT(safefile_rename(tmp, empty, 1, err, sizeof err), -1);
	CHECK_INT(errno, EEXIST);
	snprintf(want, sizeof want, "rename %s %s: file exists", tmp, empty);
	CHECK_STR(err, want);
	struct stat st;
	CHECK(stat(empty, &st) == 0 && S_ISDIR(st.st_mode));
	/* tmp missing as well: its error comes first, as in Go. */
	CHECK_INT(unlink(tmp), 0);
	CHECK_INT(safefile_rename(tmp, empty, 1, err, sizeof err), -1);
	snprintf(want, sizeof want, "rename %s %s: no such file or directory", tmp, empty);
	CHECK_STR(err, want);
}

/* A bare name: the temporary file is "./.NAME-XXXXXX", as os.CreateTemp(".", ...) names it,
 * and the directory flushed is ".". A doubled slash is the same directory. */
TEST(bare_name_and_double_slash)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[512], want[1024];
	REQUIRE(chdir(d) == 0);
	CHECK_INT(safefile_write("plain.json", "1", 1, 0600, 1, err, sizeof err), 0);
	char *s = slurp("plain.json");
	CHECK_STR(s, "1");
	free(s);
	CHECK_INT(safefile_write("nodir/x", "1", 1, 0600, 1, err, sizeof err), -1);
	CHECK(strncmp(err, "open nodir/.x-", 14) == 0);
	CHECK_INT(mkdir("sub", 0700), 0);
	CHECK_INT(safefile_write("sub//f", "2", 1, 0600, 1, err, sizeof err), 0);
	s = slurp("sub/f");
	CHECK_STR(s, "2");
	free(s);
	CHECK_INT(mkdir("ro", 0500), 0);
	if (geteuid() != 0) {
		CHECK_INT(safefile_write("ro//f", "3", 1, 0600, 1, err, sizeof err), -1);
		snprintf(want, sizeof want, "open ro/.f-");
		CHECK(strncmp(err, want, strlen(want)) == 0);
		CHECK_STR(err + strlen(want) + 6, ": permission denied");
	}
	CHECK_INT(mkdir("ro2", 0500), 0);
	REQUIRE(chdir("ro2") == 0);
	if (geteuid() != 0) {
		CHECK_INT(safefile_write("g", "4", 1, 0600, 1, err, sizeof err), -1);
		CHECK(strncmp(err, "open ./.g-", 10) == 0);
		CHECK_STR(err + 10 + 6, ": permission denied");
	}
}

/* A short err buffer is cut, and still a string. */
TEST(short_err_buffer)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[8], want[8];
	char *b = NULL;
	size_t len = 0;
	CHECK_INT(safefile_read(path_in(d, "missing"), 0, &b, &len, err, sizeof err), -1);
	snprintf(want, sizeof want, "open %s", d);
	CHECK_STR(err, want);
}

TEST(errstr)
{
	CHECK_STR(safefile_errstr(ENOENT), "no such file or directory");
	CHECK_STR(safefile_errstr(ELOOP), "too many levels of symbolic links");
	CHECK_STR(safefile_errstr(EACCES), "permission denied");
	CHECK_STR(safefile_errstr(ENOSPC), "no space left on device");
	CHECK_STR(safefile_errstr(EISDIR), "is a directory");
}

/* safefile_clean and safefile_join: Go's filepath.Clean and Join (cases from Go's
 * path/filepath tests). */
TEST(clean_and_join_as_go)
{
	static const char *const cases[][2] = {
		{"", "."}, {"abc", "abc"}, {"abc/def", "abc/def"}, {"a/b/c", "a/b/c"}, {".", "."},
		{"..", ".."}, {"../..", "../.."}, {"../../abc", "../../abc"}, {"/abc", "/abc"},
		{"/", "/"}, {"abc/", "abc"}, {"abc/def/", "abc/def"}, {"a/b/c/", "a/b/c"},
		{"./", "."}, {"../", ".."}, {"../../", "../.."}, {"/abc/", "/abc"},
		{"abc//def//ghi", "abc/def/ghi"}, {"//abc", "/abc"}, {"///abc", "/abc"},
		{"//abc//", "/abc"}, {"abc//", "abc"}, {"abc/./def", "abc/def"},
		{"/./abc/def", "/abc/def"}, {"abc/.", "abc"}, {"abc/def/ghi/../jkl", "abc/def/jkl"},
		{"abc/def/../ghi/../jkl", "abc/jkl"}, {"abc/def/..", "abc"}, {"abc/def/../..", "."},
		{"/abc/def/../..", "/"}, {"abc/def/../../..", ".."}, {"/abc/def/../../..", "/"},
		{"abc/def/../../../ghi/jkl/../../../mno", "../../mno"}, {"/../abc", "/abc"},
		{"abc/./../def", "def"}, {"abc//./../def", "def"}, {"abc/../../././../def", "../../def"},
	};
	char out[256];
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		safefile_clean(out, sizeof out, cases[i][0]);
		if (!CHECK_STR(out, cases[i][1]))
			fprintf(stderr, "  Clean(\"%s\")\n", cases[i][0]);
	}
	safefile_join(out, sizeof out, "/a/b//", "passwd");
	CHECK_STR(out, "/a/b/passwd");
	safefile_join(out, sizeof out, "", "x");
	CHECK_STR(out, "x");
	safefile_join(out, sizeof out, "d", "");
	CHECK_STR(out, "d");
	safefile_join(out, sizeof out, "a/..", "../b");
	CHECK_STR(out, "../b");
	safefile_clean(out, 4, "abcdef");
	CHECK_STR(out, "abc");
}
