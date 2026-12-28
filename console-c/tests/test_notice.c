/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * notice: console/internal/notice's cases, with notice.Check's own results in
 * tests/fixtures/notice/check.txt (made by the Go code: the text, then the kept text or the
 * error), and notice_test.go's TestReadWrite; notice_copy as con-consoled's noticeCopy (its
 * runs as a program are in test_consoled's transcript).
 * Generator: tools/opengear/fixture-gen/accounts (its README says how to run it again).
 */
#include "t.h"

#define TFIX_DIR "notice"
#include "tfix.h"

#include <stdbool.h>

#include "notice.h"

static char *uq(const char *q, size_t *len)
{
	size_t cap = strlen(q) + 8;
	char *out = malloc(cap);
	long n = unquote(q, out, cap);
	if (!CHECK(n >= 0)) {
		out[0] = '\0';
		n = 0;
	}
	*len = (size_t)n;
	return out;
}

TEST(check_as_go)
{
	char *text = slurp(fixture("check.txt"), NULL);
	REQUIRE(text != NULL);
	int n = 0;
	for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
		if (line[0] == '#')
			continue;
		char *kind = strchr(line, '\t');
		REQUIRE(kind != NULL);
		*kind++ = '\0';
		char *res = strchr(kind, '\t');
		REQUIRE(res != NULL);
		*res++ = '\0';
		size_t inlen, wantlen;
		char *in = uq(line, &inlen), *want = uq(res, &wantlen);
		if (strcmp(kind, "default") == 0) {
			CHECK_STR(notice_default, want);
		} else {
			char *out = NULL, err[256] = "";
			int rc = notice_check(in, inlen, &out, err, sizeof err);
			bool ok = strcmp(kind, "ok") == 0;
			if (!CHECK_INT(rc, ok ? 0 : -1) || !CHECK_STR(ok ? out : err, want))
				fprintf(stderr, "  case %s\n", line);
			free(out);
		}
		free(in);
		free(want);
		n++;
	}
	CHECK_INT(n, 49);
	free(text);
}

/* notice_test.go's TestReadWrite. */
TEST(read_write_ensure)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[256];
	char *got = notice_read(d);
	CHECK_STR(got, notice_default);
	free(got);
	CHECK_INT(notice_ensure(d, err, sizeof err), 0);
	CHECK(same_bytes(path_in(d, NOTICE_FILE), notice_default, strlen(notice_default), "default"));
	struct stat st;
	CHECK(stat(path_in(d, NOTICE_FILE), &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK_INT(notice_write(d, "Private.\r\n", 10, err, sizeof err), 0);
	got = notice_read(d);
	CHECK_STR(got, "Private.\n");
	free(got);
	CHECK_INT(notice_ensure(d, err, sizeof err), 0);
	got = notice_read(d);
	CHECK_STR(got, "Private.\n");
	free(got);
	CHECK_INT(notice_write(d, "bad \x1b", 5, err, sizeof err), -1);
	CHECK_STR(err, "the notice may hold only plain letters, digits, punctuation and spaces (ASCII), tabs and line breaks");
	got = notice_read(d);
	CHECK_STR(got, "Private.\n");
	free(got);
	CHECK_INT(notice_write(d, "", 0, err, sizeof err), 0);
	got = notice_read(d);
	CHECK_STR(got, "");
	free(got);
	/* a file someone put there by hand that does not pass: nothing of it is shown */
	put(path_in(d, NOTICE_FILE), "x\x1b[31m", 7, 0600);
	got = notice_read(d);
	CHECK_STR(got, "");
	free(got);
	/* never through a link; Ensure leaves the link alone */
	unlink(path_in(d, NOTICE_FILE));
	put(path_in(d, "other"), "secret\n", 7, 0600);
	REQUIRE(symlink(path_in(d, "other"), path_in(d, NOTICE_FILE)) == 0);
	got = notice_read(d);
	CHECK_STR(got, "");
	free(got);
	CHECK_INT(notice_ensure(d, err, sizeof err), 0);
	CHECK(lstat(path_in(d, NOTICE_FILE), &st) == 0 && S_ISLNK(st.st_mode));
	CHECK(same_bytes(path_in(d, "other"), "secret\n", 7, "other"));
	/* no temporary files left */
	CHECK_INT(nfiles(d), 2);
}

/* A notice over the cap that CRLFs bring within it is kept (the cap is counted after them);
 * NUL bytes are refused, not cut. */
TEST(lengths_and_nul)
{
	char *out = NULL, err[256];
	char in[3 * 1024];
	for (int i = 0; i < 1024; i++)
		memcpy(in + 3 * i, "a\r\n", 3);
	/* 3072 bytes, 2048 once the CRLFs are LFs: too many lines, not too long */
	CHECK_INT(notice_check(in, sizeof in, &out, err, sizeof err), -1);
	CHECK_STR(err, "the notice has 1024 lines, at most 20");
	CHECK_INT(notice_check("a\0b", 3, &out, err, sizeof err), -1);
	CHECK_STR(err, "the notice may hold only plain letters, digits, punctuation and spaces (ASCII), tabs and line breaks");
	CHECK_INT(notice_check("ab", 2, &out, err, sizeof err), 0);
	CHECK_STR(out, "ab\n");
	free(out);
}

/* TestLength: the longest notice is kept, read and copied; one byte more is not. */
TEST(longest)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[256], in[NOTICE_MAX_LEN + 8];
	const char *out = path_in(d, "copy");
	for (int n = NOTICE_MAX_LEN - 1; n <= NOTICE_MAX_LEN + 1; n++) {
		memset(in, 'a', (size_t)n);
		in[n] = '\n';
		in[n + 1] = '\0';
		bool ok = n <= NOTICE_MAX_LEN;
		CHECK_INT(notice_write(d, in, (size_t)n, err, sizeof err), ok ? 0 : -1); /* bare */
		CHECK_INT(notice_write(d, in, (size_t)n + 1, err, sizeof err), ok ? 0 : -1);
		if (!ok)
			CHECK_STR(err, "the notice is 2049 bytes, at most 2048");
		put(path_in(d, NOTICE_FILE), in, (size_t)n + 1, 0600);
		char *got = notice_read(d);
		CHECK_STR(got, ok ? in : "");
		free(got);
		CHECK_INT(notice_copy(d, out, err, sizeof err), 0);
		CHECK(same_bytes(out, in, ok ? (size_t)n + 1 : 0, "copy"));
	}
}

/* noticeCopy: an empty copy for anything wrong with the notice, mode 0644 whatever the
 * umask; a hard link is refused. */
TEST(copy)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char err[512];
	const char *out = path_in(d, "notice.copy");
	struct stat st;
	CHECK_INT(notice_copy(d, out, err, sizeof err), 0); /* none: empty, not the default */
	CHECK(same_bytes(out, "", 0, "empty"));
	CHECK(stat(out, &st) == 0 && (st.st_mode & 0777) == 0644);
	put(path_in(d, NOTICE_FILE), "Hi.  \r\n\r\n", 9, 0600);
	CHECK_INT(notice_copy(d, out, err, sizeof err), 0);
	CHECK(same_bytes(out, "Hi.\n", 4, "Hi"));
	REQUIRE(link(path_in(d, NOTICE_FILE), path_in(d, "hard")) == 0);
	CHECK_INT(notice_copy(d, out, err, sizeof err), 0);
	CHECK(same_bytes(out, "", 0, "hard link"));
	unlink(path_in(d, "hard"));
	REQUIRE(mkfifo(path_in(d, "fifo"), 0600) == 0);
	unlink(path_in(d, NOTICE_FILE));
	REQUIRE(rename(path_in(d, "fifo"), path_in(d, NOTICE_FILE)) == 0);
	CHECK_INT(notice_copy(d, out, err, sizeof err), 0); /* a pipe does not block it */
	CHECK(same_bytes(out, "", 0, "pipe"));
	char nodir[4096];
	snprintf(nodir, sizeof nodir, "%s/none/copy", d);
	CHECK_INT(notice_copy(d, nodir, err, sizeof err), -1);
	char want[4096];
	snprintf(want, sizeof want, "open %s/none/.notice-", d);
	CHECK(strncmp(err, want, strlen(want)) == 0);
	CHECK(strstr(err, ": no such file or directory") != NULL);
}
