/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * t.h: the console-c tests' harness. A test file includes it once, defines its tests with
 * TEST(name) { ... } and has no main: t.h brings one.
 *
 *   TEST(write_then_read) {
 *       const char *d = t_tmpdir();
 *       CHECK(d != NULL);
 *       CHECK_INT(f(1), 2);
 *       CHECK_STR(err, "x is not a plain file");
 *       REQUIRE(p != NULL);      (a failed REQUIRE ends the test)
 *   }
 *
 * Each test runs in a child process of its own (a crash or a timeout fails that test only)
 * with umask 077, in the order of the file. A failed CHECK prints file:line and the values
 * and the test goes on; the test fails. t_tmpdir() is a fresh directory for the test,
 * removed after it.
 *
 * The binary runs every test, or those named on its command line; it exits 0 when all
 * passed (or was skipped: t_skip). T_TIMEOUT (seconds, default 120: qemu-user is slow) bounds each test; T_TMPDIR
 * is where the tests' directories go (t_tmpbase).
 */
#ifndef CONSOLE_C_TESTS_T_H
#define CONSOLE_C_TESTS_T_H

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define T_MAX_TESTS 256
/* Not every test file uses every helper. */
#define T_FN static __attribute__((unused))

#ifdef __SANITIZE_THREAD__
/* In libc's place: the open in libc's own is one ThreadSanitizer does not see, so it takes the
 * new file's number for that of a file another thread has just closed, and reports a race that
 * is none. */
int mkostemp(char *tmpl, int flags)
{
	static unsigned next;
	char *x = tmpl + strlen(tmpl) - 6;
	for (int tries = 0; tries < 1000; tries++) {
		unsigned v = ((unsigned)getpid() * 4099u + __atomic_fetch_add(&next, 1, __ATOMIC_RELAXED)) % 1000000u;
		for (int i = 5; i >= 0; i--, v /= 10)
			x[i] = (char)('0' + v % 10);
		int fd = open(tmpl, O_RDWR | O_CREAT | O_EXCL | flags, 0600);
		if (fd >= 0 || errno != EEXIST)
			return fd;
	}
	return -1;
}
#endif

struct t_test {
	const char *name;
	void (*fn)(void);
};

static struct t_test t_tests[T_MAX_TESTS];
static int t_ntests;
static int t_failed;          /* in the child: this test has failed */
static char t_dir[4096];      /* in the child: the test's directory, once made */

T_FN void t_register(const char *name, void (*fn)(void))
{
	if (t_ntests == T_MAX_TESTS) {
		fprintf(stderr, "t.h: more than %d tests in one file\n", T_MAX_TESTS);
		abort();
	}
	t_tests[t_ntests].name = name;
	t_tests[t_ntests].fn = fn;
	t_ntests++;
}

/* The test's function is t_test_NAME, so a test may be named as a libc function. */
#define TEST(name)                                                                    \
	static void t_test_##name(void);                                              \
	__attribute__((constructor)) static void t_reg_##name(void)                   \
	{                                                                             \
		t_register(#name, t_test_##name);                                     \
	}                                                                             \
	static void t_test_##name(void)

T_FN int t_check(int ok, const char *file, int line, const char *what)
{
	if (!ok) {
		fprintf(stderr, "%s:%d: CHECK(%s) failed\n", file, line, what);
		t_failed = 1;
	}
	return ok;
}

T_FN int t_check_str(const char *a, const char *b, const char *file, int line,
		       const char *ea, const char *eb)
{
	if (a == NULL || b == NULL ? a != b : strcmp(a, b) != 0) {
		fprintf(stderr, "%s:%d: CHECK_STR(%s, %s) failed:\n  got  \"%s\"\n  want \"%s\"\n",
			file, line, ea, eb, a ? a : "(null)", b ? b : "(null)");
		t_failed = 1;
		return 0;
	}
	return 1;
}

T_FN int t_check_int(long long a, long long b, const char *file, int line,
		       const char *ea, const char *eb)
{
	if (a != b) {
		fprintf(stderr, "%s:%d: CHECK_INT(%s, %s) failed: got %lld, want %lld\n",
			file, line, ea, eb, a, b);
		t_failed = 1;
		return 0;
	}
	return 1;
}

#define CHECK(cond) t_check(!!(cond), __FILE__, __LINE__, #cond)
#define CHECK_STR(a, b) t_check_str((a), (b), __FILE__, __LINE__, #a, #b)
#define CHECK_INT(a, b) t_check_int((long long)(a), (long long)(b), __FILE__, __LINE__, #a, #b)
#define REQUIRE(cond)                                                                 \
	do {                                                                          \
		if (!CHECK(cond))                                                     \
			return;                                                       \
	} while (0)

/* Where the tests' directories go: T_TMPDIR if set; else memory (/dev/shm), if it can be
 * used, has room and lets programs run (some tests make some); else TMPDIR or /tmp. The code under test flushes every settings file
 * and its directory to the disk, as it must on a unit: a test that saves a thousand files
 * waits for a busy disk thousands of times, and nothing here needs what it wrote to last. */
T_FN const char *t_tmpbase(void)
{
	const char *base = getenv("T_TMPDIR");
	if (base != NULL && base[0] != '\0')
		return base;
	struct statvfs v;
	if (access("/dev/shm", W_OK | X_OK) == 0 && statvfs("/dev/shm", &v) == 0 &&
	    (v.f_flag & ST_NOEXEC) == 0 && (unsigned long long)v.f_bavail * v.f_frsize >= 64ULL << 20)
		return "/dev/shm";
	base = getenv("TMPDIR");
	return base != NULL && base[0] != '\0' ? base : "/tmp";
}

/* The test's own directory (made on the first call; the same path after). NULL, with a
 * failed test, if it cannot be made. */
T_FN const char *t_tmpdir(void)
{
	if (t_dir[0] == '\0') {
		const char *base = t_tmpbase();
		int n = snprintf(t_dir, sizeof t_dir, "%s/console-c-test.XXXXXX", base);
		if (n < 0 || (size_t)n >= sizeof t_dir || mkdtemp(t_dir) == NULL) {
			fprintf(stderr, "t_tmpdir: %s: %s\n", t_dir, strerror(errno));
			t_dir[0] = '\0';
			t_failed = 1;
			return NULL;
		}
	}
	return t_dir;
}

/* A test may leave a directory it cannot read: open each again before the removal. */
T_FN int t_open_up(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)ftw;
	if (flag == FTW_D || flag == FTW_DNR || (st != NULL && S_ISDIR(st->st_mode)))
		chmod(path, 0700);
	return 0;
}

T_FN int t_rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	if (flag == FTW_DP)
		rmdir(path);
	else
		unlink(path);
	return 0;
}

/* The test cannot run here: it is listed as skipped, never as ok. */
#define T_SKIPPED 77
T_FN void t_skip(const char *why)
{
	fprintf(stderr, "  skipped: %s\n", why);
	fflush(NULL);
	_exit(T_SKIPPED);
}

/* Run one test in a child; 1 if it passed, -1 if it was skipped. The child writes its directory's name to the
 * pipe, so that the parent removes it whatever became of the child. */
T_FN int t_run(const struct t_test *t, unsigned timeout)
{
	int p[2];
	if (pipe(p) != 0) {
		perror("pipe");
		return 0;
	}
	fflush(NULL);
	pid_t pid = fork();
	if (pid < 0) {
		perror("fork");
		return 0;
	}
	if (pid == 0) {
		close(p[0]);
		umask(077);
		alarm(timeout);
		t->fn();
		if (t_dir[0] != '\0')
			(void)!write(p[1], t_dir, strlen(t_dir));
		fflush(NULL);
		exit(t_failed ? 1 : 0);
	}
	close(p[1]);
	/* First its end, then the pipe as it is: a process that the test left behind holds it open. */
	int status;
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	fcntl(p[0], F_SETFL, O_NONBLOCK);
	char dir[sizeof t_dir];
	size_t n = 0;
	for (;;) {
		ssize_t r = read(p[0], dir + n, sizeof dir - 1 - n);
		if (r > 0 && (n += (size_t)r) < sizeof dir - 1)
			continue;
		if (r < 0 && errno == EINTR)
			continue;
		break;
	}
	dir[n] = '\0';
	close(p[0]);
	if (dir[0] != '\0') {
		nftw(dir, t_open_up, 16, FTW_PHYS);
		nftw(dir, t_rm_one, 16, FTW_DEPTH | FTW_PHYS);
	}
	if (WIFEXITED(status))
		return WEXITSTATUS(status) == T_SKIPPED ? -1 : WEXITSTATUS(status) == 0;
	if (WIFSIGNALED(status))
		fprintf(stderr, "%s: killed by signal %d%s\n", t->name, WTERMSIG(status),
			WTERMSIG(status) == SIGALRM ? " (the test took too long: T_TIMEOUT)" : "");
	return 0;
}

int main(int argc, char **argv)
{
	unsigned timeout = 120;
	const char *e = getenv("T_TIMEOUT");
	if (e != NULL && atoi(e) > 0)
		timeout = (unsigned)atoi(e);
	int failed = 0, ran = 0, skipped = 0;
	for (int i = 0; i < t_ntests; i++) {
		if (argc > 1) {
			int named = 0;
			for (int a = 1; a < argc; a++)
				named |= strcmp(argv[a], t_tests[i].name) == 0;
			if (!named)
				continue;
		}
		ran++;
		int rc = t_run(&t_tests[i], timeout);
		if (rc > 0) {
			printf("ok   %s\n", t_tests[i].name);
		} else if (rc < 0) {
			printf("skip %s\n", t_tests[i].name);
			skipped++;
		} else {
			printf("FAIL %s\n", t_tests[i].name);
			failed++;
		}
	}
	if (ran == 0) {
		fprintf(stderr, "%s: no test ran\n", argv[0]);
		return 1;
	}
	if (skipped > 0)
		printf("%s: %d skipped\n", argv[0], skipped);
	printf("%s: %d of %d passed\n", argv[0], ran - failed - skipped, ran);
	return failed ? 1 : 0;
}

#endif
