/* SPDX-License-Identifier: GPL-2.0-only */
/* upfiles: con-uplink's directory looked at and emptied, whatever is in it and whoever is at
 * work there meanwhile. */
#include "t.h"

#include <dirent.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/syscall.h>

#include "upfiles.h"

static char dir[2200], away[2200], err[600];

static void file(const char *d, const char *name, size_t n)
{
	char p[4600];
	snprintf(p, sizeof p, "%s/%s", d, name);
	int fd = open(p, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	if (fd < 0 || ftruncate(fd, (off_t)n) != 0)
		perror(p);
	close(fd);
}

static int count(const char *d)
{
	int n = 0;
	DIR *l = opendir(d);
	while (l != NULL && readdir(l) != NULL)
		n++;
	if (l != NULL)
		closedir(l);
	return n - 2;
}

static void up(void)
{
	snprintf(dir, sizeof dir, "%s/up", t_tmpdir());
	snprintf(away, sizeof away, "%s/away", t_tmpdir());
	mkdir(dir, 0700);
	mkdir(away, 0700);
	file(away, "users.json", 5);
}

static int64_t in(int ms) { return upfiles_now() + ms; }

static void deep(int levels)
{
	int at = open(dir, O_RDONLY | O_DIRECTORY);
	for (int i = 0; i < levels; i++) {
		if (mkdirat(at, "d", 0700) != 0)
			perror("d");
		int next = openat(at, "d", O_RDONLY | O_DIRECTORY);
		close(at);
		at = next;
	}
	close(at);
}

/* The worst moment: "swapped", just looked at as a directory, is a link when it is opened. */
int __real_openat(int at, const char *name, int flags, ...);
int __wrap_openat(int at, const char *name, int flags, ...);
static int swaps;

int __wrap_openat(int at, const char *name, int flags, ...)
{
	if (strcmp(name, "swapped") == 0 && swaps-- > 0)
		syscall(SYS_renameat2, at, name, at, "other", 2u /* RENAME_EXCHANGE */);
	return __real_openat(at, name, flags, 0600);
}

TEST(a_link_at_the_worst_moment)
{
	char p[4600];
	unsigned long kb;
	int n;
	up();
	for (int turn = 0; turn < 3; turn++) {
		snprintf(p, sizeof p, "%s/swapped", dir);
		CHECK_INT(mkdir(p, 0700), 0);
		file(p, "users.json", 1);
		snprintf(p, sizeof p, "%s/other", dir);
		CHECK_INT(symlink(away, p), 0);
		swaps = 1;
		if (turn < 2)
			CHECK_INT(upfiles_clear(dir, turn == 0, in(5000), err, sizeof err), 0);
		else
			CHECK_INT(upfiles_look(dir, &kb, &n, err, sizeof err), 0);
		CHECK_INT(swaps, 0);
		CHECK_INT(count(dir), turn < 2 ? 0 : 2);
		CHECK_INT(count(away), 1);
	}
}

TEST(everything_goes)
{
	char p[4600];
	unsigned long kb;
	int n;
	up();
	deep(20000);
	static const char *const odd[] = {".hid", "..odd", "x y", "-rf", "a\nb", "mothership.json"};
	for (int i = 0; i < 6; i++)
		file(dir, odd[i], 10);
	snprintf(p, sizeof p, "%s/link", dir);
	CHECK_INT(symlink(away, p), 0);
	snprintf(p, sizeof p, "%s/shut", dir);
	mkdir(p, 0700);
	for (int i = 0; i < 300; i++) {
		char f[20];
		snprintf(f, sizeof f, "f%d", i);
		file(p, f, 0);
	}
	chmod(p, 0);
	CHECK_INT(upfiles_look(dir, &kb, &n, err, sizeof err), 0);
	CHECK_INT(n, UPFILES_NAMES + 1);
	chmod(dir, 0);
	CHECK_INT(upfiles_clear(dir, true, in(60000), err, sizeof err), 0);
	CHECK_INT(count(dir), 0);
	CHECK_INT(count(away), 1);
	CHECK(upfiles_clear("/no such", true, in(1000), err, sizeof err) != 0);
	CHECK_STR(err, "/no such: no such file or directory");
}

TEST(the_enrolment_stays)
{
	char p[4600];
	up();
	for (int i = 0; upfiles_kept[i] != NULL; i++)
		file(dir, upfiles_kept[i], 100);
	file(dir, "mothership-cert-before.pem", 100); /* con-uplink's alone, but it stays */
	file(dir, "big", 100000);
	file(dir, ".mothership-key.pem-Ab12Cd", 10);
	deep(3);
	CHECK_INT(upfiles_clear(dir, false, in(5000), err, sizeof err), 0);
	CHECK_INT(count(dir), 7);
	/* the names alone do not count */
	snprintf(p, sizeof p, "%s/mothership.json", dir);
	unlink(p);
	CHECK_INT(symlink(away, p), 0);
	file(dir, "mothership-tags.json", UPFILES_MOST + 1);
	snprintf(p, sizeof p, "%s/mothership-db.json", dir);
	unlink(p);
	mkdir(p, 0700);
	file(p, "mothership.json", 1);
	CHECK_INT(upfiles_clear(dir, false, in(5000), err, sizeof err), 0);
	CHECK_INT(count(dir), 4);
	CHECK_INT(count(away), 1);
}

TEST(look_counts)
{
	unsigned long kb = 9;
	int n = 9;
	up();
	CHECK_INT(upfiles_look(dir, &kb, &n, err, sizeof err), 0);
	CHECK_INT(n, 0);
	CHECK_INT(kb, 0);
	char p[4600], b[4096] = "x";
	snprintf(p, sizeof p, "%s/data", dir);
	int fd = open(p, O_CREAT | O_WRONLY, 0600);
	for (int i = 0; i < 50; i++)
		CHECK_INT(write(fd, b, sizeof b), sizeof b);
	fsync(fd); /* counted once written, on some filesystems */
	close(fd);
	deep(5);
	CHECK_INT(upfiles_look(dir, &kb, &n, err, sizeof err), 0);
	CHECK_INT(n, 6);
	CHECK(kb >= 200 && kb < 300);
	CHECK(upfiles_look("/no such", &kb, &n, err, sizeof err) != 0);
}

/* Directories become links to another, and back, all the time. */
TEST(nothing_elsewhere)
{
	up();
	for (int i = 0; i < 300; i++) {
		char f[20];
		snprintf(f, sizeof f, "x%d", i);
		file(away, f, 0);
	}
	for (int turn = 0; turn < 20; turn++) {
		enum { PAIRS = 8 };
		static char many[PAIRS][4600], other[PAIRS][4600];
		for (int k = 0; k < PAIRS; k++) {
			snprintf(many[k], sizeof many[k], "%s/many%d", dir, k);
			snprintf(other[k], sizeof other[k], "%s/other%d", dir, k);
			mkdir(many[k], 0700);
			for (int i = 0; i < 20; i++) {
				char f[20];
				snprintf(f, sizeof f, "x%d", i);
				file(many[k], f, 0);
			}
			CHECK_INT(symlink(away, other[k]), 0);
		}
		pid_t p[PAIRS];
		for (int k = 0; k < PAIRS; k++)
			if ((p[k] = fork()) == 0)
				for (;;)
					if (syscall(SYS_renameat2, AT_FDCWD, many[k], AT_FDCWD, other[k], 2u) == 0)
						sched_yield();
		usleep(5000);
		int rc = upfiles_clear(dir, true, in(20000), err, sizeof err);
		for (int k = 0; k < PAIRS; k++) {
			kill(p[k], SIGKILL);
			waitpid(p[k], NULL, 0);
		}
		CHECK_INT(rc, 0);
		CHECK_INT(count(dir), 0);
		CHECK_INT(count(away), 301);
	}
}

/* Somebody who makes new names all the time costs the time given, no more. */
TEST(an_end_at_the_time)
{
	up();
	pid_t p = fork();
	if (p == 0)
		for (unsigned i = 0;; i++) {
			char f[20];
			snprintf(f, sizeof f, "n%u", i % 5000);
			file(dir, f, 0);
		}
	usleep(100000);
	int64_t t0 = upfiles_now();
	int rc = upfiles_clear(dir, true, in(500), err, sizeof err);
	CHECK(upfiles_now() - t0 < 3000);
	if (rc != 0)
		CHECK(strstr(err, "in the time there is") != NULL);
	kill(p, SIGKILL);
	waitpid(p, NULL, 0);
}

TEST(put_and_copy)
{
	char p[4600], to[2300], b[100];
	int io[2];
	up();
	REQUIRE(pipe(io) == 0);
	CHECK_INT(write(io[1], "KEY\n", 4), 4);
	close(io[1]);
	CHECK_INT(upfiles_put(dir, "mothership-key.pem", io[0], err, sizeof err), 0);
	close(io[0]);
	CHECK(upfiles_put(dir, "../users.json", 0, err, sizeof err) != 0);
	CHECK_STR(err, "../users.json is no file of an enrolment");
	int fd = open("/dev/zero", O_RDONLY);
	CHECK(upfiles_put(dir, "mothership-db.json", fd, err, sizeof err) != 0);
	close(fd);
	file(dir, "else", 3);
	snprintf(p, sizeof p, "%s/mothership-ca.pem", dir);
	snprintf(b, sizeof b, "/etc/passwd");
	CHECK_INT(symlink(b, p), 0);
	snprintf(p, sizeof p, "%s/mothership-cert.pem", dir);
	CHECK_INT(mkfifo(p, 0600), 0);
	snprintf(to, sizeof to, "%s/to", t_tmpdir());
	mkdir(to, 0700);
	CHECK_INT(upfiles_copy(dir, to, err, sizeof err), 0);
	CHECK_INT(count(to), 1);
	snprintf(p, sizeof p, "%s/mothership-key.pem", to);
	fd = open(p, O_RDONLY);
	CHECK_INT(read(fd, b, sizeof b), 4);
	close(fd);
}

/* A name is the account's choice, and the text goes to an administrator's terminal. */
TEST(no_control_characters)
{
	char err[300] = "";
	CHECK_INT(upfiles_put(t_tmpdir(), "a\033[2J\n\177\302\233b", 0, err, sizeof err), -1);
	CHECK_STR(err, "a?[2J????b is no file of an enrolment");
}

/* What give wrote, in b (ended by NUL); its return in *rc. */
static size_t given(const char *d, char *b, size_t room, int *rc)
{
	FILE *f = tmpfile();
	CHECK(f != NULL);
	*rc = upfiles_give(d, fileno(f), err, sizeof err);
	rewind(f);
	size_t n = fread(b, 1, room - 1, f);
	b[n] = '\0';
	fclose(f);
	return n;
}

static int taken(const char *d, const char *b, size_t n)
{
	FILE *f = tmpfile();
	CHECK(f != NULL && fwrite(b, 1, n, f) == n && fflush(f) == 0);
	rewind(f);
	int rc = upfiles_take(d, fileno(f), err, sizeof err);
	fclose(f);
	return rc;
}

static bool there(const char *d, const char *name, mode_t mode)
{
	char p[4600];
	struct stat st;
	snprintf(p, sizeof p, "%s/%s", d, name);
	return lstat(p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == mode;
}

/* An enrolment whole, from one account's directory to another's, by a pipe between them. */
TEST(given_and_taken)
{
	static const char all[] = "mothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCA"
				  "mothership-db.json 2\nDBmothership.json 2\n{}end\n";
	char b[4096], p[4600];
	int rc;
	up();
	file(dir, "mothership-tags.json", 7); /* not in what comes: it goes */
	file(dir, "mothership-key.pem", 7);
	file(dir, "mothership-cert-before.pem", 7); /* of the enrolment that was there */
	CHECK_INT(taken(dir, all, sizeof all - 1), 0);
	CHECK_INT(count(dir), 5);
	CHECK(there(dir, "mothership-key.pem", 0600) && there(dir, "mothership.json", 0600));
	CHECK(there(dir, "mothership-db.json", 0600));
	CHECK_INT(given(dir, b, sizeof b, &rc), sizeof all - 1);
	CHECK_INT(rc, 0);
	CHECK_STR(b, all);
	/* a link is no file of an enrolment; without one of the four it is not whole: nothing is given */
	snprintf(p, sizeof p, "%s/mothership-ca.pem", dir);
	unlink(p);
	CHECK_INT(symlink("/etc/passwd", p), 0);
	CHECK_INT(given(dir, b, sizeof b, &rc), 0);
	CHECK_INT(rc, -1);
}

/* Cut short, or made up: nothing is touched. */
TEST(a_bad_gift_changes_nothing)
{
	static const char *const bad[] = {
		"", "end\n", "mothership.json 2\n{}end\n",
		"mothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}",
		"mothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 9\n{}end\n",
		"mothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}end\nmore",
		"mothership-key.pem 3\nKEYmothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}end\n",
		"../x 1\nXmothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}end\n",
		"mothership-key.pem -1\nmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}end\n",
		"mothership-key.pem 99999999999\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}end\n",
	};
	up();
	file(dir, "mothership.json", 0);
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		CHECK(taken(dir, bad[i], strlen(bad[i])) != 0);
		CHECK_INT(count(dir), 1);
	}
	/* the SLC's limit is larger (-most) */
	size_t was = upfiles_most;
	upfiles_most = 3;
	static const char big[] = "mothership-key.pem 3\nKEYmothership-cert.pem 4\nCERTmothership-ca.pem 2\nCAmothership.json 2\n{}end\n";
	CHECK(taken(dir, big, sizeof big - 1) != 0);
	upfiles_most = was;
}
