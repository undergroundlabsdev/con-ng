/* SPDX-License-Identifier: GPL-2.0-only */
/* scp: the recovery account's shell on pipes, as console/cmd/con-recovery-shell's tests. */
#include "t.h"

#include <fcntl.h>
#include <stdbool.h>

#include "rstore.h"
#include "scp.h"

static const char *dir;
static char got[70000], errs[4096];
static size_t ngot;

/* The shell in a process of its own: *w its stdin, *r its stdout. */
static pid_t start(const char *cmd, int *w, int *r)
{
	int i[2], o[2];
	char e[4200];
	snprintf(e, sizeof e, "%s.err", dir);
	if (pipe(i) != 0 || pipe(o) != 0)
		return -1;
	pid_t p = fork();
	if (p == 0) {
		dup2(i[0], 0);
		dup2(o[1], 1);
		dup2(open(e, O_WRONLY | O_CREAT | O_TRUNC, 0600), 2);
		for (int f = 3; f < 20; f++)
			close(f);
		char c[4096];
		snprintf(c, sizeof c, "%s", cmd);
		char *av[] = {(char *)(uintptr_t)"con-recovery-shell", (char *)(uintptr_t)"-c", c, NULL};
		_exit(scp_shell(3, av, dir));
	}
	close(i[0]);
	close(o[1]);
	*w = i[1];
	*r = o[0];
	return p;
}

static int over(pid_t p)
{
	int st = -1;
	waitpid(p, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* Fed input whole, then its end: the exit status, what it said in got and errs. */
static int shell_n(const char *cmd, const char *input, size_t n)
{
	int w, r;
	dir = dir != NULL ? dir : t_tmpdir();
	signal(SIGPIPE, SIG_IGN);
	pid_t p = start(cmd, &w, &r);
	pid_t feed = fork();
	if (feed == 0) {
		close(r);
		while (n > 0) {
			ssize_t k = write(w, input, n);
			if (k <= 0)
				break;
			input += k;
			n -= (size_t)k;
		}
		_exit(0);
	}
	close(w);
	ngot = 0;
	for (ssize_t k; ngot < sizeof got - 1 && (k = read(r, got + ngot, sizeof got - 1 - ngot)) > 0;)
		ngot += (size_t)k;
	got[ngot] = '\0';
	close(r);
	waitpid(feed, NULL, 0);
	int rc = over(p);
	char e[4200];
	snprintf(e, sizeof e, "%s.err", dir);
	int fd = open(e, O_RDONLY);
	ssize_t k = read(fd, errs, sizeof errs - 1);
	errs[k < 0 ? 0 : k] = '\0';
	close(fd);
	unlink(e);
	return rc;
}
#define SHELL(cmd, in) shell_n(cmd, in, sizeof(in) - 1)
#define GOT(s) CHECK(ngot == sizeof(s) - 1 && memcmp(got, s, ngot) == 0)

static bool has(const char *name, const char *text)
{
	char p[4400], b[4096] = "";
	snprintf(p, sizeof p, "%s/%s", dir, name);
	int fd = open(p, O_RDONLY);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, b, sizeof b - 1);
	close(fd);
	return n == (ssize_t)strlen(text) && strcmp(b, text) == 0;
}

/* The entries in the store, temporary files included. */
static int entries(void)
{
	char c[4400];
	snprintf(c, sizeof c, "ls -A '%s' | wc -l", dir);
	FILE *f = popen(c, "r");
	int n = -1;
	if (fscanf(f, "%d", &n) != 1)
		n = -1;
	pclose(f);
	return n;
}

static void put(const char *name, const char *text)
{
	char p[4400];
	dir = dir != NULL ? dir : t_tmpdir();
	snprintf(p, sizeof p, "%s/%s", dir, name);
	int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	REQUIRE(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
	close(fd);
}

TEST(takes)
{
	static const char *const stores[] = {".", "/", "files", "/files", "files/", "/files/"};
	char c[100];
	for (int i = 0; i < 6; i++) {
		snprintf(c, sizeof c, "scp -t %s", stores[i]);
		CHECK_INT(SHELL(c, "C0644 5 a.bin\nhello\0"), 0);
		GOT("\0\0\0");
		CHECK(has("a.bin", "hello") && entries() == 1);
	}
	static const char *const flags[] = {"scp -v -p -d -t .", "scp -vpt .", "scp -p -t -- .", "scp  -t  ."};
	for (int i = 0; i < 4; i++) {
		CHECK_INT(SHELL(flags[i], "T1700000000 0 1700000000 0\nC0600 0 empty\n\0T1 0 2 0\nC0755 3 b\nabc\0"), 0);
		GOT("\0\0\0\0\0\0\0");
		CHECK(has("empty", "") && has("b", "abc"));
	}
	static const char *const names[] = {"r-confg", "/r-confg", "files/r-confg", "/files/r-confg"};
	for (int i = 0; i < 4; i++) {
		snprintf(c, sizeof c, "scp -t %s", names[i]);
		put("r-confg", "old");
		CHECK_INT(SHELL(c, "C0644 3 x\nabc\0"), 0);
		CHECK(has("r-confg", "abc") && !has("x", "abc"));
	}
}

TEST(refuses_targets)
{
	static const char *const bad[] = {"../x", "sub/x", ".hidden", "files/../x", "files//x", "a'b"};
	char c[100];
	for (int i = 0; i < 6; i++) {
		snprintf(c, sizeof c, "scp -t %s", bad[i]);
		CHECK_INT(SHELL(c, "C0644 3 x\nabc\0"), 1);
		CHECK(strncmp(got, "\001scp: ", 6) == 0 && got[ngot - 1] == '\n' && entries() == 0);
	}
	CHECK_INT(SHELL("scp -d -t f", "C0644 3 x\nabc\0"), 1);
	CHECK_STR(got, "\001scp: f: not a directory\n");
	CHECK_INT(SHELL("scp -t .", "D0755 0 sub\nE\n"), 1);
	GOT("\0\001scp: directories are not taken\n\001scp: directories are not taken\n");
	CHECK_INT(SHELL("scp -t .", "C0644 3 ../x\nC0644 1 ok\n1\0"), 1); /* on to the next */
	CHECK(has("ok", "1") && entries() == 1);
	CHECK_INT(SHELL("scp -t .", "C0644 3 a\0b\n"), 1);
	CHECK_INT(entries(), 1);
}

TEST(protocol_errors)
{
	static const struct { const char *in, *says; } t[] = {
		{"X\n", "expected control record"}, {"C0644\n", "bad mode"}, {"C06\n", "bad mode"},
		{"C0944 1 a\n", "bad mode"}, {"C06444 1 a\n", "mode not delimited"},
		{"C0644 1\n", "size not delimited"}, {"C0644 -1 a\n", "bad size"}, {"C0644 1x a\n", "bad size"},
		{"C0644 99999999999999999999 a\n", "bad size"}, {"T1 0 2\n", "bad times"},
		{"T1 0 2 0 \n", "bad times"}, {"C0644 1", "lost connection"}, {"C0644 1 a\nxy", "no end of data"},
	};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		char w[200];
		CHECK_INT(shell_n("scp -t .", t[i].in, strlen(t[i].in)), 1);
		snprintf(w, sizeof w, "\001scp: protocol error: %s\n", t[i].says);
		size_t n = strlen(w);
		if (ngot < n || memcmp(got + ngot - n, w, n) != 0) {
			fprintf(stderr, "%s: said %s\n", t[i].in, got + 1);
			CHECK(!"the error");
		}
		CHECK_INT(entries(), 0);
	}
	static char l[5000];
	memset(l, 'C', sizeof l);
	CHECK_INT(shell_n("scp -t .", l, sizeof l), 1);
	CHECK(strstr(got + 1, "line too long") != NULL);
	CHECK_INT(SHELL("scp -t .", "C0644 9 a\nabc"), 1); /* cut off */
	CHECK_INT(entries(), 0);
	CHECK_INT(SHELL("scp -t .", "C0644 3 a\nabc\001read error\nC0644 1 b\nx\0"), 1);
	CHECK(has("b", "x") && entries() == 1);
	CHECK_INT(SHELL("scp -t .", "\001gone\nC0644 1 c\nx\0"), 1);
	CHECK(has("c", "x"));
}

TEST(sends)
{
	put("f", "hello");
	put("-n", "dash");
	static const char *const n[] = {"f", "/f", "files/f", "/files/f"};
	char c[100];
	for (int i = 0; i < 4; i++) {
		snprintf(c, sizeof c, "scp -v -f %s", n[i]);
		CHECK_INT(SHELL(c, "\0\0\0"), 0);
		GOT("C0644 5 f\nhello\0");
	}
	CHECK_INT(SHELL("scp -f -- -n", "\0\0\0"), 0);
	GOT("C0644 4 -n\ndash\0");
	CHECK_INT(SHELL("scp -f gone", "\0"), 1);
	CHECK_STR(got, "\001scp: gone: no such file\n");
	char p[4400];
	snprintf(p, sizeof p, "%s/ln", dir);
	REQUIRE(symlink("/etc/passwd", p) == 0);
	CHECK_INT(SHELL("scp -f ln", "\0"), 1);
	CHECK_STR(got, "\001scp: ln: not a file of the store\n");
	CHECK_INT(SHELL("scp -f ../etc/passwd", "\0"), 1);
	CHECK_INT(SHELL("scp -f f", "\0\001"), 1); /* the receiver does not want it */
	GOT("C0644 5 f\n");
}

TEST(refuses_others)
{
	static const char *const t[] = {"", "sh", "scp", "scp -t", "scp -f", "scp -t -f x", "scp -r -t .",
					"scp -t a b", "scp f", "scp -t . ; id", "/bin/scp -t ."};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		CHECK_INT(SHELL(t[i], ""), 1);
		CHECK_STR(errs, "this account only takes scp and sftp to the recovery store\n");
		CHECK_INT(ngot, 0);
	}
	char a[] = "con-recovery-shell";
	char *av[] = {a, NULL};
	CHECK_INT(scp_shell(1, av, dir), 1); /* a login */
}

/* A signal or a client gone in the middle leaves nothing; what was stored stays. */
TEST(cut_off)
{
	int w, r;
	char b[4];
	dir = t_tmpdir();
	for (int i = 0; i < 4; i++) {
		static const int sig[] = {SIGTERM, SIGHUP, SIGINT, 0};
		pid_t p = start("scp -t .", &w, &r);
		static const char in[] = "C0644 1 kept\nx\0C0644 100 half\nabc";
		REQUIRE(write(w, in, sizeof in - 1) == (ssize_t)sizeof in - 1);
		for (int k = 0; k < 4; k++)
			REQUIRE(read(r, b, 1) == 1); /* the go-ahead for the second is out */
		CHECK_INT(entries(), 2);
		if (sig[i] != 0)
			kill(p, sig[i]);
		else
			close(w);
		CHECK_INT(over(p), 1);
		CHECK(entries() == 1 && has("kept", "x"));
		if (sig[i] != 0)
			close(w);
		close(r);
	}
}

/* OpenSSH's own client, speaking scp (-O), where this machine has one. */
TEST(openssh_client)
{
	if (system("command -v scp > /dev/null 2>&1") != 0)
		return;
	char s[9000], me[4096];
	ssize_t n = readlink("/proc/self/exe", me, sizeof me - 1);
	REQUIRE(n > 0);
	me[n] = '\0';
	dir = t_tmpdir();
	snprintf(s, sizeof s, "%s/store", dir);
	mkdir(s, 0700);
	snprintf(s, sizeof s,
		 "cd '%s' && printf '#!/bin/sh\\nfor c; do :; done\\nT_SCP_CMD=\"$c\" T_SCP_DIR=%s/store exec %s\\n' > ssh && "
		 "chmod 755 ssh && head -c 300000 /dev/urandom > big && "
		 "scp -O -q -S ./ssh big recovery@unit:/ && scp -O -q -S ./ssh recovery@unit:big back && "
		 "cmp big back && cmp big store/big",
		 dir, dir, me);
	CHECK(system(s) == 0);
}

/* Run by that client's "ssh": this binary is the shell. */
__attribute__((constructor(101))) static void as_shell(void)
{
	char *c = getenv("T_SCP_CMD"), *d = getenv("T_SCP_DIR");
	if (c == NULL || d == NULL)
		return;
	char a0[] = "con-recovery-shell", a1[] = "-c";
	char *av[] = {a0, a1, c, NULL};
	_exit(scp_shell(3, av, d));
}
