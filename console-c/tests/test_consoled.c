/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * consoled: con-consoled's flags and commands. The program (con_consoled_main) runs in a
 * child process with stdin from a file and stderr (and stdout) to a file, umask 022.
 *
 *   transcript_as_go  tests/fixtures/accounts/transcript.txt: the Go con-consoled (GOARCH=386)
 *                     run step by step by the generator, with the actions on the files
 *                     between the steps; each step's exit status, stderr and files must be
 *                     the same here, run with -root-is-user=false (the SLC's store, the Go
 *                     code's; the default is the Opengear's). Where the texts differ on purpose (consoled.h) the Go
 *                     text is mapped: its usage is <USAGE> in the file and C's usage is
 *                     made <USAGE>; its list of commands in "unknown command" is C's. The
 *                     random part of a temporary file's name is masked on both sides, and
 *                     crypt hashes in shadow are HASH (the generator's mask).
 *   the rest          what Go has no case for: the Opengear's root (the default), the
 *                     password from a terminal, -first, bool flags.
 * Generator: tools/opengear/fixture-gen/accounts (its README says how to run it again).
 */
#include "t.h"

#define TFIX_DIR "accounts"
#include "tfix.h"

#include <ftw.h>
#include <stdarg.h>
#include <sys/wait.h>
#include <termios.h>

#include "consoled.h"
#include "crypt6.h"
#include "gojson.h"
#include "recoverycmd.h"
#include "usbdef.h"
#include "users.h"

static const char c_usage[] =
	"usage: con-consoled -state DIR -ports PATTERN [-first N] [-attach-socket PATH] [-ended FILE] [-pam-socket PATH] [-mothership-socket PATH] [-uplink-user NAME] [-uplink-state DIR] [-uplink-status PATH] [-web-socket PATH] [-web-files DIR] [-proxy-dir DIR] [-user NAME] [-logs DIR] [-logs-max MB]\n"
	"       con-consoled -state DIR [-accounts-out DIR] (passwd USER | keys USER | role USER admin|user | deluser USER | password-policy [KEY NUMBER ...] | accounts)\n";

static const char go_commands[] =
	"(list, passwd USER, ports USER all|none|1-4,9, keys USER [off], role USER admin|user, deluser USER, login-servers [off], ssh-passwords [on|off], password-policy [KEY NUMBER ...], accounts, net ..., cert install|show, crypto show|default, policy [KEY VALUE], panel-settings [KEY on|off], tftp ..., recovery-env, recovery-record)";
static const char c_commands[] =
	"(list, passwd USER, ports USER all|none|1-4,9, keys USER [off], role USER admin|user, deluser USER, login-servers [off], ssh-passwords [on|off], password-policy [KEY NUMBER ...], accounts)";

static const char base_passwd[] =
	"root:x:0:0:root:/root:/bin/sh\nsshd:x:100:101:SSH privilege separation:/var/empty:/bin/false\nconsoled:x:1000:1001::/:/bin/false\n";
static const char base_group[] =
	"root:x:0:\nwheel:x:10:root\ndialout:x:18:consoled\nsshd:x:101:\nconsole:x:1001:\n";
static const char base_shadow[] = "root:*:::::::\nsshd:*:::::::\nconsoled:*:::::::\n";
static const char key_a[] =
	"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh a@x";

/* ---- running the program ---- */

struct run {
	int code;     /* the exit status, or 128 + the signal */
	struct buf err;
};

/* Run con-consoled with argv (NULL-terminated) and stdin (len bytes; or the terminal tty
 * when tty is not NULL) in a child. */
static void run_prog(const char *dir, char *const *argv, const char *in, size_t len,
		     const char *tty, struct run *r)
{
	char inpath[4096], errpath[4096];
	snprintf(inpath, sizeof inpath, "%s/.stdin", dir);
	snprintf(errpath, sizeof errpath, "%s/.stderr", dir);
	put(inpath, in, len, 0600);
	fflush(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		int e = open(errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		int i;
		if (tty != NULL) {
			setsid();
			i = open(tty, O_RDWR);
		} else {
			i = open(inpath, O_RDONLY);
		}
		if (e < 0 || i < 0)
			_exit(99);
		dup2(i, 0);
		dup2(e, 1);
		dup2(e, 2);
		close(i);
		close(e);
		umask(022);
		int argc = 0;
		while (argv[argc] != NULL)
			argc++;
		int rc = con_consoled_main(argc, (char **)argv);
		fflush(NULL);
		_exit(rc);
	}
	int st = 0;
	waitpid(pid, &st, 0);
	r->code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
	size_t n;
	char *e = slurp(errpath, &n);
	memset(&r->err, 0, sizeof r->err);
	buf_add(&r->err, e ? e : "", e ? n : 0);
	buf_str(&r->err);
	free(e);
	unlink(inpath);
	unlink(errpath);
}

/* Run with the arguments given (NULL-terminated, after the program's name). */
static void run_args(const char *dir, const char *in, struct run *r, ...)
{
	char *argv[64];
	int n = 0;
	argv[n++] = "con-consoled";
	va_list ap;
	va_start(ap, r);
	for (const char *a; (a = va_arg(ap, const char *)) != NULL && n < 63;)
		argv[n++] = (char *)a;
	va_end(ap);
	argv[n] = NULL;
	run_prog(dir, argv, in, strlen(in), NULL, r);
}

/* ---- text helpers ---- */

/* s with each from replaced by to, into b. */
static void replace_all(struct buf *b, const char *s, size_t len, const char *from, const char *to)
{
	size_t fl = strlen(from);
	for (size_t i = 0; i < len;) {
		if (fl > 0 && i + fl <= len && memcmp(s + i, from, fl) == 0) {
			buf_adds(b, to);
			i += fl;
		} else {
			buf_add(b, s + i++, 1);
		}
	}
	buf_str(b);
}

/* The random part of the temporary files' names as "*". */
static void mask_tmp(struct buf *b, const char *s, size_t len)
{
	static const char *const prefixes[] = {"/.notice-", "/.new-", "/.root-hash-"};
	for (size_t i = 0; i < len;) {
		bool hit = false;
		for (size_t k = 0; k < 3 && !hit; k++) {
			size_t pl = strlen(prefixes[k]);
			if (i + pl <= len && memcmp(s + i, prefixes[k], pl) == 0) {
				buf_add(b, s + i, pl);
				i += pl;
				while (i < len && ((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'z') ||
						   (s[i] >= 'A' && s[i] <= 'Z')))
					i++;
				buf_adds(b, "*");
				hit = true;
			}
		}
		if (!hit)
			buf_add(b, s + i++, 1);
	}
	buf_str(b);
}

/* The generator's mask: a line's second field that starts with "$" is HASH. */
static void mask_hashes(struct buf *b, const char *s, size_t len)
{
	size_t i = 0;
	while (i < len) {
		size_t e = i;
		while (e < len && s[e] != '\n')
			e++;
		if (e < len)
			e++;
		const char *c1 = memchr(s + i, ':', e - i);
		if (c1 != NULL && (size_t)(c1 + 1 - s) < e && c1[1] == '$') {
			const char *c2 = memchr(c1 + 1, ':', (size_t)(s + e - (c1 + 1)));
			buf_add(b, s + i, (size_t)(c1 + 1 - (s + i)));
			buf_adds(b, "HASH");
			if (c2 != NULL)
				buf_add(b, c2, (size_t)(s + e - c2));
			else if (s[e - 1] == '\n')
				buf_adds(b, "\n");
		} else {
			buf_add(b, s + i, e - i);
		}
		i = e;
	}
	buf_str(b);
}

static char *uq(const char *q, size_t *len)
{
	size_t cap = strlen(q) + 8;
	char *out = malloc(cap);
	long n = unquote(q, out, cap);
	if (!CHECK(n >= 0)) {
		out[0] = '\0';
		n = 0;
	}
	if (len)
		*len = (size_t)n;
	return out;
}

static void subst_t(struct buf *b, const char *s, const char *t)
{
	replace_all(b, s, strlen(s), "$T", t);
}

static int rm_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	if (flag == FTW_DP)
		rmdir(path);
	else
		unlink(path);
	return 0;
}

static void mkdirs(const char *path, mode_t mode)
{
	char p[4096];
	snprintf(p, sizeof p, "%s", path);
	for (char *s = p + 1; *s; s++)
		if (*s == '/') {
			*s = '\0';
			mkdir(p, 0755);
			*s = '/';
		}
	mkdir(p, mode);
	chmod(p, mode);
}

/* One of the generator's actions, its paths under t. */
static void act(const char *a, const char *t)
{
	char *f[8] = {0};
	char *line = strdup(a);
	int n = 0;
	f[n++] = line;
	for (char *p = line; *p && n < 8; p++)
		if (*p == ' ') {
			*p = '\0';
			f[n++] = p + 1;
			if (strcmp(f[0], "put") == 0 && n == 4)
				break; /* the content may hold spaces */
		}
	struct buf p1 = {0}, p2 = {0};
	subst_t(&p1, f[1], t);
	if (n > 2)
		subst_t(&p2, f[2], t);
	if (strcmp(f[0], "put") == 0) {
		size_t len;
		char *data = uq(f[3], &len);
		put(p1.p, data, len, (mode_t)strtoul(f[2], NULL, 8));
		chmod(p1.p, (mode_t)strtoul(f[2], NULL, 8));
		free(data);
	} else if (strcmp(f[0], "rm") == 0) {
		nftw(p1.p, rm_one, 16, FTW_DEPTH | FTW_PHYS);
	} else if (strcmp(f[0], "symlink") == 0) {
		CHECK(symlink(p1.p, p2.p) == 0);
	} else if (strcmp(f[0], "link") == 0) {
		CHECK(link(p1.p, p2.p) == 0);
	} else if (strcmp(f[0], "mkdir") == 0) {
		mkdirs(p1.p, (mode_t)strtoul(f[2], NULL, 8));
	} else if (strcmp(f[0], "chmod") == 0) {
		CHECK(chmod(p1.p, (mode_t)strtoul(f[2], NULL, 8)) == 0);
	} else {
		fprintf(stderr, "unknown action %s\n", a);
		CHECK(0);
	}
	buf_free(&p1);
	buf_free(&p2);
	free(line);
}

/* A hash as accounts_root_hash makes one. */
static bool new_hash_form(const char *h, size_t len)
{
	return len == 15 + 16 + 1 + 86 + 1 && strncmp(h, "$6$rounds=2500$", 15) == 0 && h[31] == '$' &&
	       h[len - 1] == '\n';
}

/* ---- the Go program's transcript ---- */

TEST(transcript_as_go)
{
	char *text = slurp(fixture("transcript.txt"), NULL);
	REQUIRE(text != NULL);
	const char *t = t_tmpdir();
	REQUIRE(t);
	umask(022);
	char *argv[64];
	int argc = 0, nsteps = 0, lineno = 0;
	struct buf in = {0};
	struct run r = {0};
	char where[256] = "";
	for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
		lineno++;
		if (line[0] == '#')
			continue;
		char *tab = strchr(line, '\t');
		const char *rest = tab ? tab + 1 : "";
		if (tab)
			*tab = '\0';
		if (strcmp(line, "act") == 0) {
			act(rest, t);
		} else if (strcmp(line, "run") == 0) {
			argc = 0;
			argv[argc++] = strdup("con-consoled");
			/* the SLC's store, as the Go code's (root is not a user) */
			argv[argc++] = strdup("-root-is-user=false");
			char *p = (char *)rest;
			while (*p && argc < 63) {
				char *e = strchr(p, '\t');
				if (e)
					*e = '\0';
				char *a = uq(p, NULL);
				struct buf b = {0};
				subst_t(&b, a, t);
				argv[argc++] = strdup(b.p ? b.p : "");
				buf_free(&b);
				free(a);
				p = e ? e + 1 : p + strlen(p);
			}
			argv[argc] = NULL;
			snprintf(where, sizeof where, "step %d (line %d): %s %s", nsteps + 1, lineno,
				 argc > 1 ? argv[argc - 2] : "", argc > 0 ? argv[argc - 1] : "");
		} else if (strcmp(line, "stdin") == 0) {
			buf_free(&in);
			size_t n;
			char *s = uq(rest, &n);
			buf_add(&in, s, n);
			free(s);
		} else if (strcmp(line, "stdinrep") == 0) {
			buf_free(&in);
			char *f2 = strchr(rest, '\t');
			*f2++ = '\0';
			char *f3 = strchr(f2, '\t');
			*f3++ = '\0';
			size_t n1, n3;
			char *unit = uq(rest, &n1), *tail = uq(f3, &n3);
			long count = strtol(f2, NULL, 10);
			for (long i = 0; i < count; i++)
				buf_add(&in, unit, n1);
			buf_add(&in, tail, n3);
			free(unit);
			free(tail);
		} else if (strcmp(line, "exit") == 0) {
			run_prog(t, argv, in.len ? in.p : "", in.len, NULL, &r);
			if (!CHECK_INT(r.code, atoi(rest)))
				fprintf(stderr, "  %s\n  stderr: %s\n", where, buf_str(&r.err));
		} else if (strcmp(line, "stderr") == 0) {
			size_t n;
			char *want = uq(rest, &n);
			struct buf w1 = {0}, w2 = {0}, g1 = {0}, g2 = {0}, g3 = {0};
			replace_all(&w1, want, n, go_commands, c_commands);
			struct buf w0 = w1; /* the store is on another medium here */
			w1 = (struct buf){0};
			replace_all(&w1, w0.p ? w0.p : "", w0.len, "no store: the log card is not mounted", RECOVERY_NO_STORE);
			buf_free(&w0);
			mask_tmp(&w2, w1.p ? w1.p : "", w1.len);
			replace_all(&g1, r.err.p ? r.err.p : "", r.err.len, t, "$T");
			replace_all(&g2, g1.p ? g1.p : "", g1.len, c_usage, "<USAGE>");
			mask_tmp(&g3, g2.p ? g2.p : "", g2.len);
			if (!CHECK_STR(buf_str(&g3), buf_str(&w2)))
				fprintf(stderr, "  %s\n", where);
			buf_free(&w1);
			buf_free(&w2);
			buf_free(&g1);
			buf_free(&g2);
			buf_free(&g3);
			free(want);
		} else if (strcmp(line, "file") == 0 || strcmp(line, "masked") == 0) {
			bool masked = line[0] == 'm';
			char *f2 = strchr(rest, '\t');
			*f2++ = '\0';
			char *f3 = strchr(f2, '\t');
			*f3++ = '\0';
			struct buf p = {0};
			subst_t(&p, rest, t);
			size_t wn, gn;
			char *want = uq(f3, &wn);
			char *got = slurp(p.p, &gn);
			struct stat st;
			if (!CHECK(got != NULL && lstat(p.p, &st) == 0)) {
				fprintf(stderr, "  %s: %s\n", where, rest);
			} else {
				if (!CHECK_INT(st.st_mode & 0777, strtol(f2, NULL, 8)))
					fprintf(stderr, "  %s: %s\n", where, rest);
				if (masked && strncmp(want, "$6$rounds=2500$", 15) == 0 && !strchr(want, ':')) {
					/* root's new hash: random */
					if (!CHECK(new_hash_form(got, gn)))
						fprintf(stderr, "  %s: %s: %s\n", where, rest, got);
				} else {
					struct buf g = {0};
					if (masked)
						mask_hashes(&g, got, gn);
					else
						buf_add(&g, got, gn);
					if (!CHECK_STR(buf_str(&g), want))
						fprintf(stderr, "  %s: %s\n", where, rest);
					buf_free(&g);
				}
			}
			free(got);
			free(want);
			buf_free(&p);
		} else if (strcmp(line, "nofile") == 0) {
			struct buf p = {0};
			subst_t(&p, rest, t);
			struct stat st;
			if (!CHECK(lstat(p.p, &st) != 0 && errno == ENOENT))
				fprintf(stderr, "  %s: %s is there\n", where, rest);
			buf_free(&p);
		} else if (strcmp(line, "end") == 0) {
			for (int i = 0; i < argc; i++)
				free(argv[i]);
			argc = 0;
			buf_free(&in);
			buf_free(&r.err);
			nsteps++;
		} else {
			fprintf(stderr, "transcript line %d: %s?\n", lineno, line);
			CHECK(0);
		}
	}
	CHECK(nsteps >= 172);
	free(text);
}

/* ---- the usage and the flags Go does not have ---- */

TEST(usage)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct run r;
	run_args(d, "", &r, NULL);
	CHECK_INT(r.code, 2);
	CHECK_STR(r.err.p, c_usage);
	buf_free(&r.err);
	run_args(d, "", &r, "--help", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, c_usage);
	buf_free(&r.err);
	/* no command is the service, which needs the ports */
	run_args(d, "", &r, "-state", d, NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "con-consoled: say which ports: -ports PATTERN (the serial ports)\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-sim", NULL);
	CHECK_INT(r.code, 2);
	struct buf want = {0};
	buf_adds(&want, "flag provided but not defined: -sim\n");
	buf_adds(&want, c_usage);
	CHECK_STR(r.err.p, buf_str(&want));
	buf_free(&want);
	buf_free(&r.err);
}

TEST(bool_flag)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024];
	snprintf(state, sizeof state, "%s/state", d);
	REQUIRE(mkdir(state, 0700) == 0);
	struct run r;
	static const char *const bad[] = {"maybe", "", "yes", "2", "tRUE"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		char arg[64], want[800];
		snprintf(arg, sizeof arg, "-root-is-user=%s", bad[i]);
		run_args(d, "", &r, "-state", state, arg, "accounts", NULL);
		CHECK_INT(r.code, 2);
		snprintf(want, sizeof want, "invalid boolean value \"%s\" for -root-is-user: parse error\n%s",
			 bad[i], c_usage);
		CHECK_STR(r.err.p, want);
		buf_free(&r.err);
	}
	/* -root-is-user takes no value of its own: the next word is the command */
	static const char *const off[] = {"-root-is-user=false", "-root-is-user=0", "-root-is-user=F",
					  "--root-is-user=FALSE", "-root-is-user=False", "-root-is-user=f"};
	for (size_t i = 0; i < sizeof off / sizeof off[0]; i++) {
		run_args(d, "pw\n", &r, "-state", state, off[i], "passwd", "root", NULL);
		CHECK_INT(r.code, 1);
		CHECK_STR(r.err.p, "con-users: \"root\" is one of the unit's own accounts and cannot be a user\n");
		buf_free(&r.err);
	}
	static const char *const on[] = {"-root-is-user", "-root-is-user=true", "-root-is-user=1",
					 "-root-is-user=t", "-root-is-user=T", "-root-is-user=TRUE",
					 "--root-is-user=True"};
	for (size_t i = 0; i < sizeof on / sizeof on[0]; i++) {
		run_args(d, "pw\n", &r, "-state", state, on[i], "passwd", "root", NULL);
		CHECK_INT(r.code, 0);
		CHECK_STR(r.err.p, i == 0 ? "root is new: an administrator\npassword set for root\n" : "new password for root\npassword set for root\n");
		buf_free(&r.err);
	}
	/* on by default (ruling R22) */
	run_args(d, "pw\n", &r, "-state", state, "passwd", "root", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "new password for root\npassword set for root\n");
	buf_free(&r.err);
	/* off, the store holding root is refused: not renumbered, not written */
	char users[1200], want[2048];
	snprintf(users, sizeof users, "%s/users.json", state);
	size_t blen;
	char *before = slurp(users, &blen);
	REQUIRE(before != NULL);
	run_args(d, "pw\n", &r, "-state", state, "-root-is-user=false", "passwd", "carol", NULL);
	CHECK_INT(r.code, 1);
	snprintf(want, sizeof want, "con-users: %s: user \"root\" is not a valid entry: root is the system's own account (a user only with -root-is-user)\n", users);
	CHECK_STR(r.err.p, want);
	buf_free(&r.err);
	CHECK(same_bytes(users, before, blen, "users.json before"));
	free(before);
}

/* -first N: port 1 is device N. */
TEST(listeners_first)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], pat[1024], conf[1024], gate[1024];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(pat, sizeof pat, "%s/ttyS%%d", d);
	snprintf(conf, sizeof conf, "%s/inetd.conf", d);
	snprintf(gate, sizeof gate, "%s/ssh-ports", d);
	REQUIRE(mkdir(state, 0700) == 0);
	put(path_in(d, "ttyS1"), "", 0, 0600);
	put(path_in(d, "ttyS2"), "", 0, 0600);
	struct run r;
	static const char head[] = "# SSH to the device ports: made by con-consoled listeners from the port settings.\n";
	run_args(d, "", &r, "-state", state, "-ports", pat, "listeners", conf, gate, NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(conf, head, strlen(head), "no ports"));
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "-ports", pat, "-first", "1", "listeners", conf, gate, NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "");
	static const char want[] =
		"# SSH to the device ports: made by con-consoled listeners from the port settings.\n"
		"3001\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 1\n"
		"3002\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate 2\n";
	CHECK(same_bytes(conf, want, strlen(want), "two ports"));
	CHECK(same_bytes(gate, "0BB9\n0BBA\n", 10, "gate"));
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "-ports", pat, "-first", "x", "listeners", conf, gate, NULL);
	CHECK_INT(r.code, 2);
	char w[1024];
	snprintf(w, sizeof w, "invalid value \"x\" for flag -first: parse error\n%s", c_usage);
	CHECK_STR(r.err.p, w);
	buf_free(&r.err);
	/* the device numbers in 64 bits: no overflow at the top of -first's range */
	run_args(d, "", &r, "-state", state, "-ports", pat, "-first", "2147483647", "listeners", conf,
		 gate, NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(conf, head, strlen(head), "no device 2147483647"));
	buf_free(&r.err);
	put(path_in(d, "ttyS2147483647"), "", 0, 0600);
	put(path_in(d, "ttyS2147483648"), "", 0, 0600);
	run_args(d, "", &r, "-state", state, "-ports", pat, "-first", "2147483647", "listeners", conf,
		 gate, NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(gate, "0BB9\n0BBA\n", 10, "past INT32_MAX"));
	buf_free(&r.err);
	/* a pattern with other % in it is taken as it is, never as a format */
	snprintf(pat, sizeof pat, "%s/%%s%%n%%d", d);
	put(path_in(d, "%s%n0"), "", 0, 0600);
	run_args(d, "", &r, "-state", state, "-ports", pat, "listeners", conf, gate, NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(gate, "0BB9\n", 5, "one port"));
	buf_free(&r.err);
}

/* The USB consoles' listeners after the serial ports', before the systems'; with a file that cannot
 * be read there are none, and the others are made. */
TEST(listeners_of_usb_consoles)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], pat[1024], conf[1024], gate[1024], p[1100], want[1300];
	struct run r;
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(pat, sizeof pat, "%s/ttyS%%d", d);
	snprintf(conf, sizeof conf, "%s/inetd.conf", d);
	snprintf(gate, sizeof gate, "%s/ssh-ports", d);
	REQUIRE(mkdir(state, 0700) == 0);
	put(path_in(d, "ttyS1"), "", 0, 0600);
	struct usbdef defs[2] = {{.n = 201, .what = "FTDI cable", .cable = true}, {.n = 202, .what = "FTDI cable", .cable = true}};
	for (int i = 0; i < 2; i++) {
		defs[i].id = (struct usbid){.vendor = "0403", .product = "6001", .iface = "00"};
		snprintf(defs[i].id.path, sizeof defs[i].id.path, "1-1.%d", i + 1);
		portcfg_default(&defs[i].cfg);
	}
	defs[1].cfg.ssh_port = 3001;
	struct buf b = {0};
	usbdefs_encode(&b, defs, 2);
	snprintf(p, sizeof p, "%s/usb-consoles.json", state);
	put(p, b.p, b.len, 0600);
	buf_free(&b);
	static const char systems[] = "{\"systems\":[{\"n\":101,\"name\":\"a\",\"host\":\"h\",\"tcp_port\":22,\"username\":\"a\",\"algorithms\":{}}]}";
	put(path_in(state, "systems.json"), systems, sizeof systems - 1, 0600);
	run_args(d, "", &r, "-state", state, "-ports", pat, "-first", "1", "listeners", conf, gate, NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "listeners: SSH to port 1 and USB-2 would both be on TCP port 3001: the serial port keeps it; USB-2 has no SSH listener\n");
	CHECK(same_bytes(gate, "0BB9\n0C81\n0C1D\n", 15, "gate"));
	buf_free(&r.err);
	put(p, "{", 1, 0600);
	run_args(d, "", &r, "-state", state, "-ports", pat, "-first", "1", "listeners", conf, gate, NULL);
	CHECK_INT(r.code, 0);
	snprintf(want, sizeof want, "listeners: the USB consoles: %s: unexpected end of JSON input; no SSH to them\n", p);
	CHECK_STR(r.err.p, want);
	CHECK(same_bytes(gate, "0BB9\n0C1D\n", 10, "gate"));
	buf_free(&r.err);
}

/* con-usb: a copy that takes the unit's place leaves the USB consoles in use, but for what is chosen (all of it:
 * test_restorepick); and whose logins are refused, by their rights on USB consoles too. */
TEST(settings_keep_and_refuse)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], other[1024], out[1024];
	struct run r;
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(other, sizeof other, "%s/other", d);
	snprintf(out, sizeof out, "%s/refused", d);
	REQUIRE(mkdir(state, 0700) == 0 && mkdir(other, 0700) == 0);
	static const char users[] = "{\"users\":[{\"name\":\"root\",\"hash\":\"x\",\"role\":\"admin\",\"ports\":null},"
				    "{\"name\":\"bob\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":null}]}";
	put(path_in(state, "users.json"), users, sizeof users - 1, 0600);
	put(path_in(other, "users.json"), users, sizeof users - 1, 0600);
	struct usbdef def = {.n = 201, .what = "x", .id = {.vendor = "0403", .product = "6001", .path = "1-1", .iface = "00"}};
	portcfg_default(&def.cfg);
	struct buf without = {0}, with = {0};
	usbdefs_encode(&without, &def, 1);
	REQUIRE(usbdef_give(&def, "bob", 2001, LEVEL_USE) == 0);
	usbdefs_encode(&with, &def, 1);
	put(path_in(state, "usb-consoles.json"), with.p, with.len, 0600);
	put(path_in(other, "usb-consoles.json"), without.p, without.len, 0600);
	run_args(d, "", &r, "-state", state, "refuse", out, other, NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(out, "bob\n", 4, "a right the other has not"));
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "settings-keep", other, "here", "usb-things", NULL);
	CHECK(r.code != 0 && strstr(r.err.p, "\"usb-things\": what else is restored is systems-settings, ") != NULL);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "settings-keep", other, NULL);
	CHECK(r.code != 0);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "settings-keep", other, "here", "usb-rights", NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(path_in(other, "usb-consoles.json"), without.p, without.len, "the copy's rights"));
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "settings-keep", other, "elsewhere", NULL);
	CHECK_INT(r.code, 0);
	CHECK(same_bytes(path_in(other, "usb-consoles.json"), with.p, with.len, "the unit's"));
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "refuse", out, other, NULL);
	CHECK(same_bytes(out, "", 0, "the same in both"));
	buf_free(&r.err);
	usbdef_free(&def);
	buf_free(&without);
	buf_free(&with);
}

/* ---- the Opengear's root (the default; -root-is-user=false is the SLC's store) ---- */

struct og {
	char state[1024], base[1024], out[1024], rh[1024];
};

static void og_setup(struct og *o, const char *d)
{
	snprintf(o->state, sizeof o->state, "%s/state", d);
	snprintf(o->base, sizeof o->base, "%s/base", d);
	snprintf(o->out, sizeof o->out, "%s/out", d);
	snprintf(o->rh, sizeof o->rh, "%s/root.hash", d);
	mkdir(o->state, 0700);
	mkdir(o->base, 0755);
	put(path_in(o->base, "passwd"), base_passwd, strlen(base_passwd), 0644);
	put(path_in(o->base, "group"), base_group, strlen(base_group), 0644);
	put(path_in(o->base, "shadow"), base_shadow, strlen(base_shadow), 0600);
}

static void og_run(const struct og *o, const char *d, const char *in, struct run *r,
		   const char *a1, const char *a2, const char *a3)
{
	run_args(d, in, r, "-state", o->state, "-accounts-out", o->out, "-accounts-base", o->base,
		 "-root-hash", o->rh, a1, a2, a3, NULL);
}

/* The hash the store holds for name. */
static void store_hash(const struct og *o, const char *name, char *out, size_t outlen, bool *mc,
		       enum role *role, unsigned *uid)
{
	struct store s;
	struct store_opts so = {.root_is_user = true};
	char err[512];
	out[0] = '\0';
	if (!CHECK(store_open(&s, path_in(o->state, "users.json"), &so, err, sizeof err) == 0))
		return;
	const struct user *u = store_lookup(&s, name);
	if (CHECK(u != NULL)) {
		snprintf(out, outlen, "%s", u->hash);
		if (mc)
			*mc = u->must_change;
		if (role)
			*role = u->role;
		if (uid)
			*uid = u->uid;
	}
	store_close(&s);
}

TEST(opengear_root)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct og o;
	og_setup(&o, d);
	struct run r;
	char hash[128], want[2048];
	enum role role;
	unsigned uid;
	bool mc;
	struct stat st;

	/* root made by passwd: an administrator, uid 0; the accounts give root its password */
	og_run(&o, d, "root pw\n", &r, "passwd", "root", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "root is new: an administrator\npassword set for root\n");
	buf_free(&r.err);
	store_hash(&o, "root", hash, sizeof hash, &mc, &role, &uid);
	CHECK(role == ROLE_ADMIN && uid == 0 && !mc);
	CHECK(same_bytes(path_in(o.out, "passwd"), base_passwd, strlen(base_passwd), "passwd"));
	snprintf(want, sizeof want, "root:%s:::::::\nsshd:*:::::::\nconsoled:*:::::::\n", hash);
	CHECK(same_bytes(path_in(o.out, "shadow"), want, strlen(want), "shadow"));
	/* the base's, and the recovery store's group (con-consoled writes there) */
	snprintf(want, sizeof want, "%srecovery:x:1990:consoled\n", base_group);
	CHECK(same_bytes(path_in(o.out, "group"), want, strlen(want), "group"));
	/* root's own hash file is not read nor made while the store has root */
	CHECK(lstat(o.rh, &st) != 0 && errno == ENOENT);

	/* a second user is an ordinary one */
	og_run(&o, d, "alice pw\n", &r, "passwd", "alice", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	store_hash(&o, "alice", hash, sizeof hash, NULL, &role, &uid);
	CHECK(role == ROLE_USER && uid == 2000);
	store_hash(&o, "root", hash, sizeof hash, NULL, &role, &uid);
	CHECK(role == ROLE_ADMIN && uid == 0);
	store_hash(&o, "alice", hash, sizeof hash, NULL, NULL, NULL);

	/* root stays: R13 */
	og_run(&o, d, "", &r, "deluser", "root", NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "con-users: root is the system's superuser (uid 0) and is kept\n");
	buf_free(&r.err);
	og_run(&o, d, "", &r, "role", "root", "user");
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "con-users: root is the system's superuser (uid 0) and stays an administrator\n");
	buf_free(&r.err);
	og_run(&o, d, "", &r, "role", "root", "admin");
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "root is now an administrator\n");
	buf_free(&r.err);
	store_hash(&o, "root", hash, sizeof hash, NULL, &role, &uid);
	CHECK(role == ROLE_ADMIN && uid == 0);

	/* root's keys */
	og_run(&o, d, key_a, &r, "keys", "root", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "1 key(s) set for root\n");
	buf_free(&r.err);
	snprintf(want, sizeof want, "%s\n", key_a);
	CHECK(same_bytes(path_in(o.out, "keys/root"), want, strlen(want), "keys/root"));

	/* while root must change its password: "*" (an administrator set it) */
	{
		struct store s;
		struct store_opts so = {.root_is_user = true};
		char err[512];
		REQUIRE(store_open(&s, path_in(o.state, "users.json"), &so, err, sizeof err) == 0);
		REQUIRE(store_set_password(&s, "root", "temp", true, err, sizeof err) == 0);
		store_close(&s);
	}
	og_run(&o, d, "", &r, "accounts", NULL, NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "");
	buf_free(&r.err);
	store_hash(&o, "alice", hash, sizeof hash, NULL, NULL, NULL);
	snprintf(want, sizeof want, "root:*:::::::\nsshd:*:::::::\nconsoled:*:::::::\nalice:%s::0:99999:7:::\n", hash);
	CHECK(same_bytes(path_in(o.out, "shadow"), want, strlen(want), "shadow, root must change"));
	/* passwd: root's own password, must_change ends */
	og_run(&o, d, "new\n", &r, "passwd", "root", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	char rhash[128];
	store_hash(&o, "root", rhash, sizeof rhash, &mc, NULL, NULL);
	CHECK(!mc);
	snprintf(want, sizeof want, "root:%s:::::::\nsshd:*:::::::\nconsoled:*:::::::\nalice:%s::0:99999:7:::\n", rhash, hash);
	CHECK(same_bytes(path_in(o.out, "shadow"), want, strlen(want), "shadow, root set"));
	CHECK(lstat(o.rh, &st) != 0 && errno == ENOENT);

	/* the reviewer's case (ruling R22): with -root-is-user=false the Opengear's store is
	 * refused by every command, byte for byte untouched, root never renumbered */
	char users[1200], lerr[2048];
	snprintf(users, sizeof users, "%s/users.json", o.state);
	snprintf(lerr, sizeof lerr, "con-users: %s: user \"root\" is not a valid entry: root is the system's own account (a user only with -root-is-user)\n", users);
	size_t blen;
	char *before = slurp(users, &blen);
	REQUIRE(before != NULL);
	static const char *const cmds[][3] = {{"passwd", "carol", NULL}, {"deluser", "root", NULL},
					      {"role", "root", "user"}, {"keys", "root", NULL}};
	for (size_t i = 0; i < sizeof cmds / sizeof cmds[0]; i++) {
		run_args(d, "pw\n", &r, "-state", o.state, "-root-is-user=false", cmds[i][0],
			 cmds[i][1], cmds[i][2], NULL);
		CHECK_INT(r.code, 1);
		CHECK_STR(r.err.p, lerr);
		buf_free(&r.err);
		CHECK(same_bytes(users, before, blen, "users.json before"));
	}
	free(before);
	/* and by default root is still root, uid 0, with its password */
	char now[128];
	store_hash(&o, "root", now, sizeof now, &mc, &role, &uid);
	CHECK(role == ROLE_ADMIN && uid == 0 && !mc);
	CHECK_STR(now, rhash);
	og_run(&o, d, "", &r, "accounts", NULL, NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	snprintf(want, sizeof want, "root:%s:::::::\nsshd:*:::::::\nconsoled:*:::::::\nalice:%s::0:99999:7:::\n", rhash, hash);
	CHECK(same_bytes(path_in(o.out, "shadow"), want, strlen(want), "shadow"));
}

/* The default (root a user), a store without root: root made later by passwd is an administrator even
 * though users exist; until then root's hash file gives root's line, as the Go code. */
TEST(opengear_root_made_later)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct og o;
	og_setup(&o, d);
	struct run r;
	og_run(&o, d, "pw\n", &r, "passwd", "alice", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "alice is new: an administrator (the first user)\npassword set for alice\n");
	buf_free(&r.err);
	size_t n;
	char *rh = slurp(o.rh, &n);
	CHECK(rh != NULL && new_hash_form(rh, n));
	char *shadow = slurp(path_in(o.out, "shadow"), NULL);
	CHECK(shadow != NULL && rh != NULL && strncmp(shadow + 5, rh, n - 1) == 0);
	free(shadow);
	free(rh);
	og_run(&o, d, "pw\n", &r, "passwd", "bob", NULL);
	buf_free(&r.err);
	og_run(&o, d, "pw\n", &r, "passwd", "root", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	char hash[128];
	enum role role = ROLE_USER;
	unsigned uid = 1;
	store_hash(&o, "root", hash, sizeof hash, NULL, &role, &uid);
	CHECK(role == ROLE_ADMIN && uid == 0);
	store_hash(&o, "bob", hash, sizeof hash, NULL, &role, &uid);
	CHECK(role == ROLE_USER && uid == 2001);
	/* the default administrator (root/default, must_change) gives root "*" */
	struct og o2;
	char d2[1024];
	snprintf(d2, sizeof d2, "%s/two", d);
	mkdir(d2, 0700);
	og_setup(&o2, d2);
	{
		struct store s;
		struct store_opts so = {.root_is_user = true};
		char err[512];
		REQUIRE(store_open(&s, path_in(o2.state, "users.json"), &so, err, sizeof err) == 0);
		REQUIRE(store_make_default(&s, err, sizeof err) == 1);
		store_close(&s);
	}
	og_run(&o2, d2, "", &r, "accounts", NULL, NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	CHECK(same_bytes(path_in(o2.out, "shadow"), base_shadow, strlen(base_shadow), "default root"));
}

/* root/default gives no login at the serial console (its login takes root's line in shadow):
 * root's line is "*" with the factory password's hash even when the store says that nothing
 * must be changed, and with a hash that cannot be checked for it. */
TEST(opengear_root_factory_password)
{
	static const char note[] = "root's password is the factory one, or its hash cannot be checked: "
				   "root cannot log in at the serial console until it has another\n";
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct og o;
	og_setup(&o, d);
	struct run r;
	char hash[128], want[2048], err[512];
	bool mc;

	/* set by hand to the factory password again: must_change has ended, the line is closed */
	og_run(&o, d, "default\n", &r, "passwd", "root", NULL);
	CHECK_INT(r.code, 0);
	CHECK(r.err.p != NULL && strstr(r.err.p, "password set for root\n") != NULL &&
	      strstr(r.err.p, note) != NULL);
	buf_free(&r.err);
	store_hash(&o, "root", hash, sizeof hash, &mc, NULL, NULL);
	CHECK(!mc);
	CHECK(same_bytes(path_in(o.out, "shadow"), base_shadow, strlen(base_shadow), "own default"));

	/* hashes the service itself takes for no password, but the C library's crypt might */
	static const char *const odd[] = {
		"$5$abcdefgh$notreallyadigest", "$1$abcdefgh$notreallyadigest", "plain",
		"$6$rounds=900000$abcdefgh$notreallyadigest", "$6$abcdefgh$short"};
	for (size_t i = 0; i < sizeof odd / sizeof odd[0]; i++) {
		struct store s;
		struct store_opts so = {.root_is_user = true};
		REQUIRE(store_open(&s, path_in(o.state, "users.json"), &so, err, sizeof err) == 0);
		REQUIRE(store_set_hash(&s, "root", NULL, odd[i], false, err, sizeof err) == 0);
		store_close(&s);
		og_run(&o, d, "", &r, "accounts", NULL, NULL);
		CHECK_INT(r.code, 0);
		CHECK_STR(r.err.p, note);
		buf_free(&r.err);
		CHECK(same_bytes(path_in(o.out, "shadow"), base_shadow, strlen(base_shadow), odd[i]));
	}

	/* another user's "default" is that user's own affair, and root's own password opens it */
	og_run(&o, d, "default\n", &r, "passwd", "alice", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	og_run(&o, d, "Default\n", &r, "passwd", "root", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "new password for root\npassword set for root\n");
	buf_free(&r.err);
	char alice[128];
	store_hash(&o, "root", hash, sizeof hash, NULL, NULL, NULL);
	store_hash(&o, "alice", alice, sizeof alice, NULL, NULL, NULL);
	snprintf(want, sizeof want, "root:%s:::::::\nsshd:*:::::::\nconsoled:*:::::::\nalice:%s::0:99999:7:::\n", hash, alice);
	CHECK(same_bytes(path_in(o.out, "shadow"), want, strlen(want), "own password"));

	/* users.json broken: a random password nobody knows, never the one before nor the factory's */
	put(path_in(o.state, "users.json"), "{\"users\": [", 11, 0600);
	og_run(&o, d, "", &r, "accounts", NULL, NULL);
	CHECK_INT(r.code, 1);
	buf_free(&r.err);
	size_t n;
	char *rh = slurp(o.rh, &n);
	REQUIRE(rh != NULL && new_hash_form(rh, n));
	rh[n - 1] = '\0';
	CHECK(strcmp(rh, hash) != 0 && crypt6_check("default", rh) == 0);
	snprintf(want, sizeof want, "root:%s:::::::\nsshd:*:::::::\nconsoled:*:::::::\n", rh);
	CHECK(same_bytes(path_in(o.out, "shadow"), want, strlen(want), "broken"));
	free(rh);
}

/* ---- the password from a terminal ---- */

static int open_pty(char *slave, size_t len)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0 || ptsname_r(m, slave, len) != 0)
		return -1;
	return m;
}

TEST(passwd_from_a_terminal)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], slave[256];
	snprintf(state, sizeof state, "%s/state", d);
	REQUIRE(mkdir(state, 0700) == 0);
	char *argv[] = {"con-consoled", "-state", state, "passwd", "alice", NULL};
	struct run r;

	int m = open_pty(slave, sizeof slave);
	REQUIRE(m >= 0);
	CHECK(write(m, "one\ntwo\n", 8) == 8);
	run_prog(d, argv, "", 0, slave, &r);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "alice is new: an administrator (the first user)\nNew password for alice: \nAgain: \ncon-users: the two do not match\n");
	buf_free(&r.err);
	close(m);

	m = open_pty(slave, sizeof slave);
	REQUIRE(m >= 0);
	CHECK(write(m, "same pw\nsame pw\n", 16) == 16);
	run_prog(d, argv, "", 0, slave, &r);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "alice is new: an administrator (the first user)\nNew password for alice: \nAgain: \npassword set for alice\n");
	buf_free(&r.err);
	/* echo is back on */
	int s = open(slave, O_RDWR | O_NOCTTY);
	struct termios tio;
	CHECK(s >= 0 && tcgetattr(s, &tio) == 0 && (tio.c_lflag & ECHO));
	close(s);
	/* nothing typed came back (no echo while it was typed... after the first read) */
	close(m);
	struct store st;
	char err[512];
	REQUIRE(store_open(&st, path_in(state, "users.json"), NULL, err, sizeof err) == 0);
	CHECK(store_check(&st, "alice", "same pw") == 1);
	store_close(&st);

	/* the end of input at the first prompt */
	m = open_pty(slave, sizeof slave);
	REQUIRE(m >= 0);
	CHECK(write(m, "\x04", 1) == 1);
	run_prog(d, argv, "", 0, slave, &r);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "new password for alice\nNew password for alice: \ncon-users: EOF\n");
	buf_free(&r.err);
	close(m);
}

/* keys at a keyboard: it says what to type; nothing typed changes nothing; "off" clears. */
TEST(keys_from_a_terminal)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], slave[256], want[1000];
	snprintf(state, sizeof state, "%s/state", d);
	REQUIRE(mkdir(state, 0700) == 0);
	char *argv[] = {"con-consoled", "-state", state, "keys", "alice", NULL};
	struct run r;
	run_args(d, "x\n", &r, "-state", state, "passwd", "alice", NULL);
	buf_free(&r.err);
	static const char *const typed[] = {key_a, ""};
	for (int i = 0; i < 2; i++) {
		int m = open_pty(slave, sizeof slave);
		REQUIRE(m >= 0);
		int s = open(slave, O_RDWR | O_NOCTTY);
		struct termios tio;
		REQUIRE(s >= 0 && tcgetattr(s, &tio) == 0);
		tio.c_lflag &= ~(tcflag_t)ECHO;
		tcsetattr(s, TCSANOW, &tio);
		CHECK(write(m, typed[i], strlen(typed[i])) == (ssize_t)strlen(typed[i]));
		CHECK(write(m, i == 0 ? "\n\x04" : "\x04", i == 0 ? 2 : 1) > 0);
		run_prog(d, argv, "", 0, slave, &r);
		CHECK_INT(r.code, 0);
		snprintf(want, sizeof want, "alice: %s now. Type or paste the new SSH keys, one a line (ssh-ed25519 ...): they take the place of the old ones.\n"
			 "To end: Ctrl-D on an empty line. With no key typed nothing is changed; to remove all keys: con-users keys alice off\n%s",
			 i == 0 ? "no keys" : "1 key", i == 0 ? "1 key(s) set for alice\n" : "no key typed: nothing was changed\n");
		CHECK_STR(r.err.p, want);
		buf_free(&r.err);
		close(s);
		close(m);
	}
	run_args(d, "", &r, "-state", state, "list", NULL);
	CHECK_STR(r.err.p, "alice  administrator  ports all; 1 key\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "keys", "alice", NULL); /* an empty file clears, as ever */
	CHECK_STR(r.err.p, "0 key(s) set for alice\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "keys", "alice", "off", NULL);
	CHECK_STR(r.err.p, "0 key(s) set for alice\n");
	buf_free(&r.err);
}

/* passwd ends must_change (the password is the user's own); a NUL byte is refused. */
TEST(passwd_ends_must_change)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024];
	snprintf(state, sizeof state, "%s/state", d);
	REQUIRE(mkdir(state, 0700) == 0);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(state, "users.json"), NULL, err, sizeof err) == 0);
	REQUIRE(store_make_default(&s, err, sizeof err) == 1);
	CHECK(store_lookup(&s, "admin")->must_change);
	struct run r;
	run_args(d, "mine\n", &r, "-state", state, "passwd", "admin", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	const struct user *u = store_lookup(&s, "admin");
	CHECK(u != NULL && !u->must_change && u->role == ROLE_ADMIN);
	CHECK(store_check(&s, "admin", "mine") == 1);
	char *argv[] = {"con-consoled", "-state", state, "passwd", "admin", NULL};
	run_prog(d, argv, "a\0b\n", 4, NULL, &r);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "new password for admin\ncon-users: the password holds a NUL byte\n");
	buf_free(&r.err);
	CHECK(store_check(&s, "admin", "mine") == 1);
	store_close(&s);
}

/* audit WHO FROM WHAT: one line in the activity log, cleaned as the service's; appended to the
 * service's file; a missing state directory, or one others may enter, is refused. */
TEST(audit_command)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], logp[1200];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(logp, sizeof logp, "%s/audit.log", state);
	struct run r;
	run_args(d, "", &r, "-state", state, "audit", "root", "192.0.2.7", "flash: x", NULL);
	CHECK_INT(r.code, 1);
	buf_free(&r.err);
	REQUIRE(mkdir(state, 0700) == 0);
	static const char earlier[] = "2026-12-23 08:00:00 admin 192.0.2.1 earlier line\n";
	put(logp, earlier, strlen(earlier), 0600);
	run_args(d, "", &r, "-state", state, "audit", "root", "192.0.2.7",
		 "flash: con-ng abc\nwritten\tto  the flash", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "");
	buf_free(&r.err);
	size_t n;
	char *got = slurp(logp, &n);
	REQUIRE(got != NULL);
	const char *second = strchr(got, '\n');
	REQUIRE(second != NULL);
	CHECK(strncmp(got, earlier, strlen(earlier)) == 0);
	/* "YYYY-MM-DD HH:MM:SS root 192.0.2.7 flash: con-ng abc written to the flash\n" */
	CHECK(strlen(second + 1) == 20 + strlen("root 192.0.2.7 flash: con-ng abc written to the flash\n"));
	CHECK(strlen(second + 1) > 20 &&
	      strcmp(second + 1 + 20, "root 192.0.2.7 flash: con-ng abc written to the flash\n") == 0);
	free(got);
	/* an empty FROM is "-" */
	run_args(d, "", &r, "-state", state, "audit", "root", "", "x", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	got = slurp(logp, &n);
	REQUIRE(got != NULL);
	CHECK(n > 8 && strcmp(got + n - 9, "root - x\n") == 0);
	free(got);
	/* a state directory others may enter */
	REQUIRE(chmod(state, 0755) == 0);
	run_args(d, "", &r, "-state", state, "audit", "root", "-", "y", NULL);
	CHECK_INT(r.code, 1);
	buf_free(&r.err);
}

/* joined: the service's own record that the unit has joined a mothership. */
TEST(joined_command)
{
	const char *d = t_tmpdir();
	char state[4300], p[4400];
	struct run r;
	snprintf(state, sizeof state, "%s/state", d);
	mkdir(state, 0700);
	snprintf(p, sizeof p, "%s/mothership-joined", state);
	run_args(d, "", &r, "-state", state, "joined", NULL);
	CHECK_INT(r.code, 0);
	CHECK(access(p, F_OK) == 0);
	buf_free(&r.err);
}

/* policy: the unit's policy for mothership shown and set, with Go's words
 * (console/cmd/con-consoled/policy_test.go). */
/* con-users password-policy shows and sets the policy, which con-users passwd then follows;
 * before one is set, passwd takes what it always took (Go's TestPasswordPolicyCommand). */
TEST(password_policy_command)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024];
	snprintf(state, sizeof state, "%s/state", d);
	REQUIRE(mkdir(state, 0700) == 0);
	struct run r;
	run_args(d, "pw\n", &r, "-state", state, "passwd", "alice", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "password-policy", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "password policy: at least 8 characters, 1 of 4 kinds, never expires, no history (none set: the web UI's own rule, and none for con-users)\n");
	buf_free(&r.err);
	static const char *const bad[][2] = {{"min-length", NULL}, {"min-length", "x"}, {"min-length", "7"},
					     {"colour", "3"}, {"history", "11"}, {"max-age", "-1"}, {"classes", "5"},
					     {"min-length", "99999999999999999999"}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		run_args(d, "", &r, "-state", state, "password-policy", bad[i][0], bad[i][1], NULL);
		if (!CHECK_INT(r.code, 1))
			fprintf(stderr, "  %s %s is taken\n", bad[i][0], bad[i][1] ? bad[i][1] : "");
		buf_free(&r.err);
	}
	run_args(d, "", &r, "-state", state, "password-policy", "min-length", "10", "history", "2", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "password-policy", "classes", "2", NULL);
	CHECK_STR(r.err.p, "password policy: at least 10 characters, 2 of 4 kinds, never expires, not one of the last 2\n");
	buf_free(&r.err);
	run_args(d, "pw\n", &r, "-state", state, "passwd", "alice", NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "new password for alice\ncon-users: the password is too short (at least 10 characters)\n");
	buf_free(&r.err);
	run_args(d, "long enough\n", &r, "-state", state, "passwd", "alice", NULL);
	CHECK_INT(r.code, 0);
	buf_free(&r.err);
	run_args(d, "long enough\n", &r, "-state", state, "passwd", "alice", NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "new password for alice\ncon-users: the password was used before: it may not be one of the last 2\n");
	buf_free(&r.err);
}

TEST(policy_command)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char state[1024], p[1200];
	snprintf(state, sizeof state, "%s/state", d);
	snprintf(p, sizeof p, "%s/mothership-policy.json", state);
	REQUIRE(mkdir(state, 0700) == 0);
	struct run r;
	run_args(d, "", &r, "-state", state, "policy", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p,
		  "ports use (not set: the default)\n"
		  "shell on (not set: the default; off while this unit reaches mothership over the Internet)\n"
		  "updates off (not set: the default)\nrestore off (not set: the default)\n"
		  "admin off (not set: the default)\n"
		  "systems none (not set: the default)\n"
		  "restart off (mothership may not restart this unit)\n"
		  "usb off (mothership may not see and open this unit's USB consoles)\n"
		  "take-updates off (mothership may not update this unit)\n"
		  "users off (people from mothership may not log in on this unit)\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "ports", "watch", NULL);
	CHECK_INT(r.code, 0);
	CHECK_STR(r.err.p, "mothership policy: ports watch (con-uplink sends it within 10 s)\n");
	buf_free(&r.err);
	char *got = slurp(p, NULL);
	CHECK_STR(got, "{\n  \"ports\": \"watch\",\n  \"shell\": \"\",\n  \"updates\": \"\",\n  \"restore\": \"\",\n  \"admin\": \"\"\n}\n");
	free(got);
	run_args(d, "", &r, "-state", state, "policy", "ports", "all", NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "con-mothership: ports: \"all\" is not one of none, watch, use, manage\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "systems", "use", NULL);
	CHECK_STR(r.err.p, "mothership policy: systems use (con-uplink sends it within 10 s to a mothership that knows systems)\n"
			   "From \"watch\" on, a person on mothership who opens a system makes this unit log in to it with the saved login. "
			   "Mothership never gets the password or key.\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "systems", "all", NULL);
	CHECK_STR(r.err.p, "con-mothership: systems: \"all\" is not one of none, watch, use, manage\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "restart", "on", NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "con-mothership: this unit has not joined a mothership: the switch is turned on for the one it has joined\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "restart", "default", NULL);
	CHECK_STR(r.err.p, "con-mothership: usage: con-mothership policy restart on|off\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "take-updates", "once", NULL);
	CHECK_INT(r.code, 1);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "take-updates", "yes", NULL);
	CHECK_INT(r.code, 1);
	buf_free(&r.err);
	char joined[1200];
	snprintf(joined, sizeof joined, "%s/mothership-joined", state);
	put(joined, "joined\n", 7, 0600);
	run_args(d, "", &r, "-state", state, "policy", "restart", "on", NULL);
	CHECK_STR(r.err.p, "mothership may restart this unit: on, if admin is on too\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", NULL);
	CHECK(strstr(r.err.p, "systems use (set)\nrestart on (mothership may restart this unit, if admin is on too)\nusb off (") != NULL && strstr(r.err.p, "\ntake-updates off (") != NULL);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "take-updates", "once", NULL);
	CHECK_INT(r.code, 0);
	CHECK(strncmp(r.err.p, "take-updates once: mothership may bring one update of con-ng", 60) == 0 &&
	      strstr(r.err.p, "whoever controls mothership can replace all software on this unit") != NULL);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", NULL);
	CHECK(strstr(r.err.p, "\ntake-updates once (mothership may bring one update of con-ng, if updates is on too; then it is off)\n") != NULL);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "take-updates", "off", NULL);
	CHECK_STR(r.err.p, "take-updates off: mothership may not update this unit\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "usb", "on", NULL);
	CHECK_STR(r.err.p, "mothership may see and open this unit's USB consoles: on, as far as ports allows\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", NULL);
	CHECK(strstr(r.err.p, "\nusb on (mothership may see and open this unit's USB consoles, as far as ports allows)\n") != NULL);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "restart", "off", NULL);
	CHECK_STR(r.err.p, "mothership may restart this unit: off\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "systems", "default", NULL);
	CHECK_STR(r.err.p, "mothership policy: systems the default (none) (con-uplink sends it within 10 s to a mothership that knows systems)\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "ports", NULL);
	CHECK(strncmp(r.err.p, "con-mothership: usage: con-mothership policy [KEY VALUE]: ports none|", 69) == 0);
	buf_free(&r.err);
	put(p, "x", 1, 0600);
	run_args(d, "", &r, "-state", state, "policy", NULL);
	CHECK(strncmp(r.err.p, "the policy's file is damaged (", 30) == 0);
	CHECK(strstr(r.err.p, "): nothing is allowed until it is set again\nports none (set)\n") != NULL);
	buf_free(&r.err);
	/* the switch for people from mothership: nothing without the fingerprint of the CA there is */
	run_args(d, "", &r, "-state", state, "policy", "users", "all", NULL);
	CHECK_INT(r.code, 1);
	CHECK_STR(r.err.p, "con-mothership: usage: con-mothership policy users off|ordinary|administrators [FINGERPRINT]\n");
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "users", "ordinary", "0000", NULL);
	CHECK_INT(r.code, 1);
	buf_free(&r.err);
	run_args(d, "", &r, "-state", state, "policy", "users", "off", NULL);
	CHECK_STR(r.err.p, "people from mothership may log in on this unit: off\n");
	buf_free(&r.err);
	setenv("DOAS_USER", "alice", 1);
	run_args(d, "", &r, "-state", state, "policy", "ports", "default", NULL);
	unsetenv("DOAS_USER");
	CHECK_STR(r.err.p, "mothership policy: ports the default (con-uplink sends it within 10 s)\n");
	buf_free(&r.err);
	/* the ten changes are in the activity record, as the web UI's; the refused ones are not */
	snprintf(p, sizeof p, "%s/audit.log", state);
	got = slurp(p, NULL);
	int lines = 0;
	for (const char *l = got; l != NULL && (l = strchr(l, '\n')) != NULL; l++)
		lines++;
	CHECK_INT(lines, 10);
	CHECK(got != NULL && strstr(got, " root - mothership policy: users off (con-mothership)\n") != NULL);
	CHECK(got != NULL && strstr(got, " root - mothership policy: take-updates once (con-mothership)\n") != NULL);
	CHECK(got != NULL && strstr(got, " root - mothership policy: restart on (con-mothership)\n") != NULL);
	CHECK(got != NULL && strstr(got, " root - mothership policy: systems (default: none) (con-mothership)\n") != NULL);
	CHECK(got != NULL && strstr(got, " root - mothership policy: ports watch, shell (default), updates (default), restore (default), admin (default) (con-mothership)\n") != NULL);
	CHECK(got != NULL && strstr(got, " alice - mothership policy: ports (default), ") != NULL);
	free(got);
}
