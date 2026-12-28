/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * accounts: sysacct.Write's cases with the Go code's own results (tests/fixtures/accounts,
 * made by the Go code; see the files' headers):
 *   write.txt          base files, users and options, the files the output held before;
 *                      then Write's error and every file and directory of the output
 *   opengear-root.txt  the Opengear's root (root_is_user), which the Go code has no case
 *                      for: written by hand from the plan's rule, in the same form
 * and rootHash's cases (accounts_root_hash), whose texts are con-consoled's
 * (console/cmd/con-consoled/rootpw.go).
 * Generator: tools/opengear/fixture-gen/accounts (its README says how to run it again).
 */
#include "t.h"

#define TFIX_DIR "accounts"
#include "tfix.h"

#include <ftw.h>

#include "accounts.h"
#include "crypt6.h"
#include "gojson.h"
#include "users.h"

/* ---- the fixture's form ---- */

#define MAX_FIELDS 16

/* Split a line on tabs (in place): the number of fields. */
static int fields(char *line, char *f[MAX_FIELDS])
{
	int n = 0;
	f[n++] = line;
	for (char *p = line; *p; p++)
		if (*p == '\t' && n < MAX_FIELDS) {
			*p = '\0';
			f[n++] = p + 1;
		}
	return n;
}

/* A Go-quoted field, unquoted (malloc'd); *len its length. */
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

/* Replace each $B and $O in s with base and out. */
static void with_dirs(const char *s, const char *base, const char *out, struct buf *b)
{
	while (*s) {
		if (s[0] == '$' && s[1] == 'B') {
			buf_adds(b, base);
			s += 2;
		} else if (s[0] == '$' && s[1] == 'O') {
			buf_adds(b, out);
			s += 2;
		} else {
			buf_add(b, s++, 1);
		}
	}
}

static void mkdirs(const char *path)
{
	char p[4096];
	snprintf(p, sizeof p, "%s", path);
	for (char *s = p + 1; *s; s++)
		if (*s == '/') {
			*s = '\0';
			mkdir(p, 0755);
			*s = '/';
		}
	mkdir(p, 0755);
}

/* ---- the output, as the generator lists it ---- */

struct entries {
	char **v;
	int n;
};

static const char *dump_root;
static struct entries *dump_into;

static void entry_add(struct entries *e, const char *s, size_t len)
{
	e->v = realloc(e->v, (size_t)(e->n + 1) * sizeof *e->v);
	e->v[e->n] = malloc(len + 1);
	memcpy(e->v[e->n], s, len);
	e->v[e->n][len] = '\0';
	e->n++;
}

static int dump_one(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
	(void)ftw;
	if (strcmp(path, dump_root) == 0)
		return 0;
	const char *rel = path + strlen(dump_root) + 1;
	struct buf b = {0};
	if (flag == FTW_D || flag == FTW_DP) {
		buf_addf(&b, "dir\t%s\t%04o", rel, (unsigned)(st->st_mode & 0777));
	} else {
		size_t n;
		char *data = slurp(path, &n);
		buf_addf(&b, "file\t%s\t%04o\t", rel, (unsigned)(st->st_mode & 0777));
		buf_add(&b, data ? data : "", data ? n : 0);
		free(data);
	}
	entry_add(dump_into, b.p, b.len);
	buf_free(&b);
	return 0;
}

static int cmp_str(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static void dump(const char *root, struct entries *e)
{
	struct stat st;
	if (stat(root, &st) != 0)
		return;
	dump_root = root;
	dump_into = e;
	nftw(root, dump_one, 16, FTW_PHYS);
	if (e->n > 0)
		qsort(e->v, (size_t)e->n, sizeof *e->v, cmp_str);
}

static void entries_free(struct entries *e)
{
	for (int i = 0; i < e->n; i++)
		free(e->v[i]);
	free(e->v);
	e->v = NULL;
	e->n = 0;
}

/* ---- one case ---- */

struct wcase {
	char name[64];
	bool root_is_user;
	char *group, *roothash, *basearg, *member;
	char *rec[4]; /* the device account: its hash, its keys */
	int nrec;
	bool has_rec;
	bool sshpw;
	struct user users[8];
	int nusers;
	char *error;
	struct entries want;
	int line;
};

static void wcase_free(struct wcase *c)
{
	free(c->group);
	free(c->roothash);
	free(c->basearg);
	free(c->member);
	for (int i = 0; i < 4; i++)
		free(c->rec[i]);
	free(c->error);
	for (int i = 0; i < c->nusers; i++) {
		for (int k = 0; k < c->users[i].nkeys; k++)
			free(c->users[i].keys[k]);
		free(c->users[i].keys);
	}
	entries_free(&c->want);
	memset(c, 0, sizeof *c);
}

/* Run the cases of a fixture file: the base and the output in fresh directories, umask 022
 * (the generator's). The number of cases run. */
static int run_cases(const char *fixture_name)
{
	char *text = slurp(fixture(fixture_name), NULL);
	const char *d = t_tmpdir();
	if (!CHECK(text != NULL) || !CHECK(d != NULL))
		return 0;
	umask(022);
	struct wcase c;
	memset(&c, 0, sizeof c);
	int ncases = 0, lineno = 0;
	char base[1024], out[1024];
	for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
		lineno++;
		if (line[0] == '#')
			continue;
		char *f[MAX_FIELDS];
		int nf = fields(line, f);
		if (strcmp(f[0], "case") == 0) {
			snprintf(c.name, sizeof c.name, "%s", f[1]);
			c.line = lineno;
			snprintf(base, sizeof base, "%s/%d/base", d, ncases);
			snprintf(out, sizeof out, "%s/%d/out", d, ncases);
			mkdirs(base);
		} else if (strcmp(f[0], "rootisuser") == 0) {
			c.root_is_user = atoi(f[1]) != 0;
		} else if (strcmp(f[0], "base") == 0) {
			size_t n;
			char *data = uq(f[2], &n);
			put(path_in(base, f[1]), data, n, 0600);
			free(data);
		} else if (strcmp(f[0], "group") == 0) {
			c.group = uq(f[1], NULL);
		} else if (strcmp(f[0], "roothash") == 0) {
			c.roothash = uq(f[1], NULL);
		} else if (strcmp(f[0], "sshpw") == 0) {
			c.sshpw = atoi(f[1]) != 0;
		} else if (strcmp(f[0], "member") == 0) {
			c.member = strdup(f[1]);
		} else if (strcmp(f[0], "recovery") == 0) {
			c.has_rec = true;
			for (int k = 1; k < nf && k < 5; k++)
				c.rec[k - 1] = uq(f[k], NULL);
			c.nrec = nf - 2;
		} else if (strcmp(f[0], "basearg") == 0) {
			c.basearg = uq(f[1], NULL);
		} else if (strcmp(f[0], "user") == 0) {
			if (!CHECK(c.nusers < 8))
				return 0;
			struct user *u = &c.users[c.nusers++];
			char *s = uq(f[1], NULL);
			snprintf(u->name, sizeof u->name, "%s", s);
			free(s);
			s = uq(f[2], NULL);
			snprintf(u->hash, sizeof u->hash, "%s", s);
			free(s);
			u->role = strcmp(f[3], "admin") == 0 ? ROLE_ADMIN : ROLE_USER;
			u->uid = (unsigned)strtoul(f[4], NULL, 10);
			u->must_change = atoi(f[5]) != 0;
			u->nkeys = nf - 6;
			u->keys = u->nkeys ? calloc((size_t)u->nkeys, sizeof *u->keys) : NULL;
			for (int k = 0; k < u->nkeys; k++)
				u->keys[k] = uq(f[6 + k], NULL);
		} else if (strcmp(f[0], "pre") == 0) {
			if (strcmp(f[1], "dir") == 0) {
				mkdirs(path_in(out, f[2]));
			} else {
				char p[4096];
				snprintf(p, sizeof p, "%s/%s", out, f[2]);
				*strrchr(p, '/') = '\0';
				mkdirs(p);
				size_t n;
				char *data = uq(f[3], &n);
				put(path_in(out, f[2]), data, n, 0644);
				free(data);
			}
		} else if (strcmp(f[0], "error") == 0) {
			c.error = uq(f[1], NULL);
		} else if (strcmp(f[0], "dir") == 0) {
			struct buf b = {0};
			buf_addf(&b, "dir\t%s\t%s", f[1], f[2]);
			entry_add(&c.want, b.p, b.len);
			buf_free(&b);
		} else if (strcmp(f[0], "file") == 0) {
			size_t n;
			char *data = uq(f[3], &n);
			struct buf b = {0};
			buf_addf(&b, "file\t%s\t%s\t", f[1], f[2]);
			buf_add(&b, data, n);
			entry_add(&c.want, b.p, b.len);
			buf_free(&b);
			free(data);
		} else if (strcmp(f[0], "end") == 0) {
			struct buf arg = {0}, want_err = {0};
			with_dirs(c.basearg ? c.basearg : "$B", base, out, &arg);
			with_dirs(c.error, base, out, &want_err);
			struct accounts_opts o = {.root_hash = c.roothash, .ssh_passwords = c.sshpw,
						  .root_is_user = c.root_is_user,
						  .store_member = c.member};
			struct accounts_recovery dev = {c.rec[0], (const char *const *)&c.rec[1], c.nrec};
			if (c.has_rec)
				o.recovery = &dev;
			char err[1024] = "";
			int rc = accounts_write(buf_str(&arg), out, c.group, c.users, c.nusers, &o, err,
						sizeof err);
			const char *we = buf_str(&want_err);
			if (!CHECK_INT(rc, *we ? -1 : 0) || !CHECK_STR(rc == 0 ? "" : err, we))
				fprintf(stderr, "  case %s (line %d)\n", c.name, c.line);
			struct entries got = {0};
			dump(out, &got);
			if (c.want.n > 0)
				qsort(c.want.v, (size_t)c.want.n, sizeof *c.want.v, cmp_str);
			bool same = got.n == c.want.n;
			for (int i = 0; same && i < got.n; i++)
				same = strcmp(got.v[i], c.want.v[i]) == 0;
			if (!CHECK(same)) {
				fprintf(stderr, "  case %s (line %d): the output differs\n", c.name, c.line);
				for (int i = 0; i < got.n; i++)
					fprintf(stderr, "    got  %s\n", got.v[i]);
				for (int i = 0; i < c.want.n; i++)
					fprintf(stderr, "    want %s\n", c.want.v[i]);
			}
			entries_free(&got);
			buf_free(&arg);
			buf_free(&want_err);
			wcase_free(&c);
			ncases++;
		} else {
			fprintf(stderr, "%s: line %d: %s?\n", fixture_name, lineno, f[0]);
			CHECK(0);
		}
	}
	free(text);
	return ncases;
}

/* ---- the Go code's results ---- */

TEST(write_cases_as_go)
{
	CHECK_INT(run_cases("write.txt"), 86);
}

TEST(opengear_root)
{
	CHECK_INT(run_cases("opengear-root.txt"), 13);
}

/* The base files' lines as bufio.Scanner reads them (sysacct's records): a line of 64 KiB or
 * more ends the reading there, its error ignored, so the names after it are not the unit's
 * own. The bound is Scanner's, the one the transcript shows for stdin (test_consoled: 65535
 * bytes and a newline pass, 65536 do not). Written by hand: the fixtures keep no such line. */
TEST(long_base_line)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char base[1024], out[1024];
	snprintf(base, sizeof base, "%s/base", d);
	snprintf(out, sizeof out, "%s/out", d);
	mkdir(base, 0755);
	put(path_in(base, "group"), "wheel:x:10:\nconsole:x:7:\n", 25, 0644);
	put(path_in(base, "shadow"), "", 0, 0600);
	struct user u;
	memset(&u, 0, sizeof u);
	snprintf(u.name, sizeof u.name, "alice");
	snprintf(u.hash, sizeof u.hash, "$6$x$y");
	u.uid = 3000;
	char err[512];
	for (size_t len = 65535; len <= 65536; len++) {
		struct buf b = {0};
		buf_adds(&b, "root:x:0:0::/:/bin/sh\n");
		for (size_t i = 0; i < len; i++)
			buf_add(&b, "y", 1);
		buf_adds(&b, "\nalice:x:3000:0::/:/bin/false\n");
		put(path_in(base, "passwd"), b.p, b.len, 0644);
		int rc = accounts_write(base, out, "console", &u, 1, NULL, err, sizeof err);
		if (len == 65535) {
			CHECK_INT(rc, 0); /* left out */
			CHECK(same_bytes(path_in(out, "passwd"), b.p, b.len, "passwd"));
		} else {
			CHECK_INT(rc, 0);
			buf_adds(&b, "alice:x:3000:7:console user:/var/empty:" ACCOUNTS_PORTS_SHELL "\n");
			CHECK(same_bytes(path_in(out, "passwd"), b.p, b.len, "passwd"));
		}
		buf_free(&b);
	}
}

/* Write with a NULL list of no users, and the options left out. */
TEST(no_users_no_options)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char base[1024], out[1024];
	snprintf(base, sizeof base, "%s/base", d);
	snprintf(out, sizeof out, "%s/a/b/out", d);
	mkdir(base, 0755);
	put(path_in(base, "passwd"), "root:x:0:0::/:/bin/sh\n", 22, 0644);
	put(path_in(base, "group"), "wheel:x:10:\nconsole:x:7:\n", 25, 0644);
	put(path_in(base, "shadow"), "root:*::\n", 9, 0600);
	char err[512];
	CHECK_INT(accounts_write(base, out, "console", NULL, 0, NULL, err, sizeof err), 0);
	CHECK(same_bytes(path_in(out, "passwd"), "root:x:0:0::/:/bin/sh\n", 22, "passwd"));
	CHECK(same_bytes(path_in(out, "shadow"), "root:*::\n", 9, "shadow"));
	CHECK(same_bytes(path_in(out, "ssh-passwords"), "no\n", 3, "ssh-passwords"));
	CHECK_INT(nfiles(out), 5);
	CHECK_INT(nfiles(path_in(out, "keys")), 0);
}

/* ---- root's hash file (rootHash) ---- */

static bool new_hash_form(const char *h)
{
	if (strncmp(h, "$6$rounds=2500$", 15) != 0 || strlen(h) != 15 + 16 + 1 + 86)
		return false;
	return h[31] == '$';
}

TEST(root_hash_made_when_missing)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "root.hash");
	char note[512] = "x";
	char *h = accounts_root_hash(p, note, sizeof note);
	REQUIRE(h != NULL);
	CHECK(new_hash_form(h));
	CHECK_STR(note, "");
	size_t n;
	char *kept = slurp(p, &n);
	REQUIRE(kept != NULL);
	CHECK(n == strlen(h) + 1 && strncmp(kept, h, strlen(h)) == 0 && kept[n - 1] == '\n');
	struct stat st;
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0600);
	/* read back, not made again */
	char *again = accounts_root_hash(p, note, sizeof note);
	CHECK_STR(again, h);
	CHECK_STR(note, "");
	CHECK_INT(nfiles(d), 1);
	free(kept);
	free(h);
	free(again);
}

TEST(root_hash_cases)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "root.hash");
	char note[2048], want[2048];
	char *h;

	/* any crypt hash, white space around it dropped */
	put(p, " \t$5$s$abc \n\n", 13, 0600);
	h = accounts_root_hash(p, note, sizeof note);
	CHECK_STR(h, "$5$s$abc");
	CHECK_STR(note, "");
	free(h);

	/* no hash: another one made */
	static const char *const junk[] = {"", "junk\n", "$6$a:b\n", "$6$a b\n", "$A$x\n", "*\n"};
	for (size_t i = 0; i < sizeof junk / sizeof junk[0]; i++) {
		put(p, junk[i], strlen(junk[i]), 0600);
		h = accounts_root_hash(p, note, sizeof note);
		CHECK(new_hash_form(h));
		snprintf(want, sizeof want,
			 "root's password hash %s held no hash: another random password was made", p);
		CHECK_STR(note, want);
		free(h);
	}

	/* a link is left alone, and so is a directory */
	unlink(p);
	put(path_in(d, "other"), "$6$a$b\n", 7, 0600);
	REQUIRE(symlink(path_in(d, "other"), p) == 0);
	h = accounts_root_hash(p, note, sizeof note);
	CHECK_STR(h, "*");
	snprintf(want, sizeof want,
		 "root's password hash %s cannot be used (%s: too many levels of symbolic links (not a plain file?)): root takes no password",
		 p, p);
	CHECK_STR(note, want);
	free(h);
	struct stat st;
	CHECK(lstat(p, &st) == 0 && S_ISLNK(st.st_mode));
	unlink(p);
	REQUIRE(mkdir(p, 0700) == 0);
	h = accounts_root_hash(p, note, sizeof note);
	CHECK_STR(h, "*");
	snprintf(want, sizeof want,
		 "root's password hash %s cannot be used (%s is not a plain file): root takes no password", p, p);
	CHECK_STR(note, want);
	free(h);
	rmdir(p);

	/* over the cap: left alone */
	char *big = malloc(ACCOUNTS_ROOT_HASH_MAX + 1);
	memset(big, 'a', ACCOUNTS_ROOT_HASH_MAX + 1);
	memcpy(big, "$6$", 3);
	put(p, big, ACCOUNTS_ROOT_HASH_MAX + 1, 0600);
	free(big);
	h = accounts_root_hash(p, note, sizeof note);
	CHECK_STR(h, "*");
	snprintf(want, sizeof want,
		 "root's password hash %s cannot be used (%s is over 65536 bytes): root takes no password", p, p);
	CHECK_STR(note, want);
	free(h);
	CHECK(stat(p, &st) == 0 && st.st_size == (off_t)ACCOUNTS_ROOT_HASH_MAX + 1);
	unlink(p);

	/* the new hash cannot be kept */
	if (getuid() != 0) {
		char ro[1024];
		snprintf(ro, sizeof ro, "%s/ro", d);
		REQUIRE(mkdir(ro, 0500) == 0);
		h = accounts_root_hash(path_in(ro, "root.hash"), note, sizeof note);
		CHECK_STR(h, "*");
		snprintf(want, sizeof want, "root's password could not be made (open %s/.root-hash-", ro);
		CHECK(strncmp(note, want, strlen(want)) == 0);
		CHECK(strstr(note, ": permission denied): root takes no password") != NULL);
		free(h);
		chmod(ro, 0700);
	}
}
