/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * users: the cases of console/internal/auth/store_test.go, store_unit_test.go and
 * access_test.go, with the Go code's own results in tests/fixtures/users (made by the Go
 * code; see the files' headers):
 *   load.txt         users.json files, and what OpenStore made of each: its error, or the
 *                    file it saves back
 *   go-written.json  a store the Go service made through its calls; access.txt its users'
 *                    levels on ports 0..49; after-*.json the file after a change
 *   errors.txt       refused changes and their texts; last-admin.txt the last administrator's
 * Generator: tools/opengear/fixture-gen/users (its README says how to run it again).
 */
#include "t.h"

#define TFIX_DIR "users"
#include "tfix.h"

#include <time.h>

#include "crypt6.h"
#include "safefile.h"
#include "users.h"

/* ---- helpers ---- */

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* An Ed25519 public key line as OpenSSH writes it (the Go tests' edKey). */
static const char *ed_key(unsigned char seed)
{
	static char out[4][128];
	static int next;
	char *o = out[next++ % 4];
	unsigned char blob[51] = {0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 32};
	for (int i = 0; i < 32; i++)
		blob[19 + i] = (unsigned char)(seed + i);
	char *p = o + sprintf(o, "ssh-ed25519 ");
	for (int i = 0; i < 51; i += 3) {
		unsigned v = (unsigned)blob[i] << 16 | (unsigned)blob[i + 1] << 8 | blob[i + 2];
		*p++ = b64[v >> 18 & 63];
		*p++ = b64[v >> 12 & 63];
		*p++ = b64[v >> 6 & 63];
		*p++ = b64[v & 63];
	}
	*p = '\0';
	return o;
}

static const struct store_opts opengear = {.root_is_user = true};

/* Another writer's rename at the worst time: right after the store's own rename of its file
 * and before anything else. The tests' own rename(3) stands in front of libc's (the store's
 * modules are linked into this program): once race_path is set, the next rename onto it is
 * followed at once by a rename of race_data onto it, as root's con-users would make. */
static const char *race_path;
static const char *race_data;

int rename(const char *from, const char *to)
{
	int rc = renameat(AT_FDCWD, from, AT_FDCWD, to);
	if (rc == 0 && race_path != NULL && strcmp(to, race_path) == 0) {
		char tmp[4096];
		race_path = NULL;
		snprintf(tmp, sizeof tmp, "%s.other-writer", to);
		put(tmp, race_data, strlen(race_data), 0600);
		CHECK(renameat(AT_FDCWD, tmp, AT_FDCWD, to) == 0);
	}
	return rc;
}

/* ---- the Go code's results ---- */

/* Every case of load.txt: the same error, the file untouched; or the same file saved back. */
TEST(load_cases_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	size_t flen;
	char *f = slurp(fixture("load.txt"), &flen);
	REQUIRE(f != NULL);
	size_t cap = flen + 1;
	char *in = malloc(cap), *want = malloc(cap), *werr = malloc(cap + 4096);
	char err[4096];
	int cases = 0, failed = 0, roots = 0;
	long inlen = -1;
	int expect_ok = 0;
	for (char *line = strtok(f, "\n"); line; line = strtok(NULL, "\n")) {
		if (strncmp(line, "in ", 3) == 0) {
			inlen = unquote(line + 3, in, cap);
			REQUIRE(inlen >= 0);
			continue;
		}
		if (strncmp(line, "err ", 4) == 0) {
			cases++;
			put(p, in, (size_t)inlen, 0600);
			struct store s;
			with_path(line + 4, p, werr, cap + 4096);
			err[0] = '\0';
			int rc = store_open(&s, p, NULL, err, sizeof err);
			if (rc == 0) {
				store_close(&s);
				fprintf(stderr, "  accepted: %.200s\n  want: %s\n", line, werr);
				failed++;
				continue;
			}
			if (strcmp(err, werr) != 0) {
				fprintf(stderr, "  case %d: %.300s\n  got  %s\n  want %s\n", cases,
					line, err, werr);
				failed++;
			}
			size_t n;
			char *after = slurp(p, &n);
			if (!after || n != (size_t)inlen || memcmp(after, in, n) != 0) {
				fprintf(stderr, "  case %d: opening changed the file\n", cases);
				failed++;
			}
			free(after);
			continue;
		}
		if (strcmp(line, "ok") == 0) {
			expect_ok = 1;
			continue;
		}
		if (strncmp(line, "out ", 4) == 0 && expect_ok) {
			expect_ok = 0;
			cases++;
			long wlen = unquote(line + 4, want, cap);
			REQUIRE(wlen >= 0);
			put(p, in, (size_t)inlen, 0600);
			struct store s;
			err[0] = '\0';
			if (strstr(in, "\"name\":\"root\"") != NULL) {
				/* Ruling R22, a deliberate difference: Go gives such a root the next
				 * uid; without root_is_user it is refused here, the file untouched. */
				char wr[4200];
				snprintf(wr, sizeof wr, "%s: user \"root\" is not a valid entry: root is the system's own account (a user only with -root-is-user)", p);
				if (store_open(&s, p, NULL, err, sizeof err) == 0) {
					store_close(&s);
					fprintf(stderr, "  case %d: root accepted: %.300s\n", cases, in);
					failed++;
				} else if (strcmp(err, wr) != 0) {
					fprintf(stderr, "  case %d: got %s\n  want %s\n", cases, err, wr);
					failed++;
				}
				size_t n;
				char *after = slurp(p, &n);
				if (!after || n != (size_t)inlen || memcmp(after, in, n) != 0) {
					fprintf(stderr, "  case %d: opening changed the file\n", cases);
					failed++;
				}
				free(after);
				roots++;
				continue;
			}
			if (store_open(&s, p, NULL, err, sizeof err) != 0) {
				fprintf(stderr, "  case %d: refused: %s\n  %.300s\n", cases, err, in);
				failed++;
				continue;
			}
			if (store_save(&s, err, sizeof err) != 0) {
				fprintf(stderr, "  case %d: save: %s\n", cases, err);
				failed++;
			}
			store_close(&s);
			size_t n;
			char *got = slurp(p, &n);
			if (!got || n != (size_t)wlen || memcmp(got, want, n) != 0) {
				fprintf(stderr, "  case %d: %.300s\n  saved:\n%s\n  want:\n%s\n", cases, in,
					got ? got : "(none)", want);
				failed++;
			}
			free(got);
		}
	}
	CHECK(cases > 200);
	CHECK_INT(roots, 3);
	CHECK_INT(failed, 0);
	free(f);
	free(in);
	free(want);
	free(werr);
}

/* A file the Go service wrote comes back byte for byte, mode 0600, no temporary file left. */
TEST(go_written_round_trip)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	copy_fixture("go-written.json", p);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	unlink(p);
	CHECK_INT(store_save(&s, err, sizeof err), 0);
	CHECK(same_as_fixture(p, "go-written.json"));
	struct stat st;
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK_INT(nfiles(d), 1);
	CHECK(!store_ssh_passwords(&s));
	int n;
	const struct user *all = store_users(&s, &n);
	CHECK_INT(n, 6);
	CHECK_STR(all[0].name, "admin");
	CHECK_STR(all[5].name, "frank");
	const struct user *bob = store_lookup(&s, "bob");
	REQUIRE(bob != NULL);
	CHECK_INT(bob->uid, 2002);
	CHECK_INT(bob->nkeys, 2);
	CHECK(bob->use_all);
	CHECK_STR(bob->keys[1], "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEi b\xc3\xb8" "b\xe2\x80\x99s key");
	const struct user *carol = store_by_uid(&s, 2003);
	REQUIRE(carol != NULL);
	CHECK_STR(carol->name, "carol");
	CHECK(carol->role == ROLE_ADMIN && carol->must_change && !carol->use_all);
	CHECK(store_by_uid(&s, 2004) == NULL); /* dave's, deleted */
	CHECK(store_by_uid(&s, 0) == NULL);
	CHECK(store_lookup(&s, "dave") == NULL);
	store_close(&s);
}

/* Every user's level on every port, as Go's Access gives it. */
TEST(access_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	copy_fixture("go-written.json", p);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	char *f = slurp(fixture("access.txt"), NULL);
	REQUIRE(f != NULL);
	int users = 0;
	char *save;
	for (char *line = strtok_r(f, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		if (line[0] == '#')
			continue;
		char *s2;
		const char *name = strtok_r(line, " ", &s2);
		const struct user *u = store_lookup(&s, name);
		if (!CHECK(u != NULL))
			continue;
		users++;
		for (int n = 0; n <= 49; n++) {
			const char *want = strtok_r(NULL, " ", &s2);
			if (!CHECK(want != NULL))
				break;
			if (!CHECK_STR(level_name(user_access(u, n)), want))
				fprintf(stderr, "  %s, port %d\n", name, n);
		}
	}
	CHECK_INT(users, 6);
	free(f);
	store_close(&s);
}

/* access_test.go's TestAccessLevels. */
TEST(access_levels)
{
	struct user u = {.role = ROLE_USER};
	u.use.bits = 1u << 1 | 1u << 2;
	u.watch.bits = 1u << 3;
	u.manage.bits = 1u << 2 | 1u << 4;
	CHECK_INT(user_access(&u, 1), LEVEL_USE);
	CHECK_INT(user_access(&u, 2), LEVEL_MANAGE);
	CHECK_INT(user_access(&u, 3), LEVEL_WATCH);
	CHECK_INT(user_access(&u, 4), LEVEL_MANAGE);
	CHECK_INT(user_access(&u, 5), LEVEL_NONE);
	struct user all = {.role = ROLE_USER, .use_all = true}; /* ports null: uses all */
	CHECK_INT(user_access(&all, 9), LEVEL_USE);
	CHECK_INT(user_access(&all, 48), LEVEL_USE);
	struct user admin = {.role = ROLE_ADMIN}; /* ports [] */
	CHECK_INT(user_access(&admin, 7), LEVEL_MANAGE);
	struct user none = {.role = ROLE_USER}; /* ports [], no watch */
	CHECK_INT(user_access(&none, 1), LEVEL_NONE);
	struct user watcher = {.role = ROLE_USER};
	watcher.watch.bits = 1u << 5;
	CHECK_INT(user_access(&watcher, 5), LEVEL_WATCH);
	CHECK_INT(user_access(&watcher, 6), LEVEL_NONE);
	CHECK_STR(level_name(LEVEL_WATCH), "watch");
	CHECK_STR(level_name(LEVEL_MANAGE), "manage");
	CHECK_STR(level_name(LEVEL_NONE), "none");
	CHECK_STR(level_name(LEVEL_USE), "use");
	CHECK(LEVEL_NONE < LEVEL_WATCH && LEVEL_WATCH < LEVEL_USE && LEVEL_USE < LEVEL_MANAGE);
}

/* The Go service's hashes check here. */
TEST(check_go_passwords)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	copy_fixture("go-written.json", p);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_check(&s, "alice", "alice's password"), 1);
	CHECK_INT(store_check(&s, "alice", "alice's passwore"), 0);
	CHECK_INT(store_check(&s, "alice", ""), 0);
	CHECK_INT(store_check(&s, "admin", "admin"), 1);
	CHECK_INT(store_check(&s, "frank", "given by admin"), 1);
	CHECK_INT(store_check(&s, "nobody", "alice's password"), 0);
	CHECK_INT(store_check(&s, "dave", "dave's password"), 0);
	store_close(&s);
}

/* Changes that keep every hash, on the Go service's file: the Go service's file after each. */
TEST(changes_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	char err[512];
	struct store s;

	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_set_role(&s, "bob", "admin", err, sizeof err), 0);
	CHECK(same_as_fixture(p, "after-role.json"));
	store_close(&s);

	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_set_role(&s, "carol", "user", err, sizeof err), 0);
	CHECK(same_as_fixture(p, "after-demote.json"));
	store_close(&s);

	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_delete(&s, "erin", err, sizeof err), 0);
	CHECK(same_as_fixture(p, "after-delete.json"));
	store_close(&s);

	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	char k1[256];
	snprintf(k1, sizeof k1, " %s  spaced \xc2\xa0 comment\xe3\x80\x80x ", ed_key(9));
	const char *ks[] = {k1, ed_key(10)};
	CHECK_INT(store_set_keys(&s, "alice", ks, 2, err, sizeof err), 0);
	CHECK(same_as_fixture(p, "after-keys.json"));
	store_close(&s);

	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_set_keys(&s, "bob", NULL, 0, err, sizeof err), 0);
	CHECK(same_as_fixture(p, "after-nokeys.json"));
	store_close(&s);

	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	char k2[256];
	snprintf(k2, sizeof k2, "ssh-ed25519\xc2\xa0%s\xe2\x80\x83" "c\xc2\x85" "d\xff\xe2\x80\xa8" "e",
		 ed_key(4) + 12);
	const char *ks2[] = {k2};
	CHECK_INT(store_set_keys(&s, "bob", ks2, 1, err, sizeof err), 0);
	CHECK(same_as_fixture(p, "after-keys2.json"));
	store_close(&s);
}

/* Refused changes: Go's texts (errors.txt, in the order of these calls), the file untouched. */
TEST(refusals_as_go)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	char *f = slurp(fixture("errors.txt"), NULL);
	REQUIRE(f != NULL);
	char *save, *line = strtok_r(f, "\n", &save);
	if (line && line[0] == '#')
		line = strtok_r(NULL, "\n", &save);
	char rsa[64], k[512], err[1024];
	snprintf(rsa, sizeof rsa, "ssh-rsa AAAAB3NzaC1yc2E=");
	const char *pw129 = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
			    "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
	const int p0[] = {0}, p49[] = {49}, p212[] = {2, 1, 2};
	const char *rsakey[] = {"ssh-rsa AAAA"};
	char e1[128];
	snprintf(e1, sizeof e1, "%s", ed_key(1));
	for (int i = 0;; i++) {
		struct store s;
		copy_fixture("go-written.json", p);
		REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
		err[0] = '\0';
		int rc;
		const char *two[2] = {ed_key(5), k};
		switch (i) {
		case 0: rc = store_set_role(&s, "bob", "wizard", err, sizeof err); break;
		case 1: rc = store_set_role(&s, "nobody-here", "admin", err, sizeof err); break;
		case 2: rc = store_delete(&s, "nobody-here", err, sizeof err); break;
		case 3: {
			const char *one[] = {e1};
			rc = store_set_keys(&s, "nobody-here", one, 1, err, sizeof err);
			break;
		}
		case 4: case 5: case 6: case 7: case 8: case 9: case 10: case 11: case 12:
		case 13: case 14: case 15: case 16: {
			switch (i) {
			case 4: snprintf(k, sizeof k, "%s", rsa); break;
			case 5: snprintf(k, sizeof k, "command=\"sh\" %s", e1); break;
			case 6: snprintf(k, sizeof k, "ssh-ed25519 !!!!"); break;
			case 7: snprintf(k, sizeof k, "ssh-ed25519 %s", rsa + 8); break;
			case 8: snprintf(k, sizeof k, "%s a\x1b" "b", e1); break;
			case 9: k[0] = '\0'; break;
			case 10: snprintf(k, sizeof k, "ssh-ed25519"); break;
			case 11: snprintf(k, sizeof k, "%s\n%s", e1, e1); break;
			case 12: snprintf(k, sizeof k, "%s\x7f", e1); break;
			case 13: snprintf(k, sizeof k, "%s=", e1); break;
			case 14: snprintf(k, sizeof k, "%.*s", (int)strlen(e1) - 4, e1); break;
			case 15: snprintf(k, sizeof k, "\xc3\xa9 x"); break;
			case 16: snprintf(k, sizeof k, "ssh-ed25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); break;
			}
			rc = store_set_keys(&s, "alice", two, 2, err, sizeof err);
			break;
		}
		case 17: rc = store_set_password(&s, "nobody-here", "pw", false, err, sizeof err); break;
		case 18: rc = store_set_password(&s, "Bad", "pw", false, err, sizeof err); break;
		case 19: rc = store_set_password(&s, "a\n", "pw", false, err, sizeof err); break;
		case 20: rc = store_set_password(&s, "\xc3\xb6", "pw", false, err, sizeof err); break;
		case 21: rc = store_set_password(&s, "root", "pw", false, err, sizeof err); break;
		case 22: rc = store_set_password(&s, "alice", "", false, err, sizeof err); break;
		case 23: rc = store_set_password(&s, "alice", pw129, false, err, sizeof err); break;
		case 24: rc = store_set_password(&s, "nobody-here", "pw", true, err, sizeof err); break;
		case 25: rc = store_set_password(&s, "alice", "", true, err, sizeof err); break;
		case 26: rc = store_create(&s, "alice", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err); break;
		case 27: rc = store_create(&s, "root", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err); break;
		case 28: rc = store_create(&s, "sshd", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err); break;
		case 29: rc = store_create(&s, "gus", "pw", "wizard", NULL, 0, NULL, 0, false, err, sizeof err); break;
		case 30: rc = store_create(&s, "gus", "pw", "user", p0, 1, NULL, 0, false, err, sizeof err); break;
		case 31: rc = store_create(&s, "gus", "pw", "user", p49, 1, NULL, 0, false, err, sizeof err); break;
		case 32: rc = store_create(&s, "gus", "pw", "user", p212, 3, NULL, 0, false, err, sizeof err); break;
		case 33: rc = store_create(&s, "gus", "pw", "user", NULL, 0, rsakey, 1, false, err, sizeof err); break;
		case 34: rc = store_create(&s, "gus", "", "user", NULL, 0, NULL, 0, false, err, sizeof err); break;
		case 35: rc = store_create(&s, "Gus", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err); break;
		case 36: rc = store_create(&s, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err); break;
		default:
			store_close(&s);
			CHECK(line == NULL);
			free(f);
			return;
		}
		if (!CHECK(line != NULL)) {
			store_close(&s);
			break;
		}
		const char *want = strchr(line, '\t');
		REQUIRE(want != NULL);
		CHECK_INT(rc, -1);
		if (!CHECK_STR(err, want + 1))
			fprintf(stderr, "  call %d: %s\n", i, line);
		CHECK(same_as_fixture(p, "go-written.json"));
		store_close(&s);
		line = strtok_r(NULL, "\n", &save);
	}
	free(f);
}

/* The last administrator is kept, and stays one (store_unit_test.go TestLastAdminKept,
 * TestSetRole; texts from last-admin.txt). */
TEST(last_admin_kept)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	char *f = slurp(fixture("last-admin.txt"), NULL);
	REQUIRE(f != NULL);
	char *del = strchr(f, '\t') + 1;
	char *nl = strchr(del, '\n');
	*nl = '\0';
	char *demote = strchr(nl + 1, '\t') + 1;
	demote[strcspn(demote, "\n")] = '\0';

	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "users.json"), NULL, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "alice", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "bob", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(store_delete(&s, "alice", err, sizeof err), -1);
	CHECK_STR(err, del);
	CHECK_INT(store_set_role(&s, "alice", "user", err, sizeof err), -1);
	CHECK_STR(err, demote);
	CHECK_INT(store_delete(&s, "bob", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "alice", err, sizeof err), -1); /* the last user, an admin */
	CHECK(store_lookup(&s, "alice") != NULL);
	CHECK_INT(store_create(&s, "carol", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_INT(store_set_role(&s, "alice", "user", err, sizeof err), 0); /* one of two */
	CHECK_INT(store_set_role(&s, "carol", "user", err, sizeof err), -1);
	CHECK_INT(store_set_role(&s, "alice", "admin", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "carol", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "alice", err, sizeof err), -1);
	store_close(&s);
	free(f);
}

/* ---- the brief's and store_test.go's own cases ---- */

TEST(private_file_refused)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	put(p, "{\"users\":[]}", 12, 0640);
	struct store s;
	char err[512], want[1024];
	CHECK_INT(store_open(&s, p, NULL, err, sizeof err), -1);
	snprintf(want, sizeof want,
		 "%s can be read by others (mode 0640): it holds password hashes; want 0600", p);
	CHECK_STR(err, want);
	put(p, "{\"users\":[]}", 12, 0604);
	CHECK_INT(store_open(&s, p, NULL, err, sizeof err), -1);
	snprintf(want, sizeof want,
		 "%s can be read by others (mode 0604): it holds password hashes; want 0600", p);
	CHECK_STR(err, want);
	/* A symbolic link is refused (its own mode is 0777), as is a directory. */
	const char *other = path_in(d, "other.json");
	put(other, "{\"users\":[]}", 12, 0600);
	unlink(p);
	REQUIRE(symlink(other, p) == 0);
	CHECK_INT(store_open(&s, p, NULL, err, sizeof err), -1);
	unlink(p);
	REQUIRE(mkdir(p, 0700) == 0);
	CHECK_INT(store_open(&s, p, NULL, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is not a plain file", p);
	CHECK_STR(err, want);
}

TEST(missing_file_is_empty)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	int n = -1;
	store_users(&s, &n);
	CHECK_INT(n, 0);
	CHECK(store_ssh_passwords(&s));
	CHECK_INT(nfiles(d), 0); /* opening writes nothing */
	CHECK_INT(store_create(&s, "admin", "first password", "admin", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	struct stat st;
	CHECK(stat(p, &st) == 0 && (st.st_mode & 0777) == 0600);
	CHECK_INT(nfiles(d), 1);
	store_close(&s);
	struct store s2;
	REQUIRE(store_open(&s2, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_check(&s2, "admin", "first password"), 1);
	CHECK_INT(store_check(&s2, "admin", "wrong"), 0);
	store_close(&s2);
}

/* store_unit_test.go TestSystemNamesRefused, and root on the Opengear. */
TEST(reserved_names)
{
	static const char *const names[] = {"root", "daemon", "bin", "sys", "sync", "mail", "www-data",
					    "operator", "nobody", "sshd", "consoled", "uplink", "lighttpd"};
	for (int og = 0; og < 2; og++) {
		const char *d = t_tmpdir();
		REQUIRE(d);
		char p[4200];
		snprintf(p, sizeof p, "%s/users-%d.json", d, og);
		struct store s;
		char err[512], want[512];
		REQUIRE(store_open(&s, p, og ? &opengear : NULL, err, sizeof err) == 0);
		REQUIRE(store_create(&s, "admin", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
		for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
			int rc = store_create(&s, names[i], "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err);
			if (og && strcmp(names[i], "root") == 0) {
				CHECK_INT(rc, 0);
				continue;
			}
			CHECK_INT(rc, -1);
			snprintf(want, sizeof want, "\"%s\" is one of the unit's own accounts and cannot be a user", names[i]);
			CHECK_STR(err, want);
			CHECK(store_lookup(&s, names[i]) == NULL);
		}
		/* An account that only the SLC has: refused here too. */
		CHECK_INT(store_create(&s, "condev", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
		CHECK_INT(store_create(&s, "conproxy", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
		CHECK_INT(store_create(&s, "condial", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
		CHECK_INT(store_create(&s, "con-neigh", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
		const struct user *root = store_lookup(&s, "root");
		if (og) {
			REQUIRE(root != NULL);
			CHECK_INT(root->uid, 0);
			CHECK(store_by_uid(&s, 0) == root);
		} else {
			CHECK(root == NULL);
			CHECK(store_by_uid(&s, 0) == NULL);
		}
		store_close(&s);
	}
}

/* store_test.go TestStore's names. */
TEST(bad_names_and_passwords)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "users.json"), NULL, err, sizeof err) == 0);
	static const char *const bad[] = {"", "Admin", "a b", "root/x", "-x", "1abc",
					  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "a\n", "\xc3\xb6"};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		CHECK(!users_valid_name(bad[i]));
		CHECK_INT(store_create(&s, bad[i], "some password", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
	}
	CHECK(users_valid_name("ok_name-1"));
	CHECK(users_valid_name("_"));
	CHECK(users_valid_name("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
	CHECK_INT(store_create(&s, "ok_name-1", "", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
	CHECK_STR(err, "the password is empty");
	CHECK_INT(store_create(&s, "ok_name-1", "pw pw pw", "wizard", NULL, 0, NULL, 0, false, err, sizeof err), -1);
	CHECK_STR(err, "unknown role \"wizard\"");
	store_close(&s);
}

/* Another process replaces the file; the next lookup sees it. A damaged rewrite leaves the
 * store as it was (store_unit_test.go TestReloadAfterAnotherWriter). */
TEST(reload_on_change)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	struct store service, cmd;
	char err[512];
	REQUIRE(store_open(&service, p, NULL, err, sizeof err) == 0);
	CHECK(store_lookup(&service, "alice") == NULL);
	REQUIRE(store_open(&cmd, p, NULL, err, sizeof err) == 0);
	REQUIRE(store_create(&cmd, "alice", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	const struct user *u = store_lookup(&service, "alice");
	CHECK(u != NULL);
	CHECK(store_by_uid(&service, 2000) != NULL);
	CHECK_INT(store_check(&service, "alice", "pw"), 1);
	/* A damaged rewrite (a new file, so a new inode): the service keeps what it had. */
	const char *tmp = path_in(d, "tmp");
	put(tmp, "{damaged", 8, 0600);
	REQUIRE(rename(tmp, p) == 0);
	CHECK(store_lookup(&service, "alice") != NULL);
	/* Demoted, then removed, by the other writer. */
	store_close(&cmd);
	REQUIRE(store_open(&cmd, p, NULL, err, sizeof err) == -1); /* the damaged file */
	copy_fixture("go-written.json", p);
	CHECK(store_lookup(&service, "alice") != NULL);
	CHECK(store_lookup(&service, "carol") != NULL);
	CHECK_INT(store_lookup(&service, "carol")->role, ROLE_ADMIN);
	REQUIRE(store_open(&cmd, p, NULL, err, sizeof err) == 0);
	REQUIRE(store_set_role(&cmd, "carol", "user", err, sizeof err) == 0);
	CHECK_INT(store_lookup(&service, "carol")->role, ROLE_USER);
	REQUIRE(store_delete(&cmd, "carol", err, sizeof err) == 0);
	CHECK(store_lookup(&service, "carol") == NULL);
	CHECK(store_by_uid(&service, 2003) == NULL);
	int n;
	store_users(&service, &n);
	CHECK_INT(n, 5);
	/* The service's own change after that keeps the other writer's. */
	REQUIRE(store_delete(&service, "erin", err, sizeof err) == 0);
	CHECK(store_lookup(&cmd, "erin") == NULL);
	CHECK(store_lookup(&cmd, "carol") == NULL);
	store_close(&cmd);
	store_close(&service);
}

/* A con-users stopped in the middle of its write (it holds the folder) keeps no service with
 * users from starting: nothing is to be made, so nothing is waited for. */
TEST(default_user_folder_held)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct store s;
	char err[512];
	const char *p = path_in(d, "users.json");
	REQUIRE(store_open(&s, p, &opengear, err, sizeof err) == 0);
	REQUIRE(store_make_default(&s, err, sizeof err) == 1);
	int lock = safefile_lock(p, 0, err, sizeof err);
	REQUIRE(lock >= 0);
	struct timespec a, b;
	clock_gettime(CLOCK_MONOTONIC, &a);
	CHECK_INT(store_make_default(&s, err, sizeof err), 0);
	clock_gettime(CLOCK_MONOTONIC, &b);
	CHECK(b.tv_sec - a.tv_sec < 5);
	safefile_unlock(lock);
	store_close(&s);
}

/* The default administrator: the SLC's, and the Opengear's root. */
TEST(default_user)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "slc.json"), NULL, err, sizeof err) == 0);
	CHECK_INT(store_make_default(&s, err, sizeof err), 1);
	CHECK_STR(store_default_notice(&s),
		  "no users: made the default administrator admin/admin, whose password must be changed at the first login");
	const struct user *u = store_lookup(&s, "admin");
	REQUIRE(u != NULL);
	CHECK(u->role == ROLE_ADMIN && u->must_change && u->use_all);
	CHECK_INT(u->uid, 2000);
	CHECK_INT(store_check(&s, "admin", "admin"), 1);
	CHECK(strncmp(u->hash, "$6$rounds=2500$", 15) == 0);
	/* With a user there already, nothing is made or changed. */
	CHECK_INT(store_set_password(&s, "admin", "changed", false, err, sizeof err), 0);
	CHECK(!store_lookup(&s, "admin")->must_change);
	CHECK_INT(store_make_default(&s, err, sizeof err), 0);
	CHECK_INT(store_check(&s, "admin", "changed"), 1);
	CHECK_INT(store_create(&s, "bob", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_INT(store_lookup(&s, "bob")->uid, 2001);
	store_close(&s);

	const char *p = path_in(d, "og.json");
	REQUIRE(store_open(&s, p, &opengear, err, sizeof err) == 0);
	CHECK_INT(store_make_default(&s, err, sizeof err), 1);
	CHECK_STR(store_default_notice(&s),
		  "no users: made the default administrator root/default, whose password must be changed at the first login");
	u = store_lookup(&s, "root");
	REQUIRE(u != NULL);
	CHECK(u->role == ROLE_ADMIN && u->must_change && u->use_all);
	CHECK_INT(u->uid, 0);
	CHECK(store_by_uid(&s, 0) == u);
	CHECK_INT(store_check(&s, "root", "default"), 1);
	CHECK(store_lookup(&s, "admin") == NULL);
	CHECK_INT(store_make_default(&s, err, sizeof err), 0);
	CHECK_INT(store_create(&s, "bob", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_INT(store_lookup(&s, "bob")->uid, 2000); /* root takes no uid from the users' range */
	store_close(&s);
	/* Root's uid 0 is not written (Go's omitempty) and comes back as 0. */
	char *f = slurp(p, NULL);
	REQUIRE(f != NULL);
	CHECK(strstr(f, "\"uid\": 0") == NULL);
	CHECK(strstr(f, "\"name\": \"root\"") != NULL);
	free(f);
	REQUIRE(store_open(&s, p, &opengear, err, sizeof err) == 0);
	CHECK_INT(store_lookup(&s, "root")->uid, 0);
	CHECK_INT(store_lookup(&s, "bob")->uid, 2000);
	store_close(&s);
	/* Read without the option (the SLC's store), root is refused, never renumbered (ruling
	 * R22; Go would give it uid 2001): the file stays as it is. */
	size_t before_len;
	char *before = slurp(p, &before_len);
	CHECK_INT(store_open(&s, p, NULL, err, sizeof err), -1);
	char want[4300];
	snprintf(want, sizeof want, "%s: user \"root\" is not a valid entry: root is the system's own account (a user only with -root-is-user)", p);
	CHECK_STR(err, want);
	CHECK(before != NULL && same_bytes(p, before, before_len, "before"));
	free(before);
}

/* Root on the Opengear has uid 0 and no other. */
TEST(root_uid)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	static const char f1[] = "{\"users\":[{\"name\":\"root\",\"hash\":\"h\",\"role\":\"admin\",\"uid\":2000}]}";
	put(p, f1, sizeof f1 - 1, 0600);
	struct store s;
	char err[512], want[1024];
	CHECK_INT(store_open(&s, p, &opengear, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s: user \"root\" has uid 2000; root's is 0", p);
	CHECK_STR(err, want);
	static const char f2[] = "{\"users\":[{\"name\":\"amy\",\"hash\":\"h\",\"role\":\"user\"},"
				 "{\"name\":\"root\",\"hash\":\"h\",\"role\":\"admin\"}]}";
	put(p, f2, sizeof f2 - 1, 0600);
	REQUIRE(store_open(&s, p, &opengear, err, sizeof err) == 0);
	CHECK_INT(store_lookup(&s, "root")->uid, 0);
	CHECK_INT(store_lookup(&s, "amy")->uid, 2000);
	CHECK_INT(s.next, 2001);
	store_close(&s);
}

/* store_unit_test.go TestUIDs. */
TEST(uids)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "users.json"), NULL, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "alice", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "bob", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "carol", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(store_lookup(&s, "alice")->uid, 2000);
	CHECK_INT(store_lookup(&s, "bob")->uid, 2001);
	CHECK_INT(store_lookup(&s, "carol")->uid, 2002);
	CHECK_INT(store_delete(&s, "bob", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "bob", err, sizeof err), -1);
	CHECK_STR(err, "no user \"bob\"");
	REQUIRE(store_create(&s, "dave", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(store_lookup(&s, "dave")->uid, 2003); /* a deleted user's uid is not given again */
	/* A new password keeps the uid, the role and the keys. */
	const char *k[] = {ed_key(1)};
	REQUIRE(store_set_keys(&s, "alice", k, 1, err, sizeof err) == 0);
	REQUIRE(store_set_password(&s, "alice", "new", false, err, sizeof err) == 0);
	const struct user *u = store_lookup(&s, "alice");
	CHECK_INT(u->uid, 2000);
	CHECK(u->role == ROLE_USER);
	CHECK_INT(u->nkeys, 1);
	CHECK_STR(u->keys[0], ed_key(1));
	CHECK_INT(store_check(&s, "alice", "new"), 1);
	CHECK_INT(store_check(&s, "alice", "pw"), 0);
	store_close(&s);
}

/* A password an administrator sets must be changed; the user's own clears that
 * (TestResetPasswordMustChange, TestSetPasswordClearsMustChange). */
TEST(must_change)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "bob", "first one", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(store_set_password(&s, "bob", "given by admin", true, err, sizeof err), 0);
	CHECK(store_lookup(&s, "bob")->must_change);
	CHECK_INT(store_check(&s, "bob", "given by admin"), 1);
	store_close(&s);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK(store_lookup(&s, "bob")->must_change);
	CHECK_INT(store_set_password(&s, "bob", "a new one", false, err, sizeof err), 0);
	store_close(&s);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK(!store_lookup(&s, "bob")->must_change);
	CHECK_INT(store_check(&s, "bob", "a new one"), 1);
	store_close(&s);
}

/* store_unit_test.go TestCreateWhole. */
TEST(create_whole)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	const int ports[] = {4, 2};
	const char *k[] = {ed_key(1)};
	REQUIRE(store_create(&s, "carol", "her password", "user", ports, 2, k, 1, true, err, sizeof err) == 0);
	const struct user *u = store_lookup(&s, "carol");
	REQUIRE(u != NULL);
	CHECK(u->role == ROLE_USER && u->must_change && !u->use_all && u->nkeys == 1);
	CHECK(u->use.bits == (1u << 2 | 1u << 4));
	CHECK(u->uid >= USERS_FIRST_UID);
	CHECK_INT(store_check(&s, "carol", "her password"), 1);
	CHECK_INT(store_create(&s, "carol", "x", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
	CHECK_INT(store_create(&s, "root", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
	const int none[] = {0};
	REQUIRE(store_create(&s, "erin", "pw", "user", none, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(user_access(store_lookup(&s, "erin"), 1), LEVEL_NONE);
	store_close(&s);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK(store_lookup(&s, "root") == NULL);
	CHECK_INT(user_access(store_lookup(&s, "erin"), 1), LEVEL_NONE); /* [] stays none */
	CHECK_INT(user_access(store_lookup(&s, "carol"), 4), LEVEL_USE);
	CHECK_INT(user_access(store_lookup(&s, "carol"), 3), LEVEL_NONE);
	store_close(&s);
}

/* A change that cannot be saved is undone, with Go's text for the failed write. */
TEST(failed_save_undone)
{
	if (geteuid() == 0)
		return; /* root writes into a read-only directory */
	const char *d = t_tmpdir();
	REQUIRE(d);
	char sub[4200], p[4300];
	snprintf(sub, sizeof sub, "%s/state", d);
	REQUIRE(mkdir(sub, 0700) == 0);
	snprintf(p, sizeof p, "%s/users.json", sub);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "alice", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	REQUIRE(store_create(&s, "bob", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	REQUIRE(chmod(sub, 0500) == 0);
	CHECK_INT(store_delete(&s, "bob", err, sizeof err), -1);
	char want[4400];
	snprintf(want, sizeof want, "open %s/.users-", sub);
	CHECK(strncmp(err, want, strlen(want)) == 0);
	CHECK(strstr(err, ": permission denied") != NULL);
	CHECK(store_lookup(&s, "bob") != NULL);
	CHECK_INT(store_create(&s, "carol", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), -1);
	CHECK(store_lookup(&s, "carol") == NULL);
	CHECK_INT(store_set_role(&s, "bob", "admin", err, sizeof err), -1);
	CHECK(store_lookup(&s, "bob")->role == ROLE_USER);
	const char *k[] = {ed_key(3)};
	CHECK_INT(store_set_keys(&s, "bob", k, 1, err, sizeof err), -1);
	CHECK_INT(store_lookup(&s, "bob")->nkeys, 0);
	CHECK_INT(store_set_password(&s, "bob", "other", true, err, sizeof err), -1);
	CHECK(!store_lookup(&s, "bob")->must_change);
	CHECK_INT(store_check(&s, "bob", "pw"), 1);
	REQUIRE(chmod(sub, 0700) == 0);
	CHECK_INT(store_create(&s, "carol", "pw", "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_INT(store_lookup(&s, "carol")->uid, 2002); /* the failed one gave its uid back */
	store_close(&s);
}

/* users_clean_key: single spaces, the comment kept. */
TEST(clean_key)
{
	char *out = NULL, err[512], in[256], want[256];
	snprintf(in, sizeof in, "  %s   my   laptop ", ed_key(7));
	snprintf(want, sizeof want, "%s my laptop", ed_key(7));
	REQUIRE(users_clean_key(in, &out, err, sizeof err) == 0);
	CHECK_STR(out, want);
	free(out);
	CHECK_INT(users_clean_key("ssh-rsa AAAA", &out, err, sizeof err), -1);
}

/* Ruling R11: the stamp of a save is the file the store wrote (fstat before the rename), so
 * another writer's rename right after it is seen at the next lookup. */
TEST(other_writer_right_after_save)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	copy_fixture("go-written.json", p);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK(store_lookup(&s, "erin") != NULL);
	race_path = p;
	race_data = "{\"users\":[{\"name\":\"zoe\",\"hash\":\"h\",\"role\":\"admin\",\"uid\":2500}],\"next_uid\":2501}";
	REQUIRE(store_delete(&s, "erin", err, sizeof err) == 0);
	CHECK(race_path == NULL); /* the other writer did write */
	CHECK(store_lookup(&s, "zoe") != NULL);
	CHECK(store_lookup(&s, "alice") == NULL);
	int n;
	store_users(&s, &n);
	CHECK_INT(n, 1);
	store_close(&s);
}

/* Ruling R11: users.json is read up to 1 MiB; a bigger file is refused with safefile's text. */
TEST(read_cap)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	size_t n = (size_t)1 << 20;
	char *big = malloc(n + 1);
	REQUIRE(big != NULL);
	memset(big, ' ', n + 1);
	memcpy(big, "{\"users\":[]}", 12);
	put(p, big, n, 0600);
	struct store s;
	char err[4096], want[4096];
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	store_close(&s);
	put(p, big, n + 1, 0600);
	CHECK_INT(store_open(&s, p, NULL, err, sizeof err), -1);
	snprintf(want, sizeof want, "%s is over 1048576 bytes", p);
	CHECK_STR(err, want);
	free(big);
}

/* Ruling R13: with root_is_user, root (uid 0) is the system's root (the accounts make it
 * so): it is never removed nor made an ordinary user, even when other administrators are
 * there. Texts of our own (Go has no root): "... and is kept", "... and stays an
 * administrator", after "no user" as the last administrator's. */
TEST(opengear_root_kept)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "users.json"), &opengear, err, sizeof err) == 0);
	REQUIRE(store_make_default(&s, err, sizeof err) == 1);
	REQUIRE(store_create(&s, "alice", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK_INT(store_delete(&s, "root", err, sizeof err), -1);
	CHECK_STR(err, "root is the system's superuser (uid 0) and is kept");
	CHECK_INT(store_set_role(&s, "root", "user", err, sizeof err), -1);
	CHECK_STR(err, "root is the system's superuser (uid 0) and stays an administrator");
	CHECK_INT(store_set_role(&s, "root", "boss", err, sizeof err), -1);
	CHECK_STR(err, "unknown role \"boss\" (admin or user)");
	CHECK_INT(store_set_role(&s, "root", "admin", err, sizeof err), 0);
	const struct user *u = store_lookup(&s, "root");
	CHECK(u != NULL && u->role == ROLE_ADMIN && u->uid == 0);
	/* alice is not the last administrator: alice may go */
	CHECK_INT(store_set_role(&s, "alice", "user", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "alice", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "root", err, sizeof err), -1);
	CHECK_STR(err, "root is the system's superuser (uid 0) and is kept");
	store_close(&s);
	/* a root a hand-made file made an ordinary user may become an administrator, not
	 * stay or go */
	static const char f[] = "{\"users\":[{\"name\":\"amy\",\"hash\":\"h\",\"role\":\"admin\",\"uid\":2000},"
				"{\"name\":\"root\",\"hash\":\"h\",\"role\":\"user\"}]}";
	put(path_in(d, "users.json"), f, sizeof f - 1, 0600);
	REQUIRE(store_open(&s, path_in(d, "users.json"), &opengear, err, sizeof err) == 0);
	CHECK_INT(store_delete(&s, "root", err, sizeof err), -1);
	CHECK_INT(store_set_role(&s, "root", "user", err, sizeof err), -1);
	CHECK_INT(store_set_role(&s, "root", "admin", err, sizeof err), 0);
	store_close(&s);
	/* without root_is_user nothing is said of root (the store has none) */
	REQUIRE(store_open(&s, path_in(d, "other.json"), NULL, err, sizeof err) == 0);
	CHECK_INT(store_delete(&s, "root", err, sizeof err), -1);
	CHECK_STR(err, "no user \"root\"");
	store_close(&s);
}

/* store_set_hash: store_set_password's checks and texts with the hash made elsewhere (the
 * web's password page hashes on a thread of its own), the hash kept as given. */
TEST(set_hash)
{
	const char *d = t_tmpdir();
	REQUIRE(d);
	const char *p = path_in(d, "users.json");
	struct store s;
	char err[512], err2[512];
	static const struct {
		const char *name;
		bool must;
	} bad[] = {{"nobody-here", false}, {"Bad", false}, {"a\n", false}, {"\xc3\xb6", false},
		   {"root", false}, {"nobody-here", true}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		copy_fixture("go-written.json", p);
		REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
		err[0] = err2[0] = '\0';
		CHECK_INT(store_set_password(&s, bad[i].name, "pw", bad[i].must, err, sizeof err), -1);
		CHECK_INT(store_set_hash(&s, bad[i].name, NULL, "$6$x$y", bad[i].must, err2, sizeof err2), -1);
		CHECK_STR(err2, err);
		CHECK(same_as_fixture(p, "go-written.json"));
		store_close(&s);
	}
	copy_fixture("go-written.json", p);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	char h[128];
	REQUIRE(crypt6_hash("a new password", h) == 0);
	CHECK_INT(store_set_hash(&s, "alice", NULL, "", false, err, sizeof err), -1);
	CHECK_STR(err, "the password hash is not one the store can keep");
	char longh[200];
	memset(longh, 'h', 128);
	longh[128] = '\0';
	CHECK_INT(store_set_hash(&s, "alice", NULL, longh, false, err, sizeof err), -1);
	CHECK_STR(err, "the password hash is not one the store can keep");
	CHECK_INT(store_set_hash(&s, "alice", NULL, h, true, err, sizeof err), 0);
	const struct user *u = store_lookup(&s, "alice");
	REQUIRE(u != NULL);
	CHECK_STR(u->hash, h);
	CHECK(u->must_change);
	CHECK_INT(store_set_hash(&s, "alice", NULL, h, false, err, sizeof err), 0);
	CHECK(!store_lookup(&s, "alice")->must_change);
	CHECK_INT(store_check(&s, "alice", "a new password"), 1);
	store_close(&s);
	/* saved: another store sees it */
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	CHECK_INT(store_check(&s, "alice", "a new password"), 1);
	store_close(&s);
}

static void give(void *arg, struct user *u, int n)
{
	for (int i = 0; i < n; i++)
		if (strcmp(u[i].name, "bob") == 0 && u[i].uid == 2001)
			u[i].usb[2] = *(unsigned char *)arg;
}

/* The rights on the USB consoles come from elsewhere, whichever way the accounts are read; those in
 * the file (an archive's, of a release that had them there) give nobody anything and are not kept. */
TEST(usb_rights_from_elsewhere)
{
	const char *d = t_tmpdir(), *p = path_in(d, "users.json");
	struct store s;
	char err[512] = "";
	unsigned char level = LEVEL_USE;
	struct store_opts o = {.grants = give, .grants_arg = &level};
	static const char body[] =
		"{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
		"{\"name\":\"bob\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1],\"systems\":{\"102\":\"watch\",\"201\":\"manage\",\"300\":\"use\"}}]}";
	put(p, body, sizeof body - 1, 0600);
	REQUIRE(store_open(&s, p, &o, err, sizeof err) == 0);
	const struct user *u = store_lookup(&s, "bob");
	CHECK(user_access(u, 203) == LEVEL_USE && user_access(u, 201) == LEVEL_NONE && user_access(u, 102) == LEVEL_WATCH);
	CHECK(user_access(u, 200) == LEVEL_NONE && user_access(u, 217) == LEVEL_NONE);
	CHECK(user_access(store_lookup(&s, "alice"), 201) == LEVEL_MANAGE);
	struct buf b = {0};
	CHECK(users_usb_text(&b, u));
	CHECK_STR(buf_str(&b), "USB-3 use");
	buf_free(&b);
	level = LEVEL_MANAGE;
	CHECK(user_access(store_lookup(&s, "bob"), 203) == LEVEL_USE);
	store_regrant(&s);
	CHECK(user_access(store_lookup(&s, "bob"), 203) == LEVEL_MANAGE);
	struct store_draft dr = {0};
	REQUIRE(store_draft_begin(&s, &dr, err, sizeof err) == 0);
	CHECK_INT(store_set_role(&dr.d, "bob", "user", err, sizeof err), 0);
	CHECK_INT(store_draft_write(&dr, err, sizeof err), 0);
	level = LEVEL_WATCH;
	store_draft_end(&s, &dr, true);
	CHECK(user_access(store_lookup(&s, "bob"), 203) == LEVEL_WATCH);
	char *text = slurp(p, NULL);
	CHECK(text != NULL && strstr(text, "\"300\"") != NULL && strstr(text, "\"201\"") == NULL && strstr(text, "\"203\"") == NULL);
	free(text);
	store_close(&s);
}

/* The defined systems a user is given (Go's access_test.go): neither every port nor the port
 * lists reach one; a level gives what it says there and nothing elsewhere. */
TEST(systems_given)
{
	const char *d = t_tmpdir(), *p = path_in(d, "users.json");
	struct store s;
	char err[512] = "";
	static const char body[] =
		"{\"users\":[{\"name\":\"alice\",\"hash\":\"x\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
		"{\"name\":\"bob\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2001,\"ports\":[1],\"systems\":{\"117\":\"use\",\"101\":\"owner\",\"102\":\"watch\"}},"
		"{\"name\":\"rita\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2002,\"ports\":null},"
		"{\"name\":\"sam\",\"hash\":\"x\",\"role\":\"user\",\"uid\":2003,\"ports\":null}]}";
	put(p, body, sizeof body - 1, 0600);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	const struct user *u = store_lookup(&s, "bob"); /* what this release does not know gives nothing */
	CHECK(user_access(u, 102) == LEVEL_WATCH && user_access(u, 101) == LEVEL_NONE && user_access(u, 117) == LEVEL_NONE);
	u = store_lookup(&s, "alice");
	CHECK(user_access(u, 101) == LEVEL_MANAGE && user_access(u, 116) == LEVEL_MANAGE);
	u = store_lookup(&s, "rita");
	CHECK(user_access(u, 101) == LEVEL_NONE && user_access(u, 116) == LEVEL_NONE && user_access(u, 48) == LEVEL_USE);
	static const struct gjd_pair bad[] = {{"100", "use"}, {"117", "use"}, {"200", "use"}, {"217", "use"}, {"0201", "use"}, {"0101", "use"}, {"1", "use"}, {"x", "use"},
					      {"101", "admin"}, {"101", ""}, {"101", "none"}};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
		CHECK_INT(store_set_systems(&s, "rita", &bad[i], 1, err, sizeof err), -1);
	static const struct gjd_pair good[] = {{"101", "use"}, {"102", "manage"}, {"116", "watch"}};
	CHECK_INT(store_set_systems(&s, "nobody", good, 3, err, sizeof err), -1);
	CHECK_STR(err, "no user \"nobody\"");
	CHECK_INT(store_set_systems(&s, "rita", good, 3, err, sizeof err), 0);
	CHECK_INT(store_set_systems(&s, "sam", good, 1, err, sizeof err), 0);
	u = store_lookup(&s, "rita");
	CHECK(user_access(u, 101) == LEVEL_USE && user_access(u, 102) == LEVEL_MANAGE && user_access(u, 116) == LEVEL_WATCH);
	CHECK(user_access(u, 103) == LEVEL_NONE && user_access(u, 5) == LEVEL_USE);
	struct buf b = {0};
	users_systems_text(&b, u);
	CHECK_STR(buf_str(&b), "NET-A use, NET-B manage, NET-P watch");
	buf_free(&b);
	/* the USB consoles' rights are kept elsewhere: none is written here, and one in the file is ignored */
	static const struct gjd_pair both[] = {{"102", "use"}, {"201", "manage"}, {"216", "watch"}};
	CHECK_INT(store_set_systems(&s, "rita", both, 3, err, sizeof err), 0);
	u = store_lookup(&s, "rita");
	CHECK(user_access(u, 201) == LEVEL_NONE && user_access(u, 102) == LEVEL_USE);
	char *text = slurp(p, NULL);
	CHECK(text != NULL && strstr(text, "\"201\"") == NULL && strstr(text, "\"216\"") == NULL);
	free(text);
	CHECK_INT(store_set_systems(&s, "rita", good, 3, err, sizeof err), 0);
	/* a system taken away goes from every user, or from none when it cannot be saved */
	chmod(d, 0500);
	if (geteuid() != 0) {
		CHECK_INT(store_drop_system(&s, 101, err, sizeof err), -1);
		CHECK(user_access(store_lookup(&s, "rita"), 101) == LEVEL_USE && user_access(store_lookup(&s, "rita"), 116) == LEVEL_WATCH);
		CHECK(user_access(store_lookup(&s, "sam"), 101) == LEVEL_USE);
	}
	chmod(d, 0700);
	CHECK_INT(store_drop_system(&s, 101, err, sizeof err), 0);
	CHECK_INT(store_drop_system(&s, 101, err, sizeof err), 0);
	store_close(&s);
	REQUIRE(store_open(&s, p, NULL, err, sizeof err) == 0);
	u = store_lookup(&s, "rita");
	CHECK(user_access(u, 101) == LEVEL_NONE && user_access(u, 102) == LEVEL_MANAGE);
	CHECK_INT(store_lookup(&s, "sam")->nsystems, 0);
	CHECK_INT(store_set_systems(&s, "rita", NULL, 0, err, sizeof err), 0);
	store_close(&s);
	char *f = slurp(p, NULL);
	CHECK(f != NULL && strstr(strstr(f, "\"rita\""), "systems") == NULL);
	free(f);
}

/* The unit's own accounts (Go's TestLeftOutAdministrator, TestLeftOutAloneIsKept): a user with
 * the name of one is known as left out, goes when there is another administrator, and never
 * stands in for one who can log in everywhere. The Opengear's root is no such user. */
TEST(left_out_users)
{
	static const char passwd[] = "root:x:0:0::/:/bin/sh\nuplink:x:104:104::/:/bin/false\n";
	static const char file[] = "{\"users\":[{\"name\":\"amy\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2000},"
				   "{\"name\":\"uplink\",\"hash\":\"$6$x$y\",\"role\":\"admin\",\"uid\":2001}],\"next_uid\":2002}";
	const char *d = t_tmpdir();
	REQUIRE(d);
	put(path_in(d, "passwd"), passwd, sizeof passwd - 1, 0644);
	put(path_in(d, "users.json"), file, sizeof file - 1, 0600);
	struct store_opts opengear = {.root_is_user = true};
	struct store s;
	char err[512];
	REQUIRE(store_open(&s, path_in(d, "users.json"), &opengear, err, sizeof err) == 0);
	CHECK(!store_left_out(&s, store_lookup(&s, "uplink"))); /* not known: nobody */
	users_set_accounts_base(d);
	CHECK(store_left_out(&s, store_lookup(&s, "uplink")));
	CHECK(!store_left_out(&s, store_lookup(&s, "amy")));
	CHECK_INT(store_delete(&s, "amy", err, sizeof err), -1);
	CHECK_STR(err, "amy is the last administrator who can log in by SSH and at the serial console and is kept (uplink has the name of one of the unit's own accounts)");
	CHECK_INT(store_set_role(&s, "amy", "user", err, sizeof err), -1);
	CHECK_STR(err, "amy is the last administrator who can log in by SSH and at the serial console and stays one (uplink has the name of one of the unit's own accounts)");
	CHECK_INT(store_delete(&s, "uplink", err, sizeof err), 0);
	CHECK_INT(store_delete(&s, "amy", err, sizeof err), -1);
	CHECK_STR(err, "amy is the last administrator and is kept");
	REQUIRE(store_create(&s, "root", "pw", "admin", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	CHECK(!store_left_out(&s, store_lookup(&s, "root")));
	CHECK_INT(store_delete(&s, "amy", err, sizeof err), 0);
	store_close(&s);
	users_set_accounts_base(NULL);
}
