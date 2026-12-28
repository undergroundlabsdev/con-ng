/* SPDX-License-Identifier: GPL-2.0-only */
/* mpolicy: the policy file against console/internal/mpolicy (fixtures/mship/policy.txt). */
#include "t.h"

#define TFIX_DIR "mship"
#include "tfix.h"

#include "mpolicy.h"

static int split(char *line, char **f, int max)
{
	int n = 0;
	for (char *p = line; n < max; p++) {
		f[n++] = p;
		p = strchr(p, '\t');
		if (p == NULL)
			break;
		*p = '\0';
	}
	return n;
}

static const char *words(const struct mpolicy *p)
{
	static char out[4][256];
	static int next;
	char *o = out[next++ % 4];
	struct buf b = {0};
	mpolicy_words(&b, p);
	snprintf(o, sizeof out[0], "%s", buf_str(&b));
	buf_free(&b);
	return o;
}

TEST(files_as_go)
{
	char *all = slurp(fixture("policy.txt"), NULL);
	REQUIRE(all != NULL);
	const char *path = path_in(t_tmpdir(), MPOLICY_FILE);
	int n = 0;
	for (char *save, *line = strtok_r(all, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *f[7];
		REQUIRE(split(line, f, 7) == 7);
		size_t len;
		char *data = unhex_alloc(f[0], &len);
		put(path, data, len, 0600);
		struct mpolicy p;
		char err[1024] = "", got[1100], want[1100];
		int rc = mpolicy_load(path, &p, err, sizeof err);
		snprintf(got, sizeof got, rc == 0 ? "ok" : "err %s", err);
		with_path(f[1], path, want, sizeof want);
		CHECK_STR(got, want);
		CHECK_STR(words(&p), f[2]);
		struct mpolicy e = mpolicy_effective(&p, false), i = mpolicy_effective(&p, true);
		CHECK_STR(words(&e), f[3]);
		CHECK_STR(words(&i), f[4]);
		CHECK_STR(level_name(mpolicy_ports(&p)), f[5]);
		CHECK(mpolicy_save(path, &p, err, sizeof err) == 0);
		size_t wl;
		char *w = unhex_alloc(f[6], &wl);
		CHECK(same_bytes(path, w, wl, "Encode"));
		free(w);
		free(data);
		n++;
	}
	CHECK(n > 10);
	free(all);
}

TEST(no_file_is_nothing_set)
{
	struct mpolicy p;
	char err[256] = "";
	CHECK_INT(mpolicy_load(path_in(t_tmpdir(), "none"), &p, err, sizeof err), 0);
	CHECK_INT(mpolicy_ports(&p), LEVEL_USE);
}

TEST(a_link_is_refused_and_closes)
{
	const char *d = t_tmpdir();
	put(path_in(d, "real"), "{\"ports\":\"manage\"}", 18, 0600);
	CHECK(symlink(path_in(d, "real"), path_in(d, "link")) == 0);
	struct mpolicy p;
	char err[256] = "";
	CHECK_INT(mpolicy_load(path_in(d, "link"), &p, err, sizeof err), -1);
	CHECK_INT(mpolicy_ports(&p), LEVEL_NONE);
}

TEST(set)
{
	struct mpolicy p = {0};
	char err[256] = "";
	CHECK_INT(mpolicy_set(&p, "ports", "watch", err, sizeof err), 0);
	CHECK_INT(mpolicy_set(&p, "ports", "off", err, sizeof err), -1);
	CHECK_STR(err, "ports: \"off\" is not one of none, watch, use, manage");
	CHECK_STR(p.v[0], "watch");
	CHECK_INT(mpolicy_set(&p, "what", "off", err, sizeof err), -1);
	CHECK_STR(err, "\"what\" is not a key of the policy (ports, shell, updates, restore, admin)");
	CHECK_INT(mpolicy_set(&p, "ports", "", err, sizeof err), 0);
	CHECK_STR(p.v[0], "");
}

/* Root writes the policy (con-mothership policy) into the service's directory: the file must
 * be the directory owner's before it has its name, or the service could not read it for a
 * moment. Linked with --wrap for these: this process plays root. */
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
static bool as_root;
static int owner_set, renamed_without;
uid_t __real_geteuid(void);
uid_t __wrap_geteuid(void);
int __real_fchown(int fd, uid_t u, gid_t g);
int __wrap_fchown(int fd, uid_t u, gid_t g);
int __real_rename(const char *a, const char *b);
int __wrap_rename(const char *a, const char *b);

uid_t __wrap_geteuid(void)
{
	return as_root ? 0 : __real_geteuid();
}

int __wrap_fchown(int fd, uid_t u, gid_t g)
{
	struct stat st;
	if (stat(t_tmpdir(), &st) == 0 && st.st_uid == u && st.st_gid == g)
		owner_set++;
	return __real_fchown(fd, u, g);
}

int __wrap_rename(const char *a, const char *b)
{
	if (as_root && owner_set == 0)
		renamed_without++;
	return __real_rename(a, b);
}

TEST(never_roots)
{
	char p[4200], err[300] = "";
	struct stat d;
	REQUIRE(stat(t_tmpdir(), &d) == 0);
	if (d.st_uid == 0)
		return; /* the directory is root's itself: nothing to give */
	snprintf(p, sizeof p, "%s/%s", t_tmpdir(), MPOLICY_FILE);
	struct mpolicy m = mpolicy_closed();
	as_root = true;
	int rc = mpolicy_save(p, &m, err, sizeof err);
	as_root = false;
	CHECK_INT(rc, 0);
	CHECK_INT(owner_set, 1);
	CHECK_INT(renamed_without, 0);
	owner_set = 0;
	CHECK_INT(mpolicy_save(p, &m, err, sizeof err), 0); /* the service itself: as before */
	CHECK_INT(owner_set, 0);
	unlink(p);
}

/* With no room to save it, a policy set is in force all the same as far as it lowers. */
TEST(held_when_it_cannot_be_saved)
{
	char dir[2100], path[2200], held[2200], err[1300] = "";
	snprintf(dir, sizeof dir, "%s/gone", t_tmpdir());
	snprintf(path, sizeof path, "%s/%s", dir, MPOLICY_FILE);
	snprintf(held, sizeof held, "%s/%s", t_tmpdir(), MPOLICY_HELD);
	struct mpolicy now, m = {{"manage", "on", "on", "", "on"}}, none = {{"none", "", "off", "on", ""}};
	REQUIRE(mkdir(dir, 0700) == 0);
	CHECK_INT(mpolicy_change(path, held, &m, err, sizeof err), 0);
	CHECK_INT(mpolicy_now(path, held, &now, err, sizeof err), 0);
	CHECK_STR(now.v[0], "manage");
	char away[2200];
	snprintf(away, sizeof away, "%s.away", dir);
	REQUIRE(rename(dir, away) == 0); /* every save fails now */
	CHECK_INT(mpolicy_change(path, held, &none, err, sizeof err), 1);
	CHECK(strstr(err, "NOT SAVED") != NULL && strstr(err, "no such file") != NULL);
	CHECK_INT(mpolicy_retry(path, held, err, sizeof err), -1);
	CHECK(access(held, F_OK) == 0);
	REQUIRE(rename(away, dir) == 0); /* the old file is still there */
	err[0] = '\0';
	CHECK_INT(mpolicy_now(path, held, &now, err, sizeof err), 1);
	CHECK(strstr(err, "could not be saved") != NULL);
	CHECK_STR(now.v[0], "none");
	CHECK_STR(now.v[1], ""); /* lower than on: off over the Internet */
	CHECK_STR(now.v[2], "off");
	CHECK_STR(now.v[3], ""); /* never raised by one that was not saved */
	CHECK_STR(now.v[4], "");
	put(held, "{", 1, 0600); /* damaged: nothing is allowed */
	CHECK_INT(mpolicy_now(path, held, &now, err, sizeof err), 1);
	CHECK_INT(mpolicy_ports(&now), LEVEL_NONE);
	CHECK_STR(now.v[4], "off");
	CHECK_INT(mpolicy_change(path, held, &m, err, sizeof err), 0); /* saved: that ends it */
	CHECK_INT(mpolicy_now(path, held, &now, err, sizeof err), 0);
	CHECK_STR(now.v[0], "manage");
	CHECK(access(held, F_OK) != 0);
	REQUIRE(rename(dir, away) == 0);
	CHECK_INT(mpolicy_change(path, NULL, &none, err, sizeof err), -1);
	CHECK(strstr(err, "in force") == NULL);
}

/* The service saves it as soon as that can be done: what it lowers, no more. */
TEST(saved_when_there_is_room)
{
	char path[2200], held[2200], err[1300] = "";
	struct mpolicy now, m = {{"manage", "on", "", "", ""}}, h = {{"none", "", "on", "", ""}};
	snprintf(path, sizeof path, "%s/%s", t_tmpdir(), MPOLICY_FILE);
	snprintf(held, sizeof held, "%s/%s", t_tmpdir(), MPOLICY_HELD);
	CHECK_INT(mpolicy_save(path, &m, err, sizeof err), 0);
	CHECK_INT(mpolicy_retry(path, held, err, sizeof err), 0);
	CHECK_INT(mpolicy_save(held, &h, err, sizeof err), 0);
	int other = open(t_tmpdir(), O_RDONLY | O_DIRECTORY); /* root's command is at it */
	CHECK_INT(flock(other, LOCK_EX), 0);
	CHECK_INT(mpolicy_retry(path, held, err, sizeof err), -1);
	close(other);
	CHECK_INT(mpolicy_retry(path, held, err, sizeof err), 1);
	CHECK(access(held, F_OK) != 0);
	CHECK_INT(mpolicy_load(path, &now, err, sizeof err), 0);
	CHECK_STR(now.v[0], "none");
	CHECK_STR(now.v[1], "");
	CHECK_STR(now.v[2], "");
	CHECK_INT(mpolicy_retry(path, held, err, sizeof err), 0);
}

/* The tries: 5 s apart at first, up to a minute. */
TEST(retry_pauses)
{
	CHECK_INT(mpolicy_retry_pause(0), 5000);
	CHECK_INT(mpolicy_retry_pause(5000), 10000);
	CHECK_INT(mpolicy_retry_pause(40000), 60000);
	CHECK_INT(mpolicy_retry_pause(60000), 60000);
}
