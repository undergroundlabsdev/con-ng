/* SPDX-License-Identifier: GPL-2.0-only */
/* pwnote: a password dated in the future is noted when the clock is right again, once, by the
 * saver; with nothing to note the file is not touched. */
#include "t.h"

#include <sys/stat.h>
#include <time.h>

#include "loop.h"
#include "pwnote.h"
#include "pwpolicy.h"
#include "saver.h"
#include "users.h"

static int64_t clock_s;

static int64_t test_clock(void)
{
	return clock_s;
}

static ino_t inode(const char *path)
{
	struct stat st;
	return stat(path, &st) == 0 ? st.st_ino : 0;
}

TEST(noted_once)
{
	const char *d = t_tmpdir();
	REQUIRE(d != NULL);
	char path[4200], err[256] = "";
	snprintf(path, sizeof path, "%s/users.json", d);
	struct loop *l = loop_new(NULL);
	struct saver *sv = saver_new(l);
	REQUIRE(l != NULL && sv != NULL);
	int64_t t0 = PWPOLICY_CLOCK_SET + 300 * PWPOLICY_DAY;
	clock_s = t0 + 100 * PWPOLICY_DAY; /* a clock that is ahead */
	struct store_opts opts = {.root_is_user = true, .now = test_clock};
	struct store st;
	REQUIRE(store_open(&st, path, &opts, err, sizeof err) == 0);
	REQUIRE(store_create(&st, "alice", "alice's password", "user", NULL, 0, NULL, 0, false, err, sizeof err) == 0);
	const struct pwpolicy pol = {.min_length = 8, .classes = 1, .max_age_days = 30};
	REQUIRE(store_set_policy(&st, &pol, err, sizeof err) == 0);
	struct pwnote *n = pwnote_new(l, &st, sv, 5, NULL);
	REQUIRE(n != NULL);
	ino_t was = inode(path);
	for (int i = 0; i < 20; i++)
		loop_once(l, 5);
	CHECK(inode(path) == was); /* nothing to note */
	clock_s = t0;
	for (int i = 0; i < 400 && store_ahead(&st); i++)
		loop_once(l, 5);
	CHECK(!store_ahead(&st));
	was = inode(path);
	for (int i = 0; i < 20; i++)
		loop_once(l, 5);
	CHECK(inode(path) == was); /* once */
	clock_s = t0 + 29 * PWPOLICY_DAY;
	CHECK(!store_expired(&st, store_lookup(&st, "alice")));
	clock_s = t0 + 31 * PWPOLICY_DAY; /* counted from when it was seen, not for ever */
	CHECK(store_expired(&st, store_lookup(&st, "alice")));
	saver_drain(sv);
	pwnote_free(n);
	saver_free(sv);
	store_close(&st);
	loop_free(l);
}
