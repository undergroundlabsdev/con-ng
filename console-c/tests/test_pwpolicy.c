/* SPDX-License-Identifier: GPL-2.0-only */
/* pwpolicy, and what the user store does with it: the cases of console/internal/auth/policy_test.go. */
#include "t.h"

#define TFIX_DIR "users"
#include "tfix.h"

#include <time.h>

#include "crypt6.h"
#include "safefile.h"
#include "users.h"

#define DAY PWPOLICY_DAY
#define T0 ((int64_t)1798027200) /* 2026-12-23 12:00 UTC */

static int64_t now;
static int64_t clk(void)
{
	return now;
}
static const struct store_opts opts = {.root_is_user = true, .now = clk};

static char err[512];

/* A store with the clock at T0, an administrator ann and a user bob, both "first password". */
static const char *policy_store(struct store *s)
{
	const char *d = t_tmpdir();
	const char *p = path_in(d, "users.json");
	now = T0;
	unlink(p);
	CHECK_INT(store_open(s, p, &opts, err, sizeof err), 0);
	CHECK_INT(store_create(s, "ann", "first password", "admin", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	CHECK_INT(store_create(s, "bob", "first password", "user", NULL, 0, NULL, 0, false, err, sizeof err), 0);
	return p;
}

static int set(struct store *s, const char *name, const char *pw)
{
	err[0] = '\0';
	return store_set_password(s, name, pw, false, err, sizeof err);
}

static int policy(struct store *s, int min, int classes, int age, int history)
{
	struct pwpolicy p = {min, classes, age, history, 12345};
	err[0] = '\0';
	return store_set_policy(s, &p, err, sizeof err);
}

/* When name's password expires, from now; -1: never. */
static int64_t in_s(struct store *s, const char *name)
{
	const struct user *u = store_lookup(s, name);
	int64_t at = u != NULL ? store_expires(s, u) : 0;
	return at == 0 ? -1 : at - now;
}
static bool expired(struct store *s, const char *name)
{
	return store_expired(s, store_lookup(s, name));
}

TEST(check_and_words)
{
#define KINDS " of these kinds of characters: lower-case letters, upper-case letters, digits, others"
	static const struct {
		struct pwpolicy p;
		const char *pw, *want;
	} cases[] = {
		{{8, 1, 0, 0, 0}, "aaaaaaaa", ""},
		{{8, 1, 0, 0, 0}, "aaaaaaa", "the password is too short (at least 8 characters)"},
		{{12, 1, 0, 0, 0}, "elevenchars", "the password is too short (at least 12 characters)"},
		{{12, 1, 0, 0, 0}, "twelve chars", ""},
		{{8, 2, 0, 0, 0}, "aaaaaaaa", "the password needs 2" KINDS},
		{{8, 2, 0, 0, 0}, "aaaaaaa1", ""},
		{{8, 3, 0, 0, 0}, "aaaaaaA1", ""},
		{{8, 4, 0, 0, 0}, "aaaaaaA1", "the password needs 4" KINDS},
		{{8, 4, 0, 0, 0}, "aaaaaA1 ", ""},
		{{8, 2, 0, 0, 0}, "aaaaaa\xc3\xa9", ""},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		err[0] = '\0';
		int rc = pwpolicy_check(&cases[i].p, cases[i].pw, strlen(cases[i].pw), err, sizeof err);
		CHECK_STR(err, cases[i].want);
		CHECK_INT(rc, cases[i].want[0] != '\0' ? -1 : 0);
	}
	static const struct {
		struct pwpolicy p;
		const char *want;
	} bad[] = {
		{{8, 1, 0, 0, 0}, ""}, {{64, 4, 3650, 10, 0}, ""},
		{{7, 1, 0, 0, 0}, "the minimum length is 8 to 64 characters, not 7"},
		{{65, 1, 0, 0, 0}, "the minimum length is 8 to 64 characters, not 65"},
		{{8, 0, 0, 0, 0}, "the kinds of characters are 1 to 4, not 0"},
		{{8, 5, 0, 0, 0}, "the kinds of characters are 1 to 4, not 5"},
		{{8, 1, -1, 0, 0}, "the days a password lasts are 1 to 3650, or 0 for no limit, not -1"},
		{{8, 1, 3651, 0, 0}, "the days a password lasts are 1 to 3650, or 0 for no limit, not 3651"},
		{{8, 1, 0, -1, 0}, "the recent passwords refused are 0 to 10, not -1"},
		{{8, 1, 0, 11, 0}, "the recent passwords refused are 0 to 10, not 11"},
	};
	for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
		err[0] = '\0';
		CHECK_INT(pwpolicy_validate(&bad[i].p, err, sizeof err), bad[i].want[0] != '\0' ? -1 : 0);
		CHECK_STR(err, bad[i].want);
	}
	static const struct {
		struct pwpolicy p;
		const char *rules, *text;
	} words[] = {
		{{8, 1, 0, 0, 0}, "", "at least 8 characters, 1 of 4 kinds, never expires, no history"},
		{{12, 3, 90, 5, 0},
		 "It needs 3" KINDS ". It may not be one of the last 5 passwords. It lasts 90 days.",
		 "at least 12 characters, 3 of 4 kinds, expires after 90 days, not one of the last 5"},
		{{8, 1, 7, 1, 0}, "It may not be the current one. It lasts 7 days.",
		 "at least 8 characters, 1 of 4 kinds, expires after 7 days, not one of the last 1"},
	};
	for (size_t i = 0; i < sizeof words / sizeof words[0]; i++) {
		struct buf r = {0}, t = {0};
		pwpolicy_rules(&r, &words[i].p);
		pwpolicy_text(&t, &words[i].p);
		CHECK_STR(buf_str(&r), words[i].rules);
		CHECK_STR(buf_str(&t), words[i].text);
		buf_free(&r);
		buf_free(&t);
	}
}

/* With no policy set the store takes what it always took, keeps no former hash and lets
 * nothing expire; every way a password is set asks a policy, and a refusal changes nothing. */
TEST(everywhere)
{
	struct store s;
	struct pwpolicy p;
	policy_store(&s);
	CHECK(!store_policy(&s, &p));
	CHECK_INT(p.min_length, 8);
	CHECK_INT(p.classes, 1);
	CHECK(set(&s, "bob", "x") == 0 && set(&s, "bob", "x") == 0 && set(&s, "bob", "first password") == 0);
	now = T0 + 20 * 365 * DAY;
	CHECK(!store_must_renew(&s, store_lookup(&s, "bob")));
	CHECK_INT(in_s(&s, "bob"), -1);
	CHECK_INT(store_lookup(&s, "bob")->nold, 0);
	now = T0;
	CHECK_INT(policy(&s, 10, 2, 0, 0), 0);
	CHECK(!store_must_renew(&s, store_lookup(&s, "bob"))); /* one from before still logs in */
	static const char *const bad[] = {"short 1", "onlyletters"};
	for (int i = 0; i < 2; i++) {
		CHECK_INT(set(&s, "bob", bad[i]), -1);
		CHECK_INT(store_set_password(&s, "bob", bad[i], true, err, sizeof err), -1);
		CHECK_INT(store_create(&s, "new", bad[i], "user", NULL, 0, NULL, 0, true, err, sizeof err), -1);
		CHECK_INT(store_policy_check(&s, NULL, bad[i], strlen(bad[i]), NULL, err, sizeof err), -1);
		CHECK(strstr(err, i == 0 ? "too short" : "needs 2") != NULL);
	}
	CHECK_INT(store_check(&s, "bob", "first password"), 1);
	CHECK(store_lookup(&s, "new") == NULL);
	CHECK_INT(set(&s, "bob", ""), -1);
	CHECK_STR(err, "the password is empty");
	CHECK_INT(set(&s, "bob", "long enough 1"), 0);
	CHECK_INT(store_set_password(&s, "bob", "long enough 1", true, err, sizeof err), 0);
	CHECK_INT(store_create(&s, "new", "long enough 1", "user", NULL, 0, NULL, 0, true, err, sizeof err), 0);
	/* the hash made elsewhere: not over a password changed since */
	char h[128], was[128];
	snprintf(was, sizeof was, "%s", store_lookup(&s, "bob")->hash);
	CHECK_INT(crypt6_hash("another one 1", h), 0);
	CHECK_INT(store_set_hash(&s, "bob", "$6$x$y", h, false, err, sizeof err), -1);
	CHECK_STR(err, "the password was changed by someone else meanwhile: try again");
	CHECK_INT(store_set_hash(&s, "bob", was, h, false, err, sizeof err), 0);
	store_close(&s);
}

TEST(history)
{
	struct store s, again;
	const char *p = policy_store(&s);
	CHECK_INT(policy(&s, 8, 1, 0, 3), 0);
	CHECK_INT(set(&s, "bob", "first password"), -1);
	CHECK_STR(err, "the password was used before: it may not be one of the last 3");
	CHECK_INT(set(&s, "bob", "second password"), 0);
	CHECK_INT(set(&s, "bob", "third password"), 0);
	static const char *const used[] = {"first password", "second password", "third password"};
	for (int i = 0; i < 3; i++) {
		CHECK_INT(set(&s, "bob", used[i]), -1);
		CHECK_INT(store_set_password(&s, "bob", used[i], true, err, sizeof err), -1);
	}
	const struct user *u = store_lookup(&s, "bob");
	REQUIRE(u->nold == 2);
	CHECK(crypt6_check("second password", u->old[0]) == 1 && crypt6_check("first password", u->old[1]) == 1);
	struct pwlook look;
	CHECK_INT(store_policy_check(&s, "bob", "whatever", 8, &look, err, sizeof err), 0);
	CHECK(look.n == 3 && look.history == 3);
	CHECK_INT(store_policy_check(&s, "nobody", "whatever", 8, &look, err, sizeof err), 0);
	CHECK_INT(look.n, 0);
	/* a draft has them too, and writes them */
	struct store_draft d = {0};
	CHECK_INT(store_draft_begin(&s, &d, err, sizeof err), 0);
	CHECK_INT(store_set_role(&d.d, "bob", "admin", err, sizeof err), 0);
	CHECK_INT(store_draft_write(&d, err, sizeof err), 0);
	store_draft_end(&s, &d, true);
	CHECK_INT(set(&s, "bob", "fourth password"), 0);
	CHECK_INT(set(&s, "bob", "first password"), 0); /* the fourth last */
	REQUIRE(store_open(&again, p, &opts, err, sizeof err) == 0);
	CHECK_INT(set(&again, "bob", "fourth password"), -1);
	store_close(&again);
	/* a policy that cannot be saved changes nothing */
	struct pwpolicy now_is;
	if (geteuid() != 0) {
		chmod(t_tmpdir(), 0500);
		CHECK_INT(policy(&s, 9, 1, 30, 0), -1);
		CHECK(store_policy(&s, &now_is) && now_is.min_length == 8 && now_is.history == 3);
		CHECK_INT(store_lookup(&s, "bob")->nold, 2);
		chmod(t_tmpdir(), 0700);
	}
	for (int h = 2, left = 1; h >= 0; h--, left = 0) {
		CHECK_INT(policy(&s, 8, 1, 0, h), 0);
		CHECK_INT(store_lookup(&s, "bob")->nold, left);
	}
	store_close(&s);
}

TEST(expiry)
{
	struct store s;
	policy_store(&s);
	int64_t on = now = T0 + 400 * DAY; /* the passwords are old when expiry is turned on */
	CHECK_INT(policy(&s, 8, 1, 30, 0), 0);
	CHECK_INT(in_s(&s, "bob"), 30 * DAY);
	now = on + 29 * DAY; /* setting the policy again does not start the days again */
	CHECK_INT(policy(&s, 8, 1, 30, 0), 0);
	now = on + 30 * DAY - 1;
	CHECK(!expired(&s, "bob"));
	now++;
	CHECK(expired(&s, "ann") && expired(&s, "bob") && store_must_renew(&s, store_lookup(&s, "ann")));
	CHECK_INT(store_check(&s, "ann", "first password"), 1); /* it still is the password */
	CHECK_INT(set(&s, "bob", "second password"), 0);
	CHECK_INT(in_s(&s, "bob"), 30 * DAY);
	/* one to be changed anyway has no day of its own; off, nothing expires */
	CHECK_INT(store_set_password(&s, "bob", "third password", true, err, sizeof err), 0);
	CHECK_INT(in_s(&s, "bob"), -1);
	CHECK(store_must_renew(&s, store_lookup(&s, "bob")));
	CHECK_INT(policy(&s, 8, 1, 0, 0), 0);
	CHECK(!expired(&s, "ann"));
	store_close(&s);
}

TEST(clock_not_set)
{
	struct store s;
	struct pwpolicy p;
	policy_store(&s);
	now = 100;
	CHECK_INT(set(&s, "bob", "second password"), 0);
	CHECK_INT(store_lookup(&s, "bob")->password_set, 0);
	CHECK_INT(policy(&s, 8, 1, 1, 0), -1);
	CHECK_STR(err, "the unit's clock is not set: set the time before passwords may expire");
	CHECK(!store_policy(&s, &p));
	now = T0;
	CHECK_INT(policy(&s, 8, 1, 1, 0), 0);
	now = 100; /* the next start, before the time comes from the network */
	CHECK(!expired(&s, "ann"));
	store_close(&s);
}

/* TestExpiryTable: in seconds from now, the limit 90 days. */
TEST(expiry_table)
{
	const int64_t h = 3600, y = 365 * DAY;
	const struct {
		const char *name;
		int64_t set, since;
		int64_t noted; /* when store_note_ahead first ran; 1: never */
		int64_t want;
	} cases[] = {
		{"both past, set later", -10 * DAY, -200 * DAY, 0, 80 * DAY},
		{"both past, turned on later", -150 * DAY, -10 * DAY, 0, 80 * DAY},
		{"both past, expired", -100 * DAY, -200 * DAY, 0, -10 * DAY},
		{"set 5 s ahead, expiry old", 5, -100 * DAY, 0, 90 * DAY},
		{"turned on an hour ahead, password old", -150 * DAY, h, 0, 90 * DAY},
		{"both seconds ahead", 5, 5, 0, 90 * DAY},
		{"set a year ahead", y, -100 * DAY, 0, 90 * DAY},
		{"set a year ahead, not noted yet", y, -100 * DAY, 1, 90 * DAY},
		{"set a year ahead, noted 30 days ago", y, -100 * DAY, -30 * DAY, 60 * DAY},
		{"set ten years ahead, noted 91 days ago", 10 * y, -100 * DAY, -91 * DAY, -1 * DAY},
		{"turned on ten years ahead, noted 91 days ago", -5 * DAY, 10 * y, -91 * DAY, -1 * DAY},
		{"both ten years ahead, noted 91 days ago", 10 * y, 10 * y, -91 * DAY, -1 * DAY},
	};
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		struct store s;
		const char *p = policy_store(&s);
		int64_t real = now = T0 + 200 * DAY; /* (the notes are dated after 2026-01-01) */
		s.has_policy = true;
		s.policy = (struct pwpolicy){8, 1, 90, 0, real + cases[i].since};
		for (int k = 0; k < s.nusers; k++)
			s.users[k].password_set = real + cases[i].set;
		CHECK_INT(store_save(&s, err, sizeof err), 0);
		if (cases[i].noted != 1) {
			const int64_t at[] = {cases[i].noted, cases[i].noted / 2, 0}; /* the first counts */
			for (int k = 0; k < 3; k++) {
				now = real + at[k];
				CHECK(store_note_ahead(&s, err, sizeof err) >= 0);
			}
		}
		store_close(&s);
		REQUIRE(store_open(&s, p, &opts, err, sizeof err) == 0); /* after a restart too */
		now = real;
		if (!CHECK_INT(in_s(&s, "bob"), cases[i].want) || !CHECK_INT(expired(&s, "bob"), cases[i].want <= 0))
			fprintf(stderr, "  %s\n", cases[i].name);
		now = 100;
		CHECK_INT(store_note_ahead(&s, err, sizeof err), 0);
		CHECK_INT(in_s(&s, "bob"), -1);
		store_close(&s);
	}
}

/* Expiry turned on, and a password changed, while the clock is years ahead: once it is right
 * again both users have the whole time from then, and no more. */
TEST(clock_was_ahead)
{
	struct store s;
	policy_store(&s);
	now = T0 + 5 * 365 * DAY;
	CHECK_INT(policy(&s, 8, 1, 90, 0), 0);
	CHECK_INT(set(&s, "ann", "second password"), 0);
	int64_t right = now = T0 + DAY;
	CHECK_INT(store_note_ahead(&s, err, sizeof err), 1);
	static const int days[] = {0, 89, 90};
	for (int i = 0; i < 3; i++) {
		now = right + days[i] * DAY;
		CHECK_INT(store_note_ahead(&s, err, sizeof err), 0);
		CHECK_INT(in_s(&s, "ann"), (90 - days[i]) * DAY);
		CHECK_INT(in_s(&s, "bob"), (90 - days[i]) * DAY);
		CHECK_INT(expired(&s, "bob"), days[i] == 90);
	}
	CHECK_INT(set(&s, "bob", "third password"), 0);
	CHECK(!expired(&s, "bob"));
	CHECK(store_note_ahead(&s, err, sizeof err) >= 0);
	now += 90 * DAY;
	CHECK(expired(&s, "bob"));
	/* saving the policy mends the dates themselves */
	CHECK_INT(policy(&s, 8, 1, 90, 0), 0);
	CHECK_INT(s.policy.since, now);
	CHECK_INT(store_lookup(&s, "ann")->password_set, now);
	CHECK_INT(store_lookup(&s, "ann")->seen_ahead, 0);
	store_close(&s);
}

/* A clock that is behind for a while spoils nothing, and nothing is written with nothing to note. */
TEST(clock_was_behind)
{
	struct store s;
	const char *p = policy_store(&s);
	int64_t t0 = now = T0 + 300 * DAY;
	CHECK_INT(set(&s, "bob", "second password"), 0);
	CHECK_INT(policy(&s, 8, 1, 90, 0), 0);
	now = t0 - 240 * DAY;
	for (int i = 0; i < 2; i++, now += 5 * DAY) {
		CHECK(store_note_ahead(&s, err, sizeof err) >= 0);
		CHECK(!expired(&s, "bob"));
	}
	now = t0 + 10 * DAY;
	CHECK_INT(in_s(&s, "bob"), 80 * DAY);
	CHECK_INT(store_note_ahead(&s, err, sizeof err), 1);
	CHECK_INT(in_s(&s, "bob"), 80 * DAY);
	CHECK_INT(store_lookup(&s, "bob")->seen_ahead, 0);
	struct stat a, b;
	stat(p, &a);
	CHECK_INT(store_note_ahead(&s, err, sizeof err), 0);
	stat(p, &b);
	CHECK(a.st_ino == b.st_ino && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec);
	store_close(&s);
}
