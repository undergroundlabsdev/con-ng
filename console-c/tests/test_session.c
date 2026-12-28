/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * session: the web logins (contracts W §2.1, §2.2; the plan's Task 4), on a fake clock (now
 * is passed in) and a users.json in the test's directory that the test changes as another
 * writer would (a new file renamed over it).
 */
#include "t.h"

#define TFIX_DIR "session"
#include "tfix.h"

#include "session.h"
#include "users.h"

#define T0 ((time_t)1000000)

static const char users_v1[] =
	"{\"users\":["
	"{\"name\":\"alice\",\"hash\":\"$6$a$alice-v1\",\"role\":\"user\",\"uid\":2001,\"ports\":null},"
	"{\"name\":\"bob\",\"hash\":\"$6$b$bob-v1\",\"role\":\"admin\",\"uid\":2000,\"ports\":null}"
	"],\"next_uid\":2002}\n";

/* alice's password changed by another writer (con-users passwd, the Go service) */
static const char users_v2[] =
	"{\"users\":["
	"{\"name\":\"alice\",\"hash\":\"$6$a$alice-v2\",\"role\":\"user\",\"uid\":2001,\"ports\":null},"
	"{\"name\":\"bob\",\"hash\":\"$6$b$bob-v1\",\"role\":\"admin\",\"uid\":2000,\"ports\":null}"
	"],\"next_uid\":2002}\n";

/* alice removed */
static const char users_v3[] =
	"{\"users\":["
	"{\"name\":\"bob\",\"hash\":\"$6$b$bob-v1\",\"role\":\"admin\",\"uid\":2000,\"ports\":null}"
	"],\"next_uid\":2002}\n";

struct rig {
	struct store st;
	struct sessions *s;
	char path[4200];
};

static int rig_up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	const char *d = t_tmpdir();
	if (d == NULL)
		return -1;
	snprintf(r->path, sizeof r->path, "%s/users.json", d);
	put(r->path, users_v1, strlen(users_v1), 0600);
	char err[256];
	if (store_open(&r->st, r->path, NULL, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	r->s = sessions_new();
	return r->s != NULL ? 0 : -1;
}

static void rig_down(struct rig *r)
{
	sessions_free(r->s);
	store_close(&r->st);
}

/* Another writer's version of users.json: a new file, renamed over the old. */
static void rewrite(struct rig *r, const char *json)
{
	char tmp[4300];
	snprintf(tmp, sizeof tmp, "%s.new", r->path);
	put(tmp, json, strlen(json), 0600);
	CHECK(rename(tmp, r->path) == 0);
}

static bool is_token(const char *t)
{
	if (strlen(t) != SESSION_TOKEN_LEN)
		return false;
	for (const char *p = t; *p != '\0'; p++)
		if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
			return false;
	return true;
}

TEST(tokens)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char a[SESSION_TOKEN_LEN + 1], b[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, a), 0);
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, b), 0);
	CHECK(is_token(a) && is_token(b));
	CHECK(strcmp(a, b) != 0);
	CHECK_STR(sessions_user(r.s, a, &r.st, T0), "alice");
	CHECK_STR(sessions_user(r.s, b, &r.st, T0), "alice");
	/* near misses: a token with one digit changed, cut, longer, upper case, empty */
	char t[SESSION_TOKEN_LEN + 2];
	memcpy(t, a, sizeof a);
	t[SESSION_TOKEN_LEN - 1] = t[SESSION_TOKEN_LEN - 1] == '0' ? '1' : '0';
	CHECK(sessions_user(r.s, t, &r.st, T0) == NULL);
	memcpy(t, a, sizeof a);
	t[SESSION_TOKEN_LEN - 1] = '\0';
	CHECK(sessions_user(r.s, t, &r.st, T0) == NULL);
	memcpy(t, a, sizeof a);
	t[SESSION_TOKEN_LEN] = '0';
	t[SESSION_TOKEN_LEN + 1] = '\0';
	CHECK(sessions_user(r.s, t, &r.st, T0) == NULL);
	memcpy(t, a, sizeof a);
	for (char *p = t; *p != '\0'; p++)
		if (*p >= 'a')
			*p = (char)(*p - 'a' + 'A');
	if (strcmp(t, a) != 0)
		CHECK(sessions_user(r.s, t, &r.st, T0) == NULL);
	CHECK(sessions_user(r.s, "", &r.st, T0) == NULL);
	/* a wrong guess ends nothing */
	CHECK_STR(sessions_user(r.s, a, &r.st, T0), "alice");
	CHECK_INT(sessions_count(r.s), 2);
	/* too long a user or stamp */
	char longname[40];
	memset(longname, 'a', 33);
	longname[33] = '\0';
	CHECK_INT(sessions_start(r.s, longname, "$6$a$x", T0, t), -1);
	char longstamp[200];
	memset(longstamp, 'h', USERS_STAMP_LEN);
	longstamp[USERS_STAMP_LEN] = '\0';
	CHECK_INT(sessions_start(r.s, "alice", longstamp, T0, t), -1);
	CHECK_INT(sessions_count(r.s), 2);
	rig_down(&r);
}

TEST(idle_and_life)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char a[SESSION_TOKEN_LEN + 1], b[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, a), 0);
	CHECK_INT(sessions_start(r.s, "bob", "$6$b$bob-v1", T0, b), 0);
	/* idle: exactly 12 h after the last use still holds, a second more does not */
	CHECK_STR(sessions_user(r.s, a, &r.st, T0 + SESSION_IDLE_S), "alice");
	CHECK(sessions_user(r.s, b, &r.st, T0 + SESSION_IDLE_S + 1) == NULL);
	CHECK_INT(sessions_count(r.s), 1); /* bob's ended */
	CHECK(sessions_user(r.s, b, &r.st, T0) == NULL);
	/* use slides the idle time, but not past the life of 24 h */
	time_t t = T0 + SESSION_IDLE_S;
	for (int i = 0; i < 4; i++) {
		t += 3 * 3600;
		CHECK_STR(sessions_user(r.s, a, &r.st, t), "alice");
	}
	CHECK_STR(sessions_user(r.s, a, &r.st, T0 + SESSION_LIFE_S), "alice");
	CHECK(sessions_user(r.s, a, &r.st, T0 + SESSION_LIFE_S + 1) == NULL);
	CHECK_INT(sessions_count(r.s), 0);
	/* a start drops the idle ones */
	char c[SESSION_TOKEN_LEN + 1], d[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, c), 0);
	CHECK_INT(sessions_start(r.s, "bob", "$6$b$bob-v1", T0 + SESSION_IDLE_S + 1, d), 0);
	CHECK_INT(sessions_count(r.s), 1);
	CHECK_STR(sessions_user(r.s, d, &r.st, T0 + SESSION_IDLE_S + 1), "bob");
	rig_down(&r);
}

TEST(stamp_ends_session)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char a[SESSION_TOKEN_LEN + 1], b[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, a), 0);
	CHECK_INT(sessions_start(r.s, "bob", "$6$b$bob-v1", T0, b), 0);
	CHECK_STR(sessions_user(r.s, a, &r.st, T0 + 1), "alice");
	rewrite(&r, users_v2);
	CHECK(sessions_user(r.s, a, &r.st, T0 + 2) == NULL);
	CHECK_INT(sessions_count(r.s), 1); /* the session is gone, not only refused */
	CHECK_STR(sessions_user(r.s, b, &r.st, T0 + 2), "bob");
	/* the password put back does not bring it back */
	rewrite(&r, users_v1);
	CHECK(sessions_user(r.s, a, &r.st, T0 + 3) == NULL);
	/* a session started with the new hash holds */
	rewrite(&r, users_v2);
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v2", T0 + 4, a), 0);
	CHECK_STR(sessions_user(r.s, a, &r.st, T0 + 5), "alice");
	rig_down(&r);
}

TEST(user_removed)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char a[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, a), 0);
	rewrite(&r, users_v3);
	CHECK(sessions_user(r.s, a, &r.st, T0 + 1) == NULL);
	CHECK_INT(sessions_count(r.s), 0);
	/* made again under the same name with the same hash: the old session stays ended */
	rewrite(&r, users_v1);
	CHECK(sessions_user(r.s, a, &r.st, T0 + 2) == NULL);
	/* a user that never was */
	CHECK_INT(sessions_start(r.s, "carol", "$6$c$x", T0, a), 0);
	CHECK(sessions_user(r.s, a, &r.st, T0 + 1) == NULL);
	CHECK_INT(sessions_count(r.s), 0);
	rig_down(&r);
}

TEST(cap_evicts_lru)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	static char tok[SESSIONS_MAX + 1][SESSION_TOKEN_LEN + 1];
	for (int i = 0; i < SESSIONS_MAX; i++)
		CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0 + i, tok[i]), 0);
	CHECK_INT(sessions_count(r.s), SESSIONS_MAX);
	/* use them all but number 5, so that it is the one used longest ago */
	for (int i = 0; i < SESSIONS_MAX; i++)
		if (i != 5)
			CHECK_STR(sessions_user(r.s, tok[i], &r.st, T0 + 100 + i), "alice");
	CHECK_INT(sessions_start(r.s, "bob", "$6$b$bob-v1", T0 + 200, tok[SESSIONS_MAX]), 0);
	CHECK_INT(sessions_count(r.s), SESSIONS_MAX);
	CHECK(sessions_user(r.s, tok[5], &r.st, T0 + 201) == NULL);
	for (int i = 0; i < SESSIONS_MAX; i++)
		if (i != 5)
			CHECK_STR(sessions_user(r.s, tok[i], &r.st, T0 + 201), "alice");
	CHECK_STR(sessions_user(r.s, tok[SESSIONS_MAX], &r.st, T0 + 201), "bob");
	/* the next one ends the least recently used again: number 0 now */
	char extra[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "bob", "$6$b$bob-v1", T0 + 300, extra), 0);
	CHECK(sessions_user(r.s, tok[0], &r.st, T0 + 301) == NULL);
	CHECK_STR(sessions_user(r.s, extra, &r.st, T0 + 301), "bob");
	CHECK_INT(sessions_count(r.s), SESSIONS_MAX);
	rig_down(&r);
}

TEST(end_user)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	char a1[SESSION_TOKEN_LEN + 1], a2[SESSION_TOKEN_LEN + 1], b[SESSION_TOKEN_LEN + 1];
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, a1), 0);
	CHECK_INT(sessions_start(r.s, "bob", "$6$b$bob-v1", T0, b), 0);
	CHECK_INT(sessions_start(r.s, "alice", "$6$a$alice-v1", T0, a2), 0);
	sessions_end_user(r.s, "alice");
	CHECK(sessions_user(r.s, a1, &r.st, T0) == NULL);
	CHECK(sessions_user(r.s, a2, &r.st, T0) == NULL);
	CHECK_STR(sessions_user(r.s, b, &r.st, T0), "bob");
	CHECK_INT(sessions_count(r.s), 1);
	/* one session */
	sessions_end(r.s, b);
	CHECK(sessions_user(r.s, b, &r.st, T0) == NULL);
	CHECK_INT(sessions_count(r.s), 0);
	sessions_end(r.s, b); /* again: nothing */
	sessions_end(r.s, "");
	sessions_end_user(r.s, "nobody");
	rig_down(&r);
}
