/* SPDX-License-Identifier: GPL-2.0-only */
/* session: see session.h. The model is console/internal/auth/session.go (Sessions) and
 * W/web.go's valid. */
#include "session.h"

#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define USER_MAX 32
#define STAMP_MAX (USERS_STAMP_LEN - 1)

struct slot {
	bool used;
	char token[SESSION_TOKEN_LEN + 1];
	char user[USER_MAX + 1];
	char stamp[STAMP_MAX + 1];
	time_t seen, began;
	bool outside;
	bool lone; /* sessions_lone has told of it */
};

struct sessions {
	struct slot s[SESSIONS_MAX];
};

struct sessions *sessions_new(void)
{
	return calloc(1, sizeof(struct sessions));
}

static void end_slot(struct slot *sl)
{
	explicit_bzero(sl, sizeof *sl);
}

void sessions_free(struct sessions *s)
{
	if (s == NULL)
		return;
	explicit_bzero(s, sizeof *s);
	free(s);
}

/* Whether a (n bytes) and b (m bytes) are the same, in a time that depends only on n and m
 * (subtle.ConstantTimeCompare). */
static bool same(const char *a, size_t n, const char *b, size_t m)
{
	if (n != m)
		return false;
	unsigned char d = 0;
	for (size_t i = 0; i < n; i++)
		d |= (unsigned char)(a[i] ^ b[i]);
	return d == 0;
}

/* The slot of token, or NULL: every slot is compared, whatever matched. */
static struct slot *find(struct sessions *s, const char *token)
{
	size_t n = strnlen(token, SESSION_TOKEN_LEN + 1);
	if (n != SESSION_TOKEN_LEN)
		return NULL;
	struct slot *found = NULL;
	for (int i = 0; i < SESSIONS_MAX; i++) {
		struct slot *sl = &s->s[i];
		bool eq = same(sl->token, SESSION_TOKEN_LEN, token, SESSION_TOKEN_LEN);
		if (eq && sl->used)
			found = sl;
	}
	return found;
}

static bool stale(const struct slot *sl, time_t now)
{
	return now - sl->seen > SESSION_IDLE_S || now - sl->began > SESSION_LIFE_S;
}

int sessions_start(struct sessions *s, const char *user, const char *stamp, time_t now,
		   char token[SESSION_TOKEN_LEN + 1])
{
	if (strlen(user) > USER_MAX || strlen(stamp) > STAMP_MAX || stamp[0] == '\0') {
		errno = EINVAL;
		return -1;
	}
	unsigned char raw[SESSION_TOKEN_LEN / 2];
	size_t got = 0;
	while (got < sizeof raw) {
		ssize_t k = getrandom(raw + got, sizeof raw - got, 0);
		if (k < 0) {
			if (errno == EINTR)
				continue;
			explicit_bzero(raw, sizeof raw);
			return -1;
		}
		got += (size_t)k;
	}
	/* Go's sweep (idle ones), and those past their life too */
	struct slot *free_slot = NULL, *lru = NULL;
	for (int i = 0; i < SESSIONS_MAX; i++) {
		struct slot *sl = &s->s[i];
		if (sl->used && stale(sl, now))
			end_slot(sl);
		if (!sl->used) {
			if (free_slot == NULL)
				free_slot = sl;
		} else if (lru == NULL || sl->seen < lru->seen) {
			lru = sl;
		}
	}
	if (free_slot == NULL) { /* at the cap: the one used longest ago ends */
		end_slot(lru);
		free_slot = lru;
	}
	static const char hex[] = "0123456789abcdef";
	for (size_t i = 0; i < sizeof raw; i++) {
		free_slot->token[2 * i] = hex[raw[i] >> 4];
		free_slot->token[2 * i + 1] = hex[raw[i] & 15];
	}
	free_slot->token[SESSION_TOKEN_LEN] = '\0';
	explicit_bzero(raw, sizeof raw);
	memcpy(free_slot->user, user, strlen(user) + 1);
	memcpy(free_slot->stamp, stamp, strlen(stamp) + 1);
	free_slot->seen = free_slot->began = now;
	free_slot->used = true;
	free_slot->outside = free_slot->lone = false;
	memcpy(token, free_slot->token, SESSION_TOKEN_LEN + 1);
	return 0;
}

const char *sessions_user(struct sessions *s, const char *token, struct store *st, time_t now)
{
	struct slot *sl = find(s, token);
	if (sl == NULL)
		return NULL;
	if (stale(sl, now)) {
		end_slot(sl);
		return NULL;
	}
	const struct user *u = store_lookup(st, sl->user);
	char stamp[USERS_STAMP_LEN] = "";
	if (u != NULL)
		users_stamp(u, stamp);
	bool still = u != NULL && same(stamp, strlen(stamp), sl->stamp, strlen(sl->stamp));
	explicit_bzero(stamp, sizeof stamp);
	if (!still) {
		end_slot(sl);
		return NULL;
	}
	sl->seen = now;
	return sl->user;
}

void sessions_set_outside(struct sessions *s, const char *token)
{
	struct slot *sl = find(s, token);
	if (sl != NULL)
		sl->outside = true;
}

bool sessions_outside(const struct sessions *s, const char *token)
{
	const struct slot *sl = find((struct sessions *)s, token);
	return sl != NULL && sl->outside;
}

bool sessions_about(const struct sessions *s, const char *token, struct session_about *out)
{
	const struct slot *sl = find((struct sessions *)s, token);
	if (sl == NULL)
		return false;
	*out = (struct session_about){sl->user, sl->stamp, sl->began + SESSION_LIFE_S};
	return true;
}

const char *sessions_lone(struct sessions *s, const char *token, time_t now)
{
	struct slot *sl = find(s, token);
	if (sl == NULL || sl->lone || stale(sl, now) || now - sl->began < SESSION_LONE_S)
		return NULL;
	sl->lone = true;
	return sl->user;
}

void sessions_end(struct sessions *s, const char *token)
{
	struct slot *sl = find(s, token);
	if (sl != NULL)
		end_slot(sl);
}

void sessions_end_user(struct sessions *s, const char *user)
{
	for (int i = 0; i < SESSIONS_MAX; i++)
		if (s->s[i].used && strcmp(s->s[i].user, user) == 0)
			end_slot(&s->s[i]);
}

int sessions_count(const struct sessions *s)
{
	int n = 0;
	for (int i = 0; i < SESSIONS_MAX; i++)
		n += s->s[i].used;
	return n;
}
