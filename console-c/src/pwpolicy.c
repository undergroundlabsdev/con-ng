/* SPDX-License-Identifier: GPL-2.0-only */
/* pwpolicy: see pwpolicy.h. The model is console/internal/auth/policy.go. */
#include "pwpolicy.h"

#include <stdio.h>
#include <string.h>

int pwpolicy_validate(const struct pwpolicy *p, char *err, size_t errlen)
{
	if (p->min_length < PWPOLICY_MIN || p->min_length > PWPOLICY_MAX_LENGTH)
		snprintf(err, errlen, "the minimum length is %d to %d characters, not %lld", PWPOLICY_MIN,
			 PWPOLICY_MAX_LENGTH, (long long)p->min_length);
	else if (p->classes < 1 || p->classes > 4)
		snprintf(err, errlen, "the kinds of characters are 1 to 4, not %lld", (long long)p->classes);
	else if (p->max_age_days < 0 || p->max_age_days > PWPOLICY_MAX_AGE)
		snprintf(err, errlen, "the days a password lasts are 1 to %d, or 0 for no limit, not %lld",
			 PWPOLICY_MAX_AGE, (long long)p->max_age_days);
	else if (p->history < 0 || p->history > PWPOLICY_MAX_HISTORY)
		snprintf(err, errlen, "the recent passwords refused are 0 to %d, not %lld", PWPOLICY_MAX_HISTORY,
			 (long long)p->history);
	else
		return 0;
	return -1;
}

static int64_t in(int64_t v, int64_t lo, int64_t hi)
{
	return v < lo ? lo : v > hi ? hi : v;
}

void pwpolicy_clamp(struct pwpolicy *p)
{
	p->min_length = in(p->min_length, PWPOLICY_MIN, PWPOLICY_MAX_LENGTH);
	p->classes = in(p->classes, 1, 4);
	p->max_age_days = in(p->max_age_days, 0, PWPOLICY_MAX_AGE);
	p->history = in(p->history, 0, PWPOLICY_MAX_HISTORY);
}

int pwpolicy_check(const struct pwpolicy *p, const char *pw, size_t n, char *err, size_t errlen)
{
	if ((int64_t)n < p->min_length) {
		snprintf(err, errlen, "the password is too short (at least %d characters)", (int)p->min_length);
		return -1;
	}
	int lower = 0, upper = 0, digit = 0, other = 0;
	for (size_t i = 0; i < n; i++) {
		char c = pw[i];
		if (c >= 'a' && c <= 'z')
			lower = 1;
		else if (c >= 'A' && c <= 'Z')
			upper = 1;
		else if (c >= '0' && c <= '9')
			digit = 1;
		else
			other = 1;
	}
	if (lower + upper + digit + other < p->classes) {
		snprintf(err, errlen, "the password needs %d of these kinds of characters: lower-case letters, "
				      "upper-case letters, digits, others", (int)p->classes);
		return -1;
	}
	return 0;
}

void pwpolicy_rules(struct buf *b, const struct pwpolicy *p)
{
	const char *sep = "";
	if (p->classes > 1) {
		buf_addf(b, "It needs %d of these kinds of characters: lower-case letters, upper-case letters, "
			    "digits, others.", (int)p->classes);
		sep = " ";
	}
	if (p->history == 1)
		buf_addf(b, "%sIt may not be the current one.", sep);
	else if (p->history > 1)
		buf_addf(b, "%sIt may not be one of the last %d passwords.", sep, (int)p->history);
	if (p->history > 0)
		sep = " ";
	if (p->max_age_days > 0)
		buf_addf(b, "%sIt lasts %d days.", sep, (int)p->max_age_days);
}

void pwpolicy_text(struct buf *b, const struct pwpolicy *p)
{
	buf_addf(b, "at least %d characters, %d of 4 kinds, ", (int)p->min_length, (int)p->classes);
	if (p->max_age_days > 0)
		buf_addf(b, "expires after %d days, ", (int)p->max_age_days);
	else
		buf_adds(b, "never expires, ");
	if (p->history > 0)
		buf_addf(b, "not one of the last %d", (int)p->history);
	else
		buf_adds(b, "no history");
}

int64_t pwpolicy_expires(const struct pwpolicy *p, int64_t set, int64_t seen, int64_t now)
{
	if (p->max_age_days == 0 || now < PWPOLICY_CLOCK_SET)
		return 0;
	int64_t from = set > p->since ? set : p->since;
	if (from == 0)
		return 0;
	if (from > now)
		from = from > now + PWPOLICY_SLACK && seen != 0 && seen <= now ? seen : now;
	return from + p->max_age_days * PWPOLICY_DAY;
}

int64_t pwpolicy_last_day(const struct pwpolicy *p, int64_t set, int64_t seen, int64_t now)
{
	int64_t from = set > p->since ? set : p->since;
	if (p->max_age_days == 0 || from == 0)
		return 0;
	if (from > now + PWPOLICY_SLACK && seen != 0 && seen <= now)
		from = seen;
	return (from + PWPOLICY_DAY - 1) / PWPOLICY_DAY + p->max_age_days;
}

bool pwlook_run(struct pwlook *l, const char *pw, int (*check)(void *arg, const char *pw, const char *hash),
		void *arg)
{
	l->used = false;
	for (int i = 0; i < l->n && !l->used; i++)
		l->used = check(arg, pw, l->last[i]) == 1;
	return l->used;
}

void pwlook_text(const struct pwlook *l, char *err, size_t errlen)
{
	snprintf(err, errlen, "the password was used before: it may not be one of the last %d", l->history);
}
