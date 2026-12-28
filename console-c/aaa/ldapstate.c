/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapstate: see ldapstate.h. */
#include "ldapstate.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define COMPUTED "msDS-User-Account-Control-Computed"
/* OpenLDAP's lock without end is 000001010000Z (slapo-ppolicy), or the same written otherwise: a
 * time in the year 0000, which nothing else is. */
#define NO_YEAR "0000"

#define DISABLED "disabled"
#define EXPIRED "expired"
#define LOCKED "locked"
#define LOCKED_NOW "locked-now"
#define UNSEEN "unseen"
#define UNREADABLE "unreadable"

int ldapstate_fields(enum ldap_dir kind, bool locks, const char *out[LDAP_STATE_FIELDS + 1])
{
	static const char *const ad[] = {"userAccountControl", "accountExpires", COMPUTED};
	static const char *const ipa[] = {"krbPrincipalName", "nsAccountLock", "krbPrincipalExpiration"};
	static const char *const open[] = {"nsAccountLock", "pwdAccountLockedTime", "pwdStartTime",
					   "pwdEndTime", "shadowExpire"};
	const char *const *f = kind == LDAP_AD ? ad : kind == LDAP_IPA ? ipa : open;
	int n = kind == LDAP_AD ? (locks ? 3 : 2) : kind == LDAP_IPA ? 3 : 5;
	for (int i = 0; i < n; i++)
		out[i] = f[i];
	out[n] = NULL;
	return n;
}

const struct ldap_attr *ldapstate_field(const struct ldap_msg *m, const char *name)
{
	const size_t n = strlen(name);
	for (int i = 0; i < m->nattr; i++)
		if (m->attr[i].name.n == n && strncasecmp(m->attr[i].name.p, name, n) == 0)
			return &m->attr[i];
	return NULL;
}

static char lower(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

bool ldapstate_holds(const struct ldap_attr *a, const char *name)
{
	const size_t n = strlen(name);
	for (int i = 0; i < a->n; i++) {
		const char *v = a->v[i].p;
		bool same = a->v[i].n == n;
		for (size_t k = 0; same && k < n; k++)
			same = lower(v[k]) == lower(name[k]);
		if (same)
			return true;
	}
	return false;
}

/* word: what is wrong ("": nothing). What shuts out goes before what is in doubt. */
__attribute__((format(printf, 3, 4))) static void say(struct ldap_state *st, const char *word,
						      const char *fmt, ...)
{
	if (st->n < LDAP_STATE_LINES) {
		va_list ap;
		st->bad[st->n] = word[0] != '\0';
		va_start(ap, fmt);
		vsnprintf(st->text[st->n++], sizeof st->text[0], fmt, ap);
		va_end(ap);
	}
	const bool doubt = strcmp(word, UNSEEN) == 0 || strcmp(word, UNREADABLE) == 0;
	const bool had = strcmp(st->word, UNSEEN) == 0 || strcmp(st->word, UNREADABLE) == 0;
	if (st->word[0] == '\0' || (had && !doubt && word[0] != '\0'))
		st->word = word;
}

static void unreadable(struct ldap_state *st, const char *field)
{
	say(st, UNREADABLE, "%s cannot be read", field);
}

/* A field's only value as a string: 1; 0: it has none; -1: it is no single one, or no text of
 * such a length. */
static int one(const struct ldap_msg *m, const char *field, char out[64])
{
	const struct ldap_attr *a = ldapstate_field(m, field);
	out[0] = '\0';
	if (a == NULL || a->n == 0)
		return 0;
	if (a->n != 1 || a->v[0].n >= 64 || memchr(a->v[0].p, '\0', a->v[0].n) != NULL)
		return -1;
	memcpy(out, a->v[0].p, a->v[0].n);
	out[a->v[0].n] = '\0';
	return 1;
}

/* A whole decimal number of the given bits (32 or 64). */
static bool number(const char *s, int bits, int64_t *out)
{
	const bool minus = s[0] == '-';
	const uint64_t most = (bits == 32 ? (uint64_t)INT32_MAX : (uint64_t)INT64_MAX) + (minus ? 1 : 0);
	uint64_t v = 0;
	s += minus;
	if (*s == '\0')
		return false;
	for (; *s != '\0'; s++) {
		if (*s < '0' || *s > '9' || v > most / 10 || v * 10 > most - (uint64_t)(*s - '0'))
			return false;
		v = v * 10 + (uint64_t)(*s - '0');
	}
	*out = minus ? (int64_t)(0 - v) : (int64_t)v;
	return true;
}

/* ---- days (all of it in UTC, without the C library: that opens files for the time zone) ---- */

static const char *const months[] = {"January", "February", "March", "April", "May", "June", "July",
				     "August", "September", "October", "November", "December"};

/* Days since 1970-01-01 of a day of the Gregorian calendar, and back. */
static int64_t days_of(int64_t y, int m, int d)
{
	y -= m <= 2;
	int64_t era = (y >= 0 ? y : y - 399) / 400, yoe = y - era * 400;
	int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
	return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

static void day_text(int64_t t, char out[40])
{
	int64_t z = (t >= 0 ? t : t - 86399) / 86400 + 719468;
	int64_t era = (z >= 0 ? z : z - 146096) / 146097, doe = z - era * 146097;
	int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
	int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
	int m = (int)(mp < 10 ? mp + 3 : mp - 9);
	snprintf(out, 40, "%d %s %04lld", (int)(doy - (153 * mp + 2) / 5 + 1), months[m - 1],
		 (long long)(yoe + era * 400 + (m <= 2)));
}

static bool two(const char *s, int from, int to, int *out)
{
	if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9')
		return false;
	*out = (s[0] - '0') * 10 + (s[1] - '0');
	return *out >= from && *out <= to;
}

/* RFC 4517's Generalized Time, as Go's generalizedTime. */
static bool moment(const char *s, int64_t *out)
{
	static const char mdays[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
	int n = 0, hi, lo, mo, d, h, mi = 0, sec = 0, zh = 0, zm = 0;
	while (s[n] >= '0' && s[n] <= '9')
		n++;
	if ((n != 10 && n != 12 && n != 14) || !two(s, 0, 99, &hi) || !two(s + 2, 0, 99, &lo) ||
	    !two(s + 4, 1, 12, &mo) || !two(s + 6, 1, 31, &d) || !two(s + 8, 0, 23, &h) ||
	    (n > 10 && !two(s + 10, 0, 59, &mi)) || (n > 12 && !two(s + 12, 0, 59, &sec)))
		return false;
	const int y = hi * 100 + lo;
	const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
	if (d > mdays[mo - 1] + (mo == 2 && leap))
		return false;
	s += n;
	if (n == 14 && (*s == '.' || *s == ',')) {
		if (*++s < '0' || *s > '9')
			return false;
		while (*s >= '0' && *s <= '9')
			s++;
	}
	*out = days_of(y, mo, d) * 86400 + h * 3600 + mi * 60 + sec;
	if (strcmp(s, "Z") == 0)
		return true;
	const size_t left = strlen(s);
	if ((left != 3 && left != 5) || (*s != '+' && *s != '-') || !two(s + 1, 0, 23, &zh) ||
	    (left == 5 && !two(s + 3, 0, 59, &zm)))
		return false;
	*out += (*s == '+' ? -1 : 1) * (zh * 3600 + zm * 60);
	return true;
}

/* A time that means one. */
static bool time_of(const char *s, int64_t *out)
{
	return strncmp(s, NO_YEAR, 4) != 0 && moment(s, out);
}

/* ---- the directories ---- */

/* part: a begun second comes after end. */
static void until(struct ldap_state *st, int64_t now, int64_t end, bool part)
{
	char day[40];
	day_text(end, day);
	if (now < end || (part && now == end))
		say(st, "", "expires on %s", day);
	else
		say(st, EXPIRED, "the account expired on %s", day);
}

static void ns_lock(struct ldap_state *st, const struct ldap_msg *m)
{
	char s[64];
	int r = one(m, "nsAccountLock", s);
	if (r == 0 || (r > 0 && strcasecmp(s, "false") == 0))
		say(st, "", "not disabled");
	else if (r > 0 && strcasecmp(s, "true") == 0)
		say(st, DISABLED, "the account is disabled");
	else
		unreadable(st, "nsAccountLock");
}

/* A field that must be there, a number: false when it is none (said). */
static bool must(struct ldap_state *st, const struct ldap_msg *m, const char *field, int bits, int64_t *v)
{
	char s[64];
	int r = one(m, field, s);
	if (r == 0)
		say(st, UNSEEN, "%s was not seen: the search account may not read it", field);
	else if (r < 0 || !number(s, bits, v))
		unreadable(st, field);
	else
		return true;
	return false;
}

static void ad(struct ldap_state *st, const struct ldap_msg *m, int64_t now, bool locks)
{
	int64_t v;
	if (must(st, m, "userAccountControl", 32, &v)) {
		if (v & 2)
			say(st, DISABLED, "the account is disabled");
		else
			say(st, "", "not disabled");
	}
	if (must(st, m, "accountExpires", 64, &v)) {
		if (v < 0) {
			unreadable(st, "accountExpires");
		} else if (v == 0 || v == INT64_MAX) {
			say(st, "", "does not expire");
		} else { /* tenths of a millionth of a second since 1601 */
			until(st, now, v / 10000000 - 11644473600, v % 10000000 != 0);
		}
	}
	if (locks && must(st, m, COMPUTED, 32, &v)) {
		if (v & 0x10)
			say(st, LOCKED_NOW, "the account is locked after wrong passwords");
		else
			say(st, "", "not locked");
	}
}

static void ipa(struct ldap_state *st, const struct ldap_msg *m, int64_t now)
{
	char s[64];
	int64_t end;
	const struct ldap_attr *name = ldapstate_field(m, "krbPrincipalName");
	if (name == NULL || name->n == 0)
		say(st, UNSEEN, "krbPrincipalName was not seen: the search account may not read the "
			"account's state");
	ns_lock(st, m);
	int r = one(m, "krbPrincipalExpiration", s);
	if (r == 0)
		say(st, "", "does not expire");
	else if (r < 0 || !time_of(s, &end))
		unreadable(st, "krbPrincipalExpiration");
	else
		until(st, now, end, false);
}

static void openldap(struct ldap_state *st, const struct ldap_msg *m, int64_t now)
{
	char s[64], day[40];
	int64_t t;
	ns_lock(st, m);
	int r = one(m, "pwdAccountLockedTime", s);
	/* any other time is a lock after wrong passwords: it stays there after it is over */
	if (r > 0 && strncmp(s, NO_YEAR, 4) == 0 && moment(s, &t))
		say(st, LOCKED, "the account is locked by an administrator");
	else if (r < 0 || (r > 0 && !moment(s, &t)))
		unreadable(st, "pwdAccountLockedTime");
	r = one(m, "pwdStartTime", s);
	if (r < 0 || (r > 0 && !time_of(s, &t))) {
		unreadable(st, "pwdStartTime");
	} else if (r > 0 && now < t) {
		day_text(t, day);
		say(st, EXPIRED, "the account is valid only from %s", day);
	}
	r = one(m, "pwdEndTime", s);
	if (r < 0 || (r > 0 && !time_of(s, &t)))
		unreadable(st, "pwdEndTime");
	else if (r > 0)
		until(st, now, t, false);
	r = one(m, "shadowExpire", s);
	if (r < 0 || (r > 0 && (!number(s, 32, &t) || t < -1)))
		unreadable(st, "shadowExpire");
	else if (r > 0 && t >= 0) /* the first day it is shut */
		until(st, now, t * 86400, false);
}

void ldapstate_judge(enum ldap_dir kind, const struct ldap_msg *m, int64_t now, bool locks,
		     struct ldap_state *st)
{
	st->word = "";
	st->n = 0;
	if (kind == LDAP_AD)
		ad(st, m, now, locks);
	else if (kind == LDAP_IPA)
		ipa(st, m, now);
	else
		openldap(st, m, now);
}
