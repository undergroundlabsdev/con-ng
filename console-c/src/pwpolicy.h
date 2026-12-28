/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pwpolicy: the unit's password policy, as the Go service's console/internal/auth/policy.go,
 * with its texts. It is about the unit's own passwords only: one that a TACACS+ or RADIUS
 * server decides is that server's business. It is kept in the accounts file ("policy" beside
 * "users"; users.h), so that it is in force for every program that sets a password and is in
 * the settings backup. With none set the web UI asks for pwpolicy_default, and con-users takes
 * any password.
 *
 * Lengths are counted in bytes, and every byte that is not an ASCII letter or digit is of the
 * kind "others".
 */
#ifndef CONSOLE_C_PWPOLICY_H
#define CONSOLE_C_PWPOLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"

#define PWPOLICY_MIN 8 /* the shortest a policy may allow, and the web UI's rule without one */
#define PWPOLICY_MAX_LENGTH 64
#define PWPOLICY_MAX_AGE 3650
#define PWPOLICY_MAX_HISTORY 10 /* each costs a hash: about ten seconds on the unit */

/* 2026-01-01: a clock before it was never set, and no date is taken from it. */
#define PWPOLICY_CLOCK_SET ((int64_t)1767225600)
#define PWPOLICY_DAY ((int64_t)86400)
/* How far ahead of the clock a date may be and still be taken as today's. */
#define PWPOLICY_SLACK PWPOLICY_DAY

struct pwpolicy {
	int64_t min_length, classes;
	int64_t max_age_days; /* 0: a password never expires */
	int64_t history;      /* the last passwords, the current one included, a new one may not be */
	int64_t since;        /* when expiry was turned on (Unix time; 0 while it is off) */
};

#define PWPOLICY_DEFAULT ((struct pwpolicy){PWPOLICY_MIN, 1, 0, 0, 0})

/* Whether the policy can be set: 0, or -1 with the text. */
int pwpolicy_validate(const struct pwpolicy *p, char *err, size_t errlen);
/* A policy read from the file, within its limits: a number out of range must not lock
 * everyone out. */
void pwpolicy_clamp(struct pwpolicy *p);
/* Whether a password (n bytes) is long and mixed enough: 0, or -1 with the text. */
int pwpolicy_check(const struct pwpolicy *p, const char *pw, size_t n, char *err, size_t errlen);
/* What the policy asks beyond the length, in sentences; nothing for nothing. */
void pwpolicy_rules(struct buf *b, const struct pwpolicy *p);
/* The policy in words, for the activity record and the command. */
void pwpolicy_text(struct buf *b, const struct pwpolicy *p);

/* When a password expires (Unix time), 0: never. set: when it was set (0: not known); seen: when
 * that date was first seen well ahead of the clock (0: it is not). One that must be changed
 * anyway is the caller's to leave out. As Go's: with the date ahead of the clock one of the two
 * is wrong, and the password is taken as set today, or at seen. */
int64_t pwpolicy_expires(const struct pwpolicy *p, int64_t set, int64_t seen, int64_t now);
/* The day (days since 1970) from which it has expired, for the accounts written out, whatever the
 * clock says now; 0: never (Go's lastDay). */
int64_t pwpolicy_last_day(const struct pwpolicy *p, int64_t set, int64_t seen, int64_t now);

/* The passwords a new one may not be: made on the loop (users.h, store_look), compared on a
 * thread, as each takes about a second. */
struct pwlook {
	int n;
	int history; /* the policy's, for the text */
	bool used;   /* the new password is one of them */
	char last[PWPOLICY_MAX_HISTORY][128];
};
/* Compare pw with each by check (crypt6_check as webauth.h's); true, and used set, if it is one. */
bool pwlook_run(struct pwlook *l, const char *pw, int (*check)(void *arg, const char *pw, const char *hash),
		void *arg);
/* "the password was used before: it may not be one of the last N" */
void pwlook_text(const struct pwlook *l, char *err, size_t errlen);

#endif
