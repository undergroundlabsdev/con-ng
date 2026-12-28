/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_policy: the password policy of the web UI (pwpolicy.h, users.h), as the Go service's
 * getPolicy and putPolicy:
 *
 *   GET  /api/password-policy  {"classes":1,"history":0,"max_age_days":0,"min_length":8,"set":false}
 *   PUT  /api/password-policy  the four numbers, all of them (400 otherwise); the answer as GET's
 *
 * and what the routes that set a password ask of it.
 */
#ifndef CONSOLE_C_WEB_POLICY_H
#define CONSOLE_C_WEB_POLICY_H

#include "webd.h"

extern const struct web_route web_policy_routes[];
extern const int web_policy_nroutes;

/* The words for "/api/me" and a user's row: ,"password_expires":T (and ,"password_expired":true)
 * for one whose password expires, else nothing. */
void web_policy_dates(struct buf *b, const struct store *s, const struct user *u, bool expired_too);

#endif
