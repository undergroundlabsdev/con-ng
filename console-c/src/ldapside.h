/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapside: the service's side of ldapd (Go: cmd/con-consoled/ldap.go, and Checker.Look and LDAPPeople): it
 * hands it the setting and the users, those of mothership's list too, all on the event loop, passes on what it has to say, and gives the
 * alerts about the setting itself. Looked at each minute, at each start, and after every change saved from
 * the web UI; a login gives ldapd the setting by itself (aaa.c).
 */
#ifndef CONSOLE_C_LDAPSIDE_H
#define CONSOLE_C_LDAPSIDE_H

#include "aaa.h"
#include "ldapd.h"
#include "loop.h"
#include "users.h"

#define LDAPSIDE_MS 60000

struct ldapside;
struct ldapside_opts {
	struct loop *l;
	struct aaa *aaa;
	struct store *store;
	const char *state, *run; /* ldapd's */
	const char *helpers;     /* NULL: AAA_HELPERS */
	void (*note)(void *arg, const char *text);  /* for the activity record */
	void (*alert)(void *arg, const char *text);
	void *arg;
};
/* NULL: no memory. Logins with LDAP are asked through it from here on, until ldapside_free. */
struct ldapside *ldapside_new(const struct ldapside_opts *o);
/* After aaa_free. What was learned is written; waits for that. */
void ldapside_free(struct ldapside *s);

/* The setting or the users may be others now. NULL: nothing. */
void ldapside_look(struct ldapside *s);
struct ldapd *ldapside_d(struct ldapside *s);

#endif
