/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapstate: whose entry it is, and what the directory says about the account, as Go's
 * console/internal/aaa/ldapstate.go, with its words and texts.
 */
#ifndef CON_AAA_LDAPSTATE_H
#define CON_AAA_LDAPSTATE_H

#include "ldapmsg.h"

enum ldap_dir { LDAP_NO_DIR, LDAP_AD, LDAP_IPA, LDAP_OPENLDAP };

/* "ad", "ipa", "openldap" */
enum ldap_dir ldap_dir(const char *kind);

/* Whether an Active Directory account locked after wrong passwords gets no SSH keys either
 * (Go's adLocked, point (c) of the design): its field is then asked for too. */
#define LDAP_AD_LOCKED false

#define LDAP_STATE_FIELDS 5
#define LDAP_STATE_LINES 5

struct ldap_state {
	const char *word; /* "": in order; else what is wrong */
	int n;
	char text[LDAP_STATE_LINES][128]; /* a line for each field looked at */
	bool bad[LDAP_STATE_LINES];       /* it is why the word is not "" */
};

/* The fields to ask for: how many, NULL after them. */
int ldapstate_fields(enum ldap_dir kind, bool locks, const char *out[LDAP_STATE_FIELDS + 1]);
void ldapstate_judge(enum ldap_dir kind, const struct ldap_msg *entry, int64_t now, bool locks,
		     struct ldap_state *st);

/* The entry's field of this name (in any letters), or NULL. */
const struct ldap_attr *ldapstate_field(const struct ldap_msg *entry, const char *name);
/* Whether one of a field's values is the user's name (capitals apart, in ASCII). */
bool ldapstate_holds(const struct ldap_attr *a, const char *name);

#endif
