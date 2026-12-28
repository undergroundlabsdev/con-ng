/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapaccounts: the users as the system accounts are written with them, with the SSH keys from the
 * directory (ldapfile.h) after their own. Go's WithLDAPKeys (console/internal/aaa/ldap.go).
 */
#ifndef CONSOLE_C_LDAPACCOUNTS_H
#define CONSOLE_C_LDAPACCOUNTS_H

#include <stdio.h>

#include "ldapfile.h"
#include "users.h"

struct ldapaccounts {
	struct user *users; /* as many as were given; NULL: nobody has any (or no memory) */
	char ***made; /* the lists of keys made here */
	int nmade;
	struct ldapfile f; /* the keys in them */
};
/* state: the folder of the login servers' setting; keys: the service's file. A setting that cannot be read
 * changes nothing at what the service has handed out. why: what is to be told ("": nothing). The users given
 * must outlive a. given: those from mothership (NULL: none), who get theirs in the list itself; one reading of
 * the files for all, so that no error is about some of them only. */
void ldapaccounts_make(struct ldapaccounts *a, const struct user *users, int n, struct pushed_list *given, const char *state, const char *keys, char *why, size_t whylen);
void ldapaccounts_free(struct ldapaccounts *a);

/* con-ldap gone: tells the running service, by the socket that answers root alone, that those who are
 * suddenly missing from the directory are really gone; what came of it is written to out. */
int ldapaccounts_gone(const char *socket, FILE *out, char *err, size_t errlen);

#endif
