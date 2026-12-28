/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapkeys: the values of the key field sorted into the keys that work and the reasons why the
 * others do not, as Go's DirectoryKeys (console/internal/aaa/ldapkeys.go), with its texts.
 */
#ifndef CON_AAA_LDAPKEYS_H
#define CON_AAA_LDAPKEYS_H

#include "ldapmsg.h"

#define LDAP_KEYS_MAX 16
#define LDAP_VALUE_MAX 4096
#define LDAP_KEY_TEXT 96     /* "ssh-ed25519 " and 68 characters: the one type taken */
#define LDAP_WHY_MAX 256

struct ldap_keys {
	int n, nrefused;
	char key[LDAP_KEYS_MAX][LDAP_KEY_TEXT];
	char refused[LDAP_VALUES_MAX][LDAP_WHY_MAX];
};

void ldapkeys_sort(const struct ldap_attr *a, struct ldap_keys *k);

#endif
