/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapcfg: what LDAP needs beside the servers, checked as Go's LDAPConfig.Validate
 * (console/internal/aaa/ldapcfg.go), with its texts. The texts are the caller's.
 */
#ifndef CON_AAA_LDAPCFG_H
#define CON_AAA_LDAPCFG_H

#include <stdbool.h>

#include "ldapfilter.h"

#define LDAPCFG_NAME_MAX 512 /* bytes of a full name or a base */
#define LDAPCFG_PASS_MAX 128
#define LDAPCFG_KEEP_MAX 168

struct ldapcfg {
	const char *kind, *encryption, *account, *password, *base, *filter, *group, *key_field;
	bool keys;
	int keep_hours;
};

/* 0, or -1 with why not. */
int ldapcfg_check(const struct ldapcfg *c, char err[LDAP_ERR_MAX]);

#endif
