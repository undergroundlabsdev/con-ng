/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapfilter: a user filter (RFC 4515) taken apart, as Go's aaa.ParseFilter
 * (console/internal/aaa/ldapfilter.go), with its texts. The user's name goes into the finished
 * structure as a counted value: no text to escape, nothing a name could break out of.
 */
#ifndef CON_AAA_LDAPFILTER_H
#define CON_AAA_LDAPFILTER_H

#include "ber.h"

#define LDAP_ERR_MAX 256
#define LDAPFILTER_MAX 512  /* bytes of the text */
#define LDAPFILTER_TERMS 16
#define LDAPFILTER_LEVELS 4
#define LDAPFILTER_NODES (LDAPFILTER_TERMS * LDAPFILTER_LEVELS) /* each comparison and all above it */
#define LDAPFILTER_USER "{user}"
#define LDAPFIELD_MAX 128

/* The filter as a list: a node, then those inside it (up to end). The texts are places in
 * text, which holds the filter with its escapes undone. */
struct ldap_filter {
	char field[LDAPFIELD_MAX + 1]; /* the one beside {user} */
	int n, terms;
	struct ldapfilter_node {
		uint8_t tag;
		bool dn, user;
		short end;
		short name, name_len, rule, rule_len, value, value_len;
	} node[LDAPFILTER_NODES];
	char text[LDAPFILTER_MAX + 1];
};

/* 0, or -1 with why not. */
int ldapfilter_parse(struct ldap_filter *f, const char *s, char err[LDAP_ERR_MAX]);

/* The filter for one name, or for n joined by "or". */
void ldapfilter_put(struct ber_out *o, const struct ldap_filter *f, const struct bytes *names, int n);

/* Whether s is a field's name, without options. */
bool ldapfield_ok(const char *s, size_t n);

#endif
