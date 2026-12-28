/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapmsg: the few messages of LDAP (RFC 4511) that the unit sends and understands. Pure
 * functions over a buffer: no recursion (an answer's shape is fixed), nothing allocated,
 * everything found is a piece of the message itself. A second reader, written apart in Go
 * (console/internal/aaa/ldapwire_test.go), must read the same bytes the same way.
 */
#ifndef CON_AAA_LDAPMSG_H
#define CON_AAA_LDAPMSG_H

#include "ber.h"

#define LDAP_MSG_MAX 65536     /* bytes of a message */
#define LDAP_DN_MAX 1024       /* of an entry's full name */
#define LDAP_ATTRS_MAX 16      /* fields of an entry */
#define LDAP_VALUES_MAX 32     /* values of a field */
#define LDAP_HEAD 24           /* enough of a message for ldap_head */

enum ldap_kind {
	LDAP_BAD,       /* not one of the below, or malformed */
	LDAP_BIG,       /* an entry over the limits */
	LDAP_BOUND,     /* the answer to a bind: code, text */
	LDAP_DONE,      /* the end of a search: code, text */
	LDAP_EXTENDED,  /* the answer to StartTLS; with id 0 the server's goodbye: code, text */
	LDAP_ENTRY,     /* dn, attr */
	LDAP_REFERENCE, /* passed over: the unit asks no other server because of this one */
};

struct ldap_attr {
	struct bytes name;
	int n;
	struct bytes v[LDAP_VALUES_MAX];
};

struct ldap_msg {
	int32_t id;
	int32_t code;
	struct bytes text, dn; /* dn: of a result, the server's matchedDN */
	int nattr;
	struct ldap_attr attr[LDAP_ATTRS_MAX];
};

/* The n bytes at p, which must be one whole message. */
enum ldap_kind ldap_read(const uint8_t *p, size_t n, struct ldap_msg *m);

/* From the first n bytes of a message: how long all of it is; 0: more bytes are needed (never
 * with LDAP_HEAD); -1: this is no message. entry: it is an entry's (known with LDAP_HEAD bytes,
 * or all there are). */
long long ldap_head(const uint8_t *p, size_t n, bool *entry);

void ldap_put_bind(struct ber_out *o, int32_t id, struct bytes dn, struct bytes pw);
/* sub: the whole subtree, else the entry base alone. filter: a finished element. attrs: names,
 * NULL at the end. */
void ldap_put_search(struct ber_out *o, int32_t id, struct bytes base, bool sub, int32_t limit,
		     int32_t seconds, struct bytes filter, const char *const *attrs);
void ldap_put_starttls(struct ber_out *o, int32_t id);
void ldap_put_unbind(struct ber_out *o, int32_t id);

#endif
