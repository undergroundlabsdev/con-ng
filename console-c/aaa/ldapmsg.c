/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapmsg: see ldapmsg.h. */
#include "ldapmsg.h"

#define SEQUENCE 0x30
#define SET 0x31
#define BOOLEAN 0x01
#define INTEGER 0x02
#define OCTETS 0x04
#define ENUMERATED 0x0a

#define STARTTLS "1.3.6.1.4.1.1466.20037"

/* An LDAPResult: code, name, text, and further elements that are passed over (a referral,
 * credentials, an extended answer's name). */
static bool result(struct bytes in, struct ldap_msg *m)
{
	uint8_t tag;
	struct bytes rest;
	if (!ber_number(&in, ENUMERATED, &m->code) || !ber_want(&in, OCTETS, &m->dn) ||
	    !ber_want(&in, OCTETS, &m->text))
		return false;
	while (in.n > 0)
		if (!ber_next(&in, &tag, &rest))
			return false;
	return true;
}

static enum ldap_kind entry(struct bytes in, struct ldap_msg *m)
{
	struct bytes attrs, one, vals;
	if (!ber_want(&in, OCTETS, &m->dn))
		return LDAP_BAD;
	if (m->dn.n > LDAP_DN_MAX)
		return LDAP_BIG;
	if (!ber_want(&in, SEQUENCE, &attrs) || in.n != 0)
		return LDAP_BAD;
	while (attrs.n > 0) {
		if (m->nattr == LDAP_ATTRS_MAX)
			return LDAP_BIG;
		struct ldap_attr *a = &m->attr[m->nattr];
		a->n = 0;
		if (!ber_want(&attrs, SEQUENCE, &one) || !ber_want(&one, OCTETS, &a->name) ||
		    !ber_want(&one, SET, &vals) || one.n != 0)
			return LDAP_BAD;
		m->nattr++;
		while (vals.n > 0) {
			if (a->n == LDAP_VALUES_MAX)
				return LDAP_BIG;
			if (!ber_want(&vals, OCTETS, &a->v[a->n]))
				return LDAP_BAD;
			a->n++;
		}
	}
	return LDAP_ENTRY;
}

enum ldap_kind ldap_read(const uint8_t *p, size_t n, struct ldap_msg *m)
{
	struct bytes in = {p, n}, msg, op, controls;
	uint8_t tag;
	m->id = m->code = 0;
	m->nattr = 0;
	m->dn = m->text = (struct bytes){"", 0};
	if (!ber_want(&in, SEQUENCE, &msg) || in.n != 0 || !ber_number(&msg, INTEGER, &m->id) ||
	    !ber_next(&msg, &tag, &op))
		return LDAP_BAD;
	if (msg.n > 0 && (!ber_want(&msg, 0xa0, &controls) || msg.n != 0))
		return LDAP_BAD;
	switch (tag) {
	case 0x61:
		return result(op, m) ? LDAP_BOUND : LDAP_BAD;
	case 0x65:
		return result(op, m) ? LDAP_DONE : LDAP_BAD;
	case 0x78:
		return result(op, m) ? LDAP_EXTENDED : LDAP_BAD;
	case 0x64:
		return entry(op, m);
	case 0x73:
		return LDAP_REFERENCE;
	}
	return LDAP_BAD;
}

long long ldap_head(const uint8_t *p, size_t n, bool *is_entry)
{
	*is_entry = false;
	if (n > 0 && p[0] != SEQUENCE)
		return -1;
	if (n < 2)
		return 0;
	long long len = p[1];
	size_t at = 2;
	if (len >= 0x80) {
		size_t k = (size_t)(len & 0x7f);
		if (k == 0 || k > 4)
			return -1;
		if (n < 2 + k)
			return 0;
		len = 0;
		for (size_t i = 0; i < k; i++)
			len = len << 8 | p[2 + i];
		at += k;
	}
	if (len > INT32_MAX)
		return -1;
	/* the message's number, whose length may be written in more bytes than it takes, as ldap_read
	 * allows; then what it is */
	const long long all = (long long)at + len;
	if (n >= at + 2 && p[at] == INTEGER) {
		size_t id = p[at + 1], k = 0;
		if (id > 0x80 && id <= 0x84) {
			k = id & 0x7f;
			id = 0;
			for (size_t i = 0; i < k && at + 2 + i < n; i++)
				id = id << 8 | p[at + 2 + i];
		}
		if (id <= 4 && n > at + 2 + k + id)
			*is_entry = p[at + 2 + k + id] == 0x64;
	}
	return all;
}

void ldap_put_bind(struct ber_out *o, int32_t id, struct bytes dn, struct bytes pw)
{
	size_t msg = ber_open(o, SEQUENCE);
	ber_putn(o, INTEGER, id);
	size_t op = ber_open(o, 0x60);
	ber_putn(o, INTEGER, 3);
	ber_put(o, OCTETS, dn.p, dn.n);
	ber_put(o, 0x80, pw.p, pw.n); /* simple: only ever inside TLS */
	ber_close(o, op);
	ber_close(o, msg);
}

void ldap_put_search(struct ber_out *o, int32_t id, struct bytes base, bool sub, int32_t limit,
		     int32_t seconds, struct bytes filter, const char *const *attrs)
{
	size_t msg = ber_open(o, SEQUENCE);
	ber_putn(o, INTEGER, id);
	size_t op = ber_open(o, 0x63);
	ber_put(o, OCTETS, base.p, base.n);
	ber_putn(o, ENUMERATED, sub ? 2 : 0);
	ber_putn(o, ENUMERATED, 0); /* aliases are not followed */
	ber_putn(o, INTEGER, limit);
	ber_putn(o, INTEGER, seconds);
	ber_put(o, BOOLEAN, "", 1); /* with the values */
	ber_raw(o, filter.p, filter.n);
	size_t list = ber_open(o, SEQUENCE);
	for (; *attrs != NULL; attrs++)
		ber_puts(o, OCTETS, *attrs);
	ber_close(o, list);
	ber_close(o, op);
	ber_close(o, msg);
}

void ldap_put_starttls(struct ber_out *o, int32_t id)
{
	size_t msg = ber_open(o, SEQUENCE);
	ber_putn(o, INTEGER, id);
	size_t op = ber_open(o, 0x77);
	ber_puts(o, 0x80, STARTTLS);
	ber_close(o, op);
	ber_close(o, msg);
}

void ldap_put_unbind(struct ber_out *o, int32_t id)
{
	size_t msg = ber_open(o, SEQUENCE);
	ber_putn(o, INTEGER, id);
	ber_put(o, 0x42, "", 0);
	ber_close(o, msg);
}
