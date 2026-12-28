/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapmsg, ber: the bytes of testdata/ldap/wire.json and requests.json, and damaged ones. */
#include "ldaptab.h"

#include "ldapmsg.h"

static const char *hexed(const void *p, size_t n)
{
	static struct buf b;
	buf_free(&b);
	b = (struct buf){0};
	tab_hex(&b, p, n);
	return buf_str(&b);
}

TEST(answers)
{
	static const char *const kinds[] = {"bad", "big", "bind", "done", "extended", "entry", "reference"};
	static struct ldap_msg m;
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("wire.json")); r != NULL; r = r->next, rows++) {
		size_t n;
		uint8_t *p = tab_unhex(tab_str(r, "hex"), &n);
		enum ldap_kind k = ldap_read(p, n, &m);
		if (!CHECK_STR(kinds[k], tab_str(r, "kind"))) {
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
			continue;
		}
		if (k == LDAP_BAD || k == LDAP_BIG)
			continue;
		CHECK_INT(m.id, tab_int(r, "id"));
		CHECK_INT(m.code, tab_int(r, "code"));
		CHECK_STR(hexed(m.text.p, m.text.n), tab_str(r, "text"));
		CHECK_STR(hexed(m.dn.p, m.dn.n), tab_str(r, "dn"));
		int i = 0;
		for (const struct gj *a = tab_get(r, "attrs")->child; a != NULL; a = a->next, i++) {
			REQUIRE(i < m.nattr);
			const struct ldap_attr *at = &m.attr[i];
			CHECK(at->name.n == strlen(tab_str(a, "name")) &&
			      memcmp(at->name.p, tab_str(a, "name"), at->name.n) == 0);
			int j = 0;
			for (const struct gj *v = tab_get(a, "values")->child; v != NULL; v = v->next, j++) {
				REQUIRE(j < at->n);
				CHECK_STR(hexed(at->v[j].p, at->v[j].n), v->s);
			}
			CHECK_INT(at->n, j);
		}
		CHECK_INT(m.nattr, i);
	}
	CHECK(rows > 45);
}

/* Every byte changed to every value, every length cut: nothing is read outside the message
 * (the sanitizers see it), and what is taken lies inside it. */
TEST(damaged)
{
	static struct ldap_msg m;
	for (const struct gj *r = tab_rows(TAB("wire.json")); r != NULL; r = r->next) {
		size_t n;
		uint8_t *p = tab_unhex(tab_str(r, "hex"), &n);
		if (n > 200)
			continue;
		bool whole = strcmp(tab_str(r, "kind"), "bad") != 0;
		for (size_t i = 0; i < n; i++) {
			uint8_t old = p[i];
			for (int v = 0; v < 256; v++) {
				p[i] = (uint8_t)v;
				if (ldap_read(p, n, &m) != LDAP_ENTRY)
					continue;
				for (int a = 0; a < m.nattr; a++)
					for (int j = 0; j < m.attr[a].n; j++) {
						const uint8_t *q = m.attr[a].v[j].p;
						CHECK(q >= p && q + m.attr[a].v[j].n <= p + n);
					}
			}
			p[i] = old;
			uint8_t *cut = malloc(i > 0 ? i : 1);
			REQUIRE(cut != NULL);
			memcpy(cut, p, i);
			CHECK(!whole || ldap_read(cut, i, &m) == LDAP_BAD);
			free(cut);
		}
		free(p);
	}
}

/* The head of a message, before it is there whole: how long it will be, and whether it is an
 * entry (one too large to take is passed over, and is that person's fault alone). */
TEST(heads)
{
	static const struct {
		const char *hex;
		long whole;
		bool entry;
	} v[] = {
		{"300c02010161070a010004000400", 14, false},
		{"3084000000100201066400000000000000000000", 22, true},
		{"30820400020106648203f8", 1028, true},
		{"308401000000020106648400fffff5", 16777222, true},
		{"3084ffffffff0201", -1, false},
		{"3080020101", -1, false},
		{"3185", -1, false},
	};
	for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
		size_t n;
		uint8_t *p = tab_unhex(v[i].hex, &n);
		bool entry;
		CHECK_INT(ldap_head(p, n, &entry), v[i].whole);
		CHECK_INT(entry, v[i].entry);
	}
	bool entry;
	CHECK_INT(ldap_head((const uint8_t *)"\x30", 1, &entry), 0); /* more is needed */
	CHECK_INT(ldap_head((const uint8_t *)"\x30\x84\0\0", 4, &entry), 0);
}

static const char *want(const char *what)
{
	for (const struct gj *r = tab_rows(TAB("requests.json")); r != NULL; r = r->next)
		if (strcmp(tab_str(r, "what"), what) == 0)
			return tab_str(r, "hex");
	return "no such row";
}

TEST(requests)
{
	uint8_t raw[1024];
	struct ber_out o = {.p = raw, .cap = sizeof raw};
	static const uint8_t filter[] = "\xa3\x0a\x04\x03uid\x04\x03""bob";
	const struct bytes f = {filter, sizeof filter - 1};
#define SAYS(what)                                       \
	CHECK(!o.bad);                                   \
	CHECK_STR(hexed(o.p, o.len), want(what));        \
	o = (struct ber_out){.p = raw, .cap = sizeof raw}
	ldap_put_bind(&o, 1, (struct bytes){"cn=reader,dc=a", 14}, (struct bytes){"pass word", 9});
	SAYS("bind");
	ldap_put_starttls(&o, 1);
	SAYS("starttls");
	ldap_put_search(&o, 200, (struct bytes){"dc=a", 4}, true, 2, 3, f, (const char *const[]){"uid", "sshPublicKey", NULL});
	SAYS("search");
	ldap_put_search(&o, 3, (struct bytes){"dc=a", 4}, false, 1, 3, f, (const char *const[]){"1.1", NULL});
	SAYS("base");
	ldap_put_unbind(&o, 9);
	SAYS("unbind");
	char dn[300], pw[128];
	memset(dn, 'd', sizeof dn);
	memset(pw, 'p', sizeof pw);
	ldap_put_bind(&o, 1, (struct bytes){dn, sizeof dn}, (struct bytes){pw, sizeof pw});
	SAYS("long bind");
	o.cap = 100;
	ldap_put_bind(&o, 1, (struct bytes){dn, sizeof dn}, (struct bytes){pw, sizeof pw});
	CHECK(o.bad);
}
