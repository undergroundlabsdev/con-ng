/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapcfg, ldapfilter, ldapstate, ldapkeys: Go's tables (console/internal/aaa/testdata/ldap). */
#include "ldaptab.h"

#include "ldapcfg.h"
#include "ldapfilter.h"
#include "ldapkeys.h"
#include "ldapstate.h"

TEST(filters)
{
	static struct ldap_filter f;
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("filters.json")); r != NULL; r = r->next, rows++) {
		const struct gj *s = tab_get(r, "filter");
		char err[LDAP_ERR_MAX] = "";
		int rc = ldapfilter_parse(&f, s->s, err);
		if (!CHECK_STR(rc == 0 ? "" : err, tab_str(r, "error")))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
		if (rc != 0 || tab_str(r, "error")[0] != '\0')
			continue;
		CHECK_STR(f.field, tab_str(r, "field"));
		struct bytes names[32];
		int n = 0;
		for (const struct gj *v = tab_get(r, "names")->child; v != NULL; v = v->next, n++)
			names[n].p = tab_bytes(v, &names[n].n);
		static uint8_t raw[32768];
		struct ber_out o = {.p = raw, .cap = sizeof raw};
		ldapfilter_put(&o, &f, names, n);
		CHECK(!o.bad);
		struct buf b = {0};
		tab_hex(&b, raw, o.len);
		if (!CHECK_STR(buf_str(&b), tab_str(r, "ber")))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
	}
	CHECK(rows >= 55);
}

/* Any text at all: refused or taken, nothing read beside it. */
TEST(filters_damaged)
{
	static struct ldap_filter f;
	static const char odd[] = "()&|!=<>~:*\\{}a0;. \x01\xff";
	unsigned x = 1;
	for (const struct gj *r = tab_rows(TAB("filters.json")); r != NULL; r = r->next)
		for (int k = 0; k < 500; k++) {
			size_t n = strlen(tab_str(r, "filter"));
			char *s = malloc(n + 2);
			REQUIRE(s != NULL);
			strcpy(s, tab_str(r, "filter"));
			for (int j = 0; j < 1 + k % 3 && n > 0; j++) {
				x = x * 1103515245u + 12345u;
				s[(x >> 8) % n] = odd[(x >> 4) % (sizeof odd - 1)];
			}
			if (k % 5 == 0 && n > 0)
				s[(x >> 9) % n] = '\0';
			char err[LDAP_ERR_MAX] = "";
			if (ldapfilter_parse(&f, s, err) == 0)
				CHECK(f.field[0] != '\0');
			else
				CHECK(err[0] != '\0');
			free(s);
		}
}

TEST(states)
{
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("state.json")); r != NULL; r = r->next, rows++) {
		static struct ldap_msg m;
		m.nattr = 0;
		for (const struct gj *a = tab_get(r, "fields")->child; a != NULL; a = a->next) {
			struct ldap_attr *at = &m.attr[m.nattr++];
			at->name = (struct bytes){a->key, a->keylen};
			at->n = 0;
			for (const struct gj *v = a->child; v != NULL; v = v->next)
				at->v[at->n++] = (struct bytes){v->s, v->len};
		}
		enum ldap_dir kind = ldap_dir(tab_str(r, "kind"));
		struct ldap_state st;
		ldapstate_judge(kind, &m, tab_int(r, "now"), tab_true(r, "ad_locked"), &st);
		if (!CHECK_STR(st.word, tab_str(r, "word")))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
		int i = 0;
		for (const struct gj *t = tab_get(r, "texts")->child; t != NULL; t = t->next, i++) {
			REQUIRE(i < st.n);
			CHECK_STR(st.text[i], t->s);
		}
		CHECK_INT(st.n, i);
	}
	CHECK(rows >= 65);
}

/* What is looked at is asked for; the lock after wrong passwords only when that is on. */
TEST(state_fields)
{
	for (const struct gj *r = tab_rows(TAB("state.json")); r != NULL; r = r->next) {
		const char *f[LDAP_STATE_FIELDS + 1];
		int n = ldapstate_fields(ldap_dir(tab_str(r, "kind")), true, f);
		for (const struct gj *a = tab_get(r, "fields")->child; a != NULL; a = a->next) {
			bool there = false;
			for (int i = 0; i < n; i++)
				there |= strcasecmp(f[i], a->key) == 0;
			CHECK(there);
		}
	}
	const char *f[LDAP_STATE_FIELDS + 1];
	CHECK_INT(ldapstate_fields(LDAP_AD, LDAP_AD_LOCKED, f), 2);
	CHECK_INT(ldapstate_fields(LDAP_AD, true, f), 3);
}

TEST(names)
{
	for (const struct gj *r = tab_rows(TAB("names.json")); r != NULL; r = r->next) {
		struct ldap_attr a = {.n = 0};
		for (const struct gj *v = tab_get(r, "values")->child; v != NULL; v = v->next)
			a.v[a.n++] = (struct bytes){v->s, v->len};
		CHECK_INT(ldapstate_holds(&a, tab_str(r, "name")), tab_true(r, "is"));
	}
}

TEST(keys)
{
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("keys.json")); r != NULL; r = r->next, rows++) {
		struct ldap_attr a = {.n = 0};
		for (const struct gj *v = tab_get(r, "values")->child; v != NULL; v = v->next) {
			struct bytes *b = &a.v[a.n++];
			b->p = v->type == GJ_OBJECT ? tab_unhex(tab_str(v, "hex"), &b->n) : tab_bytes(v, &b->n);
		}
		static struct ldap_keys k;
		ldapkeys_sort(&a, &k);
		int i = 0;
		for (const struct gj *w = tab_get(r, "keys")->child; w != NULL; w = w->next, i++) {
			REQUIRE(i < k.n);
			CHECK_STR(k.key[i], w->s);
		}
		CHECK_INT(k.n, i);
		i = 0;
		for (const struct gj *w = tab_get(r, "refused")->child; w != NULL; w = w->next, i++) {
			REQUIRE(i < k.nrefused);
			CHECK_STR(k.refused[i], w->s);
		}
		if (!CHECK_INT(k.nrefused, i))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
	}
	CHECK(rows >= 30);
}

/* Go's ready-made settings, as its LDAPPreset has them, with the site's part. */
static void preset(struct ldapcfg *c, const char *kind)
{
	const bool ad = strcmp(kind, "ad") == 0, ipa = strcmp(kind, "ipa") == 0;
	*c = (struct ldapcfg){.kind = kind, .encryption = "ldaps", .account = "cn=reader,dc=example,dc=com",
			      .password = "secret", .base = "dc=example,dc=com", .group = "",
			      .key_field = ipa ? "ipaSshPubKey" : "sshPublicKey", .keep_hours = 24};
	c->filter = ad ? "(&(objectCategory=person)(objectClass=user)(sAMAccountName={user}))"
		  : ipa ? "(&(objectClass=posixAccount)(uid={user}))"
			: "(&(objectClass=inetOrgPerson)(uid={user}))";
}

static const char **place(struct ldapcfg *c, const char *key)
{
	return strcmp(key, "kind") == 0 ? &c->kind : strcmp(key, "encryption") == 0 ? &c->encryption
	     : strcmp(key, "account") == 0 ? &c->account : strcmp(key, "password") == 0 ? &c->password
	     : strcmp(key, "base") == 0 ? &c->base : strcmp(key, "filter") == 0 ? &c->filter
	     : strcmp(key, "group") == 0 ? &c->group : strcmp(key, "key_field") == 0 ? &c->key_field : NULL;
}

TEST(settings)
{
	int rows = 0;
	for (const struct gj *r = tab_rows(TAB("config.json")); r != NULL; r = r->next, rows++) {
		struct ldapcfg c;
		preset(&c, tab_str(r, "kind"));
		const struct gj *set = tab_get(r, "set"), *lng = tab_get(r, "long");
		for (const struct gj *m = set != NULL ? set->child : NULL; m != NULL; m = m->next) {
			if (strcmp(m->key, "keys") == 0)
				c.keys = m->type == GJ_TRUE;
			else if (strcmp(m->key, "keep_hours") == 0)
				c.keep_hours = atoi(m->s);
			else
				*place(&c, m->key) = m->s;
		}
		for (const struct gj *m = lng != NULL ? lng->child : NULL; m != NULL; m = m->next) {
			size_t n = (size_t)atoi(m->s);
			char *s = calloc(1, n + 1);
			REQUIRE(s != NULL);
			memset(s, 'a', n);
			*place(&c, m->key) = s;
		}
		char err[LDAP_ERR_MAX] = "";
		int rc = ldapcfg_check(&c, err);
		CHECK_INT(rc == 0, tab_true(r, "ok"));
		if (!CHECK_STR(rc == 0 ? "" : err, tab_str(r, "error")))
			fprintf(stderr, "  %s\n", tab_str(r, "what"));
	}
	CHECK(rows >= 25);
}
