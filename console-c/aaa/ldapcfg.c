/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapcfg: see ldapcfg.h. */
#include "ldapcfg.h"

#include <stdio.h>
#include <string.h>

#include "ldapstate.h"

enum ldap_dir ldap_dir(const char *kind)
{
	return strcmp(kind, "ad") == 0 ? LDAP_AD : strcmp(kind, "ipa") == 0 ? LDAP_IPA
	     : strcmp(kind, "openldap") == 0 ? LDAP_OPENLDAP : LDAP_NO_DIR;
}

static int no(char *err, const char *text)
{
	snprintf(err, LDAP_ERR_MAX, "%s", text);
	return -1;
}

static bool one_line(const char *s, size_t most)
{
	return strlen(s) <= most && strpbrk(s, "\r\n") == NULL;
}

int ldapcfg_check(const struct ldapcfg *c, char err[LDAP_ERR_MAX])
{
	if (ldap_dir(c->kind) == LDAP_NO_DIR)
		return no(err, "the kind of directory: ad, ipa or openldap");
	if (strcmp(c->encryption, "ldaps") != 0 && strcmp(c->encryption, "starttls") != 0)
		return no(err, "the encryption: ldaps or starttls (there is no unencrypted LDAP here)");
	if (c->account[0] == '\0' || !one_line(c->account, LDAPCFG_NAME_MAX))
		return no(err, "the search account: its full name, 1 to 512 bytes on one line");
	if (c->password[0] == '\0' || strlen(c->password) > LDAPCFG_PASS_MAX)
		return no(err, "the search account's password: 1 to 128 bytes");
	if (c->base[0] == '\0' || !one_line(c->base, LDAPCFG_NAME_MAX))
		return no(err, "the search base: 1 to 512 bytes on one line");
	struct ldap_filter f;
	char why[LDAP_ERR_MAX];
	if (ldapfilter_parse(&f, c->filter, why) != 0) {
		snprintf(err, LDAP_ERR_MAX, "the user filter: %.200s", why);
		return -1;
	}
	if (!one_line(c->group, LDAPCFG_NAME_MAX))
		return no(err, "the group: its full name, at most 512 bytes on one line");
	if ((c->keys || c->key_field[0] != '\0') && !ldapfield_ok(c->key_field, strlen(c->key_field)))
		return no(err, "the field with the keys: a field's name, such as sshPublicKey");
	if (c->keep_hours < 0 || c->keep_hours > LDAPCFG_KEEP_MAX)
		return no(err, "the keys work without a server for 0 to 168 hours");
	return 0;
}
