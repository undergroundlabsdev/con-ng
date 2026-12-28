/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapfile: the SSH keys from a directory that are in force, on their way to sshd: the service writes them,
 * in memory (/run/con-ng/console/ldap-keys.json), and "con-consoled accounts" (root) adds them to the users'
 * key files. The reader trusts nothing that the service's account could have put there. The twin is
 * console/internal/aaa/ldapkeyfile.go.
 */
#ifndef CONSOLE_C_LDAPFILE_H
#define CONSOLE_C_LDAPFILE_H

#include "ldapwire.h"

#define LDAPFILE_NAME "ldap-keys.json"
#define LDAPFILE_MAX (128 * 1024)

struct ldapfile_person {
	char name[33];
	struct ldap_id id;
	int nkeys;
	ldap_key *keys;
};

/* Whether a user of this name can have keys from a directory. */
bool ldapfile_name_ok(const char *name);

/* Writes the file if its content is another. If it cannot be written and the old one has a key that nobody
 * should have any more, the old one goes: that works on a full disk too. */
int ldapfile_write(const char *path, const struct ldapfile_person *p, int n, char *err, size_t errlen);

struct ldapfile {
	int n;
	struct ldapfile_person *p;
};
/* A missing file has no keys; a damaged one gives -1 and none. */
int ldapfile_read(const char *path, struct ldapfile *f, char *err, size_t errlen);
void ldapfile_free(struct ldapfile *f);
/* The keys of the user with this name who is this very person, or NULL: never those of an account of the
 * unit's own (root, recovery). */
const struct ldapfile_person *ldapfile_for(const struct ldapfile *f, const char *name, const struct ldap_id *id);

#endif
