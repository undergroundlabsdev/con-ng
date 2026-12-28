/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapaccounts, ldapfile: the keys on their way to sshd (Go: ldapkeyfile_test.go, WithLDAPKeys). */
#include "t.h"
#define TFIX_DIR "aaa"
#include "tfix.h"
#include "taaa.h"
#include "tldap.h"

#include <sys/stat.h>

#include "ldapaccounts.h"

#define KEY_C "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD"

static struct ldapfile_person person(const char *name, unsigned uid, int n, ldap_key *k)
{
	struct ldapfile_person p = {.id.uid = uid, .nkeys = n, .keys = k};
	snprintf(p.name, sizeof p.name, "%s", name);
	return p;
}

static struct user a_user(const char *name, unsigned uid, char **keys, int n)
{
	struct user u = {.uid = uid, .role = ROLE_ADMIN, .keys = keys, .nkeys = n};
	snprintf(u.name, sizeof u.name, "%s", name);
	return u;
}

TEST(added_after_their_own)
{
	const char *d = t_tmpdir();
	char file[2300], why[1200], own_a[] = KEY_A " ann@desk", *own[] = {own_a};
	ldap_key ka[2] = {KEY_A, KEY_B}, kc[1] = {KEY_C};
	snprintf(file, sizeof file, "%s/" LDAPFILE_NAME, d);
	const struct ldapfile_person p[] = {person("ann", 2000, 2, ka), person("bob", 2001, 1, kc), person("eva", 2009, 1, kc)};
	CHECK_INT(ldapfile_write(file, p, 3, why, sizeof why), 0);
	struct stat st;
	CHECK(stat(file, &st) == 0 && (st.st_mode & 07777) == 0600);
	/* eva's uid is another: another person by the same name */
	const struct user u[] = {a_user("ann", 2000, own, 1), a_user("bob", 2001, NULL, 0), a_user("eva", 2002, NULL, 0)};
	struct ldapaccounts a;

	tldap_set(d, NULL, 0);
	ldapaccounts_make(&a, u, 3, NULL, d, file, why, sizeof why);
	CHECK_STR(why, "");
	REQUIRE(a.users != NULL);
	CHECK_INT(a.users[0].nkeys, 2);
	CHECK_STR(a.users[0].keys[0], KEY_A " ann@desk");
	CHECK_STR(a.users[0].keys[1], KEY_B);
	CHECK_INT(a.users[1].nkeys, 1);
	CHECK_INT(a.users[2].nkeys, 0);
	CHECK_INT(u[0].nkeys, 1);
	ldapaccounts_free(&a);

	tldap_set(d, "bob", 2001); /* who is chosen has none */
	ldapaccounts_make(&a, u, 3, NULL, d, file, why, sizeof why);
	REQUIRE(a.users != NULL);
	CHECK_INT(a.users[1].nkeys, 0);
	ldapaccounts_free(&a);

	taaa_set(d, "{\"mode\":\"off\"}");
	ldapaccounts_make(&a, u, 3, NULL, d, file, why, sizeof why);
	CHECK(a.users == NULL);
	CHECK_STR(why, "");
	ldapaccounts_free(&a);

	taaa_set(d, "{\"mode\":"); /* damaged: what was handed out stays */
	ldapaccounts_make(&a, u, 3, NULL, d, file, why, sizeof why);
	CHECK(a.users != NULL && strncmp(why, "they stay as they are, for the setting cannot be used: ", 55) == 0);
	ldapaccounts_free(&a);

	tldap_set(d, NULL, 0);
	put(file, "{", 1, 0600);
	ldapaccounts_make(&a, u, 3, NULL, d, file, why, sizeof why);
	CHECK(a.users == NULL && strncmp(why, "none could be read: ", 20) == 0);
	ldapaccounts_free(&a);
	unlink(file);
	ldapaccounts_make(&a, u, 3, NULL, d, file, why, sizeof why);
	CHECK(a.users == NULL);
	CHECK_STR(why, "");
	ldapaccounts_free(&a);
}

/* Those from mothership get theirs in the list itself, behind their own and each once; by the permanent id
 * and the name, also where a uid of the unit or another's name would fit. */
TEST(mothership_people)
{
	const char *d = t_tmpdir();
	char file[2300], why[1200];
	ldap_key kg[2] = {KEY_A, KEY_B}, kc[1] = {KEY_C};
	snprintf(file, sizeof file, "%s/" LDAPFILE_NAME, d);
	struct ldapfile_person p[] = {person("gus", 0, 2, kg), person("old", 0, 1, kc), person("ann", 2000, 1, kc)};
	p[0].id.pushed = p[1].id.pushed = true;
	memset(p[0].id.id, 0x55, sizeof p[0].id.id);
	memset(p[1].id.id, 0x66, sizeof p[1].id.id);
	CHECK_INT(ldapfile_write(file, p, 3, why, sizeof why), 0);
	tldap_set(d, NULL, 0);

	/* gus has one of the two by mothership already; hal had another name when the directory was asked */
	static const char text[] = "\0gus\0hal\0eve\0" KEY_B " gus@desk";
	struct pushed_user u[3] = {{.name = 1, .keys = 13, .nkeys = 1, .number = 7}, {.name = 5, .number = 8}, {.name = 9, .number = 9}};
	memset(u[0].id, 0x55, sizeof u[0].id);
	memset(u[1].id, 0x66, sizeof u[1].id);
	memset(u[2].id, 0x77, sizeof u[2].id);
	struct pushed_list l = {.n = 3, .len = sizeof text, .text = malloc(sizeof text), .u = u};
	REQUIRE(l.text != NULL);
	memcpy(l.text, text, sizeof text);
	const struct user own[] = {a_user("ann", 2000, NULL, 0)};
	struct ldapaccounts a;
	ldapaccounts_make(&a, own, 1, &l, d, file, why, sizeof why);
	CHECK_STR(why, "");
	REQUIRE(a.users != NULL);
	CHECK_INT(a.users[0].nkeys, 1);
	CHECK_INT(l.u[0].nkeys, 2);
	CHECK_STR(pushed_key(&l, &l.u[0], 0), KEY_B " gus@desk");
	CHECK_STR(pushed_key(&l, &l.u[0], 1), KEY_A);
	CHECK_INT(l.u[1].nkeys + l.u[2].nkeys, 0);
	CHECK_STR(pushed_name(&l, &l.u[2]), "eve");
	ldapaccounts_free(&a);

	put(file, "{", 1, 0600);
	ldapaccounts_make(&a, own, 1, &l, d, file, why, sizeof why);
	CHECK(why[0] != '\0');
	CHECK_INT(l.u[0].nkeys, 2);
	ldapaccounts_free(&a);
	free(l.text);
}

/* What the service's account could have put there: an option, a line's end, root, another type of key. */
TEST(nothing_else_gets_to_sshd)
{
	const char *d = t_tmpdir();
	char file[2300], err[1024], *good;
	snprintf(file, sizeof file, "%s/" LDAPFILE_NAME, d);
	ldap_key k[1] = {KEY_A};
	const struct ldapfile_person p[] = {person("ann", 2000, 1, k)};
	CHECK_INT(ldapfile_write(file, p, 1, err, sizeof err), 0);
	good = slurp(file, NULL);
	REQUIRE(good != NULL);
	static const struct {
		const char *from, *to;
	} t[] = {{KEY_A, "command=\\\"x\\\" " KEY_A}, {KEY_A, KEY_A "\\n" KEY_B}, {KEY_A, "ssh-rsa AAAA"}, {"\"ann\"", "\"root\""}, {"\"ann\"", "\"recovery\""},
		 {"\"ann\"", "\"../x\""}, {"2000", "0"}, {"2000", "-1"}, {"2000", "4294969296"}, {"{", "[{"}};
	for (size_t i = 0; i < sizeof t / sizeof t[0]; i++) {
		struct ldapfile f = {0};
		struct buf b = {0};
		const char *at = strstr(good, t[i].from);
		REQUIRE(at != NULL);
		buf_add(&b, good, (size_t)(at - good));
		buf_addf(&b, "%s%s", t[i].to, at + strlen(t[i].from));
		put(file, buf_str(&b), b.len, 0600);
		(void)ldapfile_read(file, &f, err, sizeof err);
		if (!CHECK(ldapfile_for(&f, "ann", &(struct ldap_id){.uid = 2000}) == NULL && ldapfile_for(&f, "root", &(struct ldap_id){0}) == NULL && ldapfile_for(&f, "recovery", &(struct ldap_id){.uid = 2000}) == NULL))
			fprintf(stderr, "  %s\n", buf_str(&b));
		ldapfile_free(&f);
		buf_free(&b);
	}
	free(good);
}
