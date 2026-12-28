/* SPDX-License-Identifier: GPL-2.0-only */
/* tldap.h: a setting with a directory, and what taaa.h's helper answers for it. Include it after taaa.h. */
#ifndef CONSOLE_C_TESTS_TLDAP_H
#define CONSOLE_C_TESTS_TLDAP_H

#include "ldapside.h"

#define KEY_A "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
#define KEY_B "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"
#define TLDAP_CA "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
#define TLDAP_CA2 "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
/* The directory's part of a setting; pw: its member, a comma behind it, or nothing. */
#define TLDAP_DIR(pw) "\"ldap\":{\"kind\":\"openldap\",\"encryption\":\"ldaps\",\"account\":\"cn=reader,dc=example\"," pw \
		      "\"base\":\"dc=example\",\"filter\":\"(uid={user})\",\"group\":\"\",\"keys\":true," \
		      "\"key_field\":\"sshPublicKey\",\"keep_hours\":24"
#define TLDAP_SERVERS "\"mode\":\"ldap\",\"servers\":[\"192.0.2.9:636\",\"192.0.2.10:636\"],\"timeout_s\":2,"

/* The setting saved, own (NULL: nobody) always with the unit's own password. */
T_FN void tldap_set(const char *state, const char *own, int uid)
{
	struct buf b = {0};
	char sum[65], who[100] = "";
	if (own != NULL)
		snprintf(who, sizeof who, ",\"own\":{\"name\":\"%s\",\"uid\":%d}", own, uid);
	aaacfg_ca_sum(TLDAP_CA, strlen(TLDAP_CA), sum);
	buf_addf(&b, "{" TLDAP_SERVERS TLDAP_DIR("\"password\":\"dirpass\",") ",\"ca_sha256\":\"%s\"}%s}", sum, who);
	put(path_in(state, AAA_CA_FILE), TLDAP_CA, strlen(TLDAP_CA), 0600);
	taaa_set(state, buf_str(&b));
	buf_free(&b);
}

/* What there is about one person; word "ok" with his key, if not NULL. */
struct tldap_says {
	const char *word, *key;
};

T_FN void tldap_put(struct wire_out *w, const char *s)
{
	wire_puts(w, s);
}

T_FN void tldap_head(struct wire_out *w, char kind, const char *text)
{
	w->p[0] = (uint8_t)kind;
	w->len = 1;
	tldap_put(w, kind == 'U' || kind == 'E' || kind == 'B' ? "" : "192.0.2.9:636");
	tldap_put(w, text);
	wire_putn(w, 700);
	wire_putn(w, kind == 'U' ? 2 : 1);
	tldap_put(w, "192.0.2.9:636");
	tldap_put(w, kind == 'U' ? "silent" : "ok");
	tldap_put(w, kind == 'U' ? "timed out" : "");
	if (kind != 'U')
		return;
	tldap_put(w, "192.0.2.10:636");
	tldap_put(w, "silent");
	tldap_put(w, "timed out");
}

T_FN void tldap_keys(struct wire_out *w, const char *key)
{
	wire_putn(w, key != NULL);
	if (key != NULL)
		tldap_put(w, key);
}

/* The helper's next answer to a login (kind Y, N, U), in the file login. */
T_FN void tldap_login(char kind, const char *word, const char *key, const char *text)
{
	uint8_t out[4096];
	struct wire_out w = {.p = out, .cap = sizeof out};
	tldap_head(&w, kind, text);
	if (kind == 'Y' || kind == 'N') {
		tldap_put(&w, word);
		tldap_put(&w, "uid=ann,dc=example");
		tldap_keys(&w, key);
		wire_putn(&w, key != NULL);
		if (key != NULL)
			tldap_put(&w, "an RSA key: only ssh-ed25519 here");
		wire_putn(&w, 2);
		tldap_put(&w, "+");
		tldap_put(&w, "the user was found");
		tldap_put(&w, "");
		tldap_put(&w, "no group is asked for");
	}
	CHECK(!w.bad);
	put(path_in(taaa_dir, "login"), (char *)out, w.len, 0600);
}

/* And to a round about n people, in the file name. */
T_FN void tldap_round_in(const char *name, const struct tldap_says *s, int n)
{
	uint8_t out[4096];
	struct wire_out w = {.p = out, .cap = sizeof out};
	tldap_head(&w, n < 0 ? 'U' : 'D', "");
	wire_putn(&w, n < 0 ? 0 : (unsigned long)n);
	for (int i = 0; i < n; i++) {
		wire_putn(&w, (unsigned long)i);
		tldap_put(&w, s[i].word);
		tldap_keys(&w, s[i].key);
		wire_putn(&w, 0);
	}
	CHECK(!w.bad);
	put(path_in(taaa_dir, name), (char *)out, w.len, 0600);
}

/* To a question about people (the helper is also asked about nobody: whether a server works). */
T_FN void tldap_round(const struct tldap_says *s, int n)
{
	tldap_round_in("round", s, n);
	tldap_round_in("nobody", NULL, n < 0 ? -1 : 0);
}

/* The script's answers are those from here on; a look at a CA gives the text in the file look. */
T_FN void tldap_up(void)
{
	static const char s[] = "case $1 in ldap-login) echo x >> $d/logins; cat $d/login; exit 0;;\n"
				"ldap-round) echo x >> $d/rounds; if grep -q bob $d/asked; then cat $d/round; else cat $d/nobody; fi; exit 0;;\nlook) cat $d/look; exit 0;; esac\n";
	static const char look[] = "+{\"cas\":[\"CN=dir\"],\"pending\":false,\"key_lost\":\"\",\"cert\":\"\",\"names\":[],\"expires\":\"\"}";
	put(path_in(taaa_dir, "script"), s, strlen(s), 0600);
	put(path_in(taaa_dir, "look"), look, strlen(look), 0600);
	tldap_round(NULL, -1);
	tldap_login('U', NULL, NULL, "");
}

T_FN int tldap_count(const char *what)
{
	size_t n = 0;
	free(slurp(path_in(taaa_dir, what), &n));
	return (int)n / 2;
}

#endif
