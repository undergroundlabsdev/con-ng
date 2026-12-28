/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapkeys: see ldapkeys.h. */
#include "ldapkeys.h"

#include <stdio.h>
#include <string.h>

#include "sshkey.h"

/* Go's auth.KeyTypes: the one type the units' sshd takes. */
#define TAKEN "ssh-ed25519"
#define CERT "-cert-v01@openssh.com"
#define BLOB_MAX (LDAP_VALUE_MAX / 4 * 3 + 3)

struct word {
	const char *p;
	size_t n;
};

static bool is(struct word w, const char *s)
{
	return w.n == strlen(s) && memcmp(w.p, s, w.n) == 0;
}

static bool is_cert(struct word w)
{
	const size_t k = sizeof CERT - 1;
	return w.n >= k && memcmp(w.p + w.n - k, CERT, k) == 0;
}

static bool key_type(struct word w)
{
	static const char *const types[] = {TAKEN, "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com"};
	for (size_t i = 0; i < sizeof types / sizeof types[0]; i++)
		if (is(w, types[i]))
			return true;
	return is_cert(w);
}

/* The type that a key in SSH's wire form names; n 0: b is none. */
static struct word blob_type(const uint8_t *b, size_t n)
{
	if (n >= 4) {
		size_t k = (size_t)b[0] << 24 | (size_t)b[1] << 16 | (size_t)b[2] << 8 | b[3];
		struct word w = {(const char *)b + 4, k};
		if (k <= n - 4 && key_type(w))
			return w;
	}
	return (struct word){"", 0};
}

static struct word next_word(const char **p, const char *end)
{
	const char *s = *p;
	while (s < end && (*s == ' ' || *s == '\t'))
		s++;
	const char *e = s;
	while (e < end && *e != ' ' && *e != '\t')
		e++;
	*p = e;
	return (struct word){s, (size_t)(e - s)};
}

static bool blank(char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* One value: 0 and the key in key, or -1 and why not in why. */
static int one(struct bytes v, char key[LDAP_KEY_TEXT], char why[LDAP_WHY_MAX])
{
	uint8_t room[BLOB_MAX];
	const uint8_t *blob = v.p;
	long n = (long)v.n;
#define NO(...) return snprintf(why, LDAP_WHY_MAX, __VA_ARGS__), -1
#define NOT_KEY NO("this is not an SSH key")
	if (v.n > LDAP_VALUE_MAX)
		NO("a value of %zu bytes is too long (at most %d)", v.n, LDAP_VALUE_MAX);
	struct word type = blob_type(v.p, v.n); /* FreeIPA's field may hold the key's bytes alone */
	if (type.n == 0) {
		const char *p = v.p, *end = p + v.n;
		while (p < end && blank(*p))
			p++;
		while (end > p && blank(end[-1]))
			end--;
		for (const char *c = p; c < end; c++)
			if (((unsigned char)*c < 0x20 && *c != '\t') || *c == 0x7f)
				NO("the value holds a control character");
		struct word first = next_word(&p, end), second = next_word(&p, end);
		if (first.n == 0)
			NOT_KEY;
		blob = room;
		if (key_type(first)) {
			type = first;
			n = sshkey_b64_decode(second.p, second.n, room, sizeof room);
		} else if (second.n == 0) { /* or its base64 */
			n = sshkey_b64_decode(first.p, first.n, room, sizeof room);
			type = blob_type(room, n > 0 ? (size_t)n : 0);
			if (type.n == 0)
				NOT_KEY;
		} else {
			for (struct word w = second; w.n > 0; w = next_word(&p, end))
				if (key_type(w))
					NO("a key with options in front of it (such as from= or command=) is "
					   "refused whole");
			NOT_KEY;
		}
	}
	if (is_cert(type))
		NO("a certificate is not a key");
	if (!is(type, TAKEN)) {
		char what[80];
		int bits = is(type, "ssh-rsa") && n > 0 ? sshkey_rsa_bits(blob, (size_t)n) : 0;
		if (bits > 0)
			snprintf(what, sizeof what, "RSA key of %d bits", bits);
		else if (is(type, "ssh-rsa"))
			snprintf(what, sizeof what, "RSA key");
		else if (is(type, "ssh-dss"))
			snprintf(what, sizeof what, "DSA key");
		else if (type.p[0] == 'e') /* ecdsa-sha2-nistp384 */
			snprintf(what, sizeof what, "ECDSA P-%.3s key", type.p + type.n - 3);
		else
			snprintf(what, sizeof what, "security key (%.*s)", (int)type.n, type.p);
		NO("%s: this unit takes " TAKEN " only. Make one with `ssh-keygen -t ed25519` and add it to "
		   "your entry in the directory; the old one can stay there for other machines.", what);
	}
	char t[SSHKEY_TYPE_LEN];
	if (n != 51 || sshkey_blob_type(blob, (size_t)n, t, NULL, 0) != 0 || strcmp(t, TAKEN) != 0)
		NO("the key itself is not an " TAKEN " public key");
	struct buf b = {0};
	sshkey_b64_encode(&b, blob, (size_t)n, true);
	int k = b.oom ? LDAP_KEY_TEXT : snprintf(key, LDAP_KEY_TEXT, "%s %s", TAKEN, buf_str(&b));
	buf_free(&b);
	if (k >= LDAP_KEY_TEXT)
		NO("no memory");
	return 0;
}

void ldapkeys_sort(const struct ldap_attr *a, struct ldap_keys *k)
{
	k->n = k->nrefused = 0;
	for (int i = 0; i < a->n; i++) {
		char key[LDAP_KEY_TEXT];
		char *why = k->refused[k->nrefused];
		if (one(a->v[i], key, why) != 0) {
			k->nrefused++;
			continue;
		}
		int j = 0;
		while (j < k->n && strcmp(k->key[j], key) != 0)
			j++;
		if (j < k->n)
			continue;
		if (k->n == LDAP_KEYS_MAX) {
			snprintf(why, LDAP_WHY_MAX, "more than %d keys: this one is not used", LDAP_KEYS_MAX);
			k->nrefused++;
			continue;
		}
		strcpy(k->key[k->n++], key);
	}
}
