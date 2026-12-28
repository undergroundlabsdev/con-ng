/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapwire: see ldapwire.h. The model is console/internal/aaa/ldapwire.go. */
#include "ldapwire.h"
#include "sshkey.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "safefile.h"
#include "users.h"

/* ---- the words ---- */

static const struct {
	const char *name, *why;
} words[LW_END] = {
	[LW_NONE] = {"", NULL},
	[LW_OK] = {"ok", "the directory has none"},
	[LW_NOTFOUND] = {"notfound", "not found in the directory"},
	[LW_SEVERAL] = {"several", "several entries fit"},
	[LW_FIELD] = {"field", "the entry does not show the name's field"},
	[LW_ENTRY] = {"entry", "the entry cannot be used"},
	[LW_GROUP] = {"group", "not in the group"},
	[LW_DISABLED] = {"disabled", "the account is disabled"},
	[LW_EXPIRED] = {"expired", "the account has expired"},
	[LW_LOCKED] = {"locked", "the account is locked"},
	[LW_LOCKED_NOW] = {"locked-now", "the account is locked"},
	[LW_UNSEEN] = {"unseen", "the account's state cannot be seen"},
	[LW_UNREADABLE] = {"unreadable", "the account's state cannot be read"},
	[LW_PASSWORD] = {"password", NULL},
	[LW_UNTESTED] = {"untested", NULL},
	[LW_LATE] = {"late", NULL},
	[LW_UNKNOWN] = {"unknown", NULL},
	[LW_NOKEYS] = {"nokeys", NULL},
	[LW_RENAMED] = {"renamed", "the user has another name now, and the directory has not been asked about it yet"},
};

bool ldap_id_same(const struct ldap_id *a, const struct ldap_id *b)
{
	return a->pushed == b->pushed && (a->pushed ? memcmp(a->id, b->id, sizeof a->id) == 0 : a->uid == b->uid);
}

void ldap_id_text(const struct ldap_id *a, char out[LDAP_ID_TEXT])
{
	if (!a->pushed) {
		snprintf(out, LDAP_ID_TEXT, "uid:%u", a->uid);
		return;
	}
	strcpy(out, "id:");
	for (size_t i = 0; i < sizeof a->id; i++)
		snprintf(out + 3 + 2 * i, 3, "%02x", a->id[i]);
}

bool ldap_id_of(const char *s, struct ldap_id *out)
{
	char again[LDAP_ID_TEXT];
	int n;
	*out = (struct ldap_id){0};
	if (strncmp(s, "uid:", 4) == 0 && go_atoi(s + 4, &n) == 0 && n >= 0) {
		out->uid = (unsigned)n;
	} else if (strncmp(s, "id:", 3) == 0 && strlen(s) == LDAP_ID_TEXT - 1) {
		out->pushed = true;
		for (size_t i = 0; i < sizeof out->id; i++) {
			unsigned v = 0;
			(void)!sscanf(s + 3 + 2 * i, "%2x", &v); /* (what is no hex is seen below) */
			out->id[i] = (unsigned char)v;
		}
	} else {
		return false;
	}
	ldap_id_text(out, again);
	return strcmp(again, s) == 0;
}

bool ldap_id_root(const struct ldap_id *a)
{
	return !a->pushed && a->uid == 0;
}

int ldap_who_before(const struct ldap_who *a, const struct ldap_who *b)
{
	const int x = 2 * a->id.pushed + !a->admin, y = 2 * b->id.pushed + !b->admin;
	return x != y ? x - y : strcmp(a->name, b->name);
}

static const char *const server_words[SW_END + 1] = {
	[SW_OK] = "ok", [SW_SILENT] = "silent", [SW_ERROR] = "error", [SW_REFUSED] = "refused",
	[SW_WRONG] = "refused-wrong", [SW_LOCKED] = "refused-locked", [SW_MISSING] = "missing",
};

const char *ldap_word_name(enum ldap_word w)
{
	return words[w].name;
}

enum ldap_word ldap_word_of(const char *s, enum ldap_word end)
{
	for (int w = LW_OK; w < (int)end; w++)
		if (strcmp(words[w].name, s) == 0)
			return (enum ldap_word)w;
	return LW_NONE;
}

const char *ldap_word_why(enum ldap_word w)
{
	return words[w].why;
}

bool ldap_shuts_out(enum ldap_word w)
{
	return w == LW_DISABLED || w == LW_EXPIRED || w == LW_LOCKED;
}

bool ldap_goes(enum ldap_word w)
{
	return w == LW_NOTFOUND || w == LW_GROUP;
}

const char *ldap_server_word_name(enum ldap_server_word w)
{
	return server_words[w];
}

bool ldap_key_ok(const char *s)
{
	char *again = NULL;
	bool ok = strlen(s) == LDAPW_KEY_LEN && strchr(s + 12, ' ') == NULL && users_clean_key(s, &again, NULL, 0) == 0 &&
		  strcmp(again, s) == 0;
	free(again);
	return ok;
}

/* ---- the questions ---- */

void ldapwire_put(struct buf *q, const char *s, size_t n)
{
	const uint8_t h[2] = {(uint8_t)(n >> 8), (uint8_t)n};
	buf_add(q, h, 2);
	buf_add(q, s, n);
}

static void puts_(struct buf *q, const char *s)
{
	ldapwire_put(q, s, strlen(s));
}

static void putn(struct buf *q, long n)
{
	char t[24];
	snprintf(t, sizeof t, "%ld", n);
	puts_(q, t);
}

static int count(unsigned servers)
{
	return __builtin_popcount(servers);
}

void ldapwire_setting(struct buf *q, const struct aaacfg *c, unsigned servers, long whole_ms, bool without_account, bool without_password)
{
	const struct aaaldap *l = &c->ldap;
	char pw[sizeof c->secret];
	size_t n = without_account || without_password ? 0 : aaacfg_bytes(c->secret, pw);
	puts_(q, l->kind);
	puts_(q, l->starttls ? "starttls" : "ldaps");
	puts_(q, c->server_name);
	puts_(q, without_account ? "" : l->account);
	ldapwire_put(q, pw, n);
	explicit_bzero(pw, sizeof pw);
	puts_(q, l->base);
	puts_(q, l->filter);
	puts_(q, l->group);
	puts_(q, l->keys ? l->key_field : "");
	putn(q, aaacfg_timeout(c));
	putn(q, whole_ms);
	putn(q, count(servers));
	for (int i = 0; i < c->nservers; i++)
		if (servers >> i & 1)
			puts_(q, c->server[i]);
}

static int fail(char *err, size_t errlen, const char *text)
{
	if (errlen > 0)
		snprintf(err, errlen, "%s", text);
	return -1;
}

static int end(struct buf *q, const char *ca, size_t calen, char *err, size_t errlen)
{
	const uint8_t h[4] = {(uint8_t)(calen >> 24), (uint8_t)(calen >> 16), (uint8_t)(calen >> 8), (uint8_t)calen};
	buf_add(q, h, 4);
	buf_add(q, ca, calen);
	return q->oom ? fail(err, errlen, safefile_errstr(ENOMEM)) : 0;
}

#define BAD_QUESTION "the question to the directory cannot be put: a field is too long, empty or damaged"

static bool fits(const char *s, size_t most)
{
	return s[0] != '\0' && strlen(s) <= most;
}

/* Whoever asks, the search password goes out with the CA it was entered for alone. */
static int begin(struct buf *q, const struct aaacfg *c, const char *ca, size_t calen, size_t more, char *err, size_t errlen)
{
	if (c->mode != AAA_LDAP || (c->secret[0] != '\0' && !aaacfg_same_ca(c, ca, calen)))
		return fail(err, errlen, "the search account's password was entered for another CA of the servers");
	q->secret = true;
	buf_room(q, 4096 + calen + more); /* one allocation: no copy of a password is left behind */
	return 0;
}

int ldapwire_login(struct buf *q, const struct aaacfg *c, unsigned servers, const char *user, const char *pw,
		   bool known, bool test, const char *ca, size_t calen, char *err, size_t errlen)
{
	if (!fits(user, LDAPW_USER_MAX) || (!fits(pw, LDAPW_PASS_MAX) && !(test && pw[0] == '\0')))
		return fail(err, errlen, BAD_QUESTION);
	if (begin(q, c, ca, calen, 0, err, errlen) != 0)
		return -1;
	ldapwire_setting(q, c, servers, AAA_LOGIN_MS, false, false);
	puts_(q, user);
	puts_(q, pw);
	puts_(q, known ? "1" : "");
	puts_(q, test ? "1" : "");
	return end(q, ca, calen, err, errlen);
}

int ldapwire_round(struct buf *q, const struct aaacfg *c, unsigned servers, const struct ldap_who *const *who, const bool *seen,
		   int n, bool tls_alone, const char *ca, size_t calen, char *err, size_t errlen)
{
	if (tls_alone)
		n = 0;
	if (n > LDAPW_PEOPLE_MAX)
		return fail(err, errlen, BAD_QUESTION);
	if (begin(q, c, ca, calen, (size_t)n * 40, err, errlen) != 0)
		return -1;
	ldapwire_setting(q, c, servers, LDAPW_ROUND_MS, tls_alone, false);
	putn(q, n);
	for (int i = 0; i < n; i++) {
		puts_(q, seen[i] ? "1" : "");
		puts_(q, who[i]->name);
	}
	return end(q, ca, calen, err, errlen);
}

/* ---- the answer ---- */

void ldap_answer_free(struct ldap_answer *a)
{
	for (int i = 0; a->person != NULL && i < a->npeople; i++)
		free(a->person[i].keys);
	free(a->person);
	buf_free(&a->dn);
	buf_free(&a->refused);
	buf_free(&a->steps);
	memset(a, 0, sizeof *a);
}

/* The next field as aaacfg_clean leaves it, at out's end. */
static void clean_to(struct wire_in *w, size_t most, struct buf *out)
{
	size_t n;
	const uint8_t *p = wire_get(w, most, &n);
	struct buf raw = {0};
	buf_add(&raw, p, n);
	for (size_t i = 0; i < raw.len; i++) /* a NUL must not hide what follows it */
		if (raw.p[i] == '\0')
			raw.p[i] = ' ';
	aaacfg_clean(out, buf_str(&raw));
	w->bad |= raw.oom || out->oom;
	buf_free(&raw);
}

static void clean_text(struct wire_in *w, size_t most, char *out, size_t outlen)
{
	struct buf b = {0};
	clean_to(w, most, &b);
	snprintf(out, outlen, "%s", buf_str(&b));
	buf_free(&b);
}

static enum ldap_word word(struct wire_in *w, enum ldap_word last)
{
	char s[17];
	wire_gets(w, s, 16);
	enum ldap_word x = w->bad ? LW_NONE : ldap_word_of(s, last);
	w->bad |= x == LW_NONE;
	return x;
}

/* A person's keys and refused values; each key is looked at once more. */
static void keys(struct wire_in *w, struct ldap_person *p, struct buf *why)
{
	int n = (int)wire_getn(w, LDAPW_KEYS_MAX);
	if (n > 0 && (p->keys = malloc((size_t)n * sizeof *p->keys)) == NULL)
		w->bad = true;
	for (int i = 0; i < n && !w->bad; i++) {
		wire_gets(w, p->keys[i], LDAPW_KEY_LEN);
		if (w->bad || !ldap_key_ok(p->keys[i]))
			w->bad = true;
		else
			p->nkeys++;
	}
	p->nrefused = (int)wire_getn(w, LDAPW_REFUSED_MAX);
	for (int i = 0; i < p->nrefused && !w->bad; i++) {
		struct buf none = {0};
		clean_to(w, 400, why != NULL ? why : &none);
		if (why != NULL)
			buf_adds(why, "\n");
		buf_free(&none);
	}
}

static void of_round(struct wire_in *w, struct ldap_answer *a, int n)
{
	int k = (int)wire_getn(w, (unsigned long)n);
	uint8_t had[LDAPW_PEOPLE_MAX / 8 + 1] = {0};
	if (k > 0 && (a->person = calloc((size_t)k, sizeof *a->person)) == NULL)
		w->bad = true;
	for (int i = 0; i < k && !w->bad; i++) {
		int who = (int)wire_getn(w, (unsigned long)n - 1);
		if (w->bad || (had[who / 8] >> who % 8 & 1)) {
			w->bad = true;
			return;
		}
		had[who / 8] |= (uint8_t)(1 << who % 8);
		struct ldap_person *p = &a->person[a->npeople++];
		p->who = who;
		p->word = word(w, LW_ROUND_END);
		keys(w, p, NULL);
	}
	w->bad |= a->kind == 'D' && a->npeople != n;
}

static void of_login(struct wire_in *w, struct ldap_answer *a)
{
	if ((a->person = calloc(1, sizeof *a->person)) == NULL) {
		w->bad = true;
		return;
	}
	a->npeople = 1;
	a->person->word = word(w, LW_LOGIN_END);
	clean_to(w, 1024, &a->dn);
	keys(w, a->person, &a->refused);
	int n = (int)wire_getn(w, LDAPW_STEPS_MAX);
	for (int i = 0; i < n && !w->bad; i++) {
		char mark[2];
		wire_gets(w, mark, 1);
		buf_addf(&a->steps, "%s ", mark[0] == '+' || mark[0] == '-' ? mark : ".");
		clean_to(w, 400, &a->steps);
		buf_adds(&a->steps, "\n");
	}
	w->bad |= (a->kind == 'Y') != (a->person->word == LW_OK) || a->steps.oom || a->refused.oom;
}

static void of_server(struct wire_in *w, struct ldap_answer *a, const struct aaacfg *c, unsigned servers)
{
	char name[AAA_SERVER_MAX + 1], s[17];
	struct ldap_heard *h = &a->heard[a->nservers];
	wire_gets(w, name, AAA_SERVER_MAX);
	wire_gets(w, s, 16);
	clean_text(w, 400, h->text, sizeof h->text);
	h->server = h->word = 0;
	while (h->server < c->nservers && (!(servers >> h->server & 1) || strcmp(c->server[h->server], name) != 0))
		h->server++;
	while (h->word < SW_END && strcmp(server_words[h->word], s) != 0)
		h->word++;
	w->bad |= h->server == c->nservers || h->word == SW_END;
	a->nservers++;
}

int ldapwire_answer(struct ldap_answer *a, const uint8_t *p, size_t len, int n, const struct aaacfg *c, unsigned servers)
{
	memset(a, 0, sizeof *a);
	if (len < 1 || p[0] == '\0' || strchr(n >= 0 ? "DPUEB" : "YNUEB", p[0]) == NULL)
		return -1;
	struct wire_in w = {.p = p, .len = len, .at = 1};
	a->kind = (char)p[0];
	wire_gets(&w, a->server, AAA_SERVER_MAX);
	clean_text(&w, 1024, a->text, sizeof a->text);
	a->shake = (long)wire_getn(&w, AAA_SHAKE_MAX);
	int k = (int)wire_getn(&w, AAA_MAX_SERVERS);
	for (int i = 0; i < k && !w.bad; i++)
		of_server(&w, a, c, servers);
	if (n >= 0)
		of_round(&w, a, n);
	else if (a->kind == 'Y' || a->kind == 'N')
		of_login(&w, a);
	if (wire_end(&w))
		return 0;
	ldap_answer_free(a);
	return -1;
}

void ldap_key_text(struct buf *b, const char *key)
{
	unsigned char blob[64];
	char fp[SSHKEY_FP_LEN];
	const long n = sshkey_b64_decode(key + 12, strlen(key + 12), blob, sizeof blob);
	sshkey_fingerprint(blob, n > 0 ? (size_t)n : 0, fp);
	buf_addf(b, "ssh-ed25519 %s", fp);
}
