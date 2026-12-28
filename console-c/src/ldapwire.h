/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapwire: the service's end of what it and its helper (con-aaa-tls ldap-login, ldap-round) say to
 * each other about an LDAP directory. aaa/ldap.h has the form; the twin is
 * console/internal/aaa/ldapwire.go. The helper talks, the service decides what follows.
 */
#ifndef CONSOLE_C_LDAPWIRE_H
#define CONSOLE_C_LDAPWIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "aaacfg.h"
#include "gojson.h"
#include "pushed.h"

#define LDAPW_PEOPLE_MAX 200  /* who gets keys from a directory on this unit (the SLC: 1000) */
#define LDAPW_KEYS_MAX 16     /* of one person */
#define LDAPW_KEY_LEN 80      /* "ssh-ed25519 " and the base64 */
#define LDAPW_REFUSED_MAX 32
#define LDAPW_STEPS_MAX 16
#define LDAPW_USER_MAX 64     /* bytes of a name asked about */
#define LDAPW_PASS_MAX 256
#define LDAPW_TEXT 201        /* a text of the directory's, as aaacfg_clean leaves it, cut to this */
#define LDAPW_ROUND_MS 300000L

typedef char ldap_key[LDAPW_KEY_LEN + 1];

/* Who somebody is, where a name could come to belong to somebody else: the unit's own user by the uid, one
 * that mothership gave by his permanent id, since there the uid can too ("uid:N", "id:HEX" in the files). */
struct ldap_id {
	bool pushed;
	unsigned uid; /* 0 if pushed */
	unsigned char id[PUSHED_ID_LEN / 2];
};
#define LDAP_ID_TEXT (3 + PUSHED_ID_LEN + 1)
bool ldap_id_same(const struct ldap_id *a, const struct ldap_id *b);
void ldap_id_text(const struct ldap_id *a, char out[LDAP_ID_TEXT]);
bool ldap_id_of(const char *text, struct ldap_id *out); /* false: it is none */
/* root (uid 0) has no keys from a directory: sshd would never let him in with one. */
bool ldap_id_root(const struct ldap_id *a);

/* A user of the unit, as LDAP needs him. */
struct ldap_who {
	char name[33];
	bool admin;
	struct ldap_id id;
};
/* The order in which people have room: a list from mothership can be long, and takes none from the unit's
 * own; administrators first among each, then by name. */
int ldap_who_before(const struct ldap_who *a, const struct ldap_who *b);

/* What a directory says of a person (Go's words). */
enum ldap_word {
	LW_NONE,
	LW_OK, LW_NOTFOUND, LW_SEVERAL, LW_FIELD, LW_ENTRY, LW_GROUP,
	LW_DISABLED, LW_EXPIRED, LW_LOCKED, LW_LOCKED_NOW, LW_UNSEEN, LW_UNREADABLE,
	LW_ROUND_END, /* a round's are those before it */
	LW_PASSWORD = LW_ROUND_END, LW_UNTESTED, LW_LATE, LW_UNKNOWN,
	LW_LOGIN_END, /* a login's */
	LW_NOKEYS = LW_LOGIN_END, /* ldapkept's alone: in doubt, as the keys are suddenly gone */
	LW_RENAMED, /* the unit's own word, no directory's: the last answer was about another name */
	LW_END,
};
const char *ldap_word_name(enum ldap_word w);
enum ldap_word ldap_word_of(const char *s, enum ldap_word end); /* LW_NONE: none before end */
/* Why somebody has no keys any more, or was refused, for people; NULL: nothing to say. */
const char *ldap_word_why(enum ldap_word w);
/* Disabled, expired, locked for good: holds at once. */
bool ldap_shuts_out(enum ldap_word w);
/* Not found, not in the group: may be the setting's fault, not the person's. */
bool ldap_goes(enum ldap_word w);

enum ldap_server_word { SW_OK, SW_SILENT, SW_ERROR, SW_REFUSED, SW_WRONG, SW_LOCKED, SW_END, SW_MISSING = SW_END };
const char *ldap_server_word_name(enum ldap_server_word w); /* SW_MISSING: "missing" */

struct ldap_person {
	int who; /* a round's: the place in the question */
	enum ldap_word word;
	bool told; /* ldapkept_login had it already */
	int nkeys, nrefused;
	ldap_key *keys;
};

struct ldap_answer {
	char kind; /* Y N U E B of a login, D P U E B of a round */
	char server[AAA_SERVER_MAX + 1], text[4 * LDAPW_TEXT];
	long shake;
	int nservers;
	struct ldap_heard {
		int server; /* its place in the question */
		enum ldap_server_word word;
		char text[4 * LDAPW_TEXT];
	} heard[AAA_MAX_SERVERS];
	int npeople;
	struct ldap_person *person; /* of a login: one, if kind is Y or N */
	/* a test's: the entry's name, why keys were refused, the steps; "MARK TEXT\n" each, the mark
	 * "+", "-" or "." for one not done */
	struct buf dn, refused, steps;
};
void ldap_answer_free(struct ldap_answer *a);

/* Whether s is a key as the helper writes one, and as sshd is to get it. */
bool ldap_key_ok(const char *s);
/* Such a key as people compare it: its type and its fingerprint. */
void ldap_key_text(struct buf *b, const char *key);

/* The questions, into q (its memory is wiped when freed: it has passwords in it). 0, or -1: it cannot
 * be put (err says why), which is a refusal and never "no server answered". servers: which of c's are
 * asked, a bit each. */
int ldapwire_login(struct buf *q, const struct aaacfg *c, unsigned servers, const char *user, const char *pw,
		   bool known, bool test, const char *ca, size_t calen, char *err, size_t errlen);
/* n names; seen[i]: this one is asked for alone before it is believed that he is gone. With nobody
 * it is a look whether the directory works; tls_alone: without the search account. */
int ldapwire_round(struct buf *q, const struct aaacfg *c, unsigned servers, const struct ldap_who *const *who, const bool *seen,
		   int n, bool tls_alone, const char *ca, size_t calen, char *err, size_t errlen);

#define LDAPWIRE_BAD "the program's answer makes no sense"
/* The answer taken apart; n: how many a round asked about, -1: a login. 0, or -1: whatever does not fit is
 * no answer, and never "no server answered". */
int ldapwire_answer(struct ldap_answer *a, const uint8_t *p, size_t len, int n, const struct aaacfg *c, unsigned servers);

/* The setting's fields at the beginning of both questions, for a hash that names a setting; the password is
 * left out if without. */
void ldapwire_setting(struct buf *q, const struct aaacfg *c, unsigned servers, long whole_ms, bool without_account, bool without_password);
void ldapwire_put(struct buf *q, const char *s, size_t n);

#endif
