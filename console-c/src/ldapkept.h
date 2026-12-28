/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapkept: what a unit remembers of an LDAP directory, so that it can do without it for a while: each
 * person's SSH keys with the time a server last confirmed them, whether the directory ever had him, and
 * whether it last shut him out. The twin is console/internal/aaa/keptkeys.go, with its file
 * (STATE/ldap-kept.json: the service's own, in no backup).
 *
 * Differences from Go: at most LDAPW_PEOPLE_MAX people and LDAPKEPT_BYTES; no key is kept for root
 * (uid 0), whom sshd would never let in with it.
 *
 * Not locked: ldapd.c holds its lock around every call but ldapkept_write's.
 */
#ifndef CONSOLE_C_LDAPKEPT_H
#define CONSOLE_C_LDAPKEPT_H

#include "ldapwire.h"

#define LDAPKEPT_FILE "ldap-kept.json"
#define LDAPKEPT_BYTES (128 * 1024)
#define LDAPKEPT_CLOCK_SET 1767225600 /* 2026-01-01: a clock before it was never set */

struct kept_person {
	struct kept_person *next; /* in ldap_who_before's order */
	struct ldap_who who;
	int nkeys;
	ldap_key *keys;
	int64_t confirmed; /* the clock at the last confirmation; 0: it was not set */
	int64_t from;      /* and on the running clock, ms */
	int64_t doubt_from;
	enum ldap_word out, doubt; /* LW_NONE: neither */
	bool seen, fresh /* confirmed since the start */, over /* no room for his keys */;

};

/* The search account was refused, so that a service that is started again and again does not send its
 * password each time. */
struct kept_refusal {
	char mark[80]; /* of the setting, without the password */
	enum ldap_server_word word;
	char text[4 * LDAPW_TEXT];
	int tries;
	int64_t next; /* the running clock, ms */
};

struct ldapkept {
	char *path;
	int64_t (*now)(void); /* the clock, s */
	int64_t (*run)(void); /* how long the unit has run, ms */
	int max_people;       /* the tests' */
	long max_bytes;
	char setting[65];
	struct kept_person *people;
	bool has_refusal;
	struct kept_refusal refusal;
	char written[65]; /* of what the file has, but for the times; "": of nothing */
	int64_t at;       /* when it was written */
	bool gone;        /* everything was forgotten: the file is to go */
};

/* Reads what is kept. -1 (the text in err): the file is damaged, and the memory empty; it can be used. */
int ldapkept_open(struct ldapkept *k, const char *path, int64_t (*now)(void), int64_t (*run)(void), char *err, size_t errlen);
void ldapkept_free(struct ldapkept *k);

/* How old keys are, in seconds, and whether they still hold: the larger of what the clock says and of how
 * long the unit has run since; without a clock that can be believed, the running time alone. */
int64_t ldapkept_age(int64_t confirmed, int64_t ran, int64_t now, int hours, bool *good);

/* Of how many people the keys go with this setting (NULL: LDAP off), and the same done. */
int ldapkept_would_drop(const struct ldapkept *k, const struct aaacfg *c);
int ldapkept_setting(struct ldapkept *k, const struct aaacfg *c); /* -1: no memory, nothing done */
void ldapkept_off(struct ldapkept *k);

void ldapkept_refuse(struct ldapkept *k, const struct kept_refusal *r); /* NULL: it is not */
/* What is kept of a refusal of the setting with this mark, or NULL. */
const struct kept_refusal *ldapkept_refused(const struct ldapkept *k, const char *mark);

/* Who there is now: what is kept for others goes. open: mothership's list has been read (or there is to be
 * none); until then what is kept for its users stays. */
void ldapkept_people(struct ldapkept *k, const struct ldap_who *all, int n, bool open);
/* What is kept of q, or NULL. A uid of the unit can come to another person (the users of a backup): what was
 * the other's goes. Mothership's ids cannot, there only the name changes; but the directory was asked about
 * the old name, which can be somebody else's now: its keys go, while being shut out stays until the directory
 * says otherwise of the new one. */
struct kept_person *ldapkept_of(struct ldapkept *k, const struct ldap_who *q);
/* What is kept under an id, whatever the name, or NULL. */
const struct kept_person *ldapkept_by(const struct ldapkept *k, const struct ldap_id *id);

/* What a login's answer said of q; true: a round for all should follow, as only that can tell whether what
 * is suddenly gone is his doing. */
bool ldapkept_login(struct ldapkept *k, const struct ldap_who *q, const struct ldap_person *a);

/* A round's answers about n people, a[i] NULL for one without. It says of people newly in doubt how many
 * there are, and of whom the doubt is over because its time is: the names, "a, b" (ten at most). */
int ldapkept_round(struct ldapkept *k, const struct ldap_who *people, const struct ldap_person *const *a, int n, int hours, struct buf *believed);

/* What is in doubt is believed, of these alone (n < 0: of all): the names, how many. */
int ldapkept_gone(struct ldapkept *k, const char *const *only, int n, struct buf *names);
int ldapkept_doubted(const struct ldapkept *k, struct buf *names); /* the names, ten at most */
void ldapkept_forget(struct ldapkept *k, const struct ldap_id *id);

/* His keys are in force. down: no server answers; with 0 hours the keys are then over at once, and else 45
 * minutes after a server confirmed them. */
bool ldapkept_in_force(const struct ldapkept *k, const struct kept_person *p, int hours, bool down);
/* Of how many people keys are in force, and when a server last confirmed some (0: not known). */
int ldapkept_newest(const struct ldapkept *k, int hours, bool down, int64_t *at);
/* Of how many people the keys end within the last sixth of their time, and when the first do. */
int ldapkept_ending(const struct ldapkept *k, int hours, int64_t *first);

/* The file's text if it is to be written (malloc'd; what they are is in *still); NULL: as it is. */
char *ldapkept_due(struct ldapkept *k, size_t *len, char still[65]);
/* It was written. */
void ldapkept_wrote(struct ldapkept *k, const char *still);

/* The names in order, "a, b and 3 more" after most of them; v is sorted. */
void ldap_names(struct buf *b, const char **v, int n, int most);

#endif
