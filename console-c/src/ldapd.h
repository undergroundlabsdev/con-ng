/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapd: an LDAP directory asked: at logins, and in the background, all 15 minutes, for everybody's keys
 * and state. The twin is console/internal/aaa/ldapround.go with ldapdown.go and ldapshow.go, whose rules
 * these are; what is said here is only what differs.
 *
 * One lock holds all of it. The background is a thread of its own, since its questions take minutes; the
 * lock is open while its helper runs and while it writes to the flash, so the event loop never waits long.
 * The thread never looks at the service's store or setting: the loop hands it both (ldapd_people,
 * ldapd_setting), and gets back what is to be said (ldapd_events). A login's question is put by the loop
 * (aaa.c) between ldapd_login_begin and _end.
 *
 * Other differences: at most LDAPW_PEOPLE_MAX people; a login whose setting was changed while it was asked
 * is refused, to be tried again; the thread is only started when there is something for it to do.
 */
#ifndef CONSOLE_C_LDAPD_H
#define CONSOLE_C_LDAPD_H

#include "ldapfile.h"
#include "ldapkept.h"

struct ldapd;

/* What the world is to it; NULL members: the real one (tests set them). */
struct ldapd_env {
	const char *state; /* the service's state directory */
	const char *run;   /* its folder in memory, for sshd's file */
	const char *helpers;
	/* A round's question put: 0 and the answer, or -1 and why there is none. In the background's thread, the
	 * lock open. */
	int (*ask)(void *arg, const struct buf *question, struct buf *out, char *err, size_t errlen);
	int64_t (*now)(void);    /* the clock, s */
	int64_t (*running)(void); /* how long the unit has run, ms */
	double (*chance)(void);  /* 0 to 1 */
	bool (*room)(void);      /* memory for the background's helper */
	void (*news)(void *arg); /* there is something for ldapd_events; from any thread */
	void *arg;
};
#define LDAPD_ROOM_KB 6144 /* the helper's 2 MB, above what a session needs (SYSPROC_SESSION_KB) */

/* NULL: no memory. The background begins with the first setting that needs it. */
struct ldapd *ldapd_new(const struct ldapd_env *env);
void ldapd_free(struct ldapd *d); /* waits for the thread, whose helper is killed */

/* The setting in force with the CA there is; c NULL: it is damaged. As often as one likes: only another
 * one changes anything. -1: no memory for it; the one before goes on in the background, but no login is to be
 * asked about by it. */
int ldapd_setting(struct ldapd *d, const struct aaacfg *c, const char *ca, size_t calen);
/* The unit's users, and those that mothership gave (copied). open: its list has been read, or there is to be
 * none. */
void ldapd_people(struct ldapd *d, const struct ldap_who *who, int n, bool open);
void ldapd_wake(struct ldapd *d);

/* What was to be said since the last time: a line for the activity record, or (alert) an alert's text. */
void ldapd_events(struct ldapd *d, void (*say)(void *arg, bool alert, const char *text), void *arg);

enum ldapd_kind {
	LDAPD_BUSY,   /* the unit could not ask: refused, never "no server answered" */
	LDAPD_NO,
	LDAPD_YES,
	LDAPD_SILENT, /* no server to ask: the unit's own password decides, unless out says why not */
};
struct ldapd_verdict {
	enum ldapd_kind kind;
	enum ldap_word out, word;
	long shake;
	char server[AAA_SERVER_MAX + 1], text[1100];
};
struct ldapd_login {
	uint64_t turn;
	unsigned servers;
	bool known;
	struct ldap_who who;
	char user[LDAPW_USER_MAX + 1];
};
/* true: put question to the helper ("ldap-login"), then ldapd_login_end; false: *v is the answer. q: the
 * unit's user of that name (NULL: it has none). The setting in force was given just before. */
bool ldapd_login_begin(struct ldapd *d, struct ldapd_login *l, const char *user, const struct ldap_who *q, const char *pw,
		       struct buf *question, struct ldapd_verdict *v);
/* err: why there is no answer (NULL: there is one). */
void ldapd_login_end(struct ldapd *d, const struct ldapd_login *l, const void *answer, size_t len, const char *err,
		     struct ldapd_verdict *v);

/* For the page: how it stands, as JSON. */
void ldapd_state(struct ldapd *d, struct buf *json);
/* Asked for at once: name's keys, or everybody's (""). -1: why not. */
int ldapd_fetch(struct ldapd *d, const char *name, char *err, size_t errlen);
/* Those in doubt are really gone, of these alone (n < 0: all); their names, how many. */
int ldapd_gone(struct ldapd *d, const char *const *only, int n, struct buf *names);
int ldapd_forget(struct ldapd *d, const char *name, char *err, size_t errlen);
/* A test with the setting in force went well: nothing waits any more. */
void ldapd_retry(struct ldapd *d);
/* Of how many people the kept keys go with this setting. */
int ldapd_would_drop(struct ldapd *d, const struct aaacfg *c);

/* What decides whether people get in with this setting: a test of it holds for one with the same mark. */
void ldapd_login_mark(const struct aaacfg *c, const char *ca, size_t calen, char out[80]);

/* One go of the background, in tests: how long until the next, ms. */
int64_t ldapd_step(struct ldapd *d);

#endif
