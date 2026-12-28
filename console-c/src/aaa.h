/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * aaa: the outside password check (TACACS+, RADIUS, LDAP) in con-consoled, as the Go service's
 * aaa.Checker: who decides a login, on the event loop, without ever waiting on it.
 *
 * The question itself is asked by a process of its own, one for each login: con-aaa for the
 * classic transports, con-aaa-tls for TLS and the certificates (aaa/, installed in
 * AAA_HELPERS). It is started with an empty environment and given the question on a socket
 * (never an argument: the password and the secret would show). What its answer (aaawire.h)
 * counts for:
 *   - a whole "no" is final, however the process ends after it, and whether it ends;
 *   - a whole "yes" counts only when the process has then ended with status 0; if not, the
 *     login is refused (AAA_BUSY);
 *   - "no server answered" (one whose certificate has expired, or does not check out in another
 *     way, is as one that did not), TLS files that cannot be used, or a process that ends
 *     without a whole answer: the unit's own password decides;
 *   - "no time", and a process killed before its answer (memory ran out, or its time did):
 *     that tells nothing of the servers, so the login is refused (AAA_BUSY). Load must not
 *     bring the unit's own passwords back.
 * Time: a server is waited for while it is silent, for the setting's seconds, connecting and
 * answering together, 15 s in all, of which each server still to come is kept its part
 * (aaa_share); the helper's own work, and the time it does not get the processor, are not the
 * server's silence
 * (aaa/conn.h). AAA_SLACK_MS is for that, and with AAA_GRACE_MS more the process is killed: a
 * server that is slow, dead or hostile holds one helper, never a port. The loop never waits
 * for a process: one that has been killed and does not end yet is looked at now and then.
 * RAM: nothing of OpenSSL is in con-consoled; a helper lives for one question, and at most
 * AAA_ROOM run for each of enum aaa_for.
 *
 * Who decides (Go's Login):
 *   - the mode "off", or no setting: the unit's own password ("the unit's own password");
 *   - a setting that is there but cannot be used (said in the log) does not switch the check
 *     off: the one last read or saved since the start holds. With none, one that cannot be read
 *     refuses every password (nobody knows what it says, and that often passes by itself); a
 *     damaged one leaves the unit's own passwords, so that it can be set again;
 *   - the same for the files of TLS: those that worked last are kept in memory (aaafile.h) and
 *     hold when the ones there now cannot be used, until these can again;
 *   - a server that answers: its yes or no, final ("RADIUS server HOST:PORT"). The user must
 *     be the unit's: the caller refuses a name that is not, whatever the server said (it is
 *     asked all the same, so that the time does not tell);
 *   - no server answering, or no helper to ask with: the unit's own password ("the unit's
 *     own password (no RADIUS server answered)"), said in the log once until one answers.
 * LDAP (con-aaa-tls ldap-login; built in with LDAP=1): what the servers did is ldapd's to know, which has
 * the question put and says what the answer means; its rules are Go's ldapLogin. One difference to the
 * others: with no server answering, whoever the directory last shut out is refused.
 * One administrator can be chosen whom no server is asked about ("own"; Go's own.go): the unit's own
 * password decides, always, but never the factory one.
 *
 * No room for one more question is neither: the caller waits or refuses.
 *
 * Whose questions: silent servers let one login hold its place for 20 s, so of the AAA_ROOM
 * places for SSH, and of those for the web, one source has at most one at a time (an IPv4
 * address, or an IPv6 /64), and once anybody has logged in since the start (aaa_known), all
 * the sources that have not share one. An administrator at a usual address then finds a
 * place, whatever strangers do. Never by the user's name: that would tell which ones exist.
 * The name "recovery" (the SLC's device account), when no user has it, is never sent out.
 */
#ifndef CONSOLE_C_AAA_H
#define CONSOLE_C_AAA_H

#include <stdbool.h>
#include <stddef.h>

#include "aaacfg.h"
#include "gojson.h"
#include "loop.h"
#include "users.h"

struct ldapd;

#define AAA_HELPERS "/usr/lib/con-ng"
#define AAA_SLACK_MS AAA_WORK_MS /* a helper's own work, and its waiting for the processor */
#define AAA_GRACE_MS 1000  /* then, for it to start and to say so, before it is killed */
#define AAA_JOB_MS 50000   /* a certificate job (webd's backstop is 60 s) */
#define AAA_ROOM 2         /* helpers at once for each of enum aaa_for */
#define AAA_JOB_OUT_MAX (512 * 1024)

#define AAA_HOW_OWN "the unit's own password"

/* Logins over SSH, web logins, and the settings' tests and certificate jobs: these have places
 * of their own, so that logins held up by silent servers do not keep an administrator from
 * the settings. */
enum aaa_for { AAA_SSH, AAA_WEB, AAA_SET, AAA_NFOR };

enum aaa_verdict {
	AAA_OWN, /* the unit's own password decides */
	AAA_YES,
	AAA_NO,
	AAA_BUSY, /* refused: the unit was too busy to find out */
};
#define AAA_HOW_BUSY "the unit was too busy to ask the server"
#define AAA_HOW_ALWAYS "the unit's own password (always, by the setting)"
#define AAA_HOW_UNREAD "refused: the outside password check's setting cannot be read"

struct aaa;
struct aaa_run; /* one helper at work */

/* The checker over the state directory dir, from which the files that helpers killed at the
 * wrong moment left (.aaa-XXXXXX, perhaps a key) are removed: before any helper runs. helpers NULL: AAA_HELPERS. say (NULL: none; its arg NULL): a
 * line for the service's log. The setting is read once here, before the loop runs: a sealed secret may
 * wait for con-key now, and never again on this thread. NULL (errno) when memory runs out. */
struct aaa *aaa_new(struct loop *l, const char *dir, const char *helpers,
		    void (*say)(void *arg, const char *line));
/* Every helper killed, the done of each called (AAA_NO, or a job's failure), then freed.
 * NULL: nothing. */
void aaa_free(struct aaa *a);

/* The helpers at work for who. NULL a: 0. */
int aaa_busy(const struct aaa *a, enum aaa_for who);
/* Whether a login for who (AAA_SSH, AAA_WEB) from there may have a place now, by the rule for
 * sources above. aaa_login asks it too. */
bool aaa_may(const struct aaa *a, enum aaa_for who, const char *from);
/* A login from there succeeded, however it was decided: the last AAA_KNOWN are remembered. */
void aaa_known(struct aaa *a, const char *from);
#define AAA_KNOWN 32

/* c has been saved, its TLS files found good: it holds from here on, whether or not the file
 * can be read back. */
void aaa_saved(struct aaa *a, const struct aaacfg *c);

/* The milliseconds of its own work the last whole TLS handshake took this unit (0: none since
 * the start): aaacfg_left_out's. */
long aaa_shake(const struct aaa *a);

/* how: as the activity record says it, good during the call; AAA_OWN's is a constant, good
 * for ever. */
typedef void (*aaa_login_fn)(void *arg, enum aaa_verdict v, const char *how);

/* Decide a login (u: the unit's user of that name, NULL: it has none; from: the client's address).
 * 0: the unit's own password decides, *how says so (a NULL too: always this); 1: a helper is
 * asked, done comes later, once, from the loop; 2: refused, *how says why (the setting cannot
 * be read); 3: refused too, but as AAA_BUSY is (a directory that could not be asked); -1: no room, for anybody or for from. *run (NULL allowed): the
 * helper's, for aaa_drop. */
int aaa_login(struct aaa *a, enum aaa_for who, const struct user *u, const char *name, const char *pw,
	      const char *from, aaa_login_fn done, void *arg, const char **how,
	      struct aaa_run **run);

/* Kill a helper; its done is not called. */
void aaa_drop(struct aaa *a, struct aaa_run *run);

/* Go's Test: the servers of c asked about one login. unusable: the TLS files cannot be
 * used, message says why (Go's error of Load or WithTLS). 0 (done comes later) or -1 (no
 * room). */
struct aaa_result {
	bool unusable, reached, ok;
	const char *server, *message; /* message as Go's clean leaves it */
	long shake;                   /* its TLS handshake (aaa_shake), 0: none */
};
typedef void (*aaa_test_fn)(void *arg, const struct aaa_result *r);
int aaa_test(struct aaa *a, const struct aaacfg *c, const char *name, const char *pw,
	     aaa_test_fn done, void *arg);

/* Who asks the directory with the mode LDAP; it is given the setting whenever that is read. */
void aaa_set_ldap(struct aaa *a, struct ldapd *d);
/* The setting in force, for who looks at it now and then: 1; 0: there is none (*c is "off"), or -1: not
 * known just now (*c has the choice "own", if that is known). err: why the file cannot be used now, though
 * the last setting read may still hold ("": it can). *c is to be wiped. */
int aaa_now(struct aaa *a, struct aaacfg *c, char *err, size_t errlen);
/* So long after the first of these looks a search password that con-key does not open is one that cannot be read. */
extern int64_t aaa_pending_ms;
#ifndef CON_NG_NO_LDAP
/* Why the choice of own, with this uid, does not hold (Go's OwnVoid), "": it does, or there is none. u: the
 * user of that name (store_find). */
const char *aaa_own_void(const char *own, int uid, const struct user *u);
struct ldap_who;
/* u as a directory's part of the service knows him. */
void aaa_ldap_who(struct ldap_who *w, const struct user *u);
/* A question to a directory put for the settings' page (emptied here). done: err NULL and the helper's
 * whole answer, or why there is none. 0; -1: no room; -2: another one is under way. */
typedef void (*aaa_raw_fn)(void *arg, const char *err, const char *p, size_t len);
int aaa_ldap_test(struct aaa *a, struct buf *question, aaa_raw_fn done, void *arg);
#endif

/* A certificate job: con-aaa-tls WHAT DIR with n fields on its input. done: 0 and the JSON
 * it gave, 1 and its reason in text (a refusal), or -1 (it did not work; text says so).
 * 0 or -1 (no room). */
struct aaa_field {
	const void *p;
	size_t n;
};
typedef void (*aaa_job_fn)(void *arg, int rc, const char *text, size_t len);
int aaa_job(struct aaa *a, const char *what, const struct aaa_field *f, int n, aaa_job_fn done,
	    void *arg);

/* The setting's path, and the state directory. */
const char *aaa_path(const struct aaa *a);
const char *aaa_dir(const struct aaa *a);
/* The helpers' folder (a NULL: NULL). */
const char *aaa_helpers(const struct aaa *a);
/* con-aaa-tls's path in helpers (NULL: AAA_HELPERS), for a restore's checks. */
void aaa_tls_helper(char *out, size_t outlen, const char *helpers);

#endif
