/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * session: the web logins, as the Go service's auth.Sessions and web.go's valid (contracts
 * W §2.1, §2.2): a random token in the cookie __Host-con-ng, kept in memory only (a
 * restart of the service ends every session).
 *
 *   - A token is 32 bytes from getrandom(2), written as 64 lower-case hex digits.
 *   - A session ends SESSION_IDLE_S after its last use, and SESSION_LIFE_S after its start
 *     however much it is used (Go: more than the time, to the nanosecond; here to the
 *     second).
 *   - Its stamp is the user's password hash at login (users_stamp: with who it is, for a user that
 *     mothership gave, who may have none): a lookup needs the user still in the
 *     store (which reads users.json again when another writer changed it) with that very
 *     hash, else the session ends. So a password changed anywhere (the password page, an
 *     administrator's reset, root's con-users passwd), a user removed, or removed and made
 *     again under the same name, ends every session made before.
 *   - At most SESSIONS_MAX at once (ruling R6; Go has no cap): a start at the cap ends the
 *     session used longest ago. Each start first drops the sessions past their idle time or
 *     their life.
 *
 * Tokens are compared in constant time, with every session's (a lookup's time does not
 * tell how much of a token was right); an ended session's token and stamp are wiped.
 *
 * now is in seconds on a clock that does not jump (the service passes its loop's monotonic
 * time, as Go's time.Now carries a monotonic reading: a wall clock set at boot does not end
 * the sessions). A struct sessions is the event loop's (one thread).
 */
#ifndef CONSOLE_C_SESSION_H
#define CONSOLE_C_SESSION_H

#include <stdbool.h>
#include <time.h>

#include "users.h"

#define SESSION_IDLE_S 43200 /* 12 h (con-consoled's auth.NewSessions(12 * time.Hour)) */
#define SESSION_LIFE_S 86400 /* 24 h (auth.maxLife) */
#define SESSIONS_MAX 64
#define SESSION_LONE_S 10
#define SESSION_TOKEN_LEN 64

struct sessions;

/* An empty table; NULL if memory runs out. */
struct sessions *sessions_new(void);

/* Start a session for user (at most 32 bytes) with that stamp (users_stamp):
 * its token into token. 0, or -1 (no randomness: errno; a user or stamp too long: EINVAL),
 * the table unchanged. */
int sessions_start(struct sessions *s, const char *user, const char *stamp, time_t now,
		   char token[SESSION_TOKEN_LEN + 1]);

/* The user of the session token, if it holds (W §2.2's valid): known, used within
 * SESSION_IDLE_S, started within SESSION_LIFE_S, its user in st with the stamp as hash.
 * Otherwise the session (if any) ends and NULL. A valid lookup counts as use. The name is
 * good until the next call on the table. */
const char *sessions_user(struct sessions *s, const char *token, struct store *st, time_t now);

/* The session's login was decided by an outside server (Go's User.Outside): the unit's own
 * password, and its expiry, had no part in it. Kept with the session. */
void sessions_set_outside(struct sessions *s, const char *token);
bool sessions_outside(const struct sessions *s, const char *token);

/* What a session is, for what may outlive its idle time (Go's Peek and Ends): its user, its stamp and
 * when it ends at the latest (now's clock). It does not count as use. The texts are good until the next
 * call on the table. false: there is none. */
struct session_about {
	const char *user, *stamp;
	time_t end;
};
bool sessions_about(const struct sessions *s, const char *token, struct session_about *out);

/* End one session (nothing if there is no such token). */
void sessions_end(struct sessions *s, const char *token);

/* End every session of user. */
void sessions_end_user(struct sessions *s, const char *user);

/* The sessions held (tests). */
int sessions_count(const struct sessions *s);

void sessions_free(struct sessions *s);

/* The user whose session token is, the first time its cookie came without its key (Go's Lone):
 * to be told of once. NULL for no session, one told of already, or one that began less than
 * SESSION_LONE_S ago (the browser's other tabs have the cookie a moment before the key). */
const char *sessions_lone(struct sessions *s, const char *token, time_t now);

#endif
