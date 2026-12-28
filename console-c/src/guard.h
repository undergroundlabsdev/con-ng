/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * guard: makes a web login worth nothing to somebody who has only its cookie; the Go
 * service's console/internal/guard, whose head tells why and how. A browser sends the cookie
 * to every port of this host name; the key, which goes with it, only our own pages have
 * (localStorage, term/guard.js). A request is somebody's only with the cookie and a proof of
 * the key: the header X-Con-Ng-Key, the WebSocket subprotocols "con-ng, key.KEY", or a ticket
 * at the end of its address, good once within GUARD_TICKET_MS for one session, method and
 * address.
 *
 * The key is HMAC-SHA-384 of the session's token with a secret of this process: nothing is
 * kept for a session, and nothing is left over when one ends. tests/fixtures/guard has keys and
 * pages as the Go service makes them.
 */
#ifndef CONSOLE_C_GUARD_H
#define CONSOLE_C_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"
#include "http.h"

#define GUARD_KEY_LEN 96    /* a key's hex digits */
#define GUARD_TICKET_LEN 64 /* a ticket's */
#define GUARD_SECRET 48
#define GUARD_KEY_HEADER "X-Con-Ng-Key"
#define GUARD_SUBPROTOCOL "con-ng"
#define GUARD_TICKET_PATH "/api/ticket"
#define GUARD_TICKET_MS 30000
#define GUARD_TARGET_MAX 2048 /* the longest address a ticket is given for */
#define GUARD_ASK_MAX 8192    /* a request for a ticket */
#define GUARD_PER_SESSION 8   /* tickets that wait */
#define GUARD_TICKETS 64      /* in all */

struct guard;

/* With a secret of its own; NULL: no memory, or no random bytes. */
struct guard *guard_new(void);
/* With the secret given (tests). */
struct guard *guard_with(const unsigned char secret[GUARD_SECRET]);
void guard_free(struct guard *g);

/* The key of the session whose token is given. */
void guard_key(const struct guard *g, const char *token, char key[GUARD_KEY_LEN + 1]);

/* A ticket for one request of the session. The session's oldest makes room for its ninth;
 * for one more than GUARD_TICKETS the oldest goes of the user who has most. 0, or -1: no such method or address, or
 * no random bytes. */
int guard_ticket(struct guard *g, const char *token, const char *user, const char *method,
		 const char *target, int64_t now_ms, char ticket[GUARD_TICKET_LEN + 1]);
/* The same from a request's body, {"method":"GET","target":"/port/3"}. */
int guard_ask(struct guard *g, const char *token, const char *user, const char *body, size_t len,
	      int64_t now_ms, char ticket[GUARD_TICKET_LEN + 1]);

/* Whether the request has the proof for the cookie's token (NULL: false). A ticket in its
 * address is used up and taken off r's target and query, in place. */
bool guard_look(struct guard *g, struct http_req *r, const char *token, int64_t now_ms);

/* The page for an address asked for without a proof, the same for everybody: its script comes
 * back with a ticket, or goes to the login page. assets: the static files' version (hex). */
void guard_loader(struct buf *b, const char *assets);
/* The page after a login: its script keeps the key and goes on to next (a path of ours). */
void guard_hand(struct buf *b, const char *assets, const char *key, const char *next);

#endif
