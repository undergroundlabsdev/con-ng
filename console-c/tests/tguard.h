/* SPDX-License-Identifier: GPL-2.0-only */
/* tguard.h: what the web tests need of the login's guard (guard.h): requests that have the
 * session's cookie are given its key too, as our own pages send it, and an answer that sends the
 * browser on is told apart whatever its kind. */
#ifndef CONSOLE_C_TESTS_TGUARD_H
#define CONSOLE_C_TESTS_TGUARD_H

#include "guard.h"
#include "webd.h"

/* The service whose guard makes the keys, set once it is up; NULL: nothing is added. */
static const struct webd_ctx *tg_ctx;
/* Send the cookie alone (what somebody who has stolen it can send). */
static __attribute__((unused)) bool tg_alone;

/* The request s (n bytes), with the key after its cookie line, into b. */
T_FN void tg_request(struct buf *b, const char *s, size_t n)
{
	static const char mark[] = "Cookie: " WEB_COOKIE "=";
	const char *c = memmem(s, n, mark, sizeof mark - 1);
	const char *e = c != NULL ? memmem(c, n - (size_t)(c - s), "\r\n", 2) : NULL;
	char tok[128];
	if (tg_alone || tg_ctx == NULL || tg_ctx->guard == NULL || e == NULL ||
	    memmem(s, n, GUARD_KEY_HEADER, sizeof GUARD_KEY_HEADER - 1) != NULL ||
	    (size_t)(e - c) - (sizeof mark - 1) >= sizeof tok) {
		buf_add(b, s, n);
		return;
	}
	size_t tl = (size_t)(e - c) - (sizeof mark - 1);
	memcpy(tok, c + sizeof mark - 1, tl);
	tok[tl] = '\0';
	char key[GUARD_KEY_LEN + 1];
	guard_key(tg_ctx->guard, tok, key);
	size_t at = (size_t)(e - s) + 2;
	buf_add(b, s, at);
	buf_addf(b, GUARD_KEY_HEADER ": %s\r\n", key);
	buf_add(b, s + at, n - at);
}

/* Where an answer sends the browser: a redirect's Location; from the page after a login (whose
 * key must be the header's) its next page; from the loader page the login page. NULL: nowhere. */
T_FN const char *tg_to(int status, const char *location, const char *key, const char *body)
{
	static char to[256];
	const char *k = strstr(body, " data-key=\"");
	if (status == 303 && key == NULL)
		return location;
	if (status == 200 && k != NULL && key != NULL && strncmp(k + 11, key, GUARD_KEY_LEN) == 0 &&
	    sscanf(k + 11 + GUARD_KEY_LEN, "\" data-next=\"%255[^\"]", to) == 1)
		return to;
	if (status == 200 && key == NULL && strstr(body, " data-guard=\"load\"></script>") != NULL)
		return "/login";
	return NULL;
}

#endif
