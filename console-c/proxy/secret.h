/* SPDX-License-Identifier: GPL-2.0-only */
/* secret: the login of a session in its child: held once, used once, wiped. */
#ifndef CON_NG_PROXY_SECRET_H
#define CON_NG_PROXY_SECRET_H

#include <stdbool.h>
#include <stddef.h>

/* Overwrite n bytes; the compiler does not leave it out. */
void wipe(void *p, size_t n);

#define LOGIN_MAX 4096 /* bytes of its JSON; so no part of it is longer */

struct login {
	bool given; /* a login came: {} is one without anything in it */
	char user[LOGIN_MAX], domain[LOGIN_MAX], password[LOGIN_MAX];
	size_t userlen, domainlen, passwordlen;
};

/* Read a login's JSON, with the members user, domain and password, each once at most and a text,
 * and no others. 0, or -1 (nothing of it is told). The text is not changed: its owner wipes it. */
int login_read(struct login *l, const char *json, size_t len);

void login_wipe(struct login *l);

#endif
