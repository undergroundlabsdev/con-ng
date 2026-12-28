/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * credssp: Windows' login before the desktop ("network level authentication"), inside TLS. By
 * Microsoft's paper MS-CSSP. Both sides show with NTLM that they know the password and that they
 * speak in the same TLS (the key of its certificate); only then the password goes out, sealed.
 *
 * The versions 5 and 6 show the key by a hash with a number of ours in it, 2 to 4 (a Windows
 * without the update of March 2018) by the key itself. Version 1 is refused.
 */
#ifndef CON_NG_PROXY_CREDSSP_H
#define CON_NG_PROXY_CREDSSP_H

#include "ntlm.h"
#include "talk.h"

#define CREDSSP_MESSAGE 6000 /* bytes of one from the server at most */
#define CREDSSP_KEY 1100     /* bytes of a certificate's key: RSA with 8192 bits */

/* What has to be random; made before the sandbox. */
struct credssp_random {
	uint8_t nonce[32], challenge[8], key[16];
};

struct credssp {
	struct ntlm n;
	struct credssp_random r;
	uint8_t pub[CREDSSP_KEY]; /* the key in the TLS certificate (its SubjectPublicKey) */
	size_t publen;
	int version; /* the server's, 2 to 6; 0: not known yet */
	int state;
	const char *code; /* CREDSSP_FAILED: as in talk.h */
	char text[200];
};

enum credssp_event { CREDSSP_MORE, CREDSSP_KNOWN, CREDSSP_DONE, CREDSSP_FAILED };

/* Our first message; it names nobody. */
void credssp_start(struct credssp *c, const struct credssp_random *r, const uint8_t *pub, size_t publen, struct vnc_out *out);
/* How long the message is that begins with these n bytes: 0 not known yet, -1 it is none. */
int credssp_length(const uint8_t *p, size_t n);
/* One whole message m of the server's. KNOWN: its first, so the version is known and no name has been
 * sent: credssp_login goes on. DONE: the password is in out. */
enum credssp_event credssp_message(struct credssp *c, const uint8_t *m, size_t n, const struct login *l, struct vnc_out *out);
enum credssp_event credssp_login(struct credssp *c, const uint8_t *m, size_t n, const struct login *l, struct vnc_out *out);
/* Names and password have been shown to the server, and it has not answered yet. */
bool credssp_judging(const struct credssp *c);
void credssp_wipe(struct credssp *c);

#endif
