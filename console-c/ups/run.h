/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-ups and con-ups-tls: the connections to the NUT servers, for con-consoled (src/upsmgr.c),
 * which starts one of them while a UPS is set: con-ups-tls (the same with OpenSSL, 0.85 MB of
 * memory instead of 0.05) as soon as one link is encrypted. Programs of their own, so that a server
 * never keeps the service that holds the ports waiting, and so that this memory is given back first.
 * They end with their standard input. Go's side of it is console/internal/ups (client.go, and
 * manager.go's one and session).
 *
 *   con-ups watch       follow the UPSes
 *   con-ups-tls test    connect to one once, look at its certificate, and end
 *
 * On standard input (never as arguments: there may be a password in it), for each UPS nine lines:
 * its number (0 or 1), server, port, name, "tls" or "clear", the accepted certificate, user, password, and
 * two digits: whether to log in, whether the password may go over a link in clear. Then "go", and
 * later "every N SECONDS": how often to read UPS N.
 *
 * On standard output, a line for each thing, a letter and the UPS's number before it:
 *   r N NEW CHARGE RUNTIME STATUS   a reading; NEW: 1 for the first on a connection
 *   f N WHY                         not read, and why
 *   o N 0|1                         connected; 1: a server in clear that offers encryption
 *   l N WORD                        "ok", why not logged in, or nothing: not wanted
 *   a N LOW TAB MAKER TAB MODEL     what does not change
 * and in a test also
 *   c N FINGERPRINT UNTIL TAB KEY TAB SUBJECT   the server's certificate
 *   s N                             it is the accepted one, and what follows is encrypted
 *   n N NAME                        a UPS the server has
 */
#ifndef CON_UPS_RUN_H
#define CON_UPS_RUN_H

#include <stddef.h>

struct ups_cert {
	char fingerprint[97]; /* SHA-384 of it, hex */
	char subject[65], until[16], key[24];
};

enum { UPS_TLS_OK, UPS_TLS_IN, UPS_TLS_OUT, UPS_TLS_FAILED, UPS_TLS_REFUSED }; /* IN, OUT: wait for the socket; REFUSED: its certificate, its encryption */

/* OpenSSL's part. why is a text that lasts. */
struct ups_tls {
	/* cert: the only certificate that is taken; NULL: any, to be looked at. */
	void *(*start)(int fd, const char *cert);
	int (*shake)(void *s, const char **why);
	const struct ups_cert *(*cert)(void *s);
	int (*read)(void *s, char *b, size_t n, size_t *got, const char **why);
	int (*write)(void *s, const char *b, size_t n, const char **why);
	void (*end)(void *s);
};

extern const struct ups_tls ups_tls; /* tls.c */

#define UPS_CLOSED "the server closed the connection"

/* The program; tls NULL: without. */
int ups_run(int argc, char **argv, const struct ups_tls *tls);

#endif
