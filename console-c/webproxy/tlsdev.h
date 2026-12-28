/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tlsdev: SSL and TLS with one device, in a process of its own that can do nothing else. Two kinds:
 *
 *   tls   for one system, as long as it has connections (and a while longer: the device's last
 *         session is taken up again, which saves most of a handshake's work). 3 is the dialler's
 *         connection: first a struct dev_set, then a struct dev_job for each connection, with
 *         the device's socket and the plain end; a struct dev_answer goes back for each.
 *   look  one handshake with whatever certificate the device shows. 3 as above, 4 the device's
 *         socket; a struct dev_look goes back.
 *
 * The certificate is the accepted one, by its SHA-384, or no byte is passed. Nobody's signature,
 * no name and no date is looked at: old devices fail all three.
 */
#ifndef CON_NG_WEBPROXY_TLSDEV_H
#define CON_NG_WEBPROXY_TLSDEV_H

#include <stdbool.h>
#include <stddef.h>

struct dev_set {
	char host[254];  /* told to the device if it is a name (SNI) */
	bool old;
	char ver[8];     /* the accepted version, or for a look the only one offered; "" any */
	char sha384[97];
	int most;        /* connections at once */
};

struct dev_job { int id; };

struct dev_answer {
	int id;
	char code[8];    /* "" it is up; else "cert", "tls" */
	char sha384[97]; /* cert: the one that was shown */
	char text[240];
};

struct dev_look {
	char code[8]; /* "" it is all there */
	char text[240];
	char ver[8], cipher[64], sha384[97], subject[256], issuer[256], from[11], until[11], key[64];
};

int tlsdev_run(int ctl, bool pen);
int tlsdev_look(int ctl, int dev, bool pen);
bool tlsdev_has_ssl3(void); /* the library this program has can speak it */

#endif
