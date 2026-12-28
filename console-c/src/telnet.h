/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * telnet: the client's side of Telnet (RFC 854, 855) for a defined system, as the Go
 * service's console/internal/telnet: bytes in, data and answers out. The parser reads and
 * writes nothing itself; tests/fixtures/telnet/vectors.txt is for both.
 *
 * It asks for nothing (what is behind the port may be no Telnet at all) and answers only a
 * change of an option's state, so that no two ends can keep each other busy; a device that
 * goes on all the same is given TELNET_MAX_ANSWERS.
 *
 * Left out of the build with "make TELNET=0" (CON_NG_NO_TELNET), for a unit with too little
 * memory: telnet.c is not compiled in, the page does not offer it, and a system that is
 * reached by it says TELNET_LEFT_OUT.
 */
#ifndef CONSOLE_C_TELNET_H
#define CONSOLE_C_TELNET_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef CON_NG_NO_TELNET
#define TELNET_HERE 0
#else
#define TELNET_HERE 1
#endif
#define TELNET_LEFT_OUT "Telnet is left out of this unit's software: too little memory"

/* Told to everyone attached each time a connection by Telnet is opened, before the device's
 * first byte, and to each who attaches later (Go's TelnetNotice). */
#define TELNET_NOTICE "Telnet: not encrypted between con-ng and the device; what is typed here, passwords too, can be read on that network"
#define TELNET_NEGOTIATING "the system does not stop negotiating"

#define TELNET_MAX_ANSWERS 256
#define TELNET_ANSWER_MAX 16 /* the longest answer */
#define TELNET_MAX_SUB 64    /* kept of a subnegotiation: the only one read has 2 bytes */

/* One session; all zeros is a new one. */
struct telnet {
	unsigned char state, verb;
	bool cr;               /* the last byte of data was a CR */
	bool us[32], him[32];  /* the options taken on this side and on the device's */
	unsigned char sub[TELNET_MAX_SUB];
	size_t nsub;
	bool sub_long;
	int answers;
};

/* Take the n bytes the device sent, one after another, until all are taken or answer has no
 * room for one more answer. What of them is for the people goes to data (as large as n), what
 * the device is to be answered to answer (cap: at least TELNET_ANSWER_MAX). The number taken;
 * -1 when it does not stop negotiating: the session is over (*ndata and *nanswer hold). */
long telnet_in(struct telnet *t, const unsigned char *b, size_t n, unsigned char *data, size_t *ndata,
	       unsigned char *answer, size_t cap, size_t *nanswer);
/* What goes to the device for the n bytes typed, to sent (room for 2 n): its length. */
size_t telnet_out(const struct telnet *t, const unsigned char *b, size_t n, unsigned char *sent);

/* ---- the program ---- */

/* "con-consoled telnet HOST PORT": the service runs it on the pseudo-terminal that the SSH
 * client of a system would get, with the same limits (sysport.c), so that a fault in it ends
 * one session and not the service. TELNET_BREAK_SIGNAL has it send a break. Its exit status
 * says how it ended, with TELNET_HEARD added if the device had sent anything; its standard
 * error has TELNET_CONNECTED once the connection is made, and then the cause of its end, which
 * may name the address. */
#define TELNET_CONNECTED "connected\n"
int telnet_main(const char *host, const char *port);
int telnet_serve(int fd); /* the same once connected (fd: O_NONBLOCK) */
#define TELNET_BREAK_SIGNAL SIGURG /* one that does nothing until it is ready for it */
enum { TELNET_END_CLOSED, TELNET_END_NO_ANSWER, TELNET_END_LOST, TELNET_END_NEGOTIATING, TELNET_HEARD = 16 };
extern long telnet_dial_ms; /* 15 s in all, over the addresses the name has (tests) */

#endif
