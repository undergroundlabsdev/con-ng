/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rdp: a session with a Windows machine by Remote Desktop, as con-ng makes it (docs/superpowers/
 * specs/2026-12-25-screens-design.md, section 6): the request, TLS, the login by the accepted way
 * only. Then the browser's viewer gets the server's answer to the request, and speaks RDP itself.
 *
 * Pure, as vnc is. The same code looks at a device: it ends when the login's kind is known, before
 * any name is said.
 */
#ifndef CON_NG_PROXY_RDP_H
#define CON_NG_PROXY_RDP_H

#include "credssp.h"
#include "talk.h"

/* The accepted logins. RDP's own old encryption is none of them. */
enum rdp_sec { RDP_NLA, RDP_NLA_OLD, RDP_TLS, RDP_N };

const char *rdp_sec_name(enum rdp_sec s);
int rdp_sec_of(const char *name); /* -1: no such one */

struct rdp {
	TALK;

	enum rdp_sec sec;  /* once it is open: what it was. A stored "nla-old" becomes "nla" after the server's update */

	/* inside */
	bool look;
	int state;
	struct login *login;
	struct credssp_random rnd;
	struct credssp c;
	uint8_t in[CREDSSP_MESSAGE];
	size_t have;
	uint8_t confirm[64]; /* the server's answer to the request */
	size_t confirmlen;
	bool early;          /* a word whether this account may log in follows the login */
	/* the browser's messages, only counted */
	uint8_t head[4];
	size_t headlen;
	uint32_t left;       /* of the message that has begun */
	unsigned events, skip; /* keys and mouse in it that are still to come, bytes of the present one */
	bool count;          /* their number comes next */
};

/* login is the caller's, wiped here once it is used. */
void rdp_start(struct rdp *r, enum rdp_sec sec, struct login *login, const struct credssp_random *rnd);
void rdp_start_look(struct rdp *r, const struct credssp_random *rnd);

/* The first word is ours: the login is here now. */
enum vnc_event rdp_begin(struct rdp *r);
enum vnc_event rdp_device(struct rdp *r, const uint8_t *p, size_t n);
/* TLS is up; pub: the key in the server's certificate. */
enum vnc_event rdp_tls_up(struct rdp *r, const uint8_t *pub, size_t n);
/* The device has closed before it was open: what that means. */
enum vnc_event rdp_closed(struct rdp *r);
/* It is open: the device's bytes are the screen's, the caller passes them on. */
bool rdp_screen(const struct rdp *r);

/* The browser's bytes: they go to the device as they are. Their lengths are followed, to see
 * keys and mouse; one that makes no sense ends the session. */
enum vnc_event rdp_browser(struct rdp *r, const uint8_t *p, size_t n);

#endif
