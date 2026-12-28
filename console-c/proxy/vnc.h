/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * vnc: a session with a VNC server, as con-ng makes it (docs/superpowers/specs/
 * 2026-12-25-screens-design.md, section 5). It logs in to the device by the accepted way only,
 * plays a server without a login to the browser, and then lets through what the browser may send.
 *
 * Pure: bytes and the time come in, bytes and one event come out. No socket, no file, no clock.
 * What it has to say is put into two places, to_dev and to_brw; the caller sends and empties them.
 * The same code looks at a device (First connection): it then ends with what the device offers.
 */
#ifndef CON_NG_PROXY_VNC_H
#define CON_NG_PROXY_VNC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "secret.h"
#include "talk.h"

enum access { ACCESS_WATCH, ACCESS_USE, ACCESS_MANAGE };

/* The accepted logins, in the order of the design's table. */
enum vnc_sec { SEC_X509_PLAIN, SEC_X509_VNC, SEC_TLS_VNC, SEC_VNC, SEC_TLS_PLAIN, SEC_X509_NONE, SEC_TLS_NONE, SEC_NONE, SEC_N };

const char *vnc_sec_name(enum vnc_sec s);
int vnc_sec_of(const char *name); /* -1: no such one */
bool vnc_sec_cert(enum vnc_sec s); /* TLS with a certificate */
bool vnc_sec_anon(enum vnc_sec s); /* TLS without one */

#define VNC_PIECE 1024 /* the most bytes given to vnc_browser at once */
#define VNC_MAX_ENCODINGS 64
#define VNC_MAX_SIDE 4096
#define VNC_MAX_CLIP (1024 * 1024)

struct vnc {
	TALK;

	/* inside */
	enum access access;
	bool look, view;
	enum vnc_sec sec;
	struct login *login;
	int state, minor, tls_state;
	uint8_t in[1100];
	size_t have;
	size_t reason;     /* the length of a reason that is on its way */
	/* the browser's side */
	int bstate;
	uint8_t bin[8 + 4 * VNC_MAX_ENCODINGS + 16];
	size_t bhave;
	uint32_t skip;     /* bytes of a clipboard to throw away */
	bool started;      /* the browser has had its ClientInit: the device's bytes are the screen's */
	/* the picture's age */
	int32_t enc[VNC_MAX_ENCODINGS];
	int nenc, step;
	int64_t first, last, slow_until;
};

/* Start a session: login is the caller's, wiped here once it is used. look: only the list. */
void vnc_start(struct vnc *v, enum vnc_sec sec, enum access access, bool view_only, struct login *login);
void vnc_start_look(struct vnc *v);

/* The device's bytes. All of them are taken. Once the browser has started, they are the screen's:
 * vnc_screen says so, and the caller passes them on itself (vnc_passed). */
enum vnc_event vnc_device(struct vnc *v, const uint8_t *p, size_t n);
enum vnc_event vnc_tls_up(struct vnc *v);
bool vnc_screen(const struct vnc *v);
/* n bytes of the screen went to the browser's side at now (ms, a running clock); waited: some had
 * to wait for it. */
void vnc_passed(struct vnc *v, int64_t now, bool waited);

/* The browser's bytes, at most VNC_PIECE at once, when to_dev is empty. */
enum vnc_event vnc_browser(struct vnc *v, const uint8_t *p, size_t n, int64_t now);

#endif
