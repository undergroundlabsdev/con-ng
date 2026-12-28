/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * talk: what the parts that speak a device's language (vnc, rdp) have in common towards the child
 * that moves the bytes (screen.c). They are pure: bytes come in, bytes and one event come out.
 */
#ifndef CON_NG_PROXY_TALK_H
#define CON_NG_PROXY_TALK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum vnc_event {
	VNC_GO_ON,
	VNC_TLS,    /* start TLS on the device's connection now; then say that it is up */
	VNC_OPEN,   /* logged in; the browser may talk now */
	VNC_LOOKED, /* the look is over: offers, others */
	VNC_FAILED, /* code and text say why */
};

/* A place for bytes to be sent. What comes from the browser is taken in small pieces, so that
 * one piece never makes more than this. */
struct vnc_out {
	uint8_t b[4096];
	size_t n;
};

#define TALK_MEMBERS                                                                                       \
	enum vnc_event at; /* what the last call came to; VNC_FAILED and VNC_LOOKED stay */                \
	const char *code;  /* VNC_FAILED: "login", "weaker", "refused", "device", "browser" */             \
	char text[256];    /* and what to say of it; a device's words are clipped and printable */         \
	struct vnc_out to_dev, to_brw;                                                                     \
	bool activity;     /* a key or the mouse came (the caller clears it) */                            \
	int power;         /* 2, 3, 4: shut down, restart or reset was asked for (the caller clears it) */ \
	/* a look's result */                                                                              \
	unsigned offers;   /* 1 << the login's number */                                                   \
	char others[160];  /* names of the logins that con-ng does not have, "" for none */

struct talk {
	TALK_MEMBERS
};

/* In a struct of its own kind: its members as they are, and as a struct talk. */
#define TALK union { struct talk talk; struct { TALK_MEMBERS }; }

#endif
