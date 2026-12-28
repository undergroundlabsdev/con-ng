/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * screen: the child for one session with a device that has a screen, and the one that looks at such
 * a device (First connection). It has two connections, the service's and the device's, and no way to
 * another one (sandbox). The design is docs/superpowers/specs/2026-12-25-screens-design.md, 2.
 *
 * The frames on the service's: a byte for the kind, two for the length (at most 16 KiB), the bytes.
 *   0  the screen's or the browser's bytes, not before the child's "ok"
 *   2  the end, with a text
 *   3  the browser is gone, or the device has closed properly
 *   5  JSON: to the child first the login, once, later {"stay":true}; from it {"ok":...}, {"error":...},
 *      {"idle_s":300} (0: somebody is there again), {"active":true}, {"power":"reset"}
 */
#ifndef CON_NG_PROXY_SCREEN_H
#define CON_NG_PROXY_SCREEN_H

#include "devssl.h"
#include "rdp.h"
#include "vnc.h"

enum { FRAME_BYTES = 0, FRAME_END = 2, FRAME_GONE = 3, FRAME_WORD = 5 };
#define FRAME_MAX (16 * 1024)

struct screen_set {
	bool rdp;              /* else VNC */
	enum vnc_sec sec;
	enum rdp_sec rsec;
	enum access access;
	bool view;
	int idle_s;            /* without a key or the mouse; 0: 3600 */
	struct devssl_set tls;
};

/* The limits, in ms: tests shorten them. */
struct screen_times {
	int login, browser, last;
	int stuck; /* so long the device may leave our TLS's own answers lying */
};
extern struct screen_times screen_times;

/* Both return the program's exit code. sandboxed: with sandbox_enter (tests with sanitizers: not). */
int screen_run(int svc, int dev, const struct screen_set *s, bool sandboxed);
/* The answer to a "probe", as one line of JSON, is written to svc. */
int screen_look(int svc, int dev, bool rdp, bool old, bool sandboxed);

#endif
