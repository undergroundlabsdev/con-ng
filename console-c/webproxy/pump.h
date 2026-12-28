/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pump: one connection's bytes, between a TLS side and a plain one, unchanged and not looked at.
 * The front has the user on the TLS side, the dialler's child the device
 * (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md, B4).
 *
 * A proper end of one side (close_notify, FIN) is passed on, and the other direction may go on for
 * a while. A broken one is passed on as broken: the plain socket is closed whole, or the TLS side
 * without close_notify.
 */
#ifndef CON_NG_WEBPROXY_PUMP_H
#define CON_NG_WEBPROXY_PUMP_H

#include <openssl/ssl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PUMP_BUF (16 * 1024)
#define PUMP_HALF_MS 30000              /* the other direction, after the end of one */
#define PUMP_IDLE_MS (30 * 60 * 1000)   /* without a byte */

struct pump {
	SSL *ssl;       /* its handshake is over; the socket below it is net */
	int net, plain; /* both non-blocking; the caller closes them */
	uint8_t *in, *out; /* net to plain, plain to net; only while there is something in them */
	size_t inoff, inlen, outoff, outlen;
	bool net_end, plain_end; /* that side has ended properly */
	bool in_done, out_done;  /* ... and the other one was told */
	bool drop;               /* the net side takes nothing any more, after its proper end */
	bool read_wants_out, write_wants_in;
	int64_t last, half; /* the last byte; when one direction ended (0: none has) */
	uint64_t from_net, from_plain; /* bytes */
};

enum pump_state { PUMP_ON, PUMP_MORE /* on, and to be run again without waiting */, PUMP_ENDED, PUMP_BROKEN };

void pump_start(struct pump *p, SSL *ssl, int net, int plain, int64_t now);
/* Pass on what can be. The caller closes both after PUMP_ENDED and PUMP_BROKEN. */
enum pump_state pump_run(struct pump *p, int64_t now);
/* What to wait for (poll's events; 0: nothing, and then the descriptor is not to be polled). */
void pump_events(const struct pump *p, short *net, short *plain);
/* When pump_run is to be called at the latest. */
int64_t pump_deadline(const struct pump *p);
void pump_free(struct pump *p); /* the buffers */

int64_t now_ms(void); /* running time: a clock that is set changes nothing */

#endif
