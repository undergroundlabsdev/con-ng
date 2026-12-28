/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * yamux: hashicorp's stream multiplexer, version 0, its accepting side, as much of it as
 * mothership's link needs (docs/opengear/mothership-link-protocol.md, section 3). It has no
 * socket and no clock: the caller gives it the bytes that came (ymx_input), sends those in
 * ymx_out, and calls ymx_tick now and then.
 *
 * What the peer can make it hold is bounded: YMX_STREAMS streams (more are reset), each
 * stream's window (granted again only as the owner consumes), YMX_HELD_MAX bytes received
 * and not consumed over all streams (the stream past it is reset), and YMX_TOTAL_MAX over all sessions. The owner's writes are
 * taken while less than YMX_OUT_ROOM bytes wait in ymx_out; the caller must not read more
 * from the peer while the answers to it (pings) pile up there.
 *
 * A stream's owner is told by its callback; there it may consume, write and close, any
 * stream. After ymx_close the stream is not the owner's any more.
 */
#ifndef CON_UPLINK_YAMUX_H
#define CON_UPLINK_YAMUX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"

#define YMX_WINDOW (256u << 10)
#define YMX_STREAMS 32
#define YMX_HELD_MAX (1u << 20)
#define YMX_TOTAL_MAX (2u << 20)
#define YMX_OUT_ROOM (64u << 10)
#define YMX_PING_MS 30000
#define YMX_PING_WAIT_MS 60000
#define YMX_HALF_CLOSED_MS 30000

enum {
	YMX_READ = 1,  /* there is more to read, or the peer has closed its side */
	YMX_WRITE = 2, /* there may be room again after a write that was refused */
	YMX_GONE = 4,  /* reset, or the session ended: only ymx_close is left to do */
};

struct ymx;
struct ymx_stream;

typedef void (*ymx_fn)(struct ymx_stream *st, int what, void *arg);

/* accept is called for each stream the peer opens; it sets the stream's owner
 * (ymx_owner) or closes it. */
struct ymx *ymx_new(void (*accept)(struct ymx_stream *st, void *arg), void *arg);

/* Every stream left is told YMX_GONE first. */
void ymx_free(struct ymx *y);

/* The bytes that came from the peer: 0, or -1 when it broke the protocol or ended the
 * session (ymx_error): nothing more is to be done but ymx_free. */
int ymx_input(struct ymx *y, const void *data, size_t n, int64_t now_ms);
const char *ymx_error(const struct ymx *y);

/* The bytes to send, and that n of them were sent. */
const char *ymx_out(struct ymx *y, size_t *n);
void ymx_sent(struct ymx *y, size_t n);

/* Pings, and streams half closed for too long: every few seconds. 0, or -1 as ymx_input. */
int ymx_tick(struct ymx *y, int64_t now_ms);

void ymx_owner(struct ymx_stream *st, ymx_fn fn, void *arg);

/* What came and is not consumed yet, whole; *eof: nothing more will come after it. */
const char *ymx_peek(const struct ymx_stream *st, size_t *n, bool *eof);
void ymx_consume(struct ymx_stream *st, size_t n);

/* How much ymx_write takes now, and write (n at most that, else -1 and nothing is sent).
 * After a write that did not fit, YMX_WRITE tells when to try again. */
size_t ymx_room(struct ymx_stream *st);
int ymx_write(struct ymx_stream *st, const void *data, size_t n);

/* The owner is done: what it wrote is sent, then the end (FIN); what still comes is thrown
 * away. */
void ymx_close(struct ymx_stream *st);

int ymx_streams(const struct ymx *y);

#endif
