/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wsproto: the pure parts of the terminal's WebSocket (RFC 6455; contracts W §4): SHA-1 and
 * base64 for the handshake's accept key, a frame reader for what a browser sends, and the
 * frames the server sends. No descriptors, no loop: web_term.c drives them.
 *
 * The reader (struct ws_rx) is the server's side, as coder/websocket v1.8.15 reads a client
 * (read.go readLoop, handleControl; the read limit of W §4.3):
 *
 *   - every frame must be masked, its RSV bits clear, its opcode one of continuation, text,
 *     binary, close, ping, pong: else 1002;
 *   - a control frame (close, ping, pong) carries at most WS_CONTROL_MAX bytes and is never
 *     fragmented; it may come between the fragments of a message: else 1002;
 *   - a message's fragments are joined: a continuation with no message begun, or a new text
 *     or binary frame before the message's last fragment, is 1002;
 *   - a message of more than WS_READ_MAX bytes, all its fragments together, is 1009 "read
 *     limited at 65537 bytes" (Go's SetReadLimit(64 * 1024): 65536 bytes are taken), told
 *     as soon as a frame's head says so, before its payload is read (a 64-bit length too:
 *     nothing is kept for it);
 *   - a 64-bit length with its top bit set is 1002 (RFC 6455 5.2);
 *   - a close frame's payload is empty (WS_NO_STATUS) or a code Go's validWireCloseCode
 *     takes and a reason: else 1002.
 *
 * A message's bytes are kept in memory the reader allocates (at most WS_READ_MAX); a
 * control frame's in the reader itself. ws_rx_free wipes and frees them.
 */
#ifndef CONSOLE_C_WSPROTO_H
#define CONSOLE_C_WSPROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"

#define WS_READ_MAX 65536   /* a message's bytes, its fragments together (W §4.3) */
#define WS_CONTROL_MAX 125  /* a control frame's payload */
#define WS_REASON_MAX 123   /* a close reason that can be sent (W §4.3) */

/* Opcodes. */
#define WS_CONT 0x0
#define WS_TEXT 0x1
#define WS_BINARY 0x2
#define WS_CLOSE 0x8
#define WS_PING 0x9
#define WS_PONG 0xA

/* Close codes this service uses or reads. */
#define WS_NORMAL 1000
#define WS_PROTOCOL 1002
#define WS_NO_STATUS 1005   /* a close frame without a code (never sent with a code) */
#define WS_POLICY 1008
#define WS_TOO_BIG 1009
#define WS_INTERNAL 1011
#define WS_TRY_LATER 1013

#define WS_LIMIT_TEXT "read limited at 65537 bytes"

/* SHA-1 (FIPS 180-4) of len bytes. */
void sha1(const void *data, size_t len, unsigned char out[20]);

/* Standard base64 with padding of len bytes into out (NUL-terminated): its length, or 0 if
 * outlen cannot hold it and the NUL (out then ""). */
size_t base64_encode(const unsigned char *in, size_t len, char *out, size_t outlen);

/* The handshake's Sec-WebSocket-Accept for the client's key (base64 of the SHA-1 of the key
 * and RFC 6455's GUID): 0 and out (28 characters and a NUL), or -1 unless key is 16 bytes in
 * base64 as Go's base64.StdEncoding decodes it (24 characters, the last two "=", the rest
 * of the alphabet; out then ""). */
int ws_accept(const char *key, char out[29]);

/* A frame reader; zero it to start (or after ws_rx_free). */
struct ws_rx {
	unsigned char hdr[14]; /* the frame's head so far */
	size_t hlen;
	bool in_frame;         /* the head is whole: its payload is being read */
	int op;                /* the frame's opcode */
	bool fin;
	uint64_t left;         /* its payload bytes still to come */
	unsigned char mask[4];
	unsigned moff;         /* where in the mask the next byte is */
	unsigned char ctl[WS_CONTROL_MAX]; /* a control frame's payload */
	size_t ctl_len;
	unsigned char *msg; /* a message's payload, its fragments joined */
	size_t msg_len, msg_cap;
	int msg_op;         /* WS_TEXT or WS_BINARY while a message is begun, else 0 */
	bool msg_done;      /* the last call gave the message: start afresh on the next */
	int err_code;       /* not 0 once the reader has failed: every call fails so */
	const char *err_reason;
};

/* What ws_read gives. */
struct ws_msg {
	int opcode;                /* WS_TEXT, WS_BINARY, WS_CLOSE, WS_PING, WS_PONG */
	const unsigned char *data; /* good until the next call on the reader */
	size_t len;
	int code;           /* WS_CLOSE: the code received (WS_NO_STATUS if none); a failure:
			       the code to close with */
	const char *reason; /* WS_CLOSE: the reason received (data + 2, len - 2 bytes, not
			       NUL-terminated: use reason_len); a failure: the reason to close
			       with (a static NUL-terminated text) */
	size_t reason_len;
};

/* Read frames from in (len bytes): *used bytes of it are taken. 1: a message in *msg (the
 * rest of in is not taken; call again for it); 0: in is all taken, more is needed; -1: the
 * client broke the protocol, the close code and reason to send in msg->code and msg->reason
 * (and every later call fails the same way). */
int ws_read(struct ws_rx *rx, const unsigned char *in, size_t len, size_t *used,
	    struct ws_msg *msg);

/* Wipe and free what the reader holds; it is zeroed (ready to start again). */
void ws_rx_free(struct ws_rx *rx);

/* A server frame's head (FIN set, not masked) for a payload of len bytes into out: its
 * length (2, 4 or 10). */
size_t ws_frame_head(unsigned char out[10], int opcode, uint64_t len);

/* A whole server frame (head and payload) appended to b. */
void ws_frame(struct buf *b, int opcode, const void *data, size_t len);

/* A close frame appended to b: code and reason (Go's close.go: a reason over WS_REASON_MAX
 * bytes cannot be sent, and 1011 with no reason goes instead; WS_NO_STATUS sends an empty
 * payload). */
void ws_close_frame(struct buf *b, int code, const char *reason);

#endif
