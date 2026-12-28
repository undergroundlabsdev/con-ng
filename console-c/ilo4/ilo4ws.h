/* SPDX-License-Identifier: GPL-2.0-only
 * Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
 *
 * RFC 6455 client framing. The iLO path itself is appendix section 2;
 * the WebSocket is only the carrier (handoff section 4).
 */
#ifndef ILO4_ILO4WS_H
#define ILO4_ILO4WS_H

#include <stddef.h>
#include <stdint.h>

typedef int (*ilo4_random_fn)(void *user, uint8_t *dst, size_t n); /* 0, or -1 */

/* A masked frame: opcode 2 binary, 10 pong. 0 without random numbers, or if it does not fit. */
size_t ilo4ws_frame(uint8_t *dst, size_t cap, int opcode, const uint8_t *payload, size_t n,
                    ilo4_random_fn random_fn, void *random_user);

#define ILO4WS_NONE 0
#define ILO4WS_DATA 1
#define ILO4WS_PING 2
#define ILO4WS_CLOSE 3

typedef struct ilo4ws_parser {
    int st;
    int error;
    uint8_t b0;
    uint64_t left;
    int opcode;
    int fin;
    int masked;
    uint8_t mask[4];
    int mask_got;
    int ext_got;
    int ext_need;
    uint8_t ext[8];
    int in_msg;
    int msg_op;
    uint8_t ctl[125];
    size_t ctl_got;
} ilo4ws_parser;

void ilo4ws_init(ilo4ws_parser *w);

/* Consume input. *kind is DATA (bytes in data[]), PING, CLOSE, or NONE.
 * Stops early so a full data buffer or a control frame is not followed by
 * unread semantics the caller still has to see. Returns bytes consumed.
 * On error returns (size_t)-1.
 */
size_t ilo4ws_feed(ilo4ws_parser *w, const uint8_t *in, size_t n,
               int *kind, uint8_t *data, size_t data_cap, size_t *data_len);

#endif
