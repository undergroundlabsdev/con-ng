/* SPDX-License-Identifier: GPL-2.0-only
 * Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
 * RFC 6455 client: Accept, masking, fragments, ping, pong, close. No extensions.
 */
#include "ilo4ws.h"

#include <string.h>

size_t ilo4ws_frame(uint8_t *dst, size_t cap, int opcode, const uint8_t *payload, size_t n,
                    ilo4_random_fn random_fn, void *random_user) {
    if (n > 125 || cap < 6 + n) return 0; /* nothing we send is longer */
    dst[0] = (uint8_t)(0x80 | opcode);
    dst[1] = (uint8_t)(0x80 | n);
    if (random_fn(random_user, dst + 2, 4) != 0) return 0;
    for (size_t i = 0; i < n; i++) dst[6 + i] = payload[i] ^ dst[2 + i % 4];
    return 6 + n;
}

void ilo4ws_init(ilo4ws_parser *w) {
    memset(w, 0, sizeof *w);
}

/* A data frame is one message. Later bytes of that frame keep the opcode,
 * so the "already in a message" check runs once, when the length is known.
 */
static int begin_payload(ilo4ws_parser *w) {
    if (w->opcode >= 8) {
        if (!w->fin || w->left > 125) return -1;
        w->ctl_got = 0;
        return 0;
    }
    if (w->opcode == 0) {
        if (!w->in_msg) return -1;
        return 0;
    }
    if (w->opcode != 2) return -1;
    if (w->in_msg) return -1;
    w->in_msg = 1;
    w->msg_op = 2;
    return 0;
}

static int start_len(ilo4ws_parser *w) {
    int len7 = w->b0 & 0x7f;
    /* Second header byte. The opcode was stored from the first byte. */
    w->masked = (w->b0 & 0x80) != 0;
    if (w->masked) return -1;
    if (len7 == 127) {
        w->ext_need = 8;
        w->ext_got = 0;
        w->st = 2;
    } else if (len7 == 126) {
        w->ext_need = 2;
        w->ext_got = 0;
        w->st = 2;
    } else {
        w->left = (uint64_t)len7;
        if (begin_payload(w) < 0) return -1;
        w->st = 4;
    }
    return 0;
}

static int finish_len(ilo4ws_parser *w) {
    uint64_t v = 0;
    int i;
    for (i = 0; i < w->ext_need; i++) v = (v << 8) | w->ext[i];
    if (w->ext_need == 8 && (w->ext[0] & 0x80)) return -1;
    if (w->ext_need == 2 && v < 126) return -1;
    if (w->ext_need == 8 && v <= 65535u) return -1;
    w->left = v;
    if (begin_payload(w) < 0) return -1;
    w->st = 4;
    return 0;
}

size_t ilo4ws_feed(ilo4ws_parser *w, const uint8_t *in, size_t n,
               int *kind, uint8_t *data, size_t data_cap, size_t *data_len) {
    size_t i = 0;
    if (kind) *kind = ILO4WS_NONE;
    if (data_len) *data_len = 0;
    if (!w || w->error) return (size_t)-1;
    while (i < n) {
        uint8_t c = in[i];
        if (w->st == 0) {
            int rsv;
            int op;
            if ((c & 0x70) != 0) {
                w->error = 1;
                return (size_t)-1;
            }
            w->fin = (c & 0x80) != 0;
            op = c & 0x0f;
            rsv = c & 0x70;
            (void)rsv;
            if (op > 2 && op < 8) {
                w->error = 1;
                return (size_t)-1;
            }
            if (op > 10) {
                w->error = 1;
                return (size_t)-1;
            }
            if (op == 1) {
                w->error = 1;
                return (size_t)-1;
            }
            w->opcode = op;
            w->st = 1;
            i++;
        } else if (w->st == 1) {
            w->b0 = c;
            i++;
            if (start_len(w) < 0) {
                w->error = 1;
                return (size_t)-1;
            }
            if (w->st == 4 && w->left == 0) {
                /* Empty payload. Fall through by handling below on next loop via st 4 with left 0.
                 * Handle it now. */
                goto payload_done;
            }
        } else if (w->st == 2) {
            w->ext[w->ext_got++] = c;
            i++;
            if (w->ext_got >= w->ext_need) {
                if (finish_len(w) < 0) {
                    w->error = 1;
                    return (size_t)-1;
                }
                if (w->left == 0) goto payload_done;
            }
        } else if (w->st == 4) {
            int control = w->opcode >= 8;
            if (control) {
                if (w->ctl_got >= 125) {
                    w->error = 1;
                    return (size_t)-1;
                }
                w->ctl[w->ctl_got++] = c;
            } else {
                if (w->msg_op != 2) {
                    w->error = 1;
                    return (size_t)-1;
                }
                if (!data || !data_len || *data_len >= data_cap) {
                    /* Do not consume this byte. Caller drains data[]. */
                    if (data_len && *data_len > 0) {
                        if (kind) *kind = ILO4WS_DATA;
                        return i;
                    }
                    w->error = 1;
                    return (size_t)-1;
                }
                data[(*data_len)++] = c;
            }
            i++;
            w->left--;
            if (w->left == 0) goto payload_done;
            if (!control && data_len && *data_len >= data_cap) {
                if (kind) *kind = ILO4WS_DATA;
                return i;
            }
        } else {
            w->error = 1;
            return (size_t)-1;
        }
        continue;
    payload_done:
        if (w->opcode >= 8) {
            if (w->opcode == 9) {
                if (kind) *kind = ILO4WS_PING;
                if (data && data_cap >= w->ctl_got && data_len) {
                    memcpy(data, w->ctl, w->ctl_got);
                    *data_len = w->ctl_got;
                }
            } else if (w->opcode == 8) {
                if (kind) *kind = ILO4WS_CLOSE;
            } else if (w->opcode == 10) {
                /* Pong is ignored. */
            } else {
                w->error = 1;
                return (size_t)-1;
            }
            w->st = 0;
            w->ctl_got = 0;
            if (w->opcode == 9 || w->opcode == 8) return i;
            w->opcode = 0;
        } else {
            if (w->fin) {
                w->in_msg = 0;
                w->msg_op = 0;
            }
            w->st = 0;
            if (data_len && *data_len > 0) {
                if (kind) *kind = ILO4WS_DATA;
                return i;
            }
        }
    }
    if (data_len && *data_len > 0) {
        if (kind) *kind = ILO4WS_DATA;
    }
    return i;
}
