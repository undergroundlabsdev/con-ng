/* SPDX-License-Identifier: GPL-2.0-only
 * Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
 *
 * iLO 4 remote console, the unit's half: login, the console inside a WebSocket over TLS, keys and
 * mouse, logout. "Appendix" in the comments is that description.
 *
 * It opens nothing itself: the program owns the connections and the TLS and moves bytes, this
 * struct says what they mean. The picture is passed to the browser unread but for its first
 * command, the session header; only the browser understands the rest.
 *
 * Left out on purpose: the direct way (rc_port) and its ciphers, the command channel, the power
 * button. An iLO that wants one of them is refused.
 *
 * What the program has to do:
 *  - ilo4_init: 0, or -1 for a setting that cannot be used (line ends, a text without its NUL, no
 *    random source). The random source gives 0, or -1: then the session ends.
 *  - emit is called from within ilo4_start and ilo4_event. Copy what it is given, there and then; do
 *    not call ilo4_event from it, and do not free the struct in it. When the call returns, look at
 *    dead: the session is over, the struct wiped.
 *  - OPEN: connect with TLS and check the certificate, each time, the logout's connection too. Only
 *    then ILO4_EV_OPEN, else ILO4_EV_CLOSED. Nothing is sent before.
 *  - CLOSE: send what waits, close, then say ILO4_EV_CLOSED: the logout waits for it. At the last
 *    state ("ended" or "ended, session may be left") every connection has had its CLOSE.
 *  - ILO4_EV_TIME about once a second, from a clock that nobody sets (it may begin again at 0). The
 *    deadlines are here: 40 s for each connection and each answer and 2 minutes in all to the
 *    picture, 45 s of silence, 30 s for the logout.
 *  - After a reason for the end, or its own ILO4_EV_END, let the browser go at once: what is left is
 *    the logout, which a slow iLO may take 30 s for. Go on with the events, and keep the struct,
 *    until dead.
 *  - ILO4_EV_STOP when the program itself has to stop: as ILO4_EV_END, but the logout then has 3 s
 *    at most, also one that has begun. ILO4_EV_TIME must still come.
 *  - Limit what waits to be sent to an iLO that does not read: its pings make us answer.
 *  - ILO4_EV_BROWSER: one WebSocket message of the browser, whole; it is one of ILO4_MSG_*. The
 *    session ends for any other. The browser, which alone sees the whole picture, answers firmware
 *    command 16 by ILO4_MSG_ACK, asks for a refresh itself, and must send nothing more and end the
 *    session if a cipher other than 0 is switched on later.
 *
 * The states: "slow to answer: X" (5 s, and it goes on; X is what is waited for: connection, login,
 * settings, console or picture; the next one or "ready" takes its place), "ready" (the picture
 * runs), "not licensed" (said by the iLO, and it goes on), and as
 * reasons for the end "login refused", "no right", "held", "too many sessions", "timed out" and
 * "protocol error: ..."; then the last one. "ended, session may be left": the iLO did not confirm a
 * logout, or the login's answer was lost. Without that answer nobody can end the session, as its key
 * was in it; it stays until the iLO itself ends it.
 */
#ifndef ILO4_ILO4_H
#define ILO4_ILO4_H

#include "ilo4http.h"
#include "ilo4ws.h"

#include <stddef.h>
#include <stdint.h>

enum {
    ILO4_CONN_HTTP = 0,
    ILO4_CONN_KVM = 1
};

enum {
    ILO4_EV_OPEN = 1,
    ILO4_EV_BYTES,
    ILO4_EV_CLOSED,
    ILO4_EV_BROWSER,
    ILO4_EV_TIME,
    ILO4_EV_END,
    ILO4_EV_STOP
};

enum {
    ILO4_ACT_OPEN = 1,
    ILO4_ACT_SEND,
    ILO4_ACT_CLOSE,
    ILO4_ACT_BROWSER,
    ILO4_ACT_STATE
};

/* What the browser sends: the first byte and the length. */
enum {
    ILO4_MSG_KEYS = 1,    /* 8: modifiers, six HID key codes */
    ILO4_MSG_MOUSE = 2,   /* 9: x, y (u16 LE, 0 to 3000), dx, dy (signed), buttons, wheel */
    ILO4_MSG_REFRESH = 3, /* 1: the whole picture, please */
    ILO4_MSG_ACK = 4      /* 1: answers firmware command 16, which only the browser sees */
};

typedef struct ilo4_ev {
    int type;
    int conn;
    const uint8_t *data;
    size_t len;
    uint32_t time_ms;
} ilo4_ev;

typedef struct ilo4_action {
    int type;
    int conn;
    const uint8_t *data;
    size_t len;
    const char *host;
    int port;
    const char *text;
} ilo4_action;

typedef void (*ilo4_emit_fn)(void *user, const ilo4_action *act);

/* Lengths include the terminating NUL. Empty ws_path means /wss/ircport. */
typedef struct ilo4_cfg {
    char host[128];
    int https_port;
    char user[64];
    char password[64];
    int seize;     /* take the console from who has it; else "held" */
    int view_only; /* no keys, no mouse */
    char ws_path[64];
    char origin[128];
    char subprotocol[32];
    ilo4_random_fn random;
    void *random_user;
} ilo4_cfg;

typedef struct ilo4 {
    char host[128];
    char user[64];
    char password[64];
    int https_port;
    int seize;
    int view_only;
    char ws_path[64];
    char origin[128];
    char subprotocol[32];

    ilo4_emit_fn emit;
    void *emit_user;
    ilo4_random_fn random_fn;
    void *random_user;

    int phase;
    int dead; /* nothing more will come */
    int session;
    int conn[2];
    int rc_done;
    int rc_again;
    uint32_t now;
    uint32_t begun;
    uint32_t since; /* the step; the last bytes of the picture; the beginning of the end */
    uint32_t limit; /* the end's, from since */
    const char *said; /* what the iLO is slow at, as last told */

    char session_key[33];
    char cookie[96];
    char enc_hex[33];
    int feat_key;
    int feat_vm;

    uint8_t out[1280];
    char ws_key[32];

    ilo4http_parser http;
    ilo4ws_parser ws;

    int kvm_st;
    uint8_t head[16];
    size_t head_n;

    int want_refresh; /* asked for before the picture ran */
} ilo4;

int ilo4_init(ilo4 *s, const ilo4_cfg *cfg, ilo4_emit_fn emit, void *user);
void ilo4_start(ilo4 *s, uint32_t now_ms);
void ilo4_event(ilo4 *s, const ilo4_ev *ev);

/* The session header at the start of the picture (appendix, sections 3 and 5): 1 and *cipher once
 * it is whole, 0 if more bytes are needed, -1 if this is no header. */
int ilo4_header(const uint8_t *p, size_t n, int *cipher);

#endif
