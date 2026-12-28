/* SPDX-License-Identifier: GPL-2.0-only
 * Written from ServerRemote's protocol description (MIT, copyright 2026 Rareș Nistor), not from its code.
 *
 * Appendix sections 1, 2, 4 and the first command of 5. v1 only. No power-button message
 * (type 0x0000) is ever built.
 *
 * GUESS markers are readings of the appendix that only a real iLO can settle.
 */
#include "ilo4.h"
#include "wsproto.h"

#include <string.h>
#include <strings.h>

/* What the session is at. */
enum {
    PH_NEW,
    PH_LOGIN,
    PH_RC,
    PH_CONSOLE,
    PH_STOP, /* the connections close; then the logout */
    PH_LOGOUT,
    PH_DEAD
};

/* The console's connection, from the handshake to the picture. */
enum { KN_HS, KN_P, KN_STATUS, KN_SEIZE, KN_HEADER, KN_VIDEO };

/* A connection. An event that does not fit its state is from before our last word: ignored. */
enum { C_NONE, C_OPENING, C_UP, C_CLOSING };

/* The iLO's session: none, perhaps (the login was sent), ours to log out. */
enum { SESSION_NONE, SESSION_PERHAPS, SESSION_OURS };

/* While its server starts, an iLO took 8 to more than 15 s for one answer (firmware 2.82). */
#define SLOW_MS 5000u      /* then it is said what is waited for */
#define STEP_MS 40000u     /* for each answer, each connection */
#define OPENING_MS 120000u /* from the start to the picture */
#define LOGOUT_MS 30000u
#define STOP_MS 3000u      /* the logout, once the program itself has to stop */
#define SILENCE_MS 45000u

_Static_assert(sizeof(ilo4) <= 32768, "ilo4 struct is over 32 KB");

static void emit_act(ilo4 *s, const ilo4_action *a) {
    s->emit(s->emit_user, a);
}

static void emit_state(ilo4 *s, const char *text) {
    ilo4_action a;
    if (!text || s->phase == PH_DEAD) return;
    memset(&a, 0, sizeof a);
    a.type = ILO4_ACT_STATE;
    a.text = text;
    emit_act(s, &a);
}

static void emit_send(ilo4 *s, int conn, const uint8_t *p, size_t n) {
    ilo4_action a;
    memset(&a, 0, sizeof a);
    a.type = ILO4_ACT_SEND;
    a.conn = conn;
    a.data = p;
    a.len = n;
    emit_act(s, &a);
}

static void open_conn(ilo4 *s, int conn) {
    ilo4_action a;
    s->conn[conn] = C_OPENING;
    memset(&a, 0, sizeof a);
    a.type = ILO4_ACT_OPEN;
    a.conn = conn;
    a.host = s->host;
    a.port = s->https_port;
    emit_act(s, &a);
}

static void close_conn(ilo4 *s, int conn) {
    ilo4_action a;
    if (s->conn[conn] != C_OPENING && s->conn[conn] != C_UP) return;
    s->conn[conn] = C_CLOSING;
    memset(&a, 0, sizeof a);
    a.type = ILO4_ACT_CLOSE;
    a.conn = conn;
    emit_act(s, &a);
}

static void emit_browser(ilo4 *s, const uint8_t *p, size_t n) {
    ilo4_action a;
    memset(&a, 0, sizeof a);
    a.type = ILO4_ACT_BROWSER;
    a.data = p;
    a.len = n;
    emit_act(s, &a);
}

static int is_hex32(const char *s) {
    return strlen(s) == 32 && strspn(s, "0123456789abcdefABCDEF") == 32;
}

static int has_feat(const char *list, const char *name) {
    size_t n = strlen(name);
    const char *p = list ? list : "";
    while (*p) {
        const char *semi = strchr(p, ';');
        size_t L = semi ? (size_t)(semi - p) : strlen(p);
        if (L == n && memcmp(p, name, n) == 0) return 1;
        if (!semi) break;
        p = semi + 1;
    }
    return 0;
}

static uint16_t ru16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* ---- session ---- */

/* The end: the last thing that is said. */
static void finish_end(ilo4 *s) {
    if (s->phase == PH_DEAD) return;
    close_conn(s, ILO4_CONN_KVM);
    close_conn(s, ILO4_CONN_HTTP);
    emit_state(s, s->session == SESSION_NONE ? "ended" : "ended, session may be left");
    explicit_bzero(s, sizeof *s);
    s->phase = PH_DEAD;
    s->dead = 1;
}

/* The logout has a connection of its own, once the others are gone. */
static void maybe_logout(ilo4 *s) {
    if (s->conn[ILO4_CONN_HTTP] != C_NONE || s->conn[ILO4_CONN_KVM] != C_NONE) return;
    s->phase = PH_LOGOUT;
    ilo4http_init(&s->http);
    open_conn(s, ILO4_CONN_HTTP);
}

static void begin_stop(ilo4 *s, const char *reason) {
    if (s->phase == PH_LOGOUT) finish_end(s); /* a fault in the logout */
    if (s->phase >= PH_STOP) return;
    s->phase = PH_STOP;
    s->since = s->now;
    s->limit = LOGOUT_MS;
    if (reason) emit_state(s, reason);
    if (s->conn[ILO4_CONN_KVM] == C_UP && s->kvm_st == KN_VIDEO) {
        static const uint8_t bye[2] = {0x0b, 0x00};
        size_t n = ilo4ws_frame(s->out, sizeof s->out, 2, bye, 2, s->random_fn, s->random_user);
        if (n) emit_send(s, ILO4_CONN_KVM, s->out, n);
    }
    close_conn(s, ILO4_CONN_KVM);
    close_conn(s, ILO4_CONN_HTTP);
    if (s->session == SESSION_OURS) maybe_logout(s);
    else finish_end(s);
}

/* A frame to the iLO; without random numbers for its mask nothing is sent. */
static void send_frame(ilo4 *s, int opcode, const uint8_t *p, size_t n) {
    size_t len;
    if (s->phase != PH_CONSOLE) return;
    len = ilo4ws_frame(s->out, sizeof s->out, opcode, p, n, s->random_fn, s->random_user);
    if (!len) {
        begin_stop(s, "protocol error: random");
        return;
    }
    emit_send(s, ILO4_CONN_KVM, s->out, len);
    explicit_bzero(s->out, len); /* typed keys */
}

static void send_kvm(ilo4 *s, const uint8_t *p, size_t n) {
    send_frame(s, 2, p, n);
}

/* A message of nothing but its type. */
enum { REFRESH = 0x05, ACK = 0x0c, SEIZE = 0x55 };
static void send_word(ilo4 *s, uint8_t type) {
    const uint8_t msg[2] = {type, 0x00};
    send_kvm(s, msg, sizeof msg);
}

static uint8_t sign_mag(uint8_t raw) {
    int v = (int)(int8_t)raw;
    int neg = v < 0;
    int mag = neg ? -v : v;
    if (mag > 127) mag = 127;
    return (uint8_t)((neg ? 0x80 : 0) | mag);
}

/* One event is one message, whole. Before the picture runs, keys and the mouse are dropped: what was
 * typed at nothing must not arrive later. */
static void browser_message(ilo4 *s, const uint8_t *p, size_t n) {
    static const uint8_t len[5] = {0, 8, 9, 1, 1};
    bool runs = s->phase == PH_CONSOLE && s->kvm_st == KN_VIDEO;
    if (s->phase >= PH_STOP) return;
    if (n == 0 || p[0] < 1 || p[0] > 4 || n != len[p[0]] ||
        (p[0] == ILO4_MSG_MOUSE && (ru16(p + 1) > 3000 || ru16(p + 3) > 3000))) {
        begin_stop(s, "protocol error: browser");
        return;
    }
    if (p[0] == ILO4_MSG_REFRESH && !runs) s->want_refresh = 1;
    if (!runs || (s->view_only && p[0] < ILO4_MSG_REFRESH)) return;
    if (p[0] == ILO4_MSG_KEYS) {
        uint8_t msg[10] = {0x01, 0x00, p[1], 0x00, p[2], p[3], p[4], p[5], p[6], p[7]};
        send_kvm(s, msg, sizeof msg);
        explicit_bzero(msg, sizeof msg);
    } else if (p[0] == ILO4_MSG_MOUSE) {
        const uint8_t msg[10] = {0x02, 0x00, p[1], p[2], p[3], p[4], sign_mag(p[5]), sign_mag(p[6]), p[7], p[8]};
        send_kvm(s, msg, sizeof msg);
    } else {
        send_word(s, p[0] == ILO4_MSG_REFRESH ? REFRESH : ACK);
    }
}

/* The bits of a byte come lowest first, the bits of a field highest first. */
static int take_bits(const uint8_t *p, size_t n, size_t *at, int count, unsigned *v) {
    *v = 0;
    if (n * 8 - *at < (size_t)count) return 0;
    while (count--) {
        *v = (*v << 1) | ((p[*at / 8] >> (*at % 8)) & 1u);
        (*at)++;
    }
    return 1;
}

int ilo4_header(const uint8_t *p, size_t n, int *cipher) {
    uint8_t cmd[8];
    size_t at = 0;
    size_t k = 0;
    unsigned v;
    /* START, CMD, CMD0, EXTCMD, EXTCMD1: 1 0 1 1 1 leads to FIRMWARE. */
    if (!take_bits(p, n, &at, 5, &v)) return 0;
    if (v != 0x17) return -1;
    for (;;) {
        if (k == sizeof cmd) return -1;
        if (!take_bits(p, n, &at, 8, &v)) return 0;
        cmd[k++] = (uint8_t)v;
        if (!take_bits(p, n, &at, 1, &v)) return 0;
        if (!v) break;
    }
    /* The last byte is the command: 13, with bpc, cipher, licence, flags before it. */
    if (cmd[k - 1] != 13 || k < 3) return -1;
    *cipher = cmd[1];
    return 1;
}

/* Nothing may be sent before the header has come, and nothing at all to an iLO that wants a cipher:
 * it would read our plain bytes as noise, and noise can read as the power button. */
static void header_byte(ilo4 *s, uint8_t b) {
    int cipher = 0;
    int r;
    s->head[s->head_n++] = b;
    r = ilo4_header(s->head, s->head_n, &cipher);
    if (r == 0 && s->head_n < sizeof s->head) return;
    if (r <= 0) {
        begin_stop(s, "protocol error: header");
        return;
    }
    if (cipher != 0) {
        begin_stop(s, "protocol error: cipher");
        return;
    }
    s->kvm_st = KN_VIDEO;
    s->since = s->now;
    emit_state(s, "ready");
    emit_browser(s, s->head, s->head_n);
    if (s->want_refresh) send_word(s, REFRESH);
}

/* The request for the console, appendix section 2: keyboard, mouse and video (0x2001), the session
 * key. With ENCRYPT_KEY the key's bytes are xored with enc_key's hex text, as it stands there. */
static void send_request(ilo4 *s) {
    uint8_t m[34] = {0x01, 0x20};
    if (s->feat_key) m[1] |= s->feat_vm ? 0x40 : 0x80;
    memcpy(m + 2, s->session_key, strlen(s->session_key));
    for (int i = 0; s->feat_key && i < 32; i++) m[2 + i] ^= (uint8_t)s->enc_hex[i];
    send_kvm(s, m, sizeof m);
    explicit_bzero(m, sizeof m);
}

/* The iLO's answer to the request, or to the seizing (GUESS: only R, W and Q can come there). */
static void on_status(ilo4 *s, uint8_t st) {
    bool seizing = s->kvm_st == KN_SEIZE;
    if (st == 'R' || st == 'W') {
        if (st == 'W') emit_state(s, "not licensed"); /* and it goes on */
        s->kvm_st = KN_HEADER;
    } else if (!seizing && (st == 'S' || st == 'Y') && s->seize) {
        send_word(s, SEIZE);
        s->kvm_st = KN_SEIZE;
    } else if (seizing ? st == 'Q' : st == 'S' || st == 'Y') {
        begin_stop(s, "held");
    } else if (!seizing && (st == 'Q' || st == 'X')) {
        begin_stop(s, "too many sessions");
    } else {
        begin_stop(s, "protocol error: negotiation");
    }
}

/* What the WebSocket carries, in pieces as they come. */
static void kvm_stream(ilo4 *s, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n && s->phase == PH_CONSOLE; i++) {
        if (s->kvm_st == KN_VIDEO) {
            emit_browser(s, p + i, n - i);
            return;
        }
        if (s->kvm_st == KN_HEADER) {
            header_byte(s, p[i]);
        } else if (s->kvm_st != KN_P) {
            on_status(s, p[i]);
        } else if (p[i] == 'P') {
            send_request(s);
            s->kvm_st = KN_STATUS;
        } else {
            begin_stop(s, "protocol error: negotiation");
        }
    }
}

/* s as JSON's string, with its quotes; there are no control characters in it. */
static void put_json(char *dst, size_t cap, const char *s) {
    size_t o = strlen(dst);
    if (o + 2 * strlen(s) + 3 > cap) return; /* (never: the buffers are made for it) */
    dst[o++] = '"';
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') dst[o++] = '\\';
        dst[o++] = *s;
    }
    dst[o++] = '"';
    dst[o] = 0;
}

static void send_http(ilo4 *s, int conn, ilo4http_req *req) {
    size_t n;
    req->host = s->host;
    req->port = s->https_port;
    n = ilo4http_build(s->out, sizeof s->out, req);
    if (n) emit_send(s, conn, s->out, n);
    explicit_bzero(s->out, sizeof s->out);
    if (!n) begin_stop(s, "protocol error: http");
}

static void send_login(ilo4 *s) {
    char body[320] = "{\"method\":\"login\",\"user_login\":";
    ilo4http_req req = {.path = "/json/login_session", .body = body};
    put_json(body, sizeof body, s->user);
    strcat(body, ",\"password\":");
    put_json(body, sizeof body, s->password);
    strcat(body, "}");
    s->session = SESSION_PERHAPS;
    explicit_bzero(s->password, sizeof s->password);
    send_http(s, ILO4_CONN_HTTP, &req);
    explicit_bzero(body, sizeof body);
}

static void send_rc(ilo4 *s) {
    ilo4http_req req = {.path = "/json/rc_info", .token = s->session_key, .cookie = s->cookie};
    send_http(s, ILO4_CONN_HTTP, &req);
}

static void send_logout(ilo4 *s) {
    char body[128] = "{\"method\":\"logout\",\"session_key\":";
    ilo4http_req req = {.path = "/json/login_session", .body = body, .token = s->session_key,
                        .cookie = s->cookie, .close_after = 1};
    put_json(body, sizeof body, s->session_key);
    strcat(body, "}");
    send_http(s, ILO4_CONN_HTTP, &req);
    explicit_bzero(body, sizeof body);
}

static void open_kvm(ilo4 *s) {
    s->phase = PH_CONSOLE;
    s->kvm_st = KN_HS;
    ilo4http_init(&s->http);
    open_conn(s, ILO4_CONN_KVM);
}

static void send_ws_handshake(ilo4 *s) {
    uint8_t raw[16];
    ilo4http_req req = {.path = s->ws_path, .token = s->session_key, .cookie = s->cookie,
                        .ws_key = s->ws_key, .origin = s->origin, .protocol = s->subprotocol};
    if (s->random_fn(s->random_user, raw, sizeof raw) != 0) {
        begin_stop(s, "protocol error: random");
        return;
    }
    base64_encode(raw, sizeof raw, s->ws_key, sizeof s->ws_key);
    send_http(s, ILO4_CONN_KVM, &req);
}

/* What may be sent back in a header. */
static bool is_token(const char *p, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (p[i] < 0x21 || p[i] > 0x7e) return false;
    return n > 0;
}

/* The login's 200. What a logout needs is taken first; only then is the rest judged. */
static const char *take_login(ilo4 *s) {
    const char *bad = "protocol error: json";
    bool twice = false;
    struct gj *o = ilo4http_json(&s->http);
    const struct gj *m = o ? ilo4_member(o, "session_key", &twice) : NULL;
    if (m && !twice && m->type == GJ_STRING && m->len <= 32 && is_token(m->s, m->len)) {
        memcpy(s->session_key, m->s, m->len);
        s->session = SESSION_OURS;
        bad = ilo4http_cookie(&s->http, s->cookie, sizeof s->cookie) < 0 ? "protocol error: http" : NULL;
        m = ilo4_member(o, "remote_cons_priv", &twice);
        /* GUESS: without remote_cons_priv the console is allowed. */
        if (!bad && m && m->type != GJ_NULL && m->type != GJ_TRUE) {
            int64_t v = 0;
            if (twice || (m->type != GJ_FALSE && gj_int(m, 0, INT32_MAX, &v) != 0)) bad = "protocol error: json";
            else if (v == 0) bad = "no right";
        }
    }
    gj_free(o);
    return bad;
}

/* rc_info. GUESS: the console is on the port we were given; its https_port is not read. */
static const char *take_rc(ilo4 *s) {
    const char *bad = NULL;
    bool twice = false;
    struct gj *o = ilo4http_json(&s->http);
    const struct gj *m = o ? ilo4_member(o, "optional_features", &twice) : NULL;
    if (m && m->type == GJ_STRING) {
        s->feat_key = has_feat(m->s, "ENCRYPT_KEY");
        s->feat_vm = has_feat(m->s, "ENCRYPT_VMKEY");
    } else if (!o || (m && m->type != GJ_NULL)) {
        bad = "protocol error: json";
    }
    if (s->feat_key) {
        m = ilo4_member(o, "enc_key", &twice);
        if (m && m->type == GJ_STRING && is_hex32(m->s)) memcpy(s->enc_hex, m->s, 32);
        else bad = "protocol error: json";
    }
    if (twice) bad = "protocol error: json";
    gj_free(o);
    return bad;
}

/* The WebSocket's 101. */
static bool upgraded(ilo4 *s) {
    char v[80];
    char want[29];
    const ilo4http_parser *h = &s->http;
    return h->status == 101 && ilo4http_header(h, "Upgrade", v, sizeof v) == 1 && strcasecmp(v, "websocket") == 0 &&
           ilo4http_header(h, "Connection", v, sizeof v) == 1 && strcasestr(v, "upgrade") != NULL &&
           ilo4http_header(h, "Sec-WebSocket-Extensions", v, sizeof v) == 0 &&
           ilo4http_header(h, "Sec-WebSocket-Accept", v, sizeof v) == 1 && ws_accept(s->ws_key, want) == 0 &&
           strcmp(v, want) == 0 &&
           (!s->subprotocol[0] || (ilo4http_header(h, "Sec-WebSocket-Protocol", v, sizeof v) == 1 &&
                                   strcmp(v, s->subprotocol) == 0));
}

/* An answer is whole. */
static void on_http_done(ilo4 *s) {
    int status = s->http.status;
    const char *bad;
    if (s->phase == PH_LOGIN) {
        if (status == 403) s->session = SESSION_NONE;
        bad = status == 403 ? "login refused" : status != 200 ? "protocol error: http" : take_login(s);
        if (bad) {
            begin_stop(s, bad);
            return;
        }
        s->phase = PH_RC;
        if (s->http.close) {
            close_conn(s, ILO4_CONN_HTTP);
            return;
        }
        ilo4http_init(&s->http);
        send_rc(s);
    } else if (s->phase == PH_RC) {
        bad = status != 200 ? "protocol error: http" : take_rc(s);
        s->rc_done = 1;
        if (bad) begin_stop(s, bad);
        else close_conn(s, ILO4_CONN_HTTP);
    } else if (!upgraded(s)) {
        begin_stop(s, "protocol error: websocket");
    } else {
        s->kvm_st = KN_P;
        ilo4ws_init(&s->ws);
    }
}

static void feed_ws(ilo4 *s, const uint8_t *data, size_t n) {
    size_t off = 0;
    s->since = s->kvm_st == KN_VIDEO ? s->now : s->since;
    while (off < n && s->phase == PH_CONSOLE) {
        uint8_t buf[512];
        size_t dlen = 0;
        int kind = 0;
        size_t c = ilo4ws_feed(&s->ws, data + off, n - off, &kind, buf, sizeof buf, &dlen);
        if (c == (size_t)-1) {
            begin_stop(s, "protocol error: websocket");
            return;
        }
        off += c;
        if (kind == ILO4WS_PING) {
            send_frame(s, 10, buf, dlen);
        } else if (kind == ILO4WS_CLOSE) {
            begin_stop(s, "protocol error: connection lost");
        } else if (kind == ILO4WS_DATA) {
            kvm_stream(s, buf, dlen);
        }
    }
}

static void on_bytes(ilo4 *s, int conn, const uint8_t *data, size_t n) {
    size_t c = 0;
    if (conn == ILO4_CONN_HTTP || s->kvm_st == KN_HS) {
        c = ilo4http_feed(&s->http, data, n);
        if (s->phase == PH_LOGOUT && s->http.status) { /* the status says it all */
            if (s->http.status == 200) s->session = SESSION_NONE;
            finish_end(s);
            return;
        }
        if (s->http.error) {
            begin_stop(s, conn == ILO4_CONN_KVM ? "protocol error: websocket" : "protocol error: http");
            return;
        }
        if (!s->http.done) return;
        on_http_done(s);
    }
    /* Behind the 101 the WebSocket may begin at once; behind another answer nothing is asked for. */
    if (conn == ILO4_CONN_KVM && s->kvm_st != KN_HS) feed_ws(s, data + c, n - c);
}

static void on_open(ilo4 *s, int conn) {
    if (conn == ILO4_CONN_KVM) send_ws_handshake(s);
    else if (s->phase == PH_LOGIN) send_login(s);
    else if (s->phase == PH_RC) send_rc(s);
    else send_logout(s);
}

static void on_closed(ilo4 *s, int conn, int asked) {
    if (s->phase == PH_LOGOUT) {
        finish_end(s);
        return;
    }
    if (s->phase == PH_STOP) {
        maybe_logout(s);
        return;
    }
    if (conn == ILO4_CONN_HTTP && !asked) {
        ilo4http_eof(&s->http);
        if (s->http.done) on_http_done(s);
        else if (s->phase == PH_RC && !s->rc_again && s->http.hdr_len == 0) s->rc_again = 1;
        else begin_stop(s, "protocol error: connection lost");
        if (s->phase >= PH_STOP) return;
    } else if (!asked) {
        begin_stop(s, "protocol error: connection lost");
        return;
    }
    if (s->rc_done) {
        open_kvm(s);
        return;
    }
    /* The iLO closes after each answer: again for rc_info. */
    ilo4http_init(&s->http);
    open_conn(s, ILO4_CONN_HTTP);
}

/* Whether a setting's array holds a text whose every character is from lo to 0x7e (or, with high,
 * above) and not one of not. */
static bool good(const char *p, size_t size, int lo, bool high, const char *not) {
    size_t n = strnlen(p, size);
    if (n == size) return false;
    for (size_t i = 0; i < n; i++) {
        int c = (unsigned char)p[i];
        if (c < lo || (c > 0x7e && !(high && c >= 0x80)) || strchr(not, c)) return false;
    }
    return true;
}
#define GOOD(field, lo, high, not) good(field, sizeof field, lo, high, not)

int ilo4_init(ilo4 *s, const ilo4_cfg *cfg, ilo4_emit_fn emit, void *user) {
    memset(s, 0, sizeof *s);
    if (!emit || !cfg->random || cfg->https_port < 0 || cfg->https_port > 65535) return -1;
    if (!cfg->host[0] || !GOOD(cfg->host, '!', false, "/@?#[]\\\"<>%")) return -1;
    if (!cfg->user[0] || !GOOD(cfg->user, ' ', true, "") || !GOOD(cfg->password, ' ', true, "")) return -1;
    if ((cfg->ws_path[0] && cfg->ws_path[0] != '/') || !GOOD(cfg->ws_path, '!', false, "#")) return -1;
    if (!GOOD(cfg->origin, '!', false, "") || !GOOD(cfg->subprotocol, '!', false, ",;")) return -1;
    memcpy(s->host, cfg->host, sizeof s->host);
    memcpy(s->user, cfg->user, sizeof s->user);
    memcpy(s->password, cfg->password, sizeof s->password);
    memcpy(s->ws_path, cfg->ws_path, sizeof s->ws_path);
    if (!s->ws_path[0]) strcpy(s->ws_path, "/wss/ircport");
    memcpy(s->origin, cfg->origin, sizeof s->origin);
    memcpy(s->subprotocol, cfg->subprotocol, sizeof s->subprotocol);
    s->https_port = cfg->https_port ? cfg->https_port : 443;
    s->seize = cfg->seize;
    s->view_only = cfg->view_only;
    s->random_fn = cfg->random;
    s->random_user = cfg->random_user;
    s->emit = emit;
    s->emit_user = user;
    return 0;
}

void ilo4_start(ilo4 *s, uint32_t now_ms) {
    if (s->phase != PH_NEW || s->dead) return;
    s->now = s->since = s->begun = now_ms;
    s->phase = PH_LOGIN;
    open_conn(s, ILO4_CONN_HTTP);
}

/* What is waited for, until the picture runs. */
static const char *waits_for(const ilo4 *s) {
    if (s->conn[s->phase == PH_CONSOLE ? ILO4_CONN_KVM : ILO4_CONN_HTTP] != C_UP) return "slow to answer: connection";
    if (s->phase == PH_LOGIN) return "slow to answer: login";
    if (s->phase == PH_RC) return "slow to answer: settings";
    return s->kvm_st == KN_HEADER ? "slow to answer: picture" : "slow to answer: console";
}

static void on_time(ilo4 *s, uint32_t now) {
    uint32_t past;
    s->now = now;
    past = now - s->since;
    if (s->phase >= PH_STOP) {
        if (past >= s->limit) finish_end(s);
    } else if (s->phase == PH_CONSOLE && s->kvm_st == KN_VIDEO) {
        if (past >= SILENCE_MS) begin_stop(s, "protocol error: kvm silence");
    } else if (past >= STEP_MS || now - s->begun >= OPENING_MS) {
        begin_stop(s, "timed out");
    } else if (past >= SLOW_MS && s->said != waits_for(s)) {
        s->said = waits_for(s);
        emit_state(s, s->said);
    }
}

/* The program has to stop: what is left of the logout's time, but not more than STOP_MS. */
static void on_stop(ilo4 *s) {
    if (s->phase < PH_STOP) begin_stop(s, NULL);
    if (s->phase == PH_DEAD || s->now - s->since + STOP_MS >= s->limit) return;
    s->limit = s->now - s->since + STOP_MS;
}

/* The step a session is at: another one, and its time begins anew. */
static int step_of(const ilo4 *s) {
    return s->phase << 8 | s->conn[0] << 6 | s->conn[1] << 4 | s->kvm_st;
}

void ilo4_event(ilo4 *s, const ilo4_ev *ev) {
    int *c = ev->conn == ILO4_CONN_KVM ? &s->conn[1] : &s->conn[0];
    int step = step_of(s);
    if (s->phase == PH_NEW || s->phase == PH_DEAD) return;
    switch (ev->type) {
    case ILO4_EV_OPEN:
        if (*c != C_OPENING) break;
        *c = C_UP;
        on_open(s, ev->conn);
        break;
    case ILO4_EV_BYTES:
        if (*c == C_UP && ev->len) on_bytes(s, ev->conn, ev->data, ev->len);
        break;
    case ILO4_EV_CLOSED: {
        int asked = *c == C_CLOSING;
        if (*c == C_NONE) break;
        *c = C_NONE;
        on_closed(s, ev->conn, asked);
        break;
    }
    case ILO4_EV_BROWSER:
        browser_message(s, ev->data, ev->len);
        break;
    case ILO4_EV_TIME:
        on_time(s, ev->time_ms);
        break;
    case ILO4_EV_END:
        if (s->phase < PH_STOP) begin_stop(s, NULL); /* said again, it does not cut the logout off */
        break;
    case ILO4_EV_STOP:
        on_stop(s);
        break;
    }
    if (s->phase < PH_STOP && step_of(s) != step) s->since = s->now;
}
