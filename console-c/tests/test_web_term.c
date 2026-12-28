/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * web_term: the terminal's WebSocket (contracts W §4; the plan's Task 7), through webd on a
 * socket in the test's directory, with the web side made by web_open, sessions started
 * directly, and the test's own WebSocket client (masked frames out, the server's frames
 * taken apart).
 *
 * The rig: nine ports on one loop with a fake clock. Ports 1 to 3 are pty pairs (tpty.h; the
 * test plays the devices on the masters), ports 4 to 9 have no device (their hubs keep
 * trying to open them; a terminal attaches all the same). Users: admin, alice (uses every
 * port), carol (uses ports 1 and 2), wendy (watches port 1), mia (must change the
 * password).
 *
 * The test binary's write(2) records the largest write asked of the descriptor in
 * t_watch_fd, and the first one (as tpty.h's close and ioctl: production code has no hook).
 */
#include "tpty.h"

#include "t.h"

#define TFIX_DIR "web"
#include "tfix.h"
#include "tweb.h"

#include <stdint.h>
#include <sys/stat.h>

#include "audit.h"
#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "portcfg.h"
#include "safefile.h"
#include "saver.h"
#include "session.h"
#include "users.h"
#include "webd.h"
#include "web_login.h"
#include "web_term.h"
#include "wsproto.h"
#include "sysproc.h"

#define NPORTS 9
#define NPTY 3
#define HOST "con-ng.example"
#define KEY "dGhlIHNhbXBsZSBub25jZQ=="
#define ACCEPT "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

/* ---- write(2), watched ---- */

static atomic_int t_watch_fd = -1;
static atomic_size_t t_watch_max, t_watch_first;

ssize_t write(int fd, const void *b, size_t n)
{
	if (fd >= 0 && fd == atomic_load(&t_watch_fd)) {
		size_t zero = 0;
		atomic_compare_exchange_strong(&t_watch_first, &zero, n);
		if (n > atomic_load(&t_watch_max))
			atomic_store(&t_watch_max, n);
	}
	return syscall(SYS_write, fd, b, n);
}

/* ---- the rig ---- */

struct fake {
	int64_t mono_ms;
};

static int fake_now(void *arg, clockid_t id, struct timespec *ts)
{
	const struct fake *f = arg;
	int64_t ms = f->mono_ms + (id == CLOCK_REALTIME ? (int64_t)1796289300 * 1000 : 0);
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

static time_t audit_now(void *arg)
{
	(void)arg;
	return (time_t)1796289300;
}

static const char *template_dir(void)
{
	const char *d = getenv("T_TEMPLATES");
	return d != NULL && *d != '\0' ? d : "../console/internal/web/templates";
}

struct rig {
	struct fake fk;
	struct loop *l;
	struct tpty p[NPTY];
	struct store st;
	struct audit *audit;
	struct hub *hubs[NPORTS];
	struct webd_ctx ctx;
	struct web_route routes[16];
	struct tweb w;
	char dir[2048], users[2200], sock[2200], auditlog[2200], dev[NPORTS][2300];
};

static const char users_json[] =
	"{\"users\":["
	"{\"name\":\"admin\",\"hash\":\"$6$a$admin\",\"role\":\"admin\",\"uid\":2000,\"ports\":null},"
	"{\"name\":\"alice\",\"hash\":\"$6$a$alice\",\"role\":\"user\",\"uid\":2001,\"ports\":null},"
	"{\"name\":\"carol\",\"hash\":\"$6$a$carol\",\"role\":\"user\",\"uid\":2002,\"ports\":[1,2]},"
	"{\"name\":\"wendy\",\"hash\":\"$6$a$wendy\",\"role\":\"user\",\"uid\":2003,\"ports\":[],\"watch\":[1]},"
	"{\"name\":\"mia\",\"hash\":\"$6$a$mia\",\"role\":\"user\",\"uid\":2004,\"ports\":null,\"must_change\":true}"
	"],\"next_uid\":2005}\n";

/* users.json as another process writes it (root's con-users): a new file renamed over it. */
static void write_users(struct rig *r, const char *json)
{
	char tmp[2300];
	snprintf(tmp, sizeof tmp, "%s.new", r->users);
	put(tmp, json, strlen(json), 0600);
	CHECK(rename(tmp, r->users) == 0);
}

static const struct store_opts opengear = {.root_is_user = true};

static int rig_up(struct rig *r)
{
	memset(r, 0, sizeof *r);
	for (int i = 0; i < NPTY; i++)
		r->p[i].m = r->p[i].s = -1;
	struct loop_clock clk = {fake_now, &r->fk};
	r->l = loop_new(&clk);
	const char *d = t_tmpdir();
	if (r->l == NULL || d == NULL)
		return -1;
	snprintf(r->dir, sizeof r->dir, "%s", d);
	snprintf(r->users, sizeof r->users, "%s/users.json", d);
	snprintf(r->sock, sizeof r->sock, "%s/web.sock", d);
	snprintf(r->auditlog, sizeof r->auditlog, "%s/audit.log", d);
	write_users(r, users_json);
	char err[512] = "";
	if (store_open(&r->st, r->users, &opengear, err, sizeof err) != 0) {
		fprintf(stderr, "store_open: %s\n", err);
		return -1;
	}
	r->audit = audit_open(r->auditlog, AUDIT_CAP);
	if (r->audit == NULL)
		return -1;
	audit_set_clock(r->audit, audit_now, NULL);
	for (int i = 0; i < NPORTS; i++) {
		snprintf(r->dev[i], sizeof r->dev[i], "%s/ttyM%d", d, i);
		if (i < NPTY) {
			if (tpty_open(&r->p[i]) != 0 || symlink(r->p[i].path, r->dev[i]) != 0)
				return -1;
		}
		struct portcfg cfg;
		portcfg_default(&cfg);
		r->hubs[i] = hub_new(r->l, i + 1, r->dev[i], &cfg, NULL);
		if (r->hubs[i] == NULL)
			return -1;
	}
	loop_once(r->l, 0); /* the opens */
	for (int i = 0; i < NPTY; i++)
		if (hub_device_fd(r->hubs[i]) < 0)
			return -1;
	int n = 0;
	for (int i = 0; i < web_login_nroutes; i++)
		r->routes[n++] = web_login_routes[i];
	for (int i = 0; i < web_term_nroutes; i++)
		r->routes[n++] = web_term_routes[i];
	r->ctx = (struct webd_ctx){.routes = r->routes,
				   .nroutes = n,
				   .store = &r->st,
				   .hubs = r->hubs,
				   .nhubs = NPORTS,
				   .audit = r->audit,
				   .state_dir = r->dir,
				   .template_dir = template_dir(),
				   .offers = ""};
	if (web_open(&r->ctx, r->l, err, sizeof err) != 0) {
		fprintf(stderr, "web_open: %s\n", err);
		return -1;
	}	tg_ctx = &r->ctx;

	if (webd_listen(r->l, r->sock, &r->ctx, err, sizeof err) != 0) {
		fprintf(stderr, "webd_listen: %s\n", err);
		return -1;
	}
	r->w = (struct tweb){r->l, r->sock};
	return 0;
}

static void rig_down(struct rig *r)
{
	atomic_store(&t_watch_fd, -1);
	web_close(&r->ctx);
	for (int i = 0; i < NPORTS; i++)
		hub_free(r->hubs[i]);
	for (int i = 0; i < NPTY; i++)
		tpty_close(&r->p[i]);
	audit_close(r->audit);
	store_close(&r->st);
	for (int i = 0; i < 20; i++)
		loop_once(r->l, 1); /* the devices' closes, on their threads */
	loop_free(r->l);
}

static void advance(struct rig *r, int64_t ms)
{
	r->fk.mono_ms += ms;
	loop_once(r->l, 0);
}

static void spin(struct rig *r, int n)
{
	for (int i = 0; i < n; i++)
		loop_once(r->l, 2);
}

/* A session of user's (its token, one of the last four calls'). */
static const char *login_as(struct rig *r, const char *user)
{
	static char tok[4][SESSION_TOKEN_LEN + 1];
	static int next;
	char *t = tok[next++ % 4];
	const struct user *u = store_lookup(&r->st, user);
	t[0] = '\0';
	if (CHECK(u != NULL))
		CHECK(sessions_start(r->ctx.sessions, user, u->hash, web_mono_s(&r->ctx), t) == 0);
	return t;
}

/* The device on port n (from 1) sends s. */
static void device_says(struct rig *r, int n, const char *s)
{
	CHECK(write(r->p[n - 1].m, s, strlen(s)) == (ssize_t)strlen(s));
	spin(r, 5);
}

/* What the device on port n received, the loop running, until want has come (or ~5 s). */
static void device_wants(struct rig *r, int n, struct buf *got, const char *want)
{
	char b[4096];
	for (int i = 0; i < 1000 && (got->len == 0 || strstr(buf_str(got), want) == NULL); i++) {
		ssize_t k = read(r->p[n - 1].m, b, sizeof b);
		if (k > 0)
			buf_add(got, b, (size_t)k);
		else
			loop_once(r->l, 5);
	}
}

/* What the device on port n received in a while of the loop running. */
static size_t device_got(struct rig *r, int n)
{
	size_t total = 0;
	char b[4096];
	for (int i = 0; i < 50; i++) {
		ssize_t k = read(r->p[n - 1].m, b, sizeof b);
		if (k > 0)
			total += (size_t)k;
		loop_once(r->l, 2);
	}
	return total;
}

static int attached(struct rig *r, int n, const char **via)
{
	struct hub_presence pr[HUB_MAX_CLIENTS];
	int k = hub_list(r->hubs[n - 1], pr);
	if (via != NULL)
		*via = k > 0 ? pr[k - 1].via : "";
	return k;
}

static int terms(struct rig *r)
{
	return web_terms_count(r->ctx.terms);
}

/* The audit log's last line, without its time stamp and newline. */
static const char *last_audit(struct rig *r)
{
	static char out[1024];
	out[0] = '\0';
	char *s = slurp(r->auditlog, NULL);
	if (s == NULL)
		return out;
	size_t n = strlen(s);
	if (n > 0 && s[n - 1] == '\n')
		s[--n] = '\0';
	char *line = strrchr(s, '\n');
	line = line != NULL ? line + 1 : s;
	if (strlen(line) > 20)
		snprintf(out, sizeof out, "%s", line + 20);
	free(s);
	return out;
}

/* ---- the test's WebSocket client ---- */

struct wsc {
	struct cli c;
	size_t off;     /* what is taken apart of c.got */
	int status;     /* the handshake's */
	struct resp head;
	struct buf bin; /* the binary frames' payloads, joined */
	int nbin, ntext, npings, npongs;
	char pong[128];
	bool closed; /* a close frame came */
	int code;
	char reason[128];
	bool after_close; /* a frame came after the close */
};

/* The good handshake of user's token (NULL: none) for port n. */
static void ws_request(struct buf *b, int n, const char *tok)
{
	buf_addf(b, "GET /ws/port/%d HTTP/1.1\r\nHost: " HOST "\r\n", n);
	if (tok != NULL)
		buf_addf(b, "Cookie: " WEB_COOKIE "=%s\r\n", tok);
	buf_adds(b, "Origin: https://" HOST "\r\nUpgrade: websocket\r\nConnection: close, upgrade\r\n"
		    "Sec-WebSocket-Key: " KEY "\r\nSec-WebSocket-Version: 13\r\n"
		    "X-Forwarded-For: 192.0.2.9, 203.0.113.5\r\n\r\n");
}

/* Take apart the frames that have come whole. */
static void ws_parse(struct wsc *w)
{
	const unsigned char *g = (const unsigned char *)w->c.got.p;
	for (;;) {
		size_t avail = w->c.got.len - w->off;
		const unsigned char *f = g + w->off;
		if (avail < 2)
			return;
		CHECK((f[1] & 0x80) == 0); /* the server never masks */
		uint64_t len = f[1] & 0x7F;
		size_t hl = 2;
		if (len == 126) {
			if (avail < 4)
				return;
			len = (uint64_t)f[2] << 8 | f[3];
			hl = 4;
		} else if (len == 127) {
			if (avail < 10)
				return;
			len = 0;
			for (int i = 0; i < 8; i++)
				len = len << 8 | f[2 + i];
			hl = 10;
		}
		if (avail < hl + len)
			return;
		CHECK(f[0] & 0x80); /* never fragmented */
		const unsigned char *p = f + hl;
		if (w->closed)
			w->after_close = true;
		switch (f[0] & 0x0F) {
		case WS_BINARY:
			buf_add(&w->bin, p, (size_t)len);
			w->nbin++;
			break;
		case WS_TEXT:
			w->ntext++;
			break;
		case WS_PING:
			w->npings++;
			break;
		case WS_PONG:
			w->npongs++;
			snprintf(w->pong, sizeof w->pong, "%.*s", (int)len, (const char *)p);
			break;
		case WS_CLOSE:
			w->closed = true;
			w->code = len >= 2 ? p[0] << 8 | p[1] : WS_NO_STATUS;
			snprintf(w->reason, sizeof w->reason, "%.*s", len >= 2 ? (int)len - 2 : 0,
				 (const char *)p + 2);
			break;
		default:
			CHECK(!"an unknown opcode from the server");
		}
		w->off += hl + (size_t)len;
	}
}

static void ws_pump(struct rig *r, struct wsc *w)
{
	loop_once(r->l, 2);
	if (!w->c.eof)
		cli_read(&w->c);
	if (w->status == 101)
		ws_parse(w);
}

#define WS_UNTIL(r, w, cond)                                                             \
	do {                                                                             \
		for (int wu_ = 0; wu_ < TWEB_ROUNDS && !(cond); wu_++)                   \
			ws_pump((r), (w));                                               \
	} while (0)

/* Send req and wait for the handshake's answer: its status (0 if none came). */
static int ws_open_req(struct rig *r, struct wsc *w, const char *req, size_t len)
{
	memset(w, 0, sizeof *w);
	cli_open(&r->w, &w->c);
	cli_send(&w->c, req, len);
	WS_UNTIL(r, w, w->c.eof || (w->c.got.len > 0 && strstr(buf_str(&w->c.got), "\r\n\r\n")));
	if (w->c.got.len == 0)
		return 0;
	take_apart(&w->head, &w->c.got, w->c.eof);
	w->status = w->head.status;
	const char *end = strstr(buf_str(&w->c.got), "\r\n\r\n");
	w->off = end != NULL ? (size_t)(end + 4 - w->c.got.p) : w->c.got.len;
	if (w->status == 101)
		ws_parse(w);
	return w->status;
}

static int ws_open(struct rig *r, struct wsc *w, int n, const char *tok)
{
	struct buf req = {0};
	ws_request(&req, n, tok);
	int st = ws_open_req(r, w, req.p, req.len);
	buf_free(&req);
	return st;
}

/* A masked frame, FIN as given. */
static void ws_send_frame(struct wsc *w, bool fin, int op, const void *data, size_t len)
{
	static const unsigned char key[4] = {0x11, 0x8e, 0x5a, 0xc3};
	struct buf b = {0};
	unsigned char h[14];
	size_t n = 0;
	h[n++] = (unsigned char)((fin ? 0x80 : 0) | op);
	if (len < 126) {
		h[n++] = (unsigned char)(0x80 | len);
	} else if (len <= 0xFFFF) {
		h[n++] = 0x80 | 126;
		h[n++] = (unsigned char)(len >> 8);
		h[n++] = (unsigned char)len;
	} else {
		h[n++] = 0x80 | 127;
		for (int i = 0; i < 8; i++)
			h[n++] = (unsigned char)((uint64_t)len >> (56 - 8 * i));
	}
	memcpy(h + n, key, 4);
	n += 4;
	buf_add(&b, h, n);
	const unsigned char *d = data;
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = d[i] ^ key[i & 3];
		buf_add(&b, &ch, 1);
	}
	cli_send(&w->c, b.p, b.len);
	buf_free(&b);
}

static void ws_send(struct wsc *w, int op, const void *data, size_t len)
{
	ws_send_frame(w, true, op, data, len);
}

static void ws_send_close(struct wsc *w, int code, const char *reason)
{
	unsigned char p[2 + 123];
	size_t rl = strlen(reason);
	p[0] = (unsigned char)(code >> 8);
	p[1] = (unsigned char)code;
	memcpy(p + 2, reason, rl);
	ws_send(w, WS_CLOSE, p, 2 + rl);
}

static bool bin_has(const struct wsc *w, const char *s)
{
	return w->bin.len > 0 && memmem(w->bin.p, w->bin.len, s, strlen(s)) != NULL;
}

static void ws_close(struct wsc *w)
{
	cli_close(&w->c);
	buf_free(&w->bin);
}

static void pattern(unsigned char *p, size_t n, unsigned seed)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (unsigned char)(i * 31 + seed + (i >> 8));
}

/* ---- the handshake ---- */

/* A refusal: status, body (text and "\n"), W §2.6's headers. */
static void refused(struct rig *r, const char *req, int status, const char *text)
{
	struct resp *p = malloc(sizeof *p);
	if (!CHECK(p != NULL))
		return;
	tweb_ask(&r->w, req, p);
	if (!CHECK_INT(p->status, status))
		fprintf(stderr, "  the request:\n%s", req);
	check_common(p, true);
	char want[512];
	snprintf(want, sizeof want, "%s\n", text);
	check_body(p, want);
	CHECK_STR(hval(p, "Content-Type"), "text/plain; charset=utf-8");
	free(p);
}

/* Each refusal of W §4.1, in order: each request is right in what the last one was refused
 * for, and wrong in everything checked after. */
TEST(handshake_order)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *alice = login_as(&r, "alice"), *mia = login_as(&r, "mia");
	const char *wendy = login_as(&r, "wendy");
	char req[2048];
	/* 1. no session; a session of a user who must change the password */
	refused(&r, "GET /ws/port/99 HTTP/1.0\r\nHost: " HOST "\r\n\r\n", 401, "not logged in");
	snprintf(req, sizeof req, "GET /ws/port/99 HTTP/1.0\r\nHost: " HOST "\r\n"
		 "Cookie: " WEB_COOKIE "=%s\r\n\r\n", mia);
	refused(&r, req, 403, "the password must be changed first");
	/* 2. not a port */
	static const char *notports[] = {"99", "10", "0", "01", "x", "-1"};
	for (size_t i = 0; i < sizeof notports / sizeof notports[0]; i++) {
		snprintf(req, sizeof req, "GET /ws/port/%s HTTP/1.0\r\nHost: " HOST "\r\n"
			 "Cookie: " WEB_COOKIE "=%s\r\n\r\n", notports[i], alice);
		refused(&r, req, 404, "404 page not found");
	}
	/* 3. may not watch the port */
	snprintf(req, sizeof req, "GET /ws/port/2 HTTP/1.0\r\nHost: " HOST "\r\n"
		 "Cookie: " WEB_COOKIE "=%s\r\n\r\n", wendy);
	refused(&r, req, 403, "you may not use this port");
	/* 5. Origin: none, another, another scheme */
	snprintf(req, sizeof req, "GET /ws/port/9 HTTP/1.0\r\nHost: " HOST "\r\n"
		 "Cookie: " WEB_COOKIE "=%s\r\n\r\n", alice);
	refused(&r, req, 403, "not from the SLC16's own pages");
	static const char *origins[] = {"https://evil.example", "http://" HOST,
					"https://" HOST ":443", "https://CON-NG.example"};
	for (size_t i = 0; i < sizeof origins / sizeof origins[0]; i++) {
		snprintf(req, sizeof req, "GET /ws/port/9 HTTP/1.0\r\nHost: " HOST "\r\n"
			 "Origin: %s\r\nCookie: " WEB_COOKIE "=%s\r\n\r\n", origins[i], alice);
		refused(&r, req, 403, "not from the SLC16's own pages");
	}
#define GOOD "Host: " HOST "\r\nOrigin: https://" HOST "\r\nCookie: " WEB_COOKIE "=%s\r\n"
	/* 7. the library's checks: the version */
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.0\r\n" GOOD "\r\n", alice);
	refused(&r, req, 426, "WebSocket protocol violation: handshake request must be at least "
			      "HTTP/1.1: \"HTTP/1.0\"");
	/* Connection without the token Upgrade (a plain GET) */
	static struct resp p;
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD "Connection: close\r\n\r\n",
		 alice);
	refused(&r, req, 426, "WebSocket protocol violation: Connection header \"close\" does not "
			      "contain Upgrade");
	tweb_ask(&r.w, req, &p);
	CHECK_STR(hval(&p, "Upgrade"), "websocket");
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD "Connection: close, "
		 "upgrades\r\nUpgrade: websocket\r\n\r\n", alice);
	refused(&r, req, 426, "WebSocket protocol violation: Connection header \"close, upgrades\" "
			      "does not contain Upgrade");
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD "\r\n", alice);
	refused(&r, req, 426, "WebSocket protocol violation: Connection header \"\" does not "
			      "contain Upgrade");
	/* Upgrade without websocket */
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD "Connection: keep-alive, "
		 "UPGRADE\r\nUpgrade: h2c\r\n\r\n", alice);
	refused(&r, req, 426, "WebSocket protocol violation: Upgrade header \"h2c\" does not "
			      "contain websocket");
	tweb_ask(&r.w, req, &p);
	CHECK_STR(hval(&p, "Upgrade"), "websocket");
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD "Connection: Upgrade\r\n\r\n",
		 alice);
	refused(&r, req, 426, "WebSocket protocol violation: Upgrade header \"\" does not contain "
			      "websocket");
	/* not GET (HEAD reaches a GET route): 405, the head alone */
	snprintf(req, sizeof req, "HEAD /ws/port/1 HTTP/1.1\r\n" GOOD "Connection: Upgrade\r\n"
		 "Upgrade: WebSocket\r\n\r\n", alice);
	tweb_ask(&r.w, req, &p);
	CHECK_INT(p.status, 405);
	CHECK_INT(p.body_len, 0);
	static const char not_get[] = "WebSocket protocol violation: handshake request method is "
				      "not GET but \"HEAD\"\n";
	char cl[16];
	snprintf(cl, sizeof cl, "%zu", sizeof not_get - 1);
	CHECK_STR(hval(&p, "Content-Length"), cl);
#define UPG "Connection: close, upgrade\r\nUpgrade: websocket\r\n"
	/* the version of the protocol */
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD UPG "\r\n", alice);
	refused(&r, req, 400, "unsupported WebSocket protocol version (only 13 is supported): "
			      "\"\"");
	tweb_ask(&r.w, req, &p);
	CHECK_STR(hval(&p, "Sec-Websocket-Version"), "13");
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD UPG
		 "Sec-WebSocket-Version: 8\r\n\r\n", alice);
	refused(&r, req, 400, "unsupported WebSocket protocol version (only 13 is supported): "
			      "\"8\"");
#define V13 "Sec-WebSocket-Version: 13\r\n"
	/* the key: missing, twice, not 16 bytes of base64 */
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD UPG V13 "\r\n", alice);
	refused(&r, req, 400, "WebSocket protocol violation: missing Sec-WebSocket-Key");
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD UPG V13
		 "Sec-WebSocket-Key: " KEY "\r\nSec-WebSocket-Key: " KEY "\r\n\r\n", alice);
	refused(&r, req, 400, "WebSocket protocol violation: multiple Sec-WebSocket-Key headers");
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD UPG V13
		 "Sec-WebSocket-Key: c2hvcnQ=\r\n\r\n", alice);
	refused(&r, req, 400, "WebSocket protocol violation: invalid Sec-WebSocket-Key "
			      "\"c2hvcnQ=\", must be a 16 byte base64 encoded string");
	CHECK_INT(terms(&r), 0);
	CHECK_INT(attached(&r, 1, NULL), 0);
	/* then 101: no subprotocol, no compression, whatever is offered */
	snprintf(req, sizeof req, "GET /ws/port/1 HTTP/1.1\r\n" GOOD UPG V13
		 "Sec-WebSocket-Key: " KEY "\r\nSec-WebSocket-Protocol: chat\r\n"
		 "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
		 "X-Forwarded-For: 192.0.2.9, 203.0.113.5\r\n\r\n", alice);
	struct wsc w;
	CHECK_INT(ws_open_req(&r, &w, req, strlen(req)), 101);
	static const char head[] =
		"HTTP/1.1 101 Switching Protocols\r\n" TWEB_CSP
		"X-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\n" HTTP_GUARD_HEADERS
		"Cache-Control: no-store\r\nConnection: Upgrade\r\n"
		"Sec-Websocket-Accept: " ACCEPT "\r\nUpgrade: websocket\r\n\r\n";
	CHECK(w.c.got.len >= sizeof head - 1 && memcmp(w.c.got.p, head, sizeof head - 1) == 0);
	CHECK_INT(terms(&r), 1);
	const char *via;
	CHECK_INT(attached(&r, 1, &via), 1);
	CHECK_STR(via, "web");
	CHECK_STR(last_audit(&r), "alice 203.0.113.5 terminal on port 1");
	/* a terminal is not one of webd's connections (ruling C-11) */
	CHECK_INT(webd_conns(&r.ctx), 0);
	/* the browser goes: the client leaves the port */
	ws_close(&w);
	for (int i = 0; i < 100 && terms(&r) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(terms(&r), 0);
	CHECK_INT(attached(&r, 1, NULL), 0);
	rig_down(&r);
}

/* ---- typing and output ---- */

TEST(typing_reaches_device)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 2, login_as(&r, "alice")) == 101);
	ws_send(&w, WS_BINARY, "hello\r", 6);
	/* fragments joined; a ping between them */
	ws_send_frame(&w, false, WS_BINARY, "wor", 3);
	ws_send(&w, WS_PING, "", 0);
	ws_send_frame(&w, true, WS_CONT, "ld\r", 3);
	struct buf got = {0};
	device_wants(&r, 2, &got, "hello\rworld\r");
	CHECK_STR(buf_str(&got), "hello\rworld\r");
	buf_free(&got);
	ws_close(&w);
	rig_down(&r);
}

TEST(output_binary_frames)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "alice");
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, tok) == 101);
	device_says(&r, 1, "login: ");
	WS_UNTIL(&r, &w, bin_has(&w, "login: "));
	CHECK(w.bin.len == 7 && memcmp(w.bin.p, "login: ", 7) == 0);
	device_says(&r, 1, "more");
	WS_UNTIL(&r, &w, bin_has(&w, "more"));
	CHECK(w.nbin >= 2);
	CHECK_INT(w.ntext, 0);
	/* the next one gets the scrollback first */
	struct wsc w2;
	REQUIRE(ws_open(&r, &w2, 1, tok) == 101);
	WS_UNTIL(&r, &w2, w2.bin.len >= 11);
	CHECK(w2.bin.len == 11 && memcmp(w2.bin.p, "login: more", 11) == 0);
	CHECK_INT(attached(&r, 1, NULL), 2);
	ws_close(&w);
	ws_close(&w2);
	rig_down(&r);
}

TEST(break_frame)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	int fd = hub_device_fd(r.hubs[0]);
	int from = t_nioctls;
	/* other texts are ignored */
	ws_send(&w, WS_TEXT, "Break", 5);
	ws_send(&w, WS_TEXT, "break ", 6);
	ws_send(&w, WS_TEXT, "brea", 4);
	CHECK_INT(device_got(&r, 1), 0);
	CHECK_INT(t_find_ioctl(fd, TIOCSBRK, from), -1);
	ws_send(&w, WS_TEXT, "break", 5);
	for (int i = 0; i < 200 && t_find_ioctl(fd, TIOCSBRK, from) < 0; i++)
		loop_once(r.l, 2);
	CHECK(t_find_ioctl(fd, TIOCSBRK, from) >= 0);
	CHECK_INT(device_got(&r, 1), 0);
	CHECK_INT(t_find_ioctl(fd, TIOCMBIC, from), -1);
	ws_send(&w, WS_TEXT, "dtr", 3);
	for (int i = 0; i < 200 && t_find_ioctl(fd, TIOCMBIC, from) < 0; i++)
		loop_once(r.l, 2);
	CHECK(t_find_ioctl(fd, TIOCMBIC, from) >= 0);
	WS_UNTIL(&r, &w, bin_has(&w, "[DTR dropped by alice]"));
	CHECK(bin_has(&w, "\r\n[DTR dropped by alice]\r\n"));
	CHECK_INT(terms(&r), 1);
	ws_close(&w);
	rig_down(&r);
}

TEST(watcher_dropped)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "wendy")) == 101);
	const char *via;
	CHECK_INT(attached(&r, 1, &via), 1);
	CHECK_STR(via, "web, watching");
	int fd = hub_device_fd(r.hubs[0]);
	int from = t_nioctls;
	ws_send(&w, WS_BINARY, "rm -rf /\r", 9);
	ws_send(&w, WS_TEXT, "break", 5);
	ws_send(&w, WS_TEXT, "dtr", 3);
	CHECK_INT(device_got(&r, 1), 0);
	CHECK_INT(t_find_ioctl(fd, TIOCSBRK, from), -1);
	CHECK_INT(t_find_ioctl(fd, TIOCMBIC, from), -1);
	/* the watcher still sees the device */
	device_says(&r, 1, "prompt$ ");
	WS_UNTIL(&r, &w, bin_has(&w, "prompt$ "));
	CHECK(bin_has(&w, "prompt$ "));
	CHECK(!w.closed);
	CHECK_INT(terms(&r), 1);
	ws_close(&w);
	rig_down(&r);
}

/* ---- the attach refusals ---- */

static void check_refused_1013(struct rig *r, struct wsc *w, const char *reason)
{
	WS_UNTIL(r, w, w->closed && w->c.eof);
	CHECK(w->closed);
	CHECK_INT(w->code, 1013);
	CHECK_STR(w->reason, reason);
	CHECK(w->c.eof); /* closed at once */
	CHECK_INT(w->bin.len, 0);
}

TEST(ninth_on_port_1013)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct client *held[HUB_MAX_CLIENTS];
	char err[128];
	for (int i = 0; i < HUB_MAX_CLIENTS; i++)
		REQUIRE(hub_attach(r.hubs[0], "bob", "ssh", false, &held[i], err, sizeof err) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	check_refused_1013(&r, &w, "the port already has 8 people attached");
	CHECK_INT(terms(&r), 0);
	CHECK_INT(attached(&r, 1, NULL), HUB_MAX_CLIENTS);
	ws_close(&w);
	for (int i = 0; i < HUB_MAX_CLIENTS; i++)
		hub_detach(held[i]);
	/* a port turned off */
	struct portcfg off;
	portcfg_default(&off);
	off.off = true;
	REQUIRE(hub_configure(r.hubs[1], &off, "admin", err, sizeof err) == 0);
	REQUIRE(ws_open(&r, &w, 2, login_as(&r, "alice")) == 101);
	check_refused_1013(&r, &w, "this port is turned off");
	CHECK_INT(terms(&r), 0);
	ws_close(&w);
	rig_down(&r);
}

TEST(terminal_cap_1013)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "alice");
	struct wsc w[WEB_TERMS_MAX + 1];
	for (int i = 0; i < WEB_TERMS_MAX; i++)
		REQUIRE(ws_open(&r, &w[i], i + 1, tok) == 101);
	CHECK_INT(terms(&r), WEB_TERMS_MAX);
	CHECK_INT(webd_conns(&r.ctx), 0);
	enum { X = WEB_TERMS_MAX, XPORT = WEB_TERMS_MAX + 1, LAST = WEB_TERMS_MAX - 1 };
	REQUIRE(ws_open(&r, &w[X], XPORT, tok) == 101);
	check_refused_1013(&r, &w[X], "the unit already has 4 web terminals open");
	CHECK_INT(attached(&r, XPORT, NULL), 0);
	ws_close(&w[X]);
	for (int i = 0; i < WEB_TERMS_MAX; i++)
		CHECK(!w[i].closed && !w[i].c.eof);
	/* one goes: there is room again */
	ws_close(&w[LAST]);
	for (int i = 0; i < 100 && terms(&r) == WEB_TERMS_MAX; i++)
		loop_once(r.l, 2);
	CHECK_INT(terms(&r), WEB_TERMS_MAX - 1);
	REQUIRE(ws_open(&r, &w[X], XPORT, tok) == 101);
	spin(&r, 10);
	CHECK(!w[X].closed);
	CHECK_INT(attached(&r, XPORT, NULL), 1);
	for (int i = 0; i < WEB_TERMS_MAX + 1; i++)
		if (i != LAST)
			ws_close(&w[i]);
	rig_down(&r);
}

/* What the unit has left, made up (kB; -1: it cannot be told); NULL's own again: mem_real. */
static const char *mem_was;

static void mem_is(long kb)
{
	static char p[2300];
	char text[80];
	if (mem_was == NULL)
		mem_was = sysproc_meminfo;
	snprintf(p, sizeof p, "%s/meminfo", t_tmpdir());
	snprintf(text, sizeof text, "MemTotal: 48000 kB\nMemAvailable: %ld kB\n", kb);
	put(p, text, kb < 0 ? 0 : strlen(text), 0600);
	sysproc_meminfo = p;
}

static void mem_real(void)
{
	sysproc_meminfo = mem_was;
}

/* A unit short of memory: as the attach server's (test_attach.c). */
TEST(short_of_memory_1013)
{
	struct rig r;
	struct wsc w[4];
	static const char no[] = "the unit is short of memory: no new session now; close one, or try again in a minute";
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "alice"), *adm = login_as(&r, "admin");
	mem_is(SYSPROC_SESSION_KB);
	REQUIRE(ws_open(&r, &w[0], 1, tok) == 101);
	mem_is(SYSPROC_SESSION_KB - 1);
	REQUIRE(ws_open(&r, &w[1], 2, tok) == 101);
	check_refused_1013(&r, &w[1], no);
	REQUIRE(ws_open(&r, &w[2], 2, adm) == 101);
	mem_is(SYSPROC_ADMIN_KB - 1);
	REQUIRE(ws_open(&r, &w[3], 2, adm) == 101);
	check_refused_1013(&r, &w[3], no);
	spin(&r, 10);
	CHECK(!w[0].closed && !w[2].closed);
	CHECK_INT(terms(&r), 2);
	for (int i = 0; i < 4; i++)
		ws_close(&w[i]);
	mem_real();
	rig_down(&r);
}

/* ---- slow readers, big messages ---- */

/* A browser that stops reading while its port streams is dropped by the hub: what was
 * queued, then 1008 with the hub's text; the other terminal gets everything and the loop
 * never waits (the device is read throughout). */
TEST(ws_slow_reader)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "alice");
	struct wsc slow, fast;
	REQUIRE(ws_open(&r, &slow, 1, tok) == 101);
	REQUIRE(ws_open(&r, &fast, 1, tok) == 101);
	REQUIRE(attached(&r, 1, NULL) == 2);
	/* more than the slow one's socket and the hub's queue hold together */
	enum { N = 1 << 20 };
	unsigned char *data = malloc(N);
	REQUIRE(data != NULL);
	pattern(data, N, 7);
	size_t off = 0;
	int idle = 0;
	while (off < N && idle < 2000) {
		ssize_t k = write(r.p[0].m, data + off, N - off > 4096 ? 4096 : N - off);
		if (k > 0)
			off += (size_t)k;
		loop_once(r.l, k > 0 ? 0 : 2);
		cli_read(&fast.c);
		ws_parse(&fast);
		idle = k > 0 ? 0 : idle + 1;
	}
	CHECK_INT(off, N);
	CHECK_INT(attached(&r, 1, NULL), 1); /* the slow one is out of the hub */
	WS_UNTIL(&r, &fast, fast.bin.len >= N);
	CHECK(fast.bin.len == N && memcmp(fast.bin.p, data, N) == 0);
	CHECK(!fast.closed);
	/* the slow one reads at last: a part of the stream, then the close */
	WS_UNTIL(&r, &slow, slow.closed);
	CHECK(slow.closed);
	CHECK_INT(slow.code, 1008);
	CHECK_STR(slow.reason, "dropped: not reading the device's output fast enough");
	CHECK(slow.bin.len > 0 && slow.bin.len < N);
	CHECK(memcmp(slow.bin.p, data, slow.bin.len) == 0);
	CHECK(!slow.after_close);
	/* its close answered: the connection ends */
	ws_send_close(&slow, 1000, "");
	WS_UNTIL(&r, &slow, slow.c.eof);
	CHECK(slow.c.eof);
	CHECK_INT(terms(&r), 1);
	free(data);
	ws_close(&slow);
	ws_close(&fast);
	rig_down(&r);
}

/* A socket that takes nothing of a frame for 30 s: the connection is dropped (no close). */
TEST(write_stall_30s)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	/* more than the socket holds (WEBD_SNDBUF, doubled), less than it and the queue */
	enum { N = 200 << 10 };
	unsigned char *data = malloc(N);
	REQUIRE(data != NULL);
	pattern(data, N, 1);
	size_t off = 0;
	for (int idle = 0; off < N && idle < 200;) {
		ssize_t k = write(r.p[0].m, data + off, N - off > 4096 ? 4096 : N - off);
		if (k > 0)
			off += (size_t)k;
		loop_once(r.l, k > 0 ? 0 : 2);
		idle = k > 0 ? 0 : idle + 1;
	}
	CHECK_INT(off, N);
	spin(&r, 20);
	CHECK_INT(attached(&r, 1, NULL), 1);
	advance(&r, WEB_WRITE_MS - 1);
	CHECK_INT(terms(&r), 1);
	advance(&r, 1);
	CHECK_INT(terms(&r), 0);
	CHECK_INT(attached(&r, 1, NULL), 0);
	WS_UNTIL(&r, &w, w.c.eof);
	CHECK(w.c.eof && !w.closed);
	CHECK(w.bin.len > 0 && w.bin.len < N && memcmp(w.bin.p, data, w.bin.len) == 0);
	free(data);
	ws_close(&w);
	rig_down(&r);
}

/* A 64 KiB message reaches the device whole and in order, given to the hub in pieces of at
 * most 4096 bytes: the device reads nothing at first, so the hub's queue fills and the
 * terminal waits for CLIENT_ROOM. */
TEST(big_message_chunked)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	enum { N = WS_READ_MAX };
	unsigned char *data = malloc(N + 4), *got = malloc(N + 4);
	REQUIRE(data != NULL && got != NULL);
	pattern(data, N, 3);
	memcpy(data + N, "TAIL", 4);
	atomic_store(&t_watch_max, 0);
	atomic_store(&t_watch_first, 0);
	atomic_store(&t_watch_fd, hub_device_fd(r.hubs[0]));
	ws_send(&w, WS_BINARY, data, N);
	ws_send(&w, WS_BINARY, "TAIL", 4);
	spin(&r, 50); /* the device reads nothing meanwhile */
	size_t recvd = 0;
	for (int idle = 0; recvd < N + 4 && idle < 2000;) {
		ssize_t k = read(r.p[0].m, got + recvd, N + 4 - recvd);
		if (k > 0)
			recvd += (size_t)k;
		idle = k > 0 ? 0 : idle + 1;
		loop_once(r.l, k > 0 ? 0 : 2);
	}
	CHECK_INT(recvd, N + 4);
	CHECK(recvd == N + 4 && memcmp(got, data, N + 4) == 0);
	/* the first write is a piece's; none passes what the hub's queue holds */
	CHECK_INT(atomic_load(&t_watch_first), WEB_PIECE);
	CHECK(atomic_load(&t_watch_max) <= HUB_DEVQ_MAX);
	CHECK_INT(terms(&r), 1);
	CHECK(!w.closed);
	free(data);
	free(got);
	ws_close(&w);
	rig_down(&r);
}

/* 65537 bytes in a message: 1009. */
TEST(read_limit_1009)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	unsigned char *data = calloc(1, WS_READ_MAX + 1);
	REQUIRE(data != NULL);
	ws_send_frame(&w, false, WS_BINARY, data, 1);
	ws_send(&w, WS_CONT, data, WS_READ_MAX);
	WS_UNTIL(&r, &w, w.closed);
	CHECK_INT(w.code, 1009);
	CHECK_STR(w.reason, "read limited at 65537 bytes");
	CHECK_INT(attached(&r, 1, NULL), 0);
	CHECK_INT(device_got(&r, 1), 0);
	/* no close from the browser: WEB_CLOSE_MS, then the end */
	advance(&r, WEB_CLOSE_MS - 1);
	CHECK_INT(terms(&r), 1);
	advance(&r, 1);
	CHECK_INT(terms(&r), 0);
	WS_UNTIL(&r, &w, w.c.eof);
	CHECK(w.c.eof);
	free(data);
	ws_close(&w);
	rig_down(&r);
}

/* ---- the checks while open ---- */

/* Wait for the close; check it; answer it; the connection ends and the port is free. */
static void check_closed(struct rig *r, struct wsc *w, int code, const char *reason)
{
	WS_UNTIL(r, w, w->closed);
	CHECK(w->closed);
	CHECK_INT(w->code, code);
	CHECK_STR(w->reason, reason);
	ws_send_close(w, code, "");
	WS_UNTIL(r, w, w->c.eof);
	CHECK(w->c.eof);
	CHECK_INT(terms(r), 0);
}

TEST(recheck_logged_out)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	/* the password changed elsewhere (con-users): the session's stamp no longer holds */
	static const char changed[] =
		"{\"users\":["
		"{\"name\":\"alice\",\"hash\":\"$6$b$other\",\"role\":\"user\",\"uid\":2001,\"ports\":null}"
		"],\"next_uid\":2005}\n";
	write_users(&r, changed);
	advance(&r, WEB_RECHECK_MS - 1);
	spin(&r, 5);
	CHECK(!w.closed);
	CHECK_INT(attached(&r, 1, NULL), 1);
	advance(&r, 1);
	check_closed(&r, &w, 1008, "logged out");
	CHECK_INT(attached(&r, 1, NULL), 0);
	ws_close(&w);
	rig_down(&r);
}

/* Each frame checks the session first, a watcher's too. */
TEST(frame_checks_session)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "wendy");
	char keep[SESSION_TOKEN_LEN + 1];
	snprintf(keep, sizeof keep, "%s", tok);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, keep) == 101);
	sessions_end(r.ctx.sessions, keep);
	ws_send(&w, WS_PING, "x", 1); /* control frames are not messages */
	WS_UNTIL(&r, &w, w.npongs == 1);
	CHECK(!w.closed);
	ws_send(&w, WS_BINARY, "x", 1);
	check_closed(&r, &w, 1008, "logged out");
	ws_close(&w);
	rig_down(&r);
}

TEST(taken_away)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w, wa;
	REQUIRE(ws_open(&r, &w, 2, login_as(&r, "carol")) == 101);
	REQUIRE(ws_open(&r, &wa, 2, login_as(&r, "alice")) == 101);
	static const char changed[] =
		"{\"users\":["
		"{\"name\":\"alice\",\"hash\":\"$6$a$alice\",\"role\":\"user\",\"uid\":2001,\"ports\":null},"
		"{\"name\":\"carol\",\"hash\":\"$6$a$carol\",\"role\":\"user\",\"uid\":2002,\"ports\":[1]}"
		"],\"next_uid\":2005}\n";
	write_users(&r, changed);
	advance(&r, WEB_RECHECK_MS);
	WS_UNTIL(&r, &w, w.closed);
	CHECK_INT(w.code, 1008);
	CHECK_STR(w.reason, "you may no longer use this port");
	CHECK(!wa.closed);
	CHECK_INT(attached(&r, 2, NULL), 1);
	ws_close(&w);
	ws_close(&wa);
	rig_down(&r);
}

TEST(only_watch_now)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w, ww;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "carol")) == 101);
	REQUIRE(ws_open(&r, &ww, 1, login_as(&r, "wendy")) == 101);
	static const char changed[] =
		"{\"users\":["
		"{\"name\":\"carol\",\"hash\":\"$6$a$carol\",\"role\":\"user\",\"uid\":2002,\"ports\":[2],\"watch\":[1]},"
		"{\"name\":\"wendy\",\"hash\":\"$6$a$wendy\",\"role\":\"user\",\"uid\":2003,\"ports\":[],\"watch\":[1]}"
		"],\"next_uid\":2005}\n";
	write_users(&r, changed);
	advance(&r, WEB_RECHECK_MS);
	WS_UNTIL(&r, &w, w.closed);
	CHECK_INT(w.code, 1008);
	CHECK_STR(w.reason, "you may now only watch this port: reconnect");
	/* a watcher who may still watch stays */
	spin(&r, 10);
	CHECK(!ww.closed);
	ws_close(&w);
	ws_close(&ww);
	rig_down(&r);
}

TEST(disconnected_by)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	device_says(&r, 1, "$ ");
	WS_UNTIL(&r, &w, bin_has(&w, "$ "));
	struct hub_presence pr[HUB_MAX_CLIENTS];
	REQUIRE(hub_list(r.hubs[0], pr) == 1);
	REQUIRE(hub_disconnect(r.hubs[0], pr[0].id, "bob") == 0);
	WS_UNTIL(&r, &w, w.closed);
	static const char want[] = "$ \r\n[disconnected by bob]\r\n";
	CHECK(w.bin.len == sizeof want - 1 && memcmp(w.bin.p, want, w.bin.len) == 0);
	check_closed(&r, &w, 1008, "disconnected");
	ws_close(&w);
	rig_down(&r);
}

/* ---- ping, pong and close ---- */

TEST(ping_pong)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	ws_send(&w, WS_PING, "hi there", 8);
	WS_UNTIL(&r, &w, w.npongs == 1);
	CHECK_STR(w.pong, "hi there");
	ws_send(&w, WS_PONG, "unasked", 7); /* ignored */
	spin(&r, 10);
	CHECK(!w.closed);
	CHECK_INT(terms(&r), 1);
	ws_close(&w);
	rig_down(&r);
}

/* Ruling R7: a ping every 50 s keeps lighttpd's read side open (the browser answers). */
TEST(server_ping_50s)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	advance(&r, WEB_PING_MS - 1);
	spin(&r, 10);
	CHECK_INT(w.npings, 0);
	advance(&r, 1);
	WS_UNTIL(&r, &w, w.npings == 1);
	CHECK_INT(w.npings, 1);
	ws_send(&w, WS_PONG, "", 0);
	advance(&r, WEB_PING_MS);
	WS_UNTIL(&r, &w, w.npings == 2);
	CHECK_INT(w.npings, 2);
	CHECK(!w.closed);
	CHECK_INT(w.nbin, 0);
	ws_close(&w);
	rig_down(&r);
}

/* The browser closes: its close is answered with its code and reason, the client leaves. */
TEST(browser_close)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	ws_send_close(&w, 1001, "going away");
	WS_UNTIL(&r, &w, w.c.eof);
	CHECK(w.closed);
	CHECK_INT(w.code, 1001);
	CHECK_STR(w.reason, "going away");
	CHECK_INT(terms(&r), 0);
	CHECK_INT(attached(&r, 1, NULL), 0);
	ws_close(&w);
	rig_down(&r);
}

/* A protocol error: 1002, the client leaves at once. */
TEST(protocol_error_1002)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	struct wsc w;
	REQUIRE(ws_open(&r, &w, 1, login_as(&r, "alice")) == 101);
	static const unsigned char unmasked[] = {0x82, 0x01, 'x'};
	cli_send(&w.c, (const char *)unmasked, sizeof unmasked);
	WS_UNTIL(&r, &w, w.closed);
	CHECK_INT(w.code, 1002);
	CHECK_INT(attached(&r, 1, NULL), 0);
	CHECK_INT(device_got(&r, 1), 0);
	ws_close(&w);
	for (int i = 0; i < 100 && terms(&r) > 0; i++)
		loop_once(r.l, 2);
	CHECK_INT(terms(&r), 0);
	rig_down(&r);
}

/* web_close with terminals open: each closed and freed (the sanitizers see the rest). */
TEST(close_with_terminals_open)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "alice");
	struct wsc w[3];
	for (int i = 0; i < 3; i++)
		REQUIRE(ws_open(&r, &w[i], i + 1, tok) == 101);
	device_says(&r, 1, "x");
	web_close(&r.ctx);
	CHECK(r.ctx.terms == NULL);
	for (int i = 0; i < 3; i++) {
		CHECK_INT(attached(&r, i + 1, NULL), 0);
		WS_UNTIL(&r, &w[i], w[i].c.eof);
		CHECK(w[i].c.eof);
		ws_close(&w[i]);
	}
	rig_down(&r);
}

/* ---- terminals while the flash stands still ---- */

static atomic_bool flash_stopped, flash_reached;

static void flash_step(void *arg, const char *what, const char *path)
{
	(void)arg;
	(void)path;
	if (strcmp(what, "audit") != 0)
		return;
	atomic_store(&flash_reached, true);
	while (atomic_load(&flash_stopped))
		usleep(1000);
}

/* carol opens and closes terminals without end meanwhile: the first are recorded, the others
 * counted under carol's name and the port's. */
TEST(terminals_in_a_stall)
{
	struct rig r;
	REQUIRE(rig_up(&r) == 0);
	const char *tok = login_as(&r, "carol");
	struct saver *sv = saver_new(r.l);
	REQUIRE(sv != NULL);
	atomic_store(&flash_stopped, true);
	atomic_store(&flash_reached, false);
	safefile_set_step(flash_step, NULL);
	audit_set_saver(r.audit, sv);
	audit_record(r.audit, AUDIT_ADMIN, "x", "", "first");
	while (!atomic_load(&flash_reached))
		usleep(1000);
	for (int k = 0; k < 20; k++) {
		struct wsc w;
		CHECK_INT(ws_open(&r, &w, 1, tok), 101);
		ws_close(&w);
		for (int i = 0; i < 1000 && terms(&r) > 0; i++)
			loop_once(r.l, 2);
	}
	atomic_store(&flash_stopped, false);
	audit_set_saver(r.audit, NULL);
	safefile_set_step(NULL, NULL);
	char *log = slurp(r.auditlog, NULL);
	REQUIRE(log != NULL);
	int n = 0;
	for (const char *q = log; (q = strstr(q, " terminal on port 1\n")) != NULL; q++)
		n++;
	CHECK_INT(n, AUDIT_PORT_LINES);
	char want[80];
	snprintf(want, sizeof want, " carol - %d more lines about port 1 (", 20 - AUDIT_PORT_LINES);
	CHECK(strstr(log, want) != NULL);
	free(log);
	saver_free(sv);
	rig_down(&r);
}
