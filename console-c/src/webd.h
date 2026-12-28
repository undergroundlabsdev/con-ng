/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * webd: the web UI's server behind lighttpd (contracts W §1, §10), on the event loop: a Unix
 * socket lighttpd's mod_proxy connects to, one HTTP/1.1 request per connection, the Go
 * service's routes and wrappers (W/web.go Handler, Go 1.27's ServeMux) in a table the caller
 * gives.
 *
 * A connection, in order:
 *
 *   - its send buffer is set to WEBD_SNDBUF (the kernel doubles it, for its own overhead):
 *     what waits in the kernel for lighttpd stays small on a 64 MB unit (ruling C-28; a web
 *     terminal keeps the connection, and so the size);
 *   - the 17th at once (WEBD_CONNS_MAX) is closed at accept. A connection a route takes
 *     (web_upgrade: the terminal's WebSocket) is webd's no more and does not count (ruling
 *     C-11): web_term bounds those itself (WEB_TERMS_MAX, ruling R6), so what lighttpd can
 *     hold open to con-consoled is at most 16 requests and 4 terminals;
 *   - the request, head and body, must come within HTTP_HEADER_MS of the connection's start
 *     (a route's own deadline_ms for its body, the restore's: also from the start), else
 *     the connection is closed without an answer (a head that never ends, a body shorter
 *     than its Content-Length: no call);
 *   - a head http_parse_head refuses is answered with its status (400, 431, 505), Go's text
 *     as the body ("400 Bad Request", "431 Request Header Fields Too Large", "505 HTTP
 *     Version Not Supported: unsupported protocol version");
 *   - Transfer-Encoding present: 411 "411 Length Required" (Go would take a chunked body;
 *     lighttpd sends Content-Length but for a chunked body still coming when it starts the
 *     request, W §10, which no browser sends: a deliberate difference);
 *   - a Content-Length that is not a number (or several that differ): 400;
 *   - a path Go's ServeMux would clean ("//api/me", "/api/../api/me"): 307 to the cleaned
 *     path, the query kept (W §1.1; lighttpd cleans paths first, so its traffic never gets
 *     this);
 *   - the first route whose method and pattern match (a table must not hold two patterns
 *     that match the same request: Go would take the more specific, this takes the first);
 *     none: the catch-all (W §1.1: 303 to /login when not logged in, else 404 "404 page not
 *     found");
 *   - the route's wrapper (W §1.2, in its order of checks); then, if route.origin, the
 *     Origin check (W §2.5) answered 403 {"error":"not from the SLC16's own pages"} (routes
 *     with another text check web_same_origin themselves);
 *   - the body: a route with body_max 0 takes none (a body sent is not read); else a
 *     Content-Length over body_max is 413 {"error":"too large"} (the route's own, W §1.1);
 *     a body over WEBD_BIG_BODY (the settings restore's upload) while another such body is
 *     held anywhere in the service (ctx->big_held: being read here, or taken by a route
 *     until it calls web_big_release) is 429 "The unit is busy. Try again in a moment."
 *     (JSON for the api routes, text for the others; ruling D-11); all these from the head,
 *     the wrappers' too, so nothing of a refused body is allocated (what the peer still
 *     sends is read and dropped through a small buffer while the answer drains, below);
 *     then the body is read whole before the call;
 *   - the route's function, which answers with one of the reply functions, or defers, or
 *     takes the connection (web_upgrade). One that returns having done none of these
 *     answers 200 with no body (as a Go handler that writes nothing). A deferred call is
 *     answered by web_resume, or after WEBD_DEFER_MS without one by the backstop: 500
 *     "the password check did not finish", or the call's own text (late) (ruling C-12: a resume that never comes must not
 *     hold a connection for ever);
 *   - the answer is written: the socket may take it slowly, but WEBD_WRITE_MS without a byte
 *     taken ends the connection (each send that makes progress starts that time again), and
 *     so does WEBD_ANSWER_MS from the reply on (ruling C-31: a 1 MiB port-log read reaches a
 *     slow browser, and the reader's slot it holds, C-25, is still bounded); then the
 *     writing side is shut, and what the peer still sends read and dropped until it closes
 *     (at most WEBD_DRAIN_MS), so that a request answered before its body was read still
 *     gets its answer.
 *
 * Who is logged in: a request with the proof that the cookie __Host-con-ng is its browser's
 * own (guard.h; without one it is nobody's, and a page's address gets the loader page). The
 * cookie's value is given to ctx->session_user, which
 * names the user or says NULL (web_open sets it to web_session_user, over the session
 * table; webd's own tests use a stub). The user's role, must_change and access to the ports
 * come from the store at each request.
 *
 * A connection's buffers, and its own record (copies of the session's token and the user's
 * name), are wiped when it ends: the request may hold a password (a login form), the answer
 * a session's cookie.
 *
 * Every response carries W §2.6's headers (http_head); paths not under /static/ have
 * Cache-Control: no-store.
 */
#ifndef CONSOLE_C_WEBD_H
#define CONSOLE_C_WEBD_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <time.h>

#include "audit.h"
#include "cryptocfg.h"
#include "gojson.h"
#include "http.h"
#include "hub.h"
#include "limiter.h"
#include "loop.h"
#include "portlog.h"
#include "power.h"
#include "users.h"

#define WEBD_SOCKET "/run/con-ng/web/web.sock"
#define WEBD_MODE 0666           /* access is the directory's (consoled:lighttpd 0750) */
#define WEBD_CONNS_MAX 16        /* connections from lighttpd at once (ruling R6) */
/* The calls that wait for something (web_hold), of the WEBD_CONNS_MAX: at most
 * WEBD_HOLD_LOGINS logins, WEBD_HOLD_OTHERS of everything else, and of each kind its own
 * most. So 6 connections are always left for requests answered at once, and the logins'
 * places are never taken by anything else. */
#define WEBD_HOLD_LOGINS 2       /* webauth's checks at once (WEBAUTH_SLOTS) */
#define WEBD_HOLD_OTHERS 8
#define WEBD_HOLD_SAVES 6        /* changes of the settings, from the request to the flash */
#define WEBD_HOLD_READS 5        /* the reader thread's (LOGREAD_RUNNING + LOGREAD_WAITING) */
#define WEBD_HOLD_SEARCHES 4     /* a port's speed being found */
#define WEBD_HOLD_JOBS 3         /* helpers: tests, certificates, an enrolment, a tag change */
#define WEBD_SNDBUF 32768        /* SO_SNDBUF of each connection, terminals' too (C-28) */
#define WEBD_WRITE_MS 30000      /* for the peer to take more of an answer (C-31) */
#define WEBD_ANSWER_MS 300000    /* for an answer to be taken whole (C-31) */
#define WEBD_DRAIN_MS 2000       /* after the answer, for the peer to close */
#define WEBD_DEFER_MS 60000      /* a deferred call's backstop (ruling C-12) */
#define WEBD_HEADER_LINES 4      /* web_header lines a call may add */
#define WEBD_HEADER_LINE_MAX 512 /* bytes of one, without its CRLF */
#define WEBD_BIG_BODY 65536      /* a body larger than this: one at a time (D-11) */
#define WEBD_BUSY_TEXT "The unit is busy. Try again in a moment."
#define WEB_COOKIE "__Host-con-ng"

enum web_wrap {
	WRAP_NONE,      /* no check */
	WRAP_LOGGED_IN, /* Go's loggedIn: no session, Go's refused (webd.c) */
	WRAP_PAGE,      /* Go's page: loggedIn; must_change, 303 to /password */
	WRAP_API,       /* Go's api: no session, 401 "not logged in"; must_change, 403 "the
			   password must be changed first" (text) */
	WRAP_ADMIN,     /* api, then Go's admin: not GET and not our Origin, 403 {"error":"not
			   from the SLC16's own pages"}; not an administrator, 403 {"error":"only
			   an administrator may manage users"} */
	WRAP_MANAGE,    /* api, then Go's manage: not our Origin (any method), 403 (as admin's);
			   {n} not a port, 404 {"error":"no such port"}; not a manager of port n,
			   403 {"error":"only someone who manages the port may do that"} */
};

/* What a call waits for (web_hold). */
enum web_hold_for {
	WEB_HOLD_NONE,
	WEB_HOLD_LOGIN,
	WEB_HOLD_SAVE,
	WEB_HOLD_READ,
	WEB_HOLD_SEARCH,
	WEB_HOLD_JOB,
	WEB_HOLD_NFOR,
};

struct webd;
struct webd_ctx;
struct guard;    /* guard.h */
struct aaa;      /* aaa.h */
struct sessions; /* session.h (Task 4) */
struct webauth;  /* webauth.h (Task 4) */
struct tmpl_set; /* tmpl.h (Task 4) */
struct portmgr;  /* portmgr.h (Task 5) */
struct logread;  /* logread.h (Task 6) */
struct tags;      /* tags.h */
struct tag_ask;   /* web_tags.c */
struct web_terms; /* web_term.h (Task 7) */
struct ifaddrs;   /* <ifaddrs.h> */
struct saver;     /* saver.h */
struct restore;   /* web_settings.c */
struct mship_job; /* web_mship.c */
struct uprun;     /* uprun.h */
struct sysmgr;    /* sysmgr.h: the defined systems' ports */
struct usbmgr;    /* usbmgr.h: the USB consoles' */
struct web_systems; /* web_systems.h */
struct openings;    /* openings.h: who has a system's TCP port open */
struct web_proxy;   /* web_proxy.c */
struct web_update; /* web_update.c */

/* One request, while it is being answered. Its strings are good until the reply. */
struct web_call {
	const struct http_req *req;
	const char *user;  /* the logged-in user, NULL when not logged in */
	bool proved;       /* the request had the proof of its cookie (guard.h) */
	const char *token; /* the session cookie's value, NULL when there is none */
	char addr[64];     /* the client's address (http_forwarded_for), "-" when unknown */
	int port;          /* the pattern's {n}, when it is a port (canonical decimal, 1 ..
			      nhubs, or a defined system's number: Go's hubOf); 0 if it is not
			      one or there is none */
	const char *seg[4]; /* the pattern's other {name} values in order, unescaped */
	void *arg;          /* a deferred call's: web_defer_with's arg (the route's own) */
	const char *late;   /* a deferred call's: the backstop's text; NULL: the password check's */
	long late_ms;	    /* and its time; 0: WEBD_DEFER_MS */
	struct webd_ctx *ctx;
};

typedef void (*web_fn)(struct web_call *c);

/* A route. method: "GET" (which answers HEAD too), "POST", "PUT", "DELETE". pattern: a
 * path whose segments are literals or {name}, one segment each, never empty ({n} is the
 * port); "/{$}" matches "/" alone. body_max: the most bytes of body the route reads (0: it
 * takes none). deadline_ms: by when, from the connection's start, its body must be whole
 * (0: HTTP_HEADER_MS; the restore's upload, 1 MiB at 16 KiB/s: ruling R5). */
struct web_route {
	const char *method;
	const char *pattern;
	enum web_wrap wrap;
	bool origin;
	size_t body_max;
	web_fn fn;
	long deadline_ms;
};

/* What the server serves; the caller fills it and keeps it while the server runs. Only
 * routes, nroutes, store, nhubs and session_user are webd's own concern; the rest is for the
 * routes. */
struct webd_ctx {
	const struct web_route *routes;
	int nroutes;
	struct store *store;
	struct hub **hubs; /* port n is hubs[n - 1] */
	int nhubs;
	struct sysmgr *systems; /* the defined systems' ports, 101 to 116 (web_hub); NULL: none */
	struct offbox *offbox;  /* copies of the settings sent to a server (web_offbox); NULL: none */
	struct ldapside *ldap;  /* LDAP's background (ldapside.h); NULL: the unit has none */
	struct {
		char mark[80], user[65];
		int64_t at;
	} ldap_tested; /* web_aaa's own: the last test that went well, whose, and when */
	void (*saved)(void *arg); /* after every change that was saved (NULL: none) */
	void *saved_arg;
	struct upsmgr *ups;     /* the UPSes at NUT servers (web_ups); NULL: none is followed */
	struct usbmgr *usb;     /* the USB consoles', 201 to 216 (web_hub); NULL: a unit without USB */
	struct web_systems *systems_web; /* web_systems' own */
	struct openings *openings;	 /* who has a system's TCP port open; NULL: the unit has none of this */
	struct web_proxy *proxy_web;	 /* web_proxy's own */
	struct audit *audit;
	struct portlog *portlog;
	struct snapshots *snaps; /* what the ports showed around their alerts (snapshot.h); NULL: none is kept */
	const char *state_dir, *logs_dir, *template_dir;
	struct sessions *sessions;
	struct guard *guard; /* the proof a session's cookie needs (web_open); NULL: nobody is ever
			      * logged in */
	struct limiter *limiter;
	struct ownrate *own_changes; /* of passwords (ownrate.h) */
	struct webauth *auth;
	struct aaa *aaa; /* the outside password check; NULL: none */
	struct tmpl_set *pages; /* the four templates, loaded and checked (tmpl.h) */
	struct portmgr *ports;  /* the ports' settings (portmgr.h), over the same hubs */
	struct logread *reader; /* the port logs' reader thread (logread.h, web_open) */
	struct web_terms *terms; /* the web terminals (web_term.h, web_open) */
	/* What the unit offers (ruling R5): words split by one space, "" or NULL for none (this
	 * plan's Opengear). */
	const char *offers;
	/* The network settings (web_net.h): root's trial ("ID DEADLINE") and the confirmed
	 * settings, Go's -net-trial and -net-good; NULL: WEB_NET_TRIAL, WEB_NET_GOOD. */
	const char *net_trial, *net_good;
	/* The sockets' addresses (tests); NULL: getifaddrs, freeifaddrs. */
	int (*ifaddrs_get)(struct ifaddrs **all);
	void (*ifaddrs_free)(struct ifaddrs *all);
	/* The crypto choice in force (web_crypto.h; Go's Live), all zero to start. */
	struct cryptocfg_live crypto;
	/* What the front panel says it is doing (web_panel.h); NULL: PANEL_STATUS. */
	const char *panel_status;
	/* The settings restore (web_settings.h): the openssl program for its certificate check
	 * (NULL: SETTINGS_OPENSSL), and what is called WEB_SETTINGS_RESTART_MS after a restore's
	 * answer (Go's Restart; NULL: nothing); restart_timer is web_settings' own. */
	const char *openssl;
	void (*restart)(struct webd_ctx *ctx);
	int64_t restart_timer;
	/* Bodies over WEBD_BIG_BODY held now, in webd or by a route that took one (0 or 1). */
	int big_held;
	struct restore *restore; /* the one in hand, web_settings' own; NULL: none */
	/* The recovery store (web_recovery.h): the program that answers for its files, the
	 * files' folder, and what console-sync tells of the store, there while it is mounted
	 * (NULL: WEB_RECOVERY_PROG, _DIR, _USAGE); its processes' number now. */
	const char *recovery_prog, *recovery_dir, *recovery_usage;
	struct web_recovery *recovery;
	/* The firmware update (web_update.h): root's run-time folder (NULL: FW_RUN), the time a
	 * helper has to be there (tests; 0: WEB_UPDATE_WAIT_MS), and its own. */
	const char *update_run;
	long update_wait_ms;
	long update_silent_ms; /* for its next word (tests; 0: WEB_UPDATE_SILENT_MS) */
	struct web_update *update;
	struct pushkeep *pushed; /* the users that mothership gives (pushkeep.h); NULL: none are taken */
	struct mupdate *mupdate; /* a mothership's (mupdate.h); NULL: none */
	int (*people)(const void *arg); /* attachd_people, for mupdate; NULL: nobody */
	const void *people_arg;
	/* The restart and the shutdown (web_power.h): root's run-time folder (NULL: POWER_RUN). */
	const char *power_run;
	struct power power; /* web_power_unit */
	int restores; /* settings restores in hand, queued or running (web_settings': 0 or 1) */
	/* The mothership routes (web_mship.h): the con-uplink program, its status file and the
	 * time it has (tests; NULL, 0: the defaults); mship_job is the one running (its own). */
	const char *uplink, *uplink_status;
	const char *uplink_dir;    /* con-uplink's own directory (NULL: state_dir) */
	struct uprun *uprun; /* what runs it, as its account (uprun.h); NULL: nothing does */
	/* In the mothership socket's directory: a policy that could not be saved (mpolicy_now),
	 * and the mark by which root has the unit leave (web_mship.c). NULL: neither is there,
	 * and con-uplink itself leaves. */
	const char *policy_held, *leaving;
	const char *held_dir; /* that directory, for the settings beside the policy (msetting.h); NULL: none */
	/* The service's own record that the unit has joined (msockd.h MSOCK_JOINED), written by a
	 * join and removed by a leave. NULL: con-uplink's mothership.json says it. link_held:
	 * root's file with the reason why it keeps the link down (S70console), if it does. */
	const char *joined, *link_held;
	long uplink_ms;
	struct mship_job *mship_job;
	bool policy_saving; /* a change of the policy waits for the flash (one at a time) */
	/* Where console-sync says why the crypto choice is not in force (tls-crypto.failed,
	 * sshd-crypto.failed); NULL: WEB_CRYPTO_RUN. */
	const char *crypto_run;
	const char *host;     /* the hostname to give (tests, Go's Host); NULL: gethostname */
	const char *sys_root; /* where /proc and /sys are read (tests, Go's SysRoot); NULL: / */
	/* The user whose session token is, or NULL (no such session, or it has ended); NULL
	 * function: nobody is ever logged in. The name is copied at once. */
	const char *(*session_user)(struct webd_ctx *ctx, const char *token);
	/* A session's cookie came without its key, on a path only scripts ask for; NULL: not told. */
	void (*session_lone)(struct web_call *c);
	/* Whether an outside server decided that session's login; NULL function: none. */
	bool (*session_outside)(struct webd_ctx *ctx, const char *token);
	time_t (*now)(void); /* wall-clock time for the routes (tests); NULL: time(NULL) */
	/* The ports' tags while the unit is enrolled with a mothership (tags.h, web_open), and
	 * con-uplink's socket (NULL: WEB_UPLINK_SOCKET), of a process of the account uplink_uid
	 * (uplink_other; else this one's), with the change on its way through it
	 * (web_tags' own; NULL: none). */
	struct tags *tags;
	const char *uplink_socket;
	bool uplink_other;
	uid_t uplink_uid;
	struct tag_ask *tag_ask;
	long speed_wait_ms;  /* finding a port's speed (tests); 0: HUBSPEED_WAIT_MS */
	long defer_ms;       /* a deferred call's backstop (tests); 0: WEBD_DEFER_MS */
	/* What writes the settings (saver.h): the service's, or NULL: web_open makes one of its
	 * own, which web_close ends. */
	struct saver *saver;
	bool own_saver;
	struct loop *loop;   /* set by webd_listen */
	struct webd *srv;    /* the server's own; NULL before webd_listen */
};

/* Whether the user is an administrator now (whose lines of the activity record have no limit). */
bool web_is_admin(const struct webd_ctx *ctx, const char *user);
/* Go's MustRenew for u's session token: the password is to be changed before anything else. */
bool web_must_renew(struct webd_ctx *ctx, const struct user *u, const char *token);
/* Port n's hub: a serial port's, or a defined system's; NULL if there is no port n. */
struct hub *web_hub(const struct webd_ctx *ctx, int n);
/* Go's hidden: n is a system the user may not see, and no route tells that it is there. */
bool web_hidden(const struct webd_ctx *ctx, const char *user, int n);

/* Replies: each ends the call (a second reply is ignored). HEAD gets the head of what GET
 * would get, Content-Length included, without the body. */

/* application/json; a trailing newline added if json has none (Go's json.Encoder). */
void web_json(struct web_call *c, int status, const struct buf *json);
/* {"error":TEXT} (Go's fail; TEXT as gj_quote writes it). */
void web_fail(struct web_call *c, int status, const char *text);
/* Go's http.Error: text/plain; charset=utf-8, the text and "\n". */
void web_text(struct web_call *c, int status, const char *text);
/* text/html; charset=utf-8. */
void web_html(struct web_call *c, int status, const struct buf *page);
/* text/plain; charset=utf-8, the bytes as they are (a handler that sets the type and writes
 * them: Go's readAudit, logDay). */
void web_plain(struct web_call *c, int status, const struct buf *text);
/* web_plain, the body's buffer taken over rather than copied (text is left {0}; also when
 * the call has replied already, or text is out of memory: then 500, as web_plain): a large
 * answer (a port-log read, 1 MiB) then exists once, not twice (ruling C-26). */
void web_plain_take(struct web_call *c, int status, struct buf *text);
/* web_plain_take with the Content-Type given (the settings backup's application/gzip). */
void web_take(struct web_call *c, int status, const char *ctype, struct buf *body);
/* The status alone, no body and no Content-Type (Go's w.WriteHeader(status)); a 204 has no
 * Content-Length either (http_head). */
void web_empty(struct web_call *c, int status);
/* Go's http.Redirect to location (a path from "/", cleaned as Go cleans it, the query kept):
 * for GET and HEAD text/html; charset=utf-8, and for GET the body
 * <a href="LOCATION">STATUS TEXT</a>.\n\n; for other methods no body and no type. Control
 * bytes in location are dropped (no header line can be injected; W §11). */
void web_redirect(struct web_call *c, int status, const char *location);
/* The bytes given, as they are: a whole response, head and body (no headers added; a HEAD
 * gets them all too). */
void web_raw(struct web_call *c, const struct buf *head_and_body);

/* Call end(arg) once, when the call's answer has been taken whole by the peer (written out,
 * before the drain), or when the connection ends without that (an error, the write deadline,
 * no memory, webd_close). Set it before or after the reply, from the call's own function or
 * a resumed one; a second call replaces the first. (The port-log reads hold the reader's
 * place until then: ruling C-25.) */
void web_on_end(struct web_call *c, void (*end)(void *arg), void *arg);

/* Take the request's body over (the call's req->body is then empty): malloc'd, its length in
 * *len, the caller frees it (and wipes it, if it may hold secrets). NULL when there is none.
 * A large upload (the settings restore's 1 MiB) then exists once, in its job. A body over
 * WEBD_BIG_BODY keeps its hold on ctx->big_held: the caller calls web_big_release once it
 * has freed it (from the loop's thread). */
char *web_body_take(struct web_call *c, size_t *len);

/* A large body taken with web_body_take is gone: the next may come (ruling D-11). */
void web_big_release(struct webd_ctx *ctx);

/* Put a header line (without CRLF) on whatever reply the call sends: at most
 * WEBD_HEADER_LINES of at most WEBD_HEADER_LINE_MAX bytes; a line beyond these, or holding
 * CR, LF or NUL, is dropped. */
void web_header(struct web_call *c, const char *line);

/* Whether the request's Origin is "https://" + its Host, exactly (Go's sameOrigin, W §2.5). */
bool web_same_origin(const struct web_call *c);

/* A place for a call that is going to wait: asked for by every route that defers, before it
 * starts anything (false: no room, and the route answers 429, WEBD_BUSY_TEXT). The place is
 * the connection's until its answer has been taken whole, or it ends without one; nothing
 * gives it back by hand. Asked again for the same: true. For another: the place is changed,
 * or (false) kept as it was. */
bool web_hold(struct web_call *c, enum web_hold_for what);

/* The reply comes later (from the route's own function only): the connection waits until
 * web_resume, at most WEBD_DEFER_MS (then the backstop's 500). */
void web_defer(struct web_call *c);
/* web_defer, with c->arg = arg, and gone (NULL: none) called with arg if the call ends
 * without web_resume: the backstop fires (gone runs before its 500 is sent) or webd_close
 * frees the connection. After gone the call is not to be used: whatever holds it (a
 * password check's job) must forget it. gone is not called once web_resume has run. */
void web_defer_with(struct web_call *c, void (*gone)(void *arg), void *arg);
/* Go on with a deferred call (from the loop's thread, never from inside the route's own
 * function: there the call is not deferred yet, and this does nothing): fn runs at once,
 * and answers as a route's function would. The call may be gone when this returns: use it
 * no more. No reply function frees the connection (out of memory, it ends after the call),
 * so a function may go on using its call after replying. */
void web_resume(struct web_call *c, web_fn fn);
/* Whether the peer of a deferred call has closed the connection (lighttpd, when its client
 * has gone): nobody will read the answer. A deferred call is not told of it. */
bool web_peer_gone(const struct web_call *c);

/* Take the connection (Task 7's WebSocket): its descriptor into *fd, out of the loop and no
 * longer webd's (the caller closes it); the call ends without a reply. 0, or -1 (nothing
 * changed) if the call has replied already or bytes beyond the head were read (a client
 * that did not wait for the handshake's answer). */
int web_upgrade(struct web_call *c, int *fd);
/* Hand the connection to another process: give gets its descriptor, what of the body was read
 * with the head and arg, and starts the process. 0 from it: the call ends without a reply and
 * the connection, now the process's, is closed here; else nothing has changed (the route
 * still answers). For a route with body_max 0, from its own function only; what give answered,
 * or -1 if the call has replied already. */
int web_handoff(struct web_call *c, int (*give)(int fd, const char *early, size_t n, void *arg),
		void *arg);
/* The request's Content-Length (0: none). */
unsigned long long web_length(const struct web_call *c);

/* Listen at path (WEBD_MODE, unixsock_listen's rules) and serve on l. 0, or -1 with the text
 * in err. */
int webd_listen(struct loop *l, const char *path, struct webd_ctx *ctx, char *err,
		size_t errlen);

/* Stop: every connection is closed (a deferred call's too, its gone hook called first;
 * whatever would resume it should be stopped before: web_close's order), the socket closed
 * and its file removed. */
void webd_close(struct webd_ctx *ctx);

/* The connections open, in any state (tests). */
int webd_conns(const struct webd_ctx *ctx);
/* The places held for what (tests). */
int webd_held(const struct webd_ctx *ctx, enum web_hold_for what);

#endif
