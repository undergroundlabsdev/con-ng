/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * openings: who may use the systems that are reached through a TCP port of this unit, as the Go
 * service's console/internal/proxy (openings.go), with its texts: a click makes an opening (this
 * login, this system, these addresses, this time), and only while there is one does the port listen.
 * The bytes go through two programs of their own (console-c/webproxy), which this one tells what is
 * open; nothing of them comes here (docs/superpowers/specs/2026-12-24-tls-proxy-and-login-guard-design.md,
 * B3, B4, B6 and B7).
 *
 * All of it is the loop's thread's, and nothing waits: an answer comes by a callback, never from
 * inside the call that asked. What Go keeps with locks and an order of requests is kept here by these
 * rules:
 *   - a click waits until the programs know what they have to (the list, the certificate), then its
 *     opening is told to the front, and is one when the front has answered;
 *   - an opening that is not one yet is taken back when the last click for it has failed or nobody
 *     waits for it any more, not before; and it is taken back at the front too;
 *   - after the front's answer it is looked at again whether the login and its right are still there.
 */
#ifndef CONSOLE_C_OPENINGS_H
#define CONSOLE_C_OPENINGS_H

#include <stdbool.h>
#include <time.h>

#include "gojson.h"
#include "loop.h"
#include "systems.h"

#define OPENINGS_ADDRS 4	       /* of an opening */
#define OPENINGS_PER_PERSON 4
#define OPENINGS_CLICKS 10	       /* a minute, of a person */
#define OPENINGS_REFUSED_MS (2L * 60 * 1000)
#define OPENINGS_REFUSED_MAX 16	       /* remembered for a system */
#define OPENINGS_REASON_MS (10L * 60 * 1000) /* why an opening has ended is told so long */
#define OPENINGS_PROBE_MS (110L * 1000)
/* The programs are started when the first system is defined that needs them, in the next round of root's half
 * (console-sync), which takes its time here: a click and a look at a device wait so long. */
#define OPENINGS_START_MS (15L * 1000)
#define OPENINGS_SILENT_MS (30L * 1000) /* they are missing so long before it is said in the log */
/* The IM4248's limits (B6): openings in all, systems open at once, MemAvailable for a click. */
#define OPENINGS_MOST 4
#define OPENINGS_SYSTEMS 2
#define OPENINGS_FREE_KB (6L * 1024)

#define OPENINGS_CHANGED "the device shows another certificate than the accepted one: an administrator has to look at it (Settings › Systems)"
#define OPENINGS_NONE "this is not open"

/* Whose click it is: a web login. session is the cookie's token, never written anywhere; stamp what the
 * account was at the login; end (web_mono_s's time) when the login ends at the latest: an opening
 * outlives a login that ends by its idle time alone. */
struct operson {
	const char *user, *session, *stamp;
	time_t end;
};

struct openings_opts {
	struct loop *l;
	const char *dir; /* of the programs' sockets, front.sock and dev.sock */
	struct systems *systems;
	void *arg; /* of the functions */
	/* Why a login may not have system n open any more; NULL while it may. */
	const char *(*holds)(void *arg, const struct operson *who, int n);
	/* A text that is another one whenever the ports' TLS is; "" when it cannot be told now. */
	void (*tls_stamp)(void *arg, char *out, size_t len);
	/* What the front is told of it: "cert":PEM,"key":PEM,"groups":...,"aes128":B,"tls12":B. 0, or -1 and why. */
	int (*tls)(void *arg, struct buf *members, char *err, size_t errlen);
	void (*audit)(void *arg, const char *by, const char *from, const char *text, int n);
	void (*alert)(void *arg, int n, const char *text);
	void (*log)(const char *line);
	int most, most_systems; /* 0: OPENINGS_MOST, OPENINGS_SYSTEMS */
	long free_kb;		/* 0: OPENINGS_FREE_KB */
	long answer_ms;		/* tests; 0: PROXY_ANSWER_MS */
	long start_ms;		/* tests; 0: OPENINGS_START_MS */
};

struct openings;
struct openings *openings_new(const struct openings_opts *o); /* NULL: no memory */
/* All ends; no callback is called any more but holds', audit's and log's. NULL: nothing. */
void openings_free(struct openings *m);

/* How an asking ended, for the web UI's status. */
enum open_how { OPEN_OK, OPEN_REFUSED /* 409 */, OPEN_OFTEN /* 429 */, OPEN_FULL /* 503 */, OPEN_NOT /* 404 */ };
/* text: why not (NULL for OPEN_OK). */
typedef void (*open_done_fn)(void *arg, enum open_how how, const char *text);
/* Whether nobody waits for the answer any more. */
typedef bool (*open_left_fn)(const void *arg);

/* Open system n for a login's address, or, if it has it open, for its whole time again. OPEN_OK: done is
 * told; else it is refused at once, with the text, and done is never called. */
enum open_how openings_open(struct openings *m, const struct operson *who, int n, const char *addr, open_done_fn done,
			    open_left_fn left, void *arg, char *err, size_t errlen);
/* Add an address that was refused at system n lately, for a login that has it open: as openings_open. */
enum open_how openings_allow(struct openings *m, const struct operson *who, int n, const char *addr, open_done_fn done,
			     open_left_fn left, void *arg, char *err, size_t errlen);
/* Whoever waits with arg has gone: done is not called any more. */
void openings_forget(struct openings *m, const void *arg);

/* Close a login's own opening of system n; with all, everybody's. false: there is none. */
bool openings_close(struct openings *m, const struct operson *who, int n, bool all);
/* A login has ended (the logout): so does what it had open. NULL m: nothing. */
void openings_session_ended(struct openings *m, const char *session, const char *why);
/* A request of a login came with its proof: a new address of it is one of its openings' too. */
void openings_seen(struct openings *m, const char *session, const char *addr);
/* System n was changed or removed: its openings end at once if they are of another device now. */
void openings_changed(struct openings *m, int n);

/* What a login sees of system n, as JSON. */
void openings_state(struct openings *m, const struct operson *who, int n, struct buf *b);
bool openings_mine(const struct openings *m, const struct operson *who, int n); /* the list's marks */

/* How many openings there are, whether or not a connection is running. NULL m: 0. */
int openings_count(const struct openings *m);

/* The SHA-384 of the other certificate that system n's device showed, or "unreadable"; "" for none. */
const char *openings_another(const struct openings *m, int n);
/* A look at system n's own device showed this one: the accepted one again ends that state. */
void openings_looked(struct openings *m, int n, const char *sha384);
/* An administrator accepted a certificate of system n's. */
void openings_accepted(struct openings *m, int n);

/* What a device showed when con-ng looked at it: nothing is passed. For plain TCP all is "". */
struct openings_offer {
	const char *sha384, *tls, *cipher, *subject, *issuer, *from, *until, *key;
};
typedef void (*openings_probed_fn)(void *arg, const struct openings_offer *o, const char *why);
struct openings_probe;
/* Look at d's device; NULL with the text: refused at once. Else fn is called once, unless
 * openings_probe_end was before. */
struct openings_probe *openings_probe(struct openings *m, const struct sysdef *d, openings_probed_fn fn, void *arg,
				      char *err, size_t errlen);
void openings_probe_end(struct openings_probe *p);

#endif
