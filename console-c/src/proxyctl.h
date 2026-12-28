/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * proxyctl: a connection to one of the two programs that carry the systems' ports (con-proxyd and
 * con-proxydial, console-c/webproxy), as the Go service's console/internal/proxy (client.go), with its
 * texts: lines of JSON each way, on the event loop.
 *
 * All logins share the front's line, and all that is open ends with it. So a request has a number, its
 * answer goes to it alone, and one that is given up or gets no answer in time ends itself alone: the
 * line stays, and an answer that comes late is nobody's.
 *
 * No callback is called from inside proxyline_ask or proxyline_tell. A callback may do anything,
 * proxyline_close included: after that none is called any more.
 */
#ifndef CONSOLE_C_PROXYCTL_H
#define CONSOLE_C_PROXYCTL_H

#include <stdbool.h>
#include <stdint.h>

#include "gojson.h"
#include "loop.h"

#define PROXY_LINE_MAX (32 * 1024)    /* a line of theirs */
#define PROXY_WAITING_MAX (96 * 1024) /* what they have not read yet: one that does not read is given up */
#define PROXY_ANSWER_MS 10000
#define PROXY_GONE "the connection program is not running: it is started again in a moment"
#define PROXY_SLOW "the connection program did not answer in time: try again"

/* What a program says, a line of it. */
struct proxyev {
	const struct gj *o;
	const char *error; /* an answer that says no: its word; NULL */
};
const char *proxyev_str(const struct proxyev *e, const char *name); /* "" if it is not there */
int64_t proxyev_int(const struct proxyev *e, const char *name);	    /* 0 if it is not there */

struct proxyline;
/* What is no answer, in order. */
typedef void (*proxy_news_fn)(void *arg, const struct proxyev *e);
/* The line has ended by itself (all that waited have been told PROXY_GONE before): it is freed after this. */
typedef void (*proxy_gone_fn)(void *arg);
/* A request's answer, or e NULL and why: PROXY_GONE, PROXY_SLOW. */
typedef void (*proxy_answer_fn)(void *arg, const struct proxyev *e, const char *why);

/* NULL: nobody is there. */
struct proxyline *proxyline_dial(struct loop *l, const char *path, proxy_news_fn news, proxy_gone_fn gone, void *arg);
/* Send {"req":NUMBER,REST with rest its other members, and call fn once. The number, or 0: no memory. rest may
 * be secret (its flag set): then every copy is wiped. */
int proxyline_ask(struct proxyline *p, const struct buf *rest, long wait_ms, proxy_answer_fn fn, void *arg);
/* The asker of request req has gone: fn is not called. */
void proxyline_forget(struct proxyline *p, int req);
/* Send {REST: nothing answers it. */
void proxyline_tell(struct proxyline *p, const char *rest);
/* Close it without a word to anybody. NULL: nothing. */
void proxyline_close(struct proxyline *p);

#endif
