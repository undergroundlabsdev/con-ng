/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * svc: one request to the console service's mothership socket (msockd.h) on the event loop:
 * a line out, a line back within the time given. Then the connection may be kept for what
 * follows an attach.
 */
#ifndef CON_UPLINK_SVC_H
#define CON_UPLINK_SVC_H

#include "gojson.h"
#include "jskim.h"
#include "loop.h"

struct svc;

/* The answer. err is NULL and v the answer's members (SVC_...), or err says why there is
 * none. After it s is gone; svc_take before that keeps the connection. */
typedef void (*svc_fn)(struct svc *s, const char *err, const struct js *v, void *arg);
enum { SVC_OK, SVC_ERROR, SVC_PORTS, SVC_PORT, SVC_SETTINGS, SVC_FOUND, SVC_POLICY, SVC_SYSTEMS, SVC_SYSTEMS_SET, SVC_SYSTEMS_ERROR,
       SVC_RESTART, SVC_USB, SVC_USB_KNOWN, SVC_TAKES, SVC_TAKE_UPDATES, SVC_UPDATE, SVC_USERS_MARK, SVC_USERS_KEY, SVC_N };

/* Send req (a line without its newline, or two with one between them; it is taken over) to the socket at path. fn is
 * called later, never from here. NULL when memory runs out. */
struct svc *svc_ask(struct loop *l, const char *path, struct buf *req, long ms, svc_fn fn, void *arg);

/* Give the request up: fn is not called. */
void svc_cancel(struct svc *s);

/* From fn: the connection, not in the loop any more, and what came after the answer. */
int svc_take(struct svc *s, struct buf *rest);

/* From fn: whether the answer is ok; if not, why, in out. */
bool svc_ok(const struct js *v, char *out, size_t outlen);

#endif
