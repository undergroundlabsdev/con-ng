/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * asks: the uplink socket, on which the console service asks the primary for something (now:
 * set-port-tags, a port's tags set on the unit), as uplink.go's serveSocket: one connection
 * at a time, one request line of at most 4096 bytes, one answer line, {"ok":true} or
 * {"ok":false,"error":"..."}.
 *
 * Only the console service's account is answered (the one that owns its mothership socket) and
 * con-uplink's own; anyone else's connection is closed with nothing said.
 */
#ifndef CON_UPLINK_ASKS_H
#define CON_UPLINK_ASKS_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "loop.h"

#define ASKS_LINE_MAX 4096
#define ASKS_TAGS_MAX 2048 /* more do not fit on the line */

struct asks;

struct ask_tags {
	int port;
	char user[40];
	int n;
	uint16_t tags[ASKS_TAGS_MAX];
};

/* fn: a request, checked, to pass on. asks_answer is called for it once, now or later. */
typedef void (*asks_fn)(void *arg, const struct ask_tags *t);

/* Listen at path with the permission bits mode; service is the console service's socket.
 * NULL with the text. */
struct asks *asks_new(struct loop *l, const char *path, mode_t mode, const char *service, asks_fn fn, void *arg,
		      void (*log)(const char *line), char *err, size_t errlen);

/* The answer to the request in hand: error NULL for ok. */
void asks_answer(struct asks *a, const char *error);

void asks_free(struct asks *a);

#endif
