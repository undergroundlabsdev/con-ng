/* SPDX-License-Identifier: GPL-2.0-only */
/* wire: what the proxy's programs say to each other: lines of JSON, and sockets beside them. */
#ifndef CON_NG_WEBPROXY_WIRE_H
#define CON_NG_WEBPROXY_WIRE_H

#include "gojson.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Lines read from a socket. What was read is wiped once it is used: the front is sent a key. */
struct lines {
	char *p;
	size_t have, cap, most; /* most: the longest line */
	size_t used;            /* the line given last */
};

/* Read what is there: 1 something came, 0 nothing now, -1 the end, or a line that is too long. */
int lines_read(struct lines *l, int fd);
/* The next whole line, without its end, good until the next call here: NULL for none. */
char *lines_next(struct lines *l, size_t *n);
void lines_free(struct lines *l);

/* Send n bytes (all, or it fails) with up to two descriptors; receive likewise: fds not sent
 * are -1. A message's size as read, 0 at the end, -1 with errno. */
int send_with(int to, const void *p, size_t n, int fd1, int fd2);
ssize_t recv_with(int from, void *p, size_t n, int fds[2]);

/* A request's members; false: there, but not of that kind. text_of: "" if it is not there. */
const struct gj *member(const struct gj *o, const char *name);
bool text_of(const struct gj *o, const char *name, char *out, size_t max);
bool number_of(const struct gj *o, const char *name, int low, int high, int *out);
/* o has no member but these (NULL at the end). */
bool only(const struct gj *o, const char *const names[]);
/* Free a request that holds a secret. */
void gj_wipe(struct gj *o);

/* ,"NAME":"TEXT" onto b; what a device said may be anything: no control character is left. */
void add_text(struct buf *b, const char *name, const char *text);

struct passwd;
/* From root's to pw's account, for good, with limits: data bytes of memory for each process. 0 or -1. */
int settle(const struct passwd *pw, size_t data, int processes, int files);

#endif
