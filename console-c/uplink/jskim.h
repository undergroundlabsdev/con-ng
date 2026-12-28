/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * jskim: a JSON object's members as slices of its text, without building a tree. The lines
 * of the link carry large values whole (a database in base64, the list of the ports) that
 * con-uplink only hands on: this checks the text is JSON, whole, and says where each member
 * asked for is.
 *
 * As Go's json.Unmarshal into a struct: names match exactly or case-insensitively, the last
 * of several counts, null leaves the member not given, others are ignored. Nesting deeper
 * than JS_DEPTH is refused.
 */
#ifndef CON_UPLINK_JSKIM_H
#define CON_UPLINK_JSKIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define JS_DEPTH 64

struct js {
	const char *s; /* the value's text; NULL: not given */
	size_t n;
};

/* The object in s (white space around it allowed): the members called names[i] in v[i].
 * 0; 1 for null; -1 when it is not JSON, or not an object. */
int js_object(const char *s, size_t n, const char *const *names, struct js *v, int nv);

/* Each member of the object, its key's text (in quotes) and its value's, in order. -1 as
 * above, or what fn gave when not 0. */
int js_each(const char *s, size_t n, int (*fn)(void *arg, struct js key, struct js val), void *arg);

/* Each element of the array v. -1 when v is not an array. */
int js_elements(struct js v, int (*fn)(void *arg, struct js el), void *arg);

/* A member's value; not given leaves *out as it is. 0, or -1 when it is of another type or
 * does not fit. Strings come decoded, NUL-ended; one holding U+0000 is refused. */
int js_str(struct js v, char *out, size_t outlen);
int js_u64(struct js v, uint64_t *out);
int js_int(struct js v, int *out);
int js_bool(struct js v, bool *out);

/* The bytes a base64 string stands for (standard alphabet, padded), malloc'd: 0, or -1. An
 * empty or absent string gives *out NULL and *n 0. */
int js_base64(struct js v, unsigned char **out, size_t *n);

#endif
