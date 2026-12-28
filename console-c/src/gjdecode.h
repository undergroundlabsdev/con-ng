/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * gjdecode: a JSON value decoded into a table of fields as Go's encoding/json (v1) decodes
 * it into a struct, with Go's texts: a request's body as the Go service's decode reads it
 * (W/users.go: json.Decoder with DisallowUnknownFields, one value, dec.More()), and a file as
 * json.Unmarshal reads it (unknown members ignored).
 *
 *   - Members are matched to fields as Go's v1 decoder does (gj_field: exactly or
 *     case-insensitively); the last of duplicate members wins, each decoded in turn over
 *     what the earlier ones left (a list is reused as Go reuses a slice; a nested struct is
 *     filled again).
 *   - null leaves a plain field (string, bool, int, struct) as it is, and makes a pointer
 *     field (GJD_PSTR, GJD_PBOOL, GJD_PINTS, GJD_PSTRS, GJD_POBJ) not given; a list
 *     (GJD_STRS) none.
 *   - Strict (a request): a member no field takes is "json: unknown field \"NAME\"", at any
 *     depth.
 *   - Type errors are Go's UnmarshalTypeError texts (gj_type_error) with root the top
 *     struct's Go name ("" for an anonymous struct, "Config" for netcfg.Config) and the path
 *     of the members' names as the JSON writes them ("eth0.mode", "dns.0"; "ETH0.Mode" for
 *     members matched case-insensitively, as Go 1.27 names them); an int refused names its
 *     literal ("number 2.5").
 *   - The first error Go would report is the one given (Go saves the first and decodes on;
 *     nothing it does after it shows).
 *
 * A decoded string points into the parsed document (gj's text: U+0000 is the bytes C0 80):
 * it lives as long as the document. Lists are malloc'd: gjd_free the fields (or free each
 * list's v) when done.
 */
#ifndef CONSOLE_C_GJDECODE_H
#define CONSOLE_C_GJDECODE_H

#include <stdbool.h>
#include <stddef.h>

#include "gojson.h"

/* A field's Go type, and so how it is read. */
enum gjd_kind {
	GJD_STR,   /* string: null leaves it */
	GJD_PSTR,  /* *string: null is not given */
	GJD_BOOL,  /* bool: null leaves it */
	GJD_PBOOL, /* *bool */
	GJD_INT,   /* int (32 bits, Go's on the units' ARM): null leaves it */
	GJD_PINTS, /* *[]int */
	GJD_U16S,  /* []uint16 (a struct gjd_ints): null is none */
	GJD_STRS,  /* []string: null is none */
	GJD_PSTRS, /* *[]string */
	GJD_PORTS, /* W/users.go's portsField: given, null (all) or a list, read alone
		      (json.Unmarshal of the member's value: its errors name no field) */
	GJD_OBJ,   /* a struct: null leaves it; an object's members fill it */
	GJD_MAP,   /* map[string]string: null is none */
	GJD_PMAP,  /* *map[string]string */
	GJD_POBJ,  /* *struct: null makes it nil (its fields zero again); an object fills the
		      one there, or a new zero one */
	GJD_FN,    /* any other type, by its own functions (a struct gjd_fn) */
};

struct gjd_str {
	bool set;
	const char *s; /* gj's text ("" when not given): U+0000 is C0 80 */
	size_t len;
};

struct gjd_bool {
	bool set, v;
};

struct gjd_int {
	bool set;
	int v;
};

struct gjd_ints {
	bool set, all; /* all: GJD_PORTS's null */
	int *v;
	int n;
};

struct gjd_strs {
	bool set;
	const char **v; /* into the document */
	int n;
};

struct gjd_pair {
	const char *key, *value;
};

struct gjd_map {
	bool set;
	struct gjd_pair *v; /* sorted by key, each key once; the texts into the document */
	int n;
};

/* A type with its own decoder: dec takes the member's value (null too) as the others here do
 * (path, strict and the error's text too); reset frees what it holds. */
struct gjd_fn {
	int (*dec)(void *arg, const struct gj *v, const char *root, const char *path, bool strict,
		   char *err, size_t errlen);
	void (*reset)(void *arg);
	void *arg;
};

struct gjd_field;

/* A struct's fields (GJD_OBJ, GJD_POBJ): set is the pointer's non-nil (always true once a
 * GJD_OBJ was given an object). */
struct gjd_obj {
	const struct gjd_field *fields;
	int n;
	const char *gotype; /* its Go type, for a type error ("netcfg.Iface") */
	bool set;
};

struct gjd_field {
	const char *name;   /* the JSON name */
	enum gjd_kind kind;
	void *slot;         /* the struct gjd_... of kind */
};

/* The members of the object v (or null: nothing) into the fields. root and path as above
 * (path NULL at the top); strict refuses unknown members. 0, or -1 with Go's text. */
int gjd_members(const struct gj *v, const struct gjd_field *fields, int n, const char *root,
		const char *path, bool strict, char *err, size_t errlen);

/* A map[string]string into m (what it holds stays, as Go adds to the map there is): v is not
 * null. The members' errors name path, "users.0.systems". */
int gjd_map(const struct gj *v, struct gjd_map *m, const char *root, const char *path, char *err,
	    size_t errlen);

/* A request's body as Go's decode reads it into a struct whose Go type is gotype (named in
 * the error for a body that is not an object) and whose name is root: at most max bytes,
 * one value, strict, nothing but white space, "]" or "}" after it. 0 and *doc (the parsed
 * body: gj_free it, also on failure), or the status to answer with its text in err: 413
 * "too large", 400 "not a request this takes: ERR". */
int gjd_request(const char *body, size_t len, size_t max, const struct gjd_field *fields, int n,
		const char *gotype, const char *root, struct gj **doc, char *err, size_t errlen);

/* A file's bytes as json.Unmarshal reads them into such a struct (unknown members ignored,
 * nothing but white space after the value). 0 and *doc (gj_free it, also on failure), or -1
 * with Go's text (no path before it). */
int gjd_unmarshal(const char *data, size_t len, const struct gjd_field *fields, int n,
		  const char *gotype, const char *root, struct gj **doc, char *err, size_t errlen);

/* Free the lists the fields (nested ones too) hold and leave them not given. */
void gjd_free(const struct gjd_field *fields, int n);

/* The length Go's string would have (U+0000 is C0 80 here, one byte there). */
size_t gjd_go_len(const struct gjd_str *s);

/* Whether the string holds U+0000. */
bool gjd_has_nul(const struct gjd_str *s);

/* The string's bytes in the parsed document wiped (a password's). */
void gjd_wipe(struct gjd_str *s);

#endif
