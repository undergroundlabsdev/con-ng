/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tags: the ports' tags while the unit is enrolled with a mothership, as the Go service's
 * console/internal/web/tags.go reads them. con-uplink stores the files in its own directory
 * (having checked their signatures); here they are read for display only:
 *
 *   mothership-tags.json   {"db":BASE64,"sig":BASE64}, db the tag database:
 *                          {"version":N,"generation":N,"tag_list":[{"id":N,"name":S,
 *                          "color":"#rrggbb","comment":S}, ...]}
 *   mothership-db.json     likewise, db the unit's database, of which
 *                          {"port_tags":{"5":[7,9]}} is read
 *
 * That the unit is enrolled is the service's own record (msockd.h MSOCK_JOINED), and nothing
 * is shown while it is leaving. con-uplink's account may have been taken over, so its files
 * are a stranger's: read through no link, only a plain file with one name
 * (safefile_read_alone), and bounded in all they can cost here. The signature is not looked at
 * again: what such a con-uplink can do with them is show wrong tags.
 *
 * The bound. A file is at most TAGS_FILE_MAX (160 KiB, which is a database of 116 KiB): what
 * the unit's flash and memory have room for, since a file being replaced is there twice and
 * con-uplink's directory may hold 512 KiB (S70console), and since a program of its account
 * writes no file over 256 KiB (modest.h). mothership's limit is 1 MiB, for 1024 tags with the
 * longest names and comments; with ordinary ones (some 110 bytes a tag) all 1024 fit. con-uplink
 * refuses a longer one with the reason, for mothership's log and its own, and the unit keeps
 * the tags it had. (Leaving tags out instead would need a list that the CA did not sign, and
 * the page would offer a choice that silently lacks some.) More than TAGS_MAX tags are no
 * mothership's.
 *
 * A file longer than that, or one that is not such JSON, gives nothing: without the tag
 * database there are no tags (version "0"), without the unit's the ports have none. Id 0 and an id given again are left out, a colour
 * that is not #rrggbb is #4a5262, a port's ids that are no tag's are left out, and so are
 * port numbers that are not 1 to 48 written plainly. Tags are in the order of their names,
 * whatever the case, then of their ids.
 *
 * The files are looked at (stat) at each tags_get, and read on a thread when one has
 * changed: their base64 and JSON would hold the event loop for long on the Opengear. Until
 * the thread is done the tags read before are given (at first: none, version "0"), so a change shows at the page's next poll; Go reads them in the request.
 *
 * Memory: while reading, one file at a time (TAGS_FILE_MAX), about 150 KiB of tables and the
 * parse of one tag or one id; then the tags' texts and GET /api/tags's body, in which a "<",
 * ">" or "&" of a name or comment takes six bytes (700 KB at worst; for ordinary ones about 100 bytes a tag).
 *
 * Difference from Go: members given twice (a tag list, a port) are the last one's alone.
 */
#ifndef CONSOLE_C_TAGS_H
#define CONSOLE_C_TAGS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"

#define TAGS_PORTS 48
#define TAGS_FILE_MAX (160 * 1024)
#define TAGS_MAX 1024 /* Go's tags.MaxTags */
#define TAGS_LIST_FILE "mothership-tags.json"
#define TAGS_UNIT_FILE "mothership-db.json"

struct tag {
	const char *name, *comment; /* gj_parse's text (U+0000 is C0 80) */
	uint16_t id;
	char color[8]; /* "#c0392b" */
	bool dark_ink; /* black reads on the colour better than white (tag_ink) */
};

struct tag_table {
	char version[48]; /* "GENERATION.VERSION", "0": no tag database */
	const struct tag *list; /* by name */
	int n;
	/* port p's tags: on[at[p - 1]] up to on[at[p]], indexes into list, rising */
	const uint16_t *on;
	int at[TAGS_PORTS + 1];
	const char *json; /* GET /api/tags's body, with its newline */
	size_t json_len;
};

struct tags;

/* The tags of the files in dir, while the file joined is there (NULL: dir's mothership.json, as
 * Go) and leaving (NULL: none) is not. NULL: no memory. */
struct tags *tags_new(const char *dir, const char *joined, const char *leaving);

/* Wait for the thread, if it runs, and free. NULL: nothing. */
void tags_free(struct tags *t);

/* Whether the unit is enrolled (false for NULL). */
bool tags_enrolled(const struct tags *t);

/* The tags known now, NULL while the unit is not enrolled; good until the next call. */
const struct tag_table *tags_get(struct tags *t);

/* Tests: wait until the thread is done with what the last tags_get began. */
void tags_settle(struct tags *t);

/* "#000000" or "#ffffff". */
const char *tag_ink(const struct tag *g);

/* The tag whose id is id, or NULL. */
const struct tag *tags_find(const struct tag_table *t, int id);

#endif
