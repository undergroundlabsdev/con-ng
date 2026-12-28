/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * offboxcfg: the setting of the off-box backup, STATE/offbox-backup.json: where and when the
 * unit sends a copy of its own settings, as the Go service's console/internal/offboxcfg, with
 * its rules and texts. It holds no secret (offbox.h has those, in a file that is never in a
 * settings backup).
 */
#ifndef CONSOLE_C_OFFBOXCFG_H
#define CONSOLE_C_OFFBOXCFG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gjdecode.h"
#include "gojson.h"
#include "sysdef.h"

#define OFFBOXCFG_FILE "offbox-backup.json"
#define OFFBOXCFG_KEEP_MAX 100
#define OFFBOXCFG_DIR_MAX 200
#define OFFBOXCFG_FIELDS 10

/* Every text is malloc'd and never NULL once made (offboxcfg_default, _copy, _decoded). */
struct offboxcfg {
	char *schedule;     /* "off" (on demand only), "daily" or "weekly" */
	char *at;           /* the time of day, "HH:MM", by the unit's clock */
	int weekday;        /* weekly: 0 Sunday to 6 Saturday */
	char *method;       /* "sftp" or "scp" */
	char *host;         /* an address or a host name; "" while nothing is set */
	int port;
	char *user, *dir;   /* dir: the folder on the server; "" is the one the login starts in */
	char *host_key;     /* the server's accepted host key, "TYPE BASE64"; "" for none yet */
	int keep;           /* how many copies stay on the server */
};

/* The setting with no file: nothing is sent. 0, -1: no memory (c is empty: free it all the same). */
int offboxcfg_default(struct offboxcfg *c);
int offboxcfg_copy(struct offboxcfg *to, const struct offboxcfg *from);
void offboxcfg_free(struct offboxcfg *c);

/* A setting being decoded (gjdecode): a request's or the file's. */
struct offboxcfg_in {
	struct gjd_str s[7]; /* schedule, at, method, host, user, dir, host_key */
	struct gjd_int i[3]; /* weekday, port, keep */
	struct gjd_field fields[OFFBOXCFG_FIELDS];
};
void offboxcfg_in_init(struct offboxcfg_in *in);
/* What was decoded; a field not given is base's, or empty and 0 (base NULL). 0, -1: no memory. */
int offboxcfg_decoded(const struct offboxcfg_in *in, const struct offboxcfg *base, struct offboxcfg *c);

/* Whether the setting can be kept: 0, or -1 with Go's text. A setting without a server is
 * fine while the schedule is off. */
int offboxcfg_validate(const struct offboxcfg *c, char *err, size_t errlen);
/* The file's content, the setting whole and nothing else (Go's Parse): 0, or -1 with the text
 * and c the default. */
int offboxcfg_parse(const char *data, size_t len, struct offboxcfg *c, char *err, size_t errlen);
/* The setting at path, the default when there is none. 0, or -1 with the text (c: the default). */
int offboxcfg_load(const char *path, struct offboxcfg *c, char *err, size_t errlen);
/* The members, without the braces, as encoding/json writes them. */
void offboxcfg_json(struct buf *b, const struct offboxcfg *c);
/* The file: json.MarshalIndent and a newline. */
void offboxcfg_file(struct buf *b, const struct offboxcfg *c);

/* The server as the outbound client's modules take one (sysalgo.h): AES-256, SHA-2 MACs, and
 * for the key exchange the client's hybrid of ML-KEM, then P-521, P-384 and the largest fixed
 * groups; Ed25519 last among host keys, for servers that have nothing larger. 0, -1: no memory. */
int offboxcfg_def(const struct offboxcfg *c, struct sysdef *d);

/* The latest time at or before now that the schedule names, by the unit's local time; 0 when it
 * is off. */
int64_t offboxcfg_due(const struct offboxcfg *c, int64_t now);

/* The setting in words, for the activity record. The server is not named: the record goes to
 * mothership too. */
void offboxcfg_words(struct buf *b, const struct offboxcfg *c);

#endif
