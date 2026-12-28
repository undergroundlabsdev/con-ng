/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * upscfg: the setting of the UPSes at NUT servers, STATE/ups.json, as the Go service's
 * console/internal/ups/config.go, with its rules and texts. It holds no secret: a password lies
 * sealed in UPS_SEALED_FILE (upsmgr.h).
 */
#ifndef CONSOLE_C_UPSCFG_H
#define CONSOLE_C_UPSCFG_H

#include <stdbool.h>
#include <stddef.h>

#include "gjdecode.h"
#include "gojson.h"

#define UPSCFG_FILE "ups.json"
#define UPS_MOST 2
#define UPS_PASSWORD_MAX 128
#define UPS_CERT_LEN 96 /* SHA-384, hex */

/* The texts have room for one that is too long to be right, and still is when it is cut here. */
struct upsentry {
	char server[256];
	int port;
	char name[66]; /* the UPS's, at the server */
	char link[8];  /* "tls" or "clear" */
	char cert[UPS_CERT_LEN + 3]; /* the accepted certificate; "" for none yet */
	char user[66]; /* "" for none */
	bool clear_password, feeds;
};

struct upsalerts {
	bool battery, mains, low, replace, overload, silent, answers;
};

struct upscfg {
	struct upsentry e[UPS_MOST + 1]; /* one more than there may be: the check says so */
	int n;
	struct upsalerts alerts;
	int alert_percent, alert_minutes;
	bool shutdown;
	int percent, minutes, wait;
	bool again;
};

void upscfg_default(struct upscfg *c);
/* The same UPS at the same server. */
bool upsentry_same(const struct upsentry *a, const struct upsentry *b);
bool upsentry_tls(const struct upsentry *e);
/* 0, or -1 with Go's text. */
int upscfg_validate(const struct upscfg *c, char *err, size_t errlen);

/* A request's body being decoded into c, which holds the defaults: fields for gjd_request. in must
 * stay where it is meanwhile; upscfg_in_take puts what was decoded into c. */
#define UPSCFG_FIELDS 9
struct upscfg_in {
	struct upscfg *c;
	struct gjd_bool b[2], al[7];
	struct gjd_int i[5];
	struct gjd_field alerts[7], fields[UPSCFG_FIELDS];
	struct gjd_obj o;
	struct gjd_fn list;
};
void upscfg_in_init(struct upscfg_in *in, struct upscfg *c);
void upscfg_in_take(struct upscfg_in *in);

/* The file's content: 0, or -1 with why and c the default. */
int upscfg_parse(const char *data, size_t len, struct upscfg *c, char *err, size_t errlen);
/* The setting in dir: the default when there is none, and with -1 when it cannot be used. */
int upscfg_load(const char *dir, struct upscfg *c, char *err, size_t errlen);
/* Checked, and the file's content. */
int upscfg_encode(const struct upscfg *c, struct buf *b, char *err, size_t errlen);
int upscfg_save(const char *dir, const struct upscfg *c, char *err, size_t errlen);

/* The members of an entry, and those behind the entries, without braces, as encoding/json has them. */
void upsentry_json(struct buf *b, const struct upsentry *e);
void upscfg_rest_json(struct buf *b, const struct upscfg *c);
/* The setting in words, for the activity record; the servers are not named. */
void upscfg_words(struct buf *b, const struct upscfg *c);

#endif
