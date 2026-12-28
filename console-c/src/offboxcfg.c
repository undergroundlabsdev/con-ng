/* SPDX-License-Identifier: GPL-2.0-only */
/* offboxcfg: see offboxcfg.h. */
#include "offboxcfg.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "safefile.h"

#define NO_MEMORY "cannot allocate memory"

/* The texts, in the order of struct offboxcfg_in's. */
#define TEXTS(c) {&(c)->schedule, &(c)->at, &(c)->method, &(c)->host, &(c)->user, &(c)->dir, &(c)->host_key}
#define NTEXTS 7

void offboxcfg_free(struct offboxcfg *c)
{
	char **t[NTEXTS] = TEXTS(c);
	for (int i = 0; i < NTEXTS; i++)
		free(*t[i]);
	*c = (struct offboxcfg){0};
}

static int make(struct offboxcfg *c, const char *const text[NTEXTS], int weekday, int port, int keep)
{
	*c = (struct offboxcfg){.weekday = weekday, .port = port, .keep = keep};
	char **t[NTEXTS] = TEXTS(c);
	bool oom = false;
	for (int i = 0; i < NTEXTS; i++)
		oom |= (*t[i] = strdup(text[i])) == NULL;
	if (oom)
		offboxcfg_free(c);
	return oom ? -1 : 0;
}

int offboxcfg_default(struct offboxcfg *c)
{
	static const char *const text[NTEXTS] = {"off", "02:30", "sftp", "", "", "", ""};
	return make(c, text, 0, 22, 14);
}

int offboxcfg_copy(struct offboxcfg *to, const struct offboxcfg *from)
{
	const char *const text[NTEXTS] = {from->schedule, from->at, from->method, from->host, from->user, from->dir, from->host_key};
	return make(to, text, from->weekday, from->port, from->keep);
}

void offboxcfg_in_init(struct offboxcfg_in *in)
{
	*in = (struct offboxcfg_in){0};
	const struct gjd_field f[OFFBOXCFG_FIELDS] = {
		{"schedule", GJD_STR, &in->s[0]}, {"at", GJD_STR, &in->s[1]},	   {"weekday", GJD_INT, &in->i[0]},
		{"method", GJD_STR, &in->s[2]},	  {"host", GJD_STR, &in->s[3]},	   {"port", GJD_INT, &in->i[1]},
		{"user", GJD_STR, &in->s[4]},	  {"dir", GJD_STR, &in->s[5]},	   {"host_key", GJD_STR, &in->s[6]},
		{"keep", GJD_INT, &in->i[2]},
	};
	memcpy(in->fields, f, sizeof f);
}

int offboxcfg_decoded(const struct offboxcfg_in *in, const struct offboxcfg *base, struct offboxcfg *c)
{
	const char *text[NTEXTS] = {"", "", "", "", "", "", ""};
	int n[3] = {0};
	if (base != NULL) {
		const char *const b[NTEXTS] = {base->schedule, base->at, base->method, base->host, base->user, base->dir, base->host_key};
		memcpy(text, b, sizeof text);
		n[0] = base->weekday;
		n[1] = base->port;
		n[2] = base->keep;
	}
	for (int i = 0; i < NTEXTS; i++)
		if (in->s[i].set)
			text[i] = in->s[i].s;
	for (int i = 0; i < 3; i++)
		if (in->i[i].set)
			n[i] = in->i[i].v;
	return make(c, text, n[0], n[1], n[2]);
}

/* ---- the rules ---- */

/* before, s quoted as Go's %q, after. */
static int failq(char *err, size_t errlen, const char *before, const char *s, const char *after)
{
	struct buf q = {0};
	go_quote(&q, s, strlen(s));
	snprintf(err, errlen, "%s%s%s", before, buf_str(&q), after);
	buf_free(&q);
	return -1;
}

static bool two(const char *s, int max)
{
	return s[0] >= '0' && s[0] <= '9' && s[1] >= '0' && s[1] <= '9' && (s[0] - '0') * 10 + s[1] - '0' <= max;
}

static bool time_ok(const char *at)
{
	return strlen(at) == 5 && two(at, 23) && at[2] == ':' && two(at + 3, 59);
}

/* With SCP the folder is part of a command the server's shell reads, so it holds only what no
 * shell takes for anything else. SFTP follows the same rule. */
static bool dir_ok(const char *d)
{
	const char *at = d; /* "./-x" is "-x" for the server's scp and rm (Go: path.Clean) */
	while (at[0] == '.' && at[1] == '/')
		at += 1 + strspn(at + 1, "/");
	if (strlen(d) > OFFBOXCFG_DIR_MAX || at[0] == '-')
		return false;
	for (const char *p = d; *p != '\0'; p++)
		if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
		      strchr("/._-", *p) != NULL))
			return false;
	for (const char *p = d;; p++) {
		size_t n = strcspn(p, "/");
		if (n == 2 && p[0] == '.' && p[1] == '.')
			return false;
		p += n;
		if (*p == '\0')
			return true;
	}
}

int offboxcfg_validate(const struct offboxcfg *c, char *err, size_t errlen)
{
	bool off = strcmp(c->schedule, "off") == 0;
	if (!off && strcmp(c->schedule, "daily") != 0 && strcmp(c->schedule, "weekly") != 0)
		return failq(err, errlen, "schedule ", c->schedule, ": off, daily or weekly");
	if (!time_ok(c->at))
		return failq(err, errlen, "the time ", c->at, ": HH:MM, 00:00 to 23:59");
	if (c->weekday < 0 || c->weekday > 6) {
		snprintf(err, errlen, "the day of the week %d: 0 (Sunday) to 6 (Saturday)", c->weekday);
		return -1;
	}
	if (strcmp(c->method, "sftp") != 0 && strcmp(c->method, "scp") != 0)
		return failq(err, errlen, "method ", c->method, ": sftp or scp");
	if (c->keep < 1 || c->keep > OFFBOXCFG_KEEP_MAX) {
		snprintf(err, errlen, "the copies to keep: 1 to %d, not %d", OFFBOXCFG_KEEP_MAX, c->keep);
		return -1;
	}
	if (!dir_ok(c->dir)) {
		snprintf(err, errlen, "the folder: letters, digits, \"/\", \".\", \"_\" and \"-\", not starting with \"-\" and "
				      "without \"..\", at most 200 characters");
		return -1;
	}
	if (c->host[0] == '\0') {
		if (!off)
			snprintf(err, errlen, "a schedule needs a server");
		else if (c->host_key[0] != '\0')
			snprintf(err, errlen, "a host key needs a server");
		else if (c->port < 1 || c->port > 65535)
			snprintf(err, errlen, "TCP port %d: 1 to 65535", c->port);
		else
			return 0;
		return -1;
	}
	struct sysdef d;
	if (offboxcfg_def(c, &d) != 0) {
		snprintf(err, errlen, NO_MEMORY);
		return -1;
	}
	int rc = sysdef_validate(&d, false, err, errlen);
	sysdef_free(&d);
	if (rc != 0)
		return -1;
	if (c->host_key[0] != '\0') {
		static const char *const types[] = {"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ssh-rsa", "ssh-ed25519"};
		char typ[64];
		size_t i = 0;
		snprintf(typ, sizeof typ, "%.*s", (int)strcspn(c->host_key, " "), c->host_key);
		while (i < 4 && strcmp(typ, types[i]) != 0)
			i++;
		if (i == 4)
			return failq(err, errlen, "a host key of type ", typ, " is not taken: ECDSA P-521 or P-384, RSA, or Ed25519");
	}
	if (!off && c->host_key[0] == '\0') {
		snprintf(err, errlen, "a schedule needs the server's host key accepted first");
		return -1;
	}
	return 0;
}

int offboxcfg_def(const struct offboxcfg *c, struct sysdef *d)
{
	static const char *const strong[SYS_LISTS][6] = {
		[SYS_KEX] = {"mlkem768x25519-sha256", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384",
			     "diffie-hellman-group18-sha512", "diffie-hellman-group16-sha512"},
		[SYS_CIPHERS] = {"aes256-gcm@openssh.com", "aes256-ctr"},
		[SYS_MACS] = {"hmac-sha2-512-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"},
		[SYS_HOSTKEYS] = {"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "rsa-sha2-512", "ssh-ed25519"},
	};
	if (sysdef_init(d) != 0)
		return -1;
	d->n = SYS_FIRST;
	d->tcp_port = c->port;
	d->ssh_off = true;
	bool oom = sysdef_text(&d->name, "backup") != 0 || sysdef_text(&d->host, c->host) != 0 ||
		   sysdef_text(&d->username, c->user) != 0 || sysdef_text(&d->host_key, c->host_key) != 0;
	for (int l = 0; l < SYS_LISTS; l++)
		for (int i = 0; strong[l][i] != NULL; i++)
			oom |= syslist_add(&d->alg[l], strong[l][i], strlen(strong[l][i])) != 0;
	if (oom)
		sysdef_free(d);
	return oom ? -1 : 0;
}

/* ---- the file ---- */

int offboxcfg_parse(const char *data, size_t len, struct offboxcfg *c, char *err, size_t errlen)
{
	struct offboxcfg_in in;
	struct offboxcfg base, got = {0};
	struct gj *doc = NULL;
	size_t used = 0;
	int rc = -1;
	offboxcfg_in_init(&in);
	*c = (struct offboxcfg){0};
	if (offboxcfg_default(c) != 0 || offboxcfg_default(&base) != 0) {
		snprintf(err, errlen, NO_MEMORY);
		return -1;
	}
	if (gj_parse_first(data, len, &doc, &used, err, errlen) != 0)
		goto out;
	if (doc->type != GJ_OBJECT && doc->type != GJ_NULL) {
		gj_type_error(err, errlen, doc, false, "", NULL, false, "offboxcfg.Config");
		goto out;
	}
	if (gjd_members(doc, in.fields, OFFBOXCFG_FIELDS, "Config", NULL, true, err, errlen) != 0)
		goto out;
	for (; used < len; used++)
		if (data[used] != ' ' && data[used] != '\t' && data[used] != '\n' && data[used] != '\r') {
			snprintf(err, errlen, "more after the setting");
			goto out;
		}
	if (offboxcfg_decoded(&in, &base, &got) != 0)
		snprintf(err, errlen, NO_MEMORY);
	else
		rc = offboxcfg_validate(&got, err, errlen);
	if (rc == 0) {
		offboxcfg_free(c);
		*c = got;
		got = (struct offboxcfg){0};
	}
out:
	offboxcfg_free(&got);
	offboxcfg_free(&base);
	gj_free(doc);
	return rc;
}

int offboxcfg_load(const char *path, struct offboxcfg *c, char *err, size_t errlen)
{
	char *data = NULL;
	size_t len = 0;
	if (safefile_read(path, 0, &data, &len, err, errlen) != 0) {
		int e = errno;
		if (offboxcfg_default(c) != 0) {
			snprintf(err, errlen, NO_MEMORY);
			return -1;
		}
		return e == ENOENT ? 0 : -1;
	}
	int rc = offboxcfg_parse(data, len, c, err, errlen);
	free(data);
	return rc;
}

static void member(struct buf *b, const char *name, const char *s)
{
	buf_addf(b, "\"%s\":", name);
	gj_quote(b, s, strlen(s));
	buf_adds(b, ",");
}

void offboxcfg_json(struct buf *b, const struct offboxcfg *c)
{
	member(b, "schedule", c->schedule);
	member(b, "at", c->at);
	buf_addf(b, "\"weekday\":%d,", c->weekday);
	member(b, "method", c->method);
	member(b, "host", c->host);
	buf_addf(b, "\"port\":%d,", c->port);
	member(b, "user", c->user);
	member(b, "dir", c->dir);
	member(b, "host_key", c->host_key);
	buf_addf(b, "\"keep\":%d", c->keep);
}

void offboxcfg_file(struct buf *b, const struct offboxcfg *c)
{
	struct buf t = {0};
	buf_adds(&t, "{");
	offboxcfg_json(&t, c);
	buf_adds(&t, "}");
	if (t.oom)
		b->oom = true;
	else
		sys_json_indent(b, t.p, t.len);
	buf_free(&t);
}

/* ---- when ---- */

int64_t offboxcfg_due(const struct offboxcfg *c, int64_t now)
{
	time_t t = (time_t)now;
	struct tm day;
	if (strcmp(c->schedule, "off") == 0 || !time_ok(c->at) || localtime_r(&t, &day) == NULL)
		return 0;
	bool weekly = strcmp(c->schedule, "weekly") == 0;
	int back = weekly ? (day.tm_wday - c->weekday + 7) % 7 : 0;
	for (int i = 0; i < 2; i++) {
		/* a day of the calendar, not 24 hours: the clocks may change in between */
		struct tm at = {.tm_year = day.tm_year, .tm_mon = day.tm_mon, .tm_mday = day.tm_mday - back,
				.tm_hour = (c->at[0] - '0') * 10 + c->at[1] - '0',
				.tm_min = (c->at[3] - '0') * 10 + c->at[4] - '0', .tm_isdst = -1};
		time_t due = mktime(&at);
		if (due != (time_t)-1 && due <= t)
			return (int64_t)due;
		back += weekly ? 7 : 1;
	}
	return 0;
}

void offboxcfg_words(struct buf *b, const struct offboxcfg *c)
{
	static const char *const days[] = {"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"};
	if (strcmp(c->schedule, "daily") == 0)
		buf_addf(b, "daily at %s", c->at);
	else if (strcmp(c->schedule, "weekly") == 0 && c->weekday >= 0 && c->weekday < 7)
		buf_addf(b, "%ss at %s", days[c->weekday], c->at);
	else
		buf_adds(b, "on demand only");
	buf_addf(b, ", by %s, %d copies kept", c->method, c->keep);
}
