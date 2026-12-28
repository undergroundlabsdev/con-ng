/* SPDX-License-Identifier: GPL-2.0-only */
/* mpolicy: see mpolicy.h. The model is console/internal/mpolicy/mpolicy.go. */
#include "mpolicy.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gjdecode.h"
#include "safefile.h"

const char *const mpolicy_keys[MPOLICY_KEYS] = {"ports", "shell", "updates", "restore", "admin"};

static const char *const port_values[] = {"none", "watch", "use", "manage", NULL};
static const char *const switch_values[] = {"off", "on", NULL};

static const char *const *values_of(int key)
{
	return key == 0 ? port_values : switch_values;
}

/* Whether key may have value (len bytes); Go's text if not. */
static int check(int key, const char *value, size_t len, char *err, size_t errlen)
{
	const char *const *vals = values_of(key);
	if (len == 0)
		return 0;
	for (int i = 0; vals[i] != NULL; i++)
		if (strlen(vals[i]) == len && memcmp(vals[i], value, len) == 0)
			return 0;
	struct buf b = {0};
	buf_addf(&b, "%s: ", mpolicy_keys[key]);
	go_quote(&b, value, len);
	buf_addf(&b, " is not one of ");
	for (int i = 0; vals[i] != NULL; i++)
		buf_addf(&b, "%s%s", i > 0 ? ", " : "", vals[i]);
	snprintf(err, errlen, "%s", buf_str(&b) != NULL ? buf_str(&b) : safefile_errstr(ENOMEM));
	buf_free(&b);
	return -1;
}

int mpolicy_set(struct mpolicy *p, const char *key, const char *value, char *err, size_t errlen)
{
	for (int k = 0; k < MPOLICY_KEYS; k++) {
		if (strcmp(key, mpolicy_keys[k]) != 0)
			continue;
		if (check(k, value, strlen(value), err, errlen) != 0)
			return -1;
		snprintf(p->v[k], sizeof p->v[k], "%s", value);
		return 0;
	}
	char q[256];
	snprintf(err, errlen, "%s is not a key of the policy (ports, shell, updates, restore, admin)",
		 go_quotes(key, q, sizeof q));
	return -1;
}

struct mpolicy mpolicy_effective(const struct mpolicy *p, bool internet)
{
	const char *const def[MPOLICY_KEYS] = {"use", internet ? "off" : "on", "off", "off", "off"};
	struct mpolicy e = *p;
	for (int k = 0; k < MPOLICY_KEYS; k++)
		if (e.v[k][0] == '\0')
			snprintf(e.v[k], sizeof e.v[k], "%s", def[k]);
	return e;
}

struct mpolicy mpolicy_closed(void)
{
	return (struct mpolicy){{"none", "off", "off", "off", "off"}};
}

bool mpolicy_equal(const struct mpolicy *a, const struct mpolicy *b)
{
	for (int k = 0; k < MPOLICY_KEYS; k++)
		if (strcmp(a->v[k], b->v[k]) != 0)
			return false;
	return true;
}

enum level mpolicy_ports(const struct mpolicy *p)
{
	const char *v = p->v[0];
	if (v[0] == '\0' || strcmp(v, "use") == 0)
		return LEVEL_USE;
	if (strcmp(v, "watch") == 0)
		return LEVEL_WATCH;
	if (strcmp(v, "manage") == 0)
		return LEVEL_MANAGE;
	return LEVEL_NONE;
}

int mpolicy_parse_request(const char *data, size_t len, struct mpolicy *p, char *err,
			  size_t errlen)
{
	struct gjd_str s[MPOLICY_KEYS];
	struct gjd_field f[MPOLICY_KEYS];
	memset(s, 0, sizeof s);
	for (int k = 0; k < MPOLICY_KEYS; k++)
		f[k] = (struct gjd_field){mpolicy_keys[k], GJD_STR, &s[k]};
	struct gj *doc = NULL;
	char e[1200] = "";
	int rc = -1;
	if (gjd_request(data, len, len, f, MPOLICY_KEYS, "mpolicy.Policy", "Policy", &doc, e,
			sizeof e) != 0) {
		snprintf(err, errlen, "%s", e);
		goto out;
	}
	for (int k = 0; k < MPOLICY_KEYS; k++)
		if (s[k].s != NULL && check(k, s[k].s, s[k].len, err, errlen) != 0)
			goto out;
	memset(p, 0, sizeof *p);
	for (int k = 0; k < MPOLICY_KEYS; k++)
		if (s[k].s != NULL)
			snprintf(p->v[k], sizeof p->v[k], "%s", s[k].s);
	rc = 0;
out:
	gj_free(doc);
	return rc;
}

int mpolicy_parse(const char *data, size_t len, struct mpolicy *p, char *err, size_t errlen)
{
	static const char prefix[] = "not a request this takes: ";
	char e[1200] = "";
	int rc = mpolicy_parse_request(data, len, p, e, sizeof e);
	if (rc != 0) {
		const char *t = strncmp(e, prefix, sizeof prefix - 1) == 0 ? e + sizeof prefix - 1 : e;
		snprintf(err, errlen, "%s", strcmp(t, "more after the request") == 0 ? "more after the policy" : t);
	}
	return rc;
}

int mpolicy_load(const char *path, struct mpolicy *p, char *err, size_t errlen)
{
	char *data = NULL;
	size_t len = 0;
	char e[1200] = "";
	memset(p, 0, sizeof *p);
	if (safefile_read(path, 65536, &data, &len, err, errlen) != 0) {
		int why = errno;
		if (why == ENOENT)
			return 0;
		*p = mpolicy_closed();
		errno = why;
		return -1;
	}
	int rc = mpolicy_parse(data, len, p, e, sizeof e);
	free(data);
	if (rc != 0) {
		if (err != NULL && errlen > 0)
			snprintf(err, errlen, "%s: %s", path, e);
		*p = mpolicy_closed();
		errno = EINVAL;
	}
	return rc;
}

void mpolicy_encode(struct buf *out, const struct mpolicy *p)
{
	buf_adds(out, "{\n");
	for (int k = 0; k < MPOLICY_KEYS; k++)
		buf_addf(out, "  \"%s\": \"%s\"%s\n", mpolicy_keys[k], p->v[k],
			 k + 1 < MPOLICY_KEYS ? "," : "");
	buf_adds(out, "}\n");
}

int mpolicy_write_owned(const char *path, const char *data, size_t len, char *err, size_t errlen)
{
	uid_t uid = (uid_t)-1;
	gid_t gid = (gid_t)-1;
	if (geteuid() == 0) { /* root's command: the file is the service's from the first moment */
		char dir[4096];
		struct stat st;
		safefile_join(dir, sizeof dir, path, "..");
		if (stat(dir, &st) != 0) {
			snprintf(err, errlen, "stat %s: %s", dir, safefile_errstr(errno));
			return -1;
		}
		uid = st.st_uid;
		gid = st.st_gid;
	}
	return safefile_write_as(path, data, len, 0600, 1, uid, gid, err, errlen);
}

int mpolicy_save(const char *path, const struct mpolicy *p, char *err, size_t errlen)
{
	struct buf b = {0};
	mpolicy_encode(&b, p);
	int rc = -1;
	if (b.oom)
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	else
		rc = mpolicy_write_owned(path, b.p, b.len, err, errlen);
	buf_free(&b);
	return rc;
}

/* How much value v of key k allows. */
static int rank(int k, const char *v)
{
	if (k == 0)
		return strcmp(v, "none") == 0 ? 0 : strcmp(v, "watch") == 0 ? 1 : strcmp(v, "manage") == 0 ? 3 : 2;
	if (v[0] == '\0') /* the shell: on, or off over the Internet; the others: off */
		return strcmp(mpolicy_keys[k], "shell") == 0 ? 1 : 0;
	return strcmp(v, "on") == 0 ? 2 : 0;
}

/* Of each key the one of the two that allows less, in *p. */
static void lower(struct mpolicy *p, const struct mpolicy *h)
{
	for (int k = 0; k < MPOLICY_KEYS; k++)
		if (rank(k, h->v[k]) < rank(k, p->v[k]))
			memcpy(p->v[k], h->v[k], sizeof p->v[k]);
}

int mpolicy_now(const char *path, const char *held, struct mpolicy *p, char *err, size_t errlen)
{
	struct mpolicy h;
	char ignore[1200];
	int rc = mpolicy_load(path, p, err, errlen), why = errno;
	if (held != NULL && access(held, F_OK) == 0) {
		mpolicy_load(held, &h, ignore, sizeof ignore); /* damaged: the closed one */
		lower(p, &h);
		if (rc == 0) {
			if (err != NULL)
				snprintf(err, errlen, "%s", "the last policy set could not be saved yet: what it lowers is in force and is saved as soon as there is room; what it raises is not: set that again then");
			return 1;
		}
	}
	errno = why;
	return rc;
}

void mpolicy_not_saved(char *err, size_t errlen, const char *why)
{
	snprintf(err, errlen, "the policy is NOT SAVED (%s): what it lowers is in force now and is saved as soon as there is room (tried every few seconds); what it raises is not: set that again then. Until it is saved, a restart of the unit brings the old policy back", why);
}

/* Save p, or else hold it; the folder is this caller's (busy: it is not, with why). */
static int change(const char *path, const char *held, const struct mpolicy *p, bool busy, char *why, size_t whylen,
		  char *err, size_t errlen)
{
	char ignore[600];
	if (!busy && mpolicy_save(path, p, why, whylen) == 0) {
		if (held != NULL)
			unlink(held);
		return 0;
	}
	if (held == NULL || mpolicy_save(held, p, ignore, sizeof ignore) != 0) {
		snprintf(err, errlen, "%s", why);
		return -1;
	}
	mpolicy_not_saved(err, errlen, why);
	return 1;
}

int mpolicy_change(const char *path, const char *held, const struct mpolicy *p, char *err, size_t errlen)
{
	char why[600] = "";
	int lock = safefile_lock(path, MPOLICY_LOCK_MS, why, sizeof why);
	int rc = change(path, held, p, lock == -1, why, sizeof why, err, errlen);
	if (lock >= 0)
		close(lock);
	return rc;
}

int mpolicy_change_key(const char *path, const char *held, const char *key, const char *value, char *err, size_t errlen)
{
	char why[600] = "", ignore[1200];
	struct mpolicy p;
	int lock = safefile_lock(path, MPOLICY_LOCK_MS, why, sizeof why);
	mpolicy_now(path, held, &p, ignore, sizeof ignore);
	int rc = mpolicy_set(&p, key, value, err, errlen);
	if (rc == 0)
		rc = change(path, held, &p, lock == -1, why, sizeof why, err, errlen);
	if (lock >= 0)
		close(lock);
	return rc;
}

int mpolicy_hold(const char *held, const struct mpolicy *p, struct mpolicy *was, char *err, size_t errlen)
{
	struct mpolicy h = *p;
	char ignore[1200];
	bool there = access(held, F_OK) == 0;
	if (there) {
		mpolicy_load(held, was, ignore, sizeof ignore);
		lower(&h, was);
	}
	if (mpolicy_save(held, &h, err, errlen) != 0)
		return -1;
	return there ? 1 : 0;
}

int64_t mpolicy_retry_pause(int64_t was)
{
	if (was <= 0)
		return MPOLICY_RETRY_MS;
	return was * 2 < MPOLICY_RETRY_MAX_MS ? was * 2 : MPOLICY_RETRY_MAX_MS;
}

int mpolicy_retry(const char *path, const char *held, char *err, size_t errlen)
{
	struct mpolicy p;
	char ignore[1200];
	if (access(held, F_OK) != 0)
		return 0;
	int mine = safefile_lock(path, 0, err, errlen), rc = -1;
	if (mine == -1)
		return -1;
	if (access(held, F_OK) != 0) {
		rc = 0;
	} else {
		mpolicy_now(path, held, &p, ignore, sizeof ignore);
		if (mpolicy_save(path, &p, err, errlen) == 0) {
			unlink(held);
			rc = 1;
		}
	}
	if (mine >= 0)
		close(mine);
	return rc;
}

void mpolicy_words(struct buf *out, const struct mpolicy *p)
{
	for (int k = 0; k < MPOLICY_KEYS; k++)
		buf_addf(out, "%s%s %s", k > 0 ? ", " : "", mpolicy_keys[k],
			 p->v[k][0] != '\0' ? p->v[k] : "(default)");
}

void mpolicy_json(struct buf *out, const struct mpolicy *p, bool sorted)
{
	static const int plain[] = {0, 1, 2, 3, 4}, by_name[] = {4, 0, 3, 1, 2};
	for (int i = 0; i < MPOLICY_KEYS; i++) {
		int k = sorted ? by_name[i] : plain[i];
		buf_addf(out, "%s\"%s\":\"%s\"", i > 0 ? "," : "{", mpolicy_keys[k], p->v[k]);
	}
	buf_adds(out, "}");
}
