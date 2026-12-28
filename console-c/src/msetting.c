/* SPDX-License-Identifier: GPL-2.0-only */
/* msetting: see msetting.h. The model is console/internal/mpolicy (systems.go, switch.go). */
#include "msetting.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gjdecode.h"
#include "mpolicy.h"
#include "msockd.h" /* MSOCK_JOINED */
#include "safefile.h"

#define ID_HEX 32
#define HELD_TAIL ".held"
#define RECORD "joined"

const struct msetting_kind msettings[MSET_COUNT] = {
	{"mothership-systems.json", "systems", NULL, false},
	{"mothership-restart.json", "restart", "restart this unit", false},
	{"mothership-usb.json", "usb", "see and open this unit's USB consoles", false},
	{"mothership-updates.json", "take-updates", "update this unit", true},
};

static const char *const levels[] = {"none", "watch", "use", "manage", NULL};
static const char *const offon[] = {"off", "on", NULL};
static const char *const three[] = {"off", "once", "on", NULL};
#define SPENT "update " /* begins the "for" of an off that an update has left */

static bool is_switch(enum msetting w)
{
	return msettings[w].what != NULL;
}

static const char *const *values(enum msetting w)
{
	return !is_switch(w) ? levels : msettings[w].three ? three : offon;
}

/* How much value v allows. */
static int rank(enum msetting w, const char *v)
{
	const char *const *vals = values(w);
	for (int i = 0; vals[i] != NULL; i++)
		if (strcmp(v, vals[i]) == 0)
			return i;
	return 0;
}

static const char *least(enum msetting w)
{
	return is_switch(w) ? offon[0] : levels[0];
}

int msetting_valid(enum msetting w, const char *value, char *err, size_t errlen)
{
	if ((!is_switch(w) && value[0] == '\0') || rank(w, value) > 0 || strcmp(value, least(w)) == 0)
		return 0;
	char q[256];
	snprintf(err, errlen, "%s: %s is not one of %s", msettings[w].key, go_quotes(value, q, sizeof q),
		 msettings[w].three ? "off, once, on" : is_switch(w) ? "on, off" : "none, watch, use, manage");
	return -1;
}

static const char *path_of(const char *dir, const char *name, char out[PATH_MAX])
{
	safefile_join(out, PATH_MAX, dir, name);
	return out;
}

static const char *held_path(const struct msetting_at *a, enum msetting w, char out[PATH_MAX])
{
	char name[64];
	snprintf(name, sizeof name, "%s" HELD_TAIL, msettings[w].file);
	return path_of(a->held, name, out);
}

/* ---- the joining ---- */

/* The id in the record that the unit has joined, "" for none. false: it has not. */
static bool joining(const char *dir, char id[ID_HEX + 1])
{
	char path[PATH_MAX], *data = NULL;
	size_t len = 0;
	id[0] = '\0';
	if (safefile_read(path_of(dir, MSOCK_JOINED, path), 256, &data, &len, NULL, 0) != 0)
		return false;
	const size_t at = sizeof RECORD; /* after the word and a space */
	if (len == at + ID_HEX + 1 && memcmp(data, RECORD " ", at) == 0 && data[len - 1] == '\n' &&
	    strspn(data + at, "0123456789abcdef") == ID_HEX) {
		memcpy(id, data + at, ID_HEX);
		id[ID_HEX] = '\0';
	}
	free(data);
	return true;
}

bool msetting_joined(const char *dir, char id[MSET_ID])
{
	return joining(dir, id);
}

int msetting_rank(enum msetting w, const char *value)
{
	return rank(w, value);
}

const char *msetting_manifest(enum msetting w, const char *value)
{
	return msettings[w].three ? three[rank(w, value)] : rank(w, value) > 0 ? "true" : "false";
}

static bool leaving(const struct msetting_at *a)
{
	struct stat st;
	return a->leaving != NULL && !(lstat(a->leaving, &st) != 0 && errno == ENOENT);
}

/* The joining's id, given to it if it has none. 0, or -1. */
static int joining_named(const struct msetting_at *a, char id[ID_HEX + 1], char *err, size_t errlen)
{
	if (leaving(a) || !joining(a->dir, id)) {
		snprintf(err, errlen, "%s", MSET_NO_MOTHERSHIP);
		errno = ENOENT;
		return -1;
	}
	if (id[0] != '\0')
		return 0;
	unsigned char raw[ID_HEX / 2];
	char path[PATH_MAX], line[sizeof RECORD + ID_HEX + 2];
	if (getrandom(raw, sizeof raw, 0) != (ssize_t)sizeof raw) {
		snprintf(err, errlen, "%s", safefile_errstr(errno));
		return -1;
	}
	for (size_t i = 0; i < sizeof raw; i++)
		snprintf(id + 2 * i, 3, "%02x", raw[i]);
	int n = snprintf(line, sizeof line, RECORD " %s\n", id);
	path_of(a->dir, MSOCK_JOINED, path);
	if (mpolicy_write_owned(path, line, (size_t)n, err, errlen) != 0)
		return -1;
	/* A leave marks itself before it removes the record: one that came in between is seen now, and one
	 * that comes later removes this. */
	if (leaving(a)) {
		unlink(path);
		snprintf(err, errlen, "%s", MSET_NO_MOTHERSHIP);
		errno = ENOENT;
		return -1;
	}
	return 0;
}

/* ---- the files ---- */

static int bad(const char *path, const char *why, char *err, size_t errlen)
{
	static const char prefix[] = "not a request this takes: ";
	if (strncmp(why, prefix, sizeof prefix - 1) == 0)
		why += sizeof prefix - 1;
	snprintf(err, errlen, "%s: %s", path, strcmp(why, "more after the request") == 0 ? "more after the setting" : why);
	return -1;
}

/* spent, if not NULL: the update that used a once up, "" for none. */
static int load(const char *dir, enum msetting w, char value[MSET_VALUE], char *spent, char *err, size_t errlen)
{
	char path[PATH_MAX], why[1200] = "", *data = NULL, id[ID_HEX + 1];
	bool words = !is_switch(w) || msettings[w].three;
	if (spent != NULL)
		spent[0] = '\0';
	size_t len = 0;
	snprintf(value, MSET_VALUE, "%s", is_switch(w) ? "off" : "");
	if (safefile_read(path_of(dir, msettings[w].file, path), 1024, &data, &len, err, errlen) != 0) {
		if (errno == ENOENT)
			return 0;
		snprintf(value, MSET_VALUE, "%s", least(w));
		return -1;
	}
	struct gjd_str text = {.s = ""}, whose = {0};
	struct gjd_bool on = {0};
	const struct gjd_field one[] = {{msettings[w].key, GJD_STR, &text}};
	const struct gjd_field two[] = {{msettings[w].key, GJD_PBOOL, &on}, {"for", GJD_PSTR, &whose}};
	const struct gjd_field word[] = {{msettings[w].key, GJD_PSTR, &text}, {"for", GJD_PSTR, &whose}};
	struct gj *doc = NULL;
	int rc = gjd_request(data, len, len, !is_switch(w) ? one : words ? word : two, is_switch(w) ? 2 : 1,
			     is_switch(w) ? "mpolicy.Switch" : "mpolicy.systemsDoc", is_switch(w) ? "Switch" : "systemsDoc",
			     &doc, why, sizeof why);
	if (rc != 0) {
		rc = bad(path, why, err, errlen);
	} else if (is_switch(w) && words) {
		if (!text.set || !whose.set)
			rc = bad(path, "not this setting", err, errlen);
		else if (strlen(text.s) != text.len || msetting_valid(w, text.s, why, sizeof why) != 0)
			rc = bad(path, why, err, errlen);
		else if (rank(w, text.s) > 0 && joining(dir, id) && id[0] != '\0' && strcmp(id, whose.s) == 0)
			snprintf(value, MSET_VALUE, "%s", text.s);
		else if (rank(w, text.s) == 0 && spent != NULL && strncmp(whose.s, SPENT, sizeof SPENT - 1) == 0)
			snprintf(spent, MSET_ID, "%s", whose.s + sizeof SPENT - 1);
	} else if (is_switch(w)) {
		if (!on.set || !whose.set)
			rc = bad(path, "not this setting", err, errlen);
		else if (on.v && joining(dir, id) && id[0] != '\0' && strcmp(id, whose.s) == 0)
			snprintf(value, MSET_VALUE, "on");
	} else if (strlen(text.s) != text.len || msetting_valid(w, text.s, why, sizeof why) != 0) {
		rc = bad(path, why, err, errlen);
	} else {
		snprintf(value, MSET_VALUE, "%s", text.s);
	}
	if (rc != 0)
		snprintf(value, MSET_VALUE, "%s", least(w));
	gj_free(doc);
	free(data);
	return rc;
}

int msetting_file(const char *dir, enum msetting w, char value[MSET_VALUE], char *err, size_t errlen)
{
	char ignore[1300];
	return load(dir, w, value, NULL, err != NULL ? err : ignore, err != NULL ? errlen : sizeof ignore);
}

void msetting_systems_text(const char *value, char *out, size_t size)
{
	snprintf(out, size, "{\n  \"%s\": \"%s\"\n}\n", msettings[MSET_SYSTEMS].key, value);
}

static int save(const struct msetting_at *a, enum msetting w, const char *value, char *err, size_t errlen)
{
	char path[PATH_MAX], text[128], id[ID_HEX + 1] = "";
	path_of(a->dir, msettings[w].file, path);
	bool on = is_switch(w) && rank(w, value) > 0;
	if (on && joining_named(a, id, err, errlen) != 0)
		return -1;
	if (msettings[w].three)
		snprintf(text, sizeof text, "{\"%s\":\"%s\",\"for\":\"%s\"}\n", msettings[w].key, value, id);
	else if (is_switch(w))
		snprintf(text, sizeof text, "{\"%s\":%s,\"for\":\"%s\"}\n", msettings[w].key, on ? "true" : "false", id);
	else
		msetting_systems_text(value, text, sizeof text);
	int rc = mpolicy_write_owned(path, text, strlen(text), err, errlen);
	/* no file is off too: one is removed where none can be written any more */
	return rc != 0 && is_switch(w) && !on && (unlink(path) == 0 || errno == ENOENT) ? 0 : rc;
}

int msetting_lower(const char *dir, enum msetting w, const char *value, char *err, size_t errlen)
{
	const struct msetting_at at = {.dir = dir};
	return save(&at, w, value, err, errlen);
}

int msetting_spend(const struct msetting_at *a, const char *job, char *err, size_t errlen)
{
	char path[PATH_MAX], text[160];
	int lock = safefile_lock(path_of(a->dir, msettings[MSET_UPDATES].file, path), MPOLICY_LOCK_MS, err, errlen);
	if (lock == -1)
		return -1;
	snprintf(text, sizeof text, "{\"%s\":\"off\",\"for\":\"" SPENT "%.32s\"}\n", msettings[MSET_UPDATES].key, job);
	int rc = mpolicy_write_owned(path, text, strlen(text), err, errlen);
	safefile_unlock(lock);
	return rc;
}

int msetting_unspend(const struct msetting_at *a, const char *job, char *err, size_t errlen)
{
	char path[PATH_MAX], v[MSET_VALUE], spent[MSET_ID];
	int lock = safefile_lock(path_of(a->dir, msettings[MSET_UPDATES].file, path), MPOLICY_LOCK_MS, err, errlen), rc;
	if (lock == -1)
		return -1;
	rc = load(a->dir, MSET_UPDATES, v, spent, err, errlen);
	if (rc == 0 && spent[0] != '\0' && strcmp(spent, job) == 0)
		rc = save(a, MSET_UPDATES, "once", err, errlen);
	safefile_unlock(lock);
	return rc;
}

/* ---- what is held ---- */

/* The value held for w; false for none. What is not a value is the least. */
static bool held(const struct msetting_at *a, enum msetting w, char value[MSET_VALUE])
{
	char path[PATH_MAX], *data = NULL;
	size_t len = 0;
	if (a->held == NULL || access(held_path(a, w, path), F_OK) != 0)
		return false;
	snprintf(value, MSET_VALUE, "%s", least(w));
	if (safefile_read(path, MSET_VALUE, &data, &len, NULL, 0) == 0 && len < MSET_VALUE)
		snprintf(value, MSET_VALUE, "%s", data);
	free(data);
	return true;
}

static int hold(const struct msetting_at *a, enum msetting w, const char *value, char *err, size_t errlen)
{
	char path[PATH_MAX];
	return a->held == NULL ? -1 : mpolicy_write_owned(held_path(a, w, path), value, strlen(value), err, errlen);
}

static void let_go(const struct msetting_at *a, enum msetting w)
{
	char path[PATH_MAX];
	if (a->held != NULL)
		unlink(held_path(a, w, path));
}

int msetting_now(const struct msetting_at *a, enum msetting w, char value[MSET_VALUE], char *err, size_t errlen)
{
	char h[MSET_VALUE], ignore[1300];
	int rc = load(a->dir, w, value, NULL, err != NULL ? err : ignore, err != NULL ? errlen : sizeof ignore);
	if (held(a, w, h) && rank(w, h) <= rank(w, value)) {
		snprintf(value, MSET_VALUE, "%s", h);
		if (rc == 0) {
			if (err != NULL)
				snprintf(err, errlen, "%s could not be saved yet: it is in force, and saved as soon as there is room", msettings[w].key);
			return 1;
		}
	}
	return rc;
}

bool msetting_on(const struct msetting_at *a, enum msetting w)
{
	char v[MSET_VALUE];
	return a->dir != NULL && msetting_now(a, w, v, NULL, 0) >= 0 && strcmp(v, "on") == 0;
}

enum level msetting_systems(const struct msetting_at *a)
{
	char v[MSET_VALUE];
	if (a->dir == NULL)
		return LEVEL_NONE;
	msetting_now(a, MSET_SYSTEMS, v, NULL, 0);
	return (enum level)(LEVEL_NONE + rank(MSET_SYSTEMS, v));
}

int msetting_set(const struct msetting_at *a, enum msetting w, const char *value, char *err, size_t errlen)
{
	char path[PATH_MAX], why[600] = "", ignore[600], now[MSET_VALUE];
	if (msetting_valid(w, value, err, errlen) != 0)
		return -1;
	int lock = safefile_lock(path_of(a->dir, msettings[w].file, path), MPOLICY_LOCK_MS, why, sizeof why), rc = 0;
	if (lock == -1 || save(a, w, value, why, sizeof why) != 0) {
		int e = lock == -1 ? EBUSY : errno;
		msetting_now(a, w, now, ignore, sizeof ignore);
		bool lowers = rank(w, value) < rank(w, now) || (rank(w, value) == rank(w, now) && held(a, w, now));
		if (lowers && hold(a, w, value, ignore, sizeof ignore) == 0) {
			rc = 1;
			snprintf(err, errlen, "%s is NOT SAVED (%s): it is in force now and is saved as soon as there is room (tried every few seconds). Until then, a restart of the unit brings the old value back", msettings[w].key, why);
		} else {
			rc = -1;
			snprintf(err, errlen, "%s", why);
			errno = e;
		}
	} else {
		let_go(a, w);
	}
	int e = errno;
	safefile_unlock(lock);
	errno = e;
	return rc;
}

void msetting_hold(const struct msetting_at *a, enum msetting w, const char *value, struct msetting_held *was)
{
	char now[MSET_VALUE], ignore[1300];
	memset(was, 0, sizeof *was);
	if (a->held == NULL)
		return;
	was->had = held(a, w, was->value);
	msetting_now(a, w, now, ignore, sizeof ignore);
	was->ours = rank(w, value) < rank(w, now) && hold(a, w, value, ignore, sizeof ignore) == 0;
}

void msetting_unhold(const struct msetting_at *a, enum msetting w, const struct msetting_held *was)
{
	char ignore[600];
	if (!was->ours)
		return;
	if (!was->had || hold(a, w, was->value, ignore, sizeof ignore) != 0)
		let_go(a, w);
}

bool msetting_asked(const char *dir, enum msetting w)
{
	char path[PATH_MAX];
	struct stat st;
	return lstat(path_of(dir, msettings[w].file, path), &st) == 0 || errno != ENOENT;
}

bool msetting_waits(const struct msetting_at *a)
{
	char path[PATH_MAX];
	for (int w = 0; a->held != NULL && w < MSET_COUNT; w++)
		if (access(held_path(a, (enum msetting)w, path), F_OK) == 0)
			return true;
	return false;
}

int msetting_retry(const struct msetting_at *a, char *err, size_t errlen)
{
	char path[PATH_MAX], v[MSET_VALUE], ignore[1300];
	int rc = 0;
	if (!msetting_waits(a))
		return 0;
	int lock = safefile_lock(path_of(a->dir, msettings[0].file, path), 0, err, errlen);
	if (lock == -1)
		return -1;
	for (int i = 0; i < MSET_COUNT; i++) {
		enum msetting w = (enum msetting)i;
		if (!held(a, w, v))
			continue;
		msetting_now(a, w, v, ignore, sizeof ignore);
		/* (A switch that is on is so in its file; what is held never raises one.) */
		if ((!is_switch(w) || msettings[w].three || strcmp(v, "off") == 0) && save(a, w, v, err, errlen) != 0) {
			rc = -1;
			continue;
		}
		let_go(a, w);
		if (rc == 0)
			rc = 1;
	}
	safefile_unlock(lock);
	return rc;
}

void msetting_forget(const struct msetting_at *a)
{
	char path[PATH_MAX];
	for (int i = 0; i < MSET_COUNT; i++)
		if (is_switch((enum msetting)i)) {
			unlink(path_of(a->dir, msettings[i].file, path));
			let_go(a, (enum msetting)i);
		}
}
