/* SPDX-License-Identifier: GPL-2.0-only */
/* power: see power.h. The model is console/internal/power/power.go. */
#include "power.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include "gojson.h"
#include "safefile.h"

const char *power_path(const struct power *p, const char *name, char out[PATH_MAX])
{
	safefile_join(out, PATH_MAX, p->run != NULL ? p->run : POWER_RUN, name);
	return out;
}

/* The file's first line, "" when there is none. */
static const char *first_line(const char *path, char *out, size_t size)
{
	char *data = NULL;
	size_t len = 0;
	out[0] = '\0';
	if (safefile_read(path, 1024, &data, &len, NULL, 0) != 0)
		return out;
	snprintf(out, size, "%.*s", (int)strcspn(data, "\n"), data);
	free(data);
	return out;
}

static time_t clock_of(const struct power *p)
{
	struct timespec ts = {0};
	if (p->now != NULL)
		return p->now();
	clock_gettime(CLOCK_MONOTONIC, &ts); /* (a clock that is set must not end the wait) */
	return ts.tv_sec;
}

/* con-power's mark: the unit is on its way down. */
static const char *going(const struct power *p)
{
	char path[PATH_MAX], line[64];
	first_line(power_path(p, "power-now", path), line, sizeof line);
	return strcmp(line, "restart") == 0 ? "restart" : strcmp(line, "shutdown") == 0 ? "shutdown" : NULL;
}

enum power_state power_state(struct power *p, const char **action)
{
	char path[PATH_MAX], line[1024];
	if ((*action = going(p)) != NULL)
		return POWER_GOING;
	*action = p->shutdown ? "shutdown" : p->id[0] != '\0' ? "restart" : "";
	if (p->id[0] == '\0')
		return POWER_NONE;
	const bool unknown = strcmp(p->refused, POWER_UNKNOWN) == 0; /* an answer may come after all */
	if (p->refused[0] != '\0' && !unknown)
		return POWER_REFUSED;
	size_t n = strlen(p->id);
	long long age = (long long)clock_of(p) - p->at;
	first_line(power_path(p, "power.answer", path), line, sizeof line);
	if (strncmp(line, p->id, n) == 0 && line[n] == ' ') {
		const char *rest = line + n + 1, *now;
		/* The mark comes before this answer (looked for again: both may have come since) and
		 * goes only with the unit, or when it did not come about. */
		if (strcmp(rest, "ok") == 0) {
			if ((now = going(p)) != NULL) {
				*action = now;
				return POWER_GOING;
			}
			rest = POWER_NOT_DONE;
		}
		snprintf(p->refused, sizeof p->refused, "%.*s", (int)sizeof p->refused - 1,
			 strncmp(rest, "no ", 3) == 0 ? rest + 3 : rest);
	} else if (!unknown && (age > POWER_WAIT_S || age < -POWER_WAIT_S)) {
		/* gone: root's half has it, and con-power may still do it */
		bool back = unlink(power_path(p, "console/power.request", path)) == 0;
		snprintf(p->refused, sizeof p->refused, "%s", back ? POWER_NO_ANSWER : POWER_UNKNOWN);
	}
	return p->refused[0] != '\0' ? POWER_REFUSED : POWER_ASKED;
}

/* How long the unit has been running, in whole seconds as the kernel writes them. */
bool power_uptime(const struct power *p, char *out, size_t size)
{
	char path[PATH_MAX];
	safefile_join(path, sizeof path, p->sys_root != NULL && p->sys_root[0] != '\0' ? p->sys_root : "/", "proc/uptime");
	first_line(path, out, size);
	out[strcspn(out, ". ")] = '\0';
	return out[0] != '\0';
}

/* s as one word of the request (con-power prints none it does not know). */
static void add_word(struct buf *b, const char *s)
{
	size_t n = 0;
	buf_adds(b, " ");
	for (; s[n] != '\0' && n < 64; n++) {
		char ch = s[n] > ' ' && s[n] <= '~' ? s[n] : '?';
		buf_add(b, &ch, 1);
	}
	if (n == 0)
		buf_adds(b, "?");
}

/* Write the request word, which shows as a shutdown or a restart. */
static int ask(struct power *p, const char *word, bool shutdown, const char *user, const char *from, void (*about)(void *arg),
	       void *arg, char *err, size_t errlen)
{
	const char *now, *why;
	char path[PATH_MAX], up[32], id[17];
	unsigned char raw[8];
	enum power_state st = power_state(p, &now);
	if (st == POWER_ASKED || st == POWER_GOING) {
		snprintf(err, errlen, "%s", POWER_UNDER_WAY);
		return 1;
	}
	if (p->blocked != NULL && (why = p->blocked(p->arg)) != NULL) {
		snprintf(err, errlen, "%s", why);
		return 1;
	}
	if (getrandom(raw, sizeof raw, 0) != (ssize_t)sizeof raw || !power_uptime(p, up, sizeof up)) {
		snprintf(err, errlen, "%s", POWER_NO_UPTIME);
		return -1;
	}
	for (size_t i = 0; i < sizeof raw; i++)
		snprintf(id + 2 * i, 3, "%02x", raw[i]);
	if (about != NULL)
		about(arg);
	struct buf b = {0};
	buf_addf(&b, "%s %s %s", id, word, up);
	add_word(&b, user);
	add_word(&b, from);
	buf_adds(&b, "\n");
	int rc = 0;
	if (b.oom) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		rc = -2;
	} else if (safefile_write(power_path(p, "console/power.request", path), b.p, b.len, 0600, 0, err, errlen) != 0) {
		rc = -2;
	} else {
		memcpy(p->id, id, sizeof p->id);
		p->shutdown = shutdown;
		p->at = (long long)clock_of(p);
		p->refused[0] = '\0';
	}
	buf_free(&b);
	return rc;
}

int power_ask(struct power *p, bool shutdown, const char *user, const char *from, void (*about)(void *arg),
	      void *arg, char *err, size_t errlen)
{
	return ask(p, shutdown ? "shutdown" : "restart", shutdown, user, from, about, arg, err, errlen);
}

int power_for_ups(struct power *p, bool again, char *err, size_t errlen)
{
	return ask(p, again ? "shutdown-ups-again" : "shutdown-ups", true, "-", "-", NULL, NULL, err, errlen);
}

int power_from_mothership(struct power *p, const char *user, void (*about)(void *arg), void *arg, char id[17],
			  char *err, size_t errlen)
{
	char up[32], *end;
	bool known = power_uptime(p, up, sizeof up) && up[strspn(up, "0123456789")] == '\0';
	errno = 0;
	if (!known || (strtoll(up, &end, 10) < POWER_MIN_UP_S && errno == 0)) {
		snprintf(err, errlen, "%s", known ? POWER_TOO_SOON : POWER_NO_UPTIME);
		return -1;
	}
	const char *why = p->battery != NULL ? p->battery(p->arg) : NULL;
	if (why != NULL) {
		snprintf(err, errlen, "%s", why);
		return -1;
	}
	int rc = power_ask(p, false, user, "mothership", about, arg, err, errlen);
	if (rc == 0)
		memcpy(id, p->id, 17);
	return rc;
}

int power_look(struct power *p, const char *id, char *err, size_t errlen)
{
	const char *action;
	enum power_state st = power_state(p, &action);
	if (st == POWER_GOING)
		return 1;
	if (strcmp(p->id, id) != 0) { /* refused, and another has asked since */
		snprintf(err, errlen, "%s", POWER_NOT_DONE);
		return -1;
	}
	if (st != POWER_REFUSED)
		return 0;
	snprintf(err, errlen, "%s", p->refused);
	return -1;
}
