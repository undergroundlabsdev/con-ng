/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * ldapdrive: ldapd driven from outside, for the comparison with its twin in Go
 * (console/internal/aaa/ldaptwin_test.go, which has the clock, the directory and the chance).
 *
 * A line for each command, its words between spaces, "-" for an empty one and each text in hexadecimal:
 *   clock NOW RUN-MS CHANCE ROOM | setting [DIR] | people OPEN [NAME ID ADMIN]... | step | login NAME 1|- PW
 *   fetch NAME | gone all|NAME... | forget NAME | retry | state | restart
 * What it says: NOTE, ALERT, then DONE and the result. A question is "ASK ROUND QUESTION"; commands are then
 * taken until "answer HEX" or "fail TEXT".
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ldapd.h"
#include "safefile.h"

static int64_t now_s, run_now;
static double chance;
static bool room;
static struct ldapd *d;
static struct ldap_who users[LDAPW_PEOPLE_MAX * 2];
static int nusers;
static const char *state_dir, *run_dir;

static int64_t now(void) { return now_s; }
static int64_t running(void) { return run_now; }
static double by_chance(void) { return chance; }
static bool has_room(void) { return room; }

static void hex(const void *p, size_t n)
{
	if (n == 0)
		putchar('-');
	for (size_t i = 0; i < n; i++)
		printf("%02x", ((const unsigned char *)p)[i]);
}

static size_t unhex(char *s)
{
	size_t n = 0;
	unsigned v;
	for (const char *h = s; h[0] != '\0' && h[0] != '-' && sscanf(h, "%2x", &v) == 1; h += 2)
		s[n++] = (char)v;
	s[n] = '\0';
	return n;
}

static void say(void *arg, bool alert, const char *text)
{
	(void)arg;
	printf(alert ? "ALERT " : "NOTE ");
	hex(text, strlen(text));
	putchar('\n');
}

static bool command(struct buf *out, int *rc, char *err, size_t errlen);

/* 0, or -1: the question failed. */
static int question(bool round, const struct buf *q, struct buf *out, char *err, size_t errlen)
{
	int rc = 0;
	printf("ASK %d ", round);
	hex(q->p, q->len);
	putchar('\n');
	fflush(stdout);
	while (command(out, &rc, err, errlen))
		;
	return rc;
}

static int ask(void *arg, const struct buf *q, struct buf *out, char *err, size_t errlen)
{
	(void)arg;
	return question(true, q, out, err, errlen);
}

static void start(void)
{
	const struct ldapd_env env = {.state = state_dir, .run = run_dir, .ask = ask, .now = now, .running = running, .chance = by_chance, .room = has_room};
	d = ldapd_new(&env);
	if (d == NULL)
		exit(3);
}

static char *word(char **at)
{
	static char none[1];
	char *w = strsep(at, " ");
	return w != NULL ? w : none;
}

static void login(char **at)
{
	char *name = word(at), *uid = word(at), *pw = word(at);
	struct ldapd_login l;
	struct ldapd_verdict v;
	struct buf q = {.secret = true}, out = {0};
	char err[1024];
	const struct ldap_who *who = NULL;
	unhex(name);
	unhex(pw);
	for (int i = 0; i < nusers && uid[0] != '-'; i++)
		if (strcmp(users[i].name, name) == 0)
			who = &users[i];
	if (ldapd_login_begin(d, &l, name, who, pw, &q, &v)) {
		const int rc = question(false, &q, &out, err, sizeof err);
		ldapd_login_end(d, &l, out.p, out.len, rc != 0 ? err : NULL, &v);
	}
	buf_free(&q);
	buf_free(&out);
	printf("VERDICT %d %s %s %ld ", v.kind, v.out != LW_NONE ? ldap_word_name(v.out) : "-", v.word != LW_NONE ? ldap_word_name(v.word) : "-", v.shake);
	hex(v.server, strlen(v.server));
	putchar(' ');
	hex(v.text, strlen(v.text));
	putchar('\n');
}

static void setting(char **at)
{
	char *dir = word(at), path[4096], err[1024];
	struct aaacfg c;
	size_t n;
	unhex(dir);
	safefile_join(path, sizeof path, dir, AAA_FILE);
	if (dir[0] == '\0') {
		ldapd_setting(d, NULL, "", 0);
		return;
	}
	if (aaacfg_load(path, &c, err, sizeof err) != 0) {
		fprintf(stderr, "%s\n", err);
		exit(4);
	}
	char *ca = aaacfg_read_ca(dir, &n, NULL);
	ldapd_setting(d, &c, ca != NULL ? ca : "", n);
	free(ca);
}

/* False: an answer or the end. */
static bool command(struct buf *out, int *rc, char *err, size_t errlen)
{
	char *line = NULL, *at;
	size_t cap = 0;
	ssize_t n = getline(&line, &cap, stdin);
	if (n <= 0)
		exit(0);
	line[n - 1] = '\0';
	at = line;
	const char *w = word(&at);
	bool more = true;
	int res = 0;
	char why[1024] = "";
	struct buf text = {0};
	if (strcmp(w, "answer") == 0) {
		char *h = word(&at);
		buf_add(out, h, unhex(h));
		more = false;
	} else if (strcmp(w, "fail") == 0) {
		char *h = word(&at);
		unhex(h);
		snprintf(err, errlen, "%s", h);
		*rc = -1;
		more = false;
	} else if (strcmp(w, "clock") == 0) {
		now_s = atoll(word(&at));
		run_now = atoll(word(&at));
		chance = atof(word(&at));
		room = atoi(word(&at)) != 0;
	} else if (strcmp(w, "setting") == 0) {
		setting(&at);
	} else if (strcmp(w, "people") == 0) {
		const bool open = atoi(word(&at)) != 0;
		for (nusers = 0; at != NULL && at[0] != '\0'; nusers++) {
			char *name = word(&at);
			unhex(name);
			snprintf(users[nusers].name, sizeof users[0].name, "%.32s", name);
			if (!ldap_id_of(word(&at), &users[nusers].id))
				exit(6);
			users[nusers].admin = atoi(word(&at)) != 0;
		}
		ldapd_people(d, users, nusers, open);
	} else if (strcmp(w, "step") == 0) {
		buf_addf(&text, "%lld", (long long)ldapd_step(d));
	} else if (strcmp(w, "login") == 0) {
		login(&at);
	} else if (strcmp(w, "fetch") == 0) {
		char *h = word(&at);
		unhex(h);
		res = ldapd_fetch(d, h, why, sizeof why);
	} else if (strcmp(w, "gone") == 0) {
		const char *only[64];
		int k = 0;
		while (at != NULL && k < 64) {
			char *h = word(&at);
			unhex(h);
			only[k++] = h;
		}
		(void)ldapd_gone(d, only, k == 0 ? -1 : k, &text);
	} else if (strcmp(w, "forget") == 0) {
		char *h = word(&at);
		unhex(h);
		res = ldapd_forget(d, h, why, sizeof why);
	} else if (strcmp(w, "retry") == 0) {
		ldapd_retry(d);
	} else if (strcmp(w, "state") == 0) {
		ldapd_state(d, &text);
	} else if (strcmp(w, "restart") == 0) {
		ldapd_free(d);
		start();
	} else {
		fprintf(stderr, "ldapdrive: %s?\n", w);
		exit(5);
	}
	if (more) {
		ldapd_events(d, say, NULL);
		buf_adds(&text, why);
		printf("DONE %d ", res);
		hex(buf_str(&text), text.len);
		putchar('\n');
		fflush(stdout);
	}
	buf_free(&text);
	free(line);
	return more;
}

int main(int argc, char **argv)
{
	if (argc != 3)
		return 2;
	state_dir = argv[1];
	run_dir = argv[2];
	start();
	while (command(NULL, NULL, NULL, 0))
		;
	return 0;
}
