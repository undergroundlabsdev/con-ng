/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * taaa.h: a stand-in for con-aaa and con-aaa-tls: a shell script that keeps the question it
 * was given and gives the answer the test wrote. Include it after t.h and tfix.h.
 *
 * In the folder taaa_dir: asked (the last question; its arguments in args), asked-WORD (the last with that
 * first argument), answer (bytes to
 * give), status (its exit status, none: 0), hold (while it is there the script waits), count
 * (a line for each start).
 */
#ifndef CONSOLE_C_TESTS_TAAA_H
#define CONSOLE_C_TESTS_TAAA_H

#include "aaa.h"
#include "users.h"

static char taaa_dir[2100];

#ifdef TAAA_SPAWN
#include <dlfcn.h>
#include <spawn.h>

/* aaa.c's posix_spawn, to have no room for one more process. */
static int spawn_fails; /* its errno */

int posix_spawn(pid_t *restrict pid, const char *restrict path,
		const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *restrict at,
		char *const argv[restrict], char *const envp[restrict])
{
	typedef int (*fn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
			  const posix_spawnattr_t *, char *const *, char *const *);
	fn real = (fn)(uintptr_t)dlsym(RTLD_NEXT, "posix_spawn");
	return spawn_fails != 0 ? spawn_fails : real(pid, path, fa, at, argv, envp);
}
#endif

/* A user of the unit, as aaa_login takes him; NULL: the unit has no such user. */
T_FN const struct user *taaa_user(bool there)
{
	static struct user u;
	u.uid = 5001;
	return there ? &u : NULL;
}

T_FN void taaa_up(void)
{
	snprintf(taaa_dir, sizeof taaa_dir, "%s/helpers", t_tmpdir());
	mkdir(taaa_dir, 0700);
	struct buf b = {0};
	buf_addf(&b, "#!/bin/sh\nd='%s'\necho x >> $d/count\ncat > $d/asked.$$\n"
		     "cat /proc/self/oom_score_adj > $d/oom\ncp $d/asked.$$ $d/asked-$1.$$\nmv $d/asked-$1.$$ $d/asked-$1\nmv $d/asked.$$ $d/asked\necho \"$0 $*\" > $d/args\nenv > $d/env\n"
		     "while [ -e $d/hold ]; do sleep 0.02; done\n"
		     "[ -e $d/script ] && . $d/script\n"
		     "cat $d/answer\n[ -e $d/status ] && exit $(cat $d/status)\nexit 0\n", taaa_dir);
	put(path_in(taaa_dir, "con-aaa"), b.p, b.len, 0700);
	put(path_in(taaa_dir, "con-aaa-tls"), b.p, b.len, 0700);
	buf_free(&b);
}

/* The next answers: kind (Y, N, U, E, R), server, text, a handshake's milliseconds; stale: why
 * the files that worked last were used ("": they were not). */
T_FN void taaa_answer_all(char kind, const char *server, const char *text, unsigned long shake,
			  const char *stale)
{
	uint8_t out[4096];
	struct wire_out w = {.p = out, .cap = sizeof out, .len = 1};
	out[0] = (uint8_t)kind;
	wire_puts(&w, server);
	wire_puts(&w, text);
	wire_putn(&w, shake);
	wire_puts(&w, stale);
	put(path_in(taaa_dir, "tmp"), (char *)out, w.len, 0600);
	rename(path_in(taaa_dir, "tmp"), path_in(taaa_dir, "answer"));
}

T_FN void taaa_answer_in(char kind, const char *server, const char *text, unsigned long shake)
{
	taaa_answer_all(kind, server, text, shake, "");
}

T_FN void taaa_answer(char kind, const char *server, const char *text)
{
	taaa_answer_in(kind, server, text, 0);
}

T_FN void taaa_raw(const char *data, size_t n)
{
	put(path_in(taaa_dir, "answer"), data, n, 0600);
}

T_FN void taaa_hold(bool on)
{
	if (on)
		put(path_in(taaa_dir, "hold"), "", 0, 0600);
	else
		unlink(path_in(taaa_dir, "hold"));
}

/* The helpers started so far. */
T_FN int taaa_count(void)
{
	size_t n = 0;
	char *s = slurp(path_in(taaa_dir, "count"), &n);
	free(s);
	return (int)n / 2;
}

/* The fields of the last question, joined by "|" (bytes that do not print as ?); then, over
 * TLS, the state and the bytes of each file. */
T_FN const char *taaa_asked(void)
{
	static char out[20000];
	size_t n = 0, o = 0;
	char *s = slurp(path_in(taaa_dir, "asked"), &n);
	struct wire_in w = {.p = (const uint8_t *)s, .len = n};
	bool tls = false;
	unsigned long left = 8; /* fields: those before the servers, then them and three more */
	for (int f = 0; s != NULL && w.at < w.len && !w.bad; f++) {
		size_t k;
		const uint8_t *p;
		if (left > 0) {
			p = wire_get(&w, 65535, &k);
			left--;
			tls |= f == 1 && k == 3;
			if (f == 7)
				left = 3 + (k == 1 ? (unsigned long)(p[0] - '0') : 0);
		} else if (tls && w.len - w.at >= 5) {
			p = w.p + w.at;
			k = (size_t)p[1] << 24 | (size_t)p[2] << 16 | (size_t)p[3] << 8 | p[4];
			w.at += 5 + k;
			if (k > w.len || w.at > w.len || o + k + 3 > sizeof out)
				break;
			out[o++] = '|';
			out[o++] = (char)p[0];
			memcpy(out + o, p + 5, k);
			o += k;
			continue;
		} else {
			break;
		}
		if (o > 0)
			out[o++] = '|';
		for (size_t i = 0; i < k; i++)
			out[o++] = p[i] >= 0x20 && p[i] < 0x7f ? (char)p[i] : '?';
	}
	out[o] = '\0';
	free(s);
	return out;
}

/* The setting: a classic one of two servers, and one over TLS. */
#define TAAA_RADIUS "{\"mode\":\"radius\",\"servers\":[\"192.0.2.9:1812\",\"192.0.2.10:1812\"]," \
		    "\"secret\":\"s3cret\",\"timeout_s\":2}"
#define TAAA_TACACS_TLS "{\"mode\":\"tacacs\",\"servers\":[\"aaa.example:300\"],\"secret\":\"old\"," \
			"\"timeout_s\":0,\"transport\":\"tls\",\"server_name\":\"tac.example\"}"

T_FN void taaa_set(const char *state, const char *json)
{
	put(path_in(state, "aaa.json"), json, strlen(json), 0600);
}

#endif
