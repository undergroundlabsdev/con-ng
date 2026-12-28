/* SPDX-License-Identifier: GPL-2.0-only */
/* sealing: see sealing.h. The model is console/internal/masterkey/store.go. */
#include "sealing.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "safefile.h"
#include "sshkey.h"

#define ANSWER_MAX (256 << 10) /* a sealed key is far under it */

/* Set by the tests, and by those of con-key. */
static const char *env(const char *name, const char *otherwise)
{
	const char *v = getenv(name);
	return v != NULL && *v != '\0' ? v : otherwise;
}

bool sealing_not_whole(char *err, size_t errlen)
{
	char path[512];
	struct stat st;
	snprintf(path, sizeof path, "%s/not-whole", env("CON_NG_RUN", "/run/con-ng"));
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return false;
	if (errlen > 0)
		snprintf(err, errlen, "this system was not unpacked whole: the stored logins are not changed on it (write a good image first: con-flash)");
	return true;
}

bool sealing_wanted(void)
{
	char path[512], *b = NULL;
	size_t len = 0;
	if (sealing_not_whole(NULL, 0))
		return false;
	snprintf(path, sizeof path, "%s/key/form", env("CON_NG_RUN", "/run/con-ng"));
	bool yes = safefile_read(path, 4096, &b, &len, NULL, 0) == 0 &&
		   (strcmp(b, "sealed") == 0 || strncmp(b, "sealed\n", 7) == 0);
	free(b);
	return yes;
}

const char *sealing_text(enum sealing_why why)
{
	switch (why) {
	case SEALING_OTHER_KEY:
		return "it was encrypted by another unit, or before this unit's master key was lost or renewed";
	case SEALING_NO_KEY:
	case SEALING_FAILED:
		return "this unit's master key cannot be used (con-key status)";
	default:
		return "its encrypted form is damaged";
	}
}

enum sealing_why sealing_key(struct stat *st)
{
	char path[512];
	struct stat s;
	snprintf(path, sizeof path, "%s/key/settings", env("CON_NG_RUN", "/run/con-ng"));
	if (lstat(path, st) == 0)
		return SEALING_OK;
	if (errno != ENOENT)
		return SEALING_FAILED;
	/* con-key load leaves the state at its end, with a key or without */
	snprintf(path, sizeof path, "%s/key/state", env("CON_NG_RUN", "/run/con-ng"));
	return lstat(path, &s) == 0 ? SEALING_NO_KEY : SEALING_FAILED;
}

bool sealing_unsure(void)
{
	char path[512], *b = NULL;
	size_t len = 0;
	snprintf(path, sizeof path, "%s/key/state", env("CON_NG_RUN", "/run/con-ng"));
	bool yes = safefile_read(path, 4096, &b, &len, NULL, 0) == 0 && strncmp(b, "unusable ", 9) == 0;
	free(b);
	return yes;
}

/* ---- con-key ---- */

int64_t sealing_pause_ms = 10000;
static struct {
	pthread_mutex_t lock;
	int64_t until;
} pause_ = {.lock = PTHREAD_MUTEX_INITIALIZER};

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Whether con-key was silent a moment ago; failed: it is now. */
static bool paused(bool failed)
{
	pthread_mutex_lock(&pause_.lock);
	if (failed)
		pause_.until = now_ms() + sealing_pause_ms;
	bool yes = pause_.until > now_ms();
	pthread_mutex_unlock(&pause_.lock);
	return yes;
}

static int begin(struct sealing *s, const char *what)
{
	int sv[2];
	sigset_t none, all;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	char run[512];
	const char *prog = env("CON_KEY", "/usr/sbin/con-key");
	char *argv[] = {"con-key", (char *)(uintptr_t)what, NULL}, *envp[] = {run, NULL};
	snprintf(run, sizeof run, "CON_NG_RUN=%s", env("CON_NG_RUN", "/run/con-ng"));
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
		return -1;
	if (posix_spawn_file_actions_init(&fa) != 0) {
		close(sv[0]);
		close(sv[1]);
		return -1;
	}
	int e = posix_spawnattr_init(&at);
	if (e == 0) {
		sigemptyset(&none);
		sigfillset(&all);
		posix_spawnattr_setsigmask(&at, &none);
		posix_spawnattr_setsigdefault(&at, &all);
		posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
		if ((e = posix_spawn_file_actions_adddup2(&fa, sv[1], 0)) == 0 &&
		    (e = posix_spawn_file_actions_adddup2(&fa, sv[1], 1)) == 0 &&
		    (e = posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0)) == 0)
			e = posix_spawn(&s->pid, prog, &fa, &at, argv, envp);
		posix_spawnattr_destroy(&at);
	}
	posix_spawn_file_actions_destroy(&fa);
	close(sv[1]);
	if (e != 0) {
		close(sv[0]);
		s->pid = 0;
		return -1;
	}
	s->fd = sv[0];
	return 0;
}

void sealing_end(struct sealing *s)
{
	if (s->pid <= 0)
		return;
	close(s->fd); /* its input ends, and so does it; one that hangs does not hold us up */
	struct timespec t = {0, 10000000};
	int i = 0;
	while (waitpid(s->pid, NULL, WNOHANG) == 0)
		if (++i == 200) {
			kill(s->pid, SIGKILL);
			while (waitpid(s->pid, NULL, 0) < 0 && errno == EINTR) {}
			break;
		} else {
			nanosleep(&t, NULL);
		}
	*s = (struct sealing){0};
}

static void word(struct buf *b, const char *s, size_t len)
{
	buf_adds(b, " ");
	if (len == 0)
		buf_adds(b, "-");
	else
		sshkey_b64_encode(b, (const unsigned char *)s, len, true);
}

/* The line asked, and its answer without the newline in a. */
static int ask(struct sealing *s, const char *what, const struct buf *q, struct buf *a)
{
	if (q->oom || paused(false))
		return -1;
	if (s->pid <= 0 && begin(s, what) != 0) {
		paused(true);
		return -1;
	}
	for (size_t at = 0; at < q->len;) {
		ssize_t n = send(s->fd, q->p + at, q->len - at, MSG_NOSIGNAL);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			goto gone;
		at += (size_t)n;
	}
	while (a->len < ANSWER_MAX) {
		char part[2048];
		struct pollfd p = {.fd = s->fd, .events = POLLIN};
		int r = poll(&p, 1, SEALING_ANSWER_MS);
		if (r < 0 && errno == EINTR)
			continue;
		ssize_t n = r > 0 ? read(s->fd, part, sizeof part) : 0;
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		buf_add(a, part, (size_t)n);
		explicit_bzero(part, sizeof part);
		if (a->oom)
			break;
		if (a->p[a->len - 1] == '\n') {
			a->p[--a->len] = '\0';
			return 0;
		}
	}
gone:
	kill(s->pid, SIGKILL);
	sealing_end(s);
	paused(true);
	return -1;
}

static void put_binds(struct buf *q, const char *const *bind)
{
	for (; *bind != NULL; bind++)
		word(q, *bind, strlen(*bind));
	buf_adds(q, "\n");
}

char *sealing_seal(struct sealing *s, const char *kind, const char *const *bind, const char *text, size_t len)
{
	struct buf q = {.secret = true}, a = {0};
	char *out = NULL;
	if (len == 0)
		return strdup("");
	buf_adds(&q, kind);
	word(&q, text, len);
	put_binds(&q, bind);
	if (ask(s, "seal", &q, &a) == 0 && strncmp(a.p, "con-ng:1:", 9) == 0)
		out = strdup(a.p);
	buf_free(&q);
	buf_free(&a);
	return out;
}

char *sealing_open(struct sealing *s, const char *kind, const char *const *bind, const char *sealed, size_t *len,
		   enum sealing_why *why)
{
	struct buf q = {.secret = true}, a = {.secret = true};
	char *out = NULL;
	struct stat st;
	*why = SEALING_OK;
	*len = 0;
	if (sealed[0] == '\0')
		return strdup("");
	if ((*why = sealing_key(&st)) != SEALING_OK)
		return NULL;
	*why = SEALING_DAMAGED;
	if (strpbrk(sealed, " \r\n") != NULL)
		return NULL;
	buf_addf(&q, "%s %s", kind, sealed);
	put_binds(&q, bind);
	*why = SEALING_FAILED;
	if (ask(s, "open", &q, &a) != 0) {
		;
	} else if (strcmp(a.p, "other-key") == 0) {
		*why = SEALING_OTHER_KEY;
	} else if (strcmp(a.p, "damaged") == 0) {
		*why = SEALING_DAMAGED;
	} else if (strncmp(a.p, "= ", 2) == 0 && (out = malloc(a.len)) != NULL) {
		long n = strcmp(a.p, "= -") == 0 ? 0 : sshkey_b64_decode(a.p + 2, a.len - 2, (unsigned char *)out, a.len - 1);
		if (n < 0) {
			free(out);
			out = NULL;
		} else {
			out[n] = '\0';
			*len = (size_t)n;
			*why = SEALING_OK;
		}
	}
	buf_free(&q);
	buf_free(&a);
	return out;
}

/* ---- the files ---- */

/* Overwrites a file that has no name any more. (On a card and in a flash file system, copies may be
 * left all the same: the guide says so.) */
static void zero(int fd)
{
	static const char none[4096];
	struct stat st;
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 0)
		for (off_t at = 0; at < st.st_size && at < (16 << 20); at += (off_t)sizeof none) {
			size_t n = st.st_size - at < (off_t)sizeof none ? (size_t)(st.st_size - at) : sizeof none;
			if (pwrite(fd, none, n, at) != (ssize_t)n)
				break;
		}
	fsync(fd);
}

int sealing_put(const char *path, const struct buf *data, char *err, size_t errlen)
{
	if (sealing_not_whole(err, errlen))
		return -1;
	int old = open(path, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC), rc = 0;
	const char *base = strrchr(path, '/') != NULL ? strrchr(path, '/') + 1 : path;
	if (data == NULL) {
		if (unlink(path) != 0 && errno != ENOENT) {
			snprintf(err, errlen, "%s could not be removed: %s", base, safefile_errstr(errno));
			rc = -1;
		} else {
			char dir[4400];
			snprintf(dir, sizeof dir, "%.*s", base > path ? (int)(base - path) : 1, base > path ? path : ".");
			int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
			if (d >= 0) {
				fsync(d);
				close(d);
			}
		}
	} else if (data->oom) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		rc = -1;
	} else if ((rc = safefile_write(path, data->p, data->len, 0600, 1, err, errlen)) == 0) {
		char *back = NULL;
		size_t len = 0;
		if (safefile_read(path, 0, &back, &len, NULL, 0) != 0 || len != data->len || memcmp(back, data->p, len) != 0) {
			snprintf(err, errlen, "%s does not read back as it was written", base);
			rc = -1;
		}
		if (back != NULL)
			explicit_bzero(back, len);
		free(back);
	}
	if (old >= 0) {
		if (rc == 0)
			zero(old);
		close(old);
	}
	return rc;
}

int sealing_put_both(const char *dir, bool wanted, const char *plain_name, const struct buf *plain, const char *sealed_name,
		     const struct buf *sealed, char *err, size_t errlen)
{
	char p[4400], q[4400];
	snprintf(p, sizeof p, "%s/%s", dir, plain_name);
	snprintf(q, sizeof q, "%s/%s", dir, sealed_name);
	if (sealing_put(wanted ? q : p, wanted ? sealed : plain, err, errlen) != 0)
		return -1;
	return sealing_put(wanted ? p : q, wanted ? plain : sealed, err, errlen);
}
