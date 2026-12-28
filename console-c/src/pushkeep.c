/* SPDX-License-Identifier: GPL-2.0-only */
/* pushkeep: see pushkeep.h. The model is console/internal/pushkeep (keep.go, helper.go, switch.go). */
#include "pushkeep.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "crypt6.h"
#include "logq.h"
#include "msetting.h"
#include "msockd.h" /* MSOCK_JOINED */
#include "refusal.h"
#include "safefile.h"
#include "sha384.h"
#include "sshkey.h"
#include "sysproc.h"

#define NOT_CHECKED "not checked"
#define STOPPED NOT_CHECKED " (the console service is ending, or the link did)"
#define OTHER_CA "this unit has another mothership's certificate than the one its users come from"
#define OLDER "older than the list in use"
#define AGAIN_MS 60000
#define PLACE 40
#define OVERHEAD ((size_t)6327)
#define HEADER_KEY 16
#define HEADER_PLACE 64

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

static int64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* ---- the helper ---- */

struct part {
	const void *p;
	size_t n;
};

/* Starts prog with the one word, its input and output on *fd. */
static int start(const char *prog, const char *word, pid_t *pid, int *fd)
{
	int sv[2];
	sigset_t none, all;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	const char *base = strrchr(prog, '/');
	char *argv[] = {(char *)(uintptr_t)(base != NULL ? base + 1 : prog), (char *)(uintptr_t)word, NULL}, *envp[] = {NULL};
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0)
		return errno;
	/* the helper's own end waits */
	int e = fcntl(sv[1], F_SETFL, 0) != 0 ? errno : posix_spawn_file_actions_init(&fa);
	if (e == 0 && (e = posix_spawnattr_init(&at)) != 0)
		posix_spawn_file_actions_destroy(&fa);
	if (e == 0) {
		sigemptyset(&none);
		sigfillset(&all);
		posix_spawnattr_setsigmask(&at, &none);
		posix_spawnattr_setsigdefault(&at, &all);
		posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
		if ((e = posix_spawn_file_actions_adddup2(&fa, sv[1], 0)) == 0 &&
		    (e = posix_spawn_file_actions_adddup2(&fa, sv[1], 1)) == 0 &&
		    (e = posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0)) == 0)
			e = posix_spawn(pid, prog, &fa, &at, argv, envp);
		posix_spawnattr_destroy(&at);
		posix_spawn_file_actions_destroy(&fa);
	}
	close(sv[1]);
	if (e != 0)
		close(sv[0]);
	else
		*fd = sv[0];
	return e;
}

/* Runs the helper with the parts for its input and has what it writes in out, at most most bytes: at the
 * first more it is ended, and 1 returned. 0; or -1 with why. */
static int helper(const char *prog, const char *word, const struct part *part, int nparts, size_t most, struct buf *out,
		  long limit, const atomic_bool *stop, char *err, size_t errlen)
{
	pid_t pid;
	int fd = -1, i = 0, st = 0, rc = 0, e = start(prog, word, &pid, &fd);
	size_t at = 0;
	const int64_t end = now_ms() + limit;
	if (e != 0)
		return fail(err, errlen, "%s: %s", prog, safefile_errstr(e));
	sysproc_ordinary(pid);
	if (nparts == 0)
		shutdown(fd, SHUT_WR);
	for (;;) {
		const int64_t left = end - now_ms();
		struct pollfd p = {.fd = fd, .events = (short)(POLLIN | (i < nparts ? POLLOUT : 0))};
		if (left <= 0 || (stop != NULL && atomic_load(stop))) {
			rc = fail(err, errlen, left <= 0 ? "it did not end within %lds" : "the console service is ending", limit / 1000);
			break;
		}
		if (poll(&p, 1, left < 200 ? (int)left : 200) <= 0)
			continue;
		if (p.revents & POLLOUT) {
			ssize_t n = send(fd, (const char *)part[i].p + at, part[i].n - at, MSG_NOSIGNAL);
			if (n >= 0)
				at += (size_t)n;
			else if (errno != EAGAIN && errno != EINTR)
				i = nparts; /* one that does not read to the end has its reason, below */
			while (i < nparts && at == part[i].n) {
				i++;
				at = 0;
			}
			if (i == nparts)
				shutdown(fd, SHUT_WR);
		}
		if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
			size_t room = most + 1 - out->len;
			char *b = buf_room(out, room < 16384 ? room : 16384);
			ssize_t n = b != NULL ? recv(fd, b, room < 16384 ? room : 16384, 0) : -1;
			if (b == NULL) {
				rc = fail(err, errlen, "%s", safefile_errstr(ENOMEM));
				break;
			}
			if (n < 0 && (errno == EAGAIN || errno == EINTR))
				continue;
			if (n <= 0)
				break; /* its end */
			buf_commit(out, (size_t)n);
			if (out->len > most) {
				rc = 1;
				break;
			}
		}
	}
	close(fd);
	/* One that closed its output ends now, or is ended. */
	while (rc == 0 && (e = waitpid(pid, &st, WNOHANG)) == 0 && now_ms() < end)
		poll(NULL, 0, 5);
	if (rc != 0 || e == 0) {
		kill(pid, SIGKILL);
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
	}
	if (rc == 0 && WIFEXITED(st) && WEXITSTATUS(st) != 0)
		rc = fail(err, errlen, "exit status %d", WEXITSTATUS(st));
	else if (rc == 0 && WIFSIGNALED(st))
		rc = fail(err, errlen, "signal: %d", WTERMSIG(st));
	return rc;
}

static int new_pair(const char *prog, long limit, const atomic_bool *stop, unsigned char pair[PUSHSW_SEED + PUSHSW_PUBLIC], char *err, size_t errlen)
{
	struct buf out = {.secret = true};
	char why[300] = "it says too much";
	buf_room(&out, PUSHSW_SEED + PUSHSW_PUBLIC + 1);
	int rc = helper(prog, "pushed-new", NULL, 0, PUSHSW_SEED + PUSHSW_PUBLIC, &out, limit, stop, why, sizeof why);
	if (rc == 0 && out.len != PUSHSW_SEED + PUSHSW_PUBLIC) {
		snprintf(why, sizeof why, "its size is wrong");
		rc = -1;
	}
	if (rc == 0)
		memcpy(pair, out.p, PUSHSW_SEED + PUSHSW_PUBLIC);
	else
		fail(err, errlen, "the key pair could not be made: %s", why);
	buf_free(&out);
	return rc == 0 ? 0 : -1;
}

/* ---- where a list stands ---- */

struct place {
	unsigned char b[PLACE]; /* as the block and the helper have it: generation, epoch, run, position */
};

static void put_u64(unsigned char *p, uint64_t v)
{
	for (int i = 7; i >= 0; i--, v >>= 8)
		p[i] = (unsigned char)v;
}

static uint64_t get_u64(const unsigned char *p)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++)
		v = v << 8 | p[i];
	return v;
}

/* Go's ReadHeader: NULL, or why it is not a block. */
static const char *read_place(const unsigned char *block, size_t len, struct place *p)
{
	static const char magic[HEADER_KEY] = "con-ng users 1\0";
	if (len < OVERHEAD || len > ((size_t)512 << 10) + OVERHEAD)
		return "not a list of users: its length";
	if (memcmp(block, magic, sizeof magic) != 0)
		return "not a list of users that this version knows";
	memcpy(p->b, block + HEADER_PLACE, PLACE);
	return NULL;
}

static void place_to(const struct place *p, struct pushed_at *at)
{
	at->generation = get_u64(p->b);
	at->epoch = get_u64(p->b + 8);
	for (size_t i = 0; i < 16; i++)
		snprintf(at->run + 2 * i, 3, "%02x", p->b[16 + i]);
	at->position = get_u64(p->b + 32);
}

static void place_of(const struct pushed_at *at, struct place *p)
{
	put_u64(p->b, at->generation);
	put_u64(p->b + 8, at->epoch);
	for (size_t i = 0; i < 16; i++) {
		unsigned v = 0;
		sscanf(at->run + 2 * i, "%2x", &v);
		p->b[16 + i] = (unsigned char)v;
	}
	put_u64(p->b + 32, at->position);
}

/* ---- the keeper ---- */

/* For the loop, in order. */
enum news_kind {
	N_LIST,     /* list in use; told: with a line in the record */
	N_NOT_OPEN, /* the switch is on, and who they are is not known */
	N_OFF,
	N_RECORD,
	N_ALERT,
	N_OWN,     /* the switch is on: has the unit an administrator of its own? */
	N_ALLOWED, /* a job's: may it still be done? */
	N_DONE,
};

struct job;

struct news {
	struct news *next;
	enum news_kind kind;
	bool told;
	struct pushed_list *list;
	struct job *job;
	char text[600], detail[600];
};

struct job {
	struct job *next;
	struct job *other; /* the loop's list of all whose done is owed */
	enum { J_LIST, J_SET, J_OWN } kind;
	bool dropped; /* under the mutex: whoever gave it has gone */
	bool skip;    /* it was when its turn came */
	pushkeep_done done;
	void *arg;
	unsigned char *block;
	size_t len;
	/* J_SET */
	enum pushsw_level level;
	char print[128];
	char *hashes; /* J_SET, J_OWN: the administrators' (own_hashes) */
	bool (*allowed)(void *arg);
	bool ready, fresh; /* its second turn: now is to be stored */
	struct pushsw now;
};

/* What the page and mothership are told, under the mutex. */
struct view {
	enum pushsw_level level;
	char damaged[400], key[PUSHSW_SHORT], unreadable[400];
	bool sealed, other_ca, opening, list, stored;
	char from[260], made[40];
	uint64_t position;
	int users, server;
	char *told; /* users-key */
	char mark[PUSHKEEP_MARK];
};

struct pushkeep {
	struct pushkeep_cfg c;
	pthread_t thread;
	bool running;
	atomic_bool stop;
	pthread_mutex_t mu;
	pthread_cond_t wake;
	/* under mu */
	struct job *jobs;
	struct news *news, **last;
	struct view v;
	/* the loop's */
	int slots; /* lists being taken, or held */
	struct job *owed;
	struct refusal refusals;
	/* the thread's (pushkeep_new's before it) */
	char seen[400];
	struct pushsw sw;
	bool on, unopened, unread, key_ok, other_ca;
	int64_t again, begun; /* 0: at once */
	struct pushed_at at;  /* the list in use; key "": none */
	char hash[PUSHED_HASH_LEN + 1];
	struct place stored;
	bool has_stored; /* the stored list is another, which stands there */
};

static const char *prog(const struct pushkeep *k)
{
	return k->c.helper != NULL ? k->c.helper : PUSHKEEP_HELPER;
}

static long limit(const struct pushkeep *k)
{
	return k->c.helper_ms > 0 ? k->c.helper_ms : PUSHKEEP_HELPER_MS;
}

static struct news *news_new(enum news_kind kind)
{
	struct news *n = calloc(1, sizeof *n);
	if (n != NULL)
		n->kind = kind;
	return n;
}

static void tell(struct pushkeep *k, struct news *n)
{
	if (n == NULL) {
		logq_printf("the users from mothership: %s", safefile_errstr(ENOMEM));
		return;
	}
	pthread_mutex_lock(&k->mu);
	*k->last = n;
	k->last = &n->next;
	pthread_mutex_unlock(&k->mu);
	loop_wake(k->c.l);
}

static void simple(struct pushkeep *k, enum news_kind kind)
{
	tell(k, news_new(kind));
}

static void alert(struct pushkeep *k, const char *text, const char *detail)
{
	struct news *n = news_new(N_ALERT);
	if (n != NULL) {
		snprintf(n->text, sizeof n->text, "%s", text);
		snprintf(n->detail, sizeof n->detail, "%s", detail);
	}
	tell(k, n);
}

static const char *in(const struct pushkeep *k, const char *name, char out[PATH_MAX])
{
	safefile_join(out, PATH_MAX, k->c.state, name);
	return out;
}

/* Whether one of the files changed since seen; the stamp of now is in now. */
static bool changed(const struct pushkeep *k, char now[sizeof k->seen])
{
	char path[PATH_MAX];
	const char *run = getenv("CON_NG_RUN");
	size_t n = 0;
	if (run == NULL || *run == '\0')
		run = "/run/con-ng";
	now[0] = '\0';
	for (int i = 0; i < 5; i++) {
		struct stat st;
		if (i < 2)
			in(k, i == 0 ? PUSHSW_FILE : MSOCK_JOINED, path);
		else if (i == 2)
			snprintf(path, sizeof path, "%s", k->c.ca != NULL ? k->c.ca : "");
		else
			snprintf(path, sizeof path, "%s/key/%s", run, i == 3 ? "settings" : "state");
		if (lstat(path, &st) == 0)
			n += (size_t)snprintf(now + n, sizeof k->seen - n, "%lld %lld.%ld %llu,", (long long)st.st_size, (long long)st.st_mtim.tv_sec,
					      st.st_mtim.tv_nsec, (unsigned long long)st.st_ino);
		else
			n += (size_t)snprintf(now + n, sizeof k->seen - n, "%d,", errno == ENOENT);
	}
	return strcmp(now, k->seen) != 0;
}

/* The page's view from what the thread has; those of the list and the texts are set where they change. */
static void show(struct pushkeep *k)
{
	k->v.level = k->on ? k->sw.level : PUSHSW_OFF;
	k->v.key[0] = '\0';
	if (k->on) {
		k->v.damaged[0] = '\0';
		pushsw_short(&k->sw, k->v.key);
	}
	k->v.sealed = k->on && pushsw_sealed(&k->sw);
	k->v.other_ca = k->other_ca;
	k->v.opening = k->unopened;
}

static void no_list(struct view *v)
{
	v->list = false;
	v->from[0] = v->made[0] = '\0';
}

#define LOCKED(k, ...)                          \
	do {                                    \
		pthread_mutex_lock(&(k)->mu);   \
		__VA_ARGS__;                    \
		pthread_mutex_unlock(&(k)->mu); \
	} while (0)

/* Where the list in use stands; false: there is none, or it was for another key. */
static bool in_use(const struct pushkeep *k, struct place *p)
{
	char key[PUSHED_HASH_LEN + 1];
	if (k->at.key[0] == '\0')
		return false;
	pushsw_key(&k->sw, key);
	if (strcmp(key, k->at.key) != 0)
		return false;
	place_of(&k->at, p);
	return true;
}

/* Works out what mothership is told (Go's Key and tell). A list in use that could not be stored is told as
 * the stored one with no hash that a list can have, so that mothership sends its list again. */
static void retell(struct pushkeep *k)
{
	struct buf b = {0};
	struct place p;
	if (!k->on) {
		buf_adds(&b, "{\"id\":0,\"op\":\"users-key\",\"on\":false}");
	} else {
		buf_room(&b, 2700);
		buf_adds(&b, "{\"id\":0,\"op\":\"users-key\",\"on\":true,\"form\":1,\"key\":\"");
		sshkey_b64_encode(&b, k->sw.pub, PUSHSW_PUBLIC, true);
		buf_adds(&b, "\"");
		if (in_use(k, &p) && (k->at.stored || k->has_stored)) {
			struct pushed_at at;
			place_to(k->at.stored ? &p : &k->stored, &at);
			buf_addf(&b, ",\"have\":{\"generation\":%" PRIu64 ",\"epoch\":%" PRIu64 ",\"run\":\"%s\",\"position\":%" PRIu64 ",\"hash\":\"", at.generation, at.epoch, at.run, at.position);
			if (k->at.stored)
				buf_adds(&b, k->hash);
			else
				for (int i = 0; i < PUSHED_HASH_LEN; i++)
					buf_adds(&b, "0");
			buf_adds(&b, "\"}");
		}
		buf_addf(&b, ",\"users\":%d,\"bytes\":%zu}", PUSHED_USERS_MAX, PUSHED_BYTES_MAX);
	}
	if (b.oom) {
		buf_free(&b);
		return;
	}
	struct sha384 h;
	unsigned char d[SHA384_LEN];
	sha384_start(&h);
	sha384_add(&h, b.p, b.len);
	sha384_end(&h, d);
	char *was;
	pthread_mutex_lock(&k->mu);
	was = k->v.told;
	k->v.told = b.p;
	for (size_t i = 0; i < 8; i++)
		snprintf(k->v.mark + 2 * i, 3, "%02x", d[i]);
	pthread_mutex_unlock(&k->mu);
	free(was);
}

/* Puts a list in use, for the store and in memory for root's half; l is emptied. 0, or -1: it could not be
 * written, or there is no memory (then nothing has changed). told: with a line in the record. */
static int use(struct pushkeep *k, struct pushed_list *l, bool told)
{
	char err[600], dir[PATH_MAX], path[PATH_MAX];
	struct news *n = news_new(N_LIST);
	struct pushed_list *made = malloc(sizeof *made);
	if (n == NULL || made == NULL || pushed_copy(made, l) != 0) {
		free(n);
		free(made);
		return -1;
	}
	made->most = k->c.most;
	made->most_arg = k->c.arg;
	n->list = made;
	n->told = told;
	tell(k, n);
	k->at = l->at;
	memcpy(k->hash, l->hash, sizeof k->hash);
	k->unopened = k->has_stored = false;
	if (!l->at.stored) {
		unsigned char head[HEADER_PLACE + PLACE];
		struct stat st;
		int fd = safefile_open(in(k, PUSHSW_BOX, path), 0, err, sizeof err);
		if (fd >= 0 && fstat(fd, &st) == 0 && read(fd, head, sizeof head) == (ssize_t)sizeof head)
			k->has_stored = read_place(head, (size_t)st.st_size, &k->stored) == NULL;
		if (fd >= 0)
			close(fd);
	}
	snprintf(dir, sizeof dir, "%s", k->c.run);
	char *slash = strrchr(dir, '/');
	if (slash != NULL && slash != dir) {
		*slash = '\0';
		mkdir(dir, 0700);
	}
	int rc = pushed_write(k->c.run, l, err, sizeof err), server = 0;
	if (rc != 0) {
		/* Without the file nobody from mothership has an account of the system: better than who was
		 * removed having one. */
		unlink(k->c.run);
		alert(k, "the users from mothership cannot log in by SSH: their list could not be written to memory", err);
	}
	for (int i = 0; i < l->n; i++)
		server += *pushed_hash(l, &l->u[i]) == '\0' && l->u[i].nkeys == 0;
	pthread_mutex_lock(&k->mu);
	struct view *v = &k->v;
	v->list = true;
	v->stored = l->at.stored;
	snprintf(v->from, sizeof v->from, "%s", l->from);
	snprintf(v->made, sizeof v->made, "%s", l->made);
	v->position = l->at.position;
	v->users = l->n;
	v->server = server;
	v->unreadable[0] = '\0';
	show(k);
	pthread_mutex_unlock(&k->mu);
	pushed_free(l);
	return rc;
}

/* There is no list, and nobody from mothership. Sessions end as those of removed users do. */
static void off(struct pushkeep *k)
{
	bool on = k->on || k->at.key[0] != '\0';
	if (k->on)
		pushsw_free(&k->sw);
	k->on = k->unopened = k->other_ca = k->unread = k->has_stored = false;
	memset(&k->at, 0, sizeof k->at);
	simple(k, N_OFF);
	if (unlink(k->c.run) != 0 && errno != ENOENT)
		logq_printf("the users from mothership: %s: %s", k->c.run, safefile_errstr(errno));
	LOCKED(k, no_list(&k->v); k->v.damaged[0] = k->v.unreadable[0] = '\0'; show(k));
	if (on)
		logq_printf("users from mothership: off");
}

/* Another key, or a start: with the list in memory if it is for that one, else with the stored one, which
 * is still to be opened. */
static void fresh(struct pushkeep *k)
{
	struct pushed_list l;
	char err[600], path[PATH_MAX], key[PUSHED_HASH_LEN + 1];
	struct stat st;
	memset(&k->at, 0, sizeof k->at);
	k->unopened = k->has_stored = false;
	k->again = 0;
	pushsw_key(&k->sw, key);
	int rc = pushed_load(&l, k->c.run, NULL, NULL, err, sizeof err);
	if (rc < 0)
		logq_printf("the users from mothership: %s", err);
	if (rc > 0 && strcmp(l.at.key, key) == 0) {
		l.admins = k->sw.level == PUSHSW_ADMINS;
		use(k, &l, false);
	}
	if (rc > 0)
		pushed_free(&l);
	if (k->at.key[0] != '\0')
		return;
	unlink(k->c.run); /* (written over by the next list) */
	simple(k, N_NOT_OPEN);
	k->unopened = lstat(in(k, PUSHSW_BOX, path), &st) == 0 || errno != ENOENT;
	LOCKED(k, no_list(&k->v); k->v.unreadable[0] = '\0'; show(k));
}

/* What administrators of mothership are here has changed. */
static void relevel(struct pushkeep *k)
{
	struct pushed_list l;
	char err[600];
	int rc = k->at.key[0] != '\0' ? pushed_load(&l, k->c.run, NULL, NULL, err, sizeof err) : 0;
	if (rc > 0 && strcmp(l.at.key, k->at.key) == 0) {
		l.admins = k->sw.level == PUSHSW_ADMINS;
		use(k, &l, false);
		pushed_free(&l);
		return;
	}
	if (rc > 0)
		pushed_free(&l);
	fresh(k); /* its file is gone: from the stored block */
}

static void forget(struct pushkeep *k)
{
	char err[600];
	if (pushsw_forget(k->c.state, false, err, sizeof err) != 0)
		logq_printf("the users from mothership: %s", err);
}

/* Takes over what changed. quick: nothing that waits for con-key. */
static void look(struct pushkeep *k, bool quick)
{
	char now[sizeof k->seen], err[600] = "", serr[600] = "", path[PATH_MAX];
	struct pushsw sw;
	if (!changed(k, now))
		return;
	int sealed = quick ? 0 : pushsw_seal(k->c.state, serr, sizeof serr);
	changed(k, k->seen); /* before the file is read: a change meanwhile is seen next time */
	k->key_ok = false;
	int rc = pushsw_load(k->c.state, &sw, err, sizeof err);
	if (rc == -1) { /* it may pass: all stays as it is */
		k->seen[0] = '\0';
		if (!k->unread) {
			k->unread = true;
			logq_printf("the setting for users from mothership: %s", err);
			if (!k->on)
				simple(k, N_NOT_OPEN);
		}
		return;
	}
	if (rc == PUSHSW_DAMAGED) {
		off(k);
		sealing_put(in(k, PUSHSW_BOX, path), NULL, serr, sizeof serr); /* worth nothing without the pair, which was in that file */
		LOCKED(k, snprintf(k->v.damaged, sizeof k->v.damaged, "%s", err));
		alert(k, "the setting for users from mothership cannot be read: it is off. Turn it on again, and have the unit's new key accepted on mothership", err);
		return;
	}
	if (rc == 0) {
		forget(k); /* what is left of it */
		off(k);
		return;
	}
	if (!pushsw_joined(k->c.state)) { /* left by an older con-ng, or by hand */
		pushsw_free(&sw);
		forget(k);
		off(k);
		k->seen[0] = '\0'; /* seen again without the file */
		struct news *n = news_new(N_RECORD);
		if (n != NULL)
			snprintf(n->text, sizeof n->text, "the unit is with no mothership any more: users from mothership are off, their list and key removed");
		tell(k, n);
		return;
	}
	if (sealed != 0)
		logq_printf("the key for the users from mothership is not encrypted: %s", serr);
	const bool was = k->on, same = was && pushsw_same(&k->sw, &sw);
	const enum pushsw_level level = was ? k->sw.level : PUSHSW_OFF;
	if (was)
		pushsw_free(&k->sw);
	k->sw = sw;
	k->on = true;
	k->unread = false;
	if (!was)
		simple(k, N_OWN);
	if (!same)
		fresh(k);
	else if (level != sw.level)
		relevel(k);
	size_t n;
	unsigned char *ca = pushsw_ca(k->c.ca, &n);
	if (ca != NULL) { /* one that cannot be read now says nothing */
		bool other = n != k->sw.ca_len || memcmp(ca, k->sw.ca, n) != 0;
		if (other && !k->other_ca)
			alert(k, OTHER_CA ": the list in use stays, new ones are not taken. Turn the switch off and on again if this unit has joined another mothership", "");
		k->other_ca = other;
		free(ca);
	}
	LOCKED(k, show(k));
	if (quick)
		k->seen[0] = '\0'; /* the thread looks again, and has the key sealed */
}

/* The private half; false while it cannot be had. One that is lost with the unit's master key is replaced:
 * another key, which waits to be accepted. The list in use goes on until the next start. */
static bool seed(struct pushkeep *k, unsigned char out[PUSHSW_SEED])
{
	unsigned char pair[PUSHSW_SEED + PUSHSW_PUBLIC];
	struct pushsw now;
	char err[600];
	enum sealing_why why = pushsw_seed(&k->sw, out);
	if (why == SEALING_OK) {
		k->key_ok = true;
		return true;
	}
	if (why == SEALING_FAILED || now_ms() < k->again)
		return false;
	int rc = new_pair(prog(k), limit(k), &k->stop, pair, err, sizeof err);
	if (rc == 0 && (rc = pushsw_make(&now, k->sw.level, k->sw.ca, k->sw.ca_len, pair)) != 0)
		snprintf(err, sizeof err, "%s", safefile_errstr(ENOMEM));
	if (rc == 0 && (rc = pushsw_replace(k->c.state, &k->sw, &now, err, sizeof err)) != 1)
		pushsw_free(&now);
	if (rc != 1) {
		explicit_bzero(pair, sizeof pair);
		if (rc < 0)
			logq_printf("the key for the users from mothership is lost (%s), and a new one: %s", sealing_text(why), err);
		k->again = now_ms() + AGAIN_MS;
		return false;
	}
	memcpy(out, pair, PUSHSW_SEED);
	explicit_bzero(pair, sizeof pair);
	alert(k, "the key for the users from mothership was lost with this unit's master key: a new one was made, which an administrator has to accept on mothership", sealing_text(why));
	pushsw_free(&k->sw);
	k->sw = now;
	k->unopened = false;
	k->seen[0] = '\0'; /* the list in use stays */
	LOCKED(k, show(k));
	return true;
}

static void left_out(void *arg, const char *name, const char *why)
{
	int *n = arg;
	if (++*n <= 10)
		logq_printf("the users from mothership: %s: %s", name, why);
}

/* Opens a block with the helper and reads the list in it. 0; -1 with the refusal; 1: not checked. */
static int open_list(struct pushkeep *k, const unsigned char sd[PUSHSW_SEED], const unsigned char *block, size_t len,
		     const struct place *place, struct pushed_list *l, char *err, size_t errlen)
{
	static const char ok[] = "ok\n", refused[] = "refused: ";
	unsigned char n[4][4];
	const size_t sizes[4] = {k->sw.ca_len, PUSHSW_SEED, place != NULL ? PLACE : 0, len};
	for (int i = 0; i < 4; i++)
		for (int j = 0; j < 4; j++)
			n[i][j] = (unsigned char)(sizes[i] >> (24 - 8 * j));
	const struct part part[] = {{n[0], 4}, {k->sw.ca, sizes[0]}, {n[1], 4}, {sd, sizes[1]}, {n[2], 4},
				    {place != NULL ? place->b : (const unsigned char *)"", sizes[2]}, {n[3], 4}, {block, len}};
	struct buf out = {.secret = true};
	char why[300], clip[REFUSAL_MOST + 1];
	struct place p;
	int left = 0;
	int rc = helper(prog(k), "pushed-open", part, 8, PUSHED_BYTES_MAX + sizeof ok - 1, &out, limit(k), &k->stop, why, sizeof why);
	if (rc == 1) {
		rc = fail(err, errlen, "the list has more than %zu bytes, which is what this unit takes", PUSHED_BYTES_MAX);
	} else if (rc != 0) {
		fail(err, errlen, NOT_CHECKED " (%s)", why);
		rc = 1;
	} else if (out.len >= sizeof ok - 1 && memcmp(out.p, ok, sizeof ok - 1) == 0) {
		rc = pushed_read(l, out.p + sizeof ok - 1, out.len - (sizeof ok - 1), PUSHED_USERS_MAX, PUSHED_BYTES_MAX, left_out,
				 &left, err, errlen);
		if (left > 10)
			logq_printf("the users from mothership: %d more of the list are not used", left - 10);
	} else if (out.len > sizeof refused - 1 && memcmp(out.p, refused, sizeof refused - 1) == 0) {
		if (out.p[out.len - 1] == '\n')
			out.p[out.len - 1] = '\0';
		rc = fail(err, errlen, "%s", refusal_clip(buf_str(&out) + sizeof refused - 1, clip));
	} else {
		fail(err, errlen, NOT_CHECKED " (no answer)");
		rc = 1;
	}
	buf_free(&out);
	if (rc != 0)
		return rc;
	read_place(block, len, &p); /* (the helper has looked at it) */
	place_to(&p, &l->at);
	pushsw_key(&k->sw, l->at.key);
	l->admins = k->sw.level == PUSHSW_ADMINS;
	return 0;
}

/* Opens the stored list, once. */
static void reopen(struct pushkeep *k)
{
	unsigned char sd[PUSHSW_SEED];
	char err[600], path[PATH_MAX], *block = NULL;
	size_t len = 0;
	struct pushed_list l;
	if (!k->on || (k->key_ok && !k->unopened))
		return;
	if (!seed(k, sd))
		return;
	if (!k->unopened || now_ms() < k->again)
		goto out;
	int rc = safefile_read(in(k, PUSHSW_BOX, path), PUSHKEEP_BLOCK_MAX, &block, &len, err, sizeof err) == 0 ? 0 : 1;
	if (rc != 0 && errno == ENOENT) {
		k->unopened = false;
		LOCKED(k, show(k));
		goto out;
	}
	if (rc == 0)
		rc = open_list(k, sd, (unsigned char *)block, len, NULL, &l, err, sizeof err);
	if (rc == 0) {
		l.at.stored = true;
		logq_printf("users from mothership %s: %d, list of %s", l.from, l.n, l.made);
		use(k, &l, false);
		pushed_free(&l);
		goto out;
	}
	if (atomic_load(&k->stop))
		goto out;
	if (k->again == 0)
		alert(k, "the list of users from mothership cannot be read: none of them can log in until it is there again", err);
	k->again = now_ms() + AGAIN_MS;
	if (rc < 0) /* it never will: mothership sends it anew */
		k->unopened = false;
	LOCKED(k, snprintf(k->v.unreadable, sizeof k->v.unreadable, "%.399s", err); show(k));
out:
	free(block);
	explicit_bzero(sd, sizeof sd);
}

/* 0, or -1 with the answer to mothership. */
static int take(struct pushkeep *k, const struct job *j, char *err, size_t errlen)
{
	unsigned char sd[PUSHSW_SEED];
	struct place p, now;
	struct pushed_list l;
	const char *why;
	char serr[600] = "";
	look(k, false); /* it may have been turned off this moment */
	if (!k->on)
		return fail(err, errlen, PUSHKEEP_OFF);
	if (k->other_ca)
		return fail(err, errlen, OTHER_CA);
	reopen(k);
	if (k->unopened)
		return fail(err, errlen, NOT_CHECKED " (the stored list is not open yet)");
	if ((why = read_place(j->block, j->len, &p)) != NULL)
		return fail(err, errlen, "%s", why);
	bool have = in_use(k, &now), same = have && memcmp(&p, &now, sizeof p) == 0;
	if (same && k->at.stored)
		return 0;
	if (!seed(k, sd))
		return fail(err, errlen, NOT_CHECKED " (%s)", sealing_text(SEALING_FAILED));
	have = in_use(k, &now) && !same; /* (seed may have made another key) one to be stored now, if it is that one: compared below */
	int rc = open_list(k, sd, j->block, j->len, have ? &now : NULL, &l, err, errlen);
	explicit_bzero(sd, sizeof sd);
	if (rc != 0)
		return -1;
	if (same && strcmp(l.hash, k->hash) != 0) {
		pushed_free(&l);
		return fail(err, errlen, OLDER);
	}
	rc = pushsw_store(k->c.state, &k->sw, j->block, j->len, serr, sizeof serr);
	if (rc == 0) {
		pushed_free(&l);
		look(k, false);
		return fail(err, errlen, PUSHKEEP_OFF);
	}
	l.at.stored = rc == 1;
	int put = use(k, &l, !same);
	pushed_free(&l);
	if (rc < 0) {
		logq_printf("the users from mothership: the list is in use and not stored: %s", serr);
		return fail(err, errlen, PUSHKEEP_NOT_STORED);
	}
	if (put != 0) {
		k->at.stored = false; /* so that it comes again */
		return fail(err, errlen, PUSHKEEP_NOT_STORED);
	}
	return 0;
}

/* ---- the switch ---- */

/* "HASH\0HASH\0\0" of the administrators who have a password that is not still to be changed. */
static char *own_hashes(struct store *s)
{
	struct buf b = {.secret = true};
	int n = 0;
	const struct user *u = store_users(s, &n);
	for (int i = 0; i < n; i++)
		if (u[i].role == ROLE_ADMIN && u[i].hash[0] != '\0' && !u[i].must_change)
			buf_add(&b, u[i].hash, strlen(u[i].hash) + 1);
	buf_add(&b, "", 1);
	char *out = b.oom ? NULL : malloc(b.len);
	if (out != NULL)
		memcpy(out, b.p, b.len);
	buf_free(&b);
	return out;
}

static void wipe_hashes(char *h)
{
	for (char *p = h; p != NULL && *p != '\0';) {
		size_t n = strlen(p);
		explicit_bzero(p, n);
		p += n + 1;
	}
	free(h);
}

/* Whether one of them is not the factory password's. */
static bool own_admin(const struct store *s, const char *hashes)
{
	for (const char *p = hashes; p != NULL && *p != '\0'; p += strlen(p) + 1)
		if (!store_maybe_factory(s, p))
			return true;
	return false;
}

bool pushkeep_own_admin(struct store *s)
{
	char *h = own_hashes(s);
	bool own = own_admin(s, h);
	wipe_hashes(h);
	return own;
}

/* All that is looked at before the switch is set. 1: it is on already, and *s is it; 0: it is to be turned
 * on with *s, whose pair is new, or off; -1 with why not. */
static int ready(const char *state, const char *program, long most, const atomic_bool *stop, const char *ca_path, bool own, enum pushsw_level level,
		 const char *print, struct pushsw *s, char *err, size_t errlen)
{
	unsigned char pair[PUSHSW_SEED + PUSHSW_PUBLIC];
	char ignore[600];
	size_t n = 0;
	memset(s, 0, sizeof *s);
	if (level == PUSHSW_OFF)
		return 0;
	struct stat st;
	char path[PATH_MAX];
	safefile_join(path, sizeof path, state, MSOCK_JOINED);
	unsigned char *ca = lstat(path, &st) == 0 ? pushsw_ca(ca_path, &n) : NULL;
	if (ca == NULL)
		return fail(err, errlen, "%s", MSET_NO_MOTHERSHIP);
	int rc = -1;
	if (!own) {
		fail(err, errlen, PUSHKEEP_NO_ADMIN);
	} else if ((rc = pushsw_load(state, s, ignore, sizeof ignore)) == 1) { /* a damaged file is off */
		if (n != s->ca_len || memcmp(ca, s->ca, n) != 0) {
			rc = fail(err, errlen, "it is on for another mothership: turn it off first");
			pushsw_free(s);
		}
	} else if (!pushsw_same_print(ca, n, print)) {
		rc = fail(err, errlen, "the fingerprint is not that of the mothership this unit has joined: nothing was changed");
	} else if ((rc = new_pair(program, most, stop, pair, err, errlen)) == 0 && (rc = pushsw_make(s, level, ca, n, pair)) != 0) {
		fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	explicit_bzero(pair, sizeof pair);
	free(ca);
	return rc;
}

static int put(const char *state, enum pushsw_level level, bool on, struct pushsw *s, char *err, size_t errlen)
{
	if (level == PUSHSW_OFF)
		return pushsw_forget(state, false, err, errlen);
	if (!on)
		return pushsw_save(state, s, err, errlen);
	int rc = pushsw_set_level(state, s, level, err, errlen);
	if (rc == 0)
		return fail(err, errlen, "it was changed at the same time: look again");
	return rc == 1 ? 0 : -1;
}

int pushkeep_switch(const char *state, const char *program, const char *ca, bool own, enum pushsw_level level,
		    const char *print, char *err, size_t errlen)
{
	struct pushsw s;
	int rc = ready(state, program != NULL ? program : PUSHKEEP_HELPER, PUSHKEEP_HELPER_MS, NULL, ca, own, level, print, &s, err, errlen);
	if (rc < 0)
		return -1;
	rc = put(state, level, rc == 1, &s, err, errlen);
	pushsw_free(&s);
	return rc;
}

/* ---- the thread ---- */

static void job_free(struct job *j)
{
	free(j->block);
	wipe_hashes(j->hashes);
	pushsw_free(&j->now);
	free(j);
}

/* The next job that may begin; a list waits for its time. *wait: ms until then, at most what it was. */
static struct job *next_job(struct pushkeep *k, long *wait)
{
	const int64_t now = now_ms(), every = k->c.every_ms > 0 ? k->c.every_ms : PUSHKEEP_EVERY_MS;
	for (struct job **at = &k->jobs, *j; (j = *at) != NULL; at = &j->next) {
		const int64_t left = j->kind == J_LIST && k->begun != 0 && !j->dropped ? k->begun + every - now : 0;
		if (left > 0) {
			if (left < *wait)
				*wait = (long)left;
			continue;
		}
		*at = j->next;
		j->next = NULL;
		j->skip = j->dropped;
		return j;
	}
	return NULL;
}

static void work(struct pushkeep *k, struct job *j)
{
	char err[600] = "";
	int rc = 0;
	struct news *n;
	if (j->kind == J_OWN) {
		if (!own_admin(k->c.store, j->hashes))
			alert(k, "people from mothership may log in, and this unit's own administrator has the factory password", "");
		job_free(j);
		return;
	}
	if (j->kind == J_LIST) {
		if (j->skip) {
			rc = fail(err, sizeof err, STOPPED);
		} else {
			k->begun = now_ms();
			rc = take(k, j, err, sizeof err);
			retell(k);
		}
	} else if (!j->ready) {
		rc = ready(k->c.state, prog(k), limit(k), &k->stop, k->c.ca, own_admin(k->c.store, j->hashes), j->level, j->print, &j->now, err, sizeof err);
		if (rc >= 0) {
			j->ready = true;
			j->fresh = rc == 0;
			if ((n = news_new(N_ALLOWED)) != NULL) {
				n->job = j;
				tell(k, n);
				return;
			}
			rc = fail(err, sizeof err, "%s", safefile_errstr(ENOMEM));
		}
	} else {
		rc = put(k->c.state, j->level, !j->fresh, &j->now, err, sizeof err);
		look(k, false);
		reopen(k);
		retell(k);
	}
	while ((n = news_new(N_DONE)) == NULL) /* (whoever waits is told, whatever happens) */
		poll(NULL, 0, 100);
	n->job = j;
	n->told = rc != 0;
	snprintf(n->text, sizeof n->text, "%s", err);
	tell(k, n);
}

static void *run(void *arg)
{
	struct pushkeep *k = arg;
	const long every = k->c.look_ms > 0 ? k->c.look_ms : PUSHKEEP_LOOK_MS;
	while (!atomic_load(&k->stop)) {
		look(k, false);
		reopen(k);
		retell(k);
		const int64_t until = now_ms() + every;
		pthread_mutex_lock(&k->mu);
		while (!atomic_load(&k->stop) && now_ms() < until) {
			long wait = (long)(until - now_ms());
			struct job *j = next_job(k, &wait);
			if (j != NULL) {
				pthread_mutex_unlock(&k->mu);
				work(k, j);
				pthread_mutex_lock(&k->mu);
				continue;
			}
			struct timespec t;
			clock_gettime(CLOCK_MONOTONIC, &t);
			t.tv_sec += wait / 1000;
			t.tv_nsec += wait % 1000 * 1000000 + 1000000;
			if (t.tv_nsec >= 1000000000) {
				t.tv_nsec -= 1000000000;
				t.tv_sec++;
			}
			pthread_cond_timedwait(&k->wake, &k->mu, &t);
		}
		pthread_mutex_unlock(&k->mu);
	}
	return NULL;
}

/* ---- the loop's side ---- */

static void give(struct pushkeep *k, struct job *j)
{
	pthread_mutex_lock(&k->mu);
	struct job **at = &k->jobs;
	while (*at != NULL)
		at = &(*at)->next;
	*at = j;
	pthread_cond_signal(&k->wake);
	pthread_mutex_unlock(&k->mu);
}

/* A new list's line for the record, by the one in use until now (Go's changes). */
static void say_list(struct pushkeep *k, const struct pushed_list *l)
{
	const struct pushed_list *was = store_pushed_state(k->c.store) == PUSHED_OPEN ? k->c.store->pushed : NULL;
	int same = 0;
	char text[600];
	for (int i = 0; was != NULL && i < l->n; i++) {
		const struct pushed_user *u = pushed_find(was, pushed_name(l, &l->u[i]));
		same += u != NULL && memcmp(u->id, l->u[i].id, sizeof u->id) == 0;
	}
	snprintf(text, sizeof text, "user list %" PRIu64 " from mothership %s: %d users (%d new, %d removed)", l->at.position, l->from, l->n,
		 l->n - same, (was != NULL ? was->n : 0) - same);
	logq_printf("%s", text);
	k->c.record(k->c.arg, text);
}

static void over(struct pushkeep *k, struct job *j, const char *err)
{
	struct job **at = &k->owed;
	while (*at != j)
		at = &(*at)->other;
	*at = j->other;
	if (j->kind == J_LIST)
		k->slots--;
	if (!j->dropped)
		j->done(j->arg, err);
	job_free(j);
}

static void one(struct pushkeep *k, struct news *n)
{
	struct pushed_list closed = {.not_open = true, .from = (char *)(uintptr_t)""};
	struct job *j = n->job;
	switch (n->kind) {
	case N_LIST:
		if (n->told)
			say_list(k, n->list);
		store_give_pushed(k->c.store, n->list);
		break;
	case N_NOT_OPEN:
		store_set_pushed(k->c.store, &closed);
		break;
	case N_OFF:
		store_set_pushed(k->c.store, NULL);
		break;
	case N_RECORD:
		logq_printf("%s", n->text);
		k->c.record(k->c.arg, n->text);
		break;
	case N_ALERT:
		k->c.alert(k->c.arg, n->text, n->detail);
		break;
	case N_OWN:
		if ((j = calloc(1, sizeof *j)) != NULL) {
			j->kind = J_OWN;
			j->hashes = own_hashes(k->c.store);
			give(k, j);
		}
		break;
	case N_ALLOWED:
		if (j->allowed == NULL || (!j->dropped && j->allowed(j->arg)))
			give(k, j);
		else
			over(k, j, "");
		break;
	case N_DONE:
		if (n->told && j->kind == J_LIST && !j->skip) {
			char more[48], text[700];
			if (refusal_let(&k->refusals, loop_now_ms(k->c.l), more, sizeof more)) {
				snprintf(text, sizeof text, "user list from mothership refused: %s%s", n->text, more);
				logq_printf("%s", text);
				k->c.record(k->c.arg, text);
			}
		}
		over(k, j, n->told ? n->text : NULL);
		break;
	}
	free(n);
}

static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	struct pushkeep *k = arg;
	pthread_mutex_lock(&k->mu);
	struct news *n = k->news;
	k->news = NULL;
	k->last = &k->news;
	pthread_mutex_unlock(&k->mu);
	for (struct news *next; n != NULL; n = next) {
		next = n->next;
		one(k, n);
	}
}

struct pushkeep *pushkeep_new(const struct pushkeep_cfg *cfg)
{
	struct pushkeep *k = calloc(1, sizeof *k);
	pthread_condattr_t ca;
	pthread_attr_t at;
	if (k == NULL)
		return NULL;
	k->c = *cfg;
	k->last = &k->news;
	pthread_mutex_init(&k->mu, NULL);
	pthread_condattr_init(&ca);
	pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
	pthread_cond_init(&k->wake, &ca);
	pthread_condattr_destroy(&ca);
	look(k, true);
	retell(k);
	on_wake(k->c.l, k);
	sigset_t all, was;
	sigfillset(&all);
	pthread_attr_init(&at);
	pthread_attr_setstacksize(&at, (size_t)96 * 1024);
	pthread_sigmask(SIG_SETMASK, &all, &was);
	k->running = loop_on_wake(k->c.l, on_wake, k) == 0 && pthread_create(&k->thread, &at, run, k) == 0;
	pthread_sigmask(SIG_SETMASK, &was, NULL);
	pthread_attr_destroy(&at);
	if (!k->running) {
		pushkeep_free(k);
		return NULL;
	}
	return k;
}

void pushkeep_free(struct pushkeep *k)
{
	if (k == NULL)
		return;
	if (k->running) {
		pthread_mutex_lock(&k->mu);
		atomic_store(&k->stop, true);
		pthread_cond_signal(&k->wake);
		pthread_mutex_unlock(&k->mu);
		pthread_join(k->thread, NULL);
	}
	loop_off_wake(k->c.l, on_wake, k);
	for (struct job *j = k->owed; j != NULL; j = j->other) /* (their memory: by the lists below) */
		if (!j->dropped)
			j->done(j->arg, STOPPED);
	for (struct news *n = k->news, *next; n != NULL; n = next) {
		next = n->next;
		if (n->list != NULL)
			pushed_free(n->list);
		free(n->list);
		if (n->job != NULL)
			job_free(n->job);
		free(n);
	}
	for (struct job *j = k->jobs, *next; j != NULL; j = next) {
		next = j->next;
		job_free(j);
	}
	if (k->on)
		pushsw_free(&k->sw);
	free(k->v.told);
	pthread_cond_destroy(&k->wake);
	pthread_mutex_destroy(&k->mu);
	free(k);
}

bool pushkeep_room(const struct pushkeep *k, int coming)
{
	long kb = sysproc_available_kb();
	return k->slots + coming < 2 && (kb < 0 || kb >= PUSHKEEP_LEAST_KB);
}

bool pushkeep_take(struct pushkeep *k, unsigned char *block, size_t len, pushkeep_done done, void *arg)
{
	struct job *j = pushkeep_room(k, 0) ? calloc(1, sizeof *j) : NULL;
	if (j == NULL)
		return false;
	j->kind = J_LIST;
	j->block = block;
	j->len = len;
	j->done = done;
	j->arg = arg;
	k->slots++;
	j->other = k->owed;
	k->owed = j;
	give(k, j);
	return true;
}

void pushkeep_drop(struct pushkeep *k, const void *arg)
{
	pthread_mutex_lock(&k->mu);
	for (struct job *j = k->owed; j != NULL; j = j->other)
		if (j->arg == arg)
			j->dropped = true;
	pthread_cond_signal(&k->wake); /* its place is free sooner */
	pthread_mutex_unlock(&k->mu);
}

void pushkeep_set(struct pushkeep *k, enum pushsw_level level, const char *print, bool (*allowed)(void *arg),
		  pushkeep_done done, void *arg)
{
	struct job *j = calloc(1, sizeof *j);
	if (j == NULL) {
		done(arg, safefile_errstr(ENOMEM));
		return;
	}
	j->kind = J_SET;
	j->level = level;
	snprintf(j->print, sizeof j->print, "%s", print);
	j->hashes = own_hashes(k->c.store);
	j->allowed = allowed;
	j->done = done;
	j->arg = arg;
	j->other = k->owed;
	k->owed = j;
	give(k, j);
}

static int by_name(const void *a, const void *b)
{
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

void pushkeep_json(struct pushkeep *k, struct buf *b)
{
	static const char *const flags[] = {"sealed", "other_ca", "opening"};
	size_t n = 0;
	char print[PUSHSW_PRINT] = "";
	unsigned char *ca = pushsw_joined(k->c.state) ? pushsw_ca(k->c.ca, &n) : NULL;
	if (ca != NULL)
		pushsw_ca_print(ca, n, print);
	free(ca);
	struct view v;
	LOCKED(k, v = k->v);
	buf_addf(b, "{\"state\":{\"level\":\"%s\"", pushsw_word(v.level));
	if (v.damaged[0] != '\0') {
		buf_adds(b, ",\"damaged\":");
		gj_quote(b, v.damaged, strlen(v.damaged));
	}
	if (v.key[0] != '\0')
		buf_addf(b, ",\"key\":\"%s\"", v.key);
	const bool on[] = {v.sealed, v.other_ca, v.opening};
	for (int i = 0; i < 3; i++)
		if (on[i])
			buf_addf(b, ",\"%s\":true", flags[i]);
	if (v.unreadable[0] != '\0') {
		buf_adds(b, ",\"unreadable\":");
		gj_quote(b, v.unreadable, strlen(v.unreadable));
	}
	if (v.list) {
		buf_adds(b, ",\"list\":{\"from\":");
		gj_quote(b, v.from, strlen(v.from));
		if (v.made[0] != '\0')
			buf_addf(b, ",\"made\":\"%s\"", v.made);
		buf_addf(b, ",\"position\":%" PRIu64 ",\"users\":%d", v.position, v.users);
		if (v.server > 0)
			buf_addf(b, ",\"server\":%d", v.server);
		int nown = 0, nusers = 0;
		const struct user *u = store_users(k->c.store, &nusers);
		const char **own = calloc((size_t)nusers + 1, sizeof *own);
		for (int i = 0; own != NULL && i < nusers; i++)
			if (store_also_pushed(k->c.store, u[i].name) != NULL)
				own[nown++] = u[i].name;
		if (nown > 0)
			qsort(own, (size_t)nown, sizeof *own, by_name);
		for (int i = 0; i < nown; i++)
			buf_addf(b, "%s\"%s\"", i == 0 ? ",\"own\":[" : ",", own[i]); /* (user names) */
		if (nown > 0)
			buf_adds(b, "]");
		free(own);
		buf_addf(b, ",\"stored\":%s}", v.stored ? "true" : "false");
	}
	buf_adds(b, "}");
	if (print[0] != '\0')
		buf_addf(b, ",\"ca\":\"%s\"", print); /* to be compared before the switch is turned on */
	buf_adds(b, "}");
}

void pushkeep_told(struct pushkeep *k, struct buf *b, char mark[PUSHKEEP_MARK])
{
	pthread_mutex_lock(&k->mu);
	if (b != NULL && k->v.told != NULL)
		buf_adds(b, k->v.told);
	memcpy(mark, k->v.mark, PUSHKEEP_MARK);
	pthread_mutex_unlock(&k->mu);
}
