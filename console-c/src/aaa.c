/* SPDX-License-Identifier: GPL-2.0-only */
/* aaa: see aaa.h. The model is console/internal/aaa/checker.go (Login, Test). */
#include "aaa.h"
#include "aaafile.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "safefile.h"
#include "sysproc.h"
#ifndef CON_NG_NO_LDAP
#include "ldapd.h"
#endif

#define CHUNK 4096
#define REAP_MS 5         /* a helper that has closed its output is about to end: looked at */
#define REAP_MAX_MS 1000  /* this often, and killed after so long */
#define STRAY_MS 200      /* one that was killed and has not ended yet: looked at this often */
#define STRAYS_ROOM 4     /* no new helper while there are so many */
#define STRAYS_MAX (STRAYS_ROOM + AAA_NFOR * AAA_ROOM)

enum kind { K_LOGIN, K_TEST, K_JOB, K_LDAP /* a login */, K_LDAP_TEST };
#define LDAP_OUT_MAX (64 * 1024)

/* Where a login comes from, as the places are shared out: 4 and an IPv4 address, 6 and an
 * IPv6 /64, or 0 (none of these: all one source). */
struct source {
	uint8_t b[9];
};

struct aaa_run {
	struct aaa *a;
	struct aaa_run *prev, *next;
	enum aaa_for who;
	enum kind kind;
	pid_t pid;
	int fd;
	int64_t timer;
	int64_t reap_until; /* its output has ended: when to stop waiting for it to */
	bool reaped;
	int status;
	uint8_t *in; /* what is still to be sent, wiped once it is */
	size_t in_len, in_at;
	struct buf out;
	size_t out_max;
	enum aaa_mode mode; /* K_LOGIN, K_TEST: the setting's */
	bool tls;
	struct aaafiles files; /* K_LOGIN over TLS: those there when it was asked */
	struct source from; /* K_LOGIN */
	union {
		aaa_login_fn login;
		aaa_test_fn test;
		aaa_job_fn job;
#ifndef CON_NG_NO_LDAP
		aaa_raw_fn raw;
#endif
	} done;
	void *arg;
#ifndef CON_NG_NO_LDAP
	struct ldapd_login login; /* K_LDAP */
#endif
};

struct aaa {
	struct loop *l;
	char *dir, *helpers, *path;
	void (*say)(void *arg, const char *line);
	struct aaa_run *runs;
	int busy[AAA_NFOR];
	bool down;    /* the last try reached no server (said once until one answers) */
	bool closing;
	struct aaacfg last; /* the setting last read or saved since the start */
	bool have_last;
	struct aaafiles good; /* its TLS files as they worked last; none: all zero */
	long shake;
	struct source known[AAA_KNOWN]; /* the latest first */
	int nknown;
	pid_t stray[STRAYS_MAX]; /* killed, and still to be reaped */
	int nstrays;
	int64_t stray_timer;
#ifndef CON_NG_NO_LDAP
	struct ldapd *ldap;
	int64_t pending_since; /* the first look at which con-key had not opened the search password; 0: it has */
	bool unopened; /* it still had not a while later: that password cannot be read */
	bool ldap_behind; /* it could not take the setting in force: nobody is asked about by the one before */
	char how[1600]; /* a refusal's, for aaa_login's *how */
#endif
};

const char *aaa_path(const struct aaa *a)
{
	return a->path;
}

const char *aaa_dir(const struct aaa *a)
{
	return a->dir;
}

const char *aaa_helpers(const struct aaa *a)
{
	return a != NULL ? a->helpers : NULL;
}

void aaa_tls_helper(char *out, size_t outlen, const char *helpers)
{
	snprintf(out, outlen, "%s/con-aaa-tls", helpers != NULL ? helpers : AAA_HELPERS);
}

/* Remove what helpers that were killed while they wrote a file left in dir. */
static void sweep(const char *dir)
{
	DIR *d = opendir(dir);
	if (d == NULL)
		return;
	const struct dirent *e;
	struct stat st;
	while ((e = readdir(d)) != NULL)
		if (strncmp(e->d_name, ".aaa-", 5) == 0 && strlen(e->d_name) == 5 + 6 &&
		    fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode))
			unlinkat(dirfd(d), e->d_name, 0);
	closedir(d);
}

struct aaa *aaa_new(struct loop *l, const char *dir, const char *helpers,
		    void (*say)(void *arg, const char *line))
{
	struct aaa *a = calloc(1, sizeof *a);
	char path[PATH_MAX];
	safefile_join(path, sizeof path, dir, AAA_FILE);
	if (a == NULL)
		return NULL;
	sweep(dir);
	a->l = l;
	a->say = say;
	a->dir = strdup(dir);
	a->helpers = strdup(helpers != NULL ? helpers : AAA_HELPERS);
	a->path = strdup(path);
	if (a->dir == NULL || a->helpers == NULL || a->path == NULL) {
		aaa_free(a);
		errno = ENOMEM;
		return NULL;
	}
	/* before there is a loop to hold up: a sealed secret is opened, and its text kept (aaacfg.h) */
	struct aaacfg c;
	aaacfg_on_loop(false);
	(void)aaacfg_load(a->path, &c, NULL, 0);
	aaacfg_wipe(&c);
	aaacfg_on_loop(true);
	return a;
}

int aaa_busy(const struct aaa *a, enum aaa_for who)
{
	return a != NULL ? a->busy[who] : 0;
}

long aaa_shake(const struct aaa *a)
{
	return a != NULL ? a->shake : 0;
}

/* ---- whose logins ---- */

static struct source source_of(const char *from)
{
	struct source s = {{0}};
	uint8_t ip[16];
	if (inet_pton(AF_INET, from, ip) == 1) {
		s.b[0] = 4;
		memcpy(s.b + 1, ip, 4);
	} else if (inet_pton(AF_INET6, from, ip) == 1) {
		static const uint8_t mapped[12] = {[10] = 0xff, [11] = 0xff};
		bool v4 = memcmp(ip, mapped, sizeof mapped) == 0;
		s.b[0] = v4 ? 4 : 6;
		memcpy(s.b + 1, v4 ? ip + 12 : ip, v4 ? 4 : 8);
	}
	return s;
}

static bool same(const struct source *x, const struct source *y)
{
	return memcmp(x->b, y->b, sizeof x->b) == 0;
}

static bool is_known(const struct aaa *a, const struct source *s)
{
	for (int i = 0; i < a->nknown; i++)
		if (same(&a->known[i], s))
			return true;
	return false;
}

void aaa_known(struct aaa *a, const char *from)
{
	if (a == NULL)
		return;
	const struct source s = source_of(from);
	int i = 0;
	if (s.b[0] == 0)
		return;
	while (i < a->nknown && !same(&a->known[i], &s))
		i++;
	if (i == a->nknown && a->nknown < AAA_KNOWN)
		a->nknown++;
	else if (i == a->nknown)
		i--; /* the one longest not seen makes room */
	memmove(a->known + 1, a->known, (size_t)i * sizeof s);
	a->known[0] = s;
}

bool aaa_may(const struct aaa *a, enum aaa_for who, const char *from)
{
	if (a == NULL)
		return true;
	const struct source s = source_of(from);
	bool stranger = a->nknown > 0 && !is_known(a, &s);
	for (const struct aaa_run *r = a->runs; r != NULL; r = r->next)
		if ((r->kind == K_LOGIN || r->kind == K_LDAP) && r->who == who &&
		    (same(&r->from, &s) || (stranger && !is_known(a, &r->from))))
			return false;
	return true;
}

static void note(struct aaa *a, const char *before, const char *mid, const char *after)
{
	if (a->say == NULL)
		return;
	struct buf b = {0};
	buf_adds(&b, before);
	buf_adds(&b, mid);
	buf_adds(&b, after);
	a->say(NULL, buf_str(&b));
	buf_free(&b);
}

/* ---- a helper ---- */

static void wipe_in(struct aaa_run *r)
{
	if (r->in != NULL)
		explicit_bzero(r->in, r->in_len);
	free(r->in);
	r->in = NULL;
}

/* Whether the process has ended (or was never ours to wait for), its status in *status.
 * Never waits. */
static bool ended(pid_t pid, int *status)
{
	pid_t p;
	while ((p = waitpid(pid, status, WNOHANG)) < 0 && errno == EINTR)
		;
	if (p == 0)
		return false;
	if (p != pid)
		*status = -1;
	return true;
}

static void on_stray(struct loop *l, void *arg)
{
	struct aaa *a = arg;
	int n = 0, status;
	for (int i = 0; i < a->nstrays; i++)
		if (!ended(a->stray[i], &status))
			a->stray[n++] = a->stray[i];
	a->nstrays = n;
	if (n == 0) {
		loop_timer_cancel(l, a->stray_timer);
		a->stray_timer = 0;
	}
}

/* pid has been killed; the kernel lets it end when it can (its disk write hangs, perhaps).
 * Without memory for the timer it is looked at when the next one comes. */
static void stray(struct aaa *a, pid_t pid)
{
	if (a->nstrays < STRAYS_MAX)
		a->stray[a->nstrays++] = pid;
	if (a->stray_timer <= 0)
		a->stray_timer = loop_timer(a->l, STRAY_MS, true, on_stray, a);
}

/* Whether r's helper has ended by itself, its status in r. */
static bool reap(struct aaa_run *r)
{
	if (!r->reaped)
		r->reaped = ended(r->pid, &r->status);
	return r->reaped;
}

/* End r, a helper that still runs killed. The loop never waits for one. */
static void run_end(struct aaa_run *r)
{
	struct aaa *a = r->a;
	loop_timer_cancel(a->l, r->timer);
	if (r->fd >= 0) {
		loop_del_fd(a->l, r->fd);
		close(r->fd);
	}
	if (!reap(r)) {
		int status;
		kill(r->pid, SIGKILL);
		if (!ended(r->pid, &status))
			stray(a, r->pid);
	}
	wipe_in(r);
	if (r->prev != NULL)
		r->prev->next = r->next;
	else
		a->runs = r->next;
	if (r->next != NULL)
		r->next->prev = r->prev;
	a->busy[r->who]--;
}

/* Room for one more helper. */
static bool room(struct aaa *a, enum aaa_for who)
{
	if (a->nstrays > 0)
		on_stray(a->l, a);
	return a->busy[who] < AAA_ROOM && a->nstrays < STRAYS_ROOM;
}

static void run_free(struct aaa_run *r)
{
	aaafiles_free(&r->files);
	buf_free(&r->out);
	free(r);
}

void aaa_drop(struct aaa *a, struct aaa_run *r)
{
	(void)a;
	run_end(r);
	run_free(r);
}

/* p's n bytes as text: a NUL must not hide what follows it. */
static void raw_text(struct buf *b, const uint8_t *p, size_t n)
{
	buf_add(b, p, n);
	for (size_t i = 0; i < b->len; i++)
		if (b->p[i] == '\0')
			b->p[i] = ' ';
}

/* The helper's answer to an "ask" (aaawire.h): kind, or 0 when it is none. */
static char parse_answer(const struct buf *b, struct buf *server, struct buf *text, long *shake,
			 struct buf *stale)
{
	struct wire_in w = {.p = (const uint8_t *)b->p, .len = b->len, .at = 1};
	if (b->oom || b->len < 1)
		return 0;
	size_t n, m, o;
	const uint8_t *s = wire_get(&w, AAA_SERVER_MAX, &n), *t = wire_get(&w, AAA_TEXT_MAX, &m);
	*shake = (long)wire_getn(&w, AAA_SHAKE_MAX);
	const uint8_t *u = wire_get(&w, AAA_TEXT_MAX, &o);
	if (!wire_end(&w) || strchr("YNUERB", b->p[0]) == NULL || b->p[0] == '\0')
		return 0;
	struct buf raw = {0};
	buf_add(&raw, s, n);
	aaacfg_clean(server, buf_str(&raw));
	raw.len = 0;
	raw_text(&raw, t, m);
	raw_text(stale, u, o);
	if (b->p[0] == 'E' || b->p[0] == 'R') /* the unit's own text, a path in it perhaps: whole */
		buf_add(text, buf_str(&raw), raw.len);
	else
		aaacfg_clean(text, buf_str(&raw));
	buf_free(&raw);
	return b->p[0];
}

static const char *own_how(enum aaa_mode m)
{
	return m == AAA_LDAP ? "the unit's own password (no LDAP server answered)"
	     : m == AAA_TACACS ? "the unit's own password (no TACACS+ server answered)"
			       : "the unit's own password (no RADIUS server answered)";
}

static const char *mode_name(enum aaa_mode m)
{
	return m == AAA_TACACS ? "TACACS+" : "RADIUS";
}

static void no_server(struct aaa *a, enum aaa_mode m, const char *why)
{
	if (a->down)
		return;
	a->down = true;
	struct buf b = {0};
	buf_addf(&b, "no %s server answered (", mode_name(m));
	note(a, buf_str(&b), why, "): the unit's own passwords until one does");
	buf_free(&b);
}

/* The setting, or its TLS files, cannot be used: why, and what holds. */
static void unusable(struct aaa *a, const char *why, const char *holds)
{
	note(a, "the outside password check's setting: ", why, holds);
}
#define HOLDS_LAST "; the one last read holds"
#define HOLDS_NONE "; no password is taken until it can be read"
#define HOLDS_OWN "; the unit's own passwords until it is set again"

/* A login's helper has ended: Go's Login after ask. why: the text when it gave none. */
static void login_over(struct aaa *a, struct aaa_run *r, char kind, const char *server,
		       const char *text)
{
	enum aaa_verdict v = AAA_OWN;
	const char *how = AAA_HOW_OWN;
	struct buf b = {0};
	if (a->closing) {
		v = AAA_NO;
		how = "the service is stopping";
	} else if (kind == 'B') {
		v = AAA_BUSY;
		how = AAA_HOW_BUSY;
	} else if (kind == 'R') {
		unusable(a, text, HOLDS_NONE);
		v = AAA_NO;
		how = AAA_HOW_UNREAD;
	} else if (kind == 'E' && a->good.ca.state != 0) {
		/* nor can the ones that worked: a want of the unit's */
		unusable(a, text, "; the one last read cannot be used either");
		v = AAA_BUSY;
		how = AAA_HOW_BUSY;
	} else if (kind == 'E') {
		unusable(a, text, HOLDS_OWN);
	} else if (kind == 'Y' || kind == 'N') {
		buf_addf(&b, "%s server %s", mode_name(r->mode), server);
		if (a->down) {
			a->down = false;
			note(a, buf_str(&b), " answers again", "");
		}
		v = kind == 'Y' && !b.oom ? AAA_YES : AAA_NO;
		how = buf_str(&b);
	} else {
		no_server(a, r->mode, text);
		how = own_how(r->mode);
	}
	r->done.login(r->arg, v, how);
	buf_free(&b);
}

enum end {
	E_ENDED,   /* the helper has ended by itself */
	E_LINGERS, /* it closed its output and went on */
	E_TIME,    /* its time is up */
	E_TOO_MUCH, /* it says more than any answer */
	E_STOPPED, /* the service stops */
};

static const char *const end_text[] = {
	[E_ENDED] = "the check's own program failed", [E_LINGERS] = "the check's own program failed",
	[E_TIME] = "no answer in time", [E_TOO_MUCH] = "the check's own program failed",
	[E_STOPPED] = "the service is stopping",
};

/* What a question's answer and its helper's end come to (aaa.h). text: why, when the answer
 * does not say. */
static char judge(const struct aaa_run *r, enum end end, struct buf *server, struct buf *text,
		  long *shake, struct buf *stale)
{
	*shake = 0;
	char kind = end == E_TOO_MUCH ? 0 : parse_answer(&r->out, server, text, shake, stale);
	bool clean = end == E_ENDED && r->status == 0;
	if (kind != 0 && (kind != 'Y' || clean))
		return kind;
	bool killed = r->out.oom || end == E_TIME || end == E_LINGERS ||
		      (end == E_ENDED && r->status != -1 && WIFSIGNALED(r->status) && WTERMSIG(r->status) == SIGKILL);
	text->len = 0;
	buf_adds(text, end_text[end]);
	return kind == 'Y' || killed ? 'B' : 'U';
}

#ifndef CON_NG_NO_LDAP
/* Go's ldapLogin, after the question; name: the unit's user, NULL: it has none of that name. *how as
 * aaa_login gives it. */
static enum aaa_verdict ldap_says(struct aaa *a, const struct ldapd_verdict *v, const char *name, const char **how)
{
	const char *why = ldap_word_why(v->word);
	*how = a->how;
	switch (v->kind) {
	case LDAPD_YES:
	case LDAPD_NO:
		if (v->word == LW_PASSWORD)
			why = "the password was refused";
		else if (v->word == LW_LATE)
			why = "it fell silent while it was asked: try again";
		else if (v->word == LW_OK || v->word == LW_NONE || why == NULL)
			why = v->text;
		if (v->kind == LDAPD_YES)
			why = "";
		snprintf(a->how, sizeof a->how, "LDAP%s%s%s%s%s", v->server[0] != '\0' ? " server " : "", v->server,
			 why[0] != '\0' ? " (" : "", why, why[0] != '\0' ? ")" : "");
		return v->kind == LDAPD_YES ? AAA_YES : AAA_NO;
	case LDAPD_SILENT:
		if (v->out != LW_NONE) {
			why = ldap_word_why(v->out);
			snprintf(a->how, sizeof a->how, "refused: no LDAP server answered, and the last answer was: %s", why != NULL ? why : "");
			return AAA_NO;
		}
		*how = own_how(AAA_LDAP);
		return AAA_OWN;
	case LDAPD_BUSY:
		break;
	}
	if (a->say != NULL) { /* (of a name that nobody has too, without it: both take as long) */
		struct buf b = {0};
		buf_addf(&b, "the LDAP servers could not be asked (%s): the login of %s refused", v->text, name != NULL ? name : "an unknown user");
		a->say(NULL, buf_str(&b));
		buf_free(&b);
	}
	*how = "refused: the LDAP servers could not be asked";
	return AAA_BUSY;
}

static void ldap_over(struct aaa *a, struct aaa_run *r, const char *err)
{
	enum aaa_verdict v = AAA_NO;
	const char *how = "the service is stopping";
	if (!a->closing) {
		struct ldapd_verdict says;
		ldapd_login_end(a->ldap, &r->login, buf_str(&r->out), r->out.len, err, &says);
		v = ldap_says(a, &says, r->login.known ? r->login.user : NULL, &how);
	}
	r->done.login(r->arg, v, how);
}
#endif

/* The end of a run: its answer is judged, and goes to who asked. */
static void run_over(struct aaa_run *r, enum end end)
{
	struct aaa *a = r->a;
	run_end(r);
	if (r->kind == K_JOB) {
		const char *p = buf_str(&r->out);
		bool clean = end == E_ENDED && r->status == 0 && !r->out.oom;
		if (clean && r->out.len > 0 && (p[0] == '+' || p[0] == '-'))
			r->done.job(r->arg, p[0] == '+' ? 0 : 1, p + 1, r->out.len - 1);
		else
			r->done.job(r->arg, -1, clean ? "no answer" : end_text[end], 0);
		run_free(r);
		return;
	}
#ifndef CON_NG_NO_LDAP
	if (r->kind == K_LDAP || r->kind == K_LDAP_TEST) {
		/* any end but a clean one is no answer, whatever was said before it */
		const char *err = end == E_ENDED && r->status == 0 && !r->out.oom ? NULL : end_text[end];
		if (r->kind == K_LDAP)
			ldap_over(a, r, err);
		else
			r->done.raw(r->arg, err, buf_str(&r->out), r->out.len);
		run_free(r);
		return;
	}
#endif
	struct buf server = {0}, text = {0}, stale = {0};
	long shake;
	char kind = judge(r, end, &server, &text, &shake, &stale);
	if (shake > 0)
		a->shake = shake;
	if (r->kind == K_LOGIN) {
		if (stale.len > 0) {
			unusable(a, buf_str(&stale), HOLDS_LAST);
		} else if (r->tls && a->last.tls && a->last.mode != AAA_OFF && /* not switched off since */
			   (kind == 'Y' || kind == 'N' || kind == 'U')) {
			aaafiles_free(&a->good); /* these work: they are the last good ones */
			a->good = r->files;
			memset(&r->files, 0, sizeof r->files);
		}
		login_over(a, r, kind, buf_str(&server), buf_str(&text));
	} else {
		struct aaa_result res = {.unusable = kind == 'E' || kind == 'R', .shake = shake, .reached = kind == 'Y' || kind == 'N',
					 .ok = kind == 'Y', .server = buf_str(&server),
					 .message = buf_str(&text)};
		r->done.test(r->arg, &res);
	}
	buf_free(&server);
	buf_free(&text);
	buf_free(&stale);
	run_free(r);
}

static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	struct aaa_run *r = arg;
	r->timer = 0;
	run_over(r, E_TIME);
}

/* The output has ended. A yes, a job's result, and no answer at all wait for the helper's own
 * end; the other answers do not hang on it. */
static void on_reap(struct loop *l, void *arg)
{
	struct aaa_run *r = arg;
	r->timer = 0;
	if (reap(r)) {
		run_over(r, E_ENDED);
		return;
	}
	if ((r->kind == K_LOGIN || r->kind == K_TEST) && r->out.len > 0 && r->out.p[0] != 'Y') {
		struct buf server = {0}, text = {0}, stale = {0};
		long shake;
		char kind = parse_answer(&r->out, &server, &text, &shake, &stale);
		buf_free(&server);
		buf_free(&text);
		buf_free(&stale);
		if (kind != 0) {
			run_over(r, E_LINGERS);
			return;
		}
	}
	if (loop_now_ms(l) < r->reap_until && (r->timer = loop_timer(l, REAP_MS, false, on_reap, r)) > 0)
		return;
	if (r->timer < 0)
		r->timer = 0;
	run_over(r, E_LINGERS);
}

/* Send what is left of the question, then close that half. */
static void feed(struct aaa_run *r)
{
	while (r->in != NULL) {
		ssize_t k = send(r->fd, r->in + r->in_at, r->in_len - r->in_at,
				 MSG_NOSIGNAL | MSG_DONTWAIT);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			loop_mod_fd(r->a->l, r->fd, POLLIN | POLLOUT);
			return;
		}
		if (k > 0 && (r->in_at += (size_t)k) < r->in_len)
			continue;
		/* all sent, or the helper is gone (its end is read next) */
		wipe_in(r);
		shutdown(r->fd, SHUT_WR);
	}
	loop_mod_fd(r->a->l, r->fd, POLLIN);
}

static void on_fd(struct loop *l, int fd, short revents, void *arg)
{
	struct aaa_run *r = arg;
	if (revents & POLLOUT)
		feed(r);
	for (;;) {
		char b[CHUNK];
		ssize_t k = recv(fd, b, sizeof b, MSG_DONTWAIT);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (k <= 0) {
			loop_del_fd(l, fd);
			close(fd);
			r->fd = -1;
			loop_timer_cancel(l, r->timer);
			r->reap_until = loop_now_ms(l) + REAP_MAX_MS;
			on_reap(l, r);
			return;
		}
		if (r->out.len + (size_t)k > r->out_max) {
			run_over(r, E_TOO_MUCH);
			return;
		}
		buf_add(&r->out, b, (size_t)k);
	}
}

/* Start helper WHAT DIR with in (taken over) on its input. The run, listed and on the loop,
 * or NULL with errno (in wiped and freed). */
static struct aaa_run *run_start(struct aaa *a, enum aaa_for who, enum kind kind,
				 const char *helper, const char *what, uint8_t *in, size_t in_len,
				 size_t out_max, long ms)
{
	struct aaa_run *r = calloc(1, sizeof *r);
	int sv[2] = {-1, -1}, e = ENOMEM;
	if (r == NULL) {
		explicit_bzero(in, in_len);
		free(in);
		errno = e;
		return NULL;
	}
	*r = (struct aaa_run){.a = a, .who = who, .kind = kind, .in = in, .in_len = in_len,
			      .out_max = out_max, .fd = -1};
	char prog[PATH_MAX];
	snprintf(prog, sizeof prog, "%s/%s", a->helpers, helper);
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	bool have_fa = false, have_at = false;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
		e = errno;
		goto fail;
	}
	have_fa = posix_spawn_file_actions_init(&fa) == 0;
	have_at = posix_spawnattr_init(&at) == 0;
	if (!have_fa || !have_at || posix_spawn_file_actions_adddup2(&fa, sv[1], 0) != 0 ||
	    posix_spawn_file_actions_adddup2(&fa, sv[1], 1) != 0 ||
	    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0) != 0)
		goto fail;
	sigset_t none, all;
	sigemptyset(&none);
	sigfillset(&all);
	posix_spawnattr_setsigmask(&at, &none);
	posix_spawnattr_setsigdefault(&at, &all);
	posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
	/* the state directory only where it is used (a question takes none) */
	char *argv[] = {(char *)(uintptr_t)helper, (char *)(uintptr_t)what,
			kind == K_JOB ? a->dir : NULL, NULL};
	char *envp[] = {NULL};
	e = posix_spawn(&r->pid, prog, &fa, &at, argv, envp);
	if (e != 0)
		goto fail;
	sysproc_ordinary(r->pid);
	posix_spawn_file_actions_destroy(&fa);
	posix_spawnattr_destroy(&at);
	close(sv[1]);
	r->fd = sv[0];
	r->next = a->runs;
	if (r->next != NULL)
		r->next->prev = r;
	a->runs = r;
	a->busy[who]++;
	r->timer = loop_timer(a->l, ms, false, on_timer, r);
	if (r->timer < 0 || loop_add_fd(a->l, r->fd, POLLIN, on_fd, r) != 0) {
		aaa_drop(a, r); /* never one without a deadline */
		errno = ENOMEM;
		return NULL;
	}
	feed(r);
	return r;
fail:
	if (have_fa)
		posix_spawn_file_actions_destroy(&fa);
	if (have_at)
		posix_spawnattr_destroy(&at);
	if (sv[0] >= 0) {
		close(sv[0]);
		close(sv[1]);
	}
	wipe_in(r);
	free(r);
	errno = e;
	return NULL;
}

/* ---- the questions ---- */

/* The question's bytes (malloc'd, *len), or NULL. Over TLS with its files, and with those that
 * worked last (NULL: none). */
static uint8_t *question(const struct aaacfg *c, const char *name, const char *pw,
			 const char *from, long ms, const struct aaafiles *files,
			 const struct aaafiles *good, size_t *len)
{
	const size_t cap = AAA_ASK_MAX + (files != NULL ? aaafiles_size(files) : 0) +
			   (good != NULL ? aaafiles_size(good) : 0);
	uint8_t *p = malloc(cap);
	char secret[sizeof c->secret];
	if (p == NULL)
		return NULL;
	struct wire_out w = {.p = p, .cap = AAA_ASK_MAX};
	wire_puts(&w, c->mode == AAA_TACACS ? "tacacs" : "radius");
	wire_puts(&w, c->tls ? "tls" : "");
	size_t n = aaacfg_bytes(c->secret, secret);
	wire_put(&w, secret, c->tls ? 0 : n);
	explicit_bzero(secret, sizeof secret);
	wire_puts(&w, c->server_name);
	wire_puts(&w, c->ma_optional ? "1" : "");
	wire_putn(&w, (unsigned long)aaacfg_timeout(c));
	wire_putn(&w, (unsigned long)ms);
	wire_putn(&w, (unsigned long)c->nservers);
	for (int i = 0; i < c->nservers; i++)
		wire_puts(&w, c->server[i]);
	wire_puts(&w, name);
	wire_puts(&w, pw);
	wire_puts(&w, from);
	if (w.bad) {
		explicit_bzero(p, w.len);
		free(p);
		errno = EMSGSIZE;
		return NULL;
	}
	if (files != NULL) {
		aaafiles_put(p + w.len, files);
		w.len += aaafiles_size(files);
	}
	if (good != NULL) {
		aaafiles_put(p + w.len, good);
		w.len += aaafiles_size(good);
	}
	*len = w.len;
	return p;
}

static struct aaa_run *ask(struct aaa *a, enum aaa_for who, enum kind kind,
			   const struct aaacfg *c, const char *name, const char *pw,
			   const char *from, long ms)
{
	size_t len;
	struct aaafiles files = {0};
	if (c->tls)
		aaafiles_read(a->dir, &files);
	/* a test is of what is there now */
	bool good = c->tls && kind == K_LOGIN && a->good.ca.state != 0 && !aaafiles_same(&a->good, &files);
	uint8_t *in = question(c, name, pw, from, ms, c->tls ? &files : NULL, good ? &a->good : NULL, &len);
	if (in == NULL) {
		int e = errno;
		aaafiles_free(&files);
		errno = e;
		return NULL;
	}
	struct aaa_run *r = run_start(a, who, kind, c->tls ? "con-aaa-tls" : "con-aaa", "ask", in,
				      len, AAA_ANSWER_MAX, ms + AAA_SLACK_MS + AAA_GRACE_MS);
	if (r == NULL) {
		int e = errno;
		aaafiles_free(&files);
		errno = e;
		return NULL;
	}
	r->mode = c->mode;
	r->tls = c->tls;
	r->files = files;
	r->from = source_of(from);
	return r;
}

void aaa_saved(struct aaa *a, const struct aaacfg *c)
{
	a->last = *c;
	a->have_last = true;
#ifndef CON_NG_NO_LDAP
	size_t calen = 0;
	bool unread;
	char *ca = c->mode == AAA_LDAP ? aaacfg_read_ca(a->dir, &calen, &unread) : NULL;
	if (a->ldap != NULL)
		a->ldap_behind = (c->mode == AAA_LDAP && ca == NULL) || ldapd_setting(a->ldap, c, ca, calen) != 0;
	free(ca);
#endif
	struct aaafiles f;
	if (c->mode == AAA_OFF || !c->tls) {
		aaafiles_free(&a->good);
		return;
	}
	aaafiles_read(a->dir, &f); /* tried a moment ago, as whatever replaces them is */
	if (aaafiles_there(&f)) {
		aaafiles_free(&a->good);
		a->good = f;
	} else {
		aaafiles_free(&f);
	}
}

#ifndef CON_NG_NO_LDAP
void aaa_set_ldap(struct aaa *a, struct ldapd *d)
{
	a->ldap = d;
}

const char *aaa_own_void(const char *own, int uid, const struct user *u)
{
	if (own[0] == '\0')
		return "";
	if (u == NULL || strcmp(u->name, own) != 0 || u->pushed_id[0] != '\0')
		return "the unit has no such user any more";
	if (u->uid != (unsigned)uid)
		return "this is another user with the same name";
	if (u->role != ROLE_ADMIN)
		return "no longer an administrator";
	return u->must_change ? "the password must be changed first" : "";
}

void aaa_ldap_who(struct ldap_who *w, const struct user *u)
{
	char id[LDAP_ID_TEXT];
	*w = (struct ldap_who){.admin = u->role == ROLE_ADMIN, .id.uid = u->uid};
	snprintf(w->name, sizeof w->name, "%s", u->name);
	if (u->pushed_id[0] != '\0') {
		snprintf(id, sizeof id, "id:%s", u->pushed_id);
		(void)ldap_id_of(id, &w->id);
	}
}

/* c, just read, for its directory (Go's ldapCA and whole): the CA (the caller frees it), and the search
 * account's password; where that does not open any more, the one read earlier since the start for the same
 * account and servers. aaacfg_load's rc and err. */
static int ldap_whole(const struct aaa *a, struct aaacfg *c, char **ca, size_t *calen, char *err, size_t errlen)
{
	bool unread;
	if (c->mode != AAA_LDAP)
		return 0;
	*ca = aaacfg_read_ca(a->dir, calen, &unread);
	if (*ca == NULL) {
		snprintf(err, errlen, "%s", unread ? "there, but it cannot be read: the CA of the servers' certificates"
						   : "LDAP needs the CA of the servers' certificates (none set)");
		return unread ? AAACFG_UNREAD : -1;
	}
	aaacfg_besides(c, *ca, *calen); /* (the file may have changed since) */
	if (!aaacfg_lost(c) || c->other_ca)
		return 0;
	if (a->have_last && a->last.mode == AAA_LDAP && a->last.secret[0] != '\0' && aaacfg_same_bind(c, &a->last)) {
		memcpy(c->secret, a->last.secret, sizeof c->secret);
		c->sealed[0] = '\0';
		c->lost = SEALING_OK;
	} else if (c->lost == SEALING_NO_KEY && sealing_unsure()) { /* nobody knows that it is lost */
		aaacfg_lost_text(c, err, errlen);
		return AAACFG_UNREAD;
	}
	return 0;
}
#endif

/* Go's current, without its lines for the log: 1, the setting in force in *c; 0: none is known, *c is
 * "off"; -1: nobody knows what it says. err: why the file cannot be used ("": it can). */
static int in_force(struct aaa *a, struct aaacfg *c, char *err, size_t errlen)
{
	struct stat st;
	err[0] = '\0';
	int rc = aaacfg_load(a->path, c, err, errlen);
	if (rc == 0 && c->mode != AAA_LDAP && aaacfg_lost(c) && a->have_last && a->last.mode != AAA_OFF && !aaacfg_lost(&a->last)) {
		snprintf(err, errlen, "the saved shared secret cannot be read (%s)", sealing_text(c->lost)); /* as Go */
		rc = -1;
	}
#ifndef CON_NG_NO_LDAP
	char *ca = NULL;
	size_t calen = 0;
	if (rc == 0)
		rc = ldap_whole(a, c, &ca, &calen, err, errlen);
	else if (rc == AAACFG_UNREAD && c->mode == AAA_LDAP && aaacfg_pending(c) && a->unopened && !a->have_last &&
		 ldap_whole(a, c, &ca, &calen, err, errlen) == 0)
		aaacfg_lost_text(c, err, errlen);
	if (rc == 0)
		a->unopened = false;
	/* With none before it, a setting whose search password cannot be read is one without it: nobody is asked
	 * about, and the keys kept go on. While the password is still being opened nothing is said to ldapd; if
	 * that does not end (aaa_now), it is one that cannot be read. */
	if (a->ldap != NULL && (rc == 0 || (ca != NULL && !a->have_last)))
		a->ldap_behind = ldapd_setting(a->ldap, c, ca, calen) != 0;
	else if (a->ldap != NULL && !a->have_last && strcmp(err, AAACFG_PENDING) != 0)
		(void)ldapd_setting(a->ldap, NULL, NULL, 0); /* (else it has the last one) */
	free(ca);
#endif
	if (rc == 0) {
		a->last = *c;
		a->have_last = c->mode != AAA_OFF || lstat(a->path, &st) == 0;
		if (c->mode == AAA_OFF || !c->tls)
			aaafiles_free(&a->good);
		return 1;
	}
	if (a->have_last) {
		*c = a->last;
		return 1;
	}
#ifndef CON_NG_NO_LDAP
	char own[sizeof c->own];
	const int uid = c->own_uid;
	memcpy(own, c->own, sizeof own);
	aaacfg_wipe(c);
	if (rc == AAACFG_UNREAD) { /* he is there for just this */
		memcpy(c->own, own, sizeof own);
		c->own_uid = uid;
	}
#else
	aaacfg_wipe(c);
#endif
	return rc == AAACFG_UNREAD ? -1 : 0;
}

int64_t aaa_pending_ms = 10000;

int aaa_now(struct aaa *a, struct aaacfg *c, char *err, size_t errlen)
{
	int rc = in_force(a, c, err, errlen);
#ifndef CON_NG_NO_LDAP
	if (a->ldap == NULL || strcmp(err, AAACFG_PENDING) != 0) {
		a->pending_since = 0;
	} else if (a->pending_since == 0) {
		a->pending_since = loop_now_ms(a->l);
	} else if (loop_now_ms(a->l) - a->pending_since >= aaa_pending_ms) {
		a->unopened = true;
		rc = in_force(a, c, err, errlen);
	}
#endif
	return rc;
}

/* The same for a login; false: every password is refused. */
static bool current(struct aaa *a, struct aaacfg *c)
{
	char err[1024];
	const int rc = in_force(a, c, err, sizeof err);
	if (err[0] != '\0')
		unusable(a, err, rc > 0 ? HOLDS_LAST : rc < 0 ? HOLDS_NONE : HOLDS_OWN);
	return rc >= 0;
}

#ifndef CON_NG_NO_LDAP
static int at_once(enum aaa_verdict v)
{
	return v == AAA_OWN ? 0 : v == AAA_BUSY ? 3 : 2;
}

/* aaa_login with a directory. */
static int ldap_login(struct aaa *a, enum aaa_for who, const struct user *u, const char *name, const char *pw,
		      const char *from, aaa_login_fn done, void *arg, const char **how, struct aaa_run **run)
{
	struct ldapd_verdict v = {.kind = LDAPD_BUSY, .text = "the setting in force could not be taken yet"};
	struct ldapd_login l;
	struct buf q = {0};
	struct ldap_who w = {0};
	if (!room(a, who) || !aaa_may(a, who, from))
		return -1;
	if (u != NULL)
		aaa_ldap_who(&w, u);
	if (a->ldap == NULL || a->ldap_behind || !ldapd_login_begin(a->ldap, &l, name, u != NULL ? &w : NULL, pw, &q, &v)) {
		buf_free(&q);
		return at_once(ldap_says(a, &v, u != NULL ? name : NULL, how));
	}
	struct aaa_run *r = run_start(a, who, K_LDAP, "con-aaa-tls", "ldap-login", (uint8_t *)q.p, q.len, LDAP_OUT_MAX,
				      AAA_LOGIN_MS + AAA_SLACK_MS + AAA_GRACE_MS);
	if (r == NULL) {
		/* never as when no server answers */
		if (errno == ENOMEM || errno == EAGAIN || errno == EMFILE || errno == ENFILE)
			return -1;
		char why[128];
		snprintf(why, sizeof why, "the check cannot be started: %s", safefile_errstr(errno));
		ldapd_login_end(a->ldap, &l, NULL, 0, why, &v);
		return at_once(ldap_says(a, &v, u != NULL ? name : NULL, how));
	}
	r->login = l;
	r->from = source_of(from);
	r->done.login = done;
	r->arg = arg;
	if (run != NULL)
		*run = r;
	return 1;
}

int aaa_ldap_test(struct aaa *a, struct buf *q, aaa_raw_fn done, void *arg)
{
	for (const struct aaa_run *r = a->runs; r != NULL; r = r->next)
		if (r->kind == K_LDAP_TEST)
			return -2;
	if (q->oom || !room(a, AAA_SET))
		return -1;
	struct aaa_run *r = run_start(a, AAA_SET, K_LDAP_TEST, "con-aaa-tls", "ldap-login", (uint8_t *)q->p, q->len, LDAP_OUT_MAX,
				      AAA_LOGIN_MS + AAA_SLACK_MS + AAA_GRACE_MS);
	*q = (struct buf){0}; /* wiped and freed by the run */
	if (r == NULL)
		return -1;
	r->done.raw = done;
	r->arg = arg;
	return 0;
}
#endif

int aaa_login(struct aaa *a, enum aaa_for who, const struct user *u, const char *name, const char *pw,
	      const char *from, aaa_login_fn done, void *arg, const char **how,
	      struct aaa_run **run)
{
	*how = AAA_HOW_OWN;
	if (run != NULL)
		*run = NULL;
	if (a == NULL)
		return 0;
	if (a->closing)
		return -1;
	struct aaacfg c;
	const bool known = current(a, &c);
	int rc = 0;
#ifndef CON_NG_NO_LDAP
	/* (The factory password is never taken: the choice does not hold with it.) */
	if (u != NULL && (!known || c.mode != AAA_OFF) && strcmp(c.own, name) == 0 && aaa_own_void(c.own, c.own_uid, u)[0] == '\0' &&
	    !users_factory_password(pw)) {
		*how = AAA_HOW_ALWAYS;
		goto out;
	}
#endif
	if (!known) {
		*how = AAA_HOW_UNREAD;
		return 2;
	}
	if (c.mode == AAA_OFF || (u == NULL && strcmp(name, "recovery") == 0))
		goto out;
#ifndef CON_NG_NO_LDAP
	if (c.mode == AAA_LDAP) {
		rc = ldap_login(a, who, u, name, pw, from, done, arg, how, run);
		goto out;
	}
#endif
	if (aaacfg_lost(&c)) { /* as when no server answers */
		char why[256];
		if (c.lost == SEALING_NO_KEY && sealing_unsure()) { /* nobody knows that it is lost */
			snprintf(why, sizeof why, "the saved shared secret cannot be read (%s)", sealing_text(c.lost));
			unusable(a, why, HOLDS_NONE);
			*how = AAA_HOW_UNREAD;
			rc = 2;
			goto out;
		}
		snprintf(why, sizeof why, "the saved shared secret cannot be read (%s): enter it again", sealing_text(c.lost));
		no_server(a, c.mode, why);
		*how = own_how(c.mode);
		goto out;
	}
	rc = -1;
	if (!room(a, who) || !aaa_may(a, who, from))
		goto out;
	struct aaa_run *r = ask(a, who, K_LOGIN, &c, name, pw, from, AAA_LOGIN_MS);
	if (r == NULL && (errno == ENOMEM || errno == EAGAIN || errno == EMFILE || errno == ENFILE))
		goto out; /* no room for a process: that passes */
	if (r == NULL) {
		/* nothing to ask with: as Go when it cannot connect at all */
		char why[128];
		snprintf(why, sizeof why, "the check cannot be started: %s", safefile_errstr(errno));
		no_server(a, c.mode, why);
		*how = own_how(c.mode);
		rc = 0;
		goto out;
	}
	r->done.login = done;
	r->arg = arg;
	if (run != NULL)
		*run = r;
	rc = 1;
out:
	aaacfg_wipe(&c);
	return rc;
}

int aaa_test(struct aaa *a, const struct aaacfg *c, const char *name, const char *pw,
	     aaa_test_fn done, void *arg)
{
	if (!room(a, AAA_SET))
		return -1;
	struct aaa_run *r = ask(a, AAA_SET, K_TEST, c, name, pw, "",
				(c->nservers + 1) * aaacfg_timeout(c) * 1000L);
	if (r == NULL)
		return -1;
	r->done.test = done;
	r->arg = arg;
	return 0;
}

int aaa_job(struct aaa *a, const char *what, const struct aaa_field *f, int n, aaa_job_fn done,
	    void *arg)
{
	if (!room(a, AAA_SET))
		return -1;
	size_t len = 0, at = 0;
	for (int i = 0; i < n; i++)
		len += 4 + f[i].n;
	uint8_t *in = malloc(len + 1);
	if (in == NULL)
		return -1;
	for (int i = 0; i < n; i++) {
		uint32_t k = (uint32_t)f[i].n;
		const uint8_t h[4] = {(uint8_t)(k >> 24), (uint8_t)(k >> 16), (uint8_t)(k >> 8), (uint8_t)k};
		memcpy(in + at, h, 4);
		if (k > 0)
			memcpy(in + at + 4, f[i].p, k);
		at += 4 + k;
	}
	struct aaa_run *r = run_start(a, AAA_SET, K_JOB, "con-aaa-tls", what, in, len,
				      AAA_JOB_OUT_MAX, AAA_JOB_MS);
	if (r == NULL)
		return -1;
	r->done.job = done;
	r->arg = arg;
	return 0;
}

void aaa_free(struct aaa *a)
{
	if (a == NULL)
		return;
	a->closing = true;
	while (a->runs != NULL)
		run_over(a->runs, E_STOPPED);
	if (a->stray_timer > 0)
		loop_timer_cancel(a->l, a->stray_timer); /* theirs is the init process's, later */
	free(a->dir);
	free(a->helpers);
	free(a->path);
	aaacfg_wipe(&a->last);
	aaafiles_free(&a->good);
	free(a);
}
