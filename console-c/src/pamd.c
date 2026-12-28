/* SPDX-License-Identifier: GPL-2.0-only */
/* pamd: see pamd.h. The model is console/internal/aaa/pam.go (PAMServer.answer, ListenPAM)
 * and checker.go (Checker.Login; the outside check itself is aaa.h's): answer's goroutine
 * becomes one connection's state on the loop, and the password check the worker thread's one
 * job at a time. */
#include "pamd.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "aaa.h"
#include "accounts.h"
#include "crypt6.h"
#ifndef CON_NG_NO_LDAP
#include "ldapside.h"
#endif
#include "recoverycfg.h"
#include "safefile.h"
#include "unixsock.h"

#define ROOM_LOOK_MS 200    /* whether there is room now for those waiting for it */
#define ACCEPT_REST_MS 1000 /* out of descriptors: the listener rests this long */
#define HASH_MAX 160

enum state {
	S_READ,  /* reading the three fields */
	S_ROOM,  /* in the queue for the outside check */
	S_ASK,   /* an outside server is being asked */
	S_WAIT,  /* in the queue for the worker */
	S_CHECK, /* the worker has its password */
	S_REPLY, /* writing the answer, then closing */
};

struct conn {
	struct pamd *srv;
	struct conn *prev, *next; /* every connection */
	struct conn *qnext;       /* S_ROOM, S_WAIT: the next in the queue */
	struct aaa_run *ask;      /* S_ASK */
	const char *how;          /* S_WAIT, S_CHECK: how it is decided, if by the hash */
	int fd;
	enum state st;
	int64_t timer; /* S_READ: the fields'; S_REPLY: the answer's */
	/* The three fields with their NULs: each at most PAM_FIELD_MAX bytes, so before the
	 * third NUL at most 2 * 401 + 400 bytes are in, and the 401st byte of any field has
	 * room. */
	char buf[3 * (PAM_FIELD_MAX + 1) + 1];
	size_t len;
	int nuls;
	size_t field; /* bytes of the field being read */
	const char *user, *pw, *rhost; /* into buf, once the three are in */
	const char *reply;
	char *text; /* a reply made for this one; NULL: none */
	size_t off;
};

struct pamd {
	/* the serial console's notes (console_note) */
	int64_t console_timer; /* > 0 from the first refused login for CONSOLE_HOUR_MS */
	unsigned console_refused, console_more;
	char turned_away[PAM_FIELD_MAX + 1]; /* the user the shell turns away: no logout for it */
	struct loop *l;
	struct pam_ctx *ctx;
	char *path;
	int fd;
	int64_t rest_timer;
	struct conn *conns;
	int nconns;
	struct conn *qhead, *qtail; /* waiting for the worker, in order */
	int nwait;
	struct conn *rhead, *rtail; /* waiting for room to ask outside, in order */
	int nroom;
	int64_t room_timer; /* on_room's, while some wait */
	/* The job with the worker (the loop's side): its connection, and what the lookup
	 * found. */
	struct conn *running;
	bool exists, recovery, no_hash;
	/* The worker. job_pw and job_hash are the loop's while no job is out, the worker's
	 * from have until done; the flags are under mu. */
	pthread_t th;
	pthread_mutex_t mu;
	pthread_cond_t cv;
	bool have, done, quit;
	int result;
	char job_pw[PAM_FIELD_MAX + 1];
	char job_hash[HASH_MAX];
};

static void on_conn(struct loop *l, int fd, short revents, void *arg);
static void on_timer(struct loop *l, void *arg);
static void dispatch(struct pamd *srv);

/* The device account's password hash into out: false when it takes no password now. A user of
 * the unit's with the name (made before it was reserved) is what the system accounts then
 * hold instead of the device account, so nothing is accepted. */
static bool recovery_hash(struct pam_ctx *ctx, char out[HASH_MAX])
{
	struct recoverycfg r;
	char err[600];
	if (ctx->recovery == NULL || store_lookup(ctx->store, ACCOUNTS_RECOVERY) != NULL)
		return false;
	if (recoverycfg_load(ctx->recovery, &r, err, sizeof err) != 0) {
		char line[700];
		snprintf(line, sizeof line, "the recovery setting: %s; its account takes no password", err);
		if (ctx->say != NULL)
			ctx->say(NULL, line);
		return false;
	}
	bool ok = r.sftp && r.hash[0] != '\0' && strlen(r.hash) < HASH_MAX;
	if (ok)
		strcpy(out, r.hash);
	recoverycfg_free(&r);
	return ok;
}

/* ---- the worker ---- */

static int real_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	return crypt6_check(pw, hash);
}

/* One password check at a time: crypt6_check, nothing else (never the store, which is the
 * loop's). The result goes back through loop_wake. */
static void *worker(void *arg)
{
	struct pamd *srv = arg;
	pam_check_fn check = srv->ctx->check != NULL ? srv->ctx->check : real_check;
	void *check_arg = srv->ctx->check_arg;
	pthread_mutex_lock(&srv->mu);
	for (;;) {
		while (!srv->have && !srv->quit)
			pthread_cond_wait(&srv->cv, &srv->mu);
		if (srv->quit)
			break;
		srv->have = false;
		pthread_mutex_unlock(&srv->mu);
		int ok = check(check_arg, srv->job_pw, srv->job_hash) == 1;
		pthread_mutex_lock(&srv->mu);
		srv->result = ok;
		srv->done = true;
		pthread_mutex_unlock(&srv->mu);
		loop_wake(srv->l); /* a full pipe is a wake-up on its way */
		pthread_mutex_lock(&srv->mu);
	}
	pthread_mutex_unlock(&srv->mu);
	return NULL;
}

/* ---- a connection ---- */

static void conn_free(struct conn *c)
{
	struct pamd *srv = c->srv;
	if (c->prev != NULL)
		c->prev->next = c->next;
	else
		srv->conns = c->next;
	if (c->next != NULL)
		c->next->prev = c->prev;
	srv->nconns--;
	if (c->ask != NULL)
		aaa_drop(srv->ctx->aaa, c->ask);
	loop_timer_cancel(srv->l, c->timer);
	loop_del_fd(srv->l, c->fd);
	close(c->fd);
	explicit_bzero(c->buf, sizeof c->buf); /* the password */
	free(c->text);
	free(c);
}

static void set_timer(struct conn *c, long ms)
{
	loop_timer_cancel(c->srv->l, c->timer);
	c->timer = loop_timer(c->srv->l, ms, false, on_timer, c);
	if (c->timer < 0)
		c->timer = 0; /* no memory for it: the connection has no deadline */
}

/* Send what is left of the answer; closed once it is all out, or the peer is gone. */
static void flush(struct conn *c)
{
	while (c->reply[c->off] != '\0') {
		ssize_t w = send(c->fd, c->reply + c->off, strlen(c->reply + c->off),
				 MSG_NOSIGNAL | MSG_DONTWAIT);
		if (w > 0) {
			c->off += (size_t)w;
			continue;
		}
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			loop_mod_fd(c->srv->l, c->fd, POLLOUT);
			return;
		}
		break;
	}
	conn_free(c);
}

static void reply_text(struct conn *c, const char *text);

/* Answer "OK\n" or "NO\n", with PAM_WRITE_MS for it to go out. The password is cleared. */
static void reply(struct conn *c, bool ok)
{
	reply_text(c, ok ? "OK\n" : "NO\n");
}

static void reply_text(struct conn *c, const char *text)
{
	explicit_bzero(c->buf, sizeof c->buf);
	c->user = c->pw = c->rhost = NULL;
	c->st = S_REPLY;
	c->reply = text;
	c->off = 0;
	loop_mod_fd(c->srv->l, c->fd, 0);
	set_timer(c, PAM_WRITE_MS);
	flush(c);
}

/* Record the answer (Go's Record: the name if the store has such a user, else "?"), then
 * give it. */
static void answer(struct conn *c, bool ok, const char *how)
{
	struct pam_ctx *ctx = c->srv->ctx;
	if (ctx->audit != NULL) {
		const struct user *u = store_lookup(ctx->store, c->user);
		const char *who = u != NULL || strcmp(c->user, ACCOUNTS_RECOVERY) == 0 ? c->user : "?";
		char said[1024];
		users_how(u, how, said, sizeof said);
		how = said;
		if (ok)
			audit_login(ctx->audit, u != NULL && u->role == ROLE_ADMIN, who, "", c->rhost, "SSH password from %s accepted (%s)", c->rhost, how);
		else
			audit_refused(ctx->audit, who, "", c->rhost, "SSH password from %s refused (%s)", c->rhost, how);
	}
	reply(c, ok);
}

/* ---- the serial console's login (console.go) ---- */

/* How many refused console logins got no line of their own, and the count anew: when the hour
 * is over, and at the service's stop. */
static void console_flush(struct pamd *srv)
{
	if (srv->console_more > 0 && srv->ctx->audit != NULL)
		audit_event(srv->ctx->audit, "-", "", "%u more refused logins at the serial console in the last hour, not listed",
			    srv->console_more);
	if (srv->console_timer > 0)
		loop_timer_cancel(srv->l, srv->console_timer);
	srv->console_timer = 0;
	srv->console_refused = srv->console_more = 0;
}

static void on_console_hour(struct loop *l, void *arg)
{
	(void)l;
	struct pamd *srv = arg;
	srv->console_timer = 0;
	console_flush(srv);
}

/* A refused login: recorded, or counted. */
static void console_no(struct pamd *srv, const char *who, const char *how)
{
	if (srv->console_timer <= 0)
		srv->console_timer = loop_timer(srv->l, CONSOLE_HOUR_MS, false, on_console_hour, srv);
	if (srv->console_refused >= CONSOLE_REFUSED_MAX) {
		srv->console_more++;
		return;
	}
	srv->console_refused++;
	if (srv->ctx->audit != NULL)
		audit_refused(srv->ctx->audit, who, "", CONSOLE_FROM, "password at the serial console refused (%s)", how);
}

/* One note of pam_con_console.so's: the serial console's login asks nobody here. */
static void console_note(struct pamd *srv, const char *event, const char *name)
{
	const struct user *u = store_lookup(srv->ctx->store, name);
	const char *who = u != NULL ? name : "?"; /* never what was typed */
	struct audit *a = srv->ctx->audit;
	char how[64];
	users_how(u, PAM_HOW_OWN, how, sizeof how);
	if (strcmp(event, "console-accepted") == 0) {
		/* The login takes an ordinary user's password; the shell it starts does not. */
		if (u != NULL && u->role != ROLE_ADMIN) {
			snprintf(srv->turned_away, sizeof srv->turned_away, "%s", name);
			console_no(srv, who, "the account is for the device ports only");
			return;
		}
		srv->turned_away[0] = '\0';
		if (a != NULL)
			audit_login(a, u != NULL, who, "", CONSOLE_FROM,
				    "password at the serial console accepted (%s)", how);
	} else if (strcmp(event, "console-refused") == 0) {
		console_no(srv, who, u != NULL ? how : PAM_HOW_NO_USER);
	} else if (strcmp(event, "console-logout") == 0) {
		if (name[0] != '\0' && strcmp(name, srv->turned_away) == 0) {
			srv->turned_away[0] = '\0';
			return;
		}
		if (a != NULL)
			audit_event(a, who, "", "logout at the serial console");
	}
}

/* The limiter's clock: the loop's monotonic seconds. */
static time_t mono_s(struct pamd *srv)
{
	return (time_t)(loop_now_ms(srv->l) / 1000);
}

/* To the worker's queue: the unit's own password decides (how: Go's words for that). */
static void own(struct conn *c, const char *how)
{
	struct pamd *srv = c->srv;
	c->how = how;
	c->st = S_WAIT;
	c->qnext = NULL;
	if (srv->qtail != NULL)
		srv->qtail->qnext = c;
	else
		srv->qhead = c;
	srv->qtail = c;
	srv->nwait++;
	dispatch(srv);
}

/* The verdict on c is in (Go's answer after Checker.Login): the user as it is now, and one
 * whose password is still the one set for it is refused even with the right one, and so is one
 * whose password has expired, unless an outside server decided. */
static void decided(struct conn *c, bool ok, bool outside, const char *how)
{
	const struct user *u = store_lookup(c->srv->ctx->store, c->user);
	if (u == NULL) {
		ok = false;
		how = PAM_HOW_NO_USER;
	}
	/* right, whatever comes of it below: not a guess */
	if (ok && c->srv->ctx->limiter != NULL)
		limiter_success(c->srv->ctx->limiter, c->user, c->rhost);
	if (ok && store_left_out(c->srv->ctx->store, u)) { /* the account is a service's */
		ok = false;
		how = PAM_HOW_LEFT_OUT;
	} else if (ok && u->must_change) {
		ok = false;
		how = PAM_HOW_MUST_CHANGE;
	} else if (ok && !outside && store_expired(c->srv->ctx->store, u)) {
		ok = false;
		how = PAM_HOW_EXPIRED;
	}
	if (ok)
		aaa_known(c->srv->ctx->aaa, c->rhost);
	answer(c, ok, how);
}

static void next_ask(struct pamd *srv);

/* The outside check's verdict (aaa.h). */
static void asked(void *arg, enum aaa_verdict v, const char *how)
{
	struct conn *c = arg;
	struct pamd *srv = c->srv;
	c->ask = NULL;
	if (v == AAA_OWN)
		own(c, how);
	else
		decided(c, v == AAA_YES, true, how);
	next_ask(srv);
}

/* Ask outside, or find that the unit's own password decides; false when there is no room to
 * ask now. */
static bool ask(struct conn *c)
{
	struct pam_ctx *ctx = c->srv->ctx;
	const char *how;
	const struct user *u = store_lookup(ctx->store, c->user);
	c->st = S_ASK;
	int rc = aaa_login(ctx->aaa, AAA_SSH, u, c->user, c->pw, c->rhost, asked, c, &how, &c->ask);
	if (rc == 0)
		own(c, how);
	else if (rc >= 2)
		decided(c, false, true, how);
	return rc >= 0;
}

/* c has waited long enough for room. */
static void no_room(struct conn *c)
{
	struct pamd *srv = c->srv;
	struct conn *before = NULL;
	for (struct conn *q = srv->rhead; q != c; q = q->qnext)
		before = q;
	if (before != NULL)
		before->qnext = c->qnext;
	else
		srv->rhead = c->qnext;
	if (srv->rtail == c)
		srv->rtail = before;
	srv->nroom--;
	c->qnext = NULL;
	answer(c, false, PAM_HOW_BUSY);
}

/* Those waiting for room, in order, as far as there is some now (or none is needed any more:
 * the check is off). One whose source has its place already lets the next go first (aaa.h).
 * One whose peer has gone (the SSH server gives a login 45 s) is not asked about. */
static void next_ask(struct pamd *srv)
{
	struct conn *c, *next, *before = NULL;
	for (c = srv->rhead; c != NULL; c = next) {
		next = c->qnext;
		if (before != NULL && !aaa_may(srv->ctx->aaa, AAA_SSH, c->rhost)) {
			before = c;
			continue;
		}
		/* out of the queue: asking may answer and free it */
		if (before != NULL)
			before->qnext = next;
		else
			srv->rhead = next;
		if (srv->rtail == c)
			srv->rtail = before;
		srv->nroom--;
		c->qnext = NULL;
		char b;
		if (recv(c->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) == 0) {
			conn_free(c);
			continue;
		}
		int64_t timer = c->timer;
		c->timer = 0;
		if (ask(c)) {
			loop_timer_cancel(srv->l, timer);
			continue;
		}
		/* still none: where it was, its time going on */
		c->timer = timer;
		c->st = S_ROOM;
		c->qnext = next;
		if (before != NULL)
			before->qnext = c;
		else
			srv->rhead = c;
		if (next == NULL)
			srv->rtail = c;
		srv->nroom++;
		before = c;
		if (aaa_may(srv->ctx->aaa, AAA_SSH, c->rhost))
			return; /* there is none for anybody */
	}
}

/* While some wait: the end of a question asked for SSH calls the next, but room comes back in
 * other ways too, which nobody tells (memory, a stuck helper that ends, the check switched
 * off). */
static void on_room(struct loop *l, void *arg)
{
	struct pamd *srv = arg;
	next_ask(srv);
	if (srv->nroom == 0) {
		loop_timer_cancel(l, srv->room_timer);
		srv->room_timer = 0;
	}
}

static void ldap_gone(struct conn *c)
{
#ifndef CON_NG_NO_LDAP
	struct pam_ctx *ctx = c->srv->ctx;
	struct buf names = {0}, b = {0};
	if (ctx->ldap == NULL) {
		reply(c, false);
		return;
	}
	const int n = ldapd_gone(ldapside_d(ctx->ldap), NULL, -1, &names);
	if (n > 0 && ctx->audit != NULL)
		audit_event(ctx->audit, "root", "", "LDAP: they are really gone: %s", buf_str(&names));
	buf_adds(&b, "OK ");
	for (const char *s = buf_str(&names); *s != '\0'; s++)
		if (*s != ',') /* (no user's name has one) */
			buf_add(&b, s, 1);
	buf_adds(&b, "\n");
	buf_free(&names);
	c->text = strdup(buf_str(&b));
	buf_free(&b);
	if (c->text != NULL) {
		reply_text(c, c->text);
		return;
	}
#endif
	reply(c, false);
}

/* The three fields are in: held off, refused for a full queue, or to be decided. */
static void request(struct conn *c)
{
	struct pamd *srv = c->srv;
	struct pam_ctx *ctx = srv->ctx;
	loop_timer_cancel(srv->l, c->timer);
	c->timer = 0;
	loop_mod_fd(srv->l, c->fd, 0);
	c->user = c->buf;
	c->pw = c->user + strlen(c->user) + 1;
	c->rhost = c->pw + strlen(c->pw) + 1;
	if (c->user[0] == '\0' && strncmp(c->pw, "console-", 8) == 0) {
		console_note(srv, c->pw, c->rhost);
		reply(c, true); /* once recorded: the console's login waits, to keep the order */
		return;
	}
	if (c->user[0] == '\0' && strcmp(c->pw, "ldap-gone") == 0) {
		ldap_gone(c);
		return;
	}
	if (ctx->limiter != NULL && !limiter_allow(ctx->limiter, c->user, c->rhost, mono_s(srv))) {
		answer(c, false, PAM_HOW_HELD);
		return;
	}
	if ((srv->running != NULL || srv->nroom > 0) && srv->nwait + srv->nroom >= PAM_QUEUE_MAX) {
		answer(c, false, PAM_HOW_BUSY);
		return;
	}
	/* Go's Try: counted as failed until the check says otherwise */
	if (ctx->limiter != NULL)
		limiter_fail(ctx->limiter, c->user, c->rhost, mono_s(srv));
	/* the device account is the unit's own alone: no server is asked about it, and it does not
	 * wait for the room of those who are */
	if (strcmp(c->user, ACCOUNTS_RECOVERY) == 0) {
		char h[HASH_MAX];
		if (!recovery_hash(ctx, h)) {
			answer(c, false, PAM_HOW_NO_RECOVERY);
			return;
		}
		explicit_bzero(h, sizeof h);
		own(c, PAM_HOW_RECOVERY);
		return;
	}
	/* past those who wait, unless they wait for the same: a place for anybody */
	bool first = true;
	for (const struct conn *q = srv->rhead; q != NULL && first; q = q->qnext)
		first = !aaa_may(ctx->aaa, AAA_SSH, q->rhost);
	if (first && ask(c))
		return;
	c->st = S_ROOM;
	c->qnext = NULL;
	if (srv->rtail != NULL)
		srv->rtail->qnext = c;
	else
		srv->rhead = c;
	srv->rtail = c;
	srv->nroom++;
	if (srv->room_timer <= 0)
		srv->room_timer = loop_timer(srv->l, ROOM_LOOK_MS, true, on_room, srv);
	set_timer(c, PAM_ROOM_MS);
	if (c->timer == 0)
		no_room(c); /* never one that waits without an end */
}

/* If the worker is free, give it the first waiting request: the user is looked up now (the
 * store reads users.json again if it changed), the hash or the decoy and the password
 * copied into its slot. */
static void dispatch(struct pamd *srv)
{
	if (srv->running != NULL || srv->qhead == NULL)
		return;
	struct conn *c = srv->qhead;
	srv->qhead = c->qnext;
	if (srv->qhead == NULL)
		srv->qtail = NULL;
	srv->nwait--;
	c->qnext = NULL;
	c->st = S_CHECK;
	const struct user *u = store_lookup(srv->ctx->store, c->user);
	srv->exists = u != NULL;
	srv->no_hash = u != NULL && u->hash[0] == '\0'; /* one that mothership gave may have none */
	const char *hash = u != NULL && !srv->no_hash ? u->hash : store_decoy_hash();
	char rh[HASH_MAX];
	srv->recovery = strcmp(c->user, ACCOUNTS_RECOVERY) == 0;
	if (srv->recovery) { /* as the setting is now */
		srv->exists = recovery_hash(srv->ctx, rh);
		hash = srv->exists ? rh : store_decoy_hash();
	}
	pthread_mutex_lock(&srv->mu);
	snprintf(srv->job_hash, sizeof srv->job_hash, "%s", hash);
	snprintf(srv->job_pw, sizeof srv->job_pw, "%s", c->pw);
	srv->running = c;
	srv->have = true;
	pthread_cond_signal(&srv->cv);
	pthread_mutex_unlock(&srv->mu);
	explicit_bzero(rh, sizeof rh);
}

/* A wake-up: if the worker's result is in, answer its connection (Go's answer after
 * Checker.Login) and give the worker the next request. */
static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	struct pamd *srv = arg;
	if (srv->running == NULL)
		return;
	pthread_mutex_lock(&srv->mu);
	bool done = srv->done;
	bool ok = srv->result;
	srv->done = false;
	if (done) {
		explicit_bzero(srv->job_pw, sizeof srv->job_pw);
		explicit_bzero(srv->job_hash, sizeof srv->job_hash);
	}
	pthread_mutex_unlock(&srv->mu);
	if (!done)
		return;
	struct conn *c = srv->running;
	srv->running = NULL;
	if (srv->recovery) { /* no user of the store: decided() is not for it */
		ok = ok && srv->exists;
		if (ok && srv->ctx->limiter != NULL)
			limiter_success(srv->ctx->limiter, c->user, c->rhost);
		answer(c, ok, srv->exists ? PAM_HOW_RECOVERY : PAM_HOW_NO_RECOVERY);
	} else if (srv->exists) {
		decided(c, ok && !srv->no_hash, false, c->how);
	} else { /* a name made a user's while its decoy was checked is still none here */
		answer(c, false, PAM_HOW_NO_USER);
	}
	dispatch(srv);
}

/* The fields, as they come. */
static void conn_read(struct conn *c)
{
	for (;;) {
		ssize_t k = recv(c->fd, c->buf + c->len, sizeof c->buf - c->len, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return;
		if (k <= 0) {
			conn_free(c); /* ended before the three fields: no answer (Go's) */
			return;
		}
		for (size_t i = c->len; i < c->len + (size_t)k; i++) {
			if (c->buf[i] != '\0') {
				if (++c->field > PAM_FIELD_MAX) {
					reply(c, false); /* the module never sends one */
					return;
				}
				continue;
			}
			c->field = 0;
			if (++c->nuls == 3) {
				c->len = i + 1; /* what follows is not looked at */
				request(c);
				return;
			}
		}
		c->len += (size_t)k;
	}
}

static void on_conn(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)fd;
	(void)revents;
	struct conn *c = arg;
	switch (c->st) {
	case S_READ:
		conn_read(c);
		return;
	case S_REPLY:
		flush(c); /* a socket in error fails the send, and the connection ends */
		return;
	case S_ROOM:
	case S_ASK:
	case S_WAIT:
	case S_CHECK:
		return; /* not watched */
	}
}

static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	struct conn *c = arg;
	c->timer = 0;
	if (c->st == S_ROOM) {
		no_room(c);
		return;
	}
	conn_free(c); /* the fields did not come in time (no answer), or the answer did not go */
}

static int peer_uid(struct pamd *srv, int fd, uid_t *uid)
{
	struct pam_ctx *ctx = srv->ctx;
	if (ctx->peer_uid != NULL)
		return ctx->peer_uid(ctx->peer_arg, fd, uid);
	return unixsock_peer_uid(fd, uid);
}

static void conn_new(struct pamd *srv, int fd)
{
	uid_t uid;
	if (peer_uid(srv, fd, &uid) != 0 || uid != 0) {
		close(fd); /* only root is answered */
		return;
	}
	struct conn *c = calloc(1, sizeof *c);
	if (c == NULL) {
		close(fd);
		return;
	}
	c->srv = srv;
	c->fd = fd;
	c->st = S_READ;
	if (loop_add_fd(srv->l, fd, POLLIN, on_conn, c) != 0) {
		close(fd);
		free(c);
		return;
	}
	long ms = srv->ctx->read_ms > 0 ? srv->ctx->read_ms : PAM_READ_MS;
	c->timer = loop_timer(srv->l, ms, false, on_timer, c);
	if (c->timer < 0) {
		loop_del_fd(srv->l, fd);
		close(fd);
		free(c);
		return;
	}
	c->next = srv->conns;
	if (c->next != NULL)
		c->next->prev = c;
	srv->conns = c;
	srv->nconns++;
}

/* ---- the server ---- */

static void rest_over(struct loop *l, void *arg)
{
	struct pamd *srv = arg;
	srv->rest_timer = 0;
	loop_mod_fd(l, srv->fd, POLLIN);
}

static void on_listen(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	struct pamd *srv = arg;
	for (int i = 0; i < 16; i++) {
		int c = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (c >= 0) {
			conn_new(srv, c);
			continue;
		}
		if (errno == EINTR || errno == ECONNABORTED)
			continue;
		if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
			/* not to be told again at once, for ever: rest a while */
			loop_mod_fd(l, fd, 0);
			srv->rest_timer = loop_timer(l, ACCEPT_REST_MS, false, rest_over, srv);
			if (srv->rest_timer < 0) {
				srv->rest_timer = 0;
				loop_mod_fd(l, fd, POLLIN);
			}
		}
		return;
	}
}

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* Go's ListenPAM: a socket at the path is removed (one left by a service that died), never
 * anything else; then the socket, root's alone. */
static int listen_pam(const char *path, char *err, size_t errlen)
{
	struct stat st;
	if (lstat(path, &st) == 0) {
		if (!S_ISSOCK(st.st_mode))
			return fail(err, errlen, "%s exists and is not a socket", path);
		if (unlink(path) != 0)
			return fail(err, errlen, "remove %s: %s", path, safefile_errstr(errno));
	}
	return unixsock_listen(path, PAM_MODE, err, errlen);
}

/* Stop the worker: it finishes the check it is doing, if any. */
static void stop_worker(struct pamd *srv)
{
	pthread_mutex_lock(&srv->mu);
	srv->quit = true;
	pthread_cond_signal(&srv->cv);
	pthread_mutex_unlock(&srv->mu);
	pthread_join(srv->th, NULL);
	explicit_bzero(srv->job_pw, sizeof srv->job_pw);
	explicit_bzero(srv->job_hash, sizeof srv->job_hash);
}

int pamd_listen(struct loop *l, const char *path, struct pam_ctx *ctx, char *err,
		size_t errlen)
{
	int fd = listen_pam(path, err, errlen);
	if (fd < 0)
		return -1;
	struct pamd *srv = calloc(1, sizeof *srv);
	if (srv == NULL || (srv->path = strdup(path)) == NULL) {
		free(srv);
		unixsock_close(fd, path);
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	}
	srv->l = l;
	srv->ctx = ctx;
	srv->fd = fd;
	int rc = pthread_mutex_init(&srv->mu, NULL);
	if (rc == 0 && (rc = pthread_cond_init(&srv->cv, NULL)) != 0)
		pthread_mutex_destroy(&srv->mu);
	if (rc != 0)
		goto undo;
	/* The worker takes no signal: the loop's thread has them all. */
	sigset_t all, old;
	sigfillset(&all);
	pthread_sigmask(SIG_SETMASK, &all, &old);
	rc = pthread_create(&srv->th, NULL, worker, srv);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (rc != 0)
		goto undo_sync;
	if (loop_on_wake(l, on_wake, srv) != 0) {
		rc = errno;
		goto undo_thread;
	}
	if (loop_add_fd(l, fd, POLLIN, on_listen, srv) != 0) {
		rc = errno;
		loop_off_wake(l, on_wake, srv);
		goto undo_thread;
	}
	ctx->srv = srv;
	return 0;
undo_thread:
	stop_worker(srv);
undo_sync:
	pthread_cond_destroy(&srv->cv);
	pthread_mutex_destroy(&srv->mu);
undo:
	free(srv->path);
	free(srv);
	unixsock_close(fd, path);
	return fail(err, errlen, "the password checks: %s", safefile_errstr(rc));
}

void pamd_close(struct pam_ctx *ctx)
{
	struct pamd *srv = ctx->srv;
	if (srv == NULL)
		return;
	console_flush(srv);
	stop_worker(srv); /* after the check it is doing, if any */
	loop_off_wake(srv->l, on_wake, srv);
	while (srv->conns != NULL)
		conn_free(srv->conns);
	loop_timer_cancel(srv->l, srv->rest_timer);
	loop_timer_cancel(srv->l, srv->room_timer);
	loop_del_fd(srv->l, srv->fd);
	unixsock_close(srv->fd, srv->path);
	pthread_cond_destroy(&srv->cv);
	pthread_mutex_destroy(&srv->mu);
	free(srv->path);
	free(srv);
	ctx->srv = NULL;
}

int pamd_connections(const struct pam_ctx *ctx)
{
	return ctx->srv != NULL ? ctx->srv->nconns : 0;
}

bool pamd_checking(const struct pam_ctx *ctx)
{
	return ctx->srv != NULL && ctx->srv->running != NULL;
}

int pamd_waiting(const struct pam_ctx *ctx)
{
	return ctx->srv != NULL ? ctx->srv->nwait : 0;
}
