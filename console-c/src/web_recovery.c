/* SPDX-License-Identifier: GPL-2.0-only */
/* web_recovery: see web_recovery.h. The model is W/recovery.go. */
#include "web_recovery.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gjdecode.h"
#include "recoverycfg.h"
#include "safefile.h"
#include "session.h"
#include "sysproc.h"
#include "web_save.h"
#include "webauth.h"

extern char **environ;

/* ---- the setting ---- */

static void cfg_path(const struct webd_ctx *ctx, char out[4096])
{
	safefile_join(out, 4096, ctx->state_dir, RECOVERY_FILE);
}

/* What console-sync tells of the store: false when it is not mounted. */
static bool usage(const struct webd_ctx *ctx, long long v[3])
{
	const char *p = ctx->recovery_usage != NULL ? ctx->recovery_usage : WEB_RECOVERY_USAGE;
	char b[100];
	int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return false;
	ssize_t n = read(fd, b, sizeof b - 1);
	close(fd);
	b[n > 0 ? n : 0] = '\0';
	return sscanf(b, "%lld %lld %lld", &v[0], &v[1], &v[2]) == 3;
}

static const char *tf(bool b)
{
	return b ? "true" : "false";
}

static void put_cfg(struct buf *b, const struct webd_ctx *ctx, const struct recoverycfg *r)
{
	long long v[3] = {0, 0, 0};
	bool there = usage(ctx, v);
	if (!there)
		v[0] = v[1] = v[2] = 0;
	buf_addf(b, "{\"enabled\":%s,\"listen\":[", tf(r->enabled));
	for (int i = 0; i < r->nlisten; i++)
		buf_addf(b, "%s\"eth%d\"", i > 0 ? "," : "", r->listen[i]);
	buf_addf(b, "],\"sftp_enabled\":%s,\"sftp_keys\":[", tf(r->sftp));
	for (int i = 0; i < r->nkeys; i++) {
		if (i > 0)
			buf_adds(b, ",");
		gj_quote(b, r->keys[i], strlen(r->keys[i]));
	}
	buf_addf(b, "],\"sftp_password_set\":%s,\"size_cap_mib\":%d,\"slow_clients\":%s,"
		     "\"store\":{\"free\":%lld,\"mounted\":%s,\"total\":%lld,\"used\":%lld},"
		     "\"tftp_upload\":%s}",
		 tf(r->hash[0] != '\0'), r->cap_mib, tf(r->slow), v[1], tf(there), v[2], v[0],
		 tf(r->upload));
}

static void get_recovery(struct web_call *c)
{
	struct recoverycfg r;
	struct buf b = {0};
	char path[4096], err[4400] = "";
	cfg_path(c->ctx, path);
	if (recoverycfg_load(path, &r, err, sizeof err) != 0) {
		web_fail(c, 500, err);
		return;
	}
	put_cfg(&b, c->ctx, &r);
	recoverycfg_free(&r);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- a change of the setting, written by the saver ---- */

/* What a request changes, the rest of the setting kept (web_save.h: the change is made and
 * recorded whether or not the call is still there, ruling C-21). */
struct rec_save {
	struct web_save s;
	char path[4096];
	struct recoverycfg cfg; /* as it is written; what is given waits in new */
	struct recoverycfg new;
	bool g_on, g_listen, g_cap, g_slow, g_upload, g_sftp, g_hash, g_keys;
	/* the password's hash as webauth gave it */
	bool hashed;
	char err[128];
};

/* On the saver's thread: read, changed and written back while the folder is held, against
 * con-tftp, which does the same. */
static int rec_write(struct web_save *s, char *err, size_t errlen)
{
	struct rec_save *k = (struct rec_save *)s;
	struct recoverycfg *r = &k->cfg, *n = &k->new;
	int lock = safefile_lock(k->path, RECOVERY_LOCK_MS, err, errlen);
	if (lock == -1)
		return -1;
	int rc = recoverycfg_load(k->path, r, err, errlen);
	if (rc == 0) {
		if (k->g_on)
			r->enabled = n->enabled;
		if (k->g_listen) {
			memcpy(r->listen, n->listen, sizeof r->listen);
			r->nlisten = n->nlisten;
			r->listen_set = n->listen_set;
		}
		if (k->g_cap)
			r->cap_mib = n->cap_mib;
		if (k->g_slow)
			r->slow = n->slow;
		if (k->g_upload)
			r->upload = n->upload;
		if (k->g_sftp)
			r->sftp = n->sftp;
		if (k->g_hash)
			memcpy(r->hash, n->hash, sizeof r->hash);
		if (k->g_keys)
			recoverycfg_swap_keys(r, n);
		rc = recoverycfg_save(k->path, r, err, errlen);
	}
	safefile_unlock(lock);
	return rc;
}

static const char *on_off(bool b)
{
	return b ? "on" : "off";
}

static void rec_kept(struct web_save *s)
{
	const struct rec_save *k = (const struct rec_save *)s;
	const struct recoverycfg *r = &k->cfg;
	char sockets[24], what[200];
	if (k->g_hash) {
		snprintf(what, sizeof what, "the device account's password set");
	} else if (k->g_keys) {
		snprintf(what, sizeof what, "the device account's SSH keys set (%d)", r->nkeys);
	} else {
		recoverycfg_sockets(r, ", ", sockets);
		snprintf(what, sizeof what, "%s, %s, %d MiB, slow%s, upload %s, sftp %s",
			 on_off(r->enabled), sockets[0] != '\0' ? sockets : "no network socket",
			 r->cap_mib, r->slow ? "" : " off", on_off(r->upload), on_off(r->sftp));
	}
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "recovery TFTP: %s", what);
	put_cfg(&s->reply, s->ctx, r);
}

static void rec_free(struct web_save *s)
{
	struct rec_save *k = (struct rec_save *)s;
	recoverycfg_free(&k->cfg);
	recoverycfg_free(&k->new);
	free(k);
}

static const struct web_save_ops rec_ops = {NULL, rec_write, rec_kept, NULL, rec_free, NULL};

/* A record for c's request; NULL when it has answered (no memory). */
static struct rec_save *rec_new(struct web_call *c)
{
	struct rec_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return NULL;
	}
	web_save_init(&k->s, &rec_ops, c, WEB_SAVE_ADMIN);
	cfg_path(c->ctx, k->path);
	return k;
}

static bool decode(struct web_call *c, const struct gjd_field *f, int n, const char *gotype,
		   struct gj **doc)
{
	char err[1100] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_RECOVERY_BODY_MAX, f, n, gotype, "",
			     doc, err, sizeof err);
	if (st != 0)
		web_fail(c, st, err);
	return st == 0;
}

static void put_recovery(struct web_call *c)
{
	struct gjd_bool on = {0}, slow = {0}, upload = {0}, sftp = {0};
	struct gjd_strs listen = {0};
	struct gjd_int cap = {0};
	const struct gjd_field f[] = {
		{"enabled", GJD_PBOOL, &on},        {"listen", GJD_PSTRS, &listen},
		{"size_cap_mib", GJD_INT, &cap},    {"slow_clients", GJD_PBOOL, &slow},
		{"tftp_upload", GJD_PBOOL, &upload}, {"sftp_enabled", GJD_PBOOL, &sftp},
	};
	struct gj *doc = NULL;
	struct rec_save *k = NULL;
	char err[600] = "";
	if (!decode(c, f, 6,
		    "struct { Enabled *bool \"json:\\\"enabled\\\"\"; Listen *[]string "
		    "\"json:\\\"listen\\\"\"; SizeCapMiB *int \"json:\\\"size_cap_mib\\\"\"; SlowClients "
		    "*bool \"json:\\\"slow_clients\\\"\"; TFTPUpload *bool \"json:\\\"tftp_upload\\\"\"; "
		    "SFTPEnabled *bool \"json:\\\"sftp_enabled\\\"\" }",
		    &doc) ||
	    (k = rec_new(c)) == NULL)
		goto out;
	if ((listen.set && recoverycfg_set_listen(&k->new, listen.v, listen.n, err, sizeof err) != 0) ||
	    (cap.set && recoverycfg_check_cap(cap.v, err, sizeof err) != 0)) {
		web_fail(c, 400, err);
		rec_free(&k->s);
		goto out;
	}
	k->g_listen = listen.set;
	k->g_on = on.set;
	k->g_cap = cap.set;
	k->g_slow = slow.set;
	k->g_upload = upload.set;
	k->g_sftp = sftp.set;
	k->new.enabled = on.v;
	k->new.cap_mib = cap.v;
	k->new.slow = slow.v;
	k->new.upload = upload.v;
	k->new.sftp = sftp.v;
	web_save(&k->s);
out:
	free(listen.v);
	gj_free(doc);
}

static void put_keys(struct web_call *c)
{
	struct gjd_strs keys = {0};
	const struct gjd_field f[] = {{"keys", GJD_PSTRS, &keys}};
	struct gj *doc = NULL;
	struct rec_save *k;
	char err[600] = "";
	if (!decode(c, f, 1, "struct { Keys *[]string \"json:\\\"keys\\\"\" }", &doc))
		goto out;
	if (!keys.set) {
		web_fail(c, 400, "give the keys, as \"keys\" (an empty list for none)");
		goto out;
	}
	if ((k = rec_new(c)) == NULL)
		goto out;
	k->g_keys = true;
	if (recoverycfg_set_keys(&k->new, keys.v, keys.n, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		rec_free(&k->s);
	} else {
		web_save(&k->s);
	}
out:
	free(keys.v);
	gj_free(doc);
}

/* ---- the password, hashed off the loop, then saved as the rest ---- */

static void hash_gone(void *arg)
{
	((struct rec_save *)arg)->s.call = NULL;
}

static void hashed_go_on(struct web_call *c)
{
	struct rec_save *k = c->arg;
	if (!k->hashed)
		web_fail(c, 500, "the password check did not finish");
	else if (k->err[0] != '\0')
		web_fail(c, 400, k->err);
	else {
		web_save(&k->s);
		return;
	}
	rec_free(&k->s);
}

static void on_hashed(void *arg, bool ok, const char *newhash, const char *err)
{
	struct rec_save *k = arg;
	k->hashed = ok;
	snprintf(k->new.hash, sizeof k->new.hash, "%s", newhash);
	snprintf(k->err, sizeof k->err, "%s", err);
	if (k->s.call != NULL)
		web_resume(k->s.call, hashed_go_on);
	else if (ok && err[0] == '\0')
		web_save(&k->s);
	else
		rec_free(&k->s);
}

static void put_password(struct web_call *c)
{
	struct gjd_str pw = {false, "", 0};
	const struct gjd_field f[] = {{"password", GJD_STR, &pw}};
	struct gj *doc = NULL;
	struct rec_save *k;
	char err[200] = "";
	if (!decode(c, f, 1, "struct { Password string \"json:\\\"password\\\"\" }", &doc))
		goto out;
	if (recoverycfg_check_password(pw.s, pw.len, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	if (gjd_has_nul(&pw)) {
		web_fail(c, 400, "the password holds a NUL byte");
		goto out;
	}
	if ((k = rec_new(c)) == NULL)
		goto out;
	k->g_hash = true;
	/* the save's place at once: it is needed after the hash */
	if (!web_hold(c, WEB_HOLD_SAVE) || webauth_hash(c->ctx->auth, pw.s, NULL, on_hashed, k) != 0) {
		rec_free(&k->s);
		web_fail(c, 429, WEBD_BUSY_TEXT);
		goto out;
	}
	web_defer_with(c, hash_gone, k);
out:
	gjd_wipe(&pw);
	gj_free(doc);
}

/* ---- the files, each request a process ---- */

struct job {
	struct webd_ctx *ctx;
	pid_t pid;   /* 0: free */
	int fd;      /* what it tells; -1: it is ending */
	int64_t timer;
	bool moves;  /* a file, for as long as that takes */
	bool put;    /* an upload: it is told why it ends */
	bool slow;   /* it says that it hardly moves */
	bool over;   /* it was told to end */
	char user[64], addr[64], token[SESSION_TOKEN_LEN + 1];
	char told[400];
	size_t n;
};

struct web_recovery {
	struct job job[WEB_RECOVERY_JOBS];
};

/* The process's end awaited, never the loop held up for it: a file cut off that the system
 * takes away as the process ends can take the drive a while. */
static void job_reap(struct loop *l, void *arg)
{
	struct job *j = arg;
	j->timer = 0;
	pid_t p = waitpid(j->pid, NULL, WNOHANG);
	if (p == 0 || (p < 0 && errno == EINTR))
		j->timer = loop_timer(l, 50, false, job_reap, j);
	else
		j->pid = 0;
}

/* The process is to end; an upload's answers status and text. */
static void job_end(struct job *j, int status, const char *text)
{
	char l[256];
	if (j->over)
		return;
	j->over = true;
	int n = snprintf(l, sizeof l, "no %d %s\n", status, text);
	if (!j->put || send(j->fd, l, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL) != n)
		kill(j->pid, SIGTERM);
}

/* Whether whoever asked still may: as webd's own look at a request (WRAP_ADMIN). */
static bool job_may(struct job *j)
{
	const struct webd_ctx *ctx = j->ctx;
	const char *who = ctx->session_user != NULL ? ctx->session_user(j->ctx, j->token) : NULL;
	if (who == NULL || strcmp(who, j->user) != 0) {
		job_end(j, 401, WEB_RECOVERY_ENDED);
		return false;
	}
	const struct user *u = store_lookup(ctx->store, j->user);
	if (u != NULL && web_must_renew(j->ctx, u, j->token)) {
		job_end(j, 403, "the password must be changed first");
		return false;
	}
	if (u == NULL || u->role != ROLE_ADMIN) {
		job_end(j, 403, "only an administrator may manage users");
		return false;
	}
	return true;
}

static void job_look(struct loop *l, void *arg)
{
	struct job *j = arg;
	j->timer = 0;
	if (j->moves && !j->over && job_may(j))
		j->timer = loop_timer(l, WEB_RECOVERY_LOOK_MS, false, job_look, j);
}

static void job_over(struct job *j)
{
	loop_timer_cancel(j->ctx->loop, j->timer);
	loop_del_fd(j->ctx->loop, j->fd);
	close(j->fd);
	j->fd = -1;
	job_reap(j->ctx->loop, j);
}

static void on_told(struct loop *l, int fd, short revents, void *arg)
{
	(void)l;
	(void)revents;
	struct job *j = arg;
	ssize_t r = read(fd, j->told + j->n, sizeof j->told - 1 - j->n);
	if (r < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (r <= 0) {
		job_over(j);
		return;
	}
	j->n += (size_t)r;
	j->told[j->n] = '\0';
	char *s = j->told, *e;
	for (; (e = strchr(s, '\n')) != NULL; s = e + 1) {
		*e = '\0';
		if (s[0] != '=') {
			audit_record(j->ctx->audit, AUDIT_OTHER, j->user, j->addr, "recovery TFTP: %s", s);
			j->moves = false; /* done but for the answer */
		} else if (strcmp(s, "=ask") == 0) {
			if (!j->over && job_may(j) && send(fd, "go\n", 3, MSG_DONTWAIT | MSG_NOSIGNAL) != 3)
				kill(j->pid, SIGTERM);
		} else {
			j->slow = strcmp(s, "=slow") == 0;
		}
	}
	j->n -= (size_t)(s - j->told);
	memmove(j->told, s, j->n + 1);
	if (j->n == sizeof j->told - 1)
		j->n = 0;
}

struct start {
	struct job *j;
	char *argv[8];
};

static int start(int fd, const char *early, size_t n, void *arg)
{
	struct start *s = arg;
	int in[2] = {-1, -1}, out[2] = {-1, -1}, e = -1;
	posix_spawn_file_actions_t fa;
	posix_spawnattr_t at;
	/* what is early fits the pipe: at most a head's HTTP_HEADER_MAX */
	if (pipe2(in, O_CLOEXEC) != 0 || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, out) != 0 ||
	    fcntl(in[1], F_SETFL, O_NONBLOCK) != 0 || fcntl(out[0], F_SETFL, O_NONBLOCK) != 0 ||
	    (n > 0 && write(in[1], early, n) != (ssize_t)n))
		goto out;
	if (posix_spawn_file_actions_init(&fa) != 0)
		goto out;
	if (posix_spawnattr_init(&at) != 0) {
		posix_spawn_file_actions_destroy(&fa);
		goto out;
	}
	/* the service ignores or blocks what the program must not */
	sigset_t none, def;
	sigemptyset(&none);
	sigemptyset(&def);
	sigaddset(&def, SIGTERM);
	sigaddset(&def, SIGINT);
	sigaddset(&def, SIGPIPE);
	posix_spawnattr_setsigmask(&at, &none);
	posix_spawnattr_setsigdefault(&at, &def);
	posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
	/* descriptors 0 to 2 are the service's own, so none of these is below 3; in[0] may be 3
	 * itself, which dup2 would leave close-on-exec: through one above them all */
	int high = fcntl(in[0], F_DUPFD_CLOEXEC, 10);
	pid_t pid = 0;
	if (high >= 0 && posix_spawn_file_actions_adddup2(&fa, fd, 0) == 0 &&
	    posix_spawn_file_actions_adddup2(&fa, out[1], 1) == 0 &&
	    posix_spawn_file_actions_adddup2(&fa, high, 3) == 0)
		e = posix_spawn(&pid, s->argv[0], &fa, &at, s->argv, environ);
	if (high >= 0)
		close(high);
	posix_spawnattr_destroy(&at);
	posix_spawn_file_actions_destroy(&fa);
	if (e == 0) {
		sysproc_transfer(pid);
		s->j->pid = pid;
		s->j->fd = out[0];
		if (loop_add_fd(s->j->ctx->loop, out[0], POLLIN, on_told, s->j) != 0) {
			/* no memory: it is told to stop, and its place freed once it has */
			kill(pid, SIGTERM);
			s->j->fd = -1;
			job_reap(s->j->ctx->loop, s->j);
			e = -1;
		} else {
			out[0] = -1;
			if (s->j->moves)
				s->j->timer = loop_timer(s->j->ctx->loop, WEB_RECOVERY_LOOK_MS, false,
							 job_look, s->j);
		}
	}
out:
	for (int i = 0; i < 2; i++) {
		if (in[i] >= 0)
			close(in[i]);
		if (out[i] >= 0)
			close(out[i]);
	}
	return e == 0 ? 0 : -1;
}

static void hand(struct web_call *c, bool moves, const char *op, const char *a, const char *b)
{
	struct webd_ctx *ctx = c->ctx;
	long long v[3];
	if (!usage(ctx, v)) {
		web_fail(c, 409, WEB_RECOVERY_NO_STORE);
		return;
	}
	if (ctx->recovery == NULL && (ctx->recovery = calloc(1, sizeof *ctx->recovery)) == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	/* The process then has the connection, not webd: no place is held for long, but none is
	 * started while the helpers' places are full. */
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	struct job *j = NULL, *slow = NULL;
	int moving = 0;
	for (int i = 0; i < WEB_RECOVERY_JOBS; i++) {
		struct job *k = &ctx->recovery->job[i];
		if (k->pid == 0) {
			j = k;
		} else if (k->moves && !k->over && k->fd >= 0) {
			moving++;
			if (k->slow)
				slow = k;
		}
	}
	if (j != NULL && moves && moving >= WEB_RECOVERY_MOVES && slow != NULL) {
		job_end(slow, 503, WEB_RECOVERY_PLACE);
		moving--;
	}
	if (j == NULL || (moves && moving >= WEB_RECOVERY_MOVES)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	*j = (struct job){.ctx = ctx, .moves = moves, .put = strcmp(op, "put") == 0};
	snprintf(j->user, sizeof j->user, "%s", c->user);
	snprintf(j->addr, sizeof j->addr, "%s", c->addr);
	snprintf(j->token, sizeof j->token, "%s", c->token != NULL ? c->token : "");
	const char *prog = ctx->recovery_prog != NULL ? ctx->recovery_prog : WEB_RECOVERY_PROG;
	const char *dir = ctx->recovery_dir != NULL ? ctx->recovery_dir : WEB_RECOVERY_DIR;
	const char *argv[8] = {prog, "web", dir, op, a, b};
	struct start s = {.j = j};
	for (int i = 0; i < 8; i++)
		s.argv[i] = (char *)(uintptr_t)argv[i];
	if (web_handoff(c, start, &s) != 0)
		web_fail(c, 500, "the store's program could not be started");
}

static void list_files(struct web_call *c)
{
	hand(c, false, "list", NULL, NULL);
}

static void get_file(struct web_call *c)
{
	hand(c, true, strcmp(c->req->method, "HEAD") == 0 ? "head" : "get", c->seg[0], NULL);
}

static void delete_file(struct web_call *c)
{
	hand(c, false, "rm", c->seg[0], NULL);
}

static void post_file(struct web_call *c)
{
	char len[24];
	const char *type = http_get(c->req, "Content-Type");
	snprintf(len, sizeof len, "%llu", web_length(c));
	hand(c, true, "put", len, type != NULL ? type : "");
}

void web_recovery_close(struct webd_ctx *ctx)
{
	if (ctx->recovery == NULL)
		return;
	for (int i = 0; i < WEB_RECOVERY_JOBS; i++) {
		struct job *j = &ctx->recovery->job[i];
		if (j->pid == 0)
			continue;
		kill(j->pid, SIGTERM); /* it takes its temporary file along */
		if (j->fd >= 0)
			job_over(j);
		explicit_bzero(j->token, sizeof j->token);
		loop_timer_cancel(ctx->loop, j->timer);
	}
	free(ctx->recovery);
	ctx->recovery = NULL;
}

const struct web_route web_recovery_routes[] = {
	{"GET", "/api/recovery", WRAP_ADMIN, false, 0, get_recovery, 0},
	{"PUT", "/api/recovery", WRAP_ADMIN, false, WEB_RECOVERY_BODY_MAX, put_recovery, 0},
	{"PUT", "/api/recovery/sftp-password", WRAP_ADMIN, false, WEB_RECOVERY_BODY_MAX, put_password, 0},
	{"PUT", "/api/recovery/sftp-keys", WRAP_ADMIN, false, WEB_RECOVERY_BODY_MAX, put_keys, 0},
	{"GET", "/api/recovery/files", WRAP_ADMIN, false, 0, list_files, 0},
	{"POST", "/api/recovery/files", WRAP_ADMIN, false, 0, post_file, 0},
	{"GET", "/api/recovery/files/{name}", WRAP_ADMIN, false, 0, get_file, 0},
	{"DELETE", "/api/recovery/files/{name}", WRAP_ADMIN, false, 0, delete_file, 0},
};
const int web_recovery_nroutes = (int)(sizeof web_recovery_routes / sizeof web_recovery_routes[0]);
