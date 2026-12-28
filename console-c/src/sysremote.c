/* SPDX-License-Identifier: GPL-2.0-only */
/* sysremote: see sysremote.h. */
#include "sysremote.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gojson.h"
#include "safefile.h"
#include "sysalgo.h"
#include "sysask.h"
#include "sysport.h"
#include "sysproc.h"

#define SAID_MAX 8192     /* the most kept of the client's standard error */
#define SAY_WHY_MS 1000L  /* a failed conversation's client, to say why it ended */
#define READS_A_TURN 8    /* of 4 KiB: the loop's other work comes in between */
#define LAST_READS 32     /* more than a pipe holds */

struct sysremote {
	struct sysremote_spec s; /* the pointers of its texts are the caller's: not used later */
	struct sysfiles files;
	struct sysask ask;
	struct sysproc *proc;
	int in, out;      /* the client's standard input and output, -1: closed */
	struct buf queue; /* to be sent, from at on */
	size_t at;
	bool done;
	char err[SYSREMOTE_ERR]; /* the conversation's, "" for none */
	int64_t killer;
};

static void close_fd(struct sysremote *r, int *fd)
{
	if (*fd >= 0) {
		loop_del_fd(r->s.l, *fd);
		close(*fd);
		*fd = -1;
	}
}

static void queue_free(struct sysremote *r)
{
	buf_free(&r->queue);
	r->queue = (struct buf){0};
	r->at = 0;
}

static void undo(struct sysremote *r)
{
	if (r->proc != NULL)
		sysproc_destroy(r->proc);
	loop_timer_cancel(r->s.l, r->killer);
	close_fd(r, &r->in);
	close_fd(r, &r->out);
	sysask_close(&r->ask);
	unlink(r->files.known);
	unlink(r->files.key);
	queue_free(r);
	free(r);
}

void sysremote_destroy(struct sysremote *r)
{
	undo(r);
}

/* What the server sent, at most turns reads. */
static void take(struct sysremote *r, int turns)
{
	char b[4096];
	for (int i = 0; r->out >= 0 && i < turns; i++) {
		ssize_t n = read(r->out, b, sizeof b);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0 && errno == EAGAIN)
			return;
		if (n <= 0) {
			close_fd(r, &r->out);
			if (!r->done && r->s.eof != NULL)
				r->s.eof(r->s.arg);
			return;
		}
		if (!r->done)
			r->s.got(r->s.arg, b, (size_t)n);
	}
}

static void on_out(struct loop *l, int fd, short revents, void *arg)
{
	(void)l, (void)fd, (void)revents;
	take(arg, READS_A_TURN);
}

static void on_in(struct loop *l, int fd, short revents, void *arg)
{
	struct sysremote *r = arg;
	(void)revents;
	if (r->at == r->queue.len) { /* woken with nothing to send: the client has closed its end */
		close_fd(r, &r->in);
		return;
	}
	ssize_t n = write(fd, r->queue.p + r->at, r->queue.len - r->at);
	if (n < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (n < 0) { /* the client no longer reads: what it sent last says why */
		close_fd(r, &r->in);
		queue_free(r);
		return;
	}
	r->at += (size_t)n;
	if (r->at < r->queue.len)
		return;
	r->queue.len = r->at = 0; /* its memory is used again */
	loop_mod_fd(l, fd, 0);
	if (!r->done && r->s.sent != NULL)
		r->s.sent(r->s.arg);
}

void sysremote_send(struct sysremote *r, const void *p, size_t n)
{
	if (r->done || r->in < 0)
		return;
	buf_add(&r->queue, p, n);
	if (r->queue.oom)
		sysremote_done(r, safefile_errstr(ENOMEM));
	else
		loop_mod_fd(r->s.l, r->in, POLLOUT);
}

static void on_killer(struct loop *l, void *arg)
{
	struct sysremote *r = arg;
	(void)l;
	r->killer = 0;
	if (r->proc != NULL)
		sysproc_stop(r->proc, 1000);
}

void sysremote_done(struct sysremote *r, const char *err)
{
	if (r->done)
		return;
	r->done = true;
	snprintf(r->err, sizeof r->err, "%s", err != NULL ? err : "");
	close_fd(r, &r->in);
	queue_free(r);
	if (err != NULL && r->proc != NULL && (r->killer = loop_timer(r->s.l, SAY_WHY_MS, false, on_killer, r)) < 0) {
		r->killer = 0;
		sysproc_stop(r->proc, 1000);
	}
}

static void on_exit_(struct sysproc *p, void *arg)
{
	struct sysremote *r = arg;
	struct sysmsg m = {0};
	char err[SYSREMOTE_ERR];
	r->proc = NULL; /* it has ended, and frees itself */
	take(r, LAST_READS); /* what the server sent last */
	if (r->out >= 0) { /* held open by a child of the client's: not waited for */
		close_fd(r, &r->out);
		if (!r->done && r->s.eof != NULL)
			r->s.eof(r->s.arg);
	}
	int st = sysproc_status(p);
	bool ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
	sysmsg_parse(&m, buf_str(sysproc_output(p)), sysproc_output(p)->len);
	if (sysproc_timed_out(p))
		snprintf(err, sizeof err, "%s", SYSREMOTE_TOO_LONG);
	else if (sysmsg_changed(&m))
		snprintf(err, sizeof err, SYSREMOTE_KEY_CHANGED "%s", m.note);
	else if (m.after) /* perhaps the server's own words: said as such, so that they pass for nothing else */
		snprintf(err, sizeof err, "said after the login: %s", m.last);
	else if (m.last[0] != '\0')
		snprintf(err, sizeof err, "%s", m.last);
	else if (r->err[0] != '\0')
		snprintf(err, sizeof err, "%s", r->err);
	else if (m.fatal[0] != '\0')
		snprintf(err, sizeof err, "%s", SYSPORT_OWN_OPTIONS);
	else if (WIFSIGNALED(st))
		snprintf(err, sizeof err, "the server's command failed (signal: %s)", strsignal(WTERMSIG(st)));
	else
		snprintf(err, sizeof err, "the server's command failed (exit status %d)", WEXITSTATUS(st));
	ok = ok && r->err[0] == '\0';
	void (*ended)(void *, const char *) = r->s.ended;
	void *to = r->s.arg;
	undo(r);
	ended(to, ok ? NULL : err);
}

struct sysremote *sysremote_start(const struct sysremote_spec *s, char *err, size_t errlen)
{
	static unsigned opens;
	int in[2] = {-1, -1}, out[2] = {-1, -1};
	struct sysargs args = {0};
	char ask_env[300], helper_env[300], *known = NULL;
	struct sysremote *r = calloc(1, sizeof *r);
	if (r == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return NULL;
	}
	r->s = *s;
	r->in = r->out = -1;
	/* names of their own in the folder, which is not the systems' */
	sys_files(&r->files, s->run, s->def->n, ++opens);
	sysask_init(&r->ask, s->l, r->files.ask);
	bool password = s->password[0] != '\0', key = s->key[0] != '\0';
	if (sys_remote_command(s->def, &r->files, key ? s->key_type : "", password, s->what, s->subsystem, &args, err,
			       errlen) != 0) {
		undo(r);
		return NULL;
	}
	if (asprintf(&known, SYS_ALIAS " %s\n", s->def->n, s->def->host_key) < 0) {
		known = NULL;
		errno = ENOMEM;
	}
	if (known == NULL || sysport_write_private(r->files.known, known) != 0 ||
	    (key && sysport_write_private(r->files.key, s->key) != 0) ||
	    (password && sysask_open(&r->ask, s->password) != 0) ||
	    pipe2(in, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0 ||
	    fcntl(in[1], F_SETFL, O_NONBLOCK) != 0 || fcntl(out[0], F_SETFL, O_NONBLOCK) != 0)
		goto fail;
	snprintf(ask_env, sizeof ask_env, "CON_NG_ASKPASS=%s", r->files.ask);
	snprintf(helper_env, sizeof helper_env, "SSH_ASKPASS=%s", s->askpass);
	char *env[] = {"PATH=/usr/bin:/bin", helper_env, "SSH_ASKPASS_REQUIRE=force", ask_env, "DISPLAY=none", NULL};
	const struct sysproc_spec spec = {.path = s->client, .argv = args.v, .envp = env, .in = in[0], .out = out[1],
					  .err = SYSPROC_KEEP, .max_out = SAID_MAX, .timeout_ms = s->timeout_ms,
					  .ended = on_exit_, .arg = r};
	if (loop_add_fd(s->l, in[1], 0, on_in, r) != 0)
		goto fail;
	r->in = in[1];
	in[1] = -1;
	if (loop_add_fd(s->l, out[0], POLLIN, on_out, r) != 0)
		goto fail;
	r->out = out[0];
	out[0] = -1;
	if ((r->proc = sysproc_start(s->l, &spec)) == NULL)
		goto fail;
	r->ask.client = sysproc_pid(r->proc);
	close(in[0]);
	close(out[1]);
	sysargs_free(&args);
	free(known);
	return r;
fail:
	snprintf(err, errlen, "the SSH client could not be started: %s", safefile_errstr(errno));
	for (int i = 0; i < 2; i++) {
		if (in[i] >= 0)
			close(in[i]);
		if (out[i] >= 0)
			close(out[i]);
	}
	sysargs_free(&args);
	free(known);
	undo(r);
	return NULL;
}
