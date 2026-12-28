/* SPDX-License-Identifier: GPL-2.0-only */
/* web_mship: see web_mship.h. The model is console/internal/web/mothership.go. */
#include "web_mship.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "audit.h"
#include "gjdecode.h"
#include "mpolicy.h"
#include "msetting.h"
#include "netcfg.h"
#include "pushkeep.h"
#include "msockd.h"
#include "safefile.h"
#include "saver.h"
#include "uprun.h"
#include "web_save.h"

/* One con-uplink running. */
struct mship_job {
	struct webd_ctx *ctx;
	struct web_call *call; /* NULL: the browser has gone */
	uint32_t id;
	int out;       /* its output; -1 at its end */
	int64_t timer; /* the time it has */
	int64_t look;  /* a leave: looks whether root has done it */
	bool looking;  /* the runner's answer is awaited */
	bool late, more, ended;
	bool lost; /* the runner was killed with it (uprun.again); timer: until that is sure */
	bool join;   /* it is recorded when it succeeds (ctx.joined) */
	bool failed; /* its text is an error, whatever the status */
	int error, status; /* error: it could not be run (an errno) */
	char *text;
	size_t len;
	char user[64], addr[64];
	enum { USB_UNSAID, USB_NO, USB_YES } usb; /* a join: what was said of the unit's USB consoles */
	char record[256 + 48]; /* the activity line when it succeeds */
	struct saver_job save; /* the service's record (ctx.joined), written or removed */
	bool saving;
};

/* Go's short: at most 40 bytes. */
static const char *shorted(const char *s, char out[44])
{
	snprintf(out, 44, "%.40s%s", s, strlen(s) > 40 ? "..." : "");
	return out;
}

static const char *uplink_dir(const struct webd_ctx *ctx)
{
	return ctx->uplink_dir != NULL ? ctx->uplink_dir : ctx->state_dir;
}

static const char *program(const struct webd_ctx *ctx)
{
	return ctx->uplink != NULL ? ctx->uplink : WEB_MSHIP_UPLINK;
}

static bool enrolled(const struct webd_ctx *ctx)
{
	char p[4096];
	struct stat st;
	if (ctx->leaving != NULL && lstat(ctx->leaving, &st) == 0)
		return false;
	if (ctx->joined != NULL)
		return lstat(ctx->joined, &st) == 0;
	safefile_join(p, sizeof p, uplink_dir(ctx), "mothership.json");
	return lstat(p, &st) == 0;
}

static void reply_text(struct web_call *c, const char *json)
{
	struct buf b = {0};
	buf_adds(&b, json);
	web_json(c, 200, &b);
	buf_free(&b);
}

static void get_mothership(struct web_call *c)
{
	static const char only[] = "{\"configured\":false,\"enrolled\":true}";
	if (!enrolled(c->ctx)) {
		reply_text(c, "{\"configured\":false}");
		return;
	}
	char *held = NULL, ignore[300];
	size_t nheld = 0;
	if (c->ctx->link_held != NULL && safefile_read(c->ctx->link_held, 1024, &held, &nheld, ignore, sizeof ignore) == 0) {
		while (nheld > 0 && held[nheld - 1] == '\n')
			nheld--;
		struct buf b = {0};
		buf_adds(&b, "{\"configured\":false,\"enrolled\":true,\"held\":");
		gj_quote(&b, held, nheld);
		buf_adds(&b, "}");
		web_json(c, 200, &b);
		buf_free(&b);
		free(held);
		return;
	}
	const char *path = c->ctx->uplink_status != NULL ? c->ctx->uplink_status : WEB_MSHIP_STATUS;
	char *data = NULL, err[512];
	size_t len = 0;
	struct gj *doc = NULL;
	struct gjd_bool configured = {0};
	const struct gjd_field f[] = {{"configured", GJD_BOOL, &configured}};
	/* con-uplink's file, in its own directory: read as a stranger's */
	if (safefile_read_alone(path, WEB_MSHIP_STATUS_MAX, &data, &len, err, sizeof err) != 0) {
		if (errno == ENOENT)
			reply_text(c, only);
		else
			web_fail(c, 500, "the status of the link to mothership cannot be read");
		return;
	}
	if (gjd_unmarshal(data, len, f, 1, "struct { Configured bool }", "", &doc, err, sizeof err) != 0) {
		web_fail(c, 500, "the status of the link to mothership cannot be read");
	} else if (!configured.v) {
		reply_text(c, only);
	} else {
		struct buf b = {0};
		buf_add(&b, data, len);
		web_take(c, 200, "application/json", &b);
	}
	gj_free(doc);
	free(data);
}

/* ---- con-uplink ---- */

static void job_free(struct mship_job *j)
{
	struct loop *l = j->ctx->loop;
	if (j->out >= 0) {
		loop_del_fd(l, j->out);
		close(j->out);
	}
	if (j->looking)
		loop_del_fd(l, j->ctx->uprun->fd);
	loop_timer_cancel(l, j->timer);
	loop_timer_cancel(l, j->look);
	j->ctx->mship_job = NULL;
	free(j->text);
	free(j);
}

/* The answer: from web_resume, the job in the call's arg. */
static void job_answer(struct web_call *c)
{
	const struct mship_job *j = c->arg;
	const char *msg = j->text;
	if (j->late || j->failed || j->error != 0 || !WIFEXITED(j->status) || WEXITSTATUS(j->status) != 0) {
		web_fail(c, 400, msg);
		return;
	}
	struct buf b = {0};
	buf_adds(&b, "{\"message\":");
	gj_quote(&b, msg, strlen(msg));
	buf_adds(&b, "}");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* The program's message: its output without white space around it and without its name. */
static void job_message(struct mship_job *j)
{
	char *s = j->text;
	s[j->len] = '\0';
	for (size_t i = 0; i < j->len; i++)
		if (s[i] == '\0')
			s[i] = ' ';
	size_t n = j->len;
	static const char me[] = "con-uplink: ";
	for (int turn = 0; turn < 2; turn++) {
		while (n > 0 && strchr(" \t\r\n", s[n - 1]) != NULL)
			s[--n] = '\0';
		size_t k = strspn(s, " \t\r\n");
		if (turn == 0 && strncmp(s + k, me, sizeof me - 1) == 0)
			k += sizeof me - 1;
		memmove(s, s + k, n - k + 1);
		n -= k;
	}
	if (j->lost)
		strcpy(s, "the process that ran con-uplink was ended: look whether the unit has joined; else try again, or use con-mothership on the unit");
	else if (j->late)
		strcpy(s, "con-uplink did not finish within a minute");
	else if (j->error != 0)
		snprintf(s, WEB_MSHIP_OUT_MAX, "fork/exec %s: %s", program(j->ctx), safefile_errstr(j->error));
	else if (j->more)
		strcpy(s + n, "\xe2\x80\xa6");
	else if (n == 0 && WIFEXITED(j->status) && WEXITSTATUS(j->status) != 0)
		sprintf(s, "exit status %d", WEXITSTATUS(j->status));
	else if (n == 0 && WIFSIGNALED(j->status))
		sprintf(s, "signal: %d", WTERMSIG(j->status));
}

static bool succeeded(const struct mship_job *j)
{
	return !j->late && !j->failed && j->error == 0 && WIFEXITED(j->status) && WEXITSTATUS(j->status) == 0;
}

/* The activity line and the answer. */
static void job_over(struct mship_job *j)
{
	if (j->record[0] != '\0' && succeeded(j))
		audit_record(j->ctx->audit, AUDIT_ADMIN, j->user, j->addr, "%s", j->record);
	struct web_call *c = j->call;
	j->call = NULL;
	if (c != NULL)
		web_resume(c, job_answer);
	job_free(j);
}

/* Where the settings beside the policy are. */
static struct msetting_at settings_at(const struct webd_ctx *ctx)
{
	return (struct msetting_at){.dir = ctx->state_dir, .held = ctx->held_dir, .leaving = ctx->leaving};
}

/* (The record is new, so the switches for the mothership before are off whether they can be removed or not.) */
static int joined_write(void *arg, char *err, size_t errlen)
{
	struct mship_job *j = arg;
	const struct webd_ctx *ctx = j->ctx;
	const struct msetting_at at = settings_at(ctx);
	char why[600];
	if (ctx->joined != NULL && safefile_write(ctx->joined, "joined\n", 7, 0600, 1, err, errlen) != 0)
		return -1;
	msetting_forget(&at);
	(void)pushsw_forget(ctx->state_dir, false, why, sizeof why); /* (one left counts for its own CA alone) */
	/* off until here: a join begins with the switches off */
	if (j->usb != USB_UNSAID && msetting_set(&at, MSET_USB, j->usb == USB_YES ? "on" : "off", why, sizeof why) != 0 && j->usb == USB_YES) {
		size_t n = strlen(j->text);
		snprintf(j->text + n, WEB_MSHIP_OUT_MAX + 64 - n, ". But its USB consoles are not shown there, as that could not be kept (%.300s): turn it on under \"For the mothership this unit has joined\"", why);
		j->usb = USB_UNSAID;
	}
	return 0;
}

static void joined_kept(void *arg, int rc, const char *err)
{
	struct mship_job *j = arg;
	j->saving = false;
	if (rc != 0) {
		snprintf(j->text, WEB_MSHIP_OUT_MAX, "mothership has taken the unit, but that could not be kept here (%s): leave the mothership and join again", err);
		j->failed = true;
	} else if (j->usb != USB_UNSAID) {
		strcat(j->record, j->usb == USB_YES ? ", its USB consoles shown there" : ", its USB consoles not shown there");
	}
	job_over(j);
}

static void on_late(struct loop *l, void *arg);

/* The service's record written (write), or removed, by the saver: one of a kind (there is one
 * job), so it needs no room there. */
static void save_record(struct mship_job *j, int (*write)(void *arg, char *err, size_t errlen),
			void (*done)(void *arg, int rc, const char *err))
{
	j->saving = true;
	j->save = (struct saver_job){.write = write, .done = done, .arg = j};
	saver_put(j->ctx->saver, &j->save);
}

/* It has ended and its output is read. */
static void job_done(struct mship_job *j)
{
	job_message(j);
	if (!j->join || (j->ctx->joined == NULL && j->usb == USB_UNSAID) || !succeeded(j)) {
		job_over(j);
		return;
	}
	loop_timer_cancel(j->ctx->loop, j->timer); /* the flash has the time it needs */
	j->timer = 0;
	if (j->call != NULL)
		j->call->late = WEB_SAVE_LATE;
	save_record(j, joined_write, joined_kept);
}

/* The runner was started again. If it had this run waiting, it runs it; if the output has
 * ended without a word, the run was the one before's. */
static void look_lost(struct loop *l, struct mship_job *j)
{
	if (j->lost || j->ended || j->out >= 0 || !j->ctx->uprun->again)
		return;
	int64_t t = loop_timer(l, WEB_MSHIP_AGAIN_MS, false, on_late, j);
	if (t < 0)
		return; /* the time it has is still running */
	loop_timer_cancel(l, j->timer);
	j->timer = t;
	j->lost = true;
}

/* The runner's word on it. */
static void on_ended(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	struct mship_job *j = arg;
	int k = uprun_ended(j->ctx->uprun, j->id, &j->error, &j->status);
	if (k == 0) {
		look_lost(l, j);
		return;
	}
	j->lost = false;
	if (k < 0)
		j->error = ECHILD; /* the runner itself is gone */
	loop_del_fd(l, fd);
	j->looking = false;
	j->ended = true;
	if (j->error != 0 && j->out >= 0) {
		loop_del_fd(l, j->out);
		close(j->out);
		j->out = -1;
	}
	if (j->out < 0)
		job_done(j);
}

static void on_out(struct loop *l, int fd, short revents, void *arg)
{
	(void)revents;
	struct mship_job *j = arg;
	char b[1024];
	ssize_t k = read(fd, b, sizeof b);
	if (k < 0 && (errno == EAGAIN || errno == EINTR))
		return;
	if (k > 0) {
		size_t keep = WEB_MSHIP_OUT_MAX - j->len;
		if ((size_t)k <= keep)
			keep = (size_t)k;
		else
			j->more = true;
		memcpy(j->text + j->len, b, keep);
		j->len += keep;
		return;
	}
	loop_del_fd(l, fd);
	close(fd);
	j->out = -1;
	if (j->ended)
		job_done(j);
	else
		look_lost(l, j);
}

static void on_late(struct loop *l, void *arg)
{
	(void)l;
	struct mship_job *j = arg;
	j->timer = 0;
	j->late = true;
	j->lost = j->lost || (j->out < 0 && !j->ended); /* ended with no word: the runner is not back yet */
	if (j->ctx->uprun != NULL)
		uprun_kill(j->ctx->uprun); /* and its word on that is not waited for */
	job_done(j);
}

static void job_gone(void *arg)
{
	struct mship_job *j = arg;
	j->call = NULL;
}

#define NO_USB "this unit has no USB consoles"

static bool has_usb(const struct webd_ctx *ctx)
{
	return netcfg_offered(ctx->offers, "usb-consoles");
}

/* Run con-uplink -state DIR ARGS (NULL-ended, at most 6) with input (NULL: none) on its
 * standard input; the call is answered when it has ended, and record written if it
 * succeeded. */
static void run_uplink(struct web_call *c, const char *const *args, const char *input,
		       const char *record)
{
	struct webd_ctx *ctx = c->ctx;
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	const char *argv[UPRUN_ARGS + 1] = {program(ctx), "-state", uplink_dir(ctx)};
	for (int i = 0; args[i] != NULL && i < 8; i++)
		argv[3 + i] = args[i];
	static uint32_t last;
	static struct uprun none = {.fd = -1};
	struct uprun *run = ctx->uprun != NULL ? ctx->uprun : &none;
	struct mship_job *j = calloc(1, sizeof *j);
	int in[2] = {-1, -1}, out[2] = {-1, -1};
	int e = ENOMEM;
	if (j == NULL || (j->text = malloc(WEB_MSHIP_OUT_MAX + 64)) == NULL)
		goto fail;
	if (pipe2(in, O_CLOEXEC) != 0 || pipe2(out, O_CLOEXEC) != 0) {
		e = errno;
		goto fail;
	}
	/* the code fits the empty pipe whole: this never waits */
	size_t n = input != NULL ? strlen(input) : 0;
	if (n > 0 && write(in[1], input, n) != (ssize_t)n) {
		e = EIO;
		goto fail;
	}
	fcntl(out[0], F_SETFL, O_NONBLOCK);
	j->ctx = ctx;
	j->id = ++last;
	j->out = -1;
	snprintf(j->user, sizeof j->user, "%s", c->user);
	snprintf(j->addr, sizeof j->addr, "%s", c->addr);
	snprintf(j->record, 256, "%s", record);
	j->join = strcmp(args[0], "join") == 0;
	if (uprun_run(run, argv, in[0], out[1], j->id) != 0) {
		e = errno;
		goto fail;
	}
	close(in[0]);
	close(in[1]);
	close(out[1]);
	j->out = out[0];
	ctx->mship_job = j;
	bool reading = loop_add_fd(ctx->loop, j->out, POLLIN, on_out, j) == 0;
	j->looking = loop_add_fd(ctx->loop, run->fd, POLLIN, on_ended, j) == 0;
	j->timer = loop_timer(ctx->loop, ctx->uplink_ms > 0 ? ctx->uplink_ms : WEB_MSHIP_RUN_MS, false,
			      on_late, j);
	if (j->timer < 0 || !reading || !j->looking) {
		uprun_kill(run);
		if (!reading) {
			close(j->out);
			j->out = -1;
		}
		job_free(j);
		web_fail(c, 400, safefile_errstr(ENOMEM));
		return;
	}
	j->call = c;
	web_defer_with(c, job_gone, j);
	return;
fail:
	for (int i = 0; i < 2; i++) {
		if (in[i] >= 0)
			close(in[i]);
		if (out[i] >= 0)
			close(out[i]);
	}
	if (j != NULL)
		free(j->text);
	free(j);
	char text[256];
	snprintf(text, sizeof text, "fork/exec %s: %s", argv[0], safefile_errstr(e));
	web_fail(c, 400, text);
}

void web_mship_close(struct webd_ctx *ctx)
{
	struct mship_job *j = ctx->mship_job;
	if (j == NULL)
		return;
	if (ctx->uprun != NULL)
		uprun_kill(ctx->uprun);
	if (j->call != NULL) {
		struct web_call *c = j->call;
		j->call = NULL;
		j->late = true;
		strcpy(j->text, "the service is stopping");
		web_resume(c, job_answer);
	}
	job_free(j);
}

/* ---- the requests ---- */

/* The value without its spaces and tabs, in out ("" if it does not fit: refused then as too
 * long, since its limit is under outlen). */
static const char *no_spaces(const struct gjd_str *v, char *out, size_t outlen)
{
	size_t n = 0;
	for (size_t i = 0; i < v->len; i++) {
		if (v->s[i] == ' ' || v->s[i] == '\t')
			continue;
		if (n + 1 >= outlen) {
			n = 0;
			break;
		}
		out[n++] = v->s[i];
	}
	out[n] = '\0';
	return out;
}

/* Go's plainField: 1 .. max bytes, no spaces, no control characters. */
static bool plain(const char *s, size_t n, size_t max)
{
	if (n == 0 || n > max)
		return false;
	for (size_t i = 0, k; i < n; i += k) {
		int32_t r = go_utf8_rune((const unsigned char *)s + i, n - i, &k);
		if (go_is_space(r) || r < 0x20 || (r >= 0x7f && r < 0xa0) ||
		    ((unsigned char)s[i] == 0xc0 && k == 1)) /* U+0000 as gojson keeps it */
			return false;
	}
	return true;
}

static bool busy(struct web_call *c)
{
	if (c->ctx->mship_job == NULL)
		return false;
	web_fail(c, 409, "a join or a leave is under way");
	return true;
}

static void join(struct web_call *c)
{
	struct gjd_str address = {0}, name = {0}, code = {0}, fp = {0};
	struct gjd_bool internet = {0}, usb = {0};
	const struct gjd_field f[] = {{"address", GJD_STR, &address},
				      {"name", GJD_STR, &name},
				      {"code", GJD_STR, &code},
				      {"fingerprint", GJD_STR, &fp},
				      {"internet", GJD_BOOL, &internet},
				      {"usb", GJD_PBOOL, &usb}};
	struct gj *doc = NULL;
	char err[1200], codes[300], fps[300], rec[256], a[44], b[44];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_MSHIP_BODY_MAX, f, 6,
			     "struct { Address string \"json:\\\"address\\\"\"; Name string "
			     "\"json:\\\"name\\\"\"; Code string \"json:\\\"code\\\"\"; Fingerprint string "
			     "\"json:\\\"fingerprint\\\"\"; Internet bool \"json:\\\"internet\\\"\"; USB *bool \"json:\\\"usb\\\"\" }",
			     "", &doc, err, sizeof err);
	no_spaces(&code, codes, sizeof codes);
	no_spaces(&fp, fps, sizeof fps);
	if (st != 0) {
		web_fail(c, st, err);
	} else if (!plain(address.s != NULL ? address.s : "", address.len, 300)) {
		web_fail(c, 400, "the address of mothership is needed (a name or an address, :port if not 7022)");
	} else if (!plain(name.s != NULL ? name.s : "", name.len, 64)) {
		web_fail(c, 400, "the name mothership gave this unit is needed");
	} else if (!plain(codes, strlen(codes), 256)) {
		web_fail(c, 400, "the join code is needed");
	} else if (!plain(fps, strlen(fps), 256)) {
		web_fail(c, 400, "the CA's fingerprint is needed");
	} else if (has_usb(c->ctx) && !usb.set) {
		web_fail(c, 400, "say whether mothership is to show this unit's USB consoles: \"usb\", true or false");
	} else if (!has_usb(c->ctx) && usb.set && usb.v) {
		web_fail(c, 400, NO_USB);
	} else if (c->ctx->leaving != NULL && access(c->ctx->leaving, F_OK) == 0) {
		web_fail(c, 409, "the unit is still leaving its mothership: try again in a few seconds");
	} else if (!busy(c)) {
		const char *args[] = {"join", address.s, name.s, "-", fps,
				      internet.v ? "--internet" : NULL, NULL};
		strcat(codes, "\n");
		snprintf(rec, sizeof rec, "joined mothership %s as %s%s", shorted(address.s, a),
			 shorted(name.s, b), internet.v ? ", over the Internet" : "");
		run_uplink(c, args, codes, rec);
		if (c->ctx->mship_job != NULL && has_usb(c->ctx)) /* (it ends on the loop, later) */
			c->ctx->mship_job->usb = usb.v ? USB_YES : USB_NO;
	}
	explicit_bzero(codes, sizeof codes);
	gj_free(doc);
}

static void left_yet(struct loop *l, void *arg)
{
	(void)l;
	struct mship_job *j = arg;
	struct stat st;
	if (lstat(j->ctx->leaving, &st) == 0)
		return;
	char path[4200], err[300], *why = NULL;
	size_t n = 0;
	snprintf(path, sizeof path, "%s" MSOCK_FAILED_TAIL, j->ctx->leaving);
	if (safefile_read(path, 1024, &why, &n, err, sizeof err) == 0) {
		snprintf(j->text, WEB_MSHIP_OUT_MAX, "left mothership: it has no access any more. But not all was removed here (%.*s); the next start of the unit tries that again", (int)strcspn(why, "\n"), why);
		j->failed = true;
	} else {
		strcpy(j->text, "left mothership: its address, CA, this unit's key and certificate removed");
	}
	free(why);
	j->len = strlen(j->text);
	job_done(j);
}

static void not_left(struct loop *l, void *arg)
{
	(void)l;
	struct mship_job *j = arg;
	struct web_call *c = j->call;
	strcpy(j->text, "mothership has no access any more, but this unit's key and certificate are not removed yet: root's part of the console service (console-sync) did not answer; it goes on when that runs");
	j->timer = 0;
	j->late = true;
	j->call = NULL;
	if (c != NULL)
		web_resume(c, job_answer);
	job_free(j);
}

static int joined_remove(void *arg, char *err, size_t errlen)
{
	/* (one that cannot be removed: root says so, S70console) */
	(void)err;
	(void)errlen;
	const struct webd_ctx *ctx = ((struct mship_job *)arg)->ctx;
	const struct msetting_at at = settings_at(ctx);
	char why[600];
	unlink(ctx->joined);
	msetting_forget(&at);
	(void)pushsw_forget(ctx->state_dir, false, why, sizeof why);
	return 0;
}

/* From here on a power cut changes nothing any more: root's part is awaited. */
static void leave_wait(void *arg, int rc, const char *err)
{
	(void)rc;
	(void)err;
	struct mship_job *j = arg;
	struct loop *l = j->ctx->loop;
	j->saving = false;
	j->look = loop_timer(l, 200, true, left_yet, j);
	j->timer = loop_timer(l, j->ctx->uplink_ms > 0 ? j->ctx->uplink_ms : WEB_MSHIP_LEAVE_MS, false, not_left, j);
	if (j->look < 0 || j->timer < 0)
		not_left(l, j); /* no memory for the timers: it is under way all the same */
}

/* The leave by root (web_mship.h). */
static void leave_by_root(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	char err[600];
	struct stat st;
	char p[4200];
	if (!enrolled(ctx) && lstat(ctx->leaving, &st) != 0) {
		web_fail(c, 400, "this unit has not joined a mothership");
		return;
	}
	if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
		return;
	}
	struct mship_job *j = calloc(1, sizeof *j);
	if (j == NULL || (j->text = calloc(1, WEB_MSHIP_OUT_MAX + 64)) == NULL) {
		free(j);
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	snprintf(p, sizeof p, "%s" MSOCK_FAILED_TAIL, ctx->leaving);
	unlink(p); /* an earlier leave's */
	if (safefile_write(ctx->leaving, "", 0, 0600, 0, err, sizeof err) != 0) {
		free(j->text);
		free(j);
		web_fail(c, 500, err);
		return;
	}
	audit_record(ctx->audit, AUDIT_ADMIN, c->user, c->addr, "left mothership");
	j->ctx = ctx;
	j->out = -1;
	j->late = false;
	j->ended = true;
	ctx->mship_job = j;
	j->call = c;
	web_defer_with(c, job_gone, j);
	if (ctx->joined != NULL)
		save_record(j, joined_remove, leave_wait);
	else
		leave_wait(j, 0, "");
}

static void leave(struct web_call *c)
{
	if (busy(c))
		return;
	if (c->ctx->leaving != NULL)
		leave_by_root(c);
	else
		run_uplink(c, (const char *const[]){"leave", NULL}, NULL, "left mothership");
}

static void set_internet(struct web_call *c)
{
	struct gjd_bool on = {0};
	const struct gjd_field f[] = {{"on", GJD_PBOOL, &on}};
	struct gj *doc = NULL;
	char err[1200], rec[64];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_MSHIP_BODY_MAX, f, 1,
			     "struct { On *bool \"json:\\\"on\\\"\" }", "", &doc, err, sizeof err);
	if (st != 0) {
		web_fail(c, st, err);
	} else if (!on.set) {
		web_fail(c, 400, "\"on\" (true or false) is needed");
	} else if (!busy(c)) {
		const char *v = on.v ? "on" : "off";
		snprintf(rec, sizeof rec, "over the Internet: %s", v);
		run_uplink(c, (const char *const[]){"internet", v, NULL}, NULL, rec);
	}
	gj_free(doc);
}

static void policy_path(const struct webd_ctx *ctx, char *out, size_t outlen)
{
	safefile_join(out, outlen, ctx->state_dir, MPOLICY_FILE);
}

/* Go's policyJSON: a map, its keys sorted. */
static void reply_policy(struct web_call *c)
{
	char path[4096], err[1200];
	struct mpolicy p;
	policy_path(c->ctx, path, sizeof path);
	int rc = mpolicy_now(path, c->ctx->policy_held, &p, err, sizeof err);
	struct mpolicy lan = mpolicy_effective(&p, false), net = mpolicy_effective(&p, true);
	const struct msetting_at at = settings_at(c->ctx);
	char sys[MSET_VALUE], sys_err[1300], on[MSET_VALUE], on_err[1300], usb[MSET_VALUE], usb_err[1300], up[MSET_VALUE], up_err[1300];
	bool with_usb = has_usb(c->ctx);
	int src = msetting_now(&at, MSET_SYSTEMS, sys, sys_err, sizeof sys_err);
	int orc = msetting_now(&at, MSET_RESTART, on, on_err, sizeof on_err);
	int urc = with_usb ? msetting_now(&at, MSET_USB, usb, usb_err, sizeof usb_err) : 0;
	int prc = msetting_now(&at, MSET_UPDATES, up, up_err, sizeof up_err);
	const char *unsaved = rc > 0 ? err : src > 0 ? sys_err : orc > 0 ? on_err : urc > 0 ? usb_err : prc > 0 ? up_err : NULL;
	struct buf b = {0};
	buf_adds(&b, "{\"effective\":");
	mpolicy_json(&b, &lan, false);
	buf_adds(&b, ",\"effective_internet\":");
	mpolicy_json(&b, &net, false);
	if (rc < 0) {
		buf_adds(&b, ",\"error\":");
		gj_quote(&b, err, strlen(err));
	}
	buf_adds(&b, ",\"set\":");
	mpolicy_json(&b, &p, false);
	buf_addf(&b, ",\"switches\":{\"restart\":%s", strcmp(on, "on") == 0 ? "true" : "false");
	if (with_usb)
		buf_addf(&b, ",\"usb\":%s", strcmp(usb, "on") == 0 ? "true" : "false");
	buf_adds(&b, "}");
	if (orc < 0 || urc < 0 || prc < 0) { /* the last one's, as Go's */
		const char *bad = prc < 0 ? up_err : urc < 0 ? usb_err : on_err;
		buf_adds(&b, ",\"switches_error\":");
		gj_quote(&b, bad, strlen(bad));
	}
	buf_addf(&b, ",\"systems\":\"%s\",\"systems_effective\":\"%s\"", sys, sys[0] != '\0' ? sys : "none");
	if (src < 0) {
		buf_adds(&b, ",\"systems_error\":");
		gj_quote(&b, sys_err, strlen(sys_err));
	}
	buf_addf(&b, ",\"take-updates\":\"%s\"", up);
	if (unsaved != NULL) {
		buf_adds(&b, ",\"unsaved\":");
		gj_quote(&b, unsaved, strlen(unsaved));
	}
	if (with_usb && c->ctx->joined != NULL && enrolled(c->ctx) && !msetting_asked(c->ctx->state_dir, MSET_USB))
		buf_adds(&b, ",\"usb_ask\":true"); /* the page asks, beside the USB consoles */
	if (c->ctx->pushed != NULL) {
		buf_adds(&b, ",\"users\":");
		pushkeep_json(c->ctx->pushed, &b);
	}
	buf_adds(&b, "}");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* A policy on its way to the flash. What it lowers is in force from the request on (held in
 * RAM), however long the flash takes; what it raises, once it is saved. */
struct policy_save {
	struct web_save s;
	struct mpolicy p, was;
	int held;     /* mpolicy_hold's answer; -1: nothing was held for this */
	bool written; /* mpolicy_change has run: rc is its answer */
	int rc;
	char path[4096];
};

#define NOT_SAVED " (NOT SAVED)"

static int policy_write(struct web_save *s, char *err, size_t errlen)
{
	struct policy_save *m = (struct policy_save *)s;
	m->rc = mpolicy_change(m->path, s->ctx->policy_held, &m->p, err, errlen);
	m->written = true;
	return m->rc == 0 ? 0 : -1;
}

static void policy_record(struct audit *a, const struct mpolicy *p, const char *user, const char *addr,
			  const char *how)
{
	struct buf b = {0};
	mpolicy_words(&b, p);
	audit_record(a, AUDIT_ADMIN, user, addr, "mothership policy%s: %s", how, buf_str(&b));
	buf_free(&b);
}

static void policy_kept(struct web_save *s)
{
	policy_record(s->ctx->audit, &((struct policy_save *)s)->p, s->user, s->addr, "");
}

static void policy_failed(struct web_save *s, char *err, size_t errlen)
{
	struct policy_save *m = (struct policy_save *)s;
	if (m->written) {
		if (m->rc > 0) /* in force, but not kept: said as an error, which nobody overlooks */
			policy_record(s->ctx->audit, &m->p, s->user, s->addr, NOT_SAVED);
		return;
	}
	(void)err;
	(void)errlen;
	/* the change is not to be made (the session has ended, a restore): as it was before */
	char ignore[300];
	if (m->held == 0)
		unlink(s->ctx->policy_held);
	else if (m->held > 0)
		mpolicy_save(s->ctx->policy_held, &m->was, ignore, sizeof ignore);
}

static void policy_answer(struct web_call *c, struct web_save *s, bool ok)
{
	if (ok)
		reply_policy(c);
	else
		web_fail(c, s->fail, s->err);
}

static void policy_free(struct web_save *s)
{
	s->ctx->policy_saving = false;
	free(s);
}

static const struct web_save_ops policy_ops = {
	.write = policy_write, .kept = policy_kept, .failed = policy_failed, .free = policy_free, .answer = policy_answer};

static void put_policy(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	char err[1200];
	struct mpolicy p;
	if (c->req->body_len > WEB_MSHIP_BODY_MAX) {
		web_fail(c, 413, "too large");
		return;
	}
	if (mpolicy_parse_request(c->req->body, c->req->body_len, &p, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		return;
	}
	if (ctx->policy_saving) {
		web_fail(c, 409, "another change of the policy is being saved: try again in a moment");
		return;
	}
	/* No place among the saves: what it lowers is in force all the same, and saved when there
	 * is one (service.c, save_held). */
	if (!web_hold(c, WEB_HOLD_SAVE) || !saver_has_room(ctx->saver)) {
		struct mpolicy was;
		if (ctx->policy_held == NULL || mpolicy_hold(ctx->policy_held, &p, &was, err, sizeof err) < 0) {
			web_fail(c, 429, WEBD_BUSY_TEXT);
			return;
		}
		policy_record(ctx->audit, &p, c->user, c->addr, NOT_SAVED);
		mpolicy_not_saved(err, sizeof err, "other settings are being saved");
		web_fail(c, 429, err);
		return;
	}
	struct policy_save *m = calloc(1, sizeof *m);
	if (m == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	web_save_init(&m->s, &policy_ops, c, WEB_SAVE_ADMIN);
	m->p = p;
	policy_path(ctx, m->path, sizeof m->path);
	m->held = ctx->policy_held != NULL ? mpolicy_hold(ctx->policy_held, &p, &m->was, err, sizeof err) : -1;
	ctx->policy_saving = true;
	web_save(&m->s);
}

/* A setting beside the policy (msetting.h) on its way to the flash, as a policy is. */
struct setting_save {
	struct web_save s;
	enum msetting w;
	char value[MSET_VALUE];
	struct msetting_held was;
	bool written, no_mothership;
	int rc;
};

static int setting_write(struct web_save *s, char *err, size_t errlen)
{
	struct setting_save *m = (struct setting_save *)s;
	const struct msetting_at at = settings_at(s->ctx);
	m->rc = msetting_set(&at, m->w, m->value, err, errlen);
	m->no_mothership = m->rc < 0 && strcmp(err, MSET_NO_MOTHERSHIP) == 0;
	m->written = true;
	return m->rc == 0 ? 0 : -1;
}

static void setting_record(const struct web_save *s, enum msetting w, const char *value, const char *how)
{
	if (msettings[w].what != NULL)
		audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "mothership may %s%s: %s", msettings[w].what, how, value);
	else
		audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "mothership policy%s: %s %s", how, msettings[w].key,
			     value[0] != '\0' ? value : "(default: none)");
}

static void setting_kept(struct web_save *s)
{
	const struct setting_save *m = (struct setting_save *)s;
	setting_record(s, m->w, m->value, "");
}

static void setting_failed(struct web_save *s, char *err, size_t errlen)
{
	struct setting_save *m = (struct setting_save *)s;
	(void)err;
	(void)errlen;
	if (!m->written) { /* the change is not to be made: as it was before */
		const struct msetting_at at = settings_at(s->ctx);
		msetting_unhold(&at, m->w, &m->was);
	} else if (m->rc > 0) {
		setting_record(s, m->w, m->value, NOT_SAVED);
	} else if (m->no_mothership) {
		s->fail = 409;
	}
}

static const struct web_save_ops setting_ops = {
	.write = setting_write, .kept = setting_kept, .failed = setting_failed, .free = policy_free, .answer = policy_answer};

static void put_setting(struct web_call *c, enum msetting w, const char *value)
{
	struct webd_ctx *ctx = c->ctx;
	const struct msetting_at at = settings_at(ctx);
	if (ctx->policy_saving) {
		web_fail(c, 409, "another change of the policy is being saved: try again in a moment");
		return;
	}
	struct setting_save *m = calloc(1, sizeof *m);
	if (m == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	web_save_init(&m->s, &setting_ops, c, WEB_SAVE_ADMIN);
	m->w = w;
	snprintf(m->value, sizeof m->value, "%s", value);
	msetting_hold(&at, w, value, &m->was);
	if (!web_hold(c, WEB_HOLD_SAVE) || !saver_has_room(ctx->saver)) {
		if (m->was.ours) { /* in force all the same, and saved when there is a place (service.c) */
			char err[600];
			setting_record(&m->s, w, value, NOT_SAVED);
			mpolicy_not_saved(err, sizeof err, "other settings are being saved");
			web_fail(c, 429, err);
		} else {
			web_fail(c, 429, WEBD_BUSY_TEXT);
		}
		free(m);
		return;
	}
	ctx->policy_saving = true;
	web_save(&m->s);
}

static void put_systems(struct web_call *c)
{
	struct gjd_str v = {0};
	const struct gjd_field f[] = {{"systems", GJD_PSTR, &v}};
	struct gj *doc = NULL;
	char err[1200];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_MSHIP_BODY_MAX, f, 1,
			     "struct { Systems *string \"json:\\\"systems\\\"\" }", "", &doc, err, sizeof err);
	if (st != 0)
		web_fail(c, st, err);
	else if (!v.set)
		web_fail(c, 400, "not a request this takes: {\"systems\": none, watch, use, manage or \"\"}");
	else if (!netcfg_offered(c->ctx->offers, "mship-systems"))
		web_fail(c, 409, "this unit does not offer its systems to a mothership");
	else if (msetting_valid(MSET_SYSTEMS, v.s, err, sizeof err) != 0)
		web_fail(c, 400, err);
	else
		put_setting(c, MSET_SYSTEMS, v.s);
	gj_free(doc);
}

static void put_switch(struct web_call *c, enum msetting w)
{
	struct gjd_bool on = {0};
	const struct gjd_field f[] = {{"on", GJD_PBOOL, &on}};
	struct gj *doc = NULL;
	char err[1200];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_MSHIP_BODY_MAX, f, 1,
			     "struct { On *bool \"json:\\\"on\\\"\" }", "", &doc, err, sizeof err);
	gj_free(doc);
	if (st != 0)
		web_fail(c, st, err);
	else if (!on.set)
		web_fail(c, 400, "not a request this takes: {\"on\": true or false}");
	else if (w == MSET_USB && !has_usb(c->ctx))
		web_fail(c, 409, NO_USB);
	else
		put_setting(c, w, on.v ? "on" : "off");
}

static void put_restart(struct web_call *c)
{
	put_switch(c, MSET_RESTART);
}

static void put_usb(struct web_call *c)
{
	put_switch(c, MSET_USB);
}

/* The switch for people from mothership on its way (pushkeep.h). */
struct users_set {
	struct web_save s; /* who asked: for web_save_allowed alone */
	enum pushsw_level level;
	bool refused; /* by web_save_allowed */
	bool kept;
};

static void users_reply(struct web_call *c)
{
	struct users_set *u = c->arg;
	if (u->kept)
		reply_policy(c);
	else
		web_fail(c, u->s.fail, u->s.err);
	free(u);
}

static void users_gone(void *arg)
{
	((struct users_set *)arg)->s.call = NULL;
}

/* Whether he still may: his session, his right and the store may have changed since he asked. */
static bool users_allowed(void *arg)
{
	struct users_set *u = arg;
	return !(u->refused = web_save_allowed(&u->s, u->s.err, sizeof u->s.err) != 0);
}

static void users_done(void *arg, const char *err)
{
	struct users_set *u = arg;
	struct web_call *c = u->s.call;
	u->kept = err == NULL;
	if (u->kept) {
		audit_record(u->s.ctx->audit, AUDIT_ADMIN, u->s.user, u->s.addr, "people from mothership may log in: %s", pushsw_word(u->level));
	} else if (!u->refused) {
		u->s.fail = 409;
		snprintf(u->s.err, sizeof u->s.err, "%s", err);
	}
	u->s.call = NULL;
	if (c != NULL)
		web_resume(c, users_reply);
	else
		free(u);
}

static void put_users(struct web_call *c)
{
	struct gjd_str level = {0}, print = {0};
	const struct gjd_field f[] = {{"level", GJD_STR, &level}, {"fingerprint", GJD_STR, &print}};
	struct gj *doc = NULL;
	struct users_set *u = NULL;
	char err[1200];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_MSHIP_BODY_MAX, f, 2,
			     "struct { Level string \"json:\\\"level\\\"\"; Fingerprint string \"json:\\\"fingerprint\\\"\" }", "", &doc, err, sizeof err);
	int lv = st == 0 ? pushsw_level(level.s) : -1;
	if (st != 0)
		web_fail(c, st, err);
	else if (c->ctx->pushed == NULL)
		web_fail(c, 409, PUSHKEEP_OFF);
	else if (lv < 0)
		web_fail(c, 409, PUSHSW_WHICH);
	else if (!web_hold(c, WEB_HOLD_SAVE))
		web_fail(c, 429, WEBD_BUSY_TEXT);
	else if ((u = calloc(1, sizeof *u)) == NULL)
		web_fail(c, 500, safefile_errstr(ENOMEM));
	if (u != NULL) {
		web_save_init(&u->s, NULL, c, WEB_SAVE_ADMIN);
		u->level = (enum pushsw_level)lv;
		web_defer_with(c, users_gone, u);
		c->late = WEB_SAVE_LATE;
		pushkeep_set(c->ctx->pushed, u->level, print.s, users_allowed, users_done, u);
	}
	gj_free(doc);
}

static void put_updates(struct web_call *c)
{
	struct gjd_str v = {0};
	const struct gjd_field f[] = {{"value", GJD_PSTR, &v}};
	struct gj *doc = NULL;
	char err[1200];
	int st = gjd_request(c->req->body, c->req->body_len, WEB_MSHIP_BODY_MAX, f, 1,
			     "struct { Value *string \"json:\\\"value\\\"\" }", "", &doc, err, sizeof err);
	if (st != 0)
		web_fail(c, st, err);
	else if (!v.set)
		web_fail(c, 400, "not a request this takes: {\"value\": off, once or on}");
	else if (msetting_valid(MSET_UPDATES, v.s, err, sizeof err) != 0)
		web_fail(c, 400, err);
	else
		put_setting(c, MSET_UPDATES, v.s);
	gj_free(doc);
}

const struct web_route web_mship_routes[] = {
	{"GET", "/api/mothership", WRAP_ADMIN, false, 0, get_mothership, 0},
	{"POST", "/api/mothership/join", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, join, 0},
	{"POST", "/api/mothership/leave", WRAP_ADMIN, false, 0, leave, 0},
	{"POST", "/api/mothership/internet", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, set_internet, 0},
	{"GET", "/api/mothership/policy", WRAP_ADMIN, false, 0, reply_policy, 0},
	{"PUT", "/api/mothership/policy", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, put_policy, 0},
	{"PUT", "/api/mothership/systems", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, put_systems, 0},
	{"PUT", "/api/mothership/restart", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, put_restart, 0},
	{"PUT", "/api/mothership/usb", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, put_usb, 0},
	{"PUT", "/api/mothership/users", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, put_users, 0},
	{"PUT", "/api/mothership/take-updates", WRAP_ADMIN, false, WEB_MSHIP_ROUTE_MAX, put_updates, 0},
};
const int web_mship_nroutes = (int)(sizeof web_mship_routes / sizeof web_mship_routes[0]);
