/* SPDX-License-Identifier: GPL-2.0-only */
/* mupdate: see mupdate.h. The model is console/internal/mupdate/mupdate.go, with its texts. */
#include "mupdate.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "audit.h"
#include "fwhelper.h"
#include "mpolicy.h"
#include "msetting.h"
#include "power.h"
#include "safefile.h"
#include "saver.h"
#include "upsmgr.h"
#include "web_power.h"
#include "web_update.h"

#define ENDS 8
#define WHY 400
#define SOON_MS 100
#define HOLDS_MS 30000 /* before the flash is asked about again, when that failed */
#define POLICY_UPDATES 2 /* updates' place among mpolicy_keys */

enum st { TAKING, READY, AGAIN, ASKED_TRIAL, TRIAL_OK, ASKED_FINAL, DONE, FELL_BACK, FAILED, DROPPED, NSTATES };
static const char *const names[NSTATES] = {"taking", "ready", "again", "asked-trial", "trial-ok", "asked-final",
					   "done", "fell-back", "failed", "dropped"};

struct end {
	char id[33];
	unsigned char st;
	char why[WHY];
};

/* update-job.json */
struct file {
	bool job; /* there is one; what follows is it */
	char id[33], label[MUPDATE_LABEL + 1], sha[65], by[64], whose[MSET_ID], boot[40], why[WHY];
	long long size;
	enum st st;
	bool bound; /* "once" is this job's: a step was asked for */
	bool spent; /* "once" was turned off for the step asked for */
	bool tried; /* its trial on this unit went well */
	char litter[65]; /* the sum of a dropped job's image, still to be deleted from the drive */
	int nends;
	struct end ends[ENDS]; /* the last ones, the oldest first */
};

enum once { KEEP, SPEND, UNSPEND };

struct mupdate;
typedef void (*then_fn)(struct mupdate *u, const char *err);

struct wait {
	struct wait *next;
	enum mupdate_op op;
	char user[64], id[33], label[4 * MUPDATE_LABEL], kind[16], sha[65], step[8];
	long long size;
	int nparts;
	bool idle;
	bool here; /* an administrator's of the unit, not a mothership's */
	mupdate_fn fn;
	void *arg;
};

struct mupdate {
	struct loop *l;
	struct webd_ctx *web;
	const struct msetting_at *settings;
	const char *policy, *held;
	void (*log)(const char *line);
	char path[PATH_MAX];
	int64_t tick, soon;
	struct file f; /* as it is on the flash */
	/* a change of it on its way there */
	struct saver_job job;
	bool saving;
	struct file next;
	enum once once;
	then_fn then;
	bool off;     /* "once" could not be put back */
	int64_t rest; /* no change of the unit's own before this, as the last could not be saved */
	/* what is asked */
	struct wait *first, *cur; /* cur: being done, with changes or root's helper in between */
	char err[WHY];
	bool mine; /* the job was taken by this run of the service, and its image may come */
	bool taking; /* it comes now */
	mupdate_fn tfn;
	void *targ;
	bool went; /* cur's step was told to go on */
	int64_t clean_at; /* not before this again */
	bool cleaning;    /* the image of a dropped job is being deleted: an offer waits for that */
	int64_t holds_at; /* when root is asked again how the step stands */
	struct web_update_job take, step, other;
};

static void run(struct mupdate *u);

static bool ended(enum st s)
{
	return s >= DONE;
}

/* ---- the unit ---- */

static void line_of(const char *dir, const char *name, char *out, size_t size)
{
	char path[PATH_MAX], *data = NULL;
	size_t len = 0;
	out[0] = '\0';
	safefile_join(path, sizeof path, dir, name);
	if (safefile_read(path, 1024, &data, &len, NULL, 0) != 0)
		return;
	snprintf(out, size, "%.*s", (int)strcspn(data, "\n"), data);
	free(data);
}

static const char *root(const struct mupdate *u)
{
	return u->web->sys_root != NULL && u->web->sys_root[0] != '\0' ? u->web->sys_root : "/";
}

static const char *boot_id(const struct mupdate *u, char out[40])
{
	line_of(root(u), "proc/sys/kernel/random/boot_id", out, 40);
	return out;
}

/* What runs, S00second's word: flash, failover, trial, net or usb. */
static const char *running(const struct mupdate *u, char out[16])
{
	line_of(u->web->update_run != NULL ? u->web->update_run : FW_RUN, "image-running", out, 16);
	return out;
}

/* boot-confirm's mark alone says it. */
static bool confirmed(const struct mupdate *u)
{
	char path[PATH_MAX];
	struct stat st;
	safefile_join(path, sizeof path, u->web->update_run != NULL ? u->web->update_run : FW_RUN, "boot-confirmed");
	return lstat(path, &st) == 0;
}

/* Why a mothership may not bring updates now, NULL if it may; once: for this one only. sure: false
 * when that could not be read. */
static const char *not_allowed(const struct mupdate *u, bool *once, bool *sure)
{
	char v[MSET_VALUE], ignore[1300];
	struct mpolicy p;
	*once = false;
	*sure = msetting_now(u->settings, MSET_UPDATES, v, ignore, sizeof ignore) >= 0;
	if (!*sure || strcmp(v, "off") == 0)
		return MUPDATE_NOT_ALLOWED;
	*sure = mpolicy_now(u->policy, u->held, &p, ignore, sizeof ignore) >= 0;
	p = mpolicy_effective(&p, true);
	if (!*sure || strcmp(p.v[POLICY_UPDATES], "on") != 0)
		return MUPDATE_NO_POLICY;
	*once = strcmp(v, "once") == 0;
	return NULL;
}

bool mupdate_allowed(const struct mupdate *u)
{
	bool once, sure;
	return not_allowed(u, &once, &sure) == NULL;
}

__attribute__((format(printf, 2, 3)))
static void logf_(struct mupdate *u, const char *fmt, ...)
{
	char t[1300];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(t, sizeof t, fmt, ap);
	va_end(ap);
	u->log(t);
}

__attribute__((format(printf, 4, 5)))
static void record(struct mupdate *u, const char *user, bool here, const char *fmt, ...)
{
	char who[100], t[900];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(t, sizeof t, fmt, ap);
	va_end(ap);
	snprintf(who, sizeof who, "%s%s", user, here ? "" : " via mothership");
	audit_event(u->web->audit, who, "", "%s: %s", who, t);
}

/* ---- the file ---- */

static void encode(const struct file *f, struct buf *b)
{
	buf_adds(b, "{");
	if (f->job) {
		buf_addf(b, "\"job\":{\"id\":\"%s\",\"label\":", f->id);
		gj_quote(b, f->label, strlen(f->label));
		buf_addf(b, ",\"parts\":[{\"kind\":\"image\",\"size\":%lld,\"sha256\":\"%s\"}],\"state\":\"%s\",\"why\":", f->size,
			 f->sha, names[f->st]);
		gj_quote(b, f->why, strlen(f->why));
		buf_adds(b, ",\"by\":");
		gj_quote(b, f->by, strlen(f->by));
		buf_addf(b, ",\"for\":\"%s\",\"boot\":\"%s\",\"bound\":%s,\"spent\":%s,\"tried\":%s},", f->whose, f->boot,
			 f->bound ? "true" : "false", f->spent ? "true" : "false", f->tried ? "true" : "false");
	}
	buf_addf(b, "\"litter\":\"%s\",\"ends\":[", f->litter);
	for (int i = 0; i < f->nends; i++) {
		buf_addf(b, "%s{\"id\":\"%s\",\"state\":\"%s\",\"why\":", i > 0 ? "," : "", f->ends[i].id, names[f->ends[i].st]);
		gj_quote(b, f->ends[i].why, strlen(f->ends[i].why));
		buf_adds(b, "}");
	}
	buf_adds(b, "]}\n");
}

static const struct gj *member(const struct gj *o, const char *name)
{
	for (const struct gj *m = o != NULL && o->type == GJ_OBJECT ? o->child : NULL; m != NULL; m = m->next)
		if (strcmp(m->key, name) == 0)
			return m;
	return NULL;
}

/* o's text name into out; false: there is none, or it does not fit. */
static bool text_of(const struct gj *o, const char *name, char *out, size_t size)
{
	const struct gj *m = member(o, name);
	if (m == NULL || m->type != GJ_STRING || m->len >= size || strlen(m->s) != m->len)
		return false;
	memcpy(out, m->s, m->len + 1);
	return true;
}

static bool yes(const struct gj *o, const char *name)
{
	const struct gj *m = member(o, name);
	return m != NULL && m->type == GJ_TRUE;
}

static bool state_of(const struct gj *o, enum st *st)
{
	char s[16];
	if (!text_of(o, "state", s, sizeof s))
		return false;
	for (int i = 0; i < NSTATES; i++)
		if (strcmp(s, names[i]) == 0) {
			*st = (enum st)i;
			return true;
		}
	return false;
}

static bool valid_id(const char *s)
{
	return strlen(s) == 32 && strspn(s, "0123456789abcdef") == 32;
}

static bool valid_label(const char *s)
{
	for (const char *c = s; *c != '\0'; c++)
		if ((unsigned char)*c < ' ' || *c == 0x7f)
			return false;
	return strlen(s) <= MUPDATE_LABEL && strstr(s, "\xef\xbf\xbd") == NULL;
}

static bool decode(const char *data, size_t len, struct file *f)
{
	struct gj *doc = NULL;
	char err[300];
	bool ok = false;
	int64_t n;
	enum st st;
	if (gj_parse(data, len, &doc, err, sizeof err) != 0)
		return false;
	const struct gj *j = member(doc, "job"), *ends = member(doc, "ends");
	if (doc->type != GJ_OBJECT || !text_of(doc, "litter", f->litter, sizeof f->litter) ||
	    (f->litter[0] != '\0' && !fw_valid_sha(f->litter)) || ends == NULL || ends->type != GJ_ARRAY)
		goto out;
	for (const struct gj *e = ends->child; e != NULL && f->nends < ENDS; e = e->next) {
		struct end *to = &f->ends[f->nends++];
		if (!text_of(e, "id", to->id, sizeof to->id) || !state_of(e, &st) || !text_of(e, "why", to->why, sizeof to->why))
			goto out;
		to->st = (unsigned char)st;
	}
	if (j != NULL) {
		const struct gj *parts = member(j, "parts"), *p = parts != NULL && parts->type == GJ_ARRAY ? parts->child : NULL;
		const struct gj *size = member(p, "size");
		if (!text_of(j, "id", f->id, sizeof f->id) || !valid_id(f->id) || !text_of(j, "label", f->label, sizeof f->label) ||
		    !valid_label(f->label) || !text_of(p, "sha256", f->sha, sizeof f->sha) || !fw_valid_sha(f->sha) ||
		    size == NULL || size->type != GJ_NUMBER || gj_int(size, 1, FW_IMAGE_MAX, &n) != 0 ||
		    !state_of(j, &f->st) || !text_of(j, "why", f->why, sizeof f->why) || !text_of(j, "by", f->by, sizeof f->by) ||
		    !text_of(j, "for", f->whose, sizeof f->whose) || f->whose[0] == '\0' ||
		    !text_of(j, "boot", f->boot, sizeof f->boot) || f->boot[0] == '\0')
			goto out;
		f->size = n;
		f->bound = yes(j, "bound");
		f->spent = yes(j, "spent");
		f->tried = yes(j, "tried");
		f->job = true;
	}
	ok = true;
out:
	gj_free(doc);
	return ok;
}

/* At the start, before the loop runs. A damaged file is no job, and turns "once" off: it is not
 * known what it was used for. */
static void load(struct mupdate *u)
{
	char *data = NULL, err[600] = "it is no job", v[MSET_VALUE];
	size_t len = 0;
	int rc = safefile_read(u->path, 16384, &data, &len, err, sizeof err);
	if (rc != 0 && errno == ENOENT)
		return;
	if (rc != 0 || !decode(data, len, &u->f)) {
		memset(&u->f, 0, sizeof u->f);
		logf_(u, "the update from mothership (%s) cannot be read: %s: it is forgotten", u->path, err);
		msetting_now(u->settings, MSET_UPDATES, v, NULL, 0);
		if (strcmp(v, "once") != 0 || msetting_set(u->settings, MSET_UPDATES, "off", err, sizeof err) >= 0)
			unlink(u->path); /* else it stays: the next start tries again */
	}
	free(data);
}

/* ---- a change ---- */

static int change_write(void *arg, char *err, size_t errlen)
{
	struct mupdate *u = arg;
	char why[600];
	if (u->once == SPEND && msetting_spend(u->settings, u->next.id, why, sizeof why) != 0) {
		snprintf(err, errlen, "the unit could not turn off its setting for one update: %s", why);
		return -1;
	}
	struct buf b = {0};
	encode(&u->next, &b);
	int rc = b.oom ? -1 : mpolicy_write_owned(u->path, b.p, b.len, why, sizeof why);
	if (rc != 0) {
		snprintf(err, errlen, "the unit could not save where it is with the update: %s", b.oom ? safefile_errstr(ENOMEM) : why);
		if (u->once == SPEND)
			msetting_unspend(u->settings, u->next.id, why, sizeof why);
	} else if (u->once == UNSPEND && msetting_unspend(u->settings, u->next.id, why, sizeof why) != 0) {
		u->off = true; /* (told by the loop) */
	}
	buf_free(&b);
	return rc != 0 ? -1 : 0;
}

static void change_done(void *arg, int rc, const char *err)
{
	struct mupdate *u = arg;
	then_fn then = u->then;
	u->saving = false;
	u->rest = rc == 0 ? 0 : loop_now_ms(u->l) + HOLDS_MS;
	if (u->off)
		logf_(u, "updates from mothership, taken once, could not be put back: they are off");
	u->off = false;
	if (rc != 0) {
		logf_(u, "the update from mothership: %s", err);
	} else {
		const struct file *n = &u->next;
		if (n->id[0] != '\0' && ended(n->st) && (!ended(u->f.st) || strcmp(u->f.id, n->id) != 0))
			record(u, n->by, false, "the update to \"%s\" (%s) has ended: %s%s%s", n->label, n->id, names[n->st],
			       n->why[0] != '\0' ? ": " : "", n->why);
		u->f = *n;
	}
	if (then != NULL)
		then(u, rc == 0 ? NULL : err);
	run(u);
}

/* u->next, made by the caller from u->f, to the flash; then is told. Written with the start it is of,
 * but for keep_boot. */
static void change(struct mupdate *u, enum once once, bool keep_boot, then_fn then)
{
	if (u->next.job && !keep_boot)
		boot_id(u, u->next.boot);
	u->once = once;
	u->then = then;
	u->saving = true;
	if (!saver_has_room(u->web->saver)) {
		u->saving = false;
		u->rest = loop_now_ms(u->l) + HOLDS_MS;
		if (then != NULL)
			then(u, "the unit could not save where it is with the update: other settings are being saved");
		return;
	}
	u->job = (struct saver_job){.write = change_write, .done = change_done, .arg = u};
	saver_put(u->web->saver, &u->job);
}

static void ends_add(struct file *f, const char *id, enum st st, const char *why)
{
	int n = 0;
	for (int i = 0; i < f->nends; i++)
		if (strcmp(f->ends[i].id, id) != 0)
			f->ends[n++] = f->ends[i];
	if (n == ENDS) {
		memmove(f->ends, f->ends + 1, (ENDS - 1) * sizeof f->ends[0]);
		n--;
	}
	snprintf(f->ends[n].id, sizeof f->ends[n].id, "%s", id);
	f->ends[n].st = (unsigned char)st;
	snprintf(f->ends[n].why, sizeof f->ends[n].why, "%s", why);
	f->nends = n + 1;
}

static void stop_image(struct mupdate *u, const char *why)
{
	if (!u->taking)
		return;
	mupdate_fn fn = u->tfn;
	u->taking = false;
	web_update_give_up(u->web);
	if (fn != NULL)
		fn(u->targ, why, "");
}

/* The job's end, which ends a "once" that is bound to it. forget: the job is held no longer. */
static void ends_so(struct mupdate *u, enum st st, const char *why, bool forget, then_fn then)
{
	char v[MSET_VALUE];
	u->next = u->f;
	u->next.st = st;
	u->next.job = !forget;
	snprintf(u->next.why, sizeof u->next.why, "%s", why);
	ends_add(&u->next, u->f.id, st, why);
	if (st == DROPPED && u->f.st != AGAIN)
		memcpy(u->next.litter, u->f.sha, sizeof u->next.litter);
	msetting_now(u->settings, MSET_UPDATES, v, NULL, 0);
	change(u, u->f.bound && !u->f.spent && strcmp(v, "once") == 0 ? SPEND : KEEP, false, then);
	stop_image(u, "the update was dropped");
}

static void end(struct mupdate *u, enum st st, const char *why, then_fn then)
{
	ends_so(u, st, why, false, then);
}

static void becomes(struct mupdate *u, enum st st, const char *why)
{
	u->next = u->f;
	u->next.st = st;
	snprintf(u->next.why, sizeof u->next.why, "%s", why);
	change(u, KEEP, false, NULL);
}

/* Back to where it was before a step that did not come about. */
static void undo(struct mupdate *u, const char *why, then_fn then)
{
	bool spent = u->f.spent;
	u->next = u->f;
	u->next.st = u->f.tried ? TRIAL_OK : READY;
	u->next.spent = false;
	snprintf(u->next.why, sizeof u->next.why, "%s", why);
	record(u, u->f.by, false, "no restart into the update \"%s\" (%s): %s", u->f.label, u->f.id, why);
	change(u, spent ? UNSPEND : KEEP, false, then);
}

/* What came of a step that was told to go on and has not ended in a restart, as root's helper noted it:
 * the service may have been stopped for it. */
static void settle(struct mupdate *u, const char *said, then_fn then)
{
	char step[16], sha[70], why[WHY];
	web_update_value(u->web, "step", step, sizeof step);
	web_update_value(u->web, "step_sha", sha, sizeof sha);
	web_update_value(u->web, "failed", why, sizeof why);
	bool of = strcmp(sha, u->f.sha) == 0;
	if (said != NULL)
		snprintf(why, sizeof why, "%s", said);
	else if (!of)
		snprintf(why, sizeof why, "the unit's update helper did not take it up");
	if (of && strcmp(step, "unsure") == 0) {
		end(u, FAILED, FW_NO_WHOLE, then);
	} else if (of && strcmp(step, "written") == 0) {
		if (strcmp(u->f.why, why) == 0) {
			if (then != NULL)
				then(u, NULL);
			return;
		}
		u->next = u->f;
		snprintf(u->next.why, sizeof u->next.why, "%s", why);
		change(u, KEEP, true, then);
	} else {
		undo(u, why, then);
	}
}

/* ---- what has become of the job since ---- */

static void littered(void *arg, int status, const char *text)
{
	struct mupdate *u = arg;
	u->cleaning = false;
	if (status != 0) {
		u->clean_at = loop_now_ms(u->l) + HOLDS_MS;
		logf_(u, "the image of a dropped update is still on the internal USB drive: %s", text);
		return; /* tried again later */
	}
	if (u->saving)
		return;
	u->next = u->f;
	u->next.litter[0] = '\0';
	change(u, KEEP, true, NULL);
}

static void held_there(void *arg, int status, const char *text)
{
	struct mupdate *u = arg;
	if (u->saving || !u->f.job || u->f.st != ASKED_FINAL)
		return;
	if (status != 0)
		u->holds_at = loop_now_ms(u->l) + HOLDS_MS;
	else if (strcmp(text, "yes") == 0)
		end(u, DONE, "", NULL);
	else
		end(u, FELL_BACK, "the version before is running: the new one did not start well, or the power went before it was started", NULL);
}

static void unconfirmed(struct mupdate *u)
{
	if (u->f.why[0] != '\0')
		return;
	u->next = u->f;
	snprintf(u->next.why, sizeof u->next.why, "it has started and is not confirmed yet");
	change(u, KEEP, true, NULL);
}

/* A step was asked for, and what it was asked of runs no more, or still does. */
static void look_asked(struct mupdate *u, bool same)
{
	char run_[16], step[16], line[120], err[300];
	const bool trial = u->f.st == ASKED_TRIAL;
	if (same) {
		if (u->cur != NULL && u->went)
			return; /* its own end is told */
		if (loop_now_ms(u->l) < u->holds_at)
			return;
		web_update_look(u->web);
		if (!web_update_looked(u->web))
			return;
		u->holds_at = loop_now_ms(u->l) + HOLDS_MS;
		web_update_value(u->web, "step", step, sizeof step);
		if (strcmp(step, "going") != 0 && strcmp(step, "down") != 0)
			settle(u, NULL, NULL);
		return;
	}
	running(u, run_);
	if (run_[0] == '\0')
		return;
	if (trial) {
		if (strcmp(run_, "trial") != 0) {
			end(u, FAILED, "the trial did not start well", NULL);
		} else if (confirmed(u)) {
			u->next = u->f;
			u->next.tried = true;
			u->next.st = TRIAL_OK;
			u->next.why[0] = '\0';
			change(u, KEEP, false, NULL);
		} else {
			unconfirmed(u);
		}
	} else if (strcmp(run_, "flash") != 0) {
		held_there(u, 0, "no");
	} else if (!confirmed(u)) {
		unconfirmed(u);
	} else if (loop_now_ms(u->l) >= u->holds_at && !web_update_busy(u->web)) {
		u->other = (struct web_update_job){.over = held_there, .arg = u};
		snprintf(line, sizeof line, "holds %lld %s", u->f.size, u->f.sha);
		(void)web_update_ask(u->web, WEB_UPDATE_HOLDS, line, -1, 0, &u->other, err, sizeof err);
	}
}

/* The unit has left the mothership the job is from, or joined anew. */
static bool left(const struct mupdate *u)
{
	char id[MSET_ID];
	struct stat st;
	return (lstat(u->path, &st) != 0 && errno == ENOENT) || !msetting_joined(u->settings->dir, id) ||
	       strcmp(id, u->f.whose) != 0;
}

/* The unit's or the service's restart, an administrator's change. Nothing while something is on its way. */
static void look(struct mupdate *u)
{
	char boot[40], sha[70], err[300], line[200];
	bool once, sure;
	if (u->saving || (u->cur != NULL && !u->went) || loop_now_ms(u->l) < u->rest)
		return;
	if (u->f.litter[0] != '\0' && loop_now_ms(u->l) >= u->clean_at && !web_update_busy(u->web)) {
		u->other = (struct web_update_job){.over = littered, .arg = u};
		snprintf(line, sizeof line, "drop %s %s mothership", u->f.litter, u->f.by[0] != '\0' ? u->f.by : "-");
		u->cleaning = web_update_ask(u->web, WEB_UPDATE_DROP, line, -1, 0, &u->other, err, sizeof err) == 0;
	}
	if (!u->f.job)
		return;
	if (left(u)) {
		stop_image(u, "the update was dropped");
		memset(&u->next, 0, sizeof u->next);
		if (!ended(u->f.st))
			memcpy(u->next.litter, u->f.sha, sizeof u->next.litter);
		change(u, KEEP, false, NULL);
		return;
	}
	if (ended(u->f.st) || boot_id(u, boot)[0] == '\0')
		return;
	const bool same = strcmp(boot, u->f.boot) == 0;
	if (u->f.st == ASKED_TRIAL || u->f.st == ASKED_FINAL) {
		look_asked(u, same);
		return;
	}
	const char *why = not_allowed(u, &once, &sure);
	/* (A trial that went well has been the job's own: "once" is still on for it.) */
	if (why != NULL && sure) {
		end(u, DROPPED, why, NULL);
		return;
	}
	if (u->f.st == TAKING) {
		if (!u->mine)
			becomes(u, AGAIN, "the unit has started again while the image came");
		return;
	}
	if (u->f.st == AGAIN)
		return;
	/* What is on the drive: root's word, since this service or the page's last update. */
	if (!web_update_looked(u->web)) {
		if (!web_update_busy(u->web))
			web_update_look(u->web);
		return;
	}
	web_update_value(u->web, "drive", sha, sizeof sha);
	if (strcmp(sha, "yes") != 0)
		return; /* not in use (yet): a step says so */
	web_update_value(u->web, "next_sha", sha, sizeof sha);
	if (strcmp(sha, u->f.sha) == 0)
		return;
	web_update_value(u->web, "second_sha", sha, sizeof sha);
	if (strcmp(sha, u->f.sha) == 0)
		end(u, DROPPED, "the unit was restarted into the new version by hand", NULL);
	else if (same)
		end(u, DROPPED, "the image on the internal USB drive was changed by hand", NULL);
	else
		becomes(u, AGAIN, "the image is not on the internal USB drive any more");
}

/* ---- what is asked ---- */

static void wait_free(struct wait *w)
{
	free(w);
}

/* cur has its answer. */
static void answer(struct mupdate *u, const char *err)
{
	struct wait *w = u->cur;
	struct buf b = {0};
	u->cur = NULL;
	u->went = false;
	if (w == NULL)
		return;
	if (err == NULL && w->op == MUP_DROP)
		mupdate_said(u, w->id, &b);
	if (w->fn != NULL)
		w->fn(w->arg, err, b.len > 0 && !b.oom ? buf_str(&b) : "");
	buf_free(&b);
	wait_free(w);
}

static void offered(struct mupdate *u, const char *err)
{
	if (err == NULL) {
		u->mine = true;
		record(u, u->f.by, false, "an update to \"%s\" (%s) is offered and taken: the image's SHA-256 is %s", u->f.label, u->f.id, u->f.sha);
	}
	answer(u, err);
}

static void offer(struct mupdate *u, const struct wait *w)
{
	bool once, sure, bound = false;
	char v[16], boot[40];
	const char *why = NULL;
	struct file *f = &u->f;
	if (!valid_id(w->id))
		why = "the job has no id";
	else if (!valid_label(w->label))
		why = "the update's name is not one";
	else if (w->nparts != 1 || strcmp(w->kind, "image") != 0)
		why = "this unit takes one image";
	else if (!fw_valid_sha(w->sha) || w->size < 4 || w->size > FW_IMAGE_MAX)
		why = "the image's size or SHA-256 is not one";
	if (why != NULL || (why = not_allowed(u, &once, &sure)) != NULL || (why = upsmgr_on_battery(u->web->ups)) != NULL) {
		answer(u, why);
		return;
	}
	web_update_value(u->web, "drive", v, sizeof v);
	if (!confirmed(u))
		why = FW_NOT_SOUND;
	else if (strcmp(v, "yes") != 0)
		why = FW_NO_DRIVE;
	else if (boot_id(u, boot)[0] == '\0')
		why = "the unit cannot tell its starts apart";
	for (int i = 0; i < f->nends && why == NULL; i++)
		if (strcmp(f->ends[i].id, w->id) == 0)
			why = "this update has ended here already";
	u->next = *f;
	if (why == NULL && f->job && !ended(f->st)) {
		const bool same = strcmp(f->id, w->id) == 0;
		if (u->taking)
			why = WEB_UPDATE_BUSY;
		else if (same && (strcmp(f->sha, w->sha) != 0 || f->size != w->size))
			why = "this update had another image before";
		else if (f->st == ASKED_FINAL || f->st == ASKED_TRIAL)
			why = "a restart into another image has been asked for already";
		else if (same && (f->st == READY || f->st == TRIAL_OK))
			why = "the unit has this image already";
		else if (!same && f->bound && once)
			why = "this unit takes one update, and that is another";
		else if (!same)
			ends_add(&u->next, f->id, DROPPED, "another update came");
		bound = same && f->bound;
	}
	if (why != NULL) {
		answer(u, why);
		return;
	}
	struct file *n = &u->next;
	n->job = true;
	n->st = TAKING;
	n->why[0] = '\0';
	n->bound = bound;
	n->spent = n->tried = false;
	n->size = w->size;
	n->litter[0] = '\0'; /* what is on the drive gives way to the new image */
	snprintf(n->id, sizeof n->id, "%s", w->id);
	snprintf(n->label, sizeof n->label, "%.*s", MUPDATE_LABEL, w->label);
	snprintf(n->sha, sizeof n->sha, "%s", w->sha);
	snprintf(n->by, sizeof n->by, "%s", w->user);
	msetting_joined(u->settings->dir, n->whose);
	change(u, KEEP, false, offered);
}

/* ---- a step ---- */

static const char *busy_with_people(const struct mupdate *u, const struct wait *w, char out[60])
{
	int n = w->idle && u->web->people != NULL ? u->web->people(u->web->people_arg) : 0;
	if (n == 0)
		return NULL;
	snprintf(out, 60, n == 1 ? "busy: %d person" : "busy: %d people", n);
	return out;
}

static void answer_kept(struct mupdate *u, const char *err)
{
	(void)err;
	char why[WHY];
	memcpy(why, u->err, sizeof why);
	answer(u, why);
}

static void step_over(void *arg, int status, const char *text)
{
	struct mupdate *u = arg;
	if (status <= 0) { /* the unit goes down; or nobody can tell: its state will */
		answer(u, NULL);
		return;
	}
	if (!u->went) {
		answer(u, text);
		return;
	}
	if (!u->f.job || left(u)) { /* meanwhile: there is no job to put back, and look() takes it away */
		answer(u, text);
		return;
	}
	snprintf(u->err, sizeof u->err, "%s", text);
	settle(u, text, answer_kept);
}

static void step_written(struct mupdate *u, const char *err)
{
	if (err != NULL) {
		web_update_give_up(u->web);
		answer(u, err);
		return;
	}
	record(u, u->f.by, false, u->f.st == ASKED_TRIAL ? "a start of the update \"%s\" (%s) from the internal USB drive, once, is asked for"
							 : "writing the update \"%s\" (%s) to the flash and the restart into it are asked for",
	       u->f.label, u->f.id);
	u->went = true;
	web_update_go(u->web);
}

/* The last look, when root's helper has done its own: then it is written down, then done. */
static void step_ready(void *arg)
{
	struct mupdate *u = arg;
	char people[60];
	bool once = false, sure;
	const struct wait *w = u->cur;
	const char *why = w == NULL || strcmp(u->f.id, w->id) != 0 || !u->f.job || ended(u->f.st) ? "the update was dropped"
										     : not_allowed(u, &once, &sure);
	if (why == NULL)
		why = upsmgr_on_battery(u->web->ups);
	if (why == NULL)
		why = busy_with_people(u, w, people);
	if (why != NULL) {
		web_update_give_up(u->web);
		answer(u, why);
		return;
	}
	const bool final = strcmp(w->step, "final") == 0;
	u->next = u->f;
	u->next.st = final ? ASKED_FINAL : ASKED_TRIAL;
	u->next.why[0] = '\0';
	u->next.spent = final && once;
	snprintf(u->next.by, sizeof u->next.by, "%s", w->user);
	change(u, final && once ? SPEND : KEEP, false, step_written);
}

static void step_ask(struct mupdate *u, const char *err)
{
	char people[60], line[300], e[300];
	const struct wait *w = u->cur;
	const struct power *p = web_power_unit(u->web);
	const bool final = strcmp(w->step, "final") == 0;
	const char *action;
	enum power_state st = power_state(web_power_unit(u->web), &action);
	if (err == NULL)
		err = busy_with_people(u, w, people);
	if (err == NULL)
		err = upsmgr_on_battery(u->web->ups);
	if (err == NULL && (st == POWER_ASKED || st == POWER_GOING))
		err = POWER_UNDER_WAY;
	if (err == NULL)
		err = p->blocked(p->arg);
	if (err == NULL) {
		u->step = (struct web_update_job){.ready = step_ready, .over = step_over, .arg = u};
		if (final)
			snprintf(line, sizeof line, "final %s %s %s mothership", u->f.sha, u->f.tried ? "yes" : "no", w->user);
		else
			snprintf(line, sizeof line, "trial %s %s mothership", u->f.sha, w->user);
		if (web_update_ask(u->web, final ? WEB_UPDATE_FINAL : WEB_UPDATE_TRIAL, line, -1, 0, &u->step, e, sizeof e) != 0)
			err = e;
	}
	if (err != NULL)
		answer(u, err);
}

static void start(struct mupdate *u, const struct wait *w)
{
	struct file *f = &u->f;
	bool once, sure;
	char up[32], text[120], *e;
	const char *why;
	const bool final = strcmp(w->step, "final") == 0;
	line_of(root(u), "proc/uptime", up, sizeof up);
	up[strcspn(up, ". ")] = '\0';
	errno = 0;
	const long long ran = strtoll(up, &e, 10);
	const bool known = up[0] != '\0' && *e == '\0' && errno == 0;
	if (!f->job || strcmp(f->id, w->id) != 0) {
		why = MUPDATE_NO_JOB;
	} else if ((why = not_allowed(u, &once, &sure)) != NULL) {
	} else if (!final && strcmp(w->step, "trial") != 0) {
		why = "the step is not one";
	} else if (f->st != READY && !(final && f->st == TRIAL_OK)) {
		snprintf(text, sizeof text, "the unit is not ready for this step: its state is %s", names[f->st]);
		why = text;
	} else if (!confirmed(u)) {
		why = FW_NOT_SOUND;
	} else if (!known) {
		why = POWER_NO_UPTIME;
	} else if (ran < POWER_MIN_UP_S) {
		why = POWER_TOO_SOON;
	}
	if (why != NULL) {
		answer(u, why);
	} else if (once && !f->bound) {
		u->next = *f;
		u->next.bound = true;
		change(u, KEEP, true, step_ask);
	} else {
		step_ask(u, NULL);
	}
}

/* ---- a drop ---- */

static void dropped(struct mupdate *u, const char *err)
{
	answer(u, err);
}

/* Nothing is started by the job any more, whatever the settings say. A mothership hears its end in the
 * answer, and the job is held no longer; an administrator's of the unit is told by its state. */
static void drop(struct mupdate *u, const struct wait *w)
{
	struct file *f = &u->f;
	char why[120];
	if (w->here ? !f->job || ended(f->st) : !f->job || strcmp(f->id, w->id) != 0) {
		for (int i = 0; i < f->nends && !w->here; i++)
			if (strcmp(f->ends[i].id, w->id) == 0) {
				answer(u, NULL);
				return;
			}
		answer(u, w->here ? "there is no update from mothership under way" : MUPDATE_NO_JOB);
		return;
	}
	if (f->st == ASKED_FINAL || f->st == ASKED_TRIAL) {
		answer(u, "the restart has been asked for already");
		return;
	}
	if (ended(f->st)) {
		u->next = *f;
		u->next.job = false;
		change(u, KEEP, true, dropped);
		return;
	}
	snprintf(why, sizeof why, "dropped by %s %s", w->user, w->here ? "at the unit" : "on mothership");
	ends_so(u, DROPPED, why, !w->here, dropped);
}

/* ---- the queue ---- */

static void on_soon(struct loop *l, void *arg)
{
	(void)l;
	struct mupdate *u = arg;
	u->soon = 0;
	run(u);
}

static void soon(struct mupdate *u, long ms)
{
	if (u->soon == 0 && (u->soon = loop_timer(u->l, ms, false, on_soon, u)) < 0)
		u->soon = 0; /* (the tick does it) */
}

static void run(struct mupdate *u)
{
	if (u->saving)
		return;
	if (u->cur != NULL) { /* a step: minutes. The others are not kept for that long */
		for (struct wait **at = &u->first, *w; u->went && (w = *at) != NULL;) {
			*at = w->next;
			if (w->fn != NULL)
				w->fn(w->arg, w->op == MUP_DROP ? "the restart has been asked for already" : WEB_UPDATE_BUSY, "");
			wait_free(w);
		}
		return;
	}
	look(u);
	if (u->first == NULL || u->saving)
		return;
	if (u->first->op == MUP_OFFER && u->cleaning) {
		soon(u, SOON_MS);
		return;
	}
	if (u->first->op == MUP_OFFER && !web_update_busy(u->web)) {
		web_update_look(u->web);
		if (!web_update_looked(u->web)) {
			soon(u, SOON_MS);
			return;
		}
	}
	u->cur = u->first;
	u->first = u->cur->next;
	switch (u->cur->op) {
	case MUP_OFFER:
		offer(u, u->cur);
		break;
	case MUP_START:
		start(u, u->cur);
		break;
	case MUP_DROP:
		drop(u, u->cur);
		break;
	}
	if (u->first != NULL)
		soon(u, SOON_MS);
}

static void on_tick(struct loop *l, void *arg)
{
	(void)l;
	run(arg);
}

static int put(struct mupdate *u, struct wait *w)
{
	struct wait **at = &u->first;
	int n = 0;
	for (; *at != NULL; at = &(*at)->next)
		n++;
	if (n >= 4) {
		wait_free(w);
		return -1;
	}
	*at = w;
	soon(u, 0);
	return 0;
}

int mupdate_request(struct mupdate *u, const struct mupdate_req *q, mupdate_fn fn, void *arg)
{
	struct wait *w = calloc(1, sizeof *w);
	if (w == NULL)
		return -1;
	w->op = q->op;
	w->size = q->size;
	w->nparts = q->nparts;
	w->idle = q->idle;
	w->fn = fn;
	w->arg = arg;
	/* (What is cut is not valid either.) */
	snprintf(w->user, sizeof w->user, "%s", q->user);
	snprintf(w->id, sizeof w->id, "%s", strlen(q->job) < sizeof w->id ? q->job : "");
	snprintf(w->label, sizeof w->label, "%s", q->label);
	snprintf(w->kind, sizeof w->kind, "%s", q->kind);
	snprintf(w->sha, sizeof w->sha, "%s", strlen(q->sha) < sizeof w->sha ? q->sha : "");
	snprintf(w->step, sizeof w->step, "%s", strlen(q->step) < sizeof w->step ? q->step : "");
	return put(u, w);
}

void mupdate_forget(struct mupdate *u, void *arg)
{
	for (struct wait *w = u->first; w != NULL; w = w->next)
		if (w->arg == arg)
			w->fn = NULL;
	if (u->cur != NULL && u->cur->arg == arg)
		u->cur->fn = NULL;
	if (u->taking && u->targ == arg) {
		u->tfn = NULL;
		stop_image(u, "");
	}
}

/* ---- the image ---- */

static bool image_may(void *arg)
{
	struct mupdate *u = arg;
	return u->taking && u->f.job && u->f.st == TAKING && u->mine && mupdate_allowed(u);
}

static void image_kept(struct mupdate *u, const char *err)
{
	mupdate_fn fn = u->tfn;
	u->taking = false;
	if (err == NULL) {
		u->mine = false;
		record(u, u->f.by, false, "the update to \"%s\" (%s) is on the internal USB drive and verified", u->f.label, u->f.id);
	}
	if (fn != NULL)
		fn(u->targ, err, "");
}

static void image_over(void *arg, int status, const char *text)
{
	struct mupdate *u = arg;
	char sha[70];
	web_update_value(u->web, "next_sha", sha, sizeof sha);
	if (status == 0 && strcmp(sha, u->f.sha) != 0) {
		status = 500;
		text = "the internal USB drive does not hold the image";
	}
	if (status == 0 && !u->saving && image_may(u)) {
		u->next = u->f;
		u->next.st = READY;
		u->next.why[0] = '\0';
		change(u, KEEP, false, image_kept);
		return;
	}
	mupdate_fn fn = u->tfn;
	char why[WHY];
	snprintf(why, sizeof why, "%s", status == 0 ? "the update was dropped" : text);
	record(u, u->f.by, false, "the update's image (%s) was not taken: %s", u->f.id, why);
	u->taking = false;
	if (fn != NULL)
		fn(u->targ, why, "");
}

int mupdate_take(struct mupdate *u, const char *job, const char *kind, int fd, mupdate_fn fn, void *arg,
		 char *err, size_t errlen)
{
	const struct file *f = &u->f;
	bool once, sure;
	char line[300];
	const char *why = NULL;
	if (!f->job || strcmp(f->id, job) != 0)
		why = MUPDATE_NO_JOB;
	else if (u->saving || u->taking)
		why = WEB_UPDATE_BUSY;
	else if (f->st != TAKING || !u->mine)
		why = "the unit waits for no image";
	else if (strcmp(kind, "image") != 0)
		why = "this unit takes one image";
	else if ((why = not_allowed(u, &once, &sure)) == NULL && (why = upsmgr_on_battery(u->web->ups)) == NULL && !confirmed(u))
		why = FW_NOT_SOUND;
	if (why != NULL) {
		snprintf(err, errlen, "%s", why);
		return -1;
	}
	snprintf(line, sizeof line, "take %lld %s %s mothership", f->size, f->sha, f->by);
	u->take = (struct web_update_job){.may = image_may, .over = image_over, .arg = u};
	if (web_update_ask(u->web, WEB_UPDATE_TAKE, line, fd, (unsigned long long)f->size, &u->take, err, errlen) != 0)
		return -1;
	u->taking = true;
	u->tfn = fn;
	u->targ = arg;
	return 0;
}

/* ---- what is told ---- */

bool mupdate_said(const struct mupdate *u, const char *job, struct buf *out)
{
	const struct file *f = &u->f;
	const char *id = NULL, *why = "";
	int st = 0;
	if (f->job && (job == NULL || strcmp(f->id, job) == 0)) {
		id = f->id;
		st = f->st;
		why = f->why;
	}
	for (int i = 0; id == NULL && job != NULL && i < f->nends; i++)
		if (strcmp(f->ends[i].id, job) == 0) {
			id = f->ends[i].id;
			st = f->ends[i].st;
			why = f->ends[i].why;
		}
	if (id == NULL)
		return false;
	buf_addf(out, "{\"job\":\"%s\",\"state\":\"%s\"", id, names[st]);
	if (why[0] != '\0') {
		buf_adds(out, ",\"why\":");
		gj_quote(out, why, strlen(why));
	}
	buf_adds(out, "}");
	return true;
}

void mupdate_page(const struct mupdate *u, struct buf *b)
{
	if (u == NULL || !u->f.job)
		return;
	const struct file *f = &u->f;
	buf_addf(b, ",\"mothership\":{\"id\":\"%s\",\"label\":", f->id);
	gj_quote(b, f->label, strlen(f->label));
	buf_addf(b, ",\"parts\":[{\"kind\":\"image\",\"size\":%lld,\"sha256\":\"%s\"}],\"state\":\"%s\",\"why\":", f->size, f->sha,
		 names[f->st]);
	gj_quote(b, f->why, strlen(f->why));
	buf_adds(b, ",\"by\":");
	gj_quote(b, f->by, strlen(f->by));
	buf_adds(b, "}");
}

struct here {
	struct mupdate *u;
	struct web_call *c; /* NULL: gone */
	char err[WHY];
};

static void here_failed(struct web_call *c)
{
	const struct here *h = c->arg;
	web_fail(c, 409, h->err);
}

static void here_over(void *arg, const char *err, const char *said)
{
	struct here *h = arg;
	(void)said;
	snprintf(h->err, sizeof h->err, "%s", err != NULL ? err : "");
	if (h->c != NULL && err == NULL)
		audit_record(h->u->web->audit, AUDIT_ADMIN, h->c->user, h->c->addr, "update: the one from mothership is dropped");
	if (h->c != NULL)
		web_resume(h->c, err == NULL ? web_update_answer : here_failed);
	free(h);
}

static void here_gone(void *arg)
{
	((struct here *)arg)->c = NULL;
}

void mupdate_drop_here(struct mupdate *u, struct web_call *c)
{
	struct wait *w = calloc(1, sizeof *w);
	struct here *h = calloc(1, sizeof *h);
	if (w == NULL || h == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
	} else if (!web_hold(c, WEB_HOLD_JOB)) {
		web_fail(c, 429, WEBD_BUSY_TEXT);
	} else {
		*h = (struct here){.u = u, .c = c};
		*w = (struct wait){.op = MUP_DROP, .here = true, .fn = here_over, .arg = h};
		snprintf(w->user, sizeof w->user, "%s", c->user);
		if (put(u, w) == 0) {
			web_defer_with(c, here_gone, h);
			return;
		}
		w = NULL;
		web_fail(c, 429, WEBD_BUSY_TEXT);
	}
	free(w);
	free(h);
}

/* ---- */

struct mupdate *mupdate_new(struct loop *l, struct webd_ctx *web, const struct msetting_at *settings,
			    const char *policy, const char *held, void (*log)(const char *line))
{
	struct mupdate *u = calloc(1, sizeof *u);
	if (u == NULL)
		return NULL;
	u->l = l;
	u->web = web;
	u->settings = settings;
	u->policy = policy;
	u->held = held;
	u->log = log;
	safefile_join(u->path, sizeof u->path, settings->dir, MUPDATE_FILE);
	load(u);
	u->tick = loop_timer(l, MUPDATE_LOOK_MS, true, on_tick, u);
	if (u->tick < 0) {
		free(u);
		return NULL;
	}
	return u;
}

void mupdate_free(struct mupdate *u)
{
	if (u == NULL)
		return;
	loop_timer_cancel(u->l, u->tick);
	loop_timer_cancel(u->l, u->soon);
	if (u->cur != NULL) {
		u->cur->next = u->first;
		u->first = u->cur;
	}
	for (struct wait *w = u->first, *n; w != NULL; w = n) {
		n = w->next;
		if (w->here)
			free(w->arg);
		wait_free(w);
	}
	free(u);
}
