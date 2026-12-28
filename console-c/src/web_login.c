/* SPDX-License-Identifier: GPL-2.0-only */
/* web_login: see web_login.h. The model is W/web.go: loginView, loginPage, login, logout,
 * passwordPage, changePassword, startSession, valid, hashSlot, record. */
#include "web_login.h"
#include "web_proxy.h"
#include "web_mship.h"

#include "tags.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "aaa.h"
#include "audit.h"
#include "guard.h"
#include "http.h"
#include "limiter.h"
#include "ownrate.h"
#include "notice.h"
#include "safefile.h"
#include "session.h"
#include "users.h"
#include "logread.h"
#include "webauth.h"
#include "web_recovery.h"
#include "web_update.h"
#include "saver.h"
#include "web_save.h"
#include "web_settings.h"
#include "web_systems.h"
#include "web_term.h"

#define BUSY_TEXT "The unit is busy. Try again in a moment."
#define LIMIT_TEXT "Too many attempts. Wait half a minute."
#define OFTEN_TEXT "The password was changed " STR(OWNRATE_MAX) " times within 10 minutes. Try again later."
#define STR(x) STR_(x)
#define STR_(x) #x
#define COOKIE_ATTRS "; Path=/; HttpOnly; Secure; SameSite=Strict"

time_t web_mono_s(const struct webd_ctx *ctx)
{
	return ctx->loop != NULL ? (time_t)(loop_now_ms(ctx->loop) / 1000) : 0;
}

const char *web_session_user(struct webd_ctx *ctx, const char *token)
{
	if (ctx->sessions == NULL)
		return NULL;
	return sessions_user(ctx->sessions, token, ctx->store, web_mono_s(ctx));
}

bool web_session_outside(struct webd_ctx *ctx, const char *token)
{
	return ctx->sessions != NULL && sessions_outside(ctx->sessions, token);
}

/* Go's lone: once for a session, a line in the record. The session goes on: ending it would let
 * any page log people out. */
static void session_lone(struct web_call *c)
{
	if (c->ctx->sessions == NULL)
		return;
	const char *name = sessions_lone(c->ctx->sessions, c->token, web_mono_s(c->ctx));
	if (name == NULL)
		return;
	audit_refused(c->ctx->audit, name, c->addr, c->addr,
		      "the login cookie of %s came without its key, from %s: refused", name, c->addr);
}

void web_page(struct web_call *c, int status, enum tmpl_page page, const struct tmpl_val *v,
	      int nv)
{
	const struct tmpl_set *set = c->ctx->pages;
	if (set == NULL || set->src[page] == NULL) {
		web_text(c, 500, "the page templates are not loaded");
		return;
	}
	/* every page is given the static files' version, as Go's render gives it */
	struct tmpl_val all[24];
	if (nv < 0 || nv >= (int)(sizeof all / sizeof all[0])) {
		web_text(c, 500, "too many values for a page");
		return;
	}
	if (nv > 0)
		memcpy(all, v, (size_t)nv * sizeof *v);
	all[nv] = (struct tmpl_val){.name = "Assets", .kind = TV_STR, .s = set->assets};
	struct buf out = {0};
	char err[256] = "";
	if (tmpl_render(set->src[page], set->len[page], all, nv + 1, &out, err, sizeof err) != 0)
		web_text(c, 500, err);
	else
		web_html(c, status, &out);
	buf_free(&out);
}

/* ---- the forms ---- */

/* Whether the body is a form Go's PostFormValue reads: application/x-www-form-urlencoded
 * (mime.ParseMediaType's type: before any ';', blanks off, any case), at most WEB_FORM_MAX
 * bytes (MaxBytesReader; more is an error and Go's form is then empty). */
static bool is_form(const struct web_call *c)
{
	if (c->req->body_len > WEB_FORM_MAX)
		return false;
	const char *ct = http_get(c->req, "Content-Type");
	if (ct == NULL)
		return false;
	size_t n = strcspn(ct, ";");
	while (n > 0 && (ct[n - 1] == ' ' || ct[n - 1] == '\t'))
		n--;
	while (n > 0 && (*ct == ' ' || *ct == '\t')) {
		ct++;
		n--;
	}
	static const char want[] = "application/x-www-form-urlencoded";
	return n == sizeof want - 1 && strncasecmp(ct, want, n) == 0;
}

/* The form's value of key into out (WEB_FORM_MAX + 1 bytes): its length, which is more than
 * strlen(out) when it holds a NUL byte; "" and 0 when it is not there or the body is no
 * form. */
static size_t form_value(const struct web_call *c, bool form, const char *key, char *out)
{
	out[0] = '\0';
	if (!form)
		return 0;
	int n = http_form(c->req->body, c->req->body_len, key, out, WEB_FORM_MAX + 1);
	return n < 0 ? 0 : (size_t)n; /* a value never passes the body's length: never cut */
}

static void set_cookie(struct web_call *c, const char *token)
{
	char line[160];
	snprintf(line, sizeof line, "Set-Cookie: " WEB_COOKIE "=%s" COOKIE_ATTRS, token);
	web_header(c, line);
	explicit_bzero(line, sizeof line);
}

/* Go's begin: this browser's new session, answered with the page that keeps its key and goes on
 * to next (guard.h). The token is wiped. */
static void begin(struct web_call *c, char token[SESSION_TOKEN_LEN + 1], const char *next)
{
	set_cookie(c, token);
	char key[GUARD_KEY_LEN + 1], line[140];
	guard_key(c->ctx->guard, token, key);
	explicit_bzero(token, SESSION_TOKEN_LEN + 1);
	snprintf(line, sizeof line, GUARD_KEY_HEADER ": %s", key);
	web_header(c, line);
	struct buf b = {0};
	guard_hand(&b, c->ctx->pages != NULL ? c->ctx->pages->assets : "", key, next);
	web_html(c, 200, &b);
	explicit_bzero(line, sizeof line);
	explicit_bzero(key, sizeof key);
	if (b.p != NULL)
		explicit_bzero(b.p, b.len);
	buf_free(&b);
}

/* POST /api/ticket: also for a user who must change the password, whose page is asked for with
 * a ticket too. */
static void ticket_post(struct web_call *c)
{
	char ticket[GUARD_TICKET_LEN + 1];
	if (guard_ask(c->ctx->guard, c->token, c->user, c->req->body, c->req->body_len,
		      loop_now_ms(c->ctx->loop), ticket) != 0) {
		web_fail(c, 400, "no ticket for that address");
		return;
	}
	struct buf b = {0};
	buf_addf(&b, "{\"ticket\":\"%s\"}", ticket);
	web_json(c, 200, &b);
	buf_free(&b);
}

/* ---- a password check's state while the call waits ---- */

struct pending {
	struct web_call *call; /* NULL once the call has ended (the backstop, webd_close) */
	bool ok;
	bool force_wrong;  /* never right whatever the check says: no such user, a NUL */
	bool no_hash;      /* a login's: no password of the unit's or mothership's: only a server's word lets in */
	bool name_ok;      /* the login name has no NUL byte */
	bool must_renew;   /* the user's once logged in */
	bool outside;      /* an outside server decided the login */
	bool new_nul;      /* the new password holds a NUL byte */
	char hash[128];    /* the hash checked */
	char stamp[USERS_STAMP_LEN]; /* a login's: the session's (users_stamp) */
	char newhash[128];
	char err[128];
	char name[WEB_FORM_MAX + 1]; /* the name as typed (the limiter's key) */
	char pw[WEB_FORM_MAX + 1];   /* a login's, while an outside server is asked */
	char how[1024];              /* a login's: how it was decided (aaa.h) */
	struct pwlook look;          /* a change's: the passwords the new one may not be */
};

static void pending_free(struct pending *p)
{
	explicit_bzero(p, sizeof *p);
	free(p);
}

static void pending_gone(void *arg)
{
	struct pending *p = arg;
	p->call = NULL;
}

/* ---- logging in ---- */

static void login_view(struct web_call *c, int status, const char *error)
{
	char *notice = notice_read(c->ctx->state_dir);
	if (notice == NULL) {
		web_text(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	struct tmpl_val v[] = {
		{.name = "Error", .kind = TV_STR, .s = error},
		{.name = "Notice", .kind = TV_STR, .s = notice},
	};
	web_page(c, status, TMPL_LOGIN, v, 2);
	free(notice);
}

static void login_page(struct web_call *c)
{
	if (c->user != NULL) {
		web_redirect(c, 303, "/");
		return;
	}
	login_view(c, 200, "");
}

static void login_refused(struct web_call *c, const struct pending *p)
{
	/* never what was typed unless it is a user's name (TestRefusedNamesRecordedSafely) */
	const char *who = p->name_ok && store_lookup(c->ctx->store, p->name) != NULL ? p->name : "?";
	audit_refused(c->ctx->audit, who, c->addr, c->addr, "web login refused");
	login_view(c, 401, "Wrong user name or password.");
}

/* The check's answer is in (the loop's thread): Go's login after checkLogin. */
static void login_finish(struct web_call *c)
{
	struct pending *p = c->arg;
	struct webd_ctx *ctx = c->ctx;
	if (!p->ok) {
		login_refused(c, p);
		return;
	}
	/* the user as it is now: an outside server may have taken its time */
	const struct user *u = store_lookup(ctx->store, p->name);
	p->must_renew = u != NULL && (u->must_change || (!p->outside && store_expired(ctx->store, u)));
	limiter_success(ctx->limiter, p->name, c->addr);
	aaa_known(ctx->aaa, c->addr);
	char tok[SESSION_TOKEN_LEN + 1];
	if (sessions_start(ctx->sessions, p->name, p->stamp, web_mono_s(ctx), tok) != 0) {
		web_text(c, 500, "cannot start a session");
		return;
	}
	if (p->outside)
		sessions_set_outside(ctx->sessions, tok);
	begin(c, tok, p->must_renew ? "/password" : "/");
	char how[sizeof p->how];
	users_how(store_lookup(ctx->store, p->name), p->how, how, sizeof how);
	audit_login(ctx->audit, web_is_admin(ctx, p->name), p->name, c->addr, c->addr, "web login (%s)", how);
}

static void login_done(void *arg, bool ok)
{
	struct pending *p = arg;
	if (p->call != NULL) {
		p->ok = ok && !p->force_wrong && (p->outside || !p->no_hash);
		web_resume(p->call, login_finish);
	}
	pending_free(p);
}

/* The outside check had no time to find out, or left no room for the unit's own check. */
static void login_busy(struct web_call *c)
{
	login_view(c, 429, BUSY_TEXT);
}

/* The outside check's verdict (aaa.h): the server's, or the unit's own password decides. */
static void login_asked(void *arg, enum aaa_verdict v, const char *how)
{
	struct pending *p = arg;
	if (p->call == NULL) {
		pending_free(p);
		return;
	}
	snprintf(p->how, sizeof p->how, "%s", how);
	if (v == AAA_YES || v == AAA_NO) {
		p->outside = true;
		login_done(p, v == AAA_YES);
	} else if (v == AAA_BUSY ||
		   webauth_check(p->call->ctx->auth, p->pw, p->hash, login_done, p) != 0) {
		web_resume(p->call, login_busy);
		pending_free(p);
	}
	/* p may be gone here */
}

static void login_post(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	if (!web_same_origin(c)) {
		web_text(c, 403, "this form must be sent from the SLC16's own login page");
		return;
	}
	bool form = is_form(c);
	char name[WEB_FORM_MAX + 1], pw[WEB_FORM_MAX + 1];
	size_t nlen = form_value(c, form, "name", name);
	size_t plen = form_value(c, form, "password", pw);
	struct pending *p = NULL;
	/* a login being asked about outside counts as a check: its own may follow. A source with
	 * more logins under way than its share is told the same as when there is no room at all. */
	if (!aaa_may(ctx->aaa, AAA_WEB, c->addr) ||
	    webauth_busy(ctx->auth) + aaa_busy(ctx->aaa, AAA_WEB) >= WEBAUTH_SLOTS ||
	    !webauth_has_room(ctx->auth) || !web_hold(c, WEB_HOLD_LOGIN)) {
		login_view(c, 429, BUSY_TEXT);
		goto out;
	}
	if (!limiter_try(ctx->limiter, name, c->addr, web_mono_s(ctx))) {
		login_view(c, 429, LIMIT_TEXT);
		goto out;
	}
	p = calloc(1, sizeof *p);
	if (p == NULL) {
		web_text(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	p->name_ok = nlen == strlen(name);
	memcpy(p->name, name, strlen(name) + 1);
	/* Store.Check: the user's hash, or the decoy's for a name that is no user's (the same
	 * time either way) */
	const struct user *u = p->name_ok ? store_lookup(ctx->store, name) : NULL;
	bool none = u == NULL || u->hash[0] == '\0'; /* (one that mothership gave may have none) */
	snprintf(p->hash, sizeof p->hash, "%s", none ? store_decoy_hash() : u->hash);
	if (u != NULL)
		users_stamp(u, p->stamp);
	p->force_wrong = u == NULL || plen != strlen(pw);
	p->no_hash = none;
	snprintf(p->how, sizeof p->how, "%s", AAA_HOW_OWN);
	/* a name or password with a NUL byte is nobody's, and not sent anywhere */
	int rc = 0;
	const char *how = p->how;
	if (p->name_ok && plen == strlen(pw)) {
		memcpy(p->pw, pw, plen + 1);
		rc = aaa_login(ctx->aaa, AAA_WEB, u, name, pw, c->addr, login_asked, p, &how, NULL);
		if (rc == 0 && how != p->how)
			snprintf(p->how, sizeof p->how, "%s", how);
	}
	if (rc == 2) { /* the setting cannot be read: no password is taken */
		login_refused(c, p);
		pending_free(p);
		goto out;
	}
	if (rc == 0)
		rc = webauth_check(ctx->auth, pw, p->hash, login_done, p) == 0 ? 1 : -1;
	if (rc < 0 || rc == 3) { /* (no room, or nobody could be asked) */
		pending_free(p);
		login_view(c, 429, BUSY_TEXT);
		goto out;
	}
	p->call = c;
	web_defer_with(c, pending_gone, p);
out:
	explicit_bzero(pw, sizeof pw);
	explicit_bzero(name, sizeof name); /* a password typed into the wrong field */
}

/* ---- logging out ---- */

static void logout(struct web_call *c)
{
	if (c->user != NULL && !web_same_origin(c)) {
		web_text(c, 403, "this must be sent from the SLC16's own pages");
		return;
	}
	/* Without the proof the session goes on (a device's page that has the cookie may not end
	 * it): only the browser that asks from our own page loses the cookie. */
	if (c->proved) {
		sessions_end(c->ctx->sessions, c->token);
		web_proxy_logout(c->ctx, c->token);
	} else if (!web_same_origin(c)) {
		web_redirect(c, 303, "/login");
		return;
	}
	web_settings_recheck(c->ctx);
	web_header(c, "Set-Cookie: " WEB_COOKIE "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict");
	web_redirect(c, 303, "/login");
}

/* ---- the password page ---- */

static void password_view(struct web_call *c, int status, const char *error)
{
	struct pwpolicy pol;
	struct buf rules = {0};
	(void)store_policy(c->ctx->store, &pol);
	pwpolicy_rules(&rules, &pol);
	const struct user *u = store_lookup(c->ctx->store, c->user);
	bool must = u != NULL && web_must_renew(c->ctx, u, c->token);
	struct buf not_here = {0};
	if (u != NULL && u->pushed_id[0] != '\0') {
		buf_addf(&not_here, "Your password is set on mothership %s: change it there.", u->from);
		error = buf_str(&not_here);
	}
	struct tmpl_val v[] = {
		{.name = "User", .kind = TV_STR, .s = c->user},
		{.name = "Must", .kind = TV_BOOL, .b = must},
		{.name = "Expired", .kind = TV_BOOL, .b = must && !u->must_change},
		{.name = "Min", .kind = TV_INT, .i = (int)pol.min_length},
		{.name = "Rules", .kind = TV_STR, .s = rules.len > 0 ? buf_str(&rules) : ""},
		{.name = "Error", .kind = TV_STR, .s = error != NULL ? error : ""},
	};
	web_page(c, status, TMPL_PASSWORD, v, 6);
	buf_free(&rules);
	buf_free(&not_here);
}

/* Go's newPasswordError: the policy's refusal ("the password ...") as the password page says it. */
static void new_refused(struct web_call *c, const char *why)
{
	char msg[300];
	snprintf(msg, sizeof msg, "The new %s.", strncmp(why, "the ", 4) == 0 ? why + 4 : why);
	password_view(c, 400, msg);
}

static void password_page(struct web_call *c)
{
	password_view(c, 200, NULL);
}

/* The new password, its hash made, on its way to the flash. */
struct new_password {
	struct web_save s;
	struct store_draft d;
	char was[128], hash[128]; /* the hash of the password shown; the new one's */
	bool outside;             /* the session's (sessions_outside) */
};

static int new_begin(struct web_save *s, char *err, size_t errlen)
{
	struct new_password *n = (struct new_password *)s;
	return store_draft_begin(s->ctx->store, &n->d, err, errlen) != 0
		       ? -1
		       : store_set_hash(&n->d.d, s->user, n->was, n->hash, false, err, errlen);
}

static int new_write(struct web_save *s, char *err, size_t errlen)
{
	return store_draft_write(&((struct new_password *)s)->d, err, errlen);
}

static void new_kept(struct web_save *s)
{
	store_draft_end(s->ctx->store, &((struct new_password *)s)->d, true);
	audit_record(s->ctx->audit, AUDIT_OWN_PASSWORD, s->user, s->addr, "changed their password");
	/* every login made with the old password has ended (the stamp); this browser gets a
	 * new one */
	sessions_end_user(s->ctx->sessions, s->user);
}

static void new_failed(struct web_save *s, char *err, size_t errlen)
{
	(void)err;
	(void)errlen;
	store_draft_end(s->ctx->store, &((struct new_password *)s)->d, false);
}

static void new_free(struct web_save *s)
{
	struct new_password *n = (struct new_password *)s;
	explicit_bzero(n->was, sizeof n->was);
	explicit_bzero(n->hash, sizeof n->hash);
	free(n);
}

static void not_changed(struct web_call *c, const char *why)
{
	char msg[SAVER_ERR + 40];
	snprintf(msg, sizeof msg, "The password was not changed: %s", why);
	password_view(c, 500, msg);
}

static void new_answer(struct web_call *c, struct web_save *s, bool ok)
{
	struct webd_ctx *ctx = c->ctx;
	if (!ok) {
		if (s->fail == 401) /* logged out, or the password reset, meanwhile */
			login_view(c, 401, WEB_SAVE_ENDED);
		else if (s->fail == 429)
			password_view(c, 429, BUSY_TEXT);
		else
			not_changed(c, s->err);
		return;
	}
	/* with the hash just written, not the store's: another change of the password may have
	 * come since (con-users), and this browser knows nothing of that one */
	const char *hash = ((struct new_password *)s)->hash;
	char tok[SESSION_TOKEN_LEN + 1];
	if (sessions_start(ctx->sessions, c->user, hash, web_mono_s(ctx), tok) != 0) {
		web_text(c, 500, "the password was changed, but a new session could not be started: "
				 "log in again");
		return;
	}
	if (((struct new_password *)s)->outside)
		sessions_set_outside(ctx->sessions, tok);
	begin(c, tok, "/");
}

static const struct web_save_ops new_ops = {new_begin, new_write, new_kept, new_failed, new_free,
					    new_answer};

static void password_finish(struct web_call *c)
{
	struct pending *p = c->arg;
	if (!p->ok) {
		ownrate_give(c->ctx->own_changes, c->user);
		password_view(c, 401, "The current password is wrong.");
		return;
	}
	limiter_success(c->ctx->limiter, c->user, c->addr);
	if (p->look.used) {
		new_refused(c, p->err);
		return;
	}
	if (p->new_nul || p->err[0] != '\0') {
		not_changed(c, p->new_nul ? "the password holds a NUL byte" : p->err);
		return;
	}
	struct new_password *n = calloc(1, sizeof *n);
	if (n == NULL) {
		not_changed(c, safefile_errstr(ENOMEM));
		return;
	}
	web_save_init(&n->s, &new_ops, c, WEB_SAVE_OWN);
	memcpy(n->was, p->hash, sizeof n->was);
	memcpy(n->hash, p->newhash, sizeof n->hash);
	n->outside = c->token != NULL && sessions_outside(c->ctx->sessions, c->token);
	web_save(&n->s); /* the call waits again */
}

static void password_checked(void *arg, bool ok)
{
	struct pending *p = arg;
	if (p->call != NULL) {
		p->ok = ok && !p->force_wrong;
		web_resume(p->call, password_finish);
	}
	pending_free(p);
}

static void password_changed(void *arg, bool ok, const char *newhash, const char *err)
{
	struct pending *p = arg;
	if (p->call != NULL) {
		p->ok = ok && !p->force_wrong;
		snprintf(p->newhash, sizeof p->newhash, "%s", newhash);
		snprintf(p->err, sizeof p->err, "%s", err);
		web_resume(p->call, password_finish);
	}
	pending_free(p);
}

static void password_post(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	if (!web_same_origin(c)) {
		web_text(c, 403, "this form must be sent from the SLC16's own pages");
		return;
	}
	const struct user *who = store_lookup(ctx->store, c->user);
	if (who != NULL && who->pushed_id[0] != '\0') {
		password_view(c, 403, NULL);
		return;
	}
	bool form = is_form(c);
	char cur[WEB_FORM_MAX + 1], n1[WEB_FORM_MAX + 1], n2[WEB_FORM_MAX + 1];
	size_t lc = form_value(c, form, "current", cur);
	size_t l1 = form_value(c, form, "new", n1);
	size_t l2 = form_value(c, form, "again", n2);
	struct pwpolicy pol;
	(void)store_policy(ctx->store, &pol);
	/* a save's place from the start: the new password is written after the check */
	if (!webauth_has_room(ctx->auth) || (pol.history > 0 && !webauth_may_look(ctx->auth)) ||
	    !web_hold(c, WEB_HOLD_SAVE)) {
		password_view(c, 429, BUSY_TEXT);
		goto out;
	}
	/* before the limiter, which holds off others at this address too */
	if (ownrate_full(ctx->own_changes, c->user, web_mono_s(ctx))) {
		password_view(c, 429, OFTEN_TEXT);
		goto out;
	}
	if (!limiter_try(ctx->limiter, c->user, c->addr, web_mono_s(ctx))) {
		password_view(c, 429, LIMIT_TEXT);
		goto out;
	}
	if (l1 != l2 || memcmp(n1, n2, l1) != 0) {
		password_view(c, 400, "The two new passwords are not the same.");
		goto out;
	}
	if ((int64_t)l1 < pol.min_length) {
		password_view(c, 400, "The new password is too short.");
		goto out;
	}
	if (l1 == lc && memcmp(n1, cur, l1) == 0) {
		password_view(c, 400, "The new password must not be the current one.");
		goto out;
	}
	char why[256];
	if (pwpolicy_check(&pol, n1, l1, why, sizeof why) != 0) {
		new_refused(c, why);
		goto out;
	}
	struct pending *p = calloc(1, sizeof *p);
	if (p == NULL) {
		web_text(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	/* Store.Check(user, current): the unit's own password, never an outside check */
	const struct user *u = store_lookup(ctx->store, c->user);
	snprintf(p->hash, sizeof p->hash, "%s", u != NULL ? u->hash : store_decoy_hash());
	p->force_wrong = u == NULL || lc != strlen(cur);
	p->new_nul = l1 != strlen(n1);
	if (store_policy_check(ctx->store, c->user, n1, l1, &p->look, why, sizeof why) != 0) {
		pending_free(p); /* (the policy was asked just now) */
		new_refused(c, why);
		goto out;
	}
	int rc = p->new_nul ? webauth_check(ctx->auth, cur, p->hash, password_checked, p)
			    : webauth_change(ctx->auth, cur, p->hash, n1, &p->look, password_changed, p);
	if (rc == 0) /* (there is room: it was looked at above, on this thread) */
		(void)ownrate_take(ctx->own_changes, c->user, web_mono_s(ctx));
	else {
		pending_free(p);
		password_view(c, 429, BUSY_TEXT);
		goto out;
	}
	p->call = c;
	web_defer_with(c, pending_gone, p);
out:
	explicit_bzero(cur, sizeof cur);
	explicit_bzero(n1, sizeof n1);
	explicit_bzero(n2, sizeof n2);
}

/* ---- the routes and the web side's parts ---- */

const struct web_route web_login_routes[] = {
	{"GET", "/login", WRAP_NONE, false, 0, login_page, 0},
	{"POST", "/login", WRAP_NONE, false, WEB_FORM_ROUTE_MAX, login_post, 0},
	{"POST", "/logout", WRAP_NONE, false, 0, logout, 0},
	{"POST", GUARD_TICKET_PATH, WRAP_LOGGED_IN, true, GUARD_ASK_MAX, ticket_post, 0},
	{"GET", "/password", WRAP_LOGGED_IN, false, 0, password_page, 0},
	{"POST", "/password", WRAP_LOGGED_IN, false, WEB_FORM_ROUTE_MAX, password_post, 0},
};
const int web_login_nroutes = (int)(sizeof web_login_routes / sizeof web_login_routes[0]);

int web_open(struct webd_ctx *ctx, struct loop *l, char *err, size_t errlen)
{
	ctx->loop = l;
	struct tmpl_set *pages = calloc(1, sizeof *pages);
	if (pages == NULL)
		goto oom;
	if (tmpl_load(pages, ctx->template_dir, err, errlen) != 0) {
		free(pages);
		return -1;
	}
	ctx->pages = pages;
	ctx->sessions = sessions_new();
	ctx->guard = guard_new();
	ctx->limiter = limiter_new();
	ctx->own_changes = ownrate_new();
	if (ctx->sessions == NULL || ctx->guard == NULL || ctx->limiter == NULL || ctx->own_changes == NULL)
		goto oom;
	ctx->auth = webauth_new(l);
	if (ctx->auth == NULL) {
		int e = errno;
		web_close(ctx);
		if (err != NULL && errlen > 0)
			snprintf(err, errlen, "the password checks' threads: %s", safefile_errstr(e));
		return -1;
	}
	ctx->reader = logread_new(l);
	if (ctx->reader == NULL) {
		int e = errno;
		web_close(ctx);
		if (err != NULL && errlen > 0)
			snprintf(err, errlen, "the port logs' reader: %s", safefile_errstr(e));
		return -1;
	}
	if (ctx->saver == NULL) {
		ctx->saver = saver_new(l);
		if (ctx->saver == NULL) {
			int e = errno;
			web_close(ctx);
			if (err != NULL && errlen > 0)
				snprintf(err, errlen, "the settings' writer: %s", safefile_errstr(e));
			return -1;
		}
		ctx->own_saver = true;
	}
	ctx->terms = web_terms_new(ctx, l);
	if (ctx->terms == NULL)
		goto oom;
	ctx->tags = tags_new(ctx->uplink_dir != NULL ? ctx->uplink_dir : ctx->state_dir, ctx->joined, ctx->leaving);
	if (ctx->tags == NULL)
		goto oom;
	ctx->session_user = web_session_user;
	ctx->session_outside = web_session_outside;
	ctx->session_lone = session_lone;
	return 0;
oom:
	web_close(ctx);
	if (err != NULL && errlen > 0)
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	return -1;
}

void web_close(struct webd_ctx *ctx)
{
	/* 1. No password check runs after this: the threads are joined (one running is
	 *    finished first; its result is kept, not given). */
	webauth_stop(ctx->auth);
	logread_stop(ctx->reader); /* and no port log is read after this (likewise) */
	web_recovery_close(ctx);   /* the recovery store's processes let go */
	web_update_close(ctx);     /* and the update's helper */
	web_settings_close(ctx);   /* nor a restart made after a restore */
	/* The saves in hand are finished, while their calls can still be answered. (Nothing
	 * below gives another: a password check's result is dropped.) */
	if (ctx->saver != NULL)
		saver_drain(ctx->saver);
	web_mship_close(ctx); /* nor does a con-uplink a request started go on */
	/* 2. The web terminals closed and freed: each leaves its hub, its connection is
	 *    closed (no close frame), before what they use goes (webd's ctx, the sessions;
	 *    the caller's hubs after web_close). */
	web_terms_free(ctx->terms);
	ctx->terms = NULL;
	/* 3. Every connection closed: a deferred call's gone hook tells its job (struct
	 *    pending) that the call is gone, before the call is freed. */
	webd_close(ctx);
	web_proxy_close(ctx);
	tags_free(ctx->tags);
	ctx->tags = NULL;
	web_systems_close(ctx);
	/* 4. The pool freed: each job's done runs now (ok false) and frees its pending, which
	 *    no longer points at any call. */
	webauth_free(ctx->auth);
	ctx->auth = NULL;
	logread_free(ctx->reader);
	ctx->reader = NULL;
	if (ctx->own_saver) {
		saver_free(ctx->saver);
		ctx->saver = NULL;
		ctx->own_saver = false;
	}
	ctx->session_user = NULL;
	ctx->session_outside = NULL;
	ctx->session_lone = NULL;
	sessions_free(ctx->sessions);
	ctx->sessions = NULL;
	guard_free(ctx->guard);
	ctx->guard = NULL;
	limiter_free(ctx->limiter);
	ctx->limiter = NULL;
	ownrate_free(ctx->own_changes);
	ctx->own_changes = NULL;
	if (ctx->pages != NULL) {
		tmpl_free(ctx->pages);
		free(ctx->pages);
		ctx->pages = NULL;
	}
}
