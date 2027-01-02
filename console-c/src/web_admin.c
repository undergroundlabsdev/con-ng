/* SPDX-License-Identifier: GPL-2.0-only */
/* web_admin: see web_admin.h. The models are W/users.go (decode, admin's handlers), W/web.go
 * readAudit, W/logs.go (logPort, logDays, logDay) and console/internal/auth's store. */
#include "web_admin.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "crypt6.h"
#include "gjdecode.h"
#include "gojson.h"
#include "logread.h"
#include "notice.h"
#include "portlog.h"
#include "portmgr.h"
#include "safefile.h"
#include "syslabel.h"
#include "sysmgr.h"
#include "usbmgr.h"
#include "systems.h"
#include "users.h"
#include "webauth.h"
#include "web_login.h"
#include "web_policy.h"
#include "web_save.h"

#define BUSY_TEXT "The unit is busy. Try again in a moment."
#define LOOK_BUSY_TEXT "the unit is busy: try again in a moment" /* Go's */
#define LOG_LATE_TEXT "the log was not read in time: try again in a moment"
#define NUL_TEXT "the password holds a NUL byte"

/* ---- a request's body, as Go's decode reads it (gjdecode) ---- */

/* Go's decode of the call's body into the fields (gotype: the request's Go type, for a body
 * that is not an object): true, *doc the parsed body (the caller frees it, the fields'
 * texts point into it); false when it has answered. Every error is the first Go finds. */
static bool decode(struct web_call *c, const struct gjd_field *fields, int nfields,
		   const char *gotype, struct gj **doc)
{
	char err[1100] = "";
	int status = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, fields,
				 nfields, gotype, "", doc, err, sizeof err);
	if (status != 0) {
		web_fail(c, status, err);
		return false;
	}
	return true;
}

/* ---- users as the API shows them ---- */

static void put_set(struct buf *b, const struct portset *set)
{
	buf_adds(b, "[");
	const char *sep = "";
	for (int p = 1; p <= USERS_MAX_PORTS; p++)
		if (portset_has(set, p)) {
			buf_addf(b, "%s%d", sep, p);
			sep = ",";
		}
	buf_adds(b, "]");
}

/* Go's %v of a list ("[2 5]", "[]"). */
static void put_v(struct buf *b, const struct portset *set)
{
	buf_adds(b, "[");
	const char *sep = "";
	for (int p = 1; p <= USERS_MAX_PORTS; p++)
		if (portset_has(set, p)) {
			buf_addf(b, "%s%d", sep, p);
			sep = " ";
		}
	buf_adds(b, "]");
}

/* Go's portsOrAll with %v. */
static void put_ports_v(struct buf *b, const struct user *u)
{
	if (u->use_all)
		buf_adds(b, "all");
	else
		put_v(b, &u->use);
}

/* Go's showUser, as encoding/json writes userJSON. */
static void user_json(struct buf *b, const struct store *st, const struct user *u)
{
	buf_adds(b, "{\"name\":");
	gj_quote(b, u->name, strlen(u->name));
	buf_addf(b, ",\"role\":\"%s\",\"ports\":", role_name(u->role));
	if (u->use_all)
		buf_adds(b, "null");
	else
		put_set(b, &u->use);
	buf_adds(b, ",\"watch\":");
	put_set(b, &u->watch);
	buf_adds(b, ",\"manage\":");
	put_set(b, &u->manage);
	buf_adds(b, ",\"keys\":[");
	for (int i = 0; i < u->nkeys; i++) {
		if (i > 0)
			buf_adds(b, ",");
		gj_quote(b, u->keys[i], strlen(u->keys[i]));
	}
	buf_addf(b, "],\"must_change\":%s,\"systems\":{", u->must_change ? "true" : "false");
	/* the systems and the USB consoles, by key */
	const char *sep = "";
	for (int i = 0, k = 0; i < u->nsystems || k < USB_MAX;) {
		char num[12];
		snprintf(num, sizeof num, "%d", USB_FIRST + k);
		if (k < USB_MAX && (i == u->nsystems || strcmp(num, u->systems[i].key) < 0)) {
			if (u->usb[k] != LEVEL_NONE) {
				buf_addf(b, "%s\"%s\":\"%s\"", sep, num, level_name((enum level)u->usb[k]));
				sep = ",";
			}
			k++;
			continue;
		}
		buf_adds(b, sep);
		gj_quote(b, u->systems[i].key, strlen(u->systems[i].key));
		buf_adds(b, ":");
		gj_quote(b, u->systems[i].value, strlen(u->systems[i].value));
		sep = ",";
		i++;
	}
	buf_adds(b, "}");
	web_policy_dates(b, st, u, true);
	if (store_left_out(st, u))
		buf_adds(b, ",\"left_out\":true");
	const char *mothership = store_also_pushed(st, u->name);
	if (mothership != NULL) {
		struct buf t = {0};
		users_also_pushed_text(&t, mothership, u->name);
		buf_adds(b, ",\"also_pushed\":");
		gj_quote(b, buf_str(&t), t.len);
		buf_free(&t);
	}
	buf_adds(b, "}");
}

/* Go's policy.Check of a request's password, a NUL counted as the one byte it is there. */
static bool policy_ok(struct web_call *c, const struct pwpolicy *pol, const struct gjd_str *pw)
{
	char err[256];
	size_t n = gjd_go_len(pw);
	if (pwpolicy_check(pol, pw->s, (int64_t)n < pol->min_length ? n : pw->len, err, sizeof err) == 0)
		return true;
	web_fail(c, 400, err);
	return false;
}

static void list_users(struct web_call *c)
{
	int n;
	const struct user *u = store_users(c->ctx->store, &n);
	struct buf b = {0};
	buf_adds(&b, "[");
	for (int i = 0; i < n; i++) {
		if (i > 0)
			buf_adds(&b, ",");
		user_json(&b, c->ctx->store, &u[i]);
	}
	buf_adds(&b, "]");
	web_json(c, 200, &b);
	buf_free(&b);
}

/* 404 "no user NAME" (unquoted, as Go's). */
static void no_user(struct web_call *c, const char *name)
{
	struct buf b = {0};
	buf_addf(&b, "no user %s", name);
	web_fail(c, 404, b.oom ? "no user" : buf_str(&b));
	buf_free(&b);
}

/* A list's numbers for the store, where NULL would mean every port: never NULL. */
static const int *list_of(const struct gjd_ints *l)
{
	static const int none[1];
	return l->v != NULL ? l->v : none;
}

/* ---- a change of the users: made on a draft, written by the saver ---- */

/* A create, a change or a removal (web_save.h: the change is made and recorded whether or not
 * the call is still there, ruling C-21; Go's handler too runs to its end whatever the client
 * does). One with a password waits for its hash first (owned by the pool's job, whose done
 * always runs), then for its turn and the flash. The whole request is one save: Go saves
 * after each part, which leaves the same file. */
#define GRANTS PORT_EXTRA
struct pending {
	struct web_save s;
	struct store_draft d;
	bool ok;
	char hash[128], err[128];
	char was[128];      /* the user's hash as the new one is made (a change's) */
	struct pwlook look; /* the passwords the new one may not be, */
	bool back;          /* as the policy has a history */
	char name[64]; /* a user's name (at most 32 bytes) */
	/* the request */
	char role[8];
	bool ports_all;
	int ports[USERS_MAX_PORTS], nports;
	bool g_watch, g_manage;
	int watch[USERS_MAX_PORTS], nwatch, manage[USERS_MAX_PORTS], nmanage;
	char **keys;
	int nkeys;
	/* a change's parts given (a create's: watch, manage and systems) */
	bool g_role, g_ports, g_access, g_keys, g_systems, g_pw;
	/* the systems and USB consoles given, checked: the user's level on each */
	enum level systems[GRANTS];
	bool had;              /* the user had systems before */
	struct usbchange *usb; /* the rights on the USB consoles, which are in their file: written first */
	bool usb_begun, usb_written, usb_failed;
	char partial[400]; /* a part that failed after others were made: they are kept, as Go's */
};

static void pending_free(struct web_save *s)
{
	struct pending *p = (struct pending *)s;
	for (int i = 0; i < p->nkeys; i++)
		free(p->keys[i]);
	free(p->keys);
	explicit_bzero(p->hash, sizeof p->hash);
	explicit_bzero(p->was, sizeof p->was);
	explicit_bzero(&p->look, sizeof p->look);
	usbchange_free(p->usb);
	free(p);
}

/* The USB consoles' file, then the users'; the first put back if the second cannot be written. */
static int pending_write(struct web_save *s, char *err, size_t errlen)
{
	struct pending *p = (struct pending *)s;
	if (p->usb_begun && usbchange_write(p->usb, err, errlen) != 0) {
		p->usb_failed = true;
		return -1;
	}
	int rc = store_draft_write(&p->d, err, errlen);
	if (rc != 0 && p->usb_begun)
		usbchange_undo(p->usb);
	return rc;
}

static void pending_failed(struct web_save *s, char *err, size_t errlen)
{
	struct pending *p = (struct pending *)s;
	if (p->usb_begun)
		usbchange_end(p->usb, -1, NULL, p->usb_failed ? err : NULL, errlen);
	p->usb_begun = false;
	store_draft_end(s->ctx->store, &p->d, false);
}

/* The change is on the flash: the store has it; the user as changed, or NULL (and the
 * answer 404: gone in between). */
static const struct user *pending_kept(struct pending *p)
{
	struct store *st = p->s.ctx->store;
	if (p->usb_begun)
		usbchange_end(p->usb, 0, NULL, NULL, 0);
	p->usb_begun = false;
	store_draft_end(st, &p->d, true);
	const struct user *u = store_find(st, p->name);
	if (u == NULL) { /* Go would show a zero user; say so instead */
		p->s.ok = false;
		p->s.fail = 404;
		snprintf(p->s.err, sizeof p->s.err, "the user is gone");
	}
	return u;
}

/* A record for c's request, with the keys copied; NULL when it has answered (no memory). */
static struct pending *pending_new(struct web_call *c, const struct web_save_ops *op,
				   const char *name, const struct gjd_strs *keys)
{
	struct pending *p = calloc(1, sizeof *p);
	if (p == NULL)
		goto oom;
	web_save_init(&p->s, op, c, WEB_SAVE_ADMIN);
	p->s.fail = 400;
	snprintf(p->name, sizeof p->name, "%s", name); /* a valid name: 32 bytes at most */
	if (keys == NULL || keys->n <= 0)
		return p;
	p->keys = calloc((size_t)keys->n, sizeof *p->keys);
	if (p->keys == NULL)
		goto oom;
	for (int i = 0; i < keys->n; i++, p->nkeys++)
		if ((p->keys[i] = strdup(keys->v[i])) == NULL)
			goto oom;
	return p;
oom:
	if (p != NULL)
		pending_free(&p->s);
	web_fail(c, 500, safefile_errstr(ENOMEM));
	return NULL;
}

/* ---- a password hashed off the loop ---- */

static void hash_gone(void *arg)
{
	((struct pending *)arg)->s.call = NULL;
}

/* Hashed, the call there: to the saver, or the refusal. */
static void hashed_go_on(struct web_call *c)
{
	struct pending *p = c->arg;
	if (!p->ok)
		web_fail(c, 500, "the password check did not finish");
	else if (p->err[0] != '\0' && (!p->g_pw || p->back)) /* a new user's: nothing else to keep; looked back: nothing is changed */
		web_fail(c, 400, p->err);
	else {
		web_save(&p->s);
		return;
	}
	pending_free(&p->s);
}

/* The hash is in (the loop's thread; ok is false only for a job the pool's end dropped). */
static void hashed(void *arg, bool ok, const char *newhash, const char *err)
{
	struct pending *p = arg;
	p->ok = ok;
	snprintf(p->hash, sizeof p->hash, "%s", newhash);
	snprintf(p->err, sizeof p->err, "%s", err);
	if (p->s.call != NULL)
		web_resume(p->s.call, hashed_go_on);
	else if (ok && (p->err[0] == '\0' || (p->g_pw && !p->back)))
		web_save(&p->s);
	else
		pending_free(&p->s);
}

/* Hand pw to the pool and wait (the call deferred), or answer that there is no room. */
static void hash_later(struct web_call *c, struct pending *p, const char *pw)
{
	/* the save's place at once: it is needed after the hash */
	if (!web_hold(c, WEB_HOLD_SAVE) || webauth_hash(c->ctx->auth, pw, &p->look, hashed, p) != 0) {
		const char *busy = p->back ? LOOK_BUSY_TEXT : BUSY_TEXT;
		pending_free(&p->s);
		web_fail(c, 429, busy);
		return;
	}
	web_defer_with(c, hash_gone, p);
}

/* ---- creating ---- */

/* checkLists: the watch and manage lists given. */
static bool lists_ok(struct web_call *c, const struct gjd_ints *w, const struct gjd_ints *m)
{
	char err[256];
	if ((w->set && users_check_ports(w->v, w->n, err, sizeof err) != 0) ||
	    (m->set && users_check_ports(m->v, m->n, err, sizeof err) != 0)) {
		web_fail(c, 400, err);
		return false;
	}
	return true;
}

/* The systems a request gives, checked: a system's number, a level's name. */
static void take_systems(struct pending *p, const struct gjd_map *m)
{
	for (int i = 0; i < m->n; i++)
		for (int lv = LEVEL_WATCH; lv <= LEVEL_MANAGE; lv++)
			if (strcmp(m->v[i].value, level_name((enum level)lv)) == 0)
				p->systems[sys_slot(atoi(m->v[i].key), 0)] = (enum level)lv;
}

/* Those of the levels that are USB consoles': the change of their file begun. */
static int set_usb(struct pending *p, char *err, size_t errlen)
{
	struct usbmgr *m = p->s.ctx->usb;
	const struct user *u = store_find(&p->d.d, p->name);
	unsigned char usb[USB_MAX];
	bool any = false;
	int status;
	for (int i = 0; i < USB_MAX; i++) {
		usb[i] = (unsigned char)p->systems[sys_slot(USB_FIRST + i, 0)];
		any |= usb[i] != LEVEL_NONE;
	}
	if (m == NULL && any) {
		snprintf(err, errlen, "this unit has no USB consoles");
		return -1;
	}
	if (m == NULL || u == NULL || u->uid < USERS_FIRST_UID) /* (root is an administrator) */
		return 0;
	if (p->usb == NULL && (p->usb = usbchange_new(m, USB_RIGHTS, 0, NULL, NULL, NULL, p->s.user)) == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	usbchange_rights(p->usb, p->name, u->uid, usb);
	if (usbchange_begin(p->usb, &status, err, errlen) != 0)
		return -1;
	p->usb_begun = true;
	return 0;
}

/* Give the draft's user those systems, and those USB consoles. */
static int set_systems(struct pending *p, char *err, size_t errlen)
{
	if (set_usb(p, err, errlen) != 0)
		return -1;
	struct gjd_pair give[SYS_MAX];
	char num[SYS_MAX][12];
	int n = 0;
	for (int i = 0; i < SYS_MAX; i++)
		if (p->systems[i] != LEVEL_NONE) {
			snprintf(num[i], sizeof num[i], "%d", sys_slot_port(i, 0));
			give[n++] = (struct gjd_pair){num[i], level_name(p->systems[i])};
		}
	return store_set_systems(&p->d.d, p->name, give, n, err, errlen);
}

/* The rest of Go's createUser once the hash is made: the user, the access lists, the systems. */
static int create_begin(struct web_save *s, char *err, size_t errlen)
{
	struct pending *p = (struct pending *)s;
	struct store *d = &p->d.d;
	p->partial[0] = '\0';
	p->usb_begun = p->usb_failed = false;
	if (store_draft_begin(s->ctx->store, &p->d, err, errlen) != 0 ||
	    store_create_hash(d, p->name, p->hash, p->role, p->ports_all ? NULL : p->ports,
			      p->nports, (const char *const *)p->keys, p->nkeys, true, err,
			      errlen) != 0)
		return -1;
	char e[256] = "";
	if ((p->g_watch || p->g_manage) &&
	    store_set_access(d, p->name, p->watch, p->nwatch, p->manage, p->nmanage, e, sizeof e) != 0)
		snprintf(p->partial, sizeof p->partial,
			 "the user was made, but not given the watch and manage ports: %s", e);
	else if (p->g_systems && set_systems(p, e, sizeof e) != 0)
		snprintf(p->partial, sizeof p->partial, "the user was made, but not given the systems: %s", e);
	return 0;
}

/* What was kept, less than was asked: the answer is why. */
static bool partly(struct pending *p)
{
	if (p->partial[0] == '\0')
		return false;
	p->s.ok = false;
	snprintf(p->s.err, sizeof p->s.err, "%s", p->partial);
	return true;
}

static void create_kept(struct web_save *s)
{
	struct pending *p = (struct pending *)s;
	const struct user *u = pending_kept(p);
	if (u == NULL || partly(p))
		return;
	struct buf what = {0};
	buf_addf(&what, "user %s created: %s, ports ", u->name, role_name(u->role));
	put_ports_v(&what, u);
	buf_adds(&what, ", watch ");
	put_v(&what, &u->watch);
	buf_adds(&what, ", manage ");
	put_v(&what, &u->manage);
	buf_addf(&what, ", %d keys", u->nkeys);
	size_t n = what.len; /* mothership is told the line without the systems and the USB consoles */
	char *told = what.oom ? NULL : strndup(buf_str(&what), n);
	if (u->nsystems > 0) {
		buf_adds(&what, ", systems ");
		users_systems_text(&what, u);
	}
	struct buf usb = {0};
	if (users_usb_text(&usb, u))
		buf_addf(&what, ", USB consoles %s", buf_str(&usb));
	buf_free(&usb);
	audit_told(s->ctx->audit, AUDIT_ADMIN, told != NULL ? told : "a user was created", s->user, s->addr, "%s", buf_str(&what));
	free(told);
	buf_free(&what);
	s->status = 201;
	user_json(&s->reply, s->ctx->store, u);
}

static const struct web_save_ops create_ops = {
	create_begin, pending_write, create_kept, pending_failed, pending_free, NULL,
};

/* Copy a list (at most USERS_MAX_PORTS: checked before) into a pending's. */
static void take_list(int *dst, int *n, const struct gjd_ints *l)
{
	*n = l->set ? l->n : 0;
	if (*n > USERS_MAX_PORTS)
		*n = USERS_MAX_PORTS;
	if (*n > 0)
		memcpy(dst, l->v, (size_t)*n * sizeof *dst);
}

static void create_user(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	struct gjd_str name = {false, "", 0}, pw = {false, "", 0}, role = {false, "", 0};
	struct gjd_ints ports = {0}, watch = {0}, manage = {0};
	struct gjd_strs keys = {0};
	struct gjd_map systems = {0};
	const struct gjd_field fields[] = {
		{"name", GJD_STR, &name},	   {"password", GJD_STR, &pw}, {"role", GJD_STR, &role},
		{"ports", GJD_PORTS, &ports}, {"watch", GJD_PINTS, &watch}, {"manage", GJD_PINTS, &manage},
		{"keys", GJD_STRS, &keys},	   {"systems", GJD_MAP, &systems},
	};
	struct gj *doc;
	char err[256] = "";
	struct pending *p = NULL;
	if (!decode(c, fields, 8,
		    "struct { Name string \"json:\\\"name\\\"\"; Password string "
		    "\"json:\\\"password\\\"\"; Role string \"json:\\\"role\\\"\"; Ports "
		    "web.portsField \"json:\\\"ports\\\"\"; Watch *[]int \"json:\\\"watch\\\"\"; "
		    "Manage *[]int \"json:\\\"manage\\\"\"; Keys []string \"json:\\\"keys\\\"\"; "
		    "Systems map[string]string \"json:\\\"systems\\\"\" }",
		    &doc))
		goto out;
	if (!lists_ok(c, &watch, &manage))
		goto out;
	if (users_check_systems(systems.v, systems.n, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	struct pwpolicy pol;
	(void)store_policy(ctx->store, &pol);
	if (!policy_ok(c, &pol, &pw))
		goto out;
	if (store_find(ctx->store, name.s) != NULL) {
		char msg[128];
		snprintf(msg, sizeof msg, "there is already a user %s", name.s);
		web_fail(c, 409, msg);
		goto out;
	}
	/* Create's checks, then its hash: the check here, the hash in the pool */
	bool all = !ports.set || ports.all;
	if (store_create_check(ctx->store, name.s, role.s, all ? NULL : list_of(&ports), ports.n,
			       keys.v, keys.n, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	if (gjd_go_len(&pw) > CRYPT6_MAX_PASSWORD) { /* the hasher's refusal, without a place */
		web_fail(c, 400, "the password is too long");
		goto out;
	}
	if (gjd_has_nul(&pw)) {
		web_fail(c, 400, NUL_TEXT);
		goto out;
	}
	p = pending_new(c, &create_ops, name.s, &keys);
	if (p == NULL)
		goto out;
	snprintf(p->role, sizeof p->role, "%s", role.s);
	p->ports_all = all;
	take_list(p->ports, &p->nports, &ports);
	p->g_watch = watch.set;
	p->g_manage = manage.set;
	take_list(p->watch, &p->nwatch, &watch);
	take_list(p->manage, &p->nmanage, &manage);
	take_systems(p, &systems);
	p->g_systems = systems.n > 0;
	hash_later(c, p, pw.s);
out:
	gjd_wipe(&pw);
	free(ports.v);
	free(watch.v);
	free(manage.v);
	free(keys.v);
	free(systems.v);
	gj_free(doc);
}

/* ---- changing ---- */

/* The parts given, in Go's order, stopping at the first error (no rollback): those before it
 * are kept, and the error is the answer. The password last: its hash is made by now. */
static int change_begin(struct web_save *s, char *err, size_t errlen)
{
	struct pending *p = (struct pending *)s;
	struct store *d = &p->d.d;
	p->partial[0] = '\0';
	p->usb_begun = p->usb_failed = false;
	if (store_draft_begin(s->ctx->store, &p->d, err, errlen) != 0)
		return -1;
	int rc = 0;
	const struct user *before = store_find(d, p->name);
	p->had = before != NULL && before->nsystems > 0;
	if (p->g_role)
		rc = store_set_role(d, p->name, p->role, err, errlen);
	if (rc == 0 && p->g_ports)
		rc = store_set_ports(d, p->name, p->ports_all ? NULL : p->ports, p->nports, err, errlen);
	if (rc == 0 && p->g_access) {
		const struct user *old = store_find(d, p->name);
		int w[USERS_MAX_PORTS], m[USERS_MAX_PORTS], nw = 0, nm = 0;
		for (int i = 1; old != NULL && i <= USERS_MAX_PORTS; i++) {
			if (portset_has(&old->watch, i))
				w[nw++] = i;
			if (portset_has(&old->manage, i))
				m[nm++] = i;
		}
		rc = store_set_access(d, p->name, p->g_watch ? p->watch : w, p->g_watch ? p->nwatch : nw,
				      p->g_manage ? p->manage : m, p->g_manage ? p->nmanage : nm, err,
				      errlen);
	}
	if (rc == 0 && p->g_keys)
		rc = store_set_keys(d, p->name, (const char *const *)p->keys, p->nkeys, err, errlen);
	if (rc == 0 && p->g_systems)
		rc = set_systems(p, err, errlen);
	if (rc == 0 && p->g_pw && p->err[0] != '\0') { /* the hasher's refusal */
		snprintf(err, errlen, "%s", p->err);
		rc = -1;
	}
	if (rc == 0 && p->g_pw) /* Go's ResetPassword */
		rc = store_set_hash(d, p->name, p->was, p->hash, true, err, errlen);
	if (rc != 0 && (d->dirty || (p->usb_begun && !usbchange_same(p->usb)))) {
		snprintf(p->partial, sizeof p->partial, "%s", err);
		return 0;
	}
	return rc;
}

/* The record of a change (Go's parts, in order), and the user as the answer. */
static void change_kept(struct web_save *s)
{
	struct pending *p = (struct pending *)s;
	const struct user *u = pending_kept(p);
	if (u == NULL || partly(p))
		return;
	struct buf what = {0}, told = {0};
	const char *sep = "";
	buf_addf(&what, "user %s changed: ", p->name);
	if (p->g_role) {
		buf_addf(&what, "role %s", role_name(u->role));
		sep = ", ";
	}
	if (p->g_ports) {
		buf_addf(&what, "%sports ", sep);
		put_ports_v(&what, u);
		sep = ", ";
	}
	if (p->g_access) {
		buf_addf(&what, "%swatch ", sep);
		put_v(&what, &u->watch);
		buf_adds(&what, ", manage ");
		put_v(&what, &u->manage);
		sep = ", ";
	}
	if (p->g_keys) {
		buf_addf(&what, "%s%d keys", sep, u->nkeys);
		sep = ", ";
	}
	/* mothership is told the line without the systems (Go's Mark.Plain) */
	if (sep[0] != '\0' || p->g_pw || !p->g_systems)
		buf_adds(&told, buf_str(&what));
	else
		buf_addf(&told, "user %s changed", p->name);
	if (p->g_pw)
		buf_addf(&told, "%spassword reset", sep);
	bool unit_only = false; /* nothing but USB consoles: no mothership is to learn that there are any */
	if (p->g_systems) {
		struct buf usb = {0};
		bool any = users_usb_text(&usb, u);
		bool says = u->nsystems > 0 || p->had ||
			    (s->ctx->systems != NULL && systems_count(sysmgr_store(s->ctx->systems)) > 0);
		unit_only = !says && sep[0] == '\0' && !p->g_pw;
		if (says || !any) {
			buf_addf(&what, "%ssystems ", sep);
			users_systems_text(&what, u);
			sep = ", ";
		}
		if (any) {
			buf_addf(&what, "%sUSB consoles %s", sep, buf_str(&usb));
			sep = ", ";
		}
		buf_free(&usb);
	}
	if (p->g_pw)
		buf_addf(&what, "%spassword reset", sep);
	if (unit_only)
		audit_only(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "%s", buf_str(&what));
	else
		audit_told(s->ctx->audit, AUDIT_ADMIN, told.oom ? "a user was changed" : buf_str(&told), s->user, s->addr, "%s", buf_str(&what));
	buf_free(&told);
	buf_free(&what);
	user_json(&s->reply, s->ctx->store, u);
}

static const struct web_save_ops change_ops = {
	change_begin, pending_write, change_kept, pending_failed, pending_free, NULL,
};

static void change_user(struct web_call *c)
{
	struct webd_ctx *ctx = c->ctx;
	const char *name = c->seg[0] != NULL ? c->seg[0] : "";
	struct gjd_str pw = {false, "", 0}, role = {false, "", 0};
	struct gjd_ints ports = {0}, watch = {0}, manage = {0};
	struct gjd_strs keys = {0};
	struct gjd_map systems = {0};
	const struct gjd_field fields[] = {
		{"password", GJD_PSTR, &pw},  {"role", GJD_PSTR, &role},	{"ports", GJD_PORTS, &ports},
		{"watch", GJD_PINTS, &watch}, {"manage", GJD_PINTS, &manage}, {"keys", GJD_PSTRS, &keys},
		{"systems", GJD_PMAP, &systems},
	};
	struct gj *doc;
	char err[256] = "";
	struct pending *p = NULL;
	if (!decode(c, fields, 7,
		    "struct { Password *string \"json:\\\"password\\\"\"; Role *string "
		    "\"json:\\\"role\\\"\"; Ports web.portsField \"json:\\\"ports\\\"\"; Watch *[]int "
		    "\"json:\\\"watch\\\"\"; Manage *[]int \"json:\\\"manage\\\"\"; Keys *[]string "
		    "\"json:\\\"keys\\\"\"; Systems *map[string]string \"json:\\\"systems\\\"\" }",
		    &doc))
		goto out;
	if (store_find(ctx->store, name) == NULL) {
		no_user(c, name);
		goto out;
	}
	/* everything is checked before anything is changed */
	bool self = strcmp(name, c->user) == 0;
	if (pw.set && self) {
		web_fail(c, 400, "change your own password on the password page");
		goto out;
	}
	struct pwpolicy pol;
	(void)store_policy(ctx->store, &pol);
	if (pw.set && !policy_ok(c, &pol, &pw))
		goto out;
	if (role.set && strcmp(role.s, "admin") != 0 && strcmp(role.s, "user") != 0) {
		web_fail(c, 400, "the role is admin or user");
		goto out;
	}
	if (role.set && self && strcmp(role.s, "admin") != 0) {
		web_fail(c, 400, "you cannot take the administrator's role from yourself");
		goto out;
	}
	if (ports.set && !ports.all && users_check_ports(ports.v, ports.n, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	if (!lists_ok(c, &watch, &manage))
		goto out;
	for (int i = 0; keys.set && i < keys.n; i++) {
		char *clean;
		if (users_clean_key(keys.v[i], &clean, err, sizeof err) != 0) {
			web_fail(c, 400, err);
			goto out;
		}
		free(clean);
	}
	if (systems.set && users_check_systems(systems.v, systems.n, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	/* before anything is changed: what this port cannot do (web_admin.h) */
	bool too_long = pw.set && gjd_go_len(&pw) > CRYPT6_MAX_PASSWORD;
	if (pw.set && !too_long && gjd_has_nul(&pw)) {
		web_fail(c, 400, NUL_TEXT);
		goto out;
	}
	bool back = pw.set && pol.history > 0;
	if (back && too_long) {
		web_fail(c, 400, "the password is too long");
		goto out;
	}
	if (pw.set && !too_long && (!webauth_has_room(ctx->auth) || (back && !webauth_may_look(ctx->auth)))) {
		web_fail(c, 429, back ? LOOK_BUSY_TEXT : BUSY_TEXT);
		goto out;
	}
	p = pending_new(c, &change_ops, name, &keys);
	if (p == NULL)
		goto out;
	p->g_role = role.set;
	p->g_ports = ports.set;
	p->g_watch = watch.set;
	p->g_manage = manage.set;
	p->g_access = watch.set || manage.set;
	p->g_keys = keys.set;
	p->g_pw = pw.set;
	p->back = back;
	const struct user *now = pw.set ? store_find(ctx->store, name) : NULL;
	if (now != NULL)
		snprintf(p->was, sizeof p->was, "%s", now->hash);
	if (pw.set && store_policy_check(ctx->store, name, pw.s, pw.len, &p->look, err, sizeof err) != 0) {
		pending_free(&p->s); /* (the policy was asked just now) */
		web_fail(c, 400, err);
		goto out;
	}
	if (role.set)
		snprintf(p->role, sizeof p->role, "%s", role.s); /* "admin" or "user" */
	p->ports_all = ports.all;
	take_list(p->ports, &p->nports, &ports);
	take_list(p->watch, &p->nwatch, &watch);
	take_list(p->manage, &p->nmanage, &manage);
	take_systems(p, &systems);
	p->g_systems = systems.set;
	if (too_long) /* the hasher's refusal, after the rest as Go's */
		snprintf(p->err, sizeof p->err, "the password is too long");
	if (pw.set && !too_long)
		hash_later(c, p, pw.s);
	else
		web_save(&p->s);
out:
	gjd_wipe(&pw);
	free(ports.v);
	free(watch.v);
	free(manage.v);
	free(keys.v);
	free(systems.v);
	gj_free(doc);
}

/* ---- removing ---- */

static int delete_begin(struct web_save *s, char *err, size_t errlen)
{
	struct pending *p = (struct pending *)s;
	return store_draft_begin(s->ctx->store, &p->d, err, errlen) != 0
		       ? -1
		       : store_delete(&p->d.d, p->name, err, errlen);
}

static void delete_kept(struct web_save *s)
{
	struct pending *p = (struct pending *)s;
	store_draft_end(s->ctx->store, &p->d, true);
	usbmgr_gone(s->ctx->usb);
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "user %s removed", p->name);
	s->status = 204;
}

static const struct web_save_ops delete_ops = {
	delete_begin, pending_write, delete_kept, pending_failed, pending_free, NULL,
};

static void delete_user(struct web_call *c)
{
	const char *name = c->seg[0] != NULL ? c->seg[0] : "";
	if (strcmp(name, c->user) == 0) {
		web_fail(c, 400, "you cannot remove yourself");
		return;
	}
	if (store_find(c->ctx->store, name) == NULL) {
		no_user(c, name);
		return;
	}
	struct pending *p = pending_new(c, &delete_ops, name, NULL);
	if (p != NULL)
		web_save(&p->s);
}

/* ---- SSH passwords ---- */

static void passwords_json(struct buf *b, bool on)
{
	buf_addf(b, "{\"passwords\":%s}", on ? "true" : "false");
}

static void get_ssh(struct web_call *c)
{
	struct buf b = {0};
	passwords_json(&b, store_ssh_passwords(c->ctx->store));
	web_json(c, 200, &b);
	buf_free(&b);
}

struct ssh_save {
	struct web_save s;
	struct store_draft d;
	bool on;
};

static int ssh_begin(struct web_save *s, char *err, size_t errlen)
{
	struct ssh_save *k = (struct ssh_save *)s;
	return store_draft_begin(s->ctx->store, &k->d, err, errlen) != 0
		       ? -1
		       : store_set_ssh_passwords(&k->d.d, k->on, err, errlen);
}

static int ssh_write(struct web_save *s, char *err, size_t errlen)
{
	return store_draft_write(&((struct ssh_save *)s)->d, err, errlen);
}

static void ssh_kept(struct web_save *s)
{
	struct ssh_save *k = (struct ssh_save *)s;
	store_draft_end(s->ctx->store, &k->d, true);
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "passwords for SSH to the ports: %s",
		     k->on ? "on" : "off");
	passwords_json(&s->reply, k->on);
}

static void ssh_failed(struct web_save *s, char *err, size_t errlen)
{
	(void)err;
	(void)errlen;
	store_draft_end(s->ctx->store, &((struct ssh_save *)s)->d, false);
}

static void ssh_free(struct web_save *s)
{
	free(s);
}

static const struct web_save_ops ssh_ops = {ssh_begin, ssh_write, ssh_kept, ssh_failed, ssh_free, NULL};

static void put_ssh(struct web_call *c)
{
	struct gjd_bool on = {0};
	const struct gjd_field fields[] = {{"passwords", GJD_PBOOL, &on}};
	struct gj *doc;
	if (!decode(c, fields, 1, "struct { Passwords *bool \"json:\\\"passwords\\\"\" }", &doc))
		goto out;
	if (!on.set) {
		web_fail(c, 400, "passwords: true or false");
		goto out;
	}
	struct ssh_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	web_save_init(&k->s, &ssh_ops, c, WEB_SAVE_ADMIN);
	k->on = on.v;
	web_save(&k->s);
out:
	gj_free(doc);
}

/* ---- the login notice ---- */

static void notice_json(struct buf *b, const char *text)
{
	buf_adds(b, "{\"text\":");
	gj_quote(b, text, strlen(text));
	buf_adds(b, "}");
}

static void get_notice(struct web_call *c)
{
	char *text = notice_read(c->ctx->state_dir);
	if (text == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	struct buf b = {0};
	notice_json(&b, text);
	web_json(c, 200, &b);
	buf_free(&b);
	free(text);
}

struct notice_save {
	struct web_save s;
	char *text;
};

static int notice_save_write(struct web_save *s, char *err, size_t errlen)
{
	const char *t = ((struct notice_save *)s)->text;
	return notice_write(s->ctx->state_dir, t, strlen(t), err, errlen);
}

static void notice_kept(struct web_save *s)
{
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "login notice changed");
	notice_json(&s->reply, ((struct notice_save *)s)->text);
}

static void notice_free(struct web_save *s)
{
	free(((struct notice_save *)s)->text);
	free(s);
}

static const struct web_save_ops notice_ops = {NULL, notice_save_write, notice_kept, NULL, notice_free,
					       NULL};

static void put_notice(struct web_call *c)
{
	struct gjd_str text = {false, "", 0};
	const struct gjd_field fields[] = {{"text", GJD_PSTR, &text}};
	struct gj *doc;
	char err[256] = "", *raw = NULL, *kept = NULL;
	if (!decode(c, fields, 1, "struct { Text *string \"json:\\\"text\\\"\" }", &doc))
		goto out;
	if (!text.set) {
		web_fail(c, 400, "text: the notice (empty for none)");
		goto out;
	}
	/* Go's string: U+0000 as the byte 0 (notice_check takes any bytes) */
	raw = malloc(text.len + 1);
	if (raw == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	size_t n = 0;
	for (size_t i = 0; i < text.len; i++) {
		if (i + 1 < text.len && (unsigned char)text.s[i] == 0xc0 &&
		    (unsigned char)text.s[i + 1] == 0x80) {
			raw[n++] = '\0';
			i++;
		} else {
			raw[n++] = text.s[i];
		}
	}
	if (notice_check(raw, n, &kept, err, sizeof err) != 0) {
		web_fail(c, 400, err);
		goto out;
	}
	struct notice_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		goto out;
	}
	web_save_init(&k->s, &notice_ops, c, WEB_SAVE_ADMIN);
	k->text = kept;
	kept = NULL;
	web_save(&k->s);
out:
	free(raw);
	free(kept);
	gj_free(doc);
}

/* ---- the activity log ---- */

/* The query's q, as Go's r.URL.Query().Get("q"), into out (cut at a NUL byte). */
static void query_q(const struct web_call *c, char *out, size_t outlen)
{
	const char *q = c->req->query != NULL ? c->req->query : "";
	if (http_form(q, strlen(q), "q", out, outlen) < 0)
		out[0] = '\0';
}

/* ---- the port logs ---- */

bool web_log_held(const struct webd_ctx *ctx, int n)
{
	return (sys_is(n) && sysmgr_log_held(ctx->systems, n)) || (usb_is(n) && usbmgr_log_held(ctx->usb, n));
}

/* Go's logPort: false when it has answered. */
bool web_log_port(struct web_call *c)
{
	if (c->port == 0 || web_hidden(c->ctx, c->user, c->port)) {
		web_fail(c, 404, "no such port");
		return false;
	}
	const struct user *u = store_lookup(c->ctx->store, c->user);
	if (u == NULL || user_access(u, c->port) < LEVEL_WATCH) {
		web_fail(c, 403, "you may not use this port");
		return false;
	}
	if (sys_is(c->port) && sysmgr_log_held(c->ctx->systems, c->port)) {
		char l[SYSLABEL_LEN], msg[300];
		snprintf(msg, sizeof msg,
			 "the log at %s may hold a former system's sessions and could not be set aside: an administrator moves or deletes the folder port-%02d in the log storage",
			 sys_label(c->port, l), c->port);
		web_fail(c, 409, msg);
		return false;
	}
	if (usb_is(c->port) && usbmgr_log_held(c->ctx->usb, c->port)) {
		char l[SYSLABEL_LEN], msg[300];
		snprintf(msg, sizeof msg,
			 "the log at %s may hold a former port's sessions and could not be set aside: an administrator moves or deletes the folder port-%d in the log storage",
			 sys_label(c->port, l), c->port);
		web_fail(c, 409, msg);
		return false;
	}
	return true;
}

static const char *log_dir(const struct webd_ctx *ctx)
{
	return ctx->logs_dir != NULL && ctx->logs_dir[0] != '\0' ? ctx->logs_dir : NULL;
}

/* A day's read (or the activity view's) waiting for the reader thread (owned by the
 * reader's job: freed by its done, which always runs; the call's gone hook only lets go of
 * the call). */
struct day_read {
	struct web_call *call; /* NULL once the call is gone */
	struct logread *reader;
	int rc;
	struct buf text;
	char err[640];
};

static void day_read_gone(void *arg)
{
	((struct day_read *)arg)->call = NULL;
}

/* The answer has been taken by lighttpd, or its connection has ended: the reader's next
 * read may start (ruling C-25: one port-log answer alive at a time). */
static void day_answer_over(void *reader)
{
	logread_release(reader);
}

static void day_reply(struct web_call *c)
{
	struct day_read *d = c->arg;
	web_on_end(c, day_answer_over, c->ctx->reader);
	if (d->rc != 0)
		web_fail(c, 404, d->err);
	else
		web_plain_take(c, 200, &d->text); /* the answer once, not twice (ruling C-26) */
}

static void day_read_done(void *arg, int rc, struct buf *text, const char *err)
{
	struct day_read *d = arg;
	if (d->call != NULL) {
		d->rc = rc;
		d->text = *text; /* taken */
		*text = (struct buf){0};
		snprintf(d->err, sizeof d->err, "%s", err);
		web_resume(d->call, day_reply);
	} else {
		logread_release(d->reader); /* nobody to answer: nothing alive */
	}
	buf_free(&d->text);
	free(d);
}

/* Go's logDay; the read itself on the reader thread (ruling C-20: a search may read a whole
 * day's file). */
static void log_day(struct web_call *c)
{
	if (!web_log_port(c))
		return;
	const char *dir = log_dir(c->ctx);
	if (dir == NULL) {
		web_fail(c, 404, "the unit has no log storage");
		return;
	}
	char q[HTTP_HEADER_MAX];
	query_q(c, q, sizeof q);
	struct day_read *d = calloc(1, sizeof *d);
	if (d == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	if (!web_hold(c, WEB_HOLD_READ) ||
	    logread_day(c->ctx->reader, dir, c->port, c->seg[0] != NULL ? c->seg[0] : "", q,
			day_read_done, d) != 0) {
		free(d);
		web_fail(c, 429, BUSY_TEXT);
		return;
	}
	d->call = c;
	d->reader = c->ctx->reader;
	web_defer_with(c, day_read_gone, d);
	c->late = LOG_LATE_TEXT;
}

/* Go's readAudit; the read on the reader thread, with the port logs' (ruling C-29: two files
 * read off the loop; one answer alive at a time, the one place held until it is taken). When
 * the reader is full: 429 {"error":"The unit is busy. Try again in a moment."}, JSON as the
 * admin wrapper's refusals of this route and the port-log reads' (Go has no such answer). */
static void read_audit(struct web_call *c)
{
	char q[HTTP_HEADER_MAX];
	query_q(c, q, sizeof q);
	if (c->ctx->audit == NULL) {
		web_plain(c, 200, &(struct buf){0});
		return;
	}
	struct day_read *d = calloc(1, sizeof *d);
	if (d == NULL) {
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	if (!web_hold(c, WEB_HOLD_READ) ||
	    logread_audit(c->ctx->reader, c->ctx->audit, AUDIT_TAIL_LINES, q,
			  day_read_done, d) != 0) {
		free(d);
		web_fail(c, 429, BUSY_TEXT);
		return;
	}
	d->call = c;
	d->reader = c->ctx->reader;
	web_defer_with(c, day_read_gone, d);
	c->late = LOG_LATE_TEXT;
}

/* A listing waiting for the reader thread: freed by its done, which always runs. */
struct days_read {
	struct web_call *call; /* NULL once the call is gone */
	struct logread *reader;
	char *dir;
	int port;
	bool log_off;
	int rc;
	struct buf json;
	char err[640];
};

static void days_gone(void *arg)
{
	((struct days_read *)arg)->call = NULL;
}

/* On the reader's thread: the folder read, the answer made. */
static int days_job(void *arg, struct buf *text, char *err, size_t errlen)
{
	struct days_read *d = arg;
	struct portlog_day *days = NULL;
	int n, room = 512;
	for (;;) {
		struct portlog_day *nd = realloc(days, (size_t)room * sizeof *nd);
		if (nd == NULL) {
			free(days);
			snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
			return -1;
		}
		days = nd;
		n = portlog_days(d->dir, d->port, days, room, err, errlen);
		if (n < 0) {
			free(days);
			return -1;
		}
		if (n <= room)
			break;
		room = n; /* more days than room: again, with room for all */
	}
	buf_adds(text, "{\"days\":[");
	for (int i = 0; i < n; i++)
		buf_addf(text, "%s{\"day\":\"%s\",\"bytes\":%lld}", i > 0 ? "," : "", days[i].day,
			 days[i].bytes);
	buf_addf(text, "],\"enabled\":%s,\"storage\":true}", d->log_off ? "false" : "true");
	free(days);
	return 0;
}

static void days_reply(struct web_call *c)
{
	struct days_read *d = c->arg;
	if (d->rc != 0)
		web_fail(c, 500, d->err);
	else
		web_json(c, 200, &d->json);
}

static void days_done(void *arg, int rc, struct buf *text, const char *err)
{
	struct days_read *d = arg;
	if (d->call != NULL) {
		d->rc = rc;
		d->json = *text; /* taken */
		*text = (struct buf){0};
		snprintf(d->err, sizeof d->err, "%s", err);
		web_resume(d->call, days_reply);
	}
	logread_release(d->reader); /* a short answer: the place is free at once */
	buf_free(&d->json);
	free(d->dir);
	free(d);
}

/* Go's logDays; the folder read on the reader thread, with the day reads (the storage may be a
 * drive that is slow or failing, which must not stop the ports). */
static void log_days(struct web_call *c)
{
	if (!web_log_port(c))
		return;
	struct webd_ctx *ctx = c->ctx;
	const char *dir = log_dir(ctx);
	if (dir == NULL) {
		struct buf b = {0};
		buf_adds(&b, "{\"days\":[],\"enabled\":false,\"storage\":false}");
		web_json(c, 200, &b);
		buf_free(&b);
		return;
	}
	struct days_read *d = calloc(1, sizeof *d);
	if (d == NULL || (d->dir = strdup(dir)) == NULL) {
		free(d);
		web_fail(c, 500, safefile_errstr(ENOMEM));
		return;
	}
	d->port = c->port;
	if (sys_is(c->port)) { /* a system's own setting, its definition's */
		const struct sysdef *def = systems_def(sysmgr_store(ctx->systems), c->port);
		d->log_off = def == NULL || def->log_off;
	} else if (usb_is(c->port)) {
		const struct usbdef *def = usbmgr_def(ctx->usb, c->port);
		d->log_off = def == NULL || def->cfg.log_off;
	} else {
		d->log_off = ctx->ports != NULL && ctx->ports->cfg[c->port - 1].log_off;
	}
	d->reader = ctx->reader;
	if (!web_hold(c, WEB_HOLD_READ) || logread_job(ctx->reader, days_job, days_done, d) != 0) {
		free(d->dir);
		free(d);
		web_fail(c, 429, BUSY_TEXT);
		return;
	}
	d->call = c;
	web_defer_with(c, days_gone, d);
	c->late = LOG_LATE_TEXT;
}

/* ---- the routes ---- */

const struct web_route web_admin_routes[] = {
	{"GET", "/api/users", WRAP_ADMIN, false, 0, list_users, 0},
	{"POST", "/api/users", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, create_user, 0},
	{"PUT", "/api/users/{name}", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, change_user, 0},
	{"DELETE", "/api/users/{name}", WRAP_ADMIN, false, 0, delete_user, 0},
	{"GET", "/api/notice", WRAP_ADMIN, false, 0, get_notice, 0},
	{"PUT", "/api/notice", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_notice, 0},
	{"GET", "/api/ssh", WRAP_ADMIN, false, 0, get_ssh, 0},
	{"PUT", "/api/ssh", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_ssh, 0},
	{"GET", "/api/audit", WRAP_ADMIN, false, 0, read_audit, 0},
	{"GET", "/api/ports/{n}/logs", WRAP_API, false, 0, log_days, 0},
	{"GET", "/api/ports/{n}/logs/{day}", WRAP_API, false, 0, log_day, 0},
};
const int web_admin_nroutes = (int)(sizeof web_admin_routes / sizeof web_admin_routes[0]);
