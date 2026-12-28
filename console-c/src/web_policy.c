/* SPDX-License-Identifier: GPL-2.0-only */
/* web_policy: see web_policy.h. The model is console/internal/web/users.go. */
#include "web_policy.h"

#include <stdlib.h>

#include "audit.h"
#include "gjdecode.h"
#include "web_admin.h"
#include "web_save.h"

void web_policy_dates(struct buf *b, const struct store *s, const struct user *u, bool expired_too)
{
	int64_t at = store_expires(s, u);
	if (at != 0)
		buf_addf(b, ",\"password_expires\":%lld", (long long)at);
	if (expired_too && store_expired(s, u))
		buf_adds(b, ",\"password_expired\":true");
}

static void policy_json(struct buf *b, const struct pwpolicy *p, bool set)
{
	buf_addf(b, "{\"classes\":%d,\"history\":%d,\"max_age_days\":%d,\"min_length\":%d,\"set\":%s}",
		 (int)p->classes, (int)p->history, (int)p->max_age_days, (int)p->min_length,
		 set ? "true" : "false");
}

static void get_policy(struct web_call *c)
{
	struct pwpolicy p;
	struct buf b = {0};
	bool set = store_policy(c->ctx->store, &p);
	policy_json(&b, &p, set);
	web_json(c, 200, &b);
	buf_free(&b);
}

struct policy_save {
	struct web_save s;
	struct store_draft d;
	struct pwpolicy p;
};

static int policy_begin(struct web_save *s, char *err, size_t errlen)
{
	struct policy_save *k = (struct policy_save *)s;
	return store_draft_begin(s->ctx->store, &k->d, err, errlen) != 0
		       ? -1
		       : store_set_policy(&k->d.d, &k->p, err, errlen);
}

static int policy_write(struct web_save *s, char *err, size_t errlen)
{
	return store_draft_write(&((struct policy_save *)s)->d, err, errlen);
}

static void policy_kept(struct web_save *s)
{
	struct policy_save *k = (struct policy_save *)s;
	struct buf w = {0};
	store_draft_end(s->ctx->store, &k->d, true);
	pwpolicy_text(&w, &k->p);
	audit_record(s->ctx->audit, AUDIT_ADMIN, s->user, s->addr, "password policy: %s", buf_str(&w));
	buf_free(&w);
	policy_json(&s->reply, &k->p, true);
}

static void policy_failed(struct web_save *s, char *err, size_t errlen)
{
	(void)err;
	(void)errlen;
	store_draft_end(s->ctx->store, &((struct policy_save *)s)->d, false);
}

static void policy_free(struct web_save *s)
{
	free(s);
}

static const struct web_save_ops policy_ops = {policy_begin, policy_write, policy_kept,
					       policy_failed, policy_free, NULL};

static void put_policy(struct web_call *c)
{
	struct gjd_int min = {0}, classes = {0}, age = {0}, history = {0};
	const struct gjd_field f[] = {{"min_length", GJD_INT, &min}, {"classes", GJD_INT, &classes},
				      {"max_age_days", GJD_INT, &age}, {"history", GJD_INT, &history}};
	struct gj *doc = NULL;
	char err[1100] = "";
	int st = gjd_request(c->req->body, c->req->body_len, WEB_USER_BODY_MAX, f, 4,
			     "struct { MinLength *int \"json:\\\"min_length\\\"\"; Classes *int "
			     "\"json:\\\"classes\\\"\"; MaxAgeDays *int \"json:\\\"max_age_days\\\"\"; "
			     "History *int \"json:\\\"history\\\"\" }", "", &doc, err, sizeof err);
	gj_free(doc);
	if (st != 0) {
		web_fail(c, st, err);
		return;
	}
	if (!min.set || !classes.set || !age.set || !history.set) {
		web_fail(c, 400, "min_length, classes, max_age_days and history: each a number");
		return;
	}
	struct policy_save *k = calloc(1, sizeof *k);
	if (k == NULL) {
		web_fail(c, 500, "cannot allocate memory");
		return;
	}
	web_save_init(&k->s, &policy_ops, c, WEB_SAVE_ADMIN);
	k->s.fail = 400;
	k->p = (struct pwpolicy){min.v, classes.v, age.v, history.v, 0};
	web_save(&k->s);
}

const struct web_route web_policy_routes[] = {
	{"GET", "/api/password-policy", WRAP_ADMIN, false, 0, get_policy, 0},
	{"PUT", "/api/password-policy", WRAP_ADMIN, false, WEB_USER_ROUTE_MAX, put_policy, 0},
};
const int web_policy_nroutes = (int)(sizeof web_policy_routes / sizeof web_policy_routes[0]);
