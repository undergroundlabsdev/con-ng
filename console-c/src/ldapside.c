/* SPDX-License-Identifier: GPL-2.0-only */
/* ldapside: see ldapside.h. */
#include "ldapside.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct ldapside {
	struct ldapside_opts o;
	struct ldapd *d;
	int64_t timer;
	bool waking;
	char said[2][1200]; /* the alerts about the setting: that it cannot be used, and that nobody is chosen */
};

static void on_event(void *arg, bool alert, const char *text)
{
	const struct ldapside *s = arg;
	(alert ? s->o.alert : s->o.note)(s->o.arg, text);
}

static void on_wake(struct loop *l, void *arg)
{
	(void)l;
	ldapd_events(((struct ldapside *)arg)->d, on_event, arg);
}

/* From any thread. */
static void on_news(void *arg)
{
	(void)loop_wake(((struct ldapside *)arg)->o.l);
}

static void say(struct ldapside *s, int which, const char *text)
{
	if (strcmp(s->said[which], text) == 0)
		return;
	snprintf(s->said[which], sizeof s->said[which], "%s", text);
	if (text[0] != '\0')
		s->o.alert(s->o.arg, s->said[which]);
}

void ldapside_look(struct ldapside *s)
{
	if (s == NULL)
		return;
	struct aaacfg c;
	char err[1024], text[1200] = "";
	const int rc = aaa_now(s->o.aaa, &c, err, sizeof err); /* (ldapd has the setting now) */
	const char *own_void = aaa_own_void(c.own, c.own_uid, store_find(s->o.store, c.own));
	if (strcmp(err, AAACFG_PENDING) != 0) { /* (that is over in a moment, and no fault) */
		if (err[0] != '\0') {
			struct buf b = {0};
			aaacfg_clean(&b, err);
			snprintf(text, sizeof text, "the outside password check's setting cannot be used: %s", buf_str(&b));
			buf_free(&b);
		}
		say(s, 0, text);
		text[0] = '\0';
		if (err[0] == '\0' && own_void[0] != '\0')
			snprintf(text, sizeof text, "%s does not log in by the unit's own password always any more: %s. Choose an administrator again (Login servers)",
				 c.own, own_void);
		say(s, 1, text);
	}
	int n = 0, k = 0;
	const struct user *u = store_users(s->o.store, &n);
	const struct pushed_list *given = s->o.store->pushed;
	const int ngiven = given != NULL ? given->n : 0;
	struct ldap_who *w = calloc((size_t)(n + ngiven) + 1, sizeof *w);
	if (w != NULL && (rc < 0 || c.mode == AAA_LDAP)) { /* (not known just now: asked about, if at all, as before) */
		for (int i = 0; i < n; i++)
			if (strcmp(u[i].name, c.own) != 0 || own_void[0] != '\0') /* (the directory has no say about him) */
				aaa_ldap_who(&w[k++], &u[i]);
		for (int i = 0; i < ngiven; i++) {
			const struct user *g = store_lookup(s->o.store, pushed_name(given, &given->u[i]));
			if (g != NULL && g->pushed_id[0] != '\0')
				aaa_ldap_who(&w[k++], g);
		}
		ldapd_people(s->d, w, k, store_pushed_state(s->o.store) != PUSHED_NOT_OPEN);
	}
	free(w);
	aaacfg_wipe(&c);
}

static void on_timer(struct loop *l, void *arg)
{
	(void)l;
	ldapside_look(arg);
}

struct ldapside *ldapside_new(const struct ldapside_opts *o)
{
	struct ldapside *s = calloc(1, sizeof *s);
	if (s == NULL)
		return NULL;
	s->o = *o;
	const struct ldapd_env env = {.state = o->state, .run = o->run, .helpers = o->helpers, .news = on_news, .arg = s};
	s->d = ldapd_new(&env);
	s->waking = s->d != NULL && loop_on_wake(o->l, on_wake, s) == 0;
	s->timer = s->waking ? loop_timer(o->l, LDAPSIDE_MS, true, on_timer, s) : -1;
	if (s->timer < 0) {
		ldapside_free(s);
		return NULL;
	}
	aaa_set_ldap(o->aaa, s->d);
	ldapside_look(s);
	on_wake(o->l, s); /* what was said while it began */
	return s;
}

void ldapside_free(struct ldapside *s)
{
	if (s == NULL)
		return;
	if (s->timer > 0)
		loop_timer_cancel(s->o.l, s->timer);
	if (s->waking) {
		loop_off_wake(s->o.l, on_wake, s);
		ldapd_events(s->d, on_event, s);
	}
	ldapd_free(s->d);
	free(s);
}

struct ldapd *ldapside_d(struct ldapside *s)
{
	return s != NULL ? s->d : NULL;
}
