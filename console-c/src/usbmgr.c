/* SPDX-License-Identifier: GPL-2.0-only */
/* usbmgr: see usbmgr.h. The model is console/internal/usbport (manager.go, change.go). */
#include "usbmgr.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "logaside.h"
#include "safefile.h"
#include "serial.h"
#include "unitid.h"
#include "usbmid.h"

#define LOOK_STACK (64 * 1024)

/* A look at sysfs, on its thread. */
struct look {
	pthread_mutex_t mu;
	struct loop *l; /* NULL: nobody waits for it any more */
	bool done;
	char *sys;
	struct usbadapter *was, *found;
	int nwas, n, ignored; /* n -1: no memory */
	int64_t began;
};

/* What is known of the comings of the adapter in a socket. */
struct plug {
	char place[40];
	char key[48];
	int64_t times[USBMGR_UNSTEADY_MAX + 2], since;
	int n;
	bool told;
};

struct con {
	struct hub *hub;
	char key[48]; /* the adapter the hub was last told of */
};

struct usbmgr {
	struct usbmgr_opts o; /* its strings are its own */
	struct hub_hooks hooks;
	char *path, *broken;
	struct usbdef *defs; /* by number */
	int ndefs;
	struct con con[USB_MAX];
	struct usbadapter *as;
	int nas, ignored;
	struct plug *plugs;
	int nplugs;
	int64_t timer, look_at;
	struct look *look;
	bool first; /* the first look is done */
	int events, dropped;
	int64_t budget_at;
	struct logaside *aside;
	/* the file, when a look changed the ports */
	unsigned gen, job_gen; /* of defs; what is being written */
	bool unsaved, saving;
	int64_t saved_at; /* 0: never */
	struct saver_job job;
	struct buf out, out_ids;
	char unit[UNITID_LEN]; /* the unit's id, for the ids' second copy; "" for none */
	void (*left)(void *arg, int n);
	void *left_arg;
};

__attribute__((format(printf, 2, 3)))
static void logf_(const struct usbmgr *m, const char *fmt, ...)
{
	char *t = NULL;
	va_list ap;
	if (m->o.log == NULL)
		return;
	va_start(ap, fmt);
	if (vasprintf(&t, fmt, ap) >= 0)
		m->o.log(t);
	va_end(ap);
	free(t);
}

/* A line of what happened by itself, for the unit alone. */
__attribute__((format(printf, 2, 3)))
static void eventf(const struct usbmgr *m, const char *fmt, ...)
{
	char *t = NULL;
	va_list ap;
	va_start(ap, fmt);
	if (vasprintf(&t, fmt, ap) >= 0 && m->o.event != NULL)
		m->o.event(m->o.arg, 0, t, NULL);
	va_end(ap);
	free(t);
}

/* One about port n, "USB-1" and what; safe: what a mothership has in its place. */
static void event_of(const struct usbmgr *m, int n, const char *what, const char *safe)
{
	char l[SYSLABEL_LEN], t[160], s[160];
	snprintf(t, sizeof t, "%s%s", sys_label(n, l), what);
	snprintf(s, sizeof s, "%s%s", l, safe);
	if (m->o.event != NULL)
		m->o.event(m->o.arg, n, t, s);
}

static void named(const struct usbmgr *m, int n, const char *id)
{
	if (m->o.named != NULL)
		m->o.named(m->o.arg, n, id);
}

static int at(int n)
{
	return n - USB_FIRST;
}

static struct usbadapter *adapter_of(const struct usbmgr *m, int n)
{
	for (int i = 0; i < m->nas; i++)
		if (m->as[i].n == n)
			return &m->as[i];
	return NULL;
}

/* ---- the file, written because of a look ---- */

static int file_begin(void *arg, char *err, size_t errlen)
{
	struct usbmgr *m = arg;
	(void)err;
	(void)errlen;
	m->out.len = m->out_ids.len = 0;
	m->job_gen = m->gen;
	usbdefs_encode(&m->out, m->defs, m->ndefs);
	usbmids_encode(&m->out_ids, m->unit, m->defs, m->ndefs);
	return 0;
}

static void rights_changed(const struct usbmgr *m)
{
	if (m->o.rights != NULL)
		m->o.rights(m->o.arg);
}

static int write_out(const char *path, const struct buf *out, char *err, size_t errlen)
{
	if (out->oom) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	return safefile_write(path, out->p, out->len, 0600, 1, err, errlen);
}

/* The ids' second copy, once the ports' file has them: alone they would be of ports that do not. */
static void write_ids(const struct usbmgr *m, const struct buf *ids)
{
	char why[600];
	if (usbmids_write(m->o.state, ids, why, sizeof why) != 0)
		logf_(m, "the second copy of the USB consoles' ids could not be written: %s", why);
}

static int file_write(void *arg, char *err, size_t errlen)
{
	struct usbmgr *m = arg;
	int rc = write_out(m->path, &m->out, err, errlen);
	if (rc == 0)
		write_ids(m, &m->out_ids);
	return rc;
}

/* The file has the ports as they were at gen. */
static void saved(struct usbmgr *m, unsigned gen)
{
	m->unsaved = gen != m->gen;
	m->saved_at = loop_now_ms(m->o.l);
}

static void file_done(void *arg, int rc, const char *err)
{
	struct usbmgr *m = arg;
	buf_free(&m->out);
	buf_free(&m->out_ids);
	m->out = m->out_ids = (struct buf){0};
	m->saving = false;
	if (rc == 0) {
		saved(m, m->job_gen);
		return;
	}
	m->saved_at = loop_now_ms(m->o.l); /* tried again a while later */
	logf_(m, "the USB consoles' file could not be written: %s", err);
}

static void save(struct usbmgr *m)
{
	if (m->saving || (m->o.saver != NULL && !saver_has_room(m->o.saver)))
		return; /* at a later look */
	m->saving = true;
	m->job = (struct saver_job){.begin = file_begin, .write = file_write, .done = file_done, .arg = m};
	if (m->o.saver != NULL) {
		saver_put(m->o.saver, &m->job);
		return;
	}
	file_begin(m, NULL, 0);
	int rc = file_write(m, m->job.err, sizeof m->job.err);
	file_done(m, rc, m->job.err);
}

/* ---- a look ---- */

/* The socket and interface of a key: what is before its "@". */
static void place_of(const char *key, char out[40])
{
	snprintf(out, 40, "%.*s", (int)strcspn(key, "@"), key);
}

/* Whether a comes and goes; its comings are noted. */
static bool unsteady(struct usbmgr *m, const struct usbadapter *a, int64_t now)
{
	char place[40];
	struct plug *p = NULL;
	place_of(a->key, place);
	for (int i = 0; i < m->nplugs && p == NULL; i++)
		if (strcmp(m->plugs[i].place, place) == 0)
			p = &m->plugs[i];
	if (p == NULL) {
		struct plug *v = realloc(m->plugs, (size_t)(m->nplugs + 1) * sizeof *v);
		if (v == NULL)
			return false;
		m->plugs = v;
		p = &v[m->nplugs++];
		memset(p, 0, sizeof *p);
		memcpy(p->place, place, sizeof place);
	}
	const int most = USBMGR_UNSTEADY_MAX + 2;
	if (strcmp(p->key, a->key) != 0) {
		snprintf(p->key, sizeof p->key, "%s", a->key);
		p->since = now;
		if (p->n == most)
			memmove(p->times, p->times + 1, (size_t)--p->n * sizeof p->times[0]);
		p->times[p->n++] = now;
	}
	int gone = 0;
	while (gone < p->n && now - p->times[gone] > USBMGR_UNSTEADY_IN_MS)
		gone++;
	memmove(p->times, p->times + gone, (size_t)(p->n - gone) * sizeof p->times[0]);
	p->n -= gone;
	if (now - p->since >= USBMGR_UNSTEADY_MS) {
		p->told = false;
		if (p->n > USBMGR_UNSTEADY_MAX)
			p->n = 0;
		return false;
	}
	if (!p->told && p->n <= USBMGR_UNSTEADY_MAX) /* once unsteady, only staying ends it */
		return false;
	if (!p->told)
		eventf(m, "the USB adapter in socket %s comes and goes: it is opened when it has stayed %d s", a->id.path,
		       USBMGR_UNSTEADY_MS / 1000);
	p->told = true;
	return true;
}

/* What is known of sockets that are empty, and have been for a while, is dropped. */
static void drop_plugs(struct usbmgr *m, const struct usbadapter *found, int n, int64_t now)
{
	int k = 0;
	for (int i = 0; i < m->nplugs; i++) {
		struct plug *p = &m->plugs[i];
		bool here = false;
		for (int j = 0; j < n && !here; j++) {
			char place[40];
			place_of(found[j].key, place);
			here = strcmp(place, p->place) == 0;
		}
		if (here || (p->n > 0 && now - p->times[p->n - 1] <= USBMGR_UNSTEADY_IN_MS))
			m->plugs[k++] = *p;
	}
	m->nplugs = k;
	if (k == 0) {
		free(m->plugs);
		m->plugs = NULL;
	}
}

static bool within_budget(struct usbmgr *m, int64_t now)
{
	if (now - m->budget_at >= USBMGR_BUDGET_MS || m->budget_at == 0) {
		if (m->dropped > 0)
			eventf(m, "%d more pluggings in and out were not recorded", m->dropped);
		m->budget_at = now;
		m->events = m->dropped = 0;
	}
	if (++m->events <= USBMGR_BUDGET)
		return true;
	m->dropped++;
	return false;
}

static bool has_key(const struct usbadapter *as, int n, const char *key)
{
	for (int i = 0; i < n; i++)
		if (strcmp(as[i].key, key) == 0)
			return true;
	return false;
}

/* What came and went between the adapters m has and found. */
static void plug_events(struct usbmgr *m, const struct usbadapter *found, int n, int64_t now)
{
	char x[USB_DESCRIBE];
	for (int p = USB_FIRST; p <= USB_LAST; p++) {
		const struct usbadapter *was = adapter_of(m, p);
		if (was != NULL && !has_key(found, n, was->key) && within_budget(m, now))
			event_of(m, p, " unplugged", " unplugged");
	}
	for (int i = 0; i < n; i++) {
		if (has_key(m->as, m->nas, found[i].key) || !within_budget(m, now))
			continue;
		if (found[i].n != 0)
			event_of(m, found[i].n, " plugged in", " plugged in");
		else
			eventf(m, "new USB adapter: %s", usb_describe(found[i].what, &found[i].id, x));
	}
}

static void left(const struct usbmgr *m, int n)
{
	if (m->left != NULL)
		m->left(m->left_arg, n);
}

/* Port n's hub is told of its adapter. */
static void tell(struct usbmgr *m, int n)
{
	struct con *c = &m->con[at(n)];
	const struct usbadapter *a = adapter_of(m, n);
	char dev[PATH_MAX];
	if (c->hub == NULL)
		return;
	if (c->key[0] != '\0' && (a == NULL || strcmp(c->key, a->key) != 0)) /* gone, or out and in again between two looks */
		left(m, n);
	if (a == NULL) {
		c->key[0] = '\0';
		hub_usb_seen(c->hub, HUB_USB_AWAY, NULL, m->look_at);
		return;
	}
	if (c->key[0] != '\0' && strcmp(c->key, a->key) != 0)
		hub_usb_seen(c->hub, HUB_USB_AWAY, NULL, m->look_at);
	snprintf(c->key, sizeof c->key, "%s", a->key);
	safefile_join(dev, sizeof dev, m->o.dev, a->node);
	const struct hub_adapter ha = {.dev = dev, .sys = m->o.sys, .key = a->key};
	hub_usb_seen(c->hub, a->unsteady ? HUB_USB_WAIT : HUB_USB_HERE, &ha, m->look_at);
}

/* A look, begun at began, found these (malloc'd: taken over). */
static void found_them(struct usbmgr *m, struct usbadapter *found, int n, int ignored, int64_t began)
{
	bool moved;
	unsigned shared = usb_match(found, n, m->defs, m->ndefs, &moved);
	for (int i = 0; i < n; i++)
		found[i].unsteady = unsteady(m, &found[i], began);
	drop_plugs(m, found, n, began);
	for (int i = 0; i < USB_MAX; i++)
		if ((shared & 1u << i) != 0)
			event_of(m, USB_FIRST + i, " is known by its socket from now on: another adapter has its serial number",
				 ": another adapter says it is the same one");
	if (m->first)
		plug_events(m, found, n, began);
	free(m->as);
	m->as = found;
	m->nas = n;
	m->ignored = ignored;
	m->look_at = began;
	m->first = true;
	if (moved || shared != 0) {
		m->gen++;
		m->unsaved = true;
	}
	if (m->unsaved && (shared != 0 || m->saved_at == 0 || began - m->saved_at >= USBMGR_PATHS_MS))
		save(m);
	for (int i = 0; i < m->ndefs; i++)
		tell(m, m->defs[i].n);
}

static void look_free(struct look *k)
{
	pthread_mutex_destroy(&k->mu);
	free(k->sys);
	free(k->was);
	free(k->found);
	free(k);
}

static void *look_run(void *arg)
{
	struct look *k = arg;
	k->n = usb_scan(k->sys, k->was, k->nwas, &k->found, &k->ignored);
	pthread_mutex_lock(&k->mu);
	bool wanted = k->l != NULL;
	k->done = true;
	if (wanted)
		loop_wake(k->l);
	pthread_mutex_unlock(&k->mu);
	if (!wanted)
		look_free(k);
	return NULL;
}

/* Have a thread look; nothing when there is no memory for it (the next one will). */
static void look_begin(struct usbmgr *m)
{
	struct look *k = calloc(1, sizeof *k);
	pthread_t th;
	pthread_attr_t attr;
	sigset_t all, old;
	if (k == NULL)
		return;
	pthread_mutex_init(&k->mu, NULL);
	k->l = m->o.l;
	k->began = loop_now_ms(m->o.l);
	k->sys = strdup(m->o.sys);
	if (m->nas > 0 && (k->was = malloc((size_t)m->nas * sizeof *k->was)) != NULL) {
		memcpy(k->was, m->as, (size_t)m->nas * sizeof *k->was);
		k->nwas = m->nas;
	}
	if (k->sys == NULL || (m->nas > 0 && k->was == NULL) || pthread_attr_init(&attr) != 0) {
		look_free(k);
		return;
	}
	(void)pthread_attr_setstacksize(&attr, LOOK_STACK);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	sigfillset(&all); /* the signals are the loop's */
	pthread_sigmask(SIG_SETMASK, &all, &old);
	int e = pthread_create(&th, &attr, look_run, k);
	pthread_sigmask(SIG_SETMASK, &old, NULL);
	pthread_attr_destroy(&attr);
	if (e != 0)
		look_free(k);
	else
		m->look = k;
}

static void on_look(struct loop *l, void *arg)
{
	struct usbmgr *m = arg;
	struct look *k = m->look;
	(void)l;
	if (k == NULL)
		return;
	pthread_mutex_lock(&k->mu);
	bool done = k->done;
	pthread_mutex_unlock(&k->mu); /* the thread's last touch when done */
	if (!done)
		return;
	m->look = NULL;
	struct usbadapter *found = k->found;
	k->found = NULL;
	if (k->n >= 0)
		found_them(m, found, k->n, k->ignored, k->began);
	else
		free(found);
	look_free(k);
}

void usbmgr_gone(struct usbmgr *m)
{
	int nrights = 0, n = 0;
	if (m == NULL || m->broken != NULL || m->o.users == NULL)
		return;
	for (int i = 0; i < m->ndefs; i++)
		nrights += m->defs[i].nrights;
	if (nrights == 0)
		return;
	const struct user *u = m->o.users(m->o.arg, &n);
	if (!usbdefs_keep(m->defs, m->ndefs, u, n, NULL, 0, false))
		return;
	m->gen++;
	m->unsaved = true;
	rights_changed(m);
	save(m);
}

static void on_timer(struct loop *l, void *arg)
{
	struct usbmgr *m = arg;
	usbmgr_gone(m); /* con-users */
	if (m->look != NULL)
		return;
	if (usb_any(m->o.sys) != 0)
		look_begin(m);
	else if (!m->first || m->nas > 0 || m->nplugs > 0 || m->ndefs > 0)
		found_them(m, NULL, 0, 0, loop_now_ms(l));
}

/* ---- the ports ---- */

/* One adapter from another, as usbdefs_match does: its socket only if it has no serial number. */
static const struct snapshot_owner *owner(const struct usbdef *d, struct snapshot_owner *out)
{
	const char *const facts[] = {"usb", d->id.vendor, d->id.product, d->id.serial, d->id.iface, d->id.serial[0] != '\0' ? "" : d->id.path};
	return snapshot_owner_of(out, facts, 6);
}

static void relog(void *arg, int n)
{
	struct usbmgr *m = arg;
	const struct usbdef *d = usbmgr_def(m, n);
	if (d == NULL)
		return;
	if (portlog_set_off(m->o.pl, n, m->o.log_dir == NULL || d->cfg.log_off || logaside_blocked(m->aside, n)) != 0)
		logf_(m, "port-%d: nothing is logged: cannot allocate memory", n);
	struct hub *h = usbmgr_hub(m, n);
	if (h == NULL)
		return;
	char line[32];
	struct snapshot_owner o;
	line_short(&d->cfg.line, line);
	hub_logged(h, !d->cfg.log_off);
	snapshot_port(m->o.snaps, n, h, d->cfg.name, line, owner(d, &o));
}

static void aside_event(void *arg, int n, const char *text)
{
	(void)n;
	eventf(arg, "%s", text);
}

static void watch(struct usbmgr *m, const struct usbdef *d)
{
	char l[SYSLABEL_LEN];
	if (alerts_watch(m->o.alerts, d->n, usbdef_label(d), d->cfg.alerts, d->cfg.nalerts) != 0)
		logf_(m, "%s's alert texts are not watched: cannot allocate memory", sys_label(d->n, l));
}

static void add(struct usbmgr *m, const struct usbdef *d)
{
	char name[16], l[SYSLABEL_LEN];
	struct con *c = &m->con[at(d->n)];
	snprintf(name, sizeof name, "usb-%d", d->n - USB_FIRST + 1);
	c->key[0] = '\0';
	c->hub = hub_new_usb(m->o.l, d->n, name, &d->cfg, &m->hooks);
	if (c->hub == NULL) {
		logf_(m, "%s: cannot allocate memory", sys_label(d->n, l));
		return;
	}
	relog(m, d->n);
	watch(m, d);
	named(m, d->n, d->mid);
}

static void take_away(struct usbmgr *m, int n, const char *by)
{
	char text[320], l[SYSLABEL_LEN];
	struct con *c = &m->con[at(n)];
	struct hub *h = c->hub;
	left(m, n);
	named(m, n, "");
	c->hub = NULL;
	c->key[0] = '\0';
	snapshot_remove(m->o.snaps, n);
	if (h != NULL) {
		snprintf(text, sizeof text, "%s was forgotten by %s", sys_label(n, l), by);
		hub_remove(h, text);
		hub_free(h);
	}
	portlog_set_off(m->o.pl, n, true);
	alerts_forget(m->o.alerts, n);
}

struct hub *usbmgr_hub(const struct usbmgr *m, int n)
{
	return m != NULL && usb_is(n) ? m->con[at(n)].hub : NULL;
}

const struct usbdef *usbmgr_def(const struct usbmgr *m, int n)
{
	return m != NULL ? usbdefs_find(m->defs, m->ndefs, n) : NULL;
}

const struct usbdef *usbmgr_defs(const struct usbmgr *m, int *n)
{
	*n = m != NULL ? m->ndefs : 0;
	return m != NULL ? m->defs : NULL;
}

void usbmgr_level(const struct usbmgr *m, const char *user, unsigned uid, unsigned char usb[USB_MAX])
{
	for (int i = 0; m != NULL && i < m->ndefs; i++)
		usb[at(m->defs[i].n)] = (unsigned char)usbdef_level(&m->defs[i], user, uid);
}

bool usbmgr_present(const struct usbmgr *m, int n)
{
	return m != NULL && usb_is(n) && adapter_of(m, n) != NULL;
}

bool usbmgr_dtr(const struct usbmgr *m, int n)
{
	const struct usbadapter *a = m != NULL && usb_is(n) ? adapter_of(m, n) : NULL;
	return a != NULL && serial_has_dtr(a->node);
}

bool usbmgr_reach(const struct usbmgr *m, int n, const char *id)
{
	const struct usbdef *d = usbmgr_def(m, n);
	const struct usbadapter *a = d != NULL ? adapter_of(m, n) : NULL;
	struct hub *h = usbmgr_hub(m, n);
	struct hub_info info = {.state = ""};
	if (a == NULL || a->unsteady || h == NULL || d->cfg.off || id[0] == '\0' || strcmp(d->mid, id) != 0)
		return false;
	hub_info(h, &info);
	return strcmp(info.state, "open") == 0;
}

void usbmgr_on_left(struct usbmgr *m, void (*fn)(void *arg, int n), void *arg)
{
	if (m == NULL)
		return;
	m->left = fn;
	m->left_arg = arg;
}

bool usbmgr_log_held(struct usbmgr *m, int n)
{
	return m != NULL && logaside_held(m->aside, n);
}

const char *usbmgr_err(const struct usbmgr *m)
{
	return m->broken;
}

/* ---- the list ---- */

static const char *jbool(bool v)
{
	return v ? "true" : "false";
}

static void put_str(struct buf *b, const char *name, const char *s)
{
	buf_addf(b, "\"%s\":", name);
	gj_quote(b, s, strlen(s));
}

static void put_id(struct buf *b, const struct usbid *id)
{
	buf_addf(b, ",\"vendor\":\"%s\",\"product\":\"%s\",", id->vendor, id->product);
	put_str(b, "serial", id->serial);
	buf_addf(b, ",\"path\":\"%s\",\"iface\":\"%s\"}", id->path, id->iface);
}

void usbmgr_port_json(struct usbmgr *m, int n, struct buf *b)
{
	const struct usbdef *d = usbmgr_def(m, n);
	struct hub_info info = {.state = ""};
	char l[SYSLABEL_LEN];
	if (d == NULL)
		return;
	if (usbmgr_hub(m, n) != NULL)
		hub_info(usbmgr_hub(m, n), &info);
	buf_addf(b, "{\"n\":%d,\"label\":\"%s\",", n, sys_label(n, l));
	put_str(b, "name", d->cfg.name);
	buf_adds(b, ",");
	put_str(b, "what", d->what);
	buf_addf(b, ",\"cable\":%s,\"present\":%s,\"by\":\"%s\",", jbool(d->cable),
		 jbool(usbmgr_present(m, n)), d->by_serial ? "serial" : "socket");
	put_str(b, "state", info.state);
	buf_addf(b, ",\"off\":%s", jbool(d->cfg.off));
	put_id(b, &d->id);
}

static int by_socket(const void *a, const void *b)
{
	const struct usbadapter *x = *(const struct usbadapter *const *)a, *y = *(const struct usbadapter *const *)b;
	int c = strcmp(x->id.path, y->id.path);
	return c != 0 ? c : strcmp(x->id.iface, y->id.iface);
}

void usbmgr_view(struct usbmgr *m, struct buf *b)
{
	const struct usbadapter *new[USB_LOOK_MAX];
	int k = 0;
	for (int i = 0; i < m->nas; i++)
		if (m->as[i].n == 0)
			new[k++] = &m->as[i];
	qsort(new, (size_t)k, sizeof new[0], by_socket);
	buf_addf(b, "{\"max\":%d,\"ignored\":%d,\"ports\":[", USB_MAX, m->ignored);
	for (int i = 0; i < m->ndefs; i++) {
		if (i > 0)
			buf_adds(b, ",");
		usbmgr_port_json(m, m->defs[i].n, b);
	}
	buf_adds(b, "],\"new\":[");
	for (int i = 0; i < k; i++) {
		const struct usbadapter *a = new[i];
		buf_adds(b, i > 0 ? ",{" : "{");
		put_str(b, "key", a->key);
		buf_adds(b, ",");
		put_str(b, "what", a->what);
		buf_addf(b, ",\"cable\":%s,\"by\":\"%s\",\"unsteady\":%s", jbool(a->cable),
			 usb_known_by_serial(a, m->defs, m->ndefs, 0) ? "serial" : "socket", jbool(a->unsteady));
		put_id(b, &a->id);
	}
	buf_adds(b, "]}");
}

/* ---- a change ---- */

struct usbchange {
	struct usbmgr *m;
	enum usbchange_of what;
	int n;
	char key[48], by[256];
	struct usbdef d; /* the port as it is to be (USB_SETUP: its name and settings; USB_SET: its settings) */
	struct portcfg base; /* USB_SET: the port's settings when it was asked for */
	bool same, begun, based;
	unsigned gen;
	struct buf out; /* the file */
	struct buf ids; /* and the ids' second copy */
	/* USB_RIGHTS */
	char user[33];
	unsigned uid;
	unsigned char usb[USB_MAX];
	struct buf was; /* the file as it was */
	bool torn;      /* it could not be put back */
};

struct usbchange *usbchange_new(struct usbmgr *m, enum usbchange_of what, int n, const char *key, const char *name,
				const struct portcfg *cfg, const char *by)
{
	struct usbchange *c = calloc(1, sizeof *c);
	if (c == NULL)
		return NULL;
	c->m = m;
	c->what = what;
	c->n = n;
	/* too long a key is no adapter's */
	snprintf(c->key, sizeof c->key, "%s", key != NULL && strlen(key) < sizeof c->key ? key : "");
	snprintf(c->by, sizeof c->by, "%s", by);
	portcfg_default(&c->d.cfg);
	if (cfg != NULL && portcfg_copy(&c->d.cfg, cfg) != 0) {
		free(c);
		return NULL;
	}
	if (name != NULL) /* cut, it is still too long for the rules */
		snprintf(c->d.cfg.name, sizeof c->d.cfg.name, "%s", name);
	return c;
}

void usbchange_free(struct usbchange *c)
{
	if (c == NULL)
		return;
	buf_free(&c->out);
	buf_free(&c->ids);
	buf_free(&c->was);
	usbdef_free(&c->d);
	portcfg_free(&c->base, 1);
	free(c);
}

int usbchange_port(const struct usbchange *c)
{
	return c->n;
}

bool usbchange_same(const struct usbchange *c)
{
	return c->same;
}

__attribute__((format(printf, 5, 6)))
static int refuse(int *status, int code, char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	*status = code;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

/* The adapter with the change's key, if it is no port yet. */
static struct usbadapter *new_adapter(const struct usbchange *c, int *status, char *err, size_t errlen)
{
	const struct usbmgr *m = c->m;
	char l[SYSLABEL_LEN];
	for (int i = 0; i < m->nas; i++) {
		if (c->key[0] == '\0' || strcmp(m->as[i].key, c->key) != 0)
			continue;
		if (m->as[i].n == 0)
			return &m->as[i];
		refuse(status, 409, err, errlen, "that adapter is %s already", sys_label(m->as[i].n, l));
		return NULL;
	}
	refuse(status, 409, err, errlen, "that adapter is not there any more: look again");
	return NULL;
}

/* d uses a from now on. */
static void use(const struct usbmgr *m, struct usbdef *d, const struct usbadapter *a, int skip)
{
	memcpy(d->what, a->what, sizeof d->what);
	d->cable = a->cable;
	d->id = a->id;
	d->by_serial = usb_known_by_serial(a, m->defs, m->ndefs, skip);
}

static int clash(const struct usbmgr *m, int n, int port, char *err, size_t errlen)
{
	if (port == 0)
		return 0;
	if (usbdefs_ssh_clash(m->defs, m->ndefs, n, port, err, errlen) != 0)
		return -1;
	return m->o.clash != NULL ? m->o.clash(m->o.arg, n, port, err, errlen) : 0;
}

void usbchange_rights(struct usbchange *c, const char *user, unsigned uid, const unsigned char usb[USB_MAX])
{
	snprintf(c->user, sizeof c->user, "%s", user);
	c->uid = uid;
	memcpy(c->usb, usb, sizeof c->usb);
}

void usbchange_undo(struct usbchange *c)
{
	char err[700];
	if (!c->same && write_out(c->m->path, &c->was, err, sizeof err) != 0)
		c->torn = true;
}

/* Whether the port's rights change: the user's name with another uid is somebody else's. */
static bool other_right(const struct usbchange *c, const struct usbdef *d)
{
	enum level l = (enum level)c->usb[at(d->n)];
	if (usbdef_level(d, c->user, c->uid) != l)
		return true;
	for (int i = 0; i < d->nrights; i++)
		if (strcmp(d->rights[i].user, c->user) == 0 && d->rights[i].uid != c->uid)
			return true;
	return false;
}

/* Go's SetRights. */
static int rights_begin(struct usbchange *c, int *status, char *err, size_t errlen)
{
	struct usbmgr *m = c->m;
	char l[SYSLABEL_LEN];
	*status = 400;
	c->torn = false;
	bool same = true;
	for (int i = 0; i < USB_MAX; i++) {
		if (c->usb[i] == LEVEL_NONE)
			continue;
		if (m->broken != NULL)
			return refuse(status, 400, err, errlen, "the USB consoles could not be loaded: %s", m->broken);
		if (usbmgr_def(m, USB_FIRST + i) == NULL)
			return refuse(status, 400, err, errlen, "there is no USB console %s", sys_label(USB_FIRST + i, l));
	}
	for (int i = 0; i < m->ndefs && same; i++)
		same = !other_right(c, &m->defs[i]);
	c->same = same;
	if (same)
		return 0;
	struct usbdef *next;
	int rc = usbdefs_copy(&next, m->defs, m->ndefs), n = rc == 0 ? m->ndefs : 0;
	for (int i = 0; i < n && rc == 0; i++)
		rc = usbdef_give(&next[i], c->user, c->uid, (enum level)c->usb[at(next[i].n)]);
	c->out.len = c->was.len = 0;
	if (rc == 0) {
		usbdefs_encode(&c->out, next, n);
		usbdefs_encode(&c->was, m->defs, n);
	}
	usbdefs_free(next, n);
	if (rc != 0 || c->out.oom || c->was.oom)
		return refuse(status, 500, err, errlen, "%s", safefile_errstr(ENOMEM));
	if (c->out.len > USB_FILE_MAX)
		return refuse(status, 400, err, errlen,
			      "the rights on the USB consoles were not kept: the USB consoles and the rights on them would need more than %d KiB",
			      (int)(USB_FILE_MAX >> 10));
	c->gen = m->gen;
	*status = 500;
	c->begun = true;
	return 0;
}

int usbchange_begin(struct usbchange *c, int *status, char *err, size_t errlen)
{
	struct usbmgr *m = c->m;
	char l[SYSLABEL_LEN], why[300];
	const struct usbadapter *a = NULL;
	*status = 500;
	c->begun = c->same = false;
	if (c->what == USB_RIGHTS)
		return rights_begin(c, status, err, errlen);
	if (m->broken != NULL)
		return refuse(status, 503, err, errlen, "the USB consoles could not be loaded: %s", m->broken);
	if (c->what == USB_SETUP) {
		if ((a = new_adapter(c, status, err, errlen)) == NULL)
			return -1;
		c->n = 0;
		for (int n = USB_FIRST; n <= USB_LAST && c->n == 0; n++)
			if (usbmgr_def(m, n) == NULL)
				c->n = n;
		if (c->n == 0)
			return refuse(status, 409, err, errlen, "%d USB consoles are remembered already: forget one first", USB_MAX);
		c->d.n = c->n;
		use(m, &c->d, a, 0);
		if (unitid_new(c->d.mid, err, errlen) != 0)
			return -1;
		c->d.cfg.ssh_off = false;
		c->d.cfg.ssh_off = clash(m, c->n, usbdef_ssh_at(&c->d), why, sizeof why) != 0; /* the administrator chooses one */
	}
	const struct usbdef *old = usbmgr_def(m, c->n);
	if (old == NULL && c->what != USB_SETUP)
		return refuse(status, 404, err, errlen, USBMGR_NO_PORT);
	bool there = usbmgr_present(m, c->n);
	if (c->what == USB_FORGET && usbmgr_hub(m, c->n) != NULL && hub_usb_trying(usbmgr_hub(m, c->n)))
		return refuse(status, 409, err, errlen, HUB_ERR_LINE_BUSY, sys_label(c->n, l));
	if (c->what == USB_FORGET && there && !old->cfg.off)
		return refuse(status, 409, err, errlen, "%s is in use: unplug it or turn it off first", sys_label(c->n, l));
	if (c->what == USB_ASSIGN) {
		if (there)
			return refuse(status, 409, err, errlen, "%s is plugged in: only the settings of an unplugged one can be used",
				      sys_label(c->n, l));
		if ((a = new_adapter(c, status, err, errlen)) == NULL)
			return -1;
		struct hub_info info = {.state = ""};
		if (usbmgr_hub(m, c->n) != NULL)
			hub_info(usbmgr_hub(m, c->n), &info);
		if (info.closing)
			return refuse(status, 409, err, errlen, "%s's former adapter is still open: try again in a moment",
				      sys_label(c->n, l));
		if (unitid_new(c->d.mid, err, errlen) != 0) /* another adapter is another console to a mothership */
			return -1;
	}
	if (c->what == USB_SET && !c->based) {
		if (portcfg_copy(&c->base, &old->cfg) != 0)
			return refuse(status, 500, err, errlen, "%s", safefile_errstr(ENOMEM));
		c->based = true;
	} else if (c->what == USB_SET && !portcfg_same(&c->base, &old->cfg)) {
		/* somebody else's, made while the adapter was asked or this waited its turn, is not undone */
		return refuse(status, 409, err, errlen, HUB_ERR_LINE_BUSY, sys_label(c->n, l));
	}
	if (c->what == USB_SET) {
		*status = 400;
		if (portcfg_validate(&c->d.cfg, err, errlen) != 0 || clash(m, c->n, usbdef_ssh_at(&(struct usbdef){.n = c->n, .cfg = c->d.cfg}), err, errlen) != 0)
			return -1;
		if ((c->same = portcfg_same(&c->d.cfg, &old->cfg))) {
			c->begun = true;
			return 0;
		}
	}
	if (c->what == USB_SETUP) { /* set_up's room for it, while it can still be refused */
		struct usbdef *v = realloc(m->defs, (size_t)(m->ndefs + 1) * sizeof *v);
		if (v == NULL)
			return refuse(status, 500, err, errlen, "%s", safefile_errstr(ENOMEM));
		m->defs = v;
	}
	/* the ports as they are to be: shallow, but for nothing of it outlives this function */
	struct usbdef *next = malloc((USB_MAX + 1) * sizeof *next);
	if (next == NULL)
		return refuse(status, 500, err, errlen, "%s", safefile_errstr(ENOMEM));
	int k = 0;
	for (int i = 0; i < m->ndefs; i++) {
		if (c->what == USB_SETUP && k == i && m->defs[i].n > c->n)
			next[k++] = c->d;
		if (m->defs[i].n == c->n && c->what == USB_FORGET)
			continue;
		next[k] = m->defs[i];
		if (next[k].n == c->n && c->what == USB_SET)
			next[k].cfg = c->d.cfg;
		if (next[k].n == c->n && c->what == USB_ASSIGN) {
			use(m, &next[k], a, c->n);
			memcpy(next[k].mid, c->d.mid, sizeof next[k].mid);
		}
		k++;
	}
	if (c->what == USB_SETUP && k == m->ndefs)
		next[k++] = c->d;
	*status = 400;
	int rc = usbdefs_check(next, k, err, errlen);
	if (rc == 0) {
		c->out.len = c->ids.len = 0;
		usbdefs_encode(&c->out, next, k);
		usbmids_encode(&c->ids, m->unit, next, k);
		if (c->out.len > USB_FILE_MAX)
			rc = refuse(status, 500, err, errlen, "the USB consoles and the rights on them would need more than %d KiB",
				    (int)(USB_FILE_MAX >> 10));
		c->gen = m->gen;
		*status = 500;
		c->begun = true;
	}
	free(next);
	return rc;
}

int usbchange_write(struct usbchange *c, char *err, size_t errlen)
{
	int rc = c->same ? 0 : write_out(c->m->path, &c->out, err, errlen);
	if (rc == 0 && !c->same && c->what != USB_RIGHTS)
		write_ids(c->m, &c->ids);
	return rc;
}

static void failed(struct usbchange *c, char *err, size_t errlen)
{
	char was[SAVER_ERR];
	if (!c->begun || err == NULL)
		return;
	snprintf(was, sizeof was, "%s", err);
	snprintf(err, errlen, "%s: %.900s",
		 c->what == USB_RIGHTS ? "the rights on the USB consoles were not kept" :
		 c->what == USB_SETUP ? "the USB console was not kept" :
		 c->what == USB_SET ? "the settings were not kept" : "the change was not kept", was);
}

/* The adapter the change is about is port n's now. */
static void take(struct usbmgr *m, const char *key, int n)
{
	for (int i = 0; i < m->nas; i++)
		if (strcmp(m->as[i].key, key) == 0) {
			m->as[i].n = n;
		}
	tell(m, n);
}

static void set_up(struct usbchange *c, struct buf *line)
{
	struct usbmgr *m = c->m;
	char l[SYSLABEL_LEN], x[USB_DESCRIBE];
	struct usbdef *v = realloc(m->defs, (size_t)(m->ndefs + 1) * sizeof *v);
	if (v == NULL) { /* on file: there after the next start */
		logf_(m, "%s: cannot allocate memory", sys_label(c->n, l));
		return;
	}
	m->defs = v;
	int i = m->ndefs;
	while (i > 0 && v[i - 1].n > c->n)
		i--;
	memmove(&v[i + 1], &v[i], (size_t)(m->ndefs - i) * sizeof *v);
	v[i] = c->d; /* no alert texts of its own yet */
	m->ndefs++;
	logaside_new_port(m->aside, c->n);
	add(m, &v[i]);
	take(m, c->key, c->n);
	buf_addf(line, "%s set up: %s", sys_label(c->n, l), usb_describe(v[i].what, &v[i].id, x));
}

static void assign(struct usbchange *c, struct usbdef *d, struct buf *line)
{
	struct usbmgr *m = c->m;
	char l[SYSLABEL_LEN], now[USB_DESCRIBE], before[USB_DESCRIBE];
	const struct usbadapter *a = NULL;
	for (int i = 0; i < m->nas; i++)
		if (strcmp(m->as[i].key, c->key) == 0)
			a = &m->as[i];
	if (a == NULL) { /* pulled out while the file was written: as the file has it, and unplugged */
		struct usbdef *all;
		int n;
		char err[300];
		if (usbdefs_parse(c->out.p, c->out.len, &all, &n, err, sizeof err) != 0)
			return;
		const struct usbdef *f = usbdefs_find(all, n, c->n);
		usb_describe(d->what, &d->id, before);
		if (f != NULL) {
			memcpy(d->what, f->what, sizeof d->what);
			d->id = f->id;
			d->cable = f->cable;
			d->by_serial = f->by_serial;
		}
		usbdefs_free(all, n);
	} else {
		usb_describe(d->what, &d->id, before);
		use(m, d, a, c->n);
	}
	usb_describe(d->what, &d->id, now);
	memcpy(d->mid, c->d.mid, sizeof d->mid);
	named(m, c->n, d->mid);
	char text[USB_DESCRIBE + 300];
	snprintf(text, sizeof text, "another adapter by %s: %s", c->by, now);
	portlog_event(m->o.pl, c->n, text);
	if (usbmgr_hub(m, c->n) != NULL)
		hub_forget_output(usbmgr_hub(m, c->n));
	struct snapshot_owner o;
	snapshot_adopt(m->o.snaps, c->n, owner(d, &o));
	relog(m, c->n);
	if (d->cfg.name[0] == '\0')
		watch(m, d); /* the label is what the adapter is */
	take(m, c->key, c->n);
	buf_addf(line, "%s uses another adapter: %s, before: %s", sys_label(c->n, l), now, before);
}

static void forget(struct usbchange *c, struct usbdef *d, struct buf *line)
{
	struct usbmgr *m = c->m;
	char l[SYSLABEL_LEN], x[USB_DESCRIBE];
	take_away(m, c->n, c->by);
	buf_addf(line, "%s forgotten: name ", sys_label(c->n, l));
	go_quote(line, d->cfg.name, strlen(d->cfg.name));
	buf_addf(line, ", %s", usb_describe(d->what, &d->id, x));
	usbdef_free(d);
	int i = (int)(d - m->defs);
	memmove(d, d + 1, (size_t)(m->ndefs - i - 1) * sizeof *d);
	if (--m->ndefs == 0) {
		free(m->defs);
		m->defs = NULL;
	}
	for (int k = 0; k < m->nas; k++)
		if (m->as[k].n == c->n)
			m->as[k].n = 0;
	logaside_gone(m->aside, c->n);
}

static void set(struct usbchange *c, struct usbdef *d)
{
	struct usbmgr *m = c->m;
	char err[300];
	const struct portcfg was = d->cfg;
	bool texts = strcmp(was.name, c->d.cfg.name) != 0 || was.nalerts != c->d.cfg.nalerts;
	for (int i = 0; i < was.nalerts && !texts; i++)
		texts = strcmp(was.alerts[i], c->d.cfg.alerts[i]) != 0;
	d->cfg = c->d.cfg;
	c->d.cfg = was; /* freed with the change */
	if (usbmgr_hub(m, c->n) != NULL && hub_configure(usbmgr_hub(m, c->n), &d->cfg, c->by, err, sizeof err) != 0)
		logf_(m, "port-%d: %s", c->n, err);
	relog(m, c->n);
	if (texts)
		watch(m, d);
}

static void give(struct usbchange *c)
{
	struct usbmgr *m = c->m;
	for (int i = 0; i < m->ndefs; i++)
		if (usbdef_give(&m->defs[i], c->user, c->uid, (enum level)c->usb[at(m->defs[i].n)]) != 0)
			logf_(m, "a right on the USB consoles holds after the next start: cannot allocate memory");
}

void usbchange_end(struct usbchange *c, int rc, struct buf *line, char *err, size_t errlen)
{
	struct usbmgr *m = c->m;
	if (rc != 0) {
		failed(c, err, errlen);
		if (c->torn) { /* what holds goes to the file at the next look */
			m->unsaved = true;
			m->saved_at = 0;
		}
		return;
	}
	if (c->same)
		return;
	struct usbdef *d = usbdefs_find(m->defs, m->ndefs, c->n);
	bool as_written = c->gen == m->gen;
	if (c->what == USB_RIGHTS)
		give(c);
	else if (c->what == USB_SETUP)
		set_up(c, line);
	else if (d != NULL && c->what == USB_ASSIGN)
		assign(c, d, line);
	else if (d != NULL && c->what == USB_FORGET)
		forget(c, d, line);
	else if (d != NULL)
		set(c, d);
	m->gen++;
	rights_changed(m);
	saved(m, as_written ? m->gen : m->gen - 1); /* what a look found meanwhile is still to be written */
}

/* ---- starting, stopping ---- */

static void free_all(struct usbmgr *m)
{
	free((char *)m->o.state);
	free((char *)m->o.sys);
	free((char *)m->o.dev);
	free((char *)m->o.log_dir);
	free(m->path);
	free(m->broken);
	usbdefs_free(m->defs, m->ndefs);
	free(m->as);
	free(m->plugs);
	buf_free(&m->out);
	buf_free(&m->out_ids);
	free(m);
}

/* Go's Start and keepIDs: every port its id, and both files saying so. What cannot be written holds all the same, and is
 * tried again. 0, or -1: no random numbers. */
static int keep_ids(struct usbmgr *m, char *err, size_t errlen)
{
	char why[700];
	int rc = usbmids_take(m->o.state, m->defs, m->ndefs, false, err, errlen);
	if (rc < 0)
		return -1;
	file_begin(m, NULL, 0);
	if (rc > 0 && write_out(m->path, &m->out, why, sizeof why) != 0) {
		logf_(m, "the USB consoles' ids could not be written: %s", why);
		m->gen++;
		m->unsaved = true;
	} else {
		write_ids(m, &m->out_ids);
	}
	buf_free(&m->out);
	buf_free(&m->out_ids);
	m->out = m->out_ids = (struct buf){0};
	return 0;
}

struct usbmgr *usbmgr_new(const struct usbmgr_opts *o, char *err, size_t errlen)
{
	struct usbmgr *m = calloc(1, sizeof *m);
	char path[PATH_MAX], why[700];
	if (m == NULL)
		goto oom;
	m->o = *o;
	bool logs = o->log_dir != NULL && o->log_dir[0] != '\0';
	safefile_join(path, sizeof path, o->state, USB_FILE);
	m->o.state = strdup(o->state);
	m->o.sys = strdup(o->sys != NULL ? o->sys : "/sys");
	m->o.dev = strdup(o->dev != NULL ? o->dev : "/dev");
	m->o.log_dir = logs ? strdup(o->log_dir) : NULL;
	m->path = strdup(path);
	if (o->hooks != NULL)
		m->hooks = *o->hooks;
	if (m->o.every_ms <= 0)
		m->o.every_ms = USBMGR_EVERY_MS;
	if (m->o.state == NULL || m->o.sys == NULL || m->o.dev == NULL || m->path == NULL || (logs && m->o.log_dir == NULL))
		goto oom;
	if (usbdefs_load(o->state, &m->defs, &m->ndefs, why, sizeof why) != 0) {
		if ((m->broken = strdup(why)) == NULL)
			goto oom;
		return m; /* the unit goes on without them; the file is left as it is */
	}
	(void)unitid_read(o->state, m->unit);
	if (keep_ids(m, why, sizeof why) != 0) {
		snprintf(err, errlen, "%s", why);
		free_all(m);
		return NULL;
	}
	safefile_join(path, sizeof path, o->state, USB_LOGS_HELD);
	const struct logaside_opts ao = {.l = o->l, .first = USB_FIRST, .count = USB_MAX, .pl = o->pl, .dir = m->o.log_dir,
					 .held_path = path, .saver = o->saver, .arg = m, .event = aside_event,
					 .relog = relog, .log = o->log};
	if ((m->aside = logaside_new(&ao)) == NULL)
		goto oom;
	m->timer = loop_timer(o->l, m->o.every_ms, true, on_timer, m);
	if (m->timer < 0 || loop_on_wake(o->l, on_look, m) != 0) {
		loop_timer_cancel(o->l, m->timer);
		snprintf(err, errlen, "too many parts wait for the loop");
		logaside_free(m->aside);
		free_all(m);
		return NULL;
	}
	for (int i = 0; i < m->ndefs; i++)
		add(m, &m->defs[i]);
	on_timer(o->l, m); /* the first look, now */
	return m;
oom:
	snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
	if (m != NULL)
		free_all(m);
	return NULL;
}

bool usbmgr_free(struct usbmgr *m)
{
	bool ok = true;
	if (m == NULL)
		return true;
	if (m->broken == NULL) {
		if (m->saving)
			saver_drain(m->o.saver);
		if (m->unsaved) { /* the last socket: another adapter in the one on file would get the port */
			save(m);
			if (m->saving)
				saver_drain(m->o.saver);
			ok = !m->unsaved || saver_sealed(m->o.saver); /* (a restore has put its own there) */
		}
		loop_timer_cancel(m->o.l, m->timer);
		loop_off_wake(m->o.l, on_look, m);
		struct look *k = m->look;
		if (k != NULL) {
			pthread_mutex_lock(&k->mu);
			bool done = k->done;
			k->l = NULL;
			pthread_mutex_unlock(&k->mu);
			if (done)
				look_free(k);
		}
		for (int i = 0; i < USB_MAX; i++)
			if (m->con[i].hub != NULL)
				hub_free(m->con[i].hub);
		logaside_free(m->aside);
	}
	free_all(m);
	return ok;
}
