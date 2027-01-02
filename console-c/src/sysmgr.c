/* SPDX-License-Identifier: GPL-2.0-only */
/* sysmgr: see sysmgr.h. */
#include "sysmgr.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "logaside.h"
#include "safefile.h"
#include "sysproc.h"
#include "telnet.h"

#define ASK_SLOTS 2       /* fetches and probes at once */

static const long backoff_ms[] = {5000, 15000, 60000, 300000};
#define NBACKOFF ((int)(sizeof backoff_ms / sizeof backoff_ms[0]))

/* One defined system's port. It outlives its definition while a client of its still ends. */
struct sys {
	struct sysmgr *m;
	int n;
	struct hub *hub;     /* NULL once removed */
	struct opened *cur;  /* its open connection */
	int clients;         /* those that have not ended yet, cur among them */
	struct sys *next;    /* removed, a client of its still ending (gone) */
	/* as last applied */
	struct sysdef def;
	char key_fp[SSHKEY_FP_LEN];
	unsigned pw_gen;
	/* the hold and the delay */
	bool refused, dropped; /* dropped: by hanging up, or the connection was lost just then */
	time_t refused_at;
	bool changed; /* it showed another host key than the accepted one */
	time_t changed_at;
	int fails;
	int64_t failed_at;
};

/* One client of a system's port. */
struct opened {
	struct opened *next; /* every client that has not ended */
	struct sys *s;
	struct sysport *p;
};

struct test {
	struct sysmgr *m;
	struct test *next;
	int n;
	struct sysport *p;
	int fd; /* watched, -1 once answered */
	int64_t limit;
	bool had_key;
	char key[33];
	syslogin_fn done; /* NULL once told, or the asker gone */
	void *arg;
};

struct asking {
	bool used;
	struct sysmgr *m;
	struct sysfetch *fetch;
	struct sysprobe *probe;
	sysfetch_fn fetched;
	sysprobe_fn probed;
	void *arg;
};

struct sysmgr {
	struct sysmgr_opts o; /* its strings are the sysmgr's own */
	struct hub_hooks hooks;
	bool ready;           /* the first sync is done: a system added from now on is new */
	bool stopping;
	int open;
	struct sys *sys[SYS_MAX];
	struct sys *gone;
	struct opened *opened;
	struct logaside *aside;
	struct test *tests;
	struct asking ask[ASK_SLOTS];
};

__attribute__((format(printf, 2, 3)))
static void logf_(const struct sysmgr *m, const char *fmt, ...)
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

static void audit(const struct sysmgr *m, const char *text, const struct sysmark *mark)
{
	if (m->o.audit != NULL)
		m->o.audit(m->o.audit_arg, "-", text, mark);
}

__attribute__((format(printf, 3, 4)))
static void audit_safe(const struct sysmgr *m, int n, const char *fmt, ...)
{
	char *t = NULL;
	va_list ap;
	const struct sysmark mark = {.system = n, .safe = ""};
	va_start(ap, fmt);
	if (vasprintf(&t, fmt, ap) >= 0)
		audit(m, t, &mark);
	va_end(ap);
	free(t);
}

static int at(int n)
{
	return n - SYS_FIRST;
}

/* ---- the hold and the delay ---- */

static void learn(struct sys *s, enum sysport_end how)
{
	struct timespec ts;
	loop_wall(s->m->o.l, &ts);
	switch (how) {
	case SYSPORT_END_CONNECTED:
		s->changed = false;
		s->fails = 0;
		break;
	case SYSPORT_END_REFUSED:
	case SYSPORT_END_DROPPED:
		s->refused = true;
		s->dropped = how == SYSPORT_END_DROPPED;
		s->refused_at = ts.tv_sec;
		s->changed = false; /* the system has the accepted key */
		s->fails = 0;
		break;
	case SYSPORT_END_FAILED:
		s->fails++;
		s->failed_at = loop_now_ms(s->m->o.l);
		break;
	case SYSPORT_END_CHANGED:
		s->changed = true;
		s->changed_at = ts.tv_sec;
		break;
	case SYSPORT_END_UNIT:
		break;
	}
}

static void let_go(struct sys *s)
{
	s->refused = s->changed = false;
	s->fails = 0;
}

/* Whether system s may be opened now; else why not. */
static bool may_try(const struct sys *s, char *err, size_t errlen)
{
	if (s->refused) {
		snprintf(err, errlen, "%s", s->dropped ? SYSMGR_LOGIN_DROPPED : SYSMGR_LOGIN_REFUSED);
		return false;
	}
	if (s->fails == 0)
		return true;
	int64_t left = s->failed_at + backoff_ms[(s->fails < NBACKOFF ? s->fails : NBACKOFF) - 1] - loop_now_ms(s->m->o.l);
	if (left <= 0)
		return true;
	char d[40];
	go_duration((left + 999) / 1000 * 1000000000, d);
	snprintf(err, errlen, "the connection failed %d times in a row: the unit tries again when someone types or attaches after %s",
		 s->fails, d);
	return false;
}

bool sysmgr_login_refused(const struct sysmgr *m, int n, time_t *since)
{
	const struct sys *s = m != NULL && sys_is(n) ? m->sys[at(n)] : NULL;
	if (s == NULL || !s->refused)
		return false;
	*since = s->refused_at;
	return true;
}

bool sysmgr_key_changed(const struct sysmgr *m, int n, time_t *since)
{
	const struct sys *s = m != NULL && sys_is(n) ? m->sys[at(n)] : NULL;
	if (s == NULL || !s->changed)
		return false;
	*since = s->changed_at;
	return true;
}

/* ---- a system's client ---- */

static void sys_free(struct sys *s)
{
	sysdef_free(&s->def);
	free(s);
}

static void on_event(void *arg, const char *text, const struct sysmark *mark)
{
	audit(((struct opened *)arg)->s->m, text, mark);
}

static void on_log(void *arg, const char *line)
{
	logf_(((struct opened *)arg)->s->m, "%s", line);
}

static void unlink_opened(struct sysmgr *m, struct opened *o)
{
	for (struct opened **p = &m->opened; *p != NULL; p = &(*p)->next)
		if (*p == o) {
			*p = o->next;
			break;
		}
	free(o);
}

static void on_ended(void *arg, enum sysport_end how, const char *text)
{
	struct opened *o = arg;
	struct sys *s = o->s;
	struct sysmgr *m = s->m;
	bool cur = s->cur == o;
	m->open--;
	s->clients--;
	if (cur)
		s->cur = NULL;
	unlink_opened(m, o);
	learn(s, how);
	if (cur && s->hub != NULL && text != NULL)
		hub_device_ended(s->hub, text);
	if (s->hub != NULL || s->clients > 0)
		return;
	for (struct sys **p = &m->gone; *p != NULL; p = &(*p)->next)
		if (*p == s) {
			*p = s->next;
			break;
		}
	sys_free(s);
}

/* The checks before any client of system n is started: its credentials, or NULL with why. */
static const struct sysdef *ready(struct sysmgr *m, int n, struct syscreds *c, bool *has, char *err, size_t errlen)
{
	char why[300], l[SYSLABEL_LEN];
	const struct sysdef *d = systems_def(m->o.store, n);
	if (d == NULL) {
		snprintf(err, errlen, "system %s is not defined", sys_label(n, l));
		return NULL;
	}
	if (sysdef_telnet(d) && TELNET_HERE) {
		*c = (struct syscreds){0};
		*has = true;
		return d;
	}
	const char *no = sysdef_telnet(d) ? TELNET_LEFT_OUT : sysdef_screen(d) ? SYS_SCREEN_FAR : sysdef_no_login(d);
	if (no != NULL || d->host_key[0] == '\0') {
		snprintf(err, errlen, "%s", no != NULL ? no : SYS_NO_HOST_KEY);
		return NULL;
	}
	int rc = systems_credentials(m->o.store, n, c, why, sizeof why);
	if (rc < 0) {
		/* the people on the system are not told the key's name: the log is */
		logf_(m, "system %s: %s", sys_label(n, l), why);
		snprintf(err, errlen, "%s", strncmp(why, SYSTEMS_LOGIN_LOST, sizeof SYSTEMS_LOGIN_LOST - 1) == 0
						    ? SYSPORT_LOGIN_LOST : SYSPORT_KEY_NOT_HERE);
		return NULL;
	}
	*has = rc > 0;
	return d;
}

/* Whether there is a place for s (NULL: for a test) among the systems open. Who wants a system is
 * asked anew for each: a unit's person who joins one that a mothership's opened has it from then on. */
static bool room(const struct sysmgr *m, const struct sys *s, char *err, size_t errlen)
{
	if (m->open >= m->o.max) {
		snprintf(err, errlen, "the unit already has %d systems open", m->o.max);
		return false;
	}
	if (s != NULL && hub_mothership(s->hub)) {
		int n = 0;
		for (int i = 0; i < SYS_MAX; i++) {
			const struct sys *o = m->sys[i];
			if (o != NULL && o != s && o->clients > 0 && o->hub != NULL && hub_mothership(o->hub))
				n++;
		}
		if (n >= m->o.max / 2) {
			snprintf(err, errlen, "mothership has %d systems open on this unit already", n);
			return false;
		}
	}
	if (sysproc_room())
		return true;
	logf_(m, "a system was not opened: the unit is short of memory");
	snprintf(err, errlen, "%s", SYSPROC_NO_ROOM);
	return false;
}

/* The hub's opener: the client started from the definition as it is now. */
static int dev_open(void *arg, char *err, size_t errlen)
{
	struct sys *s = arg;
	struct sysmgr *m = s->m;
	struct syscreds c;
	bool has;
	int fd = -1;
	char l[SYSLABEL_LEN];
	/* held after a refused login, or too soon after failures in a row: nothing is tried */
	const struct sysdef *d = systems_def(m->o.store, s->n);
	if (d != NULL && (d->host_key[0] != '\0' || (sysdef_telnet(d) && TELNET_HERE)) && !may_try(s, err, errlen))
		return -1;
	d = ready(m, s->n, &c, &has, err, errlen);
	if (d == NULL || !room(m, s, err, errlen))
		return -1;
	struct opened *o = calloc(1, sizeof *o);
	sys_label(s->n, l);
	const struct sysport_spec spec = {.l = m->o.l, .def = d, .creds = &c, .run = m->o.run, .client = m->o.client,
					  .askpass = m->o.askpass, .self = m->o.probe, .arg = o, .event = on_event, .log = on_log,
					  .ended = on_ended};
	if (o != NULL) {
		o->s = s;
		o->p = sysport_start(&spec, &fd);
	}
	if (o == NULL || o->p == NULL) {
		logf_(m, "system %s: the client did not start: %s", l, safefile_errstr(errno));
		free(o);
		snprintf(err, errlen, "%s", SYSMGR_COULD_NOT_START);
		return -1;
	}
	o->next = m->opened;
	m->opened = o;
	s->cur = o;
	s->clients++;
	m->open++;
	audit_safe(m, s->n, "system %s opened by %s", l, hub_wanted_by(s->hub));
	return fd;
}

static void dev_close(void *arg, int fd, bool ended)
{
	struct sys *s = arg;
	(void)fd; /* the sysport's */
	if (s->cur == NULL)
		return;
	if (ended) {
		sysport_gone(s->cur->p);
		return;
	}
	struct sysport *p = s->cur->p;
	s->cur = NULL; /* its end is of no more interest to the port */
	sysport_close(p);
}

static void dev_data(void *arg)
{
	struct sys *s = arg;
	if (s->cur != NULL)
		sysport_began(s->cur->p);
}

static int dev_break(void *arg, char *err, size_t errlen)
{
	struct sys *s = arg;
	bool telnet = sysdef_telnet(&s->def);
	if (telnet && s->cur != NULL && sysport_break(s->cur->p) == 0)
		return 0;
	snprintf(err, errlen, "%s", telnet ? HUB_ERR_NOT_OPEN : HUB_ERR_NOT_SERIAL);
	return -1;
}

static const char *dev_greeting(void *arg)
{
	const struct sys *s = arg;
	return s->cur != NULL ? sysport_greeting(s->cur->p) : NULL;
}

static bool dev_ready(void *arg)
{
	const struct sys *s = arg;
	return s->cur == NULL || sysport_ready(s->cur->p);
}

/* ---- the systems' ports ---- */

/* Give the system's hub and log its definition's settings. */
static void apply(struct sys *s)
{
	struct sysmgr *m = s->m;
	hub_set_idle(s->hub, s->def.idle_min);
	portlog_set_off(m->o.pl, s->n, m->o.log_dir == NULL || s->def.log_off || logaside_blocked(m->aside, s->n));
	/* its owner: all that a definition has of its own until it has an id */
	char n[12], port[12];
	const char *const facts[] = {"system", n, s->def.name, s->def.host, port};
	struct snapshot_owner o;
	snprintf(n, sizeof n, "%d", s->n);
	snprintf(port, sizeof port, "%d", s->def.tcp_port);
	hub_logged(s->hub, !s->def.log_off);
	snapshot_port(m->o.snaps, s->n, s->hub, s->def.name, "", snapshot_owner_of(&o, facts, 5));
}

/* The definition's name and texts to the alerts: a new watch, as Go's. */
static void watch(struct sys *s)
{
	char l[SYSLABEL_LEN];
	if (alerts_watch(s->m->o.alerts, s->n, s->def.name, s->def.alerts.v, s->def.alerts.n) != 0)
		logf_(s->m, "system %s's alert texts are not watched: cannot allocate memory", sys_label(s->n, l));
}

static void relog(void *arg, int n)
{
	struct sysmgr *m = arg;
	if (m->sys[at(n)] != NULL)
		apply(m->sys[at(n)]);
}

static void aside_event(void *arg, int n, const char *text)
{
	const struct sysmark mark = {.system = n, .unit_only = n == 0};
	audit(arg, text, &mark);
}

bool sysmgr_log_held(struct sysmgr *m, int n)
{
	return m != NULL && logaside_held(m->aside, n);
}

static const char *key_fp(const struct sysmgr *m, const struct sysdef *d)
{
	return d->key[0] != '\0' ? systems_key_fingerprint(m->o.store, d->key) : "";
}

static void add(struct sysmgr *m, const struct sysdef *d)
{
	const struct hub_device dev = {.open = dev_open, .close = dev_close, .data = dev_data, .brk = dev_break,
				       .greeting = dev_greeting, .ready = dev_ready};
	char l[SYSLABEL_LEN], name[16];
	int i = at(d->n);
	sys_label(d->n, l);
	if (m->ready)
		logaside_new_port(m->aside, d->n);
	struct sys *s = calloc(1, sizeof *s);
	if (s == NULL || sysdef_copy(&s->def, d) != 0) {
		logf_(m, "system %s: cannot allocate memory", l);
		free(s);
		return;
	}
	s->m = m;
	s->n = d->n;
	s->pw_gen = systems_password_gen(m->o.store, d->n);
	snprintf(s->key_fp, sizeof s->key_fp, "%s", key_fp(m, d));
	struct hub_device mine = dev;
	mine.arg = s;
	snprintf(name, sizeof name, "system-%d", d->n);
	s->hub = hub_new_demand(m->o.l, d->n, name, &mine, m->o.idle_close_ms, m->o.retry_ms, &m->hooks);
	if (s->hub == NULL) {
		logf_(m, "system %s: cannot allocate memory", l);
		sys_free(s);
		return;
	}
	m->sys[i] = s;
	apply(s);
	watch(s);
}

/* The system's port away: the people attached are told and their sessions end, its client
 * ends, and its log is set aside. */
static void take_away(struct sys *s)
{
	struct sysmgr *m = s->m;
	char text[64], l[SYSLABEL_LEN];
	struct hub *h = s->hub;
	m->sys[at(s->n)] = NULL;
	snapshot_remove(m->o.snaps, s->n);
	snprintf(text, sizeof text, "system %s was removed", sys_label(s->n, l));
	hub_remove(h, text);
	portlog_set_off(m->o.pl, s->n, true);
	s->hub = NULL;
	hub_free(h);
	alerts_watch(m->o.alerts, s->n, "", NULL, 0);
	logaside_gone(m->aside, s->n);
	if (s->clients == 0) {
		sys_free(s);
		return;
	}
	s->next = m->gone;
	m->gone = s;
}

/* A changed definition, or a change of the keys: a change to how the system is reached or
 * logged in to with a key ends its connection. */
static void update(struct sys *s, const struct sysdef *d)
{
	struct sysmgr *m = s->m;
	struct sysdef was = s->def, now;
	const char *fp = key_fp(m, d);
	unsigned gen = systems_password_gen(m->o.store, d->n);
	bool login = strcmp(was.protocol, d->protocol) != 0 || strcmp(was.host, d->host) != 0 || was.tcp_port != d->tcp_port ||
		     strcmp(was.username, d->username) != 0 || strcmp(was.key, d->key) != 0 || strcmp(s->key_fp, fp) != 0;
	bool conn = login || strcmp(was.host_key, d->host_key) != 0;
	for (int i = 0; i < SYS_LISTS; i++)
		conn |= !syslist_same(&was.alg[i], &d->alg[i]);
	if (conn && s->cur != NULL) /* whatever comes: the old connection does not outlive it */
		sysport_end(s->cur->p, "the system's definition changed");
	if (strcmp(was.host, d->host) != 0 || was.tcp_port != d->tcp_port) /* it may be another device */
		hub_forget_output(s->hub);
	if (login || gen != s->pw_gen)
		let_go(s); /* a refused login may work now */
	if (strcmp(was.host_key, d->host_key) != 0)
		s->changed = false; /* another key is accepted */
	s->pw_gen = gen;
	snprintf(s->key_fp, sizeof s->key_fp, "%s", fp);
	if (sysdef_copy(&now, d) != 0) {
		logf_(m, "system-%d: cannot allocate memory", d->n);
		return;
	}
	bool texts = strcmp(was.name, d->name) != 0 || !syslist_same(&was.alerts, &d->alerts);
	s->def = now;
	sysdef_free(&was);
	apply(s);
	if (texts)
		watch(s);
}

/* Make the ports match the definitions. */
static void sync_ports(void *arg)
{
	struct sysmgr *m = arg;
	if (m->stopping)
		return;
	for (int i = 0; i < SYS_MAX; i++) {
		const struct sysdef *d = systems_def(m->o.store, SYS_FIRST + i);
		if (d == NULL && m->sys[i] != NULL)
			take_away(m->sys[i]);
		else if (d != NULL && m->sys[i] != NULL)
			update(m->sys[i], d);
		else if (d != NULL)
			add(m, d);
	}
	if (m->o.changed != NULL)
		m->o.changed(m->o.changed_arg);
}

/* ---- starting, stopping ---- */

/* A file a client of a former run may have left: N[-GEN].known, .key, .ask; fetch-N.known;
 * keygen-N[.pub]. */
static bool stale(const char *name)
{
	const char *p = name;
	static const char digits[] = "0123456789";
	if (strncmp(p, "fetch-", 6) == 0) {
		size_t k = strspn(p + 6, digits);
		return k > 0 && strcmp(p + 6 + k, ".known") == 0;
	}
	if (strncmp(p, "keygen-", 7) == 0) {
		size_t k = strspn(p + 7, digits);
		return k > 0 && (p[7 + k] == '\0' || strcmp(p + 7 + k, ".pub") == 0);
	}
	if (p[0] != '1' || strspn(p, digits) != 3)
		return false;
	p += 3;
	if (*p == '-') {
		size_t k = strspn(++p, digits);
		if (k == 0)
			return false;
		p += k;
	}
	return strcmp(p, ".known") == 0 || strcmp(p, ".key") == 0 || strcmp(p, ".ask") == 0;
}

int sysmgr_prepare_run(const char *dir, char *err, size_t errlen)
{
	struct stat st;
	if (dir[0] == '\0' || strpbrk(dir, " \t\n") != NULL || strlen(dir) > 80) {
		snprintf(err, errlen, "the SSH clients' run-time folder \"%s\": none, too long, or with a space (the client cannot be given it)", dir);
		return -1;
	}
	if (mkdir(dir, 0700) != 0 && errno != EEXIST) {
		snprintf(err, errlen, "the SSH clients' run-time folder: mkdir %s: %s", dir, safefile_errstr(errno));
		return -1;
	}
	if (lstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid()) {
		snprintf(err, errlen, "%s is not a folder of this account's", dir);
		return -1;
	}
	DIR *d = (st.st_mode & 0777) == 0700 || chmod(dir, 0700) == 0 ? opendir(dir) : NULL;
	if (d == NULL) {
		snprintf(err, errlen, "open %s: %s", dir, safefile_errstr(errno));
		return -1;
	}
	struct dirent *e;
	int rc = 0;
	while (rc == 0 && (e = readdir(d)) != NULL)
		if (stale(e->d_name) && unlinkat(dirfd(d), e->d_name, 0) != 0) {
			snprintf(err, errlen, "a file left from before: %s: %s", e->d_name, safefile_errstr(errno));
			rc = -1;
		}
	closedir(d);
	return rc;
}

static void free_opts(struct sysmgr *m)
{
	free((char *)m->o.run);
	free((char *)m->o.client);
	free((char *)m->o.askpass);
	free((char *)m->o.probe);
	free((char *)m->o.log_dir);
	free((char *)m->o.held_path);
	free(m);
}

/* ---- a log that stopped (Go's logstop.go) ----
 *
 * Whoever may use a system can bring that about, and nothing of the others' sessions is kept
 * then: so it is recorded, with whose sessions were open, and an alert. */

bool sysmgr_log_stopped(const struct sysmgr *m, int n, char out[PORTLOG_STOP_LEN])
{
	out[0] = '\0';
	return m != NULL && sys_is(n) && m->sys[at(n)] != NULL && portlog_stopped(m->o.pl, n, out);
}

/* On the log's writer thread. */
static void wake_loop(void *l)
{
	loop_wake(l);
}

static void on_stops(struct loop *loop, void *arg)
{
	struct sysmgr *m = arg;
	char why[PORTLOG_STOP_LEN], text[PORTLOG_STOP_LEN + 32], l[SYSLABEL_LEN];
	(void)loop;
	for (int n; (n = portlog_next_stop(m->o.pl)) != 0;) {
		const char *came = sysmgr_log_stopped(m, n, why) ? strstr(why, ": ") : NULL;
		if (came == NULL) /* its system is gone, or the day is over */
			continue;
		struct hub_presence who[HUB_MAX_CLIENTS];
		struct buf line = {0};
		const struct sysmark mark = {.system = n, .log_stop = true};
		int k = hub_list(m->sys[at(n)]->hub, who);
		buf_addf(&line, "the log of system %s stopped for today%s; sessions open: %s", sys_label(n, l), came,
			 k > 0 ? "" : "none");
		for (int i = 0; i < k; i++)
			buf_addf(&line, "%s%s (%s)", i > 0 ? ", " : "", who[i].user, who[i].via);
		audit(m, buf_str(&line), &mark);
		buf_free(&line);
		snprintf(text, sizeof text, "its log stopped for today%s", came);
		alerts_tell(m->o.alerts, n, text);
	}
}

struct sysmgr *sysmgr_new(const struct sysmgr_opts *o, char *err, size_t errlen)
{
	struct sysmgr *m = calloc(1, sizeof *m);
	if (m == NULL) {
		snprintf(err, errlen, "cannot allocate memory");
		return NULL;
	}
	m->o = *o;
	m->o.run = strdup(o->run);
	m->o.client = strdup(o->client != NULL ? o->client : SYSPORT_CLIENT);
	m->o.askpass = strdup(o->askpass != NULL ? o->askpass : SYSPORT_ASKPASS);
	m->o.probe = strdup(o->probe != NULL ? o->probe : "/proc/self/exe");
	bool logs = o->log_dir != NULL && o->log_dir[0] != '\0';
	m->o.log_dir = logs ? strdup(o->log_dir) : NULL;
	m->o.held_path = o->held_path != NULL ? strdup(o->held_path) : NULL;
	if (o->max <= 0)
		m->o.max = SYSMGR_MAX_OPEN;
	if (o->idle_close_ms <= 0)
		m->o.idle_close_ms = SYSMGR_IDLE_CLOSE_MS;
	if (o->retry_ms <= 0)
		m->o.retry_ms = HUB_RETRY_MS;
	if (o->login_ms <= 0)
		m->o.login_ms = SYSMGR_LOGIN_MS;
	if (o->hooks != NULL)
		m->hooks = *o->hooks;
	if (m->o.run == NULL || m->o.client == NULL || m->o.askpass == NULL || m->o.probe == NULL ||
	    (logs && m->o.log_dir == NULL) || (o->held_path != NULL && m->o.held_path == NULL)) {
		snprintf(err, errlen, "cannot allocate memory");
		free_opts(m);
		return NULL;
	}
	if (sysmgr_prepare_run(m->o.run, err, errlen) != 0) {
		free_opts(m);
		return NULL;
	}
	if (m->o.pl != NULL && loop_on_wake(m->o.l, on_stops, m) != 0) {
		snprintf(err, errlen, "too many parts wait for the loop");
		free_opts(m);
		return NULL;
	}
	portlog_on_stop(m->o.pl, wake_loop, m->o.l);
	const struct logaside_opts ao = {.l = m->o.l, .first = SYS_FIRST, .count = SYS_MAX, .pl = m->o.pl,
					 .dir = m->o.log_dir, .held_path = m->o.held_path, .saver = m->o.saver,
					 .arg = m, .event = aside_event, .relog = relog, .log = m->o.log};
	if ((m->aside = logaside_new(&ao)) == NULL) {
		snprintf(err, errlen, "cannot allocate memory");
		portlog_on_stop(m->o.pl, NULL, NULL);
		loop_off_wake(m->o.l, on_stops, m);
		free_opts(m);
		return NULL;
	}
	systems_on_change(m->o.store, sync_ports, m);
	sync_ports(m);
	m->ready = true;
	return m;
}

static void test_free(struct test *t);

void sysmgr_free(struct sysmgr *m)
{
	if (m == NULL)
		return;
	m->stopping = true;
	systems_on_change(m->o.store, NULL, NULL);
	portlog_on_stop(m->o.pl, NULL, NULL);
	loop_off_wake(m->o.l, on_stops, m);
	for (int i = 0; i < ASK_SLOTS; i++) {
		if (m->ask[i].fetch != NULL)
			sysfetch_destroy(m->ask[i].fetch);
		if (m->ask[i].probe != NULL)
			sysprobe_destroy(m->ask[i].probe);
	}
	while (m->tests != NULL) {
		struct test *t = m->tests;
		if (t->p != NULL) {
			if (t->fd >= 0)
				loop_del_fd(m->o.l, t->fd);
			sysport_destroy(t->p);
			t->p = NULL;
		}
		test_free(t);
	}
	/* the hubs give their terminals back first, then every client is ended and waited for */
	for (int i = 0; i < SYS_MAX; i++)
		if (m->sys[i] != NULL)
			hub_free(m->sys[i]->hub);
	while (m->opened != NULL) {
		sysport_destroy(m->opened->p);
		unlink_opened(m, m->opened);
	}
	for (int i = 0; i < SYS_MAX; i++)
		if (m->sys[i] != NULL)
			sys_free(m->sys[i]);
	while (m->gone != NULL) {
		struct sys *s = m->gone;
		m->gone = s->next;
		sys_free(s);
	}
	logaside_free(m->aside);
	free_opts(m);
}

struct systems *sysmgr_store(const struct sysmgr *m)
{
	return m != NULL ? m->o.store : NULL;
}

struct hub *sysmgr_hub(const struct sysmgr *m, int n)
{
	return m != NULL && sys_is(n) && m->sys[at(n)] != NULL ? m->sys[at(n)]->hub : NULL;
}

int sysmgr_open(const struct sysmgr *m)
{
	return m->open;
}

/* ---- the login test ---- */

void syslogin_json(struct buf *b, const struct syslogin *r)
{
	buf_addf(b, "{\"ok\":%s", r->ok ? "true" : "false");
	if (r->how != NULL && r->how[0] != '\0')
		buf_addf(b, ",\"how\":\"%s\"", r->how);
	if (r->key[0] != '\0') {
		buf_adds(b, ",\"key\":");
		gj_quote(b, r->key, strlen(r->key));
	}
	if (r->key_refused)
		buf_adds(b, ",\"key_refused\":true");
	if (r->in_use)
		buf_adds(b, ",\"in_use\":true");
	if (r->reason[0] != '\0') {
		buf_adds(b, ",\"reason\":");
		gj_quote(b, r->reason, strlen(r->reason));
	}
	buf_adds(b, "}");
}

#define TEST_REFUSED "the system refused the login"
#define TEST_DROPPED TEST_REFUSED ", or the connection was lost just after the password was given"

static void test_free(struct test *t)
{
	for (struct test **p = &t->m->tests; *p != NULL; p = &(*p)->next)
		if (*p == t) {
			*p = t->next;
			break;
		}
	loop_timer_cancel(t->m->o.l, t->limit);
	free(t);
}

/* The test has its answer: what it teaches, then the asker is told. */
static void test_answer(struct test *t, const struct syslogin *r)
{
	struct sys *s = t->m->sys[at(t->n)];
	loop_timer_cancel(t->m->o.l, t->limit);
	t->limit = 0;
	if (s != NULL && r->ok)
		let_go(s);
	else if (s != NULL && strcmp(r->reason, TEST_REFUSED) == 0)
		learn(s, SYSPORT_END_REFUSED);
	else if (s != NULL && strcmp(r->reason, TEST_DROPPED) == 0)
		learn(s, SYSPORT_END_DROPPED);
	else if (s != NULL && strncmp(r->reason, SYSPORT_KEY_CHANGED, sizeof SYSPORT_KEY_CHANGED - 1) == 0)
		learn(s, SYSPORT_END_CHANGED);
	syslogin_fn done = t->done;
	t->done = NULL;
	if (done != NULL)
		done(t->arg, r);
}

static void test_event(void *arg, const char *text, const struct sysmark *mark)
{
	/* only the client's own line is recorded: its connection's lines are not a session's */
	if (mark->unit_only)
		audit(((struct test *)arg)->m, text, mark);
}

static void test_log(void *arg, const char *line)
{
	logf_(((struct test *)arg)->m, "%s", line);
}

static void test_ended(void *arg, enum sysport_end how, const char *text)
{
	struct test *t = arg;
	struct syslogin r = {.how = ""};
	static const char share[] = "the system and the unit share no ";
	(void)how;
	t->p = NULL;
	t->m->open--;
	if (t->limit != 0 && text != NULL) { /* it ended before it answered */
		const char *w = strncmp(text, SYSPORT_CLOSED, sizeof SYSPORT_CLOSED - 1) == 0
					? text + sizeof SYSPORT_CLOSED - 1 : text;
		if (strncmp(text, SYSPORT_KEY_CHANGED, sizeof SYSPORT_KEY_CHANGED - 1) == 0 || strcmp(w, SYSPORT_OWN_OPTIONS) == 0)
			snprintf(r.reason, sizeof r.reason, "%s", w);
		else if (strcmp(w, SYSPORT_REFUSED) == 0)
			snprintf(r.reason, sizeof r.reason, "%s", TEST_REFUSED);
		else if (strcmp(w, SYSPORT_DROPPED) == 0)
			snprintf(r.reason, sizeof r.reason, "%s", TEST_DROPPED);
		else if (strncmp(w, share, sizeof share - 1) == 0)
			snprintf(r.reason, sizeof r.reason, "the unit and the system have no algorithms in common for one kind (%s): use First connection",
				 w + sizeof share - 1);
		else
			snprintf(r.reason, sizeof r.reason, "%s", text);
		test_answer(t, &r);
	}
	test_free(t);
}

/* Done with the test's client. */
static void test_close(struct test *t, bool ended)
{
	if (t->fd < 0)
		return;
	loop_del_fd(t->m->o.l, t->fd);
	t->fd = -1;
	if (ended)
		sysport_gone(t->p);
	else
		sysport_close(t->p);
}

static void test_read(struct loop *l, int fd, short revents, void *arg)
{
	struct test *t = arg;
	char b[512];
	(void)l;
	ssize_t n = read(fd, b, sizeof b);
	if (n < 0 && (errno == EAGAIN || errno == EINTR) && !(revents & (POLLHUP | POLLERR)))
		return;
	if (n <= 0) {
		test_close(t, true); /* test_ended says why */
		return;
	}
	/* The client writes there only once the session is open, after the login. How the system
	 * let the unit in, as far as can be told: the password if the askpass gave it (after the
	 * key, when one was offered); a key offered and no password asked for; neither. */
	struct syslogin r = {.ok = true};
	bool asked = sysport_password_asked(t->p);
	r.how = asked ? "password" : t->had_key ? "key" : "none";
	r.key_refused = asked && t->had_key;
	if (t->had_key)
		snprintf(r.key, sizeof r.key, "%s", t->key);
	sysport_began(t->p);
	test_answer(t, &r);
	test_close(t, false);
}

static void test_limit(struct loop *l, void *arg)
{
	struct test *t = arg;
	struct syslogin r = {.how = ""};
	char d[40];
	(void)l;
	go_duration((int64_t)t->m->o.login_ms * 1000000, d);
	snprintf(r.reason, sizeof r.reason, "no answer within %s (or the system wrote nothing after the login)", d);
	test_answer(t, &r);
	test_close(t, false);
}

bool sysmgr_test(struct sysmgr *m, int n, syslogin_fn done, void *arg, struct syslogin *now)
{
	struct syscreds c;
	char l[SYSLABEL_LEN];
	*now = (struct syslogin){.how = ""};
	sys_label(n, l);
	const struct sysdef *d = systems_def(m->o.store, n);
	if (d == NULL) {
		snprintf(now->reason, sizeof now->reason, "there is no system %s", l);
		return true;
	}
	if (d->host_key[0] == '\0') {
		snprintf(now->reason, sizeof now->reason, "%s", SYS_NO_HOST_KEY);
		return true;
	}
	int rc = systems_credentials(m->o.store, n, &c, now->reason, sizeof now->reason);
	if (rc < 0)
		return true;
	if (rc == 0) {
		snprintf(now->reason, sizeof now->reason, "the system has no saved password or key");
		return true;
	}
	struct hub_info info;
	struct sys *s = m->sys[at(n)];
	if (s != NULL && s->cur != NULL && (hub_info(s->hub, &info), info.attached > 0)) {
		now->ok = now->in_use = true; /* people are using it: not tried */
		return true;
	}
	/* One at a time: a wrong password tried twice may lock the account on the device. */
	for (const struct test *t = m->tests; t != NULL; t = t->next)
		if (t->n == n) {
			snprintf(now->reason, sizeof now->reason, "a login test of system %s is running already", l);
			return true;
		}
	if (!room(m, NULL, now->reason, sizeof now->reason))
		return true;
	struct test *t = calloc(1, sizeof *t);
	if (t != NULL) {
		*t = (struct test){.m = m, .n = n, .fd = -1, .had_key = c.key[0] != '\0', .done = done, .arg = arg};
		snprintf(t->key, sizeof t->key, "%s", d->key);
		const struct sysport_spec spec = {.l = m->o.l, .def = d, .creds = &c, .run = m->o.run,
						  .client = m->o.client, .askpass = m->o.askpass, .arg = t,
						  .event = test_event, .log = test_log, .ended = test_ended};
		t->p = sysport_start(&spec, &t->fd);
	}
	if (t == NULL || t->p == NULL || loop_add_fd(m->o.l, t->fd, POLLIN, test_read, t) != 0 ||
	    (t->limit = loop_timer(m->o.l, m->o.login_ms, false, test_limit, t)) < 0) {
		logf_(m, "system %s: the login test's client did not start: %s", l, safefile_errstr(errno));
		if (t != NULL && t->p != NULL) {
			loop_del_fd(m->o.l, t->fd);
			sysport_destroy(t->p);
		}
		free(t);
		snprintf(now->reason, sizeof now->reason, "%s", SYSMGR_COULD_NOT_START);
		return true;
	}
	m->open++;
	t->next = m->tests;
	m->tests = t;
	return false;
}

/* ---- asking a system ---- */

static struct asking *slot(struct sysmgr *m, bool *busy, char *err, size_t errlen)
{
	*busy = false;
	for (int i = 0; i < ASK_SLOTS; i++)
		if (!m->ask[i].used)
			return &m->ask[i];
	*busy = true;
	snprintf(err, errlen, "host keys are being fetched already: try again in a moment");
	return NULL;
}

static void on_fetch(void *arg, const char *line, const char *err)
{
	struct asking a = *(struct asking *)arg;
	*(struct asking *)arg = (struct asking){0}; /* free for the next, which the asker may start */
	if (a.fetched != NULL)
		a.fetched(a.arg, line, err);
}

static void on_probe(void *arg, const struct sysoffer *o, const char *err)
{
	struct asking a = *(struct asking *)arg;
	*(struct asking *)arg = (struct asking){0};
	if (a.probed != NULL)
		a.probed(a.arg, o, err);
}

static void ask_log(void *arg, const char *line)
{
	logf_(((struct asking *)arg)->m, "%s", line);
}

int sysmgr_fetch(struct sysmgr *m, const struct sysdef *d, sysfetch_fn fn, void *arg, bool *busy, char *err,
		 size_t errlen)
{
	struct asking *a = slot(m, busy, err, errlen);
	if (a == NULL)
		return -1;
	*a = (struct asking){.used = true, .m = m, .fetched = fn, .arg = arg};
	a->fetch = sysfetch_start(m->o.l, d, m->o.client, m->o.run, ask_log, on_fetch, a, err, errlen);
	if (a->fetch != NULL)
		return 0;
	*a = (struct asking){0};
	return -1;
}

int sysmgr_probe(struct sysmgr *m, const struct sysdef *d, sysprobe_fn fn, void *arg, bool *busy, char *err,
		 size_t errlen)
{
	struct asking *a = slot(m, busy, err, errlen);
	if (a == NULL)
		return -1;
	*a = (struct asking){.used = true, .m = m, .probed = fn, .arg = arg};
	a->probe = sysprobe_start(m->o.l, m->o.probe, d->host, d->tcp_port, on_probe, a, err, errlen);
	if (a->probe != NULL)
		return 0;
	*a = (struct asking){0};
	return -1;
}

void sysmgr_forget(struct sysmgr *m, void *arg)
{
	for (int i = 0; i < ASK_SLOTS; i++) {
		struct asking *a = &m->ask[i];
		if (!a->used || a->arg != arg)
			continue;
		if (a->fetch != NULL)
			sysfetch_destroy(a->fetch);
		if (a->probe != NULL)
			sysprobe_destroy(a->probe);
		*a = (struct asking){0};
	}
	for (struct test *t = m->tests; t != NULL; t = t->next)
		if (t->done != NULL && t->arg == arg) {
			t->done = NULL;
			loop_timer_cancel(m->o.l, t->limit);
			t->limit = 0;
			test_close(t, false);
			return;
		}
}
