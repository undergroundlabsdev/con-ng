/* SPDX-License-Identifier: GPL-2.0-only */
/* upsmgr: see upsmgr.h. The model is console/internal/ups/manager.go. */
#include "upsmgr.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "hub.h"
#include "portlog.h"
#include "safefile.h"
#include "sealing.h"
#include "sysdef.h"
#include "sysproc.h"
#include "upsrules.h"

#define LOCK_MS 20000
#define OUT_MAX 8192       /* of what the program has told and nobody has read yet */
#define FIRST_RETRY 10     /* seconds, for a program that ended by itself; doubled up to LAST_RETRY */
#define LAST_RETRY 300
#define LOOK_EVERY 10      /* seconds between two looks at the memory */
#define SHORT_LOOKS 4      /* in a row: the port logs give way after two */
#define REST_LEAST 60
#define REST_MORE_KB 1024
#define NAMES_MAX 64
#define REOPEN 60          /* seconds */

#define NOT_ACCEPTED "the server's certificate has not been accepted yet"
#define REST_PEOPLE "not read: the memory is needed for sessions"
#define REST_UPDATE "not read: an update is being written"

/* What is known of a UPS beside the rules'. */
struct followed {
	char maker[48], model[48];
	int low_at;
	bool offers;    /* a server in clear offers encryption */
	char login[256];
	char lost[128]; /* why the saved password cannot be read */
	char *pw;       /* NULL: none is set */
	char seen[UPS_CERT_LEN + 1]; /* the certificate that a test showed last */
};

struct test {
	struct upsmgr *m;
	int n; /* from 1 */
	struct upsentry e;
	struct sysproc *p;
	int to;
	upsmgr_tested done;
	void *arg;
	struct buf cert, names;
	char error[256], text[UPS_WHY_MAX + 160], login[256], about[256];
	bool encrypted, accepted, read;
	int nnames;
};

struct opened {
	char *pw[UPS_MOST];
	char lost[UPS_MOST][128];
	bool passes; /* one could not be opened now (SEALING_FAILED): it is tried again */
};

struct upsmgr {
	struct upsmgr_opts o;
	struct upsrules g;
	struct followed u[UPS_MOST];
	int64_t timer;
	bool stopped;
	char *state_dir, *run_dir;

	struct sysproc *p; /* con-ups */
	int to;            /* its standard input */
	bool p_tls;
	int told_every[UPS_MOST], told_apart[UPS_MOST];
	int64_t not_before, ended; /* it ended by itself: started again then */
	int wait;
	bool good;          /* there was a reading since its start */

	const char *rest;   /* why it is not to run; NULL: it is */
	int64_t rest_since;
	int look, shorts;

	int again;
	bool asked;         /* for the shutdown, and no answer yet */
	bool ask_saved;     /* once the count is on the flash */
	bool added;         /* this shutdown is in again, also while it is refused and asked for once more */
	struct saver_job again_job;
	bool again_busy, again_more;
	int again_write;

	int reopen; /* seconds until the passwords are opened again; 0: no need */
	bool reopening;
	struct saver_job reopen_job;
	struct upscfg reopen_cfg;
	struct opened reopened;

	struct buf saved, text; /* the files in the run-time folder as last written */
	struct test *test;
};

static int64_t up_s(void)
{
	struct timespec t;
	clock_gettime(CLOCK_BOOTTIME, &t);
	return (int64_t)t.tv_sec;
}

static int64_t now_of(const struct upsmgr *m)
{
	return m->o.uptime != NULL ? m->o.uptime() : up_s();
}

static void wipe(char **s)
{
	if (*s != NULL)
		explicit_bzero(*s, strlen(*s));
	free(*s);
	*s = NULL;
}

__attribute__((format(printf, 3, 4))) static void tell(void (*to)(void *, const char *), void *arg, const char *fmt, ...)
{
	char text[700];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(text, sizeof text, fmt, ap);
	va_end(ap);
	if (to != NULL)
		to(arg, text);
}

static void on_say(void *arg, const char *text)
{
	const struct upsmgr *m = arg;
	tell(m->o.alert, m->o.arg, "%s", text);
}

static void after(struct upsmgr *m);

/* ---- the passwords ---- */

struct sealed {
	char server[256], user[66], name[66];
	int port;
	char *v;
};

#define SEALED_MAX 8

static void sealed_free(struct sealed *s, int n)
{
	for (int i = 0; i < n; i++)
		free(s[i].v);
}

static bool sealed_of(const struct sealed *s, const struct upsentry *e)
{
	return strcmp(s->server, e->server) == 0 && s->port == e->port && strcmp(s->user, e->user) == 0 && strcmp(s->name, e->name) == 0;
}

/* The passwords in the file; a damaged one is as none, for they can be entered again. */
static int sealed_read(const char *dir, struct sealed out[SEALED_MAX])
{
	char path[PATH_MAX], *data = NULL, err[200];
	size_t len = 0;
	struct gj *doc = NULL;
	int n = 0;
	safefile_join(path, sizeof path, dir, UPS_SEALED_FILE);
	if (safefile_read(path, 65536, &data, &len, NULL, 0) != 0)
		return 0;
	if (gj_parse(data, len, &doc, err, sizeof err) == 0 && doc->type == GJ_OBJECT)
		for (const struct gj *l = doc->child; l != NULL; l = l->next)
			for (const struct gj *p = strcmp(l->key, "passwords") == 0 && l->type == GJ_ARRAY ? l->child : NULL; p != NULL && n < SEALED_MAX; p = p->next) {
				struct sealed s = {0};
				int64_t port;
				for (const struct gj *f = p->type == GJ_OBJECT ? p->child : NULL; f != NULL; f = f->next) {
					if (f->type == GJ_NUMBER && strcmp(f->key, "port") == 0 && gj_int(f, 1, 65535, &port) == 0)
						s.port = (int)port;
					if (f->type != GJ_STRING)
						continue;
					if (strcmp(f->key, "server") == 0)
						snprintf(s.server, sizeof s.server, "%s", f->s);
					else if (strcmp(f->key, "user") == 0)
						snprintf(s.user, sizeof s.user, "%s", f->s);
					else if (strcmp(f->key, "name") == 0)
						snprintf(s.name, sizeof s.name, "%s", f->s);
					else if (strcmp(f->key, "sealed") == 0 && s.v == NULL)
						s.v = strdup(f->s);
				}
				if (s.v != NULL && s.v[0] != '\0')
					out[n++] = s;
				else
					free(s.v);
			}
	gj_free(doc);
	free(data);
	return n;
}

static void text_member(struct buf *b, const char *name, const char *s, const char *end)
{
	buf_addf(b, "\"%s\":", name);
	gj_quote(b, s, strlen(s));
	buf_adds(b, end);
}

static int sealed_write(const char *dir, const struct sealed *s, int n, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct buf t = {0}, b = {0};
	safefile_join(path, sizeof path, dir, UPS_SEALED_FILE);
	if (n == 0)
		return sealing_put(path, NULL, err, errlen);
	buf_adds(&t, "{\"passwords\":[");
	for (int i = 0; i < n; i++) {
		buf_adds(&t, i > 0 ? ",{" : "{");
		text_member(&t, "server", s[i].server, ",");
		buf_addf(&t, "\"port\":%d,", s[i].port);
		text_member(&t, "user", s[i].user, ",");
		text_member(&t, "name", s[i].name, ",");
		text_member(&t, "sealed", s[i].v, "}");
	}
	buf_adds(&t, "]}");
	if (!t.oom)
		sys_json_indent(&b, t.p, t.len);
	b.oom = b.oom || t.oom;
	int rc = sealing_put(path, &b, err, errlen);
	buf_free(&t);
	buf_free(&b);
	return rc;
}

/* What a password is bound to: it opens for no other server, user or UPS. */
static void bind_of(const struct upsentry *e, char port[12], const char *b[5])
{
	snprintf(port, 12, "%d", e->port);
	b[0] = e->server;
	b[1] = port;
	b[2] = e->user;
	b[3] = e->name;
	b[4] = NULL;
}

/* Those of c's UPSes out of the file's; not on the loop once it runs. */
static void open_all(const struct upscfg *c, const struct sealed *s, int n, struct opened *o)
{
	struct sealing sl = {0};
	memset(o, 0, sizeof *o);
	for (int i = 0; i < c->n; i++)
		for (int k = 0; k < n; k++) {
			char port[12];
			const char *b[5];
			size_t len;
			enum sealing_why why = SEALING_FAILED;
			if (!sealed_of(&s[k], &c->e[i]) || o->pw[i] != NULL)
				continue;
			bind_of(&c->e[i], port, b);
			o->pw[i] = sealing_open(&sl, UPS_SEALED_KIND, b, s[k].v, &len, &why);
			if (o->pw[i] == NULL)
				snprintf(o->lost[i], sizeof o->lost[i], "%s", sealing_text(why));
			o->passes = o->passes || (o->pw[i] == NULL && why == SEALING_FAILED);
		}
	sealing_end(&sl);
}

static void take_opened(struct upsmgr *m, struct opened *o)
{
	m->reopen = o->passes ? REOPEN : 0;
	for (int i = 0; i < UPS_MOST; i++) {
		wipe(&m->u[i].pw);
		m->u[i].pw = o->pw[i];
		o->pw[i] = NULL;
		snprintf(m->u[i].lost, sizeof m->u[i].lost, "%s", o->lost[i]);
	}
}

/* ---- con-ups ---- */

static bool connects(const struct upsentry *e)
{
	return !upsentry_tls(e) || e->cert[0] != '\0'; /* else there is nothing to connect for */
}

static bool needs_tls(const struct upsmgr *m)
{
	for (int i = 0; i < m->g.cfg.n; i++)
		if (upsentry_tls(&m->g.cfg.e[i]) && connects(&m->g.cfg.e[i]))
			return true;
	return false;
}

static void end_prog(struct upsmgr *m)
{
	if (m->p != NULL)
		sysproc_destroy(m->p);
	m->p = NULL;
	if (m->to >= 0)
		close(m->to);
	m->to = -1;
}

static void add_entry(struct buf *b, int i, const struct upsentry *e, const char *pw, bool login)
{
	buf_addf(b, "%d\n%s\n%d\n%s\n%s\n%s\n%s\n%s\n%d%d\n", i, e->server, e->port, e->name, e->link, e->cert, e->user,
		 login ? pw : "", login, e->clear_password);
}

/* Start prog with in as its standard input's beginning (wiped here). The write end in *to. NULL with
 * errno. */
static struct sysproc *start_prog(const struct upsmgr *m, bool tls, const char *what, struct buf *in, long timeout_ms,
				  void (*wrote)(struct sysproc *, void *), void (*ended)(struct sysproc *, void *), void *arg, int *to)
{
	int fd[2], e;
	char second[48], limit[48];
	const char *prog = tls ? m->o.prog_tls != NULL ? m->o.prog_tls : UPS_PROG_TLS : m->o.prog != NULL ? m->o.prog : UPS_PROG;
	char *argv[] = {(char *)(uintptr_t)(tls ? "con-ups-tls" : "con-ups"), (char *)(uintptr_t)what, NULL};
	char *envp[] = {NULL, NULL, NULL};
	struct sysproc *p = NULL;
	if (m->o.tick_ms > 0) {
		snprintf(second, sizeof second, "CON_UPS_SECOND_MS=%ld", m->o.tick_ms);
		snprintf(limit, sizeof limit, "CON_UPS_LIMIT_MS=3000");
		envp[0] = second;
		envp[1] = limit;
	}
	*to = -1;
	if (in->oom)
		e = ENOMEM;
	else if (pipe2(fd, O_CLOEXEC | O_NONBLOCK) != 0)
		e = errno;
	else {
		/* a new pipe takes it whole: two UPSes are far under 4096 bytes */
		bool whole = write(fd[1], in->p, in->len) == (ssize_t)in->len;
		fcntl(fd[0], F_SETFL, 0);
		const struct sysproc_spec s = {.path = prog, .argv = argv, .envp = envp, .in = fd[0], .out = SYSPROC_KEEP, .err = -1,
					       .max_out = OUT_MAX, .timeout_ms = timeout_ms, .wrote = wrote, .ended = ended, .arg = arg};
		p = whole ? sysproc_start(m->o.l, &s) : NULL;
		e = whole ? errno : EIO;
		close(fd[0]);
		if (p != NULL)
			*to = fd[1];
		else
			close(fd[1]);
	}
	buf_free(in);
	errno = e;
	return p;
}

/* The lines that the program has written whole, taken out of its buffer one by one. */
static void lines(struct sysproc *p, void (*line)(void *arg, char *text), void *arg)
{
	struct buf *b = sysproc_output(p);
	size_t at = 0;
	char *nl;
	while (at < b->len && (nl = memchr(b->p + at, '\n', b->len - at)) != NULL) {
		*nl = '\0';
		line(arg, b->p + at);
		at = (size_t)(nl - b->p) + 1;
	}
	if (b->len == 0)
		return;
	if (at == 0 && b->len >= OUT_MAX)
		at = b->len; /* cannot be: no line is as long */
	memmove(b->p, b->p + at, b->len - at);
	b->len -= at;
}

/* "0 1 64 1380 OB LB" (behind the letter): a reading. */
static bool reading_of(const char *s, bool *conn, struct upsreading *r)
{
	int c, at = 0;
	if (sscanf(s, "%d %d %d %n", &c, &r->charge, &r->runtime, &at) != 3 || at == 0)
		return false;
	*conn = c == 1;
	snprintf(r->status, sizeof r->status, "%s", s + at);
	return true;
}

/* "LOW TAB MAKER TAB MODEL" */
static void about_of(char *s, int *low, char *maker, size_t mk, char *model, size_t ml)
{
	char *t1 = strchr(s, '\t'), *t2 = t1 != NULL ? strchr(t1 + 1, '\t') : NULL;
	if (t2 == NULL)
		return;
	*t1 = *t2 = '\0';
	*low = atoi(s);
	snprintf(maker, mk, "%s", t1 + 1);
	snprintf(model, ml, "%s", t2 + 1);
}

/* What logging in came to, before the program is asked: "" is up to it. */
static const char *no_login(const struct followed *u, const struct upsentry *e, bool wanted, char *out, size_t size)
{
	char lost[sizeof u->lost]; /* out may be in u too */
	memcpy(lost, u->lost, sizeof lost);
	out[0] = '\0';
	if (wanted && e->user[0] != '\0' && lost[0] != '\0')
		snprintf(out, size, "not logged in: the password cannot be read: %s", lost);
	return out;
}

static void on_line(void *arg, char *s)
{
	struct upsmgr *m = arg;
	int i = s[0] != '\0' && s[1] == ' ' ? s[2] - '0' : -1;
	if (i < 0 || i >= m->g.cfg.n)
		return;
	struct followed *u = &m->u[i];
	int64_t now = now_of(m);
	char *rest = s + 3;
	rest += *rest == ' ';
	struct upsreading r;
	bool conn;
	switch (s[0]) {
	case 'r':
		if (reading_of(rest, &conn, &r)) {
			m->good = true;
			upsrules_take(&m->g, now, i, &r, conn);
		}
		break;
	case 'f':
		upsrules_fail(&m->g, now, i, rest);
		break;
	case 'o':
		u->offers = rest[0] == '1';
		break;
	case 'l':
		if (rest[0] != '\0')
			snprintf(u->login, sizeof u->login, "%s", rest);
		else
			no_login(u, &m->g.cfg.e[i], m->g.cfg.shutdown, u->login, sizeof u->login);
		break;
	case 'a':
		about_of(rest, &u->low_at, u->maker, sizeof u->maker, u->model, sizeof u->model);
		break;
	}
}

static void on_wrote(struct sysproc *p, void *arg)
{
	lines(p, on_line, arg);
	after(arg);
}

static void on_ended(struct sysproc *p, void *arg)
{
	struct upsmgr *m = arg;
	int64_t now = now_of(m);
	lines(p, on_line, m);
	m->p = NULL; /* freed when this returns */
	close(m->to);
	m->to = -1;
	for (int i = 0; i < m->g.cfg.n; i++)
		if (connects(&m->g.cfg.e[i]))
			upsrules_fail(&m->g, now, i, "this unit's program for it ended (see the unit's log)");
	if (m->good)
		m->wait = FIRST_RETRY;
	tell(m->o.log, m->o.arg, "the UPS's program ended by itself (status %#x): started again in %d s", (unsigned)sysproc_status(p), m->wait);
	m->ended = now;
	m->not_before = now + m->wait;
	m->wait = m->wait * 2 < LAST_RETRY ? m->wait * 2 : LAST_RETRY;
	after(m);
}

/* The most seconds until it is started again: the rules' for the UPS that needs it soonest. */
static int apart(const struct upsmgr *m)
{
	int least = LAST_RETRY;
	for (int i = 0; i < m->g.cfg.n; i++)
		if (connects(&m->g.cfg.e[i]) && upsrules_apart(&m->g, i) < least)
			least = upsrules_apart(&m->g, i);
	return least;
}

static void run_prog(struct upsmgr *m)
{
	struct buf in = {.secret = true};
	bool any = false;
	int64_t now = now_of(m);
	if (m->p != NULL || m->rest != NULL || m->stopped || (now < m->not_before && now < m->ended + apart(m)))
		return;
	for (int i = 0; i < m->g.cfg.n; i++) {
		const struct upsentry *e = &m->g.cfg.e[i];
		if (!connects(e))
			continue;
		any = true;
		add_entry(&in, i, e, m->u[i].pw, m->g.cfg.shutdown && e->user[0] != '\0' && m->u[i].pw != NULL);
		m->told_every[i] = 10;
		m->told_apart[i] = LAST_RETRY;
	}
	buf_adds(&in, "go\n");
	if (!any) {
		buf_free(&in);
		return;
	}
	m->good = false;
	m->p_tls = needs_tls(m);
	m->p = start_prog(m, m->p_tls, "watch", &in, 0, on_wrote, on_ended, m, &m->to);
	if (m->p == NULL) {
		int e = errno;
		for (int i = 0; i < m->g.cfg.n; i++)
			if (connects(&m->g.cfg.e[i]))
				upsrules_fail(&m->g, now, i, "this unit's program for it did not start (see the unit's log)");
		tell(m->o.log, m->o.arg, "the UPS's program did not start: %s", safefile_errstr(e));
		m->ended = now;
		m->not_before = now + m->wait;
		m->wait = m->wait * 2 < LAST_RETRY ? m->wait * 2 : LAST_RETRY;
	}
}

/* The connections of the setting in force, in place of the ones before. */
static void follow(struct upsmgr *m)
{
	int64_t now = now_of(m);
	end_prog(m);
	m->not_before = 0;
	m->wait = FIRST_RETRY;
	for (int i = 0; i < m->g.cfg.n; i++) {
		m->u[i].login[0] = '\0';
		m->u[i].offers = false;
		if (!connects(&m->g.cfg.e[i]))
			upsrules_fail(&m->g, now, i, NOT_ACCEPTED);
	}
	run_prog(m);
}

/* ---- giving way ---- */

/* It is read again; what was known when that began may be over. */
static void rested(struct upsmgr *m)
{
	if (m->rest != NULL)
		upsrules_resume(&m->g, now_of(m));
	m->rest = NULL;
}

static void rest(struct upsmgr *m, const char *why)
{
	m->rest = why;
	m->rest_since = now_of(m);
	m->shorts = 0;
	end_prog(m);
	tell(m->o.log, m->o.arg, "the UPS is %s", why);
}

void upsmgr_give_way(struct upsmgr *m)
{
	if (m != NULL && m->g.cfg.n > 0)
		rest(m, REST_UPDATE);
}

/* What is available, with what connections hold that have not logged in; -1: not known. */
static long room(const struct upsmgr *m)
{
	if (m->o.room != NULL)
		return m->o.room();
	long kb = sysproc_available_kb(), least;
	if (kb < 0 || kb >= PORTLOG_RAM_SESSION_KB + REST_MORE_KB)
		return kb;
	long most = sysproc_strangers_kb(&least);
	return most > 0 ? kb + most : kb;
}

/* Every second. */
static void memory(struct upsmgr *m, int64_t now)
{
	if (m->rest != NULL && strcmp(m->rest, REST_UPDATE) == 0) {
		if (m->o.updating == NULL || !m->o.updating(m->o.arg))
			rested(m);
		return;
	}
	if (++m->look < LOOK_EVERY)
		return;
	m->look = 0;
	if (m->rest != NULL) {
		long kb = room(m);
		if (m->g.cfg.shutdown || (now - m->rest_since >= REST_LEAST && (kb < 0 || kb >= PORTLOG_RAM_SESSION_KB + REST_MORE_KB)))
			rested(m);
		return;
	}
	if (m->p == NULL || !m->p_tls || m->g.cfg.shutdown || (m->o.people != NULL ? m->o.people() : hub_sessions()) <= 0) {
		m->shorts = 0; /* without encryption there is next to nothing to give */
		return;
	}
	long kb = room(m);
	m->shorts = kb >= 0 && kb < PORTLOG_RAM_SESSION_KB ? m->shorts + 1 : 0;
	if (m->shorts >= SHORT_LOOKS)
		rest(m, REST_PEOPLE);
}

/* ---- the count of the starts ---- */

static int again_save(void *arg, char *err, size_t errlen)
{
	struct upsmgr *m = arg;
	char path[PATH_MAX], text[16];
	safefile_join(path, sizeof path, m->o.state, UPS_AGAIN_FILE);
	if (m->again_write == 0) {
		if (unlink(path) == 0 || errno == ENOENT)
			return 0;
		snprintf(err, errlen, "%s", safefile_errstr(errno));
		return -1;
	}
	snprintf(text, sizeof text, "%d\n", m->again_write);
	return safefile_write(path, text, strlen(text), 0600, 1, err, errlen);
}

static void put_again(struct upsmgr *m);
static void ask(struct upsmgr *m);

static void again_saved(void *arg, int rc, const char *err)
{
	struct upsmgr *m = arg;
	m->again_busy = false;
	if (rc != 0)
		tell(m->o.log, m->o.arg, "the count of the starts after a UPS's shutdown was not written: %s", err);
	if (m->again_more) {
		m->again_more = false;
		put_again(m);
	} else if (m->ask_saved) {
		m->ask_saved = false;
		if (rc != 0) {
			m->again--; /* not counted: it must not go on for ever */
			m->added = false;
		}
		ask(m);
		after(m);
	}
}

static void put_again(struct upsmgr *m)
{
	if (m->again_busy) {
		m->again_more = true;
		return;
	}
	m->again_busy = true;
	m->again_write = m->again;
	m->again_job = (struct saver_job){.write = again_save, .done = again_saved, .arg = m};
	saver_put(m->o.saver, &m->again_job);
}

/* ---- the shutdown ---- */

static void refused(struct upsmgr *m, const char *why)
{
	upsrules_asked(&m->g, now_of(m), why);
	m->asked = false;
}

static void ask(struct upsmgr *m)
{
	char why[600] = "";
	if (m->g.phase != UPS_ASKING || m->stopped) /* switched off meanwhile */
		m->asked = false;
	else if (m->o.power(m->o.arg, m->g.cfg.again && m->added, why, sizeof why) != 0)
		refused(m, why);
	/* else the answer takes a moment */
}

/* Asks for the shutdown that is due, and follows how that goes. */
static void power(struct upsmgr *m)
{
	enum upsphase ph = m->g.phase;
	if (ph != UPS_ASKING && ph != UPS_GOING) {
		if (!m->ask_saved)
			m->asked = false;
		return;
	}
	if (m->ask_saved)
		return;
	if (ph == UPS_ASKING && !m->asked) {
		m->asked = true;
		if (m->g.cfg.again && !m->added && m->again < UPS_AGAIN_MOST) {
			m->again++;
			m->added = true;
			m->ask_saved = true;
			put_again(m);
		} else {
			ask(m);
		}
		return;
	}
	char why[600] = "";
	const char *st = m->o.power_state(m->o.arg, why, sizeof why);
	if (strcmp(st, "asked") == 0)
		return;
	if (strcmp(st, "going") != 0)
		refused(m, why[0] != '\0' ? why : "it did not come about");
	else if (ph == UPS_ASKING)
		upsrules_asked(&m->g, now_of(m), "");
}

/* ---- the files in the run-time folder ---- */

static void run_file(const struct upsmgr *m, const char *name, const struct buf *b, mode_t mode)
{
	char path[PATH_MAX];
	safefile_join(path, sizeof path, m->o.run, name);
	if (b->len == 0)
		unlink(path);
	else /* memory; a service started again begins anew without it */
		(void)safefile_write(path, b->p, b->len, mode, 0, NULL, 0);
}

static bool same(const struct buf *a, const struct buf *b)
{
	return a->len == b->len && (a->len == 0 || memcmp(a->p, b->p, a->len) == 0);
}

/* The readings as con-ups prints them. */
static void text_of(const struct upsmgr *m, struct buf *b)
{
	for (int i = 0; i < m->g.cfg.n; i++) {
		struct upsview v;
		upsrules_view(&m->g, i, &v);
		buf_addf(b, "UPS %d (%s): %s", i + 1, m->g.cfg.e[i].name, v.text);
		for (int k = 0; k < v.nnotes; k++)
			buf_addf(b, "%s%s", k == 0 ? "; " : ", ", v.notes[k]);
		buf_adds(b, upsentry_tls(&m->g.cfg.e[i]) ? "\n" : " (link not encrypted)\n");
	}
	if (m->g.phase == UPS_GOING)
		buf_adds(b, "safe shutdown: now\n");
	else if (m->g.phase != UPS_IDLE)
		buf_adds(b, "safe shutdown: it is under way, unless the mains comes back\n");
	else if (m->g.stopped)
		buf_adds(b, "safe shutdown: stopped by an administrator\n");
}

/* After anything that may have changed the rules' state: what is kept, and how often to read. */
static void after(struct upsmgr *m)
{
	struct buf st = {0}, text = {0};
	if (m->again > 0 && !m->ask_saved && upsrules_mains_seen(&m->g)) {
		m->again = 0;
		m->added = false;
		put_again(m);
	}
	if (m->added && !m->ask_saved && m->g.phase == UPS_IDLE && !m->stopped) { /* it was called off */
		m->again--;
		m->added = false;
		put_again(m);
	}
	if (m->g.cfg.n > 0)
		upsrules_save(&m->g, &st);
	if (!st.oom && !same(&st, &m->saved)) {
		run_file(m, UPS_STATE_FILE, &st, 0600);
		struct buf old = m->saved;
		m->saved = st;
		st = old;
	}
	text_of(m, &text);
	if (!text.oom && !same(&text, &m->text)) {
		run_file(m, UPS_TEXT_FILE, &text, 0644);
		struct buf old = m->text;
		m->text = text;
		text = old;
	}
	buf_free(&st);
	buf_free(&text);
	for (int i = 0; i < m->g.cfg.n && m->to >= 0; i++) {
		int e = upsrules_every(&m->g, i), ap = upsrules_apart(&m->g, i);
		if (e == m->told_every[i] && ap == m->told_apart[i])
			continue;
		char line[48];
		int n = snprintf(line, sizeof line, "every %d %d %d\n", i, e, ap);
		if (write(m->to, line, (size_t)n) == n) {
			m->told_every[i] = e;
			m->told_apart[i] = ap;
		}
	}
}

/* ---- a password that could not be opened, for a while ---- */

static int reopen_open(void *arg, char *err, size_t errlen)
{
	struct upsmgr *m = arg;
	struct sealed s[SEALED_MAX];
	int n = sealed_read(m->o.state, s);
	(void)err;
	(void)errlen;
	open_all(&m->reopen_cfg, s, n, &m->reopened);
	sealed_free(s, n);
	return 0;
}

static void reopen_done(void *arg, int rc, const char *err)
{
	struct upsmgr *m = arg;
	(void)rc;
	(void)err;
	m->reopening = false;
	if (m->reopen < 0 && !m->stopped) { /* else a change came between, with its own */
		bool any = false;
		for (int i = 0; i < UPS_MOST; i++)
			any = any || m->reopened.pw[i] != NULL;
		take_opened(m, &m->reopened);
		if (any && !upsrules_watching(&m->g))
			follow(m);
	}
	for (int i = 0; i < UPS_MOST; i++)
		wipe(&m->reopened.pw[i]);
}

static void reopen(struct upsmgr *m)
{
	if (m->reopen <= 0 || m->reopening || --m->reopen > 0)
		return;
	m->reopen = -1;
	m->reopening = true;
	m->reopen_cfg = m->g.cfg;
	m->reopen_job = (struct saver_job){.write = reopen_open, .done = reopen_done, .arg = m};
	saver_put(m->o.saver, &m->reopen_job);
}

static void on_tick(struct loop *l, void *arg)
{
	struct upsmgr *m = arg;
	(void)l;
	if (m->g.cfg.n == 0 && m->again == 0)
		return;
	int64_t now = now_of(m);
	reopen(m);
	memory(m, now);
	for (int i = 0; i < m->g.cfg.n && m->rest != NULL; i++)
		if (connects(&m->g.cfg.e[i]))
			upsrules_rest(&m->g, now, i, m->rest);
	upsrules_tick(&m->g, now);
	run_prog(m);
	power(m);
	after(m);
}

/* ---- begin and end ---- */

struct upsmgr *upsmgr_open(const struct upsmgr_opts *o)
{
	struct upsmgr *m = calloc(1, sizeof *m);
	struct upscfg c;
	char err[700] = "", path[PATH_MAX], *data = NULL;
	size_t len = 0;
	if (m == NULL)
		return NULL;
	m->o = *o;
	m->o.state = m->state_dir = strdup(o->state);
	m->o.run = m->run_dir = strdup(o->run);
	m->to = -1;
	m->wait = FIRST_RETRY;
	m->g.say = on_say;
	m->g.arg = m;
	for (int i = 0; i < UPS_MOST; i++)
		m->u[i].low_at = -1;
	if (m->state_dir == NULL || m->run_dir == NULL ||
	    (m->timer = loop_timer(o->l, o->tick_ms > 0 ? o->tick_ms : 1000, true, on_tick, m)) < 0) {
		free(m->state_dir);
		free(m->run_dir);
		free(m);
		return NULL;
	}
	if (upscfg_load(o->state, &c, err, sizeof err) != 0)
		tell(o->log, o->arg, "the UPS's setting: %s; no UPS is followed", err);
	safefile_join(path, sizeof path, o->state, UPS_AGAIN_FILE);
	if (safefile_read(path, 16, &data, &len, NULL, 0) == 0)
		m->again = atoi(data) > 0 ? atoi(data) : 0;
	free(data);
	int64_t now = now_of(m);
	upsrules_start(&m->g, now, &c);
	safefile_join(path, sizeof path, o->run, UPS_STATE_FILE);
	if (safefile_read(path, 4096, &data, &len, NULL, 0) == 0) {
		upsrules_restore(&m->g, now, data, len);
		free(data);
	}
	struct sealed s[SEALED_MAX];
	struct opened got;
	int n = sealed_read(o->state, s);
	open_all(&c, s, n, &got);
	sealed_free(s, n);
	take_opened(m, &got);
	for (int i = 0; i < c.n; i++)
		if (m->u[i].lost[0] != '\0')
			tell(o->record, o->arg, "the password for UPS %d cannot be read: %s. Enter it again", i + 1, m->u[i].lost);
	follow(m);
	after(m);
	return m;
}

static void test_end(struct test *t);

void upsmgr_stop(struct upsmgr *m)
{
	if (m == NULL)
		return;
	m->stopped = true;
	loop_timer_cancel(m->o.l, m->timer);
	m->timer = 0;
	end_prog(m);
	if (m->test != NULL) {
		sysproc_destroy(m->test->p);
		test_end(m->test);
	}
}

void upsmgr_free(struct upsmgr *m)
{
	if (m == NULL)
		return;
	upsmgr_stop(m);
	for (int i = 0; i < UPS_MOST; i++)
		wipe(&m->u[i].pw);
	buf_free(&m->saved);
	buf_free(&m->text);
	free(m->state_dir);
	free(m->run_dir);
	free(m);
}

/* ---- the changes ---- */

struct upschange {
	struct upsmgr *m;
	struct upscfg cfg;
	bool set;    /* the setting; else the password alone */
	int n;       /* whose password, from 1 */
	char *pw;
	size_t len;
	struct opened got;
};

static struct upschange *change_new(struct upsmgr *m, char *err, size_t errlen)
{
	struct upschange *ch = calloc(1, sizeof *ch);
	if (ch == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return NULL;
	}
	ch->m = m;
	ch->cfg = m->g.cfg;
	return ch;
}

struct upschange *upsmgr_set_begin(struct upsmgr *m, const struct upscfg *c, char *err, size_t errlen)
{
	if (upscfg_validate(c, err, errlen) != 0)
		return NULL;
	struct upschange *ch = change_new(m, err, errlen);
	if (ch == NULL)
		return NULL;
	ch->set = true;
	ch->cfg = *c;
	/* the page says which certificate it knows; what counts is what was accepted here */
	for (int i = 0; i < c->n; i++) {
		struct upsentry *e = &ch->cfg.e[i];
		e->cert[0] = '\0';
		for (int k = 0; k < m->g.cfg.n; k++) {
			const struct upsentry *o = &m->g.cfg.e[k];
			if (upsentry_tls(e) && strcmp(o->server, e->server) == 0 && o->port == e->port)
				memcpy(e->cert, o->cert, sizeof e->cert);
		}
	}
	return ch;
}

static const struct upsentry *entry_of(const struct upsmgr *m, int n, char *err, size_t errlen)
{
	if (n >= 1 && n <= m->g.cfg.n)
		return &m->g.cfg.e[n - 1];
	snprintf(err, errlen, "there is no such UPS in the setting");
	return NULL;
}

struct upschange *upsmgr_password_begin(struct upsmgr *m, int n, const char *pw, size_t len, char *err, size_t errlen)
{
	bool bad = len > UPS_PASSWORD_MAX;
	for (size_t i = 0; i < len && !bad; i++)
		bad = (unsigned char)pw[i] < ' ' || pw[i] == 0x7f || (unsigned char)pw[i] == 0xc0 /* a NUL (gojson.h) */;
	if (bad) {
		snprintf(err, errlen, "the password has at most %d bytes and no control character", UPS_PASSWORD_MAX);
		return NULL;
	}
	const struct upsentry *e = entry_of(m, n, err, errlen);
	if (e == NULL)
		return NULL;
	if (len > 0 && e->user[0] == '\0') {
		snprintf(err, errlen, "set the user first: the password is kept for that one alone");
		return NULL;
	}
	struct upschange *ch = change_new(m, err, errlen);
	if (ch == NULL)
		return NULL;
	ch->n = n;
	ch->len = len;
	if ((ch->pw = calloc(1, len + 1)) == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		free(ch);
		return NULL;
	}
	memcpy(ch->pw, pw, len);
	return ch;
}

struct upschange *upsmgr_accept_begin(struct upsmgr *m, int n, const char *fingerprint, char *err, size_t errlen)
{
	if (entry_of(m, n, err, errlen) == NULL)
		return NULL;
	if (fingerprint[0] == '\0' || strcmp(fingerprint, m->u[n - 1].seen) != 0) {
		snprintf(err, errlen, "that is not the certificate the server showed: test the connection again");
		return NULL;
	}
	struct upschange *ch = change_new(m, err, errlen);
	if (ch == NULL)
		return NULL;
	struct upsentry *e = &ch->cfg.e[n - 1];
	ch->set = true;
	snprintf(e->link, sizeof e->link, "tls");
	snprintf(e->cert, sizeof e->cert, "%s", fingerprint);
	e->clear_password = false;
	return ch;
}

/* The password sealed, "" for one of no bytes; NULL with why not. */
static char *seal(const struct upsentry *e, const char *pw, size_t len, char *err, size_t errlen)
{
	struct stat st;
	struct sealing sl = {0};
	char port[12];
	const char *b[5];
	if (len == 0)
		return strdup("");
	if (sealing_key(&st) != SEALING_OK) {
		snprintf(err, errlen, "the password was not kept: this unit has no master key that can be used (con-key status), and it is never written in clear. Reading the UPS needs none");
		return NULL;
	}
	bind_of(e, port, b);
	char *v = sealing_seal(&sl, UPS_SEALED_KIND, b, pw, len);
	sealing_end(&sl);
	if (v == NULL)
		snprintf(err, errlen, "the password was not kept: it could not be encrypted");
	return v;
}

int upsmgr_change_write(struct upschange *ch, char *err, size_t errlen)
{
	const char *dir = ch->m->o.state;
	struct sealed s[SEALED_MAX + 1], left[SEALED_MAX + 1];
	char path[PATH_MAX], *v = NULL;
	const struct upsentry *mine = ch->set ? NULL : &ch->cfg.e[ch->n - 1];
	if (mine != NULL && (v = seal(mine, ch->pw, ch->len, err, errlen)) == NULL)
		return -1;
	safefile_join(path, sizeof path, dir, UPS_SEALED_FILE);
	int lock = safefile_lock(path, LOCK_MS, err, errlen), rc = lock == -1 ? -1 : 0;
	int n = rc == 0 ? sealed_read(dir, s) : 0, k = 0;
	for (int i = 0; i < n; i++) {
		bool keep = mine != NULL && !sealed_of(&s[i], mine);
		for (int j = 0; j < ch->cfg.n && mine == NULL; j++)
			keep = keep || sealed_of(&s[i], &ch->cfg.e[j]);
		if (keep)
			left[k++] = s[i];
	}
	if (v != NULL && v[0] != '\0') {
		struct sealed *p = &left[k++];
		*p = (struct sealed){.port = mine->port, .v = v};
		snprintf(p->server, sizeof p->server, "%s", mine->server);
		snprintf(p->user, sizeof p->user, "%s", mine->user);
		snprintf(p->name, sizeof p->name, "%s", mine->name);
	}
	/* before the setting: cut off in between, a password is asked for again */
	if (rc == 0 && (k != n || mine != NULL))
		rc = sealed_write(dir, left, k, err, errlen);
	if (rc == 0 && ch->set)
		rc = upscfg_save(dir, &ch->cfg, err, errlen);
	if (rc == 0)
		open_all(&ch->cfg, left, k, &ch->got);
	safefile_unlock(lock);
	sealed_free(s, n);
	free(v);
	return rc;
}

void upsmgr_change_end(struct upschange *ch, int rc)
{
	struct upsmgr *m = ch->m;
	if (rc == 0 && !m->stopped) {
		if (ch->set) {
			struct upscfg old = m->g.cfg;
			struct followed was[UPS_MOST];
			memcpy(was, m->u, sizeof was);
			for (int i = 0; i < UPS_MOST; i++) {
				struct followed *u = &m->u[i];
				*u = (struct followed){.low_at = -1};
				for (int k = 0; k < old.n && i < ch->cfg.n; k++) {
					const struct upsentry *o = &old.e[k], *e = &ch->cfg.e[i];
					if (strcmp(o->server, e->server) != 0 || o->port != e->port)
						continue;
					memcpy(u->seen, was[k].seen, sizeof u->seen);
					if (strcmp(o->name, e->name) == 0) {
						memcpy(u->maker, was[k].maker, sizeof u->maker);
						memcpy(u->model, was[k].model, sizeof u->model);
						u->low_at = was[k].low_at;
					}
				}
			}
			for (int i = 0; i < UPS_MOST; i++)
				wipe(&was[i].pw);
			upsrules_set(&m->g, now_of(m), &ch->cfg);
			if (m->rest != NULL && strcmp(m->rest, REST_UPDATE) != 0)
				rested(m);
		}
		take_opened(m, &ch->got);
		follow(m);
		after(m);
	}
	for (int i = 0; i < UPS_MOST; i++)
		wipe(&ch->got.pw[i]);
	wipe(&ch->pw);
	free(ch);
}

/* ---- a test ---- */

static void test_line(void *arg, char *s)
{
	struct test *t = arg;
	char *rest = s[0] != '\0' && s[1] != '\0' && s[2] != '\0' ? s + 3 : s + strlen(s);
	rest += *rest == ' ';
	switch (s[0]) {
	case 'c': { /* FINGERPRINT UNTIL TAB KEY TAB SUBJECT */
		char *sp = strchr(rest, ' '), *t1 = sp != NULL ? strchr(sp, '\t') : NULL, *t2 = t1 != NULL ? strchr(t1 + 1, '\t') : NULL;
		if (t2 == NULL || sp - rest != UPS_CERT_LEN)
			return;
		*sp = *t1 = *t2 = '\0';
		buf_adds(&t->cert, "{");
		text_member(&t->cert, "fingerprint", rest, ",");
		text_member(&t->cert, "subject", t2 + 1, ",");
		text_member(&t->cert, "until", sp + 1, ",");
		text_member(&t->cert, "key", t1 + 1, "}");
		t->accepted = strcmp(rest, t->e.cert) == 0;
		if (t->n <= t->m->g.cfg.n && upsentry_same(&t->m->g.cfg.e[t->n - 1], &t->e))
			snprintf(t->m->u[t->n - 1].seen, sizeof t->m->u[0].seen, "%s", rest);
		break;
	}
	case 's':
		t->encrypted = true;
		break;
	case 'l':
		if (rest[0] != '\0' || t->login[0] == '\0')
			snprintf(t->login, sizeof t->login, "%s", rest);
		break;
	case 'n':
		if (t->nnames++ < NAMES_MAX) {
			buf_adds(&t->names, t->names.len > 0 ? "," : "");
			gj_quote(&t->names, rest, strlen(rest));
		}
		break;
	case 'a':
		snprintf(t->about, sizeof t->about, "%s", rest);
		break;
	case 'r': {
		struct upsrules g = {0};
		struct upscfg c = {.e = {t->e}, .n = 1};
		struct upsreading r;
		struct upsview v;
		bool conn;
		if (!reading_of(rest, &conn, &r))
			return;
		upsrules_start(&g, 0, &c);
		upsrules_take(&g, 0, 0, &r, true);
		upsrules_view(&g, 0, &v);
		snprintf(t->text, sizeof t->text, "%s", v.text);
		t->read = true;
		break;
	}
	case 'f':
		snprintf(t->error, sizeof t->error, "%s", rest);
		break;
	}
}

static const char *yes(bool v)
{
	return v ? "true" : "false";
}

static void test_json(struct test *t, struct buf *b)
{
	int low = -1;
	char maker[48] = "", model[48] = "";
	about_of(t->about, &low, maker, sizeof maker, model, sizeof model);
	buf_adds(b, "{");
	text_member(b, "error", t->error, ",");
	buf_addf(b, "\"encrypted\":%s,\"certificate\":%s,\"accepted\":%s,", yes(t->encrypted), t->cert.len > 0 ? buf_str(&t->cert) : "null", yes(t->accepted));
	text_member(b, "text", t->text, ",");
	text_member(b, "login", t->login, ",");
	buf_addf(b, "\"names\":[%s],", buf_str(&t->names));
	text_member(b, "maker", maker, ",");
	text_member(b, "model", model, ",");
	buf_addf(b, "\"low_at\":%d}", low);
	b->oom = b->oom || t->cert.oom || t->names.oom;
}

/* Its program has ended or is about to. */
static void test_end(struct test *t)
{
	t->m->test = NULL;
	close(t->to);
	buf_free(&t->cert);
	buf_free(&t->names);
	free(t);
}

static void test_wrote(struct sysproc *p, void *arg)
{
	lines(p, test_line, arg);
}

static void test_ended(struct sysproc *p, void *arg)
{
	struct test *t = arg;
	struct buf b = {0};
	upsmgr_tested done = t->done;
	void *to = t->arg;
	lines(p, test_line, t);
	if (t->error[0] == '\0' && !t->read)
		snprintf(t->error, sizeof t->error, "%s", sysproc_timed_out(p) ? "no answer in time" : "this unit's program for it ended (see the unit's log)");
	test_json(t, &b);
	test_end(t);
	if (done != NULL)
		done(to, &b);
	buf_free(&b);
}

int upsmgr_test(struct upsmgr *m, int n, upsmgr_tested done, void *arg, char *err, size_t errlen)
{
	const struct upsentry *e = entry_of(m, n, err, errlen);
	struct buf in = {.secret = true};
	if (e == NULL)
		return -1;
	if (m->test != NULL || m->stopped) {
		snprintf(err, errlen, UPS_TEST_BUSY);
		return -1;
	}
	if (!sysproc_room()) {
		snprintf(err, errlen, "the unit is short of memory: try again when a session has been closed");
		return -1;
	}
	struct test *t = calloc(1, sizeof *t);
	if (t == NULL) {
		snprintf(err, errlen, "%s", safefile_errstr(ENOMEM));
		return -1;
	}
	const struct followed *u = &m->u[n - 1];
	*t = (struct test){.m = m, .n = n, .e = *e, .done = done, .arg = arg};
	no_login(u, e, true, t->login, sizeof t->login);
	add_entry(&in, 0, e, u->pw, e->user[0] != '\0' && u->pw != NULL);
	buf_adds(&in, "go\n");
	t->p = start_prog(m, true, "test", &in, UPS_TEST_MS, test_wrote, test_ended, t, &t->to);
	if (t->p == NULL) {
		snprintf(err, errlen, "the test did not start: %s", safefile_errstr(errno));
		free(t);
		return -1;
	}
	m->test = t;
	return 0;
}

void upsmgr_test_forget(struct upsmgr *m)
{
	if (m->test != NULL)
		m->test->done = NULL;
}

/* ---- for people ---- */

const char *upsmgr_no_shutdown(struct upsmgr *m)
{
	const char *why = NULL;
	if (!upsrules_stop(&m->g, now_of(m)))
		why = m->g.phase == UPS_IDLE ? "no safe shutdown is waiting" :
					       "the safe shutdown has just been asked for: it can be stopped here only if it is refused";
	after(m);
	return why;
}

const char *upsmgr_on_battery(const struct upsmgr *m)
{
	return m != NULL ? upsrules_on_battery(&m->g) : NULL;
}

bool upsmgr_allow(struct upsmgr *m)
{
	bool did = upsrules_allow(&m->g, now_of(m));
	after(m);
	return did;
}

const struct upscfg *upsmgr_cfg(const struct upsmgr *m)
{
	return &m->g.cfg;
}

void upsmgr_page(struct upsmgr *m, struct buf *b)
{
	buf_adds(b, "{");
	upscfg_rest_json(b, &m->g.cfg);
	buf_adds(b, ",\"entries\":[");
	for (int i = 0; i < m->g.cfg.n; i++) {
		const struct followed *u = &m->u[i];
		buf_adds(b, i > 0 ? ",{" : "{");
		upsentry_json(b, &m->g.cfg.e[i]);
		buf_adds(b, ",\"now\":");
		upsrules_view_json(b, &m->g, i);
		buf_adds(b, ",");
		text_member(b, "maker", u->maker, ",");
		text_member(b, "model", u->model, ",");
		buf_addf(b, "\"low_at\":%d,\"password_set\":%s,", u->low_at, yes(u->pw != NULL));
		text_member(b, "password_lost", u->lost, ",");
		text_member(b, "login", u->login, ",");
		buf_addf(b, "\"offers_tls\":%s}", yes(u->offers));
	}
	buf_adds(b, "],\"down\":");
	upsrules_down_json(b, &m->g, now_of(m));
	buf_addf(b, ",\"starts\":%d,\"low_memory\":\"" UPS_LOW_MEMORY "\"}", m->again);
}

bool upsmgr_status(struct upsmgr *m, struct buf *b)
{
	struct buf text = {0};
	if (m->g.cfg.n == 0)
		return false;
	for (int i = 0; i < m->g.cfg.n; i++) {
		struct upsview v;
		upsrules_view(&m->g, i, &v);
		buf_adds(&text, i > 0 ? "; " : "");
		if (m->g.cfg.n > 1)
			buf_addf(&text, "%d ", i + 1);
		buf_addf(&text, "%s%s", v.text, upsentry_tls(&m->g.cfg.e[i]) ? "" : " (not encrypted)");
	}
	buf_adds(b, "{");
	text_member(b, "text", buf_str(&text), ",\"list\":[");
	for (int i = 0; i < m->g.cfg.n; i++) {
		buf_adds(b, i > 0 ? "," : "");
		upsrules_view_json(b, &m->g, i);
	}
	buf_adds(b, "],\"down\":");
	upsrules_down_json(b, &m->g, now_of(m));
	buf_adds(b, "}");
	buf_free(&text);
	return true;
}
