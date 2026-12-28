/* SPDX-License-Identifier: GPL-2.0-only */
/* service: see service.h. The model is console/cmd/con-consoled/main.go (run, become,
 * lookupAccount, countPorts, checkState). */
#include "service.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "aaa.h"
#include "alertlog.h"
#include "alerts.h"
#include "attachd.h"
#include "audit.h"
#include "gojson.h"
#include "hub.h"
#include "evring.h"
#ifndef CON_NG_NO_LDAP
#include "ldapside.h"
#endif
#include "limiter.h"
#include "logq.h"
#include "loop.h"
#include "mpolicy.h"
#include "msetting.h"
#include "mupdate.h"
#include "msockd.h"
#include "notice.h"
#include "pamd.h"
#include "portcfg.h"
#include "portlog.h"
#include "portmgr.h"
#include "pushkeep.h"
#include "recoverycfg.h"
#include "safefile.h"
#include "saver.h"
#include "settings.h"
#include "snapcfg.h"
#include "snapshot.h"
#include "sysmgr.h"
#include "systems.h"
#include "unitid.h"
#include "usbmgr.h"
#include "users.h"
#include "web_aaa.h"
#include "web_admin.h"
#include "web_alerts.h"
#include "web_crypto.h"
#include "web_login.h"
#include "uprun.h"
#include "web_mship.h"
#include "web_net.h"
#include "web_panel.h"
#include "web_policy.h"
#include "web_power.h"
#include "web_offbox.h"
#include "web_ups.h"
#include "upsmgr.h"
#include "offbox.h"
#include "openings.h"
#include "pwnote.h"
#include "web_ports.h"
#include "web_proxy.h"
#include "web_recovery.h"
#include "web_update.h"
#include "web_settings.h"
#include "web_snapshots.h"
#include "web_tags.h"
#include "web_systems.h"
#include "web_term.h"
#include "web_usb.h"
#include "webd.h"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

/* ---- the log: Go's log.New(stderr, "con-consoled: ", log.LstdFlags), which never waits ---- */

static void log_line(const char *text)
{
	logq_line(text);
}

__attribute__((format(printf, 1, 2)))
static void log_printf(const char *fmt, ...)
{
	char line[4096];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(line, sizeof line, fmt, ap);
	va_end(ap);
	log_line(line);
}

/* The port logs' writer tells of its trims here, on its own thread. */
static void say(void *arg, const char *line)
{
	(void)arg;
	log_line(line);
}

/* Its cut for people's sessions: a line of activity, on its own thread. The logs start before the
 * record is opened; nobody has a session by then. */
static void on_logs_gave(void *arg, const char *line)
{
	audit_event(atomic_load((_Atomic(struct audit *) *)arg), "-", "", "%s", line);
}

/* ---- what the commands share ---- */

int service_check_state(const char *dir, char *err, size_t errlen)
{
	struct stat st;
	if (stat(dir, &st) != 0)
		return fail(err, errlen, "the state directory: stat %s: %s", dir, safefile_errstr(errno));
	if (!S_ISDIR(st.st_mode))
		return fail(err, errlen, "%s is not a directory", dir);
	if (st.st_mode & 077)
		return fail(err, errlen, "%s has mode %04o: it holds the TLS key and the users, and must be 0700",
			    dir, (unsigned)(st.st_mode & 0777));
	return 0;
}

void service_port_path(const char *pattern, long long n, char *out, size_t outlen)
{
	const char *d = strstr(pattern, "%d");
	if (d == NULL) {
		snprintf(out, outlen, "%s", pattern);
		return;
	}
	snprintf(out, outlen, "%.*s%lld%s", (int)(d - pattern), pattern, n, d + 2);
}

int service_count_ports(const char *pattern, int first)
{
	int n = 0;
	char path[PATH_MAX];
	struct stat st;
	while (n < SERVICE_MAX_PORTS) {
		service_port_path(pattern, (long long)first + n, path, sizeof path);
		if (stat(path, &st) != 0)
			break;
		n++;
	}
	return n;
}

static int count_substr(const char *s, const char *sub)
{
	int n = 0;
	for (const char *p = s; (p = strstr(p, sub)) != NULL; p += strlen(sub))
		n++;
	return n;
}

/* ---- the account to run as (Go's lookupAccount and become) ---- */

#define MAX_GROUPS 64

struct account {
	const char *name;
	uid_t uid;
	gid_t gid;
	gid_t groups[MAX_GROUPS];
	int ngroups;
};

static int lookup_account(const char *name, struct account *a, char *err, size_t errlen)
{
	struct passwd pw, *res = NULL;
	char buf[4096];
	int e = getpwnam_r(name, &pw, buf, sizeof buf, &res);
	if (res == NULL) {
		if (e != 0 && e != ENOENT)
			return fail(err, errlen, "-user %s: %s", name, safefile_errstr(e));
		return fail(err, errlen, "-user %s: user: unknown user %s", name, name);
	}
	a->name = name;
	a->uid = pw.pw_uid;
	a->gid = pw.pw_gid;
	int n = MAX_GROUPS;
	if (getgrouplist(name, pw.pw_gid, a->groups, &n) < 0)
		return fail(err, errlen, "-user %s: its groups: more than %d", name, MAX_GROUPS);
	a->ngroups = n;
	return 0;
}

static int become(const struct account *a, char *err, size_t errlen)
{
	if (geteuid() == a->uid && getegid() == a->gid)
		return 0;
	if (setgroups((size_t)a->ngroups, a->groups) != 0)
		return fail(err, errlen, "becoming %s: groups: %s", a->name, safefile_errstr(errno));
	if (setgid(a->gid) != 0)
		return fail(err, errlen, "becoming %s: group: %s", a->name, safefile_errstr(errno));
	if (setuid(a->uid) != 0)
		return fail(err, errlen, "becoming %s: %s", a->name, safefile_errstr(errno));
	if (geteuid() != a->uid || getuid() != a->uid)
		return fail(err, errlen, "becoming %s: still uid %u", a->name, (unsigned)geteuid());
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return fail(err, errlen, "becoming %s: no_new_privs: %s", a->name, safefile_errstr(errno));
	return 0;
}

/* ---- SIGTERM and SIGINT ---- */

static struct loop *volatile sig_loop;
static volatile sig_atomic_t sig_stop;

static void on_signal(int sig)
{
	(void)sig;
	int e = errno;
	sig_stop = 1;
	struct loop *l = sig_loop;
	if (l != NULL)
		loop_wake(l);
	errno = e;
}

static void on_wake(struct loop *l, void *arg)
{
	(void)arg;
	if (sig_stop)
		loop_stop(l);
}

static void catch_signals(struct loop *l)
{
	sig_loop = l;
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sa.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &sa, NULL);
}

/* What the USB consoles' ports ask of the service, and tell it. */
struct usb_to {
	const struct usbmgr *usb;
	struct store *store;
	struct audit *audit;
	struct evring *ring;
	const struct portmgr *pm;
	const struct systems *systems;
	const char *state;
};

/* What is about a port goes to a mothership that is shown them, by its safe text; the rest never leaves the unit. */
static void on_usb_event(void *arg, int n, const char *text, const char *safe)
{
	audit_about(((const struct usb_to *)arg)->audit, AUDIT_EVENT, n, safe, "-", "", "%s", text);
}

static void on_usb_named(void *arg, int n, const char *id)
{
	evring_usb(((const struct usb_to *)arg)->ring, n, id);
}

static int on_usb_clash(void *arg, int n, int at, char *err, size_t errlen)
{
	const struct usb_to *to = arg;
	return web_usb_clash(to->pm->cfg, to->pm->nhubs, to->systems, to->state, n, at, err, errlen);
}

/* The users' rights on them, which their file has (store_opts.grants). */
static void on_grants(void *arg, struct user *u, int n)
{
	const struct usbmgr *m = ((const struct usb_to *)arg)->usb;
	for (int i = 0; i < n; i++)
		usbmgr_level(m, u[i].name, u[i].uid, u[i].usb);
}

static void on_usb_rights(void *arg)
{
	store_regrant(((const struct usb_to *)arg)->store);
}

static const struct user *on_usb_users(void *arg, int *n)
{
	return store_users(((const struct usb_to *)arg)->store, n);
}

/* What the alerts tell goes to. */
struct alert_to {
	struct alertlog *log;
	struct evring *ring;
	struct snapshots *snaps;
	struct alerts **alerts;
};

/* An alert, on the alerts' thread (Go's alertFire): the service's log and mothership's events
 * have each one, the activity log not so many (alertlog.h). */
static void alert_fire(void *arg, int port, const char *label, const char *text)
{
	const struct alert_to *to = arg;
	char line[1200], called[SYSLABEL_LEN]; /* the hub's longest "port error: ..." (911), a label (47) and these words */
	snprintf(line, sizeof line, "ALERT %s (%s): %s", sys_called(port, called), label, text);
	log_line(line);
	alertlog_alert(to->log, port, label, text);
	/* a USB console's goes as a serial port's, to a mothership that is shown it */
	const struct audit_mark m = {.safe = usb_is(port) ? "" : NULL};
	evring_add_marked(to->ring, 0, "alert", port, NULL, NULL, text, &m);
}

static void alert_dropped(void *arg, int port)
{
	alertlog_count(((const struct alert_to *)arg)->log, port);
}

static void alert_tick(void *arg)
{
	alertlog_tick(((const struct alert_to *)arg)->log);
}

static void alert_ack(void *arg, int port, const char *by, int count)
{
	const struct alert_to *to = arg;
	struct alerts_pending p;
	alerts_get(*to->alerts, port, &p);
	if (p.count == 0)
		snapshot_seen(to->snaps, port);
	evring_ack(to->ring, port, by, count);
}

/* Where port's output is, and an alert's snapshot. */
static uint64_t alert_pos(void *arg, int port)
{
	const struct hub *h = snapshot_hub(((const struct alert_to *)arg)->snaps, port);
	return h != NULL ? hub_pos(h) : 0;
}

static void alert_found(void *arg, int port, uint64_t line, const char *text, size_t len)
{
	snapshot_alert(((const struct alert_to *)arg)->snaps, port, line, text, len);
}

/* The snapshots, for the logs' thread: it begins before them, and one that a storage holds may outlive them. */
static _Atomic(struct snapshots *) snaps_now;

static bool logs_spare(void *arg)
{
	(void)arg;
	return snapshot_spare(atomic_load(&snaps_now));
}

/* What a port shows around an alert. NULL, and said: nothing of it is kept. */
static struct snapshots *start_snapshots(struct loop *l, const char *state, const char *attach_path, const char *logs, int nports)
{
	char run[PATH_MAX], path[PATH_MAX], err[1024];
	const char *slash = strrchr(attach_path, '/');
	snprintf(run, sizeof run, "%.*s", slash != NULL ? (int)(slash - attach_path) : 1, slash != NULL ? attach_path : ".");
	struct snapshot_opts o = {.l = l, .nports = nports, .run = run, .logs = logs, .say = say};
	safefile_join(path, sizeof path, state, SNAPCFG_FILE);
	if (snapcfg_load(path, &o.cfg, err, sizeof err) != 0)
		log_printf("the alert snapshots' setting: %s; the defaults are in force", err);
	struct snapshots *k = snapshot_new(&o);
	if (k == NULL)
		log_printf("no alert snapshots are kept: %s", safefile_errstr(errno));
	return k;
}

/* ---- the policy for mothership that could not be saved ---- */

struct held_policy {
	const char *path, *held;
	const struct msetting_at *settings; /* those beside it, which wait in the same way */
	struct audit *audit;
	struct saver *saver;
	const struct webd_ctx *web; /* a change of its own is on its way (policy_saving) */
	struct loop *l;
	struct saver_job job;
	bool busy, said;
	int rc;
	int64_t pause, next; /* ms: the pause after the last failure; no try before next */
};

static int held_write(void *arg, char *err, size_t errlen)
{
	struct held_policy *h = arg;
	char ignore[SAVER_ERR];
	h->rc = mpolicy_retry(h->path, h->held, err, errlen);
	int rc = msetting_retry(h->settings, h->rc < 0 ? ignore : err, h->rc < 0 ? sizeof ignore : errlen);
	if (rc < 0 || (rc > 0 && h->rc == 0))
		h->rc = rc;
	return h->rc < 0 ? -1 : 0;
}

static void held_done(void *arg, int rc, const char *err)
{
	struct held_policy *h = arg;
	h->busy = false;
	if (rc == 0 && h->rc > 0) {
		log_printf("the policy for mothership that could not be saved is saved now");
		audit_record(h->audit, AUDIT_OTHER, "system", "-", "mothership policy: what was lowered while it could not be saved is saved now");
	} else if (rc != 0 && !h->said) {
		log_printf("the policy for mothership is not saved yet (tried again and again): %s", err);
	}
	h->said = rc != 0;
	h->pause = rc != 0 ? mpolicy_retry_pause(h->pause) : 0;
	h->next = loop_now_ms(h->l) + h->pause;
}

/* Every MPOLICY_RETRY_MS (mpolicy.h), by the saver; after a failure with longer and longer
 * pauses. */
static void save_held(struct loop *l, void *arg)
{
	struct held_policy *h = arg;
	if (h->busy || h->web->policy_saving || (access(h->held, F_OK) != 0 && !msetting_waits(h->settings)) ||
	    (h->pause > MPOLICY_RETRY_MS && loop_now_ms(l) < h->next) || !saver_has_room(h->saver))
		return;
	h->busy = true;
	h->rc = 0;
	h->job = (struct saver_job){.write = held_write, .done = held_done, .arg = h};
	saver_put(h->saver, &h->job);
}

/* ---- the web UI ---- */

/* After a settings restore (web_settings.h), as the Go service's Restart: the log line, the
 * reason for the next start (STATE/start-reason, by the saver), then SIGTERM to itself: the
 * loop stops, everything is closed the clean way, and S70console's loop starts the service
 * again. */
static int reason_write(void *arg, char *err, size_t errlen)
{
	return web_settings_start_reason(((struct webd_ctx *)arg)->state_dir, err, errlen);
}

static void reason_done(void *arg, int rc, const char *err)
{
	(void)arg;
	if (rc != 0)
		log_printf("%s", err);
	kill(getpid(), SIGTERM);
}

static void restart_after_restore(struct webd_ctx *ctx)
{
	static struct saver_job job;
	log_printf("settings restored: starting again");
	if (job.write != NULL)
		return; /* a second restore before the first one's restart */
	job = (struct saver_job){.write = reason_write, .done = reason_done, .arg = ctx, .always = true};
	saver_put(ctx->saver, &job);
}

/* The most routes of the web UI's table (web_login, web_ports, web_admin, web_net,
 * web_aaa, web_crypto, web_settings, web_mship, web_systems, web_panel, web_policy, web_offbox, web_term, web_alerts, web_tags,
 * web_recovery, web_update, web_power, web_ups, web_usb, web_proxy, web_snapshots). */
#define WEB_ROUTES_MAX 128 /* 119 now: test_service fails where they are more */

/* The web UI's routes, in one table (no two of them match the same request, webd.h): their
 * count, or -1 if WEB_ROUTES_MAX is too small for them. */
static int web_routes(struct web_route out[WEB_ROUTES_MAX])
{
	const struct {
		const struct web_route *r;
		int n;
	} parts[] = {
		{web_login_routes, web_login_nroutes},
		{web_ports_routes, web_ports_nroutes},
		{web_admin_routes, web_admin_nroutes},
		{web_net_routes, web_net_nroutes},
		{web_aaa_routes, web_aaa_nroutes},
		{web_crypto_routes, web_crypto_nroutes},
		{web_settings_routes, web_settings_nroutes},
		{web_mship_routes, web_mship_nroutes},
		{web_systems_routes, web_systems_nroutes},
		{web_proxy_routes, web_proxy_nroutes},
		{web_usb_routes, web_usb_nroutes},
		{web_panel_routes, web_panel_nroutes},
		{web_snapshots_routes, web_snapshots_nroutes},
		{web_policy_routes, web_policy_nroutes},
		{web_offbox_routes, web_offbox_nroutes},
		{web_term_routes, web_term_nroutes},
		{web_alerts_routes, web_alerts_nroutes},
		{web_tags_routes, web_tags_nroutes},
		{web_recovery_routes, web_recovery_nroutes},
		{web_update_routes, web_update_nroutes},
		{web_power_routes, web_power_nroutes},
		{web_ups_routes, web_ups_nroutes},
	};
	int n = 0;
	for (size_t p = 0; p < sizeof parts / sizeof parts[0]; p++)
		for (int i = 0; i < parts[p].n; i++) {
			if (n == WEB_ROUTES_MAX)
				return -1;
			out[n++] = parts[p].r[i];
		}
	return n;
}

/* ---- the unit's events ---- */

/* The first line of a small file (tests and other systems: none), "" when there is none. */
static void first_line(const char *path, char *out, size_t outlen)
{
	FILE *f = fopen(path, "re");
	out[0] = '\0';
	if (f == NULL)
		return;
	if (fgets(out, (int)outlen, f) == NULL)
		out[0] = '\0';
	fclose(f);
	size_t n = strlen(out);
	while (n > 0 && strchr(" \t\r\n", out[n - 1]) != NULL)
		out[--n] = '\0';
}

/* Whether the settings are the lasting ones: S10settings says "flash", or nothing where there is no such script. */
static bool settings_last(void)
{
	char word[16] = "";
	first_line("/run/con-ng/settings-source", word, sizeof word);
	return word[0] == '\0' || strcmp(word, "flash") == 0;
}

/* The start, as an event: the version, and why when the last run left it (a restore's
 * start-reason, which is then removed). This make has no banks to name. */
static void service_started(struct evring *ring, const char *state)
{
	char path[PATH_MAX], v[128], why[160], text[400];
	first_line("/etc/con-ng-root", v, sizeof v);
	safefile_join(path, sizeof path, state, WEB_SETTINGS_REASON_FILE);
	first_line(path, why, sizeof why);
	unlink(path);
	snprintf(text, sizeof text, "the service started: %s%s%s", v[0] != '\0' ? v : "unknown version",
		 why[0] != '\0' ? ", " : "", why);
	evring_add(ring, 0, "service", 0, NULL, NULL, text);
}

/* Each line of the activity log is an event too. */
static void activity(void *arg, const char *who, const char *from, const char *what, const struct audit_mark *m)
{
	evring_add_marked(arg, 0, "activity", m->usb, who, from, what, m);
}

/* ---- the defined systems ---- */

/* The lines of the activity record of the systems' definitions and keys, which administrators
 * change; what the service itself did to them at its start is nobody's. Those about keys never leave
 * the unit; of the others mothership has what their mark allows. */
static void on_store_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	enum audit_kind k = strcmp(by, "-") == 0 ? AUDIT_OTHER : AUDIT_ADMIN;
	audit_about(arg, k, m->unit_only ? 0 : m->system, m->safe, by, "", "%s", text);
}

/* Those of the systems' connections (opened, ended, a log set aside): as a serial port's; and that a
 * log stopped, which is kept. */
static void on_session_audit(void *arg, const char *by, const char *text, const struct sysmark *m)
{
	if (m->log_stop)
		audit_log_stop(arg, m->system, "%s", text);
	else if (m->system != 0)
		audit_port_safe(arg, m->system, m->safe, by, "", "%s", text);
	else
		audit_only(arg, AUDIT_EVENT, by, "", "%s", text);
}

/* Go's unitAlert. The reason may name a system's host, user and key: the log and the record
 * alone have it; mothership's event has plain, which does not tell of the systems. It may come at
 * every start. */
static void unit_alert(struct audit *a, struct evring *ring, const char *text, const char *why, const char *plain)
{
	char told[256];
	snprintf(told, sizeof told, "%s: see the unit's log", plain);
	evring_add(ring, 0, "alert", 0, NULL, NULL, told);
	log_printf("ALERT: %s: %s", text, why);
	audit_only(a, AUDIT_EVENT, "-", "", "ALERT: %s: %s", text, why);
}

#ifndef CON_NG_NO_LDAP
struct ldap_to {
	struct audit *audit;
	struct evring *ring;
};

/* What LDAP's background has to say. */
static void ldap_note(void *arg, const char *text)
{
	audit_event(((const struct ldap_to *)arg)->audit, "-", "", "%s", text);
}

/* (after a line's end: the part for the unit's own log) */
static void ldap_alert(void *arg, const char *text)
{
	const struct ldap_to *t = arg;
	const char *why = strchr(text, '\n');
	struct buf b = {0};
	buf_add(&b, text, why != NULL ? (size_t)(why - text) : strlen(text));
	if (why != NULL) {
		unit_alert(t->audit, t->ring, buf_str(&b), why + 1, buf_str(&b));
	} else {
		evring_add(t->ring, 0, "alert", 0, NULL, NULL, text);
		log_printf("ALERT: %s", text);
		audit_only(t->audit, AUDIT_EVENT, "-", "", "ALERT: %s", text);
	}
	buf_free(&b);
}

static void users_saved(void *arg)
{
	ldapside_look(arg);
}
#endif

/* What the users that mothership gives may do here at most, and what is told of them. */
struct pushed_to {
	const char *policy, *held;
	const struct msetting_at *settings;
	struct audit *audit;
	struct evring *ring;
};

static void pushed_most(void *arg, int *ports, int *systems)
{
	const struct pushed_to *t = arg;
	struct mpolicy p;
	char err[1300];
	mpolicy_now(t->policy, t->held, &p, err, sizeof err); /* (a damaged one grants nothing) */
	*ports = (int)mpolicy_ports(&p);
	*systems = (int)msetting_systems(t->settings);
}

static void pushed_record(void *arg, const char *text)
{
	audit_event(((const struct pushed_to *)arg)->audit, "-", "", "%s", text);
}

static void pushed_alert(void *arg, const char *text, const char *detail)
{
	const struct pushed_to *t = arg;
	unit_alert(t->audit, t->ring, text, detail, text);
}

static bool from_mothership(void *arg, const char *who)
{
	return store_from_mothership(arg, who);
}

/* The file that has root's half (console-sync) run con-proxyd and con-proxydial: there while a system
 * reached through a TCP port of the unit is defined (Go's proxiedWanted). */
struct proxied_mark {
	char path[PATH_MAX]; /* "": the unit has none of this */
	const struct systems *store;
};

static void mark_proxied(void *arg)
{
	const struct proxied_mark *k = arg;
	bool any = false;
	for (int n = SYS_FIRST; n <= SYS_LAST; n++) {
		const struct sysdef *d = systems_def(k->store, n);
		any = any || (d != NULL && sysdef_proxied(d));
	}
	if (!any) {
		if (unlink(k->path) != 0 && errno != ENOENT)
			log_printf("%s: %s", k->path, safefile_errstr(errno));
		return;
	}
	int fd = open(k->path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0)
		log_printf("the systems' web pages and ports will not open: %s: %s", k->path, safefile_errstr(errno));
	else
		close(fd);
}

/* What of the unit itself has a TCP port, for the systems (Go's takenPorts). */
static void on_taken(void *arg, int n, int port, char who[SYSTEMS_WHO_LEN])
{
	const struct usb_to *to = arg;
	char err[300];
	int k;
	const struct usbdef *u = usbmgr_defs(to->usb, &k);
	if (port == 22 || port == 80 || port == 443) {
		snprintf(who, SYSTEMS_WHO_LEN, "%s", port == 22 ? "the unit's own SSH" : "the web UI");
		return;
	}
	for (int i = 0; to->pm != NULL && i < to->pm->n; i++) {
		const struct portcfg *c = &to->pm->cfg[i];
		if (port != 0 && !c->ssh_off && (c->ssh_port != 0 ? c->ssh_port : PORTCFG_FIRST_SSH_PORT + i + 1) == port) {
			snprintf(who, SYSTEMS_WHO_LEN, "port %d", i + 1);
			return;
		}
	}
	if (usbdefs_ssh_clash(u, k, n, port, err, sizeof err) != 0)
		snprintf(who, SYSTEMS_WHO_LEN, "a USB console");
}

/* The systems that are open through a port of the unit, for the attach socket's PEOPLE. */
static int openings_now(void *arg)
{
	return openings_count(((struct webd_ctx *)arg)->openings);
}

/* The device of a system shows another certificate than the accepted one. */
static void on_proxy_alert(void *arg, int n, const char *text)
{
	char l[SYSLABEL_LEN];
	alert_fire(arg, n, sys_label(n, l), text);
}

/* The store and the ports of the defined systems. Nothing here stops the service: with files
 * that cannot be used it runs with no systems. *m is NULL when their run-time folder could
 * not be made ready, or memory ran out. */
static void start_systems(struct loop *l, struct proxied_mark *mark, const char *state, const char *attach_path, const char *log_dir,
			  struct portlog *pl, const struct hub_hooks *hooks, struct alerts *alerts, struct snapshots *snaps, struct audit *audit,
			  struct evring *ring, struct saver *saver, struct systems **store, struct sysmgr **m)
{
	char run[PATH_MAX], held[PATH_MAX], err[1024];
	const char *slash = strrchr(attach_path, '/');
	snprintf(run, sizeof run, "%.*s/systems", slash != NULL ? (int)(slash - attach_path) : 1,
		 slash != NULL ? attach_path : ".");
	safefile_join(held, sizeof held, state, SYSMGR_LOGS_HELD);
	struct systems_opts so = {.dir = state, .l = l, .audit = on_store_audit, .audit_arg = audit,
				  .log = log_line, .keygen = SYSTEMS_KEYGEN, .run = run, .saver = saver};
	*store = systems_open(&so, err, sizeof err);
	if (*store == NULL) {
		unit_alert(audit, ring, "the defined systems could not be loaded", err, "a part of the settings could not be loaded");
		*store = systems_broken(&so, err);
	}
	struct sysmgr_opts mo = {.l = l, .store = *store, .run = run, .pl = pl, .log_dir = log_dir,
				 .held_path = held, .saver = saver, .hooks = hooks, .alerts = alerts, .snaps = snaps, .audit = on_session_audit,
				 .audit_arg = audit, .log = log_line, .changed = mark->path[0] != '\0' ? mark_proxied : NULL, .changed_arg = mark};
	mark->store = *store;
	*m = *store != NULL ? sysmgr_new(&mo, err, sizeof err) : NULL;
	if (*store != NULL && *m == NULL) /* the page's routes say so too: see the log */
		unit_alert(audit, ring, "the defined systems could not be started", err, "a part of the service could not be started");
}

/* ---- the copies sent to a server ---- */

struct offbox_to {
	struct audit *a;
	struct evring *ring;
};

static void offbox_host(void *arg, char *out, size_t outlen)
{
	(void)arg;
	if (gethostname(out, outlen) != 0)
		out[0] = '\0';
	out[outlen - 1] = '\0';
}

static void offbox_record(void *arg, const char *text)
{
	audit_event(((struct offbox_to *)arg)->a, "-", "", "%s", text);
}

static void offbox_alert(void *arg, const char *text, const char *detail)
{
	const struct offbox_to *t = arg;
	unit_alert(t->a, t->ring, text, detail, text);
}

static void offbox_log(void *arg, const char *line)
{
	(void)arg;
	log_line(line);
}

/* One that cannot be made stops only this. */
static struct offbox *start_offbox(struct loop *l, const char *state, const char *attach_path, struct saver *saver,
				   struct offbox_to *to)
{
	char run[PATH_MAX], err[1024];
	const char *slash = strrchr(attach_path, '/');
	snprintf(run, sizeof run, "%.*s/offbox", slash != NULL ? (int)(slash - attach_path) : 1,
		 slash != NULL ? attach_path : ".");
	const struct offbox_opts oo = {.l = l, .saver = saver, .state = state, .run = run, .client = SYSPORT_CLIENT,
				       .askpass = SYSPORT_ASKPASS, .keygen = SYSTEMS_KEYGEN, .host = offbox_host,
				       .record = offbox_record, .alert = offbox_alert, .log = offbox_log, .arg = to};
	struct offbox *o = offbox_open(&oo, err, sizeof err);
	if (o == NULL)
		unit_alert(to->a, to->ring, "the off-box backup could not be started", err,
			   "the off-box backup could not be started");
	return o;
}

/* ---- the UPSes at NUT servers ---- */

struct ups_to {
	struct audit *a;
	struct evring *ring;
	struct webd_ctx *web;
};

static void ups_alert(void *arg, const char *text)
{
	const struct ups_to *t = arg;
	unit_alert(t->a, t->ring, text, "", text);
}

static void ups_record(void *arg, const char *text)
{
	audit_event(((const struct ups_to *)arg)->a, "-", "", "%s", text);
}

static int ups_power(void *arg, bool again, char *err, size_t errlen)
{
	return web_power_ups(((const struct ups_to *)arg)->web, again, err, errlen);
}

static const char *ups_power_state(void *arg, char *why, size_t size)
{
	return web_power_state(((const struct ups_to *)arg)->web, why, size);
}

static bool ups_updating(void *arg)
{
	return web_update_busy(((const struct ups_to *)arg)->web);
}

/* One that cannot be made stops only this. */
static struct upsmgr *start_ups(struct loop *l, const char *state, const char *attach_path, struct saver *saver, struct ups_to *to)
{
	char run[PATH_MAX];
	const char *slash = strrchr(attach_path, '/');
	snprintf(run, sizeof run, "%.*s", slash != NULL ? (int)(slash - attach_path) : 1, slash != NULL ? attach_path : ".");
	const struct upsmgr_opts o = {.l = l, .saver = saver, .state = state, .run = run, .alert = ups_alert, .record = ups_record,
				      .log = offbox_log, .power = ups_power, .power_state = ups_power_state, .updating = ups_updating,
				      .arg = to};
	struct upsmgr *m = upsmgr_open(&o);
	if (m == NULL)
		log_printf("no UPS is followed: %s", safefile_errstr(ENOMEM));
	return m;
}

/* ---- the service ---- */

/* S70console's stop kills the service after 30 s. The clients, terminals and sockets take a second or two,
 * the port logs LOGS_MS at most, or what is left up to STOP_MS (LOGS_LEAST_MS all the same); the rest of the 30 s
 * is for the last saves, each of which may wait for the flash to erase. */
#define STOP_MS 20000
#define LOGS_MS 10000L
#define SNAPSHOTS_MS 2000L /* of STOP_MS, the alert snapshots */
#define LOGS_LEAST_MS 2000L

static int64_t end_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int service_run(const struct service_cfg *c, char *err, size_t errlen)
{
	logq_stderr("consoled", "con-consoled: ", true);
	if (service_check_state(c->state, err, errlen) != 0)
		return -1;
	if (c->ports[0] == '\0')
		return fail(err, errlen, "say which ports: -ports PATTERN (the serial ports)");
	if (count_substr(c->ports, "%d") != 1) {
		struct buf q = {0};
		go_quote_bytes(&q, c->ports, strlen(c->ports));
		fail(err, errlen, "-ports %s: the pattern needs one %%d for the port number", buf_str(&q));
		buf_free(&q);
		return -1;
	}
	struct portlog_lost lost; /* what could not be written at the end */
	char unsaved[PORTLOG_UNSAVED_LEN];
	struct account acct;
	if (c->user[0] != '\0' && lookup_account(c->user, &acct, err, errlen) != 0)
		return -1;

	/* con-uplink's account, and the process that runs its commands for the web UI (uprun.h):
	 * forked now, as root and before any secret is read. Without them there is no link to
	 * mothership; the console service does not depend on it. */
	struct account up_acct = {.uid = geteuid()};
	struct uprun runner = {.fd = -1};
	bool up_own = c->uplink_user[0] != '\0', up_ok = true;
	char e1[1024];
	if (up_own) {
		up_ok = lookup_account(c->uplink_user, &up_acct, e1, sizeof e1) == 0;
		if (!up_ok) {
			log_printf("no link to mothership: con-uplink's account: %s", e1);
		} else if (up_acct.uid == 0 || up_acct.uid == (c->user[0] != '\0' ? acct.uid : geteuid())) {
			up_ok = false;
			log_printf("no link to mothership: %s is not an account of con-uplink's own", c->uplink_user);
		}
	}
	const struct uprun_as up_as = {.uid = up_acct.uid, .gid = up_acct.gid};
	if (up_ok && c->web_socket[0] != '\0' && uprun_start(&runner, up_own ? &up_as : NULL, e1, sizeof e1) != 0)
		log_printf("the web UI cannot join or leave a mothership (con-mothership can): %s", e1);

	char path[PATH_MAX];
	struct store store;
	struct usb_to usb_to = {.state = c->state, .store = &store};
	struct store_opts so = {.root_is_user = c->root_is_user, .refused = c->refused, .grants = on_grants, .grants_arg = &usb_to};
	safefile_join(path, sizeof path, c->state, "users.json");
	if (store_open(&store, path, &so, err, errlen) != 0) {
		uprun_stop(&runner);
		return -1;
	}
	int rc = -1;
	struct loop *l = NULL;
	/* the ports' settings, kept in portmgr, through which the web UI changes them */
	struct portmgr *pm = NULL;
	struct hub *hubs[SERVICE_MAX_PORTS] = {0};
	int count = 0;
	struct portlog *pl = NULL;
	_Atomic(struct audit *) logs_audit = NULL; /* audit, for the logs' thread */
	struct alerts *alerts = NULL;
	struct snapshots *snaps = NULL;
	struct alertlog *alog = NULL;
	struct audit *audit = NULL;
	struct saver *saver = NULL;
	struct limiter *lim = NULL;
	struct evring *ring = NULL; /* the unit's events, for mothership */
	struct pwnote *notes = NULL;
	struct offbox *offbox = NULL;
	struct offbox_to offbox_to = {0};
	struct upsmgr *ups = NULL;
	struct ups_to ups_to = {0};
	struct aaa *aaa = NULL;
#ifndef CON_NG_NO_LDAP
	struct ldapside *ldap = NULL;
	struct ldap_to ldap_to = {0};
#endif
	struct attach_ctx actx;
	struct msock_ctx mctx;
	struct pushkeep *pushed = NULL;
	struct pushed_to pushed_to;
	char pushed_run[PATH_MAX], pushed_ca[PATH_MAX];
	struct pam_ctx pctx;
	struct webd_ctx wctx;
	struct web_route routes[WEB_ROUTES_MAX];
	char tdir[PATH_MAX]; /* the templates' folder */
	char recovery[PATH_MAX]; /* the recovery store's setting */
	bool attach_up = false, pam_up = false, web_up = false;
	bool storage = false; /* -logs is a folder */
	struct systems *systems = NULL;
	struct sysmgr *sysm = NULL;
	struct usbmgr *usb = NULL;
	memset(&actx, 0, sizeof actx);
	memset(&mctx, 0, sizeof mctx);
	memset(&pctx, 0, sizeof pctx);
	memset(&wctx, 0, sizeof wctx);

	char e2[1024];
	/* the rights on the USB consoles of who is no user any more, however the users went while the
	 * service did not run (a reset of the users): before anyone gets a uid */
	int nusers = 0;
	const struct user *users = store_users(&store, &nusers);
	if (usbdefs_keep_in(c->state, users, nusers, NULL, 0, false, e2, sizeof e2) != 0)
		log_printf("the rights on the USB consoles of users who are gone: %s", e2);
#ifndef CON_NG_NO_LDAP
	/* whoever was chosen always to log in with the unit's own password was one of the users who are gone */
	(void)store_users(&store, &nusers);
	safefile_join(path, sizeof path, c->state, AAA_FILE);
	if (nusers == 0 && aaacfg_drop_own(path, e2, sizeof e2) < 0)
		log_printf("who always logs in with the unit's own password could not be taken out of %s: %s", path, e2);
#endif
	int made = store_make_default(&store, e2, sizeof e2);
	if (made < 0) {
		fail(err, errlen, "the default user: %s", e2);
		goto out;
	}
	if (made > 0)
		log_line(store_default_notice(&store));

	/* Root is needed for nothing after this: the ports, the sockets, the users file and
	 * the logs are the service's own account's. No thread runs yet. */
	if (c->user[0] != '\0' && become(&acct, err, errlen) != 0)
		goto out;

	/* One left by the service before this one; made again at the very end. */
	if (c->ended != NULL && c->ended[0] != '\0')
		unlink(c->ended);
	settings_remove_stale(c->state);
	if (safefile_can_lock(path, e2, sizeof e2) != 0)
		log_printf("the settings folder cannot be locked (%s): a change made with con-users "
			   "during a save can be lost", e2);
	if (unitid_ensure(c->state, e2, sizeof e2) != 0)
		log_printf("the unit's id for its backups: %s", e2);
	if (notice_ensure(c->state, e2, sizeof e2) != 0)
		log_printf("the login notice could not be written: %s", e2);

	count = service_count_ports(c->ports, c->first);
	char what[PATH_MAX + 64];
	if (count == 0) {
		char dev[PATH_MAX];
		service_port_path(c->ports, c->first, dev, sizeof dev);
		snprintf(what, sizeof what, "no serial ports (none at %s)", dev);
	} else {
		snprintf(what, sizeof what, "%d ports on %s", count, c->ports);
	}
	pm = calloc(1, sizeof *pm);
	if (pm == NULL) {
		fail(err, errlen, "cannot allocate memory");
		goto out;
	}
	safefile_join(path, sizeof path, c->state, "ports.json");
	pm->n = portcfg_load(path, count, pm->cfg, e2, sizeof e2);
	if (pm->n < 0) {
		pm->n = 0;
		fail(err, errlen, "the port settings: %s", e2);
		goto out;
	}

	l = loop_new(NULL);
	if (l == NULL) {
		fail(err, errlen, "the event loop: %s", safefile_errstr(errno));
		goto out;
	}
	/* From here a SIGTERM or SIGINT ends the service the clean way (the loop does not run
	 * if one came before it): before anything is listening or written to the activity
	 * log, so that whoever sees the service started may stop it. */
	if (loop_on_wake(l, on_wake, NULL) != 0) {
		fail(err, errlen, "the event loop: %s", safefile_errstr(errno));
		goto out;
	}
	catch_signals(l);

	if (c->logs[0] != '\0') {
		struct stat st;
		if (stat(c->logs, &st) == 0 && S_ISDIR(st.st_mode)) {
			storage = true;
			struct portlog_opts po = {.say = say, .gave = on_logs_gave, .gave_arg = &logs_audit,
						  .spare = logs_spare, .aside = SNAPSHOT_STORAGE};
			/* with no serial port too: a defined system is logged as a port is */
			pl = portlog_start_opts(c->logs, count > 0 ? count : 1, c->logs_max, &po);
			if (pl == NULL) {
				fail(err, errlen, "the port logs: %s", safefile_errstr(errno ? errno : ENOMEM));
				goto out;
			}
			log_printf("port logs in %s, at most %d MB", c->logs, c->logs_max);
		} else {
			log_printf("no log storage at %s: the ports are not logged", c->logs);
		}
	}
	safefile_join(path, sizeof path, c->state, "audit.log");
	audit = audit_open(path, AUDIT_CAP);
	atomic_store(&logs_audit, audit);
	alog = audit != NULL ? alertlog_new(audit, count, NULL, NULL) : NULL;
	ring = evring_new(EVRING_SIZE);
	service_started(ring, c->state);
	char attach_path[PATH_MAX], pam_path[PATH_MAX];
	if (c->attach_socket[0] != '\0')
		snprintf(attach_path, sizeof attach_path, "%s", c->attach_socket);
	else
		safefile_join(attach_path, sizeof attach_path, c->state, "attach.sock");
	snaps = start_snapshots(l, c->state, attach_path, storage ? c->logs : NULL, count);
	atomic_store(&snaps_now, snaps);
	struct alert_to to = {alog, ring, snaps, &alerts};
	struct alerts_opts ao = {.arg = &to, .fire = alert_fire, .dropped = alert_dropped, .tick = alert_tick, .on_ack = alert_ack, .pos = alert_pos, .found = alert_found, .say = say};
	alerts = alog != NULL && ring != NULL ? alerts_start(l, count, &ao) : NULL;
	if (alerts == NULL) {
		fail(err, errlen, "cannot allocate memory");
		goto out;
	}
	struct hub_hooks log_hooks, hooks;
	memset(&log_hooks, 0, sizeof log_hooks);
	if (pl != NULL)
		portlog_hub_hooks(pl, &log_hooks);
	alerts_hub_hooks(alerts, &log_hooks, &hooks);
	pm->alerts = alerts;
	pm->snaps = snaps;
	for (int i = 0; i < count; i++) {
		char dev[PATH_MAX];
		service_port_path(c->ports, (long long)c->first + i, dev, sizeof dev);
		if (pm->cfg[i].log_off)
			portlog_set_off(pl, i + 1, true);
		hubs[i] = hub_new(l, i + 1, dev, &pm->cfg[i], &hooks);
		if (hubs[i] == NULL || alerts_set(alerts, i + 1, &pm->cfg[i]) != 0) {
			fail(err, errlen, "cannot allocate memory");
			goto out;
		}
	}
	pm->hubs = hubs;
	for (int i = 0; i < count; i++)
		portmgr_snapshots(pm, i + 1);

	if (c->pam_socket[0] != '\0')
		snprintf(pam_path, sizeof pam_path, "%s", c->pam_socket);
	else
		safefile_join(pam_path, sizeof pam_path, c->state, "pam.sock");

	lim = limiter_new();
	aaa = aaa_new(l, c->state, NULL, say);
	if (lim == NULL || aaa == NULL) {
		fail(err, errlen, "cannot allocate memory");
		goto out;
	}
	saver = saver_new(l);
	if (saver == NULL) {
		fail(err, errlen, "the settings' writer: %s", safefile_errstr(errno));
		goto out;
	}
	audit_set_saver(audit, saver);
	if ((notes = pwnote_new(l, &store, saver, PWNOTE_MS, say)) == NULL)
		log_printf("the password dates are not looked at: %s", safefile_errstr(ENOMEM));
	offbox_to = (struct offbox_to){audit, ring};
	offbox = start_offbox(l, c->state, attach_path, saver, &offbox_to);
	ups_to = (struct ups_to){audit, ring, &wctx};
	ups = start_ups(l, c->state, attach_path, saver, &ups_to);
	static struct proxied_mark mark;
	const char *beside = strrchr(attach_path, '/');
	mark.path[0] = '\0';
	if (c->proxy_dir != NULL && c->proxy_dir[0] != '\0')
		snprintf(mark.path, sizeof mark.path, "%.*s/proxied", beside != NULL ? (int)(beside - attach_path) : 1,
			 beside != NULL ? attach_path : ".");
	start_systems(l, &mark, c->state, attach_path, storage ? c->logs : NULL, pl, &hooks, alerts, snaps, audit, ring, saver, &systems, &sysm);
	if (sysm != NULL && systems_count(systems) > 0) {
		struct buf ns = {0};
		for (int n = SYS_FIRST; n <= SYS_LAST; n++)
			if (systems_def(systems, n) != NULL)
				buf_addf(&ns, "%s%d", ns.len > 0 ? ", " : "", n);
		log_printf("defined systems: %s", buf_str(&ns));
		buf_free(&ns);
	}
	pm->nhubs = count; /* the serial ports that a USB console's TCP port is compared with */
	usb_to.audit = audit;
	usb_to.ring = ring;
	usb_to.pm = pm;
	usb_to.systems = systems;
	const struct usbmgr_opts uo = {.l = l, .state = c->state, .sys = c->usb_sys, .dev = c->usb_dev, .pl = pl,
				       .log_dir = storage ? c->logs : NULL, .saver = saver, .hooks = &hooks,
				       .alerts = alerts, .snaps = snaps, .arg = &usb_to, .event = on_usb_event, .named = on_usb_named, .clash = on_usb_clash, .users = on_usb_users, .rights = on_usb_rights,
				       .log = log_line};
	usb = usbmgr_new(&uo, e2, sizeof e2);
	usb_to.usb = usb;
	/* the TCP ports that the systems may not have, and new ones for links after a restore */
	if (systems != NULL) {
		systems_set_taken(systems, on_taken, &usb_to);
		if (systems_mend_ports(systems, e2, sizeof e2) != 0)
			log_printf("the defined systems' ports: %s", e2);
	}
	snapshot_start(snaps); /* every port is known */
	store_regrant(&store);
	const char *no_usb = usb != NULL ? usbmgr_err(usb) : e2;
	if (no_usb != NULL) {
		log_printf("ALERT: the USB consoles could not be loaded: %s", no_usb);
		audit_only(audit, AUDIT_EVENT, "-", "", "ALERT: the USB consoles could not be loaded: %s", no_usb);
	}
	actx.systems = sysm;
	actx.usb = usb;
	actx.hubs = hubs;
	actx.nhubs = count;
	actx.ports = pm;
	actx.store = &store;
	actx.audit = audit;
	actx.openings = openings_now;
	actx.openings_arg = &wctx;
	if (attachd_listen(l, attach_path, &actx, e2, sizeof e2) != 0) {
		fail(err, errlen, "the attach socket: %s", e2);
		goto out;
	}
	attach_up = true;
	audit_event(audit, "-", "", "the service started: %s", what);
	audit_set_tap(audit, activity, ring); /* the start is an event of its own */
	int nall = 0;
	const struct user *all = store_users(&store, &nall);
	for (int i = 0; i < nall; i++)
		if (store_left_out(&store, &all[i])) {
			char text[USERS_LEFT_OUT_LEN];
			users_left_out_text(all[i].name, text, sizeof text);
			audit_event(audit, "-", "", "%s", text);
			log_printf("%s", text);
		}

#ifndef CON_NG_NO_LDAP
	char ldap_run[PATH_MAX];
	const char *at_run = strrchr(attach_path, '/');
	snprintf(ldap_run, sizeof ldap_run, "%.*s", at_run != NULL && at_run != attach_path ? (int)(at_run - attach_path) : 1,
		 at_run != NULL ? attach_path : ".");
	ldap_to = (struct ldap_to){audit, ring};
	const struct ldapside_opts lo = {.l = l, .aaa = aaa, .store = &store, .state = c->state, .run = ldap_run, .note = ldap_note, .alert = ldap_alert, .arg = &ldap_to};
	if ((ldap = ldapside_new(&lo)) == NULL) {
		fail(err, errlen, "cannot allocate memory");
		goto out;
	}
	pctx.ldap = ldap;
	wctx.ldap = ldap;
	wctx.saved = users_saved;
	wctx.saved_arg = ldap;
#endif
	pctx.store = &store;
	pctx.limiter = lim;
	pctx.audit = audit;
	pctx.aaa = aaa;
	safefile_join(recovery, sizeof recovery, c->state, RECOVERY_FILE);
	pctx.recovery = recovery;
	pctx.say = say;
	if (pamd_listen(l, pam_path, &pctx, e2, sizeof e2) != 0) {
		fail(err, errlen, "the PAM socket: %s", e2);
		goto out;
	}
	pam_up = true;

	/* the settings of the ports are changed through pm by the web UI and by mothership */
	safefile_join(path, sizeof path, c->state, "ports.json");
	if (strlen(path) >= sizeof pm->path) {
		fail(err, errlen, "%s: the path is too long", path);
		goto out;
	}
	snprintf(pm->path, sizeof pm->path, "%s", path);
	pm->nhubs = count;
	pm->pl = pl;
	pm->say = say;

	char mship_path[PATH_MAX], policy_path[PATH_MAX];
	if (c->mothership_socket[0] != '\0')
		snprintf(mship_path, sizeof mship_path, "%s", c->mothership_socket);
	else
		safefile_join(mship_path, sizeof mship_path, c->state, "mothership.sock");
	safefile_join(policy_path, sizeof policy_path, c->state, MPOLICY_FILE);
	mctx.hubs = hubs;
	mctx.nhubs = count;
	mctx.systems = sysm;
	mctx.usb = usb;
	mctx.usb_unsure = !settings_last();
	mctx.state_dir = c->state;
	mctx.ports = pm;
	mctx.store = &store;
	mctx.policy = policy_path;
	/* beside the socket: a directory of the service's in RAM, which con-uplink cannot write */
	char up_sock[PATH_MAX], mdir[PATH_MAX], held_path[PATH_MAX], leave_path[PATH_MAX], enrolled_path[PATH_MAX], link_held[PATH_MAX];
	snprintf(mdir, sizeof mdir, "%s", mship_path);
	char *slash = strrchr(mdir, '/');
	if (slash != NULL)
		*slash = '\0';
	else
		strcpy(mdir, ".");
	safefile_join(held_path, sizeof held_path, mdir, MPOLICY_HELD);
	safefile_join(leave_path, sizeof leave_path, mdir, MSOCK_LEAVING);
	safefile_join(enrolled_path, sizeof enrolled_path, c->state, MSOCK_JOINED);
	mctx.held = held_path;
	struct msetting_at settings = {.dir = c->state, .held = mdir};
	if (up_own) {
		mctx.leaving = settings.leaving = leave_path;
		mctx.enrolled = enrolled_path;
	}
	mctx.settings = &settings;
	/* a store that could not be loaded offers none, and the page has no setting for it */
	char offers[sizeof SERVICE_OFFERS_PROXY];
	strcpy(offers, mark.path[0] != '\0' && sysm != NULL ? SERVICE_OFFERS_PROXY : SERVICE_OFFERS);
	if (sysm == NULL || systems_err(systems) != NULL) {
		static const char word[] = "mship-systems ";
		char *at = strstr(offers, word);
		memmove(at, at + sizeof word - 1, strlen(at + sizeof word - 1) + 1);
	}
	mctx.audit = audit;
	mctx.events = ring;
	mctx.peer_set = up_own && up_ok;
	mctx.peer = up_acct.uid;
	mctx.saver = saver;
	struct held_policy hp = {.path = policy_path, .held = held_path, .settings = &settings, .audit = audit, .saver = saver, .web = &wctx, .l = l};
	int64_t retry = loop_timer(l, MPOLICY_RETRY_MS, true, save_held, &hp);
	if (retry < 0)
		log_printf("a policy for mothership that cannot be saved will not be tried again: %s", safefile_errstr(ENOMEM));
	audit_set_pushed(audit, from_mothership, &store);
	if (c->pushed[0] != '\0')
		snprintf(pushed_run, sizeof pushed_run, "%s", c->pushed);
	else
		safefile_join(pushed_run, sizeof pushed_run, attach_path, "../pushed/users.json");
	safefile_join(pushed_ca, sizeof pushed_ca, c->uplink_status[0] != '\0' ? c->uplink_status : WEB_MSHIP_STATUS, "../" PUSHSW_CA);
	pushed_to = (struct pushed_to){.policy = policy_path, .held = held_path, .settings = &settings, .audit = audit, .ring = ring};
	const struct pushkeep_cfg kc = {.state = c->state, .run = pushed_run, .ca = pushed_ca, .l = l, .store = &store,
					.most = pushed_most, .record = pushed_record, .alert = pushed_alert, .arg = &pushed_to};
	if (up_own && (pushed = pushkeep_new(&kc)) == NULL)
		log_printf("no users are taken from mothership: %s", safefile_errstr(ENOMEM));
	mctx.pushed = wctx.pushed = pushed;
	if (msockd_listen(l, mship_path, &mctx, e2, sizeof e2) != 0) {
		fail(err, errlen, "the mothership socket: %s", e2);
		goto out;
	}

	if (c->web_socket[0] != '\0') {
		snprintf(tdir, sizeof tdir, "%s/templates", c->web_files);
		wctx.routes = routes;
		wctx.nroutes = web_routes(routes);
		if (wctx.nroutes < 0) {
			fail(err, errlen, "the web UI: more than %d routes", WEB_ROUTES_MAX);
			goto out;
		}
		wctx.store = &store;
		wctx.hubs = hubs;
		wctx.systems = sysm;
		wctx.usb = usb;
		wctx.nhubs = count;
		wctx.audit = audit;
		wctx.saver = saver;
		wctx.aaa = aaa;
		wctx.portlog = pl;
		wctx.snaps = snaps;
		wctx.state_dir = c->state;
		wctx.logs_dir = storage ? c->logs : NULL;
		wctx.template_dir = tdir;
		wctx.ports = pm;
		wctx.offers = offers;
		wctx.offbox = offbox;
		wctx.ups = ups;
		wctx.restart = restart_after_restore;
		wctx.uprun = &runner;
		wctx.policy_held = held_path;
		wctx.held_dir = mdir;
		wctx.leaving = up_own ? leave_path : NULL; /* else nobody is there to do it */
		wctx.joined = up_own ? enrolled_path : NULL;
		safefile_join(link_held, sizeof link_held, mdir, "../uplink.held");
		wctx.link_held = up_own ? link_held : NULL;
		wctx.uplink_other = up_own;
		wctx.uplink_uid = up_acct.uid;
		wctx.uplink_dir = c->uplink_state[0] != '\0' ? c->uplink_state : NULL;
		wctx.uplink_status = c->uplink_status[0] != '\0' ? c->uplink_status : NULL;
		if (wctx.uplink_status != NULL) { /* beside it, con-uplink's socket */
			safefile_join(up_sock, sizeof up_sock, wctx.uplink_status, "../uplink.sock");
			wctx.uplink_socket = up_sock;
		}
		if (web_open(&wctx, l, e2, sizeof e2) != 0) {
			fail(err, errlen, "the web UI: %s", e2);
			goto out;
		}
		web_up = true;
		wctx.people = attachd_people;
		wctx.people_arg = &actx;
		if (up_own) /* (else nothing removes the job with the enrolment) */
			mctx.updates = wctx.mupdate = mupdate_new(l, &wctx, &settings, policy_path, held_path, log_line);
		mctx.power = web_power_unit(&wctx); /* (nothing has been asked of the socket yet: the loop does not run) */
		const struct web_proxy_opts po = {.dir = c->proxy_dir, .alert = on_proxy_alert, .alert_arg = &to, .log = log_line};
		if (mark.path[0] != '\0' && sysm != NULL && web_proxy_start(&wctx, &po) != 0) {
			fail(err, errlen, "the systems' ports: %s", safefile_errstr(ENOMEM));
			goto out;
		}
		if (webd_listen(l, c->web_socket, &wctx, e2, sizeof e2) != 0) {
			fail(err, errlen, "the web socket: %s", e2);
			goto out;
		}
		log_printf("attach socket %s, PAM socket %s, web socket %s, %s", attach_path, pam_path,
			   c->web_socket, what);
	} else {
		log_printf("attach socket %s, PAM socket %s, %s", attach_path, pam_path, what);
	}
	if (!sig_stop && loop_run(l) != 0) {
		fail(err, errlen, "the event loop: %s", safefile_errstr(errno));
		goto out;
	}
	rc = 0;
out:
	portlog_ending(pl);
	int64_t ends = end_ms();
	/* The web first: its threads joined, its terminals off the hubs, its socket removed. */
	if (web_up)
		web_close(&wctx);
	uprun_stop(&runner);
	upsmgr_stop(ups);
	offbox_stop(offbox); /* its client ended; what is with the saver is written below */
	msockd_close(&mctx);
	pushkeep_free(pushed);
	if (pam_up)
		pamd_close(&pctx);
	aaa_free(aaa); /* what the web side left asking: its done frees it */
#ifndef CON_NG_NO_LDAP
	ldapside_free(ldap); /* what it learned is written */
#endif
	if (attach_up)
		attachd_close(&actx);
	/* What is recorded of the alerts ends while the ports are still there. */
	alerts_unplace(alerts);
	snapshot_end(snaps, SNAPSHOTS_MS);
	/* The systems' clients end, waited for; their last lines go to the port logs. */
	bool usb_saved = usbmgr_free(usb); /* before the systems, which its changes are compared with */
	usb_to.usb = NULL;
	store_regrant(&store);
	sysmgr_free(sysm);
	systems_free(systems);
	/* The hubs hand the port logs nothing more, then the logs are written out. */
	for (int i = 0; i < count; i++)
		if (hubs[i] != NULL)
			hub_set_hooks(hubs[i], NULL);
	alerts_stop(alerts); /* those raised are told first */
	/* The lines that wait are written, and those after at once: nobody records but this
	 * thread now, and a last line must not find the waiting ones' room full. */
	if (saver != NULL)
		audit_set_saver(audit, NULL);
	alertlog_free(alog); /* the alerts only counted are recorded */
	int64_t rest = STOP_MS - (end_ms() - ends);
	portlog_end(pl, rest > LOGS_MS ? LOGS_MS : rest < LOGS_LEAST_MS ? LOGS_LEAST_MS : (long)rest, &lost);
	for (int i = 0; i < count; i++)
		hub_free(hubs[i]);
	atomic_store(&snaps_now, NULL);
	snapshot_free(snaps);
	limiter_free(lim);
	if (saver != NULL)
		saver_drain(saver);
	mupdate_free(wctx.mupdate);
	pwnote_free(notes);
	offbox_free(offbox);
	upsmgr_free(ups);
	saver_free(saver);
	portlog_unsaved(unsaved, &lost, audit_close(audit), !usb_saved);
	evring_free(ring);
	if (pm != NULL) {
		portcfg_free(pm->cfg, pm->n);
		free(pm);
	}
	if (sig_loop != NULL) {
		/* Stopping already: another signal changes nothing, and finds no loop. */
		struct sigaction sa;
		memset(&sa, 0, sizeof sa);
		sa.sa_handler = SIG_IGN;
		sigaction(SIGTERM, &sa, NULL);
		sigaction(SIGINT, &sa, NULL);
		sig_loop = NULL;
	}
	if (l != NULL)
		loop_free(l);
	store_close(&store);
	logq_end(1000);
	/* Last of all, everything written: a service that is killed, hangs or fails has not said it
	 * (S70console stop, con-power). What the logs, the activity record and the USB
	 * consoles' file could not write is on a line after it. */
	char e3[512], self[sizeof unsaved + 24];
	if (unsaved[0] != '\0')
		log_printf("%s", unsaved);
	int len = snprintf(self, sizeof self, "%ld\n%s%s", (long)getpid(), unsaved, unsaved[0] != '\0' ? "\n" : "");
	if (rc == 0 && c->ended != NULL && c->ended[0] != '\0' && safefile_write(c->ended, self, (size_t)len, 0600, 0, e3, sizeof e3) != 0)
		log_printf("the end could not be noted: %s", e3);
	return rc;
}
