/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysmgr: a port for each defined system, as the Go service's console/internal/sysport
 * (manager.go, hold.go, login.go, logaside.go): a hub that opens the system on demand
 * (hub_new_demand), made, changed and removed as the definitions are.
 *
 *   - At most max systems are open at once, and none is opened while the unit is short of
 *     memory (sysproc.h): the console ports come first.
 *   - People of a mothership, with nobody of the unit on them, may cause half of max to be open:
 *     they cannot take all places from the people at the unit.
 *   - Each open is one login attempt with the saved credentials. A refused login holds the
 *     system (nothing is tried until its credentials or address change, or an administrator's
 *     test works); other failures delay the next attempt (5 s, 15 s, 60 s, 5 min).
 *   - A system's log is a port's, in the folder of its number. One removed has its folder set
 *     aside; when it cannot be, the number is held: its log is neither shown nor written.
 */
#ifndef CONSOLE_C_SYSMGR_H
#define CONSOLE_C_SYSMGR_H

#include <time.h>

#include "alerts.h"
#include "hub.h"
#include "loop.h"
#include "portlog.h"
#include "snapshot.h"
#include "sysfetch.h"
#include "sysport.h"
#include "systems.h"

/* Go's is 8; this unit has 48 MB of RAM, and an open system takes about 1.3 MB. */
#define SYSMGR_MAX_OPEN 4
#define SYSMGR_IDLE_CLOSE_MS 60000
#define SYSMGR_LOGIN_MS 20000
#define SYSMGR_LOGS_HELD "system-logs-held.json"

#define SYSMGR_LOGIN_REFUSED "the login was refused: an administrator tests the connection in Settings › Systems"
#define SYSMGR_LOGIN_DROPPED SYSPORT_DROPPED ": an administrator tests the connection in Settings › Systems"
#define SYSMGR_COULD_NOT_START "the connection could not be started: see the unit's log"

struct sysmgr;

struct sysmgr_opts {
	struct loop *l;
	struct systems *store;      /* its systems_on_change is the sysmgr's */
	void (*changed)(void *arg); /* called after each change of a definition, and at the start; NULL */
	void *changed_arg;
	const char *run;            /* the run-time folder, made if it is not there */
	const char *client, *askpass, *probe; /* NULL: the unit's; probe: this program */
	int max;                    /* 0: SYSMGR_MAX_OPEN */
	long idle_close_ms, retry_ms, login_ms; /* 0: the usual */
	struct portlog *pl;         /* NULL: nothing is logged */
	const char *log_dir;        /* the log storage, NULL or "" for none */
	const char *held_path;      /* SYSMGR_LOGS_HELD in the state directory; NULL: memory only */
	struct saver *saver;        /* writes held_path; NULL: at once (tests) */
	const struct hub_hooks *hooks; /* the hubs' (the log's, with what else hears a port) */
	struct alerts *alerts;      /* what watches the definitions' texts (its hooks are in hooks); NULL: nothing */
	struct snapshots *snaps;    /* what a system shows around its alerts; NULL: not kept */
	systems_audit_fn audit;
	void *audit_arg;
	void (*log)(const char *line);
};

/* Make dir (0700, this account's) ready for the outbound client's files, and take away what a
 * client of a former run left there (offbox.h has a folder of its own). 0, or -1 with the text. */
int sysmgr_prepare_run(const char *dir, char *err, size_t errlen);
/* Make the run-time folder ready (what a former run left in it is removed) and give each
 * defined system its port. NULL with the text. The strings of o are copied. */
struct sysmgr *sysmgr_new(const struct sysmgr_opts *o, char *err, size_t errlen);
/* End every system's port, and the clients, waited for. The hubs' clients end
 * (CLIENT_CLOSED). */
void sysmgr_free(struct sysmgr *m);

struct systems *sysmgr_store(const struct sysmgr *m);
/* System n's session, NULL if there is no such system (or m is NULL). */
struct hub *sysmgr_hub(const struct sysmgr *m, int n);
/* The number of systems open. */
int sysmgr_open(const struct sysmgr *m);
/* Whether system n is held after a refused login, and since when. */
bool sysmgr_login_refused(const struct sysmgr *m, int n, time_t *since);
/* Whether system n showed another host key than the accepted one when it was last connected to,
 * and since when. */
bool sysmgr_key_changed(const struct sysmgr *m, int n, time_t *since);
/* Whether system n's log has stopped for the day, and why (portlog_stopped). Each stop is a
 * line of the activity record, with whose sessions were open, and an alert. */
bool sysmgr_log_stopped(const struct sysmgr *m, int n, char out[PORTLOG_STOP_LEN]);
/* Whether system n's log may hold a former system's sessions, and is not to be shown. */
bool sysmgr_log_held(struct sysmgr *m, int n);

/* A login test's answer (Go's LoginResult). */
struct syslogin {
	bool ok, key_refused, in_use;
	const char *how;   /* "password", "key", "none"; "" when not ok */
	char key[33];      /* the key the system names, when it was offered */
	char reason[300];
};
void syslogin_json(struct buf *b, const struct syslogin *r);
typedef void (*syslogin_fn)(void *arg, const struct syslogin *r);
/* Log in to system n once with its saved credentials, and end. true: *now is the answer, and
 * done is never called; false: done is called later, once. */
bool sysmgr_test(struct sysmgr *m, int n, syslogin_fn done, void *arg, struct syslogin *now);

/* At most two of these at once (each a program): the fetch of d's host key, and the probe of
 * d. 0: fn is called later, once; -1: refused now, with the text, *busy if for their number. */
int sysmgr_fetch(struct sysmgr *m, const struct sysdef *d, sysfetch_fn fn, void *arg, bool *busy, char *err,
		 size_t errlen);
int sysmgr_probe(struct sysmgr *m, const struct sysdef *d, sysprobe_fn fn, void *arg, bool *busy, char *err,
		 size_t errlen);

/* The asker (arg) of a test, a fetch or a probe is gone: it is ended, and nobody told. */
void sysmgr_forget(struct sysmgr *m, void *arg);

#endif
