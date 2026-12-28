/* SPDX-License-Identifier: GPL-2.0-only */
/* portmgr: see portmgr.h. The models are console/internal/portcfg/manager.go (Manager.Set),
 * portcfg.go (Config.Equal) and console/internal/portops/portops.go (SettingsRecord). */
#include "portmgr.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "syslabel.h"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

static bool line_same(const struct line *a, const struct line *b)
{
	return a->baud == b->baud && a->data_bits == b->data_bits && a->parity == b->parity &&
	       a->stop_bits == b->stop_bits && a->rtscts == b->rtscts;
}

static bool alerts_same(const struct portcfg *a, const struct portcfg *b)
{
	if (a->nalerts != b->nalerts)
		return false;
	for (int i = 0; i < a->nalerts; i++)
		if (strcmp(a->alerts[i], b->alerts[i]) != 0)
			return false;
	return true;
}

bool portmgr_equal(const struct portcfg *a, const struct portcfg *b)
{
	return alerts_same(a, b) && strcmp(a->name, b->name) == 0 && a->off == b->off && line_same(&a->line, &b->line) &&
	       a->ssh_off == b->ssh_off && a->ssh_port == b->ssh_port && a->log_off == b->log_off &&
	       a->idle_min == b->idle_min && strcmp(a->device, b->device) == 0;
}

void portmgr_record(struct buf *out, int port, const struct portcfg *c)
{
	char line[32], called[SYSLABEL_LEN];
	line_short(&c->line, line);
	buf_addf(out, "%s settings: name ", sys_called(port, called));
	go_quote(out, c->name, strlen(c->name));
	buf_addf(out, ", %s, %s, SSH %d, log off %s, idle %d min, device ", line,
		 c->off ? "off" : "on", ssh_at(c, port), c->log_off ? "true" : "false", c->idle_min);
	go_quote(out, c->device, strlen(c->device));
	buf_addf(out, ", %d alert texts", c->nalerts);
}

/* A copy of c whose alert texts are its own; -1 if memory runs out (nothing to free). */
static int copy_cfg(struct portcfg *to, const struct portcfg *c)
{
	*to = *c;
	for (int i = 0; i < c->nalerts; i++) {
		to->alerts[i] = strdup(c->alerts[i]);
		if (to->alerts[i] == NULL) {
			to->nalerts = i;
			portcfg_free(to, 1);
			return -1;
		}
	}
	return 0;
}

struct portmgr_change {
	struct portmgr *m;
	int port;
	char by[256];
	struct portcfg c;     /* its alert texts its own, until end gives it to the manager */
	bool have_c;
	struct portcfg *next; /* begin to end: every port's settings as they are to be written;
				 shallow (the others' alert texts are the manager's, which only
				 end changes) */
};

struct portmgr_change *portmgr_change_new(struct portmgr *m, int port, const struct portcfg *c,
					  const char *by)
{
	struct portmgr_change *ch = calloc(1, sizeof *ch);
	if (ch == NULL)
		return NULL;
	ch->m = m;
	ch->port = port;
	snprintf(ch->by, sizeof ch->by, "%s", by);
	if (copy_cfg(&ch->c, c) != 0) {
		free(ch);
		return NULL;
	}
	ch->have_c = true;
	return ch;
}

void portmgr_change_free(struct portmgr_change *ch)
{
	if (ch == NULL)
		return;
	if (ch->have_c)
		portcfg_free(&ch->c, 1);
	free(ch->next);
	free(ch);
}

int portmgr_change_begin(struct portmgr_change *ch, char *err, size_t errlen)
{
	struct portmgr *m = ch->m;
	int port = ch->port;
	if (portcfg_validate(&ch->c, err, errlen) != 0)
		return -1;
	if (port < 1 || port > m->nhubs || port > m->n)
		return fail(err, errlen, "there is no port %d", port);
	/* the settings as they would be, the ports beyond the hubs' included */
	struct portcfg *next = malloc(sizeof m->cfg);
	if (next == NULL)
		return fail(err, errlen, "cannot allocate memory");
	memcpy(next, m->cfg, (size_t)m->n * sizeof *next);
	next[port - 1] = ch->c;
	char e2[256];
	if (portcfg_check_unique(next, m->n, err, errlen) != 0) {
		free(next);
		return -1;
	}
	if (portmgr_equal(&ch->c, &m->cfg[port - 1])) {
		free(next);
		return 0;
	}
	if (hub_configure(m->hubs[port - 1], &ch->c, ch->by, e2, sizeof e2) != 0) {
		free(next);
		return fail(err, errlen, "the port refused the settings: %s", e2);
	}
	ch->next = next;
	return 0;
}

void portmgr_snapshots(struct portmgr *m, int port)
{
	const struct portcfg *c = &m->cfg[port - 1];
	char line[32];
	line_short(&c->line, line);
	hub_logged(m->hubs[port - 1], !c->log_off);
	snapshot_port(m->snaps, port, m->hubs[port - 1], c->name, line, NULL);
}

int portmgr_change_write(struct portmgr_change *ch, char *err, size_t errlen)
{
	return ch->next == NULL ? 0 : portcfg_save(ch->m->path, ch->next, ch->m->n, err, errlen);
}

void portmgr_change_end(struct portmgr_change *ch, int rc, char *err, size_t errlen)
{
	if (ch->next == NULL)
		return; /* the same settings: nothing was changed */
	free(ch->next);
	ch->next = NULL;
	struct portmgr *m = ch->m;
	int port = ch->port;
	struct portcfg *old = &m->cfg[port - 1];
	if (rc != 0) {
		char e2[1024];
		snprintf(e2, sizeof e2, "%s", err != NULL ? err : "");
		hub_configure(m->hubs[port - 1], old, NULL, NULL, 0);
		fail(err, errlen, "the settings were not kept: %s", e2);
		return;
	}
	/* Go's alertsSame || name: a new watch only then (its line and times begin again) */
	bool watch = strcmp(old->name, ch->c.name) != 0 || !alerts_same(old, &ch->c);
	portcfg_free(old, 1);
	*old = ch->c;
	ch->have_c = false;
	const struct portcfg *c = old;
	if (watch && alerts_set(m->alerts, port, c) != 0 && m->say != NULL)
		m->say(m->say_arg, "the port's alert texts are not watched: cannot allocate memory");
	portlog_set_off(m->pl, port, c->log_off);
	portmgr_snapshots(m, port);
	if (m->say != NULL) {
		struct buf b = {0};
		char line[32], ssh[32] = "SSH off";
		line_short(&c->line, line);
		if (ssh_at(c, port) != 0)
			snprintf(ssh, sizeof ssh, "SSH on %d", ssh_at(c, port));
		buf_addf(&b, "port %d set by %s: name ", port, ch->by);
		go_quote(&b, c->name, strlen(c->name));
		buf_addf(&b, ", %s, %s, %s", line, c->off ? "off" : "on", ssh);
		if (!b.oom)
			m->say(m->say_arg, buf_str(&b));
		buf_free(&b);
	}
}

int portmgr_set(struct portmgr *m, int port, const struct portcfg *c, const char *by,
		char *err, size_t errlen)
{
	struct portmgr_change *ch = portmgr_change_new(m, port, c, by);
	if (ch == NULL)
		return fail(err, errlen, "cannot allocate memory");
	int rc = portmgr_change_begin(ch, err, errlen);
	if (rc == 0) {
		char e2[1024] = "";
		rc = portmgr_change_write(ch, e2, sizeof e2);
		portmgr_change_end(ch, rc, e2, sizeof e2);
		if (rc != 0)
			fail(err, errlen, "%s", e2);
	}
	portmgr_change_free(ch);
	return rc;
}
