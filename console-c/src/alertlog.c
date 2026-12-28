/* SPDX-License-Identifier: GPL-2.0-only */
/* alertlog: see alertlog.h. */
#include "alertlog.h"

#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <time.h>

#include "gojson.h"
#include "syslabel.h"

struct alertlog {
	struct audit *a;
	int64_t (*now)(void *arg);
	void *arg;
	pthread_mutex_t mu; /* everything below; never held while the log's file is written */
	bool open;          /* an hour has begun, */
	int64_t since;      /* then */
	int recorded;       /* in it, in all */
	int nports, nslots;
	struct {
		uint8_t recorded;
		uint32_t counted;
	} port[]; /* by sys_slot */
};

static int64_t mono(void *arg)
{
	(void)arg;
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

struct alertlog *alertlog_new(struct audit *a, int nports, int64_t (*now)(void *arg), void *arg)
{
	struct alertlog *g = calloc(1, sizeof *g + (size_t)(nports + PORT_EXTRA) * sizeof g->port[0]);
	if (g == NULL)
		return NULL;
	g->a = a;
	g->now = now != NULL ? now : mono;
	g->arg = arg;
	g->nports = nports;
	g->nslots = nports + PORT_EXTRA;
	pthread_mutex_init(&g->mu, NULL);
	return g;
}

static void begin(struct alertlog *g, int64_t now)
{
	if (g->open)
		return;
	g->open = true;
	g->since = now;
}

/* End the hour if it is over, or anyway: its numbers recorded. */
static void end(struct alertlog *g, bool anyway)
{
	struct buf b = {0};
	char called[SYSLABEL_LEN];
	pthread_mutex_lock(&g->mu);
	int64_t took = g->now(g->arg) - g->since;
	if (!g->open || (!anyway && took < ALERTLOG_HOUR_MS)) {
		pthread_mutex_unlock(&g->mu);
		return;
	}
	for (int i = 0; i < g->nslots; i++)
		if (g->port[i].counted > 0)
			buf_addf(&b, "%s%u from %s", b.len > 0 ? ", " : "", (unsigned)g->port[i].counted,
				 sys_called(sys_slot_port(i, g->nports), called));
	if (b.oom) { /* told at the next look; at the stop there is none */
		pthread_mutex_unlock(&g->mu);
		buf_free(&b);
		if (anyway)
			audit_only(g->a, AUDIT_EVENT, "-", "", "ALERT some were not recorded: cannot allocate memory");
		return;
	}
	for (int i = 0; i < g->nslots; i++) {
		g->port[i].counted = 0;
		g->port[i].recorded = 0;
	}
	g->recorded = 0;
	g->open = false;
	pthread_mutex_unlock(&g->mu);
	if (b.len > 0)
		audit_only(g->a, AUDIT_EVENT, "-", "", "ALERT not recorded one by one in the last %lld min: %s",
			     (long long)((took + 59999) / 60000), buf_str(&b));
	buf_free(&b);
}

static void count(struct alertlog *g, int i)
{
	if (g->port[i].counted < UINT32_MAX)
		g->port[i].counted++;
}

void alertlog_alert(struct alertlog *g, int port, const char *label, const char *text)
{
	int i = sys_slot(port, g->nports);
	if (i < 0)
		return;
	end(g, false);
	const char *more = NULL;
	char called[SYSLABEL_LEN];
	pthread_mutex_lock(&g->mu);
	begin(g, g->now(g->arg));
	int had = g->port[i].recorded;
	if (had == 0 || (had < ALERTLOG_PORT && g->recorded < ALERTLOG_UNIT)) {
		more = "";
		g->port[i].recorded++;
		g->recorded++;
		if (g->recorded == ALERTLOG_UNIT)
			more = "[more from any port recorded in this hour: only counted] ";
		else if (had + 1 == ALERTLOG_PORT || g->recorded > ALERTLOG_UNIT)
			more = "[more from this port within the hour: only counted] ";
	} else {
		count(g, i);
	}
	pthread_mutex_unlock(&g->mu);
	if (more == NULL || audit_low(g->a, "-", "", "ALERT %s (%s): %s%s", sys_called(port, called), label, more, text))
		return;
	/* No room: counted, and its place in the hour is free for the port's next one. (Only this
	 * thread ends an hour: it is the same one still.) */
	pthread_mutex_lock(&g->mu);
	g->port[i].recorded--;
	g->recorded--;
	count(g, i);
	pthread_mutex_unlock(&g->mu);
}

void alertlog_count(struct alertlog *g, int port)
{
	int i = sys_slot(port, g->nports);
	if (i < 0)
		return;
	pthread_mutex_lock(&g->mu);
	begin(g, g->now(g->arg));
	count(g, i);
	pthread_mutex_unlock(&g->mu);
}

void alertlog_tick(struct alertlog *g)
{
	end(g, false);
}

void alertlog_free(struct alertlog *g)
{
	if (g == NULL)
		return;
	end(g, true);
	pthread_mutex_destroy(&g->mu);
	free(g);
}
