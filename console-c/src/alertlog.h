/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * alertlog: the ports' alerts in the activity log, a limited number of them. The Go service
 * (the SLC) records each one. Here the log is on the NOR flash and 256 KiB long: devices that
 * keep alerting would wear the one, and push logins and settings changes out of the other
 * within minutes.
 *
 * An hour begins with the first alert after the last one's end. In it are recorded, each as
 * Go's line, "ALERT port 3 (core): TEXT":
 *
 *   - each port's first alert (a defined system is one, "NET-A"), always (there being room, below): in an outage every port is named,
 *   - its second and third (ALERTLOG_PORT), while fewer than ALERTLOG_UNIT are recorded in all.
 *
 * So at most ALERTLOG_LINES lines an hour. The last one before a limit says so before its
 * text, where no device can write: "[more from this port within the hour: only counted] TEXT",
 * or "[more from any port recorded in this hour: only counted] TEXT". The others are counted,
 * and so are those the alerts' full queue dropped; at the hour's end, or when the service
 * stops, one line has them:
 *
 *   ALERT not recorded one by one in the last 60 min: 957 from port 3, 12 from port 40
 *
 * While the flash stands still, alerts may use only a part of the room for lines that wait
 * (audit_low), so that they push out no login and no change. One that does not fit is counted
 * too, and does not use up the port's lines of the hour: once there is room, its next is
 * recorded.
 *
 * Only the activity log is limited here. The page, the ports' counts and the acknowledging
 * have every alert; the service's log and mothership's hook have every one that the alerts'
 * queue takes (ALERTS_QUEUE), and not those it drops. A power cut or a kill loses the
 * hour's numbers; the bracketed words are in the log then.
 */
#ifndef CONSOLE_C_ALERTLOG_H
#define CONSOLE_C_ALERTLOG_H

#include <stdint.h>

#include "audit.h"

#define ALERTLOG_PORT 3
#define ALERTLOG_UNIT 24
/* The most, of 48 ports (the defined systems' first ones, SYS_MAX at most, come to it): the unit's limit reached by ports with all of theirs, then each other port's first. */
#define ALERTLOG_LINES (ALERTLOG_UNIT + 48 - ALERTLOG_UNIT / ALERTLOG_PORT)
#define ALERTLOG_HOUR_MS 3600000

struct alertlog;

/* For ports 1 to nports and the systems (101 to 116), into a. now is a clock that only goes forward, in ms (tests; NULL:
 * CLOCK_MONOTONIC). NULL if memory runs out. */
struct alertlog *alertlog_new(struct audit *a, int nports, int64_t (*now)(void *arg), void *arg);

/* Record what is counted, and free. NULL: nothing. */
void alertlog_free(struct alertlog *g);

/* An alert: recorded or counted. One thread's, as alertlog_tick (the alerts'). */
void alertlog_alert(struct alertlog *g, int port, const char *label, const char *text);

/* An alert whose text is lost: counted. Any thread; it never waits for the log's file. */
void alertlog_count(struct alertlog *g, int port);

/* The hour's end looked for: call it about once a minute. */
void alertlog_tick(struct alertlog *g);

#endif
