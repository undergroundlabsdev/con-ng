/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * logq: the system's log for a program that must go on while the log takes nothing (syslogd
 * hangs, or the logger behind stderr does). A line is written at once, in one call that never
 * waits, like any other program's. Only when the log does not take it is it kept: LOGQ_LINES
 * lines and LOGQ_BYTES bytes at most, in memory set aside from the start. Past that lines are
 * dropped and counted, and once the log takes lines again it gets those kept, in order, then
 *
 *   12 lines are missing here: the system's log took none
 *
 * The event loop (loop.c) tries again every LOGQ_AGAIN ms while something is kept; a program
 * without it calls logq_tick, as often as logq_wait says. Any thread may log. The activity
 * record is not written through this: audit.h says what it does when its storage is slow.
 *
 * It needs nothing else of the service: con-recovery has it too.
 */
#ifndef CONSOLE_C_LOGQ_H
#define CONSOLE_C_LOGQ_H

#include <stdbool.h>

#define LOGQ_LINES 64
#define LOGQ_BYTES 8192
#define LOGQ_LINE 4096 /* a longer line is cut; a pipe takes one whole or not at all */
#define LOGQ_AGAIN 250

/* Lines go to syslogd as syslog(3)'s do, of the facility and level pri: "TAG: TEXT". */
void logq_syslog(const char *tag, int pri);

/* Lines go to stderr: PREFIX, the local time as Go's log writes it (stamp), TEXT. If stderr is
 * a pipe (to logger -t TAG) whose reader has gone, they go to syslogd as TAG's. Stderr that is
 * no pipe is written to as ever. */
void logq_stderr(const char *tag, const char *prefix, bool stamp);

/* The lines from now on with the time (stamp), or without. */
void logq_stamp(bool stamp);

/* One line; a newline at its end is not needed. errno is left as it was. */
void logq_line(const char *text);
void logq_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* logq_printf, to syslogd as a warning. */
void logq_warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Try to write what is kept. */
void logq_tick(void);

/* How long to wait for other things, at most max ms (-1: no limit), until logq_tick. */
long logq_wait(long max);

/* At the program's end: what is kept is written, for at most ms milliseconds. */
void logq_end(int ms);

/* Tests: syslogd's socket (NULL: /dev/log). */
void logq_path(const char *path);

#endif
