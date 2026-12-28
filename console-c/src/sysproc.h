/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysproc: the programs the service runs for the defined systems (the outbound SSH client,
 * ssh-keygen, the probe), beside its event loop: started without a shell, their output kept
 * up to a bound, ended at a time limit, and always waited for.
 *
 * The unit has 48 MB of RAM and its console ports come first. So every program
 *   - is started only while the kernel says at least sysproc_min_kb is available;
 *   - may take at most sysproc_max_data of memory of its own (RLIMIT_DATA);
 *   - is what the kernel ends first when memory runs out all the same (oom_score_adj 1000);
 *   - ends with the service (PDEATHSIG).
 *
 * One rule for all the service's helper programs: the systems' alone ask for this room and give
 * way. A login (aaa.h), a certificate, a speed being found, the mothership's link are how people
 * reach a unit that is short of memory, so none of them is refused for it: each has its own small
 * bound, and what they take is seen here, as MemAvailable is the whole unit's.
 */
#ifndef CONSOLE_C_SYSPROC_H
#define CONSOLE_C_SYSPROC_H

#include <stdbool.h>
#include <sys/types.h>

#include "gojson.h"
#include "loop.h"

extern size_t sysproc_max_data; /* 8 MiB (tests) */

/* What people are told when there is too little memory for another program. */
#define SYSPROC_NO_ROOM "the unit is short of memory: nothing more is started for the systems, so that the console ports keep working; try again when a system or a session has been closed"

/* MemAvailable must be at least this (kB) for a program to be started; a client takes about
 * 1.3 MB with its terminal and its files (measured; see the design document, 5.7). */
extern long sysproc_min_kb;
extern const char *sysproc_meminfo; /* "/proc/meminfo" (tests) */
/* MemAvailable in kB, -1 when it cannot be told. From any thread. */
long sysproc_available_kb(void);
/* What connections that have not logged in may hold, in kB, at most, rather too much than too little:
 * SYSPROC_STRANGER_KB for each program that serves one, or may (the SSH servers' but those whose
 * title says that the login is done, and their children; ssh-gate; the login helpers; the
 * recovery file server, whose TFTP asks for no login), and what
 * the web server has taken beyond SYSPROC_WEB_KB, which it needs for people's own pages. A
 * program not known to be of somebody who has logged in counts as a stranger's, so that nobody
 * gets out of the count by when they come. (Measured: a connection waiting for its password is two
 * programs and takes 370 kB; the web server has 1.0 MB of its own with four terminals open,
 * and 1.1 MB more with 32 idle connections and failing logins.) -1 when it cannot be told. From any thread. */
#define SYSPROC_STRANGER_KB 384
#define SYSPROC_WEB_KB 1024
extern const char *sysproc_proc; /* "/proc" (tests) */
/* And at least, in *least: SYSPROC_STRANGER_LEAST_KB for each such program (half of what a waiting
 * connection was measured to take), and all of the web server's. */
#define SYSPROC_STRANGER_LEAST_KB 180
long sysproc_strangers_kb(long *least);
/* Whether there is room for one more program, SYSPROC_EACH_KB kept for each one started less
 * than SYSPROC_YOUNG_MS ago (MemAvailable does not show yet what it is about to take); false
 * too when it cannot be told. */
#define SYSPROC_EACH_KB 1300
#define SYSPROC_YOUNG_MS 5000
bool sysproc_room(void);

/* Whether a new session (an SSH session on a port or a system, a web terminal) may begin. Below
 * SYSPROC_SESSION_KB none does: under the mark at which the port logs in RAM give way
 * (PORTLOG_RAM_LOW_KB; while a flood is what takes it, PORTLOG_RAM_HARD_KB, this same one), so
 * that they do first. An administrator may down to SYSPROC_ADMIN_KB:
 * whoever comes to repair is not shut out. Open sessions are never ended for it. True when it
 * cannot be told. */
#define SYSPROC_SESSION_KB 3072
#define SYSPROC_ADMIN_KB 1536
#define SYSPROC_NO_SESSION "the unit is short of memory: no new session now; close one, or try again in a minute"
bool sysproc_session_room(bool admin);

/* The service is kept from the kernel's choice when memory runs out (S70console), and what it
 * starts would inherit that: a helper started without sysproc_start (posix_spawn, once it has
 * returned) is made an ordinary program. */
void sysproc_ordinary(pid_t pid);
/* The same for the recovery file server's transfers: they go before a person's session. */
void sysproc_transfer(pid_t pid);

struct sysproc;

struct sysproc_spec {
	const char *path;
	char *const *argv, *const *envp;
	int in, out, err; /* the child's standard files; -1: /dev/null, SYSPROC_KEEP: kept */
	bool tty;         /* a session of its own, in (a terminal) its controlling one */
	int nice;         /* its priority: 19, last (work of minutes that nobody types at) */
	size_t max_out;   /* the most kept of what it writes (the rest is read and dropped) */
	long timeout_ms;  /* killed after this; 0: no limit */
	/* told once when it has ended and been waited for, never from sysproc_start; the
	 * sysproc is freed when this returns */
	void (*ended)(struct sysproc *p, void *arg);
	/* told when it has written more while it runs (NULL: never): sysproc_output has it all */
	void (*wrote)(struct sysproc *p, void *arg);
	void *arg;
};
#define SYSPROC_KEEP (-2)

/* Start a program. NULL with errno (its exec's error too) if it did not start. */
struct sysproc *sysproc_start(struct loop *l, const struct sysproc_spec *s);
pid_t sysproc_pid(const struct sysproc *p);
/* Ask it to end (SIGTERM), and end it outright after grace_ms if it has not. Told as any
 * other end. */
void sysproc_stop(struct sysproc *p, long grace_ms);
/* Read what it has written by now (for whoever must know what came before something else),
 * and give what was kept so far. */
struct buf *sysproc_read(struct sysproc *p);
/* For ended: */
int sysproc_status(const struct sysproc *p); /* waitpid's */
bool sysproc_timed_out(const struct sysproc *p);
struct buf *sysproc_output(struct sysproc *p); /* what was kept */
/* End it now, wait for it and free it; ended is not told (the service stopping). */
void sysproc_destroy(struct sysproc *p);

#endif
