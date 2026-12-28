/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * uprun: runs con-uplink's commands (join, leave, internet) for the web UI, as con-uplink's
 * own account. The enrolment, with the unit's key, is that account's alone, and the service,
 * once it has its own account, cannot become another. So the service, while it is still root
 * and before it has read any secret, forks this: a process that becomes con-uplink's account
 * at once and for good, and then runs what the service asks. Only the two hold the socket
 * between them; it ends with the service. It has nothing else of the service's open, and
 * con-uplink's limits (modest.h). Whoever has that account can kill it: a process between the
 * two, which stays root and has the socket alone, starts it again (uprun_keep).
 *
 * Nothing from it is trusted: whoever has taken con-uplink's account over may stop it or
 * answer in its place. So the service never waits for it, and an answer is a number.
 */
#ifndef CONSOLE_C_UPRUN_H
#define CONSOLE_C_UPRUN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "modest.h"

#define UPRUN_ARGS 12         /* the most words of a command */
#define UPRUN_MOST 4096       /* the most bytes of them, each with its NUL */
#define UPRUN_START_MS 5000   /* for it to say that it has the account */

struct uprun {
	int fd; /* -1: there is none */
	pid_t pid;
	bool again; /* the runner was started again since uprun_run: the run may be lost */
};

/* The account; NULL for the one this process has. */
struct uprun_as {
	uid_t uid;
	gid_t gid;
	const struct modest_limits *limits; /* NULL: modest.h's */
};

/* The runner itself, and starting it for as long as the service has its end open: again when it
 * has ended, after 1 s, then after twice as long each time, up to a minute, until one has lived
 * for a minute; each says its word on the account. uprun_keep is for a service that cannot fork it
 * too (the SLC's, in Go, starts uplink-files serve). fd is its end of the socket. What passes there: first its word on the account, an
 * int32 errno (0: it has it); then one packet each way, as uprun.c has them. Never returns. */
_Noreturn void uprun_serve(int fd, const struct uprun_as *as);
_Noreturn void uprun_keep(int fd, const struct uprun_as *as);

/* Fork it. 0; or -1 with the text in err and u->fd -1. */
int uprun_start(struct uprun *u, const struct uprun_as *as, char *err, size_t errlen);

/* Have it run argv (NULL-ended; argv[0] a path) with in as its standard input and out as its
 * output and errors: 0, or -1 with errno. One at a time: one that still runs is killed.
 * id names it in uprun_ended. */
int uprun_run(struct uprun *u, const char *const *argv, int in, int out, uint32_t id);

/* Kill what runs. */
void uprun_kill(const struct uprun *u);

/* Whether run id has ended (u->fd is readable by then; answers for other ids are passed
 * over): 1 with *error the errno of a program that could not be run, or 0, and *status as
 * waitpid's; 0 not yet (u->again: and if its output has ended, it is lost unless it ends soon); -1 the process is gone. Never waits. */
int uprun_ended(struct uprun *u, uint32_t id, int *error, int *status);

/* End it, and what runs. */
void uprun_stop(struct uprun *u);

#endif
