/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * modest: the limits of con-uplink's account, for con-uplink and for the process that runs its
 * commands for the web UI (uprun.h): set as root before root is given up, so that whoever
 * takes the account over cannot raise them.
 */
#ifndef CONSOLE_C_MODEST_H
#define CONSOLE_C_MODEST_H

/* What the links may hold (yamux.h, run.c) is well under the memory; the largest file it
 * keeps is about 64 KiB. The files' number has no limit: root looks at the directory
 * (S70console uplink-room). */
#define MODEST_DATA (16 << 20)
#define MODEST_FSIZE (256 << 10)
#define MODEST_PROCS 24
#define MODEST_FILES 256

/* The SLC's con-uplink is a Go program, and its databases are larger: other numbers. */
struct modest_limits {
	unsigned long data, fsize, procs, files;
};
#define MODEST_LIMITS ((struct modest_limits){MODEST_DATA, MODEST_FSIZE, MODEST_PROCS, MODEST_FILES})

/* Also first to go when memory is short, and behind the console service for the processor. */
void modest(const struct modest_limits *m);

/* No terminal: an administrator's, from whose session this was started, is not for that account
 * (a false password prompt there would give it root). In a session of its own, or, for a
 * process that leads its group, only without the terminal. What it has open is for the caller. */
void modest_apart(void);

/* The environment is PATH alone: 0, or -1 with errno. */
int modest_environ(void);

/* Every descriptor from first on is closed. */
void modest_close(int first);

#endif
