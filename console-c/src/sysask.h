/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysask: the one-use socket through which the outbound SSH client's askpass helper
 * (con-askpass) gets a password (Go's sysport/askserver.go): in the run-time folder, 0600,
 * for one connection of this account's from a child of the client, then gone.
 */
#ifndef CONSOLE_C_SYSASK_H
#define CONSOLE_C_SYSASK_H

#include <stdbool.h>
#include <sys/types.h>

#include "loop.h"

struct sysask {
	struct loop *l;
	int fd;         /* -1: closed */
	char path[256];
	char *password; /* until it is given or the socket is closed */
	pid_t client;   /* 0: not started yet */
	bool asked;     /* it was given */
};

/* a stays closed until sysask_open (fd -1). */
void sysask_init(struct sysask *a, struct loop *l, const char *path);
/* 0, or -1 with errno (sysask_close all the same). The client's process is told right after
 * its start, before the loop goes on: a->client. */
int sysask_open(struct sysask *a, const char *password);
/* The socket gone, the password wiped. Any number of times. */
void sysask_close(struct sysask *a);

#endif
