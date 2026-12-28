/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * recoverycmd: con-consoled's commands for the recovery file server, as the Go program's
 * (console/cmd/con-consoled/recovery.go), with its texts:
 *
 *   tftp ...          con-tftp: see and change the setting, and the store's files
 *   recovery-env      the setting as the shell lines console-sync reads
 *   recovery-record   what console-sync saw change in the store, a line each, to the record
 */
#ifndef CONSOLE_C_RECOVERYCMD_H
#define CONSOLE_C_RECOVERYCMD_H

#include <stdio.h>

#define RECOVERY_NO_STORE "no store: the internal USB drive's is not mounted"

/* Commands over the state directory, reading in, what was asked for to out, what was done to msg; files: the store's folder. 0,
 * or -1 with the text in err. */
int recovery_tftp(const char *state, const char *files, int argc, char **argv, FILE *in, FILE *out,
		  FILE *msg, char *err, size_t errlen);
int recovery_env(const char *state, FILE *msg, char *err, size_t errlen);
int recovery_record(const char *state, FILE *in, char *err, size_t errlen);

#endif
