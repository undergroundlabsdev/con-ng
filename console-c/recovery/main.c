/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * con-recovery: the recovery file server's program: one small static binary, so that nothing
 * of it is in con-consoled and it runs in the store's chroot without a library.
 *
 *   con-recovery tftp ...                     the TFTP server (serve.h)
 *   con-recovery web DIR OP ...               one of the web UI's requests (webfile.h)
 *   con-recovery round DIR STATE USAGE [all]  one of console-sync's rounds (round.h)
 *   con-recovery part DEVICE                  the store's partition on the USB drive (part.h)
 *   con-recovery-shell -c COMMAND             (by its name) the device account's shell (scp.h)
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "part.h"
#include "round.h"
#include "scp.h"
#include "serve.h"
#include "webfile.h"

int main(int argc, char **argv)
{
	const char *me = argc > 0 && argv[0] != NULL ? argv[0] : "";
	const char *base = strrchr(me, '/');
	base = base != NULL ? base + 1 : me;
	/* a login shell is started with a "-" before its name */
	if (strcmp(base + (*base == '-'), "con-recovery-shell") == 0) {
		umask(0002);
		return scp_shell(argc, argv, SCP_FILES);
	}
	const char *op = argc > 1 ? argv[1] : "";
	if (strcmp(op, "tftp") == 0)
		return serve(argc - 2, argv + 2);
	if (strcmp(op, "web") == 0)
		return webfile(argc - 2, argv + 2);
	if (strcmp(op, "round") == 0 && (argc == 5 || (argc == 6 && strcmp(argv[5], "all") == 0))) {
		struct timespec t;
		clock_gettime(CLOCK_MONOTONIC, &t);
		if (recovery_round(argv[2], argv[3], argv[4], argc == 6, (long)t.tv_sec, stdout, stderr) == 0)
			return 0;
		fprintf(stderr, "the recovery store could not be looked at: %s\n", strerror(errno));
		return 1;
	}
	if (strcmp(op, "part") == 0 && argc == 3) {
		char why[200];
		if (part_make(argv[2], why, sizeof why) >= 0)
			return 0;
		fprintf(stderr, "%s\n", why);
		return 1;
	}
	fprintf(stderr, "usage: con-recovery tftp|web|round|part ...\n");
	return 2;
}
