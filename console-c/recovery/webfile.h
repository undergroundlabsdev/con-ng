/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * webfile: the web UI's requests that touch the recovery store, each answered by a process of
 * its own, so that con-consoled never waits for the USB drive nor holds a file's bytes: it
 * checks who asks and from the head alone hands the connection over. As the Go service's
 * console/internal/web/recovery.go (list, get, post, delete), with its statuses and texts.
 *
 *   fd 0   the connection (lighttpd's), whose request's head has been read
 *   fd 3   what of the body was read with it, then the end
 *   fd 1   con-consoled, both ways, in lines. It is told what was done, for the activity record
 *          ("uploaded NAME (N bytes)", "deleted NAME"), once it is; "=slow" and "=fast": whether
 *          this file moves so slowly that another transfer may take its place; "=ask": the
 *          upload is here whole, may it be kept? It says "go", or, at any time, "no STATUS TEXT":
 *          the upload ends with that answer, and nothing of it is kept
 *
 * An upload is multipart/form-data, streamed: the first part named "file" goes to the store
 * as it comes, with 16 KiB in memory. Each file has a time: idle_ms without a byte moving, and
 * floor_ms and a second for each rate bytes in all (Go's bodyTime, with the rate of the
 * restore's upload), end it.
 */
#ifndef CON_RECOVERY_WEBFILE_H
#define CON_RECOVERY_WEBFILE_H

#include <stdint.h>

#define WEBFILE_SLOW_TEXT "the request took too long to arrive"

struct webfile_times {
	int idle_ms, floor_ms;
	int rate;       /* bytes a second a file moves at least, over all of it */
	int look_ms;    /* how long it is looked at to tell whether it is slow: */
	int slow_rate;  /* less than so many bytes a second */
	int ask_ms;     /* how long con-consoled's answer is waited for */
};
extern struct webfile_times webfile_times; /* the tests shorten them */
#define WEBFILE_OVERHEAD (64 << 10) /* what an upload may hold besides the file */

/* argv: DIR list|get NAME|head NAME|rm NAME|put LENGTH CONTENT-TYPE. The exit status. */
int webfile(int argc, char **argv);

#endif
