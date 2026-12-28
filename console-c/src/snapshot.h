/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * snapshot: what a port showed around an alert, kept as a text: the lines before it, the alert and what
 * came after it, as the Go service's console/internal/snapshot, with its texts and its files. Nothing is
 * ever sent to a device.
 *
 * The hub's scrollback is the queue: a recording is a position in the port's output (hub_pos), and a
 * writer takes what is new from there twice a second. So no port waits for the storage, and many alerts
 * at once cost no memory. Who does what:
 *
 *   - the loop's thread notes the alerts (snapshot_alert), looks every SNAPSHOT_EVERY_MS where each
 *     recording stands and where it ends, says which may begin, and hands the writers the ports' bytes
 *     they ask for, at most SNAPSHOT_PIECE for each writer a turn. It never touches a storage;
 *   - a writer for each place, a thread: the log storage's (a drive), and the run-time folder's in
 *     memory, used while there is no drive or it does not answer. Alone it touches its folder,
 *     FOLDER/snapshots. The log storage is looked at every SNAPSHOT_LOOK_MS: in RAM it is no place for
 *     snapshots; another folder than before (a drive mounted over it, or taken away) begins anew; what is
 *     whole in memory is copied to a drive that comes.
 *
 * A file NUMBER-RANDOM.part becomes .txt once it is whole. Its first line is for the machine and never
 * shown: "con-ng-snapshot 1 PORT OWNER UNIXTIME ALERT". A snapshot is shown only while its port has the
 * owner that stands there.
 *
 * Smaller than Go's, for 48 MB of RAM: the limits below; none is begun in memory while less than
 * SNAPSHOT_LOW_KB is available; and those in memory go before the port logs in RAM are cut
 * (snapshot_spare).
 *
 * Every function but snapshot_spare is the loop's thread's; a NULL struct snapshots does nothing.
 */
#ifndef CONSOLE_C_SNAPSHOT_H
#define CONSOLE_C_SNAPSHOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gojson.h"
#include "hub.h"
#include "loop.h"
#include "sha384.h"
#include "snapcfg.h"

#define SNAPSHOT_EVERY_MS 500
#define SNAPSHOT_SYNC_MS 5000
#define SNAPSHOT_LOOK_MS 5000
#define SNAPSHOT_SLOW_MS 10000 /* a call of the storage this long: it does not answer */
#define SNAPSHOT_PIECE 8192
#define SNAPSHOT_LOW_KB 7168   /* PORTLOG_RAM_GATE_KB: under it ssh-gate lets no session begin */
#define SNAPSHOT_NEWEST 4      /* what snapshot_spare leaves */
#define SNAPSHOT_READERS 2     /* texts read, or on their way to a browser */
#define SNAPSHOT_STORAGE (16 << 20) /* the most on a drive: the port logs have that less there */
#define SNAPSHOT_MEMORY (256 << 10) /* and in memory */
#define SNAPSHOT_ID_LEN 32

struct snapshots;

struct snapshot_opts {
	struct loop *l;
	const struct loop_clock *clock; /* tests, the loop's; NULL: clock_gettime. From any thread. */
	int nports;       /* the serial ports */
	const char *run;  /* the service's run-time folder, in memory */
	const char *logs; /* the log storage; NULL: none */
	struct snapcfg cfg;
	void (*say)(void *arg, const char *line); /* the service's log; on a writer's thread */
	void *say_arg;
	/* Tests: called before each use of a folder, on the writer's thread (op: "stat", "list", "make",
	 * "append", "patch", "read", "size", "rename", "remove", "sync"), and on the loop's before a writer's
	 * thread is made ("start"); an errno it fails with, or 0. */
	int (*step)(void *arg, bool memory, const char *op);
	long (*available)(void *arg); /* tests: the memory available in kB; NULL: sysproc_available_kb */
	int in_ram;                   /* tests: the log storage is RAM (1) or not (-1); 0: looked at */
	void *arg;
	long every_ms;                /* tests; 0: SNAPSHOT_EVERY_MS */
};

/* NULL, with errno, if memory or a thread cannot be had. Until snapshot_start nothing is recorded, only
 * noted. */
struct snapshots *snapshot_new(const struct snapshot_opts *o);
/* Every port there is must be known by now: what belongs to nobody goes first when room is needed. */
void snapshot_start(struct snapshots *k);
/* The service ends: every recording ends here, and the writers finish, for at most limit_ms; past that
 * they are left to their storage (only for a program that ends). The reads end with "the unit is
 * stopping". The hubs may go after it: every other call does nothing then. */
void snapshot_end(struct snapshots *k, long limit_ms);
/* After snapshot_end, and once nothing calls it any more. */
void snapshot_free(struct snapshots *k);

/* The mark of a port that changes hands, from what tells one owner from another; NULL is a serial
 * port's, which is always the same. */
struct snapshot_owner {
	unsigned char mark[SHA384_LEN];
};
const struct snapshot_owner *snapshot_owner_of(struct snapshot_owner *out, const char *const *facts, int n);

/* Port n, or its new settings: name and line ("9600 8N1"), either may be "". */
void snapshot_port(struct snapshots *k, int n, struct hub *h, const char *name, const char *line,
		   const struct snapshot_owner *owner);
/* Port n's snapshots go to its new owner with it (a USB console that another adapter gets). */
void snapshot_adopt(struct snapshots *k, int n, const struct snapshot_owner *owner);
/* Port n is gone, and its snapshots with it. Its hub is not asked any more. */
void snapshot_remove(struct snapshots *k, int n);

/* Port n's hub, NULL if there is no such port. */
const struct hub *snapshot_hub(const struct snapshots *k, int n);

/* An alert by a text on port n, whose line begins at line (alerts_opts.found: within the hub's hooks). */
void snapshot_alert(struct snapshots *k, int n, uint64_t line, const char *text, size_t len);
/* Port n's alerts were acknowledged, all of them. */
void snapshot_seen(struct snapshots *k, int n);
/* The snapshot of port n's last alert in id, or "" and why there is none (yet); "" for both: there was
 * no alert. */
const char *snapshot_of(struct snapshots *k, int n, char id[SNAPSHOT_ID_LEN]);

void snapshot_config(struct snapshots *k, struct snapcfg *out);
void snapshot_set(struct snapshots *k, const struct snapcfg *c);

/* Go's Status as JSON: the setting, and how the snapshots are kept. */
void snapshot_status_json(struct snapshots *k, struct buf *out);
/* {"reading":B,"slow":B,"snapshots":[...]}: those of the ports that may says yes to, the newest first. */
void snapshot_list_json(struct snapshots *k, struct buf *out, bool (*may)(void *arg, int port), void *arg);

/* Why a snapshot cannot be had. */
enum snapshot_err {
	SNAPSHOT_OK,
	SNAPSHOT_NONE,
	SNAPSHOT_SLOW,
	SNAPSHOT_RUNNING,
	SNAPSHOT_FAILED, /* the storage did not give it, or no memory */
	SNAPSHOT_STOPPING,
};
const char *snapshot_err_text(enum snapshot_err e);
/* Whether id has the form of one. */
bool snapshot_id_ok(const char *id);

/* Read the whole text of port n's snapshot id: done is called once, later, on the loop's thread (it may
 * take text: move it out and leave {0}). The place among the SNAPSHOT_READERS is held until
 * snapshot_release, to be called once for each done but with SNAPSHOT_STOPPING. Anything but SNAPSHOT_OK:
 * done is not called. */
typedef void (*snapshot_done_fn)(void *arg, enum snapshot_err e, struct buf *text);
enum snapshot_err snapshot_read(struct snapshots *k, int n, const char *id, snapshot_done_fn done, void *arg);
void snapshot_release(struct snapshots *k);
/* Delete it: nobody waits for the storage. */
enum snapshot_err snapshot_delete(struct snapshots *k, int n, const char *id);

/* From any thread: the memory is needed. Those in memory go, down to the SNAPSHOT_NEWEST; whether there
 * were any to go. */
bool snapshot_spare(struct snapshots *k);

#endif
