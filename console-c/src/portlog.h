/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portlog: the ports' logs, as the Go service's console/internal/portlog (its Log and Trim)
 * and con-consoled's keepLogsSmall (contracts §5), with Go's texts: what each device sent,
 * a line at a time with the time it came (UTC), and who attached and left, in daily files
 *
 *   DIR/port-NN/YYYY-MM-DD.log       (folders 0750, files 0640, less the umask)
 *
 *   - device data: "HH:MM:SS " at the start of each line; '\r' is dropped, '\n' ends the
 *     line, every other byte is written as it is;
 *   - an event: "HH:MM:SS [<text>]\n", the line in progress (if any) ended first;
 *   - the time is the one the data or event was handed over (UTC); the file is the one of
 *     that day: at a new day the line in progress ends in the old file;
 *   - when a port's log stops (portlog_set_off, portlog_stop) its line in progress ends.
 *
 * One writer thread for all ports. The event loop hands data and events over through a
 * bounded queue per port and never waits for the writer: a queue holds at most
 * PORTLOG_QUEUE_ITEMS items and PORTLOG_QUEUE_BYTES bytes, data that does not fit is
 * dropped and counted, and the next item the writer takes is preceded by the event "the log
 * could not keep up: N bytes dropped" (an event that does not fit is dropped without a
 * word, as Go's). The queue's bytes are a ring copied into once, the writer reads them in
 * place: the worst case is PORTLOG_MEMORY(nports) bytes, allocated at the start.
 *
 * Only the writer thread touches the storage: it stamps the lines into one buffer of
 * PORTLOG_BUF bytes (the port being written's), which goes to the file when it is full and
 * at the end of each port's turn (the port's queue has been emptied of what it held when
 * the turn began). No fsync. A write, a missing storage folder or an open that fails lets
 * the file go and writing to that port is tried again PORTLOG_RETRY_MS later (what comes
 * meanwhile is lost, not counted). A port folder that is a symbolic link, and a day file
 * that is one or is not a plain file, are never written to (the files are opened with
 * O_NOFOLLOW, and O_NONBLOCK so that a FIFO there cannot stop the writer: a stricter rule
 * than Go's).
 *
 * Retention runs on the writer thread too: at start, then every PORTLOG_TRIM_MS (on the
 * monotonic clock), the oldest day files of all ports are removed (portlog_trim) until the
 * logs take at most max_mb MB, and the service's log is told "port logs: removed the N
 * oldest day files to stay under M MB". The data waits in the queues meanwhile. So too when
 * a new day begins.
 *
 * One day's file has a limit, which Go's has not (a unit with 48 MB of RAM, and a system that
 * sends as fast as the network): in RAM every port's (PORTLOG_RAM_PORTS); a system's anywhere,
 * its sixteenth of a quarter of max_mb, so that a system never takes the serial ports' room.
 * A file that would pass it keeps its last half, from a whole line, under the one line
 * "HH:MM:SS [only the end of this day's log is kept: N KiB at most]". Of the days before, the
 * systems' go first while they take more than their quarter.
 *
 * The functions may be called from any thread (the service calls them from the loop's);
 * a NULL struct portlog does nothing (no log storage). port is from 1 to nports, or a defined
 * system's number (101 to 116, syslabel.h), whose log is off until portlog_set_off turns it
 * on; another is ignored. A system's queue takes memory only as it is used: what one holds
 * goes back to the ring's start each time it empties. A USB console's (201 to 216) is as a serial
 * port's, but off until then too, and it takes no memory before.
 */
#ifndef CONSOLE_C_PORTLOG_H
#define CONSOLE_C_PORTLOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "gojson.h"
#include "hub.h"
#include "loop.h"

#define PORTLOG_QUEUE_ITEMS 256        /* Go's channel of 256 items */
#define PORTLOG_QUEUE_BYTES 65536      /* the C port's bound: two of the hub's reads */
#define PORTLOG_BUF 16384              /* Go's bufio.Writer */
#define PORTLOG_RETRY_MS 60000         /* after a failure */
#define PORTLOG_TRIM_MS 600000         /* between trims */
#define PORTLOG_STORAGE_MS 5000        /* between looks at the storage folder */
#define PORTLOG_MAX_MB 512             /* the service's -logs-max default */
#define PORTLOG_EVENT_MAX 4096         /* an event's text longer than this is cut */

/* What the logs may take while they are in RAM (a tmpfs), today's files included: shared
 * evenly by the serial ports (64 KiB each of 48) and by the systems (64 KiB each of 16), and
 * the days before within max_mb (the service's -logs-max 2). The tmpfs is made with a size of
 * PORTLOG_RAM_MB (S10settings, con-flash): a second bound, never met by these. */
#define PORTLOG_RAM_PORTS (3 << 20)
#define PORTLOG_RAM_SYSTEMS (1 << 20)
/* A USB console's, taken out of the room of the days before. */
#define PORTLOG_RAM_USB (64 << 10)
#define PORTLOG_RAM_MB 7
/* All that may be more than the unit has to spare. So in RAM the logs give way: looked at every
 * PORTLOG_RAM_ROUND_MS (with the trim), while less than PORTLOG_RAM_LOW_KB is available
 * (MemAvailable) they are cut, up to PORTLOG_RAM_CUTS times: each cut halves what all may take
 * together, the oldest days going, and each but the first the day's file of every port, which
 * keeps its end. A quarter of a port's 64 KiB is left at last, of which at least 8 KiB are its
 * last screens. What is cut is gone for good, so the first cut waits until two looks in a row
 * have found too little: a login or a module's load takes some MB for a moment. The others
 * come at once. A cut is taken back once PORTLOG_RAM_HIGH_KB has been available for
 * PORTLOG_RAM_CALM rounds: more than the low mark and what the logs can grow by then (under
 * 3 MiB), so that they do not swing by themselves.
 *   Not for a flood: what connections that have not logged in hold, at least
 * (sysproc_strangers_kb), counts as available for the steps, down to PORTLOG_RAM_HARD_KB. Under
 * that the unit itself is in danger, and the logs give way whoever takes the memory; so they do
 * too when what strangers hold cannot be told. It is the mark under which no new session begins
 * (SYSPROC_SESSION_KB). */
#define PORTLOG_RAM_ROUND_MS 10000
#define PORTLOG_RAM_LOW_KB 4096
#define PORTLOG_RAM_HARD_KB 3072
#define PORTLOG_RAM_HIGH_KB 8192
#define PORTLOG_RAM_CUTS 3
#define PORTLOG_RAM_CALM 6
/* The logs give way to people too, above those marks: while anybody has a session on a port, a
 * system or a USB console (SSH or web terminal), and less than PORTLOG_RAM_SESSION_KB is
 * available, today's files come down to their newest PORTLOG_RAM_GIVEN in all, each to its
 * share of that (half of what it may be otherwise), so that every port keeps its last lines.
 * (The earlier days' have gone by then: all of it together is within max_mb.) The mark is what
 * ssh-gate asks for before it lets the next SSH session to a port begin (7168 kB; it cannot say
 * by then who comes), and what one such session takes: so the next one finds its room.
 *   Only for people who have logged in: what connections that have not may hold, at most
 * (sysproc_strangers_kb), counts as available here. As above, two looks in a row must find too
 * little. (What a flood of theirs leaves taken once they are gone is not counted: about 570 kB,
 * measured, three quarters of a session. Within that of the mark the cut can come that much early.)
 *   It is done once and stays, until PORTLOG_RAM_CALM looks in a row find that there would be
 * PORTLOG_RAM_SPARE_KB with the logs at their full size again: over the mark by more than a
 * session, so that the logs do not bring the next cut by growing. What strangers hold, at least,
 * counts as available for that too: by waiting, nobody keeps the logs short. */
#define PORTLOG_RAM_GATE_KB 7168
#define PORTLOG_RAM_SESSION_KB (PORTLOG_RAM_GATE_KB + 768)
#define PORTLOG_RAM_GIVEN (2 << 20)
#define PORTLOG_RAM_SPARE_KB (PORTLOG_RAM_SESSION_KB + 1024)
/* On a drive: the most a system's day file has, however large the drive (it is shortened in
 * one go, and the other ports' queues wait meanwhile), and how many times that size it may
 * write in a day: each byte wears the flash. */
#define PORTLOG_SYSTEM_DAY (4 << 20)
#define PORTLOG_SYSTEM_TIMES 16
/* Then its log is stopped for the day: what the system sends is not kept, who comes and goes
 * is, about this many bytes of it. */
#define PORTLOG_EVENTS_AFTER 32768
#define PORTLOG_STOP_LEN 96

/* Each port's queue: its bytes and the items' records (generous: 48 bytes a record). */
#define PORTLOG_MEMORY(nports) \
	((size_t)(nports) * (PORTLOG_QUEUE_BYTES + PORTLOG_QUEUE_ITEMS * 48 + 256) + \
	 PORTLOG_BUF + 4096)

struct portlog;

/* What the defaults are, set otherwise (tests; the service sets say). Every member may be
 * 0 or NULL. */
struct portlog_opts {
	/* The clocks (loop.h): CLOCK_REALTIME stamps the lines and names the days,
	 * CLOCK_MONOTONIC times the trims. Called from the callers' threads and the writer's.
	 * NULL: clock_gettime. */
	const struct loop_clock *clock;
	/* The service's log, told of each trim that removed files; on the writer thread. */
	void (*say)(void *arg, const char *line);
	void *say_arg;
	/* Tests: called in place of write(2) for the day files, on the writer thread. */
	ssize_t (*write)(void *arg, int fd, const void *buf, size_t n);
	/* Tests: in place of syncfs(2) (all) and fsync(2). */
	int (*sync)(void *arg, int fd, bool all);
	void *write_arg; /* for both */
	/* Tests: the storage is RAM (1) or not (-1), whatever it is (0: looked at). */
	int in_ram;
	/* Tests: the memory available in kB (-1: not known), in place of sysproc_available_kb. */
	long (*available)(void *arg);
	void *available_arg;
	/* Tests: in place of hub_sessions and sysproc_strangers_kb, on the writer thread. */
	int (*sessions)(void *arg);
	long (*strangers)(void *arg, long *least);
	void *people_arg;
	/* Before the logs in RAM are cut, on the writer thread: something else in memory gives way (the
	 * alert snapshots). True: it did, and the logs are looked at again a round later. */
	bool (*spare)(void *arg);
	void *spare_arg;
	/* On a drive, what of max_mb is something else's in the same folder, in bytes: up to the half. */
	int64_t aside;
	/* Told once when today's logs were shortened for people's sessions, in words for the
	 * activity record; on the writer thread. */
	void (*gave)(void *arg, const char *line);
	void *gave_arg;
};

/* Start the logs of ports 1..nports in dir (copied), the writer thread with them, kept
 * within max_mb MB (<= 0: PORTLOG_MAX_MB). dir is the log storage: if it is missing or
 * cannot be written, nothing is kept until it can be. If the path becomes another folder (a
 * drive mounted over it, or taken away: looked at every PORTLOG_STORAGE_MS), the log goes on
 * there. A number in dir/.logs-max is that storage's own limit in MB. Every port is logged until
 * portlog_set_off. NULL if memory runs out, the thread cannot start, nports is not 1..99,
 * or dir is longer than PATH_MAX allows. */
struct portlog *portlog_start(const char *dir, int nports, long max_mb);
struct portlog *portlog_start_opts(const char *dir, int nports, long max_mb,
				   const struct portlog_opts *opts);

/* Bytes from port's device (copied), as read; never waits for the writer. */
void portlog_data(struct portlog *pl, int port, const void *data, size_t len);

/* Something about the port ("attached: bob (ssh)"; copied); never waits for the writer.
 * An empty text is nothing. */
void portlog_event(struct portlog *pl, int port, const char *text);

/* The port's settings say log_off (true) or not. Off: what is queued is still written, then
 * the port's log ends (the dropped count told, the line in progress ended, the file
 * closed) and nothing more is taken. On again: a new log, from a new line. -1: no memory for a
 * USB console's, which stays off; else 0. */
int portlog_set_off(struct portlog *pl, int port, bool off);

/* Whether nothing of port's log is left to be written, once it is off: its files are closed
 * and the writer touches its folder no more. True without a log. */
bool portlog_idle(struct portlog *pl, int port);

/* A system's log that stopped for its day (Go's Log.Stopped): "for today at 09:15 UTC: more
 * than 128 MiB came" in out; false, and "", if it goes on (or port has none). */
bool portlog_stopped(struct portlog *pl, int port, char out[PORTLOG_STOP_LEN]);

/* f is called at each such stop, once for a system and day, on the writer thread and with the
 * log locked: it only wakes the loop, where portlog_next_stop gives each system whose stop
 * nobody has asked for yet, then 0. NULL: nobody is told. */
void portlog_on_stop(struct portlog *pl, void (*f)(void *arg), void *arg);
int portlog_next_stop(struct portlog *pl);

/* Write out everything queued, end each port's log (as portlog_set_off) and stop the
 * writer; free pl. No call may come during or after it (take the hooks off the hubs
 * first). */
void portlog_stop(struct portlog *pl);

/* The service ends: called before any log is turned off for that. The logs that end from now on are
 * written through to their drive at portlog_end, and one that misses the last of what its device
 * sent is noted (Go's portlog.Ending): not one with no log storage there, nor a system's that has had
 * its share; nor for who attached and left, which the activity record has. */
void portlog_ending(struct portlog *pl);
/* What portlog_end found missing: how many logs, how many of them for want of room, how many are
 * not known to be written (the drive did not take them in time), and the first of the ports. */
#define PORTLOG_LOST_NAMED 8
struct portlog_lost {
	int n, full, slow;
	int port[PORTLOG_LOST_NAMED];
};
/* portlog_stop, waiting limit_ms at most (< 0: as long as it takes). Past that the writer is left to its
 * drive, with pl: only for a program that ends. */
void portlog_end(struct portlog *pl, long limit_ms, struct portlog_lost *lost);
/* Go's portlog.Unsaved: these logs, the activity record and the USB consoles' file, as one line that says
 * they miss their last lines ("": none does), of letters, digits, spaces and ,:- only after "the last lines
 * of" (S70console stop). */
#define PORTLOG_UNSAVED_LEN 256
void portlog_unsaved(char out[PORTLOG_UNSAVED_LEN], const struct portlog_lost *lost, bool record, bool usb);

/* Tests: wait until the writer has written out (to the files) everything queued before the
 * call, and has run a trim that is due by the clock (after the test moved it). */
void portlog_sync(struct portlog *pl);

/* The hub's hooks for the port log: data and event go to pl (arg is pl), audit is left
 * NULL. To give a hub its log: hub_new(l, n, dev, cfg, &hooks) or hub_set_hooks. The hooks
 * are portlog_hook_data and portlog_hook_event, for a service that adds hooks of its own. */
void portlog_hub_hooks(struct portlog *pl, struct hub_hooks *out);
void portlog_hook_data(void *pl, int port, const void *data, size_t len);
void portlog_hook_event(void *pl, int port, const char *text);

/* Go's Trim: remove the oldest day files (DIR/port-*\/YYYY-MM-DD.log, plain files in real
 * folders), across all ports, oldest day first (ties by port folder), until the logs take
 * at most max_bytes; the files of now's day (UTC) and later are never removed. The number
 * removed, or -1 with errno if dir cannot be read. */
int portlog_trim(const char *dir, int64_t max_bytes, time_t now);

/* ---- reading (the web's, Go's portlog.Days and Read, contracts §5) ----
 *
 * Off the event loop (logread.h): the storage may be a slow or failing drive. A listing
 * reads one folder, a read gives at most about PORTLOG_READ_MAX bytes. A port folder that is a symbolic link is no log; a day file is
 * opened as the writer opens it (O_NOFOLLOW, O_NONBLOCK) and must be a plain file. */

#define PORTLOG_READ_MAX ((size_t)1 << 20) /* Go's maxLogRead */
#define PORTLOG_MATCHES_MAX 2000           /* Go's MaxMatches */
#define PORTLOG_MATCH_LINE 4096            /* a matching line longer is cut, "..." added */
#define PORTLOG_PIECE 65536                /* lines are searched in pieces of at most this */

struct portlog_day {
	char day[11];    /* "2026-12-03" */
	long long bytes; /* the file's size */
};

/* The days of port's log in dir (DIR/port-NN/YYYY-MM-DD.log, plain files), newest first:
 * the first max of them into out. Returns how many there are (more than max: the oldest
 * were left out; ask again with room for all), 0 when the port's folder is missing or is not
 * a real folder, or -1 with Go's text in err when the folder cannot be read ("open
 * DIR/port-NN: permission denied"). */
int portlog_days(const char *dir, int port, struct portlog_day *out, int max, char *err,
		 size_t errlen);

/* Port's log of day appended to out: without q (NULL or ""), the last PORTLOG_READ_MAX bytes
 * of the file, from the first whole line when the read starts within the file; with q, the
 * lines that hold q, letters of either case alike, each without its newline and cut to
 * PORTLOG_MATCH_LINE bytes ("..." added) and then a newline, at most PORTLOG_MATCHES_MAX of
 * them and until PORTLOG_READ_MAX bytes are given (a line is looked at in pieces of
 * PORTLOG_PIECE bytes, so that a device that never ends a line cannot stop the search). 0, or
 * -1 with Go's text in err:
 *   "\"<day>\" is not a day (YYYY-MM-DD)"   day is not dddd-dd-dd (quoted as Go's %q)
 *   "no log of port N on DAY"               no such folder or file, or not a plain one
 *   "read PATH: ERR"                        the file could not be read
 * Unlike Go's strings.ToLower, only ASCII letters are folded (Go also folds the rest of
 * Unicode and reads bytes that are not UTF-8 as U+FFFD). */
int portlog_read(const char *dir, int port, const char *day, const char *q, struct buf *out,
		 char *err, size_t errlen);

#endif
