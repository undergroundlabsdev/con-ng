/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * audit: the activity log, STATE/audit.log, as the Go service's console/internal/audit
 * (contracts §8): who did what, one line an event,
 *
 *   2026-12-03 09:15:00 WHO FROM WHAT
 *
 * in UTC. Each field is cleaned as Go's clean: invalid UTF-8 becomes U+FFFD, control
 * characters (below 0x20, and 0x7f) become spaces, then runs of white space (Go's
 * unicode.IsSpace) become one space and the ends are trimmed. An empty WHO or FROM is "-".
 *
 * The file is opened, appended to and closed for each line, mode 0600, without fsync. Before
 * a line is written, if the file and the line together would pass the cap, the file is
 * renamed to PATH.1 (the one before is dropped).
 *
 * audit.log has every line, in the order written. What must not be pushed out of it by
 * sessions, alerts and the like, which come in any number (logins, and changes to users,
 * rights and settings), is also in a second file, audit.log.keep (then .keep.1), with the same
 * cap. The reader puts the two together: the kept lines that audit.log no
 * longer has, then audit.log. So an image that knows only audit.log shows a whole record too.
 * In all the files take at most 4 * 128 = 512 KiB.
 *
 * Every line in the second file is of a kind (enum audit_kind), and every kind has a share of
 * it a day that all users together do not pass, so that whatever they do a week of
 * administrators' changes stays. A quarter of a share is only for the first line of each user
 * that day, so that nobody uses up another's; and one user has a limit too. The kinds without
 * a share are named (audit_rule): what an administrator changes, a reset, a restore. Refused
 * logins, which anyone on the network can cause, are counted by where they came from; logins
 * by user, those of administrators apart. The last of a user's logins are only for sources the
 * user has no line from that day. A source is an IPv4 address or an IPv6 /64 (srckey.h).
 *
 * Past its limits a line is counted. The count is one line at the first of them, then after 1,
 * 2, 4 and 8 h more if it grew (so that a power cut does not hide it), and for the whole day at
 * its end or when the service stops:
 *
 *   - - refused logins not kept one by one so far, in 3 h: 412, the last from 192.0.2.7
 *   - - refused logins not kept one by one in the last 24 h: 900 from 192.0.2.7, 3 others
 *
 * A line that cannot be written is dropped without a word, as Go's: the event
 * happened all the same.
 *
 * Unlike Go's os.OpenFile, a symbolic link at the path is not followed and anything but a
 * plain file is not written to.
 *
 * Any thread may record: a struct audit has its own lock. Opening, appending and renaming
 * wait for the flash like a save (saver.h), so the service gives its log to the saver
 * (audit_set_saver): audit_record then only puts the line in memory, and the saver's thread
 * writes the lines, in order, within moments. At most AUDIT_WAITING bytes wait: when the flash
 * does not take them, further lines are dropped and counted, and the count is recorded in
 * their place ("- - N activity lines were lost: the storage was too slow"). Lines that a device
 * (audit_low) or a user with a right to one port (audit_port) can cause in any number may use
 * only a part of it, and are counted by themselves, so that they push no login and no change
 * out. A power cut may lose the lines of the last moments, as it could before (they were never flushed).
 */
#ifndef CONSOLE_C_AUDIT_H
#define CONSOLE_C_AUDIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "gojson.h"

/* The service's cap for each of the four files (Go's audit.Size). */
#define AUDIT_CAP ((size_t)128 << 10)
/* What the kept file's name has after the log's. */
#define AUDIT_KEEP ".keep"

/* The limits in the kept file, for each day from the first line that counts: the shares, in
 * bytes, of each kind (they and the counts are less than a seventh of the cap), ... */
#define AUDIT_DAY_MS ((int64_t)24 * 3600000)
#define AUDIT_REFUSED_DAY ((size_t)1536)
#define AUDIT_CHANGES_DAY ((size_t)1536)
#define AUDIT_LOGINS_DAY ((size_t)3072) /* of those who are no administrators */
#define AUDIT_ADMINS_DAY ((size_t)2048) /* of administrators */
#define AUDIT_STOPS_DAY ((size_t)2048) /* of systems' logs that stopped */
#define AUDIT_OWN_DAY ((size_t)512)
#define AUDIT_OTHER_DAY ((size_t)1024)
/* ... and the lines: changes by one user on one port; logins by one user, of which those past
 * AUDIT_LOGINS_ANY are only from other sources than those before; changes by one user of the own
 * password; lines of no kind of their own by one user; stops of one system's log, which tells one
 * a day (UTC), so two in 24 h. */
#define AUDIT_CHANGES_EACH 8
#define AUDIT_LOGINS_EACH 24
#define AUDIT_LOGINS_ANY 16
#define AUDIT_OWN_EACH 5
#define AUDIT_OTHER_EACH 12
#define AUDIT_STOPS_EACH 2
/* The bytes of a day's count, but for the last name in it; the first wait between the counts so
 * far, each twice the one before. */
#define AUDIT_COUNT_MAX 200
#define AUDIT_TOLD_MS ((int64_t)3600000)

/* The most bytes of lines waiting for the saver. */
#define AUDIT_WAITING ((size_t)32 << 10)
/* The part of it that audit_low and audit_port may use: the rest is the logins' and changes'. */
#define AUDIT_WAITING_LOW ((size_t)24 << 10)
/* The most bytes of audit_port's lines in that part, and the most lines of one user on one port. */
#define AUDIT_PORTS_WAITING ((size_t)8 << 10)
#define AUDIT_PORT_LINES 8
/* The most bytes of refused logins that wait. They leave the last as many of AUDIT_WAITING
 * to accepted logins and changes. */
#define AUDIT_REFUSED_WAITING ((size_t)4 << 10)
/* The most (user, port) pairs kept apart while lines wait. */
#define AUDIT_PORT_PAIRS 64
/* Of audit_ended: the most lines that wait of one user who ends another's sessions on a port,
 * and the most such threes kept apart. */
#define AUDIT_ENDED_LINES 4
#define AUDIT_ENDED_PAIRS 32

/* The most bytes of a line's fields (Go's MaxWho, MaxFrom, MaxWhat): what is longer is cut
 * between characters and ends in "...". No request makes a longer line. */
#define AUDIT_WHO_MAX 128
#define AUDIT_FROM_MAX 256
#define AUDIT_WHAT_MAX 1536

/* What a line is about, for the kept file (Go's Kind). audit_record takes the first six. */
enum audit_kind {
	AUDIT_OTHER,        /* anything not named below */
	AUDIT_OWN_PASSWORD, /* a user changed the own password */
	AUDIT_ADMIN,        /* a setting, user or right changed by an administrator, or by root */
	AUDIT_RESET,        /* a factory reset, or one of the users */
	AUDIT_RESTORE,      /* settings restored */
	AUDIT_EVENT,        /* audit_event, audit_low, audit_port, audit_ended */
	AUDIT_REFUSED,
	AUDIT_CHANGE, /* audit_change, audit_tags, not by an administrator */
	AUDIT_LOGIN,
	AUDIT_ADMIN_LOGIN,
	AUDIT_LOG_STOP,
	AUDIT_KINDS
};

/* What the kept file takes of a kind: all of it (free says why that is safe), nothing (never),
 * or what the limits allow (0: no such limit). */
struct audit_rule {
	const char *free;
	bool never;
	const char *name; /* of its lines, in their count */
	size_t bytes;     /* the most in a day, a quarter of it only for users' first lines */
	unsigned each;    /* the most for one label: a user, a source, ... */
	unsigned any;     /* past so many, only from a source the label has no line from */
	unsigned slots;   /* the most labels kept apart */
};
const struct audit_rule *audit_rule(enum audit_kind k);

struct audit;
struct saver;

/* What a line is about, for the tap (Go's audit.Mark): the log has each line in full. */
struct audit_mark {
	int system;       /* 101-116: the line is about that defined system; 0: about none */
	const char *safe; /* of one about a system: the line without what only an administrator sees (a
			     host, a user name, a key, others' words); "": the line has none of that; NULL:
			     nobody has looked, and only an administrator is given it */
	const char *plain; /* of one that names systems without being about one: it without them; NULL */
	int usb;           /* 201-216: the line is about that USB console, and goes only to a mothership that is shown
			      them; safe as above, but NULL is for the unit alone (the tap does not hear of it) */
};

/* The log at path (copied), each of its files within cap bytes. Nothing is opened yet. NULL if
 * memory runs out. */
struct audit *audit_open(const char *path, size_t cap);
/* What is only counted is recorded first. True: the last lines could not be written (Go's Unsaved). */
bool audit_close(struct audit *a);

/* Add a line of kind k (a call without one does not compile: choose it from enum audit_kind, or
 * use audit_event or audit_port for what may come in any number): who (a user; NULL, "" or "-": nobody), from (an address; NULL or "":
 * nowhere), and what, printf-style. It is kept from being pushed out, within its kind's limit;
 * the functions below have kinds of their own. A NULL audit records nothing (Go's nil *Audit). */
__attribute__((format(printf, 5, 6)))
void audit_record(struct audit *a, enum audit_kind k, const char *who, const char *from, const char *fmt, ...);

/* As audit_record, for a line that later ones may push out (Go's Event). So are those of
 * audit_low and audit_port. */
__attribute__((format(printf, 4, 5)))
void audit_event(struct audit *a, const char *who, const char *from, const char *fmt, ...);

/* An accepted login, made from source, of an administrator or not: kept within the limits for its
 * user, and for all of them (Go's Login). */
__attribute__((format(printf, 6, 7)))
void audit_login(struct audit *a, bool admin, const char *who, const char *from, const char *source,
		 const char *fmt, ...);

/* A refused login, tried from source: kept within the refusals' limit (Go's Refused). While
 * lines wait, at most AUDIT_REFUSED_WAITING bytes of them do; the others are counted. */
__attribute__((format(printf, 5, 6)))
void audit_refused(struct audit *a, const char *who, const char *from, const char *source,
		   const char *fmt, ...);

/* A change of port that whoever manages it may make: kept within a limit, but for an
 * administrator's (admin), which the others' leave their room (Go's Change). */
__attribute__((format(printf, 6, 7)))
void audit_change(struct audit *a, bool admin, int port, const char *who, const char *from,
		  const char *fmt, ...);

/* As audit_change, for a change that takes no turn at the flash (a port's tags, which
 * mothership keeps): it waits as audit_port's lines do. */
__attribute__((format(printf, 6, 7)))
void audit_tags(struct audit *a, bool admin, int port, const char *who, const char *from,
		const char *fmt, ...);

/* That defined system n's log keeps nothing more that day (Go's LogStop): kept, as somebody who may
 * use the system can bring it about and nothing of the others' sessions is kept then. It is
 * limited by system, not by user. */
__attribute__((format(printf, 3, 4)))
void audit_log_stop(struct audit *a, int n, const char *fmt, ...);

/* As audit_record, for lines that may come in any number and that the caller counts itself
 * (alerts): false if the line does not fit in the first AUDIT_WAITING_LOW bytes. It is then
 * neither recorded nor counted as lost, so the lines after it are kept. */
__attribute__((format(printf, 4, 5)))
bool audit_low(struct audit *a, const char *who, const char *from, const char *fmt, ...);

/* As audit_record, for what a user with a right to one port can do again and again there
 * (terminals, SSH sessions, ...). While lines wait, at most AUDIT_PORT_LINES of one
 * user on one port do, and AUDIT_PORTS_WAITING bytes of all, within AUDIT_WAITING_LOW. The
 * others are counted, and recorded with the lines that waited as one line for each user and port:
 *
 *   WHO - 212 more lines about port 5 (terminals, SSH sessions and the like) were not recorded
 *   one by one: the storage was too slow */
__attribute__((format(printf, 5, 6)))
void audit_port(struct audit *a, int port, const char *who, const char *from, const char *fmt, ...);

/* As audit_port, of a system's port: safe is the line's for the tap (audit_mark; audit_port's is
 * NULL). For a serial port it is audit_port. */
__attribute__((format(printf, 6, 7)))
void audit_port_safe(struct audit *a, int port, const char *safe, const char *who, const char *from,
		     const char *fmt, ...);

/* As audit_record, for a line about defined system n (0: none, and the tap does not hear of it), with
 * the mark's safe. k may be AUDIT_EVENT here. */
__attribute__((format(printf, 7, 8)))
void audit_about(struct audit *a, enum audit_kind k, int n, const char *safe, const char *who, const char *from,
		 const char *fmt, ...);

/* As audit_port, for a session of whom's on port that who ended: while lines wait, the first
 * AUDIT_ENDED_LINES are recorded as they are, room there being, and the others are counted by
 * both names:
 *
 *   WHO - ended 12 more sessions of WHOM on port 5, which were not recorded one by one: the
 *   storage was too slow
 *
 * One's own session is one of audit_port's lines. Of a system's port, the line is safe as it is. */
__attribute__((format(printf, 6, 7)))
void audit_ended(struct audit *a, int port, const char *who, const char *from, const char *whom,
		 const char *fmt, ...);

/* As audit_record and audit_port, without the tap (Go's RecordOnly): what never leaves the unit (keys, USB
 * consoles), or an alert or its acknowledgement, of which mothership has an event of its own. k
 * may be AUDIT_EVENT here. audit_low has no tap either. */
__attribute__((format(printf, 5, 6)))
void audit_only(struct audit *a, enum audit_kind k, const char *who, const char *from, const char *fmt, ...);
__attribute__((format(printf, 5, 6)))
void audit_port_only(struct audit *a, int port, const char *who, const char *from, const char *fmt, ...);

/* As audit_record, for a line that names defined systems: told is it without them (the mark's
 * plain). */
__attribute__((format(printf, 6, 7)))
void audit_told(struct audit *a, enum audit_kind k, const char *told, const char *who, const char *from,
		const char *fmt, ...);

/* Have s write the lines from now on (NULL: each at once, by whoever records, as at first).
 * What waits is written before this returns. From the loop's thread. */
void audit_set_saver(struct audit *a, struct saver *s);

/* Write the lines that wait, now, on this thread (not the loop's): for a reader who is to see
 * every line recorded so far. */
void audit_sync(struct audit *a);

/* audit_tail of this log, the lines still waiting written first and no rotation between its
 * two files. It may wait for the storage: never on the event loop. */
void audit_view(struct audit *a, int n, const char *q, struct buf *out);

/* Tell tap of each line from now on (NULL: nobody): who and from (NULL, "" and "-" are "":
 * nobody, nowhere) and what, as they are in the log. Also of a line that the kept file's limits
 * leave out of it, and of one that is lost because the storage does not take it; but not of one
 * that is only counted, nor of the counts, nor of one about a USB console without the
 * mark's safe, nor of audit_low's, audit_only's and audit_port_only's. What it may tell
 * a mothership of a line about a defined system is by the mark (evring.h). On the recording
 * thread, outside the lock. Set it before other threads record. */
typedef void (*audit_tap_fn)(void *arg, const char *who, const char *from, const char *what,
			     const struct audit_mark *m);
void audit_set_tap(struct audit *a, audit_tap_fn tap, void *arg);

/* mark says whom mothership gave the unit: his name has AUDIT_PUSHED_MARK after it in the record; the tap
 * hears the bare name. Asked only on the thread that calls this (NULL: nobody is marked). */
#define AUDIT_PUSHED_MARK " (from mothership)"
void audit_set_pushed(struct audit *a, bool (*mark)(void *arg, const char *who), void *arg);

/* The log's path, as audit_open was given it (for audit_tail). */
const char *audit_file(const struct audit *a);

/* The clock the lines are stamped with (tests); NULL: time(2). */
void audit_set_clock(struct audit *a, time_t (*now)(void *arg), void *arg);

/* The clock of the limits' day, in ms, which only goes forward (tests; NULL: CLOCK_MONOTONIC). */
void audit_set_ticks(struct audit *a, int64_t (*ticks)(void *arg), void *arg);

/* Go's clean of s, appended to out. */
void audit_clean(struct buf *out, const char *s);

/* The most lines the web's view gives (Go's readAudit: audit.Tail(path, 2000, q)). */
#define AUDIT_TAIL_LINES 2000

/* Go's Tail, appended to out: the lines of PATH.1 then PATH (a file that cannot be read is
 * skipped), before them the kept lines they no longer have; of these, those holding q if q is not NULL or "" (letters of either case alike), the last
 * n of them, each followed by a newline; nothing when there are none. A line's "\r" before
 * its newline is not part of it. As Go's bufio.Scanner, a file is read no further than a
 * line of 65536 bytes or more. Unlike Go's: only ASCII letters are folded (Go folds all of
 * Unicode, as strings.ToLower); a symbolic link or anything but a plain file is not read (as
 * the writer, which never writes through one); a file over 16 MiB is skipped. */
void audit_tail(const char *path, int n, const char *q, struct buf *out);

#endif
