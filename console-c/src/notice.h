/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * notice: the login notice, the legal text shown wherever someone logs in to the unit, as
 * the Go service's console/internal/notice and con-consoled's noticeCopy (contracts §7),
 * with their texts. It is kept in the service's state directory (STATE/notice.txt, mode
 * 0600); root's console-sync copies it (notice_copy) to /run/con-ng/notice, which SSH sends
 * before the password and the console port's login prints.
 *
 * It goes to terminals as it is, so only printable ASCII, tabs and newlines are taken:
 * nothing in it can move a cursor, clear a screen or change a terminal's settings.
 */
#ifndef CONSOLE_C_NOTICE_H
#define CONSOLE_C_NOTICE_H

#include <stddef.h>

/* The notice's file in the state directory. */
#define NOTICE_FILE "notice.txt"

/* The notice must fit a terminal's screen. */
#define NOTICE_MAX_LEN 2048
#define NOTICE_MAX_LINES 20

/* The notice a unit starts with (Go's notice.Default). No site's name or details. */
extern const char notice_default[];

/* The text (len bytes, any bytes) as it is kept: "\r\n" made "\n", spaces and tabs at the
 * ends of lines and blank lines at the end taken off, one newline at the end, or "" if the
 * text is blank. *out is malloc'd (the caller frees it). -1 with Go's text in err:
 *   "the notice is N bytes, at most 2048"            (counted after the "\r\n" change,
 *    without a newline at the end)
 *   "the notice may hold only plain letters, digits, punctuation and spaces (ASCII), tabs
 *    and line breaks"
 *   "the notice has N lines, at most 20"
 * checked in that order. */
int notice_check(const char *in, size_t len, char **out, char *err, size_t errlen);

/* The notice kept in dir (Go's Read): the default if there is none, "" if the file cannot
 * be read safely (a link, not a plain file) or does not pass notice_check. Malloc'd; NULL
 * only if memory runs out. */
char *notice_read(const char *dir);

/* Keep a new notice in dir (len 0 or blank: none), whole or not at all: notice_check, then
 * ".notice-XXXXXX" in dir, mode 0600, fsync, renamed over NOTICE_FILE, dir flushed. */
int notice_write(const char *dir, const char *text, size_t len, char *err, size_t errlen);

/* Write the default notice into dir if no NOTICE_FILE is there (anything at that name,
 * even a link, is left as it is), so that root's copy has one from the first start. */
int notice_ensure(const char *dir, char *err, size_t errlen);

/* Root's copy of the notice (con-consoled notice-copy): dir's NOTICE_FILE read as a plain
 * file with one name only (no link, no hard link to one of root's files, no pipe that would
 * block), checked as notice_check does, and written whole at out (".notice-XXXXXX" beside
 * it, mode 0644, renamed, its directory flushed). Anything wrong with the notice gives an
 * empty copy; only a failure to write the copy is an error (Go's text, e.g.
 * "open DIR/.notice-XXXXXX: no such file or directory"). */
int notice_copy(const char *dir, const char *out, char *err, size_t errlen);

#endif
