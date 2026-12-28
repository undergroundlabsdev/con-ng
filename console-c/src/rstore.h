/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rstore: the recovery store: one flat folder of plain files (rescue images, saved
 * configurations) that attached devices read from and write to by TFTP, scp and sftp, and
 * administrators manage. As the Go service's console/internal/recovery (name.go, store.go),
 * with its texts. It needs nothing but libc: con-recovery, a small static program, is made
 * of it too.
 *
 * Everything goes through the folder's descriptor and never follows a link: the folder can
 * be written by the device account, and root works in it as well.
 */
#ifndef CONSOLE_C_RSTORE_H
#define CONSOLE_C_RSTORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define RSTORE_NAME_MAX 128
#define RSTORE_TEMP ".tmp-"  /* starts the name of a file still being uploaded */
#define RSTORE_MODE 0664     /* every file's: the accounts write over each other's files */
#define RSTORE_LIST_MAX 2048 /* the most files a list gives, the first by name */
#define RSTORE_NAME_TEXT \
	"not a file name the store takes (1 to 128 of A-Z a-z 0-9 . _ + -, not starting with a dot)"
#define RSTORE_FULL_TEXT "the store is full"

/* The file name in the store for the name a client gave (len bytes): one leading "/" is
 * dropped, the rest must be 1 to 128 of A-Za-z0-9._+- and not start with a dot. NULL if it
 * is not one, else out. */
const char *rstore_clean(const char *name, size_t len, char out[RSTORE_NAME_MAX + 1]);
/* Whether name is one the store takes as it is. */
bool rstore_name_ok(const char *name);

/* The folder: a descriptor, or -1 with errno (ENOTDIR for a link too). */
int rstore_dir(const char *path);

/* A plain file for reading: its descriptor (blocking) and size; -1 with errno (ENOENT: none
 * there; EINVAL: not a plain file; ELOOP: a link). */
int rstore_open(int dir, const char *name, int64_t *size);

/* An upload: nothing shows under the name until rstore_commit. */
struct rstore_up {
	int dir, fd; /* fd -1: none under way */
	char tmp[32];
	int64_t size, flushed;
	int err; /* a failed write's errno: the content is not whole */
};

int rstore_create(int dir, struct rstore_up *u); /* 0, or -1 with errno */
/* All of p written; -1 with errno (ENOSPC for a full quota too). What was written is pushed
 * out to the disk as it comes, so that a large upload never fills the memory with pages
 * waiting to be written, nor waits long at the end. */
int rstore_write(struct rstore_up *u, const void *p, size_t len);
/* Flushed and put in place of any file named name. 0; -1 with errno, no temporary file left. */
/* The bytes on the disk, for a question before the commit: 0, or -1 with errno, dropped. */
int rstore_flush(struct rstore_up *u);
int rstore_commit(struct rstore_up *u, const char *name);
void rstore_abort(struct rstore_up *u); /* dropped; after a commit nothing */
/* The upload is another process's to finish (forked): only the descriptor is closed. */
void rstore_forget(struct rstore_up *u);

/* A file removed: any plain name (sftp can make others than rstore_clean takes), never an
 * upload's. 0; -1 with errno, EINVAL for what is no file name of the store. */
int rstore_remove(int dir, const char *name);

/* Used, free (to an upload) and total bytes of the file system. 0, or -1. */
int rstore_usage(int dir, int64_t *used, int64_t *avail, int64_t *total);

struct rstore_file {
	char *name;
	int64_t size;
	struct timespec mod;
};

/* The plain files without the uploads under way, by name; at most RSTORE_LIST_MAX. The
 * number (the list malloc'd: rstore_list_free), or -1 with errno. */
int rstore_list(int dir, struct rstore_file **out);
void rstore_list_free(struct rstore_file *f, int n);

/* The plain file name, if it has one name, is given RSTORE_MODE, through a descriptor. 1:
 * changed, 0: nothing to do (gone, a link, other names), -1 with errno. */
int rstore_fix_mode(int dir, const char *name);

#endif
