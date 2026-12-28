/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * safefile: read the service's files without following a symbolic link or reading anything
 * but a plain file, and write them whole (temporary file, rename). As the Go service's
 * console/internal/safefile, with its error texts. Root reads these files too, and they live
 * in a directory the service's account owns: a link planted there must never make root read
 * another file.
 *
 * Every function returns 0 (or a descriptor), or -1 with errno set and the error's text in
 * err (errlen bytes, always NUL-terminated when errlen > 0; err may be NULL). A missing file
 * leaves errno ENOENT, as Go's os.IsNotExist knows it. Other errno values: EINVAL for a file
 * that is not plain or has other names, EFBIG for one over the limit, EACCES for a private
 * file others can read; else the system call's.
 */
#ifndef CONSOLE_C_SAFEFILE_H
#define CONSOLE_C_SAFEFILE_H

#include <stddef.h>
#include <sys/types.h>

/* What a read takes at most when max is 0: 16 MiB. */
#define SAFEFILE_MAX_DEFAULT ((size_t)16 << 20)

/* Open a plain file for reading (O_NOFOLLOW, O_NONBLOCK, O_CLOEXEC; then fstat). alone: also
 * refuse a file with other names (a hard link). Returns the descriptor. Texts:
 *   "open PATH: file does not exist"                               (Go's os.ErrNotExist)
 *   "PATH: too many levels of symbolic links (not a plain file?)"  (a symbolic link; other
 *                                                                   open errors likewise)
 *   "PATH is not a plain file"
 *   "PATH has other names (a hard link)" */
int safefile_open(const char *path, int alone, char *err, size_t errlen);

/* Read a plain file whole: *out is malloc'd (NUL-terminated beyond *len, so text can be
 * parsed as a string), the caller frees it. max 0 means SAFEFILE_MAX_DEFAULT. A file over max
 * bytes is refused, not cut: "PATH is over MAX bytes"; no more than max+1 bytes are read. */
int safefile_read(const char *path, size_t max, char **out, size_t *len, char *err,
		  size_t errlen);

/* safefile_read of a file that must have no other name (Go's ReadAlone). */
int safefile_read_alone(const char *path, size_t max, char **out, size_t *len, char *err,
			size_t errlen);

/* safefile_read of a file only its owner may read: one whose mode has any of 0077 is
 * refused with "PATH can be read by others (mode %04o)" followed by tail, which is
 * "; want 0600" when NULL (ports.json); users.json passes
 * ": it holds password hashes; want 0600". As the Go code, the mode is the path's own
 * (lstat: a symbolic link is 0777) and is checked before the file is opened; a missing file
 * is "lstat PATH: no such file or directory". */
int safefile_read_private(const char *path, size_t max, const char *tail, char **out,
			  size_t *len, char *err, size_t errlen);

/* Put a fully written temporary file in place of path, then (do_fsync) flush the directory,
 * so the rename itself survives a power cut. On failure tmp stays where it was. Texts as
 * Go's os.Rename: "rename TMP PATH: ERR", and "file exists" for a directory at path. */
int safefile_rename(const char *tmp, const char *path, int do_fsync, char *err, size_t errlen);

/* Put data at path with the mode asked for (whatever the umask): a temporary file
 * ".BASE-XXXXXX" in the same directory ("open DIR/.BASE-XXXXXX: ERR" if it cannot be made,
 * as Go's os.CreateTemp, whose random part is digits), chmod, write, fsync when do_fsync, rename (and flush
 * the directory when do_fsync). path holds the old or the new content, whole; a symbolic
 * link at path is replaced, never followed. On failure the temporary file is removed. */
int safefile_write(const char *path, const void *data, size_t len, mode_t mode, int do_fsync,
		   char *err, size_t errlen);

/* safefile_write of a file that is uid's and gid's before it has its name (uid (uid_t)-1: the
 * writer's), for what root writes in another account's directory. */
int safefile_write_as(const char *path, const void *data, size_t len, mode_t mode, int do_fsync,
		      uid_t uid, gid_t gid, char *err, size_t errlen);

/* What safefile_replace does besides the write. */
#define SAFEFILE_CHMOD_FIRST 1 /* chmod before the write (Go code that chmods first), not after */
#define SAFEFILE_SYNC_DIR 2    /* flush the directory after the rename (Go's safefile.Rename); without
				* it the rename is Go's plain os.Rename */
#define SAFEFILE_DIR_OWNER 4   /* as root, the file is given to the directory's owner before the
				* rename (Go's writeOwned: root's commands in the service's state) */

/* Put data at path whole as the Go code's os.CreateTemp(filepath.Dir(path), prefix + "*")
 * does it, then (with flags) Chmod, Write, Sync, Close and the rename: a temporary file
 * "DIR/PREFIXXXXXXX" ("open DIR/PREFIX...: ERR" if it cannot be made), chmod to mode before
 * the write (SAFEFILE_CHMOD_FIRST) or after it, write, fsync, close, rename over path (texts
 * as safefile_rename), then flush the directory (SAFEFILE_SYNC_DIR). On failure the temporary
 * file is removed (a failed flush of the directory comes after the rename: the new file is
 * in place, and the error is reported all the same, as Go's). */
int safefile_replace(const char *path, const char *prefix, const void *data, size_t len,
		     mode_t mode, int flags, char *err, size_t errlen);

/* Go's filepath.Join(dir, name): the two joined with "/" and cleaned (filepath.Clean: no
 * "//", "." or "dir/..", no trailing "/"), as the Go code's error texts show its paths. Cut to
 * outlen bytes if need be. */
void safefile_join(char *out, size_t outlen, const char *dir, const char *name);

/* Go's filepath.Clean of path, in out (outlen bytes, cut if need be). */
void safefile_clean(char *out, size_t outlen, const char *path);

/* Hold the folder of path (flock on the folder itself: no file is made) while a file in it is
 * read, changed and written back, so that another process doing the same (con-users) waits
 * and then sees this one's change. Waits at most wait_ms. The lock's descriptor; -2: nothing
 * to hold (no such folder, or a filesystem without locks: the write tells); -1: still held
 * by another then ("DIR is being changed by another program: try again"). */
int safefile_lock(const char *path, int wait_ms, char *err, size_t errlen);
/* Whether path's folder can be held at all (as by another program just now): 0, or -1 with
 * why. For a service to say once; safefile_lock goes on without. */
int safefile_can_lock(const char *path, char *err, size_t errlen);
/* Let it go (-1 and -2: nothing). */
void safefile_unlock(int lock);

/* Tests: call step(arg, WHAT, PATH) before each of a write's system calls that can wait for
 * the flash (WHAT: "create", "chmod", "write", "fsync", "close", "rename", "syncdir"; PATH the
 * temporary file, or the folder), on the thread that makes it: a slow or stopped flash, a
 * power cut between two steps. NULL: none. Set it while nothing is being written. */
void safefile_set_step(void (*step)(void *arg, const char *what, const char *path), void *arg);
/* For the modules that write a file themselves (users.c). */
void safefile_step(const char *what, const char *path);

/* An errno's text as Go prints it ("no such file or directory"), for the texts of this
 * module and its users. */
const char *safefile_errstr(int e);

#endif
