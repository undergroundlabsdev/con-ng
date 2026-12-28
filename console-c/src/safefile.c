/* SPDX-License-Identifier: GPL-2.0-only */
/* safefile: see safefile.h. The model is console/internal/safefile (Go). */
#include "safefile.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Go's texts for the errors these files meet (syscall's table: glibc's, in lower case). */
const char *safefile_errstr(int e)
{
	switch (e) {
	case EPERM: return "operation not permitted";
	case ENOENT: return "no such file or directory";
	case EINTR: return "interrupted system call";
	case EIO: return "input/output error";
	case ENXIO: return "no such device or address";
	case ENODEV: return "no such device";
	case ENOTTY: return "inappropriate ioctl for device";
	case EPIPE: return "broken pipe";
	case EBADF: return "bad file descriptor";
	case EAGAIN: return "resource temporarily unavailable";
	case ENOMEM: return "cannot allocate memory";
	case EACCES: return "permission denied";
	case EBUSY: return "device or resource busy";
	case EEXIST: return "file exists";
	case EXDEV: return "invalid cross-device link";
	case ENOTDIR: return "not a directory";
	case EISDIR: return "is a directory";
	case EINVAL: return "invalid argument";
	case ENFILE: return "too many open files in system";
	case EMFILE: return "too many open files";
	case ETXTBSY: return "text file busy";
	case EFBIG: return "file too large";
	case ENOSPC: return "no space left on device";
	case EROFS: return "read-only file system";
	case EMLINK: return "too many links";
	case ENAMETOOLONG: return "file name too long";
	case ENOTEMPTY: return "directory not empty";
	case ELOOP: return "too many levels of symbolic links";
	case EOVERFLOW: return "value too large for defined data type";
	case EDQUOT: return "disk quota exceeded";
	case ENOSYS: return "function not implemented";
	/* the sockets' (attachd, con-attach, the PAM socket) */
	case ECONNREFUSED: return "connection refused";
	case ECONNRESET: return "connection reset by peer";
	case ECONNABORTED: return "software caused connection abort";
	case EADDRINUSE: return "address already in use";
	case EADDRNOTAVAIL: return "cannot assign requested address";
	case ENOTSOCK: return "socket operation on non-socket";
	case EPROTOTYPE: return "protocol wrong type for socket";
	case ETIMEDOUT: return "connection timed out";
	case ENOTCONN: return "transport endpoint is not connected";
	default: return strerror(e);
	}
}

static void (*step_fn)(void *arg, const char *what, const char *path);
static void *step_arg;

void safefile_set_step(void (*step)(void *arg, const char *what, const char *path), void *arg)
{
	step_fn = step;
	step_arg = arg;
}

void safefile_step(const char *what, const char *path)
{
	if (step_fn != NULL)
		step_fn(step_arg, what, path);
}

/* Write the error's text into err, keeping errno. */
__attribute__((format(printf, 3, 4)))
static void fail(char *err, size_t errlen, const char *fmt, ...)
{
	int saved = errno;
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	errno = saved;
}

static void close_keep_errno(int fd)
{
	int saved = errno;
	close(fd);
	errno = saved;
}

int safefile_open(const char *path, int alone, char *err, size_t errlen)
{
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT) /* Go: &os.PathError{"open", path, os.ErrNotExist} */
			fail(err, errlen, "open %s: file does not exist", path);
		else
			fail(err, errlen, "%s: %s (not a plain file?)", path, safefile_errstr(errno));
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0) {
		fail(err, errlen, "stat %s: %s", path, safefile_errstr(errno));
		close_keep_errno(fd);
		return -1;
	}
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		errno = EINVAL;
		fail(err, errlen, "%s is not a plain file", path);
		return -1;
	}
	if (alone && st.st_nlink != 1) {
		close(fd);
		errno = EINVAL;
		fail(err, errlen, "%s has other names (a hard link)", path);
		return -1;
	}
	return fd;
}

/* Read fd to its end, max bytes at most: more is an error. */
static int read_fd(int fd, const char *path, size_t max, char **out, size_t *len, char *err,
		   size_t errlen)
{
	if (max > SIZE_MAX - 2)
		max = SIZE_MAX - 2;
	/* Room for the whole file and the read that finds its end (or for max+1 bytes, which
	 * tell a file over the limit), so that a file that does not grow is read with one
	 * allocation. */
	struct stat st;
	size_t cap = 4096;
	if (fstat(fd, &st) == 0 && st.st_size > 0)
		cap = (unsigned long long)st.st_size >= max ? max + 1 : (size_t)st.st_size + 1;
	if (cap > max + 1)
		cap = max + 1;
	char *buf = malloc(cap + 1);
	if (buf == NULL) {
		fail(err, errlen, "read %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	size_t n = 0;
	for (;;) {
		if (n == cap) {
			if (cap > max)
				break; /* max+1 bytes read: over the limit */
			size_t ncap = cap > max / 2 ? max + 1 : cap * 2;
			char *nbuf = realloc(buf, ncap + 1);
			if (nbuf == NULL) {
				fail(err, errlen, "read %s: %s", path, safefile_errstr(errno));
				free(buf);
				return -1;
			}
			buf = nbuf;
			cap = ncap;
		}
		ssize_t r = read(fd, buf + n, cap - n);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			fail(err, errlen, "read %s: %s", path, safefile_errstr(errno));
			free(buf);
			return -1;
		}
		if (r == 0)
			break;
		n += (size_t)r;
	}
	if (n > max) {
		free(buf);
		errno = EFBIG;
		fail(err, errlen, "%s is over %zu bytes", path, max);
		return -1;
	}
	buf[n] = '\0';
	*out = buf;
	*len = n;
	return 0;
}

static int read_file(const char *path, int alone, size_t max, char **out, size_t *len,
		     char *err, size_t errlen)
{
	if (max == 0)
		max = SAFEFILE_MAX_DEFAULT;
	*out = NULL;
	*len = 0;
	int fd = safefile_open(path, alone, err, errlen);
	if (fd < 0)
		return -1;
	int rc = read_fd(fd, path, max, out, len, err, errlen);
	close_keep_errno(fd);
	return rc;
}

int safefile_read(const char *path, size_t max, char **out, size_t *len, char *err,
		  size_t errlen)
{
	return read_file(path, 0, max, out, len, err, errlen);
}

int safefile_read_alone(const char *path, size_t max, char **out, size_t *len, char *err,
			size_t errlen)
{
	return read_file(path, 1, max, out, len, err, errlen);
}

int safefile_read_private(const char *path, size_t max, const char *tail, char **out,
			  size_t *len, char *err, size_t errlen)
{
	if (tail == NULL)
		tail = "; want 0600";
	*out = NULL;
	*len = 0;
	struct stat st;
	if (lstat(path, &st) != 0) {
		fail(err, errlen, "lstat %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	if (st.st_mode & 077) {
		errno = EACCES;
		fail(err, errlen, "%s can be read by others (mode %04o)%s", path,
		     (unsigned)(st.st_mode & 0777), tail);
		return -1;
	}
	if (max == 0)
		max = SAFEFILE_MAX_DEFAULT;
	int fd = safefile_open(path, 0, err, errlen);
	if (fd < 0)
		return -1;
	/* The file opened is the one checked: not one put in its place since. */
	if (fstat(fd, &st) != 0) {
		fail(err, errlen, "stat %s: %s", path, safefile_errstr(errno));
		close_keep_errno(fd);
		return -1;
	}
	if (st.st_mode & 077) {
		close(fd);
		errno = EACCES;
		fail(err, errlen, "%s can be read by others (mode %04o)%s", path,
		     (unsigned)(st.st_mode & 0777), tail);
		return -1;
	}
	int rc = read_fd(fd, path, max, out, len, err, errlen);
	close_keep_errno(fd);
	return rc;
}

/* The directory of path ("." for a bare name), in buf: as Go's filepath.Dir, less its
 * cleaning of "." and ".." (the service's paths have none). */
static int dir_of(const char *path, char *buf, size_t buflen)
{
	const char *slash = strrchr(path, '/');
	size_t n;
	if (slash == NULL) {
		n = 1;
		path = ".";
	} else {
		n = (size_t)(slash - path);
		while (n > 0 && path[n - 1] == '/')
			n--;
		if (n == 0)
			n = 1; /* "/name": the root */
	}
	if (n >= buflen) {
		errno = ENAMETOOLONG;
		return -1;
	}
	memcpy(buf, path, n);
	buf[n] = '\0';
	return 0;
}

#define LOCK_STEP_MS 20 /* how often a held folder is asked for again */

int safefile_lock(const char *path, int wait_ms, char *err, size_t errlen)
{
	char dir[PATH_MAX];
	if (dir_of(path, dir, sizeof dir) != 0)
		return -2;
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -2;
	/* asked again and again, not waited for: a holder that was stopped (SIGSTOP) must not
	 * stop every save of the service */
	for (int waited = 0;; waited += LOCK_STEP_MS) {
		if (flock(fd, LOCK_EX | LOCK_NB) == 0)
			return fd;
		if (errno != EWOULDBLOCK && errno != EINTR) {
			close(fd);
			return -2;
		}
		if (waited >= wait_ms)
			break;
		struct timespec ts = {0, LOCK_STEP_MS * 1000000L};
		nanosleep(&ts, NULL);
	}
	close(fd);
	fail(err, errlen, "%s is being changed by another program: try again", dir);
	errno = EBUSY;
	return -1;
}

int safefile_can_lock(const char *path, char *err, size_t errlen)
{
	char dir[PATH_MAX];
	if (dir_of(path, dir, sizeof dir) != 0) {
		fail(err, errlen, "%s: %s", path, safefile_errstr(errno));
		return -1;
	}
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		fail(err, errlen, "open %s: %s", dir, safefile_errstr(errno));
		return -1;
	}
	int rc = flock(fd, LOCK_SH | LOCK_NB);
	int e = errno;
	close(fd);
	if (rc != 0 && e != EWOULDBLOCK && e != EINTR) {
		fail(err, errlen, "flock %s: %s", dir, safefile_errstr(e));
		return -1;
	}
	return 0;
}

void safefile_unlock(int lock)
{
	if (lock >= 0)
		close_keep_errno(lock);
}

int safefile_rename(const char *tmp, const char *path, int do_fsync, char *err, size_t errlen)
{
	/* As Go's os.Rename: a directory at path is "file exists" (rename(2) would replace an
	 * empty one), unless tmp cannot be found, or tmp and path are the same directory. */
	struct stat nst, ost;
	if (lstat(path, &nst) == 0 && S_ISDIR(nst.st_mode)) {
		if (lstat(tmp, &ost) != 0) {
			fail(err, errlen, "rename %s %s: %s", tmp, path, safefile_errstr(errno));
			return -1;
		}
		if (strcmp(tmp, path) == 0 || ost.st_dev != nst.st_dev || ost.st_ino != nst.st_ino) {
			errno = EEXIST;
			fail(err, errlen, "rename %s %s: %s", tmp, path, safefile_errstr(errno));
			return -1;
		}
	}
	safefile_step("rename", tmp);
	if (rename(tmp, path) != 0) {
		fail(err, errlen, "rename %s %s: %s", tmp, path, safefile_errstr(errno));
		return -1;
	}
	if (!do_fsync)
		return 0;
	char dir[PATH_MAX];
	if (dir_of(path, dir, sizeof dir) != 0) {
		fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		fail(err, errlen, "open %s: %s", dir, safefile_errstr(errno));
		return -1;
	}
	safefile_step("syncdir", dir);
	if (fsync(fd) != 0) {
		fail(err, errlen, "sync %s: %s", dir, safefile_errstr(errno));
		close_keep_errno(fd);
		return -1;
	}
	close(fd);
	return 0;
}

int safefile_write(const char *path, const void *data, size_t len, mode_t mode, int do_fsync,
		   char *err, size_t errlen)
{
	return safefile_write_as(path, data, len, mode, do_fsync, (uid_t)-1, (gid_t)-1, err, errlen);
}

int safefile_write_as(const char *path, const void *data, size_t len, mode_t mode, int do_fsync,
		      uid_t uid, gid_t gid, char *err, size_t errlen)
{
	char dir[PATH_MAX], tmp[PATH_MAX];
	const char *slash = strrchr(path, '/');
	const char *base = slash ? slash + 1 : path;
	if (dir_of(path, dir, sizeof dir) != 0) {
		fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	/* The name as Go's os.CreateTemp joins it: "DIR/.BASE-XXXXXX" ("/.BASE-..." in the root,
	 * "./.BASE-..." for a bare name). */
	int n = snprintf(tmp, sizeof tmp, "%s%s.%s-XXXXXX", dir,
			 dir[strlen(dir) - 1] == '/' ? "" : "/", base);
	if (n < 0 || (size_t)n >= sizeof tmp) {
		errno = ENAMETOOLONG;
		fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	safefile_step("create", tmp);
	int fd = mkostemp(tmp, O_CLOEXEC);
	if (fd < 0) {
		/* As os.CreateTemp: the open's error, with the name tried; when every name tried
		 * exists, the pattern with * for the random part. */
		if (errno == EEXIST) {
			tmp[strlen(tmp) - 6] = '*';
			tmp[strlen(tmp) - 5] = '\0';
			fail(err, errlen, "createtemp %s: file already exists", tmp);
		} else {
			fail(err, errlen, "open %s: %s", tmp, safefile_errstr(errno));
		}
		return -1;
	}
	if (uid != (uid_t)-1 && fchown(fd, uid, gid) != 0) {
		fail(err, errlen, "chown %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	safefile_step("chmod", tmp);
	if (fchmod(fd, mode) != 0) {
		fail(err, errlen, "chmod %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	safefile_step("write", tmp);
	const char *p = data;
	size_t left = len;
	while (left > 0) {
		ssize_t w = write(fd, p, left);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			fail(err, errlen, "write %s: %s", tmp, safefile_errstr(errno));
			goto out;
		}
		p += w;
		left -= (size_t)w;
	}
	safefile_step("fsync", tmp);
	if (do_fsync && fsync(fd) != 0) {
		fail(err, errlen, "sync %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	safefile_step("close", tmp);
	int rc = close(fd);
	fd = -1;
	if (rc != 0) {
		fail(err, errlen, "close %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	if (safefile_rename(tmp, path, do_fsync, err, errlen) != 0) {
		/* A failed rename leaves tmp; a failed directory flush has already moved it. */
		goto out;
	}
	return 0;
out:
	if (fd >= 0)
		close_keep_errno(fd);
	{
		int saved = errno;
		unlink(tmp);
		errno = saved;
	}
	return -1;
}

int safefile_replace(const char *path, const char *prefix, const void *data, size_t len,
		     mode_t mode, int flags, char *err, size_t errlen)
{
	char dir[PATH_MAX], tmp[PATH_MAX];
	if (dir_of(path, dir, sizeof dir) != 0) {
		fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	int n = snprintf(tmp, sizeof tmp, "%s%s%sXXXXXX", dir,
			 dir[strlen(dir) - 1] == '/' ? "" : "/", prefix);
	if (n < 0 || (size_t)n >= sizeof tmp) {
		errno = ENAMETOOLONG;
		fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
		return -1;
	}
	safefile_step("create", tmp);
	int fd = mkostemp(tmp, O_CLOEXEC);
	if (fd < 0) {
		fail(err, errlen, "open %s: %s", tmp, safefile_errstr(errno));
		return -1;
	}
	int rc = -1;
	safefile_step("chmod", tmp); /* here or after the write */
	if ((flags & SAFEFILE_CHMOD_FIRST) && fchmod(fd, mode) != 0) {
		fail(err, errlen, "chmod %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	if ((flags & SAFEFILE_DIR_OWNER) && geteuid() == 0) {
		struct stat d;
		if (lstat(dir, &d) != 0 || fchown(fd, d.st_uid, d.st_gid) != 0) {
			fail(err, errlen, "chown %s: %s", tmp, safefile_errstr(errno));
			goto out;
		}
	}
	safefile_step("write", tmp);
	for (size_t off = 0; off < len;) {
		ssize_t w = write(fd, (const char *)data + off, len - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			fail(err, errlen, "write %s: %s", tmp, safefile_errstr(errno));
			goto out;
		}
		off += (size_t)w;
	}
	if (!(flags & SAFEFILE_CHMOD_FIRST) && fchmod(fd, mode) != 0) {
		fail(err, errlen, "chmod %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	safefile_step("fsync", tmp);
	if (fsync(fd) != 0) {
		fail(err, errlen, "sync %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	safefile_step("close", tmp);
	int c = close(fd);
	fd = -1;
	if (c != 0) {
		fail(err, errlen, "close %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	if (safefile_rename(tmp, path, (flags & SAFEFILE_SYNC_DIR) != 0, err, errlen) == 0)
		rc = 0;
	else if (access(tmp, F_OK) != 0)
		return -1; /* renamed; the directory's flush failed */
out:
	if (fd >= 0)
		close_keep_errno(fd);
	{
		int saved = errno;
		unlink(tmp);
		errno = saved;
	}
	return rc;
}

/* Go's path/filepath.Clean on Unix (its lazybuf, over a plain buffer). */
void safefile_clean(char *out, size_t outlen, const char *path)
{
	if (outlen == 0)
		return;
	size_t n = strlen(path);
	if (n == 0) {
		snprintf(out, outlen, ".");
		return;
	}
	char *w = malloc(n + 2);
	if (w == NULL) {
		snprintf(out, outlen, "%s", path);
		return;
	}
	bool rooted = path[0] == '/';
	size_t r = 0, o = 0, dotdot = 0;
	if (rooted) {
		w[o++] = '/';
		r = 1;
		dotdot = 1;
	}
	while (r < n) {
		if (path[r] == '/') {
			r++;
		} else if (path[r] == '.' && (r + 1 == n || path[r + 1] == '/')) {
			r++;
		} else if (path[r] == '.' && path[r + 1] == '.' && (r + 2 == n || path[r + 2] == '/')) {
			r += 2;
			if (o > dotdot) {
				o--;
				while (o > dotdot && w[o] != '/')
					o--;
			} else if (!rooted) {
				if (o > 0)
					w[o++] = '/';
				w[o++] = '.';
				w[o++] = '.';
				dotdot = o;
			}
		} else {
			if ((rooted && o != 1) || (!rooted && o != 0))
				w[o++] = '/';
			for (; r < n && path[r] != '/'; r++)
				w[o++] = path[r];
		}
	}
	if (o == 0)
		w[o++] = '.';
	w[o] = '\0';
	snprintf(out, outlen, "%s", w);
	free(w);
}

void safefile_join(char *out, size_t outlen, const char *dir, const char *name)
{
	size_t n = strlen(dir) + strlen(name) + 2;
	char *j = malloc(n);
	if (j == NULL) {
		snprintf(out, outlen, "%s/%s", dir, name);
		return;
	}
	if (*dir == '\0')
		snprintf(j, n, "%s", name);
	else if (*name == '\0')
		snprintf(j, n, "%s", dir);
	else
		snprintf(j, n, "%s/%s", dir, name);
	safefile_clean(out, outlen, j);
	free(j);
}
