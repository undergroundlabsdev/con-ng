/* SPDX-License-Identifier: GPL-2.0-only */
/* rstore: see rstore.h. The model is console/internal/recovery (name.go, store.go). */
#include "rstore.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define FLUSH_EVERY ((int64_t)512 << 10)

static bool name_char(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
	       c == '.' || c == '_' || c == '+' || c == '-';
}

const char *rstore_clean(const char *name, size_t len, char out[RSTORE_NAME_MAX + 1])
{
	if (len > 0 && name[0] == '/') {
		name++;
		len--;
	}
	if (len == 0 || len > RSTORE_NAME_MAX || name[0] == '.')
		return NULL;
	for (size_t i = 0; i < len; i++)
		if (!name_char(name[i]))
			return NULL;
	memcpy(out, name, len);
	out[len] = '\0';
	return out;
}

bool rstore_name_ok(const char *name)
{
	char b[RSTORE_NAME_MAX + 1];
	return name[0] != '/' && rstore_clean(name, strlen(name), b) != NULL;
}

int rstore_dir(const char *path)
{
	return open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

/* A plain file opened without following a link or waiting for a FIFO's other end. */
static int open_plain(int dir, const char *name, struct stat *st)
{
	int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	if (fstat(fd, st) != 0 || !S_ISREG(st->st_mode)) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

int rstore_open(int dir, const char *name, int64_t *size)
{
	struct stat st;
	if (!rstore_name_ok(name)) {
		errno = EINVAL;
		return -1;
	}
	int fd = open_plain(dir, name, &st);
	if (fd >= 0)
		*size = st.st_size;
	return fd;
}

static int full(int e)
{
	return e == EDQUOT ? ENOSPC : e;
}

int rstore_create(int dir, struct rstore_up *u)
{
	unsigned char r[12];
	*u = (struct rstore_up){.dir = dir, .fd = -1};
	if (getrandom(r, sizeof r, 0) != (ssize_t)sizeof r)
		return -1;
	size_t n = strlen(RSTORE_TEMP);
	memcpy(u->tmp, RSTORE_TEMP, n);
	for (size_t i = 0; i < sizeof r; i++)
		snprintf(u->tmp + n + 2 * i, 3, "%02x", r[i]);
	int fd = openat(dir, u->tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, RSTORE_MODE);
	if (fd < 0) {
		errno = full(errno);
		return -1;
	}
	u->fd = fd;
	if (fchmod(fd, RSTORE_MODE) != 0) { /* whatever the umask */
		int e = errno;
		rstore_abort(u);
		errno = e;
		return -1;
	}
	return 0;
}

int rstore_write(struct rstore_up *u, const void *p, size_t len)
{
	const char *s = p;
	if (u->fd < 0 || u->err != 0) {
		errno = u->fd < 0 ? EBADF : u->err;
		return -1;
	}
	while (len > 0) {
		ssize_t w = write(u->fd, s, len);
		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0) {
			u->err = w == 0 ? EIO : full(errno);
			errno = u->err;
			return -1;
		}
		s += w;
		len -= (size_t)w;
		u->size += w;
	}
	if (u->size - u->flushed >= FLUSH_EVERY) {
		/* This piece starts to be written now; the one before, begun a piece ago, is
		 * waited for (seldom long) and its pages given back. Only a help: its errors
		 * are the fsync's to tell. */
		sync_file_range(u->fd, u->flushed, u->size - u->flushed, SYNC_FILE_RANGE_WRITE);
		if (u->flushed > 0) {
			sync_file_range(u->fd, 0, u->flushed,
					SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE |
						SYNC_FILE_RANGE_WAIT_AFTER);
			posix_fadvise(u->fd, 0, u->flushed, POSIX_FADV_DONTNEED);
		}
		u->flushed = u->size;
	}
	return 0;
}

int rstore_flush(struct rstore_up *u)
{
	int e = u->fd < 0 ? EINVAL : u->err != 0 ? u->err : fsync(u->fd) != 0 ? full(errno) : 0;
	if (e == 0)
		return 0;
	rstore_abort(u);
	errno = e;
	return -1;
}

int rstore_commit(struct rstore_up *u, const char *name)
{
	int e = 0;
	if (u->fd < 0 || !rstore_name_ok(name))
		e = EINVAL;
	else if (u->err != 0)
		e = u->err;
	else if (fsync(u->fd) != 0)
		e = full(errno);
	else if (renameat(u->dir, u->tmp, u->dir, name) != 0)
		e = full(errno);
	if (e != 0) {
		rstore_abort(u);
		errno = e;
		return -1;
	}
	close(u->fd);
	u->fd = -1;
	if (fsync(u->dir) != 0) { /* the file is in place, but a power cut could undo that */
		errno = full(errno);
		return -1;
	}
	return 0;
}

void rstore_abort(struct rstore_up *u)
{
	if (u->fd < 0)
		return;
	close(u->fd);
	u->fd = -1;
	unlinkat(u->dir, u->tmp, 0);
}

void rstore_forget(struct rstore_up *u)
{
	if (u->fd >= 0)
		close(u->fd);
	u->fd = -1;
}

int rstore_remove(int dir, const char *name)
{
	if (name[0] == '\0' || strcmp(name, ".") == 0 || strcmp(name, "..") == 0 ||
	    strchr(name, '/') != NULL || strncmp(name, RSTORE_TEMP, strlen(RSTORE_TEMP)) == 0) {
		errno = EINVAL;
		return -1;
	}
	return unlinkat(dir, name, 0);
}

int rstore_usage(int dir, int64_t *used, int64_t *avail, int64_t *total)
{
	struct statvfs v;
	if (fstatvfs(dir, &v) != 0)
		return -1;
	*used = (int64_t)(v.f_blocks - v.f_bfree) * (int64_t)v.f_frsize;
	*avail = (int64_t)v.f_bavail * (int64_t)v.f_frsize;
	*total = (int64_t)v.f_blocks * (int64_t)v.f_frsize;
	return 0;
}

static int by_name(const void *a, const void *b)
{
	return strcmp(((const struct rstore_file *)a)->name, ((const struct rstore_file *)b)->name);
}

/* The first RSTORE_LIST_MAX by name are kept. */
static int cut(struct rstore_file *f, int n)
{
	qsort(f, (size_t)n, sizeof *f, by_name);
	for (; n > RSTORE_LIST_MAX; n--)
		free(f[n - 1].name);
	return n;
}

int rstore_list(int dir, struct rstore_file **out)
{
	*out = NULL;
	int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	DIR *d = fd < 0 ? NULL : fdopendir(fd);
	if (d == NULL) {
		if (fd >= 0)
			close(fd);
		return -1;
	}
	struct rstore_file *f = NULL;
	int n = 0, cap = 0;
	const struct dirent *e;
	while (errno = 0, (e = readdir(d)) != NULL) {
		struct stat st;
		if (strncmp(e->d_name, RSTORE_TEMP, strlen(RSTORE_TEMP)) == 0 ||
		    fstatat(dir, e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
			continue; /* no file, or gone since */
		if (n == 2 * RSTORE_LIST_MAX)
			n = cut(f, n);
		if (n == cap) {
			int want = cap == 0 ? 32 : 2 * cap;
			struct rstore_file *nf = realloc(f, (size_t)want * sizeof *f);
			if (nf == NULL)
				goto oom;
			f = nf;
			cap = want;
		}
		f[n].name = strdup(e->d_name);
		if (f[n].name == NULL)
			goto oom;
		f[n].size = st.st_size;
		f[n].mod = st.st_mtim;
		n++;
	}
	if (errno != 0) {
		int err = errno;
		closedir(d);
		rstore_list_free(f, n);
		errno = err;
		return -1;
	}
	closedir(d);
	if (n > 0)
		n = cut(f, n);
	*out = f;
	return n;
oom:
	closedir(d);
	rstore_list_free(f, n);
	errno = ENOMEM;
	return -1;
}

void rstore_list_free(struct rstore_file *f, int n)
{
	for (int i = 0; i < n; i++)
		free(f[i].name);
	free(f);
}

int rstore_fix_mode(int dir, const char *name)
{
	struct stat st;
	int fd = open_plain(dir, name, &st);
	if (fd < 0)
		return errno == ELOOP || errno == ENOENT || errno == EINVAL ? 0 : -1;
	int rc = 0;
	if (st.st_nlink == 1 && (st.st_mode & 07777) != RSTORE_MODE)
		rc = fchmod(fd, RSTORE_MODE) == 0 ? 1 : -1;
	int e = errno;
	close(fd);
	errno = e;
	return rc;
}
