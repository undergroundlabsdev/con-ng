/* SPDX-License-Identifier: GPL-2.0-only */
/* upfiles: see upfiles.h. */
#include "upfiles.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "safefile.h"

const char *const upfiles_kept[] = {"mothership-key.pem", "mothership-cert.pem", "mothership-ca.pem", "mothership-db.json",
				    "mothership-tags.json", "mothership.json", NULL};

size_t upfiles_most = UPFILES_MOST;

#define DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)

/* The text goes to a terminal and the log, and a name in it is the account's choice: plain
 * characters only. */
__attribute__((format(printf, 3, 4))) static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	for (; *err != '\0'; err++)
		if (*err < ' ' || *err > '~')
			*err = '?';
	return -1;
}

int64_t upfiles_now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* con-uplink's own beside them: the certificate before a renewed one, until mothership has taken
 * that. It stays when the directory is cleared up, and goes into no copy. */
#define BEFORE "mothership-cert-before.pem"

static bool a_kept_name(const char *name)
{
	for (int i = 0; upfiles_kept[i] != NULL; i++)
		if (strcmp(name, upfiles_kept[i]) == 0)
			return true;
	return false;
}

static bool dots(const char *n)
{
	return n[0] == '.' && (n[1] == '\0' || (n[1] == '.' && n[2] == '\0'));
}

/* The directory name in at (AT_FDCWD: a path), opened whatever its mode is: it is this
 * account's. */
static int open_dir(int at, const char *name)
{
	int fd = openat(at, name, DIR_FLAGS);
	if (fd < 0 && errno == EACCES && fchmodat(at, name, 0700, 0) == 0)
		fd = openat(at, name, DIR_FLAGS);
	return fd;
}

/* A listing of the directory fd, from its start; fd stays the caller's. */
static DIR *list(int fd)
{
	int d = openat(fd, ".", DIR_FLAGS);
	DIR *l = d >= 0 ? fdopendir(d) : NULL;
	if (l == NULL && d >= 0)
		close(d);
	return l;
}

int upfiles_look(const char *dir, unsigned long *kb, int *names, char *err, size_t errlen)
{
	DIR *open[UPFILES_NAMES + 2]; /* each level is a name: no more than are counted */
	uint64_t sectors = 0;
	struct stat top, st;
	int depth = 0, fd = open_dir(AT_FDCWD, dir);
	*names = 0;
	*kb = 0;
	if (fd < 0 || fstat(fd, &top) != 0 || (open[0] = list(fd)) == NULL) {
		int e = errno;
		if (fd >= 0)
			close(fd);
		return fail(err, errlen, "%s: %s", dir, safefile_errstr(e));
	}
	close(fd);
	while (depth >= 0) {
		const struct dirent *e = *names <= UPFILES_NAMES ? readdir(open[depth]) : NULL;
		if (e == NULL) {
			closedir(open[depth--]);
			continue;
		}
		if (dots(e->d_name) || fstatat(dirfd(open[depth]), e->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0)
			continue;
		++*names;
		sectors += (uint64_t)st.st_blocks;
		if (!S_ISDIR(st.st_mode) || st.st_dev != top.st_dev)
			continue;
		fd = open_dir(dirfd(open[depth]), e->d_name);
		if (fd >= 0 && (open[depth + 1] = list(fd)) != NULL)
			depth++;
		else if (errno != ENOENT)
			*names = UPFILES_NAMES + 1;
		if (fd >= 0)
			close(fd);
	}
	*kb = (unsigned long)(sectors / 2);
	return 0;
}

/* Whether name, in the directory at, stays. */
static bool stays(int at, const char *name)
{
	struct stat st;
	return (a_kept_name(name) || strcmp(name, BEFORE) == 0) && fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode) &&
	       st.st_size <= (off_t)upfiles_most;
}

/* A directory on the way down from the top: ".." must lead back to it. */
struct place {
	dev_t dev;
	ino_t ino;
};

int upfiles_clear(const char *dir, bool all, int64_t until, char *err, size_t errlen)
{
	struct place *way = NULL;
	size_t depth = 0, room = 0;
	struct stat st, on;
	char why[400] = "";
	int rc = -1, cur = -1, top = open_dir(AT_FDCWD, dir);
	if (top < 0 || fstat(top, &on) != 0 || (cur = dup(top)) < 0) {
		fail(err, errlen, "%s: %s", dir, safefile_errstr(errno));
		goto out;
	}
	for (;;) {
		DIR *l = list(cur);
		if (l == NULL) {
			fail(err, errlen, "%s: %s", dir, safefile_errstr(errno));
			goto out;
		}
		const struct dirent *e;
		bool removed = false, down = false;
		while (!down && (e = readdir(l)) != NULL) {
			if (dots(e->d_name) || (depth == 0 && !all && stays(cur, e->d_name)))
				continue;
			if (upfiles_now() >= until) {
				closedir(l);
				fail(err, errlen, "%s: not all of it could be removed in the time there is", dir);
				goto out;
			}
			int bad = unlinkat(cur, e->d_name, 0) == 0 ? 0 : errno, child = -1;
			if (bad == EISDIR) {
				bad = unlinkat(cur, e->d_name, AT_REMOVEDIR) == 0 ? 0 : errno;
				if (bad == ENOTDIR) /* it has become something else: looked at again */
					bad = 0;
			}
			if (bad == 0 || bad == ENOENT) {
				removed = true;
				continue;
			}
			if (bad == ENOTEMPTY || bad == EEXIST) {
				child = open_dir(cur, e->d_name);
				if (child < 0 && (errno == ENOENT || errno == ENOTDIR || errno == ELOOP)) {
					removed = true;
					continue;
				}
				bad = errno;
			}
			struct place here = {0};
			if (child >= 0 && (fstat(cur, &st) != 0 || (here = (struct place){st.st_dev, st.st_ino}, fstat(child, &st) != 0) ||
					   st.st_dev != on.st_dev)) {
				bad = EXDEV;
				close(child);
				child = -1;
			}
			if (child >= 0 && depth == room) {
				struct place *more = realloc(way, (room + 256) * sizeof *way);
				if (more == NULL) {
					bad = ENOMEM;
					close(child);
					child = -1;
				} else {
					way = more;
					room += 256;
				}
			}
			if (child < 0) { /* it stays; the others are seen to all the same */
				if (why[0] == '\0')
					snprintf(why, sizeof why, "%.200s: %s", e->d_name, safefile_errstr(bad));
				if (depth > 0)
					break;
				continue;
			}
			fchmod(child, 0700); /* what is in it can be removed then */
			way[depth++] = here;
			close(cur);
			cur = child;
			down = true;
		}
		closedir(l);
		if (down || (removed && (depth == 0 || why[0] == '\0')))
			continue; /* the listing of a directory that has changed proves nothing */
		if (depth == 0)
			break;
		if (why[0] != '\0')
			break;
		/* empty: up again, if that is where it came from */
		int up = openat(cur, "..", DIR_FLAGS);
		close(cur);
		if (up >= 0 && fstat(up, &st) == 0 && st.st_dev == way[depth - 1].dev && st.st_ino == way[depth - 1].ino) {
			cur = up;
			depth--;
			continue;
		}
		if (up >= 0)
			close(up);
		depth = 0;
		cur = dup(top);
		if (cur < 0) {
			fail(err, errlen, "%s: %s", dir, safefile_errstr(errno));
			goto out;
		}
	}
	fsync(top);
	rc = why[0] == '\0' ? 0 : fail(err, errlen, "%s: %s", dir, why);
out:
	free(way);
	if (cur >= 0)
		close(cur);
	if (top >= 0)
		close(top);
	return rc;
}

/* fd's contents, at most upfiles_most: *out malloc'd. */
static int take(int fd, char **out, size_t *n)
{
	char *b = malloc(upfiles_most + 1);
	size_t len = 0;
	ssize_t k = 0;
	if (b == NULL)
		return ENOMEM;
	while (len <= upfiles_most && ((k = read(fd, b + len, upfiles_most + 1 - len)) > 0 || (k < 0 && errno == EINTR)))
		len += k > 0 ? (size_t)k : 0;
	int e = k < 0 ? errno : len > upfiles_most ? EFBIG : 0;
	if (e != 0) {
		explicit_bzero(b, upfiles_most + 1);
		free(b);
		return e;
	}
	*out = b;
	*n = len;
	return 0;
}

static int keep(const char *dir, const char *name, const char *b, size_t n, char *err, size_t errlen)
{
	char path[4096];
	safefile_join(path, sizeof path, dir, name);
	return safefile_write(path, b, n, 0600, 1, err, errlen);
}

int upfiles_put(const char *dir, const char *name, int fd, char *err, size_t errlen)
{
	char *b;
	size_t n;
	if (!a_kept_name(name))
		return fail(err, errlen, "%s is no file of an enrolment", name);
	int e = take(fd, &b, &n);
	if (e != 0)
		return fail(err, errlen, "%s: %s", name, safefile_errstr(e));
	int rc = keep(dir, name, b, n, err, errlen);
	explicit_bzero(b, n);
	free(b);
	return rc;
}

/* ---- an enrolment whole, by a pipe ---- */

#define FILES_MAX 8 /* upfiles_kept's */

/* Whether an enrolment is none without the file i of upfiles_kept: all but the databases. */
static bool needed(int i)
{
	return strcmp(upfiles_kept[i], "mothership-db.json") != 0 && strcmp(upfiles_kept[i], "mothership-tags.json") != 0;
}

struct got {
	char *b;
	size_t n;
};

static void let_go(struct got *g)
{
	for (int i = 0; i < FILES_MAX; i++)
		if (g[i].b != NULL) {
			explicit_bzero(g[i].b, g[i].n);
			free(g[i].b);
		}
}

int upfiles_give(const char *dir, int fd, char *err, size_t errlen)
{
	struct got g[FILES_MAX] = {0};
	int d = open_dir(AT_FDCWD, dir), rc = 0;
	if (d < 0)
		return fail(err, errlen, "%s: %s", dir, safefile_errstr(errno));
	for (int i = 0; upfiles_kept[i] != NULL && rc == 0; i++) {
		struct stat st;
		int e = 0, f = openat(d, upfiles_kept[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (f < 0)
			e = errno;
		else if (fstat(f, &st) != 0 || !S_ISREG(st.st_mode))
			e = EINVAL;
		else
			e = take(f, &g[i].b, &g[i].n);
		if (f >= 0)
			close(f);
		if (e != 0 && (needed(i) || e != ENOENT))
			rc = fail(err, errlen, "%s: %s", upfiles_kept[i], safefile_errstr(e));
	}
	close(d);
	FILE *out = rc == 0 ? fdopen(dup(fd), "w") : NULL;
	if (rc == 0 && out == NULL)
		rc = fail(err, errlen, "%s", safefile_errstr(errno));
	for (int i = 0; upfiles_kept[i] != NULL && rc == 0; i++)
		if (g[i].b != NULL) {
			fprintf(out, "%s %zu\n", upfiles_kept[i], g[i].n);
			fwrite(g[i].b, 1, g[i].n, out);
		}
	if (out != NULL) {
		fputs("end\n", out);
		bool bad = ferror(out) != 0;
		if ((fclose(out) != 0 || bad) && rc == 0)
			rc = fail(err, errlen, "%s", safefile_errstr(errno));
	}
	let_go(g);
	return rc;
}

/* What upfiles_give writes, read whole and in its order into g. */
static int read_gift(FILE *in, struct got *g)
{
	char line[128];
	int last = -1;
	while (fgets(line, sizeof line, in) != NULL) {
		if (strcmp(line, "end\n") == 0) {
			for (int i = 0; upfiles_kept[i] != NULL; i++)
				if (needed(i) && g[i].b == NULL)
					return -1;
			return fgetc(in) == EOF ? 0 : -1;
		}
		char *sp = strchr(line, ' '), *stop;
		if (sp == NULL || sp[1] < '0' || sp[1] > '9')
			return -1;
		*sp = '\0';
		errno = 0;
		unsigned long long n = strtoull(sp + 1, &stop, 10);
		if (errno != 0 || strcmp(stop, "\n") != 0 || n > upfiles_most)
			return -1;
		int i = last + 1;
		while (upfiles_kept[i] != NULL && strcmp(upfiles_kept[i], line) != 0)
			i++;
		if (upfiles_kept[i] == NULL || (g[i].b = malloc((size_t)n + 1)) == NULL)
			return -1;
		g[i].n = (size_t)n;
		last = i;
		if (fread(g[i].b, 1, g[i].n, in) != g[i].n)
			return -1;
	}
	return -1;
}

int upfiles_take(const char *dir, int fd, char *err, size_t errlen)
{
	struct got g[FILES_MAX] = {0};
	int copy = dup(fd), d = -1, rc = 0;
	FILE *in = copy >= 0 ? fdopen(copy, "r") : NULL;
	if (in == NULL || read_gift(in, g) != 0)
		rc = fail(err, errlen, "what came is not a whole enrolment");
	if (in != NULL)
		fclose(in);
	else if (copy >= 0)
		close(copy);
	if (rc == 0 && (d = open_dir(AT_FDCWD, dir)) < 0)
		rc = fail(err, errlen, "%s: %s", dir, safefile_errstr(errno));
	/* the mark of a whole enrolment goes first and comes last */
	if (rc == 0 && ((unlinkat(d, "mothership.json", 0) != 0 && errno != ENOENT) || fsync(d) != 0))
		rc = fail(err, errlen, "mothership.json: %s", safefile_errstr(errno));
	if (rc == 0 && unlinkat(d, BEFORE, 0) != 0 && errno != ENOENT)
		rc = fail(err, errlen, BEFORE ": %s", safefile_errstr(errno));
	for (int i = 0; upfiles_kept[i] != NULL && rc == 0; i++) {
		if (g[i].b != NULL)
			rc = keep(dir, upfiles_kept[i], g[i].b, g[i].n, err, errlen);
		else if (unlinkat(d, upfiles_kept[i], 0) != 0 && errno != ENOENT)
			rc = fail(err, errlen, "%s: %s", upfiles_kept[i], safefile_errstr(errno));
	}
	if (d >= 0)
		close(d);
	let_go(g);
	return rc;
}

int upfiles_copy(const char *from, const char *dir, char *err, size_t errlen)
{
	int d = open(from, DIR_FLAGS), rc = 0;
	if (d < 0)
		return fail(err, errlen, "%s: %s", from, safefile_errstr(errno));
	for (int i = 0; upfiles_kept[i] != NULL && rc == 0; i++) {
		struct stat st;
		int fd = openat(d, upfiles_kept[i], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
		if (fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
			rc = upfiles_put(dir, upfiles_kept[i], fd, err, errlen);
		if (fd >= 0)
			close(fd);
	}
	close(d);
	return rc;
}
