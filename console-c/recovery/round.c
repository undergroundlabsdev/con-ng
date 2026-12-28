/* SPDX-License-Identifier: GPL-2.0-only */
/* round: see round.h. The model is the SLC's console-sync (recovery_*). */
#include "round.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rstore.h"

/* What is remembered of a file. */
struct item {
	char name[256]; /* a folder's shown name too */
	int64_t size, sec, nsec;
	long since; /* of a temporary file: when it was first seen as it is */
};

struct set {
	struct item *v;
	int n, cap;
};

struct memory {
	struct set listed, seen, temp, left; /* as last told; as last seen; .tmp-; folders */
	bool known; /* listed is there */
	long minute;
	int lines, more;
};

static bool add(struct set *s, const struct item *i)
{
	if (s->n == s->cap) {
		int cap = s->cap == 0 ? 16 : 2 * s->cap;
		struct item *v = realloc(s->v, (size_t)cap * sizeof *v);
		if (v == NULL)
			return false;
		s->v = v;
		s->cap = cap;
	}
	s->v[s->n++] = *i;
	return true;
}

static int by_name(const void *a, const void *b)
{
	return strcmp(((const struct item *)a)->name, ((const struct item *)b)->name);
}

static void sort(struct set *s)
{
	if (s->n > 1)
		qsort(s->v, (size_t)s->n, sizeof *s->v, by_name);
}

static const struct item *find(const struct set *s, const char *name)
{
	int lo = 0, hi = s->n;
	while (lo < hi) {
		int mid = (lo + hi) / 2, c = strcmp(s->v[mid].name, name);
		if (c == 0)
			return &s->v[mid];
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static bool same(const struct item *a, const struct item *b)
{
	return a != NULL && b != NULL && a->size == b->size && a->sec == b->sec && a->nsec == b->nsec;
}

/* ---- the file it remembers in ---- */

static bool recall(const char *path, struct memory *m)
{
	FILE *f = fopen(path, "re");
	char l[400];
	bool ok = true;
	if (f == NULL)
		return errno == ENOENT;
	while (ok && fgets(l, sizeof l, f) != NULL) {
		struct item i = {0};
		char k;
		l[strcspn(l, "\n")] = '\0';
		if (sscanf(l, "minute %ld %d %d", &m->minute, &m->lines, &m->more) == 3)
			m->known = true;
		else if (strncmp(l, "folder ", 7) == 0)
			ok = snprintf(i.name, sizeof i.name, "%s", l + 7) > 0 && add(&m->left, &i);
		else if (sscanf(l, "%c %" SCNd64 " %" SCNd64 " %" SCNd64 " %ld %255s", &k, &i.size,
				&i.sec, &i.nsec, &i.since, i.name) == 6)
			ok = add(k == 'l' ? &m->listed : k == 's' ? &m->seen : &m->temp, &i);
	}
	fclose(f);
	sort(&m->listed);
	sort(&m->seen);
	sort(&m->temp);
	sort(&m->left);
	return ok;
}

static void put_set(FILE *f, char k, const struct set *s)
{
	for (int i = 0; i < s->n; i++)
		fprintf(f, "%c %" PRId64 " %" PRId64 " %" PRId64 " %ld %s\n", k, s->v[i].size, s->v[i].sec,
			s->v[i].nsec, s->v[i].since, s->v[i].name);
}

/* text at path, whole, if it is not there already. */
static bool replace(const char *path, const char *text, size_t n, mode_t mode)
{
	char t[4096], b[1024];
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	bool eq = fd >= 0;
	for (size_t at = 0; eq;) {
		ssize_t r = read(fd, b, sizeof b);
		eq = r >= 0 && at + (size_t)r <= n && memcmp(b, text + at, (size_t)r) == 0;
		at += r > 0 ? (size_t)r : 0;
		if (r <= 0) {
			eq = eq && at == n;
			break;
		}
	}
	if (fd >= 0)
		close(fd);
	if (eq)
		return true;
	if (snprintf(t, sizeof t, "%s.new", path) >= (int)sizeof t)
		return false;
	unlink(t);
	fd = open(t, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		return false;
	bool ok = write(fd, text, n) == (ssize_t)n && fchmod(fd, mode) == 0;
	close(fd);
	if (ok && rename(t, path) == 0)
		return true;
	unlink(t);
	return false;
}

static bool remember(const char *path, const struct memory *m)
{
	char *text = NULL;
	size_t n = 0;
	FILE *f = open_memstream(&text, &n);
	if (f == NULL)
		return false;
	fprintf(f, "minute %ld %d %d\n", m->minute, m->lines, m->more);
	put_set(f, 'l', &m->listed);
	put_set(f, 's', &m->seen);
	put_set(f, 't', &m->temp);
	for (int i = 0; i < m->left.n; i++)
		fprintf(f, "folder %s\n", m->left.v[i].name);
	bool ok = fclose(f) == 0 && replace(path, text, n, 0600);
	free(text);
	return ok;
}

/* ---- telling ---- */

struct teller {
	struct memory *m;
	FILE *rec;
};

static void left_out(struct teller *t)
{
	if (t->m->more > 0)
		fprintf(t->rec, "%d more changes in the store not listed\n", t->m->more);
	t->m->more = 0;
}

/* A line for the record: whether it may be written, or is only counted. */
static bool may_tell(struct teller *t)
{
	if (t->m->lines >= ROUND_LINES) {
		t->m->more++;
		return false;
	}
	t->m->lines++;
	return true;
}

/* A name on one line: control characters as "?". */
static void shown(const char *name, char out[256])
{
	size_t i = 0;
	for (; name[i] != '\0' && i < 255; i++)
		out[i] = (unsigned char)name[i] < ' ' || name[i] == 0x7f ? '?' : name[i];
	out[i] = '\0';
}

/* ---- the sweep ---- */

static int sweep(int dir, struct memory *m, long now, struct teller *t, FILE *log)
{
	int fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	DIR *d = fd < 0 ? NULL : fdopendir(fd);
	struct set temp = {0}, left = {0};
	if (d == NULL) {
		if (fd >= 0)
			close(fd);
		return -1;
	}
	const struct dirent *e;
	while ((e = readdir(d)) != NULL) {
		const char *n = e->d_name, *why = "not a regular file";
		struct stat st;
		struct item i = {0};
		if (strcmp(n, ".") == 0 || strcmp(n, "..") == 0 ||
		    fstatat(dir, n, &st, AT_SYMLINK_NOFOLLOW) != 0)
			continue;
		shown(n, i.name);
		if (S_ISREG(st.st_mode)) {
			if (rstore_name_ok(n))
				continue;
			why = "not a valid store name";
			if (strncmp(n, RSTORE_TEMP, strlen(RSTORE_TEMP)) == 0 && strpbrk(i.name, " ?") == NULL) {
				i.size = st.st_size;
				i.sec = st.st_mtim.tv_sec;
				i.nsec = st.st_mtim.tv_nsec;
				const struct item *was = find(&m->temp, n);
				i.since = same(was, &i) && was->since <= now ? was->since : now;
				if (now - i.since < ROUND_STALE)
					add(&temp, &i);
				else
					unlinkat(dir, n, 0); /* a transfer cut off */
				continue;
			}
		}
		if (S_ISDIR(st.st_mode)) {
			if (unlinkat(dir, n, AT_REMOVEDIR) != 0) {
				if (find(&m->left, i.name) == NULL)
					fprintf(log, "the recovery store: the folder \"%s\" is not empty: left in place (root does not remove what is in it)\n",
						i.name);
				add(&left, &i);
				continue;
			}
		} else if (unlinkat(dir, n, 0) != 0) {
			continue;
		}
		if (may_tell(t))
			fprintf(t->rec, "removed \"%s\": %s\n", i.name, why);
	}
	closedir(d);
	free(m->temp.v);
	free(m->left.v);
	sort(&temp);
	sort(&left);
	m->temp = temp;
	m->left = left;
	return 0;
}

/* ---- the changes ---- */

static bool changes(struct memory *m, const struct set *cur, bool all, struct teller *t)
{
	struct set listed = {0};
	bool ok = true;
	for (int i = 0; i < cur->n; i++) {
		const struct item *is = &cur->v[i], *was = find(&m->listed, is->name);
		if (same(was, is)) {
			ok = add(&listed, is) && ok;
		} else if (all || same(find(&m->seen, is->name), is)) {
			if (may_tell(t))
				fprintf(t->rec, "device or TFTP: %s file %s (%" PRId64 " bytes)\n",
					was != NULL ? "changed" : "new", is->name, is->size);
			ok = add(&listed, is) && ok;
		} else if (was != NULL) {
			ok = add(&listed, was) && ok;
		}
	}
	for (int i = 0; i < m->listed.n; i++) {
		const struct item *was = &m->listed.v[i];
		if (find(cur, was->name) != NULL)
			continue;
		if (all || find(&m->seen, was->name) == NULL) {
			if (may_tell(t))
				fprintf(t->rec, "device or TFTP: removed file %s\n", was->name);
		} else {
			ok = add(&listed, was) && ok;
		}
	}
	free(m->listed.v);
	sort(&listed);
	m->listed = listed;
	return ok;
}

int recovery_round(const char *path, const char *state, const char *usage, bool all, long now,
		   FILE *rec, FILE *log)
{
	struct memory m = {0};
	struct teller t = {&m, rec};
	struct set cur = {0};
	struct rstore_file *f = NULL;
	struct stat st;
	char u[80];
	int64_t used, avail, total;
	int rc = -1, n = 0;
	int dir = rstore_dir(path);
	if (dir < 0)
		return -1;
	if (!recall(state, &m))
		goto out;
	if (geteuid() == 0 && fstat(dir, &st) == 0) {
		if (st.st_uid != ROUND_STORE_ID || st.st_gid != ROUND_STORE_ID)
			(void)!fchown(dir, ROUND_STORE_ID, ROUND_STORE_ID);
		if ((st.st_mode & 07777) != 02775)
			fchmod(dir, 02775);
	}
	if (m.minute != now / 60) {
		left_out(&t);
		m.minute = now / 60;
		m.lines = 0;
	}
	if (sweep(dir, &m, now, &t, log) != 0 || (n = rstore_list(dir, &f)) < 0)
		goto out;
	bool ok = true;
	for (int i = 0; i < n; i++) {
		struct item it = {.size = f[i].size, .sec = f[i].mod.tv_sec, .nsec = f[i].mod.tv_nsec};
		if (!rstore_name_ok(f[i].name))
			continue; /* made since the sweep */
		rstore_fix_mode(dir, f[i].name);
		strcpy(it.name, f[i].name);
		ok = add(&cur, &it) && ok;
	}
	/* A list that is not whole says nothing of what went or came. */
	if (ok && n < RSTORE_LIST_MAX) {
		if (m.known)
			ok = changes(&m, &cur, all, &t);
		else /* just mounted: what is there is no news */
			for (int i = 0; i < cur.n; i++)
				ok = add(&m.listed, &cur.v[i]) && ok;
		free(m.seen.v);
		m.seen = cur;
		cur = (struct set){0};
	}
	if (all)
		left_out(&t);
	if (rstore_usage(dir, &used, &avail, &total) == 0) {
		int k = snprintf(u, sizeof u, "%" PRId64 " %" PRId64 " %" PRId64 "\n", used, avail, total);
		ok = replace(usage, u, (size_t)k, 0644) && ok;
	}
	if (ok && remember(state, &m))
		rc = 0;
out:;
	int e = errno;
	rstore_list_free(f, n > 0 ? n : 0);
	free(cur.v);
	free(m.listed.v);
	free(m.seen.v);
	free(m.temp.v);
	free(m.left.v);
	close(dir);
	errno = e;
	return rc;
}
