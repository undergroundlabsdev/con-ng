/* SPDX-License-Identifier: GPL-2.0-only */
/* accounts: see accounts.h. The model is console/internal/sysacct/sysacct.go and
 * console/cmd/con-consoled/rootpw.go (Go). */
#include "accounts.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include "crypt6.h"
#include "gojson.h"
#include "safefile.h"

/* ---- errors ---- */

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	if (err != NULL && errlen > 0) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return -1;
}

/* before, then s as Go's %q, then after. */
static int failq(char *err, size_t errlen, const char *before, const char *s, const char *after)
{
	struct buf b = {0};
	buf_adds(&b, before);
	go_quote(&b, s, strlen(s));
	buf_adds(&b, after);
	fail(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
	buf_free(&b);
	return -1;
}

static int fail_oom(char *err, size_t errlen)
{
	return fail(err, errlen, "cannot allocate memory");
}

/* ---- Go's helpers ---- */

/* Go's regexp ^\$[0-9a-z]+\$[^:\s]+$ (\s is RE2's [\t\n\f\r ]). */
static bool crypt_hash(const char *h)
{
	if (*h++ != '$')
		return false;
	const char *id = h;
	while ((*h >= '0' && *h <= '9') || (*h >= 'a' && *h <= 'z'))
		h++;
	if (h == id || *h++ != '$' || *h == '\0')
		return false;
	for (; *h; h++)
		if (strchr(":\t\n\f\r ", *h) != NULL)
			return false;
	return true;
}

/* strconv.Atoi with Go's 32-bit int (the SLC's ARM): 0 and *out; -1 for a syntax error, -2
 * for one out of range (strconv's order: the first bad digit, unless the value overflowed
 * before it). */
static int atoi32(const char *s, size_t n, int32_t *out)
{
	size_t i = 0;
	bool neg = false;
	if (n > 0 && (s[0] == '+' || s[0] == '-')) {
		neg = s[0] == '-';
		i = 1;
	}
	if (i == n)
		return -1;
	uint64_t v = 0;
	for (; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		v = v * 10 + (uint64_t)(s[i] - '0');
		if (v > UINT32_MAX)
			return -2;
	}
	if ((!neg && v > INT32_MAX) || (neg && v > (uint64_t)INT32_MAX + 1))
		return -2;
	*out = neg ? (int32_t)(0 - v) : (int32_t)v;
	return 0;
}

/* One line of an account file as bufio.Scanner (ScanLines) gives it, from *pos: its
 * start and length (a CR before the LF dropped). false at the end, or at a line Scanner
 * cannot hold (64 KiB or more), where Scanner stops (sysacct's records ignore the error). */
static bool scan_line(const char *s, size_t len, size_t *pos, const char **line, size_t *n)
{
	if (*pos >= len)
		return false;
	const char *nl = memchr(s + *pos, '\n', len - *pos);
	size_t e = nl ? (size_t)(nl - s) : len;
	if (e - *pos >= 65536)
		return false;
	*line = s + *pos;
	*n = e - *pos;
	if (*n > 0 && (*line)[*n - 1] == '\r')
		(*n)--;
	*pos = nl ? e + 1 : len;
	return true;
}

/* The fields of a line (strings.Split on ':'): their number; f[i] and fl[i] for the first
 * max of them. */
static int split_fields(const char *line, size_t n, const char **f, size_t *fl, int max)
{
	int k = 0;
	size_t start = 0;
	for (size_t i = 0; i <= n; i++)
		if (i == n || line[i] == ':') {
			if (k < max) {
				f[k] = line + start;
				fl[k] = i - start;
			}
			k++;
			start = i + 1;
		}
	return k;
}

static bool field_is(const char *f, size_t fl, const char *s)
{
	return fl == strlen(s) && memcmp(f, s, fl) == 0;
}

/* ---- the base files ---- */

struct text {
	char *p;
	size_t len;
};

/* os.ReadFile(filepath.Join(dir, name)). */
static int read_base(const char *dir, const char *name, struct text *t, char *err, size_t errlen)
{
	char path[PATH_MAX];
	safefile_join(path, sizeof path, dir, name);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return fail(err, errlen, "open %s: %s", path, safefile_errstr(errno));
	struct buf b = {0};
	char chunk[4096];
	for (;;) {
		ssize_t r = read(fd, chunk, sizeof chunk);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0) {
			int e = errno;
			close(fd);
			buf_free(&b);
			return fail(err, errlen, "read %s: %s", path, safefile_errstr(e));
		}
		if (r == 0)
			break;
		buf_add(&b, chunk, (size_t)r);
	}
	close(fd);
	buf_str(&b);
	if (b.oom) {
		buf_free(&b);
		return fail_oom(err, errlen);
	}
	t->p = b.p ? b.p : strdup("");
	t->len = b.len;
	return t->p ? 0 : fail_oom(err, errlen);
}

/* withNewline */
static void with_newline(struct buf *b, const struct text *t)
{
	buf_add(b, t->p, t->len);
	if (t->len > 0 && t->p[t->len - 1] != '\n')
		buf_adds(b, "\n");
}

/* gidOf: the group's gid, or -1 with Go's text. */
static int gid_of(const struct text *group, const char *name, int32_t *gid, char *err,
		  size_t errlen)
{
	size_t pos = 0, n;
	const char *line;
	while (scan_line(group->p, group->len, &pos, &line, &n)) {
		if (n == 0)
			continue;
		const char *f[3];
		size_t fl[3];
		int k = split_fields(line, n, f, fl, 3);
		if (field_is(f[0], fl[0], name) && k > 2) {
			int rc = atoi32(f[2], fl[2], gid);
			if (rc == 0)
				return 0;
			struct buf b = {0};
			buf_adds(&b, "strconv.Atoi: parsing ");
			go_quote_bytes(&b, f[2], fl[2]);
			buf_adds(&b, rc == -1 ? ": invalid syntax" : ": value out of range");
			fail(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
			buf_free(&b);
			return -1;
		}
	}
	return failq(err, errlen, "the unit has no group ", name, "");
}

/* wheelLine: one wheel line of four fields. Its members (the fourth field) in *members. */
static bool wheel_line(const struct text *group, const char **members, size_t *mlen)
{
	size_t pos = 0, n;
	const char *line;
	int found = 0;
	while (scan_line(group->p, group->len, &pos, &line, &n)) {
		if (n == 0)
			continue;
		const char *f[4];
		size_t fl[4];
		int k = split_fields(line, n, f, fl, 4);
		if (field_is(f[0], fl[0], "wheel")) {
			if (k != 4)
				return false;
			*members = f[3];
			*mlen = fl[3];
			found++;
		}
	}
	return found == 1;
}

static bool member_of(const char *members, size_t mlen, const char *name)
{
	size_t start = 0;
	for (size_t i = 0; i <= mlen; i++)
		if (i == mlen || members[i] == ',') {
			if (field_is(members + start, i - start, name))
				return true;
			start = i + 1;
		}
	return false;
}

/* The base passwd's names and uids (sysacct's names and uids). */
struct taken {
	char **names;
	int nnames;
	int32_t *uids;
	int nuids;
	bool oom;
};

static void taken_name(struct taken *t, const char *s, size_t n)
{
	char **nv = realloc(t->names, (size_t)(t->nnames + 1) * sizeof *nv);
	char *c = malloc(n + 1);
	if (nv == NULL || c == NULL) {
		if (nv)
			t->names = nv;
		free(c);
		t->oom = true;
		return;
	}
	memcpy(c, s, n);
	c[n] = '\0';
	t->names = nv;
	t->names[t->nnames++] = c;
}

static void taken_uid(struct taken *t, int32_t uid)
{
	int32_t *nv = realloc(t->uids, (size_t)(t->nuids + 1) * sizeof *nv);
	if (nv == NULL) {
		t->oom = true;
		return;
	}
	t->uids = nv;
	t->uids[t->nuids++] = uid;
}

static bool has_name(const struct taken *t, const char *s)
{
	for (int i = 0; i < t->nnames; i++)
		if (strcmp(t->names[i], s) == 0)
			return true;
	return false;
}

/* Whether s is among the first n names. */
static bool has_name_in(const struct taken *t, const char *s, int n)
{
	for (int i = 0; i < n; i++)
		if (strcmp(t->names[i], s) == 0)
			return true;
	return false;
}

static bool has_uid(const struct taken *t, int64_t uid)
{
	for (int i = 0; i < t->nuids; i++)
		if (t->uids[i] == uid)
			return true;
	return false;
}

static void taken_free(struct taken *t)
{
	for (int i = 0; i < t->nnames; i++)
		free(t->names[i]);
	free(t->names);
	free(t->uids);
}

/* withRoot: root's line in shadow (each line named root with more than two fields) gets
 * hash in its second field. */
static void with_root(struct buf *out, const char *s, size_t len, const char *hash, const char *day)
{
	if (hash == NULL || *hash == '\0') {
		buf_add(out, s, len);
		return;
	}
	size_t i = 0;
	while (i < len) {
		const char *nl = memchr(s + i, '\n', len - i);
		size_t e = nl ? (size_t)(nl - s) + 1 : len;
		const char *f[3];
		size_t fl[3];
		int k = split_fields(s + i, e - i, f, fl, 3);
		if (k > 2 && field_is(f[0], fl[0], "root")) {
			buf_add(out, s + i, fl[0] + 1);
			buf_adds(out, hash);
			const char *rest = f[2] - 1, *end = s + e;
			int colons = 0;
			for (const char *p = rest; p < end; p++)
				colons += *p == ':';
			if (*day != '\0' && nl && colons == 7 && nl[-1] == ':') { /* its last field is empty */
				buf_add(out, rest, (size_t)(nl - rest));
				buf_adds(out, day);
				buf_adds(out, "\n");
			} else {
				buf_add(out, rest, (size_t)(end - rest));
			}
		} else {
			buf_add(out, s + i, e - i);
		}
		i = e;
	}
}

/* withWheel: names added to each line that starts "wheel:". */
static void with_wheel(struct buf *out, const char *s, size_t len, const struct buf *names)
{
	if (names->len == 0) {
		buf_add(out, s, len);
		return;
	}
	size_t i = 0;
	while (i < len) {
		const char *nl = memchr(s + i, '\n', len - i);
		size_t e = nl ? (size_t)(nl - s) + 1 : len;
		if (e - i >= 6 && memcmp(s + i, "wheel:", 6) == 0) {
			size_t body = nl ? e - 1 - i : e - i;
			buf_add(out, s + i, body);
			if (s[i + body - 1] != ':')
				buf_adds(out, ",");
			buf_add(out, names->p, names->len);
			buf_adds(out, "\n");
		} else {
			buf_add(out, s + i, e - i);
		}
		i = e;
	}
}

/* ---- writing ---- */

/* os.MkdirAll(path, 0755). */
static int mkdir_all(const char *path, char *err, size_t errlen)
{
	struct stat st;
	if (stat(path, &st) == 0) {
		if (S_ISDIR(st.st_mode))
			return 0;
		return fail(err, errlen, "mkdir %s: %s", path, safefile_errstr(ENOTDIR));
	}
	char parent[PATH_MAX];
	size_t n = strlen(path);
	while (n > 0 && path[n - 1] == '/')
		n--;
	while (n > 0 && path[n - 1] != '/')
		n--;
	while (n > 1 && path[n - 1] == '/')
		n--;
	if (n > 0 && n < sizeof parent) {
		memcpy(parent, path, n);
		parent[n] = '\0';
		if (mkdir_all(parent, err, errlen) != 0)
			return -1;
	}
	if (mkdir(path, 0755) != 0) {
		int e = errno;
		if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode))
			return 0;
		return fail(err, errlen, "mkdir %s: %s", path, safefile_errstr(e));
	}
	return 0;
}

/* sysacct's replace: ".new-*" beside path, write, chmod, Sync, Close, os.Rename. */
static int replace(const char *path, const struct buf *b, mode_t mode, char *err, size_t errlen)
{
	if (b->oom)
		return fail_oom(err, errlen);
	return safefile_replace(path, ".new-", b->len ? b->p : "", b->len, mode, 0, err, errlen);
}

/* os.Remove: unlink, else rmdir (whose error counts unless it is "not a directory"). */
static int remove_entry(const char *path, char *err, size_t errlen)
{
	if (unlink(path) == 0)
		return 0;
	int e = errno;
	if (rmdir(path) == 0)
		return 0;
	if (errno != ENOTDIR)
		e = errno;
	return fail(err, errlen, "remove %s: %s", path, safefile_errstr(e));
}

/* Remove keys/ entries that are not a key file of one of the users (os.ReadDir's order). */
static int prune_keys(const char *dir, const char *const *keep, int nkeep, char *err,
		      size_t errlen)
{
	struct dirent **list;
	int n = scandir(dir, &list, NULL, alphasort);
	if (n < 0)
		return fail(err, errlen, "open %s: %s", dir, safefile_errstr(errno));
	int rc = 0;
	for (int i = 0; i < n; i++) {
		const char *name = list[i]->d_name;
		bool kept = strcmp(name, ".") == 0 || strcmp(name, "..") == 0;
		for (int k = 0; k < nkeep && !kept; k++)
			kept = strcmp(keep[k], name) == 0;
		if (!kept && rc == 0) {
			char path[PATH_MAX];
			safefile_join(path, sizeof path, dir, name);
			rc = remove_entry(path, err, errlen);
		}
		free(list[i]);
	}
	free(list);
	return rc;
}

static int by_number(const void *a, const void *b)
{
	const struct pushed_user *const *x = a, *const *y = b;
	return (int)(*x)->number - (int)(*y)->number;
}

/* The users that mothership gave (Go's second pass) onto pw, sh and wheel; own: how many of the names
 * taken are the unit's accounts. used[i] is the user whose keys are to be written, *nused of them. */
static void add_pushed(const struct accounts_opts *o, const struct user *users, int nusers, int own, int32_t gid,
		       struct taken *tk, struct buf *pw, struct buf *sh, struct buf *wheel,
		       const struct pushed_user **used, int *nused)
{
	const struct pushed_list *l = o->pushed;
	const struct pushed_user **by = calloc((size_t)l->n + 1, sizeof *by);
	if (by == NULL) {
		tk->oom = true;
		return;
	}
	for (int i = 0; i < l->n; i++)
		by[i] = &l->u[i];
	qsort(by, (size_t)l->n, sizeof *by, by_number);
	for (int i = 0; i < l->n; i++) {
		const struct pushed_user *u = by[i];
		const char *name = pushed_name(l, u), *hash = pushed_hash(l, u), *why = NULL;
		const int32_t uid = PUSHED_UID + u->number;
		bool local = false;
		for (int k = 0; k < nusers && !local; k++)
			local = strcmp(users[k].name, name) == 0;
		if (local)
			continue;
		if (has_name_in(tk, name, own) || users_reserved_name(name))
			why = "the name of one of the unit's own accounts";
		else if (has_name(tk, name))
			why = "the name is taken";
		else if (has_uid(tk, uid))
			why = "its uid is taken";
		if (why != NULL) {
			if (o->left_out_pushed != NULL)
				o->left_out_pushed(o->left_out_arg, name, why);
			continue;
		}
		taken_name(tk, name, strlen(name));
		taken_uid(tk, uid);
		/* "*" for one without a hash: an empty field would be no password at all */
		bool refused = o->store != NULL && store_refuses((struct store *)o->store, name);
		char id[PUSHED_ID_LEN + 1];
		pushed_id(u, id);
		const char *shell = ACCOUNTS_PORTS_SHELL;
		if (u->level == PUSHED_ADMIN && l->admins && !refused) {
			shell = "/bin/sh";
			buf_addf(wheel, "%s%s", wheel->len > 0 ? "," : "", name);
		}
		buf_addf(pw, "%s:x:%d:%d:mothership user %.16s:/var/empty:%s\n", name, (int)uid, (int)gid, id, shell);
		buf_addf(sh, "%s:%s::0:99999:7:::\n", name, refused || *hash == '\0' ? "*" : hash);
		if (u->nkeys > 0 && !refused)
			used[(*nused)++] = u;
	}
	free(by);
}

int accounts_write(const char *base_dir, const char *out_dir, const char *group,
		   const struct user *users, int nusers, const struct accounts_opts *o,
		   char *err, size_t errlen)
{
	static const struct accounts_opts none = {0};
	if (o == NULL)
		o = &none;
	const char *root_hash = o->root_hash ? o->root_hash : "";
	if (*root_hash != '\0' && strcmp(root_hash, "*") != 0 && !crypt_hash(root_hash))
		return fail(err, errlen, "root's password hash is not a crypt hash");

	struct text passwd = {0}, groupf = {0}, shadow = {0};
	struct taken tk = {0};
	struct buf pw = {0}, sh = {0}, gr = {0}, shadow_base = {0}, wheel = {0}, flag = {0};
	/* the users', then the device account's */
	struct buf *keys = calloc((size_t)nusers + 1, sizeof *keys);
	const int npushed = o->pushed != NULL ? o->pushed->n : 0;
	const char **keep = calloc((size_t)nusers + (size_t)npushed + 1, sizeof *keep);
	const struct pushed_user **given = calloc((size_t)npushed + 1, sizeof *given); /* those with keys */
	int ngiven = 0;
	int nkeep = 0, rc = -1;
	bool *left = calloc((size_t)nusers + 1, sizeof *left); /* the users left out */
	if (keys == NULL || keep == NULL || left == NULL || given == NULL) {
		fail_oom(err, errlen);
		goto out;
	}
	if (read_base(base_dir, "passwd", &passwd, err, errlen) != 0 ||
	    read_base(base_dir, "group", &groupf, err, errlen) != 0 ||
	    read_base(base_dir, "shadow", &shadow, err, errlen) != 0)
		goto out;
	int32_t gid;
	if (gid_of(&groupf, group, &gid, err, errlen) != 0)
		goto out;
	const char *members = "";
	size_t mlen = 0;
	if (!wheel_line(&groupf, &members, &mlen)) {
		fail(err, errlen, "the unit's group file has no proper wheel line (wheel:x:GID:MEMBERS)");
		goto out;
	}
	{
		size_t pos = 0, n;
		const char *line;
		while (scan_line(passwd.p, passwd.len, &pos, &line, &n)) {
			if (n == 0)
				continue;
			const char *f[3];
			size_t fl[3];
			int k = split_fields(line, n, f, fl, 3);
			taken_name(&tk, f[0], fl[0]);
			int32_t uid;
			if (k > 2 && atoi32(f[2], fl[2], &uid) == 0)
				taken_uid(&tk, uid);
		}
	}
	if (tk.oom) {
		fail_oom(err, errlen);
		goto out;
	}
	/* The Opengear's root: the base's root, if the base has one with uid 0. */
	bool base_root = has_name(&tk, "root");
	if (base_root) {
		size_t pos = 0, n;
		const char *line;
		base_root = false;
		while (scan_line(passwd.p, passwd.len, &pos, &line, &n)) {
			const char *f[3];
			size_t fl[3];
			int32_t uid;
			if (n > 0 && split_fields(line, n, f, fl, 3) > 2 && field_is(f[0], fl[0], "root") &&
			    atoi32(f[2], fl[2], &uid) == 0 && uid == 0)
				base_root = true;
		}
	}

	with_newline(&pw, &passwd);
	const struct accounts_recovery *rec = o->recovery;
	if (rec != NULL) {
		const char *h = rec->hash != NULL ? rec->hash : "";
		if (has_name(&tk, ACCOUNTS_RECOVERY) || has_uid(&tk, ACCOUNTS_RECOVERY_ID)) {
			fail(err, errlen, "the unit's own accounts already have \"%s\" or uid %d",
			     ACCOUNTS_RECOVERY, ACCOUNTS_RECOVERY_ID);
			goto out;
		}
		if (*h != '\0' && !crypt_hash(h)) {
			fail(err, errlen, "the recovery account's password hash is not a crypt hash");
			goto out;
		}
		taken_name(&tk, ACCOUNTS_RECOVERY, strlen(ACCOUNTS_RECOVERY));
		taken_uid(&tk, ACCOUNTS_RECOVERY_ID);
		buf_addf(&pw, "%s:x:%d:%d:recovery TFTP store:/files:/bin/con-recovery-shell\n",
			 ACCOUNTS_RECOVERY, ACCOUNTS_RECOVERY_ID, ACCOUNTS_RECOVERY_ID);
		buf_addf(&sh, "%s:%s::0:99999:7:::\n", ACCOUNTS_RECOVERY, *h != '\0' ? h : "*");
		for (int k = 0; k < rec->nkeys; k++) {
			if (strpbrk(rec->keys[k], "\r\n") != NULL) {
				failq(err, errlen, "user ", ACCOUNTS_RECOVERY, " has a key that spans lines");
				goto out;
			}
			buf_adds(&keys[nusers], rec->keys[k]);
			buf_adds(&keys[nusers], "\n");
		}
		if (rec->nkeys > 0)
			keep[nkeep++] = ACCOUNTS_RECOVERY;
	}
	const char *root_line_hash = root_hash;
	char root_day[24] = "";
	const int nown = tk.nnames; /* the unit's; those of users come after them */
	for (int i = 0; i < nusers; i++) {
		const struct user *u = &users[i];
		bool sys_root = o->root_is_user && base_root && strcmp(u->name, "root") == 0 &&
				u->uid == 0;
		if (!sys_root && has_name_in(&tk, u->name, nown)) {
			left[i] = true;
			if (o->left_out != NULL)
				o->left_out(o->left_out_arg, u->name);
			continue;
		}
		if (!users_valid_name(u->name)) {
			failq(err, errlen, "", u->name, " cannot be a system account name");
			goto out;
		}
		if (!sys_root) {
			if (has_name(&tk, u->name)) {
				failq(err, errlen, "user ", u->name, " has the name of one of the unit's own accounts");
				goto out;
			}
			if (u->uid < USERS_FIRST_UID) {
				struct buf b = {0};
				buf_adds(&b, "user ");
				go_quote(&b, u->name, strlen(u->name));
				buf_addf(&b, " has uid %u, below %d", u->uid, USERS_FIRST_UID);
				fail(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
				buf_free(&b);
				goto out;
			}
			if (has_uid(&tk, u->uid)) {
				struct buf b = {0};
				buf_adds(&b, "user ");
				go_quote(&b, u->name, strlen(u->name));
				buf_addf(&b, " has uid %u, which is taken", u->uid);
				fail(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
				buf_free(&b);
				goto out;
			}
		}
		if (u->hash[0] == '\0' || strpbrk(u->hash, ":\n") != NULL) {
			failq(err, errlen, "user ", u->name, " has a password hash that cannot go in shadow");
			goto out;
		}
		taken_name(&tk, u->name, strlen(u->name));
		taken_uid(&tk, (int32_t)u->uid);
		if (tk.oom) {
			fail_oom(err, errlen);
			goto out;
		}
		const char *hash = u->must_change || u->refused || (sys_root && o->root_closed) ? "*" : u->hash;
		int64_t last = o->store != NULL ? store_last_day(o->store, u) : 0;
		char day[24] = "";
		if (last > 0)
			snprintf(day, sizeof day, "%lld", (long long)last);
		if (sys_root) {
			memcpy(root_day, day, sizeof day);
			/* root's own lines are the base's: its shadow line takes the hash */
			root_line_hash = hash;
			if (!member_of(members, mlen, "root")) {
				if (wheel.len)
					buf_adds(&wheel, ",");
				buf_adds(&wheel, "root");
			}
		} else {
			const char *shell = ACCOUNTS_PORTS_SHELL;
			if (u->role == ROLE_ADMIN && !u->must_change && !u->refused) {
				shell = "/bin/sh";
				if (wheel.len)
					buf_adds(&wheel, ",");
				buf_adds(&wheel, u->name);
			}
			buf_addf(&pw, "%s:x:%u:%d:console user:/var/empty:%s\n", u->name, u->uid,
				 (int)gid, shell);
			buf_addf(&sh, "%s:%s::0:99999:7:::%s\n", u->name, hash, day);
		}
		if (u->nkeys > 0 && !u->refused) {
			for (int k = 0; k < u->nkeys; k++) {
				if (strpbrk(u->keys[k], "\r\n") != NULL) {
					failq(err, errlen, "user ", u->name, " has a key that spans lines");
					goto out;
				}
				buf_adds(&keys[i], u->keys[k]);
				buf_adds(&keys[i], "\n");
			}
			keep[nkeep++] = u->name;
		}
	}
	if (npushed > 0) {
		add_pushed(o, users, nusers, nown, gid, &tk, &pw, &sh, &wheel, given, &ngiven);
		for (int i = 0; i < ngiven; i++)
			keep[nkeep++] = pushed_name(o->pushed, given[i]);
		if (tk.oom) {
			fail_oom(err, errlen);
			goto out;
		}
	}
	with_newline(&shadow_base, &shadow);
	{
		struct buf full = {0};
		with_root(&full, shadow_base.p ? shadow_base.p : "", shadow_base.len, root_line_hash, root_day);
		buf_add(&full, sh.p ? sh.p : "", sh.len);
		buf_free(&sh);
		sh = full;
	}
	{
		struct buf g = {0};
		with_newline(&g, &groupf);
		with_wheel(&gr, g.p ? g.p : "", g.len, &wheel);
		buf_free(&g);
	}
	const char *member = o->store_member != NULL ? o->store_member : "";
	if (rec != NULL || *member != '\0')
		buf_addf(&gr, "%s:x:%d:%s\n", ACCOUNTS_RECOVERY, ACCOUNTS_RECOVERY_ID, member);

	char key_dir[PATH_MAX], path[PATH_MAX];
	safefile_join(key_dir, sizeof key_dir, out_dir, "keys");
	if (mkdir_all(key_dir, err, errlen) != 0)
		goto out;
	for (int i = 0; i < nusers; i++) {
		if (users[i].nkeys == 0 || users[i].refused || left[i])
			continue;
		safefile_join(path, sizeof path, key_dir, users[i].name);
		if (replace(path, &keys[i], 0644, err, errlen) != 0)
			goto out;
	}
	for (int i = 0; i < ngiven; i++) {
		struct buf k = {0};
		for (int n = 0; n < given[i]->nkeys; n++)
			buf_addf(&k, "%s\n", pushed_key(o->pushed, given[i], n));
		safefile_join(path, sizeof path, key_dir, pushed_name(o->pushed, given[i]));
		int r = replace(path, &k, 0644, err, errlen);
		buf_free(&k);
		if (r != 0)
			goto out;
	}
	if (rec != NULL && rec->nkeys > 0) {
		safefile_join(path, sizeof path, key_dir, ACCOUNTS_RECOVERY);
		if (replace(path, &keys[nusers], 0644, err, errlen) != 0)
			goto out;
	}
	if (prune_keys(key_dir, keep, nkeep, err, errlen) != 0)
		goto out;
	safefile_join(path, sizeof path, out_dir, "shadow");
	if (replace(path, &sh, 0600, err, errlen) != 0)
		goto out;
	buf_adds(&flag, o->ssh_passwords ? "yes\n" : "no\n");
	safefile_join(path, sizeof path, out_dir, "ssh-passwords");
	if (replace(path, &flag, 0644, err, errlen) != 0)
		goto out;
	safefile_join(path, sizeof path, out_dir, "group");
	if (replace(path, &gr, 0644, err, errlen) != 0)
		goto out;
	safefile_join(path, sizeof path, out_dir, "passwd");
	if (replace(path, &pw, 0644, err, errlen) != 0)
		goto out;
	rc = 0;
out:
	free(passwd.p);
	free(groupf.p);
	free(shadow.p);
	taken_free(&tk);
	for (int i = 0; keys != NULL && i <= nusers; i++)
		buf_free(&keys[i]);
	free(keys);
	free(keep);
	free(given);
	free(left);
	if (sh.p)
		explicit_bzero(sh.p, sh.cap);
	buf_free(&pw);
	buf_free(&sh);
	buf_free(&gr);
	buf_free(&shadow_base);
	buf_free(&wheel);
	buf_free(&flag);
	return rc;
}

/* ---- root's hash file ---- */

static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* newRootHash: a random password (36 bytes, base64 without padding: 48 characters), its
 * hash kept at path; the password forgotten. */
static int new_root_hash(const char *path, char out[128], char *err, size_t errlen)
{
	unsigned char secret[36];
	char pw[49];
	size_t got = 0;
	while (got < sizeof secret) {
		ssize_t r = getrandom(secret + got, sizeof secret - got, 0);
		if (r < 0 && errno == EINTR)
			continue;
		if (r < 0)
			return fail(err, errlen, "%s", safefile_errstr(errno));
		got += (size_t)r;
	}
	for (size_t i = 0, o = 0; i < sizeof secret; i += 3) {
		unsigned v = (unsigned)secret[i] << 16 | (unsigned)secret[i + 1] << 8 | secret[i + 2];
		pw[o++] = b64[v >> 18 & 63];
		pw[o++] = b64[v >> 12 & 63];
		pw[o++] = b64[v >> 6 & 63];
		pw[o++] = b64[v & 63];
	}
	pw[48] = '\0';
	explicit_bzero(secret, sizeof secret);
	int rc = crypt6_hash(pw, out);
	int e = errno;
	explicit_bzero(pw, sizeof pw);
	if (rc != 0)
		return fail(err, errlen, "%s", safefile_errstr(e));
	char line[130];
	snprintf(line, sizeof line, "%s\n", out);
	return safefile_replace(path, ".root-hash-", line, strlen(line), 0600, SAFEFILE_SYNC_DIR,
				err, errlen);
}

char *accounts_root_hash(const char *path, char *note, size_t notelen)
{
	char *data;
	size_t len;
	char rerr[1024];
	if (note && notelen)
		note[0] = '\0';
	int rc = safefile_read(path, ACCOUNTS_ROOT_HASH_MAX, &data, &len, rerr, sizeof rerr);
	if (rc == 0) {
		/* strings.TrimSpace */
		size_t s = 0, e = len;
		while (s < e) {
			size_t sz;
			int32_t r = go_utf8_rune((const unsigned char *)data + s, e - s, &sz);
			if (!go_is_space(r))
				break;
			s += sz;
		}
		size_t last = s;
		for (size_t i = s; i < e;) {
			size_t sz;
			int32_t r = go_utf8_rune((const unsigned char *)data + i, e - i, &sz);
			i += sz;
			if (!go_is_space(r))
				last = i;
		}
		data[last] = '\0';
		bool ok = memchr(data + s, '\0', last - s) == NULL && crypt_hash(data + s);
		if (ok) {
			char *h = strdup(data + s);
			free(data);
			return h;
		}
		free(data);
		if (note)
			snprintf(note, notelen,
				 "root's password hash %s held no hash: another random password was made", path);
	} else {
		struct stat st;
		if (lstat(path, &st) == 0 || errno != ENOENT) {
			if (note)
				snprintf(note, notelen,
					 "root's password hash %s cannot be used (%s): root takes no password",
					 path, rerr);
			return strdup("*");
		}
	}
	char h[128], werr[1024];
	if (new_root_hash(path, h, werr, sizeof werr) != 0) {
		if (note)
			snprintf(note, notelen,
				 "root's password could not be made (%s): root takes no password", werr);
		return strdup("*");
	}
	return strdup(h);
}
