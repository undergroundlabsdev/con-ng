/* SPDX-License-Identifier: GPL-2.0-only */
/* users: see users.h. The model is console/internal/auth/store.go. */
#include "users.h"

#include "audit.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "crypt6.h"
#include "gojson.h"
#include "safefile.h"
#include "syslabel.h"

/* The unit's own accounts, those of every make (backups move between them): a user of the
 * service cannot have one of these names. The same list is in console/internal/auth/store.go;
 * tests/test_reserved_names.sh compares both with the accounts the images have. */
static const char *const system_names[] = {"root", "uplink", "lighttpd", "daemon", "bin", "sys", "sync", "mail",
					   "www-data", "operator", "nobody", "sshd", "consoled",
					   "recovery", /* the recovery store's device account */
					   "con-neigh", /* sends LLDP and CDP (con-announce; the SLC's con-neighbours) */
					   "condev",    /* the SLC's con-devtls: the systems' screens */
					   "conproxy",  /* con-proxyd's: the systems' ports */
					   "condial"};  /* con-proxydial's: the devices behind them */

/* A hash to spend the same time on when the name is unknown (Go makes one at first use; any
 * hash of the same rounds does): "decoy", made by the Go code. */
static const char decoy_hash[] =
	"$6$rounds=2500$kgyrf.PGD/ksstHY$2njhokXDgSC//qrAMUynxaZS6Xh74WW.3EicvMzCa750SpbyZCFt3lNLsvo1GRV.KQFlAYrFzquxdgEWk00Wy0";

#define NAME_TEXT "cannot be a user name (lower-case letters, digits, _ and -, starting with a letter or _, at most 32)"
#define OWN_ACCOUNT_TEXT "is one of the unit's own accounts and cannot be a user"
#define ROOT_ENTRY_TEXT "is not a valid entry: root is the system's own account (a user only with -root-is-user)"

const char *level_name(enum level l)
{
	static const char *const names[] = {"none", "watch", "use", "manage"};
	return (unsigned)l <= LEVEL_MANAGE ? names[l] : "?";
}

const char *role_name(enum role r)
{
	return r == ROLE_ADMIN ? "admin" : "user";
}

/* The level a system is given with, LEVEL_NONE for none of the known. */
static enum level system_level(const char *name)
{
	for (int l = LEVEL_WATCH; l <= LEVEL_MANAGE; l++)
		if (strcmp(name, level_name((enum level)l)) == 0)
			return (enum level)l;
	return LEVEL_NONE;
}

enum level user_access(const struct user *u, int n)
{
	if (n >= SYS_FIRST) {
		char key[16];
		snprintf(key, sizeof key, "%d", n);
		if (u->role == ROLE_ADMIN)
			return LEVEL_MANAGE;
		if (usb_is(n))
			return (enum level)u->usb[n - USB_FIRST];
		for (int i = 0; sys_is(n) && i < u->nsystems; i++)
			if (strcmp(u->systems[i].key, key) == 0)
				return system_level(u->systems[i].value);
		return LEVEL_NONE;
	}
	if (u->role == ROLE_ADMIN || portset_has(&u->manage, n))
		return LEVEL_MANAGE;
	if (u->use_all || portset_has(&u->use, n))
		return LEVEL_USE;
	if (portset_has(&u->watch, n))
		return LEVEL_WATCH;
	return LEVEL_NONE;
}

static bool valid_name_n(const char *name, size_t n)
{
	if (n < 1 || n > 32)
		return false;
	if (!(name[0] >= 'a' && name[0] <= 'z') && name[0] != '_')
		return false;
	for (size_t i = 1; i < n; i++) {
		char c = name[i];
		if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '_' && c != '-')
			return false;
	}
	return true;
}

bool users_valid_name(const char *name)
{
	return valid_name_n(name, strlen(name));
}

bool users_reserved_name(const char *name)
{
	for (size_t i = 0; i < sizeof system_names / sizeof system_names[0]; i++)
		if (strcmp(name, system_names[i]) == 0)
			return true;
	return false;
}

static bool system_name(const struct store *s, const char *name)
{
	return !(s->opts.root_is_user && strcmp(name, "root") == 0) && users_reserved_name(name);
}

/* The names in this unit's own passwd, each ended by a NUL (Go's unitAccounts). */
static char *unit_accounts;
static size_t unit_accounts_len;

void users_set_accounts_base(const char *dir)
{
	free(unit_accounts);
	unit_accounts = NULL;
	unit_accounts_len = 0;
	if (dir == NULL || dir[0] == '\0')
		return;
	char path[PATH_MAX], *line = NULL;
	size_t cap = 0;
	safefile_join(path, sizeof path, dir, "passwd");
	FILE *f = fopen(path, "re");
	struct buf b = {0};
	while (f != NULL && getline(&line, &cap, f) != -1) {
		size_t n = strcspn(line, ":\r\n");
		if (n > 0) {
			buf_add(&b, line, n);
			buf_add(&b, "", 1);
		}
	}
	if (f != NULL)
		fclose(f);
	free(line);
	if (b.oom) {
		buf_free(&b);
		return;
	}
	unit_accounts = b.p;
	unit_accounts_len = b.len;
}

static bool is_system_root(const struct store *s, const struct user *u);

bool store_left_out(const struct store *s, const struct user *u)
{
	for (size_t i = 0; i < unit_accounts_len; i += strlen(unit_accounts + i) + 1)
		if (strcmp(unit_accounts + i, u->name) == 0)
			return !is_system_root(s, u);
	return false;
}

void users_left_out_text(const char *name, char *out, size_t len)
{
	snprintf(out, len, "user \"%s\" has the name of one of the unit's own accounts and cannot log in by SSH or at the serial console, only to the web UI: make a user with another name in its place, then delete this one", name);
}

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

/* before, then s (len bytes) as Go's %q, then after. */
static int failq(char *err, size_t errlen, const char *before, const char *s, size_t len,
		 const char *after)
{
	struct buf b = {0};
	buf_adds(&b, before);
	go_quote(&b, s, len);
	buf_adds(&b, after);
	fail(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
	buf_free(&b);
	return -1;
}

static int fail_oom(char *err, size_t errlen)
{
	errno = ENOMEM;
	return fail(err, errlen, "cannot allocate memory");
}

/* The most of a list of refused logins that is read. */
#define REFUSED_MAX ((size_t)65536)

/* ---- users in memory ---- */

static void systems_free_(struct user *u)
{
	for (int i = 0; i < u->nsystems; i++) {
		free((char *)u->systems[i].key);
		free((char *)u->systems[i].value);
	}
	free(u->systems);
	u->systems = NULL;
	u->nsystems = 0;
}

/* A USB console's number, as a grant's key has it. */
static bool usb_key(const char *key)
{
	char num[16];
	int n = atoi(key);
	snprintf(num, sizeof num, "%d", n);
	return usb_is(n) && strcmp(num, key) == 0;
}

/* u given copies of the n systems at g (what u held is not freed); -1: no memory. */
static int systems_copy(struct user *u, const struct gjd_pair *g, int n)
{
	u->systems = NULL;
	u->nsystems = 0;
	if (n == 0)
		return 0;
	if ((u->systems = calloc((size_t)n, sizeof *g)) == NULL)
		return -1;
	u->nsystems = n;
	for (int i = 0; i < n; i++)
		if ((u->systems[i].key = strdup(g[i].key)) == NULL ||
		    (u->systems[i].value = strdup(g[i].value)) == NULL) {
			systems_free_(u);
			return -1;
		}
	return 0;
}

static void keys_free(struct user *u)
{
	for (int i = 0; i < u->nkeys; i++)
		free(u->keys[i]);
	free(u->keys);
	u->keys = NULL;
	u->nkeys = 0;
}

static void old_free(struct user *u)
{
	for (int i = 0; i < u->nold; i++) {
		explicit_bzero(u->old[i], strlen(u->old[i]));
		free(u->old[i]);
	}
	free(u->old);
	u->old = NULL;
	u->nold = 0;
}

static void user_free(struct user *u)
{
	systems_free_(u);
	keys_free(u);
	old_free(u);
}

static void users_free(struct user *list, int n)
{
	for (int i = 0; i < n; i++)
		user_free(&list[i]);
	free(list);
}

/* A copy of src with keys of its own. */
static int user_copy(struct user *dst, const struct user *src)
{
	*dst = *src;
	dst->keys = dst->old = NULL;
	dst->nkeys = dst->nold = 0;
	if (systems_copy(dst, src->systems, src->nsystems) != 0)
		return -1;
	if (src->nold > 0 && (dst->old = calloc((size_t)src->nold, sizeof *dst->old)) == NULL)
		goto oom;
	for (; dst->nold < src->nold; dst->nold++)
		if ((dst->old[dst->nold] = strdup(src->old[dst->nold])) == NULL)
			goto oom;
	if (src->nkeys == 0)
		return 0;
	dst->keys = calloc((size_t)src->nkeys, sizeof *dst->keys);
	if (dst->keys == NULL)
		goto oom;
	for (int i = 0; i < src->nkeys; i++) {
		dst->keys[i] = strdup(src->keys[i]);
		if (dst->keys[i] == NULL) {
			dst->nkeys = i;
			goto oom;
		}
	}
	dst->nkeys = src->nkeys;
	return 0;
oom:
	user_free(dst);
	return -1;
}

static int find(const struct store *s, const char *name)
{
	int lo = 0, hi = s->nusers;
	while (lo < hi) {
		int mid = lo + (hi - lo) / 2;
		int c = strcmp(name, s->users[mid].name);
		if (c == 0)
			return mid;
		if (c < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	return -1;
}

static int cmp_users(const void *a, const void *b)
{
	return strcmp(((const struct user *)a)->name, ((const struct user *)b)->name);
}

/* Go's lastAdmin: 0, or -1 with why the administrator at idx is kept. An administrator left
 * out of the system accounts goes once there is another, and does not stand in for one. */
static int last_admin(const struct store *s, int idx, const char *stays, char *err, size_t errlen)
{
	const struct user *me = &s->users[idx];
	const char *left = NULL;
	if (me->role != ROLE_ADMIN)
		return 0;
	for (int i = 0; i < s->nusers; i++) {
		if (i == idx || s->users[i].role != ROLE_ADMIN)
			continue;
		if (!store_left_out(s, &s->users[i]) || store_left_out(s, me))
			return 0;
		left = s->users[i].name;
	}
	if (left != NULL)
		return fail(err, errlen, "%s is the last administrator who can log in by SSH and at the serial console and %s (%s has the name of one of the unit's own accounts)", me->name, stays, left);
	return fail(err, errlen, "%s is the last administrator and %s", me->name, stays);
}

/* Go's int on the SLC: 32 bits, wrapping. */
static int32_t add32(int32_t a, int32_t b)
{
	return (int32_t)((uint32_t)a + (uint32_t)b);
}

/* ---- ports ---- */

static int cmp_i64(const void *a, const void *b)
{
	int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
	return x < y ? -1 : x > y;
}

/* Go's cleanPorts: the list checked (in sorted order, so the first error is Go's); its set. */
static int clean_ports(const int64_t *ports, int n, struct portset *set, char *err, size_t errlen)
{
	int64_t small[USERS_MAX_PORTS + 1], *v = small;
	set->bits = 0;
	if (n == 0)
		return 0;
	if ((size_t)n > sizeof small / sizeof small[0]) {
		v = malloc((size_t)n * sizeof *v);
		if (v == NULL)
			return fail_oom(err, errlen);
	}
	memcpy(v, ports, (size_t)n * sizeof *v);
	qsort(v, (size_t)n, sizeof *v, cmp_i64);
	int rc = 0;
	for (int i = 0; i < n; i++) {
		if (v[i] < 1 || v[i] > USERS_MAX_PORTS) {
			rc = fail(err, errlen, "there is no port %lld", (long long)v[i]);
			break;
		}
		if (i > 0 && v[i - 1] == v[i]) {
			rc = fail(err, errlen, "port %lld is there twice", (long long)v[i]);
			break;
		}
		set->bits |= (uint64_t)1 << v[i];
	}
	if (v != small)
		free(v);
	return rc;
}

/* ---- SSH keys ---- */

static int b64val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

/* Go's base64.StdEncoding.DecodeString (no white space can reach it here). The decoded
 * length, or -1. */
static long b64decode(const char *s, size_t n, unsigned char *out, size_t outcap)
{
	size_t o = 0;
	if (n % 4 != 0)
		return -1;
	for (size_t i = 0; i < n; i += 4) {
		int v[4], pad = 0;
		for (int j = 0; j < 4; j++) {
			unsigned char c = (unsigned char)s[i + j];
			if (c == '=' && i + 4 == n && j >= 2) {
				pad++;
				v[j] = 0;
				continue;
			}
			if (pad > 0)
				return -1; /* a character after '=' */
			v[j] = b64val(c);
			if (v[j] < 0)
				return -1;
		}
		unsigned w = (unsigned)v[0] << 18 | (unsigned)v[1] << 12 | (unsigned)v[2] << 6 | (unsigned)v[3];
		unsigned char t[3] = {(unsigned char)(w >> 16), (unsigned char)(w >> 8), (unsigned char)w};
		for (int j = 0; j < 3 - pad; j++) {
			if (o >= outcap)
				return -1;
			out[o++] = t[j];
		}
	}
	return (long)o;
}

int users_clean_key(const char *line, char **out, char *err, size_t errlen)
{
	const unsigned char *p = (const unsigned char *)line;
	size_t n = strlen(line);
	*out = NULL;
	for (size_t i = 0; i < n;) {
		size_t w;
		int32_t r = go_decode_rune(p + i, n - i, &w);
		if ((w == 1 && r < 0x20) || r == 0x7F)
			return fail(err, errlen, "an SSH key line holds a control character");
		i += w;
	}
	/* strings.Fields: split on Unicode white space. */
	struct buf joined = {0};
	size_t starts[3] = {0}, lens[3] = {0};
	int nf = 0;
	for (size_t i = 0; i < n;) {
		size_t w;
		int32_t r = go_decode_rune(p + i, n - i, &w);
		if (go_is_space(r)) {
			i += w;
			continue;
		}
		size_t start = i;
		while (i < n) {
			r = go_decode_rune(p + i, n - i, &w);
			if (go_is_space(r))
				break;
			i += w;
		}
		if (nf < 3) {
			starts[nf] = start;
			lens[nf] = i - start;
		}
		nf++;
		if (joined.len > 0)
			buf_add(&joined, " ", 1);
		buf_add(&joined, line + start, i - start);
	}
	int rc = -1;
	if (nf < 2) {
		fail(err, errlen, "an SSH key line is the key type, the key, and perhaps a comment");
		goto out;
	}
	if (lens[0] != 11 || memcmp(line + starts[0], "ssh-ed25519", 11) != 0) {
		failq(err, errlen, "an SSH key must be of type ssh-ed25519 (the only one the unit takes), without options; this one starts ",
		      line + starts[0], lens[0], "");
		goto out;
	}
	unsigned char blob[64];
	static const unsigned char want[19] = {0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5',
					       '5', '1', '9', 0, 0, 0, 32};
	long bn = b64decode(line + starts[1], lens[1], blob, sizeof blob);
	if (bn != 51 || memcmp(blob, want, sizeof want) != 0) {
		fail(err, errlen, "the key itself is not an ssh-ed25519 public key");
		goto out;
	}
	if (joined.oom) {
		fail_oom(err, errlen);
		goto out;
	}
	/* Kept as Go's encoder would write it (an invalid UTF-8 byte in the comment as U+FFFD). */
	size_t cl;
	*out = gj_utf8_clean(joined.p, joined.len, &cl);
	if (*out == NULL) {
		fail_oom(err, errlen);
		goto out;
	}
	rc = 0;
out:
	buf_free(&joined);
	return rc;
}

/* Clean every key into a new array (*out, n of them; NULL when n is 0). */
static int clean_keys(const char *const *keys, int n, char ***out, char *err, size_t errlen)
{
	*out = NULL;
	if (n <= 0)
		return 0;
	char **k = calloc((size_t)n, sizeof *k);
	if (k == NULL)
		return fail_oom(err, errlen);
	for (int i = 0; i < n; i++) {
		if (users_clean_key(keys[i], &k[i], err, errlen) != 0) {
			for (int j = 0; j < i; j++)
				free(k[j]);
			free(k);
			return -1;
		}
	}
	*out = k;
	return 0;
}

/* ---- passwords ---- */

static int hash_password(const char *pw, char out[128], char *err, size_t errlen)
{
	if (pw[0] == '\0')
		return fail(err, errlen, "the password is empty");
	if (strlen(pw) > CRYPT6_MAX_PASSWORD)
		return fail(err, errlen, "the password is too long");
	if (crypt6_hash(pw, out) != 0)
		return fail(err, errlen, "%s", safefile_errstr(errno));
	return 0;
}

/* ---- reading the file ---- */

/* What Go's json.Unmarshal makes of the file (storeFile), before any check. Strings point
 * into the parsed document. */
struct fstr {
	const char *s;
	size_t len;
};

struct fints {
	int64_t *v;
	int n;
	bool nil;
};

struct fstrs {
	struct fstr *v;
	int n;
	bool nil;
};

struct fuser {
	struct fstr name, hash, role;
	int64_t uid;
	struct fstrs keys;
	bool must_change;
	struct fints ports, watch, manage;
	struct gjd_map systems;
	int64_t set, seen;
	struct fstrs old;
};

struct ffile {
	struct fuser *users;
	int n;
	int64_t next_uid;
	bool no_pw, has_policy;
	struct pwpolicy policy;
};

static void fuser_free(struct fuser *u)
{
	free(u->keys.v);
	free(u->ports.v);
	free(u->watch.v);
	free(u->manage.v);
	free(u->systems.v);
	free(u->old.v);
}

static void fuser_init(struct fuser *u)
{
	memset(u, 0, sizeof *u);
	u->name.s = u->hash.s = u->role.s = "";
	u->keys.nil = u->ports.nil = u->watch.nil = u->manage.nil = u->old.nil = true;
}

#define ROOT_TYPE "storeFile"

/* path.key (the file's own member name); cut short if very long (an error text). */
static void sub_path(char *out, size_t outlen, const char *path, const char *key)
{
	int n = path == NULL || path[0] == '\0' ? snprintf(out, outlen, "%s", key)
						: snprintf(out, outlen, "%s.%s", path, key);
	if (n < 0)
		out[0] = '\0';
}

/* path.index */
static void index_path(char *out, size_t outlen, const char *path, int i)
{
	if (snprintf(out, outlen, "%s.%d", path, i) < 0)
		out[0] = '\0';
}

static int dec_string(const struct gj *v, struct fstr *out, const char *path, bool in_array,
		      char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_STRING) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, in_array, "string");
		return -1;
	}
	out->s = v->s;
	out->len = v->len;
	return 0;
}

static int dec_int(const struct gj *v, int64_t *out, const char *path, bool in_array, char *err,
		   size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_NUMBER || gj_int(v, INT32_MIN, INT32_MAX, out) != 0) {
		gj_type_error(err, errlen, v, true, ROOT_TYPE, path, in_array, "int");
		return -1;
	}
	return 0;
}

static int dec_int64(const struct gj *v, int64_t *out, const char *path, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_NUMBER || gj_int(v, INT64_MIN, INT64_MAX, out) != 0) {
		gj_type_error(err, errlen, v, true, ROOT_TYPE, path, false, "int64");
		return -1;
	}
	return 0;
}

static int dec_bool(const struct gj *v, bool *out, const char *path, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_TRUE && v->type != GJ_FALSE) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, false, "bool");
		return -1;
	}
	*out = v->type == GJ_TRUE;
	return 0;
}

static int count_members(const struct gj *v)
{
	int n = 0;
	for (const struct gj *m = v->child; m; m = m->next)
		n++;
	return n;
}

/* A JSON array into a slice, as Go's v1 decoder: null makes it nil; an array is decoded into
 * the elements already there (an element's null keeps its value), then cut to its length. */
static int dec_ints(const struct gj *v, struct fints *f, const char *path, char *err,
		    size_t errlen)
{
	if (v->type == GJ_NULL) {
		free(f->v);
		*f = (struct fints){NULL, 0, true};
		return 0;
	}
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, false, "[]int");
		return -1;
	}
	int m = count_members(v);
	if (m > f->n) {
		int64_t *nv = realloc(f->v, (size_t)m * sizeof *nv);
		if (nv == NULL)
			return fail_oom(err, errlen);
		memset(nv + f->n, 0, (size_t)(m - f->n) * sizeof *nv);
		f->v = nv;
	}
	f->n = m;
	f->nil = false;
	int i = 0;
	for (const struct gj *e = v->child; e; e = e->next, i++) {
		char p[1024];
		index_path(p, sizeof p, path, i);
		if (dec_int(e, &f->v[i], p, true, err, errlen) != 0)
			return -1;
	}
	return 0;
}

static int dec_strs(const struct gj *v, struct fstrs *f, const char *path, char *err,
		    size_t errlen)
{
	if (v->type == GJ_NULL) {
		free(f->v);
		*f = (struct fstrs){NULL, 0, true};
		return 0;
	}
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, false, "[]string");
		return -1;
	}
	int m = count_members(v);
	if (m > f->n) {
		struct fstr *nv = realloc(f->v, (size_t)m * sizeof *nv);
		if (nv == NULL)
			return fail_oom(err, errlen);
		for (int i = f->n; i < m; i++)
			nv[i] = (struct fstr){"", 0};
		f->v = nv;
	}
	f->n = m;
	f->nil = false;
	int i = 0;
	for (const struct gj *e = v->child; e; e = e->next, i++) {
		char p[1024];
		index_path(p, sizeof p, path, i);
		if (dec_string(e, &f->v[i], p, true, err, errlen) != 0)
			return -1;
	}
	return 0;
}

static int dec_user(const struct gj *v, struct fuser *u, const char *path, char *err,
		    size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, true, "auth.User");
		return -1;
	}
	for (const struct gj *m = v->child; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		int rc = 0;
		if (gj_field(m, "name"))
			rc = dec_string(m, &u->name, p, false, err, errlen);
		else if (gj_field(m, "hash"))
			rc = dec_string(m, &u->hash, p, false, err, errlen);
		else if (gj_field(m, "role"))
			rc = dec_string(m, &u->role, p, false, err, errlen);
		else if (gj_field(m, "uid"))
			rc = dec_int(m, &u->uid, p, false, err, errlen);
		else if (gj_field(m, "keys"))
			rc = dec_strs(m, &u->keys, p, err, errlen);
		else if (gj_field(m, "must_change"))
			rc = dec_bool(m, &u->must_change, p, err, errlen);
		else if (gj_field(m, "ports"))
			rc = dec_ints(m, &u->ports, p, err, errlen);
		else if (gj_field(m, "watch"))
			rc = dec_ints(m, &u->watch, p, err, errlen);
		else if (gj_field(m, "manage"))
			rc = dec_ints(m, &u->manage, p, err, errlen);
		else if (gj_field(m, "systems")) {
			if (m->type == GJ_NULL) {
				free(u->systems.v);
				u->systems = (struct gjd_map){0};
			} else {
				rc = gjd_map(m, &u->systems, ROOT_TYPE, p, err, errlen);
			}
		} else if (gj_field(m, "password_set"))
			rc = dec_int64(m, &u->set, p, err, errlen);
		else if (gj_field(m, "old_hashes"))
			rc = dec_strs(m, &u->old, p, err, errlen);
		else if (gj_field(m, "password_seen_ahead"))
			rc = dec_int64(m, &u->seen, p, err, errlen);
		if (rc != 0)
			return -1;
	}
	return 0;
}

static int dec_users(const struct gj *v, struct ffile *f, const char *path, char *err,
		     size_t errlen)
{
	if (v->type == GJ_NULL) {
		for (int i = 0; i < f->n; i++)
			fuser_free(&f->users[i]);
		free(f->users);
		f->users = NULL;
		f->n = 0;
		return 0;
	}
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, false, "[]auth.User");
		return -1;
	}
	int m = count_members(v);
	if (m > f->n) {
		struct fuser *nv = realloc(f->users, (size_t)m * sizeof *nv);
		if (nv == NULL)
			return fail_oom(err, errlen);
		for (int i = f->n; i < m; i++)
			fuser_init(&nv[i]);
		f->users = nv;
	} else {
		for (int i = m; i < f->n; i++)
			fuser_free(&f->users[i]);
	}
	f->n = m;
	int i = 0;
	for (const struct gj *e = v->child; e; e = e->next, i++) {
		char p[1024];
		index_path(p, sizeof p, path, i);
		if (dec_user(e, &f->users[i], p, err, errlen) != 0)
			return -1;
	}
	return 0;
}

static int dec_policy(const struct gj *v, struct ffile *f, const char *path, char *err, size_t errlen)
{
	if (v->type == GJ_NULL) {
		f->has_policy = false;
		f->policy = (struct pwpolicy){0};
		return 0;
	}
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, path, false, "auth.Policy");
		return -1;
	}
	f->has_policy = true;
	for (const struct gj *m = v->child; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		int rc = 0;
		if (gj_field(m, "min_length"))
			rc = dec_int(m, &f->policy.min_length, p, false, err, errlen);
		else if (gj_field(m, "classes"))
			rc = dec_int(m, &f->policy.classes, p, false, err, errlen);
		else if (gj_field(m, "max_age_days"))
			rc = dec_int(m, &f->policy.max_age_days, p, false, err, errlen);
		else if (gj_field(m, "history"))
			rc = dec_int(m, &f->policy.history, p, false, err, errlen);
		else if (gj_field(m, "expiry_since"))
			rc = dec_int64(m, &f->policy.since, p, err, errlen);
		if (rc != 0)
			return -1;
	}
	return 0;
}

static int dec_file(const struct gj *v, struct ffile *f, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, ROOT_TYPE, NULL, false, "auth.storeFile");
		return -1;
	}
	for (const struct gj *m = v->child; m; m = m->next) {
		int rc = 0;
		if (gj_field(m, "users"))
			rc = dec_users(m, f, m->key, err, errlen);
		else if (gj_field(m, "next_uid"))
			rc = dec_int(m, &f->next_uid, m->key, false, err, errlen);
		else if (gj_field(m, "no_ssh_passwords"))
			rc = dec_bool(m, &f->no_pw, m->key, err, errlen);
		else if (gj_field(m, "policy"))
			rc = dec_policy(m, f, m->key, err, errlen);
		if (rc != 0)
			return -1;
	}
	return 0;
}

static void ffile_free(struct ffile *f)
{
	for (int i = 0; i < f->n; i++)
		fuser_free(&f->users[i]);
	free(f->users);
}

struct loaded {
	struct user *users;
	int n;
	int32_t next;
	bool no_pw, has_policy;
	struct pwpolicy policy;
	ino_t ino;
	off_t size;
	struct timespec mtime;
};

/* n strings of the document as the caller's own, each ended; NULL when n is 0 or there is no
 * memory (*made is then n or less). */
static char **own_strs(const struct fstrs *f, int *made)
{
	*made = 0;
	if (f->nil || f->n == 0)
		return NULL;
	char **out = calloc((size_t)f->n, sizeof *out);
	for (int i = 0; out != NULL && i < f->n; i++, ++*made) {
		if ((out[i] = malloc(f->v[i].len + 1)) == NULL)
			break;
		memcpy(out[i], f->v[i].s, f->v[i].len);
		out[i][f->v[i].len] = '\0';
	}
	return out;
}

static bool fstr_is(const struct fstr *s, const char *lit)
{
	return s->len == strlen(lit) && memcmp(s->s, lit, s->len) == 0;
}

/* Go's readStore: the checks of each entry, in the file's order, with Go's texts. */
static int build(const char *path, const struct store_opts *o, const struct ffile *f,
		 struct loaded *out, char *err, size_t errlen)
{
	char msg[512];
	char qpath[PATH_MAX + 8];
	snprintf(qpath, sizeof qpath, "%s: ", path);
	struct user *list = calloc((size_t)(f->n > 0 ? f->n : 1), sizeof *list);
	if (list == NULL)
		return fail_oom(err, errlen);
	int n = 0;
	int32_t next = f->next_uid > USERS_FIRST_UID ? (int32_t)f->next_uid : USERS_FIRST_UID;
	bool *is_root = calloc((size_t)(f->n > 0 ? f->n : 1), sizeof *is_root);
	if (is_root == NULL) {
		free(list);
		return fail_oom(err, errlen);
	}
	for (int i = 0; i < f->n; i++) {
		const struct fuser *u = &f->users[i];
		bool admin = fstr_is(&u->role, "admin");
		/* The hash must fit struct user (the Go code takes any): the C limit. */
		if (!valid_name_n(u->name.s, u->name.len) || (!admin && !fstr_is(&u->role, "user")) ||
		    u->hash.len == 0 || u->hash.len >= sizeof list[0].hash) {
			struct buf b = {0};
			buf_adds(&b, qpath);
			buf_adds(&b, "user ");
			go_quote(&b, u->name.s, u->name.len);
			buf_adds(&b, " is not a valid entry");
			fail(err, errlen, "%s", b.oom ? "cannot allocate memory" : buf_str(&b));
			buf_free(&b);
			goto bad;
		}
		struct user *nu = &list[n];
		memcpy(nu->name, u->name.s, u->name.len);
		nu->name[u->name.len] = '\0';
		const struct fints *lists[3] = {&u->ports, &u->watch, &u->manage};
		struct portset *sets[3] = {&nu->use, &nu->watch, &nu->manage};
		for (int l = 0; l < 3; l++) {
			if (clean_ports(lists[l]->v, lists[l]->nil ? 0 : lists[l]->n, sets[l], msg,
					sizeof msg) != 0) {
				fail(err, errlen, "%suser \"%s\": %s", qpath, nu->name, msg);
				goto bad;
			}
		}
		bool dup = false;
		for (int j = 0; j < n; j++)
			dup |= strcmp(list[j].name, nu->name) == 0;
		if (dup) {
			fail(err, errlen, "%suser \"%s\" is there twice", qpath, nu->name);
			goto bad;
		}
		if (o->root_is_user && strcmp(nu->name, "root") == 0) {
			if (u->uid != 0) {
				fail(err, errlen, "%suser \"root\" has uid %lld; root's is 0", qpath,
				     (long long)u->uid);
				goto bad;
			}
			is_root[n] = true;
		} else if (strcmp(nu->name, "root") == 0) {
			/* Ruling R22: never renumbered as an entry from before uids (the Go code's
			 * reading), which would turn the Opengear's root into an ordinary user. */
			fail(err, errlen, "%suser \"root\" " ROOT_ENTRY_TEXT, qpath);
			goto bad;
		} else if (u->uid != 0) {
			if (u->uid < USERS_FIRST_UID) {
				fail(err, errlen, "%suser \"%s\" has uid %lld, below %d", qpath, nu->name,
				     (long long)u->uid, USERS_FIRST_UID);
				goto bad;
			}
			for (int j = 0; j < n; j++) {
				if (!is_root[j] && list[j].uid == (unsigned)u->uid) {
					fail(err, errlen, "%susers \"%s\" and \"%s\" have the same uid", qpath,
					     list[j].name, nu->name);
					goto bad;
				}
			}
			int32_t after = add32((int32_t)u->uid, 1);
			if (after > next)
				next = after;
		}
		memcpy(nu->hash, u->hash.s, u->hash.len);
		nu->hash[u->hash.len] = '\0';
		nu->role = admin ? ROLE_ADMIN : ROLE_USER;
		nu->uid = (unsigned)(uint32_t)u->uid;
		nu->must_change = u->must_change;
		nu->use_all = u->ports.nil;
		int own = 0; /* a USB console's right is not kept here: it gives nothing */
		for (int k = 0; k < u->systems.n; k++)
			if (!usb_key(u->systems.v[k].key))
				u->systems.v[own++] = u->systems.v[k];
		if (systems_copy(nu, u->systems.v, own) != 0) {
			fail_oom(err, errlen);
			goto bad;
		}
		nu->password_set = u->set;
		nu->seen_ahead = u->seen;
		nu->keys = own_strs(&u->keys, &nu->nkeys);
		nu->old = own_strs(&u->old, &nu->nold);
		if (nu->nkeys < u->keys.n || nu->nold < u->old.n) {
			fail_oom(err, errlen);
			goto bad;
		}
		n++;
	}
	/* A file from before uids: they are given in file order, so that every reader of the
	 * same file gives the same ones. */
	for (int i = 0; i < n; i++) {
		if (list[i].uid == 0 && !is_root[i]) {
			list[i].uid = (unsigned)(uint32_t)next;
			next = add32(next, 1);
		}
	}
	free(is_root);
	qsort(list, (size_t)n, sizeof *list, cmp_users);
	out->users = list;
	out->n = n;
	out->next = next;
	out->no_pw = f->no_pw;
	out->has_policy = f->has_policy;
	out->policy = f->policy;
	if (f->has_policy)
		pwpolicy_clamp(&out->policy);
	return 0;
bad:
	free(is_root);
	users_free(list, f->n > 0 ? f->n : 0);
	errno = EINVAL;
	return -1;
}

static int read_store(const char *path, const struct store_opts *o, struct loaded *out,
		      char *err, size_t errlen)
{
	struct stat st;
	if (lstat(path, &st) != 0)
		return fail(err, errlen, "lstat %s: %s", path, safefile_errstr(errno));
	char *data = NULL;
	size_t len = 0;
	if (safefile_read_private(path, USERS_READ_MAX, ": it holds password hashes; want 0600",
				  &data, &len, err, errlen) != 0)
		return -1;
	struct gj *doc = NULL;
	char msg[1024];
	int rc = -1;
	if (gj_parse(data, len, &doc, msg, sizeof msg) != 0) {
		fail(err, errlen, "%s: %s", path, msg);
		goto out;
	}
	struct ffile f = {0};
	if (dec_file(doc, &f, msg, sizeof msg) != 0) {
		fail(err, errlen, "%s: %s", path, msg);
		ffile_free(&f);
		goto out;
	}
	rc = build(path, o, &f, out, err, errlen);
	ffile_free(&f);
	out->ino = st.st_ino;
	out->size = st.st_size;
	out->mtime = st.st_mtim;
out:
	gj_free(doc);
	free(data);
	if (rc != 0 && errno != ENOMEM)
		errno = EINVAL;
	return rc;
}

void store_regrant(struct store *s)
{
	for (int i = 0; i < s->nusers; i++)
		memset(s->users[i].usb, 0, sizeof s->users[i].usb);
	if (s->opts.grants != NULL)
		s->opts.grants(s->opts.grants_arg, s->users, s->nusers);
}

static void take(struct store *s, struct loaded *l)
{
	users_free(s->users, s->nusers);
	s->users = l->users;
	s->nusers = s->cap = l->n;
	s->next = l->next;
	s->no_pw = l->no_pw;
	s->has_policy = l->has_policy;
	s->policy = l->policy;
	s->seen.valid = true;
	s->seen.ino = l->ino;
	s->seen.size = l->size;
	s->seen.mtime = l->mtime;
	store_regrant(s);
}

static struct store_stamp stamp_of(const struct stat *st)
{
	return (struct store_stamp){true, st->st_ino, st->st_size, st->st_mtim};
}

static bool stamp_same(const struct store_stamp *a, const struct store_stamp *b)
{
	if (!a->valid || !b->valid)
		return a->valid == b->valid;
	return a->ino == b->ino && a->size == b->size && a->mtime.tv_sec == b->mtime.tv_sec &&
	       a->mtime.tv_nsec == b->mtime.tv_nsec;
}

/* Whether the file of refused logins, as last read, refuses name. */
static bool is_refused(const struct store *s, const char *name)
{
	char line[sizeof s->given.name + 3];
	snprintf(line, sizeof line, "\n%s\n", name);
	return s->refuse_all ? strcmp(name, "root") != 0 : s->refused != NULL && strstr(s->refused, line) != NULL;
}

/* The file of refused logins (store_opts.refused), read again when it changed, and each user's
 * mark from it. A list that is there but cannot be read refuses everyone but root. */
static void refresh_refused(struct store *s)
{
	struct stat st = {0};
	const char *path = s->opts.refused;
	if (path == NULL || path[0] == '\0')
		return;
	if (stat(path, &st) != 0 && (errno == ENOENT || errno == ENOTDIR)) {
		free(s->refused);
		s->refused = NULL;
		s->refuse_all = false;
	} else if ((s->refused == NULL && !s->refuse_all) || st.st_ino != s->refused_ino ||
		   st.st_size != s->refused_size ||
		   st.st_mtim.tv_sec != s->refused_mtime.tv_sec ||
		   st.st_mtim.tv_nsec != s->refused_mtime.tv_nsec) {
		char *t = calloc(1, REFUSED_MAX + 3); /* "\n", the file, "\n" */
		int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
		size_t have = 0;
		ssize_t n = -1;
		while (t != NULL && fd >= 0 && have <= REFUSED_MAX &&
		       (n = read(fd, t + 1 + have, REFUSED_MAX + 1 - have)) > 0)
			have += (size_t)n;
		if (fd >= 0)
			close(fd);
		free(s->refused);
		s->refuse_all = n != 0 || have > REFUSED_MAX;
		if (s->refuse_all) {
			free(t);
			t = NULL;
		} else {
			t[0] = t[1 + have] = '\n';
		}
		s->refused = t;
		s->refused_ino = st.st_ino;
		s->refused_size = st.st_size;
		s->refused_mtime = st.st_mtim;
	}
	for (int i = 0; i < s->nusers; i++)
		s->users[i].refused = is_refused(s, s->users[i].name);
}

/* Take in a newer version of the file written by someone else; one that cannot be read
 * leaves the store as it was. The version there now (valid false: none) is returned. */
static struct store_stamp refresh_users(struct store *s)
{
	struct stat st;
	if (s->draft || atomic_load(&s->frozen)) /* a copy: made from the newest, written whole */
		return s->seen;
	if (stat(s->path, &st) != 0)
		return (struct store_stamp){0};
	struct store_stamp now = stamp_of(&st);
	if (s->seen.valid && stamp_same(&now, &s->seen))
		return now;
	/* our own draft's, renamed but not yet flushed: the store has it at store_draft_end */
	const struct store_draft *w = s->writing;
	if (w != NULL && atomic_load(&w->stamped) && stamp_same(&now, &w->made))
		return now;
	struct loaded l;
	int saved = errno;
	if (read_store(s->path, &s->opts, &l, NULL, 0) == 0) {
		if (atomic_load(&s->frozen)) { /* meanwhile: it may be the restored one */
			users_free(l.users, l.n);
			now = s->seen;
		} else {
			take(s, &l);
		}
	}
	errno = saved;
	return now;
}

void store_freeze(struct store *s, bool on)
{
	atomic_store(&s->frozen, on);
}

bool store_frozen(const struct store *s)
{
	return s != NULL && atomic_load(&s->frozen);
}

static struct store_stamp refresh(struct store *s)
{
	struct store_stamp st = refresh_users(s);
	if (!s->draft) /* a draft has the marks of the store it was made from */
		refresh_refused(s);
	return st;
}

/* How long another writer of the accounts file is waited for: a save takes a few erases of
 * the flash at most. */
#define HOLD_MS 20000

/* The accounts file held (safefile_lock) from the refresh to the save, so that a change made
 * meanwhile by another process (con-users, the service) is not written over: at the head of
 * every function that changes the store, let go when it returns. A draft's file is held by
 * store_draft_write. */
static int hold(struct store *s, char *err, size_t errlen)
{
	int lock = s->draft ? -2 : safefile_lock(s->path, HOLD_MS, err, errlen);
	if (lock != -1)
		refresh(s);
	return lock;
}

static void let_go(int *lock)
{
	safefile_unlock(*lock);
}

#define HOLD(s, err, errlen) \
	__attribute__((cleanup(let_go))) int lock = hold(s, err, errlen)

int store_open(struct store *s, const char *path, const struct store_opts *opts, char *err,
	       size_t errlen)
{
	memset(s, 0, sizeof *s);
	if (opts != NULL)
		s->opts = *opts;
	s->next = USERS_FIRST_UID;
	s->path = strdup(path);
	if (s->path == NULL)
		return fail_oom(err, errlen);
	struct loaded l;
	if (read_store(path, &s->opts, &l, err, errlen) != 0) {
		if (errno == ENOENT) {
			if (err != NULL && errlen > 0)
				err[0] = '\0';
			return 0;
		}
		int saved = errno;
		free(s->path);
		s->path = NULL;
		errno = saved;
		return -1;
	}
	take(s, &l);
	return 0;
}

void store_close(struct store *s)
{
	users_free(s->users, s->nusers);
	free(s->path);
	free(s->refused);
	store_set_pushed(s, NULL);
	memset(s, 0, sizeof *s);
}

/* ---- the users that mothership gives (Go's auth/pushed.go) ---- */

int store_set_pushed(struct store *s, const struct pushed_list *l)
{
	struct pushed_list *made = NULL;
	if (l != NULL && ((made = malloc(sizeof *made)) == NULL || pushed_copy(made, l) != 0)) {
		free(made);
		return -1;
	}
	store_give_pushed(s, made);
	return 0;
}

void store_give_pushed(struct store *s, struct pushed_list *made)
{
	if (s->pushed != NULL)
		pushed_free(s->pushed);
	free(s->pushed);
	explicit_bzero(&s->given, sizeof s->given);
	s->pushed = made;
}

bool store_from_mothership(const struct store *s, const char *name)
{
	if (pushed_find(s->pushed, name) == NULL)
		return false;
	for (int i = 0; i < s->nusers; i++)
		if (strcmp(s->users[i].name, name) == 0)
			return false;
	return true;
}

const char *users_via(const struct user *u, const char *via, char out[64])
{
	snprintf(out, 64, "%s%s", via, u->pushed_id[0] != '\0' ? USERS_VIA_PUSHED : "");
	return out;
}

const char *users_by_doas(char out[96])
{
	const char *who = getenv("DOAS_USER");
	if (who == NULL || *who == '\0')
		who = "root";
	const struct passwd *pw = getpwnam(who);
	snprintf(out, 96, "%.64s%s", who, pw != NULL && pw->pw_uid >= PUSHED_UID ? AUDIT_PUSHED_MARK : "");
	return out;
}

enum pushed_state store_pushed_state(const struct store *s)
{
	return s->pushed == NULL ? PUSHED_OFF : s->pushed->not_open ? PUSHED_NOT_OPEN : PUSHED_OPEN;
}

const char *store_also_pushed(const struct store *s, const char *name)
{
	return pushed_find(s->pushed, name) != NULL ? s->pushed->from : NULL;
}

void users_also_pushed_text(struct buf *b, const char *mothership, const char *name)
{
	buf_addf(b, "mothership %s also has a user %s with a right on this unit; it will count from then on", mothership, name);
}

bool store_refuses(struct store *s, const char *name)
{
	refresh(s);
	return is_refused(s, name);
}

/* All the systems, each with level l (above LEVEL_NONE). */
static struct gjd_pair *every_system(enum level l)
{
#define ALL(v) {{"101", v}, {"102", v}, {"103", v}, {"104", v}, {"105", v}, {"106", v}, {"107", v}, {"108", v}, \
		{"109", v}, {"110", v}, {"111", v}, {"112", v}, {"113", v}, {"114", v}, {"115", v}, {"116", v}}
	static struct gjd_pair all[][SYS_MAX] = {ALL("watch"), ALL("use"), ALL("manage")};
	_Static_assert(SYS_FIRST == 101 && SYS_LAST == 116, "every_system names them");
	return all[l - LEVEL_WATCH];
}

/* p as a user of the unit, with the rights of now, in s->given: from no right at all. */
static const struct user *give(struct store *s, const struct pushed_user *p)
{
	const struct pushed_list *l = s->pushed;
	struct user *u = &s->given;
	int ports = LEVEL_NONE, systems = LEVEL_NONE;
	if (l->most != NULL)
		l->most(l->most_arg, &ports, &systems);
	memset(u, 0, sizeof *u);
	snprintf(u->name, sizeof u->name, "%s", pushed_name(l, p));
	snprintf(u->hash, sizeof u->hash, "%s", pushed_hash(l, p));
	u->uid = PUSHED_UID + p->number;
	u->from = l->from;
	pushed_id(p, u->pushed_id);
	/* a system is managed on the unit only */
	int want = p->level == PUSHED_VIEWER ? LEVEL_WATCH : p->level == PUSHED_OPERATOR ? LEVEL_USE : LEVEL_MANAGE;
	int want_systems = p->level == PUSHED_VIEWER ? LEVEL_WATCH : LEVEL_USE;
	u->role = p->level == PUSHED_ADMIN && l->admins ? ROLE_ADMIN : ROLE_USER;
	struct portset all = {(((uint64_t)1 << USERS_MAX_PORTS) - 1) << 1};
	want = want < ports ? want : ports;
	if (want == LEVEL_WATCH)
		u->watch = all;
	else if (want == LEVEL_USE)
		u->use = all;
	else if (want == LEVEL_MANAGE)
		u->manage = all;
	want_systems = want_systems < systems ? want_systems : systems;
	if (want_systems > LEVEL_NONE) {
		u->systems = every_system((enum level)want_systems);
		u->nsystems = SYS_MAX;
	}
	return u;
}

void users_stamp(const struct user *u, char out[USERS_STAMP_LEN])
{
	snprintf(out, USERS_STAMP_LEN, "%s%s%s", u->pushed_id, u->pushed_id[0] != '\0' ? ":" : "", u->hash);
}

bool users_same(const struct user *u, unsigned uid, const char *id)
{
	return u->uid == uid && strcmp(u->pushed_id, id) == 0;
}

void users_how(const struct user *u, const char *how, char *out, size_t len)
{
	static const char own[] = "the unit's own password";
	bool given = u != NULL && u->pushed_id[0] != '\0' && strncmp(how, own, sizeof own - 1) == 0;
	snprintf(out, len, "%s%s", given ? "the password from mothership" : "", given ? how + sizeof own - 1 : how);
}

const struct user *store_lookup(struct store *s, const char *name)
{
	const struct user *u = store_find(s, name);
	if (u != NULL)
		return u->refused ? NULL : u;
	if (s->pushed == NULL || s->pushed->not_open || is_refused(s, name))
		return NULL;
	const struct pushed_user *p = pushed_find(s->pushed, name);
	return p != NULL ? give(s, p) : NULL;
}

const struct user *store_find(struct store *s, const char *name)
{
	refresh(s);
	int i = find(s, name);
	return i < 0 ? NULL : &s->users[i];
}

const struct user *store_by_uid(struct store *s, unsigned uid)
{
	refresh(s);
	for (int i = 0; i < s->nusers; i++) {
		const struct user *u = &s->users[i];
		if (!u->refused && u->uid == uid && (uid != 0 || (s->opts.root_is_user && strcmp(u->name, "root") == 0)))
			return u;
	}
	for (int i = 0; s->pushed != NULL && !s->pushed->not_open && i < s->pushed->n; i++) {
		const struct pushed_user *p = &s->pushed->u[i];
		const char *name = pushed_name(s->pushed, p);
		if (PUSHED_UID + (unsigned)p->number == uid && find(s, name) < 0 && !is_refused(s, name))
			return give(s, p);
	}
	return NULL;
}

const struct user *store_users(struct store *s, int *n)
{
	refresh(s);
	*n = s->nusers;
	return s->users;
}

bool store_ssh_passwords(struct store *s)
{
	refresh(s);
	return !s->no_pw;
}

const char *store_decoy_hash(void)
{
	return decoy_hash;
}

int store_check(struct store *s, const char *name, const char *pw)
{
	const struct user *u = store_lookup(s, name);
	if (u == NULL || u->hash[0] == '\0') { /* (one that mothership gave may have none) */
		crypt6_check(pw, decoy_hash);
		return 0;
	}
	char hash[sizeof u->hash];
	memcpy(hash, u->hash, sizeof hash);
	int ok = crypt6_check(pw, hash);
	explicit_bzero(hash, sizeof hash);
	return ok;
}

/* ---- the password policy ---- */

static int64_t clock_now(const struct store *s)
{
	return s->opts.now != NULL ? s->opts.now() : (int64_t)time(NULL);
}

/* The date of a password set now; 0 while the clock is not set. */
static int64_t date_now(const struct store *s)
{
	int64_t now = clock_now(s);
	return now >= PWPOLICY_CLOCK_SET ? now : 0;
}

/* Only the first n former hashes of u stay. */
static void keep_old(struct user *u, int n)
{
	while (u->nold > n && u->nold > 0) {
		char *h = u->old[--u->nold];
		explicit_bzero(h, strlen(h));
		free(h);
	}
	if (u->nold == 0)
		old_free(u);
}

bool store_policy(struct store *s, struct pwpolicy *p)
{
	refresh(s);
	*p = s->has_policy ? s->policy : PWPOLICY_DEFAULT;
	return s->has_policy;
}

int store_policy_check(struct store *s, const char *name, const char *pw, size_t n, struct pwlook *look,
		       char *err, size_t errlen)
{
	refresh(s);
	if (look != NULL)
		*look = (struct pwlook){0};
	if (!s->has_policy)
		return 0;
	if (n > 0 && pwpolicy_check(&s->policy, pw, n, err, errlen) != 0)
		return -1;
	int idx = look != NULL && name != NULL ? find(s, name) : -1;
	if (idx < 0)
		return 0;
	const struct user *u = &s->users[idx];
	look->history = (int)s->policy.history;
	for (int i = -1; i < u->nold && i + 1 < look->history; i++) {
		const char *h = i < 0 ? u->hash : u->old[i];
		if (strlen(h) < sizeof look->last[0]) /* (a longer one is no hash of ours) */
			snprintf(look->last[look->n++], sizeof look->last[0], "%s", h);
	}
	return 0;
}

static int plain_check(void *arg, const char *pw, const char *hash)
{
	(void)arg;
	return crypt6_check(pw, hash);
}

/* The policy asked of name's new password, here and now; was: the hash it was compared with, ""
 * for no such user. */
static int look_back(struct store *s, const char *name, const char *pw, char was[128], char *err,
		     size_t errlen)
{
	struct pwlook look;
	int rc = store_policy_check(s, name, pw, strlen(pw), &look, err, errlen);
	int idx = find(s, name);
	snprintf(was, 128, "%s", idx < 0 ? "" : s->users[idx].hash);
	if (rc == 0 && pwlook_run(&look, pw, plain_check, NULL)) {
		pwlook_text(&look, err, errlen);
		rc = -1;
	}
	explicit_bzero(&look, sizeof look);
	return rc;
}

int64_t store_expires(const struct store *s, const struct user *u)
{
	/* mothership's own say how long a password of theirs lasts */
	return !s->has_policy || u->must_change || u->pushed_id[0] != '\0'
		       ? 0
		       : pwpolicy_expires(&s->policy, u->password_set, u->seen_ahead, clock_now(s));
}

int64_t store_last_day(const struct store *s, const struct user *u)
{
	return !s->has_policy || u->must_change
		       ? 0
		       : pwpolicy_last_day(&s->policy, u->password_set, u->seen_ahead, clock_now(s));
}

bool store_expired(const struct store *s, const struct user *u)
{
	int64_t at = store_expires(s, u);
	return at != 0 && clock_now(s) >= at;
}

bool store_must_renew(const struct store *s, const struct user *u)
{
	return u->must_change || store_expired(s, u);
}

/* What u's note should be now. */
static int64_t ahead_note(const struct store *s, const struct user *u, int64_t now)
{
	int64_t counted = u->password_set > s->policy.since ? u->password_set : s->policy.since;
	if (counted <= now + PWPOLICY_SLACK)
		return 0;
	return u->seen_ahead == 0 || u->seen_ahead > now ? now : u->seen_ahead;
}

bool store_ahead(struct store *s)
{
	refresh(s);
	int64_t now = clock_now(s);
	if (!s->has_policy || s->policy.max_age_days == 0 || now < PWPOLICY_CLOCK_SET)
		return false;
	for (int i = 0; i < s->nusers; i++)
		if (ahead_note(s, &s->users[i], now) != s->users[i].seen_ahead)
			return true;
	return false;
}

/* ---- writing the file ---- */

static void put_ports(struct buf *b, const struct portset *set)
{
	bool first = true;
	buf_add(b, "[", 1);
	for (int p = 1; p <= USERS_MAX_PORTS; p++) {
		if (!portset_has(set, p))
			continue;
		buf_addf(b, "%s\n        %d", first ? "" : ",", p);
		first = false;
	}
	buf_adds(b, first ? "]" : "\n      ]");
}

void store_user_json(struct buf *b, const struct user *u)
{
	buf_adds(b, "{\n      \"name\": ");
	gj_quote(b, u->name, strlen(u->name));
	buf_adds(b, ",\n      \"hash\": ");
	gj_quote(b, u->hash, strlen(u->hash));
	buf_addf(b, ",\n      \"role\": \"%s\"", role_name(u->role));
	if ((int32_t)u->uid != 0)
		buf_addf(b, ",\n      \"uid\": %d", (int)(int32_t)u->uid);
	if (u->nkeys > 0) {
		buf_adds(b, ",\n      \"keys\": [");
		for (int k = 0; k < u->nkeys; k++) {
			buf_adds(b, k == 0 ? "\n        " : ",\n        ");
			gj_quote(b, u->keys[k], strlen(u->keys[k]));
		}
		buf_adds(b, "\n      ]");
	}
	if (u->must_change)
		buf_adds(b, ",\n      \"must_change\": true");
	buf_adds(b, ",\n      \"ports\": ");
	if (u->use_all)
		buf_adds(b, "null");
	else
		put_ports(b, &u->use);
	if (u->watch.bits) {
		buf_adds(b, ",\n      \"watch\": ");
		put_ports(b, &u->watch);
	}
	if (u->manage.bits) {
		buf_adds(b, ",\n      \"manage\": ");
		put_ports(b, &u->manage);
	}
	for (int k = 0; k < u->nsystems; k++) {
		buf_adds(b, k == 0 ? ",\n      \"systems\": {\n        " : ",\n        ");
		gj_quote(b, u->systems[k].key, strlen(u->systems[k].key));
		buf_adds(b, ": ");
		gj_quote(b, u->systems[k].value, strlen(u->systems[k].value));
	}
	if (u->nsystems > 0)
		buf_adds(b, "\n      }");
	if (u->password_set != 0)
		buf_addf(b, ",\n      \"password_set\": %lld", (long long)u->password_set);
	for (int k = 0; k < u->nold; k++) {
		buf_adds(b, k == 0 ? ",\n      \"old_hashes\": [\n        " : ",\n        ");
		gj_quote(b, u->old[k], strlen(u->old[k]));
	}
	if (u->nold > 0)
		buf_adds(b, "\n      ]");
	if (u->seen_ahead != 0)
		buf_addf(b, ",\n      \"password_seen_ahead\": %lld", (long long)u->seen_ahead);
	buf_adds(b, "\n    }");
}

/* json.MarshalIndent(storeFile, "", "  ") and a newline. */
static void marshal(const struct store *s, struct buf *b)
{
	buf_adds(b, "{\n  \"users\": [");
	for (int i = 0; i < s->nusers; i++) {
		buf_adds(b, i == 0 ? "\n    " : ",\n    ");
		store_user_json(b, &s->users[i]);
	}
	buf_adds(b, s->nusers > 0 ? "\n  ]" : "]");
	if (s->next != 0)
		buf_addf(b, ",\n  \"next_uid\": %d", (int)s->next);
	if (s->no_pw)
		buf_adds(b, ",\n  \"no_ssh_passwords\": true");
	if (s->has_policy) {
		const struct pwpolicy *p = &s->policy;
		buf_addf(b, ",\n  \"policy\": {\n    \"min_length\": %d,\n    \"classes\": %d,\n"
			    "    \"max_age_days\": %d,\n    \"history\": %d",
			 (int)p->min_length, (int)p->classes, (int)p->max_age_days, (int)p->history);
		if (p->since != 0)
			buf_addf(b, ",\n    \"expiry_since\": %lld", (long long)p->since);
		buf_adds(b, "\n  }");
	}
	buf_adds(b, "\n}\n");
}

/* filepath.Dir, less its cleaning (the service's paths need none). */
static void dir_of(const char *path, char *out, size_t outlen)
{
	const char *slash = strrchr(path, '/');
	size_t n;
	if (slash == NULL) {
		snprintf(out, outlen, ".");
		return;
	}
	n = (size_t)(slash - path);
	while (n > 0 && path[n - 1] == '/')
		n--;
	if (n == 0)
		n = 1;
	snprintf(out, outlen, "%.*s", (int)n, path);
}

/* Write s's users at its path, whole; *stamp is that of the file written, and *stamped (may
 * be NULL) set before the file gets its name. s is only read. */
static int write_file(const struct store *s, struct store_stamp *stamp, atomic_bool *stamped,
		      char *err, size_t errlen)
{
	struct buf b = {.secret = true}; /* the hashes */
	marshal(s, &b);
	if (b.oom) {
		buf_free(&b);
		return fail_oom(err, errlen);
	}
	char dir[PATH_MAX], tmp[PATH_MAX];
	dir_of(s->path, dir, sizeof dir);
	int n = snprintf(tmp, sizeof tmp, "%s%s.users-XXXXXX", dir,
			 dir[strlen(dir) - 1] == '/' ? "" : "/");
	if (n < 0 || (size_t)n >= sizeof tmp) {
		buf_free(&b);
		errno = ENAMETOOLONG;
		return fail(err, errlen, "open %s: %s", s->path, safefile_errstr(errno));
	}
	safefile_step("create", tmp);
	int fd = mkostemp(tmp, O_CLOEXEC);
	if (fd < 0) {
		int e = errno;
		buf_free(&b);
		errno = e;
		return fail(err, errlen, "open %s: %s", tmp, safefile_errstr(e));
	}
	int rc = -1;
	safefile_step("chmod", tmp);
	if (fchmod(fd, 0600) != 0) {
		fail(err, errlen, "chmod %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	if (geteuid() == 0) {
		struct stat dst;
		if (stat(dir, &dst) == 0 && fchown(fd, dst.st_uid, dst.st_gid) != 0) {
			fail(err, errlen, "chown %s: %s", tmp, safefile_errstr(errno));
			goto out;
		}
	}
	safefile_step("write", tmp);
	for (size_t off = 0; off < b.len;) {
		ssize_t w = write(fd, b.p + off, b.len - off);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			fail(err, errlen, "write %s: %s", tmp, safefile_errstr(errno));
			goto out;
		}
		off += (size_t)w;
	}
	safefile_step("fsync", tmp);
	if (fsync(fd) != 0) {
		fail(err, errlen, "sync %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	/* The stamp of what this save wrote, taken before the rename: a stat of the path after
	 * it could find another writer's file, renamed there in between, and take it as ours. */
	struct stat st;
	if (fstat(fd, &st) != 0) {
		fail(err, errlen, "stat %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	*stamp = stamp_of(&st);
	if (stamped != NULL)
		atomic_store(stamped, true);
	safefile_step("close", tmp);
	int c = close(fd);
	fd = -1;
	if (c != 0) {
		fail(err, errlen, "close %s: %s", tmp, safefile_errstr(errno));
		goto out;
	}
	if (safefile_rename(tmp, s->path, 1, err, errlen) != 0) {
		/* A failed flush of the directory comes after the rename: the new file is in
		 * place, as with the Go code, which reports the error all the same. */
		goto out;
	}
	rc = 0;
out:
	{
		int e = errno;
		if (fd >= 0)
			close(fd);
		if (rc != 0)
			unlink(tmp);
		errno = e;
	}
	buf_free(&b);
	return rc;
}

static int save(struct store *s, char *err, size_t errlen)
{
	if (s->draft) {
		s->dirty = true;
		return 0;
	}
	if (atomic_load(&s->frozen))
		return fail(err, errlen, "%s", STORE_FROZEN_TEXT);
	struct store_stamp st;
	if (write_file(s, &st, NULL, err, errlen) != 0)
		return -1;
	s->seen = st;
	return 0;
}

/* ---- a change in two parts ---- */

static void draft_free(struct store_draft *d)
{
	store_close(&d->d);
	memset(&d->base, 0, sizeof d->base);
	memset(&d->made, 0, sizeof d->made);
	atomic_store(&d->stamped, false);
}

int store_draft_begin(struct store *s, struct store_draft *d, char *err, size_t errlen)
{
	s->writing = NULL;
	draft_free(d);
	d->base = refresh(s);
	struct store *t = &d->d;
	t->opts = s->opts;
	t->next = s->next;
	t->no_pw = s->no_pw;
	t->has_policy = s->has_policy;
	t->policy = s->policy;
	t->draft = true;
	t->path = strdup(s->path);
	t->users = calloc((size_t)s->nusers + 1, sizeof *t->users);
	if (t->path == NULL || t->users == NULL)
		goto oom;
	t->cap = s->nusers + 1;
	for (; t->nusers < s->nusers; t->nusers++)
		if (user_copy(&t->users[t->nusers], &s->users[t->nusers]) != 0)
			goto oom;
	s->writing = d;
	return 0;
oom:
	draft_free(d);
	return fail_oom(err, errlen);
}

int store_draft_write(struct store_draft *d, char *err, size_t errlen)
{
	if (!d->d.dirty)
		return 0;
	/* held from the look at the file to the end of the write: a con-users that comes now
	 * waits, and then makes its change on this one */
	int lock = safefile_lock(d->d.path, HOLD_MS, err, errlen);
	if (lock == -1)
		return -1;
	struct stat st;
	struct store_stamp now = {0};
	if (stat(d->d.path, &st) == 0)
		now = stamp_of(&st);
	int rc = 1;
	if (stamp_same(&now, &d->base))
		rc = write_file(&d->d, &d->made, &d->stamped, err, errlen);
	safefile_unlock(lock);
	return rc;
}

void store_draft_end(struct store *s, struct store_draft *d, bool kept)
{
	s->writing = NULL;
	if (kept && d->d.dirty) {
		struct user *old = s->users;
		int nold = s->nusers;
		s->users = d->d.users;
		s->nusers = d->d.nusers;
		s->cap = d->d.cap;
		s->next = d->d.next;
		s->no_pw = d->d.no_pw;
		s->has_policy = d->d.has_policy;
		s->policy = d->d.policy;
		s->seen = d->made;
		d->d.users = old;
		d->d.nusers = nold;
		store_regrant(s);
	}
	draft_free(d);
}

int store_save(struct store *s, char *err, size_t errlen)
{
	return save(s, err, errlen);
}

/* Put nu (whose keys the store now owns) in place of the user at idx (-1: a new user) and
 * save; if the save fails, the store is as it was (next uid old_next) and nu's keys are
 * freed. */
static int change(struct store *s, struct user *nu, int idx, int32_t old_next, char *err,
		  size_t errlen)
{
	if (idx >= 0) {
		struct user old = s->users[idx];
		s->users[idx] = *nu;
		if (save(s, err, errlen) != 0) {
			s->users[idx] = old;
			user_free(nu);
			s->next = old_next;
			return -1;
		}
		user_free(&old);
		return 0;
	}
	if (s->nusers == s->cap) {
		int ncap = s->cap ? s->cap * 2 : 8;
		struct user *nl = realloc(s->users, (size_t)ncap * sizeof *nl);
		if (nl == NULL) {
			user_free(nu);
			s->next = old_next;
			return fail_oom(err, errlen);
		}
		s->users = nl;
		s->cap = ncap;
	}
	int at = 0;
	while (at < s->nusers && strcmp(s->users[at].name, nu->name) < 0)
		at++;
	memmove(&s->users[at + 1], &s->users[at], (size_t)(s->nusers - at) * sizeof *s->users);
	s->users[at] = *nu;
	s->nusers++;
	if (save(s, err, errlen) != 0) {
		memmove(&s->users[at], &s->users[at + 1], (size_t)(s->nusers - at - 1) * sizeof *s->users);
		s->nusers--;
		user_free(nu);
		s->next = old_next;
		return -1;
	}
	return 0;
}

/* Whether u is the Opengear's root (root_is_user, uid 0), the system's
 * superuser by the accounts (accounts.h): never removed nor made an ordinary user (ruling
 * R13; Go has no such user). */
static bool is_system_root(const struct store *s, const struct user *u)
{
	return s->opts.root_is_user && strcmp(u->name, "root") == 0 && u->uid == 0;
}

/* A copy of the user at idx to change, or -1. */
static int copy_at(const struct store *s, int idx, struct user *nu, char *err, size_t errlen)
{
	if (user_copy(nu, &s->users[idx]) != 0)
		return fail_oom(err, errlen);
	return 0;
}

static int set_hash(struct store *s, const char *name, const char *was, const char *hash,
		    bool must_change, char *err, size_t errlen);
static int look_back(struct store *s, const char *name, const char *pw, char was[128], char *err,
		     size_t errlen);

int store_set_password(struct store *s, const char *name, const char *pw, bool must_change,
		       char *err, size_t errlen)
{
	char hash[128], was[128];
	if (!must_change && !users_valid_name(name))
		return failq(err, errlen, "", name, strlen(name), " " NAME_TEXT);
	if (look_back(s, name, pw, was, err, errlen) != 0 || hash_password(pw, hash, err, errlen) != 0)
		return -1;
	int rc = set_hash(s, name, was[0] != '\0' ? was : NULL, hash, must_change, err, errlen);
	explicit_bzero(hash, sizeof hash);
	explicit_bzero(was, sizeof was);
	return rc;
}

int store_set_hash(struct store *s, const char *name, const char *was, const char *hash,
		   bool must_change, char *err, size_t errlen)
{
	if (!must_change && !users_valid_name(name))
		return failq(err, errlen, "", name, strlen(name), " " NAME_TEXT);
	if (hash[0] == '\0' || strlen(hash) >= sizeof s->users[0].hash)
		return fail(err, errlen, "the password hash is not one the store can keep");
	return set_hash(s, name, was, hash, must_change, err, errlen);
}

/* store_set_password's lookup and change, the name and the hash checked already. */
static int set_hash(struct store *s, const char *name, const char *was, const char *hash,
		    bool must_change, char *err, size_t errlen)
{
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	int idx = find(s, name);
	if (idx < 0) {
		if (must_change)
			return failq(err, errlen, "no user ", name, strlen(name), "");
		if (system_name(s, name))
			return failq(err, errlen, "", name, strlen(name), " " OWN_ACCOUNT_TEXT);
		return fail(err, errlen, "a new user needs a role");
	}
	if (was != NULL && strcmp(s->users[idx].hash, was) != 0)
		return fail(err, errlen, "%s", STORE_PASSWORD_CHANGED);
	struct user nu;
	if (copy_at(s, idx, &nu, err, errlen) != 0)
		return -1;
	/* the one there is the newest of the former ones, as many as the policy keeps */
	int keep = s->has_policy && s->policy.history > 1 ? (int)s->policy.history - 1 : 0;
	if (keep > 0) {
		char **old = calloc((size_t)nu.nold + 1, sizeof *old);
		if (old == NULL || (old[0] = strdup(nu.hash)) == NULL) {
			free(old);
			user_free(&nu);
			return fail_oom(err, errlen);
		}
		for (int i = 0; i < nu.nold; i++)
			old[i + 1] = nu.old[i];
		free(nu.old);
		nu.old = old;
		nu.nold++;
	}
	keep_old(&nu, keep);
	explicit_bzero(nu.hash, sizeof nu.hash);
	memcpy(nu.hash, hash, strlen(hash) + 1);
	nu.must_change = must_change;
	nu.password_set = date_now(s);
	nu.seen_ahead = 0;
	return change(s, &nu, idx, s->next, err, errlen);
}

int store_set_role(struct store *s, const char *name, const char *role, char *err,
		   size_t errlen)
{
	enum role r;
	if (strcmp(role, "admin") == 0)
		r = ROLE_ADMIN;
	else if (strcmp(role, "user") == 0)
		r = ROLE_USER;
	else
		return failq(err, errlen, "unknown role ", role, strlen(role), " (admin or user)");
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	int idx = find(s, name);
	if (idx < 0)
		return failq(err, errlen, "no user ", name, strlen(name), "");
	if (r != ROLE_ADMIN && is_system_root(s, &s->users[idx]))
		return fail(err, errlen, "root is the system's superuser (uid 0) and stays an administrator");
	if (r != ROLE_ADMIN && last_admin(s, idx, "stays one", err, errlen) != 0)
		return -1;
	struct user nu;
	if (copy_at(s, idx, &nu, err, errlen) != 0)
		return -1;
	nu.role = r;
	return change(s, &nu, idx, s->next, err, errlen);
}

int store_delete(struct store *s, const char *name, char *err, size_t errlen)
{
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	int idx = find(s, name);
	if (idx < 0)
		return failq(err, errlen, "no user ", name, strlen(name), "");
	if (is_system_root(s, &s->users[idx]))
		return fail(err, errlen, "root is the system's superuser (uid 0) and is kept");
	if (last_admin(s, idx, "is kept", err, errlen) != 0)
		return -1;
	struct user old = s->users[idx];
	memmove(&s->users[idx], &s->users[idx + 1], (size_t)(s->nusers - idx - 1) * sizeof *s->users);
	s->nusers--;
	if (save(s, err, errlen) != 0) {
		memmove(&s->users[idx + 1], &s->users[idx], (size_t)(s->nusers - idx) * sizeof *s->users);
		s->users[idx] = old;
		s->nusers++;
		return -1;
	}
	user_free(&old);
	return 0;
}

int store_set_keys(struct store *s, const char *name, const char *const *keys, int nkeys,
		   char *err, size_t errlen)
{
	char **clean;
	if (clean_keys(keys, nkeys, &clean, err, errlen) != 0)
		return -1;
	HOLD(s, err, errlen);
	int idx = lock == -1 ? -1 : find(s, name);
	struct user nu;
	if (idx < 0 || copy_at(s, idx, &nu, err, errlen) != 0) {
		for (int i = 0; i < nkeys && clean; i++)
			free(clean[i]);
		free(clean);
		if (lock == -1)
			return -1;
		return idx < 0 ? failq(err, errlen, "no user ", name, strlen(name), "") : -1;
	}
	keys_free(&nu);
	nu.keys = clean;
	nu.nkeys = clean ? nkeys : 0;
	return change(s, &nu, idx, s->next, err, errlen);
}

/* A new user, its uid taken; change() saves it. */
static int add_user(struct store *s, const char *name, const char *hash, enum role role,
		    const struct portset *use, bool use_all, char **keys, int nkeys,
		    bool must_change, bool dated, char *err, size_t errlen)
{
	struct user nu;
	memset(&nu, 0, sizeof nu);
	snprintf(nu.name, sizeof nu.name, "%s", name);
	snprintf(nu.hash, sizeof nu.hash, "%s", hash);
	nu.role = role;
	nu.use_all = use_all;
	if (use)
		nu.use = *use;
	nu.keys = keys;
	nu.nkeys = keys ? nkeys : 0;
	nu.must_change = must_change;
	/* (the factory's default password has no date, as Go's) */
	nu.password_set = dated ? date_now(s) : 0;
	int32_t old_next = s->next;
	if (s->opts.root_is_user && strcmp(name, "root") == 0) {
		nu.uid = 0;
	} else {
		nu.uid = (unsigned)(uint32_t)s->next;
		s->next = add32(s->next, 1);
	}
	return change(s, &nu, -1, old_next, err, errlen);
}

/* Go's cleanPorts of an int list. */
static int clean_int_ports(const int *ports, int n, struct portset *set, char *err, size_t errlen)
{
	set->bits = 0;
	if (ports == NULL || n <= 0)
		return 0;
	int64_t small[USERS_MAX_PORTS + 1], *v = small;
	if ((size_t)n > sizeof small / sizeof small[0]) {
		v = malloc((size_t)n * sizeof *v);
		if (v == NULL)
			return fail_oom(err, errlen);
	}
	for (int i = 0; i < n; i++)
		v[i] = ports[i];
	int rc = clean_ports(v, n, set, err, errlen);
	if (v != small)
		free(v);
	return rc;
}

int users_check_ports(const int *ports, int n, char *err, size_t errlen)
{
	struct portset set;
	return clean_int_ports(ports, n, &set, err, errlen);
}

/* Create's checks up to the hash: the role into *r, the ports into *use, the keys cleaned
 * into *clean (the caller frees them). */
static int create_checks(struct store *s, const char *name, const char *role, const int *ports,
			 int nports, const char *const *keys, int nkeys, enum role *r,
			 struct portset *use, char ***clean, char *err, size_t errlen)
{
	if (!users_valid_name(name))
		return failq(err, errlen, "", name, strlen(name), " " NAME_TEXT);
	if (system_name(s, name))
		return failq(err, errlen, "", name, strlen(name), " " OWN_ACCOUNT_TEXT);
	if (strcmp(role, "admin") == 0)
		*r = ROLE_ADMIN;
	else if (strcmp(role, "user") == 0)
		*r = ROLE_USER;
	else
		return failq(err, errlen, "unknown role ", role, strlen(role), "");
	if (clean_int_ports(ports, nports, use, err, errlen) != 0)
		return -1;
	return clean_keys(keys, nkeys, clean, err, errlen);
}

static void free_keys(char **clean, int nkeys)
{
	for (int i = 0; i < nkeys && clean; i++)
		free(clean[i]);
	free(clean);
}

int store_create_check(struct store *s, const char *name, const char *role, const int *ports,
		       int nports, const char *const *keys, int nkeys, char *err, size_t errlen)
{
	enum role r;
	struct portset use;
	char **clean;
	if (create_checks(s, name, role, ports, nports, keys, nkeys, &r, &use, &clean, err,
			  errlen) != 0)
		return -1;
	free_keys(clean, nkeys);
	return 0;
}

/* The rest of Create once the hash is made: the name not taken, the user added. */
static int create_with(struct store *s, const char *name, const char *hash, enum role r,
		       const struct portset *use, bool use_all, char **clean, int nkeys,
		       bool must_change, char *err, size_t errlen)
{
	HOLD(s, err, errlen);
	if (lock == -1) {
		free_keys(clean, nkeys);
		return -1;
	}
	if (find(s, name) >= 0) {
		free_keys(clean, nkeys);
		return failq(err, errlen, "there is already a user ", name, strlen(name), "");
	}
	return add_user(s, name, hash, r, use, use_all, clean, nkeys, must_change, true, err,
			errlen);
}

int store_create(struct store *s, const char *name, const char *pw, const char *role,
		 const int *ports, int nports, const char *const *keys, int nkeys,
		 bool must_change, char *err, size_t errlen)
{
	enum role r;
	struct portset use;
	char **clean;
	if (create_checks(s, name, role, ports, nports, keys, nkeys, &r, &use, &clean, err,
			  errlen) != 0)
		return -1;
	char hash[128];
	if (store_policy_check(s, NULL, pw, strlen(pw), NULL, err, errlen) != 0 ||
	    hash_password(pw, hash, err, errlen) != 0) {
		free_keys(clean, nkeys);
		return -1;
	}
	int rc = create_with(s, name, hash, r, &use, ports == NULL, clean, nkeys, must_change, err,
			     errlen);
	explicit_bzero(hash, sizeof hash);
	return rc;
}

int store_create_hash(struct store *s, const char *name, const char *hash, const char *role,
		      const int *ports, int nports, const char *const *keys, int nkeys,
		      bool must_change, char *err, size_t errlen)
{
	enum role r;
	struct portset use;
	char **clean;
	if (create_checks(s, name, role, ports, nports, keys, nkeys, &r, &use, &clean, err,
			  errlen) != 0)
		return -1;
	if (hash[0] == '\0' || strlen(hash) >= sizeof s->users[0].hash) {
		free_keys(clean, nkeys);
		return fail(err, errlen, "the password hash is not one the store can keep");
	}
	return create_with(s, name, hash, r, &use, ports == NULL, clean, nkeys, must_change, err,
			   errlen);
}

int store_set_ports(struct store *s, const char *name, const int *ports, int nports, char *err,
		    size_t errlen)
{
	struct portset use;
	if (clean_int_ports(ports, nports, &use, err, errlen) != 0)
		return -1;
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	int idx = find(s, name);
	if (idx < 0)
		return failq(err, errlen, "no user ", name, strlen(name), "");
	struct user nu;
	if (copy_at(s, idx, &nu, err, errlen) != 0)
		return -1;
	nu.use = use;
	nu.use_all = ports == NULL;
	return change(s, &nu, idx, s->next, err, errlen);
}

int store_set_access(struct store *s, const char *name, const int *watch, int nwatch,
		     const int *manage, int nmanage, char *err, size_t errlen)
{
	struct portset w, m;
	char e[256];
	if (clean_int_ports(watch, nwatch, &w, e, sizeof e) != 0)
		return fail(err, errlen, "watch: %s", e);
	if (clean_int_ports(manage, nmanage, &m, e, sizeof e) != 0)
		return fail(err, errlen, "manage: %s", e);
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	int idx = find(s, name);
	if (idx < 0)
		return failq(err, errlen, "no user ", name, strlen(name), "");
	struct user nu;
	if (copy_at(s, idx, &nu, err, errlen) != 0)
		return -1;
	nu.watch = w;
	nu.manage = m;
	return change(s, &nu, idx, s->next, err, errlen);
}

int users_check_systems(const struct gjd_pair *g, int n, char *err, size_t errlen)
{
	for (int i = 0; i < n; i++) {
		char label[SYSLABEL_LEN], num[16];
		int at = 0;
		for (int k = SYS_FIRST; k <= USB_LAST && at == 0; k++) {
			if (!port_own(k))
				continue;
			snprintf(num, sizeof num, "%d", k);
			if (strcmp(num, g[i].key) == 0)
				at = k;
		}
		if (at == 0)
			return failq(err, errlen, "system ", g[i].key, strlen(g[i].key),
				     ": systems are 101 (NET-A) to 116 (NET-P)");
		if (system_level(g[i].value) == LEVEL_NONE) {
			char what[80];
			snprintf(what, sizeof what, "system %s: the level is watch, use or manage, not ",
				 sys_label(at, label));
			return failq(err, errlen, what, g[i].value, strlen(g[i].value), "");
		}
	}
	return 0;
}

int store_set_systems(struct store *s, const char *name, const struct gjd_pair *g, int n, char *err,
		      size_t errlen)
{
	struct user nu, with;
	if (users_check_systems(g, n, err, errlen) != 0)
		return -1;
	while (n > 0 && usb_key(g[n - 1].key)) /* (sorted: the last; never written here) */
		n--;
	refresh(s);
	int idx = find(s, name);
	if (idx < 0)
		return failq(err, errlen, "no user ", name, strlen(name), "");
	if (copy_at(s, idx, &nu, err, errlen) != 0)
		return -1;
	if (systems_copy(&with, g, n) != 0) {
		user_free(&nu);
		return fail_oom(err, errlen);
	}
	systems_free_(&nu);
	nu.systems = with.systems;
	nu.nsystems = with.nsystems;
	return change(s, &nu, idx, s->next, err, errlen);
}

int store_put_systems(struct store *s, int i, const struct gjd_pair *g, int n)
{
	struct user with;
	if (systems_copy(&with, g, n) != 0)
		return -1;
	systems_free_(&s->users[i]);
	s->users[i].systems = with.systems;
	s->users[i].nsystems = with.nsystems;
	return 0;
}

int store_save_to(struct store *s, const char *path, char *err, size_t errlen)
{
	char *own = s->path;
	if ((s->path = strdup(path)) == NULL) {
		s->path = own;
		return fail_oom(err, errlen);
	}
	int rc = save(s, err, errlen);
	free(s->path);
	s->path = own;
	return rc;
}

int store_drop_system(struct store *s, int n, char *err, size_t errlen)
{
	char key[16];
	struct { struct gjd_pair pair; int at; bool had; } *was;
	bool any = false;
	snprintf(key, sizeof key, "%d", n);
	refresh(s);
	if ((was = calloc((size_t)(s->nusers > 0 ? s->nusers : 1), sizeof *was)) == NULL)
		return fail_oom(err, errlen);
	for (int i = 0; i < s->nusers; i++) {
		struct user *u = &s->users[i];
		for (int k = 0; k < u->nsystems && !was[i].had; k++)
			if (strcmp(u->systems[k].key, key) == 0) {
				was[i].pair = u->systems[k];
				was[i].at = k;
				was[i].had = any = true;
				memmove(&u->systems[k], &u->systems[k + 1], (size_t)(u->nsystems - k - 1) * sizeof was[i].pair);
				u->nsystems--;
			}
	}
	int rc = any ? save(s, err, errlen) : 0;
	for (int i = 0; i < s->nusers; i++) {
		struct user *u = &s->users[i];
		if (!was[i].had)
			continue;
		if (rc != 0) { /* back where it was */
			memmove(&u->systems[was[i].at + 1], &u->systems[was[i].at],
				(size_t)(u->nsystems - was[i].at) * sizeof was[i].pair);
			u->systems[was[i].at] = was[i].pair;
			u->nsystems++;
			continue;
		}
		free((char *)was[i].pair.key);
		free((char *)was[i].pair.value);
		if (u->nsystems == 0)
			systems_free_(u);
	}
	free(was);
	return rc;
}

void users_systems_text(struct buf *b, const struct user *u)
{
	char label[SYSLABEL_LEN];
	if (u->nsystems == 0)
		buf_adds(b, "none");
	for (int i = 0; i < u->nsystems; i++) {
		int n = atoi(u->systems[i].key);
		buf_addf(b, "%s%s %s", i > 0 ? ", " : "", port_own(n) ? sys_label(n, label) : u->systems[i].key,
			 u->systems[i].value);
	}
}

bool users_usb_text(struct buf *b, const struct user *u)
{
	char label[SYSLABEL_LEN];
	int k = 0;
	for (int i = 0; i < USB_MAX; i++)
		if (u->usb[i] != LEVEL_NONE)
			buf_addf(b, "%s%s %s", k++ > 0 ? ", " : "", sys_label(USB_FIRST + i, label),
				 level_name((enum level)u->usb[i]));
	return k > 0;
}

int store_set_ssh_passwords(struct store *s, bool on, char *err, size_t errlen)
{
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	bool old = s->no_pw;
	s->no_pw = !on;
	if (save(s, err, errlen) != 0) {
		s->no_pw = old;
		return -1;
	}
	return 0;
}

/* The users' dates and former hashes as they are, to put back when a save fails. */
struct dates {
	int64_t set, seen;
	int nold;
};

static struct dates *dates_of(const struct store *s)
{
	struct dates *d = calloc((size_t)(s->nusers > 0 ? s->nusers : 1), sizeof *d);
	for (int i = 0; d != NULL && i < s->nusers; i++)
		d[i] = (struct dates){s->users[i].password_set, s->users[i].seen_ahead, s->users[i].nold};
	return d;
}

int store_set_policy(struct store *s, const struct pwpolicy *want, char *err, size_t errlen)
{
	struct pwpolicy p = *want, was;
	if (pwpolicy_validate(&p, err, errlen) != 0)
		return -1;
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	int64_t now = clock_now(s);
	p.since = 0;
	if (p.max_age_days > 0) {
		if (s->has_policy && s->policy.max_age_days > 0)
			p.since = s->policy.since;
		if (p.since > now && now >= PWPOLICY_CLOCK_SET) /* turned on by a clock that was ahead */
			p.since = 0;
		if (p.since == 0 && (p.since = now) < PWPOLICY_CLOCK_SET)
			return fail(err, errlen,
				    "the unit's clock is not set: set the time before passwords may expire");
	}
	struct dates *d = dates_of(s);
	if (d == NULL)
		return fail_oom(err, errlen);
	bool had = s->has_policy;
	was = s->policy;
	int keep = p.history > 1 ? (int)p.history - 1 : 0;
	/* the hashes too many are only left out of what is written until that is there */
	for (int i = 0; i < s->nusers; i++) {
		struct user *u = &s->users[i];
		if (u->nold > keep)
			u->nold = keep;
		if (p.max_age_days > 0 && now >= PWPOLICY_CLOCK_SET) {
			if (u->password_set > now)
				u->password_set = now;
			u->seen_ahead = 0;
		}
	}
	s->policy = p;
	s->has_policy = true;
	int rc = save(s, err, errlen);
	for (int i = 0; i < s->nusers; i++) {
		struct user *u = &s->users[i];
		u->nold = d[i].nold;
		if (rc == 0) {
			keep_old(u, keep);
		} else {
			u->password_set = d[i].set;
			u->seen_ahead = d[i].seen;
		}
	}
	if (rc != 0) {
		s->policy = was;
		s->has_policy = had;
	}
	free(d);
	return rc;
}

int store_note_ahead(struct store *s, char *err, size_t errlen)
{
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	if (!store_ahead(s))
		return 0;
	struct dates *d = dates_of(s);
	if (d == NULL)
		return fail_oom(err, errlen);
	int64_t now = clock_now(s);
	for (int i = 0; i < s->nusers; i++)
		s->users[i].seen_ahead = ahead_note(s, &s->users[i], now);
	int rc = save(s, err, errlen);
	for (int i = 0; rc != 0 && i < s->nusers; i++)
		s->users[i].seen_ahead = d[i].seen;
	free(d);
	return rc == 0 ? 1 : -1;
}

static const char *default_name(const struct store *s)
{
	return s->opts.root_is_user ? "root" : "admin";
}

static const char *default_password(const struct store *s)
{
	return s->opts.root_is_user ? "default" : "admin";
}

bool users_factory_password(const char *pw)
{
	return strcmp(pw, "default") == 0 || strcmp(pw, "admin") == 0;
}

int store_make_default(struct store *s, char *err, size_t errlen)
{
	char hash[128];
	/* users there: nothing to make, so no waiting for a con-users that holds the file (the
	 * service serves no port before this returns) */
	refresh(s);
	if (s->nusers > 0)
		return 0;
	if (hash_password(default_password(s), hash, err, errlen) != 0)
		return -1;
	HOLD(s, err, errlen);
	if (lock == -1)
		return -1;
	if (s->nusers > 0)
		return 0;
	if (add_user(s, default_name(s), hash, ROLE_ADMIN, NULL, true, NULL, 0, true, false, err,
		     errlen) != 0)
		return -1;
	return 1;
}

bool store_maybe_factory(const struct store *s, const char *hash)
{
	return crypt6_try(default_password(s), hash) != 0;
}

const char *store_default_notice(const struct store *s)
{
	return s->opts.root_is_user
		? "no users: made the default administrator root/default, whose password must be changed at the first login"
		: "no users: made the default administrator admin/admin, whose password must be changed at the first login";
}
