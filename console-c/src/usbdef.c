/* SPDX-License-Identifier: GPL-2.0-only */
/* usbdef: see usbdef.h. The models are console/internal/usbport/usbport.go and find.go. */
#include "usbdef.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "safefile.h"
#include "sysdef.h"

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

/* ---- the rules ---- */

static bool hex(const char *s, size_t n)
{
	return strlen(s) == n && strspn(s, "0123456789abcdef") == n;
}

/* Printable ASCII but space, a quote and a backslash (it is quoted in the records); "" too. */
static bool serial_ok(const char *s)
{
	size_t i = 0;
	for (; s[i] != '\0'; i++)
		if (s[i] < 0x21 || s[i] > 0x7e || s[i] == '"' || s[i] == '\\')
			return false;
	return i <= 64;
}

static const char *digits(const char *s)
{
	size_t n = strspn(s, "0123456789");
	return n >= 1 && n <= 3 ? s + n : NULL;
}

/* ^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$ */
static bool path_ok(const char *s)
{
	if ((s = digits(s)) == NULL || *s++ != '-' || (s = digits(s)) == NULL)
		return false;
	for (int i = 0; i < 6 && *s == '.'; i++)
		if ((s = digits(s + 1)) == NULL)
			return false;
	return *s == '\0';
}

static bool what_ok(const char *s)
{
	size_t i = 0;
	for (; s[i] != '\0'; i++)
		if (s[i] < 0x20 || s[i] > 0x7e || s[i] == '"' || s[i] == '\\')
			return false;
	return i >= 1 && i <= 60;
}

static bool id_ok(const struct usbid *id)
{
	return hex(id->vendor, 4) && hex(id->product, 4) && serial_ok(id->serial) && path_ok(id->path) &&
	       hex(id->iface, 2);
}

/* They say they are the same device. */
static bool twin(const struct usbid *a, const struct usbid *b)
{
	return strcmp(a->vendor, b->vendor) == 0 && strcmp(a->product, b->product) == 0 &&
	       strcmp(a->serial, b->serial) == 0;
}

bool usb_good_serial(const char *s)
{
	static const char *const poor[] = {"1234", "12345", "123456", "1234567", "12345678", "123456789",
					   "1234567890", "0123456789", "0123456789ABCDEF", "123456789ABCDEF"};
	size_t len = strlen(s);
	if (len < 4 || !serial_ok(s))
		return false;
	const char one[2] = {s[0], '\0'};
	if (strspn(s, one) == len)
		return false; /* one character repeated */
	const char *z = s + strspn(s, "0");
	if (strlen(z) == 1 && z[0] >= '0' && z[0] <= '9')
		return false;
	for (size_t i = 0; i < sizeof poor / sizeof poor[0]; i++)
		if (strcasecmp(s, poor[i]) == 0)
			return false;
	return true;
}

const char *usbdef_label(const struct usbdef *d)
{
	return d->cfg.name[0] != '\0' ? d->cfg.name : d->what;
}

int usbdef_ssh_at(const struct usbdef *d)
{
	return ssh_at(&d->cfg, d->n);
}

static int check_rights(const struct usbdef *d, char *why, size_t len)
{
	char q[200];
	for (int i = 0; i < d->nrights; i++) {
		const struct usbright *r = &d->rights[i];
		if (!users_valid_name(r->user) || r->uid < USERS_FIRST_UID)
			return fail(why, len, "a right of user %s with uid %d", go_quotes(r->user, q, sizeof q), (int)r->uid);
		if (r->level == LEVEL_NONE)
			return fail(why, len, "%s's right is not watch, use or manage", r->user);
		for (int k = 0; k < i; k++)
			if (strcmp(d->rights[k].user, r->user) == 0)
				return fail(why, len, "%s has two rights on it", r->user);
	}
	return 0;
}

static int check_one(const struct usbdef *d, char *err, size_t errlen)
{
	char why[300], q[200], l[SYSLABEL_LEN];
	if (!usb_is(d->n))
		return fail(err, errlen, "there is no USB console %d: they are %d to %d", d->n, USB_FIRST, USB_LAST);
	if (portcfg_validate(&d->cfg, why, sizeof why) != 0)
		;
	else if (!what_ok(d->what))
		snprintf(why, sizeof why, "its kind %s", go_quotes(d->what, q, sizeof q));
	else if (d->by_serial && !usb_good_serial(d->id.serial))
		snprintf(why, sizeof why, "known by the serial number %s, which others may have",
			 go_quotes(d->id.serial, q, sizeof q));
	else if (!hex(d->id.vendor, 4) || !hex(d->id.product, 4)) {
		char q2[40];
		snprintf(why, sizeof why, "USB ID %s:%s", go_quotes(d->id.vendor, q, sizeof q),
			 go_quotes(d->id.product, q2, sizeof q2));
	} else if (!serial_ok(d->id.serial))
		snprintf(why, sizeof why, "serial number %s", go_quotes(d->id.serial, q, sizeof q));
	else if (!path_ok(d->id.path))
		snprintf(why, sizeof why, "socket %s", go_quotes(d->id.path, q, sizeof q));
	else if (!hex(d->id.iface, 2))
		snprintf(why, sizeof why, "interface %s", go_quotes(d->id.iface, q, sizeof q));
	else if (check_rights(d, why, sizeof why) == 0)
		return 0;
	return fail(err, errlen, "%s: %s", sys_label(d->n, l), why);
}

int usbdefs_check(const struct usbdef *defs, int n, char *err, size_t errlen)
{
	for (int i = 0; i < n; i++) {
		const struct usbdef *d = &defs[i];
		if (check_one(d, err, errlen) != 0)
			return -1;
		for (int k = 0; k < i; k++) {
			const struct usbdef *o = &defs[k];
			char both[2 * SYSLABEL_LEN + 8], l[SYSLABEL_LEN];
			int p = usbdef_ssh_at(d);
			sys_pair(o->n, d->n, both);
			if (o->n == d->n)
				return fail(err, errlen, "%s is there twice", sys_label(d->n, l));
			if (d->cfg.name[0] != '\0' && strcmp(d->cfg.name, o->cfg.name) == 0)
				return fail(err, errlen, "%s are both named \"%s\"", both, d->cfg.name);
			if (p != 0 && p == usbdef_ssh_at(o))
				return fail(err, errlen, "SSH to %s would both be on TCP port %d", both, p);
			bool socket = strcmp(d->id.path, o->id.path) == 0;
			if (!twin(&d->id, &o->id) || (d->id.serial[0] == '\0' && !socket))
				continue;
			if (d->by_serial != o->by_serial ||
			    (strcmp(d->id.iface, o->id.iface) == 0 && (d->by_serial || socket)))
				return fail(err, errlen, "%s would be one adapter", both);
		}
	}
	return 0;
}

int usbdefs_ssh_clash(const struct usbdef *defs, int ndefs, int n, int at, char *err, size_t errlen)
{
	for (int i = 0; at != 0 && i < ndefs; i++) {
		if (defs[i].n == n || usbdef_ssh_at(&defs[i]) != at)
			continue;
		char both[2 * SYSLABEL_LEN + 8];
		return fail(err, errlen, "SSH to %s would both be on TCP port %d",
			    sys_is(n) ? sys_pair(defs[i].n, n, both) : sys_pair(n, defs[i].n, both), at);
	}
	return 0;
}

/* ---- lists of them ---- */

void usbdef_free(struct usbdef *d)
{
	portcfg_free(&d->cfg, 1);
	free(d->rights);
	d->rights = NULL;
	d->nrights = 0;
}

void usbdefs_free(struct usbdef *defs, int n)
{
	for (int i = 0; i < n; i++)
		usbdef_free(&defs[i]);
	free(defs);
}

int usbdefs_copy(struct usbdef **to, const struct usbdef *from, int n)
{
	*to = NULL;
	if (n == 0)
		return 0;
	struct usbdef *v = malloc((size_t)n * sizeof *v);
	if (v == NULL)
		return -1;
	for (int i = 0; i < n; i++) {
		const struct usbdef *f = &from[i];
		v[i] = *f;
		v[i].rights = f->nrights > 0 ? malloc((size_t)f->nrights * sizeof *f->rights) : NULL;
		if ((f->nrights > 0 && v[i].rights == NULL) || portcfg_copy(&v[i].cfg, &f->cfg) != 0) {
			free(v[i].rights);
			usbdefs_free(v, i);
			return -1;
		}
		if (f->nrights > 0)
			memcpy(v[i].rights, f->rights, (size_t)f->nrights * sizeof *f->rights);
	}
	*to = v;
	return 0;
}

struct usbdef *usbdefs_find(struct usbdef *defs, int n, int number)
{
	for (int i = 0; i < n; i++)
		if (defs[i].n == number)
			return &defs[i];
	return NULL;
}

/* ---- the rights ---- */

enum level usbdef_level(const struct usbdef *d, const char *user, unsigned uid)
{
	for (int i = 0; i < d->nrights; i++)
		if (d->rights[i].uid == uid && strcmp(d->rights[i].user, user) == 0)
			return d->rights[i].level;
	return LEVEL_NONE;
}

static void take_right(struct usbdef *d, int i)
{
	memmove(&d->rights[i], &d->rights[i + 1], (size_t)(d->nrights - i - 1) * sizeof *d->rights);
	if (--d->nrights == 0) {
		free(d->rights);
		d->rights = NULL;
	}
}

int usbdef_give(struct usbdef *d, const char *user, unsigned uid, enum level level)
{
	int i = 0;
	while (i < d->nrights && strcmp(d->rights[i].user, user) < 0)
		i++;
	bool there = i < d->nrights && strcmp(d->rights[i].user, user) == 0;
	if (level == LEVEL_NONE) {
		if (there)
			take_right(d, i);
		return 0;
	}
	if (!there) {
		struct usbright *v = realloc(d->rights, (size_t)(d->nrights + 1) * sizeof *v);
		if (v == NULL)
			return -1;
		d->rights = v;
		memmove(&v[i + 1], &v[i], (size_t)(d->nrights - i) * sizeof *v);
		d->nrights++;
		memset(&v[i], 0, sizeof v[i]);
		snprintf(v[i].user, sizeof v[i].user, "%s", user);
	}
	d->rights[i].uid = uid;
	d->rights[i].level = level;
	return 0;
}

static bool among(const struct user *u, int n, const struct usbright *r)
{
	for (int i = 0; i < n; i++)
		if (u[i].uid == r->uid && strcmp(u[i].name, r->user) == 0)
			return true;
	return false;
}

bool usbdefs_keep(struct usbdef *defs, int n, const struct user *a, int na, const struct user *then, int nthen, bool both)
{
	bool any = false;
	for (int i = 0; i < n; i++)
		for (int k = defs[i].nrights - 1; k >= 0; k--)
			if (!among(a, na, &defs[i].rights[k]) || (both && !among(then, nthen, &defs[i].rights[k]))) {
				take_right(&defs[i], k);
				any = true;
			}
	return any;
}

int usbdefs_keep_in(const char *dir, const struct user *a, int na, const struct user *then, int nthen, bool both,
		    char *err, size_t errlen)
{
	struct usbdef *defs;
	struct buf b = {0};
	char path[PATH_MAX], why[700];
	int n, rc = 0;
	if (usbdefs_load(dir, &defs, &n, why, sizeof why) != 0)
		return 0;
	if (usbdefs_keep(defs, n, a, na, then, nthen, both)) {
		struct stat st;
		bool root = geteuid() == 0 && stat(dir, &st) == 0;
		safefile_join(path, sizeof path, dir, USB_FILE);
		usbdefs_encode(&b, defs, n);
		rc = b.oom ? fail(err, errlen, "%s", safefile_errstr(ENOMEM))
			   : safefile_write_as(path, b.p, b.len, 0600, 1, root ? st.st_uid : (uid_t)-1,
					       root ? st.st_gid : (gid_t)-1, err, errlen);
		buf_free(&b);
	}
	usbdefs_free(defs, n);
	return rc;
}

/* ---- the file ---- */

#define ROOT "fileJSON"

static int bad_type(const struct gj *v, const char *path, bool elem, const char *type, char *err, size_t errlen)
{
	gj_type_error(err, errlen, v, v->type == GJ_NUMBER, ROOT, path, elem, type);
	return -1;
}

/* A text of at most size - 1 bytes; a longer one is kept as one that no rule takes. */
static int text(const struct gj *v, const char *path, char *out, size_t size, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_STRING)
		return bad_type(v, path, false, "string", err, errlen);
	snprintf(out, size, "%s", v->len < size ? v->s : "\x01");
	return 0;
}

static int flag(const struct gj *v, const char *path, bool *out, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_TRUE && v->type != GJ_FALSE)
		return bad_type(v, path, false, "bool", err, errlen);
	*out = v->type == GJ_TRUE;
	return 0;
}

static int dec_id(const struct gj *v, const char *path, struct usbid *id, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT)
		return bad_type(v, path, false, "usbport.ID", err, errlen);
	int rc = 0;
	for (const struct gj *m = v->child; m != NULL && rc == 0; m = m->next) {
		char p[200];
		snprintf(p, sizeof p, "%.100s.%.60s", path, m->key);
		if (gj_field(m, "vendor"))
			rc = text(m, p, id->vendor, sizeof id->vendor, err, errlen);
		else if (gj_field(m, "product"))
			rc = text(m, p, id->product, sizeof id->product, err, errlen);
		else if (gj_field(m, "serial"))
			rc = text(m, p, id->serial, sizeof id->serial, err, errlen);
		else if (gj_field(m, "path"))
			rc = text(m, p, id->path, sizeof id->path, err, errlen);
		else if (gj_field(m, "iface"))
			rc = text(m, p, id->iface, sizeof id->iface, err, errlen);
	}
	return rc;
}

/* A user name, a uid and a level that no rule takes stay what the check finds wrong. */
static int dec_right(const struct gj *v, const char *path, struct usbright *r, char *err, size_t errlen)
{
	char level[8] = "";
	int64_t n;
	memset(r, 0, sizeof *r);
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT)
		return bad_type(v, path, true, "usbport.Right", err, errlen);
	for (const struct gj *m = v->child; m != NULL; m = m->next) {
		char p[260];
		int rc = 0;
		snprintf(p, sizeof p, "%.180s.%.60s", path, m->key);
		if (gj_field(m, "user"))
			rc = text(m, p, r->user, sizeof r->user, err, errlen);
		else if (gj_field(m, "level"))
			rc = text(m, p, level, sizeof level, err, errlen);
		else if (gj_field(m, "uid") && m->type != GJ_NULL) {
			if (m->type != GJ_NUMBER || gj_int(m, INT32_MIN, INT32_MAX, &n) != 0)
				return bad_type(m, p, false, "int", err, errlen);
			r->uid = n < 0 ? 0 : (unsigned)n;
		}
		if (rc != 0)
			return -1;
	}
	for (int l = LEVEL_WATCH; l <= LEVEL_MANAGE; l++)
		if (strcmp(level, level_name((enum level)l)) == 0)
			r->level = (enum level)l;
	return 0;
}

static int dec_rights(const struct gj *v, const char *path, struct usbdef *d, char *err, size_t errlen)
{
	int n = 0;
	free(d->rights); /* the last of two members holds */
	d->rights = NULL;
	d->nrights = 0;
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_ARRAY)
		return bad_type(v, path, false, "[]usbport.Right", err, errlen);
	for (const struct gj *m = v->child; m != NULL; m = m->next)
		n++;
	if (n > 0 && (d->rights = malloc((size_t)n * sizeof *d->rights)) == NULL)
		return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
	for (const struct gj *m = v->child; m != NULL; m = m->next, d->nrights++) {
		char p[240];
		snprintf(p, sizeof p, "%.200s.%d", path, d->nrights);
		if (dec_right(m, p, &d->rights[d->nrights], err, errlen) != 0)
			return -1;
	}
	return 0;
}

static int by_user(const void *a, const void *b)
{
	return strcmp(((const struct usbright *)a)->user, ((const struct usbright *)b)->user);
}

static int dec_def(const struct gj *v, const char *path, struct usbdef *d, char *err, size_t errlen)
{
	char by[8] = "", l[SYSLABEL_LEN], why[400];
	memset(d, 0, sizeof *d);
	if (v->type != GJ_OBJECT)
		return bad_type(v, path, true, "usbport.Def", err, errlen);
	int rc = 0;
	for (const struct gj *m = v->child; m != NULL && rc == 0; m = m->next) {
		char p[200];
		int64_t n;
		snprintf(p, sizeof p, "%.100s.%.60s", path, m->key);
		if (gj_field(m, "n") && m->type != GJ_NULL) {
			if (m->type != GJ_NUMBER || gj_int(m, INT32_MIN, INT32_MAX, &n) != 0)
				rc = bad_type(m, p, false, "int", err, errlen);
			else
				d->n = (int)n;
		} else if (gj_field(m, "mid"))
			rc = text(m, p, d->mid, sizeof d->mid, err, errlen);
		else if (gj_field(m, "what"))
			rc = text(m, p, d->what, sizeof d->what, err, errlen);
		else if (gj_field(m, "cable"))
			rc = flag(m, p, &d->cable, err, errlen);
		else if (gj_field(m, "syslog"))
			rc = flag(m, p, &d->syslog, err, errlen);
		else if (gj_field(m, "by"))
			rc = text(m, p, by, sizeof by, err, errlen);
		else if (gj_field(m, "id"))
			rc = dec_id(m, p, &d->id, err, errlen);
		else if (gj_field(m, "rights"))
			rc = dec_rights(m, p, d, err, errlen);
	}
	if (rc == 0 && !usb_is(d->n))
		rc = fail(err, errlen, "there is no USB console %d: they are %d to %d", d->n, USB_FIRST, USB_LAST);
	sys_label(d->n, l);
	if (rc == 0 && portcfg_from_json(v, ROOT, path, &d->cfg, why, sizeof why) != 0)
		rc = fail(err, errlen, "%s: %s", l, why);
	if (rc != 0) {
		free(d->rights);
		return -1;
	}
	d->by_serial = strcmp(by, "serial") == 0;
	if (!d->by_serial && strcmp(by, "socket") != 0) {
		char q[40];
		usbdef_free(d);
		return fail(err, errlen, "%s: known by %s", l, go_quotes(by, q, sizeof q));
	}
	return 0;
}

static int by_number(const void *a, const void *b)
{
	return ((const struct usbdef *)a)->n - ((const struct usbdef *)b)->n;
}

int usbdefs_parse(const char *data, size_t len, struct usbdef **defs, int *n, char *err, size_t errlen)
{
	struct gj *doc = NULL;
	struct usbdef *v = NULL;
	int k = 0, rc = -1;
	*defs = NULL;
	*n = 0;
	if (len > USB_FILE_MAX)
		return fail(err, errlen, "longer than %d KiB", (int)(USB_FILE_MAX >> 10));
	if (gj_parse(data, len, &doc, err, errlen) != 0)
		return -1;
	if (doc->type != GJ_OBJECT) {
		gj_type_error(err, errlen, doc, false, ROOT, NULL, false, "usbport.fileJSON");
		goto out;
	}
	const struct gj *ports = NULL;
	for (const struct gj *m = doc->child; m != NULL; m = m->next)
		if (gj_field(m, "ports"))
			ports = m->type == GJ_NULL ? NULL : m;
	if (ports != NULL && ports->type != GJ_ARRAY) {
		bad_type(ports, "ports", false, "[]usbport.Def", err, errlen);
		goto out;
	}
	if (ports != NULL && ports->child != NULL) {
		/* one more than there can be: the check says which is there twice */
		if ((v = malloc((USB_MAX + 1) * sizeof *v)) == NULL) {
			fail(err, errlen, "%s", safefile_errstr(ENOMEM));
			goto out;
		}
		for (const struct gj *m = ports->child; m != NULL && k <= USB_MAX; m = m->next) {
			char p[32];
			snprintf(p, sizeof p, "ports.%d", k);
			if (dec_def(m, p, &v[k], err, errlen) != 0)
				goto out;
			k++;
		}
	}
	if (usbdefs_check(v, k, err, errlen) != 0)
		goto out;
	if (k > 0) {
		qsort(v, (size_t)k, sizeof *v, by_number);
		for (int i = 0; i < k; i++)
			if (v[i].nrights > 1)
				qsort(v[i].rights, (size_t)v[i].nrights, sizeof *v[i].rights, by_user);
		struct usbdef *less = realloc(v, (size_t)k * sizeof *v);
		v = less != NULL ? less : v;
	}
	*defs = v;
	*n = k;
	v = NULL;
	k = 0;
	rc = 0;
out:
	usbdefs_free(v, k);
	gj_free(doc);
	return rc;
}

int usbdefs_load(const char *dir, struct usbdef **defs, int *n, char *err, size_t errlen)
{
	char path[PATH_MAX], why[600];
	struct stat st;
	*defs = NULL;
	*n = 0;
	safefile_join(path, sizeof path, dir, USB_FILE);
	if (lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	char *data = NULL;
	size_t len;
	if (safefile_read_private(path, USB_FILE_MAX, NULL, &data, &len, err, errlen) != 0)
		return -1;
	int rc = usbdefs_parse(data, len, defs, n, why, sizeof why);
	free(data);
	return rc == 0 ? 0 : fail(err, errlen, "%s: %s", path, why);
}

static void put_id(struct buf *b, const struct usbid *id)
{
	buf_addf(b, "\"vendor\":\"%s\",\"product\":\"%s\",\"serial\":", id->vendor, id->product);
	gj_quote(b, id->serial, strlen(id->serial)); /* <, > and & are written as Go does */
	buf_addf(b, ",\"path\":\"%s\",\"iface\":\"%s\"", id->path, id->iface);
}

void usbdefs_encode(struct buf *b, const struct usbdef *defs, int n)
{
	struct buf c = {0};
	buf_adds(&c, "{\"ports\":[");
	for (int i = 0; i < n; i++) {
		const struct usbdef *d = &defs[i];
		buf_addf(&c, "%s{\"n\":%d,", i > 0 ? "," : "", d->n);
		if (d->mid[0] != '\0') {
			buf_adds(&c, "\"mid\":");
			gj_quote(&c, d->mid, strlen(d->mid));
			buf_adds(&c, ",");
		}
		buf_adds(&c, "\"what\":");
		gj_quote(&c, d->what, strlen(d->what));
		buf_adds(&c, d->cable ? ",\"cable\":true,\"id\":{" : ",\"id\":{");
		put_id(&c, &d->id);
		buf_addf(&c, "},\"by\":\"%s\",", d->by_serial ? "serial" : "socket");
		for (int k = 0; k < d->nrights; k++)
			buf_addf(&c, "%s{\"user\":\"%s\",\"uid\":%u,\"level\":\"%s\"}%s", k == 0 ? "\"rights\":[" : ",",
				 d->rights[k].user, d->rights[k].uid, level_name(d->rights[k].level),
				 k == d->nrights - 1 ? "]," : "");
		portcfg_put_json(&c, &d->cfg, d->syslog);
		buf_adds(&c, "}");
	}
	buf_adds(&c, "]}");
	if (c.oom)
		b->oom = true;
	else
		sys_json_indent(b, c.p, c.len);
	buf_free(&c);
}

/* ---- the adapters ---- */

bool usb_node(const char *name)
{
	if (strncmp(name, "ttyUSB", 6) != 0 && strncmp(name, "ttyACM", 6) != 0)
		return false;
	const char *end = digits(name + 6);
	return end != NULL && *end == '\0';
}

/* dir/name's text, at most 256 bytes, without one newline at its end; false: not there. */
static bool attr(const char *dir, const char *name, char out[257])
{
	char p[PATH_MAX];
	out[0] = '\0';
	if (snprintf(p, sizeof p, "%s/%s", dir, name) >= (int)sizeof p)
		return false;
	errno = 0;
	int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	if (fd < 0)
		return false;
	size_t n = 0;
	ssize_t r = 1;
	while (n < 256 && r > 0) {
		r = read(fd, out + n, 256 - n);
		if (r > 0)
			n += (size_t)r;
	}
	int e = errno;
	close(fd);
	errno = e;
	if (n > 0 && out[n - 1] == '\n')
		n--;
	out[n] = '\0';
	if (memchr(out, '\0', n) != NULL)
		out[0] = '\x01', out[1] = '\0'; /* no rule takes it */
	return r >= 0;
}

static void put_attr(const char *dir, const char *name, char *out, size_t size)
{
	char t[257];
	attr(dir, name, t);
	snprintf(out, size, "%.*s", (int)size - 1, strlen(t) < size ? t : "\x01");
}

/* A stranger's text as it may be shown and recorded: printable ASCII without quotes, runs of
 * spaces one, 40 characters at most. */
static void cleaned(const char *s, char out[41])
{
	size_t n = 0;
	bool space = false;
	for (; *s != '\0'; s++) {
		if (*s < 0x20 || *s > 0x7e || *s == '"' || *s == '\\')
			continue;
		if (*s == ' ') {
			space = n > 0;
			continue;
		}
		if (space && n < 40)
			out[n++] = ' ';
		space = false;
		if (n < 40)
			out[n++] = *s;
	}
	if (n > 0 && out[n - 1] == ' ')
		n--;
	out[n] = '\0';
}

static const struct kind {
	const char *of, *what;
	bool cable;
} ids[] = {{"05a6:0009", "Cisco console", false}, {"04d8:00dd", "MCP2221 (Palo Alto?)", false}},
  drivers[] = {{"cdc_acm", NULL, false}, {"cp210x", "CP210x (Check Point or Cisco?)", false},
	       {"ftdi_sio", "FTDI cable", true}, {"pl2303", "Prolific cable", true}, {"ch341", "CH34x cable", true}};

/* The adapter's place and key; its interface's folder cut to its device's, in dir. */
static bool find(const char *sys, const char *node, struct usbadapter *a, char dir[PATH_MAX],
		 const struct kind **k)
{
	char p[PATH_MAX], t[257];
	memset(a, 0, sizeof *a);
	snprintf(a->node, sizeof a->node, "%s", node);
	snprintf(p, sizeof p, "%s/class/tty/%s/device", sys, node);
	if (realpath(sys, dir) == NULL)
		return false;
	size_t root = strlen(dir);
	if (realpath(p, dir) == NULL)
		return false;
	while (!attr(dir, "bInterfaceNumber", t)) {
		char *up = strrchr(dir, '/');
		if (up == NULL || (size_t)(up - dir) <= root)
			return false;
		*up = '\0';
	}
	if (!hex(t, 2))
		return false;
	memcpy(a->id.iface, t, 3);
	if (snprintf(p, sizeof p, "%s/driver", dir) >= (int)sizeof p)
		return false;
	ssize_t n = readlink(p, t, sizeof t - 1);
	if (n <= 0)
		return false;
	t[n] = '\0';
	const char *name = strrchr(t, '/') != NULL ? strrchr(t, '/') + 1 : t;
	*k = NULL;
	for (size_t i = 0; i < sizeof drivers / sizeof drivers[0]; i++)
		if (strcmp(drivers[i].of, name) == 0)
			*k = &drivers[i];
	char *up = strrchr(dir, '/');
	if (*k == NULL || up == NULL)
		return false;
	*up = '\0';
	const char *path = strrchr(dir, '/');
	if (path == NULL || strlen(path + 1) >= sizeof a->id.path)
		return false;
	snprintf(a->id.path, sizeof a->id.path, "%s", path + 1);
	int num;
	char own[16];
	if (!attr(dir, "devnum", t) || go_atoi(t, &num) != 0 || num < 0 || num > 65535)
		return false;
	snprintf(own, sizeof own, "%d", num);
	if (strcmp(own, t) != 0 || !path_ok(a->id.path))
		return false;
	snprintf(a->key, sizeof a->key, "%s:%s@%d", a->id.path, a->id.iface, num);
	return true;
}

bool usb_still(const char *sys, const char *node, const char *key)
{
	struct usbadapter a;
	const struct kind *k;
	char dir[PATH_MAX];
	return find(sys, node, &a, dir, &k) && strcmp(a.key, key) == 0;
}

bool usb_look(const char *sys, const char *node, const struct usbadapter *was, int nwas, struct usbadapter *a)
{
	char dir[PATH_MAX], t[257];
	const struct kind *k;
	if (!find(sys, node, a, dir, &k))
		return false;
	for (int i = 0; i < nwas; i++) {
		if (strcmp(was[i].key, a->key) == 0) {
			a->id = was[i].id;
			memcpy(a->what, was[i].what, sizeof a->what);
			a->cable = was[i].cable;
			return true;
		}
	}
	put_attr(dir, "idVendor", a->id.vendor, sizeof a->id.vendor);
	put_attr(dir, "idProduct", a->id.product, sizeof a->id.product);
	if (!attr(dir, "serial", t) && errno != ENOENT)
		return false; /* not "none": it could be taken for another adapter (at the next look) */
	snprintf(a->id.serial, sizeof a->id.serial, "%.*s", (int)sizeof a->id.serial - 1, strlen(t) < sizeof a->id.serial ? t : "\x01");
	if (!serial_ok(a->id.serial))
		a->id.serial[0] = '\0';
	if (!id_ok(&a->id))
		return false;
	/* what it is */
	char vp[12], says[41], base[45];
	snprintf(vp, sizeof vp, "%s:%s", a->id.vendor, a->id.product);
	for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++)
		if (strcmp(ids[i].of, vp) == 0)
			k = &ids[i];
	attr(dir, "product", t);
	cleaned(t, says);
	snprintf(base, sizeof base, "%s", k->what != NULL ? k->what : says[0] != '\0' ? says : "USB serial");
	a->cable = k->cable;
	long i = strtol(a->id.iface, NULL, 16);
	if (i != 0)
		snprintf(a->what, sizeof a->what, "%s, interface %ld", base, i);
	else
		snprintf(a->what, sizeof a->what, "%s", base);
	return true;
}

static int by_node(const void *a, const void *b)
{
	const char *x = a, *y = b;
	int c = strncmp(x, y, 6);
	return c != 0 ? c : atoi(x + 6) - atoi(y + 6);
}

/* The names in the class folder: *names malloc'd (none: NULL), or only whether there is one. */
static int nodes(const char *sys, char (**names)[12])
{
	char p[PATH_MAX];
	snprintf(p, sizeof p, "%s/class/tty", sys);
	DIR *d = opendir(p);
	if (d == NULL)
		return errno == ENOENT ? 0 : -1;
	int n = 0, cap = 0;
	for (struct dirent *e; (e = readdir(d)) != NULL;) {
		if (!usb_node(e->d_name))
			continue;
		if (names == NULL) {
			n = 1;
			break;
		}
		if (n == cap) {
			char(*v)[12] = realloc(*names, (size_t)(cap += 16) * sizeof *v);
			if (v == NULL) {
				n = -1;
				break;
			}
			*names = v;
		}
		snprintf((*names)[n++], 12, "%.11s", e->d_name);
	}
	closedir(d);
	return n;
}

int usb_any(const char *sys)
{
	return nodes(sys, NULL);
}

int usb_scan(const char *sys, const struct usbadapter *was, int nwas, struct usbadapter **out, int *ignored)
{
	char(*names)[12] = NULL;
	*out = NULL;
	*ignored = 0;
	int n = nodes(sys, &names), found = 0;
	if (n > 0)
		qsort(names, (size_t)n, sizeof *names, by_node);
	if (n > USB_LOOK_MAX) {
		*ignored = n - USB_LOOK_MAX;
		n = USB_LOOK_MAX;
	}
	if (n > 0 && (*out = malloc((size_t)n * sizeof **out)) == NULL)
		n = -1;
	for (int i = 0; i < n; i++)
		found += usb_look(sys, names[i], was, nwas, &(*out)[found]);
	free(names);
	return n < 0 ? -1 : found;
}

/* ---- which port is which ---- */

/* How many devices say they are id. */
static int devices(const struct usbadapter *as, int nas, const struct usbid *id)
{
	int n = 0;
	for (int i = 0; i < nas; i++) {
		if (!twin(&as[i].id, id))
			continue;
		int k = 0;
		while (k < i && !(twin(&as[k].id, id) && strcmp(as[k].id.path, as[i].id.path) == 0))
			k++;
		n += k == i;
	}
	return n;
}

unsigned usb_match(struct usbadapter *as, int nas, struct usbdef *defs, int ndefs, bool *moved)
{
	unsigned shared = 0;
	*moved = false;
	for (int i = 0; i < nas; i++) {
		as[i].n = 0;
		as[i].by_serial = usb_good_serial(as[i].id.serial) && devices(as, nas, &as[i].id) == 1;
	}
	for (int i = 0; i < ndefs; i++) {
		if (defs[i].by_serial && devices(as, nas, &defs[i].id) > 1) {
			defs[i].by_serial = false;
			shared |= 1u << (defs[i].n - USB_FIRST);
		}
	}
	for (int i = 0; i < ndefs; i++) {
		struct usbdef *d = &defs[i];
		for (int k = 0; k < nas; k++) {
			struct usbadapter *a = &as[k];
			bool socket = strcmp(a->id.path, d->id.path) == 0;
			if (a->n != 0 || !twin(&a->id, &d->id) || strcmp(a->id.iface, d->id.iface) != 0 ||
			    (!d->by_serial && !socket))
				continue;
			a->n = d->n;
			if (!socket) {
				memcpy(d->id.path, a->id.path, sizeof d->id.path);
				*moved = true;
			}
			break;
		}
	}
	return shared;
}

bool usb_known_by_serial(const struct usbadapter *a, const struct usbdef *defs, int ndefs, int skip)
{
	if (!a->by_serial)
		return false;
	for (int i = 0; i < ndefs; i++)
		if (defs[i].n != skip && twin(&defs[i].id, &a->id) &&
		    (!defs[i].by_serial || strcmp(defs[i].id.iface, a->id.iface) == 0))
			return false;
	return true;
}

const char *usb_describe(const char *what, const struct usbid *id, char out[USB_DESCRIBE])
{
	char number[90] = "no serial number";
	if (id->serial[0] != '\0')
		snprintf(number, sizeof number, "serial number \"%s\"", id->serial);
	snprintf(out, USB_DESCRIBE, "\"%s\" (%s:%s, %s, socket %s)", what, id->vendor, id->product, number, id->path);
	return out;
}
