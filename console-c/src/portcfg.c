/* SPDX-License-Identifier: GPL-2.0-only */
/* portcfg: see portcfg.h. The models are console/internal/portcfg/portcfg.go,
 * console/internal/port/port.go (Settings), console/internal/alert (Check),
 * console/internal/devices (Valid) and listeners() in console/cmd/con-consoled/main.go. */
#include "portcfg.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "gojson.h"
#include "safefile.h"
#include "sysdef.h"
#include "usbdef.h"

const struct line line_default = {.baud = 9600, .data_bits = 8, .parity = 'N', .stop_bits = 1};

static const int bauds[] = {300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400};

/* Go's devices.Types, by key: what a port's device type may be ("" too). */
static const char *const device_keys[] = {"cisco-ios", "cisco-nxos", "cisco-asa", "juniper",
					  "extreme", "alcatel", "dell", "arista", "aruba",
					  "ruckus", "fortigate", "paloalto", "mikrotik", "linux",
					  "bootloader", "other"};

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

/* ---- the checks, on the settings as decoded (texts of any length) ---- */

struct fstr {
	const char *s;
	size_t len;
};

/* One port's settings, its texts where they are (the parsed file, or a struct portcfg). */
struct view {
	struct fstr name, device, parity;
	const struct fstr *alerts;
	int nalerts;
	int64_t idle_min, ssh_port, baud, data_bits, stop_bits;
};

static bool fstr_is(struct fstr s, const char *lit)
{
	return s.len == strlen(lit) && memcmp(s.s, lit, s.len) == 0;
}

/* Go's port.Settings.Validate. */
static int check_line(const struct view *v, char *err, size_t errlen)
{
	bool known = false;
	for (size_t i = 0; i < sizeof bauds / sizeof bauds[0]; i++)
		known |= v->baud == bauds[i];
	if (!known)
		return fail(err, errlen, "speed %lld is not one the ports have", (long long)v->baud);
	if (v->data_bits != 7 && v->data_bits != 8)
		return fail(err, errlen, "data bits must be 7 or 8");
	if (!fstr_is(v->parity, "N") && !fstr_is(v->parity, "E") && !fstr_is(v->parity, "O"))
		return fail(err, errlen, "parity must be N, E or O");
	if (v->stop_bits != 1 && v->stop_bits != 2)
		return fail(err, errlen, "stop bits must be 1 or 2");
	return 0;
}

/* Go's nameRE, ^[A-Za-z0-9._-]{0,32}$. */
static bool valid_name(struct fstr s)
{
	if (s.len > 32)
		return false;
	for (size_t i = 0; i < s.len; i++) {
		unsigned char c = (unsigned char)s.s[i];
		if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') &&
		    c != '.' && c != '_' && c != '-')
			return false;
	}
	return true;
}

/* Go's alert.Check: at most 16 texts, each 1 to 64 bytes (Go's len: gj_parse's C0 80 is
 * one NUL byte there) and no rune below 0x20 nor 0x7f. */
static int check_alerts(const struct fstr *a, int n, char *err, size_t errlen)
{
	if (n > PORTCFG_MAX_ALERTS)
		return fail(err, errlen, "at most %d texts to alert on", PORTCFG_MAX_ALERTS);
	for (int i = 0; i < n; i++) {
		const unsigned char *s = (const unsigned char *)a[i].s;
		size_t golen = a[i].len;
		for (size_t k = 0; k + 1 < a[i].len; k++)
			if (s[k] == 0xc0 && s[k + 1] == 0x80)
				golen--;
		if (golen == 0 || golen > PORTCFG_MAX_ALERT_LEN)
			return failq(err, errlen, "a text to alert on is 1 to 64 characters: ", a[i].s,
				     a[i].len, "");
		for (size_t k = 0; k < a[i].len;) {
			size_t size;
			int32_t r = go_decode_rune(s + k, a[i].len - k, &size);
			if (r < 0x20 || r == 0x7f)
				return failq(err, errlen, "a text to alert on holds a control character: ",
					     a[i].s, a[i].len, "");
			k += size;
		}
	}
	return 0;
}

static bool valid_device(struct fstr s)
{
	if (s.len == 0)
		return true;
	for (size_t i = 0; i < sizeof device_keys / sizeof device_keys[0]; i++)
		if (fstr_is(s, device_keys[i]))
			return true;
	return false;
}

/* Go's Config.Validate. */
static int check(const struct view *v, char *err, size_t errlen)
{
	if (!valid_name(v->name))
		return failq(err, errlen, "the name ", v->name.s, v->name.len,
			     ": at most 32 letters, digits, '.', '-' and '_'");
	if (check_alerts(v->alerts, v->nalerts, err, errlen) != 0)
		return -1;
	if (!valid_device(v->device))
		return failq(err, errlen, "unknown device type ", v->device.s, v->device.len, "");
	if (v->idle_min < 0 || v->idle_min > PORTCFG_MAX_IDLE_MIN)
		return fail(err, errlen, "idle time %lld minutes: 0 (never) to %d",
			    (long long)v->idle_min, PORTCFG_MAX_IDLE_MIN);
	if (v->ssh_port < 0 || v->ssh_port > 65535)
		return fail(err, errlen, "TCP port %lld: a TCP port is 1 to 65535",
			    (long long)v->ssh_port);
	if (v->ssh_port == 22)
		return fail(err, errlen, "TCP port 22 is the unit's own SSH");
	if (v->ssh_port == 443)
		return fail(err, errlen, "TCP port 443 is the web UI");
	return check_line(v, err, errlen);
}

/* ---- the public checks ---- */

static void view_line(struct view *v, const struct line *l, char parity[2])
{
	parity[0] = l->parity;
	parity[1] = '\0';
	v->parity = (struct fstr){parity, l->parity != '\0'};
	v->baud = l->baud;
	v->data_bits = l->data_bits;
	v->stop_bits = l->stop_bits;
}

int line_validate(const struct line *l, char *err, size_t errlen)
{
	struct view v = {0};
	char parity[2];
	view_line(&v, l, parity);
	return check_line(&v, err, errlen);
}

void line_short(const struct line *l, char out[32])
{
	char parity[2] = {l->parity, '\0'};
	snprintf(out, 32, "%d %d%s%d%s", l->baud, l->data_bits, parity, l->stop_bits,
		 l->rtscts ? " RTS/CTS" : "");
}

void portcfg_default(struct portcfg *c)
{
	memset(c, 0, sizeof *c);
	c->line = line_default;
}

void portcfg_free(struct portcfg *c, int n)
{
	for (int i = 0; i < n; i++) {
		for (int k = 0; k < c[i].nalerts; k++) {
			free(c[i].alerts[k]);
			c[i].alerts[k] = NULL;
		}
		c[i].nalerts = 0;
	}
}

int portcfg_validate(const struct portcfg *c, char *err, size_t errlen)
{
	struct fstr alerts[PORTCFG_MAX_ALERTS];
	int n = c->nalerts < 0 ? 0 : c->nalerts > PORTCFG_MAX_ALERTS ? PORTCFG_MAX_ALERTS : c->nalerts;
	for (int i = 0; i < n; i++)
		alerts[i] = (struct fstr){c->alerts[i], strlen(c->alerts[i])};
	struct view v = {
		.name = {c->name, strnlen(c->name, sizeof c->name)},
		.device = {c->device, strnlen(c->device, sizeof c->device)},
		.alerts = alerts,
		.nalerts = n,
		.idle_min = c->idle_min,
		.ssh_port = c->ssh_port,
	};
	char parity[2];
	view_line(&v, &c->line, parity);
	return check(&v, err, errlen);
}

int ssh_at(const struct portcfg *c, int n)
{
	if (c->ssh_off)
		return 0;
	if (c->ssh_port != 0)
		return c->ssh_port;
	return PORTCFG_FIRST_SSH_PORT + n;
}

int portcfg_check_unique(const struct portcfg *cfgs, int n, char *err, size_t errlen)
{
	for (int i = 0; i < n; i++) {
		int p = ssh_at(&cfgs[i], i + 1);
		if (p == 0)
			continue;
		for (int j = 0; j < i; j++)
			if (ssh_at(&cfgs[j], j + 1) == p)
				return fail(err, errlen,
					    "SSH to ports %d and %d would both be on TCP port %d", j + 1,
					    i + 1, p);
	}
	for (int i = 0; i < n; i++) {
		if (cfgs[i].name[0] == '\0')
			continue;
		for (int j = 0; j < i; j++)
			if (strcmp(cfgs[j].name, cfgs[i].name) == 0) {
				char before[64];
				snprintf(before, sizeof before, "ports %d and %d are both named ", j + 1,
					 i + 1);
				return failq(err, errlen, before, cfgs[i].name, strlen(cfgs[i].name), "");
			}
	}
	return 0;
}

/* ---- reading the file, as Go's encoding/json decodes it ---- */

/* How a document is read: the file (root "file", unknown members ignored, entries with
 * "n"), or one port's settings from a request (portops.DecodeSettings: root "Config",
 * DisallowUnknownFields, no "n"). */
struct dec {
	const char *root;
	bool strict;
};

static const struct dec dec_file_rules = {"file", false};
static const struct dec dec_config_rules = {"Config", true};

/* DisallowUnknownFields: `json: unknown field "KEY"`. */
static int unknown_field(const struct gj *m, char *err, size_t errlen)
{
	struct buf b = {0};
	go_quote(&b, m->key, m->keylen);
	fail(err, errlen, "json: unknown field %s", b.oom ? "\"?\"" : buf_str(&b));
	buf_free(&b);
	return -1;
}

struct fstrs {
	struct fstr *v;
	int n;
};

struct fentry {
	int64_t n;
	struct fstr name, device, parity;
	bool off, ssh_off, log_off, rtscts;
	int64_t baud, data_bits, stop_bits, ssh_port, idle_min;
	struct fstrs alerts;
};

struct ffile {
	struct fentry *v;
	int n;
};

/* An entry's zero value, as Go's: every number 0, every text "", no alerts. */
static void fentry_init(struct fentry *e)
{
	memset(e, 0, sizeof *e);
	e->name.s = e->device.s = e->parity.s = "";
}

static void ffile_free(struct ffile *f)
{
	for (int i = 0; i < f->n; i++)
		free(f->v[i].alerts.v);
	free(f->v);
	f->v = NULL;
	f->n = 0;
}

/* path.key (the file's own member name), key alone at the top (path ""); cut short if very
 * long (an error text). */
static void sub_path(char *out, size_t outlen, const char *path, const char *key)
{
	if (snprintf(out, outlen, "%s%s%s", path, path[0] != '\0' ? "." : "", key) < 0)
		out[0] = '\0';
}

static void index_path(char *out, size_t outlen, const char *path, int i)
{
	if (snprintf(out, outlen, "%s.%d", path, i) < 0)
		out[0] = '\0';
}

static int count_members(const struct gj *v)
{
	int n = 0;
	for (const struct gj *m = v->child; m; m = m->next)
		n++;
	return n;
}

static int dec_string(const struct dec *d, const struct gj *v, struct fstr *out, const char *path,
		      bool in_array, char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_STRING) {
		gj_type_error(err, errlen, v, false, d->root, path, in_array, "string");
		return -1;
	}
	*out = (struct fstr){v->s, v->len};
	return 0;
}

/* Go's int on the SLC: 32 bits. */
static int dec_int(const struct dec *d, const struct gj *v, int64_t *out, const char *path,
		   char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_NUMBER || gj_int(v, INT32_MIN, INT32_MAX, out) != 0) {
		gj_type_error(err, errlen, v, true, d->root, path, false, "int");
		return -1;
	}
	return 0;
}

static int dec_bool(const struct dec *d, const struct gj *v, bool *out, const char *path,
		    char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_TRUE && v->type != GJ_FALSE) {
		gj_type_error(err, errlen, v, false, d->root, path, false, "bool");
		return -1;
	}
	*out = v->type == GJ_TRUE;
	return 0;
}

/* A JSON array into a slice, as Go's v1 decoder: null makes it nil; an array is decoded into
 * the elements already there (an element's null keeps its value), new ones from zero, and
 * the slice cut to the array's length. */
static int dec_strs(const struct dec *d, const struct gj *v, struct fstrs *f, const char *path,
		    char *err, size_t errlen)
{
	if (v->type == GJ_NULL) {
		free(f->v);
		*f = (struct fstrs){NULL, 0};
		return 0;
	}
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, d->root, path, false, "[]string");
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
	int i = 0;
	for (const struct gj *e = v->child; e; e = e->next, i++) {
		char p[1024];
		index_path(p, sizeof p, path, i);
		if (dec_string(d, e, &f->v[i], p, true, err, errlen) != 0)
			return -1;
	}
	return 0;
}

/* port.Settings, into the entry's line fields (null keeps them; members merge). */
static int dec_line(const struct dec *d, const struct gj *v, struct fentry *e, const char *path,
		    char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, d->root, path, false, "port.Settings");
		return -1;
	}
	for (const struct gj *m = v->child; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		int rc = 0;
		if (gj_field(m, "baud"))
			rc = dec_int(d, m, &e->baud, p, err, errlen);
		else if (gj_field(m, "data_bits"))
			rc = dec_int(d, m, &e->data_bits, p, err, errlen);
		else if (gj_field(m, "parity"))
			rc = dec_string(d, m, &e->parity, p, false, err, errlen);
		else if (gj_field(m, "stop_bits"))
			rc = dec_int(d, m, &e->stop_bits, p, err, errlen);
		else if (gj_field(m, "rtscts"))
			rc = dec_bool(d, m, &e->rtscts, p, err, errlen);
		else if (d->strict)
			rc = unknown_field(m, err, errlen);
		if (rc != 0)
			return -1;
	}
	return 0;
}

/* fileEntry: n, and Config's fields promoted from it; or (d->strict) a Config alone. */
static int dec_entry(const struct dec *d, const struct gj *v, struct fentry *e, const char *path,
		     char *err, size_t errlen)
{
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, d->root, path, true, "portcfg.fileEntry");
		return -1;
	}
	for (const struct gj *m = v->child; m; m = m->next) {
		char p[1024];
		sub_path(p, sizeof p, path, m->key);
		int rc = 0;
		if (!d->strict && gj_field(m, "n"))
			rc = dec_int(d, m, &e->n, p, err, errlen);
		else if (gj_field(m, "name"))
			rc = dec_string(d, m, &e->name, p, false, err, errlen);
		else if (gj_field(m, "off"))
			rc = dec_bool(d, m, &e->off, p, err, errlen);
		else if (gj_field(m, "line"))
			rc = dec_line(d, m, e, p, err, errlen);
		else if (gj_field(m, "ssh_off"))
			rc = dec_bool(d, m, &e->ssh_off, p, err, errlen);
		else if (gj_field(m, "ssh_port"))
			rc = dec_int(d, m, &e->ssh_port, p, err, errlen);
		else if (gj_field(m, "log_off"))
			rc = dec_bool(d, m, &e->log_off, p, err, errlen);
		else if (gj_field(m, "alerts"))
			rc = dec_strs(d, m, &e->alerts, p, err, errlen);
		else if (gj_field(m, "idle_min"))
			rc = dec_int(d, m, &e->idle_min, p, err, errlen);
		else if (gj_field(m, "device"))
			rc = dec_string(d, m, &e->device, p, false, err, errlen);
		else if (d->strict)
			rc = unknown_field(m, err, errlen);
		if (rc != 0)
			return -1;
	}
	return 0;
}

static int dec_entries(const struct dec *d, const struct gj *v, struct ffile *f, const char *path,
		       char *err, size_t errlen)
{
	if (v->type == GJ_NULL) {
		ffile_free(f);
		return 0;
	}
	if (v->type != GJ_ARRAY) {
		gj_type_error(err, errlen, v, false, d->root, path, false, "[]portcfg.fileEntry");
		return -1;
	}
	int m = count_members(v);
	if (m > f->n) {
		struct fentry *nv = realloc(f->v, (size_t)m * sizeof *nv);
		if (nv == NULL)
			return fail_oom(err, errlen);
		for (int i = f->n; i < m; i++)
			fentry_init(&nv[i]);
		f->v = nv;
	} else {
		for (int i = m; i < f->n; i++)
			free(f->v[i].alerts.v);
	}
	f->n = m;
	int i = 0;
	for (const struct gj *e = v->child; e; e = e->next, i++) {
		char p[1024];
		index_path(p, sizeof p, path, i);
		if (dec_entry(d, e, &f->v[i], p, err, errlen) != 0)
			return -1;
	}
	return 0;
}

static int dec_file(const struct gj *v, struct ffile *f, char *err, size_t errlen)
{
	const struct dec *d = &dec_file_rules;
	if (v->type == GJ_NULL)
		return 0;
	if (v->type != GJ_OBJECT) {
		gj_type_error(err, errlen, v, false, d->root, NULL, false, "portcfg.file");
		return -1;
	}
	for (const struct gj *m = v->child; m; m = m->next)
		if (gj_field(m, "ports") && dec_entries(d, m, f, m->key, err, errlen) != 0)
			return -1;
	return 0;
}

static struct view entry_view(const struct fentry *e)
{
	return (struct view){
		.name = e->name,
		.device = e->device,
		.parity = e->parity,
		.alerts = e->alerts.v,
		.nalerts = e->alerts.n,
		.idle_min = e->idle_min,
		.ssh_port = e->ssh_port,
		.baud = e->baud,
		.data_bits = e->data_bits,
		.stop_bits = e->stop_bits,
	};
}

/* A checked entry as a port's settings (its alert texts copied). */
static int take_entry(const struct fentry *e, struct portcfg *c)
{
	portcfg_default(c);
	memcpy(c->name, e->name.s, e->name.len);
	memcpy(c->device, e->device.s, e->device.len);
	c->off = e->off;
	c->line = (struct line){(int)e->baud, (int)e->data_bits, e->parity.s[0], (int)e->stop_bits,
				e->rtscts};
	c->ssh_off = e->ssh_off;
	c->ssh_port = (int)e->ssh_port;
	c->log_off = e->log_off;
	c->idle_min = (int)e->idle_min;
	for (int k = 0; k < e->alerts.n; k++) {
		char *t = malloc(e->alerts.v[k].len + 1);
		if (t == NULL) {
			portcfg_free(c, 1);
			return -1;
		}
		memcpy(t, e->alerts.v[k].s, e->alerts.v[k].len);
		t[e->alerts.v[k].len] = '\0';
		c->alerts[c->nalerts++] = t;
	}
	return 0;
}

int portcfg_load(const char *path, int nports, struct portcfg out[PORTCFG_MAX_PORTS],
		 char *err, size_t errlen)
{
	if (nports < 0 || nports > PORTCFG_MAX_PORTS) {
		errno = EINVAL;
		return fail(err, errlen, "%d ports: a unit has 0 to %d", nports, PORTCFG_MAX_PORTS);
	}
	struct stat st;
	if (lstat(path, &st) != 0) {
		if (errno != ENOENT)
			return fail(err, errlen, "lstat %s: %s", path, safefile_errstr(errno));
		for (int i = 0; i < nports; i++)
			portcfg_default(&out[i]);
		return nports;
	}
	char *data = NULL;
	size_t len = 0;
	if (safefile_read_private(path, PORTCFG_READ_MAX, NULL, &data, &len, err, errlen) != 0)
		return -1;
	struct gj *doc = NULL;
	struct ffile f = {0};
	struct portcfg all[PORTCFG_MAX_PORTS];
	int total = 0, rc = -1;
	char msg[1024];
	if (gj_parse(data, len, &doc, msg, sizeof msg) != 0) {
		fail(err, errlen, "%s: %s", path, msg);
		goto out;
	}
	if (dec_file(doc, &f, msg, sizeof msg) != 0) {
		fail(err, errlen, "%s: %s", path, msg);
		goto out;
	}
	/* Go's loadAll: each entry checked in the file's order; the last for a port wins. */
	int which[PORTCFG_MAX_PORTS];
	for (int i = 0; i < PORTCFG_MAX_PORTS; i++)
		which[i] = -1;
	total = nports;
	for (int i = 0; i < f.n; i++) {
		const struct fentry *e = &f.v[i];
		if (e->n < 1 || e->n > PORTCFG_MAX_PORTS) {
			fail(err, errlen, "%s: port %lld", path, (long long)e->n);
			goto out;
		}
		struct view v = entry_view(e);
		if (check(&v, msg, sizeof msg) != 0) {
			fail(err, errlen, "%s: port %lld: %s", path, (long long)e->n, msg);
			goto out;
		}
		which[e->n - 1] = i;
		if (e->n > total)
			total = (int)e->n;
	}
	int made = 0;
	for (; made < total; made++) {
		if (which[made] < 0) {
			portcfg_default(&all[made]);
		} else if (take_entry(&f.v[which[made]], &all[made]) != 0) {
			portcfg_free(all, made);
			fail_oom(err, errlen);
			goto out;
		}
	}
	if (portcfg_check_unique(all, total, msg, sizeof msg) != 0) {
		portcfg_free(all, total);
		fail(err, errlen, "%s: %s", path, msg);
		goto out;
	}
	memcpy(out, all, (size_t)total * sizeof *out);
	rc = total;
out:
	ffile_free(&f);
	gj_free(doc);
	free(data);
	if (rc < 0 && errno != ENOMEM)
		errno = EINVAL;
	return rc;
}

int portcfg_decode(const char *data, size_t len, struct portcfg *out, char *err,
		   size_t errlen)
{
	const struct dec *d = &dec_config_rules;
	struct gj *doc = NULL;
	size_t used;
	struct fentry e;
	fentry_init(&e);
	int rc = PORTCFG_DECODE_BAD;
	if (gj_parse_first(data, len, &doc, &used, err, errlen) != 0)
		goto out;
	if (doc->type != GJ_OBJECT && doc->type != GJ_NULL) {
		gj_type_error(err, errlen, doc, false, d->root, NULL, false, "portcfg.Config");
		goto out;
	}
	if (dec_entry(d, doc, &e, "", err, errlen) != 0)
		goto out;
	struct view v = entry_view(&e);
	rc = PORTCFG_DECODE_INVALID;
	if (check(&v, err, errlen) != 0)
		goto out;
	rc = PORTCFG_DECODE_BAD;
	if (take_entry(&e, out) != 0) {
		fail_oom(err, errlen);
		goto out;
	}
	rc = 0;
out:
	free(e.alerts.v);
	gj_free(doc);
	return rc;
}

int portcfg_from_json(const struct gj *v, const char *root, const char *path, struct portcfg *out,
		      char *err, size_t errlen)
{
	const struct dec d = {root, false};
	struct fentry e;
	fentry_init(&e);
	int rc = dec_entry(&d, v, &e, path, err, errlen);
	struct view w = entry_view(&e);
	if (rc == 0)
		rc = check(&w, err, errlen);
	if (rc == 0 && take_entry(&e, out) != 0)
		rc = fail_oom(err, errlen);
	free(e.alerts.v);
	return rc;
}

int portcfg_copy(struct portcfg *to, const struct portcfg *from)
{
	*to = *from;
	to->nalerts = 0;
	for (int i = 0; i < from->nalerts; i++) {
		if ((to->alerts[i] = strdup(from->alerts[i])) == NULL) {
			portcfg_free(to, 1);
			return -1;
		}
		to->nalerts++;
	}
	return 0;
}

bool portcfg_same(const struct portcfg *a, const struct portcfg *b)
{
	if (strcmp(a->name, b->name) != 0 || a->off != b->off || a->line.baud != b->line.baud ||
	    a->line.data_bits != b->line.data_bits || a->line.parity != b->line.parity ||
	    a->line.stop_bits != b->line.stop_bits || a->line.rtscts != b->line.rtscts ||
	    a->ssh_off != b->ssh_off || a->ssh_port != b->ssh_port || a->log_off != b->log_off ||
	    a->idle_min != b->idle_min || strcmp(a->device, b->device) != 0 || a->nalerts != b->nalerts)
		return false;
	for (int i = 0; i < a->nalerts; i++)
		if (strcmp(a->alerts[i], b->alerts[i]) != 0)
			return false;
	return true;
}

/* ---- writing ---- */

void portcfg_put_json(struct buf *b, const struct portcfg *c, bool syslog)
{
	char parity[2] = {c->line.parity, '\0'};
	if (c->name[0] != '\0') {
		buf_adds(b, "\"name\":");
		gj_quote(b, c->name, strlen(c->name));
		buf_adds(b, ",");
	}
	buf_addf(b, "%s\"line\":{\"baud\":%d,\"data_bits\":%d,\"parity\":\"%s\",\"stop_bits\":%d,\"rtscts\":%s}",
		 c->off ? "\"off\":true," : "", c->line.baud, c->line.data_bits, parity, c->line.stop_bits,
		 c->line.rtscts ? "true" : "false");
	if (c->ssh_off)
		buf_adds(b, ",\"ssh_off\":true");
	if (c->ssh_port != 0)
		buf_addf(b, ",\"ssh_port\":%d", c->ssh_port);
	if (c->log_off)
		buf_adds(b, ",\"log_off\":true");
	if (syslog)
		buf_adds(b, ",\"syslog\":true");
	for (int i = 0; i < c->nalerts; i++) {
		buf_adds(b, i == 0 ? ",\"alerts\":[" : ",");
		gj_quote(b, c->alerts[i], strlen(c->alerts[i]));
	}
	if (c->nalerts > 0)
		buf_adds(b, "]");
	if (c->idle_min != 0)
		buf_addf(b, ",\"idle_min\":%d", c->idle_min);
	if (c->device[0] != '\0') {
		buf_adds(b, ",\"device\":");
		gj_quote(b, c->device, strlen(c->device));
	}
}

/* Put data at path whole, as the Go code's os.CreateTemp(dir, prefix + "*"), chmod (before
 * the write when chmod_first, as Save; after it, as writeWhole), write, Sync, Close and
 * safefile.Rename (which flushes the directory). The temporary file goes on failure. */
static int write_whole(const char *path, const char *prefix, const struct buf *data,
		       mode_t mode, bool chmod_first, char *err, size_t errlen)
{
	if (data->oom)
		return fail_oom(err, errlen);
	return safefile_replace(path, prefix, data->len ? data->p : "", data->len, mode,
				SAFEFILE_SYNC_DIR | (chmod_first ? SAFEFILE_CHMOD_FIRST : 0), err,
				errlen);
}

/* json.MarshalIndent(file, "", "  ") and a newline. */
static void marshal(const struct portcfg *cfgs, int n, struct buf *b)
{
	buf_adds(b, n > 0 ? "{\n  \"ports\": [" : "{\n  \"ports\": []\n}\n");
	for (int i = 0; i < n; i++) {
		const struct portcfg *c = &cfgs[i];
		buf_addf(b, "%s\n    {\n      \"n\": %d", i == 0 ? "" : ",", i + 1);
		if (c->name[0] != '\0') {
			buf_adds(b, ",\n      \"name\": ");
			gj_quote(b, c->name, strnlen(c->name, sizeof c->name));
		}
		if (c->off)
			buf_adds(b, ",\n      \"off\": true");
		char parity[2] = {c->line.parity, '\0'};
		buf_addf(b, ",\n      \"line\": {\n        \"baud\": %d,\n        \"data_bits\": %d,\n        \"parity\": ",
			 c->line.baud, c->line.data_bits);
		gj_quote(b, parity, strlen(parity));
		buf_addf(b, ",\n        \"stop_bits\": %d,\n        \"rtscts\": %s\n      }",
			 c->line.stop_bits, c->line.rtscts ? "true" : "false");
		if (c->ssh_off)
			buf_adds(b, ",\n      \"ssh_off\": true");
		if (c->ssh_port != 0)
			buf_addf(b, ",\n      \"ssh_port\": %d", c->ssh_port);
		if (c->log_off)
			buf_adds(b, ",\n      \"log_off\": true");
		if (c->nalerts > 0) {
			buf_adds(b, ",\n      \"alerts\": [");
			for (int k = 0; k < c->nalerts; k++) {
				buf_adds(b, k == 0 ? "\n        " : ",\n        ");
				gj_quote(b, c->alerts[k], strlen(c->alerts[k]));
			}
			buf_adds(b, "\n      ]");
		}
		if (c->idle_min != 0)
			buf_addf(b, ",\n      \"idle_min\": %d", c->idle_min);
		if (c->device[0] != '\0') {
			buf_adds(b, ",\n      \"device\": ");
			gj_quote(b, c->device, strnlen(c->device, sizeof c->device));
		}
		buf_adds(b, "\n    }");
	}
	if (n > 0)
		buf_adds(b, "\n  ]\n}\n");
}

int portcfg_save(const char *path, const struct portcfg *cfgs, int n, char *err,
		 size_t errlen)
{
	struct buf b = {0};
	marshal(cfgs, n, &b);
	int rc = write_whole(path, ".ports-", &b, 0600, true, err, errlen);
	buf_free(&b);
	return rc;
}

int write_listeners(const char *conf, const char *gateports, const struct portcfg *cfgs,
		    int nports, char *err, size_t errlen)
{
	return write_listeners_systems(conf, gateports, cfgs, nports, NULL, 0, stderr, err, errlen);
}

int write_listeners_systems(const char *conf, const char *gateports, const struct portcfg *cfgs,
			    int nports, const struct sysdef *defs, int ndefs, FILE *msg, char *err,
			    size_t errlen)
{
	return write_listeners_all(conf, gateports, cfgs, nports, NULL, 0, defs, ndefs, msg, err, errlen);
}

int write_listeners_all(const char *conf, const char *gateports, const struct portcfg *cfgs,
			int nports, const struct usbdef *usb, int nusb, const struct sysdef *defs,
			int ndefs, FILE *msg, char *err, size_t errlen)
{
	/* Ruling R15: root runs what this writes, so it is checked here too, whatever the
	 * settings went through. */
	if (nports < 0 || nports > PORTCFG_MAX_PORTS)
		return fail(err, errlen, "listeners: %d ports, at most %d", nports, PORTCFG_MAX_PORTS);
	for (int i = 0; i < nports; i++) {
		int p = ssh_at(&cfgs[i], i + 1);
		if (p == 0)
			continue;
		if (p < 1 || p > 65535)
			return fail(err, errlen, "port %d: TCP port %d: a TCP port is 1 to 65535", i + 1, p);
		if (p == 22)
			return fail(err, errlen, "port %d: TCP port 22 is the unit's own SSH", i + 1);
		if (p == 443)
			return fail(err, errlen, "port %d: TCP port 443 is the web UI", i + 1);
	}
	struct buf c = {0}, g = {0};
	buf_adds(&c, "# SSH to the device ports: made by con-consoled listeners from the port settings.\n");
	for (int i = 0; i < nports; i++) {
		int p = ssh_at(&cfgs[i], i + 1);
		if (p == 0)
			continue;
		buf_addf(&c, "%d\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate %d\n",
			 p, i + 1);
		buf_addf(&g, "%04X\n", (unsigned)p);
	}
	for (int k = 0; k < nusb + ndefs; k++) { /* 1 to 65535, never 22 or 443: checked at the load */
		int n = k < nusb ? usb[k].n : defs[k - nusb].n;
		int p = k < nusb ? usbdef_ssh_at(&usb[k]) : sysdef_ssh_at(&defs[k - nusb]), who = 0;
		if (p == 0)
			continue;
		for (int i = 0; i < nports && who == 0; i++)
			if (ssh_at(&cfgs[i], i + 1) == p)
				who = i + 1;
		for (int j = 0; j < k && who == 0; j++) {
			if (j < nusb ? usbdef_ssh_at(&usb[j]) == p : sysdef_ssh_at(&defs[j - nusb]) == p)
				who = j < nusb ? usb[j].n : defs[j - nusb].n;
		}
		if (who != 0) {
			char both[2 * SYSLABEL_LEN + 8], l[SYSLABEL_LEN], o[SYSLABEL_LEN];
			fprintf(msg, "listeners: SSH to %s would both be on TCP port %d: %s keeps it; %s has no SSH listener\n",
				sys_pair(who, n, both), p,
				sys_is(who) || usb_is(who) ? sys_label(who, o) : "the serial port", sys_label(n, l));
			continue;
		}
		buf_addf(&c, "%d\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate %d\n", p, n);
		buf_addf(&g, "%04X\n", (unsigned)p);
	}
	int rc = write_whole(gateports, ".new-", &g, 0644, false, err, errlen);
	if (rc == 0)
		rc = write_whole(conf, ".new-", &c, 0644, false, err, errlen);
	buf_free(&c);
	buf_free(&g);
	return rc;
}
