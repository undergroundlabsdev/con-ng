/* SPDX-License-Identifier: GPL-2.0-only */
#include "restorepick.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "logaside.h"
#include "msetting.h"
#include "pushsw.h"
#include "safefile.h"
#include "sysmgr.h"
#include "systems.h"
#include "unitid.h"
#include "usbdef.h"
#include "usbmid.h"
#include "users.h"

#define USERS_FILE "users.json"
#define KEPT_MAX ((size_t)1 << 20)

const char *const pick_fields[PICK_N] = {"systems_settings", "systems_rights", "usb_settings", "usb_rights"};
const char *const pick_words[PICK_N] = {"systems-settings", "systems-rights", "usb-settings", "usb-rights"};

__attribute__((format(printf, 3, 4)))
static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	if (errlen > 0)
		vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -1;
}

static int no_memory(char *err, size_t errlen)
{
	return fail(err, errlen, "%s", safefile_errstr(ENOMEM));
}

/* Both sides, the unit's and the backup's. On the heap: this runs on a thread with a small stack. */
struct sides {
	char path[PATH_MAX], why[1024];
	struct store now, then;  /* the accounts */
	bool have_now, have_then;
	enum pick_from from;
	struct sysdef *sys[2];   /* the unit's, the backup's */
	int nsys[2];
	struct usbdef *usb[2];
	int nusb[2];
	bool sys_there, sys_bad, usb_there, usb_bad; /* the backup's files */
	unsigned sys_same, usb_same, sys_in[2], usb_in[2]; /* bit i: number FIRST + i */
	unsigned sys_unproved; /* of sys_same: not both have an accepted host key */
};

static bool there(struct sides *s, const char *dir, const char *name)
{
	struct stat st;
	safefile_join(s->path, sizeof s->path, dir, name);
	return lstat(s->path, &st) == 0;
}

static bool same_usb(const struct usbdef *a, const struct usbdef *b)
{
	return a->by_serial == b->by_serial && strcmp(a->id.vendor, b->id.vendor) == 0 &&
	       strcmp(a->id.product, b->id.product) == 0 && strcmp(a->id.serial, b->id.serial) == 0 &&
	       strcmp(a->id.iface, b->id.iface) == 0 && (a->by_serial || strcmp(a->id.path, b->id.path) == 0);
}

/* What proves a system's device: its accepted host key, or certificate; "" for none. */
static const char *proof(const struct sysdef *d)
{
	return d->cert != NULL ? d->cert->sha384 : d->host_key;
}

/* A screen with another login at the device is another one: the right to it is the right to what that login can do. */
static bool same_login(const struct sysdef *a, const struct sysdef *b)
{
	if (!sysdef_screen(a) || a->screen == NULL || b->screen == NULL)
		return true;
	return strcmp(a->screen->t[SCR_USER], b->screen->t[SCR_USER]) == 0 &&
	       strcmp(a->screen->t[SCR_DOMAIN], b->screen->t[SCR_DOMAIN]) == 0;
}

/* The address, and no proof that another machine is there now: both have an accepted host key, and not the same. */
static bool same_sys(const struct sysdef *a, const struct sysdef *b)
{
	const char *ka = proof(a), *kb = proof(b);
	return strcmp(a->protocol, b->protocol) == 0 && a->tcp_port == b->tcp_port && strcmp(a->host, b->host) == 0 &&
	       same_login(a, b) && (ka[0] == '\0' || kb[0] == '\0' || strcmp(ka, kb) == 0);
}

static void compare(struct sides *s)
{
	for (int k = 0; k < 2; k++) {
		for (int i = 0; i < s->nsys[k]; i++)
			s->sys_in[k] |= 1u << (s->sys[k][i].n - SYS_FIRST);
		for (int i = 0; i < s->nusb[k]; i++)
			s->usb_in[k] |= 1u << (s->usb[k][i].n - USB_FIRST);
	}
	for (int i = 0; i < s->nsys[0]; i++)
		for (int k = 0; k < s->nsys[1]; k++) {
			const struct sysdef *a = &s->sys[0][i], *b = &s->sys[1][k];
			if (a->n != b->n || !same_sys(a, b))
				continue;
			s->sys_same |= 1u << (a->n - SYS_FIRST);
			if (proof(a)[0] == '\0' || proof(b)[0] == '\0')
				s->sys_unproved |= 1u << (a->n - SYS_FIRST);
		}
	for (int i = 0; i < s->nusb[0]; i++)
		for (int k = 0; k < s->nusb[1]; k++)
			if (s->usb[0][i].n == s->usb[1][k].n && same_usb(&s->usb[0][i], &s->usb[1][k]) &&
			    (s->usb[1][k].by_serial || s->from == PICK_OURS))
				s->usb_same |= 1u << (s->usb[0][i].n - USB_FIRST);
}

/* The accounts at DIR/users.json: false for one that is not there or cannot be read. */
static bool accounts(struct sides *s, const char *dir, bool root_is_user, struct store *st)
{
	struct store_opts so = {.root_is_user = root_is_user};
	safefile_join(s->path, sizeof s->path, dir, USERS_FILE);
	return store_open(st, s->path, &so, s->why, sizeof s->why) == 0;
}

static void read_sides(struct sides *s, const char *state, const char *tmp, bool root_is_user)
{
	s->have_now = accounts(s, state, root_is_user, &s->now);
	s->have_then = there(s, tmp, USERS_FILE) && accounts(s, tmp, root_is_user, &s->then);
	/* the unit's own that cannot be read: no number is the same */
	if (sysdefs_load(state, &s->sys[0], &s->nsys[0], s->why, sizeof s->why) != 0) {
		s->sys[0] = NULL;
		s->nsys[0] = 0;
	}
	s->sys_there = there(s, tmp, SYSTEMS_FILE);
	if (s->sys_there && sysdefs_load(tmp, &s->sys[1], &s->nsys[1], s->why, sizeof s->why) != 0) {
		s->sys[1] = NULL;
		s->nsys[1] = 0;
		s->sys_bad = true;
	}
	if (usbdefs_load(state, &s->usb[0], &s->nusb[0], s->why, sizeof s->why) != 0) {
		s->usb[0] = NULL;
		s->nusb[0] = 0;
	}
	s->usb_there = there(s, tmp, USB_FILE);
	if (s->usb_there && usbdefs_load(tmp, &s->usb[1], &s->nusb[1], s->why, sizeof s->why) != 0) {
		s->usb[1] = NULL;
		s->nusb[1] = 0;
		s->usb_bad = true;
	}
	compare(s);
}

static void sides_free(struct sides *s)
{
	if (s->have_now)
		store_close(&s->now);
	if (s->have_then)
		store_close(&s->then);
	for (int k = 0; k < 2; k++) {
		sysdefs_free(s->sys[k], s->nsys[k]);
		usbdefs_free(s->usb[k], s->nusb[k]);
	}
	free(s);
}

static const struct user *same_user(const struct store *st, bool have, const char *name, unsigned uid)
{
	for (int i = 0; have && i < st->nusers; i++)
		if (st->users[i].uid == uid && strcmp(st->users[i].name, name) == 0)
			return &st->users[i];
	return NULL;
}

/* ---- the systems ---- */

/* What u was given on system number SYS_FIRST + i: "use"; NULL for nothing. */
static const char *given(const struct user *u, int i)
{
	char key[12];
	snprintf(key, sizeof key, "%d", SYS_FIRST + i);
	for (int k = 0; u != NULL && k < u->nsystems; k++)
		if (strcmp(u->systems[k].key, key) == 0)
			return u->systems[k].value;
	return NULL;
}

static bool system_key(const char *key)
{
	char num[12];
	int n = atoi(key);
	snprintf(num, sizeof num, "%d", n);
	return sys_is(n) && strcmp(num, key) == 0;
}

static int by_key(const void *a, const void *b)
{
	return strcmp(((const struct gjd_pair *)a)->key, ((const struct gjd_pair *)b)->key);
}

/* Give the user at i of st these systems in place of what was given on the systems' numbers. *news: whether
 * that is another thing. */
static int give(struct store *st, int i, const char *const level[SYS_MAX], bool *news, char *err, size_t errlen)
{
	const struct user *u = &st->users[i];
	char keys[SYS_MAX][12];
	struct gjd_pair *g = calloc((size_t)u->nsystems + SYS_MAX, sizeof *g);
	int n = 0;
	if (g == NULL)
		return no_memory(err, errlen);
	for (int k = 0; k < u->nsystems; k++)
		if (!system_key(u->systems[k].key))
			g[n++] = u->systems[k];
	for (int k = 0; k < SYS_MAX; k++) {
		if (level[k] == NULL)
			continue;
		snprintf(keys[k], sizeof keys[k], "%d", SYS_FIRST + k);
		g[n++] = (struct gjd_pair){keys[k], level[k]};
	}
	qsort(g, (size_t)n, sizeof *g, by_key);
	bool same = n == u->nsystems;
	for (int k = 0; same && k < n; k++)
		same = strcmp(g[k].key, u->systems[k].key) == 0 && strcmp(g[k].value, u->systems[k].value) == 0;
	int rc = same ? 0 : store_put_systems(st, i, g, n);
	*news |= !same;
	free(g);
	return rc == 0 ? 0 : no_memory(err, errlen);
}

/* users.json's rights on systems, by the table of the contract. settings, rights: chosen, and in the backup. */
static int pick_users(struct sides *s, const char *tmp, bool settings, bool rights, struct picked *p, char *err,
		      size_t errlen)
{
	struct store *st = s->have_then ? &s->then : &s->now;
	bool news = false, first = false;
	p->users = s->have_then;
	if (!s->have_then && (!settings || !s->have_now))
		return 0; /* they stay as they are; ones that cannot be read give nobody anything */
	for (int i = 0; i < st->nusers; i++) {
		const struct user *u = &st->users[i], *was = same_user(&s->now, s->have_now, u->name, u->uid);
		const char *level[SYS_MAX];
		for (int k = 0; k < SYS_MAX; k++) {
			bool same = (s->sys_same & 1u << k) != 0;
			if (settings && rights)
				level[k] = (s->sys_in[1] & 1u << k) != 0 ? given(u, k) : NULL;
			else if (settings)
				level[k] = same ? given(was, k) : NULL;
			else
				level[k] = given(rights && same ? u : was, k);
		}
		if (give(st, i, level, &news, err, errlen) != 0)
			return -1;
	}
	safefile_join(s->path, sizeof s->path, tmp, USERS_FILE);
	if (news && store_save_to(st, s->path, err, errlen) != 0)
		return -1;
	p->users |= news;
	if (p->sys_held == 0 || !p->users)
		return 0;
	for (int i = 0; i < st->nusers; i++) {
		const char *level[SYS_MAX];
		for (int k = 0; k < SYS_MAX; k++)
			level[k] = (p->sys_held & 1u << k) != 0 ? NULL : given(&st->users[i], k);
		if (give(st, i, level, &first, err, errlen) != 0)
			return -1;
	}
	/* (also when it says the same: the unit's own may give more until then) */
	safefile_join(s->path, sizeof s->path, tmp, PICK_USERS_FIRST);
	p->users_first = true;
	return store_save_to(st, s->path, err, errlen);
}

/* ---- the USB consoles ---- */

static struct usbdef *at(struct sides *s, int side, int n)
{
	return usbdefs_find(s->usb[side], s->nusb[side], n);
}

static int pick_usb(struct sides *s, const char *state, const char *tmp, bool settings, bool rights, struct picked *p, char *err, size_t errlen)
{
	const int side = settings ? 1 : 0;
	const struct store *after = s->have_then ? &s->then : &s->now;
	bool have_after = s->have_then || s->have_now;
	struct usbdef *out = NULL;
	struct buf b = {0}, was = {0};
	int n = s->nusb[side], rc = 0;
	if (!settings && n == 0)
		return 0; /* none, or a file that cannot be read: it gives nobody anything */
	if (usbdefs_copy(&out, s->usb[side], n) != 0)
		return no_memory(err, errlen);
	for (int i = 0; i < n && rc == 0; i++) {
		bool same = (s->usb_same & 1u << (out[i].n - USB_FIRST)) != 0;
		bool theirs = rights && (same || (settings && (out[i].by_serial || s->from == PICK_OURS)));
		const struct usbdef *from = theirs ? at(s, 1, out[i].n) : settings && !same ? NULL : at(s, 0, out[i].n);
		free(out[i].rights);
		out[i].rights = NULL;
		out[i].nrights = 0;
		for (int k = 0; from != NULL && k < from->nrights && rc == 0; k++) {
			const struct usbright *r = &from->rights[k];
			/* the user after the restore, and before; accounts that cannot be read say nothing */
			if ((have_after && same_user(after, true, r->user, r->uid) == NULL) ||
			    (!theirs && s->have_now && same_user(&s->now, true, r->user, r->uid) == NULL))
				continue;
			rc = usbdef_give(&out[i], r->user, r->uid, r->level);
		}
	}
	if (rc == 0 && settings && usbmids_take(state, out, n, true, err, errlen) < 0)
		rc = -1; /* (never: it makes none in a restore) */
	if (rc == 0) {
		usbdefs_encode(&b, out, n);
		usbdefs_encode(&was, s->usb[0], s->nusb[0]);
	}
	if (rc != 0 || b.oom || was.oom) {
		rc = no_memory(err, errlen);
	} else if (settings || b.len != was.len || memcmp(b.p, was.p, b.len) != 0) {
		safefile_join(s->path, sizeof s->path, tmp, USB_FILE);
		p->usb = true;
		if (b.len > USB_FILE_MAX)
			rc = -fail(err, errlen, "the USB consoles, with the rights on them, are too many");
		else
			rc = safefile_write(s->path, b.p, b.len, 0600, 1, err, errlen);
	}
	usbdefs_free(out, n);
	buf_free(&b);
	buf_free(&was);
	return rc;
}

/* ---- what is said ---- */

static void add(struct buf *b, const char *text)
{
	if (b->len > 0)
		buf_adds(b, ", ");
	buf_adds(b, text);
}

/* The text of b (which is freed), or NULL for none. */
static int keep_text(struct buf *b, char **to)
{
	*to = b->oom || b->len == 0 ? NULL : strdup(buf_str(b));
	int rc = b->oom || (b->len > 0 && *to == NULL) ? -1 : 0;
	buf_free(b);
	return rc;
}

static int note(struct picked *p, int on, const char *text, unsigned numbers)
{
	struct buf b = {0}, names = {0};
	char l[SYSLABEL_LEN];
	for (int i = 0; i < SYS_MAX || i < USB_MAX; i++)
		if ((numbers & 1u << i) != 0)
			add(&names, sys_label((on == PICK_ON_USB ? USB_FIRST : SYS_FIRST) + i, l));
	buf_adds(&b, text);
	if (names.len > 0)
		buf_add(&b, names.p, names.len);
	b.oom |= names.oom;
	buf_free(&names);
	p->notes[p->nnotes].on = on;
	return keep_text(&b, &p->notes[p->nnotes++].text);
}

int picked_note(struct picked *p, const char *text)
{
	return p->nnotes < PICK_NOTES ? note(p, PICK_ON_ALL, text, 0) : 0;
}

static void devices(struct buf *b, bool bad, int n, const char *one)
{
	char text[80];
	if (bad)
		snprintf(text, sizeof text, "the %ss (their file is damaged)", one);
	else if (n > 0)
		snprintf(text, sizeof text, "%d %s%s", n, one, n == 1 ? "" : "s");
	else
		return;
	add(b, text);
}

/* Users of the unit's who are not there after the restore. */
static int gone_users(struct sides *s, struct picked *p)
{
	int n = 0;
	char text[120];
	for (int i = 0; s->have_now && s->have_then && i < s->now.nusers; i++)
		n += same_user(&s->then, true, s->now.users[i].name, s->now.users[i].uid) == NULL;
	if (n == 0)
		return 0;
	snprintf(text, sizeof text, "Users who are not in the backup are gone, and their access rights with them: %d", n);
	return note(p, PICK_ON_ALL, text, 0);
}

/* Users of the backup who have the names of the unit's own accounts. */
static int left_out_users(struct sides *s, struct picked *p)
{
	int rc = 0, n = 0;
	for (int i = 0; s->have_then && i < s->then.nusers && n < 18; i++) {
		const struct user *u = &s->then.users[i];
		if (!store_left_out(&s->then, u))
			continue;
		char text[USERS_LEFT_OUT_LEN + 20] = "After the restore, ";
		size_t at = strlen(text);
		users_left_out_text(u->name, text + at, sizeof text - at);
		rc |= note(p, PICK_ON_ALL, text, 0);
		n++;
	}
	return rc;
}

#define ANOTHER "This backup is from another unit, or from before a factory reset of this one: check the users and their access rights"
#define UNTOLD "It cannot be told which unit this backup is from: check the users and their access rights"
#define BY_SOCKET "Access rights not restored, as these are told by their socket alone and the backup is not known to be from this unit: "
#define BY_ADDRESS "Taken for the same device by address alone, as a host key is not known: "
#define OTHER_DEVICE "Access rights not restored, as another device is at the number now: "
#define MOTHERSHIP "The mothership's right to the systems was not restored: it is for all of them, and not all are the same"
#define NOBODY "Nobody but administrators has a right now to: "

/* settings, rights: as they are done. */
static int say(struct sides *s, unsigned chosen, const bool settings[2], const bool rights[2], struct picked *p)
{
	unsigned given_on[2] = {0, 0}; /* the numbers the backup has a right on */
	unsigned socket = 0;           /* and of those the USB consoles whose socket says nothing */
	static const char *const none[] = {"The backup has no defined systems: nothing was changed there",
					   "The backup has no USB consoles: nothing was changed there"};
	static const char *const nobody[] = {"The backup has no users: no access rights to defined systems were restored",
					     "The backup has no users: no access rights to USB consoles were restored"};
	const bool part[2] = {s->sys_there, s->usb_there};
	const unsigned any[2] = {PICK_SYS, PICK_USB}, right[2] = {PICK_SYS_RIGHTS, PICK_USB_RIGHTS};
	struct buf sys = {0}, usb = {0};
	int rc = 0;
	for (int i = 0; s->have_then && i < s->then.nusers; i++)
		for (int k = 0; k < SYS_MAX; k++)
			given_on[0] |= given(&s->then.users[i], k) != NULL ? 1u << k : 0;
	for (int i = 0; i < s->nusb[1]; i++) {
		unsigned bit = 1u << (s->usb[1][i].n - USB_FIRST);
		given_on[1] |= s->usb[1][i].nrights > 0 ? bit : 0;
		socket |= s->usb[1][i].nrights > 0 && !s->usb[1][i].by_serial && s->from != PICK_OURS ? bit : 0;
	}
	if (s->from != PICK_OURS)
		rc |= note(p, PICK_ON_ALL, s->from == PICK_ANOTHER ? ANOTHER : UNTOLD, 0);
	rc |= gone_users(s, p);
	rc |= left_out_users(s, p);
	if ((chosen & PICK_SYS_SETTINGS) == 0)
		devices(&sys, s->sys_bad, s->nsys[1], "defined system");
	if ((chosen & PICK_SYS_RIGHTS) == 0 && given_on[0] != 0)
		add(&sys, "the access rights to defined systems");
	if ((chosen & PICK_USB_SETTINGS) == 0)
		devices(&usb, s->usb_bad, s->nusb[1], "USB console");
	if ((chosen & PICK_USB_RIGHTS) == 0 && given_on[1] != 0)
		add(&usb, "the access rights to USB consoles");
	rc |= keep_text(&sys, &p->left_sys);
	rc |= keep_text(&usb, &p->left_usb);
	for (int k = 0; k < 2; k++) {
		unsigned same = k == 0 ? s->sys_same : s->usb_same, in = k == 0 ? s->sys_in[1] : s->usb_in[1];
		int on = k == 0 ? PICK_ON_SYS : PICK_ON_USB;
		unsigned other = given_on[k] & ~same & ~(k == 1 ? socket : 0);
		if ((chosen & any[k]) != 0 && !part[k])
			rc |= note(p, on, none[k], 0);
		if ((chosen & right[k]) != 0 && part[k] && !s->have_then)
			rc |= note(p, on, nobody[k], 0);
		if (rights[k] && !settings[k] && other != 0)
			rc |= note(p, on, OTHER_DEVICE, other);
		if (k == 1 && rights[k] && socket != 0)
			rc |= note(p, on, BY_SOCKET, socket);
		if (settings[k] && !rights[k] && (in & ~same) != 0)
			rc |= note(p, on, NOBODY, in & ~same);
	}
	if (p->mship_skipped)
		rc |= note(p, PICK_ON_SYS, MOTHERSHIP, 0);
	if (settings[0] != rights[0] && s->sys_unproved != 0)
		rc |= note(p, PICK_ON_SYS, BY_ADDRESS, s->sys_unproved);
	return rc;
}

int picked_notes(const struct picked *p, void (*fn)(void *arg, const char *note), void *arg)
{
	for (int on = PICK_ON_ALL; on <= PICK_ON_USB; on++) {
		const char *left = on == PICK_ON_SYS ? p->left_sys : on == PICK_ON_USB ? p->left_usb : NULL;
		if (left != NULL) {
			struct buf b = {0};
			buf_addf(&b, "Not restored: %s", left);
			bool oom = b.oom;
			if (!oom)
				fn(arg, buf_str(&b));
			buf_free(&b);
			if (oom)
				return -1;
		}
		for (int i = 0; i < p->nnotes; i++)
			if ((int)p->notes[i].on == on)
				fn(arg, p->notes[i].text);
	}
	return 0;
}

void picked_free(struct picked *p)
{
	free(p->left_sys);
	free(p->left_usb);
	for (int i = 0; i < p->nnotes; i++)
		free(p->notes[i].text);
	memset(p, 0, sizeof *p);
}

/* ---- */

/* Go's Plan.mothership: how far a mothership may go on the systems after the restore, in tmp. always: written
 * also when it is what the unit has (a copy that takes its place). */
static int pick_mothership(struct sides *s, const char *state, const char *tmp, bool settings, bool rights, bool always,
			   struct picked *p, char *err, size_t errlen)
{
	const char *file = msettings[MSET_SYSTEMS].file;
	char unit[MSET_VALUE], its[MSET_VALUE], text[80];
	bool has = there(s, tmp, file);
	msetting_file(state, MSET_SYSTEMS, unit, NULL, 0); /* damaged: none */
	msetting_file(tmp, MSET_SYSTEMS, its, NULL, 0);    /* (checked already) */
	const char *u = unit[0] != '\0' ? unit : "none", *b = its[0] != '\0' ? its : "none", *value = u;
	p->mship_its = false;
	if (settings && rights) {
		value = b;
		p->mship_its = has;
	} else if (settings) {
		value = (s->sys_in[1] & ~s->sys_same) != 0 ? "none" : u;
	} else if (rights) {
		bool all = s->sys_in[0] != 0 && (s->sys_in[0] & ~s->sys_same) == 0;
		value = all ? b : u;
		p->mship_its = all && has;
		p->mship_skipped = !all && strcmp(b, u) != 0;
	}
	p->mship = p->mship_its || strcmp(value, u) != 0 || p->sys_held != 0 || always;
	if (!p->mship || p->mship_its)
		return 0;
	msetting_systems_text(value, text, sizeof text);
	safefile_join(s->path, sizeof s->path, tmp, file);
	return safefile_write(s->path, text, strlen(text), 0600, 1, err, errlen);
}

static int pick(struct sides *s, const char *state, const char *tmp, unsigned chosen, bool copy, struct picked *p, char *err,
		size_t errlen)
{
	/* a backup without the part changes nothing there; one without users.json has no rights */
	const bool settings[2] = {(chosen & PICK_SYS_SETTINGS) != 0 && s->sys_there && !s->sys_bad,
				  (chosen & PICK_USB_SETTINGS) != 0 && s->usb_there && !s->usb_bad};
	const bool rights[2] = {(chosen & PICK_SYS_RIGHTS) != 0 && s->sys_there && !s->sys_bad && s->have_then,
				(chosen & PICK_USB_RIGHTS) != 0 && s->usb_there && !s->usb_bad && s->have_then};
	p->defs = settings[0];
	p->keys = settings[0] && there(s, tmp, SYSTEMS_KEYS_FILE);
	if (settings[0])
		p->sys_held = (s->sys_in[0] | s->sys_in[1]) & ~s->sys_same;
	if (settings[1])
		p->usb_held = (s->usb_in[0] | s->usb_in[1]) & ~s->usb_same;
	if (pick_mothership(s, state, tmp, settings[0], rights[0], copy, p, err, errlen) != 0)
		return -1;
	if (say(s, chosen, settings, rights, p) != 0) /* (before the accounts change) */
		return no_memory(err, errlen);
	/* the USB consoles first: the accounts' uids are asked, not their rights */
	int rc = pick_usb(s, state, tmp, settings[1], rights[1], p, err, errlen);
	return rc != 0 ? rc : pick_users(s, tmp, settings[0], rights[0], p, err, errlen);
}

int restorepick(const char *state, const char *tmp, unsigned chosen, enum pick_from from, bool root_is_user, struct picked *p,
		char *err, size_t errlen)
{
	memset(p, 0, sizeof *p);
	struct sides *s = calloc(1, sizeof *s);
	if (s == NULL)
		return no_memory(err, errlen);
	s->from = from;
	read_sides(s, state, tmp, root_is_user);
	int rc = pick(s, state, tmp, chosen, false, p, err, errlen);
	if (rc == 0 && p->defs)
		rc = systems_restored_ids(state, tmp, err, errlen);
	sides_free(s);
	return rc;
}

/* ---- a copy that takes the unit's place ---- */

/* DIR/name as state's: a copy of it, or none. */
static int as_here(struct sides *s, const char *state, const char *dir, const char *name, char *err, size_t errlen)
{
	char *data = NULL;
	size_t len = 0;
	bool here = there(s, state, name);
	int rc = 0;
	if (here && safefile_read(s->path, KEPT_MAX, &data, &len, s->why, sizeof s->why) != 0)
		here = false; /* as the service takes it: none */
	safefile_join(s->path, sizeof s->path, dir, name);
	if (here)
		rc = safefile_write(s->path, data, len, 0600, 1, err, errlen);
	else if (unlink(s->path) != 0 && errno != ENOENT)
		rc = fail(err, errlen, "remove %s: %s", s->path, safefile_errstr(errno));
	if (data != NULL)
		explicit_bzero(data, len); /* (systems-secrets.json) */
	free(data);
	return rc;
}

static int hold(struct sides *s, const char *state, const char *dir, const char *name, int first, unsigned more, char *err,
		size_t errlen)
{
	if (as_here(s, state, dir, name, err, errlen) != 0)
		return -1;
	safefile_join(s->path, sizeof s->path, dir, name);
	return logaside_hold_file(s->path, first, more, err, errlen);
}

int restorepick_copy(const char *state, const char *dir, unsigned chosen, bool same_unit, bool root_is_user,
		     struct picked *p, char *err, size_t errlen)
{
	struct sysdef *d = NULL;
	struct usbdef *u = NULL;
	int n, rc = -1;
	memset(p, 0, sizeof *p);
	struct sides *s = calloc(1, sizeof *s);
	if (s == NULL)
		return no_memory(err, errlen);
	bool sys = there(s, state, SYSTEMS_FILE) && sysdefs_load(state, &d, &n, s->why, sizeof s->why) == 0;
	if (sys)
		sysdefs_free(d, n);
	bool usb = there(s, state, USB_FILE) && usbdefs_load(state, &u, &n, s->why, sizeof s->why) == 0;
	if (usb)
		usbdefs_free(u, n);
	s->from = same_unit ? PICK_OURS : PICK_ANOTHER;
	read_sides(s, state, dir, root_is_user);
	if ((s->sys_bad && (chosen & PICK_SYS) != 0) || (s->usb_bad && (chosen & PICK_USB) != 0)) {
		fail(err, errlen, "the copy's %s cannot be read",
		     s->sys_bad && (chosen & PICK_SYS) != 0 ? "defined systems" : "USB consoles");
		goto out;
	}
	if (!sys && same_unit && s->sys_there && !s->sys_bad)
		chosen |= PICK_SYS;
	if (!usb && same_unit && s->usb_there && !s->usb_bad)
		chosen |= PICK_USB;
	if (pick(s, state, dir, chosen, true, p, err, errlen) != 0 || (p->defs && systems_restored_ids(state, dir, err, errlen) != 0))
		goto out;
	safefile_join(s->path, sizeof s->path, dir, PICK_USERS_FIRST);
	(void)unlink(s->path);
	/* no switch for a mothership comes with a copy (an older one may have its file) */
	for (int w = 0; w < MSET_COUNT; w++)
		if (msettings[w].what != NULL) {
			safefile_join(s->path, sizeof s->path, dir, msettings[w].file);
			(void)unlink(s->path);
		}
	safefile_join(s->path, sizeof s->path, dir, PUSHSW_FILE);
	(void)unlink(s->path);
	safefile_join(s->path, sizeof s->path, dir, PUSHSW_BOX);
	(void)unlink(s->path);
	/* the systems' secrets go with them, and the keys whose private halves they are; a copy without
	 * (an older release's) leaves the unit's, of which the service uses those whose system is the same */
	bool secrets = p->defs && same_unit && (there(s, dir, SYSTEMS_SECRETS_FILE) || there(s, dir, SYSTEMS_SEALED_FILE));
	if ((!p->defs && as_here(s, state, dir, SYSTEMS_FILE, err, errlen) != 0) ||
	    (!secrets && (as_here(s, state, dir, SYSTEMS_SECRETS_FILE, err, errlen) != 0 ||
			  as_here(s, state, dir, SYSTEMS_SEALED_FILE, err, errlen) != 0)) ||
	    (!secrets && !p->keys && as_here(s, state, dir, SYSTEMS_KEYS_FILE, err, errlen) != 0) ||
	    (!p->usb && as_here(s, state, dir, USB_FILE, err, errlen) != 0) ||
	    as_here(s, state, dir, UNITID_FILE, err, errlen) != 0 ||
	    hold(s, state, dir, SYSMGR_LOGS_HELD, SYS_FIRST, p->sys_held, err, errlen) != 0 ||
	    hold(s, state, dir, USB_LOGS_HELD, USB_FIRST, p->usb_held, err, errlen) != 0)
		goto out;
	rc = 0;
out:
	sides_free(s);
	return rc;
}
