/* SPDX-License-Identifier: GPL-2.0-only */
#include "usbmid.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "safefile.h"
#include "unitid.h"

#define MEMBER "ports"

_Static_assert(USB_MID_LEN == KEPTID_LEN && USB_MAX == KEPTID_MAX, "as keptid.h has them");

void usbmid_mark(const char *unit, const struct usbdef *d, char out[KEPTID_MARK_LEN])
{
	char n[12];
	const char *const f[] = {n, d->by_serial ? "serial" : "socket", d->id.vendor, d->id.product, d->id.serial, d->id.iface,
				 d->by_serial ? "" : d->id.path};
	snprintf(n, sizeof n, "%d", d->n);
	keptid_mark(unit, f, 7, out);
}

static int items(const char *unit, const struct usbdef *defs, int n, struct keptid v[USB_MAX])
{
	for (int i = 0; i < n && i < USB_MAX; i++) {
		v[i].n = defs[i].n;
		memcpy(v[i].id, defs[i].mid, KEPTID_LEN);
		v[i].mark[0] = '\0';
		if (unit[0] != '\0')
			usbmid_mark(unit, &defs[i], v[i].mark);
	}
	return n < USB_MAX ? n : USB_MAX;
}

int usbmids_take(const char *dir, struct usbdef *defs, int n, bool restore, char *err, size_t errlen)
{
	struct keptid v[USB_MAX], kept[USB_MAX];
	char unit[UNITID_LEN];
	if (n == 0)
		return 0;
	(void)unitid_read(dir, unit);
	n = items(unit, defs, n, v);
	int rc = keptids_take(v, n, kept, keptids_read(dir, USB_IDS_FILE, MEMBER, USB_FIRST, kept), restore, err, errlen);
	for (int i = 0; rc > 0 && i < n; i++)
		memcpy(defs[i].mid, v[i].id, KEPTID_LEN);
	return rc;
}

void usbmids_encode(struct buf *b, const char *unit, const struct usbdef *defs, int n)
{
	struct keptid v[USB_MAX];
	if (unit[0] != '\0')
		keptids_encode(b, MEMBER, v, items(unit, defs, n, v));
}

int usbmids_write(const char *dir, const struct buf *text, char *err, size_t errlen)
{
	char path[PATH_MAX];
	struct stat st;
	if (text->len == 0 && !text->oom)
		return 0;
	safefile_join(path, sizeof path, dir, USB_IDS_FILE);
	if (text->len <= sizeof "{\"" MEMBER "\":[]}" && lstat(path, &st) != 0 && errno == ENOENT)
		return 0;
	return keptids_write(dir, USB_IDS_FILE, text, err, errlen);
}
