/* SPDX-License-Identifier: GPL-2.0-only */
#include "sysid.h"

#include <stdio.h>
#include <string.h>

#include "unitid.h"

#define MEMBER "systems"

_Static_assert(SYSID_LEN == KEPTID_LEN && SYS_MAX == KEPTID_MAX, "as keptid.h has them");

bool sysid_valid(const char *id)
{
	return keptid_valid(id);
}

void sysid_mark(const char *unit, const struct sysdef *d, char out[SYSID_MARK_LEN])
{
	char n[12], port[12];
	const char *const f[] = {n, d->host, port, sysdef_proto(d)};
	snprintf(n, sizeof n, "%d", d->n);
	snprintf(port, sizeof port, "%d", d->tcp_port);
	keptid_mark(unit, f, 4, out);
}

int sysids_read(const char *dir, struct keptid kept[SYS_MAX])
{
	return keptids_read(dir, SYSTEMS_IDS_FILE, MEMBER, SYS_FIRST, kept);
}

/* The systems with their marks; their number. */
static int items(const struct sysdef defs[SYS_MAX], const bool has[SYS_MAX], const char *unit, struct keptid v[SYS_MAX])
{
	int n = 0;
	for (int i = 0; i < SYS_MAX; i++) {
		if (!has[i])
			continue;
		v[n].n = SYS_FIRST + i;
		memcpy(v[n].id, defs[i].id, SYSID_LEN);
		v[n].mark[0] = '\0';
		if (unit[0] != '\0')
			sysid_mark(unit, &defs[i], v[n].mark);
		n++;
	}
	return n;
}

int sysids_take(struct sysdef defs[SYS_MAX], const bool has[SYS_MAX], const struct keptid *kept, int nkept,
		const char *unit, bool restore, char *err, size_t errlen)
{
	struct keptid v[SYS_MAX];
	int n = items(defs, has, unit, v), rc = keptids_take(v, n, kept, nkept, restore, err, errlen);
	for (int i = 0; rc > 0 && i < n; i++)
		memcpy(defs[v[i].n - SYS_FIRST].id, v[i].id, SYSID_LEN);
	return rc;
}

int sysids_write(const char *dir, const struct sysdef defs[SYS_MAX], const bool has[SYS_MAX], char *err, size_t errlen)
{
	struct keptid v[SYS_MAX];
	char unit[UNITID_LEN];
	struct buf b = {0};
	if (!unitid_read(dir, unit)) /* no marks without it */
		return 0;
	keptids_encode(&b, MEMBER, v, items(defs, has, unit, v));
	int rc = keptids_write(dir, SYSTEMS_IDS_FILE, &b, err, errlen);
	buf_free(&b);
	return rc;
}
