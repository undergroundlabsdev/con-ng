/* SPDX-License-Identifier: GPL-2.0-only */
#include "unitid.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "safefile.h"

/* Whether the len bytes at p are an id and its newline. */
static bool taken(const char *p, size_t len, char id[UNITID_LEN])
{
	id[0] = '\0';
	if (len != UNITID_LEN || p[len - 1] != '\n')
		return false;
	for (size_t i = 0; i < len - 1; i++)
		if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f')))
			return false;
	memcpy(id, p, len - 1);
	id[len - 1] = '\0';
	return true;
}

bool unitid_read(const char *dir, char id[UNITID_LEN])
{
	char err[256], *data = NULL, *path = malloc(PATH_MAX); /* the reader's thread has 64 KiB of stack */
	size_t len = 0;
	bool ok = false;
	id[0] = '\0';
	if (path != NULL) {
		safefile_join(path, PATH_MAX, dir, UNITID_FILE);
		ok = safefile_read(path, UNITID_LEN, &data, &len, err, sizeof err) == 0 && taken(data, len, id);
	}
	free(data);
	free(path);
	return ok;
}

bool unitid_in(const char *manifest, size_t len, char id[UNITID_LEN])
{
	id[0] = '\0';
	for (const char *p = manifest, *end = manifest + len, *nl; p < end; p = nl + 1) {
		nl = memchr(p, '\n', (size_t)(end - p));
		if (nl == NULL)
			break;
		if (nl - p >= 5 && memcmp(p, "unit ", 5) == 0)
			return taken(p + 5, (size_t)(nl + 1 - (p + 5)), id);
	}
	return false;
}

int unitid_new(char id[UNITID_LEN], char *err, size_t errlen)
{
	unsigned char raw[(UNITID_LEN - 1) / 2];
	for (size_t got = 0; got < sizeof raw;) {
		ssize_t k = getrandom(raw + got, sizeof raw - got, 0);
		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0) {
			snprintf(err, errlen, "no random numbers: %s", safefile_errstr(errno));
			return -1;
		}
		got += (size_t)k;
	}
	for (size_t i = 0; i < sizeof raw; i++)
		snprintf(id + 2 * i, 3, "%02x", raw[i]);
	return 0;
}

int unitid_ensure(const char *dir, char *err, size_t errlen)
{
	char text[UNITID_LEN], path[PATH_MAX];
	if (unitid_read(dir, text))
		return 0;
	if (unitid_new(text, err, errlen) != 0)
		return -1;
	text[UNITID_LEN - 1] = '\n';
	safefile_join(path, sizeof path, dir, UNITID_FILE);
	return safefile_write(path, text, UNITID_LEN, 0600, 1, err, errlen);
}
