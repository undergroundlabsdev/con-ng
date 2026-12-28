/* SPDX-License-Identifier: GPL-2.0-only */
/* snapcfg: the alert snapshots' setting, as the Go service's console/internal/snapshot/config.go:
 * STATE/snapshots.json, {"on": B, "lines": N, "seconds": N, "keep": N}, a member left out its default. */
#ifndef CONSOLE_C_SNAPCFG_H
#define CONSOLE_C_SNAPCFG_H

#include <stdbool.h>
#include <stddef.h>

#define SNAPCFG_FILE "snapshots.json"

struct snapcfg {
	bool on;
	int lines;   /* kept from before the alert (10 to 500) */
	int seconds; /* recorded after it (10 to 600) */
	int keep;    /* how many are kept (10 to 200) */
};

void snapcfg_default(struct snapcfg *c);
/* 0, or -1 with what is wrong in err. */
int snapcfg_check(const struct snapcfg *c, char *err, size_t errlen);
/* The file's content. 0, or -1 with why (c: the defaults). */
int snapcfg_parse(const char *data, size_t len, struct snapcfg *c, char *err, size_t errlen);
/* The setting at path; the defaults when there is none, and with -1 when it cannot be used. */
int snapcfg_load(const char *path, struct snapcfg *c, char *err, size_t errlen);
int snapcfg_save(const char *path, const struct snapcfg *c, char *err, size_t errlen);

#endif
