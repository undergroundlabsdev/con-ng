/* SPDX-License-Identifier: GPL-2.0-only */
/* unitinfo: see unitinfo.h. */
#include "unitinfo.h"

#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The start of a file of the system's, up to its first line's end when line; "" if none. */
static char *get(const char *root, const char *path, bool line, char *out, size_t outlen)
{
	char p[PATH_MAX];
	size_t n = 0;
	snprintf(p, sizeof p, "%s/%s", root, path);
	int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
	while (fd >= 0 && n + 1 < outlen) {
		ssize_t k = read(fd, out + n, outlen - 1 - n);
		if (k <= 0)
			break;
		n += (size_t)k;
	}
	if (fd >= 0)
		close(fd);
	out[n] = '\0';
	if (line)
		out[strcspn(out, "\n")] = '\0';
	return out;
}

void unit_info(const char *root, int ports, struct unit *u)
{
	memset(u, 0, sizeof *u);
	u->ports = ports;
	if (ports > 0)
		snprintf(u->model, sizeof u->model, "IM42%02d", ports);
	get(root, "etc/con-ng-root", true, u->version, sizeof u->version);
	get(root, "proc/sys/kernel/random/boot_id", true, u->boot_id, sizeof u->boot_id);
	get(root, "proc/sys/kernel/hostname", true, u->name, sizeof u->name);
}

/* "mounted", "read-only" or "absent" for the filesystem on dir. */
static void mount_state(char *mounts, const char *dir, char out[12])
{
	strcpy(out, "absent");
	for (char *save, *l = strtok_r(mounts, "\n", &save); l != NULL; l = strtok_r(NULL, "\n", &save)) {
		char on[256], opts[512];
		if (sscanf(l, "%*s %255s %*s %511s", on, opts) != 2 || strcmp(on, dir) != 0)
			continue;
		strcpy(out, "mounted");
		for (char *s2, *o = strtok_r(opts, ",", &s2); o != NULL; o = strtok_r(NULL, ",", &s2))
			if (strcmp(o, "ro") == 0)
				strcpy(out, "read-only");
	}
}

void unit_health(const char *root, struct health *h)
{
	char b[8192], p[PATH_MAX];
	memset(h, 0, sizeof *h);
	h->uptime = strtoll(get(root, "proc/uptime", true, b, sizeof b), NULL, 10);
	const char *m = strstr(get(root, "proc/meminfo", false, b, sizeof b), "MemAvailable:");
	if (m != NULL)
		h->mem_kb = strtoll(m + strlen("MemAvailable:"), NULL, 10);
	mount_state(get(root, "proc/mounts", false, b, sizeof b), "/var/lib/con-ng", h->card);
	mount_state(get(root, "proc/mounts", false, b, sizeof b), "/mnt", h->log_card);
	glob_t g;
	snprintf(p, sizeof p, "%s/sys/class/hwmon/hwmon*/temp1_input", root);
	if (glob(p, 0, NULL, &g) == 0) {
		for (size_t i = 0; i < g.gl_pathc && !h->has_temp; i++) {
			char *end;
			get("", g.gl_pathv[i], true, b, sizeof b);
			long v = strtol(b, &end, 10);
			if (end != b && *end == '\0') {
				h->has_temp = true;
				h->milli_c = v;
			}
		}
		globfree(&g);
	}
}
