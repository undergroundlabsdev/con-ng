// SPDX-License-Identifier: GPL-2.0-only
/* On an empty (simulated) flash: Opengear's five volumes, with a few blocks of something in image_1 and config_1. */
#include <fcntl.h>
#include <mtd/ubi-user.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
int main(void)
{
	static const struct { const char *n; int l, w; } v[] = { { "config_1", 33, 2 }, { "config_2", 33, 0 }, { "image_1", 130, 3 }, { "image_2", 130, 0 }, { "nvlog", 1549, 0 } };
	char *b = malloc(2080768), p[40];
	int u = open("/dev/ubi0", O_RDONLY), i, l;

	for (i = 0; i < 5; i++) {
		struct ubi_mkvol_req q = { .vol_id = i, .alignment = 1, .bytes = v[i].l * 2080768LL, .vol_type = UBI_DYNAMIC_VOLUME, .name_len = strlen(v[i].n) };

		strcpy(q.name, v[i].n);
		if (ioctl(u, UBI_IOCMKVOL, &q)) { perror("mkvol"); return 1; }
		usleep(300000);
		snprintf(p, 40, "/dev/ubi0_%d", i);
		int f = open(p, O_RDWR);
		for (l = 0; l < v[i].w; l++) {
			struct ubi_leb_change_req r = { .lnum = l, .bytes = 2080768, .dtype = 3 };

			memset(b, 0x40 + i + l, 2080768);
			memcpy(b, "\x45\x3d\xcd\x28", 4);
			if (ioctl(f, UBI_IOCEBCH, &r) || write(f, b, 2080768) != 2080768) { perror("write"); return 1; }
		}
		close(f);
	}
	return 0;
}
