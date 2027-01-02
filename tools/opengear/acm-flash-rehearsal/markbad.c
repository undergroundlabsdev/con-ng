// SPDX-License-Identifier: GPL-2.0-only
/* markbad BLOCK: marks a block of /dev/mtd0 bad, as UBI does with one that does not erase. */
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
int main(int n, char **a)
{
	long long at = n > 1 ? atoll(a[1]) << 21 : 0;
	int fd = open("/dev/mtd0", O_RDWR);

	if (fd < 0 || ioctl(fd, MEMSETBADBLOCK, &at)) { perror("markbad"); return 1; }
	return 0;
}
