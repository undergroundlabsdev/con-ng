/* SPDX-License-Identifier: GPL-2.0-only */
/* modest: see modest.h. */
#include "modest.h"

#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <unistd.h>

#include "safefile.h"

void modest(const struct modest_limits *m)
{
	const struct {
		int what;
		rlim_t most;
	} lim[] = {{RLIMIT_DATA, m->data},
		   {RLIMIT_NPROC, m->procs},
		   {RLIMIT_NOFILE, m->files},
		   {RLIMIT_CORE, 0},
		   {RLIMIT_FSIZE, m->fsize}};
	for (size_t i = 0; i < sizeof lim / sizeof lim[0]; i++)
		setrlimit(lim[i].what, &(struct rlimit){lim[i].most, lim[i].most});
	setpriority(PRIO_PROCESS, 0, 5);
	int fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		if (write(fd, "600", 3) != 3)
			fprintf(stderr, "oom_score_adj: %s\n", safefile_errstr(errno));
		close(fd);
	}
}

void modest_apart(void)
{
	if (setsid() >= 0)
		return;
	int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
	if (fd >= 0) {
		ioctl(fd, TIOCNOTTY);
		close(fd);
	}
}

int modest_environ(void)
{
	const char *was = getenv("PATH");
	char path[1024];
	snprintf(path, sizeof path, "%s", was != NULL && strlen(was) < sizeof path ? was : "/bin:/sbin:/usr/bin:/usr/sbin");
	return clearenv() != 0 || setenv("PATH", path, 1) != 0 ? -1 : 0;
}

void modest_close(int first)
{
#ifdef SYS_close_range
	if (syscall(SYS_close_range, (unsigned)first, ~0u, 0u) == 0)
		return;
#endif
	struct rlimit r;
	rlim_t n = getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_max != RLIM_INFINITY ? r.rlim_max : 65536;
	for (int i = first; (rlim_t)i < n; i++)
		close(i);
}
