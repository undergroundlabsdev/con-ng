/* SPDX-License-Identifier: GPL-2.0-only
 *
 * qemu-sshd.so: preloaded (LD_PRELOAD, after qemu-no-vdso.so) into the image's sshd by
 * test_e2e.sh, which runs it as root under qemu-user (sshd-session and sshd-auth inherit it
 * through the VM's binfmt_misc entry). What qemu-user cannot give sshd as
 * the unit's kernel does:
 *
 *   - prctl(PR_SET_SECCOMP, ...) succeeds without installing anything: qemu-user refuses
 *     seccomp filters (EINVAL), and sshd-auth's sandbox treats that as fatal. On the unit the
 *     filter is installed.
 *   - the privilege separation folder /var/empty is the one in QEMU_LD_PREFIX (the test's
 *     copy of the target tree): chroot(PATH) is made under that prefix, and stat of a path
 *     under /var/empty is taken there. qemu-user redirects open's paths to the tree, but not
 *     chroot's nor the statx musl's stat uses, and the VM has no /var/empty.
 *
 *   - which network interface a connection came by (IP_PKTOPTIONS, which qemu-user does not
 *     know) is told to pam_slc from the client's address: test_recovery_e2e.sh's eth1 is
 *     192.168.250.0/24, all else is eth0. tests/test_pam_recovery.sh tests the real one.
 *
 * Everything else is passed on as it was asked. Built with the image's own compiler (musl:
 * prctl(int, ...)).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int (*real_prctl)(int, ...);
static int (*real_chroot)(const char *);

__attribute__((constructor)) static void find_real(void)
{
	real_prctl = (int (*)(int, ...))dlsym(RTLD_NEXT, "prctl");
	real_chroot = (int (*)(const char *))dlsym(RTLD_NEXT, "chroot");
}

int prctl(int op, ...)
{
	va_list ap;
	va_start(ap, op);
	unsigned long a2 = va_arg(ap, unsigned long), a3 = va_arg(ap, unsigned long);
	unsigned long a4 = va_arg(ap, unsigned long), a5 = va_arg(ap, unsigned long);
	va_end(ap);
	if (op == PR_SET_SECCOMP)
		return 0;
	return real_prctl(op, a2, a3, a4, a5);
}

int recovery_arrived(int fd)
{
	struct sockaddr_in a = {0};
	socklen_t n = sizeof a;
	getpeername(fd, (struct sockaddr *)&a, &n);
	return (int)if_nametoindex((ntohl(a.sin_addr.s_addr) & 0xffffff00) == 0xc0a8fa00 ? "eth1" : "eth0");
}

/* path under QEMU_LD_PREFIX into under, when it is absolute (and, with only_empty, under
 * /var/empty); else path itself. */
static const char *in_tree(const char *path, char *under, size_t len, int only_empty)
{
	const char *prefix = getenv("QEMU_LD_PREFIX");
	if (prefix == NULL || path[0] != '/')
		return path;
	if (only_empty && strncmp(path, "/var/empty", 10) != 0)
		return path;
	if (snprintf(under, len, "%s%s", prefix, path) >= (int)len)
		return path;
	return under;
}

int chroot(const char *path)
{
	char under[4096];
	return real_chroot(in_tree(path, under, sizeof under, 0));
}

/* (musl's headers give it its time64 name; fstatat is what stat is) */
int stat(const char *restrict path, struct stat *restrict st)
{
	char under[4096];
	return fstatat(AT_FDCWD, in_tree(path, under, sizeof under, 1), st, 0);
}
