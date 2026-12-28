/* SPDX-License-Identifier: GPL-2.0-only */
/* As proxy/sandbox.c (con-devtls), and sendmsg and recvmsg: this child is handed its connections. */
#include "pen.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__) && defined(__ARMEB__)
#define ARCH AUDIT_ARCH_ARMEB
#elif defined(__arm__)
#define ARCH AUDIT_ARCH_ARM
#elif defined(__mips__) && !defined(__mips64) && defined(__MIPSEL__)
#define ARCH AUDIT_ARCH_MIPSEL
#elif defined(__mips__) && !defined(__mips64)
#define ARCH AUDIT_ARCH_MIPS
#else
#error "pen.c does not know this processor"
#endif

/* the low half of a system call's argument */
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define ARG(n) (offsetof(struct seccomp_data, args[n]) + 4)
#else
#define ARG(n) offsetof(struct seccomp_data, args[n])
#endif

/* musl's names on a 32-bit processor for the calls with a 32-bit time */
#if !defined(__NR_clock_gettime) && defined(__NR_clock_gettime32)
#define __NR_clock_gettime __NR_clock_gettime32
#endif
#if !defined(__NR_gettimeofday) && defined(__NR_gettimeofday_time32)
#define __NR_gettimeofday __NR_gettimeofday_time32
#endif

#define LOAD(at) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (at))
#define KILL BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)
#define YES BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
#define ALLOW(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 1), YES
/* allowed unless argument 2 (the protection) has PROT_EXEC */
#define NOT_TO_RUN(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 4), LOAD(ARG(2)), \
	BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 0, 1), KILL, YES

int pen_private(void)
{
	const struct rlimit none = { 0, 0 };
	return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) || setrlimit(RLIMIT_CORE, &none) ? -1 : 0;
}

int pen_enter(void)
{
	static struct sock_filter f[] = {
		LOAD(offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
		KILL,
		LOAD(offsetof(struct seccomp_data, nr)),
#ifdef __x86_64__ /* the numbers of x32 */
		BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
		KILL,
#endif
		ALLOW(read), ALLOW(write), ALLOW(close), ALLOW(shutdown),
#ifdef __NR_recv
		ALLOW(recv),
#endif
#ifdef __NR_send
		ALLOW(send),
#endif
		ALLOW(recvfrom), ALLOW(sendto),
		ALLOW(sendmsg), ALLOW(recvmsg),
#ifdef __NR_poll
		ALLOW(poll),
#endif
		ALLOW(ppoll),
#ifdef __NR_ppoll_time64
		ALLOW(ppoll_time64),
#endif
		ALLOW(clock_gettime),
#ifdef __NR_clock_gettime64
		ALLOW(clock_gettime64),
#endif
		ALLOW(gettimeofday),
#ifdef __NR_time
		ALLOW(time),
#endif
		ALLOW(getrandom), ALLOW(getpid), ALLOW(brk), ALLOW(munmap), ALLOW(mremap), ALLOW(madvise), ALLOW(futex),
#ifdef __NR_futex_time64
		ALLOW(futex_time64),
#endif
		ALLOW(restart_syscall), ALLOW(rt_sigreturn), ALLOW(exit), ALLOW(exit_group),
#ifdef __NR_mmap
		NOT_TO_RUN(mmap),
#endif
#ifdef __NR_mmap2
		LOAD(offsetof(struct seccomp_data, nr)), NOT_TO_RUN(mmap2),
#endif
		LOAD(offsetof(struct seccomp_data, nr)), NOT_TO_RUN(mprotect),
		KILL,
	};
	const struct sock_fprog p = { sizeof f / sizeof *f, f };
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p, 0, 0);
}
