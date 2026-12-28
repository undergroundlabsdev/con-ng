/* SPDX-License-Identifier: GPL-2.0-only */
/* fence: see fence.h. */
#include "fence.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The numbers below are of the way of calling that this program was built for: another one (a
 * 64-bit kernel takes several) has other numbers, so it is refused first. */
#if defined(__x86_64__) && defined(__LP64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__) && defined(__AARCH64EL__)
#define ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__) && defined(__ARMEL__)
#define ARCH AUDIT_ARCH_ARM
#elif defined(__mips__) && defined(__MIPSEL__) && _MIPS_SIM == _ABIO32
#define ARCH AUDIT_ARCH_MIPSEL
#else
#error "fence: this processor's calls are not known here"
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define ANSWER(what) BPF_STMT(BPF_RET | BPF_K, (what))
#define ALLOW(name) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 1), ANSWER(SECCOMP_RET_ALLOW)
/* Only without PROT_EXEC, the third argument of both (its low half: the kernel knows no protection
 * above it). */
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "fence: the low half of an argument is taken to come first"
#endif
#define NO_EXEC(name)                                                  \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_##name, 0, 4),        \
	LOAD(args[2]),                                                 \
	BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 1, 0),         \
	ANSWER(SECCOMP_RET_ALLOW),                                     \
	ANSWER(SECCOMP_RET_KILL_PROCESS)

int fence(void)
{
	static struct sock_filter f[] = {
		LOAD(arch),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0),
		ANSWER(SECCOMP_RET_KILL_PROCESS),
		LOAD(nr),
		ALLOW(read),
		ALLOW(write),
#ifdef __NR_recv
		ALLOW(recv),
#endif
#ifdef __NR_send
		ALLOW(send),
#endif
		ALLOW(recvfrom),
		ALLOW(sendto), /* nowhere else: a stream that is connected takes no address */
#ifdef __NR_poll
		ALLOW(poll),
#endif
#ifdef __NR_ppoll
		ALLOW(ppoll),
#endif
#ifdef __NR_ppoll_time64
		ALLOW(ppoll_time64),
#endif
		ALLOW(close),
#ifdef __NR_clock_gettime
		ALLOW(clock_gettime),
#endif
#ifdef __NR_clock_gettime32 /* musl's names on 32 bits */
		ALLOW(clock_gettime32),
#endif
#ifdef __NR_clock_gettime64
		ALLOW(clock_gettime64),
#endif
#ifdef __NR_gettimeofday
		ALLOW(gettimeofday),
#endif
#ifdef __NR_gettimeofday_time32
		ALLOW(gettimeofday_time32),
#endif
#ifdef __NR_time
		ALLOW(time),
#endif
		ALLOW(getrandom),
		ALLOW(getpid), /* OpenSSL's random numbers: has it been forked? */
		ALLOW(brk),
		ALLOW(munmap),
		ALLOW(madvise),
		ALLOW(mremap), /* what cannot be executed stays so */
#ifdef __NR_futex
		ALLOW(futex),
#endif
#ifdef __NR_futex_time64
		ALLOW(futex_time64),
#endif
		ALLOW(rt_sigprocmask),
		ALLOW(rt_sigreturn),
		ALLOW(restart_syscall),
		ALLOW(exit),
		ALLOW(exit_group),
#ifdef __SANITIZE_ADDRESS__
		ALLOW(prctl), /* the tests' sanitizer names its memory, */
		ALLOW(sigaltstack), /* and takes its own stack away at the end */
#endif
#ifdef __NR_mmap
		NO_EXEC(mmap),
#endif
#ifdef __NR_mmap2
		NO_EXEC(mmap2),
#endif
		NO_EXEC(mprotect),
		ANSWER(SECCOMP_RET_KILL_PROCESS),
	};
	const struct sock_fprog p = {.len = sizeof f / sizeof f[0], .filter = f};
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
}
