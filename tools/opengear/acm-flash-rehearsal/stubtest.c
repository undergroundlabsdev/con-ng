// SPDX-License-Identifier: GPL-2.0-only
/* Runs the first part of a flash image as the boot loader does, under qemu-arm: 3 MB at 0x8000, r2 = its table. Port 1's
 * UART (0xb0000000) is not there: one touch ends the program. stubtest KERNELPART EARLY.XZ */
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint8_t *place(uintptr_t a, size_t n)
{
	void *p = mmap((void *)a, n, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p != (void *)a) { perror("mmap"); exit(2); }
	return p;
}
static uint8_t early[1 << 20];
static ssize_t n;
void reached(uint32_t r0, uint32_t r1, uint32_t r2)
{
	volatile uint32_t *g = (uint32_t *)0xd0018140;

	printf("zImage reached: r0=%x r1=%x r2=%x; early copy %s; pin's direction %08x, out %08x\n", r0, r1, r2,
	       memcmp((void *)0x2000000, early, n) ? "WRONG" : "right", g[1], g[0]);
	exit(memcmp((void *)0x2000000, early, n) || r1 != 0x1234 || r2 != 0x100);
}
static void segv(int s, siginfo_t *i, void *c) { (void)s, (void)c; printf("FAULT at %p\n", i->si_addr); exit(3); }
int main(int c, char **a)
{
	uint8_t *k = place(0x8000, 0x300000);
	struct sigaction sa = { .sa_sigaction = segv, .sa_flags = SA_SIGINFO };
	int f = open(a[1], O_RDONLY);
	uint32_t *z = (uint32_t *)0x8800;

	(void)c;
	setvbuf(stdout, NULL, _IONBF, 0);
	if (read(f, k, 0x300000) < 0x200000) return 2;
	n = read(open(a[2], O_RDONLY), early, sizeof(early));
	place(0x2000000, 1 << 20);
	*(uint32_t *)(place(0xd0018000, 4096) + 0x144) = 0xffffffff;
	z[0] = 0xe51ff004;	/* ldr pc, [pc, #-4] */
	z[1] = (uint32_t)reached;
	__builtin___clear_cache((char *)k, (char *)k + 0x300000);
	sigaction(SIGSEGV, &sa, NULL);
	((void (*)(uint32_t, uint32_t, uint32_t))0x8000)(0, 0x1234, 0x100);
	return 4;
}
