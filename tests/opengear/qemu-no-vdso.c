/* SPDX-License-Identifier: GPL-2.0-only
 *
 * qemu-no-vdso.so: preloaded (LD_PRELOAD) into the image's programs when they run under
 * `qemu-arm -cpu ti925t`, so that they see the system calls the unit's kernel gives them.
 *
 * qemu-user maps a vDSO of its own into every ARM process and names it in the auxiliary
 * vector (AT_SYSINFO_EHDR). Its code is Thumb and returns with `pop {..., pc}`, which on an
 * ARMv4T does not switch back to ARM state: an ARM caller (musl's clock_gettime) then runs
 * on as Thumb and dies of SIGILL. The unit's kernel (5.3, ARM922T) has no vDSO at all (the
 * kernel's VDSO option needs an ARMv7), so musl there makes the system call. This hides
 * qemu's vDSO in the same way: before main, the AT_SYSINFO_EHDR entry becomes AT_IGNORE,
 * and musl, which looks the vDSO up in that vector at first use, makes the system call.
 *
 * Built with the image's own compiler by the tests that use it (test_qemu_smoke.sh).
 */
#include <elf.h>

extern char **environ;

__attribute__((constructor)) static void no_vdso(void)
{
	char **p = environ;
	Elf32_auxv_t *a;

	/* The auxiliary vector follows the environment's closing NULL on the initial stack. */
	while (*p)
		p++;
	for (a = (Elf32_auxv_t *)(void *)(p + 1); a->a_type != AT_NULL; a++)
		if (a->a_type == AT_SYSINFO_EHDR)
			a->a_type = AT_IGNORE;
}
