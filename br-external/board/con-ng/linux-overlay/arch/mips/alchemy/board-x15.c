// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Lantronix X15 board: the Au1500 main board of the SLC8/16/32/48 console
 * servers.
 *
 * Phase 1 of the con-ng project: enough to boot to a shell on the serial
 * console when started by the stock U-Boot 1.1.5.L10. No devices are
 * registered here yet; the UARTs and Ethernet MACs come from the common
 * Alchemy code.
 *
 * What the vendor's 2.6.34 kernel does on this board was read from its
 * binary (con-ng project, handoff 003):
 *  - power-off and halt only print a message and idle: the board has no
 *    software power control;
 *  - restart switches the on-chip peripherals off, clears Wired, then sets
 *    BEV and ERL and jumps to the reset vector. Of the peripherals only
 *    the USB host and the two Ethernet controllers are switched off here:
 *    see x15_restart();
 *  - board setup enables the GPIO1 inputs. The pin multiplexing and the
 *    static bus chip selects are left as U-Boot set them, so they are only
 *    reported here.
 *
 * Left out on purpose: the vendor kernel also writes 0 to 0xae000010 at setup
 * and to 0xae00001c at restart. Those are the control registers of AMD's
 * DB1500 reference board (PCMCIA power, soft reset), kept from the code the
 * vendor started from. Going by the chip select registers U-Boot sets up,
 * nothing on this board decodes that address; that reading of the registers
 * has not been checked against the data book.
 *
 * Not from the vendor's kernel: the TLB is rewritten before the kernel's own
 * TLB setup runs, see x15_tlb_setup(), and emptied again before a restart.
 *
 * Phase 2: a kernel started by kexec is handed its boot arguments in a
 * reserved page, see x15_kexec_prepare(). The devices are in x15-devices.c.
 */

#include <linux/kernel.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/gpio.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/irqflags.h>
#include <linux/kexec.h>
#include <linux/memblock.h>
#include <linux/pm.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <asm/addrspace.h>
#include <asm/bootinfo.h>
#include <asm/cpu-info.h>
#include <asm/hazards.h>
#include <asm/mipsregs.h>
#include <asm/reboot.h>
#include <asm/setup.h>
#include <asm/tlbflush.h>
#include <asm/mach-au1x00/au1000.h>
#include <asm/mach-au1x00/gpio-au1000.h>
#include <prom.h>

#include "x15.h"
#include "x15-cmdline.h"
#include "x15-handover.h"
#include "x15-tlb.h"

/* Kept beyond boot: the kexec hook takes the Ethernet addresses from it. */
static char x15_fw_cmdline_buf[COMMAND_LINE_SIZE];

static bool x15_fw_flash_is_4m;

bool x15_fw_flash_4m(void)
{
	return x15_fw_flash_is_4m;
}

/* From the environment, which is only good until the memory is handed out. */
static void __init x15_fw_flash_setup(void)
{
	unsigned long start, size;
	char *s, *n;

	if (!prom_envp)
		return;
	s = prom_getenv("flash_start");
	n = prom_getenv("flash_size");
	x15_fw_flash_is_4m = s && n && !kstrtoul(s, 0, &start) && !kstrtoul(n, 0, &size) &&
			     (start & 0x1fffffff) == 0x1fc00000 && size == 0x400000;
}

const char *x15_fw_cmdline(void)
{
	return x15_fw_cmdline_buf;
}

const char *get_system_type(void)
{
	return "Lantronix X15 (SLC)";
}

/* The console is UART3 (ttyS1), 9600 baud, already set up by U-Boot. */
void prom_putchar(char c)
{
	alchemy_uart_putchar(AU1000_UART3_PHYS_ADDR, c);
}

/*
 * Hold both Ethernet controllers in reset. The au1000_eth driver has no
 * shutdown method, so an interface that is up stays enabled when the kernel
 * hands the machine on. The vendor's kernel makes these two writes at
 * restart too, after clearing MAC0's receive buffer addresses.
 */
static void x15_quiesce_ethernet(void)
{
	void __iomem *macen = (void __iomem *)KSEG1ADDR(AU1500_MACEN_PHYS_ADDR);

	__raw_writel(0, macen);		/* MAC0 enable */
	__raw_writel(0, macen + 4);	/* MAC1 enable */
	wmb();
	mdelay(2);
}

/*
 * Stop the Au1500's USB host. On the USB models (49-97) the OHCI writes its frame counter
 * into RAM every millisecond while it runs, and a restart that skips the drivers'
 * shutdown (a panic, the watchdog) would leave it writing into the memory U-Boot then
 * uses. The vendor's restart makes the same two writes, on every model (handoff 003,
 * finding 3); on a unit whose USB host never ran they change nothing.
 */
#define X15_USB_HOST_CONFIG	0x1017fffc
static void x15_quiesce_usb(void)
{
	void __iomem *cfg = (void __iomem *)KSEG1ADDR(X15_USB_HOST_CONFIG);

	__raw_writel(0x8, cfg);		/* clock only: the controller held */
	wmb();
	__raw_writel(0, cfg);
	wmb();
}

static void x15_restart(char *command)
{
	local_irq_disable();
	/* The boot loader runs from the board flash, and this restart does not reset the chip. */
	x15_keyflash_quiet();
	x15_quiesce_usb();
	/*
	 * On the hardware U-Boot stopped before it found the CompactFlash card
	 * whenever a network interface had been brought up before the restart,
	 * and not otherwise. Which of the two things below it tripped over
	 * was not established; both are put right.
	 */
	x15_quiesce_ethernet();
	/*
	 * Leave none of our entries in the TLB. U-Boot writes its own without
	 * clearing the TLB first, two of them at 0xc0100000 and 0xc0106000,
	 * inside the range this kernel uses for vmalloc and ioremap. A write
	 * that matches an entry still there is a machine check on this CPU,
	 * which in U-Boot is a silent hang. From here on only KSEG0 and KSEG1
	 * are touched.
	 */
	write_c0_wired(0);
	local_flush_tlb_all();
	set_c0_status(ST0_BEV | ST0_ERL);
	/* Jump to the reset vector */
	__asm__ __volatile__("jr\t%0" : : "r"(0xbfc00000));
}

#ifdef CONFIG_KEXEC_CORE
/*
 * A kernel started by kexec gets a0-a3 from kexec_args[]. Left alone those
 * are zeros, and the Alchemy start-up code follows a null environment
 * pointer. So build what the firmware would have passed: the command line
 * kexec-tools supplies (a segment that starts with "kexec "), the Ethernet
 * addresses this kernel was given, and the memory size.
 *
 * The tables are built at load time into x15_handover, and copied at the last
 * moment into the page both kernels keep reserved. x15_handover is never
 * without a usable set: board_setup() fills it with a default (console and
 * addresses), and a load whose arguments cannot be built is refused and
 * leaves it as it was. The kernel keeps the image of an earlier load when a
 * later load fails, and that image must not be started with nothing.
 *
 * One case is left as it is: a load that fails after this hook has run (the
 * kernel could not allocate or copy a segment) leaves the earlier image with
 * the later load's arguments. Both sets are whole; they differ in the
 * command line only.
 */
static struct x15_handover_state x15_handover, x15_handover_work;
static char x15_kexec_cmdline[COMMAND_LINE_SIZE];
static unsigned long x15_memsize;

static int x15_kexec_prepare(struct kimage *image)
{
	static char segment[COMMAND_LINE_SIZE];
	unsigned long i;

	for (i = 0; i < image->nr_segments; i++) {
		size_t n = min_t(size_t, image->segment[i].bufsz, sizeof(segment) - 1);

		if (n < 6 || copy_from_user(segment, image->segment[i].buf, n))
			continue;
		segment[n] = '\0';
		if (!strncmp(segment, "kexec ", 6))
			break;
	}
	if (i == image->nr_segments) {
		pr_err("X15: kexec: no command line segment, not loading\n");
		return -EINVAL;
	}
	if (x15_handover_prepare(&x15_handover, &x15_handover_work, x15_kexec_cmdline,
				 sizeof(x15_kexec_cmdline), segment, x15_fw_cmdline_buf,
				 x15_memsize, KSEG0ADDR(X15_HANDOVER_PHYS)) < 0) {
		pr_err("X15: kexec: the arguments do not fit, not loading\n");
		return -EINVAL;
	}
	pr_info("X15: kexec: %lu arguments for the next kernel: %s\n",
		x15_handover.args.argc - 1, x15_kexec_cmdline);
	return 0;
}

static void x15_kexec_shutdown(void)
{
	if (x15_handover.valid) {
		memcpy((void *)KSEG0ADDR(X15_HANDOVER_PHYS), x15_handover.page,
		       X15_HANDOVER_SIZE);
		kexec_args[0] = x15_handover.args.argc;
		kexec_args[1] = x15_handover.args.argv;
		kexec_args[2] = x15_handover.args.envp;
		kexec_args[3] = 0;
	}
	x15_quiesce_ethernet();
}

/* The set a kernel is started with if no load ever supplied a better one. */
static void __init x15_kexec_setup(void)
{
	x15_memsize = memblock_phys_mem_size();
	if (x15_handover_prepare(&x15_handover, &x15_handover_work, x15_kexec_cmdline,
				 sizeof(x15_kexec_cmdline), "kexec console=ttyS1,9600",
				 x15_fw_cmdline_buf, x15_memsize,
				 KSEG0ADDR(X15_HANDOVER_PHYS)) < 0)
		pr_warn("X15: kexec: no default arguments could be built\n");
	_machine_kexec_prepare = x15_kexec_prepare;
	_machine_kexec_shutdown = x15_kexec_shutdown;
}
#endif

/*
 * The common Alchemy code starts the memory resource tree at 0x10000000, to keep PCI away
 * from RAM addresses. The kernel's own "System RAM" entry then does not fit, and
 * /proc/iomem shows no RAM at all. kexec-tools takes the memory layout from that file and
 * refuses to load a kernel without it ("Could not get memory layout", seen on the unit).
 * This board has no PCI, so the tree can start at 0 and hold the RAM.
 */
static struct resource x15_ram_resource = {
	.name	= "System RAM",
	.flags	= IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY,
};

static int __init x15_ram_resource_init(void)
{
	iomem_resource.start = 0;
	x15_ram_resource.start = 0;
	x15_ram_resource.end = memblock_phys_mem_size() - 1;
	if (request_resource(&iomem_resource, &x15_ram_resource))
		pr_warn("X15: could not add RAM to the resource tree: kexec will not load a kernel\n");
	return 0;
}
core_initcall(x15_ram_resource_init);

/*
 * The software watchdog (softdog, linux.fragment) runs from its own start, early in the
 * kernel's: a start that hangs before S98watchdog takes the watchdog over restarts 300 s
 * after softdog started, and so counts as an unconfirmed start for the boot loader's bank
 * fallback. Its parameters go on every command line, the boot loader's and kexec's alike
 * (not twice: a command line that names them already is left alone).
 */
#define X15_WATCHDOG_ARGS	"softdog.soft_active_on_boot=1 softdog.soft_margin=300"
static void __init x15_watchdog_cmdline(char *cmdline, size_t size)
{
	size_t len = strnlen(cmdline, size), add = strlen(X15_WATCHDOG_ARGS);

	if (!IS_ENABLED(CONFIG_SOFT_WATCHDOG) || strstr(cmdline, "softdog.soft_active_on_boot="))
		return;
	if (len + 1 + add + 1 > size) {
		pr_warn("X15: no room on the command line to start the watchdog at boot\n");
		return;
	}
	if (len)
		cmdline[len++] = ' ';
	memcpy(cmdline + len, X15_WATCHDOG_ARGS, add + 1);
}

static void x15_halt(void)
{
	/*
	 * Interrupts off first: on the Au1500 a wait with interrupts off never wakes, which is
	 * what a halt wants. (The software watchdog is not a reason: the kernel stops it at
	 * halt, power-off and restart, before this runs.)
	 */
	local_irq_disable();
	pr_notice("** You can safely turn off the power\n");
	while (1)
		asm volatile (
		"	.set	mips32					\n"
		"	wait						\n"
		"	.set	mips0					\n");
}

static void __init x15_tlb_read(unsigned int index, struct x15_tlb_entry *e)
{
	write_c0_index(index);
	mtc0_tlbr_hazard();
	tlb_read();
	tlb_read_hazard();
	e->entryhi = read_c0_entryhi();
	e->pagemask = read_c0_pagemask();
}

static void __init x15_tlb_write(unsigned int index, unsigned int entryhi)
{
	write_c0_pagemask(PM_4K);
	write_c0_entrylo0(0);
	write_c0_entrylo1(0);
	write_c0_entryhi(entryhi);
	write_c0_index(index);
	mtc0_tlbw_hazard();
	tlb_write_indexed();
}

static const struct x15_tlb_ops x15_tlb_ops __initconst = {
	.read = x15_tlb_read,
	.write = x15_tlb_write,
};

/*
 * U-Boot starts the kernel with its own PCI and CompactFlash mappings still
 * in the TLB (entries 0-3 and 22). It writes no other entry, so the rest hold
 * what reset left (different on the two power-ons recorded) or what the
 * system that restarted left. On the Au1500 all of these are live, and a TLB
 * write that matches one of them raises a machine check.
 *
 * The kernel's own clean-up, r4k_tlb_uniquify(), does not cope with this
 * (6.18.66): when it is handed more than one global entry it does not check
 * its first values against the other entries, and its first write, VPN 0 with
 * ASID 0, matches U-Boot's entry 3. That happens in trap_init(), after
 * Status.BEV has been cleared and before the kernel's exception vectors are
 * in place, so the machine just stops.
 *
 * So hand the kernel a TLB of the kind firmware normally leaves: every entry
 * rewritten here, to values that no entry present answers for.
 */
static void __init x15_tlb_setup(void)
{
	unsigned long entryhi = read_c0_entryhi();
	unsigned long pagemask = read_c0_pagemask();
	int n = current_cpu_data.tlbsize;

	/* Said first: a fault in here cannot be reported (Status.BEV is set). */
	pr_info("X15: TLB: replacing the %d entries U-Boot leaves\n", n);
	if (x15_tlb_clean(&x15_tlb_ops, n) < 0)
		pr_warn("X15: TLB: found no safe values, left as it was\n");
	tlbw_use_hazard();
	write_c0_entryhi(entryhi);
	write_c0_pagemask(pagemask);
}

void __init board_setup(void)
{
	char **env;
	int cs, n;

	pm_power_off = x15_halt;
	_machine_halt = x15_halt;
	_machine_restart = x15_restart;

	alchemy_gpio1_input_enable();

	pr_info("Lantronix X15 board\n");
	x15_tlb_setup();
	/* As passed, before it is rewritten at the end of this function. */
	strscpy(x15_fw_cmdline_buf, arcs_cmdline, sizeof(x15_fw_cmdline_buf));
	x15_eth_setup();
	/* The page a kernel started by kexec finds its arguments in. */
	memblock_reserve(X15_HANDOVER_PHYS, X15_HANDOVER_SIZE);
#ifdef CONFIG_KEXEC_CORE
	x15_kexec_setup();
#endif
	pr_info("X15: firmware command line: %s\n", arcs_cmdline);
	/* The environment U-Boot passed; prom_init() has walked this list already. */
	for (env = prom_envp, n = 0; env && *env && n < 32; env++, n++)
		pr_info("X15: firmware env: %s\n", *env);
	x15_fw_flash_setup();
	pr_info("X15: SYS_PINFUNC=%08lx\n", alchemy_rdsys(AU1000_SYS_PINFUNC));
	/* As U-Boot left them: the common code may change clocks later. */
	pr_info("X15: clocks: FREQCTRL0=%08lx FREQCTRL1=%08lx CLKSRC=%08lx CPUPLL=%08lx AUXPLL=%08lx\n",
		alchemy_rdsys(AU1000_SYS_FREQCTRL0),
		alchemy_rdsys(AU1000_SYS_FREQCTRL1),
		alchemy_rdsys(AU1000_SYS_CLKSRC),
		alchemy_rdsys(AU1000_SYS_CPUPLL),
		alchemy_rdsys(AU1000_SYS_AUXPLL));
	for (cs = 0; cs < 4; cs++)
		pr_info("X15: static bus CS%d: STCFG=%08lx STTIME=%08lx STADDR=%08lx\n",
			cs,
			alchemy_rdsmem(AU1000_MEM_STCFG0 + cs * 0x10),
			alchemy_rdsmem(AU1000_MEM_STTIME0 + cs * 0x10),
			alchemy_rdsmem(AU1000_MEM_STADDR0 + cs * 0x10));

	/*
	 * U-Boot passes console=ttyAU0 and root=/dev/hda*. This runs before
	 * the kernel takes its copy of the command line, and after the common
	 * code has read ethaddr= from it.
	 */
	x15_fixup_cmdline(arcs_cmdline, COMMAND_LINE_SIZE);
	x15_watchdog_cmdline(arcs_cmdline, COMMAND_LINE_SIZE);
}
