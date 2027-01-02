// SPDX-License-Identifier: GPL-2.0-only
/*
 * For the rehearsal's kernel (QEMU) only: the ACM7000's key flash driver, as it is, on a model of the SPI controller and of
 * the chip (tests/acm_spi_model.h). The chip's 32 MB are a file of the host's (ivshmem-plain), which outlives
 * a restart and can be compared from outside. Every start of the kernel is a power-on of the chip.
 *   acm_keyflash_model.left=N kind=1|2|3   the power goes in the Nth change (from 0): half of it done, a mixture, all of it
 *   acm_keyflash_model.hang=1              the chip does not become ready after its next change
 *   /sys/module/acm_keyflash_model/parameters/changes, outside
 */
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/pci.h>
#include <linux/random.h>
#include <linux/reboot.h>

static u32 model_readl(const void __iomem *p);
static void model_writel(u32 v, void __iomem *p);
#undef readl
#undef writel
#define readl(p) model_readl(p)
#define writel(v, p) model_writel(v, p)
#define ACM_KF_MODEL
#include "acm-keyflash.c"
#include "acm_spi_model.h"

static int left = -1, kind = CUT_MIXED, hang;
module_param(left, int, 0400);
module_param(kind, int, 0400);
module_param(hang, int, 0400);
module_param_named(changes, m.changes, ulong, 0400);
module_param_named(outside, m.outside, ulong, 0400);

static u32 regs[10];
static ktime_t last;

static unsigned int rnd(void) { return get_random_u32(); }
static void gone(void)
{
	pr_emerg("acm-keyflash-model: POWER CUT in a change of the chip\n");
	machine_power_off();
	for (;;)
		;
}

static u32 model_readl(const void __iomem *p)
{
	return regs[((unsigned long)p - (unsigned long)regs) / 4];
}

static void model_writel(u32 v, void __iomem *p)
{
	unsigned int r = (unsigned long)p - (unsigned long)regs;
	ktime_t now = ktime_get();

	model_time(ktime_us_delta(now, last));
	if (ktime_us_delta(now, last) > 0)
		last = now;
	if (r == CTRL && (v ^ regs[0]) & CTRL_SELECT) {
		if (v & CTRL_SELECT)
			model_select();
		else
			model_deselect();
		if (hang && m.changes)
			m.hang = 1;
	}
	regs[r / 4] = v;
	if (r == DOUT) {
		regs[DIN / 4] = model_byte(v);
		regs[CAUSE / 4] = 1;
	}
}

static int model_probe(struct pci_dev *dev, const struct pci_device_id *id)
{
	void *cell;

	if (pcim_enable_device(dev) || pci_resource_len(dev, 2) != MODEL_SIZE)
		return -ENODEV;
	cell = devm_memremap(&dev->dev, pci_resource_start(dev, 2), MODEL_SIZE, MEMREMAP_WB);
	if (IS_ERR(cell))
		return PTR_ERR(cell);
	model_new(cell);
	m.random = rnd;
	m.off = gone;
	m.left = left;
	m.kind = kind;
	last = ktime_get();
	pr_info("acm-keyflash-model: a model of the chip, left %d kind %d hang %d\n", left, kind, hang);
	return acm_kf_start((void __iomem *)regs);
}

static const struct pci_device_id model_ids[] = { { PCI_DEVICE(0x1af4, 0x1110) }, { } };
static struct pci_driver model_driver = { .name = "acm-keyflash-model", .id_table = model_ids, .probe = model_probe };
builtin_pci_driver(model_driver);
