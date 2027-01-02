// SPDX-License-Identifier: GPL-2.0-only
/* Asks the ACM7004's SPI flash what it is, with READ commands only (no write enable, write, erase or mode
 * command is in here), and prints the answers: insmod acmspi.ko; it does not stay loaded. */
#include <linux/module.h>
#include <linux/io.h>
#include <linux/delay.h>
#define CTRL 0x00
#define CONF 0x04
#define DOUT 0x08
#define DIN  0x0c
#define CAUSE 0x10
static void __iomem *r;
static int late;
static u8 xfer(u8 out)
{
	int i;

	writel(0, r + CAUSE);
	writel(out, r + DOUT);
	for (i = 0; i < 2000 && !(readl(r + CAUSE) & 1); i++)
		udelay(1);
	if (i == 2000)
		late++;
	return readl(r + DIN);
}
/* a read command: its code, address bytes, answer */
static void ask(const char *what, u8 code, u32 addr, int alen, int n)
{
	u8 b[64] = { };
	int i;

	switch (code) {	/* nothing but reads can be sent */
	case 0x9f: case 0x05: case 0x70: case 0xc8: case 0xb5: case 0x85: case 0x65: case 0x5a: case 0x03: case 0x13: break;
	default: return;
	}
	writel(readl(r + CTRL) | 1, r + CTRL);
	xfer(code);
	for (i = alen - 1; i >= 0; i--)
		xfer(addr >> (8 * i));
	if (code == 0x5a)
		xfer(0);
	for (i = 0; i < n; i++)
		b[i] = xfer(0);
	writel(readl(r + CTRL) & ~1, r + CTRL);
	udelay(2);
	pr_info("acmspi %-10s %02x %08x: %*ph\n", what, code, addr, n, b);
	if (code == 0x9f && (b[0] != 0x20 || b[1] != 0xba || b[2] != 0x19))
		late = 1000;
}
static int __init acmspi_init(void)
{
	static const u32 at[] = { 0, 0x120000, 0xf00000, 0x1000000, 0x1120000, 0x1520000, 0x1700000, 0x17a0000, 0x1f00000, 0x1f0fff0, 0x1fe0000, 0x1feffc0 };
	void __iomem *m = ioremap(0xd0018000, 0x40);
	u32 conf, ctrl;
	int i;

	r = ioremap(0xd0010600, 0x28);
	if (!r || !m)
		return -ENOMEM;
	for (i = 0; i < 0x28; i += 4)
		pr_info("acmspi reg %02x = %08x   mpp %02x = %08x\n", i, readl(r + i), i, readl(m + i));
	iounmap(m);
	conf = readl(r + CONF);
	ctrl = readl(r + CTRL);
	if (ctrl & 1) {
		pr_info("acmspi: the chip is selected already: nothing asked\n");
		goto out;
	}
	writel(ctrl & ~0x1c, r + CTRL);		/* chip select 0 */
	writel((conf & ~(0x1f | 1 << 5 | 3 << 11)) | 0x1f, r + CONF);	/* 8 bits, mode 0, slow */
	ask("id", 0x9f, 0, 0, 20);
	if (late) {
		pr_info("acmspi: not the chip expected, or no answer (%d): nothing more asked\n", late);
		goto back;
	}
	ask("status", 0x05, 0, 0, 2);
	ask("flags", 0x70, 0, 0, 2);
	ask("extaddr", 0xc8, 0, 0, 2);
	ask("nvconf", 0xb5, 0, 0, 2);
	ask("vconf", 0x85, 0, 0, 2);
	ask("evconf", 0x65, 0, 0, 2);
	ask("sfdp", 0x5a, 0, 3, 64);
	ask("sfdp", 0x5a, 0x30, 3, 64);
	ask("read3", 0x03, 0, 3, 16);
	ask("read3", 0x03, 0x120000, 3, 16);
	ask("read3", 0x03, 0xf00000, 3, 16);
	for (i = 0; i < ARRAY_SIZE(at); i++)
		ask("read4", 0x13, at[i], 4, 16);
	ask("flags", 0x70, 0, 0, 2);
	ask("status", 0x05, 0, 0, 2);
	pr_info("acmspi late %d\n", late);
back:
	writel(conf, r + CONF);
	writel(ctrl, r + CTRL);
out:
	iounmap(r);
	return -ENODEV;	/* nothing to stay for */
}
module_init(acmspi_init);
MODULE_DESCRIPTION("asks the ACM7004's SPI flash what it is (reads only)");
MODULE_LICENSE("GPL");
