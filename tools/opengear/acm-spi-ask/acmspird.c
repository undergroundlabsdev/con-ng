// SPDX-License-Identifier: GPL-2.0-only
/* /dev/acmspi-ro: the ACM7004's whole SPI flash, to read only. Sends 9f, 05, 70 and 13 and nothing else. */
#include <linux/module.h>
#include <linux/io.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/delay.h>
#define SIZE 0x2000000
static void __iomem *r;
static DEFINE_MUTEX(lock);
static u8 page[4096];
static int late;
static u8 xfer(u8 out)
{
	int i;

	writel(0, r + 0x10);
	writel(out, r + 0x08);
	for (i = 0; i < 20000 && !(readl(r + 0x10) & 1); i++)
		cpu_relax();
	if (i == 20000)
		late++;
	return readl(r + 0x0c);
}
static void rd(u8 code, u32 addr, int alen, u8 *b, int n)
{
	u32 conf = readl(r + 4);
	int i;

	writel((conf & ~(0x1f | 1 << 5 | 3 << 11)) | 0x15, r + 4);
	writel((readl(r) & ~0x1c) | 1, r);
	xfer(code);
	for (i = alen - 1; i >= 0; i--)
		xfer(addr >> (8 * i));
	for (i = 0; i < n; i++)
		b[i] = xfer(0);
	writel(readl(r) & ~1, r);
	writel(conf, r + 4);
	udelay(1);
}
static ssize_t fread_(struct file *f, char __user *buf, size_t n, loff_t *pos)
{
	u8 id[3];
	int err = 0;

	if (*pos < 0 || *pos >= SIZE)
		return 0;
	n = min3(n, sizeof(page), (size_t)(SIZE - *pos));
	mutex_lock(&lock);
	rd(0x9f, 0, 0, id, 3);
	if (id[0] != 0x20 || id[1] != 0xba || id[2] != 0x19)
		err = -EIO;
	else
		rd(0x13, *pos, 4, page, n);
	if (late || (!err && copy_to_user(buf, page, n)))
		err = -EIO;
	mutex_unlock(&lock);
	cond_resched();
	if (err)
		return err;
	*pos += n;
	return n;
}
static const struct file_operations fops = { .owner = THIS_MODULE, .read = fread_, .llseek = default_llseek };
static struct miscdevice misc = { .minor = MISC_DYNAMIC_MINOR, .name = "acmspi-ro", .fops = &fops, .mode = 0400 };
static int __init in(void)
{
	u8 s, f;

	r = ioremap(0xd0010600, 0x28);
	if (!r)
		return -ENOMEM;
	if (readl(r) & 1) {
		iounmap(r);
		return -EBUSY;
	}
	rd(0x05, 0, 0, &s, 1);
	rd(0x70, 0, 0, &f, 1);
	pr_info("acmspi-ro: status %02x flags %02x\n", s, f);
	return misc_register(&misc);
}
static void __exit out(void)
{
	misc_deregister(&misc);
	iounmap(r);
}
module_init(in);
module_exit(out);
MODULE_DESCRIPTION("the ACM7004's SPI flash, to read only");
MODULE_LICENSE("GPL");
