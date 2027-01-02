// SPDX-License-Identifier: GPL-2.0-only
/* For the installer, on a kernel without patches/linux/0006 and 0007 (the RAM system be0aa00). While it is there:
 *  - UBI attaches the flash: it refuses MLC NAND, so the flash is called NAND. Nothing else depends on the word;
 *  - a block that goes bad is written into the chip's two bad block tables.
 * And from then on, when it is gone too, the chip's last 8 blocks are reserved, as they are for the boot loader and
 * Opengear's kernel: that kernel reserved only the ones a table is in. It writes nothing by itself, and does not
 * load if the chip or its tables are not as they are known. */
#include <linux/module.h>
#include <linux/mtd/mtd.h>
#include <linux/mtd/partitions.h>
#include <linux/mtd/rawnand.h>

#define BLOCKS	2048
#define LAST	8

static struct mtd_info *m;
static struct nand_chip *chip;

static bool known(struct mtd_info *all)
{
	struct nand_bbt_descr *t = chip->bbt_td, *r = chip->bbt_md;
	int a, b;

	if (all->size != (u64)BLOCKS << 21 || all->erasesize != 1 << 21 || m->size != (u64)(BLOCKS - 1) << 21 ||
	    mtd_get_master_ofs(m, 0) || chip->bbt_erase_shift != 21 || !chip->bbt || !t || !r)
		return false;
	a = t->pages[0] >> 8;	/* 256 pages a block */
	b = r->pages[0] >> 8;
	return t->maxblocks == LAST && r->maxblocks == LAST && (t->options & NAND_BBT_LASTBLOCK) && t->version[0] == r->version[0] &&
	       a != b && a >= BLOCKS - LAST && a < BLOCKS && b >= BLOCKS - LAST && b < BLOCKS;
}
static int __init mlc_init(void)
{
	struct mtd_info *all;
	int i;

	m = get_mtd_device_nm("ubi");
	if (IS_ERR(m))
		return PTR_ERR(m);
	all = mtd_get_master(m);
	if (m->type != MTD_MLCNANDFLASH || all->type != MTD_MLCNANDFLASH)
		goto no;
	chip = mtd_to_nand(all);
	if (!known(all)) {
		pr_err("acm-mlc: the chip's bad block tables are not as they are known\n");
		goto no;
	}
	/* two bits a block, 2 is "reserved" (nand_bbt.c) */
	for (i = BLOCKS - LAST; i < BLOCKS; i++)
		chip->bbt[i >> 2] |= 2 << 2 * (i & 3);
	chip->bbt_td->options |= NAND_BBT_WRITE;
	chip->bbt_md->options |= NAND_BBT_WRITE;
	m->type = MTD_NANDFLASH;
	return 0;
no:
	put_mtd_device(m);
	return -ENODEV;
}
static void __exit mlc_exit(void)
{
	m->type = MTD_MLCNANDFLASH;
	chip->bbt_td->options &= ~NAND_BBT_WRITE;
	chip->bbt_md->options &= ~NAND_BBT_WRITE;
	put_mtd_device(m);
}
module_init(mlc_init);
module_exit(mlc_exit);
MODULE_DESCRIPTION("let UBI attach the ACM7000's flash, without its last 8 blocks");
MODULE_LICENSE("GPL");
