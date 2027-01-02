set -e
cd /srv/slc16/acm-flash
[ -d lnew ] || { rsync -a /srv/slc16/acm-k/linux-6.18.66/ lnew/ 2>/dev/null || cp -a /srv/slc16/acm-k/linux-6.18.66 lnew; }
for f in lnew; do (cd $f; [ -e .config ] && make -s ARCH=arm mrproper || true); done
python3 - <<'P'
import re
p="/srv/slc16/acm-flash/lnew/drivers/mtd/devices/block2mtd.c"
s=open("/srv/slc16/acm-k/linux-6.18.66/drivers/mtd/devices/block2mtd.c").read()
def r(a,b,n=1):
    global s
    assert s.count(a)==n,(a,s.count(a)); s=s.replace(a,b)
# the file holds the complement: an erased block is a hole
r("if (*p != -1UL) {","if (*p != 0UL) {")
r("memset(page_address(page), 0xff, PAGE_SIZE);","memset(page_address(page), 0, PAGE_SIZE);")
r("		memcpy(buf, page_address(page) + offset, cpylen);\n","		{ int i; const u8 *q = page_address(page) + offset; for (i = 0; i < cpylen; i++) buf[i] = ~q[i]; }\n")
r("		if (memcmp(page_address(page)+offset, buf, cpylen)) {\n			lock_page(page);\n			memcpy(page_address(page) + offset, buf, cpylen);\n",
"""		{
			int i, dirty = 0; u8 *q = page_address(page) + offset;

			for (i = 0; i < cpylen; i++) dirty |= q[i];
			if (dirty) pr_err("fakenand: page at %llx written twice\\n", (unsigned long long)to);
			lock_page(page);
			for (i = 0; i < cpylen; i++) q[i] = ~buf[i];
""")
r("dev->mtd.writesize = 1;","dev->mtd.writesize = 8192;")
r("dev->mtd.writebufsize = PAGE_SIZE;","dev->mtd.writebufsize = 8192;")
r("	struct mtd_info mtd;","	struct nand_chip chip;")
r("#include <linux/mtd/mtd.h>\n","#include <linux/mtd/mtd.h>\n#include <linux/mtd/partitions.h>\n#include <linux/mtd/rawnand.h>\n")
r("dev->mtd.type = MTD_RAM;","dev->mtd.type = MTD_MLCNANDFLASH;")
r("dev->mtd.flags = MTD_CAP_RAM;","dev->mtd.flags = MTD_CAP_NANDFLASH;\n	dev->mtd._block_isbad = fake_isbad;\n	dev->mtd._block_markbad = fake_markbad;\n	dev->mtd._block_isreserved = fake_isreserved;\n	fake_bbt(dev);")
r("	if (mtd_device_register(&dev->mtd, NULL, 0)) {","	static struct mtd_partition part = { .name = \"ubi\", .size = 0xffe00000 };\n\n	dev->mtd.name = \"acm-nand\";\n	if (mtd_device_register(&dev->mtd, &part, 1)) {")
r("static int block2mtd_erase(struct mtd_info *mtd,","""/* The test's flash: every program and erase goes to the disk at once; the CUT-th one is done by half, and the
 * power goes. With "pair" an earlier page of the same block is spoiled too, as on MLC. allow=0: refused. */
static unsigned long ops, cut;
module_param(ops, ulong, 0600);
module_param(cut, ulong, 0600);
static bool pair, allow = true;
module_param(pair, bool, 0600);
module_param(allow, bool, 0600);
static bool rot; /* what is written does not come back, and nobody says so */
module_param(rot, bool, 0600);
/* The chip's bad block table in memory, as nand_bbt.c keeps it: 3 bad blocks, and the last 8 reserved. reserve=0: only the two
 * blocks in which a table is, as patch 0005 did it at first (and the RAM kernel be0aa00 still does). */
static bool reserve = true;
module_param(reserve, bool, 0600);
static void fake_bbt(struct block2mtd_dev *dev)
{
	static const int bad[] = { 90, 91, 511 };
	int i, n = dev->mtd.size >> 21;

	static struct nand_bbt_descr t[2] = {
		{ .options = NAND_BBT_LASTBLOCK | NAND_BBT_2BIT | NAND_BBT_VERSION, .maxblocks = 8, .pages = { 524032 }, .version = { 1 } },
		{ .options = NAND_BBT_LASTBLOCK | NAND_BBT_2BIT | NAND_BBT_VERSION, .maxblocks = 8, .pages = { 523776 }, .version = { 1 } } };

	dev->chip.bbt_td = &t[0]; dev->chip.bbt_md = &t[1];
	dev->chip.bbt_erase_shift = 21;
	dev->chip.bbt = kzalloc(n / 4, GFP_KERNEL);
	for (i = 0; i < 3; i++) dev->chip.bbt[bad[i] >> 2] |= 3 << 2 * (bad[i] & 3);
	for (i = n - (reserve ? 8 : 2); i < n; i++) dev->chip.bbt[i >> 2] |= 2 << 2 * (i & 3);
}
static int fake_get(struct mtd_info *mtd, loff_t o) { u32 b = o >> 21; return mtd_to_nand(mtd)->bbt[b >> 2] >> 2 * (b & 3) & 3; }
static int fake_isbad(struct mtd_info *mtd, loff_t o) { return fake_get(mtd, o) != 0; }
static int fake_isreserved(struct mtd_info *mtd, loff_t o) { return fake_get(mtd, o) == 2; }
/* (a real driver refuses these too; and says it) */
static bool fake_no(struct mtd_info *mtd, loff_t o, const char *w)
{
	if (o + (8 << 21) >= mtd->size) pr_err("fakenand: LAST BLOCKS: %s of block %u\\n", w, (u32)(o >> 21));
	if (!fake_isbad(mtd, o)) return false;
	pr_err("fakenand: %s of a bad block, %u\\n", w, (u32)(o >> 21));
	return true;
}
static int fake_markbad(struct mtd_info *mtd, loff_t o) { pr_err("fakenand: markbad %llx\\n", o); return -EIO; }
static int _block2mtd_erase(struct block2mtd_dev *dev, loff_t to, size_t len);
static int _block2mtd_write(struct block2mtd_dev *dev, const u_char *buf, loff_t to, size_t len, size_t *retlen);
static void spoil(struct block2mtd_dev *dev, loff_t to, size_t n)
{
	struct page *page = page_read(dev->bdev_file->f_mapping, to >> PAGE_SHIFT);

	if (IS_ERR(page)) return;
	lock_page(page);
	get_random_bytes(page_address(page) + (to & ~PAGE_MASK), n);
	set_page_dirty(page);
	unlock_page(page);
	put_page(page);
}
static bool fake_op(struct block2mtd_dev *dev, loff_t to, size_t len, const u_char *buf)
{
	size_t r = 0;

	if (++ops != cut) return false;
	if (buf) {
		_block2mtd_write(dev, buf, to, 4096, &r);
		spoil(dev, to + 2048, 1024);
		if (pair && (to & 0x1fffff) >= 4 * 8192) spoil(dev, to - 4 * 8192 + 512, 1024);
	} else
		_block2mtd_erase(dev, to, len / 2);
	sync_blockdev(file_bdev(dev->bdev_file));
	pr_emerg("fakenand: POWER CUT at op %lu, %s %llx\\n", ops, buf ? "write" : "erase", (unsigned long long)to);
	machine_power_off();
	for (;;) ;
	return true;
}
static int block2mtd_erase(struct mtd_info *mtd,""")
r("	mutex_lock(&dev->write_mutex);\n	err = _block2mtd_erase(dev, from, len);\n","	if (!allow) return -EROFS;\n	if (fake_no(mtd, from, \"erase\")) return -EIO;\n	mutex_lock(&dev->write_mutex);\n	fake_op(dev, from, len, NULL);\n	err = _block2mtd_erase(dev, from, len);\n	sync_blockdev(file_bdev(dev->bdev_file));\n")
r("	mutex_lock(&dev->write_mutex);\n	err = _block2mtd_write(dev, buf, to, len, retlen);\n","	size_t did, done = 0;\n\n	if (!allow) return -EROFS;\n	if (fake_no(mtd, to, \"write\")) return -EIO;\n	mutex_lock(&dev->write_mutex);\n	for (err = 0; !err && done < len; done += 8192) {\n		did = 0;\n		fake_op(dev, to + done, 8192, buf + done);\n		err = _block2mtd_write(dev, buf + done, to + done, 8192, &did);\n		if (rot) spoil(dev, to + done + 100, 200);\n		*retlen += did;\n	}\n	sync_blockdev(file_bdev(dev->bdev_file));\n")
s=s.replace("#include <linux/major.h>\n","#include <linux/major.h>\n#include <linux/random.h>\n#include <linux/reboot.h>\n#include <linux/moduleparam.h>\n",1)
s=s.replace("dev->mtd","dev->chip.base.mtd")
open(p,"w").write(s)
P
cp lnew/drivers/mtd/devices/block2mtd.c fakenand.c
[ -d lold ] || cp -al lnew lold
grep -q ubi_protected lnew/drivers/mtd/ubi/ubi.h || { for f in build.c eba.c vmt.c upd.c ubi.h; do cp lnew/drivers/mtd/ubi/$f /tmp/$$; rm lnew/drivers/mtd/ubi/$f; mv /tmp/$$ lnew/drivers/mtd/ubi/$f; done; patch -d lnew -p1 < 0006.patch; }
sed 's/CONFIG_BLK_DEV_LOOP=m/CONFIG_BLK_DEV_LOOP=y\nCONFIG_BLK_DEV_LOOP_MIN_COUNT=8/' ../acm-k/virt.config > new.config
cat >> new.config <<'C'
CONFIG_MTD_UBI_WL_THRESHOLD=256
CONFIG_VIRTIO_BLK=y
CONFIG_MTD_BLOCK2MTD=y
CONFIG_POWER_RESET_GPIO=n
CONFIG_I6300ESB_WDT=y
CONFIG_MTD_NAND_NANDSIM=m
CONFIG_MTD_NAND_ECC_SW_BCH=y
CONFIG_SCSI=m
CONFIG_RELOCATABLE=n
CONFIG_USB_PCI=y
CONFIG_USB_XHCI_HCD=y
C
sed 's/CONFIG_BLK_DEV_LOOP=y/CONFIG_BLK_DEV_LOOP=m/; /WL_THRESHOLD/d; /LOOP_MIN/d' new.config > old.config
export ARCH=arm CROSS_COMPILE=/srv/slc16/out-acm-acm/host/bin/arm-buildroot-linux-musleabihf-
for v in new old; do (
  mkdir -p k$v; KCONFIG_ALLCONFIG=$PWD/$v.config make -s -C l$v O=$PWD/k$v allnoconfig
  echo "== $v missing:"; grep "^CONFIG" $v.config | grep -vxFf k$v/.config || true
  make -s -j10 -C l$v O=$PWD/k$v zImage modules 2>&1 | tail -20
  rm -rf inst-$v; cp -r src/opengear-acm7000/install inst-$v; make -s -C l$v O=$PWD/k$v M=$PWD/inst-$v modules 2>&1 | tail
  ls -l k$v/arch/arm/boot/zImage inst-$v/*.ko ) & done; wait
