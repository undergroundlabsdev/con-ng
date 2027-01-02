set -e; cd /srv/slc16/acm-flash; rm -rf lnand; cp -al lnew lnand
python3 - <<'P'
import os
def ed(f,*rs):
    p="lnand/"+f; s=open(p).read()
    for a,b in rs:
        assert s.count(a)>=1,(f,a); s=s.replace(a,b)
    os.unlink(p); open(p,"w").write(s)
ed("drivers/mtd/nand/raw/nandsim.c",
 ('return kasprintf(GFP_KERNEL, "NAND simulator partition %d", i);','return kasprintf(GFP_KERNEL, i ? "sim%d" : "ubi", i);'),
 ("	} else if (ns->geom.pgsz == 4096) {","	} else if (ns->geom.pgsz == 4096 || ns->geom.pgsz == 8192) {"),
 ("eccbytes = ((bch * 13) + 7) / 8;","eccbytes = ((bch * 14) + 7) / 8;"),
 ("chip->ecc.size = 512;","chip->ecc.size = 1024;"))
s=open("lnand/drivers/mtd/nand/raw/nandsim.c").read()
i=s.index("eccsteps = "); print(s[i:i+60])
s=s.replace("eccsteps = nsmtd->writesize / 512;","eccsteps = nsmtd->writesize / 1024;").replace("eccsteps = nsmtd->writesize/512;","eccsteps = nsmtd->writesize/1024;")
assert "1024;" in s[i:i+60]; 
def sub(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a)); s=s.replace(a,b)
# The bad block tables, with the descriptors of marvell_nand.c. They are first made as Opengear's kernel (or the boot loader) does
# it; then the flash is looked at anew, as at a restart: fbbt=0 as patch 0005 alone did it, 1 with 0007, 2 like Opengear's kernel.
# Writing a number into the parameter rescan does it again. What reaches the last 8 blocks after the first look is said.
sub("static int __init ns_init_module(void)\n","""static u8 m_main[] = {'M', 'V', 'B', 'b', 't', '0' }, m_mirror[] = {'1', 't', 'b', 'B', 'V', 'M' };
#define DESCR(p) { .offs = 8, .len = 6, .veroffs = 14, .maxblocks = 8, .pattern = p }
static struct nand_bbt_descr m_td = DESCR(m_main), m_md = DESCR(m_mirror);
static int fbbt = 1;
module_param(fbbt, int, 0400);
static int ns_look(int how)
{
	struct nand_chip *chip = mtd_to_nand(nsmtd);
	int o = NAND_BBT_LASTBLOCK | NAND_BBT_2BIT | NAND_BBT_VERSION, i, r;

	if (how == 1) o |= NAND_BBT_WRITE | NAND_BBT_SCAN_RO;
	if (how == 2) o |= NAND_BBT_WRITE | NAND_BBT_CREATE;
	m_td.options = m_md.options = o;
	chip->bbt_options |= NAND_BBT_USE_FLASH | NAND_BBT_NO_OOB_BBM;
	chip->bbt_td = &m_td; chip->bbt_md = &m_md;
	kfree(chip->bbt); chip->bbt = NULL;
	r = nand_create_bbt(chip);
	pr_info("nandsim: LOOK %d: %d, tables at %d and %d, version %d;", how, r, m_td.pages[0], m_md.pages[0], m_td.version[0]);
	for (i = 0; !r && i < nsmtd->size >> 21; i++) {
		int e = chip->bbt[i >> 2] >> 2 * (i & 3) & 3;

		if (e) pr_cont(" %d%s", i, e == 2 ? "r" : "");
	}
	pr_cont("\\n");
	return r;
}
static int rescan_set(const char *v, const struct kernel_param *p) { return ns_look(v[0] - '0'); }
static const struct kernel_param_ops rescan_ops = { .set = rescan_set };
module_param_cb(rescan, &rescan_ops, NULL, 0200);
/* hurt=1|2: the first page of the table (or its mirror) becomes rubbish, as after a cut */
static int hurt_set(const char *v, const struct kernel_param *p)
{
	struct nandsim *ns = nand_get_controller_data(mtd_to_nand(nsmtd));
	union ns_mem *pg = &ns->pages[(v[0] == '1' ? m_td : m_md).pages[0]];

	if (v[0] == '3') { u8 *b = ns->pages[m_md.pages[0]].byte; b[8192 + 14]--; return 0; }	/* (an older version, 3) */
	if (pg->byte) get_random_bytes(pg->byte, 8936);
	return 0;
}
static const struct kernel_param_ops hurt_ops = { .set = hurt_set };
module_param_cb(hurt, &hurt_ops, NULL, 0200);

static int __init ns_init_module(void)
""")
sub("	ret = nand_create_bbt(chip);\n","	ret = ns_look(2);\n")
sub("	/* Register NAND partitions */\n","	ret = ns_look(fbbt);\n	if (ret)\n		goto free_ns_object;\n	ns_watch = true;\n	/* Register NAND partitions */\n")
# dying=N: each of the next N blocks that are erased can never be erased again
sub("static int ns_erase_error(unsigned int erase_block_no)\n{\n","""static int dying, ndead, dead[16];
module_param(dying, int, 0600);
static int ns_erase_error(unsigned int erase_block_no)
{
	int k;

	for (k = 0; k < ndead; k++)
		if (dead[k] == erase_block_no)
			return 1;
	if (dying > 0 && ndead < 16 && erase_block_no < 2040) {
		dying--;
		dead[ndead++] = erase_block_no;
		pr_info("nandsim: DYING: block %u\\n", erase_block_no);
		return 1;
	}
""")
sub("static void ns_erase_sector(struct nandsim *ns)\n{\n	union ns_mem *mypage;\n	int i;\n","static bool ns_watch;\nstatic void ns_last(struct nandsim *ns, const char *w)\n{\n	if (ns_watch && ns->regs.row / ns->geom.pgsec >= 2040)\n		pr_err(\"nandsim: LAST BLOCKS: %s of block %d\\n\", w, ns->regs.row / ns->geom.pgsec);\n}\nstatic void ns_erase_sector(struct nandsim *ns)\n{\n	union ns_mem *mypage;\n	int i;\n\n	ns_last(ns, \"erase\");\n")
sub("	union ns_mem *mypage;\n	u_char *pg_off;\n\n	if (ns->cfile) {\n		loff_t off;\n		ssize_t tx;\n		int all;\n","	union ns_mem *mypage;\n	u_char *pg_off;\n\n	ns_last(ns, \"write\");\n	if (ns->cfile) {\n		loff_t off;\n		ssize_t tx;\n		int all;\n")
open("lnand/drivers/mtd/nand/raw/nandsim.c","w").write(s)
ed("drivers/mtd/nand/raw/nand_ids.c",("struct nand_flash_dev nand_flash_ids[] = {\n","struct nand_flash_dev nand_flash_ids[] = {\n	{\"like the ACM7000's 4G MLC\", { .id = {0x2c, 0x44, 0x44, 0x4b} }, SZ_8K, SZ_4K, SZ_2M, 0, 4, 744, NAND_ECC_INFO(40, SZ_1K)},\n"))
P
grep -q NAND_BBT_SCAN_RO lnand/include/linux/mtd/bbm.h || { sed '/^--- a\/drivers.*marvell_nand.c/,/^--- a\/drivers.*nand_bbt.c/{/nand_bbt.c/!d}' src/opengear-acm7000/patches/linux/0007*.patch > 0007.bbt
for f in include/linux/mtd/bbm.h drivers/mtd/nand/raw/nand_bbt.c; do cp lnand/$f t.$$; rm lnand/$f; mv t.$$ lnand/$f; done; patch -d lnand -p1 < 0007.bbt; }
export ARCH=arm CROSS_COMPILE=/srv/slc16/out-acm-acm/host/bin/arm-buildroot-linux-musleabihf-
sed 's/NANDSIM=m/NANDSIM=y/; s/BLOCK2MTD=y/BLOCK2MTD=n/' new.config > nand.config; mkdir -p knand
KCONFIG_ALLCONFIG=$PWD/nand.config make -s -C lnand O=$PWD/knand allnoconfig; grep NANDSIM knand/.config
make -s -j12 -C lnand O=$PWD/knand zImage modules 2>&1 | tail
$CROSS_COMPILE""gcc -static -o kitg/mkfactory mkfactory.c; $CROSS_COMPILE""gcc -static -o kitg/markbad markbad.c
rm -rf inst-nand; cp -r src/opengear-acm7000/install inst-nand; make -s -C lnand O=$PWD/knand M=$PWD/inst-nand modules
ls -l inst-nand/*.ko knand/arch/arm/boot/zImage
