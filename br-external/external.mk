# This project's own packages (package/*/). The FPGA loader and serial driver are added in
# later phases.
include $(sort $(wildcard $(BR2_EXTERNAL_CON_NG_PATH)/package/*/*.mk))

# This project's kernel sources (the X15 board), added to the tree after patching.
# tools/build-guard.sh treats that directory and this file as kernel inputs, so a change
# to either makes the next build clean and re-patch the kernel tree.
define CON_NG_LINUX_OVERLAY
	cp -a $(BR2_EXTERNAL_CON_NG_PATH)/board/con-ng/linux-overlay/. $(@D)/
endef
LINUX_POST_PATCH_HOOKS += CON_NG_LINUX_OVERLAY

# The console service is in Go: its two programs are about 15 MB (con-consoled 12 MB,
# con-attach 3 MB), and the copy of the system in the kernel image has about 128 KB to spare
# (check A5). They go on the card only: taken out of the kernel's copy here. That copy is the
# rescue system, which has no use for them. The same goes for the link to mothership
# (con-uplink, about 7 MB, and the con-mothership script).
define CON_NG_CPIO_WITHOUT_CONSOLE
	rm -f $(TARGET_DIR)/usr/sbin/con-consoled $(TARGET_DIR)/usr/bin/con-attach \
		$(TARGET_DIR)/usr/bin/doas $(TARGET_DIR)/etc/doas.conf \
		$(TARGET_DIR)/usr/bin/con-uplink $(TARGET_DIR)/usr/sbin/con-mothership
	rm -rf $(TARGET_DIR)/lib/modules
	# Nor what the rescue system does not need. (The kernel partition of the card's layout of
	# 2026-12-04 is 16 MB: the rescue copy keeps the filesystem tools, so that it can repair
	# the card, the port test, and the FPGA design file, so that the ports work in RAM.)
	rm -f $(TARGET_DIR)/usr/sbin/vmcore-dmesg $(TARGET_DIR)/usr/bin/compile_et $(TARGET_DIR)/usr/bin/mk_cmds
	rm -rf $(TARGET_DIR)/usr/share/et $(TARGET_DIR)/usr/share/ss
endef
ROOTFS_CPIO_PRE_GEN_HOOKS += CON_NG_CPIO_WITHOUT_CONSOLE


# Who built the kernel, as "Linux version ... (USER@HOST)" says: neutral, not the build
# machine's account (it is published).
LINUX_MAKE_ENV += KBUILD_BUILD_USER=con-ng KBUILD_BUILD_HOST=build
