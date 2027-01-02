# This project's own packages (package/*/). The FPGA loader and serial driver are added in
# later phases.
include $(sort $(wildcard $(BR2_EXTERNAL_CON_NG_PATH)/package/*/*.mk))

# The SLC (Au1500, MIPS) only, from here to the matching endif: its kernel overlay and the
# trimmed copy of the system in its kernel. The Opengear's kernel (ARM) has neither: its
# copy of the system in the kernel is the whole system (the first boots run from RAM).
ifeq ($(BR2_mipsel),y)

# This project's kernel sources (the X15 board), added to the tree after patching.
# tools/build-guard.sh treats that directory and this file as kernel inputs, so a change
# to either makes the next build clean and re-patch the kernel tree.
define CON_NG_LINUX_OVERLAY
	cp -a $(BR2_EXTERNAL_CON_NG_PATH)/board/con-ng/linux-overlay/. $(@D)/
endef
LINUX_POST_PATCH_HOOKS += CON_NG_LINUX_OVERLAY

# The console service is in Go: its two programs are about 15 MB (con-consoled 12 MB,
# con-attach 3 MB), and the copy of the system in the kernel image has to fit a kernel
# partition with the kernel (checks A4, A5). They are in the system image (SquashFS) only:
# taken out of the kernel's copy here. That copy is the rescue system, which has no use for
# them. The same goes for the link to mothership (con-uplink, about 7 MB, and the
# con-mothership script), and for the outbound SSH client the console service runs for the
# defined systems with its askpass helper: the whole of /usr/libexec/con-ng
# (openssh-outbound's ssh, con-ng-console's con-askpass, con-recovery-shell, con-neighbours, con-proxyd and con-proxydial).
define CON_NG_CPIO_WITHOUT_CONSOLE
	rm -f $(TARGET_DIR)/usr/sbin/con-consoled $(TARGET_DIR)/usr/bin/con-attach \
		$(TARGET_DIR)/usr/bin/doas $(TARGET_DIR)/etc/doas.conf \
		$(TARGET_DIR)/usr/bin/con-uplink $(TARGET_DIR)/usr/sbin/con-mothership
	rm -rf $(TARGET_DIR)/usr/libexec/con-ng
	# Nor con-aaa-tls, which asks the LDAP servers for con-consoled.
	rm -f $(TARGET_DIR)/usr/lib/con-ng/con-aaa-tls $(TARGET_DIR)/usr/sbin/con-ldap
	# Nor OpenSSL's libraries, its module of old algorithms and zlib (only that client needs
	# them), nor the one PAM module Buildroot builds against them when OpenSSL is in
	# (pam_timestamp, which no PAM file of this system names). Check A48 proves every program
	# left in the copy has its libraries.
	rm -f $(TARGET_DIR)/usr/lib/libssl.so* $(TARGET_DIR)/usr/lib/libcrypto.so* $(TARGET_DIR)/usr/lib/libz.so* \
		$(TARGET_DIR)/usr/lib/security/pam_timestamp.so
	rm -rf $(TARGET_DIR)/usr/lib/ossl-modules
	# Of the kernel's modules only bonding stays: joined sockets are joined in the copy in RAM too
	# (S39ramnet), or a switch that wants LACP could keep the unit out. (The installer, which
	# has this step too, has no modules.)
	if [ -d $(TARGET_DIR)/lib/modules ]; then \
	find $(TARGET_DIR)/lib/modules -type f ! -name 'bonding.ko*' ! -name modules.dep -delete 2>/dev/null; \
	find $(TARGET_DIR)/lib/modules -name modules.dep -exec sed -i '/bonding\.ko/!d' {} + 2>/dev/null; \
	find $(TARGET_DIR)/lib/modules -depth -type d -empty -delete 2>/dev/null; \
	find $(TARGET_DIR)/lib/modules -name 'bonding.ko*' 2>/dev/null | grep -q . || rm -rf $(TARGET_DIR)/lib/modules; \
	fi
	# Nor what the rescue system does not need. (The kernel partition of the card's layout of
	# 2026-12-04 is 16 MB: the rescue copy keeps the filesystem tools, so that it can repair
	# the card, the port test, and the FPGA design file, so that the ports work in RAM.)
	rm -f $(TARGET_DIR)/usr/sbin/vmcore-dmesg $(TARGET_DIR)/usr/bin/compile_et $(TARGET_DIR)/usr/bin/mk_cmds
	rm -rf $(TARGET_DIR)/usr/share/et $(TARGET_DIR)/usr/share/ss
endef
ROOTFS_CPIO_PRE_GEN_HOOKS += CON_NG_CPIO_WITHOUT_CONSOLE

endif # BR2_mipsel (the SLC)

# The Opengear ACM7000's kernel sources (the driver of the key's place in the flash), in the same way.
ifneq ($(findstring opengear-acm7000,$(BR2_LINUX_KERNEL_INTREE_DTS_NAME)),)
define CON_NG_LINUX_OVERLAY_ACM7000
	cp -a $(BR2_EXTERNAL_CON_NG_PATH)/board/opengear-acm7000/linux-overlay/drivers/. $(@D)/drivers/
endef
LINUX_POST_PATCH_HOOKS += CON_NG_LINUX_OVERLAY_ACM7000
endif


# Who built the kernel, as "Linux version ... (USER@HOST)" says: neutral, not the build
# machine's account (it is published).
LINUX_MAKE_ENV += KBUILD_BUILD_USER=con-ng KBUILD_BUILD_HOST=build
