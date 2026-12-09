################################################################################
#
# slc-fpga: the SLC16's FPGA loader (this tree's own source, in src/)
#
################################################################################

CON_NG_FPGA_VERSION = 1
CON_NG_FPGA_SITE = $(BR2_EXTERNAL_CON_NG_PATH)/package/con-ng-fpga/src
CON_NG_FPGA_SITE_METHOD = local

# Static, so it runs the same from the root filesystem on the card and from the copy in
# RAM, whatever state the C library there is in.
define CON_NG_FPGA_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) -Os" LDFLAGS="$(TARGET_LDFLAGS) -static"
endef

define CON_NG_FPGA_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/slc-fpga $(TARGET_DIR)/usr/sbin/slc-fpga
endef

$(eval $(generic-package))
