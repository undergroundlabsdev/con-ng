################################################################################
#
# slc-porttest: the SLC16's serial port test (this tree's own source, in src/)
#
################################################################################

CON_NG_PORTTEST_VERSION = 1
CON_NG_PORTTEST_SITE = $(BR2_EXTERNAL_CON_NG_PATH)/package/con-ng-porttest/src
CON_NG_PORTTEST_SITE_METHOD = local

define CON_NG_PORTTEST_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) -Os" LDFLAGS="$(TARGET_LDFLAGS) -static"
endef

define CON_NG_PORTTEST_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/slc-porttest $(TARGET_DIR)/usr/sbin/slc-porttest
endef

$(eval $(generic-package))
