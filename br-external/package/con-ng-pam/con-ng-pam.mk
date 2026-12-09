################################################################################
#
# con-ng-pam: the PAM module SSH asks for passwords (src/pam_slc.c). Where libpam looks:
# /usr/lib/security (linux-pam's libdir; this image is not merged-usr). The pam.d files
# (sshd, doas, login) are in the rootfs overlay, so that they win over any package's.
#
################################################################################

CON_NG_PAM_VERSION = 1
CON_NG_PAM_SITE = $(BR2_EXTERNAL_CON_NG_PATH)/package/con-ng-pam/src
CON_NG_PAM_SITE_METHOD = local
CON_NG_PAM_LICENSE = GPL-2.0
CON_NG_PAM_DEPENDENCIES = linux-pam

define CON_NG_PAM_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -Werror -fPIC -shared -o $(@D)/pam_slc.so \
		$(@D)/pam_slc.c $(TARGET_LDFLAGS) -lpam
endef

define CON_NG_PAM_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0644 $(@D)/pam_slc.so $(TARGET_DIR)/usr/lib/security/pam_slc.so
endef

$(eval $(generic-package))
