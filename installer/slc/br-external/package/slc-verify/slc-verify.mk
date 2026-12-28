# SPDX-License-Identifier: GPL-2.0-only
################################################################################
#
# slc-verify: the release manifest's signature check (src/slc-verify.c)
#
################################################################################

SLC_VERIFY_VERSION = 1
SLC_VERIFY_SITE = $(BR2_EXTERNAL_SLC_INSTALLER_PATH)/..
SLC_VERIFY_SITE_METHOD = local
SLC_VERIFY_LICENSE = CC0-1.0 or BSD-2-Clause (Monocypher), MIT (slc-verify)
SLC_VERIFY_LICENSE_FILES = third_party/monocypher/LICENCE.md

define SLC_VERIFY_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -Os -Wall -Wextra -Werror -o $(@D)/slc-verify \
		$(@D)/src/slc-verify.c $(@D)/third_party/monocypher/monocypher.c \
		$(@D)/third_party/monocypher/monocypher-ed25519.c -I$(@D)/third_party/monocypher $(TARGET_LDFLAGS)
endef

define SLC_VERIFY_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/slc-verify $(TARGET_DIR)/usr/bin/slc-verify
	$(INSTALL) -D -m 0644 $(@D)/keys/release-signing-key.pub.hex $(TARGET_DIR)/etc/slc-installer/release.pub
endef

$(eval $(generic-package))
