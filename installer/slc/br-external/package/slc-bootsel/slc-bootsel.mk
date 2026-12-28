# SPDX-License-Identifier: GPL-2.0-only
################################################################################
#
# slc-bootsel: the stock patch's bank switch (src/slc-bootsel.c), with no C library, for
# the stock systems; it goes with the images, for the patch, not into the installer.
#
################################################################################

SLC_BOOTSEL_VERSION = 1
SLC_BOOTSEL_SITE = $(BR2_EXTERNAL_SLC_INSTALLER_PATH)/..
SLC_BOOTSEL_SITE_METHOD = local
SLC_BOOTSEL_LICENSE = MIT
SLC_BOOTSEL_INSTALL_TARGET = NO
SLC_BOOTSEL_INSTALL_IMAGES = YES

# No C library (stock 5.x's Linux 2.6.11 cannot start one: see src/slc-bootsel.c): its own
# entry and system calls, non-PIC, no small data.
define SLC_BOOTSEL_BUILD_CMDS
	$(TARGET_CC) -DSLC_FREESTANDING -Os -Wall -Wextra -Werror -ffreestanding -fno-builtin \
		-fno-pic -fno-pie -mno-abicalls -G0 -fno-stack-protector -static -nostdlib -no-pie \
		-Wl,-e,__start -o $(@D)/slc-bootsel $(@D)/src/slc-bootsel.c -lgcc
	$(TARGET_STRIP) $(@D)/slc-bootsel
endef

define SLC_BOOTSEL_INSTALL_IMAGES_CMDS
	$(INSTALL) -D -m 0755 $(@D)/slc-bootsel $(BINARIES_DIR)/slc-bootsel
endef

$(eval $(generic-package))
