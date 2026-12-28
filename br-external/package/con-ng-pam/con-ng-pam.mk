################################################################################
#
# con-ng-pam: the PAM module SSH asks for passwords (src/pam_slc.c), and
# about the recovery store's device account (src/recovery.c); and the one that tells the
# console service of the serial console's logins (src/console/). Where libpam looks:
# /usr/lib/security (linux-pam's libdir; this image is not merged-usr). The pam.d files
# (sshd, doas, login) are in the rootfs overlay, so that they win over any package's.
#
# And the restart and the safe shutdown (src/power/): con-power, a script, and con-hold, what
# runs once the unit is shut down; con-ups, a script that shows the UPS; con-help, a script that lists the commands; what boot-confirm needs on both makes, con-answers and
# start-watch, on an SLC con-bootnote too; and log-ask (src/log/), console-sync's question whether
# syslogd takes lines. Nothing to do with PAM, but this package is in the images
# of both makes; one of its own would change their configurations, and with them every output
# tree.
#
################################################################################

CON_NG_PAM_VERSION = 1
CON_NG_PAM_SITE = $(BR2_EXTERNAL_CON_NG_PATH)/package/con-ng-pam/src
CON_NG_PAM_SITE_METHOD = local
CON_NG_PAM_LICENSE = GPL-2.0
CON_NG_PAM_DEPENDENCIES = linux-pam

# con-bootnote is about the SLC's card and its boot loader's two banks.
ifneq ($(findstring mips,$(BR2_ARCH)),)
define CON_NG_PAM_BUILD_BOOTNOTE
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra -Werror -o $(@D)/con-bootnote \
		$(@D)/power/con-bootnote.c $(TARGET_LDFLAGS)
endef
define CON_NG_PAM_INSTALL_BOOTNOTE
	$(INSTALL) -D -m 0755 $(@D)/con-bootnote $(TARGET_DIR)/usr/lib/con-ng/con-bootnote
endef
endif

define CON_NG_PAM_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -Werror -fPIC -shared -o $(@D)/pam_slc.so \
		$(@D)/pam_slc.c $(@D)/recovery.c $(@D)/tries.c $(TARGET_LDFLAGS) -lpam
	$(TARGET_CC) $(TARGET_CFLAGS) -Wall -Wextra -Werror -fPIC -shared -o $(@D)/pam_con_console.so \
		$(@D)/console/pam_con_console.c $(TARGET_LDFLAGS) -lpam
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra -Werror -o $(@D)/con-hold \
		$(@D)/power/con-hold.c $(TARGET_LDFLAGS)
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra -Werror -o $(@D)/con-answers \
		$(@D)/power/con-answers.c $(TARGET_LDFLAGS)
	$(CON_NG_PAM_BUILD_BOOTNOTE)
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu11 -Wall -Wextra -Werror -o $(@D)/log-ask \
		$(@D)/log/log-ask.c $(TARGET_LDFLAGS)
endef

define CON_NG_PAM_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0644 $(@D)/pam_slc.so $(TARGET_DIR)/usr/lib/security/pam_slc.so
	$(INSTALL) -D -m 0644 $(@D)/pam_con_console.so $(TARGET_DIR)/usr/lib/security/pam_con_console.so
	$(INSTALL) -D -m 0755 $(@D)/con-hold $(TARGET_DIR)/usr/sbin/con-hold
	$(INSTALL) -D -m 0755 $(@D)/power/con-power $(TARGET_DIR)/usr/sbin/con-power
	$(INSTALL) -D -m 0755 $(@D)/power/con-ups $(TARGET_DIR)/usr/sbin/con-ups
	$(INSTALL) -D -m 0755 $(@D)/power/con-help $(TARGET_DIR)/usr/sbin/con-help
	$(INSTALL) -D -m 0755 $(@D)/con-answers $(TARGET_DIR)/usr/lib/con-ng/con-answers
	$(INSTALL) -D -m 0644 $(@D)/power/start-watch $(TARGET_DIR)/usr/lib/con-ng/start-watch
	$(CON_NG_PAM_INSTALL_BOOTNOTE)
	$(INSTALL) -D -m 0755 $(@D)/log-ask $(TARGET_DIR)/usr/libexec/con-ng/log-ask
endef

# Last, over what BusyBox installs: init becomes con-hold when it is told to (SIGQUIT, which
# only con-power sends), and halt and poweroff are the safe shutdown.
define CON_NG_PAM_POWER
	grep -q '^::restart:' $(TARGET_DIR)/etc/inittab || \
		printf '\n# A safe shutdown ends in this (con-power):\n::restart:/usr/sbin/con-hold\n' >> $(TARGET_DIR)/etc/inittab
	ln -sfn /usr/sbin/con-power $(TARGET_DIR)/sbin/halt
	ln -sfn /usr/sbin/con-power $(TARGET_DIR)/sbin/poweroff
endef
CON_NG_PAM_TARGET_FINALIZE_HOOKS += CON_NG_PAM_POWER

$(eval $(generic-package))
