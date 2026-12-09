################################################################################
#
# con-ng-console: the con-ng's console service (this tree's console/, Go)
#
################################################################################

CON_NG_CONSOLE_VERSION = 1
CON_NG_CONSOLE_SITE = $(BR2_EXTERNAL_CON_NG_PATH)/../console
CON_NG_CONSOLE_SITE_METHOD = local
CON_NG_CONSOLE_LICENSE = see the repository
CON_NG_CONSOLE_DEPENDENCIES = host-go

# Buildroot's own Go packages do not cover 32-bit MIPS, though Go does: the build is run
# here with Buildroot's pinned Go. Static (no cgo), soft float (the Au1500 has no FPU),
# FIPS 140 mode with the certified module v1.0.0 (its entropy comes from the kernel; the
# newer module's holds 32 MB on this CPU). The dependencies are in console/vendor.
CON_NG_CONSOLE_GO_ENV = \
	$(HOST_GO_COMMON_ENV) \
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 GOFIPS140=v1.0.0

# con-uplink, the unit's link to mothership, is built without FIPS mode: the frozen FIPS
# module has no ML-DSA, and the newer module's costs the unit 32 MB. It carries
# //go:debug fips140=off itself; every algorithm of the link is fixed by its configuration.
CON_NG_CONSOLE_UPLINK_GO_ENV = \
	$(HOST_GO_COMMON_ENV) \
	GOOS=linux GOARCH=mipsle GOMIPS=softfloat CGO_ENABLED=0 GOFIPS140=off

define CON_NG_CONSOLE_BUILD_CMDS
	cd $(@D) && $(CON_NG_CONSOLE_GO_ENV) $(HOST_DIR)/bin/go build -trimpath \
		-ldflags "-s -w -buildid=" -o $(@D)/bin/ ./cmd/con-consoled ./cmd/con-attach
	cd $(@D) && $(CON_NG_CONSOLE_UPLINK_GO_ENV) $(HOST_DIR)/bin/go build -trimpath \
		-ldflags "-s -w -buildid=" -o $(@D)/bin/ ./cmd/con-uplink
endef

define CON_NG_CONSOLE_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/bin/con-consoled $(TARGET_DIR)/usr/sbin/con-consoled
	$(INSTALL) -D -m 0755 $(@D)/bin/con-attach $(TARGET_DIR)/usr/bin/con-attach
	$(INSTALL) -D -m 0755 $(@D)/bin/con-uplink $(TARGET_DIR)/usr/bin/con-uplink
endef

# The service's own account, and the group of everyone who may use the ports (the
# service's users become system accounts in it on the unit: console/internal/sysacct).
# Their numbers are fixed, as every installed unit has them (consoled 101, console 102; sshd
# 100 and 101 in openssh-lean): its files on the state and the log card are owned by those
# numbers. Left to Buildroot they followed the packages' order, which the rename changed.
define CON_NG_CONSOLE_USERS
	consoled 101 console 102 * - - dialout con-ng console service
endef

$(eval $(generic-package))
