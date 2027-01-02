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

# con-askpass gives a defined system's password to the outbound SSH client (SSH_ASKPASS):
# it is beside that client, outside the PATH. con-recovery-shell is the recovery account's
# login shell (legacy scp), run by sshd inside the account's chroot, where console-sync puts
# it as /bin/con-recovery-shell; there is none at that path in the root filesystem, so the
# account fails closed outside the chroot.
#
# Buildroot's own Go packages do not cover 32-bit MIPS, though Go does: the build is run
# here with Buildroot's pinned Go. Static (no cgo), soft float (the Au1500 has no FPU),
# FIPS 140 mode with the certified module v1.0.0 (its entropy comes from the kernel; the
# newer module's holds 32 MB on this CPU). The dependencies are in console/vendor.
# (The ACM7000 is ARMv7 with a floating-point unit.)
CON_NG_CONSOLE_GO_ARCH = $(if $(BR2_arm),GOARCH=arm GOARM=7,GOARCH=mipsle GOMIPS=softfloat)
CON_NG_CONSOLE_GO_ENV = \
	$(HOST_GO_COMMON_ENV) \
	GOOS=linux $(CON_NG_CONSOLE_GO_ARCH) CGO_ENABLED=0 GOFIPS140=v1.0.0

# con-uplink, the unit's link to mothership, is built without FIPS mode: the frozen FIPS
# module has no ML-DSA, and the newer module's costs the unit 32 MB. It carries
# //go:debug fips140=off itself; every algorithm of the link is fixed by its configuration.
CON_NG_CONSOLE_UPLINK_GO_ENV = \
	$(HOST_GO_COMMON_ENV) \
	GOOS=linux $(CON_NG_CONSOLE_GO_ARCH) CGO_ENABLED=0 GOFIPS140=off

# con-neighbours, LLDP and CDP on the Ethernet ports, does no cryptography: without FIPS mode
# it is smaller (it runs all the time, in under 3 MB).

# uplink-files, which works in con-uplink's directory and starts its programs as con-uplink's
# account: the Opengear's (console-c/), of which it needs these files and the C library alone.
CON_NG_CONSOLE_C = $(BR2_EXTERNAL_CON_NG_PATH)/../console-c/src
CON_NG_CONSOLE_UPLINK_FILES = $(addprefix $(CON_NG_CONSOLE_C)/,uplink-files.c upfiles.c uprun.c modest.c safefile.c gojson.c)

# con-announce sends LLDP and CDP in con-neighbours' place on a unit with too little memory for it
# (console-sync asks which, when the unit starts): the Opengear's too, of the C library alone.
CON_NG_CONSOLE_ANNOUNCE = $(addprefix $(BR2_EXTERNAL_CON_NG_PATH)/../console-c/announce/,main.c frame.c)

# PROXY (the repository's Makefile): whether the unit has the systems that are reached through a TCP port
# of its own. With it, con-proxyd and con-proxydial (console-c/webproxy) are built and installed;
# without, the image has neither, and those that an earlier build left in the target are taken away.
# con-proxydial has an OpenSSL of its own, static, from the source of the image's own version, with SSL 3,
# RC4 and 3DES for old devices: the image's libraries, which everything else uses, stay without them.
CON_NG_CONSOLE_PROXY_BIN = /usr/libexec/con-ng/con-proxyd /usr/libexec/con-ng/con-proxydial
ifneq ($(strip $(PROXY)),)
CON_NG_CONSOLE_DEPENDENCIES += openssl libopenssl
CON_NG_CONSOLE_PROXY_C = $(BR2_EXTERNAL_CON_NG_PATH)/../console-c
define CON_NG_CONSOLE_BUILD_PROXY
	if [ ! -e $(@D)/openssl/libcrypto.a ]; then \
		rm -rf $(@D)/openssl-src $(@D)/openssl && mkdir $(@D)/openssl-src && \
		$(TAR) -xf $(LIBOPENSSL_DL_DIR)/$(LIBOPENSSL_SOURCE) --strip-components=1 -C $(@D)/openssl-src && \
		env CC="$(TARGET_CC)" AR="$(TARGET_AR)" RANLIB="$(TARGET_RANLIB)" CFLAGS="$(TARGET_CFLAGS)" \
			sh $(CON_NG_CONSOLE_PROXY_C)/webproxy/build-openssl.sh $(@D)/openssl-src $(@D)/openssl linux-latomic no-asm; \
	fi
	$(TARGET_MAKE_ENV) $(MAKE) -C $(CON_NG_CONSOLE_PROXY_C) BUILD=$(@D)/proxy CC="$(TARGET_CC)" AR="$(TARGET_AR)" \
		CFLAGS="$(TARGET_CFLAGS) -ffunction-sections -fdata-sections" LDFLAGS="$(TARGET_LDFLAGS) -Wl,--gc-sections" \
		WP_DEV_LIBS="$(@D)/openssl/libssl.a $(@D)/openssl/libcrypto.a -latomic" WP_DEV_CFLAGS=-I$(@D)/openssl/include \
		$(@D)/proxy/con-proxyd $(@D)/proxy/con-proxydial
endef
define CON_NG_CONSOLE_INSTALL_PROXY
	$(foreach p,$(CON_NG_CONSOLE_PROXY_BIN),$(INSTALL) -D -m 0755 $(@D)/proxy/$(notdir $(p)) $(TARGET_DIR)$(p)
	)
endef
else
define CON_NG_CONSOLE_INSTALL_PROXY
	rm -f $(addprefix $(TARGET_DIR),$(CON_NG_CONSOLE_PROXY_BIN))
endef
endif

# SCREENS (the repository's Makefile): which kinds of screen the web UI has the browser's files for.
# With any, con-devtls (the Opengear's tree's too) is built and installed; without, the image has no such
# program, and one that an earlier build left in the target is taken away. OpenSSL's macros put the source's
# name into the program: without the build machine's folders.
CON_NG_CONSOLE_DEVTLS = /usr/libexec/con-ng/con-devtls
ifneq ($(strip $(SCREENS)),)
CON_NG_CONSOLE_DEPENDENCIES += openssl
CON_NG_CONSOLE_C_ROOT = $(BR2_EXTERNAL_CON_NG_PATH)/../console-c
define CON_NG_CONSOLE_BUILD_DEVTLS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -D_GNU_SOURCE $(TARGET_LDFLAGS) \
		-ffile-prefix-map=$(CON_NG_CONSOLE_C_ROOT)/=console-c/ \
		-I$(CON_NG_CONSOLE_C_ROOT)/proxy -I$(CON_NG_CONSOLE_C) -o $(@D)/bin/con-devtls \
		$(wildcard $(CON_NG_CONSOLE_C_ROOT)/proxy/*.c) $(addprefix $(CON_NG_CONSOLE_C)/,gojson.c safefile.c unixsock.c) \
		-lssl -lcrypto
endef
define CON_NG_CONSOLE_INSTALL_DEVTLS
	$(INSTALL) -D -m 0755 $(@D)/bin/con-devtls $(TARGET_DIR)$(CON_NG_CONSOLE_DEVTLS)
endef
else
define CON_NG_CONSOLE_INSTALL_DEVTLS
	rm -f $(TARGET_DIR)$(CON_NG_CONSOLE_DEVTLS)
endef
endif

# LDAP (the repository's Makefile): whether the unit can ask an LDAP directory about logins and for SSH keys.
# With it con-consoled has the build tag ldap, and con-aaa-tls (console-c/aaa), which it starts for each
# question, is built and installed, and the command con-ldap; without, the image has no such program, and one that an earlier
# build left in the target is taken away. It uses the image's OpenSSL.
CON_NG_CONSOLE_LDAP_BIN = /usr/lib/con-ng/con-aaa-tls /usr/sbin/con-ldap
ifneq ($(filter-out 0,$(strip $(LDAP))),)
CON_NG_CONSOLE_DEPENDENCIES += openssl
CON_NG_CONSOLE_LDAP_TAG = ldap
define CON_NG_CONSOLE_BUILD_LDAP
	$(TARGET_MAKE_ENV) $(MAKE) -C $(BR2_EXTERNAL_CON_NG_PATH)/../console-c BUILD=$(@D)/aaa LDAP=1 WERROR= CC="$(TARGET_CC)" \
		AR="$(TARGET_AR)" CFLAGS="$(TARGET_CFLAGS)" LDFLAGS="$(TARGET_LDFLAGS)" $(@D)/aaa/con-aaa-tls
endef
define CON_NG_CONSOLE_INSTALL_LDAP
	$(INSTALL) -D -m 0755 $(@D)/aaa/con-aaa-tls $(TARGET_DIR)/usr/lib/con-ng/con-aaa-tls
	$(INSTALL) -D -m 0755 $(BR2_EXTERNAL_CON_NG_PATH)/package/con-ng-console/con-ldap $(TARGET_DIR)/usr/sbin/con-ldap
endef
else
define CON_NG_CONSOLE_INSTALL_LDAP
	rm -f $(addprefix $(TARGET_DIR),$(CON_NG_CONSOLE_LDAP_BIN))
endef
endif

define CON_NG_CONSOLE_BUILD_CMDS
	mkdir -p $(@D)/bin
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -D_GNU_SOURCE $(TARGET_LDFLAGS) \
		-o $(@D)/bin/con-announce $(CON_NG_CONSOLE_ANNOUNCE)
	$(TARGET_CC) $(TARGET_CFLAGS) -std=c11 -D_GNU_SOURCE $(TARGET_LDFLAGS) \
		-o $(@D)/bin/uplink-files $(CON_NG_CONSOLE_UPLINK_FILES)
	cd $(@D) && $(CON_NG_CONSOLE_GO_ENV) $(HOST_DIR)/bin/go build -trimpath -tags "$(addprefix screen_,$(SCREENS)) $(CON_NG_CONSOLE_LDAP_TAG)" \
		-ldflags "-s -w -buildid=" -o $(@D)/bin/ ./cmd/con-consoled ./cmd/con-attach ./cmd/con-askpass \
		./cmd/con-recovery-shell
	cd $(@D) && $(CON_NG_CONSOLE_UPLINK_GO_ENV) $(HOST_DIR)/bin/go build -trimpath \
		-ldflags "-s -w -buildid=" -o $(@D)/bin/ ./cmd/con-uplink ./cmd/con-neighbours
	$(CON_NG_CONSOLE_BUILD_PROXY)
	$(CON_NG_CONSOLE_BUILD_DEVTLS)
	$(CON_NG_CONSOLE_BUILD_LDAP)
endef

define CON_NG_CONSOLE_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/bin/con-consoled $(TARGET_DIR)/usr/sbin/con-consoled
	$(INSTALL) -D -m 0755 $(@D)/bin/con-attach $(TARGET_DIR)/usr/bin/con-attach
	$(INSTALL) -D -m 0755 $(@D)/bin/con-uplink $(TARGET_DIR)/usr/bin/con-uplink
	$(INSTALL) -D -m 0755 $(@D)/bin/uplink-files $(TARGET_DIR)/usr/lib/con-ng/uplink-files
	$(INSTALL) -D -m 0755 $(@D)/bin/con-askpass $(TARGET_DIR)/usr/libexec/con-ng/con-askpass
	$(INSTALL) -D -m 0755 $(@D)/bin/con-recovery-shell \
		$(TARGET_DIR)/usr/libexec/con-ng/con-recovery-shell
	$(INSTALL) -D -m 0755 $(@D)/bin/con-neighbours $(TARGET_DIR)/usr/libexec/con-ng/con-neighbours
	$(INSTALL) -D -m 0755 $(@D)/bin/con-announce $(TARGET_DIR)/usr/libexec/con-ng/con-announce
	$(CON_NG_CONSOLE_INSTALL_PROXY)
	$(CON_NG_CONSOLE_INSTALL_DEVTLS)
	$(CON_NG_CONSOLE_INSTALL_LDAP)
endef

# The service's own account, and the group of everyone who may use the ports (the
# service's users become system accounts in it on the unit: console/internal/sysacct).
# Their numbers are fixed, as every installed unit has them (consoled 101, console 102; sshd
# 100 and 101 in openssh-lean): its files on the state and the log card are owned by those
# numbers. Left to Buildroot they followed the packages' order, which the rename changed.
# uplink is con-uplink's alone, in no other group (104 on the Opengear too): it faces the
# network, and the service's account is as good as root. con-neigh is con-neighbours' alone (and
# con-announce's, which runs in its place), in no other group either: it reads strangers' frames.
# condev (107) is con-devtls's alone and condial (109) con-proxydial's, which read what devices send, and
# conproxy (108) con-proxyd's, which faces the network; in no other group: none can touch another's programs. They are in every image, as their numbers are
# fixed (106 is the Wi-Fi hotspot's), and the two banks may differ.
define CON_NG_CONSOLE_USERS
	consoled 101 console 102 * - - dialout con-ng console service
	uplink 104 uplink 104 * - - - con-ng link to mothership
	con-neigh 105 con-neigh 105 * - - - con-ng neighbours (LLDP, CDP)
	condev 107 condev 107 * - - - con-ng systems' screens
	conproxy 108 conproxy 108 * - - - con-ng systems' ports
	condial 109 condial 109 * - - - con-ng connections with the devices behind them
endef

$(eval $(generic-package))
