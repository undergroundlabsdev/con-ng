################################################################################
#
# openssh-outbound: the OpenSSH client with OpenSSL, for the defined systems
#
################################################################################

# Same version, tarball and hash as Buildroot's own openssh package and openssh-lean (check A45).
OPENSSH_OUTBOUND_VERSION = 10.6p2
OPENSSH_OUTBOUND_SOURCE = openssh-$(OPENSSH_OUTBOUND_VERSION).tar.gz
OPENSSH_OUTBOUND_SITE = https://ftp.openbsd.org/pub/OpenBSD/OpenSSH/portable
OPENSSH_OUTBOUND_LICENSE = BSD-3-Clause, BSD-2-Clause, Public Domain
OPENSSH_OUTBOUND_LICENSE_FILES = LICENCE

# With OpenSSL the client has, besides OpenSSH's defaults, the retired algorithms old devices
# need: the SHA-1 and 1024-bit Diffie-Hellman key exchanges, ssh-rsa, the CBC ciphers and
# 3des-cbc, hmac-sha1(-96) and hmac-md5 (all off unless asked for; the console service asks
# per system, never for ChaCha20). The two patches lower the floors on RSA keys (512 bits)
# and group-exchange groups (1024 bits). No compression, hardware keys, smartcards, PAM or
# login records.
OPENSSH_OUTBOUND_CONF_ENV = \
	LD="$(TARGET_CC)" \
	CFLAGS="$(TARGET_CFLAGS) -Os -ffunction-sections -fdata-sections" \
	LDFLAGS="$(TARGET_LDFLAGS) -Wl,--gc-sections" \
	LIBS=`$(PKG_CONFIG_HOST_BINARY) --libs libcrypto`
# libcrypto only: OpenSSH has no use for libssl (the TLS library).
OPENSSH_OUTBOUND_DEPENDENCIES = host-pkgconf openssl

OPENSSH_OUTBOUND_CONF_OPTS = \
	--sysconfdir=/etc/ssh \
	--with-openssl \
	--without-ssl-engine \
	--without-zlib \
	--without-pam \
	--without-selinux \
	--without-kerberos5 \
	--without-libedit \
	--without-audit \
	--disable-pkcs11 \
	--disable-security-key \
	--disable-lastlog \
	--disable-utmp \
	--disable-utmpx \
	--disable-wtmp \
	--disable-wtmpx \
	--disable-libutil \
	--disable-pututline \
	--disable-pututxline \
	--disable-strip

# The client and ssh-keygen only, outside the PATH: nothing in /usr/bin, no configuration
# file (the console service runs ssh with -F /dev/null). Host keys are fetched with ssh
# itself, with the system's own algorithms (ssh-keyscan cannot offer a retired key
# exchange): no ssh-keyscan. ssh-keygen makes the defined systems' keys (ruling E-29: with
# OpenSSL it takes a tenth of the time Go's generators take on the unit's CPU); the console
# service runs it with a fixed command line.
define OPENSSH_OUTBOUND_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) ssh ssh-keygen
endef

define OPENSSH_OUTBOUND_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/ssh $(TARGET_DIR)/usr/libexec/con-ng/ssh
	$(INSTALL) -D -m 0755 $(@D)/ssh-keygen $(TARGET_DIR)/usr/libexec/con-ng/ssh-keygen
endef

$(eval $(autotools-package))
