################################################################################
#
# openssh-lean: the OpenSSH server without OpenSSL
#
################################################################################

# Same version, tarball and hash as Buildroot's own openssh package (check A18).
OPENSSH_LEAN_VERSION = 10.6p2
OPENSSH_LEAN_SOURCE = openssh-$(OPENSSH_LEAN_VERSION).tar.gz
OPENSSH_LEAN_SITE = https://ftp.openbsd.org/pub/OpenBSD/OpenSSH/portable
OPENSSH_LEAN_LICENSE = BSD-3-Clause, BSD-2-Clause, Public Domain
OPENSSH_LEAN_LICENSE_FILES = LICENCE

# Without OpenSSL the server knows Ed25519 keys, the Curve25519 and post-quantum hybrid key
# exchanges, AES-CTR and ChaCha20-Poly1305 (switched off in sshd_config). PAM for passwords
# (con-ng-pam). No compression, hardware keys, smartcards or login records. The hardening the configure script
# chooses (PIE, stack protector, seccomp sandbox) is left on.
OPENSSH_LEAN_CONF_ENV = \
	LD="$(TARGET_CC)" \
	CFLAGS="$(TARGET_CFLAGS) -Os -ffunction-sections -fdata-sections" \
	LDFLAGS="$(TARGET_LDFLAGS) -Wl,--gc-sections"
# PAM: passwords are decided by the console service (package con-ng-pam: TACACS+, RADIUS or
# the unit's own), keys by the server itself.
OPENSSH_LEAN_DEPENDENCIES = linux-pam

OPENSSH_LEAN_CONF_OPTS = \
	--sysconfdir=/etc/ssh \
	--libexecdir=/usr/libexec \
	--with-privsep-path=/var/empty \
	--with-sandbox=seccomp_filter \
	--without-openssl \
	--without-zlib \
	--with-pam \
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

# The server only: no client, no scp, no sftp-server.
define OPENSSH_LEAN_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) sshd sshd-session sshd-auth ssh-keygen
endef

define OPENSSH_LEAN_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/sshd $(TARGET_DIR)/usr/sbin/sshd
	$(INSTALL) -D -m 0755 $(@D)/sshd-session $(TARGET_DIR)/usr/libexec/sshd-session
	$(INSTALL) -D -m 0755 $(@D)/sshd-auth $(TARGET_DIR)/usr/libexec/sshd-auth
	$(INSTALL) -D -m 0755 $(@D)/ssh-keygen $(TARGET_DIR)/usr/bin/ssh-keygen
	$(INSTALL) -D -m 0644 $(OPENSSH_LEAN_PKGDIR)/sshd_config $(TARGET_DIR)/etc/ssh/sshd_config
	$(INSTALL) -d -m 0755 $(TARGET_DIR)/var/empty
endef

define OPENSSH_LEAN_INSTALL_INIT_SYSV
	$(INSTALL) -D -m 0755 $(OPENSSH_LEAN_PKGDIR)/S50sshd $(TARGET_DIR)/etc/init.d/S50sshd
endef

define OPENSSH_LEAN_USERS
	sshd 100 sshd 101 * /var/empty - - SSH privilege separation
endef

# Buildroot gives a user's home directory to that user. sshd refuses to start unless its
# privilege separation directory belongs to root.
define OPENSSH_LEAN_PERMISSIONS
	/var/empty d 755 root root - - - - -
endef

$(eval $(autotools-package))
