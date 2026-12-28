################################################################################
#
# con-ng-console-c: the con-ng's console service in C (this tree's console-c/)
#
################################################################################

CON_NG_CONSOLE_C_VERSION = 1
CON_NG_CONSOLE_C_SITE = $(BR2_EXTERNAL_CON_NG_PATH)/../console-c
CON_NG_CONSOLE_C_SITE_METHOD = local
CON_NG_CONSOLE_C_LICENSE = GPL-2.0, MIT (third_party/cjson)
CON_NG_CONSOLE_C_LICENSE_FILES = third_party/cjson/LICENSE
# zlib: the settings backup's gzip (libz.so, already in the image). OpenSSL: con-uplink, the
# link to mothership, and con-aaa-tls, started only for a login or a certificate that needs it
# (con-consoled does not link it).
CON_NG_CONSOLE_C_DEPENDENCIES = zlib openssl

# 0 leaves out the Telnet client of the defined systems (console-c/src/telnet.h): the page then
# says so and does not offer it. The Opengear's cell of docs/features.md, "devices reached by Telnet as
# ports", then has to say "left out: too little memory".
CON_NG_CONSOLE_C_TELNET = 1

# 1: con-consoled can ask an LDAP directory about logins and for SSH keys (console-c/src/ldapd.h), with
# con-aaa-tls's questions (console-c/aaa/ldap.h) and the command con-ldap: about 105 KB of the IM4248's memory
# while it is switched off, about 215 KB in use (agreed 2026-12-26). 0 leaves it out.
CON_NG_CONSOLE_C_LDAP = 1

# The IM4248's root file system lies in RAM: the programs are built small (Thumb, -Os; console-c/Makefile).
CON_NG_CONSOLE_C_SMALL = $(if $(BR2_arm922t),1)

# PROXY (the repository's Makefile): whether the unit has the systems that are reached through a TCP port
# of its own. With it, con-proxyd and con-proxydial (console-c/webproxy) are built and installed;
# without, the image has neither, and those that an earlier build left in the target are taken away.
# Here con-proxydial uses the image's own OpenSSL: there is no room for a second one, so it has no SSL 3,
# RC4 and 3DES (the page then says of such a device what is missing).
CON_NG_CONSOLE_C_PROXY_BIN = /usr/libexec/con-ng/con-proxyd /usr/libexec/con-ng/con-proxydial
ifneq ($(strip $(PROXY)),)
define CON_NG_CONSOLE_C_BUILD_PROXY
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) BUILD=$(@D)/proxy CC="$(TARGET_CC)" AR="$(TARGET_AR)" SMALL=$(CON_NG_CONSOLE_C_SMALL) WERROR= \
		CFLAGS="$(TARGET_CFLAGS) -ffunction-sections -fdata-sections" LDFLAGS="$(TARGET_LDFLAGS) -Wl,--gc-sections" \
		$(@D)/proxy/con-proxyd $(@D)/proxy/con-proxydial
endef
define CON_NG_CONSOLE_C_INSTALL_PROXY
	$(foreach p,$(CON_NG_CONSOLE_C_PROXY_BIN),$(INSTALL) -D -m 0755 $(@D)/proxy/$(notdir $(p)) $(TARGET_DIR)$(p)
	)
endef
else
define CON_NG_CONSOLE_C_INSTALL_PROXY
	rm -f $(addprefix $(TARGET_DIR),$(CON_NG_CONSOLE_C_PROXY_BIN))
endef
endif

ifeq ($(CON_NG_CONSOLE_C_LDAP),1)
define CON_NG_CONSOLE_C_INSTALL_LDAP
	$(INSTALL) -D -m 0755 $(BR2_EXTERNAL_CON_NG_PATH)/package/con-ng-console/con-ldap $(TARGET_DIR)/usr/sbin/con-ldap
endef
else
define CON_NG_CONSOLE_C_INSTALL_LDAP
	rm -f $(TARGET_DIR)/usr/sbin/con-ldap
endef
endif

# The test binaries are built too (not installed): each build checks that they still
# cross-compile; tests/opengear/test_units_qemu.sh runs them under qemu-user. Warnings are
# not errors here (WERROR=): Buildroot's optimisation level and compiler may change under
# the code, and must not stop the image; make -C console-c check keeps -Werror.
# con-recovery (the recovery file server) is static: it also runs as the device account's
# shell, confined to the store, where there is no library.
define CON_NG_CONSOLE_C_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) CC="$(TARGET_CC)" AR="$(TARGET_AR)" CFLAGS="$(TARGET_CFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" RECOVERY_LDFLAGS=-static TELNET=$(CON_NG_CONSOLE_C_TELNET) LDAP=$(CON_NG_CONSOLE_C_LDAP) SMALL=$(CON_NG_CONSOLE_C_SMALL) WERROR= all check-build
	$(CON_NG_CONSOLE_C_BUILD_PROXY)
endef

# The web UI's shared files, one copy for both makes (the SLC's Go service embeds them):
# console/internal/web/static and templates, console/internal/webterm/term, under
# /usr/share/con-ng/web (lighttpd serves static and term; con-consoled renders templates).
# They are copied again at every install: opengear-build rebuilds this package each time.
# The repository's gzip copies (NAME.gz beside a script, style or drawing) go to gz/static and
# gz/term under the file's own name, once checked to hold that file (a stale copy stops the
# build: run go generate), and every other file is compressed here, at build time, so that
# gz/ holds each file (lighttpd serves gz/ in place of the files to a browser that takes
# gzip). The static files' version (the first 16 hex digits of a SHA-256 over every file's
# path and contents, the gzip copies included) goes to templates/assets-version, for
# con-consoled's pages, and into /etc/lighttpd/assets.conf: a request with it is kept for a
# year; that file also names each file's gzip copy by its exact path.
# A feature left out of this make for want of memory (docs/features.md) has none of its files
# in the image: CON_NG_CONSOLE_C_WEB_WITHOUT names them, under web/static.
CON_NG_CONSOLE_C_WEB_WITHOUT =
CON_NG_CONSOLE_C_WEB_SRC = $(BR2_EXTERNAL_CON_NG_PATH)/../console/internal
CON_NG_CONSOLE_C_WEB_DIR = $(TARGET_DIR)/usr/share/con-ng/web

define CON_NG_CONSOLE_C_INSTALL_TARGET_CMDS
	$(TARGET_MAKE_ENV) $(MAKE) -C $(@D) CC="$(TARGET_CC)" AR="$(TARGET_AR)" CFLAGS="$(TARGET_CFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" RECOVERY_LDFLAGS=-static TELNET=$(CON_NG_CONSOLE_C_TELNET) LDAP=$(CON_NG_CONSOLE_C_LDAP) SMALL=$(CON_NG_CONSOLE_C_SMALL) WERROR= DESTDIR=$(TARGET_DIR) install
	$(CON_NG_CONSOLE_C_INSTALL_PROXY)
	$(CON_NG_CONSOLE_C_INSTALL_LDAP)
	$(INSTALL) -D -m 0644 $(BR2_EXTERNAL_CON_NG_PATH)/board/con-ng/rootfs-overlay/usr/share/con-ng/acme/conng.sh \
		$(TARGET_DIR)/usr/share/con-ng/acme/conng.sh
	rm -rf $(CON_NG_CONSOLE_C_WEB_DIR)
	mkdir -p $(CON_NG_CONSOLE_C_WEB_DIR)
	cp -R $(CON_NG_CONSOLE_C_WEB_SRC)/web/static $(CON_NG_CONSOLE_C_WEB_DIR)/static
	for f in $(CON_NG_CONSOLE_C_WEB_WITHOUT); do \
		rm $(CON_NG_CONSOLE_C_WEB_DIR)/static/$$f $(CON_NG_CONSOLE_C_WEB_DIR)/static/$$f.gz || exit 1; \
	done
	cp -R $(CON_NG_CONSOLE_C_WEB_SRC)/web/templates $(CON_NG_CONSOLE_C_WEB_DIR)/templates
	cp -R $(CON_NG_CONSOLE_C_WEB_SRC)/webterm/term $(CON_NG_CONSOLE_C_WEB_DIR)/term
	cd $(CON_NG_CONSOLE_C_WEB_DIR) && for d in static term; do \
		find $$d -type f ! -name '*.gz' | LC_ALL=C sort | while read -r f; do \
			mkdir -p gz/$$(dirname $$f) && \
			if [ -f $$f.gz ]; then \
				gzip -dc $$f.gz | cmp -s - $$f || { echo "$$f.gz is not $$f (run go generate)"; exit 1; }; \
				mv $$f.gz gz/$$f; \
			else gzip -9 -n -c $$f > gz/$$f; fi || exit 1; \
		done || exit 1; \
		if find $$d -name '*.gz' | grep -q .; then echo "a gzip copy of nothing in $$d"; exit 1; fi; \
	done
	cd $(CON_NG_CONSOLE_C_WEB_DIR) && find static term gz -type f | LC_ALL=C sort | \
		while read -r f; do printf '/%s ' $$f; sha256sum < $$f | cut -c1-64; done | \
		sha256sum | cut -c1-16 > templates/assets-version
	grep -qx '[0-9a-f]\{16\}' $(CON_NG_CONSOLE_C_WEB_DIR)/templates/assets-version
	mkdir -p $(TARGET_DIR)/etc/lighttpd
	cd $(CON_NG_CONSOLE_C_WEB_DIR) && v=$$(cat templates/assets-version) && \
	{ echo "# Written by the image's build (package/con-ng-console-c): the static files' version,"; \
	  echo "# and the gzip copy of each file (by its exact path, so that lighttpd's own answers,"; \
	  echo "# a 404 or a folder's 301, are never labelled gzip)."; \
	  echo "\$$HTTP[\"querystring\"] == \"v=$$v\" {"; \
	  echo "    setenv.set-response-header = var.headers + ( \"Cache-Control\" => \"public, max-age=31536000, immutable\", \"Vary\" => \"Accept-Encoding\" )"; \
	  echo "}"; \
	  echo "\$$REQUEST_HEADER[\"Accept-Encoding\"] =^ \"gzip\" {"; \
	  find static term -type f | LC_ALL=C sort | while read -r f; do \
		case $$f in static/*) u=/$$f ;; *) u=/static/$$f ;; esac; \
		echo "    \$$HTTP[\"url\"] == \"$$u\" {"; \
		echo "        alias.url = ( \"$$u\" => \"/usr/share/con-ng/web/gz/$$f\" )"; \
		echo "        setenv.add-response-header = ( \"Content-Encoding\" => \"gzip\" )"; \
		echo "    }"; \
	  done; \
	  echo "}"; } > $(TARGET_DIR)/etc/lighttpd/assets.conf
	find $(CON_NG_CONSOLE_C_WEB_DIR) -type d -exec chmod 0755 {} +
	find $(CON_NG_CONSOLE_C_WEB_DIR) -type f -exec chmod 0644 {} +
endef

# The service's own account and the group of everyone who may use the ports, with the
# numbers of the SLC's (package/con-ng-console): consoled 101, console 102. The web
# server's account (lighttpd, its own group) has the next free numbers: 103. con-announce's,
# which sends LLDP and CDP, is con-neighbours' of the SLC: con-neigh 105.
# condial (109) is con-proxydial's alone, which reads what devices send, and conproxy (108) con-proxyd's,
# which faces the network; in no other group, and in every image, as the SLC's.
# (107 is the SLC's condev: con-devtls, which this make does not have.)
define CON_NG_CONSOLE_C_USERS
	consoled 101 console 102 * - - dialout con-ng console service
	uplink 104 uplink 104 * - - - con-ng link to mothership
	lighttpd 103 lighttpd 103 * - - - con-ng web server
	con-neigh 105 con-neigh 105 * - - - con-ng neighbours (LLDP, CDP)
	conproxy 108 conproxy 108 * - - - con-ng systems' ports
	condial 109 condial 109 * - - - con-ng connections with the devices behind them
endef

$(eval $(generic-package))
