# SPDX-License-Identifier: GPL-2.0-only
# console-c: the con-ng console service in C (con-consoled, con-attach, con-askpass), for the
# Opengear.
#
#   make               the programs, here or, with CC=, for the target
#   make check         build the tests here with AddressSanitizer and UBSan, and run them
#   make check-build   build the test binaries without running them (also with CC=, for the
#                      target: tests/opengear/test_units_qemu.sh runs them under qemu-user)
#   make install       con-consoled, con-key and con-second to $(DESTDIR)/usr/sbin, con-attach and
#                      con-uplink to $(DESTDIR)/usr/bin, uplink-files, con-aaa, con-aaa-tls,
#                      con-ups and con-ups-tls to $(DESTDIR)/usr/lib/con-ng, con-askpass,
#                      con-recovery and con-announce to
#                      $(DESTDIR)/usr/libexec/con-ng
#   make clean
#
# TELNET=0 (given to each of these) leaves out the Telnet client of the defined systems
# (src/telnet.h), for a unit with too little memory; con-ng-console-c.mk has the image's choice.
#
# LDAP=0 leaves LDAP out of con-aaa-tls (aaa/ldap.h) and con-consoled (src/ldapd.h), for a unit that has no
# room for it.
#
# SMALL=1, for a 32-bit ARM whose root file system lies in RAM (the IM4248), makes the code small: -Os,
# in Thumb instructions, over what CFLAGS says; the objects in FAST stay -O2 and ARM. Code of both kinds
# calls each other, and the ARM libraries, by "bx" (the ARM EABI has it so from ARMv4T on). FAST was
# chosen by measuring: as Thumb, tmpl made the page with the ports half as slow again, portlog and loop
# took a fifth more for a busy port, the sums a third more; hub, alerts, gojson and wsproto gained
# next to nothing.
#
# BUILD is the output directory (default build; make check uses $(BUILD)/check). CFLAGS
# and LDFLAGS are the caller's (Buildroot passes the target's); C11, the warnings and the
# include paths are always added, and -Werror unless WERROR= is given.
#
# A module is src/NAME.c and src/NAME.h, its tests tests/test_NAME.c (with tests/t.h): a
# new one needs no change here. src/main.c (con-consoled), src/con-attach.c, src/con-second.c
# and src/uplink-files.c are the programs, built once they exist (src/con-askpass.c is one too,
# of that one file); every other source in src/ and cJSON are linked into con-consoled and each
# test binary, and into the others those they use.
#
# uplink/ is con-uplink, the link to mothership, with OpenSSL. Its modules (uplink/NAME.c but
# main.c) are linked into it and into its tests (tests/uplink/test_up_*.c) with what they need
# of src/ (an archive: the linker takes the objects used).
#
# aaa/ has con-consoled's helpers for the outside password check (src/aaa.h): con-aaa, and
# con-aaa-tls, which links OpenSSL too. Neither links src/ but for the sources named below.
# Their tests are aaa/tests/test_NAME.c.
#
# key/ is con-key, the unit's master key in the board flash, with OpenSSL's libcrypto; of src/ it
# uses safefile alone. Its tests are key/tests/test_NAME.c.
#
# recovery/ is con-recovery, the recovery file server's own small program (TFTP, the scp
# shell, the web's uploads and downloads): its sources, src/rstore.c and src/logq.c, nothing else
# of src/. RECOVERY_LDFLAGS=-static for the target: the scp shell runs in the store's chroot,
# where there is no library. Its modules (all but main.c) are linked into the tests too.
#
# announce/ is con-announce, which sends one LLDP or CDP frame a port and ends (for units with too
# little memory to listen): its two sources and the C library, nothing of src/.
#
# webproxy/ is the proxy of the systems' ports (their web pages, and any TCP): con-proxyd, which the users
# connect to, and con-proxydial, which connects to the devices, with OpenSSL. Of src/ it has the sources
# named below, of proxy/ the dialling. Its tests are tests/webproxy/test_wp_*.c. A copy of OpenSSL of its own
# for old devices: make WP_DEV_LIBS="/path/libssl.a /path/libcrypto.a" WP_DEV_CFLAGS=-I/path/include.
# proxy/ is con-devtls, which connects to the systems that have a screen and speaks with them in
# children of its own, with OpenSSL. Of src/ it has the sources named below. Its modules (all but
# devtls.c) are linked into its tests, tests/proxy/test_px_*.c.
#
# ilo4/ is the unit's half of the iLO 4 remote console (ilo4/NOTICE): pure, bytes in and bytes out, linked
# into no program yet. Of src/ it has gojson.c and wsproto.c.
# Its tests are tests/ilo4/test_il_*.c.
#
# third_party/cjson: cJSON 1.7.19 (MIT, its LICENSE kept), cJSON.c and cJSON.h unchanged from
# the release tarball (github.com/DaveGamble/cJSON, tag v1.7.19), whose SHA-256 7fa616e3...
# is the one Buildroot 2026.08.2 records in package/cjson/cjson.hash.

CFLAGS ?= -O2 -g
LDFLAGS ?=
LDLIBS ?= -lm
BUILD ?= build
DESTDIR ?=

# -Werror for this tree's own builds and tests (make check always has it); the image's build
# (package/con-ng-console-c) passes WERROR= so that a new compiler's or another optimisation
# level's warning cannot stop the image.
WERROR ?= -Werror
WARN = -Wall -Wextra $(WERROR) -Wvla
TELNET ?= 1
LDAP ?= 1
NO_LDAP = $(if $(filter 0,$(LDAP)),1)
NO_TELNET = $(if $(filter 0,$(TELNET)),telnet)
SMALL ?=
FAST ?= src/tmpl src/portlog src/loop src/sha256 src/sha384 aaa/md5
# (at -Os gcc cannot see any more that three texts fit: a note, no error)
SIZE = $(if $(filter 1,$(SMALL)),-Os -mthumb -Wno-error=format-truncation -Wno-error=format-overflow)
ALL_CFLAGS = -std=c11 -D_GNU_SOURCE $(if $(NO_TELNET),-DCON_NG_NO_TELNET) $(if $(NO_LDAP),-DCON_NG_NO_LDAP) $(WARN) -Isrc -Ithird_party/cjson $(CFLAGS) $(SIZE) $(EXTRA_CFLAGS)
ALL_LDFLAGS = $(LDFLAGS) $(EXTRA_LDFLAGS)
# crypt_r: glibc's is in libcrypt (libxcrypt); musl's is in libc and its libcrypt.a is empty.
# zlib: the settings backup's gzip (src/settings.c).
ALL_LDLIBS = $(LDLIBS) -lcrypt -lz
SANITIZE = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

PROG_SRCS = src/main.c src/con-attach.c src/con-askpass.c src/con-second.c src/uplink-files.c
# (the service checks a setting as the helper does)
LIB_SRCS = $(filter-out $(PROG_SRCS) $(NO_TELNET:%=src/%.c) $(if $(NO_LDAP),src/ldap%.c),$(wildcard src/*.c)) \
	$(if $(NO_LDAP),,aaa/ldapcfg.c aaa/ldapfilter.c aaa/ber.c) third_party/cjson/cJSON.c
LIB_OBJS = $(patsubst %.c,$(BUILD)/%.o,$(LIB_SRCS))
UP_OBJS = $(patsubst %.c,$(BUILD)/%.o,$(filter-out uplink/main.c,$(wildcard uplink/*.c)))
PROGS = $(if $(wildcard src/main.c),$(BUILD)/con-consoled) \
	$(if $(wildcard src/con-attach.c),$(BUILD)/con-attach) $(BUILD)/con-askpass \
	$(if $(wildcard src/con-second.c),$(BUILD)/con-second) \
	$(if $(wildcard uplink/main.c),$(BUILD)/con-uplink) $(BUILD)/uplink-files $(BUILD)/con-devtls \
	$(if $(wildcard recovery/main.c),$(BUILD)/con-recovery) $(BUILD)/con-announce
# con-second (the second image and the boot record) runs first at boot: its own modules only,
# no libraries but the C library.
SECOND_OBJS = $(patsubst %,$(BUILD)/src/%.o,con-second bootrec kexecimg sha256)
REC_OBJS = $(patsubst %.c,$(BUILD)/%.o,$(filter-out recovery/main.c,$(wildcard recovery/*.c)))
RECOVERY_LDFLAGS ?=
UP_TESTS = $(patsubst tests/uplink/%.c,$(BUILD)/tests/%,$(wildcard tests/uplink/test_up_*.c))
TESTS = $(patsubst tests/%.c,$(BUILD)/tests/%,$(filter-out $(NO_TELNET:%=tests/test_%.c) $(if $(NO_LDAP),tests/test_ldap%.c),$(wildcard tests/test_*.c))) $(UP_TESTS)

AAA_SRC = $(patsubst %,$(BUILD)/src/%.o,aaafile aaawire safefile)
AAA_OBJS = $(patsubst %,$(BUILD)/aaa/%.o,ask conn md5 radius tacacs) $(AAA_SRC)
LDAP_OBJS = $(if $(NO_LDAP),,$(patsubst aaa/%.c,$(BUILD)/aaa/%.o,aaa/ber.c $(wildcard aaa/ldap*.c aaa/fence.c)))
AAA_TLS_OBJS = $(patsubst %,$(BUILD)/aaa/%.o,files tls) $(patsubst %,$(BUILD)/src/%.o,gojson sealing sshkey) $(LDAP_OBJS) $(AAA_OBJS)
WP_SRC = $(patsubst %,$(BUILD)/src/%.o,gojson safefile unixsock)
WP_FRONT = $(patsubst %,$(BUILD)/webproxy/%.o,gate pen pump usertls wire) $(WP_SRC)
WP_DEV = $(patsubst %,$(BUILD)/webproxy/dev-%.o,pen pump tlsdev wire) $(BUILD)/proxy/dial.o $(WP_SRC)
WP_DEV_LIBS ?= -lssl -lcrypto
WP_DEV_CFLAGS ?=
WP_PROGS = $(BUILD)/con-proxyd $(BUILD)/con-proxydial
WP_TESTS = $(patsubst tests/webproxy/%.c,$(BUILD)/tests/%,$(wildcard tests/webproxy/test_wp_*.c))
PX_OBJS = $(patsubst %.c,$(BUILD)/%.o,$(filter-out proxy/devtls.c,$(wildcard proxy/*.c))) $(patsubst %,$(BUILD)/src/%.o,gojson safefile unixsock)
PX_TESTS = $(patsubst tests/proxy/%.c,$(BUILD)/tests/%,$(wildcard tests/proxy/test_px_*.c))
IL_OBJS = $(patsubst %.c,$(BUILD)/%.o,$(wildcard ilo4/*.c)) $(patsubst %,$(BUILD)/src/%.o,gojson wsproto)
IL_TESTS = $(patsubst tests/ilo4/%.c,$(BUILD)/tests/%,$(wildcard tests/ilo4/test_il_*.c))
AAA_PROGS = $(BUILD)/con-aaa $(BUILD)/con-aaa-tls
AAA_TESTS = $(patsubst aaa/tests/%.c,$(BUILD)/tests/%,$(filter-out $(if $(NO_LDAP),aaa/tests/test_ldap%.c),$(wildcard aaa/tests/test_*.c)))
AAA_TLS_LIBS = -lssl -lcrypto

# ups/ is con-ups, which reads the UPSes at their NUT servers for con-consoled (src/upsmgr.h), and
# con-ups-tls, the same with OpenSSL. Nothing of src/. Its tests are ups/tests/test_NAME.c.
UPS_OBJS = $(patsubst %,$(BUILD)/ups/%.o,nut run)
UPS_PROGS = $(BUILD)/con-ups $(BUILD)/con-ups-tls
UPS_TESTS = $(patsubst ups/tests/%.c,$(BUILD)/tests/%,$(wildcard ups/tests/test_*.c))

KEY_OBJS = $(patsubst %,$(BUILD)/key/%.o,mtd record sealed) $(BUILD)/src/safefile.o
KEY_TESTS = $(patsubst key/tests/%.c,$(BUILD)/tests/%,$(wildcard key/tests/test_*.c))

.PHONY: all check check-build install clean

ifeq ($(SMALL),1)
$(patsubst %,$(BUILD)/%.o,$(FAST)): SIZE = -O2 -marm
endif

all: $(LIB_OBJS) $(PROGS) $(AAA_PROGS) $(WP_PROGS) $(UPS_PROGS) $(BUILD)/con-key

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/con-consoled: $(BUILD)/src/main.o $(LIB_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(ALL_LDLIBS)

# con-attach, one process for each SSH session on a port, takes from an archive only what it
# uses: with every object, as con-consoled, it was as large as the whole service, a second time
# in the unit's RAM. AR is the target's when CC is (the image's build passes both).
$(BUILD)/con-attach: $(BUILD)/src/con-attach.o $(LIB_OBJS)
	rm -f $@.a
	$(AR) rcs $@.a $(LIB_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $< $@.a $(ALL_LDLIBS)
	rm -f $@.a

$(BUILD)/uplink-files: $(BUILD)/src/uplink-files.o $(BUILD)/libconsole.a
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(ALL_LDLIBS)

$(BUILD)/uplink/%.o: ALL_CFLAGS += -Iuplink

# (dev-*.o: compiled with the headers of the OpenSSL that con-proxydial is linked with)
$(BUILD)/webproxy/dev-%.o: webproxy/%.c
	@mkdir -p $(dir $@)
	$(CC) $(WP_DEV_CFLAGS) $(ALL_CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/con-proxyd: $(BUILD)/webproxy/proxyd.o $(WP_FRONT)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ -lssl -lcrypto $(LDLIBS)

$(BUILD)/con-proxydial: $(BUILD)/webproxy/dev-proxydial.o $(WP_DEV)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(WP_DEV_LIBS) $(LDLIBS)

$(WP_TESTS): $(BUILD)/tests/%: tests/webproxy/%.c $(WP_FRONT)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Iwebproxy -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(WP_FRONT) -lssl -lcrypto $(LDLIBS)

$(BUILD)/proxy/%.o: ALL_CFLAGS += -Iproxy

$(BUILD)/con-devtls: $(BUILD)/proxy/devtls.o $(PX_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ -lssl -lcrypto $(LDLIBS)

$(PX_TESTS): $(BUILD)/tests/%: tests/proxy/%.c $(PX_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Iproxy -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(PX_OBJS) -lssl -lcrypto $(LDLIBS)

$(IL_TESTS): $(BUILD)/tests/%: tests/ilo4/%.c $(IL_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Iilo4 -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(IL_OBJS) $(LDLIBS)

$(BUILD)/libconsole.a: $(LIB_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(BUILD)/con-uplink: $(BUILD)/uplink/main.o $(UP_OBJS) $(BUILD)/libconsole.a
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ -lssl -lcrypto $(ALL_LDLIBS)

# The links as the Go tests run them (tests/uplink/up_rig.c): make BUILD/up_rig
$(BUILD)/up_rig: tests/uplink/up_rig.c $(UP_OBJS) $(BUILD)/libconsole.a
	$(CC) $(ALL_CFLAGS) -Iuplink $(ALL_LDFLAGS) -Wl,--wrap=time,--wrap=refusal_let,--wrap=unit_info,--wrap=unit_health,--wrap=svc_ask,--wrap=enrol_renew_due \
		-o $@ $^ -lssl -lcrypto $(ALL_LDLIBS)

$(BUILD)/tests/test_up_run: ALL_LDFLAGS += -Wl,--wrap=loop_timer
$(BUILD)/tests/test_up_asks: ALL_LDFLAGS += -Wl,--wrap=unixsock_peer_uid

$(BUILD)/tests/test_up_%: tests/uplink/test_up_%.c $(UP_OBJS) $(BUILD)/libconsole.a
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Iuplink -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(UP_OBJS) $(BUILD)/libconsole.a -lssl -lcrypto $(ALL_LDLIBS)

# a test that plays root (who owns a file before it has its name)
$(BUILD)/tests/test_mpolicy: ALL_LDFLAGS += -Wl,--wrap=geteuid,--wrap=fchown,--wrap=rename

# no memory for a timer
$(BUILD)/tests/test_sysmgr: ALL_LDFLAGS += -Wl,--wrap=loop_timer
$(BUILD)/tests/test_ldapside: ALL_LDFLAGS += -Wl,--wrap=malloc

# a directory that becomes a link between two calls
$(BUILD)/tests/test_upfiles: ALL_LDFLAGS += -Wl,--wrap=openat

$(BUILD)/con-aaa: $(BUILD)/aaa/con-aaa.o $(AAA_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD)/con-aaa-tls: $(BUILD)/aaa/con-aaa-tls.o $(AAA_TLS_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(AAA_TLS_LIBS) $(LDLIBS)

$(AAA_TESTS): $(BUILD)/tests/%: aaa/tests/%.c $(AAA_TLS_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Iaaa -Itests -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(AAA_TLS_OBJS) $(AAA_TLS_LIBS) $(LDLIBS)

$(BUILD)/con-ups: $(BUILD)/ups/con-ups.o $(UPS_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ -lpthread

$(BUILD)/con-ups-tls: $(BUILD)/ups/con-ups-tls.o $(BUILD)/ups/tls.o $(UPS_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ -lssl -lcrypto -lpthread

$(UPS_TESTS): $(BUILD)/tests/%: ups/tests/%.c $(BUILD)/ups/nut.o $(UPS_PROGS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Iups -Itests -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(BUILD)/ups/nut.o -lssl -lcrypto -lpthread

# For the talk's tests (console/internal/aaa/ldaptalk_test.go): make BUILD/nofence
$(BUILD)/nofence: aaa/tests/nofence.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -o $@ $<

# For the comparison of the two readers of LDAP: make BUILD/ldapdump
$(BUILD)/ldapdump: aaa/tests/ldapdump.c $(BUILD)/aaa/ldapmsg.o $(BUILD)/aaa/ber.o
	$(CC) $(ALL_CFLAGS) -Iaaa $(ALL_LDFLAGS) -o $@ $^

# For the comparison with Go's background (console/internal/aaa/ldaptwin_test.go): make BUILD/ldapdrive
$(BUILD)/ldapdrive: tests/ldapdrive.c $(LIB_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ $(ALL_LDLIBS)

$(BUILD)/con-key: $(BUILD)/key/con-key.o $(KEY_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^ -lcrypto $(LDLIBS)

$(KEY_TESTS): $(BUILD)/tests/%: key/tests/%.c $(KEY_OBJS) $(BUILD)/third_party/cjson/cJSON.o
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Ikey -Itests -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(KEY_OBJS) $(BUILD)/third_party/cjson/cJSON.o -lcrypto $(LDLIBS)

# Run by the outbound SSH client, and by the tests' stand-in for it under its memory limit:
# without the tests' sanitizers.
$(BUILD)/con-askpass: src/con-askpass.c
	@mkdir -p $(dir $@)
	$(CC) -std=c11 -D_GNU_SOURCE $(WARN) $(CFLAGS) $(SIZE) $(LDFLAGS) -o $@ $<

$(BUILD)/con-second: $(SECOND_OBJS)
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^

$(BUILD)/con-recovery: $(BUILD)/recovery/main.o $(REC_OBJS) $(BUILD)/src/rstore.o $(BUILD)/src/logq.o
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) $(RECOVERY_LDFLAGS) -Wl,--gc-sections -o $@ $^

$(BUILD)/con-announce: $(BUILD)/announce/main.o $(BUILD)/announce/frame.o
	$(CC) $(ALL_CFLAGS) $(ALL_LDFLAGS) -o $@ $^

$(BUILD)/tests/test_announce: tests/test_announce.c $(BUILD)/announce/frame.o
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Iannounce -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(BUILD)/announce/frame.o

$(BUILD)/tests/test_announce_run: tests/test_announce_run.c announce/main.c $(BUILD)/announce/frame.o
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Iannounce -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(BUILD)/announce/frame.o

$(BUILD)/tests/test_%: tests/test_%.c $(LIB_OBJS) $(REC_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -Itests -Irecovery -MMD -MP $(ALL_LDFLAGS) -o $@ $< $(LIB_OBJS) $(REC_OBJS) $(ALL_LDLIBS)

check-build: $(TESTS) $(AAA_TESTS) $(PX_TESTS) $(IL_TESTS) $(WP_TESTS) $(UPS_TESTS) $(AAA_PROGS) $(WP_PROGS) $(UPS_PROGS) $(KEY_TESTS) $(BUILD)/con-key $(BUILD)/con-askpass

# The desktop may preload a library (LD_PRELOAD) ahead of ASan's runtime, which ASan refuses:
# the tests run without it. LD_BIND_NOW: every library's functions are looked up at the start, as musl
# does on the unit. glibc's late lookup, in ASan's runtime too, saves the vector registers on the stack with
# whatever memcpy left in them, and test_gojson looks for a secret there.
check:
	$(MAKE) BUILD=$(BUILD)/check WERROR=-Werror EXTRA_CFLAGS="$(SANITIZE)" EXTRA_LDFLAGS="$(SANITIZE)" check-build
	env -u LD_PRELOAD LD_BIND_NOW=1 CON_AAA=$(abspath $(BUILD)/check) CON_KEY=$(abspath $(BUILD)/check)/con-key sh tests/run.sh $(BUILD)/check/tests

install: all
	$(if $(filter %/con-consoled,$(PROGS)),install -D -m 0755 $(BUILD)/con-consoled $(DESTDIR)/usr/sbin/con-consoled)
	$(if $(filter %/con-attach,$(PROGS)),install -D -m 0755 $(BUILD)/con-attach $(DESTDIR)/usr/bin/con-attach)
	$(if $(filter %/con-uplink,$(PROGS)),install -D -m 0755 $(BUILD)/con-uplink $(DESTDIR)/usr/bin/con-uplink)
	install -D -m 0755 $(BUILD)/uplink-files $(DESTDIR)/usr/lib/con-ng/uplink-files
	install -D -m 0755 $(BUILD)/con-aaa $(DESTDIR)/usr/lib/con-ng/con-aaa
	install -D -m 0755 $(BUILD)/con-aaa-tls $(DESTDIR)/usr/lib/con-ng/con-aaa-tls
	install -D -m 0755 $(BUILD)/con-ups $(DESTDIR)/usr/lib/con-ng/con-ups
	install -D -m 0755 $(BUILD)/con-ups-tls $(DESTDIR)/usr/lib/con-ng/con-ups-tls
	install -D -m 0755 $(BUILD)/con-key $(DESTDIR)/usr/sbin/con-key
	install -D -m 0755 $(BUILD)/con-askpass $(DESTDIR)/usr/libexec/con-ng/con-askpass
	install -D -m 0755 $(BUILD)/con-announce $(DESTDIR)/usr/libexec/con-ng/con-announce
	$(if $(filter %/con-second,$(PROGS)),install -D -m 0755 $(BUILD)/con-second $(DESTDIR)/usr/sbin/con-second)
	$(if $(filter %/con-recovery,$(PROGS)),install -D -m 0755 $(BUILD)/con-recovery $(DESTDIR)/usr/libexec/con-ng/con-recovery)

clean:
	rm -rf $(BUILD)

-include $(LIB_OBJS:.o=.d) $(UP_OBJS:.o=.d) $(BUILD)/uplink/main.d $(REC_OBJS:.o=.d) $(BUILD)/recovery/main.d \
	$(wildcard $(BUILD)/announce/*.d) \
	$(patsubst %.c,$(BUILD)/%.d,$(wildcard $(PROG_SRCS))) \
	$(PX_OBJS:.o=.d) $(BUILD)/proxy/devtls.d $(PX_TESTS:=.d) $(IL_OBJS:.o=.d) $(IL_TESTS:=.d) \
	$(wildcard $(BUILD)/webproxy/*.d) $(WP_TESTS:=.d) \
	$(TESTS:=.d) $(AAA_TESTS:=.d) $(KEY_TESTS:=.d) $(UPS_TESTS:=.d) $(wildcard $(BUILD)/aaa/*.d $(BUILD)/key/*.d $(BUILD)/ups/*.d)
