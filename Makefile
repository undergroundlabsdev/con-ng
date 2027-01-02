# con-ng build entry point. Runs on the build VM: see tools/vm.sh.
#
#   make all    everything: unit tests, fetch, configure, build, artifact checks
#
# Output: $(OUT)/images/uImage and uImage-uncompressed (the kernel with the rescue system
#             built in, for a kernel partition: 3 or 6)
#         $(OUT)/images/rootfs.squashfs (the system, a SquashFS image, for a system
#             partition: 1 or 5)
#         $(OUT)/images/con-update (the system's updater, published beside a release)

# Pinned versions and hashes (written by `make select-versions`).
include versions.env

ROOT ?= /srv/slc16
# The SLC's output follows the source tree this Makefile is in: the build VM's $(ROOT)/src
# (main's) builds into $(ROOT)/out, which holds the images installed on the unit; a tree
# $(ROOT)/src-NAME of other work (tools/vm.sh, CON_NG_VM_SRC) builds into $(ROOT)/out-NAME and
# never touches them. The Opengear's output follows it too: $(ROOT)/out-opengear for the trees
# src and src-opengear, $(ROOT)/out-NAME-og for another src-NAME. A tree whose SLC output would
# be an Opengear's (src-opengear, src-NAME-og) is refused the SLC's build (check_out). The
# download cache is shared. tests/test_make_out.sh checks this.
TREE := $(patsubst src-%,%,$(filter src-%,$(notdir $(CURDIR))))
OUT  := $(ROOT)/out$(if $(TREE),-$(TREE))
OG_OUT := $(ROOT)/out-$(if $(filter-out opengear,$(TREE)),$(TREE)-og,opengear)
DL   := $(ROOT)/dl
BR   := $(ROOT)/buildroot-$(BUILDROOT_VERSION)
BR_TARBALL := $(DL)/buildroot-$(BUILDROOT_VERSION).tar.xz
EMU  := $(ROOT)/emu/linux-$(LINUX_VERSION)

# The Buildroot series `make select-versions` pins the newest release of: a series such as
# 2026.08, or "lts" for the one buildroot.org lists as long-term support.
# Owner's decision 2026-12-02: 2026.08. A non-LTS series gets fixes for about three months,
# so this needs moving on when the tool warns that the series is no longer listed.
BUILDROOT_SERIES ?= 2026.08

# A full build needs about 15 GB; refuse to start with less than this free.
MIN_FREE_GB ?= 20

# Buildroot is run as its own top-level make: it manages its own parallelism and must
# not inherit this make's flags or command-line variables.
BR_MAKE = env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL $(MAKE) -C $(BR) O=$(OUT) \
	BR2_EXTERNAL=$(CURDIR)/br-external BR2_DL_DIR=$(DL)

.PHONY: all selftest selftest-slow select-versions unit fetch config build emu-kernel test systems-e2e aaa-sshd ldap-sshd udhcpd-clock ssh-flood ssh-flood-con-ng ssh-flood-opengear-im42xx ssh-signals

all: unit fetch config build emu-kernel test

# Refuse the SLC's build where its output would be an Opengear's (src-opengear, src-NAME-og).
# Expanded with the recipe, so it stops even make -n before Buildroot runs.
check_out = $(if $(filter $(OG_OUT) %-og,$(OUT)),$(error the SLC's output of the tree $(notdir $(CURDIR)) would be $(OUT), an Opengear's: build the SLC in another tree))

# Refuse to start work that needs disk space the VM does not have.
define check_disk
	@free=$$(df -BG --output=avail $(ROOT) | tail -1 | tr -dc 0-9); \
	 [ "$$free" -ge "$(MIN_FREE_GB)" ] || { echo "need $(MIN_FREE_GB) GB free on /srv (have $$free)" >&2; exit 1; }
endef

# Prove the deploy-and-run workflow works end to end (tests/test_vm_workflow.sh).
selftest:
	@echo selftest ok

# A run that lasts long enough for the workflow test to try a deploy during it.
selftest-slow:
	@sleep 20
	@echo selftest-slow ok

# Choose and pin the kernel and Buildroot versions (writes $(ROOT)/versions.env).
select-versions:
	BUILDROOT_SERIES=$(BUILDROOT_SERIES) tools/select-versions.sh

# Tests that need no build output.
unit:
	python3 -I tests/test_uimage_info.py
	sh tests/test_check_kernel_support.sh
	sh tests/test_lib_versions.sh
	sh tests/test_verify_signed.sh
	sh tests/test_build_guard.sh
	bash tests/test_kept_tools.sh
	sh tests/test_unpack_tarball.sh
	sh tests/test_x15_cmdline.sh
	sh tests/test_x15_tlb.sh
	sh tests/test_x15_handover.sh
	sh tests/test_x15_bootrec.sh
	sh tests/test_x15_keyflash.sh
	sh tests/test_acm_keyflash.sh
	sh tests/test_x15_jtag.sh
	sh tests/test_x15_serial.sh
	sh tests/test_fpga_jam.sh
	sh tests/test_fpga_jtag.sh
	sh tests/test_fpga_cli.sh
	sh tests/test_fpga_load.sh
	sh tests/test_console_state.sh
	sh tests/test_s70console.sh
	sh tests/test_s98watchdog.sh
	sh tests/test_console_sync.sh
	sh tests/test_end_sessions.sh
	sh tests/test_stop_loops.sh
	sh tests/test_reserved_names.sh
	sh tests/test_usb_serial.sh
	sh tests/test_proxies.sh
	sh tests/test_console_net.sh
	sh tests/test_net_routes.sh
	sh tests/test_net_addr.sh
	sh tests/test_ntp_hook.sh
	sh tests/test_con_help.sh
	sh tests/test_con_ng_reset.sh
	sh tests/test_con_ng_logcard.sh
	sh tests/test_logcard_acm.sh
	sh tests/test_mothership_release.sh
	sh tests/test_mothership_install.sh
	sh tests/test_ssh_gate.sh
	sh tests/test_porttest.sh
	sh tests/test_choose_root.sh
	sh tests/test_ram_once.sh
	sh tests/test_con_ng_update.sh
	sh tests/test_good_start.sh
	sh tests/test_con_answers.sh
	sh tests/test_key_form.sh
	sh tests/test_key_form_acm.sh
	sh tests/test_erase_acm.sh
	sh tests/test_port1_acm.sh
	sh tests/test_con_power.sh
	sh tests/test_con_hold.sh
	sh tests/test_s50sshd.sh
	sh tests/test_logger_stop.sh
	sh tests/test_syslogd_watch.sh
	sh tests/test_stray_kills.sh
	sh tests/test_card_write.sh
	python3 -I tests/test_check_boot_log.py
	sh tests/test_check_phase2.sh
	sh tests/test_check_phase3.sh
	sh tests/test_check_phase4.sh
	sh tests/test_check_console.sh
	sh tests/test_slc_push.sh
	sh tests/test_make_card.sh
	python3 -I tests/test_kexec_dtb.py
	sh tests/test_acme_hook.sh
	sh tests/test_card_image_write.sh
	sh tests/test_card_layout.sh
	sh tests/test_net_import.sh
	sh tests/test_ports_shell.sh
	sh tests/test_ramnet.sh
	sh tests/test_con_settings.sh
	sh tests/test_con_mothership.sh
	CON_NG_BOARD=opengear-im42xx sh tests/test_con_mothership.sh
	sh tests/test_x15_panel.sh
	sh tests/test_x15_info.sh
	sh tests/test_opengear_kernel_tree.sh
	sh tests/test_vm_sh.sh
	sh tests/test_make_out.sh
	sh tests/opengear/test_overlay.sh
	sh tests/opengear/test_panel.sh
	sh tests/opengear/test_commands.sh
	sh tests/opengear/test_console_sync.sh
	sh tests/opengear/test_image_max.sh
	sh tests/opengear/test_announce.sh
	sh tests/opengear/test_con_flash.sh
	sh tests/opengear/test_key_form.sh
	sh tests/opengear/test_usb.sh
	sh tests/opengear/test_good_start.sh
	sh tests/opengear/test_consoled_folder.sh
	sh tests/opengear/test_start_on_copy.sh
	sh tests/opengear/test_recovery_store.sh
	$(MAKE) console-c-check

# Download Buildroot (hash-checked against versions.env) and unpack it. The tree only
# gets its final name once fully unpacked (tools/unpack-tarball.sh).
fetch:
	$(check_disk)
	@mkdir -p $(DL)
	@test -s $(BR_TARBALL) || { wget -q -T 60 -O $(BR_TARBALL).part $(BUILDROOT_URL) && mv $(BR_TARBALL).part $(BR_TARBALL); }
	@echo "$(BUILDROOT_SHA256)  $(BR_TARBALL)" | sha256sum -c --quiet -
	@tools/unpack-tarball.sh $(BR_TARBALL) $(ROOT) buildroot-$(BUILDROOT_VERSION)
	@echo "Buildroot $(BUILDROOT_VERSION) ready in $(BR)"

# The stock FPGA design file (Lantronix's) is not in the public tree: without it, `config`
# makes a public release, which leaves the file out by design (the installer puts each
# unit's own copy on its settings partition).
STOCK_JAM := br-external/board/con-ng/rootfs-overlay/usr/share/con-ng/fpga/multi1_rev1.jam

config:
	$(check_out)$(BR_MAKE) con_ng_defconfig
	@if [ ! -f $(STOCK_JAM) ]; then \
	   echo "no stock FPGA design file in this tree: configuring a public release"; \
	   echo 'BR2_CON_NG_PUBLIC_RELEASE=y' >> $(OUT)/.config && $(BR_MAKE) olddefconfig; \
	 fi

# The same, as a public release (no stock FPGA design file, no development key).
config-release:
	$(check_out)$(BR_MAKE) con_ng_defconfig
	echo 'BR2_CON_NG_PUBLIC_RELEASE=y' >> $(OUT)/.config
	$(BR_MAKE) olddefconfig

# KEPT_TOOLS=yes (for `build` and `opengear-build`): a new output tree starts with the finished
# host tools and toolchain of an earlier build of the same inputs at the same path, kept in
# $(KEPT_DIR), and only what goes into the image is compiled; the first use makes and keeps them. The default is
# a full build, tools included: what is installed or published is built that way, and it needs
# nothing else. tools/kept-tools.sh says what is kept, under which name, and how old sets go
# (`make kept-tools-list` shows them). An image built with them has a file images/kept-tools.
KEPT_TOOLS ?= no
KEPT_DIR ?= $(ROOT)/kept-tools
ifeq ($(filter yes no,$(KEPT_TOOLS)),)
$(error KEPT_TOOLS is yes or no, not '$(KEPT_TOOLS)')
endif
kept_env = BR=$(BR) DL=$(DL) KEPT_DIR=$(KEPT_DIR)
# Before and after Buildroot's build in the output tree $(1).
kept_start = $(if $(filter yes,$(KEPT_TOOLS)),$(kept_env) tools/kept-tools.sh use $(1))
kept_note = $(kept_env) tools/kept-tools.sh note $(1)

.PHONY: kept-tools-list
kept-tools-list:
	@$(kept_env) tools/kept-tools.sh list

# Before building:
# - the VM's /tmp is a small RAM disk, so temp files must go under $(ROOT);
# - a full build needs real disk space;
# - the output tree must match the inputs it is about to be built from. Buildroot does
#   not notice changed pins at all, and notices kernel configuration and patch changes
#   only by file timestamp, so tools/build-guard.sh decides: changed pins or changed
#   Buildroot settings stop the build (remove $(OUT) and rebuild), changed kernel inputs
#   clean the kernel tree first.
build:
	$(check_out)@case "$$TMPDIR" in $(ROOT)/*) ;; *) echo "TMPDIR must be under $(ROOT) (it is '$$TMPDIR')" >&2; exit 1 ;; esac
	$(check_disk)
	@state=$$(tools/build-guard.sh $(OUT)) || exit 1; \
	 echo "build inputs: $$state; deployed commit: $$(cat .deployed-commit 2>/dev/null || echo none)"; \
	 if [ "$$state" = kernel-changed ]; then $(BR_MAKE) linux-dirclean; fi
	@tools/build-guard.sh --record $(OUT)
	@$(call kept_start,$(OUT))
	@# This tree's own packages: Buildroot copies their sources once and does not notice a change
	@# (test7 went out with an old web service); once built, each is copied again and rebuilt.
	@# A38 checks the result.
	@for p in con-ng-console con-ng-fpga con-ng-pam con-ng-porttest; do \
	   if ls -d $(OUT)/build/$$p-* > /dev/null 2>&1; then $(BR_MAKE) $$p-rebuild || exit 1; fi; \
	 done
	$(BR_MAKE)
	@$(call kept_note,$(OUT))

# A second kernel, for QEMU's Malta board (QEMU has no Au1500). Check A15 boots the root
# filesystem with it in emulation and logs in, before anything goes on the card. Built once
# per kernel version with the toolchain the main build made.
emu-kernel:
	$(check_out)env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL tools/build-emu-kernel.sh \
		$(DL)/linux/linux-$(LINUX_VERSION).tar.xz $(EMU) $(OUT)/host/bin/mipsel-linux-

# Check the build output against the hardware limits (see tests/test_artifacts.sh).
test: ssh-flood-con-ng
	sh tests/test_artifacts.sh $(OUT)

# Each make's port 22 under a flood of connections that never log in: the images' sshd, with our
# patches, built for this machine, with
# the limits of the unit's sshd_config, in a network namespace of its own; and the device ports'
# SSH, with the make's own ssh-gate. On the build VM, a few minutes each; `test` and `opengear-smoke` run their own.
ssh-flood: ssh-flood-con-ng ssh-flood-opengear-im42xx
ssh-flood-con-ng ssh-flood-opengear-im42xx:
	sh tests/patched-sshd.sh $(DL)/openssh-lean/openssh-10.6p2.tar.gz $(CURDIR)/out/patched-sshd
	python3 -I tests/ssh_flood.py $(@:ssh-flood-%=%) $(CURDIR)/out/patched-sshd
	python3 -I tests/ssh_gate_flood.py $(@:ssh-flood-%=%)

# A break (~B), SysRq and hang-up over SSH end to end on both makes, with our patched sshd and a
# real OpenSSH client, built for this machine (as root by sudo -n, in namespaces of its own).
ssh-signals:
	GO=$${GO:-$(ROOT)/out/host/bin/go} sh tests/test_ssh_signals.sh $(DL)/openssh-lean/openssh-10.6p2.tar.gz

# The DHCP server's leases when the clock jumps: both makes' BusyBox, built for this machine. On the
# build VM, about two minutes.
udhcpd-clock:
	sh tests/test_udhcpd_clock.sh $(DL)/busybox/busybox-1.38.0.tar.bz2

# The defined systems end to end with the image's own programs under qemu-mipsel (a chroot of
# the target tree; as root by sudo -n): tests' SSH servers as legacy and modern devices, the
# web UI, con-attach, a test mothership, the backup, the factory reset (tests/test_systems_e2e.sh).
# About four minutes; after `build`.
systems-e2e:
	$(check_out)sh tests/test_systems_e2e.sh $(OUT)

# The unit's own password over SSH while every TACACS+ or RADIUS server is silent: the
# machine's own sshd with the unit's two configurations, pam_slc.so and con-consoled, built for
# this machine with the image build's Go and PAM headers (as root by sudo -n, in namespaces
# of its own). About four minutes; on the build VM, after `build`.
aaa-sshd:
	$(check_out)cd console && PATH="$(OUT)/host/bin:$$PATH" GOFLAGS=-mod=vendor GOFIPS140=v1.0.0 \
		go build -o $(CURDIR)/out/aaa-sshd/con-consoled ./cmd/con-consoled
	sh tests/test_aaa_sshd.sh $(CURDIR)/out/aaa-sshd/con-consoled $(OUT)/host/*/sysroot/usr/include

# Logins with LDAP through a real sshd (tests/test_ldap_sshd.sh); its programs are this machine's.
ldap-sshd:
	$(check_out)cd console && export PATH="$(OUT)/host/bin:$$PATH" GOFLAGS=-mod=vendor GOFIPS140=v1.0.0 && \
		go build -tags ldap -o $(CURDIR)/out/ldap-sshd/con-consoled ./cmd/con-consoled && \
		go test -c -o $(CURDIR)/out/ldap-sshd/aaa.test ./internal/aaa
	$(MAKE) -s -C console-c BUILD=$(CURDIR)/out/ldap-sshd/c $(CURDIR)/out/ldap-sshd/c/con-aaa-tls
	sh tests/test_ldap_sshd.sh $(CURDIR)/out/ldap-sshd/con-consoled $(CURDIR)/out/ldap-sshd/c/con-aaa-tls $(CURDIR)/out/ldap-sshd/aaa.test $(OUT)/host/*/sysroot/usr/include

# --- The console service (Go, in console/), on a workstation with Go installed. The image
# build has its own (Buildroot's host-go, package con-ng-console). NAME is the user for
# console-passwd, PORT the device port for console-attach.
# FIPS 140 mode with the certified module v1.0.0: the newer module's entropy source holds
# 32 MB and takes 1.5 s on the unit (docs/superpowers/specs/2026-12-03-*console*).
# The workstation's Go with the con-ng crypto/tls patch (TLS 1.3 suites from
# Config.CipherSuites), for the mothership's tests and builds.
PATCHED_GO = $(CURDIR)/out/go-patched/bin/go

go-patched:
	sh tools/go-patched.sh

CONSOLE_GO = cd console && GOFIPS140=v1.0.0 $(PATCHED_GO)
CONSOLE_STATE ?= $(CURDIR)/out/console-state
NAME ?= admin
PORT ?= 1

# The mothership's packages, and pushed and pushkeep (the users it gives units), need ML-DSA, which the frozen FIPS module v1.0.0 lacks (a
# stub), so they are tested by mothership-test with the current module and left out of
# the GOFIPS140=v1.0.0 run.
CONSOLE_PKGS = $$($(PATCHED_GO) list ./... | grep -v -e /internal/mship -e /internal/pushed -e /internal/pushkeep -e /cmd/mothership -e /cmd/con-uplink)

mothership-test: go-patched
	cd console && test -z "$$(gofmt -l internal/mship internal/pushed internal/pushkeep cmd/con-uplink cmd/mothership)"
	cd console && $(PATCHED_GO) vet ./internal/mship/... ./internal/pushed ./internal/pushkeep ./cmd/con-uplink ./cmd/mothership
	cd console && $(PATCHED_GO) test -race ./internal/mship/... ./internal/pushed ./internal/pushkeep ./cmd/con-uplink ./cmd/mothership

# mothership, for an amd64 server: static, in FIPS mode with the current module (go.mod's
# godebug fips140=on; GOFIPS140 unset). Built with Buildroot's patched Go where there is one
# (the build VM, after a build), else with PATCHED_GO. Output: out/mothership/mothership.
HOST_GO = $(OUT)/host/bin/go
MOTHERSHIP_GO = $(if $(wildcard $(HOST_GO)),$(HOST_GO),$(PATCHED_GO))

MOTHERSHIP_VERSION ?= $(shell cat VERSION)

# PROXY=1 puts the programs for the systems reached through a TCP port of the unit (web pages of old
# devices, TLS, TCP) into the image; without them (PROXY= on the command line) the web UI does not
# offer it. On since both units passed the hardware check (2026-12-26).
PROXY ?= 1
export PROXY

# SCREENS says which kinds of screen the unit's program and mothership have the browser's
# files for: any of vnc, rdp and ilo4 (console/internal/webterm/screen). VNC is on since the owner's
# word of 2026-12-27; rdp since it worked with a real Windows 10 on 2026-12-28; there is no viewer for ilo4.
# SCREENS= on the command line builds without any.
SCREENS ?= vnc rdp
export SCREENS

# LDAP=1 puts the login with an LDAP directory, and the SSH keys from there, into the SLC's image; without
# it (LDAP= on the command line) the web UI does not offer it. On since its security review passed
# (2026-12-26); on a unit it is off until an administrator sets it up. (The Opengear's:
# CON_NG_CONSOLE_C_LDAP in its package.)
LDAP ?= 1
export LDAP
SCREEN_TAGS = $(addprefix screen_,$(SCREENS))

mothership-build: $(if $(wildcard $(HOST_GO)),,go-patched)
	mkdir -p out/mothership
	cd console && env -u GOFIPS140 GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(MOTHERSHIP_GO) build \
		-trimpath -tags "$(SCREEN_TAGS)" -ldflags "-s -w -buildid= -X main.version=$(MOTHERSHIP_VERSION)" -o ../out/mothership/mothership ./cmd/mothership

# con-neighbours (LLDP, CDP) on real sockets, in a network namespace: as root by sudo -n, on
# the build VM only. The unit's own program on a MIPS kernel: tests/emu_neighbours.sh.
neighbours-test: go-patched
	mkdir -p out/console
	cd console && CGO_ENABLED=0 GOFIPS140=off $(PATCHED_GO) build -trimpath -ldflags "-s -w" -o ../out/console/con-neighbours ./cmd/con-neighbours
	sh tests/test_neighbours.sh out/console/con-neighbours

# con-announce (LLDP and CDP sent once a minute, on units with too little memory to listen) on real
# sockets, heard by con-neighbours: as neighbours-test.
announce-test: go-patched
	mkdir -p out/console
	cd console && CGO_ENABLED=0 GOFIPS140=off $(PATCHED_GO) build -trimpath -ldflags "-s -w" -o ../out/console/con-neighbours ./cmd/con-neighbours
	$(MAKE) -C console-c build/con-announce
	sh tests/test_announce_net.sh console-c/build/con-announce out/console/con-neighbours

# The whole system on one machine (real mothership, con-uplink and con-consoled -sim, a port's
# terminal through mothership's web). It takes about a minute and a half a run (the unit's
# health interval is 60 s), so neither console-test nor unit runs it. It runs over
# 127.0.0.1, then over ::1 (skipped, with a message, where the host has no ::1).
mothership-e2e: go-patched
	sh tests/test_mothership_e2e.sh
	@if python3 -I -c 'import socket; s = socket.socket(socket.AF_INET6); s.bind(("::1", 0))' 2>/dev/null; then \
		MSHIP_E2E_IPV6=1 sh tests/test_mothership_e2e.sh; \
	else \
		echo "SKIP: the IPv6 run (this host has no ::1)"; \
	fi

# The users that mothership gives a unit, end to end, for both makes, on the build VM as root (sudo
# -n) in namespaces of its own. With PUSHED_OLD_SRC, an older tree, old with new as well.
PUSHED_E2E = $(CURDIR)/out/pushed-e2e
PUSHED_GO = CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=vendor PATH="$(OUT)/host/lib/go/bin:$$PATH"
PUSHED_C = con-consoled con-uplink con-attach con-aaa con-aaa-tls
pushed_build = mkdir -p $(2)/go $(2)/c && cd $(1)/console && $(PUSHED_GO) go build -o $(2)/mothership ./cmd/mothership && \
	$(PUSHED_GO) go build -o $(2)/go/ ./cmd/con-uplink ./cmd/con-attach && GOFIPS140=v1.0.0 $(PUSHED_GO) go build -o $(2)/go/ ./cmd/con-consoled && \
	for p in $(PUSHED_C); do $(MAKE) -C $(1)/console-c BUILD=$(2)/build $(2)/build/$$p && cp $(2)/build/$$p $(2)/c/ || exit 1; done
pushed-users-e2e:
	$(check_out)$(call pushed_build,$(CURDIR),$(PUSHED_E2E))
	inc=$$(ls -d $(OUT)/host/*/sysroot/usr/include | head -n 1); new=$(PUSHED_E2E) old=$(PUSHED_E2E)/old; \
	for m in go c; do sh tests/test_pushed_users_e2e.sh $$m $$new/$$m $$new/mothership "$$inc" || exit 1; done
ifneq ($(PUSHED_OLD_SRC),)
	$(call pushed_build,$(abspath $(PUSHED_OLD_SRC)),$(PUSHED_E2E)/old)
	inc=$$(ls -d $(OUT)/host/*/sysroot/usr/include | head -n 1); new=$(PUSHED_E2E) old=$(PUSHED_E2E)/old; \
	for m in go c; do OLD=unit sh tests/test_pushed_users_e2e.sh $$m $$old/$$m $$new/mothership "$$inc" && \
		OLD=mothership sh tests/test_pushed_users_e2e.sh $$m $$new/$$m $$old/mothership "$$inc" || exit 1; done
endif

console-test: go-patched mothership-test
	cd console && test -z "$$(gofmt -l cmd internal tools)"
	$(CONSOLE_GO) vet $(CONSOLE_PKGS)
	$(CONSOLE_GO) test -race $(CONSOLE_PKGS)
	$(CONSOLE_GO) test -tags screen_vnc,screen_rdp,screen_ilo4 ./internal/webterm/... && $(PATCHED_GO) test -tags screen_vnc,screen_rdp,screen_ilo4 -run TestScreenFrame ./internal/web ./internal/mship/web
	@for p in ssh ssh-keygen; do command -v $$p > /dev/null || echo "missing program: $$p: the tests of the real $$p were skipped (CON_NG_REQUIRE_SSH=1 makes them fail)"; done
	cd console && CGO_ENABLED=0 GOFIPS140=v1.0.0 go test -count=1 -run 'TestNoNewPrivs' -v ./cmd/con-consoled/ | grep -q -- '--- PASS: TestNoNewPrivs'
	@if command -v node > /dev/null; then node --test console/internal/web/jstest/; else echo "node not installed: the page's logic tests were not run"; fi
	@if command -v node > /dev/null; then node --test console/internal/mship/web/jstest/; else echo "node not installed: mothership's page tests were not run"; fi

# The unit's service and con-attach, as the image builds them (con-uplink and mothership need
# ML-DSA, a stub in the FIPS module v1.0.0: see mothership-build).
console-build: go-patched
	mkdir -p out/console
	$(CONSOLE_GO) build -tags "$(SCREEN_TAGS)" -o ../out/console/ ./cmd/con-consoled ./cmd/con-attach

# The state directory holds the users and the TLS key; it is made private.
$(CONSOLE_STATE):
	mkdir -p -m 0700 $(CONSOLE_STATE)

console-passwd: console-build | $(CONSOLE_STATE)
	out/console/con-consoled -state $(CONSOLE_STATE) passwd $(NAME)

console-run: console-build | $(CONSOLE_STATE)
	mkdir -p out/console-logs
	out/console/con-consoled -state $(CONSOLE_STATE) -sim -listen 127.0.0.1:8443 -logs $(CURDIR)/out/console-logs \
		-mothership-socket $(CONSOLE_STATE)/mothership.sock

console-attach: console-build
	out/console/con-attach -socket $(CONSOLE_STATE)/attach.sock $(PORT)

# The installers (installer/VENDOR): each builds beside this build, with its own output
# under $(ROOT)/installer. installer/slc is the one for Lantronix SLCs.
INSTALLER_SLC = TMPDIR=$(ROOT)/installer/tmp $(MAKE) -C installer/slc ROOT=$(ROOT)/installer
installer-slc-config installer-slc-build installer-slc-test installer-slc-host-test:
	@mkdir -p $(ROOT)/installer/tmp
	$(INSTALLER_SLC) $(patsubst installer-slc-%,%,$@)

.PHONY: installer-slc-config installer-slc-build installer-slc-test installer-slc-host-test
.PHONY: go-patched mothership-test mothership-e2e pushed-users-e2e neighbours-test announce-test mothership-build console-test console-build console-passwd console-run console-attach

# The Opengear IM42xx (KS8695P). Its output is under $(OG_OUT) (set above), never $(OUT).
OG_DL  := $(OG_OUT)/dl
OG_KERNEL_TARBALL ?= $(OG_DL)/linux-5.3.18-con-ng-og.tar.xz

# The kernel source from SUSE's public source RPM and our patches (see the script), then
# checked against br-external/board/opengear-im42xx/patches/linux/linux.hash, which
# Buildroot checks too. The tarball is the output tree's own (its patches are the source
# tree's); the RPM, the same for all, is in the shared download cache.
opengear-kernel-src:
	sh tools/opengear/kernel-tree.sh $(DL)/opengear-kernel $(OG_KERNEL_TARBALL)
	@want=$$(awk '$$1 == "sha256" { print $$2 }' br-external/board/opengear-im42xx/patches/linux/linux.hash 2>/dev/null); \
	 got=$$(sha256sum $(OG_KERNEL_TARBALL) | cut -d' ' -f1); \
	 if [ -z "$$want" ]; then echo "no hash in linux.hash yet; this tarball's is $$got"; \
	 elif [ "$$want" != "$$got" ]; then echo "SHA-256 $$got differs from linux.hash ($$want)" >&2; exit 1; \
	 else echo "matches linux.hash"; fi

# The image (con_ng_opengear_defconfig): Buildroot's tree and download cache are the SLC's,
# its output is $(OG_OUT). opengear-build makes $(OG_OUT)/images/image.bin, what U-Boot's
# network recovery boots (header, the system as an XZ initramfs, boot stub and zImage: see
# board/opengear-im42xx/make-imagebin.sh), and leaves $(OG_OUT)/target, which the qemu tests run
# programs from (qemu-arm -L). It needs the kernel tarball (opengear-kernel-src) and loads
# the defconfig again at every run. tools/build-guard.sh keeps the output tree honest as
# for the SLC's build, with the Opengear's board and defconfig.
# (Where the guard says to remove the output tree, keep $(OG_DL): it holds the kernel
# tarball.)
OG_BR_MAKE = env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL $(MAKE) -C $(BR) O=$(OG_OUT) \
	BR2_EXTERNAL=$(CURDIR)/br-external BR2_DL_DIR=$(DL)
OG_GUARD = CON_NG_BOARD=opengear-im42xx CON_NG_DEFCONFIG=con_ng_opengear_defconfig tools/build-guard.sh

opengear-config:
	$(OG_BR_MAKE) con_ng_opengear_defconfig

opengear-build:
	@case "$$TMPDIR" in $(ROOT)/*) ;; *) echo "TMPDIR must be under $(ROOT) (it is '$$TMPDIR')" >&2; exit 1 ;; esac
	$(check_disk)
	@test -s $(OG_KERNEL_TARBALL) || { echo "no $(OG_KERNEL_TARBALL): run make opengear-kernel-src first" >&2; exit 1; }
	@state=$$($(OG_GUARD) $(OG_OUT)) || exit 1; \
	 echo "build inputs: $$state; deployed commit: $$(cat .deployed-commit 2>/dev/null || echo none)"; \
	 if [ "$$state" = kernel-changed ]; then $(OG_BR_MAKE) linux-dirclean; fi
	@# The configuration is always loaded again from the defconfig before the inputs are
	@# recorded: a kernel line of the defconfig changes only the kernel (the guard has just
	@# cleaned it), and an older .config must not be built and recorded as the new one.
	$(OG_BR_MAKE) con_ng_opengear_defconfig
	@$(OG_GUARD) --record $(OG_OUT)
	@$(call kept_start,$(OG_OUT))
	@# This tree's own packages: Buildroot copies their sources once and does not notice a change.
	@for p in con-ng-pam con-ng-console-c; do \
	   if ls -d $(OG_OUT)/build/$$p-* > /dev/null 2>&1; then $(OG_BR_MAKE) $$p-rebuild || exit 1; fi; \
	 done
	$(OG_BR_MAKE)
	@$(call kept_note,$(OG_OUT))

# The Opengear ACM7004-2 (con_ng_acm7000_defconfig): the SLC's software on another board. Its output
# is $(ROOT)/out-NAME-acm for the tree src-NAME, with images/acm7000-ram.img, for a start from RAM.
ACM_OUT := $(ROOT)/out-$(if $(TREE),$(TREE)-)acm
ACM_BR_MAKE = env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL $(MAKE) -C $(BR) O=$(ACM_OUT) \
	BR2_EXTERNAL=$(CURDIR)/br-external BR2_DL_DIR=$(DL)
ACM_GUARD = CON_NG_BOARD=opengear-acm7000 CON_NG_DEFCONFIG=con_ng_acm7000_defconfig tools/build-guard.sh

.PHONY: acm7000-build
acm7000-build:
	@case "$$TMPDIR" in $(ROOT)/*) ;; *) echo "TMPDIR must be under $(ROOT) (it is '$$TMPDIR')" >&2; exit 1 ;; esac
	$(check_disk)
	@state=$$($(ACM_GUARD) $(ACM_OUT)) || exit 1; \
	 echo "build inputs: $$state; deployed commit: $$(cat .deployed-commit 2>/dev/null || echo none)"; \
	 if [ "$$state" = kernel-changed ]; then $(ACM_BR_MAKE) linux-dirclean; fi
	$(ACM_BR_MAKE) con_ng_acm7000_defconfig
	@$(ACM_GUARD) --record $(ACM_OUT)
	@for p in con-ng-console con-ng-pam; do \
	   if ls -d $(ACM_OUT)/build/$$p-* > /dev/null 2>&1; then $(ACM_BR_MAKE) $$p-rebuild || exit 1; fi; \
	 done
	$(ACM_BR_MAKE)

# The console service in C (console-c/): its tests here, with AddressSanitizer and UBSan.
# The image builds it with package/con-ng-console-c.
console-c-check:
	$(MAKE) -C console-c check

# image.bin: its boot stub under qemu-arm, and the image's layout, payload and memory use.
opengear-imagebin:
	sh tests/opengear/test_imagebin.sh $(OG_OUT)

# image.bin's files really started in qemu-system-arm with the unit's memory, from the flash and from
# RAM: all of them there, "/" filled, and an unpacking cut off (QEMU, KERNEL: see the script).
opengear-boot:
	sh tests/opengear/test_boot_image.sh $(OG_OUT)

# The whole image in qemu with the unit's memory, full logs and eight terminals, with and without an
# encrypted UPS (QEMU, KERNEL, GO: see the script).
opengear-ups-memory:
	GO=$${GO:-$(ROOT)/out/host/bin/go} sh tests/opengear/test_ups_memory.sh $(OG_OUT)

# What a trapped signal does to "read" in the image's own BusyBox (qemu-user, a few lines of shell).
opengear-trap-read:
	sh tests/test_trap_read.sh $(OG_OUT)
trap-read:
	sh tests/test_trap_read.sh $(OUT)

# Its programs under qemu-user as an ARMv4T, and no ELF file newer than ARMv4T.
opengear-smoke: ssh-flood-opengear-im42xx
	sh tests/opengear/test_qemu_smoke.sh $(OG_OUT)

# console-c's unit tests, cross-built with the image's compiler, under qemu-user as an ARMv4T.
opengear-units:
	sh tests/opengear/test_units_qemu.sh $(OG_OUT)

# The image's pam_slc.so against console-c's PAM socket server, under qemu-user (as root by
# sudo -n when it can).
opengear-pam:
	sh tests/opengear/test_pam_slc_qemu.sh $(OG_OUT)
	sh tests/opengear/test_console_login.sh $(OG_OUT)

# The console service end to end: the image's con-consoled and con-attach under qemu-user,
# ports on pseudo-terminals, people as their own uids, ssh-gate's cap, lighttpd and the web UI,
# and root's half (network on trial, crypto, restore) in network namespaces of the unit's own
# with eth0 and eth1 as veth pairs (as root by sudo -n).
opengear-e2e:
	sh tests/opengear/test_e2e.sh $(OG_OUT)

# The defined systems end to end with the image's own programs (as systems-e2e, for the
# Opengear's C service; the test's SSH servers are built with the SLC's output tree's Go).
opengear-systems-e2e:
	GO=$${GO:-$(ROOT)/out/host/bin/go} sh tests/test_systems_e2e.sh $(OG_OUT)

# The recovery file server end to end: the image's start scripts and programs in a chroot, a
# loop device as the internal USB drive, TFTP, scp, sftp and web clients (as root by sudo -n).
opengear-recovery-e2e:
	sh tests/opengear/test_recovery_e2e.sh $(OG_OUT)

# What the image's lighttpd does to the web UI's traffic (TLS, static files, the proxy to
# con-consoled's socket, WebSocket upgrades, idle limits, memory), under qemu-user with
# tests/opengear/web_probe.py as the backend; its findings are printed as "fact NAME: VALUE".
opengear-lighttpd:
	sh tests/opengear/test_lighttpd.sh $(OG_OUT)

# console-c's helpers for RADIUS and TACACS+ logins, on this machine (127.0.0.1 only): against
# the Go service's own tests and servers, fuzzed, and through con-consoled itself. GO: the go
# program (tests/opengear/test_aaa_servers.sh does it with FreeRADIUS and tac_plus-ng).
opengear-aaa:
	$(MAKE) -C console-c
	sh tests/opengear/test_aaa_interop.sh console-c/build
	sh tests/opengear/test_aaa_fuzz.sh
	sh tests/opengear/test_aaa_service.sh console-c/build
	sh tests/opengear/test_aaa_logins.sh console-c/build $(OG_OUT)

# console-c's helper and reader for the users that mothership gives, fuzzed on this machine.
opengear-pushed-fuzz:
	sh tests/opengear/test_pushed_fuzz.sh

.PHONY: opengear-aaa opengear-pushed-fuzz opengear-kernel-src opengear-config opengear-build opengear-imagebin opengear-boot opengear-trap-read trap-read opengear-smoke opengear-units opengear-pam opengear-e2e opengear-systems-e2e opengear-recovery-e2e opengear-lighttpd console-c-check
