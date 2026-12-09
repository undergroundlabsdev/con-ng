# con-ng build entry point. Runs on the build VM: see tools/vm.sh.
#
#   make all    everything: unit tests, fetch, configure, build, artifact checks
#
# Output: $(OUT)/images/uImage (kernel with built-in root filesystem, for partition 6)
#         $(OUT)/images/rootfs.ext2 (root filesystem, for partition 5)

# Pinned versions and hashes (written by `make select-versions`).
include versions.env

ROOT ?= /srv/slc16
OUT  := $(ROOT)/out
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

.PHONY: all selftest selftest-slow select-versions unit fetch config build emu-kernel test

all: unit fetch config build emu-kernel test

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
	sh tests/test_unpack_tarball.sh
	sh tests/test_x15_cmdline.sh
	sh tests/test_x15_tlb.sh
	sh tests/test_x15_handover.sh
	sh tests/test_x15_bootrec.sh
	sh tests/test_x15_jtag.sh
	sh tests/test_x15_serial.sh
	sh tests/test_fpga_jam.sh
	sh tests/test_fpga_jtag.sh
	sh tests/test_fpga_cli.sh
	sh tests/test_fpga_load.sh
	sh tests/test_console_state.sh
	sh tests/test_s70console.sh
	sh tests/test_console_sync.sh
	sh tests/test_console_net.sh
	sh tests/test_ntp_hook.sh
	sh tests/test_con_ng_reset.sh
	sh tests/test_con_ng_logcard.sh
	sh tests/test_ssh_gate.sh
	sh tests/test_porttest.sh
	sh tests/test_choose_root.sh
	sh tests/test_ram_once.sh
	sh tests/test_con_ng_update.sh
	sh tests/test_boot_confirm.sh
	sh tests/test_s50sshd.sh
	sh tests/test_card_write.sh
	python3 -I tests/test_check_boot_log.py
	sh tests/test_check_phase2.sh
	sh tests/test_check_phase3.sh
	sh tests/test_check_phase4.sh
	sh tests/test_check_console.sh
	sh tests/test_slc_push.sh
	python3 -I tests/test_kexec_dtb.py
	sh tests/test_acme_hook.sh
	sh tests/test_card_image_write.sh
	sh tests/test_card_layout.sh
	sh tests/test_net_import.sh
	sh tests/test_ports_shell.sh
	sh tests/test_ramnet.sh
	sh tests/test_con_settings.sh
	sh tests/test_con_mothership.sh
	sh tests/test_x15_panel.sh
	sh tests/test_x15_info.sh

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
# unit's own copy in).
STOCK_JAM := br-external/board/con-ng/rootfs-overlay/usr/share/con-ng/fpga/multi1_rev1.jam

config:
	$(BR_MAKE) con_ng_defconfig
	@if [ ! -f $(STOCK_JAM) ]; then \
	   echo "no stock FPGA design file in this tree: configuring a public release"; \
	   echo 'BR2_CON_NG_PUBLIC_RELEASE=y' >> $(OUT)/.config && $(BR_MAKE) olddefconfig; \
	 fi

# The same, as a public release (no stock FPGA design file, no development key).
config-release:
	$(BR_MAKE) con_ng_defconfig
	echo 'BR2_CON_NG_PUBLIC_RELEASE=y' >> $(OUT)/.config
	$(BR_MAKE) olddefconfig

# Before building:
# - the VM's /tmp is a small RAM disk, so temp files must go under $(ROOT);
# - a full build needs real disk space;
# - the output tree must match the inputs it is about to be built from. Buildroot does
#   not notice changed pins at all, and notices kernel configuration and patch changes
#   only by file timestamp, so tools/build-guard.sh decides: changed pins or changed
#   Buildroot settings stop the build (remove $(OUT) and rebuild), changed kernel inputs
#   clean the kernel tree first.
build:
	@case "$$TMPDIR" in $(ROOT)/*) ;; *) echo "TMPDIR must be under $(ROOT) (it is '$$TMPDIR')" >&2; exit 1 ;; esac
	$(check_disk)
	@state=$$(tools/build-guard.sh $(OUT)) || exit 1; \
	 echo "build inputs: $$state; deployed commit: $$(cat .deployed-commit 2>/dev/null || echo none)"; \
	 if [ "$$state" = kernel-changed ]; then $(BR_MAKE) linux-dirclean; fi
	@tools/build-guard.sh --record $(OUT)
	@# This tree's own packages: Buildroot copies their sources once and does not notice a change
	@# (test7 went out with an old web service); once built, each is copied again and rebuilt.
	@# A38 checks the result.
	@for p in con-ng-console con-ng-fpga con-ng-pam con-ng-porttest; do \
	   if ls -d $(OUT)/build/$$p-* > /dev/null 2>&1; then $(BR_MAKE) $$p-rebuild || exit 1; fi; \
	 done
	$(BR_MAKE)

# A second kernel, for QEMU's Malta board (QEMU has no Au1500). Check A15 boots the root
# filesystem with it in emulation and logs in, before anything goes on the card. Built once
# per kernel version with the toolchain the main build made.
emu-kernel:
	env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL tools/build-emu-kernel.sh \
		$(DL)/linux/linux-$(LINUX_VERSION).tar.xz $(EMU) $(OUT)/host/bin/mipsel-linux-

# Check the build output against the hardware limits (see tests/test_artifacts.sh).
test:
	sh tests/test_artifacts.sh $(OUT)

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

# The mothership's packages need ML-DSA, which the frozen FIPS module v1.0.0 lacks (a
# stub), so they are tested by mothership-test with the current module and left out of
# the GOFIPS140=v1.0.0 run.
CONSOLE_PKGS = $$($(PATCHED_GO) list ./... | grep -v -e /internal/mship -e /cmd/mothership -e /cmd/con-uplink)

mothership-test: go-patched
	cd console && test -z "$$(gofmt -l internal/mship cmd/con-uplink cmd/mothership)"
	cd console && $(PATCHED_GO) vet ./internal/mship/... ./cmd/con-uplink ./cmd/mothership
	cd console && $(PATCHED_GO) test -race ./internal/mship/... ./cmd/con-uplink ./cmd/mothership

# mothership, for an amd64 server: static, in FIPS mode with the current module (go.mod's
# godebug fips140=on; GOFIPS140 unset). Built with Buildroot's patched Go where there is one
# (the build VM, after a build), else with PATCHED_GO. Output: out/mothership/mothership.
HOST_GO = $(OUT)/host/bin/go
MOTHERSHIP_GO = $(if $(wildcard $(HOST_GO)),$(HOST_GO),$(PATCHED_GO))

mothership-build: $(if $(wildcard $(HOST_GO)),,go-patched)
	mkdir -p out/mothership
	cd console && env -u GOFIPS140 GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(MOTHERSHIP_GO) build \
		-trimpath -ldflags "-s -w -buildid=" -o ../out/mothership/mothership ./cmd/mothership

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

console-test: go-patched mothership-test
	cd console && test -z "$$(gofmt -l cmd internal tools)"
	$(CONSOLE_GO) vet $(CONSOLE_PKGS)
	$(CONSOLE_GO) test -race $(CONSOLE_PKGS)
	cd console && CGO_ENABLED=0 GOFIPS140=v1.0.0 go test -count=1 -run 'TestNoNewPrivs' -v ./cmd/con-consoled/ | grep -q -- '--- PASS: TestNoNewPrivs'
	@if command -v node > /dev/null; then node --test console/internal/web/jstest/; else echo "node not installed: the page's logic tests were not run"; fi
	@if command -v node > /dev/null; then node --test console/internal/mship/web/jstest/; else echo "node not installed: mothership's page tests were not run"; fi

# The unit's service and con-attach, as the image builds them (con-uplink and mothership need
# ML-DSA, a stub in the FIPS module v1.0.0: see mothership-build).
console-build: go-patched
	mkdir -p out/console
	$(CONSOLE_GO) build -o ../out/console/ ./cmd/con-consoled ./cmd/con-attach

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

.PHONY: go-patched mothership-test mothership-e2e mothership-build console-test console-build console-passwd console-run console-attach
