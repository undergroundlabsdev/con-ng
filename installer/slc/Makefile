# SPDX-License-Identifier: GPL-2.0-only
# The con-ng installer for Lantronix SLCs. Its build runs on the build VM beside con-ng's
# (from the repository root: make installer-slc-build, which tools/vm.sh run starts): the
# same Buildroot release and download cache (read only), its own output.
#
#   make config build    the installer: $(OUT)/images/uImage
#   make test            the host tests (tests/test_*.sh) and the image's limits
include ../../versions.env

ROOT ?= /srv/slc16/installer
OUT  := $(ROOT)/out
DL   := /srv/slc16/dl
BR   := /srv/slc16/buildroot-$(BUILDROOT_VERSION)

BR_MAKE = env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL $(MAKE) -C $(BR) O=$(OUT) \
	BR2_EXTERNAL=$(CURDIR)/br-external:$(CURDIR)/../../br-external BR2_DL_DIR=$(DL)

.PHONY: config build test host-test

config:
	$(BR_MAKE) slc_installer_defconfig

build:
	@case "$$TMPDIR" in $(ROOT)/*) ;; *) echo "TMPDIR must be under $(ROOT) (it is '$$TMPDIR')" >&2; exit 1 ;; esac
	@# This project's own packages: Buildroot copies their sources once and does not notice a
	@# change; once built, each is copied again and rebuilt (as con-ng's build does).
	@for p in slc-verify slc-bootsel; do \
	   if ls -d $(OUT)/build/$$p-* > /dev/null 2>&1; then $(BR_MAKE) $$p-rebuild || exit 1; fi; \
	 done
	$(BR_MAKE)

host-test:
	@for t in tests/test_*.sh; do sh "$$t" || exit 1; done

# The installer must fit the smallest stock kernel partition: 6 MiB (128 MB cards).
test: host-test
	@s=$$(wc -c < $(OUT)/images/uImage); echo "uImage $$s bytes"; \
	 [ $$s -le 6291456 ] || { echo "too big for a 6 MiB kernel partition" >&2; exit 1; }
