# What Buildroot itself says about the tools and the toolchain of a configuration, for
# tools/kept-tools.sh, which adds this file to Buildroot's own make (--eval include).
#
# con-ng-kept prints:
#   KEPT NAME     each package that is kept: every host package, the toolchain, the skeleton,
#                 and all they depend on
#   IMAGE NAME    each package that is not: it goes into the image and is always built
#   PKGDIR DIR    the package directory of each kept package
#   VAR NAME=...  the value of each variable of the kept packages, and of the flags they share.
#                 (Which packages depend on one, *RDEPENDENCIES*, says nothing about it.)
con-ng-kept-seed = $(filter host-%,$(PACKAGES)) toolchain \
	$(foreach p,$(PACKAGES),$(filter host-%,$($(call UPPERCASE,$(p))_FINAL_RECURSIVE_DEPENDENCIES)))
con-ng-kept-list = $(sort $(foreach p,$(sort $(con-ng-kept-seed)),$(p) $($(call UPPERCASE,$(p))_FINAL_RECURSIVE_DEPENDENCIES)))
con-ng-kept-print = $(foreach v,$(sort $(filter-out %RDEPENDENCIES %RDEPENDENCIES__X,$(filter $(1),$(.VARIABLES)))),$(info VAR $(v)=$($(v))))

.PHONY: con-ng-kept
con-ng-kept:
	@:
	$(eval con-ng-kept-names := $(con-ng-kept-list))
	$(foreach p,$(con-ng-kept-names),$(info KEPT $(p)))
	$(foreach p,$(filter-out $(con-ng-kept-names),$(sort $(PACKAGES) \
		$(foreach q,$(PACKAGES),$($(call UPPERCASE,$(q))_FINAL_RECURSIVE_DEPENDENCIES)))),$(info IMAGE $(p)))
	$(foreach p,$(con-ng-kept-names),$(info PKGDIR $($(call UPPERCASE,$(p))_PKGDIR)))
	$(call con-ng-kept-print,$(foreach p,$(con-ng-kept-names),$(call UPPERCASE,$(p))_%) \
		HOSTCC% HOSTCXX% HOSTCPP HOSTLD HOSTAR HOSTAS HOSTARCH HOST_CFLAGS HOST_CXXFLAGS HOST_CPPFLAGS HOST_LDFLAGS \
		TARGET_CFLAGS TARGET_CXXFLAGS TARGET_CPPFLAGS TARGET_LDFLAGS TARGET_ABI TARGET_OPTIMIZATION \
		TARGET_DEBUGGING TARGET_HARDENED GNU_TARGET_NAME GNU_HOST_NAME ARCH KERNEL_ARCH \
		GCC_% BINUTILS_%)
