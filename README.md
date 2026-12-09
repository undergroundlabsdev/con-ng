<img src="console/internal/web/static/logo.svg" width="120" alt="con-ng logo: an alien rising out of a bin that wears a terminal prompt">

# con-ng (preview)

Replacement firmware for Lantronix SLC console servers: a current Linux system on the unit's
own CF card, a web UI with a terminal on each serial port, SSH to the ports, the unit's own
commands, the front panel, a log card, and an optional central server (mothership) for many
units. Website: <https://undergroundlabs.dev/con-ng/>.

Not affiliated with Lantronix. SLC is a trademark of Lantronix, Inc.

## Hardware

- **Tested:** one SLC16 (16 ports, the X15 main board with an Au1500), on its 256 MB
  dual-bank card.
- **Expected to work, not tested:** the other SLCs on the same board, SLC8, SLC32 and
  SLC48. con-ng finds their I/O boards at each start and numbers the ports on from one
  board to the next. On such a unit, keep a copy of its card first, and report what
  `slc-fpga id` and the boot line `fpga: loaded ...` say.
- Other Lantronix models are different hardware and are not handled.

The boot loader in the unit's flash (Lantronix's) is used as it is and never written.

## Preview

This works on the maker's own unit. Known limits:

- Tested on one unit only.
- The 512 MB card has been rehearsed in software, not on a real unit.
- IPv6: the unit's link to mothership has run over IPv6 on the hardware; the rest (the
  web UI, SSH and the network settings over IPv6) is tested in software only.
- There has been no independent security review.
- mothership is not yet hardened for direct exposure to the Internet: keep it on a
  management network or behind a VPN.

## Installing

Use the installer, [con-ng-slc-installer](https://github.com/undergroundlabsdev/con-ng-slc-installer):
it is loaded through the stock firmware's own update, checks the unit, and writes con-ng into
both banks of the card without taking it out. Releases are signed and come from
`https://downloads.undergroundlabs.dev/`. See the website for the steps.

**There is no back-out plan.** Installing con-ng replaces the stock Lantronix firmware in
**both** banks of the internal CF card. There is no uninstall: con-ng keeps no copy of the
stock firmware, and this project does not distribute it. The only ways back to stock are the
original card, an image of it that you made yourself, or an old archived Lantronix CF image
found elsewhere (which may not match your model or hardware revision).

**Before installing, make an image of the internal CF card.** Switch the unit off, take the
card out, and copy all of it on a PC with a card reader (check the device name with `lsblk`
first: `dd` overwrites whatever it is given):

```
sudo dd if=/dev/sdX of=slc-internal-cf.img bs=1M status=progress
sha256sum slc-internal-cf.img
```

Keep the image, and better still the original card, somewhere safe.

**Three ways back to stock**, all of which need that saved image:

1. **Write the image back.** Switch the unit off, take the card out, and write the image to
   it in a card reader (`sudo dd if=slc-internal-cf.img of=/dev/sdX bs=1M conv=fsync`). Put it
   back and start the unit.
2. **A spare card.** Write the saved image to a second CF card and keep it ready; to go back,
   switch off and swap the cards. Use a genuine card of the same size from a known brand: the
   SLC's boot loader does not start from every card, and counterfeit CF cards are common, at
   512 MB in particular.
3. **The boot loader's `imagecopy`.** The SLC's stock boot loader can rewrite the internal
   card from a USB stick or PC-card, without opening the unit: interrupt the boot loader,
   `su admin`, and run `imagecopy`. This is the boot loader's own feature (it needs the boot
   loader's admin password) and is **not yet tested by this project** &mdash; try it before you
   rely on it, and keep method 1 or 2 as your real way back.

How to use the unit afterwards is in [docs/user-guide.md](docs/user-guide.md).

## The FPGA design is not included

The serial ports are in an FPGA that is given its design at every start. The design is
Lantronix's, so it is not in this repository and not in any public image. The installer
copies each unit's own file from its stock firmware into both banks
(`/usr/share/con-ng/fpga/`) and onto the settings partition (`fpga/`); the unit loads it
from there (`/usr/lib/con-ng/fpga-load`). Without it the unit still starts, but the serial
ports do not work.

## Building

The image is built with Buildroot on a Debian 13 machine, normally a VM (about 20 GB free
under `/srv/slc16`; the packages are in `tools/vm-packages.txt`):

    export CON_NG_VM=user@build-vm      # or put it in local/site.env (not in git)
    tools/vm.sh sync                     # copy the committed tree to /srv/slc16/src
    tools/vm.sh run all                  # unit tests, Buildroot, the image checks
    tools/vm.sh wait all; tools/vm.sh tail all

On the VM itself it is `make all` in the tree. The output is in `/srv/slc16/out/images`:
`uImage-uncompressed` (kernel with the system built in, for a kernel partition) and
`rootfs.ext2` (the system, for a system partition). Without the FPGA design file in the
tree, `make config` makes a public release (`BR2_CON_NG_PUBLIC_RELEASE`), which leaves it
out by design. Kernel and Buildroot versions are pinned, with their hashes, in
`versions.env`.

The console service and mothership (Go, in `console/`) are tested on a workstation with Go
and, for the page tests, Node: `make console-test`. `make console-run` runs the service
against 16 simulated ports (see `console/README.md`). `tests/` has the shell and C tests that
`make unit` runs.

Design notes are in `docs/superpowers/specs/`.

## Licence and source

con-ng is GPL-2.0-only (`LICENSE`). The kernel drivers in
`br-external/board/con-ng/linux-overlay/` are GPL-2.0-or-later, as their headers say. The
vendored code keeps its own licence: the Go modules in `console/vendor/` (BSD-3-Clause,
ISC, MPL-2.0) and xterm.js in `console/internal/webterm/term/vendor/` (MIT).

A released image is made from this repository at the commit the release names (also written
in the image, `/etc/con-ng-root`) and from Buildroot and its packages (Linux, BusyBox,
OpenSSH and others) at the versions `versions.env` and the Buildroot configuration name.
Buildroot's `make legal-info` collects that source with each package's licence; it is offered
from the same place as the images.
