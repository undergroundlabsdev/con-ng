<img src="console/internal/web/static/logo.svg" width="120" alt="con-ng logo: an alien rising out of a bin that wears a terminal prompt">

# con-ng (release candidate)

Replacement firmware for old console servers: a maintained system instead of the landfill. It runs on

- the **Lantronix SLC and SLB** models with the X15 main board, and
- the **Opengear IM4200** series (new in 1.0.0-rc1).

It gives a web UI with a terminal on each serial port, SSH to the ports, port logs and alerts, users with
rights for each port, RADIUS and TACACS+, up to 16 devices on the network reached by SSH or Telnet and used as
ports (old SSH algorithms included, per device), USB serial adapters as ports, a store of recovery files
(TFTP, scp, sftp), and an optional central server (mothership) for many units.
Website: <https://undergroundlabs.dev/con-ng/>.

| Document | |
|---|---|
| [What each make has](docs/features.md) | the feature table |
| [Release notes](docs/release-notes.md) | what is new, and what to know before an update |
| [Install on a Lantronix SLC](installer/slc/README.md) | |
| [Install on an Opengear IM4200](installer/opengear/README.md) | with the way back |
| [User guide](docs/user-guide.md) | for both makes |
| [Install a mothership](docs/mothership-install.md) | |

Not affiliated with Lantronix or Opengear. SLC is a trademark of Lantronix, Inc.; Opengear is a trademark of its owner.

## Hardware

**Lantronix**

- **Tested:** one SLC16 (16 ports, the X15 main board with an Au1500), on its 256 MB
  dual-bank card.
- **Expected to work, not tested:** the other SLCs on the same board, SLC8, SLC32 and
  SLC48. con-ng finds their I/O boards at each start and numbers the ports on from one
  board to the next. On such a unit, keep a copy of its card first, and report what
  `slc-fpga id` and the boot line `fpga: loaded ...` say.
- Other Lantronix models are different hardware and are not handled.

**Opengear**

- **Tested:** one IM4248-2-DAC-X2 (48 ports).
- **Not tested:** the other IM4200 models.

The unit's own boot loader is used as it is and never written, on both makes.

## Release candidate

This works on the maker's own units. Known limits:

- Tested on one unit of each make only. The [feature table](docs/features.md) marks what has not yet been tried on hardware.
- SLC: the 512 MB card has been rehearsed in software, not on a real unit.
- IPv6: the SLC's link to mothership has run over IPv6 on the hardware; the rest (the
  web UI, SSH and the network settings over IPv6) is tested in software only.
- There has been no independent security review.
- mothership is not yet hardened for direct exposure to the Internet: keep it on a
  management network or behind a VPN.

## Installing

Use the guide for your hardware. They are in `installer/`, one directory a vendor.

### Opengear IM4200

[`installer/opengear`](installer/opengear/README.md): con-ng is started over the network once, from memory,
and then writes itself to the flash. **Save the factory system first**, as the guide says: it is the only way back.
The image is with each release from 1.0.0-rc1 on; you can also build it (below).

### Lantronix SLC

[`installer/slc`](installer/slc/README.md): it is loaded through the stock firmware's own update, checks the unit, and writes con-ng into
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

## The FPGA design is not included (SLC)

The SLC's serial ports are in an FPGA that is given its design at every start. The design is
Lantronix's, so it is not in this repository and not in any public image. The installer
copies each unit's own file from its stock firmware onto the settings partition
(`fpga/`); the unit loads it
from there (`/usr/lib/con-ng/fpga-load`). Without it the unit still starts, but the serial
ports do not work.

## Building

The image is built with Buildroot on a Debian 13 machine, normally a VM (about 20 GB free
under `/srv/slc16`; the packages are in `tools/vm-packages.txt`):

    export CON_NG_VM=user@build-vm      # or put it in local/site.env (not in git)
    tools/vm.sh sync                     # copy the committed tree to /srv/slc16/src
    tools/vm.sh run all                  # unit tests, Buildroot, the image checks
    tools/vm.sh wait all; tools/vm.sh tail all

`tools/vm.sh sync` replaces `/srv/slc16/src` only from `main` (or a commit already in
`origin/main`); work on another branch deploys to a tree of its own with
`CON_NG_VM_SRC=/srv/slc16/src-NAME`, whose runs keep their files in `/srv/slc16/log/src-NAME`.

On the VM itself it is `make all` in the tree. The output is in `/srv/slc16/out/images`:
`uImage-uncompressed` (kernel with the system built in, for a kernel partition) and
`rootfs.squashfs` (the system, a SquashFS image for a system partition) and `con-update`
(the unit's update program, published beside a release for units of an older one). Without the FPGA design file in the
tree, `make config` makes a public release (`BR2_CON_NG_PUBLIC_RELEASE`), which leaves it
out by design. Kernel and Buildroot versions are pinned, with their hashes, in
`versions.env`.

The Opengear IM4248 build (`make opengear-kernel-src`, then `make opengear-build`, with
`CON_NG_VM_SRC=/srv/slc16/src-opengear`; design in
`docs/superpowers/specs/2026-12-12-opengear-im4248-design.md`) puts its output in
`/srv/slc16/out-opengear` (for a tree `src-NAME`: `out-NAME-og`); `images/image.bin` there is
what is started over the network and written to the flash. `make opengear-kernel-src` makes the
kernel source in that directory's `dl`, where `con_ng_opengear_defconfig` takes it from. The compiler
cache is `/srv/slc16/ccache`: another machine needs that path, or that line changed. The
Opengear's console service is in C (`console-c/`, `make console-c-check`).

For trial images, `KEPT_TOOLS=yes` (`make config build KEPT_TOOLS=yes`,
`make opengear-build KEPT_TOOLS=yes`) keeps the finished compiler and host tools in
`/srv/slc16/kept-tools` and starts the next new output tree at the same path with them, as long
as nothing they are made of has changed (`tools/kept-tools.sh`). Without it a build makes
everything itself; images to install or publish are built that way.

The console service and mothership (Go, in `console/`) are tested on a workstation with Go
and, for the page tests, Node: `make console-test`. `make console-run` runs the service
against 16 simulated ports (see `console/README.md`). `tests/` has the shell and C tests that
`make unit` runs.

Design notes are in `docs/superpowers/specs/`.

## Licence and source

con-ng is GPL-2.0-only (`LICENSE`), with the permission to link it with OpenSSL and to pass on the
result (`LICENSE.OpenSSL-exception`). The kernel drivers in
`br-external/board/con-ng/linux-overlay/` are GPL-2.0-or-later, as their headers say. The
vendored code keeps its own licence: the Go modules in `console/vendor/` (BSD-3-Clause,
ISC, MPL-2.0) xterm.js in `console/internal/webterm/term/vendor/` (MIT), and noVNC in
`console/internal/webterm/screen/src/vendor/` (MPL-2.0; its pako, MIT). noVNC's source is at the
version and address that the README there names; `tools/build-novnc.sh` makes the file from it,
with our changes in `tools/novnc-limits.patch`. It is in an image
unless that was built without it (`SCREENS=`).
The Remote Desktop viewer in `console/internal/webterm/screen/src/vendor/ironrdp/` is a small program of con-ng's
(`tools/ironrdp/src`, GPL-2.0-only) on the libraries of [IronRDP](https://github.com/Devolutions/IronRDP) by Devolutions
(MIT or Apache-2.0, taken under MIT). The licence texts of all libraries in it are in `LICENCES.txt` there;
`tools/ironrdp/build.sh` makes the file from the published versions, with one patch of ours.
The iLO 4 console in `console-c/ilo4/` was written from ServerRemote's description of the protocol
(MIT, `console-c/ilo4/LICENSE.ServerRemote`), not from its code. No image offers it yet. One limit to
know: if the iLO's answer to the login is lost (the connection breaks, or no answer comes in 40 s),
the iLO may have opened a session that con-ng cannot end, because the session's key was in that
answer. It then says "session may be left"; the session stays until the iLO ends it by itself.

A released image is made from this repository at the commit the release names (also written
in the image, `/etc/con-ng-root`) and from Buildroot and its packages (Linux, BusyBox,
OpenSSH and others) at the versions `versions.env` and the Buildroot configuration name.
Buildroot's `make legal-info` collects that source with each package's licence; it is offered
from the same place as the images.
