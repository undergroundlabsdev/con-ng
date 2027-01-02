<img src="console/internal/web/static/logo.svg" width="120" alt="con-ng logo: an alien rising out of a bin that wears a terminal prompt">

# con-ng (release candidate)

Replacement firmware for old console servers: a maintained system instead of the landfill. It runs on

- the **Lantronix SLC** models with the X15 main board, and the **SLB** models with it (untested),
- the **Opengear IM4200** series (new in 1.0.0-rc1), and
- the **Opengear ACM7004-2** (new in 1.0.1-rc1).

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
| [Install on an Opengear ACM7004-2](installer/opengear/ACM7004-2.md) | with the way back |
| [User guide](docs/user-guide.md) | for all three |
| [Where to type the commands](docs/commands-on-your-pc.md) | your PC (Linux, Mac, Windows), the unit, its boot loader |
| [Install a mothership](docs/mothership-install.md) | |

Not affiliated with Lantronix or Opengear. SLC is a trademark of Lantronix, Inc.; Opengear is a trademark of its owner.

## Features

"Yes" means that con-ng has it on that unit. Not everything has been tried on each unit's hardware yet: the
[full feature table](docs/features.md) marks with a star what is tested in software only, and has the details. The IM4200 has only 64 MB of memory, so it runs
a low-RAM version of con-ng, and a few features have not been added to that yet.

| | Lantronix SLC / SLB (SLB untested) | Opengear IM4200 | Opengear ACM7004-2 |
|---|---|---|---|
| **SERIAL PORTS** | | | |
| Web terminal; several people on a port; watch only | Yes | Yes | Yes |
| SSH straight to each port | Yes | Yes | Yes |
| Break, SysRq and hang-up, from the web and by SSH | Yes | Yes | Yes |
| Find a port's speed by itself | Yes | Yes | Yes |
| Port logs, with search | On a log card | On the internal USB drive | On a USB drive |
| Alerts for texts a device sends, and what the port showed then | Yes | Yes | Yes |
| Everything a port shows, sent on to a syslog server | Yes | Not yet (low-RAM version) | Yes |
| **MORE THAN SERIAL PORTS** | | | |
| USB serial adapters as ports (up to 16) | Models with USB sockets | Yes | Yes |
| Devices on the network as ports, by SSH or Telnet (up to 16) | Yes | Yes | Yes |
| VNC and Remote Desktop in the browser | With 96 MB of memory or more | No (low RAM) | Yes |
| Recovery store: firmware files for other devices by TFTP, scp, sftp | Yes | Yes | Yes |
| **PEOPLE AND SECURITY** | | | |
| Users with rights for each port (watch, use, manage) | Yes | Yes | Yes |
| RADIUS and TACACS+ | Yes | Yes | Yes |
| Rights from the login server | Yes | Not yet (low-RAM version) | Yes |
| Password rules, login notice, activity record | Yes | Yes | Yes |
| Choice of TLS and SSH algorithms | Yes | Yes | Yes |
| Saved logins encrypted with the unit's own master key | Yes | Yes | Yes |
| Web certificate renewed by acme.sh | Yes | Yes | Yes |
| **NETWORK** | | | |
| Two network sockets, IPv4 and IPv6, DHCP or fixed address | Yes | Yes | Yes |
| A network change that nobody confirms is undone | Yes | Yes | Yes |
| Static routes; DHCP server on eth1 | Yes | Yes | Yes |
| Ethernet bonding (Failover, LACP) | Not yet (needs a trial on hardware) | Not yet (needs a check of its network switch) | Yes |
| Neighbours (LLDP, CDP) | Yes (under 128 MB of RAM: sends only) | Sends only (low RAM) | Yes |
| Syslog server for the unit's own log | Yes | Yes | Yes |
| SNMPv3 traps | Yes | Not yet (low-RAM version) | Yes |
| **THE UNIT ITSELF** | | | |
| Update from the web UI or by command | Yes | Yes | Yes |
| A second system to fall back on | The other bank of the card | On the internal USB drive | A second copy in the flash |
| The original firmware is kept in the unit | No (replaced; keep the card or a copy) | No (replaced; keep a copy) | Yes, beside con-ng |
| Backup and restore of the settings; copies on a server | Yes | Yes | Yes |
| Restart and safe shutdown from the web UI or by command | Yes | Yes | Yes |
| Factory reset at the unit | Front panel | Erase button | Erase button |
| A UPS over the network (NUT) | Yes | Yes | Yes |
| Temperature | Yes | No (no sensor found) | Yes |
| **MANY UNITS** | | | |
| Link to a mothership: ports, alerts and health in one place | Yes | Yes | Yes |
| Users, updates and restarts from mothership (each off until the unit allows it) | Yes | Yes | Yes |

## Hardware

**Lantronix**

- **Tested:** one SLC16 (16 ports, the X15 main board with an Au1500), on its 256 MB
  dual-bank card.
- **Expected to work, not tested:** the other SLCs on the same board, SLC8, SLC32 and
  SLC48. con-ng finds their I/O boards at each start and numbers the ports on from one
  board to the next. On such a unit, keep a copy of its card first, and report what
  `slc-fpga id` and the boot line `fpga: loaded ...` say.
- **Untested:** the SLB models with the X15 main board. con-ng is written to know the SLB882's board,
  but has never run on an SLB, and it has no control of an SLB's power outlets. Keep a copy of its card first.
- Other Lantronix models are different hardware and are not handled.

**Opengear**

- **Tested:** one IM4248-2-DAC-X2 (48 ports).
- **Tested:** one ACM7004-2-LMV (4 ports). See [below](#the-opengear-acm7004-2).
- **Not tested:** the other IM4200 and ACM7000 models.

**What is inside**, read from the three units con-ng is tested on. Other models and ages can differ.

| | Lantronix SLC16 | Opengear IM4248-2-DAC-X2 | Opengear ACM7004-2-LMV |
|---|---|---|---|
| Processor | AMD Alchemy Au1500 (MIPS32), 396 MHz | Micrel KS8695P (ARM922T, ARMv4T), 166 MHz | Marvell Armada 370 (ARMv7), one core |
| Memory (RAM) | 128 MB | 64 MB | 256 MB |
| Flash on the board | 4 MB, for the boot loader | 16 MB, for the boot loader, con-ng and its settings | 32 MB for the boot loader and the factory image, and 4 GB for the systems and settings |
| System storage | CompactFlash card inside, 256 MB | The flash on the board | The flash on the board |
| Storage inside for logs | None: a card in a PC card slot | USB drive inside, 16 GB | None: a USB drive in a socket |
| Serial ports | 16, RJ45, on an I/O board with an FPGA | 48, RJ45, on six 8-port PCI chips (Exar) | 4, RJ45, on one PCI Express chip (Exar) |
| Network | 2 sockets, 10/100 Mbit/s | 2 sockets, 10/100 Mbit/s | 2 sockets, 10/100/1000 Mbit/s |
| USB sockets | None (the SLC models with part numbers ending in 49-97 have 2, USB 1.1) | 3: two USB 2.0, one USB 1.1 | 4, USB 2.0 |
| PC card (PCMCIA/CardBus) slots | 2, on a TI PCI1520 | None | None |
| Modem | None built in | V.92 telephone modem (con-ng does not use it) | Cellular, Sierra MC7354 (con-ng does not use it) |
| Display and keys | Front panel display with keys | None | None |
| Button and lights | No button | Erase button, 2 lights | Erase button, 8 lights |
| Temperature sensor | Yes | None found | Yes (LM75) |
| Clock chip (RTC) | Yes | Yes | Yes |
| Encryption in hardware | None | None | Yes (Marvell CESA) |

The unit's own boot loader is used as it is and never written, on all of them.

### The Opengear ACM7004-2

It runs the same software as the SLC (the IM4200 has a console service of its own, in C, for its small memory), so it
has nearly everything the SLC has; the [feature table](docs/features.md) has a column for it. What is particular to it:

| | |
|---|---|
| Hardware | Marvell Armada 370, 256 MB of memory; 4 serial ports, 2 network sockets, 4 USB sockets |
| Serial ports | All four are for devices, port 1 too. It can be made the unit's own console (`con-port1 console`) |
| Network | eth0 and eth1 apart, or as one (Ethernet bonding: Failover or LACP); off unless set |
| con-ng in the flash | Two copies. An update writes the one that does not run, from the web UI or by command, and after three bad starts in a row the unit goes back to the other |
| The factory system | Stays in the flash, under another name, with its settings |
| Port logs, recovery store | On a USB drive of 256 MB or more that you put into one of its sockets and prepare once (`con-logcard format`). Without one the ports are not logged, and there is no recovery store |
| Settings | In the flash, with a second copy there, and more copies on the USB drive |
| Erase button | A press, then a press held for 10 seconds: factory reset of con-ng's settings |
| Lights | Power, Heartbeat, Serial (bytes to or from a device), Service (the link to a mothership) |
| Not used | The cellular modem of the models that have one |

**Tried on the real unit:** the install, starts after a power cut, updates by command, serial port 1 as the console on a real cable,
port logs and the recovery store (TFTP) on a USB drive, the master key, the link to a mothership.
**Not yet:** going back to the factory system, the update from the web UI, a factory reset with the button, and bonding with two cables.

## Release candidate

This works on the maker's own units. Known limits:

- Tested on one unit of each model only. The [feature table](docs/features.md) marks what has not yet been tried on hardware.
- SLC: the 512 MB card has been rehearsed in software, not on a real unit.
- IPv6: the SLC's link to mothership has run over IPv6 on the hardware; the rest (the
  web UI, SSH and the network settings over IPv6) is tested in software only.
- There has been no independent security review.
- mothership is not yet hardened for direct exposure to the Internet: keep it on a
  management network or behind a VPN.

## Installing

Use the guide for your hardware. They are in `installer/`, one directory a vendor.

**Where the commands go:** each one is marked *on your PC* (with Linux, Mac and Windows named, as they differ), *on the unit*, *at the
unit's boot loader*, *on the server* or *on the build machine*. [One page](docs/commands-on-your-pc.md) explains that and has the same
command for each system. On Windows use the Command Prompt, not PowerShell.

### Opengear IM4200

[`installer/opengear`](installer/opengear/README.md): con-ng is started over the network once, from memory,
and then writes itself to the flash. **Save the factory system first**, as the guide says: it is the only way back.
The image is with each release from 1.0.0-rc1 on; you can also build it (below).

### Opengear ACM7004-2

[Its guide](installer/opengear/ACM7004-2.md): con-ng is started from memory over the network once, with the Erase button held
and a serial cable on port 1, and looks at the flash without writing. Then it writes itself into a part that the factory
system left empty. The factory system stays on the unit. Later updates need neither the button nor the serial cable. The files
are with each release from 1.0.1-rc1 on; you can also build them (below).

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
card out, and copy all of it.

**On your PC**, with the card in a card reader:

- **Linux** (`lsblk` shows the card's name; `dd` overwrites whatever it is given, so be sure of it):

      sudo dd if=/dev/sdX of=slc-internal-cf.img bs=1M status=progress
      sha256sum slc-internal-cf.img

- **Mac** (`diskutil list` shows the card's number, here `N`):

      diskutil unmountDisk /dev/diskN
      sudo dd if=/dev/rdiskN of=slc-internal-cf.img bs=1m
      shasum -a 256 slc-internal-cf.img

- **Windows**: no command does this. Use a program that reads a whole card to an image, such as Win32 Disk Imager, and then, in the
  Command Prompt, `certutil -hashfile slc-internal-cf.img SHA256`.

Keep the image, and better still the original card, somewhere safe.

**Three ways back to stock**, all of which need that saved image:

1. **Write the image back.** Switch the unit off, take the card out, and write the image to
   it in a card reader. **On your PC**: Linux `sudo dd if=slc-internal-cf.img of=/dev/sdX bs=1M conv=fsync`;
   Mac `diskutil unmountDisk /dev/diskN`, then `sudo dd if=slc-internal-cf.img of=/dev/rdiskN bs=1m`; Windows: the same program as for the copy.
   Put the card back and start the unit.
2. **A spare card.** Write the saved image to a second CF card and keep it ready; to go back,
   switch off and swap the cards. Use a genuine card of the same size from a known brand: the
   SLC's boot loader does not start from every card, and counterfeit CF cards are common, at
   512 MB in particular.
3. **The boot loader's `imagecopy`.** The SLC's stock boot loader can rewrite the internal
   card from a USB stick or PC-card, without opening the unit. **At the unit's boot loader** (serial console):
   interrupt the start, then `su admin` and `imagecopy`. This is the boot loader's own feature (it needs the boot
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

The image is built with Buildroot on the **build machine**: Debian 13 Linux, normally a VM (about 20 GB free
under `/srv/slc16`; the packages are in `tools/vm-packages.txt`). It is not built on a Mac or on Windows.

**On your PC (Linux)**, in the checkout of this repository, which the script copies to the build machine and builds there:

    export CON_NG_VM=user@build-vm      # or put it in local/site.env (not in git)
    tools/vm.sh sync                     # copy the committed tree to /srv/slc16/src
    tools/vm.sh run all                  # unit tests, Buildroot, the image checks
    tools/vm.sh wait all; tools/vm.sh tail all

`tools/vm.sh sync` replaces `/srv/slc16/src` only from `main` (or a commit already in
`origin/main`); work on another branch deploys to a tree of its own with
`CON_NG_VM_SRC=/srv/slc16/src-NAME`, whose runs keep their files in `/srv/slc16/log/src-NAME`.

**On the build machine itself** it is `make all` in the tree. The output is in `/srv/slc16/out/images`:
`uImage-uncompressed` (kernel with the system built in, for a kernel partition) and
`rootfs.squashfs` (the system, a SquashFS image for a system partition) and `con-update`
(the unit's update program, published beside a release for units of an older one). Without the FPGA design file in the
tree, `make config` makes a public release (`BR2_CON_NG_PUBLIC_RELEASE`), which leaves it
out by design. Kernel and Buildroot versions are pinned, with their hashes, in
`versions.env`.

The Opengear IM4248 build (**on the build machine**: `make opengear-kernel-src`, then `make opengear-build`, with
`CON_NG_VM_SRC=/srv/slc16/src-opengear`; design in
`docs/superpowers/specs/2026-12-12-opengear-im4248-design.md`) puts its output in
`/srv/slc16/out-opengear` (for a tree `src-NAME`: `out-NAME-og`); `images/image.bin` there is
what is started over the network and written to the flash. `make opengear-kernel-src` makes the
kernel source in that directory's `dl`, where `con_ng_opengear_defconfig` takes it from. The compiler
cache is `/srv/slc16/ccache`: another machine needs that path, or that line changed. The
Opengear's console service is in C (`console-c/`, `make console-c-check`).

The Opengear ACM7004-2 build is, **on the build machine**, `make acm7000-build`, with a tree of its own (`CON_NG_VM_SRC=/srv/slc16/src-NAME`) and
`TMPDIR` under `/srv/slc16`. Its output is in `/srv/slc16/out-NAME-acm/images`: `acm7000-flash.img` is for the flash (the install and every
update), `acm7000-ram.img` only for the first start over the network, and `acm7000.sha256` has their sums. The design is in
`docs/superpowers/specs/2026-12-31-acm7004-flash-install-design.md`.

For trial images, `KEPT_TOOLS=yes` (`make config build KEPT_TOOLS=yes`,
`make opengear-build KEPT_TOOLS=yes`) keeps the finished compiler and host tools in
`/srv/slc16/kept-tools` and starts the next new output tree at the same path with them, as long
as nothing they are made of has changed (`tools/kept-tools.sh`). Without it a build makes
everything itself; images to install or publish are built that way.

The console service and mothership (Go, in `console/`) are tested **on your PC (Linux)** with Go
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
