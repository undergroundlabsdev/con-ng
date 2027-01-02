# The installer for Lantronix SLCs (release candidate)

Installs con-ng, replacement firmware for console servers, on a Lantronix SLC that runs the
stock firmware, without taking its CF card out. It is part of con-ng's repository:
installers live under `installer/`, one directory a vendor (the Opengear's is `installer/opengear`). Its update package is named `con-ng-slc-installer-VERSION.tgz`.
Website: <https://undergroundlabs.dev/con-ng/>.

**Release candidate.** This works on the maker's own hardware and nowhere else has been tried. Expect
rough edges. **There is no back-out plan: image the internal CF card before installing**
(see "Going back to stock").

Not affiliated with Lantronix. SLC is a trademark of Lantronix, Inc.

## What it handles

- A Lantronix SLC console server with the X15 board (tested on an SLC16) and 128 MB of RAM or
  more.
- Stock firmware 5.x and 6.x (tested: 5.4 and 6.2) on a **dual-bank** stock card of 256 MB or
  512 MB.
- Not handled yet: the single-bank 128 MB card (the package stops and changes nothing).

Honest limits:

- The installer of 1.0.0-rc1 has not run on a real unit yet: it was tested in an emulator, on
  copies of stock card images (5.5e on 256 MB, 6.1 on 512 MB): download, signature, installation, and
  con-ng's start from both banks. Not covered: the SLC's boot loader, serial ports and front panel,
  and loading the package into the stock firmware. An earlier version installed con-ng on a real
  SLC16, from stock 5.4 and 6.2.
- On hardware, only the 256 MB card is proven. The 512 MB path has been rehearsed in software
  against Lantronix's 512 MB image, not on a real unit.
- Cards that are not exactly a known stock layout are refused.
- There is no way back to stock from the installer itself once con-ng is written (below).

## How it works

1. A stock firmware update package (`con-ng-slc-installer-VERSION.tgz`) is loaded through
   the stock update. Its `pre-update.sh` checks the unit, puts a small installer kernel in the
   bank that is not running, and sets the boot loader to start it. Nothing changes if a check
   fails.
2. The installer runs from RAM. It checks the unit, saves the stock FPGA design file and
   network settings, fetches a **signed** release from `https://downloads.undergroundlabs.dev/`,
   verifies the signature and every hash, and only then repartitions and writes con-ng into
   both banks: each bank's kernel and system image exactly as released (the system is a
   SquashFS image; nothing is written into it), each read back and compared. The settings
   filesystem is made new, with a journal; the stock FPGA design file and the network settings
   are kept there, and only there. The front panel shows each step and any reason to stop.
3. If a check fails the card is as it was; the boot loader returns to the stock bank by itself
   after four starts.

## Installing

**Where the commands go:** each is marked *on your PC* (Linux, Mac or Windows), *on the unit* or *at the boot loader*.
[Where to type the commands](../../docs/commands-on-your-pc.md) explains that and has the commands for each system.

1. Back up the CF card on your PC first ([how](#going-back-to-stock)). This is the only way back.
2. **On your PC** (any system, with the browser): get `con-ng-slc-installer-VERSION.tgz` and its `.md5` (the update's "key") from
   `https://downloads.undergroundlabs.dev/con-ng/installer/`. Load it with the firmware update of the unit's stock firmware (its web UI: Firmware & Configurations;
   or, **on the unit**, in the stock CLI: `admin firmware update ...`), with the `.md5` content as the key. `docs/testing.md`
   describes what to expect, including the old stock web UI's quirks.
3. When the update's log ends with `con-ng: done`, restart the unit. The installer runs on the
   console (9600 baud) and the front panel, then the unit restarts into con-ng.

## Verifying a release

A release is a `manifest` and `manifest.sig`, an Ed25519 signature (hex) of the manifest.
The manifest (format 2) names the version, the source commit, and the size and SHA-256 of
each file:

    con-ng-release 2
    version VERSION
    commit COMMIT
    kernel con-ng-VERSION-uImage SIZE SHA256
    system con-ng-VERSION-system.squashfs SIZE SHA256
    update con-ng-VERSION-con-update SIZE SHA256

`kernel` is an uncompressed uImage. `system` is the SquashFS image as built (it is compressed
already: nothing is packed around it), and is what ends up, byte for byte, at the start of
each bank's system partition. `update` is that build's `con-update` script, for a unit that
already runs an older con-ng (see con-ng's user guide); the installer does not use it.

The installer carries the public key and checks the signature, each size and each hash before
it changes the card. It takes format 2 only: on a first line of another format it says
"release format N" and "installer takes format 2", and changes nothing (an installer of before
says "unknown release format" on a release of format 2): use the installer package published
with the release. You can check a download yourself. **On your PC (Linux)**, in a checkout of this repository's `installer/slc`:

    xxd -r -p manifest.sig > manifest.sig.bin    # any hex decoder will do
    openssl pkeyutl -verify -pubin -inkey keys/release-signing-key.pub.pem -rawin \
        -in manifest -sigfile manifest.sig.bin
    sha256sum con-ng-VERSION-uImage con-ng-VERSION-system.squashfs \
        con-ng-VERSION-con-update                # compare with the manifest

**On a Mac** the same, with OpenSSL 3 (the `openssl` that comes with macOS is another program: `brew install openssl@3`, and call
it as `$(brew --prefix openssl@3)/bin/openssl`) and `shasum -a 256` in place of `sha256sum`. **On Windows** use a Linux under WSL for the
signature; the sums alone, in the Command Prompt: `certutil -hashfile FILE SHA256`.

The stock FPGA design file is not part of a release and is in no system image: the installer
takes it from the unit's own stock firmware and keeps it on the settings filesystem
(`fpga/multi1_rev1.jam`, and `multi1_rev0.jam` where the stock firmware has it), where con-ng
loads it from.

The public key is `keys/release-signing-key.pub.pem` (hex: `keys/release-signing-key.pub.hex`).
The private key is kept offline and is not in this repository.

## Going back to stock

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
2. **A spare card.** Write the saved image to a second CF card and keep it ready; to go back,
   switch off and swap the cards. Use a genuine card of the same size from a known brand: the
   SLC's boot loader does not start from every card, and counterfeit CF cards are common, at
   512 MB in particular.
3. **The boot loader's `imagecopy`.** The SLC's stock boot loader can rewrite the internal
   card from a USB stick or PC-card, without opening the unit. **At the unit's boot loader** (serial console):
   interrupt the start, then `su admin` and `imagecopy`. This is the boot loader's own feature (it needs the boot
   loader's admin password) and is **not yet tested by this project** &mdash; try it before you
   rely on it, and keep method 1 or 2 as your real way back.

## Building

**On the build machine** (Debian 13 Linux), the installer builds from this directory and from the repository around it (con-ng's
Buildroot external tree, `br-external/`, and `versions.env`), with a Buildroot tree on a
build machine: from the repository's root, `make installer-slc-config installer-slc-build
installer-slc-test` (see the root `Makefile` and `tools/vm.sh`). `tools/make-patch.sh` makes the update package
(`tools/publish-patch.sh` publishes it), and `tools/make-release.sh` makes and signs a
release (`tools/publish.sh` publishes it). `make host-test` runs the tests that need
no hardware; some of them use stock card images you must supply yourself (`SLC_ARCHIVE`) and
skip without them.

## Source and licence

GPL-2.0-only (`LICENSE` at the repository's root); Monocypher in `third_party/` is
BSD-2-Clause or CC0-1.0 (its licence file is kept). The installer image is built from this
repository at the release's commit and from Buildroot's packages (Linux, BusyBox,
e2fsprogs, util-linux and others) at the versions `versions.env` names. The corresponding
source of a published package is published beside it
(`con-ng-slc-installer-VERSION-source.tar`).
