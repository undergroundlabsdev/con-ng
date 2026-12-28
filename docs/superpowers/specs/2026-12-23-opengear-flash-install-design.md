# con-ng on the Opengear IM4248's NOR flash: design

Status: design, approved by the owner on 2026-12-23 ("build it"). Nothing in it has run on the hardware yet.

## 1. Intent

Until now con-ng runs on the IM4248 only from RAM: U-Boot's network recovery (Erase held at power-on) fetches
`image.bin` over TFTP and boots it, and the next power-on boots the stock system from the NOR flash again.
This design puts con-ng in the NOR flash, so that it boots through the stock U-Boot's **normal** boot
(`gofsk 0x03240000 0x00da0000`, U-Boot never changed), keeps its settings across restarts, and updates itself
from a running system without the Erase button. The factory baseline can be written back.

## 2. What the stock boot loader gives (local/opengear/uboot-boot-flow.md)

- Normal boot: bootargs = the string at NOR 0x3C020 (sector 1; the factory value is `console=null`), then
  `gofsk 0x03240000 0x00da0000`. gofsk checks only the header (the cramfs magic `45 3d cd 28` and the
  little-endian size at +4), takes the kernel at 0x03240000 + size, refuses it if it starts past
  0x03240000 + 0xda0000 = 0x03fe0000, copies min(2 MiB, 0x03fe0000 - start) to 0x8000 and jumps there.
  No checksum, no fallback: a bad header leaves U-Boot at its mute prompt.
- Network recovery: `bootp 0x400000; gofsk 0x400000`, bootargs `console=ttyAM0,115200 mem=48M
  initrd=0x400000,8M root=/dev/ram0`.
- USB: `fatload usb 0:1 0x2000000 image.bin; gofsk 0x2000000`, initrd=0x2000000,16M.
- MAC addresses at NOR 0x3C000 and 0x3C006 (sector 1). Sector 0 is U-Boot.

## 3. The flash layout

Intel 28F128J3A, 16 MiB, 128 erase blocks of 128 KiB, an 8-bit bank.

| chip offset | size | partition (Linux name) | use | written by con-ng |
|---|---|---|---|---|
| 0x000000 | 0x020000 | `u-boot` | U-Boot 1.1.1 | **never** (read-only partition) |
| 0x020000 | 0x020000 | `boot-config` | MACs (0x3C000), bootargs (0x3C020) | never in this version (read-only partition) |
| 0x040000 | 0x200000 | `con-ng-settings` | con-ng's settings, JFFS2 | yes |
| 0x240000 | 0xda0000 | `con-ng-image` | the con-ng firmware, image.bin's format | yes |
| 0xfe0000 | 0x020000 | none | sector 127, not reachable (below) | never |

The image partition ends at 0xfe0000, not 0xff0000 as first drafted, for the reason in §4: the last erase
block is not reachable through the contiguous window, and half of it lies under the SoC's registers. The
image partition is exactly gofsk's `fslen` (0x240000 + 0xda0000 = 0xfe0000), so any image that fits it also
satisfies gofsk's "kernel past end of filesystem" check, and the kernel's copy region (at most 2 MiB from
the kernel start) lies below 0xfe0000 whenever the image itself does.

**Write guards.** Two layers:
1. Kernel: the board code defines only these four partitions; `u-boot` and `boot-config` have
   `MTD_WRITEABLE` masked (read-only); no whole-chip partition and no master device
   (`MTD_PARTITIONED_MASTER` off); no command-line partition parser is built (`MTD_CMDLINE_PARTS` off), so
   the sector-1 bootargs cannot redefine them.
2. `con-flash`: every erase and write goes through one guard that reads the kernel's own description of
   the target (/sys/class/mtd/mtdN: name, offset, size, erasesize, flags) and requires exactly offset
   0x240000 and size 0xda0000 (image) or 0x040000 and 0x200000 (settings), 128 KiB erase blocks and the
   writable flag (0x400), inside 0x040000-0xfe0000 (the drafted bound was 0xff0000; this one is stricter);
   and it refuses everything while the kernel's `u-boot` or `boot-config` partition is writable (a kernel
   without these read-only masks). S10settings mounts the settings only through the same check.
   Writes also need 8 MB of MemAvailable (what runs from the erase on takes 1-2 MB; the unit had 11.8 MB with the booted image still held).

The read-only mask is the only protection of sector 0 that con-ng relies on: the 28F128J3A's "clear lock
bits" (MEMUNLOCK, through any writable partition) clears every block's lock bit, so no con-ng tool unlocks
and flash_unlock/mtd-utils stay out of the image.

CFI command cycles (query, read-array, status) are written by the Linux CFI driver at the chip's base
address, as by every CFI driver and by U-Boot itself. They change no stored byte.

## 4. The map driver: contiguous

U-Boot leaves the four flash chip selects as four consecutive 4 MiB windows: ROMCON0 0xcfc00040 (shows at
0x03000000 above the 48 MiB of SDRAM), ROMCON1 0xdff40040 (0x03400000), EXTACON0 0xeff80b6d (0x03800000),
EXTACON1 0xff7c0b6d (0x03c00000-0x03fdffff: its last block field is 0x3fd), ERGCON 0x30050005 (all four
banks 8 bits wide). Stock Linux instead put all four at 0x03800000 and switched banks with ERGCON's width
fields (snaparm.c / `sg_selectbank`).

The contiguous window is valid under Linux:
- the backup read through U-Boot's contiguous window (`md.l 0x03000000 + offset`, local/opengear/nor-backup-2026-12-22)
  and the factory backup read by the stock kernel through its bank-switched map (`/dev/mtd4ro`) are
  **byte-identical in 123 of 127 sectors, across all four 4 MiB banks** (bank 0: 28 of 32, banks 1 and 2:
  32 of 32, bank 3: 31 of 31); the 4 that differ (5, 6, 9, 13) are in the configuration partition, which
  the factory reset between the two backups rewrote;
- U-Boot's own flash driver works through it (`flinfo`: 128 sectors at 0x03000000, sector 0 protected),
  so command cycles reach the chip through every chip select;
- no 5.3 code writes ROMCON0/1, EXTACON0/1 or ERGCON's flash fields (patch 0012 only ORs ERGCON's bank-2
  width for the SL811); patch 0011 already reads the MACs through the window on the hardware.

So the board code maps 0x03000000-0x03fdffff itself: a `map_info` of exactly 0xfe0000 bytes, bank width 1,
probed with `cfi_probe` at late_initcall, the partitions above, no partition parsers. It first checks that
the four bank registers and ERGCON still hold U-Boot's layout (each window's base and end, 8-bit widths),
and maps nothing if they do not. **Not the generic physmap driver**: it sizes its map to the largest power
of two in its resource (8 MiB), and the CFI layer (gen_probe) cuts the device to the map's size, which on
the unit left `con-ng-image` 0x5c0000 bytes long (hardware gate 1, 2026-12-23; the userland guard refused
it). With the 0xfe0000 map, the chip (16 MiB) is larger than the map: the CFI layer prints "NOR chip too
large to fit in mapping. Attempting to cope..." and "Reducing visibility of 16384KiB chip to 16256KiB", and
the device is exactly the window: nothing past 0xfe0000 is ever addressed. Erase block 127 (0xfe0000) is
not used: its first half is EXTACON2's window (the SL811) and its second half the SoC's registers; stock
never used it either (zeros).

**Self-check:** after the partitions are registered, a con-ng partition whose size or erase block is not
the board's (`con-ng-settings` 0x200000, `con-ng-image` 0xda0000, 128 KiB) loses MTD_WRITEABLE, with an
ALERT in the kernel log: nothing writes a misdescribed layout (con-flash's guard would refuse it too).

The board's restart path writes the read-array command (0xff) to the flash base before the watchdog
reset, so that U-Boot can fetch from the flash after a panic or emergency restart that skips the CFI
driver's reboot notifier.

Kernel options (linux.fragment): MTD, MTD_BLOCK, MTD_CFI, MTD_CFI_INTELEXT, JFFS2_FS (zlib and
rtime compressors, no summary, no xattr); MTD_CMDLINE_PARTS, MTD_REDBOOT_PARTS, MTD_JEDECPROBE,
MTD_PARTITIONED_MASTER and MTD_PHYSMAP off. Measured earlier at +73 KB of zImage; the 2 MiB margin is checked at every
build.

## 5. Booting from flash: the stub

image.bin is also the flash image: header, XZ cpio payload, boot stub, zImage. The stub (gofsk starts it at
0x8000) now:
1. prints the banner (as before);
2. finds its image among three places, in this order: 0x00400000 (network recovery), 0x03240000 (flash,
   normal boot), 0x02000000 (USB). A place is taken when it holds the cramfs magic, a size whose payload is
   a non-empty multiple of 4 within the 8 MiB window, the whole image ends below the place's limit
   (0x00f00000 U-Boot, 0x03fe0000 end of the flash window, 0x03000000 end of RAM), and **the kernel part
   at hdr+size equals, byte for byte, the stub and zImage that gofsk copied to 0x8000** (its length is a
   word the build writes into the stub). A stale copy of another build, or stock's image in flash, does
   not match;
3. copies the payload to 0x01000000 and zero-fills the 8 MiB window (as before);
4. for a RAM source (network or USB): clears the source's magic (so a warm restart never takes a stale
   copy), copies the whole image to 0x01800000 (the "stash", above the window) and restores the magic
   there;
5. on the command line: appends ` console=ttyAM0,115200` when it lacks `console=ttyAM0` (the flash boot's
   factory bootargs are `console=null`), ` mem=48M` when it has no `mem=`, then ` con-ng.boot=net|flash|usb`,
   for a RAM source ` con-ng.image=0x01800000,0xLEN`, and last ` initrd=0x01000000,8M`. A command line too
   long for the kernel's 1024 bytes with these is replaced by them alone. When no place matches, the
   console is still fixed (so the kernel's complaint is seen), a line says no image was found, and the
   rest is left alone.

The stub also carries the image's version (the commit it was built from) at a fixed place, which
`con-flash status` and the checker read.

## 6. Keeping the booted image: con-ng.image=

`con-flash install` with no argument writes the image that booted. The TFTP copy at 0x400000 does not
survive (the kernel's own image covers that address), so the stub copies it to 0x01800000 and names it on
the command line. A board-code patch reserves that range (`memblock_reserve` in the machine's `.reserve`,
after checking it is RAM, page-aligned, not already reserved) and exposes it as
`/sys/firmware/con-ng/image` (read-only, root), with `/sys/firmware/con-ng/release` (write `1`) to give the
memory back. `con-flash` releases it after an install, or before it fetches another image. A bad range or
a range without the image's header is freed at boot. Cost: the image's size in RAM (about 7 MB) while it
is held, in a RAM boot only.

## 7. The root filesystem

Stays the XZ cpio initramfs in RAM, as now.

## 8. Settings on flash

- `/etc/init.d/S10settings`, before the network, **never erases or formats** (owner's review, 2026-12-23):
  the partition must pass con-flash's checks (`con-flash check-partition`); it is mounted **read-only**
  first; with the marker file `.con-ng-settings` there, remounted read-write: the settings are on flash.
  - Without the marker (stock's configuration, or nothing of con-ng's): left as it is, the settings in RAM
    for this boot (a WARNING on a flash boot). `con-flash install` or `con-flash format-settings` makes it
    con-ng's.
  - The read-only mount fails, or the marker is there but the read-write remount fails, or the checks
    fail: left as it is, the settings in RAM for this boot, an ALERT with the mount's own reason on the
    console, in syslog and in the activity record. The unit still boots and serves.
  - `con-ng.settings=ram` on the command line leaves the flash alone (a recovery escape).
- What lives there: all of /var/lib/con-ng (the console service's state with its activity log, the
  confirmed network settings, the SSH host key, root's hash). The port logs do **not**: a tmpfs is mounted
  on /var/lib/con-ng/logs (2 MiB of NOR cannot take port logs).
- A read-only probe mount never erases (JFFS2 starts its garbage collector only read-write).

## 9. con-flash

A root shell script (`/usr/sbin/con-flash`), BusyBox applets only (flash_eraseall, dd, sha256sum, xz,
cpio, wget, tftp), surroundings from variables for the tests.

- `con-flash status`: the partitions (/proc/mtd), the image partition's header, size, stub and version,
  how this system booted, where the settings are, and whether a booted image is held in RAM.
- `con-flash install [--sha256 HEX] [FILE|URL]`: from a RAM boot only. With no argument, the held image
  (§6), checked and written straight from /sys/firmware/con-ng/image (never copied to RAM again); with
  FILE, that file; with URL (http, https, ftp, tftp; `--sha256` required), fetched into /tmp. Checks (each a
  function): the header magic, size, payload within the window, the stub (branch, `CNSB`, zImage offset,
  kernel-part length = what follows), the zImage magic and length, the kernel part within 2 MiB, the image
  within the image partition (0xda0000) and so its kernel below 0xfe0000, the XZ payload decompresses and
  its cpio lists init, sbin/init and dev/console, the sha256 when given. Then: confirmation (`type yes`),
  erase and write of the image partition, read-back and compare with the sha256 taken at the check. Then the
  settings partition: when it has no marker, a second confirmation (`type yes`: this erases stock's
  configuration), `flash_eraseall -j`, a JFFS2 with the marker, and the RAM boot's current settings (not
  the port logs) copied into it. The held image is released. The activity record gets one line
  (`con-consoled audit`).
- `con-flash update [--sha256 HEX] FILE|URL`: from a flash boot only (a URL needs `--sha256`). Fetches into /tmp, the same checks,
  writes, verifies, records the activity line, restarts (`-n`: no restart).
- `con-flash format-settings`: the settings partition, when not mounted, erased and made an empty con-ng
  JFFS2 (type yes).
- `con-flash restore-stock FILE`: FILE is a factory baseline in the whole-chip copy format (16 711 680
  bytes, chip 0x000000-0xfeffff). Checks: its sector 0 and its sector 1 (the MACs) equal the running
  unit's (`u-boot`, `boot-config` partitions); its
  header at 0x240000 is the cramfs magic with a size whose kernel starts below 0xfe0000, and is not a
  con-ng image (no `CNSB` stub there); its 0xfe0000-0xfeffff is blank (zeros or 0xff), since con-ng cannot
  write that block. Then (`type yes`) the settings are made quiet (the console service stopped,
  /var/lib/con-ng remounted read-only, then unmounted), the file's 0x040000-0x23ffff goes to `con-ng-settings` and its
  0x240000-0xfdffff to `con-ng-image`, each erased, written and compared; sectors 0 and 1 are never
  written. Then a restart into stock (`-n`: none).
- Every write: the offset guard (§3) first; a write or a compare that fails says what to do (§10).
- **Late writes** (first write on the unit, 2026-12-23): the CFI driver gave buffer writes up ("status timeout")
  that the chip had stored. The stock kernel makes four throw-away reads (the address, and with bit 2, bits 0
  and 3, bit 8 flipped) before every flash access; 0014's map now does the same. 0014 also logs the chip's own times and raises the give-up limits to at least 0.5 s
  (write) and 16 s (erase); JFFS2 has them too. con-flash writes and compares block by block, shows the
  kernel's flash error lines, and tries a failed block again at most twice (three times in all): counted,
  said and recorded, so a systematic fault still stops it. `con-flash test-write` tries and times the write
  path on one erased block past the image.
- **The session** (third review, 2026-12-23): install, update and restore-stock stop the services a write
  does not need, then ask every question (install's about the settings partition too). Until the first
  erase, an interrupt (HUP, INT, QUIT, TERM) starts the services again and ends with nothing written. From
  the first erase to the end those signals, TSTP and PIPE are ignored, output that cannot be written changes
  nothing, and every line also goes to /run/con-ng/con-flash.log (RAM) and syslog. The services are started
  again in sessions of their own, with ordinary signals and OOM score.
- A restore-stock that fails once the settings are unmounted leaves the console service and the web UI
  stopped and says so (on the empty directory they would offer the factory login); if nothing was erased yet,
  the settings are mounted again and everything is started.

## 10. Power loss and recovery

A power loss while the image partition is erased or written leaves no bootable image: U-Boot's normal boot
stops at its mute prompt. Recovery: hold Erase at power-on (network recovery), boot image.bin over TFTP,
and run `con-flash install` again. A power loss while the settings partition is written leaves a JFFS2 that
mounts (JFFS2 is made for that) or, at worst, one that `con-flash install` prepares again. The U-Boot and
sector-1 blocks are never written, so the Erase recovery always remains.

## 11. Tests

- The stub under qemu-arm (tests/opengear/imagebin_stub_harness.c): each of the three places, a stale or
  foreign image at an earlier place skipped, a source that ends past its limit refused, the console
  appended only when missing, mem= only when missing, the boot tag and the image range, the too-long
  command line, the RAM source's magic cleared and the stash made, no match (console only, message).
- imagebin_check.py: the stub's new words, the image fits the image partition (fslen) and its kernel copy
  lies below 0xfe0000, the version text.
- con-flash (tests/opengear/test_con_flash.sh): file-backed fakes for /proc/mtd, the mtd devices,
  flash_eraseall, the sysfs image; each check refuses what it must; the offset guard refuses the U-Boot and
  sector-1 partitions and ranges past 0xfe0000; install, update, restore-stock and status end to end on the
  fakes; S10settings' mount decisions.
- con-consoled's `audit` command (console-c tests).
- All existing checks: opengear-imagebin, -units, -smoke, -lighttpd, -e2e, -pam, test_overlay,
  test_console_sync.

## Random seed on the settings partition

Without a seed the kernel's generator is ready only some 100 s after a start (122.9 s on the unit), and sshd waits for it.
With the settings on the flash, S10settings runs BusyBox's `seedrng -d /var/lib/con-ng/seedrng`:

- It deletes the seed and has the deletion on the flash (fsync of the directory; JFFS2 on NOR writes it at once) **before**
  it credits the seed. A power cut at any point leaves either the unused seed or none, never a used one.
- It saves the next seed at once, from the old one and the generator. The next seed is creditable only if the generator was
  ready. If it was not, nothing is credited at the next start and keys wait as before; a creditable seed is saved once
  /dev/random answers, and at each shutdown.
- `con-flash install` makes the first one on the unit, from the running system's generator; it never copies one. No image
  holds a seed, and `con-reset` removes it.

What it rests on: the partition is not copied. A raw copy of the settings partition (a whole-chip backup, a clone) holds an
unused seed; written back, or to another unit, that seed is credited a second time. The generator still mixes in the clock and
its interrupts, but the credit is then not earned. con-flash has no command that writes such a copy of con-ng's settings.
Without the credit (`seedrng -n`) this is excluded, and so is the gain: sshd waits the 100 s again.

## One con-flash at a time; an unfinished image

The changing commands hold a lock (/run/con-ng/con-flash.lock) from before their checks to their end. An image partition whose
header is there but whose kernel place, or end, is still erased holds an unfinished write: `status` says so and `test-write`
works past it. Anything at the place of the kernel that is not con-ng's stub is taken for stock's system and left alone.
