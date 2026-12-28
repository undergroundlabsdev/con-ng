# The system on SquashFS, the settings on ext4 — design

Owner, 2026-12-09: "add SquashFS to the kernel, compiled in.. make ext4 compiled in. and
make the system root squashfs, and the settings, ext4"; then, after seeing the numbers
from the SLC16, "fix what needs fixing". Also the owner's: FAT, exFAT and NTFS as kernel
modules; tools for ext, FAT/VFAT and exFAT, none for NTFS; no NFS, no network filesystem.

## 1. Why

- The system image was a 40 MiB ext2 image with under 5 MiB free, and it cannot grow: on
  the first card layout the settings live right after it in the same partition. As
  SquashFS (zstd) the same system, with the new modules and tools, is 12 MB.
- The settings filesystem is the one place a power cut can hurt. ext2 has no journal.
- A system image that cannot be written is a good property for firmware.

Measured on the SLC16 (2026-12-09, same script, cold caches): start-up unchanged (SSH
after 57 s against 58 s, web UI 87 s against 90 s); reading the whole system cold 8.6 s
against 7.8 s, kernel CPU time 7.1 s against 4.8 s for 38 MB against 33 MB (about a
quarter more CPU a megabyte); the largest program read cold 1.1-1.5 s against 0.6 s. The
first start after the change took 12 s longer, once, to make the journal.

## 2. What changes

### 2.1 Kernel
- Built in: `SQUASHFS` (zstd and xz decompressors), `EXT4_FS` with `EXT4_USE_FOR_EXT2`
  (there is no separate ext2 driver: ext4 mounts the ext2 of before and the vendor's).
  Both must be built in: /init mounts the system from the copy in RAM, which has no modules.
- Modules, on the system image only: `VFAT_FS`, `MSDOS_FS`, `EXFAT_FS`, `NTFS3_FS`.
- No network filesystem (`NETWORK_FILESYSTEMS` off).

### 2.2 The system image
- `images/rootfs.squashfs`: SquashFS 4, zstd, 128 KiB blocks, padded to 4 KiB. It replaces
  `rootfs.ext2` everywhere (build, checks, tools, release, installer, docs).
- Limits as before: at most the partition less its last 4 KiB (67,088,384 bytes) on the
  layouts of 2026-12-04; at most 40 MiB on the first layout. Check A10 holds the image to
  40 MiB (so it fits every layout) and no longer asks for free space inside it.
- Nothing is ever written into a system image: not by con-update, not by sshd's start, not
  by the installer, not by the card-making tools.

### 2.3 What used to be written into the image
- **The SSH host key**: the unit's key is on the settings (`ssh/ssh_host_ed25519_key`,
  where it already was the master copy). sshd is started with that file (`-h`); where the
  image has its own copy that differs or can be written (an ext2 image of before), the old
  rules hold. console-sync checks sshd's settings with the same key. choose-root's copy to
  RAM of a key in the image stays for ext2 images; with a SquashFS image the RAM system
  takes the key from the settings as every start does.
- **The FPGA design file**: on the settings only (`fpga/multi1_rev1.jam`, and `rev0`),
  where fpga-load already looks on the layouts of 2026-12-04. The installer no longer
  writes it into the banks. (A development build still carries it in its image.)

### 2.4 The settings
- ext4 with a journal: ext2's features plus `has_journal` only (no extents, nothing else),
  so a system of before on the other bank still mounts it after its own check at start.
- An existing settings filesystem gets its journal once, at the first start of a system
  that has this (`tune2fs -O has_journal` after `e2fsck -p`); what is on it stays. A new
  one is made with `mke2fs -j` (console-state, con-reset, the installer, make-card.sh).
- Mounted `-t ext4` with the options as before (`sync,dirsync,...`).
- The log card is not changed by this design: it stays ext2 as con-logcard makes it, now
  mounted by the ext4 driver. (A journal for it was offered to the owner; no answer yet.)

### 2.5 con-update
- A system image is recognised by its start: SquashFS ("hsqs" at 0) or ext2 (0xEF53 at
  1080). Both are written as before (first block last, read back whole and compared).
- SquashFS: mounted read-only to see the marker, never written. **When the running kernel
  has no SquashFS** (a system of before, started from this script): the marker check is
  skipped and said so; the image was still compared whole.
- **The way from 0.1.0-preview1 and before** (their con-update refuses a SquashFS image):
  each release publishes its own `con-update` beside the images
  (`con-ng-VERSION-con-update`); on the old system it is fetched, its SHA-256 compared
  with the manifest's, and run for the kernel and the system of the other bank. Then
  `con-update boot N` and a restart. The user guide gives the lines. From then on the
  unit's own con-update does it.
- `ram-once set` reads a SquashFS image's size (bytes_used, 8 bytes at 40) as it reads an
  ext2 filesystem's, to refuse when the filesystem reaches the last block.

### 2.6 The release and the installer
- Manifest format **2** (`con-ng-release 2`): `version`, `commit`,
  `kernel NAME SIZE SHA256`, `system NAME SIZE SHA256` (the SquashFS image as it is: it is
  compressed already, no xz around it), `update NAME SIZE SHA256` (con-update).
- An installer of before reads `con-ng-release 2`, says "unknown release format: newer
  installer?" and changes nothing (it checks the line exactly): the installer package and
  the release are published together, the package first.
- The installer: writes the system image raw to partitions 1 and 5 and compares each read
  back; makes the settings filesystem with a journal; puts the FPGA files and the network
  import on the settings only; its checks at the end read the settings, and the system
  images by their hash. It needs no SquashFS support itself (it mounts nothing).

### 2.7 Checks, tests, tools, docs
- Artifact checks read the system image by unpacking it once (`unsquashfs`, Buildroot's
  host tool) in place of `debugfs`; the greps for forbidden content run over the unpacked
  tree (a compressed image would hide it). A7, A10, A21, A23, A25, A27, A28, A30, A33,
  A36, A39, A40, A41, A43 change, and A44 is new (the published con-update is the
  image's): 44 checks.
- Emulator: the test kernel gets SquashFS and ext4; `emu-login-images.sh` unpacks, edits
  and packs the image again; the scenarios expect `squashfs ro` for the root.
- Tools: `make-card.sh` (image name, the host key and FPGA file on the settings, the
  settings with a journal), `slc-push.sh` (image name), `make-release.sh`,
  `publish.sh` unchanged in what it does.
- Docs: user guide section 10 (formats, the way from an older release), README, the
  installer's README, the website; the stale comments the map found.

## 3. Not in this design
- The log card's format. Automounting or any feature that uses the new filesystem
  modules. NFS or any network filesystem. Tools for NTFS.

## 4. Open to the owner
- A journal on the log card: yes (owner, 2026-12-10). con-logcard format makes the card
  with one (`mke2fs -j`); mount gives a card of before its journal once, after the check
  (`tune2fs -O has_journal`), and mounts it `-t ext4`.
- xz in place of zstd for the image: no (owner, 2026-12-10); zstd stays, nothing measured.
