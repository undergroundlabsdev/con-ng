# con-ng on the ACM7004-2's own flash: design

2026-12-31. The owner agreed to the layout the same day (nvlog left alone, the master key in the "reserved" area, mtd5).
The reading of the NAND by our kernel is proven on the unit (compared with the backup). The install is built and rehearsed on the
build VM ("As built", at the end), not yet done on a unit. The first write to each chip needs the owner's yes.

## What the boot loader does (read from its code in a flash backup)

- A normal start runs `ubi part ubi; ... gofsk_ubi image_1`, with no wait and no console on a socket.
- `gofsk_ubi NAME` finds the UBI volume by its **name**. It refuses a volume that is missing, empty, marked as being
  updated, or that does not start with the cramfs or romfs magic. Then it copies 3 MB from behind the "file system" to 0x8000
  and jumps there. **It checks no checksum**, and does not try another volume: a refused volume leaves the unit at a prompt.
- Erase held at power-on writes nothing: console on port 1, then DHCP, TFTP and a start from RAM.
- The variable `do_factory_setup` makes it erase the whole NAND and copy the factory image from the SPI chip. con-ng never sets it.

## What is on the flash

| Volume (id) | Size | Holds |
|---|---|---|
| config_1 (0), config_2 (1) | 65 MB each | the factory system's settings |
| image_1 (2) | 258 MB | the factory system: squashfs, zImage, device tree |
| image_2 (3) | 258 MB | **nothing** (all FF) on the unit read |
| nvlog (4) | 3 GB | the factory system's logs |
| free | 174 MB | |

The SPI chip has the boot loader, its variables and a complete factory image of its own (its checksum is right). con-ng
never writes to the SPI chip (one exception, proposed below: the master key's two blocks): its device tree keeps it out.

## The idea: names, not copies

UBI renames several volumes in one atomic step (`ubirename`). The boot loader starts whatever is called `image_1`. So:

1. **Install:** write con-ng into the empty volume (id 3), read it back and compare. Then, in one step, rename id 2 to
   `factory_1` and id 3 to `image_1`. The factory system is neither moved nor changed.
2. **Back to the factory system:** rename the two back. The factory kernel's `root=/dev/mtdblock10` counts volumes by
   id, so the factory system must stay in id 2: it does. con-ng's volumes get higher ids than the factory's.
3. **Updates:** a second con-ng volume, made from the free space, takes the new image. Compare, then swap the names. This gives two
   banks as on the SLC, and the older system stays as the way back.
4. **A start that fails:** each start is counted in con-ng's own small volume before anything else and confirmed later, as on
   the SLC. After three starts that were not confirmed, the early start script swaps the names back and restarts. The watchdog
   turns a hang into a restart.
5. **What this does not cover:** a kernel that dies before the early script runs. Then only Erase and the network help: con-ng
   from RAM, which swaps the names. An update therefore says so when it brings another kernel.

Volumes con-ng makes, from the 174 MB that are free: `con-ng_b` (32 MB), `con-ng_boot` (one or two blocks), `con-ng_settings`
(64 MB, UBIFS). An image is about 17 MB.

If image_2 is not empty on another unit (the factory system has been updated there), the install stops and says so.

## The master key's place (agreed, 2026-12-31)

Not in the UBI flash: `do_factory_setup` erases all of it, and con-ng's settings copies come from there. As on the other two
boards it goes into the boot loader's chip, in two erase blocks of 64 KB: **0x1800000 and 0x1B00000** (first agreed: 0x1F00000 and 0x1FE0000; moved, see below), in the area the factory calls
"reserved" (0x17A0000 to the end). In the backup that area is all zeros, and the factory's start scripts do not name it. This
is the only exception to "con-ng never writes to the SPI chip": the kernel gets these two blocks and nothing else.

- Not in the boot loader's settings (mtd1): its checksum covers all 128 KB. The end of mtd0 (0xC0000 to 0xFFFFF, zeros, outside
  the part the processor checks) is the way out if the addressing below cannot be made safe; ask the owner first.
- Zeros are not erased flash: each place must be erased once (64 KB) before a record can be written. The other boards' places
  were empty (FF).
- Before the first write: read both places on the unit again; and afterwards compare the rest of the chip with the backup.

### What the chip said (2026-12-31, 19:34, read commands only, con-ng 1.0.1-rc1 running)

- ID 20 ba 19 10 00 00: N25Q256A, 3 V, 64 KB sectors, the standard protection bits. Nonvolatile settings FFFF (as shipped).
- Flag status 81: ready, and **the chip is in 4-byte address mode already**, after several warm restarts under con-ng, whose
  kernel never touches it. 03h with three address bytes answers one byte late, 13h answers right. So the boot loader lives with
  that mode (or sets it), and the worry above is gone: con-ng needs no change of mode, and never makes one.
- Status 1e: write enable latch left set, BP 0111, TB 0: **the chip protects its top 4 MB, 0x1C00000 to the end**. Both places
  agreed first lie in there. Clearing the bits is a write to a register that outlives the power: not done. **The places become
  0x1800000 and 0x1B00000**: the same factory area (mtd5), not protected, all zeros in the backup.
- 12h and DCh (4-byte write and erase in any mode) exist only on some part numbers of this chip; others ignore them.

### What of the two conclusions the code says (read from the backup, 2026-12-31)

- **The boot loader sets the 4-byte mode at every start.** Its probe (0x48d18) reads the number with 9F; for this maker and more than
  16 MB it sends 06 and B7 (0x49408). The settings are read at every start (env_relocate_spec, 0x36460) through that probe, and so are
  saveenv, bubt, `sf probe` and gofsk_sf. 9F and B7 work in either mode: a start from a 3-byte or a 4-byte chip goes the same way. The
  latch found set is that 06. What loads the boot loader itself (the processor's own ROM) is not in the backup and was not read: that it copes with
  the 4-byte mode is shown by the unit's many warm restarts only. The driver changes no mode, so it adds nothing to that.
- **Nobody uses mtd5.** The boot loader's commands touch 0x100000 to 0x120000 and 0x120000 to 0x1520000. Both factory systems (the one in
  the NAND and the older one in this chip, unpacked and searched) have no name, link or use for "reserved". BP 0111 and TB 0 are the
  top 64 sectors, 0x1C00000 to the end. The unit's whole chip was read at 19:50 (acmspird.c): all 32 MB equal the backup, both places zeros.

### The driver: /dev/acm-keyflash (linux-overlay/drivers/misc/acm-keyflash.c, acm-keyflash-core.c)

- A driver of its own on the SPI controller, not MTD: it knows the two places and nothing else. spi0 stays off in the device tree.
  The chip is sent nothing at a start; only when somebody reads, writes or asks.
- Commands it has: 9F, 05, 70, 13 (reads), 06, 02, D8, 04. It has none that changes a mode or a register.
- 02 and D8 take the address length of the chip's mode: in 3-byte mode an 02 meant for 0x1800000 would write at 0x018000, in the
  boot loader. So before 06, and once more right before each 02 or D8: ID right, ready, no error flags, flag status bit 0 set (4-byte
  mode), and the protection bits do not cover the place. Anything else: refused, nothing sent.
- Erase, a request of its own (`_IOW('x', 3)`), one place at a time: only what is all zeros, erased already, or an unfinished beginning of con-ng's
  mark. Anything else in there is somebody's, and refused, unless con-key says that it had begun to erase this place itself (below).
  Never a place that begins with con-ng's mark. Then it must read FF all over.
- A write is the SLC driver's: into erased flash, or a byte to 00 (an old key is made unreadable so after a reset), within one
  256-byte page, read back. (First planned as "only over FF": a reset could not have destroyed the old key then.)
- A restart waits until the chip is ready (an erase takes up to 3 s), after a panic too, and keeps the board's watchdog chip quiet meanwhile. A chip that
  does not become ready: con-power and con-reset refuse a restart, as on the SLC.

### con-key on this board

- No key is made at a start, at an update or from the web page. Only `con-key create`, typed by root and answered with `yes`.
- create: a place of zeros is erased, then the next; then the record is written as on the SLC. Before each erase a note goes to the
  settings (/var/lib/con-ng/key-erase: the place and the unit's address), and away after it: a cut in an erase leaves
  rubbish that nobody could tell from somebody's data. With the note, create goes on from there. A system in RAM cannot keep a
  note, and makes no key.
- `status` without a key says that there is none yet. `status --chip`: the chip's number, status and flags, and for each
  place what it holds (zeros, erased, the key, cut off, something else) and whether it could be written.

### An image that cannot read encrypted logins

Every image before this one (the unit's first, 0ad4820c, too). The image's text at 512 has the line `reads-sealed-1` if its system reads them and its kernel has the driver.
`key-form.board` looks for it in the other volume: the logins are encrypted only while that one has the line, or nothing that starts.
`con-update image` puts them in clear before an older image is written, `con-update boot` before one is chosen, and the second copy of the settings
(con-ng_boot, block 1) with them; if that fails, nothing is written. So an older image started through con-update, or by the
three-starts rule, always finds logins it can read.

If one gets on by another way (con-ubi by hand, the installer from RAM) while the logins are encrypted, it starts, its start is good, and the consoles
work (tried with 0ad4820c in the rehearsal). The saved logins for other devices are missing. **With TACACS+ or RADIUS set up it takes no password at all**, but for
the administrator who may always use the unit's own: 0ad4820c knows the encrypted form, finds no key and no answer about one, and refuses rather than
fall back (checker.go, `current`). SSH keys still work. An image from before the encrypted form would use the unit's own passwords. It neither
changes the key nor needs it, and nothing is lost: back on the newer image (`con-ubi use`, or the RAM image) all is there again.

### The first create on the unit, step by step

Each step that writes waits for the owner's yes. Erase is at hand all the time, and the RAM image.

1. Update to this image, `con-power restart`, and wait for "this start: confirmed" (`con-update status`). Then once more, so that both volumes
   have it: until then the logins stay in clear. Nothing of this touches the SPI chip.
2. Read only: `con-key status` ("none"), `con-key status --chip`. It must say number 20ba19100000, flags 81 (4-byte mode), and for both places
   "zeros" and "could be written". Status is 1e, or 1c. Anything else: stop.
3. Read only, the whole chip: the module of `tools/opengear/acm-spi-ask/acmspird.c`, built for this kernel (`/dev/acmspi-ro`; it sends 9F, 05, 70 and 13 only; 47 s
   over SSH): `cat /dev/acmspi-ro` through SSH into a file, compared with the backup: equal in all 32 MB. Nobody may run con-key meanwhile: two
   programs on one controller. Take the module out again (`rmmod acmspird`).
4. `con-key create`, `yes`. It erases place 1, looks, erases place 2, looks, and writes: 2 erases and 6 writes, a few seconds. There is no command for one place
   alone: create goes to the second only when the first reads FF all over, and writes a key only when both do.
5. `con-key status --chip`: both places "the unit's master key". If it says "switch the unit off and on": do not restart;
   `con-power shutdown`, then the power.
6. Step 3 again. The chip must differ from the backup in 0x1800000 to 0x180FFFF and 0x1B00000 to 0x1B0FFFF, and nowhere else:
   `cmp -l new backup | awk '$1-1 < 0x1800000 || ($1-1 > 0x180FFFF && $1-1 < 0x1B00000) || $1-1 > 0x1B0FFFF'` prints nothing (mawk and BusyBox: use the
   decimal numbers 25165824, 25231359, 28311552, 28377087). **If it prints anything in the first 1 MB: no restart, no power-off**; the
   boot loader's part is put back from the backup first, which needs a program this image does not have.
   The file now holds the unit's key: it is removed after the comparison, and never kept beside the backup.
7. `con-power restart`. The unit comes back, `con-key status` has the same key number, `con-key encrypt` says encrypted.
8. The power-off test: shut down in order, power off for a minute, on. Then once more without a shutdown. After each: the unit starts by itself,
   flags 81, the same key number, both places the key, no error flags, a saved login works, and step 3's comparison of everything
   but the two places is still equal. It shows that the key is in the cells, and that a start from the chip's 3-byte mode, as it
   is after a power-off, is as before.

## Port 1 (agreed, 2026-12-31)

A device port by default; the unit's own console only with Erase held at power-on. With Erase held the boot loader never starts
the flash: it loads an image from the network. So the RAM image has `console=ttyS0` and a login on port 1, and the image for the
flash has neither, and its start program prints nothing there. A setting can make port 1 the console in a normal start.

**The setting, as built (2027-01-01):** `con-port1`, and the page's tab *Restart and reset*; `port1=yes` in con-ng-board offers it.

- Kept in `console/port1.json`, one of two exact texts; anything else is off. In a backup it is a line of the manifest (an older
  con-ng refuses a file it does not know). Only this unit's own backup turns it on.
- `/init` does it, by `usr/lib/con-ng/port1`, after the settings are mounted: the image's getty line stays in the inittab (ttyS0,
  115200), the service's `/dev/ttyM0` is the processor's silent UART as in the RAM image, and `/dev/con-ng-port1-console` tells the
  service and start-watch. Off, or if anything of it fails: as before. So a change waits for a restart, and an older image, which has
  none of this, leaves port 1 a device port.
- **The login only, no kernel messages.** Which ports the kernel writes to comes from `console=` in the image's device tree, and a
  running kernel has no way to add one. A program could copy `/dev/kmsg` to the port, but not what matters most, the last
  lines of a crash. What the start scripts and con-hold say on `/dev/console` goes to ttyS4, unseen, as before.
- Root cannot log in there (the SLC's `securetty`).

## What must be known before any write

1. **Can our kernel read this NAND?** The chip has 8 KB pages, and the factory kernel uses software BCH instead of the
   controller's. Mainline's driver must use the very same layout, or everything reads as damaged, and a write would really
   damage it. Test: con-ng from RAM, the NAND **read only**, UBI not attached (attaching can write), and the raw pages
   of volume image_1 put together and compared with the backup's SHA-256.
2. **Bad blocks:** the factory's two tables at the end of the chip are used as they are and never made anew.
3. **UBI:** no fastmap: the boot loader's UBI is of 2011.
4. **Does the boot loader follow a rename?** By its code, yes. The first rename on a unit is that test, with the RAM
   image ready to undo it.

## Order of work

1. Rehearsal without a unit: `nandsim` with this chip's geometry on the build VM; the five volumes; install, back, update, failed
   starts and power cuts at every step.
2. The commands: `con-update`, `con-reset` and boot confirmation for this board, over UBI.
3. On the unit, each with the owner's yes: first start from RAM (no flash in the device tree); the read-only NAND test;
   the install.

## As built (2026-12-31)

**The image** (`acm7000-flash.img`, make-image.py): the magic and a length, what it is in text at 512, a SquashFS at 4096, then the
boot loader's 3 MB: a silent stub, the zImage (the same file as in the RAM image), its device tree, and a small file system
with one program, `con-ubi`. The stub copies that file system out of the way and does not touch port 1's UART.

**con-ubi** is process 1 first: arms the watchdog (240 s), finds the volume called image_1, counts the start in con-ng_boot, goes to the
other copy after three starts that nobody confirmed (to Opengear's system only if con-ng never had a good start), mounts
the system through ubiblock and a loop device, and goes on with its `/init`. A system that does not mount is given up at once.
The same program is the tool of con-update, boot-confirm and the installer.

| Volume (id) | Blocks | Holds |
|---|---|---|
| con-ng_a (3, was image_2) | 130 | the first copy |
| con-ng_b (5) | 17 | the second copy (images up to 35 MB) |
| con-ng_boot (6) | 2 | block 0: the record of starts and port 1's address; block 1: a copy of the settings |
| con-ng_settings (7) | 33 | /var/lib/con-ng, UBIFS |

The active copy is called image_1; Opengear's system (2) is then factory_1.

**The write block.** In RAM: on, as before; the installer opens it while it works. From the flash it is off from the start
(`marvell_nand.allow_write=1`), because the mounted settings and UBI's own work need it. Instead UBI has a block for each
volume (`ubi.protect=23`, patch 0006): 0, 1, 2 and 4 cannot be written, resized or removed. UBI may still move their blocks.

**MLC.** Mainline UBI refuses this chip's kind; `ubi.mlc=1` allows it. A power cut during a write can spoil an earlier page of the
same block. So the images are always written whole into a copy that does not run, the record is replaced a block at a time, and
the settings, which UBIFS writes page by page, have a copy they are made anew from.

**A good start** is the SLC's (SSH, web service, accounts, for a minute), plus the settings, and for an image that never had one: the
network. Else a con-ng nobody can reach would be kept.

**A cut in a change of the volumes** leaves one of UBI's two volume tables damaged. The next attach repairs it from the other, and
fails if it may not write. So "check" cannot attach then; install, back, again and remove can, and so does a start from the flash. The
boot loader's code (process_lvol, 0x4a818 in it) does the same as Linux's: it takes the good copy, writes the other anew, and
goes on; it fails only if that write fails. Read, not tried.

**The chip's last 8 blocks** (2040 to 2047; 7 are in the partition) are the bad block tables' place, though only 2046 and 2047 hold
one. The boot loader keeps all 8 (its descriptors at 0x8d9a8 and after: LASTBLOCK, WRITE, 8 blocks; mark_bbt_region, 0x436c8), and so
does Opengear's kernel (10 bad blocks: 3 and these 7). What UBI put there would not exist for them. Patch 0005 had made our kernel
keep only the two with a table; the unit's first dry run showed it. Patch 0007: all 8 are kept; at a start nothing is written
there, whatever is found, and without a good table the chip is refused. A block that goes bad later is written into both tables in
their own format (two bits a block, a version one higher), which the other two read; a damaged or old table is written first, so that
a good one is always there. The RAM system be0aa00 lacks this: the installer's module (acm-mlc.ko) keeps the 8 blocks from UBI before it
is attached, and has bad blocks written into the tables while it is loaded. The installer refuses, before UBI is attached, unless
the blocks UBI may not use are the bad ones and the last 7.

**Reserves for bad blocks.** Opengear's kernel wants 80 blocks less the bad ones (70 now), the boot loader 1 in 100 of the good ones (20; 0x50d8c),
ours 40 less the bad ones (30). All three only warn and keep less if there is less; the boot loader refuses if not one block is
free. After the install 106 blocks are free or in reserve. The installer refuses if fewer than Opengear's 80 less the bad ones would be left.

**The trial.** The driver's way of writing (8936 bytes in pieces, BCH by the processor) runs on a unit for the first time in the install, and
the first change would be UBI's volume table. So before it a block's worth of random data is written into the last block of
the empty volume 3, read, compared and erased, three times; then the flash is attached anew and volumes 0 to 2 must be what they were.

**Commands:** `con-update status | image SHA256 < FILE | boot | stay | factory` (and `startable`, for the web UI); the installer `con-ng-flash check | dry-run | install | back |
again | remove`. con-reset is the SLC's.

**The web page and mothership** (console/internal/sysupdate) call the same con-update as root: `image`, then `boot` and con-power restart. What was written is
noted in /run/con-ng/update/image.json; the restart goes only into that image, written whole since this start. The image is known by its head
(console/internal/flashimage): the IM4248's begins with the same number, so mothership keeps the two families apart by the text at byte 512.

**The rehearsal** is in tools/opengear/acm-flash-rehearsal/ (on the build VM): mkk.sh (kernels with a flash in a file whose power can be cut in any write),
nandk.sh and nand.sh (nandsim with BCH), testkits.sh, bases.sh, cases.sh, scen.sh, bbt.sh (the tables), stub.sh, unit-kit.sh (the folder for the unit).
go3.sh is the set for a new image: updates, scenarios, and the master key (key.sh) on a model of the SPI chip (mkkey.sh, ../acm-key-rehearsal). Every machine
has that chip, and its 32 MB are compared after every start. usblog.sh is the log drive's (con-logcard), on QEMU's USB drives: the
kernel has a USB host for it since 2027-01-01, so mkk.sh is run once more before it.

## The Erase button and the lights while con-ng runs (2027-01-01)

`con-consoled panel`, which is the front panel's program on an SLC, is the button's and the lights' here (`erase=yes` in
`/etc/con-ng-board`): `console/internal/erase` (the state machine) and `console/cmd/con-consoled/erasebutton.go`. The rules are the
IM4248's (`console-c/src/erase.h`), and the tests have the same cases: the first press arms for 30 s and changes nothing; pressed
again and held for 10 s inside that window, then let go, it runs `con-reset -y`; let go early, it is cancelled. Stuck, noisy or not
readable: never a reset. `con-panel factory-reset off` and ⚙ Settings → Restart and reset → *Erase button* turn it off.

- **The button** is the kernel's `gpio-keys`. Its level is what counts (EVIOCGKEY), asked for 20 times a second from a press on; while it rests twice a
  second, and at once when the kernel has an event of it: one missed is only half a second's delay. The device
  is found by the driver's own name for its place (`gpio-keys/input0`), as a USB keyboard may have the same key. Nothing else
  acts on that key: a plain press restarts nothing.
- **The boot loader reads the same pin at each start**, and pressed it goes to the network instead of con-ng. The reset begins only once
  the button has been let go; if it is pressed again meanwhile, `con-reset` waits for the release before the restart, for a minute at most.
- **Nothing is said on a console**: port 1 is a device's. The log (tag `panel`), the activity record and the web page say each step.
- While `con-update` writes, the button is refused; while a reset runs, it holds `con-update`'s lock.
- A reset renews the master key, in the two places of the SPI chip.

| Power, Heartbeat | meaning |
|---|---|
| both on | starting, being reset, or the flash is being written |
| Power on, the kernel's heartbeat | running (as with Opengear's firmware) |
| Power on, Heartbeat blinks fast | armed |
| both blink in turn | held |
| both blink together | held long enough: let go |
| Power blinks, Heartbeat on | the console service does not run, or a reset failed |

**Serial** flashes for any byte to or from a device port. Opengear's firmware gives that light to a trigger of its kernel's, "serial"; ours
has one of that name now (patch 0009), in the interrupt that moves the bytes: no program looks, and a silent port costs nothing.

**Service** (a proposal, for the owner to decide): the link to mothership. On: linked. Blinking: joined, and no link. Off: not joined. In
Opengear's firmware `ledmon` shows the cellular modem there, connected, connecting or none; con-ng has no modem, and mothership is
what answers "can somebody reach this unit from outside" here.

The four **signal** lights showed the modem's signal, and stay off.
