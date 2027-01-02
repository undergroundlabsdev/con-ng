# Installing con-ng on an Opengear IM4200 (release candidate)

This guide takes an Opengear IM4200 console server from the factory system to con-ng, and back.
You need only this guide, the unit, and a PC on the same network. How to use the unit
afterwards is in the [user guide](../../docs/user-guide.md).

Not affiliated with Opengear. Opengear is a trademark of its owner.

> **Tried on one unit** (an IM4248-2-DAC-X2, 48 ports). Tried there: starting con-ng from memory over
> the network, installing it to the flash, starting from the flash (after a power cut too), and an
> update by command, and preparing the internal USB drive with its second image. **Not yet tried on hardware**: making the copy of the factory system as described here,
> writing it back (`con-flash restore-stock`), and starting from a USB stick. Other
> IM4200 models are untested.

## What happens, in short

1. The unit starts con-ng **from memory**, over the network. Nothing on the unit is changed; switch it
   off and on, and the factory system is back.
2. You save a copy of the whole flash on your PC. **It is the only way back to the factory system.**
3. `con-flash install` writes con-ng to the flash.

The boot loader and the block with the unit's network (MAC) addresses are never written.

## What you need

- **`image.bin`**, con-ng for the Opengear, and its SHA-256 sum. Releases from 1.0.0-rc1 on have it at
  `https://downloads.undergroundlabs.dev/con-ng/releases/VERSION/opengear/con-ng-VERSION-im4200-image.bin`;
  save it as `image.bin`. Or build it yourself (`make opengear-build`; see the top-level [README](../../README.md)).
- **The serial console**: a serial connection from your PC to the unit's local console port, at 115200 baud,
  8 data bits, no parity, 1 stop bit, no flow control.
- **A TFTP server** on the same network as the unit's first network socket (eth0), with `image.bin` in it.
- Something thin to press the **Erase** button with.
- An SSH client and about 20 MB of room on the PC.

**Where the commands go:** the line above each says *on your PC*, *on the unit* or *at the unit's boot loader*. Those for your PC are the same on
Linux, Mac and Windows unless a system is named. On Windows use the **Command Prompt, not PowerShell**, which can damage an image.
[Where to type the commands](../../docs/commands-on-your-pc.md) has more, a serial terminal for each system among it.

The boot loader is from 2012 and its TFTP is easily upset. A con-ng SLC's recovery store served it well. With
`tftpd-hpa` on Linux these options were needed:

    --refuse timeout --refuse tsize --refuse blksize --retransmit 100000

The example addresses below are 192.0.2.10 for the unit and 192.0.2.1 for the TFTP server. Use your own.

## 1. Start con-ng from memory

1. Connect the serial console and the network cable. Switch the unit off.
2. **Hold the Erase button, and switch the unit on.** Keep holding until the console shows the boot loader.
3. It counts down 2 seconds. **Press Ctrl-C in that time.** The prompt `boot >` appears. (Without Ctrl-C it asks
   a DHCP server for an address and the file `image.bin`. That did not work in our tests.)
4. **At the unit's boot loader** (the serial console), type, with your own addresses:

       setenv ipaddr 192.0.2.10
       setenv netmask 255.255.255.0
       setenv serverip 192.0.2.1
       tftpboot 0x400000 image.bin

   If the server is on another network, also `setenv gatewayip ADDRESS`. These settings are for this start only:
   do not type `saveenv`.
5. When the transfer is complete, still at the boot loader:

       gofsk 0x400000

   con-ng starts and shows its messages on the console, down to a login prompt.

At the `boot >` prompt, an empty Enter repeats the last command. Do not use `imls`, nor `mtest` without
arguments: they hang the unit (switch it off and on).

If the transfer stops or times out, start again from step 1. Nothing has been changed.

## 2. First login

eth0 has the fixed address 192.168.0.1/24, and asks for one by DHCP too. The easiest way in is a PC
with the address 192.168.0.2/24 on eth0's network.

1. **On your PC**, in the browser: open `https://192.168.0.1/`. The browser warns about the certificate: the unit made it itself.
2. Log in as `root` with the password `default`, and choose a new password.
3. A few seconds later `ssh root@192.168.0.1`, **on your PC**, takes the new password.

Look at the ports in the web UI and see that they work. You are still running from memory: switching off brings the
factory system back.

## 3. Save the factory system

**Do this now.** After the install it is too late, and this project cannot give you the factory system.

Do it before anything else is written to the unit, `con-key create` (the master key) included: a copy with con-ng's
own data in it is refused when you want to go back.

First look at the parts of the flash. **On your PC** (it runs the command on the unit):

    ssh root@192.168.0.1 cat /proc/mtd

It must list six, `mtd0` to `mtd5`: `u-boot`, `boot-config`, `con-ng-settings`, `con-ng-image`, `con-ng-key` and
`con-ng-bootrec`. (An `image.bin` made before the master key was added has only the first four; use a newer one.)

**On your PC (Linux, Mac or Windows).** In the Command Prompt on Windows; PowerShell would spoil the file:

    ssh root@192.168.0.1 "cat /dev/mtd[0-5]ro; head -c 65536 /dev/zero" > stock.bin

This reads the six parts one after the other, which is the whole flash, and changes nothing. The zeros at the end stand for the last piece of the chip, which
is not used. Then read it a second time, and compare:

    ssh root@192.168.0.1 "cat /dev/mtd[0-5]ro; head -c 65536 /dev/zero" > stock2.bin

| | the size: must be 16711680 | the sums: note them |
|---|---|---|
| **Linux** | `wc -c stock.bin` | `sha256sum stock.bin stock2.bin` |
| **Mac** | `wc -c stock.bin` | `shasum -a 256 stock.bin stock2.bin` |
| **Windows** | `dir stock.bin` | `certutil -hashfile stock.bin SHA256`, and the same for `stock2.bin` |

The two sums must be the same. Then delete `stock2.bin`, and:

- **Keep the file safe, in two places.** It fits only this unit: con-ng refuses to write another unit's copy.
- **Keep it private.** It holds the factory system's configuration, with its passwords and keys.

## 4. Install

**On the unit**, as `root`, over SSH or at the serial console:

    con-flash status
    con-flash install

- It writes the image that is running; no file is needed.
- It asks you to type `yes` twice: for the system, and for the settings. The second **erases the factory system's
  configuration**.
- It takes a few minutes (about 3 on our unit), and reads back and compares everything it writes.
- **Do not cut the power until it says `Done`.** If a write fails, do not restart: run the command again.

Then, still on the unit:

    con-power restart

The unit starts con-ng from its flash. Your password and settings are kept. From now on the console says nothing until
con-ng starts: that is the factory boot loader's setting.

## 5. Prepare the internal USB drive

**On the unit**, as `root`:

    con-usb status
    con-usb prepare

**This erases everything on the drive inside the unit.** The command shows what is there and asks you to type `erase`.
Afterwards the drive holds the port logs, a second system image that starts when the first fails, and
copies of the settings. Without it the unit works, but the port logs are in memory and gone at each restart, and an
update is refused, as there would be nothing to go back to ([user guide](../../docs/user-guide.md), section 11.2).

**If you will save logins for other devices on the unit** (systems, a backup server, a RADIUS or TACACS+ server), you
can give it a master key now: `con-key create`. They are then stored encrypted ([user guide](../../docs/user-guide.md),
section 9.3).

## If the unit does not start

- **The boot loader's network recovery always remains**: do section 1 again, then `con-flash install`. This also helps after
  a power cut in the middle of a write.
- **If the settings stop the start**: **at the unit's boot loader** (`boot >`), before `gofsk`, type

      setenv bootargs console=ttyAM0,115200 mem=48M con-ng.settings=ram

  con-ng then leaves the settings in the flash alone and starts with the factory ones.
- **Passwords lost**: the Erase button resets the settings (user guide, section 11.1).

## Back to the factory system

> **Not yet tried on hardware.** It is tested in software only. Keep the serial console connected.

You need `stock.bin` from section 3, of this same unit.

1. **On your PC**, copy it to a USB stick with a FAT filesystem. **Do not name it `image.bin`**: the boot loader starts a file of that name.
2. Put the stick in one of the unit's USB sockets. **On the unit**, as `root`, find its name and mount it:

       cat /proc/partitions
       mkdir -p /tmp/stick
       mount -o ro /dev/sdX1 /tmp/stick

   `sdX1` stands for the stick's partition. The internal drive is there too: tell them apart by size.
3. Write it back, **on the unit**:

       con-flash restore-stock /tmp/stick/stock.bin

   It checks that the copy is whole, is the factory system's, and is this unit's, and asks for `yes`.
   Then it writes the factory configuration and system and restarts. con-ng's settings in the flash are gone.
4. The factory system starts with the configuration it had when you made the copy.

What con-ng wrote to the internal USB drive (port logs, and copies of the settings with password hashes and keys) stays there,
and so does the unit's master key in the flash, if it has one. **If you give the unit away**, run `con-reset` first (a factory
reset of con-ng: it erases the copies and destroys the key), and then restore.
Do the restore with this con-ng or a newer one: an older one erases the master key when it writes the factory system.

If con-ng does not start any more, start it from memory (section 1) and do the same from there.
