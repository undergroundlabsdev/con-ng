# The master key in the board flash

Date: 2026-12-24. Both makes. Approved for building by the owner; **the first write to a real
chip needs the owner's own yes** (section 3, "birth"). Status: approved by main with five conditions
(17:03), which are worked in below.

Each unit gets a random AES-256 key of its own, in its board flash, outside everything that is
copied: no backup, card, drive copy or image holds it. The secrets that con-ng must be able to read
back (section 5) are encrypted with it. "Sealed" below means encrypted in the form of section 4.

Two rules come before all others:

- **The consoles never depend on the key.** No key, a damaged one, a chip nobody knows: the unit
  starts, takes logins and serves its ports as today. Only the stored logins it cannot open are
  missing, and it says which.
- **Nothing is sealed that an image the unit may start next cannot open** (section 6).

## 1. Writing the chip

### What was found

| | Opengear IM42xx | SLC/SLB, X15 board |
|---|---|---|
| chip | Intel 28F128J3A, 128 KiB blocks | 4 MiB, 16 bits wide at 0x1FC00000; make unknown |
| evidence | the unit, patch 0014 | the stock kernel's flash driver has only the AMD command set (0002) and its board data says width 2; U-Boot's is the CFI driver |
| never written | 0x000000-0x03FFFF | 0x000000-0x06FFFF |
| the two places | 0xF80000, 0xFA0000 | 0x200000, 0x300000 |
| there today | con-ng: erased by each update. Stock: zero padding (its data ends at 0xF1E303) | erased (read on 2026-12-24) |

### Ruling 1a: nothing is ever erased to write, change or repair a key

A block is a list of records, 512 bytes apart, the first at the block's start. A record is the
agreed layout (section 2): 256 bytes identity, then the key twice. It is 448 bytes. A new key (factory reset) or a repair goes in the
next erased place; an old key is removed by programming its bytes to zero, which NOR allows without
an erase. Only the first 64 KiB of a block are used, whatever its size (reading must
not need to ask the chip for it): 128 records. When they are used up a reset keeps the key it has, and says so.

Why: an erase is the one command that can destroy a whole block, takes up to seconds, and leaves
the only copy missing if the power goes. Without it the SLC's driver needs no erase command at all.
Both chip families allow bits to be cleared later (JFFS2 relies on it on the Opengear's).

The one exception is the Opengear's first key: a unit that still has stock's zero padding there
needs one erase of each place. `con-key create` does it, only for a block that is all zeros, or, with
`--clear` and a typed yes, one with other bytes; never for a block in which anything looks like a record.

### Ruling 1b: SLC: a small driver of its own, not MTD

`x15-keyflash.c` with a core that is tested on the workstation (`x15-keyflash-core.c`, as
x15-jtag's and x15-bootrec's), one root-only device `/dev/x15-keyflash`.

- It maps **two windows of 64 KiB, at 0x200000 and 0x300000, and nothing else**. The boot loader
  and the board data have no address in it: no fault in the driver's arithmetic can reach them.
- It knows three commands: identify, read, program one 16-bit word. There is no erase in the code.
- MTD (CFI, command set 0002, a map) would add the whole chip's driver, with erase, for two
  blocks; the Opengear's costs about 75 KB of zImage. A map cut to one window makes MTD misjudge the
  block sizes, since it lays the chip's block table from the window's start. The own driver should be
  under 10 KB. CONFIG_MTD stays off, and the image check goes on asserting it.

### Ruling 1d: a reset must never find a chip out of its read mode

Both boot loaders run from this chip. Out of read mode it answers with status or identity data
instead of code, and the unit would not start.

**SLC.** What is known of the reset line: nothing from a schematic. The restart is software only: the kernel
jumps to the reset vector (board-x15.c, x15_restart, as the vendor's did), and the watchdog is the kernel's own (softdog), which ends in
the same jump. **So no restart resets the chip**, and it must be reading before the jump. A power cut resets it for certain: a chip powers up reading.

- **No command cycle at start, at the driver's load, on opening or reading the device, or for `con-key status`.** Reading is plain
  bus reads. The chip is identified only at the start of a write, and by an explicit `con-key status --chip` (an ioctl; nothing in /sys, where
  a `grep -r` would trigger it). An image with this driver can therefore be installed before the owner's yes: it sends the chip nothing.
- Each command sequence (identify, or one word) runs from its first cycle to the last, the return to read mode included, with interrupts off. This is a
  one-processor machine: no task switch, softdog timer or restart can come between. A word takes about 10 us, 0.4 ms at most by the data sheets of this kind; after 1 ms
  it is given up. Every path ends with the reset command and a check that the chip reads again.
- A word whose time ran out: that write ends with an error; the chip was seen reading again. A chip that does not come back to reading: the driver refuses all further writes until the next start
  and says loudly not to restart the unit but to switch it off and on.
- Belt and braces: x15_restart, which panics and emergency restarts go through too, sends the read command, but only if a sequence was begun
  and did not end well. On a chip never written it sends nothing.
- A watchdog cannot bite inside a sequence (its timer needs interrupts). A power cut inside one leaves at most one word half programmed: section 2.

**Opengear.** Checked in patch 0014: the hardware watchdog's reset does not reset the chip; the CFI driver's reboot notifier puts it in read mode, and the board's
own restart writes the read-array command first, for a panic or an emergency restart. What neither covers is the hardware watchdog biting while the kernel hangs:
the CFI driver leaves the chip in status mode after a write until the next read. So con-key reads back after every write, before it does anything else, which puts it in read mode. The
rest, about a millisecond in each write, is the exposure every settings write to the JFFS2 has today, and a power cycle ends it.

AMD-type chips take their unlock cycles at the low address bits (A0-A10) in any block, so commands
need no address outside the windows.

**All X15 models.** The chip is asked, never assumed. All of this must hold, or the device can only
be read and the status says which one failed:

1. CFI answers, primary command set 0002, 16 bits;
2. its size is exactly 4 MiB, and the boot loader's `flash_start` and `flash_size` say the same
   (a smaller chip would show its boot loader again at 0x200000);
3. in the chip's block table, read from the bottom and also from the top (boot-block chips
   come both ways), each place starts a block, of the same size both ways, 64 or 128 KiB;
4. each place is erased as a whole, or begins with a con-ng record (or with a part of its mark, cut off, and nothing else).

**Which blocks:** one block at each of the two offsets, whether 64 or 128 KiB. Both are multiples of both sizes,
and in the middle of the chip, away from the small blocks at either end.

### Ruling 1c: Opengear: MTD, with partitions of their own

Patch 0014's table changes to:

| partition | chip | size | |
|---|---|---|---|
| u-boot, boot-config | 0x000000, 0x020000 | 128 KiB each | read only, as now |
| con-ng-settings | 0x040000 | 2 MiB | as now |
| con-ng-image | 0x240000 | **0xD40000** (was 0xDA0000) | |
| **con-ng-key** | 0xF80000 | 256 KiB | new |
| **con-ng-bootrec** | 0xFC0000 | 128 KiB | the boot record, at the address it has today |

con-flash erases whole partitions, so with the key in one of its own no command of con-flash can
reach it, by a fault or otherwise. The kernel's self-check covers the new ones.

- **Largest image: 0xD40000 = 13,893,632 bytes** (now 14,155,776). Today's is 7.4 MB. The limit is checked in
  con-flash, con-second, fwhelper.h, the page's logic.js and imagebin_check.py; one test compares the five.
- **con-flash's guard** gets con-ng-key as a name it refuses in every command, still demands exact offsets, and lets nothing end past 0xF80000.
- **test-write**: the last erased block of the new, shorter image partition (0xF60000 downward).
- **The boot record** was emptied by the image partition's erase. con-flash now empties it by
  itself (con-second clear), right after that erase and not before it: as long as the old image is still whole, a unit that loses its power starts it, and that start needs
  what the record says of settings changed on a copy. A record that cannot be emptied is said and does not stop the write.
- **restore-stock** leaves the key where it is, and says so. Stock's bytes there are padding. The
  copy is refused if its image reaches 0xF80000 or it has anything but padding (all 00 or all FF) from there on.
  The boot record's block is erased.
  The key then opens nothing in the flash, but still the sealed values in the copies on the USB
  drive: the text says to run `con-reset` first if the unit leaves your hands.
- **Units with a con-ng image already:** the update is run by the old con-flash, which erases the old, larger partition,
  so the new system finds both places erased. Later updates never touch them.
- **What remains:** an *older* con-flash, from an older image started over the network, erases the
  key with `install`. See section 6.

### Guards, each tested alone

| | SLC | Opengear |
|---|---|---|
| kernel | only the windows are mapped; no erase; a word is programmed only where it is erased, or to zero, or to complete the mark `con-ng was here` | u-boot and boot-config read only; partitions checked after registration |
| program | device's chip report whole; offset inside a place; target erased, or being zeroed | partition's name, offset, size, block size; u-boot and boot-config not writable; chip address computed again and held against 0xF80000-0xFBFFFF |
| content | never over a place that is neither erased nor a record | the same |
| birth | off in the image until switched on (section 3) | the same |

Tests drive each guard with the others switched off, and hold the rest of the emulated chip
against its picture from before, byte for byte, after every test.

## 2. The blocks, and reading them at start

Numbers are big-endian.

| at | bytes | identity |
|---|---|---|
| 0 | 16 | `con-ng was here` and a NUL |
| 16 | 8 | format (1), make (1 SLC, 2 Opengear), zeros |
| 24 | 16 | the unit's UUID, random, made once |
| 40 | 40 | time of birth (0 if the clock was not set), version that made it |
| 80 | 44 | model, the two MAC addresses |
| 124 | 84 | zeros |
| 208 | 48 | SHA-384 of bytes 0-207 |

| at | bytes | key, at 256 and again at 352 |
|---|---|---|
| 0 | 8 | `CONNGKEY` |
| 8 | 8 | key number: 2 bytes generation (1, 2, ...), 6 random bytes |
| 16 | 32 | the key |
| 48 | 48 | SHA-384 of bytes 0-47 |

The random part of the number makes "another unit's key" and "damaged" two different messages.
The number is no secret.

**Reading.** Every record of both blocks is read twice; what differs between the two reads counts
as unreadable. A key copy counts if its marker and checksum are right, whatever the identity says.

- The key in use is the valid one with the highest generation; a tie goes to the lower chip address.
- Any other valid key is kept for opening values that name it, never for sealing.

**States** (`/run/con-ng/key/state`, and `con-key status`):

| state | meaning | the unit does |
|---|---|---|
| `ok` | the key in use has a whole record in both blocks (another fault, such as an unsteady place, is said beside it) | seals and opens |
| `weak` | good in one block only | the same, repairs, alert if the repair fails |
| `none` | no key, nothing sealed | as today |
| `lost` | no key, but sealed values exist | alert; makes no key by itself |
| `unusable` | chip unknown or not readable, place not empty | as today; says why. A login check that needs a sealed secret or key refuses: nobody knows that the key is lost |

**Repair:** a block without a whole record of the key in use gets one, in its next erased place. Not when:
two reads differed (a chip that reads badly is not written), or
fewer than 16 erased places are left (kept for factory resets). One try at each start; read back and compared.

**Power lost during the first write.** Order: block A the 16 bytes of the mark by themselves (a chip that takes 32 bytes at once
can leave any of them written: so a place that was begun is known as con-ng's), the identity, key, key; read back; block B
the same; read back; only then may anything be sealed.

| cut | next start finds | does |
|---|---|---|
| before any whole key copy in A | no key, one used place | a new key in the next place (nothing is sealed yet) |
| after a whole key copy in A | that key, `weak` | completes B, and A's second copy with a new record |
| in B | the same | completes B |

**A worn or unwritable block:** three places are tried. The first sealing needs both blocks good:
until then values stay as they are today, which loses nothing. A unit that has sealed already goes on with one block, with an alert.

## 3. Birth, and who holds the key

**Birth is off in the build.** Switching it on is a commit of its own, after the owner's yes and the hardware tests. Until then only `con-key create`, typed by root and confirmed, writes. So an image with this
feature can be installed and tested without a write to the chip. Switched on, a unit in state `none` makes its key at
its first start.

- **Randomness:** getrandom() without flags, which waits until the kernel's generator is ready.
  Birth runs in the background: the first start of an Opengear can wait 100 s for that, and the consoles do not.
- **Program:** `con-key`, as root. SLC: a command of con-consoled (Go). Opengear: a C program with
  libcrypto, which the image has.
- **The key itself never leaves that program.** It derives one key for the console service:
  HKDF-SHA-384, salt `con-ng master key 1`, info `console settings` and the key number. That derived key goes to
  `/run/con-ng/key/settings`: RAM, owner consoled, 0400, in a folder that is root's. A restart of the
  service finds it there. Other users of the key later get other info words.
- **Opengear:** con-consoled holds nothing of OpenSSL, to save RAM, and that stays. It runs `con-key seal` or `open` (a line for each value, texts in base64), once for
  a whole file, over a pipe (as con-aaa), as consoled, 5 s at most. The time on the unit's processor must be measured.
- **No way out:** no command prints either key; `con-key status` shows state, key number, UUID, chip
  and what is sealed. /run is in no copy. A test plants a known key and searches the page's answers, backups, drive
  copies, logs, activity record, off-box archive, mothership messages, recovery store and process arguments for it.

con-consoled's account is as good as root by design (it writes the accounts), so hiding the derived key from it would protect nothing.

## 4. A sealed value

Text: `con-ng:1:KEYNUMBER:BASE64`, the key number as 16 hex digits, BASE64 (standard, padded) of
nonce (12) + ciphertext + tag (16). AES-256-GCM, a random nonce for each sealing (Go:
`cipher.NewGCMWithRandomNonce`, which the FIPS mode takes; C: OpenSSL's EVP and getrandom).

**Bound to its place.** The additional data is a list of texts, each preceded by its length (4 bytes):
`con-ng sealed 1`, the key number, the kind, then:

| kind | bound to |
|---|---|
| `system-password` | number, host, TCP port, user name, accepted host key's fingerprint, protocol (`ssh`; always named); then the domain, a text of its own, only if the login has one (screens) |
| `system-key` | key's name, public half's fingerprint |
| `offbox-password` | the server it was entered for (the record's `password_for`) |
| `offbox-key` | the public line |
| `aaa-secret` | mode, transport, servers, server name |
| `ldap-bind` | encryption, servers, server name, search account |
| `aaa-client-key` | the certificate beside it (the first one in the file, base64); a key still waiting for its certificate: the word `pending` |
| `snmp-auth`, `snmp-priv` | engine ID |
| `users-key` (reserved, not used yet) | the SHA-384 of its public key |
| `ups-password` (reserved, not used yet) | server, port, user name, UPS name |
| `wifi-password` (reserved, not used yet) | the network's name |

`users-key` is the private key for users pushed from a mothership, in a file of its own
(`mothership-users.json`). A unit that cannot open it makes a new pair, so the file is no "stored login": it
holds up neither a new master key nor an update to an image that reads no sealed values.
`ups-password`, for a UPS over the network, and `wifi-password`, for the hotspot, follow the same rule in
`ups-sealed.json` and `wifi-sealed.json`. They cannot be made anew: whatever uses them has to say itself that the
password must be entered again after a new master key.

A system reached by Telnet has no login: nothing is ever sealed, lost or asked for again for it. A change
from SSH to Telnet removes the saved password, also one that cannot be read; back at SSH it starts without one.

So nobody with a card can move a password to another record, nor point its record to a machine of
their own and have the unit send it there.

Shared vectors: `console-c/tests/fixtures/sealed/v1.json` with a published test key, read by the Go and the C
tests: opening, sealing with a given nonce (tests only), and each way of being refused.

## 5. What is stored, and what is sealed

Found by reading both makes' code. "Backup": what a downloaded backup holds of it today.

| secret | file in the state folder | makes | backup | ruling |
|---|---|---|---|---|
| defined systems' passwords | systems-secrets.json | both | no | **sealed** |
| the keys they log in with | systems-secrets.json | both | no | **sealed** |
| off-box server's password and SSH key | offbox-backup-secret.json | both | no | **sealed** |
| RADIUS/TACACS+ shared secret | aaa.json | both | in clear | **sealed**, in the backup too |
| private key for those servers over TLS | aaa-client.pem, aaa-key.new.pem | both | in clear | **sealed**: it is the shared secret's counterpart |
| SNMP trap keys | snmp-keys.json | SLC | no | **sealed** |
| login passwords, root's, the recovery account's | users.json, root.hash, recovery.json | both | hashes | stay hashes |
| web page's TLS key | tls-key.pem | both | in clear | not sealed |
| SSH host key | ssh/ | both | no | not sealed |
| mothership link's key | uplink/, mothership-key.pem | both | no | not sealed |

Why the last three stay as they are: none of them opens another device. Whoever has one can pose as the unit until it is replaced,
and each is replaced with one step (new certificate, factory reset, join again; the mothership can end a link). Against that:

- sshd and lighttpd read their keys as files, before the service runs. A key that cannot be opened would take away the ways in
  when the owner needs them;
- the web key is in the backup so that a replacement unit takes over the certificate;
- con-uplink's account is separate because it faces the network; it should get no key to anything.

**Where sealed values are kept.** Files that older images rewrite must not hold them, or an older image
would drop what it does not know:

- systems-secrets.json, offbox-backup-secret.json and snmp-keys.json get a neighbour,
  `systems-sealed.json`, `offbox-backup-sealed.json`, `snmp-sealed.json`. The neighbour is written and flushed first, then the
  plain value goes. An older image never touches the neighbour.
- aaa.json: a field `secret_sealed` in place of `secret`; the PEM files: a block `CON-NG SEALED KEY` in place of the
  private key, with the sealed text as it is on a line of its own (so one search finds what is sealed, in every file). An older image finds the setting unusable, uses the unit's own passwords as it does when no server answers, and
  leaves the file alone.

A plain value beside a sealed one for the same record wins, and is sealed: it was entered later, on an older image.

## 6. Moving over, and the way back

This is the point on which a mistake costs the owner an outage.

### Ruling 6a: values are sealed only when every other con-ng image the unit can start can open them

Images that can carry the file `/usr/lib/con-ng/reads-sealed-1`. Root looks for it at each start and after each image is written:

| | images looked at | how |
|---|---|---|
| SLC | the other bank | its system partition mounted read only for the look |
| Opengear | flash, and `second`, `previous`, `next` on the drive | four bytes in the image's boot stub (the end of the version's place), which make-imagebin.sh writes if that file is in the root file system |

| found in the others | form of the values |
|---|---|
| all can, or no con-ng system there (stock, empty) | sealed |
| one cannot | in clear, as today; one already sealed is **put back in clear** |
| cannot be told (does not mount, drive away) | stays as it is |

So the first update to this feature changes nothing but the software. The values are sealed when the second bank, or
the last older image on the drive, has gone as well. Until then the status line says so: "Stored passwords are not encrypted
yet: bank 1 holds 2a59255, which could not read them."

Considered and dropped: sealing at once and keeping a clear copy for the older image (protects nothing); sealing at once and
warning (the owner loses the logins in exactly the outage that causes a fallback).

**Opengear, `previous`:** the older image kept behind the second one would hold sealing up until the next
update. `con-key encrypt` says what holds it up and, after a typed yes, deletes such a `previous` image. It is never deleted unasked, nor while it may be the only one that is known to work (`con-flash drive-needed`, the question that `con-usb prepare` asks too).

### Ruling 6b: an older image is made able to run before it can be started

con-update (SLC) and con-flash (Opengear: update, stage, trial, second) see that the image being written cannot read sealed values.
They say so in the question they ask, put the values back in clear, check that, and only then
make the image startable (SLC: `boot N` is refused until then; Opengear: before the first erase, or before the image is put in place on the drive).
If the values cannot be put back in clear, because the key is lost, the command says which logins that image will not have, and asks.

### Stopped at any point, or two at once

The rule that must hold at every moment: **an image that cannot read sealed values can be started only while the values are in clear.**

- One lock (`/run/con-ng/con-key.lock`) covers the look at the images, every change of form, and in con-update and con-flash the whole of a write, from before the values
  are put in clear until the image is whole or given up. The look at start waits for it, a minute at most (a start of the service alone: 10 s), and a factory reset two at most. con-key asks its question before it takes the lock, and looks at everything again once it has it. Without that, a look in the middle of a write would find a half-written
  image, take it for none, and seal again.
- A second con-update or con-flash finds the lock taken and ends, with nothing done.
- Killed: the lock goes with the process. The image is not startable yet (con-update writes its first block last; con-flash puts a file in place by renaming it), so sealing again at the next look is right.
- Power cut: the same, at the next start. The look comes before the service reads its stores.
- Opengear, flash image written directly: the values are in clear before the erase, so whatever ends up there may start.
- `boot N`, `--trial`, `try-second`, `use-flash` look once more at the image they are about to start, and refuse while it could not read what is stored.

A test stops both programs at each step, by kill and by power cut, and runs two at once; after each it asks for every startable image: can it read what is there?

### As built (milestone 3)

- **SLC image:** the kernel must know `x15-keyflash` and the system hold the file; the system image also says so in its last 4096 bytes, so that con-update can tell before it can be mounted. A kernel or
  system without that is taken for old.
- **A login that the key does not open** (this replaces the last paragraph of 6b): con-update and con-flash do not ask, they refuse, name it, and write nothing. Entered again or removed, the way is free.
  This includes `con-flash install` in a system started over the network. Simpler, and nothing can be lost by a hasty yes.
- **The change of form** is made by the service's program, run as the service's account by root's `key-form` (`con-consoled reform`), whether or not the service runs. The service asks for the form at each write.
- **A clear value beats a sealed one** of the same login: only an older image, later, can have written it. A value whose definition is missing is kept, not dropped.
- **The lock of the stores** is a file of its own in Go (`sealing.lock`): the folder's lock is held by the user store around whole changes, and a second one in the same program would wait for ever.
- **`next`** counts although only `--trial` starts it. **`previous`** counts because S00second starts it when the second image fails.
- **At the Opengear's start the drive is not in use yet**, so a sealed unit stays sealed and one in clear stays so until the start is confirmed (`confirm-image`), which looks again.
- **A unit whose internal drive is never in use** stays in clear, and `con-key status` says so.
- **Only one con-key or con-flash at a time:** con-flash does not wait for con-key's lock, it ends.
- **Restart and shutdown:** con-power takes the same lock (it waits 5 s) and keeps it until the unit is down. An SLC whose flash chip did not come back to reading (the driver says so with ENOTRECOVERABLE, con-key notes
  it in `/run/con-ng/key/stuck`) is not restarted, by con-power or con-reset: it is to be switched off and on.
- **An answer that may be another next time is no answer:** a key that cannot be read just now, or a con-key that does not run, is never taken for a lost key. The login check then refuses; it does not fall back to the unit's own passwords.
- **con-update** learns only from the end of a system image whether it reads encrypted logins, and it has not the room to keep it aside. Refused then, the bank has no system: it says so. (An older kernel is refused before anything is written.)
- **A system that was not unpacked whole** (Opengear, S00second's `/run/con-ng/not-whole`) reads the key and the logins, and writes neither: con-key makes, repairs, renews and zeroes no key, key-form changes no form, the stores and a restore refuse
  every change, con-flash refuses an image that could not read encrypted logins. A factory reset there clears the settings and says that the key is the old one.
- **Older drive copies:** `con-usb copy-alone`. After a change back to clear a new copy is made at once, for an older second image that may start on it.

### Moving a value

The service itself converts, as the owner of the files, at its start and when root's look changes the wanted form.
For each file: write the new form, flush, read back, open and compare, only then remove the old. A cut
at any point leaves at least one form whole. On the SLC the old file's bytes are overwritten before it is deleted.

### What remains

1. An older image that gets onto the unit past con-update and con-flash (the card written in a reader, network recovery): it starts, its
   consoles work, but the stored logins are missing and an outside password check falls back to the unit's own passwords. Nothing is lost: back on the newer image they are there again (also a
   password that was deleted on the older image meanwhile).
2. Opengear: an older image started over the network whose `con-flash install` or `restore-stock` is run **erases the key**. The logins must be entered again.
3. Old clear text can remain in the medium: freed blocks of the CF card and of JFFS2, drive copies and log-card backups from before. Who needs certainty changes those passwords once they are encrypted.

## 7. Backups, copies, restores, resets, faults

**Backup and off-box backup:** as today, but the RADIUS/TACACS+ secret and client key are in them sealed. The systems', off-box and SNMP secrets stay left out.
The archives themselves are not encrypted (the owner's decision).

**Restore on the same unit:** everything works. **After a factory reset, or on another unit:** the outside check's secret cannot be opened. The restore says
so before it is confirmed; the setting is kept, and until the secret is entered again the unit's own passwords count, as when no server answers. Backups from before, with the secret in clear, restore as they do now.

**Copies on the Opengear's internal USB drive:** they are used after a failover, by the second image on the same unit, which reads the same key.

- Systems' secrets: in the copies as now, in whichever form they have in use.
- **Off-box server's password and key: in the copies only in sealed form** (owner, 2026-12-24). The clear file, offbox-backup-secret.json, stays in LEFT_OUT for good and the switch OFFBOX_COPIED goes;
  offbox-backup-sealed.json is copied, whatever the key's state: S10settings compares the settings with a copy before S12key has looked for the key, and to nobody else does it say anything. So there is no setting that could put the clear value there. Not sealed yet, they stay out
  and con-usb status says why.
- Tests: after a failover onto a copy, an off-box backup is sent with nothing entered; the same copy on a unit with another key opens nothing, sends nothing, and asks for the password.
- Once the values are sealed, a new copy is made, and the older ones with clear secrets are overwritten, except one that waits for a decision.

**Log card (SLC):** new settings copies hold the outside check's secret sealed; up to 20 older ones hold it in clear until they are replaced. The unit says so once.

**Factory reset:** the settings go first, as today; then a new key (next generation) in both blocks, read back; then the old key is zeroed. The UUID stays. A cut in
between is finished at the next start: the higher generation counts, and an older key is zeroed once nothing names it. If the chip cannot be written, the reset still completes
and says that the key is the old one. A reset makes no key on a unit that has none while birth is off.
Opengear: the key is renewed only if the settings that the flash holds go too (not in a system from the network, nor with con-ng.settings=ram); a mark on the settings has the next start finish it. (Where the flash's settings could not be used and are
made new, a cut in the moment between that and the new key leaves the old key: nothing is encrypted with it any more but on a drive that was away.)

**What a person sees:**

| | seen | to do |
|---|---|---|
| the chip cannot be read this time | ALERT "cannot be read" | restart; `con-key status` |
| key lost, chip dead | ALERT at each start, a line on the status page, the systems marked "login cannot be read" | enter those logins again. They are kept in clear, and that is said, until `con-key create` makes a new key (it lists what is given up and asks for a typed yes) |
| one block damaged, repaired | a line in the activity record | nothing |
| one block damaged for good | ALERT once | nothing at once: the other holds the key |
| card from another unit | "encrypted by another unit" | enter them again, or put the card back |

A new key is never made by itself while a sealed value exists.

The state folder's `unit-id`, by which a restore knows its own unit's backups, stays what it is, and is not joined with the UUID: it changes at a reset on purpose.

## 8. What this protects against, and what not

Protected, once sealed: a downloaded or off-box backup, a pulled CF card, log card or USB drive, a drive copy used in another unit. None of them gives away a login to another device.

Not protected:

- **the whole unit**, stolen or borrowed: it has the key and the values;
- **a whole-chip copy together with the settings**. On the Opengear the settings are in that same chip, so such a copy alone has everything;
- **root or an administrator on the running unit**, or someone who takes over the console service;
- the users' password hashes, web certificate key, host key and mothership key (section 5): readable on a card as today;
- clear text left over from before (section 6), and logs or device configurations in which a password was typed;
- the key is not protected by the chip, and nothing here checks which software starts.

## 9. Building it

1. Shared: block format, sealed format, vectors; Go and C.
2. The chip's side: x15-keyflash with a model of the chip (64 and 128 KiB, boot blocks at the top, at the bottom and none, wrong size, other command set, a word that does not take, a cut after every word); patch 0014 and
   con-key against a file-backed stand-in and mtdram, a cut after every write.
3. con-flash, con-second, con-usb, with their tests.
4. Stores in both services; the look at the other images; con-update.
5. Resets, restores, status texts, user guide; image checks for the kernel options, partitions and marker file.

On hardware, each with the owner's yes: `con-key status` alone (SLC: puts the chip into its query mode for a moment, which stores nothing), then `create`, a restart, a
failover, a factory reset; the time of `con-key open` on the Opengear.

## 10. For the owner

1. **The first write**, on each unit: a separate yes, when the build is tested.
2. **When sealing begins** (6a): recommended as above. The price: passwords stay in clear until both banks, or all the images on the drive, are new.
3. **Web certificate key, SSH host key and mothership key stay unsealed** (section 5): recommended.
4. **A replacement unit** no longer gets the RADIUS/TACACS+ secret or client key from a backup: they are entered again. This follows from "restore to another unit: entered again"; the restore page will say so.
