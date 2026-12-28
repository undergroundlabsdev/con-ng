# Opengear IM42xx: the internal USB drive — second image, port logs, settings copies

Date: 2026-12-23. Follows `2026-12-23-opengear-flash-install-design.md` (one image in the NOR
flash). Owner's decisions: no two images in the NOR flash; the second image is on the internal
USB drive; the settings are copied there periodically, so that the second image starts with
them.

## What U-Boot can and cannot do

U-Boot starts, in this order: `image.bin` from a stick in the external port, the network
recovery (Erase held), the image in the NOR flash. It cannot see the internal drive and has no
fallback of its own. So the failover is con-ng's, made by the flash's system:

| Failure | Covered |
|---|---|
| the flash's system starts but its services never work (three starts) | yes |
| its start hangs or crashes after init's first script | yes: the watchdog or the 600 s limit ends it, which counts as a start |
| a new image that does not work, tried with `--trial` | yes, the flash is not touched before |
| power lost while the drive's image is written | yes, the flash is as it was |
| **power lost while the flash's image is written** (about two minutes) | **no: Erase + TFTP, or a stick with image.bin** |
| **an unreadable flash image, or a kernel that hangs before init** | **no: the same** |
| the second image's kernel hangs before init | a power cycle is needed; it then counts as a failed start of the second image, and after two the flash's system stays |
| both images bad | no: the same |

## The boot record

The last erase block of the partition con-ng-image (0xfc0000-0xfdffff), so an image may be
0xd80000 bytes long at most. A header, then 4-byte entries (type, argument, and both
inverted), written into erased bytes: a start costs two small writes and no erase; the block is
erased when it is full (over 32,000 entries) or with the partition at an update. An entry cut
by a power loss is skipped.

Types: S start, C confirmed, T a trial is asked for, F the second image is about to be started,
H the second image is healthy, X that start was not made (a trial, or the F just before it), N
back to the flash, U the settings were changed on a copy (with the change's number), V those
changes are settled.

`con-second` (C, no shell parsing of flash bytes) reads and writes it. It writes only if the
partition has the exact name, offset, size and block size, and holds a con-ng image that ends
before the block.

## A start

`S00second`, the first init script, in the flash's system:

1. arms the watchdog, before anything else;
2. asks the record: a trial asked for: that image, once; three starts not confirmed (or a second
   image that was healthy and has taken over): the second image, if it has not failed twice
   since; else the flash's system goes on;
3. for another image: writes the try into the record, and starts one limit of 180 s over all
   that follows. Only then is the drive touched: its system partition mounted read only
   (waiting at most 20 s for it), the image read into memory, SHA-256 and its parts checked
   there, the very bytes checked given to `kexec_load`, and started. A failure that is noticed
   (no drive, no whole image) takes the try back and the flash's system goes on; but not once the
   limit has fired: then the try counts, whatever the drive still answers before the restart.

So a hang or a crash of the USB controller, the mount or the load costs one try. After two
(a trial: one) the flash's system starts without touching the drive. A try that cannot be
recorded is not made, since nothing would count it.

After two failed tries the second image is tried again only after every third further
unconfirmed start of the flash's system, or after every one if it had been healthy before:
two short power cuts must not leave the unit for good on a system known to be bad. If it was
never healthy, every other retry takes `previous` first.

The kexec looks like a network recovery to the image: all of image.bin at 0x400000, stub and
zImage at 0x8000, an ATAG list at 0x1000. The stub needs no change; the command line has
`con-ng.second=failover` or `trial` as well. It is done before any driver has been used (no
network, no log, only the drive read): the network chip's DMA has not been started, the flash
is put back into read mode by its driver's reboot notifier, and the watchdog's driver stops the
timer.

The root file system is a tmpfs, and the kernel's own limit for it is half of the memory at that
moment: too little for the files when the booted image is kept in memory (from RAM: a network
recovery, a stick, the second image). So it has a limit of its own, the same for every start
(`CONFIG_INITRAMFS_OPTIONS`, `size=20480k`; a small kernel patch, later kernels have
`initramfs_options=`). Not ramfs: that has no limit, and a program that fills "/" would then take
all of the memory. The build fails if the files leave less than 2 MiB of the limit, or the limit
too little memory for the worst start (`imagebin_check.py`); `make opengear-boot` starts the
image in qemu with the unit's memory and compares every file.

The archive holds first what a start needs to give way (`order-cpio.py`), and last
`/var/zz-end-of-image`. If that is missing or the kernel says that the unpacking failed,
`S00second` says so before anything else: the second image restarts to the flash's system at
once, the flash's system starts the second image at once, while the record's bounds allow it.
Such a system is never confirmed as healthy.

`S98bootconfirm` watches from the background: a start is healthy when sshd greets and the
console service takes connections, twice, 60 s apart, within 600 s. It is then confirmed. If
neither answers, and there is another image to try, the unit restarts. A unit that is shut down
sooner while healthy is confirmed at that moment. The limit holds only while a restart can lead
to another image; otherwise the flash's system runs on without one, and so it does after eight
unconfirmed starts even if the second image is preferred (its drive may be gone for good).

Restarts by force (`usr/lib/con-ng/force-restart`): `sync` in the background, 5 s, the
watchdog's feeder killed, `reboot -n -f`. So a drive that never answers cannot hold it up, and
if the kernel hangs in it the watchdog resets the unit. It holds `/run/con-ng/restart.lock`, the
same lock con-flash takes before it writes the flash: a forced restart waits for the write (and
finds, under the lock, that it is no longer wanted), and con-flash writes nothing while one is
under way. An ordinary shutdown gets a limit of 300 s over all its scripts.

A healthy second image goes on at later starts too (no switching back and forth) until an
update of the flash or `con-flash use-flash`.

## Updates

`con-flash update` writes the image to the drive (`next.bin`), reads it back, then writes the
flash from RAM, so that a drive failing meanwhile cannot spoil it. The second image stays the last one shown healthy: only when the flash's new
image is confirmed does `next` become `second`, and `second` `previous`.
`update --trial` starts it once from the drive and leaves the flash alone; from the trial (or
later) `update --staged` writes the flash. Without the drive, an update works as before and
says so. `con-flash second [FILE]`, `try-second`, `use-flash`, `status`.

## The drive

Found by its place, never by its name: port 1 of the bus of PCI device 0000:00:0c.2, and only
if exactly one disk is there. `con-usb prepare` erases it, after saying what is on it and only
if `erase` is typed; it looks the drive up again then, and stops if it is not the same one. Then the
places of earlier settings copies are overwritten with zeros: today's partition 1 always, whatever the table
says, and any partition labelled `con-ng-system` elsewhere. Each is labelled `con-ng-wiping` first and
overwritten from its end, the label last, before the table changes: after a cut-off run the next one still
finds it. If it cannot be done, nothing is made. Nothing is ever formatted by itself. No file is named image.bin.

- partition 1, 512 MiB, ext4 `con-ng-system`, root's (0700): `images/`, `settings/`;
- partition 2, 4 GiB, ext4 `con-ng-logs`: `port-logs/`, at most 3000 MB of earlier days;
- the rest (about 10 GB) free, for a recovery file store and defined systems.

ext4 with a journal, and only features kernel 5.3 knows (e2fsprogs' defaults now include
`orphan_file`, which it cannot mount). A partition that is not clean is checked in the
background by the drive's service (`S15usb`, `con-usb run`), with the port logs in RAM until
then: the boot and the ports never wait. TRIM is not relied on: a stick's bridge seldom passes
it, and the drive is nearly empty.

Folders `port-N` of the unit's ports and of the defined systems (`port-101` and up) are treated
alike. The drive keeps a list of which system each number was (`.systems`); a folder whose number
now belongs to another system is set aside as `port-N.removed-DATE-TIME` before the drive's logs
are shown.

The port logs start in RAM. The service copies what is there to the drive, then lays the
drive's folder over the RAM one; the console service follows. If the drive fails or goes away
the RAM folder is used again, with an ALERT.

## Settings copies

Files `settings-NUMBER-ORIGIN-ID-SHA256.tar`, 0600 in a 0700 folder. The service looks every
15 s; a change is copied once it has stood still for one round, the activity log alone at most
hourly and at shutdown. Unchanged settings are not written. A copy is made in RAM, written as
`.new`, synced, read back from the drive, then renamed. The last three stay.

If the flash's settings cannot be mounted or hold no con-ng settings, `S10settings` puts the
newest whole copy into RAM, for the flash's system and the second image alike. It is said on
the console, in the activity log, in `con-flash status` and in the web status. If the newest copy is
damaged, an older one is used with an ALERT: it may hold a removed user.

What is in no copy is one list, `LEFT_OUT` in con-usb: the port logs, the random seed, the
partition's marker and con-usb's own work folders.

`console/systems-secrets.json` (passwords and private keys for other devices, in clear) is in the
copies (owner, 2026-12-24; left out before), so that the systems work after a failover.
- Only this unit's own copies give it. From another unit's, or one whose unit cannot be told, it is
  left out with an ALERT, and the status line asks for the logins until the first is entered.
- It goes with the systems it is for: `settings-to-flash NUMBER` takes it with `systems-settings`, else
  the unit's own stays. A copy without it (an older release's) leaves the unit's own, of which the
  service uses only those whose host, port, user and host key are the same.
- `systems.json`, `system-keys.json` and it are of one moment in a copy. The service holds the state's
  folder (`flock`) while it writes them; `folder_out` looks at them with the folder held before and after
  the tar, and begins again if one has changed.

The list of the systems' held logs
(`system-logs-held.json`) and the activity record, both its files (`audit.log`,
`audit.log.keep` and their older halves), are copied but do not count as changed settings.
So are the databases that mothership sends (`uplink/mothership-db.json`, `mothership-tags.json`).
The unit's key and certificate there do count: a renewed certificate makes the older one useless.

Root goes nowhere by path in a folder another account can write to (a folder in there, swapped
for a link meanwhile, leads anywhere). Such folders in the settings (by their owner; `uplink`
and `recovery` by name) are in no copy, and a copy put in place leaves them alone. con-uplink's
goes along if its helper `uplink-files` is in the image: it copies the enrolment, as that
account, to a folder that is then closed to it; only plain files of its own are taken from
there. A copy is unpacked only below folders that are root's alone, and the helper empties the
older `uplink`.

The same holds for the console service's own folders, `console/` and the port logs. Its account
does the work itself (`usr/lib/con-ng/consoled-folder`): it packs `console/` into a tar that root
only stores (`console.tar` in a copy) and never opens, unpacks it into a folder that is not yet in
its place, lists and sums its files, and empties its folders, after all its processes are ended.
It changes to that account with BusyBox's `setuidgid`: `su` writes a line in the log each time.

A copy put in place needs room beside the settings in use: for a moment `console/` is there three
times (the old one, `console.tar`, the new one). With ordinary settings, about 200 kB as JFFS2
compresses them, that is 600 kB of the partition's 1.5 MB or so (calculated). If it does not fit,
the settings in use stay whole and the ALERT says why.

### Changes made on a copy, and the flash's settings return

The newer settings win, by themselves, so that a removed user or an old password does not come
back. "Newer" never goes by the clock. Each change on a copy gets the next number, written into
the flash's boot record (U) and into the settings, hence into the next copy; the settings also
keep the checksum of the contents their copy was made from. `S10settings` calls `con-usb settle`
before any service starts. The copy wins only if all of this holds:

- it was made by this unit on a copy (origin `usb`, the same settings ID) and is whole;
- its number is the last one in the boot record: no later change is missing from it;
- the flash's settings are still exactly those it was made from: nothing was changed there.

It is put in place in steps that a power cut cannot spoil (the next start finishes or repeats
them), the flash's older settings stay on the drive as one copy (`kept-`), and the console, the
activity log and the web status say so.

Otherwise (both sides changed, the copy damaged or incomplete, the drive missing) the flash's
settings are used, and logins are refused rather than let in, until it is decided: with the copy
at hand, every user whose entry is not the same in both; without it, everyone but root. Root is
never refused: the owner may know no other administrator's password, and somebody has to be able
to decide. Root logs in with the password of the settings in use, which may be the one from
before the change; the ALERT, the page and the guide say so. Refused users cannot log in on any way in
(page, SSH, console); they stay visible in the user list. It ends with `con-usb
settings-to-flash`, `con-usb settings-drop` (this one works without the drive), or by itself
when the missing drive is back and the copy can win.

A copy that lacks a noted change (the power went before it was copied, or the drive was away) and
is used once more: an ALERT, everyone but root refused, and neither it nor what is changed on it
later wins by itself (it has no `.settings-base` any more). `con-usb settings-to-flash` accepts it.

A drop gives the settings a new ID and puts the old one on the list that con-reset uses
(`.reset-ids`): every copy with the old ID is erased when the drive is seen, whatever was changed
on it. The unit's older ordinary copies go with them; a new one is made at once.

When the flash's settings cannot be read there is no ID to compare: the newest whole copy on the
drive is used, even another unit's, if somebody has put another drive in; that one's link to a
mothership is then left out (a copy holds eth0's address of the unit that made it). The start waits for the drive only if the
boot record has an open change, at most 60 s.

### Rulings

1. **Changes made while a copy is in use** win when the flash's settings return, if that is
   certain; else differing logins are refused until an administrator decides (above).
2. **SSH host key and TLS key are copied**: the unit keeps its identity. The random seed never
   is (it would be credited twice), nor the port logs.
3. **con-reset** erases every copy and the drive's port logs, and records the settings'
   random ID, on the flash also when a copy was in use (then: every copy not of the new ID):
   copies on a drive that was away are erased when it is seen again. If they could
   not be erased it says so loudly. A stick's controller may keep old blocks that no command
   reaches: whoever disposes of the drive should destroy it.
4. A recovery system (network or external stick) neither uses nor makes copies.
   `con-ng.settings=ram` neither.
5. The copies are not encrypted: the key would lie in the flash beside them, and be missing in
   the very case they are for. Whoever opens the case can read the NOR flash as well.
6. The watchdog is armed first instead of last, so that a start that hangs is covered.
7. The kernel part of the image is unchanged (kexec was already in it).
8. A trial that hangs in its kernel needs a power cycle: the watchdog is stopped across the
   kexec, because the new kernel must be able to take longer than the timer's limit.
