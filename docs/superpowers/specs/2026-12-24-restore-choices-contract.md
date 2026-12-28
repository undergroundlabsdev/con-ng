# Restoring a settings backup: what is chosen (contract, both makes)

The owner's decision: whoever restores a backup says whether the **defined systems** and the **USB consoles** in it are restored, and for
each separately whether their **settings** and the **access rights** to them are. All four are off unless asked for. Everything else in the
backup is restored as before.

A unit without USB consoles knows the two USB choices all the same, and treats them as not made. (A release from before the USB consoles refuses them.)

## 1. The rule
A right goes only to the device it was given for.

**The same device** at a number, in the backup and on the unit:
- a system: the same `host` and `tcp_port`, both as text and number are in systems.json, and not two accepted host keys (`host_key`, as text) that differ: where both
  sides have one, it must be the same. Where one or both have none (empty or missing), the address decides, and note 8 says so. Its name, user name and login keys do not count.
- a USB console: the same `by`, `vendor`, `product`, `serial` and `iface`, and with `by` "socket" the same `path` too. One by serial number and one by socket
  are different. **One by socket is never the same** if the backup is not known to be this unit's (section 7): sockets have the same names on every unit.
- On one side only, or on neither: not the same. Where the unit's own file cannot be read, no number is the same.

What a user may do on a number after the restore, by the two choices of its kind:

| settings | rights | the settings | the rights |
|---|---|---|---|
| no | no | the unit's | the unit's |
| yes | yes | the backup's | the backup's, on numbers the backup has a device at; none on a USB console by socket if the backup is not known to be this unit's |
| yes | no | the backup's | the unit's where the device is the same; elsewhere none |
| no | yes | the unit's | where the device is the same: the backup's (no right there: none). Elsewhere the unit's |

Administrators have all rights always. On top of it:
- **A user is the same** by name and uid. A right of the unit's stays only if its user is in the unit's users.json now (a USB console's: if that can be read) and, with that uid, in the
  one after the restore. The others are gone for good. If the unit's users.json cannot be read, no right
  of the unit's to a system stays. A right of the backup's counts only if its user is in the backup's users.json,
  and in the one after the restore, with that uid. (A user without a uid in the backup's users.json gets one as always; the
  systems' rights in that same file are theirs.)
- **The login servers' rule** (`rights.ports` in aaa.json: which numbers a login server may give rights on), on a unit that takes rights from login servers (the
  Opengear takes none: nothing here about the rule or user-rights.json, notes C and 7 with them, is for it). The rule is a right on 101 to 116 and on 201 to 216, for each
  kind apart. With an aaa.json in the backup it is restored as always, but the numbers of a kind in it are:
  - rights not chosen, or no part of the kind in the backup (section 2): those of the unit's own rule;
  - settings alone: the same without the numbers whose device changes (one on neither side does not change);
  - rights alone: on numbers with the same device the backup's, on the others the unit's own;
  - both: the backup's, without its USB consoles by socket if the backup is not known to be this unit's.

  The unit's own are those of its aaa.json if it can be read and its rule is in force (`mode` not off, `rights.on`), else none. As a rule has one level for all its
  ports, numbers of the unit's own come over only if the backup's `level` is not higher than the unit's (watch, use, manage), else they are left out. The backup's
  are those in its file, in force or not. Without an aaa.json in the backup the unit's stays, without the numbers whose device changes.
  Nothing else in the file is touched, and it is written anew only if the numbers change. `ports` is then `all` for all serial ports, or ranges (`1-4,7`), then the other
  numbers in order (`all,101-103`). With no number left it is `none`, a new value: valid in a rule only, not in a server's answer; the pages show it and take it.
  An older release takes a file with it, or with a number from 201, for damaged: the outside check is off there and the unit's own passwords and rights count (the guide says so).
  There is no form that it reads as "no rights": the ports must name at least one, and with `on` false the unit's own rights count.
- **What the login servers gave** (user-rights.json) is dropped when users.json is restored, as before, and when any number's device changes.
- **The mothership's right to the systems** (mothership-systems.json) is one of the rights to the systems, and for all of them at once. Both chosen: the backup's
  (none in it: `none`, here and below). Settings alone: the unit's stays if every system of the backup is the same device on the unit, else `none`. Rights alone: the backup's if
  the unit has any system and every one is the same device in the backup, else the unit's stays, and the answer says so. Neither: the unit's.
- **Logs**: every number whose device is not the same before and after is in the list of held logs (system-logs-held.json,
  usb-logs-held.json) before anything else is written; its folder is set aside at the next start. Without the settings chosen no device changes.
- **Passwords and private keys** of the systems are in no backup. The unit's stay as they are when the systems' settings are not restored; when they are, the rules at the
  start of the service stand (a password stays only for the same address, TCP port, user name and host key).

## 2. What belongs to which choice
| file | choice |
|---|---|
| systems.json, system-keys.json | systems, settings |
| `systems` in users.json, keys 101 to 116; mothership-systems.json | systems, rights |
| usb-consoles.json but for `rights` | USB, settings |
| `rights` in usb-consoles.json | USB, rights |

- Keys 201 to 216 in users.json give nobody anything, whatever is chosen.
- **A backup without the part changes nothing there.** The systems' part is systems.json: without it the choices of systems change no system and no
  right, and a system-keys.json alone is not restored. The USB consoles' part is usb-consoles.json. A file with an empty list is there: with the settings
  chosen, the unit then has none.
- A backup without users.json has no rights: "rights" of systems and of USB consoles is then as if not chosen, and note 3 says so (with the settings, note 5 is given too).
- **What is not chosen is not checked**: a damaged systems.json, system-keys.json, mothership-systems.json or usb-consoles.json refuses the restore (400) only if a choice of
  its kind is on. Else it is passed over, read for nothing but the count in the answer.

## 3. The request
`POST /api/settings/restore`, the body the archive as before, the choices in the query:
`systems_settings`, `systems_rights`, `usb_settings`, `usb_rights`, each `1` (yes), or `0`, empty or missing (no). Any other value, or one
of them twice: 400 `systems_rights: 1 or 0`, with its name, and nothing is changed. A file is checked whole, as before, before anything is written.

On the unit: `con-settings [-y] restore FILE [CHOICE...]` and `con-consoled settings-restore FILE [CHOICE...]`, the choices as words: `systems-settings`,
`systems-rights`, `usb-settings`, `usb-rights`. Any other word is refused before anything is done. There too, none is on unless named.

## 4. The answer
`200 {"restored": N, "restart": true, "notes": ["...", ...]}`. `restored` is the number of files of the backup that were restored or taken in part, without usb-consoles.json.
`notes` is always there, a list of sentences for people, `[]` when there is nothing to say; the page shows them as they come, `con-consoled settings-restore` prints
the same ones, one a line after its own. Each only if it applies, in this order. First those of the backup as a whole:

- A. `This backup is from another unit, or from before a factory reset of this one: check the users and their access rights`, or, where either has no unit id,
  `It cannot be told which unit this backup is from: check the users and their access rights` (section 7). Whatever is chosen: the users are always restored.
- B. `Users who are not in the backup are gone, and their access rights with them: 2`: how many users of the unit's (name and uid) are not in the users.json after
  the restore. Not if the unit's file cannot be read.
- C. `What the login servers gave is gone: it comes back at each user's next login`: user-rights.json is removed, and there was one.

Then those of the defined systems, and after them those of the USB consoles, each kind's in this order (the names for systems; for USB consoles `USB consoles` and `USB-1`):

1. `Not restored: A, B, ...` with, in this order, what the backup has and was not chosen:
   `4 defined systems` (`1 defined system`; none: left out; cannot be read: `the defined systems (their file is damaged)`),
   `the access rights to defined systems` (if any user of the backup has one, or the backup's login servers' rule is in force and names a number the backup has a device at);
   for the USB consoles `3 USB consoles` (`1 USB console`; `the USB consoles (their file is damaged)`), `the access rights to USB consoles`.
   On a unit without USB consoles the last two are always among them if the backup has any. A release that knows none passes over usb-consoles.json, read
   for nothing, and says `Not restored: the USB consoles (this release has none)`.
2. `The backup has no defined systems: nothing was changed there` if a choice of the kind is on and its part is not in the backup.
3. `The backup has no users: no access rights to defined systems were restored` if the rights are chosen, the part is there and users.json is not.
4. `Access rights not restored, as another device is at the number now: NET-A, NET-C`: with rights alone, the numbers the backup has a right on (as in 1, the rule's too) whose
   device is not the same.
   For the USB consoles then `Access rights not restored, as these are told by their socket alone and the backup is not known to be from this unit: USB-1`: with the rights
   chosen, with or without the settings, numbers the backup has a right on that are by socket there. They are not in the list before.
5. `Nobody but administrators has a right now to: NET-B, NET-D`: with settings and no rights, the numbers with a device after the restore that is not the same as before.
6. `The mothership's right to the systems was not restored: it is for all of them, and not all are the same`: with rights alone, if the backup has another value than the unit and the
   rule kept the unit's.
7. `The login servers give no right any more to: NET-A`: numbers with a device on the unit that stays, that the unit's own rule had and that the rule after the restore does not have, or
   has while not in force; not where the backup's part was taken.
8. `Taken for the same device by address alone, as a host key is not known: NET-A`: systems only, with exactly one of the two choices: the numbers with the same device where
   one side or both have no accepted host key.

The activity record: `settings restored (N files); the service starts again` as before, N as in the answer. Then one line `settings restored: NOTE` for each note.
These lines never leave the unit ("unit only"), whatever they name.

## 5. The order of writing
All is made and checked first. Then:
1. the lists of held logs;
2. aaa.json as the unit has it, without the numbers whose device changes, if it has any of them;
3. usb-consoles.json, if it changes;
4. user-rights.json is removed, where the rule says so;
5. if a system's number changes its device: users.json with the rights on systems of the numbers that stay the same only, and mothership-systems.json with `none`. This is
   the step that makes a restore cut short by a power cut give no right on another device;
6. system-keys.json and systems.json and all the others, and last aaa.json, users.json as it is to be, and mothership-systems.json.

**From the page.** From step 1 until it ends, the running service gives nobody a right it had not given before, and writes none of these files again: it goes on with the users, systems and USB consoles
it had, and refuses changes to them and to the port settings (`the settings were restored: the service is starting again`), takes no new rule of the login servers (a login reads aaa.json), and refuses with the same words every request on the mothership's socket and every new
session on the attach socket (SSH to the ports). **It starts again in any case**: also if a write fails on the way. The answer is then 500 with the error and
`; the service starts again with what was written`, which is what a power cut there would have left. A restore refused before step 1 changes nothing and starts nothing again.

**By command** (`con-consoled settings-restore`, root). The service does not run while the files are written:
1. The backup is read and checked whole. Refused: nothing else happens, the service runs on.
2. An exclusive lock (`flock`) on `/run/con-ng/restore.lock` (root's, 0600, made if it is not there, never removed), tried for 1 s, as a service at its start has it for a moment; still held: refused, `another restore, or a factory reset, is under way`.
3. SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGTSTP and SIGPIPE are ignored from here on: a closed terminal does not cut it short.
4. The service with this state directory gets a TERM (found in /proc by its command line, `con-consoled -state DIR ... -listen`), after 15 s a KILL; if one is still there 5 s later, nothing is written and the
   command fails. As it ends it may still write its own files; none after that.
5. The accounts' lock; the plan is made again from the files as they are now; written in the order above.
6. Both locks and the signals are given back, and only then anything is printed: an output that takes nothing must not keep the service away.

**A reset** (`con-reset`, where there is a restore by command: the SLC). The service stopped, it takes the same lock before it removes anything, waits at most 10 s for it, then goes on
without. After a full reset it holds it until it has asked for the restart; after one of the users it gives it back before it starts the service. The Opengear has no restore by
command, and its restore from the page ends with the service, which con-reset stops first: nothing to do there.

**The service at its start**, still root and before it reads anything of the state, waits until it can have a shared lock on that file (none there: no wait), and gives it back at once.
The start script's loop starts it again by itself, so it runs again whatever became of the command: done, failed or killed (the kernel drops the lock with it).

## 6. The page
In the Backup tab, above the button Restore: one text, then a fieldset for each kind, legend "Defined systems" and "USB consoles" (the latter only where the unit offers them), each
with the checkboxes "Settings" and "Access rights", off whenever the page is loaded or another file is chosen. The text is tied to all four (`aria-describedby`):

> Leave these off unless you need them. They bring back old settings and old access rights. If another device has been connected under the same number since the
> backup, people could reach one they should not. After restoring, check who has access, and for USB consoles which adapter is plugged in where.

Notes are shown in a dialog that waits for the person (`alert`): the page itself goes to the login within seconds, when the service starts again.

## 7. Which unit a backup is from
`unit-id` in the service's state directory: 32 lowercase hex digits (16 random bytes) and a newline, 33 bytes, 0600. The service makes it at its start if there is none, or one not in
this form (which counts as none everywhere). It is made from nothing of the unit (no address, no serial number).
- The backup's manifest has it in a line `unit HEX`, right after the line `made ...`. A unit that has none (it could not be written, or no service has started yet) writes no such line; making
  a backup never makes an id.
- It is not one of the settings: no archive entry has it, and a restore never takes it over. A full factory reset removes it (all in the directory goes), so the unit gets a
  new one; a reset of the users does not.
- It goes to no mothership, is in no answer of the web UI and in no log line.
- On a restore, the backup **is this unit's** if both have one and they are equal. Both there and different: from another unit. One missing or not in this form, as in every backup made
  before this: it cannot be told. In the last two cases note A is given and no USB console by socket is the same.

For users and for systems at private addresses the note is all there is: uids begin at the same number on every unit, and the same address may be another machine elsewhere.
