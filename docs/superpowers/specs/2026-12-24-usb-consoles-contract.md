# USB consoles: the contract

What the Go service (SLC), the C service (Opengear), the root scripts and the shared page agree on. The design
(2026-12-24-usb-consoles-design.md) says why. Where this is silent: as for a serial port; for what comes and goes, as for
a defined system. Go code and its tests decide a doubtful point.

## 1. Numbers and labels
- Number n = 201..216, label **USB-1..USB-16** (n - 200). Never "USB-01". People may type it in any letter case; where a
  number is taken from people (con-attach, SSH) 201..216 is taken too.
- Order everywhere: serial ports, USB consoles, defined systems.
- A line that says "port 3" for a serial port says "USB-1" for a USB console; a pair: "port 3 and USB-1", "USB-1 and NET-A".
- Default SSH TCP port: 3000 + n (3201..3216).
- **Adapter**: one serial interface that is plugged in now. **Port**: a number an administrator has set up.

## 2. The state file: `usb-consoles.json`
In the state folder, mode 0600, at most 256 KiB (a change that would make it longer is refused), written whole (safefile). Missing: no
ports. It holds the ports, their settings **and the rights on them**; it is in a settings backup, and restored only where that was chosen (section 9).

    {"ports":[{"n":201,"what":"Cisco console","cable":false,
      "id":{"vendor":"05a6","product":"0009","serial":"ABC123","path":"1-1.2","iface":"00"},"by":"serial",
      "rights":[{"user":"bob","uid":2003,"level":"use"}],
      "name":"core-sw","off":false,"line":{"baud":9600,"data_bits":8,"parity":"N","stop_bits":1,"rtscts":false},
      "ssh_off":false,"ssh_port":0,"log_off":false,"syslog":false,"alerts":[],"idle_min":0,"device":""}]}

- From `name` on, the fields are `ports.json`'s (portcfg.Config), with its rules. False, 0 and empty may be left out,
  except `n`, `what`, `id` (`vendor`, `product`, `path`, `iface`), `by` and `line`. Unknown fields are ignored.
- `n` 201..216, each once. At most 16 ports.
- `vendor`, `product`: 4 lower-case hex digits. `iface`: 2 lower-case hex digits. `path`: section 3. `serial`: "" or 1 to 64
  characters 0x21..0x7e without `"` and `\`. `by`: "serial" (then `serial` is a good one, section 4) or "socket".
- `what`: 1 to 60 characters 0x20..0x7e without `"` and `\`. It is the **first name**: shown while `name` is empty.
- No two ports: with the same non-empty name; with SSH on one TCP port; with the same identity (section 4).
- `rights` (may be left out: none): by user name, each user once. `user`: a user name (users.json's rule); `uid`: 2000 or more; `level`: "watch",
  "use" or "manage". **A right counts only while users.json has that name with that uid** (a uid is not given twice): another user
  made later under the name has none.
- As Go writes it: indented by two spaces, one member a line, a newline at the end; members in the order above, `rights` between `by` and `name`,
  left out when empty (as `cable`); `id` always with all five. One port, whole:

      {
        "ports": [
          {
            "n": 201,
            "what": "Cisco console",
            "id": {
              "vendor": "05a6",
              "product": "0009",
              "serial": "ABC123",
              "path": "1-1.2",
              "iface": "00"
            },
            "by": "serial",
            "rights": [
              {
                "user": "bob",
                "uid": 2003,
                "level": "use"
              }
            ],
            (the members of ports.json's entry, from "name" on)
          }
        ]
      }

- A file that breaks a rule: no USB console is served, the reason is in the service's log, the API answers 503 with it, the
  file is left as it is, and nobody has a right on one. The rest of the service runs, and so do changes of users that give no right on
  a USB console.
- `usb-logs-held.json`: `{"held":[201]}`, as `system-logs-held.json`; not in a backup.

## 3. How an adapter is found
**Root's half** (`usr/lib/con-ng/usb-serial`, the same file on both boards, from branch usb-kernel; run by console-sync every
round, 2 s): loads the drivers' modules when a USB interface they know is there (cdc-acm; cp210x, ftdi_sio, pl2303, ch341), and
gives `/dev/ttyUSB*` and `/dev/ttyACM*` to the service's account, `consoled` on both makes (S70console: `-user consoled`), mode 0600, group as it was: nobody else opens them. The service loads nothing and changes no node.

**The service** looks every 2 s (no plug events are used):
- The names in `/sys/class/tty` that are `ttyUSB` or `ttyACM` and 1 to 3 digits; the first 32 by kind and number, the rest are
  only counted (`ignored`).
- `/sys/class/tty/NAME/device` is resolved. Going up from there, the first folder with `bInterfaceNumber` is the
  interface, its parent folder the USB device. The parent's name is the **path**: `^[0-9]{1,3}-[0-9]{1,3}(\.[0-9]{1,3}){0,6}$`.
- Read: `bInterfaceNumber`; the interface's `driver` link (its last part); the device's `idVendor`, `idProduct`, `devnum`,
  `serial`, `product`. Each at most 256 bytes. The driver is one of cdc_acm, cp210x, ftdi_sio, pl2303, ch341. Anything that
  does not hold: not an adapter, for this look.
- `serial`: trailing newline off; empty, longer than 64 or with a character outside 0x21..0x7e, `"` or `\`: "" (none).
- The **key** of an adapter: `PATH:IFACE@DEVNUM`, such as `1-1.2:00@7`. It is another one after each plugging in; a request that
  names an old one is refused. A changed key under the same name is an unplugging and a plugging in.
- The node is `/dev/NAME`. EACCES or ENOENT at open while the adapter is present: root's half is not done; tried again at the
  next look, said to nobody for 10 s.

**What it is** (`what`, `cable`), the first that holds; `, interface N` is added when `iface` is not "00" (N its value, decimal):

| | `what` | `cable` |
|---|---|---|
| 05a6:0009 | Cisco console | false |
| 04d8:00dd | MCP2221 (Palo Alto?) | false |
| driver cp210x | CP210x (Check Point or Cisco?) | false |
| driver ftdi_sio | FTDI cable | true |
| driver pl2303 | Prolific cable | true |
| driver ch341 | CH34x cable | true |
| a cleaned product text | that text | false |
| else | USB serial | false |

The page (alone) says, by these: `cable` true: name and rights go with the cable. `what` begins with "CP210x": "name and rights
go with the adapter: if it is a cable, they go with the cable".

Cleaned: only 0x20..0x7e without `"` and `\` (others dropped), runs of spaces made one, none at the ends, at most 40.

## 4. Which adapter is which port
- A **good** serial number has 4 characters or more, is not one character repeated, not zeros followed by one digit, and
  not (in any case) 1234, 12345, 123456, 1234567, 12345678, 123456789, 1234567890, 0123456789, 0123456789ABCDEF, 123456789ABCDEF.
- Known **by serial**: it is good and no other device present has the same vendor, product and serial number (interfaces of one
  device are one device). Else **by socket**.
- A port by serial matches: vendor, product, serial, iface. A port by socket: vendor, product, **serial as it is** (also ""), path, iface.
- A second device with the serial number of a port by serial is seen: the port becomes `by` "socket" for good, at the
  path it was last seen at (activity line), before any adapter is matched. So neither copy gets it unless it is in that socket.
- A port by serial that is found in another socket has its `path` written anew.
- Ports with the same vendor, product and serial number: all by serial (then of different `iface`), or all by socket; a file with a mix is
  broken. So an adapter set up while a port by socket has its vendor, product and serial number is by socket too, though it is alone now.
- An adapter that matches no port: **new**. It is not opened. Not kept on file.
- An adapter gets a port only by this match or by an administrator (section 6).

## 5. The life of a port
- Present and on: open. Unplugged: state `unplugged`; everything stays, SSH listener too; attaching is allowed. The terminal gets,
  once: `[USB-1 is unplugged: this goes on when it is plugged in again]`, and at the return `[USB-1 is plugged in again]`. What is
  typed while it is unplugged is dropped. The same words (without brackets) are lines in the port's log. Who attaches while it is
  unplugged gets the first line too, alone (not logged); who attaches when it is back and not open yet gets nothing, and the
  first line if it goes again before it was open. Unplugged since the service's start: nothing is said until it comes,
  then the second line.
- A read error of an open adapter: unplugged if a look that began after it does not find the adapter; a `port error` if one that
  began 1 s after it (or later) still does; at most 10 s are waited.
- State `not open yet`: present, and not open for the moment (the node is not given yet, just back).
- An unplugging is no alert and no `port error`. A present adapter that fails (a refused setting, an I/O error, no
  answer) is a `port error: ...`, tried again every 5 s, told once, as for a serial port.
- CTS and DSR in the list are as last asked, at most every 2 s and only when the list is asked for.
- Termios, opening and modem lines are exactly the serial ports' (raw, CLOCAL, both queues flushed at open; no DTR or RTS
  change of the service's own, no break). Before a close: flushed.
- **An adapter may answer late or never.** Open, settings, lines, break and close never hold up another port, the
  page or a look. A write is as a serial port's (flow control may hold it). Limit 10 s for each of the others (`no answer from the adapter`), then the port counts as failed. While a close has not
  returned, the node is not opened again by that port; there is one such close per port at most.
  A break first waits for a write that flow control holds, 10 s at most too (a serial port's break as well). What is asked of an
  adapter ends when its port is closed (unplugged, turned off, forgotten) and at the service's end, which waits for no adapter:
  the whole end fits well inside the start script's 10 s. Turning a port off asks the adapter nothing and waits for nothing.
- A line setting is read back (TCGETS) after it is set: a driver that changed the speed, data bits, parity, stop bits or RTS/CTS
  refused it (`the adapter does not take 230400 7E2`). A setting the driver refuses: the old one stays, `400 the port refused the settings: ...`.
- **Unsteady**: an adapter (by path and iface) plugged in more than 4 times within 60 s is opened only when it has stayed 30 s,
  however old its pluggings are by then.
  Its port's state is `unsteady`.

- **What cannot be read is not "none"**: a serial number that is there and cannot be read makes the adapter no adapter for this
  look; a look that cannot be made at all (class/tty not readable, no files or memory left) is skipped, and what there was stays.
  An adapter's serial number and product text are read once for each plugging in.
- The socket a port was found in last is written at the service's end if it is not on file yet.
- **Closing** an adapter whose device takes no output waits in the kernel: 1 s in both kernels (their `closing_wait` for these drivers; 30 s
  unpatched), and plugs are not seen meanwhile. TCFLSH does not empty usb-serial's own queue. Nothing in the service waits for a close.

## 6. The API
Rights and forms as for the systems. "admin": administrators, from our own pages only. A person without a right on a USB console
gets `404 no such port` for it, as for a system.

- `GET /api/ports`: a USB console is an element as a serial port's, with `"kind":"usb"`, `label` = the name, or `what` while there
  is none, `state` as above, and `"usb":{"what":"Cisco console","present":true,"by":"serial","cable":false,"dtr":false}` (`dtr`: the adapter is there and has a DTR line). Alerts wait
  to be acknowledged as a serial port's.
- `PUT /api/ports/{n}`: the serial ports' body and rules. Name rule: portcfg's. All other `/api/ports/{n}/...` routes, the
  terminal page and its WebSocket: as for a serial port (break, find speed, ack, logs, sessions).
  The right is looked at again, in one step with the saving, after the adapter was asked: gone by then, nothing is kept (`403`).
  A change never undoes another one that came first: it waits for its turn and is made of the settings there are then (Go), or is
  refused with `409 USB-1's settings are being changed: try again in a moment` (C).
- `GET /api/usb-consoles` (admin):

      {"max":16,"ignored":0,
       "ports":[{"n":201,"label":"USB-1","name":"core-sw","what":"Cisco console","cable":false,"present":true,"by":"serial",
         "state":"open","off":false,"vendor":"05a6","product":"0009","serial":"ABC123","path":"1-1.2","iface":"00"}],
       "new":[{"key":"1-1.4:00@9","what":"FTDI cable","cable":true,"by":"socket","unsteady":false,
         "vendor":"0403","product":"6001","serial":"","path":"1-1.4","iface":"00"}]}

  Lists are never null; `ports` by number, `new` by path, then iface.
- `POST /api/usb-consoles` (admin) `{"key":"1-1.4:00@9","name":""}`: set up as a new port, at the lowest free number. Settings: on, 9600 8N1,
  no flow control, SSH on (off if another port has its TCP port), log on, the rest empty. `201` with the element of `ports`.
- `PUT /api/usb-consoles/{n}/adapter` (admin) `{"key":"..."}`: this adapter uses the settings of port n; name, rights and log stay.
  `200` with the element.
- `DELETE /api/usb-consoles/{n}` (admin): forget. `204`.

| Refusal | Status and text |
|---|---|
| the key is no adapter's now | 409 `that adapter is not there any more: look again` |
| the key's adapter has a port | 409 `that adapter is USB-1 already` |
| 16 ports | 409 `16 USB consoles are remembered already: forget one first` |
| adapter for a port that is plugged in | 409 `USB-1 is plugged in: only the settings of an unplugged one can be used` |
| adapter for a port that still has its former one open (or closing) | 409 `USB-1's former adapter is still open: try again in a moment` |
| forget one that is plugged in and on | 409 `USB-1 is in use: unplug it or turn it off first` |
| forget one whose settings wait for the adapter | 409 `USB-1's settings are being changed: try again in a moment` |
| no such port | 404 `no such USB console` |
| bad name, bad body | 400, portcfg's text |
| the file is broken | 503 `the USB consoles could not be loaded: ...` |

A port that is forgotten while its adapter is still in: the adapter is new.

## 7. Rights, SSH, the page
- **The rights are in `usb-consoles.json`** (section 2), never in `users.json`: keys "201".."216" in its `systems` are accepted, ignored when
  read (they give nobody anything) and never written; a restored file may still have them until the next change of a user.
- For people nothing differs from the systems: `/api/users` shows and takes them in `systems` with the keys "201".."216"; levels watch, use,
  manage. "All ports" does not include USB consoles; an administrator has all.
- A right on a number that is no port: `400 there is no USB console USB-5`. On a unit without USB `400 this unit has no USB consoles`, with a
  broken file `400 the USB consoles could not be loaded: ...`.
- A change of a user's rights is made under the accounts' lock, `usb-consoles.json` first, then `users.json`, each written only if it
  changes; if the second cannot be written, the first is put back and the change refused.
- A new port has no rights and a forgotten one takes its rights along: one writing of one file. Another adapter for a port changes none.
  Deleting a user takes the rights out in the same step.
- Rights a login server gives (user-rights.json, as before): USB consoles by number, as the systems. Setting up a port and forgetting
  one take the number out of them too, so no older right ever opens a new port.
- TCP ports: one clash check over serial ports, USB consoles and systems, whichever is changed:
  `SSH to port 3 and USB-1 would both be on TCP port 3201`. In the listeners made from the files, on a clash: serial port before USB console
  before system; the later one gets none, with a message. `con-consoled listeners` reads `ports.json`, `usb-consoles.json`,
  `systems.json`; a change of any of them makes them anew.
- `ssh-gate N`, `ports-shell`: 201..216 allowed. `con-attach USB-1`, `con-attach 201`.
- The unit offers **`usb-consoles`** (`data-offers`) where it has USB: the SLC models 49 to 97, the Opengear. Without it: no routes (404),
  nothing on the page, no look at sysfs.

## 8. Records
- Port log: folder `port-201`, files, room and trimming as a serial port's. Forgetting sets the folder aside as
  `port-201.removed-YYYYMMDD-HHMMSS`; with no storage then, the number is held (`usb-logs-held.json`), as for a system. Setting up a port
  sets aside whatever is at its number first.
- Port syslog: `con-port[201]`, the label after it. SNMP traps: a port alert as a serial port's, with "USB-1".
- Activity record. X is `"WHAT" (05a6:0009, serial number "ABC123", socket 1-1.2)`, without a serial number: `no serial number`.

| Kind | Text |
|---|---|
| AdminChange | `USB-1 set up: X` |
| Change (by who manages the port; an administrator: AdminChange) | `USB-1 settings: ...` (portops.SettingsRecord's words after "settings:") |
| AdminChange | `USB-1 uses another adapter: X, before: X` ; line in the port's log: `another adapter by USER: X` |
| AdminChange | `USB-1 forgotten: name "core-sw", X` |
| Event | `USB-1: its log is kept aside as port-201.removed-...`, at a set-up `USB-1: a former log at its number is kept aside as ...`; `... could not be set aside: it is not shown until an administrator moves or deletes the folder port-201 in the log storage` |
| Event (not in the second file) | `USB-1 plugged in`, `USB-1 unplugged`, `new USB adapter: X`, `USB-1 is known by its socket from now on: another adapter has its serial number`, `the USB adapter in socket 1-1.2 comes and goes: it is opened when it has stayed 30 s` |
| as a serial port's | sessions, disconnect, find speed, acknowledge, alerts |

- At most 20 plug events are recorded in 10 minutes, for all sockets together; the next one after that says
  `N more pluggings in and out were not recorded`. What is plugged in at the service's start is not an event.
- **Every one of these lines is marked "unit only"**, a day's count of lines too when a USB console's line is in it.

## 9. Backup, restore, reset
- **A settings backup holds `usb-consoles.json`** as it is on file, last in the archive (after `snmp.json`), never `usb-logs-held.json`. (An
  older release refuses a backup that has it, as with `snmp.json`.) No backup goes to a mothership.
- **A restore** takes its ports, its rights, both or, unless asked, neither: `2026-12-24-restore-choices-contract.md` is the whole rule, for the
  systems too. Not chosen, ports, rights and logs stay as they are, but for the rights of users who are not the same afterwards: those
  are taken out of the file for good before users.json is replaced, so a later restore that brings the name back
  brings no right by it. The ports restored are the backup's `ports` but for `rights`, as they are; an adapter gets its port by the rules of
  section 4 at the next start.
- At every start of the service, before it makes a default administrator, the rights whose name and uid are not in users.json are taken out
  for good; a missing users.json: all of them. While it runs, when users.json was changed by another program (con-users): with
  the next look.
- A factory reset removes the file (with the state folder). A reset of the users removes users.json: with the start after it all rights
  go, the ports stay.
- The Opengear's copies for its own failover (con-usb), on the internal drive and for the same unit only, do hold the file.

## 10. A mothership
**Shown** only if all of these hold: the unit has USB, the switch `mothership-usb.json` (`{"usb":true}` for this mothership's
CA) is on, the request has `usb_ok`, and the policy's `ports` is not `none`. Else what follows under "Not shown" is byte for byte as before.

- **Id**: `mid`, 32 hex digits, random, made when an adapter is set up or assigned; in `usb-consoles.json` and, with a mark of the adapter, in
  `usb-consoles-ids.json` (`{"ports":[{"n","id","is"}]}`), so that an older release or a restore does not lose it. `is`: HMAC-SHA-384 keyed with the unit's id over
  n, by, vendor, product, serial, interface, path; the path is empty unless the port is known by its socket.
- **policy** answers `"usb":true`; the uplink then says the word `usb`, after `restart`.
- **ports**: after the systems, each USB console that is open: `n` 201..216, `kind` `"usb"`, `id`; never the member `usb` (the adapter's
  facts). Without a name its label is `USB-n`. `usb_known`: the ids of all ports set up, plugged in or not; `[]` if none; left out where that is not sure (the file
  damaged, a restore under way).
- **attach, settings, set, disconnect, findspeed, ack** name the port by `port` and `usb` (its id). Wrong, missing, or not open: `this USB console
  is not there`, and nothing is done. A stream ends with `unplugged` when the port is no longer open or has another id; with `the
  unit does not show its USB consoles on mothership any more` when the switch goes off.
- **set** keeps the unit's `ssh_off` and `ssh_port`. A name or TCP port in use is `its name or its TCP port is in use on the unit`; the reason in full is in the unit's record.
- **events** about 201..216 carry `port` and `usb`: sessions, disconnects, alerts, acks, `USB-n plugged in`, `USB-n unplugged`, `USB-n: another adapter
  says it is the same one`. Refusals, settings, find speed, setting up, assigning and forgetting stay on the unit.

**Not shown**:
Learns nothing, not even that there are any: not in the list of ports, the count, the events (alerts, sessions, activity),
the logs, the tags, the policy's answer or the users' rights. An operation on 201..216 is `no such port`, as for 300. The activity line of a user's
rights goes without them, and is then as on a unit without USB consoles: created with rights on USB consoles alone, nothing is said
of systems; changed, `systems none` only where the unit has systems defined or the user had some; a change of rights on USB consoles
alone is "unit only". The line of the login servers' rights leaves out ` on PORTS` on a unit with USB, whatever the list is (without its USB
consoles it could be empty). A TCP port refused to a mothership because of a USB console says only `TCP port 3201 is in use on the unit`.

## 11. Where the makes differ
- Go does the slow calls in goroutines; C must not make them in its loop (open, TCSETS, TIOCMGET, close may take seconds on USB).
- The Opengear's log rules (RAM saver, room) hold for these logs too; nothing is allocated for USB consoles while no adapter is there
  and no port is remembered, but the look itself.
- Texts, JSON, files and limits are the same.
