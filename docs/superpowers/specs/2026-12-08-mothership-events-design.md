# mothership phase 3: events and alerts — design

Owner's go: 2026-12-08, on the proposal given in the conversation. This document writes that
proposal down for the builder and settles what it left open. It extends sections 6, 7 and
12.1.6 of `2026-12-06-mothership-design.md`; where they differ, this document holds. Marked
**(my call)** is what the owner did not decide.

## 1. Intent

One place to hear about trouble across every unit. Today an alert (a pattern in a device's
output, a port failing) lives only on its unit: someone must open that unit's page to see
it, and nothing tells anyone when no page is open. mothership already reaches every unit; it
should collect what happens on them, keep it, show what is open, and tell the people
watching.

### Goals

- Every unit sends its events to mothership; a network outage loses none of them.
- An *Alerts* page on mothership: the open alerts of every unit a person may see.
- A history of each device's events, searchable, kept 90 days.
- Alerts seen at a glance: a count on the top bar, red marks on ports in the tree, the
  bookmark strip and Devices; offline units marked.
- mothership's own alerts: a unit offline more than 5 minutes, refusals running high,
  failed enrolments, mothership's own certificate in trouble.
- A browser notification from any open mothership tab when a new alert arrives.

### Non-goals (later)

- A webhook (Slack, Teams, ntfy): the next step after phase 3. Email after that, if wanted.
- Events from other motherships, and the alert for two primaries: phase 4.
- Update progress events: phase 7, when updates go through the service at all (today
  `con-update` runs from a shell, outside the service). The service's start event carries
  the version and bank, so a unit updated by hand still shows as updated (**my call**,
  changing the proposal, which listed update progress).
- SSH logins on port 22 (sshd and PAM, outside the service; design 6 already defers them).
  Logins whose password the service checks through the PAM socket are in, as the activity
  record has them.
- An events view in the unit's own web UI.

### Anti-goals

- Writing events to the CF card (it wears it; the state partition is mounted `sync`).
- A unit that slows, stalls or loses memory because mothership is away or slow: events wait
  in a fixed ring, the oldest dropped.
- Anyone seeing events of a device they may not see, or acknowledging alerts on a port they
  may not manage.
- A notification storm: one flood of alerts is one notification.

## 2. Approaches

1. **The ring in the console service, read by con-uplink over the mothership socket**
   (chosen). Alerts, logins, sessions and changes all happen in the console service and
   already pass through its activity record. con-uplink only relays.
2. The ring in con-uplink, fed by the console service. con-uplink restarts with the link,
   and its memory limit is tighter; the service would still need a new socket call per
   event.
3. mothership reads the unit's activity record file. Text lines without kinds or ports;
   nothing for live delivery.

## 3. On the unit

### 3.1 The ring (`internal/events`)

The console service keeps its events in RAM, **the last 2000**. Each event:

| Field | Meaning |
|---|---|
| `seq` | 1, 2, 3 … within this run of the service |
| `time` | UTC, to the second |
| `kind` | `alert`, `ack`, `activity`, `temp`, `link`, `service` |
| `port` | the port, 0 for none |
| `user`, `from` | who and from where, as the activity record has them ("" for none) |
| `text` | one line of printable text, at most 300 bytes (cut with "...") |

The ring has a **run id**, 16 random hex digits made when the service starts (**my call**:
not the kernel's boot id, because the service also restarts without a reboot: a log card
pulled or put in, a settings restore). A new run id tells mothership that numbering began
again and what the old run held after its last sent event is gone (it is still in syslog).

Worst case 2000 × about 450 bytes in Go, under 1 MB, in the console service (its Go memory
limit stays 48 MiB; design 13's whole-unit rule: measure on the SLC16).

### 3.2 What goes in

- **alert**: each alert as the service fires it (pattern texts and "port error…"; "port
  reopened" as `alert` too, text as today), with the port. Once: not also as `activity`.
- **ack**: a port's alerts acknowledged, on the unit or via mothership: port, user, and the
  text "acknowledged N alerts" (N as `portops.Ack` counted them).
- **activity**: every other line of the activity record (web logins and refused logins,
  sessions on ports, changes to ports, users, network, "NAME via mothership: …"), user and
  from as recorded. The tap is in `audit.Audit` (a hook called for each line), so nothing
  recorded is missed and nothing is recorded twice.
- **temp**: the board temperature crossing a limit: read from hwmon (`temp1_input`, as
  con-uplink's health reads it) every 60 s; limits `temp1_max` and `temp1_crit` when the
  driver gives them, else 70 °C and 85 °C (**my call**); an event going over a limit, and
  one coming back 5 °C under it (**my call**: so a reading near the limit does not repeat).
  `temp` over `temp1_crit` (or 85) is also fired as an `alert` on port 0 (**my call**): the
  unit itself is in danger.
- **link**: from con-uplink, over the mothership socket: linked to mothership ADDRESS;
  link lost (why); certificate renewed; refused by mothership (why). At most one a minute of
  the same text (**my call**: a unit failing to connect every 5 s does not fill the ring).
- **service**: the service started (version, bank, and why it restarted when it knows:
  "after a settings restore", "the log card was released").

### 3.3 Sending them (`events` stream; link protocol)

- The unit's hello adds `events` to `can`. mothership opens the stream only to units that
  list it; older units are left alone.
- mothership opens `{"type":"events","run":"RUN","from":SEQ}`: the run and the next number
  it wants (nothing yet: no `run`, `from` 1). The unit answers `ok`, then sends:
  1. a first line `{"run":"CUR","first":F,"next":N}`: its run, the oldest event it holds and
     the number the next new event will get;
  2. the events from the asked number when the run matches and it still holds it; from its
     oldest otherwise (a new run, or older ones dropped while mothership was away);
  3. then each new event as it happens, one JSON line each (as 3.1).
- mothership notes a **gap** when the run matches but `first` is past `from` ("events
  FROM to FIRST−1 were lost while mothership was away"), and a **new run** when the run
  differs ("the unit's console service started again").
- **No acknowledgements on the stream** (**my call**, simpler than design 6's): mothership
  writes each event to disk before moving its own next number, so the `from` it opens with
  is its acknowledgement. Events received twice after a cut are skipped by number.
- On the unit, con-uplink relays: it opens the console service's socket with `{"op":"events",
  "run":…,"from":…}` (the service's own account only, as msock is today) and copies lines
  both ways' worth: the service writes, con-uplink forwards. A slow mothership blocks only
  that one socket connection: the service never waits for it (a reader that falls more than
  the ring's length behind is cut, and mothership reopens from where it stored).
- con-uplink's link events: `{"op":"event","kind":"link","text":…}` on the same socket.

## 4. On mothership

### 4.1 Storing (`internal/mship/events`)

- One file a day, `STATE/events/YYYY-MM-DD.jsonl` (UTC), every device's events in one file,
  each line the unit's event plus `device` (id), `run`, and `got` (when mothership stored
  it). mothership's own events (4.4) have `device` "" or the device they concern.
- `STATE/events/cursor.json`: per device, the run and the next number wanted. Written
  (safefile) after the day file is synced.
- Days older than 90 are deleted, checked at start and once a day (**90 days, as the owner
  set**). A day file past 256 MiB takes no more lines but one saying so (**my call**: a
  unit gone wild cannot fill the disk).
  One unit's own events (those of its stream) take at most 32 MiB of a day's file; past
  that they are dropped for the day with one line saying so, and the others' events and
  mothership's own (also those about that unit) are still kept (**added 2026-12-09, the
  owner's go; 32 MiB my call**: one unit gone wild cannot take the day from the others).

### 4.2 Open alerts

mothership keeps its own record of open alerts, so an offline unit's alerts still show:

- `STATE/events/open.json`: per device and port, the open alerts (time, text, seq), at
  most 50 a port (the oldest dropped, the count kept) (**my call**).
- An `alert` event opens one; an `ack` event from the unit closes the port's oldest open
  alerts of its run, as many as it counted (section 7, 1 to 3).
- **Acknowledge on mothership**, per port, as today's manage action: for a person with
  manage on the port (admin on the device's branch, and the unit's policy allowing
  `manage`). With the unit online it is sent to the unit (today's `ack` request), whose
  `ack` event then closes them on mothership too. With the unit offline, mothership closes
  them in its own record and says the unit's own mark stays until it is acknowledged there
  (**my call**: a dead unit's alerts must not stay open for ever).
- mothership's own alerts (4.4) are open until an administrator of Root acknowledges them,
  or, for "offline", until the unit is back.

### 4.3 What people see

- **Rights**: a person sees a device's events and alerts when they may see the device
  (viewer or above on its branch); mothership's own alerts not about a device, only
  administrators of Root.
- **The top bar**: an *Alerts* button with the number of open alerts the person may see
  (red when above 0).
- **The Alerts page** (`/alerts`): open alerts, newest first: device, port ("Device – Port
  name (N)", as the tree names ports), text, time; grouped per port with its count, an
  *Acknowledge* button per port for those who may. A link to the device's history.
- **A device's events** (`/d/{id}/events`): newest first, 100 a page, search by text and
  kind, and a date range within the 90 days; each line time, kind, port, user, text.
- **Marks**: the tree's ports, the bookmark strip's and Devices's ports show the red mark
  from mothership's open alerts (not only from the unit's live answer); an offline unit's
  ports keep their marks. Devices marks a unit offline, and since when (it does today).
- **Browser notification**: the Alerts page has *Notify me in this browser* (the browser
  asks permission then; the choice is kept in the browser). Every mothership page asks
  `/api/alerts/summary` every 30 s (the count, the newest alert's id and text); when the
  newest is new and the person turned notifications on, one notification: the newest
  alert's device, port and text, and "and N more" when several came at once. Only one tab
  notifies (**my call**: the browser's tag on the notification replaces, so several open
  tabs show one).

### 4.4 mothership's own events (12.1.6)

- **A unit offline more than 5 minutes**: an alert on that device (port 0), and an
  activity event when it is back (closing the alert). Counted from mothership's start too:
  a unit not back within 5 minutes of a restart of mothership is reported.
- **Refusals running high**: the link listener's limits (12.1.4) refusing more than 100
  connections in 10 minutes (**my call**): one alert, then none for an hour.
- **A failed enrolment**: a wrong, used or expired join code: an event; ten in an hour an
  alert (**my call**).
- **mothership's own certificate** (web or link) past its renewal point and not renewed,
  or within 14 days of expiry: an alert, once a day while true (**my call**).
- Each also goes to mothership's own log, as today.

## 5. Testing

- Go tests: the ring (wrap, from-number, run change, reader cut when too far behind); the
  audit tap (each recorded line once, alerts not twice); temperature crossings and their
  hysteresis; the msock `events` and `event` ops (account only); con-uplink's relay over
  `net.Pipe`; mothership's store (day files, cursor written after the line, 90-day
  pruning, the 256 MiB stop), replay after a cut, a gap, a new run; open alerts (open,
  ack from the unit, ack on mothership online and offline, the 50 cap); rights on every
  page and API; the offline alert's 5 minutes and its close.
- End to end on the build VM: a `con-consoled -sim` unit linked to a test mothership, an
  alert fired, seen on the Alerts page, acknowledged there and gone on the unit; the link
  cut and restored with events made meanwhile, none lost.
- On the SLC16: memory with the ring full (the whole-unit rule, design 13); a pattern alert
  from a real port reaching mothership; a pulled log card's restart giving a new run.

## 6. Left to the builder

- The exact JSON of the first line and the event lines beyond the fields named.
- How the activity record's `who`/`from` map when `-`.
- Page layout within the existing look; the wording of texts not given here.
- The order of work, as long as each release step leaves units and mothership working.

## 7. Settled after the builder's read (all **my calls**)

1. **A new run keeps mothership's open alerts.** A restart of the unit's service clears
   the unit's own marks (they are in RAM), but nobody saw those alerts: mothership keeps
   them open until someone acknowledges them on mothership. Its *Acknowledge* closes all
   of the port's open alerts it showed, and, with the unit online, also sends the unit
   `ack` with `seen` = the number of those alerts that came from the unit's current run
   (0 sent never: nothing of this run, no request).
2. **The `ack` event carries a number**: `count`, as `portops.Ack` acknowledged them. It
   closes the port's oldest `count` open alerts of the same run on mothership; alerts of
   an older run stay (as 1).
3. **What opens an alert on mothership**: an `alert` event, except the text "port
   reopened" (the unit does not count it either; it stays in the history). **Port 0**
   (the unit itself: temperature over its critical limit; mothership's own alerts about a
   device): acknowledged on mothership only, by admins of the device's branch; the
   temperature alert also closes itself when the `temp` event says it is back under; the
   offline alert when the unit is back. `temp` events carry `level`: `ok`, `high`, `crit`.
4. **Alert ids**: mothership gives every stored event a number of its own, `id`, one
   counter for all devices, kept with the cursors. The summary's "newest" is that id. The
   browser keeps the last id it notified, and the on/off choice, in localStorage, per
   mothership user id.
5. **A removed device**: its open alerts go with it; its lines stay in the day files
   until they age out but are shown to nobody. A device keeps its id when it joins again,
   and its history with it. Rights are those of today: the device's current branch.
6. **Lost link events**: a link event made while the console service is down is lost
   (con-uplink logs it to syslog anyway). A reader too far behind is cut by the service;
   con-uplink then ends the `events` stream, and mothership opens it again after 5 s from
   what it stored.
7. **One `events` stream per link**; a second is refused `busy`. It counts against the
   unit's stream limits as the other streams do.
8. **Offline** is counted from the end of the link as mothership sees it (the registry's
   "offline since"). A unit that links and drops again within 5 minutes again and again
   raises no offline alert; its link activity events show it (left for later).
9. **open.json** is keyed by the event id; mothership's own alerts not about a device
   have device "" and port 0.
