# The mothership round: systems, USB consoles, restart, updates, neighbours, and room for what comes

2026-12-24. Extends `2026-12-06-mothership-design.md`, `2026-12-13-defined-systems-design.md` and
`2026-12-23-opengear-mothership-link-design.md`. For both makes: the Go service (SLC, SLB) and the C service
(Opengear IM4248), and for mothership itself.

The branches for the power actions, the neighbours (LLDP, CDP) and Telnet are joined. The round starts when the open fix
branches and the master key are joined too; the updates (section 15) also need the branch `fix-update-guard`. Names below are those of these branches.

Changed 2026-12-25 by the owner's order: USB consoles go to a mothership (section 14; the old rule is over), and a mothership can update
con-ng on its units (section 15). The mothership design of 2026-12-06 wanted signed releases for that. **The owner has ruled this out**; its sections on it no longer hold.

## Assumptions

The owner has ordered the building without answering these. The recommended answer is taken for each, and can still be changed.

| | Question | Taken as |
|---|---|---|
| 1 | Neighbours of a unit on mothership? | yes: off by default on each unit, administrators of the branch only, only units that receive LLDP and CDP (not the IM4248) |
| 2 | Is a restart allowed by its own switch alone? | no: the switch and "administration", both on |
| 3 | May a system get a port below 1024 on mothership (later step)? | no: all below 1024 count as taken |
| 4 | Which is updated first? | the mothership machine, then the units; it is started only after the owner was told; the copy of its state stays on it, for root only |
| 5 | Are USB consoles shown on mothership at once? | no: a unit that had joined before this version does not show them until an administrator says so on the unit, with one choice; a unit that joins now asks at joining. Then "ports" decides what may be done (section 14). The owner is told |
| 6 | Do updates need more than one switch? | yes: a switch of their own and the policy's "updates", both on (section 15) |
| 7 | Who may put images on mothership? | administrators of the root branch only |
| 8 | Does a unit go back by itself when its new version runs well but does not reach mothership? | no: it stays, and mothership counts it as failed (section 15) |

## 1. What is built

| | Built now | Setting on the unit | Default |
|---|---|---|---|
| A | Defined systems on mothership: listed, opened, their alerts closed | "Systems": none, watch, use, manage | none |
| B | Restart of a unit from mothership | a switch of its own: off, on; and "Administration" on | off |
| C | Neighbours of a unit on mothership (**if the owner says yes**) | "Neighbours": off, on | off |
| D | The IM4248 as a full unit: A, B, G and H, not C | as above | as above |
| E | Faults U1 and U2 of the unit's link | | |
| F | A permanent id for each defined system, and a field for its port on mothership | | |
| G | USB consoles on mothership, listed only while they are available (section 14) | "Show USB consoles on mothership": off, on; then "Ports", as for the serial ports | off; asked at joining |
| H | Updates of con-ng on units from mothership (section 15) | a switch of its own: off, once, on; and "Updates" on | off |

Only **reserved** here, with its wire form fixed (section 5): the stream "connect me to this listed device" and
the full list of systems that goes with it. Nobody uses them before the web page step. A door that nothing uses
would only be a door that nobody tests.

Also reserved: a way for the alert snapshots of the units (section 5).

Not in this round: an edge mothership on the Internet; shutdown from mothership; a restore of settings from mothership; port tags,
bookmarks or settings for systems; mothership's own e-mail or webhooks; an alert bar or alert sound (set aside by the owner).

What exists already and is only switched on or finished: mothership's page lists and opens systems, and the SLC's
service has the code for it. It is held back in one place (`mothershipSocket` in con-consoled, the fields
`Systems` and `SystemsPolicy`). The C service has none of it yet.

## 2. Rules that hold for all of it

1. The unit decides. Mothership asks; the unit looks at its own settings each time, and every 2 s during a session.
2. Saved passwords, private keys and their names never leave the unit. There is no request for them.
3. What mothership may do is the lowest of: the person's right on the branch, the unit's setting, and what the
   function allows at most.
4. A new function has a word of its own in `can`. Without the word it is not asked for, and not shown.
5. Nothing new is on after an update. An administrator of the unit turns it on, on the unit.
6. The link's cryptography does not change: TLS 1.3, SecP384r1MLKEM1024, AES-256-GCM, ML-DSA-87.

## 3. Defined systems on mothership

### Rights

| Person on mothership (on the unit's branch) | Unit's setting | Gets |
|---|---|---|
| viewer, operator or administrator | none | nothing; mothership is not told that systems exist |
| viewer | watch or more | watch |
| operator, administrator | watch | watch |
| operator, administrator | use or manage | use |
| administrator | manage | use, and the system's address and the full event texts |

Nobody defines, changes or removes a system from mothership, accepts a host key, or sets a password.

The setting is one for all systems of a unit, as the owner ordered ("per unit"). A unit's own per-person rights on
systems are for its own accounts; a person of mothership has none, and the setting stands in for them. A unit with
one system that mothership must not reach leaves the setting at none.

The setting's text on the unit must say what it means:

> From "watch" on, a person on mothership who opens a system makes this unit log in to it with the saved login.
> Mothership never gets the password or key.

The hold after a refused login counts for mothership's people too: they cannot make the unit try a wrong password
again and again.

### What mothership is told about a system

In the port list: number, label, name, state, who is on it, its access, its protocol (new: "Telnet, not
encrypted" is shown), its id (new, section 6), its port on the unit; its address at manage only. The serial fields
(speed, "9600 8N1") are left out for a system.

### Events

Today a line about a system without a "safe text" goes out whole from watch on. That is turned round:
**below manage, only a text that its writer marked as safe is sent; without one the event is withheld.** Safe texts
name the system by its label and name, and what happened: opened, connected, closed, refused, host key changed,
login refused. They never hold an address, a user name, a fingerprint, a key's name, algorithms, or the words of
the device or the SSH client. The person's reader sees a gap in the numbers at most (accepted earlier).

### Alerts

A system's alerts reach mothership and could never be closed there: the unit keeps no alert mark for a system. They
are closed as the unit's own alerts are (port 0): on mothership only, by administrators of the branch. The unit is not asked.

### Places

The unit has few places for open systems (SLC 8, IM4248 4). Mothership's people may cause at most **half** of them to be
open (4 and 2). Joining a system that is open already takes no place. So a mothership cannot lock out the people at
the unit. The refusal: `mothership has N systems open on this unit already`.

## 4. Restart

**The switch** is a setting of its own on the unit: "Mothership may restart this unit", off or on. It is off by
default on every unit, also after an update, whatever the unit's policy says. It is kept in `mothership-restart.json`,
`{"restart":true,"for":"FINGERPRINT"}`. No file: off. A damaged file: off. `for` is explained below. It is not a key of the policy: an older mothership takes exactly five.

**"Administration" is needed as well: both must be on.** The policy's key `admin`, "administration (reboot, the notice)", was
made for this and stays the wide lock: turned off, it shuts everything of its kind. Without it, a unit whose page says
"administration off" could be restarted all the same. The switch alone does nothing either, and the page says so beside
it: "needs Administration too". The page never turns one on because of the other.

- In a backup the switch is a line of the manifest, as the front panel's restart: an older con-ng refuses a backup with a file
  it does not know. **A restore never turns it on where it is off**; it says so. A factory reset removes it.
- An older con-ng (the other bank) does not know the file, and has no restart from mothership.
- Mothership hears of it only as the word `restart` in `can`, and only while the switch is on. When it changes, the unit
  sends its words anew (section 5) and the link stays up. The word is for the page only: **the unit reads both settings again at each request.**

**The switch belongs to the mothership it was turned on for.** The file names it: `for` is the fingerprint of the CA of the mothership that the unit had joined at that moment, from the service's own record, not from con-uplink.
With another one, or none, the switch is off. This one rule covers leaving, a join, a power cut in between, and an older con-ng in the other bank that leaves and joins somewhere else, as it does not know the file.
Besides, leaving and a join remove the file, so that a join of the same mothership begins with off too. The same holds for the switches for neighbours, USB consoles and updates, and for the job of an update (section 15).

On the IM4248 the four files (`mothership-restart.json`, `mothership-updates.json`, `mothership-usb.json`, `mothership-neighbours.json`) are not in the copies on the internal drive (`LEFT_OUT` of `con-usb`), as an older copy could turn a switch on again. After a start on a copy they are off.

Neither setting allows a shutdown. The notice is not built.

**The request** (control stream): `{"id":9,"op":"restart","user":"NAME","level":"manage"}`; the answer is
`"ok":true` or the reason in `error`. The word in the hello's `can`: `restart`. No field says what to do, so there is
nothing to turn into a shutdown. A unit answers any other action as an unknown request.

**On the unit** it goes the way of the web page's button: con-uplink, the service, the request file, root's half,
`con-power asked`. The service writes the word `restart` itself. All refusals of con-power hold (flash or card being
written, an update, a restore). The service checks in this order:

1. the unit is enrolled, its settings are not frozen;
2. the switch is on, `admin` is on, the level is manage;
3. the unit has run for 10 minutes or more: else `the unit started less than 10 minutes ago`. A hostile
   mothership that restarts a unit in a loop so leaves its administrator time to turn the switch off;
4. the same checks as the web page.

The service waits for con-power's answer (30 s at most) before it answers. con-uplink waits 60 s, mothership 45 s.
"ok" means that the unit goes down, not that it is back: mothership shows "restarting" until the link is up again,
and after 10 minutes "has not come back".

**On mothership**: a button on the unit's page, for administrators of the unit's branch, when the hello has the word
and the policy has `admin` on. A second page asks: the unit's name, and how many people are on its ports. The right
is looked at once more just before the unit is asked. Both the unit and mothership record who asked and what came of it.

## 5. The protocol

The link's version stays 1. All additions are words in `can`, optional fields, and new requests, each of which
the other side ignores or refuses if it does not know it.

### New in this round

| Where | What | An older partner |
|---|---|---|
| mothership's control header, `can` | `systems` (exists) | an older unit ignores it |
| hello, `systems` | the setting; now also from the IM4248; sent only if mothership said `systems` | never sent to it |
| hello, `can` | `restart` (only while the switch is on), `neighbours` | ignored |
| a new message of the unit, `{"op":"can","can":[...]}` | all its words, when they change while the link is up; mothership takes from it only `restart`, `update` and `usb`, the others stay as in the hello | an older mothership ignores an unknown message |
| port list, a system's entry | `id`, `protocol` | ignored |
| both `can`: `usb`, the unit's only while its switch is on | section 14 | neither side sends anything of a USB console without the other's word |
| hello, `can`: `update` (only while the switch and the key are on); hello, `takes` | section 15 | ignored |
| requests `update`, `update-start`, `update-drop`, `update-ask`; the unit's message `update-state`; the stream `image` | section 15 | never sent without the word |
| request `restart` | never sent without the word; a unit that does not know it ignores it |
| request `neighbours` | section 7 | the same |

A unit's word `neighbours` says that its version and memory allow it, not that the setting is on. The setting is
told by the answer: `this unit's setting does not let mothership see its neighbours`.

| | Mothership before this round | Mothership of this round |
|---|---|---|
| Unit before this round | as today | ports, tags, events as today; "not offered by this unit's version" for the rest |
| Unit of this round | as today, but a mothership that already says `systems` lists and opens them if the setting allows; it cannot close their alerts | all |

### Reserved: the stream "connect"

Settled together with `2026-12-24-tls-proxy-and-login-guard-design.md` ("the proxy design"), which is the first to use it.
Mothership opens a stream with one line:

    {"type":"connect","port":103,"system":"ID","user":"NAME","access":"use"}

- `port` is the system's number on the unit, `system` its id. Both must be the same system's in the unit's own list,
  or it refuses: `NET-C is another system now`. **There is no field for an address or a TCP port, and none is ever added.**
- `service`, optional, is for a system with more than one port (an iLO console later): a name from the unit's list. Left
  out: the system's own port. A name that is not in the list is refused.
- `for`, optional: `cert` means that mothership only wants to see the device's certificate (below). Another word is refused.
- **The unit always passes the device's bytes as they are.** Mothership makes the TLS connection to the device and checks its
  certificate. There is no choice of who does it.
- `access` must be use; the setting systems must be use or manage. It is looked at again every 2 s; lowered, the stream ends.
- Only for systems of the proxy's protocols. SSH and Telnet systems are refused: they have the port stream.
- A system with TLS and no accepted certificate is refused, but for `"for":"cert"`.
- The answer: `ok`, `refused: busy` (all places taken) or `refused: REASON`. **The unit does not wait for a place; mothership does**,
  up to 10 s, as it knows the number from the list. The unit has 10 s to connect; mothership waits 15 s for the answer.

After `ok` both sides send frames as on a port stream (1 byte kind, 2 bytes length, at most 16 KiB):

| Kind | Payload | |
|---|---|---|
| 0 | bytes | the device's, or for it |
| 2 | a reason | the end of both directions, **with an error**: broken off, timed out, right taken away, certificate |
| 3 | none | this direction is at its proper end; the other goes on, for 30 s at most |
| 4 | a number, 4 bytes | unit to mothership only: so many bytes have gone to the device since the last such frame |

Another kind ends the stream, and only the stream. Frames, because a plain end of a stream cannot say "broken off", and because of the
IM4248's memory: the link lets each stream send 256 KiB ahead, eight would pass the 1 MiB that its con-uplink holds, and it would
cut uploads off. So **mothership has at most 64 KiB on the way to the device** that kind 4 has not confirmed. The unit ends a stream that has more.

| Limits | SLC | IM4248 (provisional) |
|---|---|---|
| `connect` streams at once, all systems | 32 | 8 |
| the same and the unit's own proxy connections together | 64 | 12 |
| free memory needed for a new one | 16 MB | 6 MB |

Eight on the IM4248: a browser opens six connections. Reckoned: 32 KiB of buffers, a socket, and up to 64 KiB waiting for each, so about 0.5 MB in
use and 1.2 MB at worst. The number stands only if the unit passes the gate (section 8). 30 minutes without a byte ends a stream.

In the unit, con-uplink is given the connected socket by the service, which keeps a second handle on it: when the right goes, the service shuts the
connection down itself, whatever con-uplink does. The bytes do not go through the console service.
The activity log has one line when a person's first stream to a system opens, and one when the last has been closed for a minute.

Words in `can`, both ways: `connect`. Units of this round answer `unknown stream type`, as all units always have.

### Reserved: the full list

    {"id":12,"op":"system-list"}
    {"id":12,"op":"system-list","ok":true,"complete":true,"streams":8,"list":[
      {"system":"ID","port":103,"name":"NAME","protocol":"web-oldtls","own_port":3399,"present":"both","open_min":60,
       "cert":{"sha384":"96 HEX DIGITS","tls":"1.2"}}]}

- All systems are in it, SSH and Telnet too (`"protocol":"ssh"`, `"telnet"`; without `present`, `open_min` and `cert`).
- `protocol`, `present`, `open_min`, `cert` have the words and limits of the proxy design. No `cert`: none is accepted. A protocol that
  mothership does not know is shown and not opened. `services` (names) is there only for a system with more than one port.
- The certificate's fingerprint is not a secret, but it goes only here, at use and manage, not in events; mothership shows it to administrators of the branch.
- Mothership asks for itself, not for a person: after the hello, when the setting changes, and when the unit says
  `{"op":"system-changed"}` (something in the list is different; at most one in 5 s). The list is refused when the setting is none.
- Only a list with `complete` true may free a port (section 6). Part of the word `connect`.

### Reserved: a device's certificate

Mothership tells the unit what it saw, when that is not the accepted one, or none is accepted:

    {"id":13,"op":"system-cert","user":"NAME","level":"use","port":103,"system":"ID","shown":{"sha384":"96 HEX DIGITS","tls":"1.2","cert":"BASE64 OF DER"}}

(`shown`, not `seen`: a message has a `seen` already, a number, and a second meaning would end the link.) `cert` is at most 16 KiB. The unit works out the fingerprint from it itself and answers `ok` or a reason. **It is a claim, not a fact:** a hostile
mothership must not be able to close a system to the people at the unit, or to have a certificate accepted.

- **A unit that speaks TLS itself** looks for itself (its own probe, at most once in 10 minutes for a system because of this). It closes the system and
  raises the alert only if it sees another certificate too. Else one line in the log, and nothing changes.
- **A unit that cannot** (built without the proxy, or a device that needs SSL 3) raises the alert, refuses `connect` for that system, and
  keeps what was seen as a proposal, one for each system.
- **A `shown` without `cert` is never "accepted", and never "as before".** Who does not know `sec` refuses it with `no certificate`, and changes nothing: no acceptance, no proposal, no alert. An empty `cert` is the same as none.
- **Accepting is done on the unit, by its administrator**, who sees the proposal beside the accepted one, with "seen by mothership NAME, not by this unit".
  That is also the first connection for a device that the unit cannot reach by itself: an administrator of the branch presses "Look at the certificate" on
  mothership, which opens a `connect` with `"for":"cert"`: one at a time on a unit, 64 KiB each way, 30 s.

These forms are kept as test vectors from this round on, so that the later step cannot drift from them.

### Reserved: the users from mothership

For `2026-12-25-pushed-users-design.md`, built after this round; its section 9 has the forms. Nothing else may use these names:

- the word `users` in `can`, of mothership and of the unit; no program of this round says it;
- the unit's message `users-key`; its members (`on`, `key`, `have`, `users`, `bytes`) do not meet any member that a message has;
- the kind `users` of the stream `db`.

A program of this round stays unharmed by them: a unit answers `unknown database kind` and keeps the databases it has; mothership ignores the message
and the word; the link stays up.

### Reserved: screens

For `2026-12-25-screens-design.md` (section 10), which is in review. Only the names are taken; their content is that design's, and may still change:

- the word `screen` in `can`, both ways; no program of this round says it;
- the stream type `screen`, opened by mothership, only to a unit that said the word. **Its first line never holds a login**:
  `{"type":"screen","port":104,"system":"ID","user":"NAME","access":"use","take":false}`. A unit of this round answers `unknown stream type`.
  Nobody ends another person's screen over mothership: its people have at most use on a system;
- **the frame kind 5**, free until now (0 to 4 are taken), for the login: JSON, at most 4 KiB. After `ok` the unit says in it `{"login":"needed"}`, `"saved"` or `"none"`; only after "needed", and once, mothership sends one in it, and the unit's answer comes within 25 s. No frame of this kind is ever written to a log;
- the optional member `screen`, an object, in an entry of `system-list`. Who does not know it ignores it, and the rest of the entry holds;
- the optional member `sec` in `shown` of `system-cert`: a list of at most 16 names, what the device offers for its security. With it `cert`, `sha384` and `tls` may be missing. Mothership sends one without `cert` only to a unit that said `screen`.

### Reserved: the alert snapshot

The unit saves the lines before and after an alert (`2026-12-25-alert-snapshot-design.md`, branch unit-extras). Mothership will want to read them. Reserved, without code:

- the word `snapshot` in `can`, both ways;
- the stream `{"type":"snapshot","port":3,"snapshot":"ID","user":"NAME","access":"watch"}`, opened by mothership, answered `ok` or `refused: REASON`, then
  the frames of the stream `connect` (kinds 0, 2, 3), from the unit only. `usb` is there too for a USB console (section 14);
- the member `snapshot` (an id) in an event: this alert has one; an alert without one has no such member. Mothership asks for it; the unit never sends one by itself.

Three details, from section 7 of that design:

1. The id is 6 or more digits, `-`, 8 hex digits, at most 24 characters. Both sides refuse any other.
2. The unit takes `port` and `snapshot` together: the snapshot must be that port's **now**. A system's id is not needed: the snapshots of a removed system are gone or set aside.
3. One that is still being recorded is sent up to where it is, and goes on until it ends: then kind 3. Broken off: kind 2. The recording never waits for the link; a slow reader gets it from the file.

What has to stay: a snapshot is what the port showed, so it needs the right to watch that port, and the setting for ports; for a system, the setting for
systems. The bytes go to people's browsers as text only. A snapshot is never in an event itself.

## 6. A system's id, and its port on mothership

### The id

Today a system is known only by its slot (NET-A). Another device in the same slot must count as a new system, so
each definition gets an id: 128 random bits, 32 hex digits, in `systems.json` as `"id"`.

- Made when a system is defined, and at the first start of this version for those without one.
- It stays through every change, also of the address: the same system moved. Removing it and defining a new one gives
  a new id. A backup holds it, and a restore of that system brings it back.
- A new certificate of the device does not change the id: devices renew theirs. For the rights at a restore the proxy design is stricter, on purpose.
- It is not a secret and gives no right. An id that is not 32 hex digits, or is there twice, is replaced, with a line in the log.

**So that an older con-ng does not lose it.** An older version ignores the member, and drops it when it writes the file (any
change of any system there). So the ids are kept a second time, in `systems-ids.json` beside it, one entry for each system:
its id, its slot, and a mark of what it is: an HMAC-SHA-384 over slot, address, TCP port and protocol, keyed with the unit's own id
(`unit-id`). No address can be read in it. An older con-ng does not touch a file it does not know.

When the definitions are **loaded**:

1. A definition with a good id keeps it.
2. One without takes the id of the entry whose facts match.
3. Else it gets a new one.

When a backup is **restored**, 2 goes before 1: a system that is still what it was on this unit keeps the id that
mothership knows, whatever the backup says. (At a load it must not: after a power cut between the two files the entry may be of a
system that was just removed.)

Then the file is written to match the definitions. A system removed by this version loses its entry; one that is
defined by this version always gets a new id, without looking there. So a deleted system's port stays free, by the owner's rule.

| | Id, and so the port on mothership |
|---|---|
| the older bank runs, changes other systems, or this one's name, login, log or alerts | kept |
| a backup of this version restored, on this unit, after a factory reset, or on a unit that takes its place under the same record on mothership | kept |
| a backup of an older version (no ids) restored on this unit | kept |
| the older bank removes a system and defines the same one again (same slot, address, port, protocol) | kept: it is the same device |
| the older bank changes the system's **address, TCP port or protocol** | **lost**: from the file it cannot be told from another device in the slot |
| a backup of an older version (no ids) restored **after a factory reset**, or on another unit | **lost**: nothing is left to compare with |
| `systems-ids.json` is damaged | kept from `systems.json`; lost only if an older version wrote that too |

Lost means that mothership sees a new system and runs the rule once more: often the same number, not surely.

A later protocol has to leave a mark that survives an older version, as Telnet's user name does (the proxy design has it: `web-tls(no-login)`). Without it, the protocol
reads as another after such a write, and the id is lost.

Rejected: that **mothership** matches on the same facts. It learns the address at manage only, and the other facts (slot, name, port,
protocol) are the same for a device that takes the old one's place, which has to count as new. A mark of the address sent to mothership
could be found out by trying addresses, and would tell it what the setting hides.

The id is built now, so that backups made from now on hold it.

### The field

In mothership's record of a unit (`store.Device`), one optional member:

    SystemPorts []SystemPort   // System: the id; Asked: the unit's port for it; Given: the port here, 0 for none

A list inside the unit's record, not records of a new kind: an older mothership refuses a database with a kind it
does not know, but ignores a field. At most 16 entries. Removing the unit removes them. The field is built now and stays
empty, so that this round's mothership is a safe way back from the next one: it keeps the field.

### The rule (used from the web page step on)

1. Mothership gets a complete list. In one change of the database it first removes the entries whose id is not in it
   (deleted systems), then gives a port to each id without an entry, in the order of their numbers.
2. The candidates for own port P: P; then P + 10000 × k for k = 1 to 6; then P + 100 × s + 10000 × k, for s = 1 to 99,
   each with k = 1 to 6. Numbers above 65535 are left out. So 3099, 13099 … 63099, 13199, 23199 … up to + 19900 and its steps.
3. Taken are: the ports given to any system of any unit, mothership's web and link ports, all below 1024, and
   any that cannot be bound when it is tried. (Below 1024 are the machine's own services; a unit must not be able to
   make mothership listen on its port 22.)
4. The port found is stored beside the one asked for and is **never worked out again**: not at a restart, an update, a
   restored backup, when the unit is offline, the setting is none, or the system's own port changes.
5. None found: `Given` is 0, the page says "no free port", and an administrator of the branch picks one, checked by point 3.
6. Two units that come at once take turns: the database makes one change at a time.
7. A list that is refused, cut short or not complete frees nothing.

Checked by hand: eight systems that all ask for 3099 get 3099, 13099, 23099, 33099, 43099, 53099, 63099 and 13199. Six of the
first are deleted: the eighth keeps 13199.

## 7. Neighbours (if the owner says yes)

- Request `{"id":5,"op":"neighbours","user":"NAME","level":"manage"}`; the answer has `state`, `why`, `neighbours`, `more`,
  as the unit's own page. For administrators of the branch only, as on the unit. The word: `neighbours`.
- The setting: `mothership-neighbours.json`, `{"neighbours":true,"for":"FINGERPRINT"}` (`for`: section 4). No file: off. A damaged file: off. It is not put in the policy
  (five keys). In a backup it is a line of the manifest, as the front panel's restart: an older con-ng refuses a
  backup with a file it does not know. A restore never turns it on where it is off; it says so.
- Neighbours are claims of strangers on the network. The unit cleans them; mothership cleans and cuts them again (32 entries, the
  same lengths), shows them as text, and says "not verified". They are asked for when the page is opened, not stored and not logged.
- Units with less than 128 MB, the IM4248 among them, do not have the function and do not say the word.
- An answer over 48 KiB is shortened by the unit, and `more` counts what is left out.

## 8. The IM4248

It has about 14 MB free, files are in memory, and it is slow (166 MHz).

- con-uplink (C) gains the hello's `systems`, the word `restart` and the marks for systems on port streams. The
  service gains the port list, attach, events and the setting for systems, with the Go service's texts.
- No new process and no new listener. The new code has to stay under 40 KB in the image and 100 KB of memory at rest; USB consoles and updates (sections 14 and 15) may add 25 KB and 30 KB to that.
- Opening a system starts an SSH or Telnet client. The check that is there (free memory, few at a time) stays before it.
  Mothership's half is 2 systems at once.
- The ring of 512 events keeps its size. Systems' events now go in it with their marks.
- The later stream `connect` has a gate of its own, in the web page step: 8 streams with a page loading and an upload on all of them, full logs and four web terminals
  open: at least 4 MB free. Else the number is lowered; with fewer than 6 the pages load slowly, and still work.
- Of the limits nothing is raised: 16 port streams, 32 streams a link, 2 MB received in all.
- Not known before the unit is measured: how long a handshake takes (the limit is 30 s on both sides), and what is free
  with 16 terminals or 2 systems open. **The gate: at least 4 MB free with 8 terminals and 2 systems open through mothership.** If that
  fails, the limit of port streams on the IM4248 is lowered to what passes.

## 9. The faults U1 and U2

**U1, both makes.** After a renewal the unit holds two certificates. Someone on the path who forges two "bad
certificate" alerts, for which no key is needed, makes it delete the older one. If mothership only knew that one, the unit is
locked out. New rule: **a refusal deletes nothing.** While both are there the unit presents them in turn, at the long
wait between tries (5 min) once each has been refused. Only mothership's word that it takes one, on a
link that is up, ends it: that one is the unit's, the other is deleted. A certificate that has run out is skipped, not deleted.
The unit's page says "refused; trying again" and no longer that the unit is removed for good.

**U2, SLC.** At a start a stale copy in the service's directory can replace the later certificate before the renewed one. New rule:
of two certificates of the same enrolment, the one with the later start of validity wins; at the same time, the one in con-uplink's
own file. An older copy is never written over a later one.

U3 needs no change. Taking the TLS workaround for ML-DSA out of the unit is not done: older motherships need it.

## 10. What a hostile side can do

**A hostile mothership, or someone who took one over**

| It can | What limits it |
|---|---|
| with systems at use: type on every defined system, logged in by the unit's saved logins | the setting, off by default; its text says so; every session is recorded on the unit |
| with systems at watch: make the unit log in, and read the screen | the same; the hold after a refused login |
| hold systems open | half of the places at most |
| restart the unit, if its switch and administration are both on | once in 10 minutes of running; refused while anything is written; recorded; off by default |
| learn the names and claims of the unit's neighbours, if on | off by default |
| lie to its own people about what a unit says | cannot be prevented by the unit |
| use the USB consoles as the serial ports | a switch of their own, off by default, and the setting for ports; only adapters that an administrator of the unit has set up |
| **with updates on: put any program on the unit, and so do everything** (section 15) | the switch and the key, off by default, set by the unit's administrators only |
| later, with the users from mothership at "administrators too": make itself an administrator **on the unit**, and so turn on any switch, updates too | that setting alone; it gives root anyway, and the pages of both say so. What stands below holds only without it |

**While updates are off** it cannot read a password or key, name an address to connect to, define or change a system, accept a host key, set up a
USB console, learn of an adapter that is not set up, raise its own rights, shut a unit down, or write firmware. The reserved stream does not change this: it takes only what is in the
unit's list.

**A hostile unit, or someone who took one over**

| It can | What limits it |
|---|---|
| send wrong lists, names, neighbours, events | at most 16 systems, 32 neighbours, 64 KiB a line; lengths cut again; shown as text; only on its own page |
| fill alerts | 50 open for a port, port numbers up to 256: bounded, as today |
| show a false screen in a terminal | as with a serial port today; the page's title is mothership's, not the unit's |
| ask for port numbers (later step) | 16 at most, never below 1024, never one that is taken |
| answer "ok" to a restart and not do it | mothership shows that the link did not end |

It cannot reach another unit, another unit's record, or mothership's rights.

**con-uplink taken over on a unit** can do what a mothership may do under the unit's settings, no more: the service checks everything. It has an account of its own,
and cannot reach the helper that writes images. With updates on that is everything, as for a mothership.

## 11. The database of mothership: change and way back

- The changes are optional fields. Nothing is converted. An older mothership (from before this round) opens the database; it drops the
  fields from a record when it saves that record. In this round only `Joined` and the two fields for USB consoles are filled, so only those can be lost.
- Images and update jobs are files beside the database, not in it (section 15). An older mothership does not look at them.

| Field | Used by |
|---|---|
| `Device.SystemPorts` | the web page step (section 6) |
| `Device.Joined int64` | **this round**: when the unit joined, in seconds since 1970 by mothership's clock. Set with the enrolment, not when a join is refused. 0: "not recorded", for units that joined earlier. A unit that joins again gets the new date. The unit's page shows it |
| `Device.USB []USBPort` (`ID string`, `Tags []uint16`), `User.USBBookmarks []USBBookmark` (`Device`, `USB string`) | **this round** (section 14): an older mothership that saves such a record loses the tags or bookmarks of USB consoles, nothing else |
| `Device.UsersKey string`, `Device.UsersEpoch uint64` | the users from mothership |
| `User.Keys []string`, `User.Number uint16`, `User.LongPassword bool` | the same |
| `Meta.NextUserNumber uint16`, `Meta.UsersRuns []UsersRun` (`ID string`, `Start uint64`) | the same |

- **The fields for the users are kept, not used.** This round's program is the way back from that feature: whatever it writes (a rename, a move, a
  bookmark, a new join code, a renewed certificate), they stay as they were.
- One exception, for safety: **when this program sets a new password, it sets `LongPassword` to false.** It does not know that rule, and the mark belongs to the
  password before. Kept, it would let the hash of a short password be sent to units later. The later program sets the mark again at the person's next login, if the password is long enough.
- Events and open alerts keep their form, but for the optional member `usb`. After a way back the older program writes open alerts without it; an alert of the ports 201 to 216 without an id is closed on mothership alone. Alerts of ports 101-116 are in it as they are today.
- The way back is the older program with the same database. The copy of the state made before the update is
  only for a damaged database.

## 12. Failure cases

| Case | What happens |
|---|---|
| the link ends while a restart is asked | the unit goes on if con-power has said yes; mothership says "no answer: the unit may be restarting" |
| root's half does not run | after 30 s: `the unit did not take it up (see its log)`; the request file is removed |
| root's half has the request and con-power says nothing for 30 s | `it is not known whether the unit goes down: …`, never a plain no; mothership does not call it a refusal. An answer that comes later still counts. con-power answers a refusal before it logs or records it |
| the unit's sockets are bonded, and the system in the other bank does not know that | the restart is refused with that reason; the second yes to it is a person's at the unit, never mothership's |
| frames without a byte, on and on, in an image | they are no progress: every limit of time holds, and so does a drop (root's helper, the service, mothership) |
| the setting is lowered during a session | within 2 s the session is watch only, or ends, with a text |
| the system is removed or changed while open | the session ends, as on the unit |
| `systems.json` cannot be read | no system is offered; one event without a detail |
| the flash is full when the setting is lowered | IM4248: it holds at once from memory and is saved later, as the policy |
| the clock is wrong at the start | ids and limits do not use it; the 10 minutes are the unit's running time |
| the unit has too little memory for a client | the refusal that people at the unit get |
| mothership restarts | sessions end; the unit links again by itself; its settings are told in the hello |
| the switch is turned off while a page with the button is open | the unit refuses: `this unit's setting does not let mothership restart it` |
| the other bank, with an older con-ng, starts | it offers no systems, USB consoles, restart or updates to mothership; the setting files stay |
| an adapter is pulled while a tab is open on it | the tab says so, and goes on when the same adapter is back (section 14) |
| an update breaks off, or the unit does not come back | section 15 |

## 13. The running mothership: backup, update, way back

It is a virtual machine that is off. The main session does this, after it has told the owner. Agents never do.

1. Tell the owner. Start the machine. Note the version, that the service runs, the units and their state.
2. Copy the new program beside the old one. Compare its SHA-256 with the build's. Let it say its version.
3. Stop the service. Make a tar of the whole state directory, mode 0600, in a directory of root's (0700). It holds
   the CA's private key and the password hashes: it is not copied to the build machine or into the project.
   List the archive and note its SHA-256.
4. Rename the old program to `mothership.previous`. Put the new one in its place. Start the service.
5. Look: the service is up for 2 minutes without an error; a login works; the number of units, users and branches is as
   noted; the old units link again; a terminal opens.
6. **Way back**, when any of it fails: stop, put `mothership.previous` back, start. Only if the database cannot be opened:
   move the state directory aside, unpack the copy, start. What was changed since the copy is then lost, and
   the main session says so before it does it.
7. Keep the copy until the round is accepted.

`install.sh --upgrade` does steps 3 to 6 by itself, but takes only a signed, published release. Nothing is published before the features are
done, so this update is by hand. A test on the build machine first makes a database with the old program, opens it with the new one, and
then again with the old one.

Order: mothership first, then the SLC, then the IM4248. Any other order works too (section 5).

## 14. USB consoles on mothership

The owner, 2026-12-25: "add as a port that is viewable only when it's available. No latent, grey'd out USB-1 like entries at the mothership level." This
replaces section 10 of `2026-12-24-usb-consoles-contract.md`.

### When one is listed

- Only while it is **open** on the unit: set up, turned on, plugged in, and working. Unplugged, turned off, not open yet, unsteady or with a port error: it is not in the list.
- An adapter that nobody has set up is never told, not even that there is one.
- When it goes, it goes from every list, tree, tag page, constellation, bookmark list and count on mothership. Without an answer from the unit, mothership
  shows the serial ports it knows, as today, and no USB console.
- It is shown as `USB-1`, with its name, among the unit's ports, after the serial ports. `hello.unit.ports` stays the count of the serial ports.

### Who may

First **the switch** on the unit, "Show USB consoles on mothership", in `mothership-usb.json`, `{"usb":true,"for":"FINGERPRINT"}`. No file, a damaged one, or one for another mothership (section 4): off.

- A unit that had joined before this version has no file: **nothing is shown after the update.** The page says once, beside the USB consoles: "Mothership does not see these. Show them there?"
- A unit that joins now asks at joining, on the page (yes or no, neither chosen beforehand) and in `con-mothership join` (`--usb yes|no`; left out: no, and it says so).
- It is a line in the backup's manifest, a restore never turns it on, a factory reset removes it. The unit's word `usb` is said only while it is on. Turned off, sessions end within 2 s.

The page says what "on" means with the unit's "ports" as it is, for "ports" not set means "use":

> People on mothership who may use this unit's ports can then open these too, and type on them.

With the switch on it is as for a serial port: the person's level on the unit's branch, and the policy's "ports". TCP ports, set-up, "use the settings of", forgetting and
the users' rights stay on the unit.

### The id: it follows the adapter, not the number

Each USB port gets an id like a system's (section 6): 128 random bits, `"mid"` in `usb-consoles.json` (`id` there is the adapter's facts), and a second copy in `usb-consoles-ids.json` with a mark, an HMAC-SHA-384
over the number, how it is recognized, and the adapter's facts (`by`, `id`). The code is section 6's. In the port list it is the entry's `id`, as a system's. The entry's member
`usb`, which the unit's own page has (vendor, serial number, socket), is never sent to a mothership.

| What happens on the unit | Id |
|---|---|
| pulled and plugged in again, a restart, a new name or settings, the same serial number in another socket | kept |
| an administrator gives the port to **another adapter** ("use the settings of USB-1") | **new**: on the unit, name, rights and log stay with the port; on mothership nothing is inherited |
| forgotten, and the number set up again, also with the same adapter | new |
| the port is known by its socket from now on, because another adapter has its serial number | kept: the unit still takes it for the same one |
| an older con-ng in the other bank changes the file | kept, if the adapter's facts are the same; else new |
| a backup is restored | as for systems |

The limit: two adapters of one model without a usable serial number, one after the other in the same socket, are the same adapter to the unit, and so to mothership.
The guide says so already, and says it for mothership too. A serial number can be forged; the id is no better than what the unit can see.

So a person with hands at the unit can pull the adapter and plug in another one with the same serial number: it is USB-1, and an open tab goes on. When both are there, the unit knows the port by its
socket from then on, and that may be the wrong one. Mothership is told of it, without number, socket or vendor: `USB-1: another adapter says it is the same one`. The open tab shows it. The guide advises to
have adapters recognized by their socket where strangers get to the unit.

### The former adapter's lines

"Use the settings of USB-1" keeps the port's scrollback on the unit, with up to 64 KiB of what the former adapter's device showed. An attach sends the scrollback first, so mothership would show that under the new id. Therefore:
**a stream to mothership begins at the change of the adapter at the earliest; nothing from before it goes out under the new id.** The unit notes the place at the change, or empties the scrollback; which of the two, and what people at the unit see, is settled on the branch `fix-alert-prompt`. T13 and T14 build on that.
Streams that are open at the change end, as the id is another one.

### What hangs on the id

| On mothership | How |
|---|---|
| rights | come from the branch; nothing is stored for a port, so nothing can be inherited |
| every request and the port stream | carry the id: `"port":201,"usb":"ID"`. The unit compares it with the one that is there now. Missing, another one, or not available: `this USB console is not there`, the same text for all three |
| an open tab | the stream ends with the reason `unplugged`. The tab says "unplugged; goes on when the same adapter is back" and asks again with the same id: after 2 s, later every 10 s, for as long as the tab is open. **It never goes on with another id.** This matters for the consoles that go away when their device restarts. **What is typed while it is away is thrown away**, in the browser and in mothership, and the tab says so: it must not arrive at a boot loader later. Asking again does not count as use of the login; when the login has run out, it stops |
| tags, bookmarks | stored by unit and id (section 11), in fields of their own. They are not shown while the adapter is away, and are there again when it is back |
| constellations | choose by tags, so a tagged USB console is in them while it is available |
| events, alerts | carry `usb`, the id, beside the port number. Open alerts are kept by unit, number and id; the limit of 50 stays one for each number, whatever ids a hostile unit makes up |

- **An alert outlives the adapter.** An alert is something that happened: it stays in the list of alerts until somebody closes it, with "USB-1", its name and "not plugged in now". It is not a port,
  and it cannot be opened. If the id is no longer the unit's, administrators close it on mothership alone.
- **Clearing up:** the answer to `ports` has `usb_known`, the ids of all USB ports the unit remembers, at most 16. Mothership drops tags and bookmarks of ids that are
  not among them. It shows nothing of the others. An answer without that member, a refusal or an error clears nothing. **The unit leaves the member out** when its list is not sure: the file cannot be read, is not loaded yet, the settings are frozen,
  or are not its lasting ones (an IM4248 with its settings in RAM). An empty list says that there really is none.
- The unit's own page does not show mothership's tags on USB consoles in this round.

### Events

Sent, to a mothership that says `usb`, while the switch is on, at the level of the port: sessions, alerts, acknowledgements, `USB-1 plugged in`, `USB-1 unplugged`, and the line about a second adapter with the same number.
**Still for the unit only:** new adapters, set-up, another adapter, forgetting, moved logs, users' rights, and every line with an adapter's serial number, socket or vendor.
When a "plugged in" or "unplugged" comes, mothership drops what it remembers of the unit's list, so the pages follow within seconds. The unit records at most 20 of them in 10 minutes; after that the
pages follow at their next look.

### Old with new

| | Mothership before | Mothership of this round |
|---|---|---|
| Unit before | nothing | nothing: the unit never lists one, and answers `no such port` |
| Unit of this round, switch on | nothing: without the word `usb` no entry, event or count goes, and 201 to 216 are `no such port` | all of this section |

On the IM4248 USB consoles count among its 16 port streams. The ids take 16 × 33 bytes, and nothing while no port is set up.

## 15. Updates of con-ng from mothership

### What it means, said plainly

The owner has decided against accepting only signed updates. So **whoever controls mothership can put any program on every unit that has updates from mothership turned on.** Such a program
has everything: all saved passwords and keys, all ports and systems, the accounts, the unit's own place in the network. It stays after a restart, it can write the other bank too, it can change the unit's own
records, and it can ignore every setting on it, this switch among them. It can also leave the unit unable to start. This holds for all such units at once.
The same goes for someone who has made himself an administrator of the root branch.

The SHA-256 does not help against that: it comes from the same mothership. It finds damage on the way, and a wrong file.

**What the switch on each unit gives:** a unit where it is off refuses, whatever mothership sends, and none of the above holds for it. Only an administrator of the unit can turn
it on, on the unit; no request from mothership can. (Later there is one way round: a unit that takes "administrators too" from mothership, section 10.) "Once" keeps the door open for one update instead of for ever. **Advice in the guide: leave it off; choose "once" when an update is due.** On the page, beside the switch:

> While this is on, whoever controls mothership can replace all software on this unit, and so gets everything on it: passwords, keys and all ports.

### The switch

`mothership-updates.json`: `{"take-updates":"off"}`, `"once"` or `"on"`, with `for` as in section 4 (`take-updates` is its word everywhere: `updates` is the policy's key). All that is said of the restart's switch in section 4 holds: off by default and after an update; no file or a damaged one: off; the policy's key
(here `updates`) must be on as well; a line in the backup's manifest; a factory reset removes it; off after leaving, joining and a start without `mothership.json`; not in the IM4248's copies on the
internal drive; an older con-ng has no such function. **A restore never raises it**, with off < once < on: a backup with "on" leaves a unit at "once" at "once".

**"Once" is one job with one image.**

1. The first `update-start` binds it: the job is marked as the one bound in `update-job.json`, which has its SHA-256s, before anything restarts. From then on another job, or another image, is refused.
2. Before the last step (the restart into the bank; on the IM4248 the writing of the flash) it is off, on file. If it cannot be written, the step is refused. If the step itself is refused and nothing was done, it is put back as it was.
3. A failure at any point after the binding, the trial's too, ends in off.

The unit's page shows the job that is under way, its image's SHA-256 and who asked. An administrator there can drop it until the restart.

### The images on mothership

- In the state directory: `images/ID/`, with `kernel` and `rootfs` for the SLC family, or `image` for the IM4248, and `info.json`: family, a label (such as the version), sizes, SHA-256, who, when.
  Directories 0700, files 0600. Not in the database, and not needed for a way back: the copy of the state may leave `images/` out.
- **Only administrators of the root branch** put them there or remove them, on the page "Images", with their password (and second factor) asked again. Every one is recorded. Administrators of other branches choose from the list.
- Mothership works out the SHA-256 itself while the file comes, and shows it, to be compared by eye with the release's `SHA256SUMS`. It fetches nothing from the Internet.
- It looks at the heads: a kernel and a system for the SLC family, or an IM4248 image, else refused. The real check is the unit's.
- Limits: 64 MB a file (an IM4248 image: the largest that the master key's layout allows, 0xd40000 bytes), 8 images, and 500 MB must stay free on the disk **with the size that was announced**. A file is written beside its place and renamed when it is whole. One that a job uses cannot be removed. At a start mothership removes what an upload left behind.
- Advice in the guide: remove images that are not to be used any more. An administrator of a branch can choose any that is there, the oldest too, for his units.

### The job

A page for administrators: an image, units of its family in branches they administer, which is first, the window, how many at a time. Units without the word `update` are shown as "not offered" with the reason, and cannot be chosen.
The password is asked for again at the start.

1. **Send** to the first unit; it writes what does not disturb: the SLC its bank that is not running, the IM4248 its internal USB drive. This may be before the window.
2. **In the window**, restart it. With "wait for people" (on by default) not while somebody is on it: **the unit counts**, at that moment and as the last check, all open sessions on ports, systems and USB consoles, whatever way they came in.
   It answers `busy: N people`, without names, and mothership asks again every minute. If that lasts to the end of the window, the unit is "not done", which is no failure.
3. It **reports itself back** and has then run well for 30 minutes (can be changed, 10 at least).
4. **Then the others**: sent to 2 at a time, restarted 1 at a time (up to 10 can be chosen), each with steps 1 to 3 but without the 30 minutes.
5. **At the first failure the job stops**: no further unit gets an image or is restarted. What has been asked of a unit runs to its end. An administrator reads the reason, and ends the job or goes on without the failed units.

A power cut at a unit that has its image and waits is not a failure: see "The steps".

- The window is a start and an end, in mothership's time, which the page shows with its zone. At the end no further restart is asked. The job then waits for a new window or is ended.
- **No unit has a timer of its own.** Without the link at the time nothing happens to it, and people at the unit are not surprised by an order from last week.
- One job runs at a time, and waits 7 days at most for its window or an answer; then it has ended. Administrators of the root branch may end any job, so nobody can hold the place.
- **The password, and the second factor where there is one, is asked for** at the start, at "go on" and for a new window: all three restart units. Not for ending a job. A wrong one counts as a failed login, with the same limits.
- The right of the person who started it is looked at again before each step on each unit; if it is gone, the job stops. A unit that has joined anew since the start (`Joined` is another) is another machine: the job leaves it out.
- Jobs are files, `updates/ID.json`, written at each step. After a restart of mothership it **asks each unit for its state first** (`update-ask`) and believes the unit, not its own file: the file may be from a copy of last week. A job whose window has ended never goes on by itself. A sending that broke off begins anew. The last 50 are kept.
- Any image may be chosen, an older one too; the label is free text and proves nothing. **A version from before this round cannot report `done`**: it always ends as "has not reported back", although it runs. The page says this for every image that was not marked, when it was put there, as "knows updates from mothership".
- The page says what "send" already changes: with an image that cannot read encrypted logins, `con-update` puts the unit's saved logins **back in clear** before the first block goes in (the master key's rule), so before the window. When the job is dropped, the IM4248 deletes the image on its drive and encrypts them again. **The SLC does not:** the image is still in the other bank, which the boot loader may start. Its page says "in clear until that bank gets an image that can read them".

### On the wire

The word `update` in the unit's `can`, only while the switch and the key allow it. **It is needed for `update`, the stream `image` and `update-start` only.** With "once" the word goes away before the last step, and the job must still be brought to its end:
`update-state` is taken from a unit for a job that mothership has for it, and `update-ask` and `update-drop` are answered for the job that the unit holds, whatever the switch says. They start nothing. `takes` in the hello: `slc` or `im42xx`, the family of images.

    {"id":14,"op":"update","user":"NAME","level":"manage","update":{"job":"ID","label":"0.3.0","parts":[
      {"kind":"kernel","size":9813784,"sha256":"64 HEX DIGITS"},{"kind":"rootfs","size":17162240,"sha256":"64 HEX DIGITS"}]}}
    {"type":"image","job":"ID","kind":"kernel"}                                          a stream, one after the other
    {"id":15,"op":"update-start","user":"NAME","level":"manage","update":{"job":"ID","step":"trial","idle":true}}     step: trial or final
    {"id":16,"op":"update-drop","user":"NAME","level":"manage","update":{"job":"ID"}}
    {"id":17,"op":"update-ask","update":{"job":"ID"}}                                    the answer: ok, and update as in update-state
    {"op":"update-state","update":{"job":"ID","state":"ready","why":""}}                 from the unit

- The unit takes the bytes at its own pace: frames 0, 2, 3 and 4 of the stream `connect` (section 5), with at most 64 KiB on the way. This time mothership sends, and the unit confirms.
- A job that the unit has not accepted with `update` gets no stream. Another size, kind or order: refused. An image that does not have the SHA-256 is thrown away; it is never started.
- `update-start` may take minutes on an IM4248: it reads the second image whole and unpacks the staged one. The unit works on it beside its other requests, and answers when the step is taken up or refused. Mothership waits 5 minutes. **No answer means `update-ask`, never the step again.**
- `update-ask` for a job that the unit does not hold: `no such job here`. For one of the last 8 ended ones: `ok` with its end state.
- `idle` true: refused with `busy: N people` while there are any, counted after all long checks. Left out or false: not looked at.
- The states: `taking`, `ready`, `again`, `asked-trial`, `trial-ok`, `asked-final`, `done`, `fell-back`, `failed`, `dropped`. The last four end the job. The unit says its state after each change and after each new link, until mothership drops the job or a new one comes.
- `done` means that the unit runs the new image **and** its own start check (boot-confirm) has confirmed the start.
- The checks of a restart hold for `update-start` too: the switch and the key are read again, manage, 10 minutes of running, everything con-power refuses. And the unit has to be sound (below).

### The steps on the unit

The unit keeps the job in `update-job.json`: the job, the SHA-256s, the state, and the bank or image that it should be running after the step. With each state goes the kernel's `boot_id`. **A state is written before the act.** So the unit knows after any power cut what was asked of it; nobody compares version names.

**The service started again, the unit did not** (the same `boot_id`): no fallback and no loss. `con-flash update` ends the service and starts it again when it refuses, and `console-sync` starts one that died. `ready` stays `ready`; `asked-final` follows from what the helper noted:
`failed` with its words, or, if nothing was written, state and "once" are put back as they were.

| Restarted (another `boot_id`) while the state was | The unit then says |
|---|---|
| `taking` | `again`: the image is thrown away |
| `ready`, SLC | `again`, `the unit has restarted since the image was sent`: what made the bank ready was in RAM. Mothership sends it again, twice at most, then it is a failure |
| `ready`, IM4248 | `ready`, once the image on the drive has the right SHA-256; else `again` |
| `asked-trial` | the trial runs: `trial-ok` when confirmed. The flash's system runs: `failed`, `the trial did not start well` |
| `trial-ok` | `trial-ok`: the flash's system runs again, as it should |
| `asked-final` | the new image runs: `done` when confirmed. The one before runs: `fell-back`, `the version before is running: the new one did not start well, or the power went before it was started` |

- `fell-back` is said only after a restart that the job asked for.
- **Each step is taken once for a job.** The IDs of the last 8 ended jobs are kept, also after `update-drop`, and refused: an old `updates/ID.json` put back on mothership restarts nothing.
- Only `again` lets the same job send its image once more.

### The unit must be sound first

The unit refuses `update` **and** `update-start` unless the system it runs is a good one to come back to:

- SLC: it runs from its card (`con-ng-root-mode` is `card`, not the rescue copy in RAM), and this start is confirmed: **the mark that `boot-confirm` alone makes** in `/run`, root's, when its check passed and the boot record was written. Not `boot_count` 0: `con-update boot` writes that too. Else: `this unit's running system is not confirmed: the other bank may be its only good one`.
- IM4248: this start is confirmed (its mark `boot-confirmed`; the name on both makes is the one that `fix-update-guard` settles). Running on the second image is allowed: this update is the repair.
- IM4248, before `final`: a second image is on the drive, its SHA-256 has just been read right, and it is not the image that is about to be written, unless that one has passed its trial **on this unit**. fwhelper looks at this; `con-flash stage` by itself goes on when its copy fails.

**This stands on the branch `fix-update-guard`**, which mends the same in today's update by the web page and by hand: an update refuses to overwrite the only good system, a start is confirmed only when the console service and a login work, and the restart goes through
con-power. T16 to T18 begin when it is joined. What it does not bring of this section, T17 and T18 build. Its note settles what both must agree on: the mark's name, what confirms and for how long it is tried, who owns the limit and whether it holds without a job, the restart without confirming, and the helper's pause. **Where that note differs from this section, the note holds.**

### On the unit: the SLC family

con-uplink passes the bytes to the service on a socket. The service checks the settings and gives them to root's helper, the one that the web page uses (`sysupdate`), so all checks of `con-update` hold: only the bank not running, the
layout, the hash, reading back. Nothing is kept in RAM but what con-update holds today. The page and mothership share one lock: the second one is told that an update is running.

**The restart goes through con-power:** the helper asks `con-power check`; the service writes `asked-final` and turns "once" off; the helper does `con-update boot N` and `con-power restart -y`. So a restore, a reset, a card being prepared, a shutdown just begun
and a key chip that does not answer (`key/stuck`: a restart might not come up) are all seen. The helper has checked everything, answers `ready`, and waits up to 20 s for the service's `go`; without it nothing was done. If the restart is refused, `con-update boot` goes back to the running bank, and the state and "once" are as before.

**The way back:** after four starts that nothing confirmed, the boot loader starts the other bank. The version that ran before is whole there, because it was confirmed; the one before that is overwritten. The boot loader counts *starts*, so a new system that stays up without a working
sshd or console service would stay for ever. **The limit for that is boot-confirm's, root's (the good-start design): the job has none of its own.** It holds for every start of an image that is not proven, with a job or without; the job waits for the mark `boot-confirmed`,
or for the unit to come back with the other system. A mothership that cannot be reached does not count.

The limit is code of the *new* system: an image from before this round does not have it, and with a broken sshd it stays up until hands restart it. The page says so with the warning about such images.

### On the unit: the IM4248

- **Only with the internal USB drive in use.** The web page may also take an image into RAM; for a job that waits for a window that is not done: the memory is needed for people, and such an image is dropped after a time. Without the drive: `this unit needs its internal USB drive for an update from mothership`.
- `con-flash stage` puts the image on the drive and checks it. The bytes go from con-uplink through a socket to fwhelper, never into a file in memory.
- The first IM4248 of a job starts the image **from the drive, once** (`--trial`, step `trial`). The flash is not touched. Only when that start is confirmed and the unit has reported `trial-ok`, and after the 10 minutes, comes step `final`.
- Step `final`: `con-flash update --staged` writes the flash, with its memory rules (8 MB free, services ended), and restarts. This is done in the window, as the ports are away for some minutes. The other IM4248s go to `final` at once.
- **The limit of 10 minutes holds for the trial and for the start after `final`** (boot-confirm's, as on the SLC), also when only one of sshd and the console service is missing. After a trial the next start is the flash's system; after `final` the count of three leads to the second image.
- **A flash write that failed:** the unit still runs, and must not restart, as the flash holds no whole image (`flash-unsure`). con-power then refuses every restart, the page's, mothership's and the limit's: `the flash holds no whole image: write one first (con-flash update --staged)`; a shutdown warns and asks (`fix-update-guard`).
  The job says `failed` with these words and an alert, and mothership's page shows them in red.
- The image that was in the flash is on the drive as the second image; after three starts of the new one that nothing confirmed it is started. That holds **until the new one is confirmed**: then the new one becomes the second image too, and the one before is kept as `previous`, which nothing starts by itself.
- What decides on the second image is the first script of the flash's own image. If the new image does not get that far, nothing helps but hands. A trial from the drive does not prove that start.
- **A power cut while the flash is being written can leave a unit that does not start** and needs hands. This is so today. The page says this and the two points above before the job starts.

As built, where it says more than the above:

- con-uplink's connection itself goes to root's helper. Neither con-uplink nor the service keeps any of the image. It may pause for 2 minutes, and must come at 16 KB/s on average.
- The service keeps `update-job.json`. Root keeps nothing over a restart, so that the trial passed on this unit is the service's word to the helper.
- After `final`, `done` and `fell-back` are told apart by the SHA-256 of the image that the flash holds, read by the helper, never by a version's name.
- A flash that was written while the restart was refused leaves the job at `asked-final`, with the reason. While `flash-unsure` is there, an update and `final` are taken, as they are the repair; a trial is not.
- The staged image of a dropped job is deleted by the helper a little later; an offer waits for that.
- Without an account of con-uplink's own (`-uplink-user`) the service takes no updates.
- *Wait for people* asks the attach socket's own count (`PEOPLE`, which holds good-start's restarts too): what counts as people there, counts here.
- An image must come at 16 KB/s on average on the SLC too, with 2 minutes to spare; the time that writing takes does not count.
- SLC: a restart that was asked for is taken as not come about only 5 minutes later, as root's helper goes on when the service starts anew.
- Whether a start is good is `boot-confirm`'s to say, by its mark alone: neither the service nor con-uplink looks at sshd or the page for it.

### Failures

| Case | What happens |
|---|---|
| the link breaks while the image is sent | the part begins anew, three times; then failed. The running version is not touched |
| wrong hash, no room, the helper refuses | failed, with the unit's words |
| the writing of an IM4248's flash fails | failed, in red: **do not restart or switch off this unit**; an image must be written first |
| no confirmed report 60 minutes after the restart (falling back takes up to four starts of 10 minutes each) | **failed**: "has not reported back". If it comes later, the page shows what it says; the job stays stopped |
| the new version does not start, or starts without sshd or the console service | the unit falls back by itself as above, links, and says `fell-back`. **Hands are needed** when an IM4248's image does not reach its first script, when a system hangs so that nothing restarts it, or when the system before is damaged too |
| a power cut while the unit waits | "The steps": `again` or `ready`; no failure |
| mothership is put back from a copy or a snapshot | it asks the unit first; a step already taken is refused |
| the unit leaves, or joins another mothership | the job file is removed and the switch is off |
| the new version runs and is confirmed, but does not reach mothership | failed on mothership. **The unit stays on it**: a unit that went back for want of a link would also do so when mothership is down, and take away a good version during an outage. At the unit: `con-update boot N`, or the page |
| an administrator at the unit turns the switch off, or updates by hand | the next step is refused; `dropped` |
| mothership is updated or goes back to an older version in the middle | an older one knows no job: the prepared bank stays prepared, nothing restarts |
| the unit's `update-job.json` is damaged | no job: nothing is started, "once" is off; mothership hears no `done` and counts it as failed |

A unit before this round never says the word: it must be updated once by hand. A mothership before this round never asks.

## 16. As built: rulings, and what differs from the text above

**The switches' files.** `for` is the SHA-384, in hex, of the mothership's CA certificate (DER). On the IM4248, whose service must not read
con-uplink's files, it is an id made at joining (`joined 32HEX`). Both have the same effect: another mothership, or a new join, is off.

**The first line of a port stream.** `end` is reserved and refused. Frame kind 5 (login) is reserved. The refusal `busy` may carry an object for the page to choose from,
`{"busy":"screens|yours|rdp|web","open":[...],"others":N}`; the vectors are in one file for each kind of message.

**A system's alerts** are the device's own words. So they reach mothership only under the setting `manage`, as the address does. Mothership closes them by itself, by the
administrators of the unit's branch.

**USB consoles on mothership's pages**
- They are named `usb-ID` in every address, form and answer; an address with the number finds nothing.
- Counts (tags, constellations, the tree) go by the unit's last answer on its present link. Before the first answer none is counted, and no question is asked for a count.
  The count of a branch's ports stays that of the serial ports, and so do the commands' (`mothership -state DIR ...`).
- Alerts of a console that is not there, or whose id is not known, are closed on mothership alone, by the administrators of the branch. After a restart of mothership such an alert says
  `USB-1` until the unit has answered: names are kept in memory only.
- A tag or bookmark is set only while the console is there; a bookmark can be taken off at any time. The tags do not raise the version of the unit's database, which does not hold them.
- `usb_known` with more than 16 ids, or with one that is none, clears nothing. Neither does an answer that came on an older link.
- The TCP port of a USB console is not set from mothership.
- A tab whose console was unplugged asks again after 2 s and then every 10 s. Asking is no use of the login, which runs out at its time. What is typed meanwhile is thrown away, and the tab says so.
  Only the reasons `unplugged` and `this USB console is not there` do this.

**A system's id in the file** is the definition's last member, after `cert` and `screen`, in both programs. A system with a screen, or one reached through a TCP port of
the unit (the TLS proxy), is listed on mothership by name as any other; its terminal there says only why there is none. Both kinds are switched off in the images. Whoever turns one on decides what mothership shows.

**Updates (section 15)**: what differs is under "As built" there. The end-to-end test has a stand-in for root's update helper; the helper itself and `con-update` have tests of their own. A `once` is
used up when the unit is asked to restart, before the new version runs. A person at a terminal through mothership counts as somebody on the ports.

**The ports on mothership (section 6)** are the owner's binding ruling and are built with the proxies' part: T19 of the plan. `SystemPorts` is there and empty.

**Who may see an update** on mothership: the administrators of its units' branches and Root's, each the units they have the right on. Who started it and has no right left sees nothing of it.

**Neighbours (section 7)** are not built: the owner has not answered. The words are reserved, and a unit that says them is not asked.

**The faults U1 and U2 (section 9)** were mended before the round, in fix-uplink-faults.
