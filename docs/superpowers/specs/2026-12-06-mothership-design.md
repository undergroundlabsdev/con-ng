# mothership: a central server for con-ng units — design

Status: for the owner's approval (2026-12-06, second revision: branches, tags, the unit's
database, several motherships). It records the owner's decisions of 2026-12-06; calls marked
**(my call)** are mine. A builder's read of the code has corrected the first draft (section
18). What the mothership round added since (defined systems, USB consoles, restart, updates):
`2026-12-24-mothership-round-design.md`; its users given to units, who log in there directly:
`2026-12-25-pushed-users-design.md`.

## 1. Intent

con-ng gives old console servers (Lantronix SLCs today; Opengear and a generic USB-serial
build later) a maintained system. Each unit is managed on its own: its own web UI, users, port
logs and alerts. Someone with many units, in several racks or sites, wants one place to see
them all, open any port, hear every alert, keep the logs and update the fleet.

**mothership** is that place: a server, usually a VM, that every con-ng unit connects to. The
name fits the project's alien theme: the units phone home to it.

### Goals

- One web UI for all enrolled units: their state, their ports, their alerts.
- Open any port of any unit from that UI, several people and several ports at a time, with
  the same terminal the unit's own UI has (View, Keys, search, copy on select).
- Every alert of every unit in one place, none lost across a network outage.
- Port logs kept centrally as well as on the unit.
- Settings backups, and updates of the fleet (see 5.5: replaced).
- A login shell on a unit, through the unit's own SSH login.
- Units of different hardware and versions on the same server: each says what it can do.
- Devices arranged in a tree of **branches** (locations, customers, whatever the owner
  chooses), with rights given per branch to groups of people (section 9).
- **Tags** on ports, kept by mothership, and **constellations**: named selections of the
  ports carrying chosen tags, across every device (section 10).
- **Several motherships**: one primary, the others copies, any of them able to take over
  when told to; every unit linked to all of them, and they to each other (section 12).

### Non-goals

- A unit that needs mothership to work. Units stay complete on their own.
- A secondary mothership taking over by itself: promotion is always an administrator's act
  (section 12).
- Several separate customers on one server (multi-tenancy).
- Managing devices that do not run con-ng.

### Anti-goals (failure even if it works)

- **A mothership that can do anything on any unit**: each unit's own policy caps what
  mothership may do there (section 5).
- **A unit that is worse offline**: anything local that slows, stops or loses data when the
  server is gone.
- **Weakening the project's crypto rules**: no ChaCha20-Poly1305 anywhere (owner,
  2026-12-02), no passwords over the link.
- **Something heavy on the unit**: the SLC16 is an Au1500 with 123 MB usable RAM, 87 MB of it
  free today (measured 2026-12-06).

## 2. Constraints

- Units are often behind NAT or a firewall: **the unit opens the connection** (owner).
- **One connection from each unit to each mothership, with typed sub-sessions inside**: one
  per port session, one for control, one for alerts, one for a shell, and so on (owner). Every
  unit keeps a permanent link to **every** mothership, and the motherships to each other
  (owner).
- **The link is TLS with client certificates; mothership runs its own CA, which issues the
  certificates used between devices** (owner).
- **mothership's web UI offers TOTP, optional for every user** (owner, 2026-12-06; first
  "TOTP", then "it should be optional for every user of a mothership"): the code is asked
  for on a second page, after the password (owner: "like the roswell-gateway login").
- **Crypto at the NSA's CNSA 2.0 level, nothing below P-384** (owner, after the NSA advisory
  of 2026-12-01 kept only P-384 and P-521 among elliptic curves): ML-KEM-1024 for key
  exchange, ML-DSA-87 for signatures, AES-256, SHA-384. Ed25519, X25519 and P-256 are not
  used on the link.
- The unit side lives in con-ng: the Go service `con-consoled`, running as the unprivileged
  account `consoled`, built in Go's FIPS 140 mode (`godebug fips140=on`); Linux 6.18,
  BusyBox, OpenSSH on port 22.
- Serial is slow: 48 ports at 115200 baud is under 600 KB/s at the very worst, usually a
  trickle. Bandwidth is never the problem; latency of an interactive keystroke is.
- Published content carries no personal or site details (project rule).

## 3. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| A | One connection per port: mothership opens the unit's existing WebSocket or per-port SSH for each port | Little new code, but the unit must be reachable (no NAT), N logins per unit, and no place for control, alerts or shell |
| B | One outbound connection; SSH protocol over it, the unit acting as SSH server; each sub-session an SSH channel | Typed channels and flow control come with SSH; identity by pinned keys, no CA |
| **C** | **One outbound TLS 1.3 connection with client certificates from mothership's CA; streams multiplexed inside it, each opened with its type** | **A CA-based relationship (certificates that expire and can be refused); and the only one of the two that reaches CNSA 2.0 today: Go's TLS offers ML-KEM-1024, Go's SSH only ML-KEM-768 with X25519** |

The owner chose a single connection per unit and a CA, and would have taken SSH with
certificates (B with an SSH CA) as an equal; the P-384-and-above rule decided for TLS (C).

## 4. The link

### 4.1 Transport

1. The unit opens TCP to mothership's link port (**default 7022**) and starts TLS 1.3.
2. **Both sides present certificates from mothership's CA** (4.3): mothership's server
   certificate, the unit's client certificate. Each side accepts only certificates from that
   CA; the unit accepts only a server certificate naming the mothership it enrolled with;
   mothership accepts only a unit certificate it issued and has not withdrawn.
3. Algorithms (CNSA 2.0, all within Go's FIPS 140 mode): TLS 1.3 only; key exchange
   `SecP384r1MLKEM1024` (ML-KEM-1024 with P-384) only, nothing else offered or accepted
   (**owner, 2026-12-06: the link between devices at the maximum**; the hybrid holds as long
   as either half does, so `MLKEM1024` alone, offered in phase 1, is dropped);
   certificates and the CA **ML-DSA-87**; cipher `TLS_AES_256_GCM_SHA384` only, offered and
   accepted. ML-DSA-87 keys and signatures are large (2.6 KB and 4.6 KB): one handshake per
   connection, nothing per stream.
   - **Go is patched for it (owner, 2026-12-06).** Go's TLS 1.3 has no cipher setting, in
     any release or in its development branch (go.dev/issue/29349): a FIPS-mode server
     always prefers AES-128-GCM, and a non-FIPS client on a CPU without AES hardware offers
     ChaCha20 first. One small patch to `crypto/tls`, applied to **both toolchains** (the
     unit's: Buildroot's Go, built from source for it instead of the prebuilt binary; and
     mothership's), makes a client offer, and a server accept, only the TLS 1.3 suites a
     program lists in `Config.CipherSuites`; programs that list none behave as before.
   - **Both ends check every handshake**: TLS 1.3, `TLS_AES_256_GCM_SHA384`, one of the two
     groups, an ML-DSA-87 certificate. Anything else closes the connection, so a program
     built with an unpatched Go fails loudly rather than falling back to AES-128.
4. Inside TLS, **yamux** multiplexes streams (**my call**): small, widely used for this
   "agent dials home" pattern, per-stream flow control and keepalive pings, so one busy port
   never delays control or events. (HTTP/2 would also do; yamux needs less around it.)
5. Keepalive every 30 s; a link silent for 90 s is dropped. The unit reconnects with
   back-off: 5 s, doubling to 5 min, with jitter, so a site's units do not all return in the
   same second after an outage.

### 4.2 Streams

Every stream begins with one JSON line naming its type and its parameters; the other side
answers `ok` or `refused: REASON` before any data. Unknown types are refused, so old and new
versions can meet. Port streams are framed (data, and out-of-band requests such as break) so
that a break or a disconnect travels with the data (the framing is the builder's).

| Type | Opened by | Count | Opening line | Carries |
|---|---|---|---|---|
| `control` | mothership, at once | 1 | `{"type":"control"}` | JSON requests and replies with ids: the hello (4.4), health reports (11), the unit's database pushed to units without `db` (11), tag requests from the unit (10), port list and settings, port settings changes, reboot, notice, update steps |
| `db` | mothership | one at a time on the unit (another: `refused: busy`) | `{"type":"db","kind":"unit"}` or `{"type":"db","kind":"tags"}` | one of the unit's two signed documents (11): its own database (`unit`) or the tag database (`tags`), one JSON line of at most 1 MiB of document; the unit answers `ok` or `refused: REASON`, and refuses a kind it does not know. Only to units whose hello lists `db` in `can`, and only a document whose content hash is not the one the unit holds (11); others get their database, without tags, on `control` while it fits in 64 KiB |
| `events` | mothership, at once | 1 | `{"type":"events","from":SEQ}` | the unit's events, JSON lines with sequence numbers; mothership acknowledges (6) |
| `port` | mothership | one per person per port | `{"type":"port","port":7,"user":"alice","access":"use"}` | the terminal: bytes both ways; break, speed, disconnect |
| `port-feed` | mothership | ≤ 1 per port | `{"type":"port-feed","port":7}` | the port's output only, for central logs; never counted as a person, never writes |
| `shell` | mothership | on demand | `{"type":"shell","user":"alice"}` | a pipe to the unit's own SSH server on port 22; the person logs in there (5.3) |
| `bulk` | either | on demand | `{"type":"bulk","op":...}` | files: settings backup and restore, a day of a port's log, update images |

**On the unit**, the links (one per mothership) are a **separate small program, `con-uplink`**, running as
`consoled` (**my call**, revising the first draft). Reason: the unit's console service is
built against Go's frozen FIPS module v1.0.0, which has no ML-DSA, and the newer module's
FIPS mode costs 32 MB of RAM and 1.5 s at start on the Au1500. `con-uplink` is built against
Go's current crypto without FIPS mode, every algorithm fixed by its own configuration (4.1),
and should cost a few MB. It reaches the console service over the service's existing local
sockets (the attach socket for ports, as `con-attach` does; the events in phase 3), and
writes its state for the web UI to `/run/con-ng/uplink/uplink.json` (con-uplink's own account's directory: it faces the network, and the service's account is as good as root). For the port streams (phase 2):

- Port streams use `hub.Attach(user, "mothership")`, so "who is on this port", the idle
  limit, disconnect and the limit of 8 people per port come from the hub, and the unit's own
  web UI shows "alice (mothership)". Watch-only is enforced by the stream itself, as the web
  UI and `internal/attach` do (input dropped, rights checked again during the session).
- What is typed goes to the port at the port's speed, however long a paste takes (as on the
  unit's own terminal). The console service, which alone sees the port take bytes (its
  write, and the serial port's output queue going down), ends a session whose port takes
  nothing of what was typed for 30 s; con-uplink ends one whose mothership takes none of the
  port's output for 30 s ("mothership did not keep up with the port's output": progress
  shows only at the stream's window grants, so it may be a slow browser). Each says why,
  both ways. What was being written when the
  port was given up on keeps the person's place on the port until the port takes it (or
  closes), as on the unit's own terminal, so the port's 8 places bound what waits; nothing
  more of that session is written. con-uplink and mothership set no bound of their own on
  what is typed: the socket and the stream's window take more only in large steps (three
  quarters of the socket's buffer, half of the 256 KiB window), which at 9600 bit/s come
  minutes apart while the port takes bytes all along (found with 0.1.0-test16: a 240 KB
  paste cut after 31 s).
- `port-feed` does not use `Attach` (it would take one of the 8 places): it takes its copy
  where the port log does, from the hub's logger.
- `con-uplink` runs as `consoled` and cannot reboot, write a bank or restore settings itself:
  those few requests go to a **root helper** that accepts only a fixed, short list of
  requests, as `console-sync` already does for the network and accounts (**my call**). The
  shell needs no helper.

### 4.3 The CA and enrolment

mothership runs a small private CA: one root (ML-DSA-87, kept on mothership, readable only by
its own service account), from which it issues its own server certificate and each unit's
client certificate (ML-DSA-87 keys, made by each side itself).

1. On mothership, an administrator adds a unit by name and gets a one-time **enrolment code**
   (valid 24 h), mothership's link address, and the **CA's fingerprint**.
2. On the unit (web UI: Settings, a new *Mothership* tab; or `doas con-mothership join HOST
   CODE`), an administrator enters the address and the code, and checks the CA fingerprint
   shown against the one mothership gave. The unit stores mothership's address and the CA
   certificate.
3. The unit makes its own key pair (it never leaves the unit), connects (it checks the server
   certificate against the CA it now holds), and sends a certificate request with the code.
   mothership checks the code, issues the unit's certificate (subject: the unit's name and a
   unit id), and forgets the code.
4. **Renewal (owner, 2026-12-06: at 50 % of the certificate's life)**: unit certificates last
   90 days (**my call**), so they are renewed from day 45. The primary checks every enrolled
   unit's certificate once a day (and at each connection): one past half its life is renewed
   at once if the unit is linked, by telling it to renew over the link (the key stays on the
   unit; it sends a new request as today). The unit also renews by itself at 50 %, so either
   side's clock is enough. mothership's own link and web certificates follow the same rule.
   A unit that was offline until its certificate **expired** cannot link; it must **join
   again**: on mothership, *New join code* on its device (the same device: id, name, branch,
   tags kept; the old certificate refused), and `con-mothership join` on the unit.
5. **Withdrawal**: removing a unit on mothership adds its certificate to mothership's refused
   list at once (only mothership checks unit certificates, so no revocation lists need
   publishing). *Leave* on the unit drops its key and certificate and stops connecting.

The unit's key and certificate live in the service's state directory, readable by
`consoled`. A full factory reset (`con-reset`) removes them and the enrolment; `con-reset
users` keeps them. The unit's SSH host key is not used for the link and stays root's.

### 4.4 The hello and capabilities

The first message on `control`, from the unit:

```json
{"link": 1, "unit": {"model": "SLC16", "model_id": 1, "ports": 16, "hardware_revision": 0,
 "fpga": "rev1", "version": "0.1.0-test12", "bank": 2, "boot_id": "…", "name": "slc16"},
 "can": ["port", "port-feed", "events", "bulk.settings", "bulk.logs", "update", "shell", "db"],
 "policy": {"ports": "use", "shell": "on", "updates": "off", "restore": "off", "admin": "off"},
 "db_hash": "6c0e…", "tags_hash": "0b5f…"}
```

`link` is the protocol version; `can` lists what this unit offers (an Opengear port or the
generic build would list what it has); `policy` is what the unit allows (5.1), so the central
UI can show greyed-out what the unit will refuse anyway. mothership never assumes a capability
the hello does not list. `db_hash` and `tags_hash` (phase 2c, from a unit whose `can` lists
`db`) are the content hashes of the unit's database and of the tag database it holds, as
read from its stored copies (section 11); each is left out while the unit holds none.

## 5. Who may do what

### 5.1 The unit's policy (set on the unit only)

mothership cannot change these: they are not in any request it can send. They cap what
mothership may do on this unit, whoever it acts for.

| Setting | Values | Default |
|---|---|---|
| ports | `none`, `watch`, `use`, `manage` | `use` **(my call)** |
| shell pipe | `off`, `on` | `on` (the person still logs in on the unit, 5.3) |
| updates from mothership | `off`, `on` | `off` **(my call)** |
| settings restore from mothership | `off`, `on` | `off` **(my call)** |
| administration (reboot, the notice) | `off`, `on` | `off` **(my call)** |

Port settings and acknowledging a port's alerts need `manage`, as on the unit.

### 5.2 People: the unit trusts mothership (owner)

The unit trusts mothership through their mutual TLS relationship: a person mothership sends
gets what mothership asks for, up to the unit's policy. Who may open which port of which
unit is decided on mothership, by its own users and rights. The name mothership sends is
recorded in the unit's audit log ("alice via mothership"); the unit does not look it up among
its own users.

### 5.3 Shell

The shell stream is only a pipe to the unit's own SSH server on port 22 (**my call**). The
person logs in there as they would directly, with their own key or password on the unit;
mothership never holds or asserts anything for it. So the shell is never a matter of trusting
mothership, the unit needs no new privileged code for it, and `doas` asks for the person's
own password as always.

### 5.4 Audit on both sides

Every stream opened, closed or refused, every settings change and update is written to the
unit's audit log as "NAME via mothership", and to mothership's own log. Neither side's record
depends on the other's.

## 6. Events

- The unit gives each event a sequence number within a boot (`boot_id` + number): alerts
  (pattern matches, port failed and back), port state, web UI logins and failures, port
  sessions, temperature (from hwmon), link changes, update progress. SSH logins on port 22
  go through sshd and PAM, not the service: they reach it only if the root helper forwards
  them from the system log (a later step).
- They are queued **in RAM, the last 2000 (my call)**: an outage of the network loses nothing;
  a restart of the unit loses the queue (the events are in its syslog as well), and the new
  `boot_id` tells mothership that numbering restarted.
- On (re)connect, mothership opens `events` with the last number it acknowledged; the unit
  replays from there, then sends live. mothership acknowledges as it stores.
- The queue is not written to the CF card: the state partition is mounted `sync`, and every
  write wears the card.

## 7. mothership itself

- **Same code base (my call)**: `cmd/mothership` in the con-ng repository, Go, reusing the
  console's packages: the web UI and its terminal code, `auth`, `aaa`, `audit`, the alert
  display, the port log layout. Built for Linux amd64 as one static binary with a systemd
  unit, on a VM, with the patched Go (4.1) and Go's FIPS mode on (its current module: the
  entropy source's cost does not matter on a VM).
- **Its web UI's own certificate** is ECDSA P-384 (browsers cannot use ML-DSA yet): made by
  mothership at first start, replaceable like a unit's.
- **The web UI's TLS (owner, 2026-12-06: current and future crypto, today)**: TLS 1.3,
  `TLS_AES_256_GCM_SHA384`; key exchange `SecP384r1MLKEM1024` (the future: what browsers
  will add), `X25519MLKEM768` (post-quantum for today's browsers), and `P-384` alone for a
  browser with neither. No plain X25519, no P-256, no ChaCha20.
- **Listens in two places**: the link port (7022, units only, client certificates required)
  and the web UI (443, people). They may face different networks.
- **Logins to the web UI (owner, 2026-12-06: TOTP optional for every user)**: a password
  (its own users, or TACACS+/RADIUS through the `aaa` package), and a TOTP code for a user
  who has turned TOTP on (**my call**: then also on top of TACACS+/RADIUS). **Two pages
  (owner: like the roswell-gateway login)**: the first asks for the name and the password
  only; a user with TOTP on then gets a second page ("Two-step login") asking for the code
  alone, with "Start again"; the login between the two reaches nothing but the second page
  and lasts 5 minutes (**my call**). A user without TOTP is in after the first page. Each
  user turns TOTP on (scanning the key, confirming a code) or off (with a current code)
  from their own TOTP page, giving the password too (**my call**, after review: a session
  left open cannot change it), each try counted as a login is; turning it on or off ends
  the user's other sessions, and the session it goes on in ends when the login's would
  have (no new 12 hours). An administrator's "turn off TOTP" (web, or `mothership
  totp-reset NAME`) is the way back from a lost phone; not for one's own (that is the TOTP
  page). The first page tells a right password from a wrong one (the second page follows
  only a right one): that is the two-page design, and the lockout bounds the guessing. **Failed logins (owner, 2026-12-06: slow them down)**: **3 failures in a row**
  for a user name (a wrong password or a wrong TOTP code, alike) lock that user name for
  **60 seconds**; a whole login clears the count (a right password before the code does
  not, so that logging in again does not reset the wrong codes). Per address, 20 failures lock that address
  for 60 seconds (**my call**: one source guessing many names), IPv6 counted per /64. A
  locked attempt says so ("Too many failed logins. Try again in a minute.") and is logged. Sessions end
  after inactivity.
- **State directory**: the CA and its key, users and their TOTP secrets, the enrolled units
  (name, id, certificate, refused list, last hello), events, settings backups, and the
  central port logs (`logs/UNIT/PORT/DAY`).
- **Web UI pages**:
  - the strip (section 8): branches and devices, each device's name, model, version, bank,
    online or since when offline, health, open alerts.
  - *A unit*: the con-ng console page, its port tiles coming from that unit over the link.
  - *Ports*: one search over every unit's port names ("core-sw1").
  - *Alerts*: all units; acknowledging works as on the unit, per port (all of a port's
    alerts up to the one seen), for people with `manage` on that port.
  - *Logs*: browse and download central port logs.
  - *Updates* (when a unit allows it): a release, which units, one bank at a time.
- **Port logs**: from `port-feed`; kept 90 days by default (**my call**). After a link outage,
  the gap is filled from the unit's log card when it has one (`bulk` op `logs`), else marked
  as a gap.
- **Settings backups (owner)**: kept as the unit makes them, secrets included (password
  hashes, the web certificate's key). mothership's state directory is therefore as sensitive
  as every unit's settings together: readable only by its service account, and itself to be
  backed up with care.
- **Updates**: **replaced by the owner's decision (2026-12-24: no signature checks of updates) and by
  `2026-12-24-mothership-round-design.md`, section 15.** What follows was the plan before it: the release public key goes into the con-ng
  image. mothership fetches a signed release (as the installer does) and sends the manifest,
  its signature and the images over `bulk`. **The unit checks the signature with its own
  copy of the key**, and refuses an older version than it runs unless an administrator
  allows it on mothership for that update; the root helper hands the images to `con-update`,
  which writes the other bank; the unit reports over `events`, restarts into it when told,
  and the boot confirmation decides as it does today. One unit at a time unless an
  administrator says otherwise. Units running development builds (the owner's) keep updates
  from mothership off and are updated as today.

## 8. The web UI's strip

**Now (2026-12-08):** the layout below is replaced by the one in
docs/superpowers/specs/2026-12-08-mothership-layout-design.md. The top bar's *Branches*
button slides down a tree of the branches the person may see, with the ports of the units
placed in each (a unit's ports take its branch) and the constellations that stand in it;
the strip holds the person's bookmarked ports, then the pinned constellations (no branch or
device tiles); ports open as terminal windows on the front page, each with a ☆/★ bookmark
button; the units themselves are under *Devices* (the list, *Add a unit*, and the device's
page with its *Branch* pull-down). Rights (section 9) and constellations' rules (section
10.1) are unchanged. What follows is kept as the record of the first layout.

mothership's web UI keeps the unit's layout: a strip of tiles at the top, the terminals
below. On mothership a tile is one of:

- a **branch** (section 9): click to go into it;
- a **device**: click for its ports, as on the unit itself;
- a **constellation** (section 10, phase 2): click for every port it gathers, from any
  device the person may see.

Above the strip, the path: `Root › Colo-2 › Room 3`. The strip shows the pinned branches and
constellations (always), then the current branch's sub-branches and devices. Every tile shows the worst state
inside it: open alerts, devices offline, counts ("12/14 online"), in the branch's colour.
A constellation's tile stands in the strip of its scope branch (Root's when it has none)
and, when pinned, on every strip page as well, never twice on one page; only people who may
see its branch see it, and its count is each person's own: the ports they may see ("3
ports"), and how many of those are on devices offline (phase 2c).

## 9. Branches and who may see what (owner)

- A tree with **Root** at the top. Every branch has a parent (Root by default); every device
  is in exactly one branch (Root until moved) (**one branch per device: my call**).
- A branch's attributes: **name**; **note** (address, contact, rack: **my addition**);
  **colour**; **parent**; **pinned** (shown in the strip wherever one is: the owner's "display
  on toolbar", renamed **(my call)**); and three lists of **user groups**:
  - **admins**: manage the branch, its sub-branches, its devices' settings, moving devices,
    tags on its ports;
  - **operators** (**my addition**: the level between): open ports and type on them;
  - **viewers** (the owner's "read-only"): see the devices, watch ports, read logs.
- Rights **flow down** the tree: a group given a level on a branch has it on every branch
  below; a branch can add groups, not take them away (**my call**). Root's admins are
  mothership's administrators. A device or branch a person has no rights on is not shown.
- mothership's **users** belong to **user groups**; all of it is configuration (section 12:
  changed on the primary only).

### 9.1 Ids and renaming (owner, 2026-12-06)

Everything that has a name can be renamed, because nothing refers to it by its name: every
record has a **permanent id**, never reused, and every reference (a branch's parent, a
device's branch, a branch's groups, a user's groups, a port's tags, a unit's link to a
mothership) holds the id. The name is a label.

| Record | Id | Renaming |
|---|---|---|
| Branch (Root included) | random 128 bits, 32 hex characters | the branch's edit page (phase 1) |
| User group | random 128 bits | *Rename* on the groups page (phase 1) |
| Device (unit) | random 128 bits, also in its certificate (`con-ng:unit:<id>`) | done (phase 2a): *Rename* on the device's page (admins of its branch) or `renamedevice`; changes mothership's label only; the unit's own host name stays the unit's; nothing else changes (its certificate and database carry the id; the certificate's common name follows at its next renewal) |
| User | random 128 bits | done (phase 2a), by an administrator (*Rename* on the users page or `renameuser`): the login name changes, the user's sessions end, the failed-login count follows the new name; names stay unique |
| Mothership | random 128 bits, **sent to the units** (section 11) | **phase 4**: a new name is a label; a new address makes the primary issue that mothership a certificate for the new host name and push the new address; units keep the same link (by id) and reconnect at the new address |
| Tag | **16 bits** (section 10) | phase 2 |
| Constellation | random 128 bits | phase 2 |
| Port | its number | a port's name is a free label already (the unit's settings) |

Ids of 128 random bits are kept for everything the units never receive (branches, groups,
users, constellations: size does not matter there) and for motherships (few of them, and
random ids cannot collide while two motherships both act as primary). Tags alone have 16-bit
ids, since every unit carries the whole tag list (owner).

## 10. Tags (owner)

- **mothership holds the tag database**: tags (a name, a colour: **colour my addition**) and
  which ports carry them. A unit cannot define a tag.
- On a unit **not** enrolled with a mothership, nothing about tags is shown anywhere.
- On an enrolled unit, a port's tags are shown, and someone who may manage that port can set
  them **on the unit or on mothership**. On the unit it is a request to the primary over the
  link; while the primary cannot be reached it is refused with that reason (**my call**: one
  source of truth, nothing to reconcile).
- The unit learns its tags from the tag database and its ports' tags from its own database
  (section 11).
- **Identity (owner, 2026-12-06): a 16-bit tag id** (1–65535, a JSON number). Ports refer to
  a tag by its id, so a tag can be renamed, recoloured or re-commented and every port keeps
  it; the units learn the new name with the next push. Ids are handed out by the primary
  only, from a counter kept in the master database (so a promoted secondary goes on from
  where it stopped): the next id after the last one issued that is not in use, wrapping
  after 65535. A deleted tag's id is therefore not handed out again until 65,535 more tags
  have been made, so a unit that missed a push cannot attach an old port tag to a new tag.
  **My call:** while more than one mothership claims to be primary (the alert of section
  12), tag creation is refused on all of them: two primaries would issue the same ids.
- **Limits (owner, 2026-12-06):** at most **1024 tags**; a name of at most **64 characters**
  and a comment of at most **128 characters**; a colour as `#rrggbb`. **My additions:** byte
  backstops of 256 (name) and 512 (comment) bytes of UTF-8; no control characters (JSON
  would make each six bytes); names unique ignoring case; at most **8 tags per port** (owner, 2026-12-07; was 16).
  Refused on mothership with a clear message, never cut.
- **Size budget (owner, 2026-12-07: the tags are a document of their own, section 11)**
  (measured on the JSON, 2026-12-07, at 8 tags a port): the **tag database** carries the
  1024 tags at the limits: about **252 KB** with ASCII text (names of 64 and comments of
  128 characters) and **842 KB** at worst (every character a 4-byte emoji, 841,916 bytes in
  `TestBuildAtTheLimits`). A **unit's database** stays small: a 48-port unit with 8 tags on
  every port is about 3 KB (the port tags are about 6 bytes each, a 5-digit id and a comma;
  16-bit ids against 128-bit ones save about 50 KB). Each is sent only when the unit does
  not hold it (its content hash), so the large one travels only when a tag changes. Taking it
  on the unit holds one copy of it: its line is decoded as it comes (never held as well),
  checked, and encoded into the file as it is written (never a second line); con-uplink
  keeps none of the tags in memory afterwards, and takes one document at a time. At the
  worst case (842 KB, a line of 1.13 MB), measured on the development workstation
  (2026-12-07, `TestTagDBTakeMemory`, every byte allocated counted with the collector
  stopped): the take allocates **1.26 MB in all**, 1 MiB of it the room for the document,
  so it adds at most about 1.2 MB to con-uplink's heap while it lasts (before the take was
  streamed: 4.3 MB allocated, about 2.3 MB live at its peak). Reading the stored copy back
  (at start, or with a new certificate) costs the same way: 1.44 MB allocated with the
  enrolment's other files (3.2 MB for the tag file alone before). **Measured on the SLC16**
  (test18, 2026-12-07; 1024 tags at the limits in 4-byte characters, 8 on each of the 16
  ports): con-uplink's private memory is 3.0–3.1 MB idle, 3.0–3.7 MB holding that tag
  database, and **4.2–4.3 MB for about a second** while it takes a new one (about 4.6 MB
  under hundreds of takes back to back). Within section 13's limit.
  The unit refuses either document over **1 MiB**, and mothership refuses to
  build one, naming the unit; both travel on their own stream, not as a link message (64
  KiB).

### 10.1 Constellations (owner; name chosen by the owner)

A **constellation** is a named, saved selection of ports: those carrying one or more chosen
tags, on any device. It stands in the strip like a branch, but holds no devices of its own.
It replaces single-tag tiles (a constellation of one tag is the same thing).

| Attribute | |
|---|---|
| id | permanent, random 128 bits (section 9.1): renaming keeps it |
| name, note, colour, pinned | as a branch |
| rule | one or more tags, matched as **any** of them or **all** of them |
| scope (optional) | only ports on devices under a given branch; default the whole tree |

- **It grants nothing** (**my call**): a person sees only the matching ports on devices their
  branch rights let them see, so two people may see different ports in the same
  constellation, and it can never be a way around the branches' rights.
- Its membership follows the tags at once: a port tagged joins every matching constellation,
  untagged it leaves; nothing to keep up.
- Root's admins create any; a branch's admins create those scoped to their branch
  (**my call**). It is configuration (changed on the primary, section 12).

## 11. The unit's database and health (owner)

- The **primary** makes, for each unit, a small database of what mothership decides for it:
  **the list of motherships** (name, link address, role) and **the tags of this unit's
  ports**; and, for all units alike, **the tag database** (every tag: id, name, colour,
  comment) (owner, 2026-12-07: two documents, so that a change of one unit's ports does not
  send every unit every tag, and a change of the tags does not send every unit its own
  database).
- Each is one **JSON document** (**my call**: SQLite would need cgo or several MB of pure Go
  on a 128 MB unit, and the data is small). The unit's database:

  ```json
  {"version": 42, "generation": 1, "device": "5f0c9e2a7b31d4486c0a1e9f3b27d815",
   "issued": "2026-12-06T18:00:00Z",
   "motherships": [{"id": "9b1e04c2d3f5a6b7c8d9e0f1a2b3c4d5", "name": "ms-lab",
                    "address": "10.0.0.5:7022", "role": "primary"},
                   {"id": "1f2e3d4c5b6a79880716253443526170", "name": "ms-colo",
                    "address": "10.9.0.5:7022", "role": "secondary"}],
   "tags": [], "ports": {}, "port_tags": {"11": [7]},
   "content_hash": "6c0e…"}
  ```

  The tag database (no `device`: the same for every unit; its version is a counter of its
  own, raised by any change of the tags, the unit database's by any change of the list of
  motherships or of the unit's ports' tags):

  ```json
  {"version": 9, "generation": 1, "issued": "2026-12-06T18:00:00Z",
   "tag_list": [{"id": 7, "name": "firewall", "color": "#c0392b", "comment": "edge firewalls"}],
   "content_hash": "0b5f…"}
  ```

- **Sent only when it differs (owner, 2026-12-07)**: each document carries its
  **content hash**, SHA-384 of its JSON as signed (no HTML escaping) with `version` 0,
  `issued` the zero time and `content_hash` left out, in lower-case hex: the same content has
  the same hash whatever its version. The unit never computes it: it reads it from its
  stored, signed copy and sends both in its hello (`db_hash`, `tags_hash`, 4.4). mothership
  sends a document at connection and at every change only when the hash of the one it would
  send is not the one the unit holds: at connection the hello's, then the last the unit
  took (`ok`); a copy tried and not taken (busy, failed, refused) is forgotten once the
  unit's copy is current again, so the same change made again is sent. A unit at the same
  version with another hash (one held without a hash) takes the copy. A unit that links again holding both is sent nothing (mothership logs that
  once a document); a change that leaves a unit's documents as they are (another unit's
  port tags, say) sends it nothing and logs nothing. Versions still only rise: a unit may
  hold a lower version with the same content, and still refuses an older one. Units
  without `db` in `can` keep phase 1's rule (their database at every connection and every
  new version, with no hash). The unit's *Mothership* tab and mothership's device page show
  each document's version and the first 12 digits of its hash (for a unit without `db`,
  the device page says its database goes by the control message, without a hash, and no
  tag database).

- A mothership is known to the unit by its `id` (section 9.1): `con-uplink` keeps one link
  per id, so a renamed mothership or one at a new address keeps its link (phase 4). Phase 1
  sends no `id`: its units keep their links by address and ignore fields they do not know,
  so it can be added without breaking a unit that runs phase 1.
- **Tags (phase 2c)**: the tag database's `tag_list` is every tag, the unit database's
  `port_tags` the ids of the tags on each of the unit's ports that has some (section 10).
  `tags` and `ports` are always empty: units of 0.1.0-test13 to test16 parse them as names
  (`[{"name","color"}]` and `{"11": ["firewall"]}`) and would refuse every database if
  their types changed, so the tags came in new fields (**my call**).
- Each document travels on its own `db` stream (4.2), of kind `tags` or `unit`, up to 1 MiB,
  to units whose hello lists `db`; when both are due, the unit's own first, so that a change
  of its ports is not held up behind up to 842 KB of tags on a slow link (a port's new tag
  shows once the tag database has come: the unit leaves out ids it does not know). Older
  units get no tag database, and their own on
  `control` without `port_tags` (they cannot show tags); one over 64 KiB is not sent, and
  mothership logs the unit's name.
- A `db` stream is judged by progress, both ways, as the port streams are: it fails after
  30 s in which none of it was taken (or came), never on a deadline for the whole, so a
  slow link takes a large database however long it needs (**my call**). A failed stream,
  or a unit busy with another database, never ends the link: mothership logs it with the
  unit's name and sends the database again after 1 min, doubling up to 30 min, until the
  unit takes it or another content replaces it (which goes at once); each document has its
  own wait. A document the unit refuses (bad signature, another unit's, older than its own)
  waits for the next change of it.

- `device` is the unit's permanent id, the one in its certificate's URI `con-ng:unit:<id>`.
- Each is **signed by the CA** (ML-DSA-87) (**my call**): any mothership may hand a unit the
  primary's latest copy, none can alter it unnoticed. The signature is made with the ML-DSA
  context string `con-ng unit-db v1` for a unit's database and `con-ng tag-db v1` for the
  tag database, so that nothing else the CA signs passes for either, nor either for the
  other. The unit takes a unit database only if the signature verifies under its context
  and its `device` is the unit's own id, a tag database only if it verifies under its own;
  any other is ignored and logged. The unit keeps the copy of each with the highest
  generation, then version, in its state directory (`mothership-db.json`,
  `mothership-tags.json`), so tags still show with every link down. A change of the mothership list makes `con-uplink` connect to the new ones and
  drop the removed ones.
- The unit's own settings (its policy, users, network) are not in it.
- **Health**: besides the link's keepalives, every unit sends every mothership a short report
  every 60 s (uptime, memory, temperature, the card and the log card, the bank, its links to
  the other motherships) (**my call**). Each mothership shows every unit's health live; the
  unit's *Mothership* tab lists each link.

## 12. Several motherships (owner)

- The **first** mothership is the **primary**: it holds the master copy of the database (the
  units, branches, users and groups with their TOTP secrets, tags, the units' databases) and
  the **CA, its key included**. Every other is a **secondary** and keeps a live copy of both.
- The motherships keep **permanent links to each other** (owner), over the same link as the
  units (TLS at CNSA 2.0, certificates from the CA, a mothership role in them). On it the
  primary sends every change as a numbered entry of its change log; a secondary that was away
  catches up from its last entry. A secondary is added by enrolling it with the primary, as a
  unit is, and receives the database and the CA over that link.
- **Configuration is changed on the primary only** (branches, groups, users, tags, enrolling
  units and motherships); on a secondary those pages are read-only and link to the primary.
  **Daily work happens on any mothership**: opening ports, acknowledging alerts, reading logs
  (**my call**). Certificates are issued by the primary only; the secondaries hold the CA key
  only to be able to take over.
- **Promotion is explicit**: an administrator makes a secondary the primary; that raises the
  **generation** number. A former primary that sees a higher generation **steps down by
  itself** and takes the new primary's data (**my call**).
- **More than one primary raises an alert** (owner). Every mothership's hello on the mesh says
  its role and generation, and every unit sees every mothership's; so the motherships detect
  it, and a unit detects it even when the network has split the motherships apart. The alert:
  a red banner on every mothership's web UI, an event, the units' system logs. A primary at a
  lower generation steps down (and the alert is still raised, so people know a split
  happened). **Two primaries at the same generation** (two secondaries promoted apart): both
  stop changing configuration and issuing certificates, and the alert stays, until an
  administrator demotes one; daily work goes on (**my call**).
- With the CA key on every mothership, a break-in on any of them is a break-in on the CA:
  each secondary needs the primary's care.
- The master database is a **snapshot plus the numbered change log** (JSON, no SQLite unless
  the units number thousands) (**my call**); every record has a permanent id, never keyed by
  its name, so that renaming and replaying are safe.

### 12.1 mothership on the Internet (owner, 2026-12-06)

**Intent (owner).** Units at many sites, each behind whatever network the site has, call one
mothership that faces the Internet: no VPN to each site, no inbound port at any site.

#### 12.1.1 How the units connect

- **The units always call mothership**: every connection is opened by the unit, outbound to
  the link port; mothership never opens a connection to a unit (section 4.1). Once linked,
  mothership drives the work inside that connection (it opens the streams: control now, a
  stream per port session in phase 2). A unit needs no inbound port, no port forward and no
  public address; a unit that cannot call shows offline until it can.
- **The link is the one channel** (**my call**, owner exploring TLS, SSH and IPsec): TLS 1.3
  with client certificates at CNSA 2.0 (section 4.1) already gives mutual authentication,
  works through NAT, and carries every kind of traffic as streams. An SSH reverse tunnel
  would add a second trust system and, until an OpenSSH release brings ML-DSA, crypto below
  the project's rule; IPsec (ESP with NAT traversal; AH cannot cross NAT and does not
  encrypt) would cost the unit 1.5–3 MB of its system partition and 5–10 MB of memory for
  strongSwan, and encrypt again what is already TLS or SSH. Plain protocols the unit sends
  elsewhere (syslog, SNMP, TACACS+/RADIUS) reach mothership as streams of the link in later
  phases (events phase 3, logs phase 5) instead.
- In phase 4, the motherships link to each other the same way; the one inside a private
  network calls the one on the Internet (12.1.5), so nothing inside needs an inbound port.

#### 12.1.2 Its address

- **A mothership the units reach over the Internet must have a static public IP address**
  (owner). It is part of mothership's configuration: its **link addresses**, the
  `address:port` (one or more) the units are told to call. `init` takes the first (today's
  `-name` with the link port); an administrator can change the list later (configuration,
  on the primary). Every address in the list is in mothership's link certificate (an IP
  address entry), so a unit can check it is talking to that mothership at any of them; a
  change of the list makes the primary issue that certificate again and push every unit its
  database, which carries the list.
- **When the public address changes (an ISP migration, say)**, planned:
  1. add the new address to the list while the old one still works: the certificate is
     issued for both and every linked unit receives the new list in its database (its next
     push, within seconds);
  2. move mothership to the new address (both may answer during the move: the unit tries
     every address of a mothership in turn and keeps the first link that verifies);
  3. once the units show linked at the new address, remove the old one.
  Units that were offline during step 1 and come back after step 3 know only the old address:
  see the next point.
- **When it changed without warning**, or a unit missed the change: a unit that cannot reach
  any address it knows keeps trying (back-off up to 5 minutes) and says so on its
  *Mothership* tab and front panel. Someone at the unit (or on its serial console) gives it
  the new address with `con-mothership move ADDRESS` (**my call**): the enrolment is kept
  (key, certificate, database); the unit checks the CA by the fingerprint it already holds
  and mothership's certificate for the new address, exactly as at join, so no new join code
  is needed. With several motherships (this section), a unit still linked to another one
  learns the new address from its next database and needs nothing.
- **IPv6 (owner, 2026-12-06): mothership's connections support IPv6 as well as IPv4** — the
  link (units and, in phase 4, other motherships) and the web UI. mothership listens on both
  (a dual-stack socket, `[::]`); its link addresses may be IPv6 (`[2001:db8::5]:7022`), IPv4,
  or both — a mothership with a static public IPv4 and a static public IPv6 address lists
  both, each in its certificate, and a unit tries them in turn, so a unit on an IPv6-only or
  IPv4-only network still finds it. The unit's own network takes IPv6 already (auto or
  static, section *Network* of the unit). Phase 1's code takes IPv6 literals (address
  parsing, the certificate's IP entry, the lockout's /64) but has no IPv6 test yet: tests
  with IPv6 addresses (join, link, renewal, the web UI's lockout over `::1`) come with phase
  2's first task, and a check on hardware where the network offers IPv6.
#### 12.1.3 What faces the Internet

- **The link port only, by default** (**my call**). The link listener demands a client
  certificate from mothership's CA before anything but enrolment (section 4.3) and offers
  nothing to anyone else. The **web UI listens on its own address**, which by default is not
  the Internet-facing one: a private network, a VPN, or the host itself behind an SSH tunnel
  for administrators. Both listen addresses are configuration (`-link` and `-listen` today).
- **If the web UI must face the Internet** (the administrator's choice, said plainly in its
  setting): a password, and TOTP for the users who turn it on (an administrator facing
  the Internet should; optional, section 7), 3 failures lock a user name for 60 seconds
  and 20 an address (section 7); an optional **list of allowed source addresses or
  networks** for the web UI (**my call**), refused before TLS; and its certificate from a
  public CA or ACME if browsers must not warn (it is ECDSA P-384, section 7).
- **The link port** is 7022 by default and can be set to 443 for sites whose firewalls let
  only 443 out (with the web UI on another address, nothing else is on that port).

#### 12.1.4 Hardening the link listener (**my calls**, phase 2's first task)

Every handshake costs mothership an ML-KEM-1024 + P-384 exchange and an ML-DSA-87 signature
before it knows who is calling, so the listener limits what anyone can make it do:

- **Handshakes under way**: at most 64 at once; more are refused at accept, before any
  crypto. **Per source**: at most 10 new connections a minute per IPv4 address or IPv6 /64;
  more are refused for that minute. A linked unit makes one connection and keeps it, so
  neither limit touches the units.
- **Enrolment** (the only path without a certificate): besides the code's own limits (24 h,
  one use, 5 tries per device), at most 10 enrolment attempts an hour per source; failures
  raise an event (phase 3) and show on the device.
- **Renewal**: at most one renewal a device per hour (a unit asks at most once a day by
  itself, section 4.3).
- **Timeouts and sizes** as built in phase 1: 30 s for the handshake, 10 s for a stream's
  header, 64 KiB per message, no session tickets, keepalives every 30 s.
- **Refusals are counted, not logged one by one**: one log line a minute per kind of refusal
  with the count and the busiest sources, so a flood cannot fill the disk; the strip shows a
  warning while refusals run high.
- The host's own firewall should still let only the link port (and the web UI's, where
  chosen) in; mothership does not change the host's firewall.

#### 12.1.5 Protecting the CA

A mothership that holds the CA key and faces the Internet puts every unit's trust one
break-in away (section 12). Two ways out; **the owner chooses** (proposal):

- **An edge mothership** (role *edge*, phase 4): it faces the Internet, holds no CA key and
  no configuration, and only ends the units' links and relays them to the primary, which
  stays inside and calls the edge (12.1.1). The units' databases list the edge's address.
  Renewals and enrolments pass through the edge to the primary, which alone issues
  certificates. A break-in on the edge exposes the sessions it relays at that time, not the
  CA: its certificate is withdrawn and the units are pointed elsewhere by their next
  database. Several edges may serve the same primary.
- **One mothership with its CA key in hardware** (a TPM or an HSM, through the host): the key
  cannot be copied off a broken-in host, though a break-in can still use it while it lasts.

Until one of these exists (phase 1 to 3), a mothership facing the Internet holds its CA key
in its 0700 state directory, as now.

#### 12.1.6 Watching it

- Events (phase 3) for: refusals running high, enrolment failures, a unit offline longer than
  a set time, a certificate of mothership's own near its renewal, more than one primary.
- The strip shows each unit's last link address and the time it linked, so a unit calling
  from an unexpected network is visible.

- In the unit's database each mothership entry carries `addresses` (the list) next to
  `address` (the first, which units of phase 1 read; they ignore the list).
#### 12.1.7 The unit's setting "mothership is reached over the Internet" (owner, 2026-12-06)

A checkbox on the unit, set by the unit's administrator: on the *Mothership* tab ("This
unit reaches mothership over the Internet"), at join (`con-mothership join ... --internet`)
or later (`con-mothership internet on|off`). It is the unit's own setting, kept with its
enrolment; mothership cannot change it. It does three things (owner: all three):

1. **Which addresses the unit calls.** Each of mothership's link addresses (12.1.2) is
   labelled *internal* or *Internet* in mothership's configuration, and the unit's database
   carries the label. Ticked, the unit calls only the *Internet* addresses; unticked, it
   tries the *internal* ones first, then the *Internet* ones. A list with no labels (or no
   address with the label wanted) is tried whole, so a unit is never left with nothing to
   call; the *Mothership* tab says so.
2. **A stricter starting policy.** The unit's policy (5.1) starts from tighter values while
   the box is ticked: the shell pipe **off** (otherwise `on`); the others keep their defaults
   (ports `use`; updates, settings restore and administration `off`). Only values the unit's
   administrator has not set follow the box; a value set by hand stays as set.
3. **Showing it.** The unit's *Mothership* tab and front panel say "via Internet" with the
   address it is linked at; the hello carries it (`internet: true`), and mothership's strip
   and device page mark such units, with the address each one calls from (12.1.6).

Phases: the setting, its display and the policy's starting values with phase 2 (the
policy's phase); the labels on mothership's addresses with the address list (phase 4).

- **Phases**: the hardening of 12.1.4 and IPv6 tests with phase 2's first task; the address
  list, the certificate for every address, `con-mothership move`, the web UI's allowed
  sources and the edge role with phase 4; events with phase 3. Until phase 4 a mothership's
  address is the one given at `init`, and a change means a new join.

## 13. On the unit: cost and behaviour

- One TCP connection per mothership and one more Go program (`con-uplink`). Measured on the
  SLC16 (2026-12-06, 10 minutes linked): 2.9 MB of private memory, plus its own 7 MB program
  file in the page cache (reclaimable), 9.6 MB Pss in all, about what the console service
  itself takes. The limit: **under 5 MB of private memory** for the link, its event queue and
  the tag database (owner, 2026-12-06: under 4 MB; raised 2026-12-07, the owner: "adjust
  memory limits as needed, just be sure con-ng can fit in the 128MB an SLC16 has", once a
  worst-case tag database was measured at 4.2–4.6 MB for the second it takes); the program
  file's cached pages are not counted. con-uplink's Go memory limit stays at 6 MB. No CPU
  worth measuring at serial speeds.
- **The whole unit** (the owner's rule: con-ng fits in the SLC16's 128 MB). Measured on the
  SLC16 with test18 (2026-12-07): the kernel leaves 123 MB; idle, linked, with two tags,
  85 MB is available and con-ng's processes hold about 12 MB of private memory (the console
  service's two processes 8.2 MB, con-uplink 3.0 MB, the rest under 1 MB). At the worst
  case — 1024 tags at the limits, con-uplink taking a new tag database, six browsers
  fetching the whole tag table — the least available was **77 MB**: the console service
  peaked at 15.8 MB, con-uplink at 4.2 MB. The console service's Go memory limit stays at
  48 MiB.
- Without mothership configured, nothing of it runs.
- When mothership is unreachable, nothing local changes: ports, log card, alerts, logins and
  the unit's web UI work as before.
- The *Mothership* tab shows: configured or not, connected or since when not, the last
  error, the CA fingerprint, the certificate's expiry, and the policy.

## 14. Testing

- The link in Go tests over `net.Pipe`: the TLS handshake with good, expired, withdrawn and
  foreign certificates; enrolment with good, used and stale codes; stream opens and refusals;
  the policy caps; events replay after a cut; a slow port stream not delaying `control`.
- Many units on one machine: `con-consoled -sim` instances enrolled with a mothership on the
  same host; cut and restore the network between them.
- On the SLC16: memory and CPU with the link up and a port streaming; an update through
  mothership (on a unit running a public release); the unit with mothership gone.
- Each phase released and installed on the owner's unit, as the project does today.

## 15. Phases

1. The CA, enrolment, the link (to every mothership the unit is told of), the hello, health
   reports; mothership's users and user groups with optional TOTP; branches and their rights;
   the strip with branches and devices; the master database as snapshot and change log with
   permanent ids, and the unit's signed database (holding the mothership list).
2. First the link listener's hardening for the Internet and IPv6 tests (section 12.1.4);
   the unit's "over the Internet" setting (12.1.7); then port streams and the central terminal; the unit's policy; tags (the database,
   setting them on the unit or on mothership; 16-bit ids) and constellations (with ids);
   renaming devices and users (section 9.1).
3. The events stream with replay; the *Alerts* page.
4. Several motherships: the mesh, the copy of database and CA, promotion, the alert for more
   than one primary; motherships known to the units by id, renamed or readdressed without
   losing their links (section 9.1); link addresses as a list, `con-mothership move`, the web
   UI's allowed sources, and the edge role or the CA key in hardware (section 12.1).
5. `port-feed` and central logs, gap filling.
6. `bulk`: settings backup and restore, log days.
7. Fleet updates (as in `2026-12-24-mothership-round-design.md`, section 15; not from signed releases, the owner's decision).
8. The shell pipe.
9. Adopting stock SLCs, "Legacy Gear Indoctrination" (section 19): pending units, presets,
   mothership's release copies, the `mothership-adopt` helper, the installer's change.

## 16. Owner's decisions (2026-12-06)

1. The unit trusts mothership through their mutual TLS relationship, up to its own policy.
2. Updates through mothership: ~~signed releases only~~ not signed, by the owner's later decision: `2026-12-24-mothership-round-design.md`, section 15.
3. Settings backups are kept on mothership as they are, secrets included.
4. The link is TLS with client certificates issued by mothership's own CA; mothership's web
   UI offers TOTP to every user (optional), asked for on a second page.
5. Crypto at P-384 and above, following the NSA's guidance: CNSA 2.0 on the link (ML-KEM-1024,
   ML-DSA-87, AES-256). Elsewhere in con-ng (the web UI's own certificate, SSH on port 22,
   release signatures) the same rule is a separate piece of work.
6. Go's `crypto/tls` is patched on both sides so that the link uses AES-256-GCM only (4.1).
7. The web UI's strip holds devices, branches and constellations (8, 10.1: named selections
   of ports by one or more tags); branches form a tree under Root,
   each with a colour, a parent, pinned or not, and user groups as admins and read-only
   viewers (9).
8. mothership holds the tag database; tags are hidden on a unit not enrolled; on an enrolled
   one they can be set on the unit or on mothership (10).
9. The primary makes each unit's database (tags, the ports' tags, the list of motherships) and
   pushes it to the unit (11).
10. Several motherships: the first is the primary, holding the master database and the CA;
    the others copy both; a secondary becomes primary only when explicitly changed; every unit
    keeps a permanent link to every mothership, and the motherships to each other; more than
    one primary raises an alert (12).

## 17. Left to the builder

The JSON field names beyond those shown; the port streams' framing; the storage format on
mothership (plain files or an embedded store, no cgo); the exact reconnect jitter; the web
UI's layout beyond the pages listed; the `con-mothership` command's flags; how the central
terminal page reuses the unit's static files; the TOTP library (RFC 6238, 30 s, 6 digits).

## 18. Corrections from the builder's read (first draft)

The console service runs unprivileged (hence the root helper); the SSH host key is root's
(hence the link's own key, now a certificate); Go's FIPS mode limits what can be negotiated;
watch-only is enforced by each caller, not the hub; `port-feed` must not take a hub place;
alerts are acknowledged per port; SSH logins and power are not seen by the service; and
`con-reset users` keeps keys.

## 19. Adopting stock SLCs: "Legacy Gear Indoctrination" (owner, 2026-12-06)

**Intent (owner).** From mothership, point a dialog at a Lantronix SLC8, 16, 32 or 48 still
running its stock firmware, give its address, a user name and a password, and mothership does
the rest: it talks to the old box over its old TLS, patches it with con-ng, and the new
con-ng calls mothership from its first start, already in the right branch. "Legacy Gear
Indoctrination" is the feature's name (owner); the button says **Adopt a stock SLC**
(**my call**, plainer for the page). Opengear and other makes come only when con-ng runs on
them; until then the dialog recognises such a box and says it is not supported yet.

It reuses what the installer project built and tested on hardware: the stock firmware
update package (the patch), the con-ng installer (a kernel with its system in RAM), and the
stock web UI's upload as done by hand so far (`stock-update.sh`).

### 19.1 The steps

1. **Check** (writes nothing): mothership logs in to the stock box and reads its model, the
   number of ports, the firmware version, the card (size, dual bank), the eth0 MAC address
   and the network settings; it shows them with what it will do, and refuses what the
   installer refuses (an unknown model, a card it cannot take). Phase-1 knowledge: 256 MB
   dual-bank cards are proven on hardware; 512 MB on Lantronix's image only.
2. **Confirm**: the administrator picks the branch the unit will go to and confirms. Only
   someone with Admin on that branch may adopt.
3. **Patch**: mothership makes this job's patch (the installer, plus the job's preset file,
   19.3), uploads it through the stock web UI and starts the stock update, as
   `stock-update.sh` does; it reads the update's log (`fwupdate.txt`) and restarts the box.
4. **Install**: the installer runs as it does today. It checks everything before writing,
   keeps the unit's own FPGA design file and its network settings, downloads the signed
   release (from mothership, 19.4), and installs con-ng; if it stops before writing, the boot
   loader returns to the stock firmware by itself after four starts.
5. **Call home**: con-ng starts with the preset, calls mothership and asks to be taken in
   (19.2); mothership recognises the job's unit, takes it in, and puts it in the branch.
   The job's page shows each step with its time; a step that does not come in its time
   (the update, the installer's first contact, the call home) marks the job stalled with
   what is known, and the unit can be seen on its serial console or front panel.

A **batch** takes a list (a CSV of address, user, password, branch) and adopts the boxes one
after another, the list's page showing each one's step.

### 19.2 Taken in without a secret: pending units

No join code goes to the box: it would cross the stock box's TLS 1.0 and stay on its card,
and whoever read it could enrol another device first. Instead (**my call**):

- con-ng starting with a preset and no enrolment makes its key and calls mothership's
  enrolment path with a **claim**: a certificate request, its model, its eth0 MAC address,
  hardware revision and board id. mothership keeps it as a **pending unit** (no certificate
  yet) and answers "pending"; the unit asks again every few minutes, saying so on its
  *Mothership* tab and front panel.
- **Taken in automatically** when it matches an adoption job: the same eth0 MAC and model
  mothership read from the stock box at step 1, within the job's window (2 hours from the
  patch's start, **my call**), once only. mothership then issues the certificate (the device
  record made by the job, in its branch) and the unit links as any other.
- **Any other pending unit waits for an administrator** on a *Pending units* page, which
  shows its model, MAC, source address and its key's fingerprint (the unit shows the same
  fingerprint on its front panel, so someone at the site can compare); *Take in* (into a
  branch) or *Refuse*. A job can be set to "always ask" instead of taking in automatically.
- What remains: a MAC is not secret, so someone who knows it and claims within the window,
  before the real unit, could be taken in instead; the real unit then stays pending, the job
  shows two claims for one MAC, and an alert is raised. The window is short, one claim per
  job is taken, and "always ask" removes the risk.
- Claims count against the enrolment limits of 12.1.4 (10 an hour per source), and pending
  units not taken in within 7 days are dropped.
- The pending path also serves units prepared by hand: the unit's administrator can give it
  a preset (`con-mothership preset ADDRESS FINGERPRINT`) instead of a join code.

### 19.3 The preset

A small file the patch carries and the installer writes into con-ng's state directory:
mothership's link addresses (12.1.2), its CA fingerprint, the job's id and the name the unit
is to have. Nothing in it is secret. `con-uplink`, finding it and no enrolment, makes the
claim; it checks mothership's certificate against the CA by that fingerprint, exactly as a
join does. The unit's administrator sees it on the *Mothership* tab and can remove it
(`con-mothership leave`).

### 19.4 Releases from mothership

Many sites cannot reach the public download site. mothership keeps copies of the signed
con-ng releases (fetched from the download site, or uploaded by an administrator) and serves
them to the installers of its jobs over HTTPS; the patch tells the installer mothership's
address and its web certificate's fingerprint. The installer checks the release's signature
as it does today, so mothership can pass on releases but never alter them. (A small change
to the installer: the release address and fingerprint from the patch instead of fixed.)

### 19.5 The old box's crypto, kept apart

The stock boxes speak TLS 1.0 with AES256-SHA and a 1024-bit RSA key, 5.4 also needs legacy
renegotiation; mothership runs in FIPS mode and the project's rule is P-384 and above. So
the old crypto lives in **a separate helper program** (`mothership-adopt`, **my call**): not
in FIPS mode, started for one job and ended with it, allowed to connect only to the address
the administrator entered, logging each step. The password is held in memory for that job
and never stored or logged. mothership itself never lowers its own crypto, and nothing of
the legacy connection is used once the box runs con-ng (its link is CNSA 2.0 from the start).

### 19.6 Phase

After phases 4 and 7: it needs the pending path, mothership's release copies (with phase
7's signed updates) and the installer's change. Listed as phase 9 (section 15); it can move
earlier once those exist.
