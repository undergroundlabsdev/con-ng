# The mothership identified by its ID, not its address — design

Owner, 2026-12-08/09, after the IPv6 hardware test stopped on the mothership's link
certificate naming only its IPv4 address: "Why is the CN an IP. It should be the hostname of
the mothership. Or an ID of some kind, like a UUID … having the CN as an IP means an IP
address change of either units messes up the mutual validation", and "we might have a
situation where some con-ngs connect over IPv4, and others over IPv6." Go given 2026-12-09.

This extends `2026-12-06-mothership-design.md` sections 4.1, 4.3, 9.1 and 12.1. It pulls
forward one part of phase 4 ("motherships known to the units by id, renamed or readdressed
without losing their links"). Marked **(my call)** is what the owner did not decide.

## 1. Intent

A unit should trust the mothership because it holds the mothership's CA and the mothership
proves its identity, not because the mothership answers at a particular address. Today the
link breaks if the mothership's address changes, and a unit cannot reach it over IPv6 at
all, because the unit checks the certificate against the address it dialled.

### Goals

- The mothership's link certificate carries a stable identity: its permanent ID.
- A unit validates the mothership by **its pinned CA and that ID**, never by the address it
  dialled. IPv4, IPv6 and a host name all work, with one certificate.
- A mixed fleet works: some units reach the mothership over IPv4, others over IPv6.
- A unit can be pointed at a new mothership address without joining again.
- No re-initialisation and no re-join for units already enrolled.

### Non-goals (phase 4)

- Telling units about a new mothership address through their database (the address list,
  `-name` changes picked up by units). Here a unit is re-pointed by hand.
- Several motherships and their mesh.
- Changing the mothership's own `-name`/`-link` lock (main.go refuses to start when they
  differ from the address given at `init`); not needed here.

### Anti-goals

- Weakening the trust anchor. The pinned CA fingerprint stays the root of trust.
- A unit able to pose as the mothership.
- Breaking units on older firmware (0.1.0-test20 and earlier), which still check the address.

## 2. What the code does today (the facts this rests on)

- **Units are already identified by ID.** A unit's certificate carries the URI SAN
  `con-ng:unit:<unitID>` (`ca.go`, `SignUnit`); mothership knows a unit by that ID, never
  by its address. A unit changing address already breaks nothing.
- **The mothership is identified by address.** `ServerCert(name)` sets `CN=name` and an IP
  SAN (or a DNS SAN) from `-name` (`ca.go`). The unit then checks it with Go's
  `Verify(DNSName: host)` against the address it dialled (`uplink.go`, the server-cert check).
  That match is the coupling.
- **The real anchor is already the CA.** The unit finds, in the presented chain, the CA
  whose fingerprint it pinned at join, and requires it to be the ML-DSA-87 CA.
- **The mothership already has a permanent ID.** Its own record in the master database
  (`store.Mothership{ID, Name, Address, Role}`), loaded as `self` in `main.go` at start.
- **Usages are separated.** The CA gives unit certificates `ClientAuth` only and the
  mothership's `ServerAuth` only, and the unit requires `ServerAuth`. So no unit's
  certificate can pass as the mothership's.

## 3. Approaches

1. **The ID in a URI SAN, validated with the CA (chosen).** The mothership's certificate
   gains `con-ng:mothership:<id>`, the same pattern units already use. The unit checks CA +
   `ServerAuth` + that ID, and no longer the address. One certificate serves every address.
2. **List every address in the certificate.** Add the IPv6 address (and any others) as SANs.
   Rejected: it reissues on every address change, still ties trust to addresses, and grows a
   list to keep right.
3. **The CA and `ServerAuth` only, no identity.** Works for one mothership, but cannot tell
   motherships apart once secondaries share the CA (phase 4). Rejected as the rule; it is
   only the behaviour for certificates that predate this change (section 5).

## 4. Design

### 4.1 The mothership's certificate

- `ServerCert(name, id, now)`: `CN = name` (a human label: the host name or address),
  **the existing IP or DNS SAN from `name` kept** (so units on older firmware still validate,
  section 5), and **the URI SAN `con-ng:mothership:<id>` added**, `id` being `self.ID`.
  `ServerAuth` only, as now; one-year life and renewal at half its life, as now.
- At start, if the link certificate in use has no `con-ng:mothership:<self.ID>` SAN, the
  mothership issues a new one at once (not at the next renewal) and logs it **(my call)**.
  Renewals always carry it.
- The web UI's certificate (ECDSA P-384, for browsers) is separate and unchanged.

### 4.2 The unit's check

The unit's record of its mothership (`joined`) gains `MothershipID` (JSON
`mothership_id`, empty when not known). The server-certificate check becomes:

1. Find the pinned CA in the chain by fingerprint, require ML-DSA-87 (unchanged).
2. Verify the certificate chains to that CA with `ServerAuth` and is in date (unchanged),
   **without** any `DNSName`/IP match.
3. Identity:
   - **ID pinned:** the certificate must carry the URI SAN `con-ng:mothership:<pinned>`.
     Anything else is refused ("mothership's certificate names mothership X; this unit
     joined Y"). The address dialled does not matter.
   - **No ID pinned, the certificate carries one:** pin it and save it (trust on first use,
     under the CA anchor: only the mothership's own CA can sign it, and only motherships get
     `ServerAuth`) **(my call)**. Logged once: "mothership's ID pinned: <id>".
   - **No ID pinned, the certificate carries none** (an older mothership): the old check,
     `DNSName` = the host dialled.
4. At join, after the fingerprint check, the unit pins the ID from the certificate when it
   carries one.

### 4.3 Pointing a unit at a new address

`doas con-mothership address HOST[:PORT]` (new, root): changes the address the unit dials,
keeping its CA, key, certificate, pinned ID and everything else. An IPv6 literal is given
in brackets (`[fd00::1]:7022`); the port defaults to 7022.

- Refused while no mothership ID is pinned ("this unit has not seen mothership's ID yet:
  let it link once at its current address first"), because without the ID the unit would
  still check the address and a new one would fail **(my call)**.
- Refused for an address that does not parse. It does not test the new address first: the
  link reports it, as for any outage.
- The running link moves to the new address within seconds; the Mothership tab and
  `con-mothership status` show the new address.

### 4.4 The unit's database

The mothership entry in a unit's database (`link.MothershipEntry`) gains `id` (omitted when
empty), filled from the master database. Units ignore it for now; phase 4 uses it so a unit
can validate any mothership in its list by ID **(my call: cheap now, saves a format change
later)**.

## 5. Compatibility (nothing re-joins, nothing re-initialises)

| Mothership | Unit | Result |
|---|---|---|
| new | new | validated by ID; any address, IPv4 or IPv6 |
| new | older (test20 and earlier) | validated by the kept IP/DNS SAN at its usual address; IPv6 not available to it |
| older | new | the certificate has no ID: the old address check |
| new | new, joined before this change | first link pins the ID; from then on, ID only |

## 6. Testing

- `ca`: the server certificate carries `con-ng:mothership:<id>`, keeps its IP/DNS SAN, is
  `ServerAuth` only.
- The unit's check:
  - ID pinned and matching: accepted whatever host was dialled (IPv4, IPv6, a host name, a
    host absent from the certificate);
  - ID pinned and different: refused;
  - no ID pinned, the certificate has one: accepted, ID pinned and saved;
  - no ID pinned, none in the certificate: the old `DNSName` check, both ways;
  - a `ClientAuth`-only certificate from the same CA carrying a mothership URI SAN: refused;
  - the right ID under another CA: refused (fingerprint);
  - join pins the ID.
- `con-mothership address`: changes the address and keeps the ID; refused without a pinned
  ID; refused for a bad address; IPv6 in brackets; port defaulting to 7022.
- mothership: issues a new link certificate at start when the URI SAN is missing; renewals
  keep it.
- End to end (`make mothership-e2e`): join over IPv4, then `con-mothership address
  [::1]:PORT`, and the link comes back over IPv6, validated by ID; and the reverse.
- On hardware: the SLC16 pointed at the mothership VM's IPv6 address
  (`con-mothership address [fd00:…]:7022`); the link comes up over IPv6 with both ends
  showing IPv6, and the unit online on mothership.

## 7. Left to the builder

- The exact log and refusal wording beyond what is given.
- Where `con-mothership address` lives (a new subcommand of the existing `con-mothership`).
- Test fixtures.

## 8. Added by the owner, 2026-12-09: `mothership reset`

Owner: "yes add the reset command"; then "factory resets do not have rollback" and "reset
should wipe all DBs, CA, tags, network config etc." mothership had no factory reset:
`init` refuses an initialised state directory.

- `mothership -state DIR [-link ADDR:PORT] [-name HOST] [-y] reset`: refuses while a
  mothership is running on DIR (as `init` does), and refuses a directory that was never
  initialised (it says to use `init`).
- Asks for `reset` to be typed on standard input unless `-y`, after saying what goes.
- **Wipes everything mothership keeps** (owner): every entry of the state directory is
  deleted — the database (devices, users, groups, branches, tags, constellations,
  bookmarks), the CA and its private key, the link and web certificates and keys, the
  mothership's own address as given at `init`, and the stored events. **No backup and no
  rollback** (owner: a factory reset is final). The host's own network settings and the
  service's command-line flags (in its systemd unit) are not mothership's and are not
  touched.
- Then does what `init` does (a new CA, a new mothership ID, new certificates, an empty
  database), and prints what `init` prints plus: every unit must run `con-mothership leave`,
  then `join` with a new code and the new CA fingerprint.
- If making the new state fails after the wipe, it says so and that `mothership -state DIR
  -name HOST init` makes it; the directory is left empty, which `init` accepts.

## 9. Changed by the owner, 2026-12-09: the certificate is issued to the ID

Owner, after seeing an address as the CN and the IP SAN still in the reissued certificate:
"re-do the process that issues mothership certificates. So they are issued to the
mothership ID, whatever ID type was chosen." This replaces section 4.1's "the existing IP
or DNS SAN kept" and the second row of section 5's table.

- **The link certificate names the mothership's ID and nothing else**: `CN = <id>`, the URI
  SAN `con-ng:mothership:<id>` (what units check), `ServerAuth` only. **No IP SAN, no DNS
  SAN, no address or host name anywhere in it.** `ServerCert(id, now)`.
- **Reissued at start** when the certificate in use is not exactly that: a missing or
  different ID, a CN that is not the ID, or any IP or DNS SAN (logged: "it was issued to an
  address, not to the mothership's ID").
- `-name` stays what it is for everything else: the address units are told to link to, and
  the web UI's certificate (browsers need a host name there; unchanged).
- **Consequence (accepted with the owner's instruction):** units on 0.1.0-test20 and
  earlier check the address and can no longer validate a mothership of this version; they
  must be updated to test21 or later first (directly, not through mothership). A new unit
  joining an older mothership still uses the old address check (unchanged).
- Units need no change: a unit with the ID pinned, or seeing an ID for the first time,
  never looks at the address.

## 10. Renaming a mothership (added 2026-12-09, the owner's go)

`mothership -state DIR -name HOST [-link ADDR:PORT] rename`, with no mothership running:
changes the name and the link address in the mothership's own record (the units' database
version goes up with it). The ID, the CA and the link's certificate stay; the web UI's
certificate is made anew for the name at the next start. Units already joined keep the
address they dial (section 4.3 is how one is moved); telling them a new address through
the database stays a non-goal (section 2). `-name` is required (the host's own name is
not guessed at). A unit names a mothership whose name is an address it is not reached at
by the address it is reached at (log, status).
