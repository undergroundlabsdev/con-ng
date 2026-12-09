# SLC16 console service (design)

Date: 2026-12-03. Parent design: `2026-12-01-slc16-modernization-design.md`, section 9
(phase 6). The owner asked on 2026-12-03 to get to the web UI as soon as possible, so this
work starts now, beside the end of phase 4 and ahead of phase 5.

## Intent

The reason for the whole project: reach the console of any device plugged into the SLC16
from a browser, or with `ssh` straight to that device's port, with current software.

## What the owner said

- "I expect to primarily use the Web UI, something like html5." The browser is the main way
  in.
- "Then via a dedicated ssh listener, or inetd like service, for each serial port." One TCP
  port per serial port; no menu in between.
- Asked whether the service should be the SSH server itself or hand the connection to
  OpenSSH as inetd does, the owner chose **inetd-style**: OpenSSH is the only SSH
  implementation on the box.
- From the parent design (already fixed): shared sessions where everyone on a port sees the
  same output and anyone can type; per-port logs; a connection audit trail; pattern alerts;
  TLS 1.3; no ChaCha20; written in Go as one static program; about 40 MB of memory; a
  handful of users at once.
- From 2026-12-02: network settings (DHCP or static) must be settable in the web UI and at
  the command line; a password or factory reset must exist; the project is likely to be
  published.

## Goals

1. In a browser: log in, see the 16 ports, open a terminal on one, type, see the device.
2. `ssh -p 3001 box` (to `3016`) lands on device port 1 (to 16) after an ordinary OpenSSH
   login.
3. Web and SSH users on the same port are in one shared session.
4. Everything above works first on the desktop against simulated ports, then on the unit.

Later slices, in this order unless the owner says otherwise: port settings in the UI; users
and per-port rights; network settings; logs kept on the card, audit trail, alerts; password
and factory reset.

## Non-goals (for now)

- Telnet, raw TCP to a port, modem dial-in or dial-out.
- More than one I/O board, more than a handful of users.
- A certificate from an authority (the box makes its own; replacing it comes with the
  settings pages).

## Anti-goals

- A second SSH implementation, or any cipher the owner ruled out.
- A page that pulls code, fonts or anything else from the internet.
- A session that silently drops device output: what a device prints while nobody is
  attached must still be there to read (within the scrollback) when someone attaches.
- Anything personal or site-specific in the code or its defaults.

## Approaches

For SSH to a port (chosen by the owner, 2026-12-03):

1. The service is itself the SSH server on 3001-3016 (Go's SSH library). One program and
   one account store, but a second SSH implementation on the box.
2. **inetd-style (chosen).** A listener accepts on 3001-3016 and starts `sshd -i` for the
   connection. OpenSSH does the protocol and the login, and is forced to run a small attach
   program that joins the port's session through the service. One SSH implementation, with
   the cipher policy already set; the cost is an OpenSSH process per SSH user and system
   accounts for SSH logins.
3. Existing programs glued together (ser2net or conserver with a web terminal). Dropped: no
   shared session across web and SSH, no single log, and not the Go program the parent
   design calls for.

## Design

### The pieces

```
 browser ──HTTPS/WebSocket──┐
                            ├── slc16-consoled ── /dev/ttyM0..15 (or simulated ports)
 ssh -p 300N ── inetd ── sshd -i ── slc16-attach N ──(local socket)──┘
```

- **`slc16-consoled`** (Go, one static program). It alone opens the serial ports. For each
  port it keeps a session: the port's settings, a scrollback of what the device has sent
  (64 KiB to start), and the list of who is attached. Whatever the device sends goes to the
  scrollback and to everyone attached; whatever anyone types goes to the device. It serves
  the web UI and a local socket for attach.
- **`slc16-attach N`** (Go, small, static): what an SSH login is forced to run. It connects
  to the service's local socket, asks for port N, and passes bytes both ways. The service
  learns who is asking from the socket itself (the kernel reports the connecting user), so
  the attach program holds no secret and can claim nothing.
- **The listener:** BusyBox `inetd`, one line per port: TCP 3001-3016, each starting
  `sshd -i` with a configuration for port access and `ForceCommand slc16-attach N`. *(My
  call: the owner named inetd; BusyBox has one; one small process listens for all 16.)*
- **OpenSSH** as built for this project already (no OpenSSL, AES-256-CTR, no ChaCha20). A
  second configuration file for port access: no forwarding, no shell, a terminal allowed,
  only members of the console users' group. Port 22 stays the administrator's shell.

### The web UI

Two screens to start. A text sketch (the look is the owner's to decide; mock-ups on
request):

```
 SLC16                                              admin · log out
 ───────────────────────────────────────────────────────────────────
  1  core-switch      9600 8N1   DSR ●  CTS ●   2 attached   [Open]
  2  (unnamed)        9600 8N1   DSR ○  CTS ○   —            [Open]
  ...
 16  (unnamed)        9600 8N1   DSR ●  CTS ●   —            [Open]
```

```
 SLC16 › port 1 · core-switch · 9600 8N1        also here: alice (ssh)
 ───────────────────────────────────────────────────────────────────
  (terminal: the last screens of scrollback, then live)

                                         [Send break]  [Disconnect]
```

- HTTPS only, TLS 1.3 only, AES-GCM suites only (Go's FIPS 140 mode, as decided on
  2026-12-02). The box makes an ECDSA P-256 key and a self-signed certificate at first
  start.
- Login with user name and password; a session cookie that is `Secure`, `HttpOnly` and
  `SameSite=Strict`; a login rate limit.
- The terminal is xterm.js, shipped inside the program (pinned by hash), talking to the
  service over a WebSocket on the same origin. No external requests of any kind.
- Server-rendered pages with little script beyond the terminal. *(My call: small, quick on
  a 400 MHz box, easy to audit.)*

### Accounts

One store, kept by the service: user name, password hash, SSH public keys, role, and later
the ports a user may use. Because OpenSSH authenticates against system accounts, the
service's store is written out as the system's account files (and each user's
`authorized_keys`) whenever it changes and at start. The password hash is in a form both
sides read (SHA-512 crypt), so a user has one password for the web and, if password login
is switched on for SSH, the same one there. The first slice has one administrator; SSH to a
port uses public keys, with password login off until the owner switches it on.

Owner's decision, 2026-12-03: every listener works whatever the number of users, and a unit
with no users has a default administrator, `admin` with password `admin`. The service
makes it at start when there are no users at all. The first web login with it leads only
to a page that changes the password (the ports and the API are refused until then), and
the last administrator cannot be removed, so the default never comes back on its own.

### Where things are kept

Settings, accounts, the TLS key and (later) logs need storage that survives a restart, and
the root filesystem is read-only. On the desktop it is simply a directory. On the unit:
**a filesystem of its own in partition 5, beyond the root filesystem image** (owner,
2026-12-03: "use partition 5"), instead of the `ng/` directory on partition 2 that the
parent design named. Partition 2 belongs to the stock firmware too, and the new system has
never written it.

The layout of partition 5 (71,664 KiB) from then on: the root filesystem image in the first
40 MiB (the updater refuses a larger one), the state filesystem from 40 MiB to the last
4 KiB, and the one-shot RAM mark in the last 4 KiB. The state filesystem is ext2 (the only
one the kernel has), labelled `slc16-state`, reached through a loop device at that offset,
and made at the first start that finds no such label there. It is never made over a region
that carries the label but fails to mount: that is left for a person.

## Found on the unit (2026-12-03, slice 2)

- **Go's newest FIPS module costs 32 MB and 1.5 s on this CPU.** Its entropy source times
  accesses to a 32 MiB buffer, which stays resident. The service is built instead with
  `GOFIPS140=v1.0.0`, the module with the CMVP certificate, which takes its entropy from
  the kernel: FIPS mode stays on, TLS 1.3 still offers AES-GCM only, ChaCha20 is still
  refused, and the service holds about 13 MB in place of 46 MB.
- **SHA-512 crypt at 60,000 rounds takes 24 s** on the unit (64-bit arithmetic on a
  32-bit CPU). New hashes use 2,500 rounds, about one second there; hashes already made
  keep their own count.

### Privileges

On the unit the service does not run as root. It gets the serial ports through their group
and its listening sockets from the script that starts it. Writing the system's account
files is the one thing that needs root; it is done by a small separate helper with that
single job. The details are fixed in the plan for the unit slice.

### Slices

1. **Desktop:** the service with simulated ports (pseudo-terminals with a scripted "device"
   behind each), the two screens, the attach socket and `slc16-attach`, and SSH to a port
   shown with the desktop's own `sshd -i` started by a test listener. Tests for shared
   sessions, scrollback, slow and vanished clients, and login.
2. **Unit:** cross-compiled (`GOARCH=mipsle GOMIPS=softfloat`), packaged, inetd, the
   OpenSSH configuration, accounts written out, storage, start-up; the real ports. Memory
   measured against the 40 MB budget.
3. **Settings:** port name, speed, format and flow control in the UI; users and rights;
   network settings (DHCP or static), in the UI and from a command.
4. **Records:** per-port logs on the card, the audit trail, alerts; password and factory
   reset.

Each slice gets its own plan and ends with something the owner can use.

## Constraints

- Go, current release, pinned with its hash like the kernel and Buildroot; dependencies
  vendored and pinned (the WebSocket library, `golang.org/x/sys` for the serial settings,
  xterm.js for the page). Nothing is fetched at build time beyond what is pinned.
- No personal or site details; neutral module and binary names.
- The port's driver limits apply (`docs/phase4-result.md` when written): no parity or
  framing errors are reported, carrier is taken from DSR.

## Risks

- **Memory.** A Go program plus an OpenSSH process per SSH user must stay near 40 MB. The
  scrollback is bounded, the number of attachments is capped, and the figure is measured on
  the unit in slice 2. If it does not fit, the scrollback and the caps are what give.
- **Two views of accounts.** The system's files are written from the service's store; if
  that step fails, SSH and the web could disagree about who may log in. The write is
  all-or-nothing and checked, and a failure is shown in the UI.
- **A self-signed certificate** means a browser warning until the owner trusts it or
  replaces it. Said plainly on the login page's documentation, not hidden.
- **Password login over SSH** depends on OpenSSH built without OpenSSL being able to check
  a SHA-512 crypt hash through the C library. To be shown before it is offered; public keys
  do not depend on it.

## Left to the builder

Package layout, the local socket's small protocol, the scripted devices for tests, page
markup and styling within the sketch, and the plan for each slice.
