# Console service, slice 3: the working web UI

Date: 2026-12-03. Builds on the console service design
(`docs/superpowers/specs/2026-12-03-slc16-console-service-design.md`) and slice 2 (on the
unit). Approved by the owner on 2026-12-03 ("go ahead, port tiles and settings first").

## Intent

The owner wants "a very functional web UI. Keep it tight." In their words: port icons at
the top showing usage and status by colours and dots, slashes, x's; gear icons; clickable
port names; names that can be set, "ie the hostname of the gear it's connected to"; "maybe
an iframe design. I'll leave it up to you." The browser is their main way into the unit,
so this page is the product.

## Goals

1. One page that shows every port at a glance and holds the open terminals, without page
   loads between them.
2. Each port has a name the owner sets (the connected device's host name), its line
   settings, and an on/off switch, all set from the page and kept across restarts.
3. Later parts of this slice: users and their rights, the unit's network settings and name.

This document designs part A (the page and the port settings) in full. Parts B (users) and
C (network) are outlined; each gets its own short design before it is built.

## Non-goals

- Logging of port traffic, alerts, audit trail: slice 4.
- More than one I/O board: not possible without the hardware. What is done now is that
  the number of ports is never a fixed 16 in the page or the API (see Port count).
- XON/XOFF flow control: the bytes are a person typing; Ctrl-S and Ctrl-Q must reach the
  device. Only none and RTS/CTS.

## Anti-goals

- Anything that loads from another site (fonts, scripts, images). The unit is often on a
  closed network.
- A page that is slow on the unit's CPU: the server sends small JSON and static files; the
  browser does the drawing.
- A setting change that drops the people attached to a port, unless it turns the port off.

## Approaches

Owner's direction "maybe an iframe design" was weighed three ways:

- **Real iframes, one per open port**: each frame loads the terminal code again (xterm.js
  is about 300 KB); four frames is four copies and four polls. Rejected.
- **A page per port, as now**: a page load per switch, and the session drops each time.
  Rejected: the owner wants many ports at hand.
- **One page, terminals as tabs and panes** (chosen): one copy of the terminal code; each
  open port is a live terminal with its own WebSocket, kept connected while hidden; one
  poll of the port list for the whole page.

## The page

```
SLC16 · <unit name>                                        ⚙   <user> ▾
┌─────────┬─────────┬─────────┬─────────┬─────────┬─────────┬───────
│ 1 ●     │ 2 ●     │ 3 ○     │ 4 ✕     │ 5 ⁄     │ 6 ○     │ 7 …
│ rtr-a   │ sw-12   │ port 3  │ fw-1    │ spare   │ port 6  │
│ ●●      │ ●       │         │         │         │         │
 [rtr-a ×] [sw-12 ×]                              view: ▣  ◫  ⊞
┌────────────────────────────────┬─────────────────────────────────┐
│ rtr-a · 9600 8N1 · bob (ssh)  ⚙│ sw-12 · 115200 8N1           ⚙  │
│ rtr-a#                         │ sw-12>                          │
```

- **Header**: the unit's host name; the unit's gear (administrators only: later parts);
  the user's menu: change password, log out.
- **Port strip**: one tile per port, in a grid that fills the width (16 in one row on a
  wide screen, two rows of 8 on a laptop). A tile shows the number, the status mark, the
  port's name (or "port N" when it has none), and one small dot per person attached. Its
  title (hover) gives the full state: line settings, who is attached and how, the time
  data last came from the device. Clicking a tile opens the port; the tile's ⚙ (shown on
  hover and on touch screens always) opens its settings.
- **Status marks**, shape and colour together so that colour is never the only sign:

  | Mark | Colour | Means |
  |---|---|---|
  | ⁄ | amber | turned off by an administrator |
  | ✕ | red | the port failed (cannot be opened or read) |
  | ● | green | a device is there: DSR on, or data from it in the last 15 minutes |
  | ○ | grey | open, nothing seen from a device |

  In that order: the first that holds is shown. A tile flickers (a short outline pulse)
  when data passed through the port since the last poll.
- **Tabs**: each opened port is a tab (its name and ×). Closing a tab ends that terminal's
  connection. Opening a port that is already open shows its tab.
- **View**: one pane, two side by side, or four in a grid. The visible panes are the most
  recently used tabs; a pane keeps its place on screen, and a port brought into view takes
  the place of the least recently used pane. Each pane has a title bar: name, settings, who
  else is attached, ⚙, Break, and ×. The pane in focus has its title bar marked.
- **Kept in the browser** (localStorage, this browser only): the open tabs and the view,
  so a reload or a return brings them back.
- `/port/N` stays as a page with one terminal, for opening a port in a window of its own
  (a "pop out" link in the pane's title bar).

## Port settings

- **What**: name; on/off; speed (300 to 230400, the speeds the ports have); data bits (7, 8);
  parity (none, even, odd); stop bits (1, 2); flow control (none, RTS/CTS).
- **Name rules**: up to 32 characters of letters, digits, `.`, `-`, `_`; empty means
  "port N". Two ports may not have the same name (a name will be a way to reach a port).
- **Who**: administrators change settings; everyone sees them. The server refuses a change
  from a user who is not an administrator (403), whatever the page shows.
- **When**: at once. A line change is applied to the open port without closing it; the
  people attached see a notice in their terminal (`[port settings: 115200 8N1, by admin]`).
  Turning a port off closes it and ends every session on it, web and SSH, with a notice;
  while off, nobody can attach, and SSH to it is refused with "this port is turned off".
- **Kept**: in the state directory, `ports.json`, written by the service whole (temporary
  file and rename, as `users.json`). A file that cannot be read stops the service from
  starting, with the reason, rather than silently resetting every port. A port missing
  from the file has the defaults (on, 9600 8N1, no name).
- **The form**: a panel that slides in from the right over the page (the terminals keep
  running behind it), with Save and Cancel; errors shown in the panel.
- **Logged**: every change goes to the service log with who made it.

## Port count

The service counts the serial devices present when it starts (`/dev/ttyM0` upward until
one is missing). The FPGA is loaded before the service starts (S60fpga runs in the
foreground), so on a 16-port unit that is 16. With none (the FPGA did not load) the
service still runs and the page says the unit has no serial ports and why to look at
`/run/slc16-fpga.status`. The page, the API, and the SSH attach take the count from the
service; nothing in them assumes 16. The SSH listeners stay 3001-3016 for now.

## API (part A)

- `GET /api/ports` gives, per port: number, name, the settings, on/off, state, CTS, DSR,
  who is attached and how, bytes in and out since start, seconds since the device last
  sent data (or none), and whether the user may change settings.
- `GET /api/me` (or the same in the page): the user's name and role, the unit's host name.
- `PUT /api/ports/{n}` with JSON settings: administrators only, same-origin only, the body
  at most 4 KB; answers the port as `GET` shows it, or 400 with the reason.

## Part B: users (designed 2026-12-03, owner: "go ahead")

- **Where**: the ⚙ at the top right (administrators only) opens a Users panel: each user
  with role, ports, number of SSH keys, and whether the password must be changed; "Add
  user"; each row opens the same form: name (when adding), password twice (when adding;
  to reset it, when editing), role, ports (all, or a choice of them; administrators always
  have all), SSH keys (paste, one per line, ssh-ed25519), Remove.
- **Rules**: the last administrator cannot be removed or made a user; nobody removes
  themselves; a password set by an administrator for someone else must be changed at that
  user's next web login (a user's own change, and root's `slc16-users passwd`, do not ask
  for that). Passwords at least 8 characters, as on the password page.
- **Ports a user may use**: stored per user (none stored means all). A user sees only those
  tiles; the API lists only those; a terminal or an SSH login to another port is refused;
  an open terminal or SSH session ends within seconds of its port being taken away.
- **API** (administrators, same origin, body at most 16 KB): `GET /api/users`;
  `POST /api/users` `{name, password, role, ports, keys}`; `PUT /api/users/{name}` with any
  of `password, role, ports, keys` (absent: unchanged); `DELETE /api/users/{name}`.
- **SSH sees changes**: the service cannot write the system accounts (it is not root, and
  must not be able to write `/etc/passwd`). A root loop started by S70console looks at the
  users file every 2 s and, when it changed, writes the accounts out as `slc16-users`
  does; the write-out checks every entry (names, uids from 2000, group console), so the
  service can only add console users, never anything more. This also ends the gap where a
  password changed on the web reached the system accounts only at the next start.
- **Port 22** (the unit's own SSH) is limited to root (`AllowUsers root`). Later (2026-12-03, the superuser): root and the group wheel (administrators), keys only.

## Part C: network and the unit's name (designed 2026-12-03, owner: "do 1,2,3,4")

- **What**: the host name; for each socket (eth0 the top one, eth1 the other): DHCP, a
  fixed address (address/prefix, gateway), or off; DNS servers (used when no socket takes
  DHCP). By default: eth0 DHCP, eth1 off, host name slc16. At least one socket stays on;
  one gateway at most.
- **Where**: administrators get a "Network" button beside "Users" (a panel); root on the
  unit gets `slc16-net` (show, dhcp, static, off, dns, hostname, confirm).
- **On trial**: a change is applied at once and undone after 2 minutes unless confirmed.
  The panel says where the unit will be and links there; after logging in there, a banner
  says the change is on trial, with the time left and Confirm. A restart before confirming
  also undoes it: the unit starts with the last confirmed settings.
- **Who applies it**: the service writes the wanted settings to the state (`network.json`,
  with the trial's id); console-sync (root) applies them from files made by
  `slc16-consoled network-files` (which checks them), keeps the trial (`/run/slc16/net-trial`:
  id and deadline, which the service reads), applies the confirmed ones
  (`network.good.json`) when the time is up, and makes a confirmed change the good one when
  the service writes the trial's id to `network.confirm`. At start, S70console applies
  the good settings once the state is mounted (the image's eth0 DHCP is what runs until
  then).

## Constraints

As the service design: TLS 1.3 AES-GCM only, no ChaCha20; nothing from other sites;
about 40 MB of RAM for the service; the unit's CPU is slow, so the server sends small
answers and the browser draws.

## Left to the builder

Colours, spacing and type within the existing style sheet; the exact poll interval (2 to
3 s); how the panel and tabs are coded (plain JavaScript, no framework, no build step).
