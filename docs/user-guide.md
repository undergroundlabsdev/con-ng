<img src="../console/internal/web/static/logo.svg" width="120" alt="con-ng logo: an alien rising out of a bin that wears a terminal prompt">

# con-ng user guide

How to use a Lantronix SLC16 running this project's system (con-ng): the web UI, SSH to the
serial ports, the unit's own commands, the front panel, the log card, the web certificate,
and how to get back in when something goes wrong. How to install it and how to build it are
in the top-level `README.md`, the design in `docs/superpowers/specs/`; this one is about using
the unit.

Names used here are examples: the unit is `con-ng.example.lan`, the administrator `admin`.

## 1. First start

- The unit takes eth0's address by DHCP (the front panel shows it: host name on the first
  line, `eth0 <address>` on the second). eth0 is the top Ethernet socket.
- Moved to another network, a socket that takes DHCP asks for a new address as soon as its
  link comes back (within a few seconds): no restart is needed.
- The unit keeps its DHCP lease over a restart (it does not give it back at shutdown), so
  it comes back at the address it had, also after a switch of bank, for as long as the
  server still holds the lease. (Until 0.1.0-test21 it
  gave the lease back, and a server that hands addresses out in turn gave it a new address
  at every start.)
- Open `https://<address>/` and log in as `admin` with the password `admin`. You must
  choose a new password at once. The browser warns about the certificate until a real one
  is installed (section 8): the unit makes its own at the first start.
- The unit has no users but this one. Root's password is random and known to nobody
  (section 9).

## 2. The web UI

- **The top bar**: con-ng and the unit's name; a status line (the bank the unit started,
  its uptime, the board's temperature, memory in use, the log card's free space); and the
  buttons (administrators: Activity, Network, Users, Settings).

- **Port tiles**: one per serial port, with its name, a status mark (green ● a device is
  there, grey ○ nothing seen, amber ⁄ off, red ✕ failed), a dot for each person attached
  (blue web, violet SSH) and a gear for its settings. Click a tile to open the port.
- **Views**: one port, two side by side, two top and bottom, or four. Open ports stay
  connected while their tab is hidden; the open tabs and the view come back after a reload.
  `/port/N` opens one port in a window of its own.
- **Access per port** (⚙ Users): each user has three port lists.
  - *Ports* (or all ports): use them, as before.
  - *Watch only*: see the device's output and its log, type nothing (web and SSH alike;
    the terminal is locked in Watch, and SSH says "watching only").
  - *Manage*: use the port, and change its settings, disconnect its sessions and find its
    speed. A port manager is not an administrator: network, users and the unit's settings
    stay the administrators'.
  An administrator manages every port.
- **👁 Watch** (each terminal, and the pop-out window): while it is on, nothing you type,
  paste or pick from Keys is sent; the terminal has a dashed frame. Click again to type.
- **Paste slowly**: pasting three lines or more into a terminal offers to send them a line
  at a time (300 ms apart, adjustable), for a console with no flow control that drops
  characters; also in Keys ▾. The header shows the progress; click it (or Esc in the
  pop-out) to stop.
- **Who is on the port** (the "with ..." / "just you" button in a terminal's header): each
  session, web or SSH, and when it last typed; administrators can **Disconnect** one (it
  is told who did, and is not reconnected by itself).
- **Speed?** (administrators): tries 9600, 115200, 19200, 38400, 57600, 4800 and 2400, a
  Return at each, about 10 s, and says which reads as text; it asks before saving it as the
  port's speed. The device sees the Returns; the terminal shows garbled text meanwhile
  (not kept in the log).
- **End sessions idle for** (port settings): a session nobody types in for that many
  minutes ends; 0, the default, never. Watching counts as idle: someone following a long
  boot without typing is cut off too.
- **Beside View ▾** (each terminal's header; the pop-out window's footer): a **find** box
  for the scrollback (also Ctrl+Shift+F): the latest match shows as you type, Enter for a
  later one, Shift+Enter for an earlier one, Esc to clear it; **📋** copy on select, a
  switch (highlighted when on: text selected with the mouse goes to the clipboard without
  Ctrl+C; one setting for the browser); **💾** downloads the scrollback as a text file.
- **View ▾**: the text size (kept for each port; the menu stays open, so A− or A+ can be
  pressed several times) and the **colours**: one scheme for all terminals and, if wanted,
  one for a port of its own (default, green on black, amber on black, white on black,
  black on white, Solarized dark and light, Ocean, Novel). These are kept in the browser.
- **◐ Auto / Light / Dark** (the header): the page's colours; Auto follows the system's.
- **Settings panels** are in tabs (Settings: Network, Crypto, Backup; in Network: General, eth0, eth1, DNS, NTP,
  Mothership; in Crypto: Web UI, SSH; port settings: Port, Access, Log and alerts; Users: Users,
  SSH, TACACS+ / RADIUS, Login notice). Lists (DNS and time servers, alert texts, TACACS+/RADIUS servers) have a
  row each: **+ add**, **↑ ↓** to change the order (the first is tried first), **−** to remove.
- **Keys ▾** (each terminal, and the pop-out window), for the keys a browser will not pass
  on and for devices that have gone sideways:
  - *Send a break to the device* (the pop-out window also has a Send break button);
  - *control keys*: Ctrl-C, Ctrl-D, Ctrl-Z, Esc, Ctrl-A/E/U/K/L/P..., and those the browser
    keeps for itself (Ctrl-W, Ctrl-R, Ctrl-N, Ctrl-T: shown in bold);
  - *Cisco*: Ctrl-Shift-6 (abort a ping, traceroute or lookup), Ctrl-Shift-6 x (suspend a
    session), Ctrl-Z (leave configuration mode), Break (ROMMON, password recovery);
  - *Magic SysRq* for Linux (a break, then a letter: help, blocked or all tasks, memory,
    sync, remount read-only, reboot...; the drastic ones ask first);
  - the *installer's windows* (Anaconda in text mode: 1 installer, 2 shell, 3-5 logs);
  - F1-F12 with Shift, Alt or Ctrl, and *Send…* for any sequence (`\e`, `\xHH`, `^C`, `\r`).
  A Linux box's own virtual terminals (Alt-F1, Alt-F2...) are its keyboard's and cannot
  be reached over a serial line; its installer's windows and SysRq can.
- **Device type and alerts** (port settings): pick the device type (Cisco IOS/IOS-XE,
  NX-OS, ASA, Juniper, Extreme, Alcatel-Lucent OmniSwitch, Dell/Force10, Arista, Aruba,
  Ruckus/ICX, FortiGate, Palo Alto, MikroTik, Linux, U-Boot/GRUB boards) and *add the
  recommended texts*: those that mean a crash whenever they appear. The others offered
  (boot loader prompts, "it restarted" lines, texts less sure) are one click each; a
  deliberate reload prints some of them too. Up to 16 texts a port.
  An alert puts a red **⚠ N** on the port's tile, its terminal and the page's header until
  someone who manages the port acknowledges it (click the mark: the text, when, the
  port, its log, Acknowledge). Alerts also go to the activity record and syslog.
- **Passwords from a TACACS+ or RADIUS server** (⚙ Users): for the web login and SSH (port
  22 and the device ports). The users stay this unit's: their role and ports are set here,
  and a user the unit does not have is refused whatever the server says. The server says
  whether the password is right; its no is final. When no server answers, the unit's own
  passwords work (and the log says so), so the unit is never locked out by a server being
  down. SSH keys never ask the server. Up to 3 servers, tried in order; *Test* tries a login
  with the settings in the form before they are saved. Both protocols protect the password
  with MD5 and the shared secret only; use a long secret. **Prefer RADIUS**: its answers must
  carry a Message-Authenticator (the 2024 Blast-RADIUS attack), so they cannot be altered on
  the way. **TACACS+ answers have no such check**: anyone on the network path to the server
  can turn a "no" into a "yes". Use it only on a management network trusted end to end.
  Whoever can cut the unit off from its servers can try the unit's own passwords: keep
  those strong. `doas` and the serial console's login always use the unit's own passwords.
- **Securing the AAA traffic** (same form): *Transport* TLS, where the server has it:
  - **Aruba ClearPass**: RadSec (RADIUS over TLS), TCP 2083 (ClearPass 6.7.4 and later);
  - **Cisco ISE**: TACACS+ over TLS 1.3 (RFC 9887), TCP 6049 by default (ISE 3.4 patch 2
    and later; the RFC's port is 300). ISE has RADIUS over DTLS too, which the unit does
    not: use TACACS+ over TLS with ISE;
  - **Microsoft NPS** has classic RADIUS only: protect it with IPsec, and in NPS require
    the Message-Authenticator for this unit (KB5040268). The unit always sends one, and by
    default believes only answers that carry one; *Believe RADIUS answers without a
    Message-Authenticator* is for a server that cannot sign them (it opens Blast-RADIUS).
  TLS needs the CA that signed the servers' certificates, and the unit's own certificate
  (the servers check it): *Make a new key and request* gives a request (P-384, the unit's
  name and addresses in its SAN) for your CA to sign; or paste a key and certificate made
  elsewhere; a new request leaves the certificate in use working until its own comes. The
  servers' certificates must name the server (DNS name or address; *Server name to check*
  if it is another). Over TLS the shared secret is not used. The unit's TLS is FIPS mode's:
  a RadSec server on TLS 1.2 must offer ECDHE with AES-GCM and the Extended Master Secret
  (RFC 7627); TLS 1.3 has no such limits.
- **Port settings** (gear, administrators): name, on/off, speed, data bits, parity, stop
  bits, flow control, its log, its SSH listener and TCP port, alert texts. A change applies
  at once; those attached get a notice in their terminal.
- **Log** (per port): the port's log by day, searchable, when a log card is in (section 7).
- **Activity** (administrators): who logged in, was refused, attached, changed what.
- **⚙ Users** (administrators): users and their roles (section 3), the **SSH passwords**
  switch, and the **login notice** (section 5).
- **⚙ Settings** (administrators): one panel with three tabs.
  - **Network**: host name; per socket DHCP, a fixed address with a
    gateway, or off; IPv6; DNS, NTP and syslog servers. **Apply with rollback**: a change
    applies at once and is rolled back after the rollback time unless you press **Confirm** from
    wherever the unit can then be reached. A change that cuts you off therefore undoes itself.
    The rollback time is set in the General tab: 2, 4, 6, 8 or 10 minutes (2 unless set). A
    change is on trial for the time in the settings already confirmed; a new time applies from
    the next change on, once confirmed.
  - **Crypto**: which algorithms the unit offers, a checkbox each; **PQ**
    marks the post-quantum ones (hybrids with a classic algorithm, so no weaker than it).
    - Web UI: TLS 1.3 (TLS 1.2 as an option, off), and the key exchange groups
      SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768 (post-quantum; browsers offer the
      last), P-384, P-256, P-521. TLS 1.3's ciphers are AES-GCM, FIPS mode's, not a setting.
    - SSH (port 22 and the device ports): key exchange mlkem768x25519-sha256 and
      sntrup761x25519-sha512@openssh.com (post-quantum), curve25519-sha256; ciphers AES-256/192/128-CTR;
      MACs HMAC-SHA2-512/256, UMAC-128. The host key is Ed25519.
    - *Post-quantum only* takes every classic key exchange out; *The defaults* puts back
      post-quantum first with the classic ones as a fallback. The panel says who a choice
      would shut out before it is saved, and the unit refuses a choice that would refuse the
      browser making it. Locked out anyway: `con-crypto default` on the serial console
      (`con-crypto show` shows the choice). It is part of a settings backup.
  - **Backup**: **Download a backup** of the settings (users with
    their password hashes and keys, ports, network, login notice, the web certificate and its
    key: keep it safe), and **Restore a backup**: checked whole first; the service then starts
    again with those settings, and network settings in it are applied with rollback (confirm
    within the rollback time). With a log card in, a copy is also kept on it whenever the settings change
    (the newest 20): `doas con-settings list`, `backup`, `restore FILE`.
- **Password**: change your own. A web session ends after 12 hours unused, and after a day
  in any case.

## 3. Users and roles

- **Administrators**: everything: ports, settings, network, users; a shell on the unit
  (console port, or SSH port 22); root through `doas` with their own password.
- **Users**: only the serial ports they are given (`1-4, 9`, or all), by web or SSH. No
  shell, no `doas`.
- A new or reset password must be changed at the next web login. Until then an
  administrator is not yet an administrator on the unit itself (no shell, no `doas`).
- SSH keys (ssh-ed25519, one a line) are set per user in the Users panel; they work for
  the device ports and, for administrators, for port 22.
- **SSH passwords** switch (on by default): passwords work for SSH to the device ports and,
  for administrators, for port 22. Off: keys only. Keys always work.

## 4. SSH

- **To a serial port**: `ssh -p 3001 bob@con-ng.example.lan` is port 1, 3002 port 2, up to
  3016 (each port's TCP port can be changed in its settings). You land directly on the
  device. To leave: `~.` at the start of a line (OpenSSH's own escape).
- **To the unit itself** (administrators): `ssh admin@con-ng.example.lan` (port 22).
- The login notice (section 5) is shown before the password.

## 5. Login notice and prompt

- The **login notice** is the legal text shown wherever someone logs in: on the web login
  page, by SSH before the password, and at the console port after login. Set it in
  **⚙ Users → Login notice** (plain ASCII, at most 20 lines; empty for none). The unit
  starts with a general "authorized users only, activity recorded" text.
- The shell prompt names the user and the unit: `admin@con-ng:~$`.

## 6. Commands on the unit

As an administrator, prefix with `doas` (it asks for your own password).

| command | what it does |
|---|---|
| `con-net show` | the network settings, and what a change would roll back to |
| `con-net dhcp eth0` / `static eth0 ADDR/PREFIX [GW]` / `off eth1` | change a socket (with rollback) |
| `con-net dns ...` / `ntp ...` / `syslog HOST[:PORT]` / `hostname NAME` | other settings (with rollback) |
| `con-net rollback MINUTES` | the rollback time: 2, 4, 6, 8 or 10 minutes (with rollback; applies from the next change); `con-net show` shows it |
| `con-net confirm` | keep the change (else it is rolled back after the rollback time) |
| `con-users passwd NAME` | make a user or set a password (asked twice) |
| `con-users keys NAME < FILE` | set a user's SSH keys |
| `con-users role NAME admin\|user` / `deluser NAME` | role, removal (the last administrator stays) |
| `con-logcard status\|format\|eject [bottom\|top]` | the log card (section 7) |
| `con-cert show` / `con-cert install` | the web certificate (section 8) |
| `con-reset [users]` | factory reset, or the users only (section 9) |
| `con-settings list\|backup\|restore FILE` | the settings' copies on the log card |
| `con-update kernel\|rootfs\|kernel1\|rootfs1 SHA256 < FILE` / `con-update boot 1\|2` | write the other bank; choose the bank the next start runs (section 10) |
| `con-mothership join ADDRESS NAME - FINGERPRINT [--internet]` / `internet on\|off` / `address HOST[:PORT]` / `leave` / `status` | join or leave a mothership, reached over the Internet or not; point the unit at a new mothership address (section 6.1) |
| `con-mothership policy` / `policy KEY VALUE` | what mothership may do on this unit (section 6.1) |
| `tcpdump`, `traceroute`, `ethtool` | look at the network from the unit |

Until 0.1.0-test10 the project was called SLC-NG and these commands `slc-net`, `slc-users` and
so on; the old names still work, as links to the new ones, for a while. A unit installed
then is carried over at its first start as con-ng: the state and log card are relabelled
(`con-ng-state`, `con-ng-logs`), and the log card's settings copies move to `con-ng-settings`.

### 6.1 Linking the unit to a mothership

A mothership is a separate server that watches many units and their ports. The unit
reaches out to it (TLS 1.3, post-quantum key exchange, AES-256-GCM, ML-DSA-87
certificates); nothing of this runs until the unit is enrolled.

Mothership's link certificate is issued to the mothership's ID (`con-ng:mothership:<id>`),
with no IP address or DNS name in it. `-name` is only the address units are told to link
to (and the host name of the web UI's certificate): it is not in the link certificate.
Units older than 0.1.0-test21 check the address in the certificate, so they cannot
validate it: update them to test21 or later first (directly, not through mothership).

- **Join**: on mothership, add the unit (*Devices*, *Add a unit*: section 6.2) and note its
  address, the one-use code (good for 24 hours) and the CA's fingerprint. Then, in the unit's web UI (an administrator),
  *Settings > Network > Mothership*: fill in the four, tick *This unit reaches mothership
  over the Internet* if it does (below), and press *Join*; the answer is shown under the
  form. Or on the unit, as an administrator:
  `doas con-mothership join ADDRESS NAME - FINGERPRINT`, which asks for the code (or reads
  it from standard input); add `--internet` when the unit reaches mothership over the
  Internet. The code may stand in place of `-`, but then it is on the command line, which
  every account on the unit can see while the join runs; the web UI never puts it there,
  nor in the activity record. The unit checks the CA against the fingerprint before it
  trusts anything, and the link starts within seconds (root's half of the console service
  starts it when the enrolment appears, and stops it when it is gone).
- **A new address**: when mothership is at another address (it moved, or the unit should
  reach it over IPv6), `doas con-mothership address HOST[:PORT]` points the unit at it
  without joining again; the key, the certificate, the CA and the name stay. The port is
  7022 unless given; an IPv6 address may be written bare (`fd00::1`) or in brackets
  (`[fd00::1]:7022`). The unit checks mothership by its CA and its ID, not by the address,
  so one certificate serves every address (mothership's link certificate is issued to
  its ID alone: no address or host name is in it, so units older than 0.1.0-test21, which
  check the address, cannot validate it and must be updated first). The link is made again within 10 seconds. The
  unit must have linked to mothership once already, so that it knows mothership's ID (it
  says so otherwise); the address is not tried first, the link reports a wrong one. The
  address given here wins over the one mothership's database lists for itself, so a
  database sent again does not undo it. `con-mothership status` shows the address in the links and the ID as
  `mothership_id`.
- **Over the Internet**: the unit's own setting, kept with its enrolment (mothership cannot
  change it): ticked at join (or `--internet`), or later the box on *Network > Mothership*
  (saved at once) or `doas con-mothership internet on` (or `off`);
  the link is made again within 10 seconds, with the same key and certificate. The unit
  tells mothership in its hello: mothership's *Devices* list and the device's page mark it
  *via Internet*. On the unit, *Network > Mothership* and the front panel's *mothership* screen
  (`linked`, `linked via Internet`, `not linked` or `not enrolled`) say so too. While it is
  ticked, the shell through mothership is off unless set on by hand (the policy, below).
  Which addresses the unit calls follows in a later version. The device's page on
  mothership also shows the address each unit's link comes from, and since when.
- **Leave**: *Leave* on *Network > Mothership* (after a confirmation), or
  `doas con-mothership leave`, removes the address, the CA, the unit's key and certificate,
  and ends the link. `status` shows the enrolment and each link, as JSON.
- **Network > Mothership** (administrators): enrolled or not, *via Internet* when the unit
  reaches mothership over the Internet, each link with the address it calls (connected, or
  since when not and the last error), the CA's fingerprint, the certificate's expiry, and
  the version of the unit's database and of the tag database it holds, each with the first
  12 digits of its content hash (mothership's device page shows the same of what it would
  send, to compare); the join form while the unit is not enrolled, *Leave*
  and the *over the Internet* box while it is; the policy (below) either way. Joins, leaves
  and changes of the setting and of the policy are in the activity record (never the code).
- **The policy**: what mothership may do on this unit, whoever it acts for. It is set on the
  unit only (mothership cannot change it), by an administrator: *Network > Mothership*,
  *What mothership may do on this unit* and *Save policy*, or
  `doas con-mothership policy KEY VALUE` (`doas con-mothership policy` shows it). It can be
  set before the unit joins, is kept with the unit's other settings (and in their backup),
  and stays when the unit leaves.

  | setting | values | default |
  |---|---|---|
  | `ports` | `none`, `watch`, `use`, `manage` | `use` |
  | `shell` (a pipe to the unit's own SSH login) | `off`, `on` | `on`; `off` while the unit reaches mothership over the Internet |
  | `updates` from mothership | `off`, `on` | `off` |
  | `restore`: settings restore from mothership | `off`, `on` | `off` |
  | `admin`: administration from mothership (reboot, the login notice) | `off`, `on` | `off` |

  `watch` lets mothership's people see a port's output; `use` lets them type as well;
  `manage` adds the port's settings, its alerts and its sessions; `none` refuses every port.
  Each person gets the lower of what mothership gives them and this. A value left to the
  default (*default* in the form, `default` on the command line) follows it, the shell's
  with the *over the Internet* box; a value set by hand stays as set, whatever the box. The
  shell is only a pipe to the unit's SSH server: the person still logs in on the unit with
  their own password or key. Within 10 seconds of a change the unit tells mothership the
  policy, so that it shows what the unit would refuse; the link and the terminals open
  through it go on (lowered to `watch`, a terminal goes on watching and its person is told;
  lowered to `none`, it ends). Changing *over the Internet*, by contrast, makes the links
  again (their hello carries it), which ends the terminals open through mothership: their
  people open them again. Changes made in
  the web UI are in the activity record; while the unit is enrolled, con-uplink logs each
  change of what is in force (tag `uplink`). If the
  policy's file is damaged, nothing is allowed until it is saved again. The unit offers its
  ports to mothership within the policy: a terminal on a port (at most 16 open at once on
  the unit, each person on a port counting as one of the port's 8), and to those who manage
  a port, its settings, its sessions, *Find speed* and its alerts. Each terminal and each of
  these actions is in the unit's audit log as *NAME via mothership*; refusals are recorded at
  most once every 5 seconds, the next one saying how many more were refused, so that a
  mothership asking again and again cannot push the unit's own users out of the record. This version does not
  offer mothership the shell, updates, restore or administration yet: the policy is in place
  for the versions that do.
- **Ports on mothership**: a port opens as a terminal window on mothership's front page
  (section 6.2), from the Branches tree, a bookmark, a constellation's page or the device's
  page. The device's page lists the unit's ports (asked of the unit, and again every 5 s
  while the page is open): each port's line, state, who is on it and its alerts, with a terminal for
  each: *open* for the operators and administrators of the device's branch, *watch* for its
  viewers, within the unit's policy (only *watch* under `watch`, none under `none`); there
  it opens on the front page, in the same tab. The window has the unit's own terminal tools (Break, Keys,
  View, find, copy, download). A person has one terminal on a port: opening it again in
  another browser tab ends the older one (*opened in another tab*); the unit holds to that
  too. It ends within a few seconds when the person logs out or their rights on the branch no longer allow it (they
  are told why). A paste goes to the device at the port's speed, however long that takes,
  as on the unit's own terminal; a terminal ends when the port takes nothing of what was
  typed for 30 s (flow control holding the line), or when mothership does not keep up with
  the port's output (*mothership did not keep up with the port's output*), and says so. One
  the unit ends without a reason (its console service starting again) says *the unit ended
  the terminal*; *the unit's link ended* means the link went. A unit of an earlier version
  shows its ports as *not offered by this unit's version*. mothership's log has each terminal opened, closed (and why) and refused:
  *NAME opened DEVICE port N (LEVEL)*.
- **Tags on mothership**: mothership keeps the tags (at most 1024), and every unit receives
  them in the tag database (the same for every unit; which tags each port carries comes in
  the unit's own database). A unit is sent either only when it does not hold it already
  (by its content hash): not again at each link, nor when another unit's ports change. mothership's administrators (Root's admins) make, edit and delete
  them on the *Tags* page (the link at the top, shown to them only), or with
  `mothership -state DIR addtag NAME [-color #rrggbb] [-comment TEXT]`, `deltag NAME` and
  `tags` (one line a tag: name, colour, how many ports carry it, comment). A tag has a name
  (at most 64 characters and 256 bytes, unique whatever the case), a colour `#rrggbb` and an
  optional comment (at most 128 characters and 512 bytes); neither may hold control
  characters, line or paragraph separators, or invisible formatting characters (the
  zero-width joiner, which joins emoji, is allowed). What does not fit is refused with the reason, never cut. Renaming or
  recolouring a tag keeps it on every port; deleting it (the confirmation says how many
  ports and constellations use it) takes it off every port and out of every
  constellation. A port carries at most 8 tags. The device's page shows each port's tags
  as chips in the tag's colour; the administrators of the device's branch set them there
  (*tags* beside the port, or a port's number under the list). On mothership's own server,
  its account (trusted as Root's admins are) can also set them with
  `mothership -state DIR porttags DEVICE PORT [NAME...]`, which gives the port exactly the
  tags named (none: no tags) and prints what it carries. Each change is in mothership's log.
- **Constellations on mothership**: a constellation gathers the ports that carry *any* of
  its tags (or *all* of them), on any device or only on devices within one branch: it stands
  in the Branches tree under its branch (Root's when it has none), with the number of ports
  you may see, but holds no units. It grants nothing: each person sees only the matching
  ports of the devices their branches let them see, so two people may see different ports
  in the same constellation. *Constellations* at the top lists every one you may see, with
  the ports you may see in it (*3 ports*) and how many are on devices offline (*3 ports, 1
  offline*); its page lists the matching ports (device, branch, port, its tags, the state
  and alerts its unit gives at that moment) with *open* or *watch* where you may open its
  terminal: that opens the port's window on the front page, in the same browser tab, beside
  the windows open there. In the tree it is shown to those with a level on its branch (one
  who sees the branch only as the way to theirs finds it on the *Constellations* list); a
  *pinned* one also has a tile in the strip of everyone who may see its branch, with the
  same count, marked red while one of its ports is on a device offline. mothership's
  administrators make any constellation; the administrators of a
  branch make those within it (or a branch below it), and edit and delete them (*Manage* on
  its page). It has a name (at most 100 characters), a note, a colour, *pinned*, the tags
  and *any* or *all*. A port joins or leaves it as soon as its tags change; a tag deleted
  leaves its rule, and one whose tags are all gone shows *no tags* and no ports until it is
  given others. A branch a constellation is within cannot be deleted. From the command
  line: `mothership -state DIR addconstellation NAME -tags A,B [-all] [-scope PATH]` (the
  tags' names, separated by commas; `-all` for all of them; `-scope` the branch, as for
  `adddevice`), `delconstellation NAME` and `constellations` (one line each: name, rule,
  branch, and how many ports it gathers on all devices).

  For a layout of branches and constellations, see *Use branches as locations* in section
  6.2.
- **Tags on the unit**: while the unit is enrolled, its web UI shows each port's tags, from
  the two databases mothership sends it (kept in `mothership-db.json` and
  `mothership-tags.json` in the service's state directory; *Leave* and a factory reset
  remove both): as a bar of their colours on the port's tile (their
  names in its hover text), as chips beside the port's name over its terminal and on its
  own page (↗), and on the *Tags* tab of the port's settings (⚙). Someone who may manage
  the port (an administrator, or a user given the port to manage) ticks the tags there and
  presses *Send to mothership*: the unit asks its primary mothership over the link, as
  *NAME on UNIT* in mothership's log, and the change shows on the unit within seconds, when
  its new database arrives. The unit keeps nothing of it meanwhile: while no primary is
  linked, or none answers within 5 seconds, the change is refused with *mothership cannot
  be reached*, and nothing is changed or sent later. One change goes at a time: another
  meanwhile is refused as busy, to be sent again. mothership's own refusals (a tag that
  no longer exists, more than 8 tags) come back with its reason. Changes mothership took
  are in the unit's activity record (*port N tags set through mothership: …*). On a unit
  that is not enrolled, nothing about tags is shown anywhere.
- The link's events are in the log, tag `uplink`. The unit's certificate is renewed from half
  its life on (from day 45 of its 90), by either side's clock: the unit asks by itself, at
  most once a day, when its own clock says so, and mothership asks a linked unit to renew at
  once when its clock says so (at the link's start and every day).
- **Joining again**: a unit offline past its certificate's end (or one to be enrolled
  afresh) joins again on the same device, keeping its name and branch. On mothership, the
  device's page, *New join code* (or `mothership -state DIR newcode NAME`): its certificate
  stops being accepted at once, its link ends, and a new one-use code (24 hours) is shown
  with the join command. On the unit: `doas con-mothership join ADDRESS NAME -
  FINGERPRINT` (the code asked for). Join replaces an enrolment whose certificate has
  expired; while the certificate is still valid it refuses: `doas con-mothership leave`
  first. In the web UI the unit is still enrolled until it leaves: *Leave*, then join with
  the form.
- **Renaming**: on mothership, the device's page, *Rename* (or `mothership -state DIR
  renamedevice NAME NEW`), changes mothership's name for the device only: its link goes on,
  the unit is not told and keeps its own host name, and its certificate carries the new name
  from its next renewal. A unit that joins again later gives the new name. Users are renamed
  by mothership's administrators, on the users page (*Rename*, or `mothership -state DIR
  renameuser NAME NEW`): the user's web sessions end, the next login is with the new name,
  and the count of failed logins goes with it.

#### Renaming a mothership (a new address for it)

`mothership -state DIR -name HOST [-link ADDR:PORT] rename`, with no mothership running on
DIR, changes the mothership's name, and with it the link address units are told (HOST and
the port: `-link`'s when given, else the one it has). HOST is a host name or an IP address, IPv6 written bare
(`-name fd00::1`). Use it when the server got another address or a host name, or to hand
out an IPv6 address in place of an IPv4 one. Nothing else changes: the mothership's ID,
its CA and the link's certificate (issued to the ID) stay, so **no unit joins again**, and
the database, users and events are untouched. Afterwards:

- start mothership without `-name` (or with the new one); the web UI's certificate is
  made anew for the new name at that start, so browsers ask once more;
- new join codes name the new address;
- a unit already joined goes on dialling the address it has, for as long as mothership
  still answers there. To move one, on the unit: `doas con-mothership address
  HOST[:PORT]` (above).

In its log and on its *Mothership* tab a unit names a mothership by the name given here; a
mothership named by an address the unit does not reach it at is named by the address the
unit does reach it at.

#### Starting a mothership over

`mothership -state DIR [-link ADDR:PORT] [-name HOST] [-y] reset`, with no mothership
running on DIR, is a factory reset: it deletes everything in DIR (the database, the CA and
its key, the certificates, the stored events), with no backup and no rollback, then makes a
new mothership as `init` does (a new CA, a new mothership ID, an empty database). It says
what goes and waits for `reset` to be typed, unless `-y` is given. Afterwards, on each unit
run `con-mothership leave`, then `join` with a new code and the new CA fingerprint that
reset prints. A directory never initialised is refused: use `init`. If making the new state
fails, DIR is left empty and `mothership -state DIR -name HOST init` makes it.

### 6.2 Mothership's web pages

Mothership's web UI is reached at its own address (TLS 1.3; its certificate is its own).
People log in with a name and password (and a TOTP code once they set one up). What each
person sees and opens follows their **branches**: a branch has admins, operators and
viewers (groups), and gives them, on its ports, *manage*, *use* or *watch*, never more than
the unit's policy allows (section 6.1). A unit is placed in one branch, and **its ports
take that branch**.

- **The top bar**: *mothership* (the front page), **🌳 Branches ▾**, *Devices*,
  *Constellations*, and for mothership's administrators (Root's admins) *Tags*, *Users* and
  *Groups*; then your name, *TOTP* and *Log out*. While the link listener refuses many
  connections (50 or more in a minute), Root's admins see a warning on the front page, with
  the busiest sources.
- **The Branches tree**: *Branches* slides a tree down over the front page (it scrolls on
  its own; Escape or a click outside closes it; on other pages the button leads to the front
  page with the tree open). Root is at the top; under each branch, its sub-branches (each
  with *online/total*, the ports of the units beneath it that you may see), the
  constellations that stand in it (with their number of ports), and the ports of the units
  placed in it, each as **Device – Port name (N)** (*Device – port N (N)* when it has no
  name) with its state and its tags. A branch you see only as the way to one of yours shows
  its name and nothing else. A ⚙ beside a branch you administer opens its settings (name,
  note, colour, its place, its groups, a new sub-branch, deleting it when empty). The ports
  are asked of their units when you open a branch, and again while it is on screen; a unit
  that has not answered within 3 seconds shows its ports as *no answer yet*, without holding
  up the rest. Click a port to open its window; click a constellation to open its page.
- **The filter** at the top of the tree finds ports by unit name, port name, port number
  (*2* or *(2)*) or tag name, case ignored, and shows each match under its branch's path. It
  asks at most 32 units per search (*More units than one search asks: narrow the filter*)
  and shows at most 200 ports (*More ports match than are shown: narrow the filter.*).
- **Bookmarks**: the ☆ beside a port in the tree, or in its window's header, bookmarks it
  (★); click again to remove it. Bookmarks are yours alone, at most 256. They are the
  **strip** under the top bar, as tiles with the port's state and tags (click one to open
  its window), followed by the pinned constellations. A bookmark of a port you can no longer
  see is kept but not shown; one whose unit is offline shows so; removing a unit removes its
  bookmarks. Bookmarks grant nothing.
- **Terminal windows** open on the front page under the strip, as on the unit's own page:
  several at once, as tabs, in the views one, two side by side, two above each other, or
  four. A port already open is brought forward, not opened twice. The header shows the
  port's state, its label, its tags, who is on it, the connection (click to connect again
  when it ended), ☆/★ and ✕ (close; closing ends the terminal). The footer has Break,
  *Watch*, a paste's progress, View (find, copy, download) and Keys. A window starts
  watching (nothing you type is sent) until the unit says you may type: under *watch*
  (yours, or the unit's policy) it stays so. The windows are kept per browser tab: a reload
  brings them back; a new tab starts with none (a person has one terminal per port, so a
  new tab that opened them all would end those of the first). A link to a port,
  `/d/DEVICE/p/N`, leads to its window on the front page.
- **Devices**: the list of the units you may see, by name: model, version, bank, the link's
  state (*online*, *offline since …*, *not enrolled yet*, *via Internet*), the age of the
  last health report and the branch. A name opens the device's page: the unit's hello and
  health in full, its ports, its ports' tags, its policy for mothership, the versions and
  hashes of the databases mothership would send it, and for the admins of its branch
  *Rename*, *New join code*, *Remove* and a **Branch** pull-down that places the unit (and
  so its ports) in another branch they administer. **Add a unit** (for the admins of a
  branch) takes the unit's name and a **Branch** pull-down that starts at **Root** (or your
  first branch when you do not administer Root); the next page shows the join command and
  its one-use code, once.
- **Constellations**: see section 6.1. Their pages list their ports with the state their
  units give; *open* or *watch* opens the port's window on the front page.

**Use branches as locations.** Make a branch for each place units stand, and put each
unit in the branch of its place: the tree then reads like a map, and rights given on a
place cover every port there. Gather the ports of one kind across places with a tag and a
constellation. For example:

```
Root
├── Datacenters
│   ├── Primary        (the units in the primary datacenter)
│   └── Secondary      (the units in the secondary datacenter)
└── ✦ Load Balancers   (a constellation under Root: ports tagged "Load Balancers")
```

Tag the load balancers' ports *Load Balancers* (on each device's page), and make the
constellation *Load Balancers* with that tag and no branch, so that it stands under Root
(`mothership -state DIR addconstellation 'Load Balancers' -tags 'Load Balancers'`).
It grants nothing: operators of Primary only see, and open, the load balancers of Primary
in it; those of Datacenters, both. Those with a level on Root find it in the tree under
Root; the others on the *Constellations* page, or in their strip once it is *pinned*.

### 6.3 Alerts and events on mothership

A unit linked to mothership (from 0.1.0-test20 on) sends it what happens on the unit, as
**events**: its alerts (a text seen on a port, a port failing and coming back), alerts
acknowledged, every line of its activity record (web logins and refused logins, sessions on
ports, changes), its temperature crossing a limit, its link to mothership, and each start
of its console service (with the version and bank). The unit keeps its last 2000 events in
memory, never on the card; after a network outage it sends mothership what it missed, so
none are lost unless more than 2000 happened meanwhile (mothership then says how many were
lost). A restart of the unit's console service (a reboot, a log card pulled or put in, a
settings restore) starts its numbering again, and mothership notes it.

**Temperature**: the unit reads its board temperature every minute. Its limits are the
ones the sensor's driver gives, else 70 °C (*high*) and 85 °C (*critical*); an event is
made when the temperature goes over a limit and when it comes back 5 °C under it. Over the
critical limit is also an alert.

On mothership:

- **Alerts** in the top bar shows the number of open alerts you may see (red when there
  are any). The **Alerts page** lists them, newest first, per port (*Device – Port name
  (N)*): the text, the time and how many. **Acknowledge** closes a port's alerts; it is
  offered on ports you may *manage* (admin of the device's branch, and the unit's policy
  allows *manage*); alerts about the unit itself (offline, its temperature) are closed by
  the admins of its branch, on mothership only. With the unit online, the unit's own mark goes too; with it offline,
  mothership closes them and the unit's mark stays until they are acknowledged on the unit.
  Alerts stay open on mothership across a restart of the unit until someone acknowledges
  them. Ports with open alerts are marked red in the tree and the strip, and *Devices* shows
  each unit's number of open alerts, also while the unit is offline.
- **Notify me in this browser** (on the Alerts page) makes the browser show a
  notification when a new alert arrives, from any open mothership tab (the browser asks
  your permission once). The choice is kept in that browser. Nothing is sent when no
  mothership page is open; a message to a chat service or e-mail is not part of this
  release.
- **Events**, on each device's page: the device's events, newest first, 100 a page, with a
  search by text and kind, and a date range. Mothership keeps them **90 days**. A day's
  events take at most 256 MiB, and one unit's own events at most 32 MiB of that: past its
  share a unit's events are not kept for the rest of the day (one event says so), while
  the other units' events and mothership's own alerts about that unit still are.
- **Mothership's own alerts**: a unit offline for more than 5 minutes (closed when it is
  back); more than 100 refused link connections in 10 minutes; failed joins (an event each,
  an alert at 10 in an hour); one of mothership's own certificates not renewed in time or
  within 14 days of expiry. Those not about one unit are seen by Root's admins only.

## 7. The log card (port logs)

- A PC card (ATA flash, or a CompactFlash card in a PC-card adapter) in either PC-card
  slot keeps the port logs: one file a day per port, kept until the card fills, read in each
  port's **Log** panel.
- **Prepare a card once** (everything on it is lost; it asks you to type `format`):
  `doas con-logcard format top` (or `bottom`; with one card in, the slot may be left out).
  Then `doas /etc/init.d/S70console restart`, or restart the unit.
- A ready card is mounted at every start (the bottom slot's first). A ready card put in
  while the unit runs is mounted within seconds: the console service starts again for it
  (web sessions reconnect), and the event is logged. A card that is not ready (no
  `con-ng-logs` label) is never mounted or written.
- **Before pulling it**: `doas con-logcard eject`. The console service stops for a moment
  (web sessions reconnect), the card is flushed and unmounted, its slot is switched off,
  and it says which card may be pulled. A card pulled without eject is noticed within
  seconds: the unit lets it go (the console service starts again without it) and logs
  "the log card ... was removed without eject; released". Logs not yet flushed to the card
  can be lost that way, so eject is still the clean way.
- `con-logcard status` shows both slots. Without `doas` it cannot read a card's label: it
  still recognises the mounted log card, and says for any other card that the label cannot
  be read (`doas con-logcard status` tells whether it is ready).

## 8. The web certificate (acme.sh)

- The unit's own certificate is self-signed. A real one is installed with
  `con-cert install` (private key and full chain, PEM, on standard input); it is checked
  first and used within seconds, without a restart. Keys: ECDSA P-256 or P-384 (the
  strongest it takes), or RSA 2048 and up.
- **acme.sh runs on another machine** and sends each new and renewed certificate over SSH.
  Its deploy hook is on the unit at `/usr/share/con-ng/acme/conng.sh`; its first lines
  give the setup. In short:
  1. on the acme.sh machine: `ssh-keygen -t ed25519 -N "" -f ~/.ssh/conng_acme`;
  2. in **⚙ Users**: an administrator `acme` with that public key, then log in as `acme`
     once and change its password (until then it may not use `doas`);
  3. copy the hook to `~/.acme.sh/deploy/conng.sh`;
  4. `ssh -i ~/.ssh/conng_acme acme@con-ng.example.lan doas /usr/sbin/con-cert show`
     (accepts the unit's host key; check its fingerprint);
  5. issue with `acme.sh --issue --server letsencrypt --dns dns_<provider> -d con-ng.example.lan --keylength ec-384`;
  6. deploy once, on one line:
     `DEPLOY_CONNG_HOST=con-ng.example.lan DEPLOY_CONNG_USER=acme DEPLOY_CONNG_SSH_KEY=$HOME/.ssh/conng_acme acme.sh --deploy --ecc -d con-ng.example.lan --deploy-hook conng`.
  acme.sh keeps the settings and deploys every renewal by itself.
- Administrators may run `con-cert install` and `show` with `doas` without a password
  (that is how the hook runs unattended); everything else with `doas` asks for it.
- A factory reset removes the certificate and the `acme` user: make the user again, and
  the next renewal (or `acme.sh --deploy ...` again) puts the certificate back.

## 9. Recovery

- **The front panel** (2 lines, five keys): the arrow keys move through the host name and
  eth0's address, eth1, IPv6, version and uptime, mothership (section 6.1), **eth0 to DHCP?**, **eth1 to DHCP?**,
  **Reset users?**, **Factory reset?**. On the last four, **hold SELECT for 5 seconds**
  (a countdown shows; letting go cancels):
  - *ethN to DHCP*: that socket takes its address by DHCP again, kept at once (no rollback);
    the other settings stay.
  - *Reset users*: every user goes; `admin`/`admin` comes back.
  - *Factory reset*: users, port settings, network (eth0 by DHCP), the certificate, the
    activity record, the login notice (back to the default), root's password, and the
    link to mothership with the unit's policy for it go; the unit restarts. The port logs on the card
    stay.
  No code is asked for: whoever holds the unit holds its keys.
- **The console port** (the unit's own serial port, 9600 8N1): administrators log in with
  their password and get a shell. Root never logs in there.
- **Root** has a long random password nobody knows. Administrators become root with
  `doas`. If someone changes root's password it is put back within seconds.
- **Every password lost**: front panel *Reset users*, then `admin`/`admin`.
- **Settings lost or wrong**: restore a backup (web UI ⚙ Settings → Backup, or
  `doas con-settings restore FILE` from the copies on the log card).
- **The settings partition damaged** past what the check at start repairs: the console
  service does not start (no web UI, no SSH to the ports), but the serial ports' FPGA
  still loads (each bank carries its own copy of the design file), port 22 takes root's
  key, and the front panel works. Its *Factory reset* makes the settings partition again,
  empty: back to `admin`/`admin` and DHCP.
- **A network change locked you out**: wait for the rollback time, 2 minutes unless set (it undoes itself), or use the
  front panel's *eth0 to DHCP*.

## 10. The card and its two banks

The unit's internal CF card (245 MB) holds two copies of the system, bank 1 and bank 2,
and the settings, on a layout of this project's (2026-12-04):

| partition | what | size |
|---|---|---|
| 1 | bank 1 system (root filesystem) | 64 MB |
| 2 | settings and state: users, ports, network, certificate, notice, root's password hash; and a copy of the FPGA design file for the rescue system in RAM (each bank's system carries its own) | 80 MB |
| 3 | bank 1 kernel | 16 MB |
| 5 | bank 2 system | 64 MB |
| 6 | bank 2 kernel | 16 MB |

The boot loader (Lantronix's, in the unit's flash, unchanged) starts the bank its record
names, bank 2 unless chosen otherwise (`con-update boot`, below); after four starts in a row
that do not complete, it starts the other one. Both banks use the same settings.
It keeps its record (the bank, the count of starts) on a small EEPROM chip; `cat
/sys/bus/i2c/devices/0-0057/spare` shows the chip's last 36 bytes (92–127), which the boot
loader does not use, as 72 hex digits. Nothing on the unit writes them.

- **An update** goes to the bank the unit is not running (the web UI's status line shows
  which it started), in three steps:
  1. write that bank's kernel and root filesystem: for bank 2 `doas con-update kernel SHA256
     < uImage` and `doas con-update rootfs SHA256 < rootfs.ext2`, for bank 1 `kernel1` and
     `rootfs1` (from a workstation with the build VM, `tools/slc-push.sh ram`, then `kernel`
     and `rootfs`, writes bank 2);
  2. `doas con-update boot N`, N that bank's number: the next start runs it (it checks that
     the bank holds a kernel for this unit; it does not restart the unit);
  3. `doas reboot`.

  If the new system does not come up, the boot loader starts the old bank again by itself
  after four starts that nothing confirmed. Until the restart, `doas con-update boot` with
  the old bank's number undoes step 2; `bootsel N` at the boot loader's prompt on the
  serial console does the same.
- **Bank 1 is the "last known good" copy**, written only on purpose, once a version has
  proved itself: `tools/slc-push.sh kernel1` and `rootfs1` (or `con-update kernel1|rootfs1`
  on the unit). The partition the system runs from is never written.
- This system's kernel needs the 16 MB kernel partitions of this layout: a unit with the
  stock card layout is converted by writing it a whole card (`tools/make-card.sh` from the
  old card's image, then `tools/card-image-write.sh`), not by an update.
- `tools/make-card.sh` makes a whole card image with this layout from a build and an old
  card's image; `tools/card-image-write.sh` writes it to the card in a USB reader.

## Other SLC models

con-ng is written for the SLC16. From the stock firmware (which is the same for every model)
it also knows the other models' I/O boards: an SLC8 (one 8-port board), an SLC32 (two
16-port boards) and an SLC48 (three). It finds the boards at each start and numbers the
ports on from one board to the next (SLC48: ports 1-48); the web UI and SSH follow. **This is
tested on an SLC16 only.** On another model, check its CF card's layout and boot loader first
(they may differ), keep a copy of its card, and report what `slc-fpga id` and the boot line
`fpga: loaded ...` say.

