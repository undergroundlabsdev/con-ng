<img src="../console/internal/web/static/logo.svg" width="120" alt="con-ng logo: an alien rising out of a bin that wears a terminal prompt">

# con-ng user guide

How to use a console server that runs con-ng: the web UI, SSH to the serial ports, the unit's own
commands, the port logs, the web certificate, updates, restart and shutdown, and how to get back in when
something goes wrong.

**One guide for both makes:**

- **SLC**: the Lantronix SLC and SLB models with the X15 main board (tested on an SLC16; no SLB has been tried);
- **Opengear**: the Opengear IM4200 series (tested on an IM4248-2-DAC-X2).

What is said without a name holds for both. What holds for one make only says so. The table
shows where the two differ most; [features.md](features.md) has the whole list.

| | SLC | Opengear |
|---|---|---|
| first login | `admin` / `admin` | `root` / `default` |
| commands on the unit | an administrator, with `doas` | `root`; there is no `doas` |
| port logs | the log card (section 7) | the internal USB drive (section 11.3); without it, memory. ACM7004-2: a USB drive in one of its sockets (section 7) |
| the unit's own serial console | 9600 baud | 115200 baud |
| way back in | front panel (section 9) | Erase button (section 11.1) |
| where the system is | two banks on the CF card (section 10) | the flash, and a second image on the internal USB drive (section 11) |

Other documents: how to install, for the [SLC](../installer/slc/README.md) and for the
[Opengear](../installer/opengear/README.md) (the ACM7004-2 has [its own guide](../installer/opengear/ACM7004-2.md)); [what is new](release-notes.md); how to install a
[mothership](mothership-install.md); how to build it, in the top-level [README](../README.md).
This guide describes the source it lies beside: a published release may have less, and the
release notes say what.

Names used here are examples: the unit is `con-ng.example.lan`, the administrator `admin` (on a
new Opengear `root`).

**Where the commands go.** Commands that start with `con-` or `doas` are typed **on the unit**: log in with SSH, or at its serial
console. Commands that start with `ssh` are typed **on your PC**, and are the same on Linux, Mac and Windows. Where a command belongs
elsewhere, or differs from one system to the next, the line above it says so. [Where to type the commands](commands-on-your-pc.md) has
the details, such as a SHA-256 sum on each system. On Windows use the Command Prompt, not PowerShell.

## 1. First start

### SLC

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

### Opengear

- **eth0** has the fixed address `192.168.0.1/24` and asks for an address by DHCP as well. **eth1**
  has the fixed address `192.168.250.1/24` and no DHCP. The unit hands out no addresses
  itself unless you set that. So a laptop with a fixed address such as `192.168.0.2/24` on
  eth0's socket always reaches a new unit.
- Open `https://192.168.0.1/` (or the address from DHCP) and log in as `root` with the
  password `default`. You must choose a new password at once.
- Until that is done, `root` cannot log in over SSH or at the serial console. A few
  seconds later both take the new password.
- `root` is the first administrator and stays one. You can make other administrators in **⚙ Users**.
- The unit makes its own certificate at the first start; the browser warns about it until a real one is
  installed (section 8).
- Then prepare the internal USB drive once (section 11.3): the port logs, a second system image and
  copies of the settings go there.

### Both makes

- The unit makes its own SSH host key at the first start. If the file of that key is ever damaged, the unit makes
  a new key: the activity record has an ALERT that says so and where the old file is kept, and your SSH client
  warns that the key has changed.
- The unit asks the time servers you set (**⚙ Settings → Network → DNS and time**, up to 3), else those
  that DHCP offers. With neither, it asks `0.pool.ntp.org`, `1.pool.ntp.org` and `2.pool.ntp.org`.
- The unit's clock, its logs and every time you enter are in UTC. There is no time zone setting.

## 2. The web UI

### The page

- **The top bar**: con-ng and the unit's name; a status line (the bank the unit started,
  its uptime, the board's temperature, memory in use, the log card's free space, or that the port logs are off,
  the power supplies: section 6.4); and the
  buttons (administrators: Activity, Users, Settings). An Opengear has no bank, no log
  card and no temperature there; it says instead which image and which settings run and how the internal USB drive is.
- **Port tiles**: one per serial port, with its name, a status mark (green ● a device is
  there, grey ○ nothing seen, amber ⁄ off, red ✕ failed), a dot for each person attached
  (blue web, violet SSH) and a gear for its settings. Click a tile to open the port.
- **Views**: one port, two side by side, two top and bottom, or four. Open ports stay
  connected while their tab is hidden; the open tabs and the view come back after a reload.
  `/port/N` opens one port in a window of its own.
- **◐ Auto / Light / Dark** (the header): the page's colours; Auto follows the system's.
- **Panels are in tabs.** *Settings → Network*: General, eth0, eth1, Routes, DNS and time,
  Neighbours. *Users*: Users, Passwords, Login servers, Login notice. *Port settings*: Port,
  Access, Log and alerts, and Tags on a unit that is linked to a mothership (section 6.1). *Settings*: a tab for each group, *Network* among them (see below).
  Lists (DNS and time servers, alert texts, login servers) have a
  row each: **+ add**, **↑ ↓** to change the order (the first is tried first), **−** to remove.
- **Password**: change your own. A web session ends after 12 hours unused, and after a day
  in any case. A restart or an update of the unit ends it too.
- **Activity** (administrators) shows the **activity record**: who logged in, was refused, attached, changed what.
- **⚙ Users** (administrators): users and their roles (section 3), the **SSH passwords**
  switch, the **password policy** (section 3.1), and the **login notice** (section 5).

### A terminal

- **👁 Watch** (each terminal, and the pop-out window): while it is on, nothing you type,
  paste or pick from Keys is sent; the terminal has a dashed frame. Click again to type.
- **Pasting** into a terminal sends the text as it was copied, line ends included, all at once
  and without a question: a line that ends in a line end runs on the device. (Where the program on
  the device asks for it, as many shells do, the browser marks the text as pasted, and the
  shell waits for your Enter.)
- **Paste slowly** (Keys ▾, off at first): two lines or more then go a line at a time (300 ms
  apart, adjustable), for a console with no flow control that drops characters. This browser
  remembers the choice, for all its terminals. The header shows the progress; click it (or
  Esc in the pop-out) to stop.
- **Who is on the port** (the "with ..." / "just you" button in a terminal's header): each
  session, web or SSH, and when it last typed; administrators can **Disconnect** one (it
  is told who did, and is not reconnected by itself).
- **How many at once**: up to 8 people on one port. The Opengear, which has 48 MB of memory, takes at most
  4 web terminals and 8 SSH sessions to its ports at once, on all ports together. Short of memory it
  refuses a new session rather than end one.
- **Beside View ▾** (each terminal's header; the pop-out window's footer): a **find** box
  for the scrollback (also Ctrl+Shift+F): the latest match shows as you type, Enter for a
  later one, Shift+Enter for an earlier one, Esc to clear it; **📋** copy on select, a
  switch (highlighted when on: text selected with the mouse goes to the clipboard without
  Ctrl+C; one setting for the browser); **💾** downloads the scrollback as a text file.
- **View ▾**: the text size (kept for each port; the menu stays open, so A− or A+ can be
  pressed several times), the **line ends** (kept for each port, both off unless set) and the **colours**: one scheme for all terminals and, if wanted,
  one for a port of its own (default, green on black, amber on black, white on black,
  black on white, Solarized dark and light, Ocean, Novel). These are kept in the browser.
  *Implicit CR in every LF*: for a device whose lines run down the screen like stairs, such as some
  boot loaders. *Implicit LF in every CR*: for one whose lines overwrite each other; a CR that has its LF
  already gets no second one. Both change only the screen, from that moment on: not what the device gets, nor the port's log.
- **Keys ▾** (each terminal, and the pop-out window), for the keys a browser will not pass
  on and for devices that have gone sideways:
  - *Send a break to the device* (the pop-out window also has a Send break button);
  - *Hang up: drop DTR for a second* (asks first), on serial ports and USB adapters that have the DTR
    line: a device that watches it ends its login. Many consoles, and cables without that wire, take
    no notice;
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
- **Log** (per port): the port's log by day, searchable, when a log card is in (section 7).

### A port's rights, settings and alerts

- **Access per port** (⚙ Users): each user has three port lists.
  - *Ports* (or all ports): use them, as before.
  - *Watch only*: see the device's output and its log, type nothing (web and SSH alike;
    the terminal is locked in Watch, and SSH says "watching only").
  - *Manage*: use the port, and change its settings, disconnect its sessions and find its
    speed. A port manager is not an administrator: network, users and the unit's settings
    stay the administrators'.
  An administrator manages every port.
- **Port settings** (gear, administrators): name, on/off, speed, data bits, parity, stop
  bits, flow control, its log, its SSH listener and TCP port, alert texts. A change applies
  at once; those attached get a notice in their terminal.
- **Speed?** (administrators): tries 9600, 115200, 19200, 38400, 57600, 4800 and 2400, a
  Return at each, about 10 s, and says which reads as text; it asks before saving it as the
  port's speed. The device sees the Returns; the terminal shows garbled text meanwhile
  (not kept in the log).
- **End sessions idle for** (port settings): a session nobody types in for that many
  minutes ends; 0, the default, never. Watching counts as idle: someone following a long
  boot without typing is cut off too.
- **Device type and alerts** (port settings): pick the device type (Cisco IOS/IOS-XE,
  NX-OS, ASA, Juniper, Extreme, Alcatel-Lucent OmniSwitch, Dell/Force10, Arista, Aruba,
  Ruckus/ICX, FortiGate, Palo Alto, MikroTik, Linux, U-Boot/GRUB boards) and *add the
  recommended texts*: those that mean a crash whenever they appear. The others offered
  (boot loader prompts, "it restarted" lines, texts less sure) are one click each; a
  deliberate reload prints some of them too. Up to 16 texts a port.
  An alert puts a red **⚠ N** on the port's tile, its terminal and the page's header until
  someone who manages the port acknowledges it (click the mark: the text, when, the
  port, its log, Acknowledge). Alerts also go to the activity record and syslog.
  Each line that ends and holds a text alerts, the same text at most once a minute; that goes for
  a command you send with the text in its line too, such as `rommon 2 > dir`. A line that does not
  end, such as a boot loader's prompt (`rommon 1 >`, `switch:`, `grub rescue>`) or a crash's last
  words, alerts once the device has sent nothing for 2 seconds, and its end gives no second alert.
  A prompt seen before waits while somebody types on the port, and is told when it still stands
  there a minute after the last key. What you type and have not sent yet is never quoted at such a
  pause, nor is it an alert; a line that the device recalls (Ctrl-P) or ends itself can be quoted,
  with what you typed in it.
- **What happened at an alert** (Incident Snapshots; Settings, *Alerts*, *Snapshots*): when a port, a system or a USB console shows
  one of its alert texts, the unit keeps the 200 lines before it, what comes in the 60 seconds after it, and who was
  connected. It only listens: **nothing is ever sent to the device**. Open one with *Show what happened* in the alert's
  menu, or later, also once the alert is acknowledged, from the list of days in the port's *Log* (for a system
  always there, as its alerts have no mark). While it is recorded,
  *Load again* shows more. Who may read the port's log may read it; who manages the port may delete it.
  - It is on for every port that has alert texts and keeps a log. **A port whose log is off gets none.** The lines, the
    seconds and how many are kept (100) are set for the whole unit.
  - **It can hold passwords that the device echoed, and it is not removed by age**, as the log's days are. It goes when it
    is deleted, when room is needed (the oldest of the port that has the most), when its system or USB console is removed,
    and on the Opengear at a factory reset. On the SLC's log card it stays through a factory reset, as the port logs do;
    `con-logcard format` removes both. It is in no backup of the settings.
  - They are on the log card (an ACM7004-2's log drive) or the internal USB drive, beside the port logs. Without one they are in memory: shorter,
    fewer, and lost at a restart. On an IM4248 none is begun there while memory is short.
  - A busy device can send more than a snapshot has room for. Then its middle is left out, which the text says, and the
    last 8 KiB are always there. The *Snapshots* tab says how far one reaches.
  - A device that keeps alerting gets its first two snapshots of an hour; after that the newest replaces the one before.
- **A port's output to syslog** (SLC and ACM7004-2; port settings, *Log and alerts*; off by default): each whole
  line the device prints is also sent to the syslog server set in ⚙ Settings, Network, General, as
  `con-port[3]: core-sw: ...` (the port's number and name; facility local0). **Plain syslog
  is not encrypted**, and a device's output can hold passwords: use it only where you trust
  the network up to the server. Colours and control characters are left out, a character
  that is not ASCII becomes `?`, and a line is cut after 800 characters. A port may send 20
  lines a second for long (200 at once); lines past that, or that cannot be sent, are dropped
  and never hold up the port. The server is told how many (`[12 lines dropped]`), and the
  port's settings show the total. A prompt without a line end is not sent. The systems
  (section 2.1) do not have this setting.

### Login servers (TACACS+, RADIUS)

This is the tab **⚙ Users → Login servers**.

- **Passwords from a TACACS+ or RADIUS server**: for the web login and SSH (port
  22 and the device ports). The users stay this unit's: their role and ports are set here,
  and a user the unit does not have is refused whatever the server says. The server says
  whether the password is right; its no is final. When no server answers, the unit's own
  passwords work (and the log says so), so the unit is never locked out by a server being
  down. While the console service itself is not running (it starts again by itself within
  seconds), nobody can ask the servers: an SSH password then waits up to 10 s for it and is
  otherwise refused; SSH keys and the serial console, with the unit's own password, still work. SSH keys never ask the server. Up to 3 servers, tried in order; *Test* tries a login
  with the settings in the form before they are saved. Both protocols protect the password
  with MD5 and the shared secret only; use a long secret. **Prefer RADIUS**: its answers must
  carry a Message-Authenticator (the 2024 Blast-RADIUS attack), so they cannot be altered on
  the way. **TACACS+ answers have no such check**: anyone on the network path to the server
  can turn a "no" into a "yes". Use it only on a management network trusted end to end.
  Whoever can cut the unit off from its servers can try the unit's own passwords: keep
  those strong. "No answer" means that every server set was given its whole time; a login
  given up before that, or that the unit had no means to ask about, is refused. SSH ends a
  login after two minutes (the Opengear: 45 seconds), typing and waiting together. `doas` and the serial console's login always use the unit's own passwords.
- **Rights from the login server** (same form; off unless set; not on the Opengear): the server's answer gives a
  user's role and ports in place of those set on the unit, from that login on. The users
  must still exist on the unit.
  - **RADIUS**: one Filter-Id, `con-ng:role=user;use=1-4,7;watch=8;manage=9`. **TACACS+**: the
    service `con-ng` with the attributes `role`, `use`, `watch`, `manage` (`role=user`,
    `use=1-4,7`); the unit asks for them after the login. `role` is `admin` or `user`; without
    it, `user`. Ports are numbers and ranges without spaces, or `all` (the serial ports);
    systems by number (NET-A is 101), USB consoles too (USB-1 is 201). Each key at most once.
  - An answer without them, or with anything not understood, gives **no rights at all**. *Test*
    shows what a user would get and why.
  - **What a server may give is bounded here**: administrators (not, unless set), at most
    watch, use (as set at first) or manage, and on which ports. A change holds at once.
    A server-made administrator has every right in the web UI but no shell and no
    `doas`: those stay with the unit's own administrators, who lose them while the server
    gives them less. That is no barrier, though: whoever manages the users in the web UI
    can make an administrator of the unit's own. Allow it only for a server trusted as such.
  - **Users who keep the rights set here**: at least one administrator, for the day the
    server sends nothing. The last one named can be neither removed nor made an ordinary
    user, and a backup that would leave none is refused. It is their rights that are kept,
    not their logins: the server still decides their passwords, so name one it accepts.
    Should the setting's file be damaged so that no administrator would be left, the unit's
    administrators keep the rights set here.
  - **A setting's file that cannot be used**, or its TLS files, does not switch the check off:
    what was last read holds. After a restart there is nothing: with a damaged file the unit's own passwords
    count until you set it again (the log says so); with one that cannot be read at all no
    password is taken in the web UI or over SSH. The ways in are then an SSH key, the
    unit's own serial console, or a factory reset. On the Opengear root can log in there
    too, once its factory password has been changed.
  - **A server whose certificate has expired** counts as one that does not answer: the next
    server is asked, and with none left the unit's own password decides.
  - **Until a user's next login with a password** the rights set here still hold, and so
    they do after a login while no server answers. **An older con-ng release does not know
    this setting** and goes by the rights set here for everyone. So give each user on the
    unit no more than that user may have without the server, and update both banks before
    switching it on: a unit that falls back to its other bank runs that release. When the
    setting is found off (an older release saved the form without it), the rights the
    servers gave are dropped, and the activity record says so.
    **An older release cannot read a rule that names a USB console, or that names no port at all**
    (`none`: what a restore can leave of a rule that named only systems or USB consoles). It takes the
    whole setting for damaged: the outside check is off there, the unit's own passwords count, and every user
    has the rights set here. Both banks read the same file. So before you start an older release, set
    the ports to serial ports or systems only, at least one.
  - A login with the unit's own password (no server answered) has the unit's own rights
    again: so an administrator locked out by a wrong server setting can take the unit off
    the network from the server and log in. SSH keys do not ask the server: a user who
    logs in with a key has the rights of the last login by password.
  - RADIUS needs the Message-Authenticator for this. **Classic TACACS+ answers can be altered
    on the way**, rights included: use TLS.
  - *⚙ Users* shows the rights a server gave beside the unit's own. They are not in a backup.
- **The wait set in the form** is for each server, for connecting and answering together. This
  unit's own work for a TLS handshake comes on top and may take seconds: *Test* shows how long.
- **Locked out** by a login server that answers wrongly or not at all: at the serial console,
  `con-users login-servers off` goes back to the unit's own passwords.
- **On the Opengear** the login servers share 15 s, of which 1.5 s are kept for each server
  still to come, so that one that hangs does not take the time of those behind it. If the
  last server might not get its turn because of the handshakes, the form says so after a
  test, when you save and when you open it: set a shorter wait, or fewer servers. Each
  address logs in once at a time.
- **LDAP and Active Directory** are off until an administrator sets them up (an image can also be built without
  them). On the Opengear IM4200, which has 48 MB of memory, they take about 215 KB all the
  time for 10 people whose SSH keys come from the directory, and more for a few seconds at each login with
  a password: about 1.2 MB, or 2.5 MB when two people log in at the same time. Built in but switched off, they
  take about 105 KB.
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

### Settings

**⚙ Settings** (administrators) is one panel with a tab for each group:

| tab | what is there | described in |
|---|---|---|
| Network | host name, addresses, routes, DNS and time, neighbours | below |
| Systems | devices that the unit reaches over the network | section 2.1 |
| USB consoles | USB serial adapters (units with USB) | section 2.2 |
| Recovery (TFTP) | files that other devices load from the unit | section 7.1 |
| Alerts | snapshots; SNMP traps (SLC) | *A port's rights, settings and alerts*; below |
| Mothership | join and leave, what mothership may do, its people | sections 6.1 and 6.5 |
| Crypto | the algorithms of the web UI and of SSH | below |
| Backup | download, restore, copies on a server | below, section 9.1 |
| Update | a new con-ng, and back to the former one | section 10 (SLC), section 11.2 (Opengear) |
| UPS | UPSes over the network, the safe shutdown | section 9.2.1 |
| Restart and reset | restart, shut down; what the front panel or the Erase button may do | sections 9, 9.2 and 11.1 |

### Settings: Network

What is set here is applied **with rollback**: a change holds at once and is undone after the rollback time
unless you press **Confirm** from wherever the unit can then be reached. A change that cuts you off therefore
undoes itself. The rollback time is in the General tab: 2, 4, 6, 8 or 10 minutes (2 unless set). A change is on
trial for the time in the settings already confirmed; a new time applies from the next change on.
What cannot cut you off is **kept at once**, with nothing to confirm: the host name, the rollback time, the time
servers, the syslog server, and whether LLDP and CDP are sent, with the version. Changed together with anything else,
the whole change waits for Confirm; and while another change waits for it, they are refused.

- **The unit**: host name; DNS, NTP and syslog servers.
- **Each socket** (eth0, eth1): DHCP, a fixed address with a gateway, or off (the Opengear also *DHCP and a fixed
  address*, both at once); IPv6.
- **Accept IPv6 router advertisements** (each socket; on for eth0, off for eth1 unless changed): off on a socket where
  you plug in a laptop that shares its connection, so that the unit does not route through it. Off, the socket takes
  no address and no route from advertisements: it has its link-local address, and the fixed one if set; "automatic"
  IPv6 then cannot be chosen. A network saved by an earlier version takes these defaults, except that a socket whose
  IPv6 was set to "automatic" keeps accepting them.
- **eth1 as an emergency management port**: with a fixed address (such as `192.168.250.1/24`) and **DHCP server
  from/to** filled in (such as `192.168.250.100` to `192.168.250.199`, at most 254 addresses, inside that network),
  the unit gives a laptop plugged into eth1 an address for an hour at a time. It is off unless set, and never on
  eth0. It hands out no gateway and no DNS server, so the laptop keeps its own way to the Internet and nothing goes
  through the unit: open `https://` and eth1's address. Leave it off where eth1 is on a network that has a DHCP
  server already: the two would answer each other's clients. Its leases are in the system log, and forgotten at a
  restart. A con-ng from before this setting runs with every other network setting and without the DHCP server; a
  network change made there drops it from the settings.
- **Ethernet bonding** (ACM7004-2 only; General tab, or `con-net bond off|failover|lacp`; off unless set): eth0 and eth1 work as
  one, with eth0's settings, so the unit keeps its network when a cable, a switch port or a switch fails.
  - **Failover** needs nothing of the switch, and the two cables may go to two switches. Both must lead to the same network and the same
    router: eth1 is used only while the gateway known from eth0 answers there.
  - **LACP (LAG)** needs an LACP group of the two ports on the switch. In this order: set it here, then make the group, then confirm. The
    switch must let a port of the group work alone ("no lacp suspend-individual", "LACP fallback" or "individual"); if it cannot, use
    Failover. A static group without LACP cuts the unit off.
  - **eth1 is no longer an emergency port** then: its address and its DHCP server are not used until the bond is taken apart.
  - The network is away for about a minute at the change. It is on trial for at least 4 minutes (LACP: 6) and then undone, as any change.
    Meanwhile the unit tries both cables. If one of them did not answer, *Confirm* asks once more (`con-net confirm one-socket`): that is how
    to keep a bond with one cable only.
  - `con-net show` and the page say which socket is used, and what was found at each. A socket that loses its link is an alert.
  - **An older con-ng, and Opengear's own system, do not know it** and use eth0 alone. `con-update boot` and `factory` then ask for a second
    yes (`one-socket` behind the command): with LACP the switch may block a plain port.
- **Routes**: up to 16 static routes, IPv4 and IPv6: a network (`198.51.100.0/24`,
  `2001:db8:1::/48`), the gateway that leads there, and the socket the gateway is on. The default
  route is not one of them: it is the socket's gateway. (Two halves, `0.0.0.0/1` and `128.0.0.0/1`,
  are taken, and then stand in for the default route.) A gateway must be in the socket's own network
  where that is fixed, or, for IPv6, a link-local address (`fe80::1`); where DHCP gives the address, it
  only has to be an address, and a route that cannot be set (the gateway is not in the network the
  lease gave) is said once in the log and tried again when the network changes, and every minute.
  A route to the network a socket is on itself, or into it, is never in force: with DHCP that shows only
  once the lease is there, so the page and `con-net` say it when you save, and the log when it happens.
  Where the DHCP server gives routes too, one it gives for the same network goes before yours, and the log
  says that yours could not be set. A route changes nothing on the sockets themselves, and is undone like
  any network change when it is not confirmed. A con-ng from before this setting runs without the
  routes; a network change made there drops them.
- **Neighbours**: two things, listening and sending. They are part of the network settings, and in the backup.
  - **Listening** (units with 128 MB of memory or more): the switches and other devices that announce themselves on
    eth0 and eth1 by **LLDP** or **CDP**: name, port, model, addresses, VLAN, and how long ago. It answers "which
    switch port is this unit on?". The unit listens on both sockets unless you untick **Listen**, and listening sends
    nothing. Each device goes from the list when the time it gave itself is over (usually 2 to 3 minutes). Neither
    protocol proves who sent it: anyone on that segment can claim any name. The unit only shows what it heard, and
    does nothing with it. Administrators alone see it, and a mothership is not told.
  - **Sending**: **Send LLDP** and **Send CDP**, for each socket, make the unit announce itself to everyone on that
    segment (LLDP every 30 seconds, CDP every 60). Both are off unless set: it puts the unit on the switch's
    neighbour list, and tells anyone listening that a console server is there. All that a frame says: the host name;
    the model; the software's name, `con-ng`; that the unit is an end device, no switch or router; and of the socket
    it leaves by the name, the MAC address and the first IPv4 and IPv6 address, if it has one. The other socket's
    addresses are never told, so a socket without an address announces none. **Send the exact software version too** is
    a further choice, for audits. When you turn sending off, switch a socket off, or restart or shut the unit down,
    the unit says so, and the switch forgets it at once.
  - **With less than 128 MB of memory** (the Opengear IM4200, and any SLC that has less) the unit has too little
    memory to listen: it only sends, every 60 seconds by both, and the tab has no **Listen**. The switch keeps the
    unit in its list for 4 minutes after the last LLDP frame (3 after CDP's), so a lost frame or two do not matter.
    What a restored backup says about listening is kept, and changes nothing there.
  - **On the IM4200** the fixed address, 192.168.0.1 unless changed, is told only while DHCP gives the socket no
    other. Nothing is sent while an image is written to the flash.

### Settings: Crypto

Which algorithms the unit offers, a checkbox each. **PQ** marks the post-quantum ones (hybrids with a classic
algorithm, so no weaker than it).

- **Web UI**: TLS 1.3 (TLS 1.2 as an option, off); the key exchange groups
  SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768 (post-quantum; browsers offer the
  last), P-384, P-256, P-521; and the ciphers AES-256-GCM and AES-128-GCM, both on. With both
  on the unit takes AES-256 if the browser has it (for the unit's kind of certificate, on TLS 1.2).
  A cipher turned off is neither offered nor taken, on TLS 1.3 and 1.2; one must stay
  on. For what an audit may ask, see section 8.
- **SSH** (port 22 and the device ports): key exchange mlkem768x25519-sha256 and
  sntrup761x25519-sha512@openssh.com (post-quantum), curve25519-sha256; ciphers AES-256/192/128-CTR;
  MACs HMAC-SHA2-512/256, UMAC-128. On as it comes: mlkem768x25519-sha256, curve25519-sha256,
  AES-256-CTR and HMAC-SHA2-256. The host key is Ed25519.
- *Post-quantum only* takes every classic key exchange out; *The defaults* puts back
  post-quantum first with the classic ones as a fallback. The panel says who a choice
  would shut out before it is saved, and the unit refuses a choice with
  which the browser making it could not connect again (it goes by what that browser
  offers). Locked out anyway: `con-crypto default` on the serial console puts the defaults
  back, waits until the web UI and SSH have taken them (some seconds) and ends with an error
  and the reason if they have not; `con-crypto show` shows the choice. It
  is part of a settings backup. In a backup from a version without the ciphers' setting both
  are on. **A version without it ignores it**: after starting the other bank with an older
  con-ng, or restoring the backup there, AES-128 is offered again.

### Settings: Backup

- **Download a backup** of the settings: users with their password hashes and keys, ports, network, login notice,
  the web certificate and its key. Keep it safe.
- **Restore a backup**: checked whole first; the service then starts again with those settings, and network settings
  in it are applied with rollback (confirm within the rollback time). Users who are not in the backup are gone, with
  their rights. What was left out, and whether the backup is from another unit, is said after the restore and in the
  activity record. Check afterwards who has access.
- **The defined systems and the USB consoles are restored only if you say so**, for each *Settings* and *Access
  rights* apart, all off at first. Leave them off unless you need them: they bring back old settings and old access
  rights, and if another device has been connected under the same number since the backup, people could reach one
  they should not. A right goes only to the device it was given for (a system: the same address and SSH port, and the
  same accepted host key where both have one; a USB console: the same adapter, and one without a serial number only
  from this unit's own backup): with *Settings* alone, a number that gets another device is the administrators'
  only; with *Access rights* alone, such a number keeps the rights it has. The log of a number that gets another
  device is set aside. The numbers of both in the login servers' rule (*On the ports*, *Login servers* above) follow
  the same choice.
- **Copies on the log card** (SLC): with a log card in, a copy is also kept on it whenever the settings change (the
  newest 20): `doas con-settings list`, `backup`, `restore FILE` (with `systems-settings`, `systems-rights`,
  `usb-settings`, `usb-rights` after it for what else is wanted; the service is stopped while it writes, and starts
  again by itself). The ACM7004-2 does the same on its log drive (section 7); the IM4200 keeps copies on its
  internal USB drive (section 11.3).
- **Copies on a server**: the same backup sent off the unit, on a schedule or on demand (section 9.1).
- **An older con-ng refuses** a backup from a unit whose SNMP traps (`snmp.json`) or USB consoles
  (`usb-consoles.json`) were ever set, or that holds systems (section 2.1), a login servers' rule that it cannot read
  (*Login servers* above), or a secret encrypted with the master key (section 9.3).
- **A card copied whole to a second SLC**: a unit is told by a random number on its card. The copy takes it along,
  and the two then count as one unit. A factory reset of one gives it a new number.
- **Front panel** (SLC; in ⚙ Settings, *Restart and reset*): three checkboxes, all on by default, saved as soon as one is changed and recorded in the
  activity record: factory reset, reset users and restart at the front panel (section 9; `doas con-panel` sets the
  same). The Opengear has the first only, for its Erase button (section 11.1). They are part of the backup, and a
  factory reset turns them on again.
- **Serial port 1 as the unit's own console** (Opengear ACM7004-2 only; same tab, or `doas con-port1 console`): off by
  default. On, port 1 has a login prompt at 115200 8N1 from the next restart on, and is no device port: the web page, SSH
  and `con-attach` say so. **A device wired to port 1 gets that prompt as typed input: take it off first.**
  Administrators log in there with their own password, root does not. The kernel's messages do not go there, nor does the
  line that says when it is safe to unplug. Turning it off takes effect at the next restart too. It is in the backup, but a
  backup of another unit, or of before a factory reset, never turns it on; a factory reset turns it off.

### Settings: Alerts, SNMP traps (SLC)

These tell a monitoring system of the unit's events: a start, the link to the
mothership, a refused login, port and unit alerts, the log card, the temperature. Off
unless set. The unit only sends: it has no SNMP agent and nothing listens. SNMPv3 only,
with authentication (HMAC-384-SHA-512) and privacy (AES-256); no v1 or v2c. Up to three
receivers. A receiver needs the user, both passwords and the **engine ID** the tab shows;
for net-snmp's `snmptrapd` (built with AES-256):
`createUser -e 0xENGINEID con-ng SHA-512 "AUTHPASSWORD" AES-256 "PRIVPASSWORD"` and
`authUser log con-ng priv`. The traps are standard ones: coldStart, warmStart,
authenticationFailure, and syslogMsgNotification (SYSLOG-MSG-MIB) for the rest, each
with its text. A port alert's trap holds the line that raised it. 20 may go at once and
then one a second (refused logins have the same again of their own, so that they cannot
crowd out an alert); a trap says how many were dropped. The unit keeps keys made from the
passwords, not the passwords, and they are not in a settings backup: after a restore on
another unit, or a factory reset, give the passwords again (a factory reset also makes a
new engine ID).

### The browser, the login and scripts

- **What the browser needs**: JavaScript, and leave to keep cookies and site data for the unit's address. The
  login page says so if it has not. A private window works, with a login of its own. Reload, Back, several tabs,
  and bookmarks of the unit or of one port (`/port/3`) work as on any site. Download a backup by clicking its link;
  "Save link as" does not fetch the file; a tab opened with the middle button asks first. So does the address of a file that another page has sent you to:
  take a file only if you asked for it.
- **A login belongs to the unit's own pages.** Browsers send the login's cookie to every port of the unit's name or address,
  so also to a device that is reached there on another port. The cookie alone therefore opens nothing: con-ng's pages
  prove each login with a second secret, which the browser gives to no other port. *Activity* says it if
  somebody tries: `the login cookie of NAME came without its key, from ADDRESS: refused`. If you see that line, look at which device pages were open.
  Two things a hostile device can still do:
  - **Show a copy of con-ng's login page** on its own port. con-ng asks for its password only at the address
    *without* a port number. Set your password manager to match the whole address, with the port, where it has such a setting.
  - **Be a nuisance**: it can log you out, or keep you from logging in, by the cookies it sets. The unit is not broken then: see
    section 9.4.
- **Scripts** that use the web UI's interface: log in with `POST /login` (`name`, `password`, and the header `Origin: https://ADDRESS`), keep the cookie and
  the header `X-Con-Ng-Key` of the answer, and send both with every request. The cookie alone gets `401`.

### 2.1 Systems (devices on the network)

A **system** is a device the unit reaches over the network instead of a serial line: a router
or a switch on the management network, often one so old that today's SSH clients refuse it. It
is defined once on the unit (its address, the protocol, and for SSH the account to log in
with, its password or a key, and the old algorithms it needs) and is then used as a port is.

- **NET-A to NET-P**: up to 16 systems, each with a label of its own (NET-A is the first). Its
  tile follows the serial ports' tiles, with NET-A where a port has its number; it opens in
  the web terminal, and `con-attach NET-A` opens it on the unit. A system and a serial port
  may have the same name (a device's console and its SSH session).
- **One shared session**, as on a serial port: the unit connects when the first person
  opens the system, and everyone on it sees the same session (up to 8 people). The
  connection ends 60 seconds after the last person leaves. If the system ends it, or the
  login fails, the people on it see why, in the unit's words: `[connection closed: the
  login was refused]`, `no answer from the system`, `the session ended`, `the connection
  was lost`, `the system and the unit share no cipher` and the like (the SSH client's own
  message is in the activity record). Break and *Speed?* do not apply. At most 8 systems are open at once
  (4 on the Opengear, which has less memory; it also refuses to open one, and says so, while it is
  short of memory, so that the serial ports are never at risk).
- **By Telnet**, for a device that has no SSH: **not encrypted**. Only the stretch from con-ng to
  the device is Telnet; from you to con-ng it is encrypted as ever (HTTPS or SSH). But whatever
  is typed, passwords too, can be read on the network between con-ng and the device. An
  administrator chooses it for each system, the activity record says so, the tile is marked
  *Telnet*, and the terminal says it to everyone on the system each time the connection is
  opened, and to each who opens it later. People log in by hand: con-ng
  saves no user name, password or key for it, and there is no host key that would show that the
  device is the right one. *Break* works, if the device knows Telnet's break. con-ng tells the
  device its terminal type (xterm) and window size (80 x 24), and nothing about the unit or
  the person. The rest is as for SSH: one shared session, the log, alerts, idle time and rights.
  A device with both SSH and Telnet can be two systems, each with its own rights. An image
  for a unit with too little memory can be built without Telnet; the form then says so and does not offer it.
- **Web pages, TLS and TCP through a port of the unit** (only in an image built with it; without, the form does not offer
  it). For a device whose web page today's browsers refuse, or that you do not reach from where you are. con-ng ends your TLS on a TCP port
  of its own, connects to the device its way, and passes the bytes. It does not look at them and changes nothing in them.
  - *Web page*: the address is con-ng's own name with another port. The administrator chooses a **pop-out link** (a click on
    the tile opens the page in a new tab; con-ng chooses the port), a **passthrough port** (the administrator chooses the port;
    the line above the tiles shows the address, to copy) or both. *Other* (TLS, old SSL/TLS, TCP): a passthrough port, for your own program, which speaks TLS with con-ng.
  - *Old SSL/TLS* and *not encrypted* are marked on the tile. From you to con-ng it is always modern TLS; between con-ng and the device others
    on that network may read and change what passes. Keep such devices on a network of their own.
  - **Who gets in**: nothing listens until somebody with the right *use* opens the system. Then the port lets in the address that person came from,
    until its time is over (*Open for*, an hour if nothing is set), the person logs out, closes it, or loses the right. **Everybody at that address gets in with you**: behind one
    router (NAT) or on one shared computer that is more than you, and the device's own login is then all that stops them. A connection from another
    address is refused, and con-ng asks you if it was yours (a browser may use IPv6 for one and IPv4 for the other).
  - **The automatic restart waits for you**: each open system counts as a person at work, with a connection or without, as those on device ports do
    (section 10, *When is a start good?*): an hour at most in one start.
  - **The link's address** (`/open/103`) can be kept as a bookmark. Opened that way it asks for one more click, since any page could send your browser there.
  - **The device's certificate**: an administrator looks at it once (*First connection*) and accepts it. If the device shows another one later, nothing
    passes until an administrator has looked again: it may be a new certificate, or somebody in between.
  - **What does not work**: a page that sends the browser to an address with the device's own name or number in it leaves con-ng, and does not arrive. Nor does a
    page that needs another port of the device: define a second system for it. A device that insists on its own name in the address refuses.
  - **Cookies**: browsers do not tell ports apart. A device that is open can see the login cookies of other devices open in the same browser, and two devices of
    one kind can log each other out. con-ng's own login is of no use to them. Use a private window for a device you do not trust.
    The ports have con-ng's own name and certificate: somebody between you and the unit who also controls an open device could turn your connection with
    con-ng to that device's port, and your browser would not notice. So do not open a device you do not trust over a network you do not trust.
  - Your firewall must let the port through to the unit. At most 8 such systems are open at once, 32 connections in all, 16 for one system; the last 8 are kept for people who have fewer than 12.
    The Opengear IM4248 has little memory: there 2 such systems are open at once, 12 connections in all, 8 for one system, and nothing more is
    opened while less than 6 MB of memory is free.
- **Trying again**: each connection is one real login with the saved password or key, and
  many devices lock an account after a few refused logins. So after a **refused login**
  the unit tries nothing more on that system, whatever is typed and whoever opens it: the
  people on it are told `[the login was refused: an administrator tests the connection in
  Settings › Systems]`, and its tile's tooltip and the Systems list say *login refused*
  (with the time). It tries again once its password is set or cleared, its key or the key
  under that name changes, its address, SSH port or user name changes, an administrator's
  *Test connection* logs in (each click is one attempt), or the console service starts
  again (one attempt; refused, it holds again). Some devices hang up on a wrong password in
  place of saying so: a connection that ends after the unit gave the password and before the
  login was done stops it in the same way, and the people are told that the login was
  refused, *or the connection was lost just after the password was given*. After **other
  failures** (no answer, the connection lost) typing or opening it again tries again, but no sooner than 5 seconds,
  then 15 seconds, 60 seconds and then 5 minutes after the last of the failures in a row
  (the people are told how long is left); a connection that works starts the count again.
- **Access**: a user given *all ports* does not get the systems. Each user is given each
  system separately in **⚙ Users** (*watch*, *use* or *manage*; *manage* lets them
  disconnect its sessions, nothing more). Administrators have every system. A user not
  given a system sees no sign of it: the unit answers as for a label with no system.
- **⚙ Settings → Systems** (administrators):
  - **Keys**: SSH keys for logging in to systems. *Add key* makes one on the unit (ECDSA
    P-384, the default; ECDSA P-521; RSA 4096, 3072, or RSA 2048 for older devices): an
    ECDSA key in a few seconds, an RSA key in up to several minutes (*Cancel* stops it); or
    takes one pasted (PEM, without a passphrase). *Show public key* gives the line to put
    on the device (its `authorized_keys`, or the device's own command), to copy as one line,
    in wrapped lines (for a device that cuts off a long pasted line) or as an SSH2 block. The private half
    never leaves the unit: it is not shown, downloaded or put in a backup. A key a system
    uses cannot be removed.
  - **The list** shows each system's port, name, protocol, how it opens (*Opens as*) and state; the login and
    the host key are in the state's tooltip. The *Keys* above it are shut until you click them.
  - **Adding a system**: *Add system*, then from the top: its port (NET-A to NET-P), name and
    address (IP address or host name); the **protocol**, SSH or Telnet (not encrypted), and its
    TCP port (22 or 23 unless changed); the connection (below); under **Opens as**, beside
    *HTML5 terminal in con-ng*, which is always there, *Port on this unit*, a TCP port of the unit for your own
    SSH program (empty: none; with Telnet too it is SSH up to con-ng, with con-ng's own login).
    The rest is in tabs, and *Save* saves them all, the hidden ones too:
    - **Login**: user name, password (write-only: the page says only whether one is saved)
      and/or the key to log in with, and the idle time.
    - **Log and alerts**: as for a port, with *Read the log*. A line holding one of the **alert texts** is recorded
      in the activity record and the unit's log, and reaches what the unit forwards those to (its
      syslog server); unlike a serial port's alerts, it puts no mark on the system's tile.
    - **Host key**: the accepted key.
    - **Algorithms**: the host key types to allow, key exchange, ciphers and MACs. Nothing ticked means the client's strong
      defaults; the ones marked *legacy (insecure)* are for a device that offers nothing better
      (among them `diffie-hellman-group-exchange-sha256`, which with this client may use a
      1024-bit group). With such a choice the tab says so (*1 legacy*). Whatever is offered, the
      client offers the strongest first, so the strongest the device shares is used.

    With Telnet there is no connection test and there are no tabs for host keys and algorithms.
    Changing a system from SSH to Telnet deletes its password, choice of key, accepted host key
    and algorithms, and **everybody who may use it keeps that right**, now unencrypted; the form
    says so before you save.
  - **Removing one**: *Remove* ends its sessions, deletes its saved password, and sets
    its log aside in the log storage (a folder `port-101.removed-DATE-TIME`, for an
    administrator to keep or delete): a system defined later with the same label starts
    with no log. If the log storage cannot take that (read-only, or no log card in), the
    label's log is shown to nobody until an administrator moves or deletes the folder
    `port-101` there (or the unit sets it aside at a later start). Should the unit's list of
    such logs be damaged, it sets aside the logs of **all** systems at its next start (of all
    USB consoles, if it is theirs) and says so in the activity record: nothing is lost, and
    nobody sees a log that may not be theirs.
  - **First connection** (under the protocol, SSH only): the button saves the form first, if
    there are changes, and says that it does. The unit asks the system
    what it offers and, where the defaults do not match, ticks the strongest choice the
    system shares (saved; legacy ones marked), fetches the system's host key and shows its
    type and fingerprint. Compare the fingerprint with the device's own (`show ip ssh` or
    the like) and click *Accept this key and test the login*: the unit then logs in once
    and says whether it worked. No password or key is sent to a system before its key is
    accepted (fetching the key is one login attempt with the user name only).
  - **Test connection** (once a key is accepted): the same, to check a system or to take a
    new host key. The key is fetched as a session would see it (the accepted key's kind
    only); if the system no longer offers that kind of key, the page says so. If the system
    now offers other algorithms, the page shows the changes and asks before applying them.
- **A changed host key**: the unit refuses to connect, sends no password, and tells the
  people on the system `[the system's host key has changed: an administrator looks at
  the new key in Settings › Systems, Test connection]`; the activity record has it, and the list of
  the systems says *host key changed*. If the new key is of another type than the accepted
  one, that is added: `(its type too: it now offers ssh-ed25519)`. Accept the new key with *Test connection* only if
  you know why it changed (a device replaced or reinstalled).
- **Backups and resets**: a settings backup holds the systems and the keys' public halves,
  never a saved password or a private key. A restore leaves the unit's systems, their passwords, their logs and who may
  use them as they are, unless their settings or access rights are chosen (section 2, *Backup*). With the settings it keeps a system's saved password only
  for the same address, SSH port, user name and accepted host key; otherwise the password
  is deleted (the activity record says so) and the system's state is
  *no login saved* until its password is entered again or its key is made or pasted again.
  *Login cannot be read* means that this unit's master key does not open the saved password or key: enter it again. A
  full factory reset removes the systems, their passwords and the keys. An older con-ng
  release (on the other bank) refuses to restore a backup that holds systems. One that has
  systems but not yet Telnet lists a Telnet system as an SSH one with the user name
  `telnet(no-login)` and no accepted host key: it does not connect there. Leave it as it is; it is
  a Telnet system again in this version, unless somebody gave it another user name meanwhile.
- **When the systems cannot be used**: a damaged systems file, or a folder of the service's
  it cannot use for them, never stops the serial ports. The unit then runs without
  systems, raises an alert (`the defined systems could not be loaded` or `… could not be
  started`, the reason in the unit's log), and refuses changes to them until the service
  starts with them again. A system whose SSH listener would take a serial port's TCP port
  (after a restore) gets no listener; the serial port keeps it.
- **Mothership**: a mothership is told nothing of the systems until an administrator sets *Network →
  Mothership*, *This unit's defined systems, seen from mothership*, on this unit (section 6.1). Passwords and
  keys never leave the unit, whatever is set there.

### 2.2 USB consoles (USB serial adapters)

On the SLC models with USB (49-97) and on the Opengear, a device's own USB console port, or a
USB serial cable, can be plugged into the unit and is then used as a port. Up to 16 are
remembered, **USB-1 to USB-16**. The other SLC models have no USB: nothing of this shows there.

- **What works**: Cisco's USB console (and others of the standard kind, CDC-ACM), and adapters
  with a CP210x, FTDI, Prolific or CH340/CH341 chip. A USB hub may be between. Any other USB
  device is ignored.
- **RJ45 is better where there is one.** A USB console that gets its power from the device
  goes away with it: when the device loses power or restarts, the port can go too, and its
  first boot messages can be missed.
- **A new adapter is closed until an administrator sets it up**: it shows as a *new* tile
  among the USB consoles, and in **⚙ Settings → USB consoles**. Until then nobody can open it,
  nothing is logged and there is no SSH to it. Choose *set up as a new port* (it gets the lowest free number;
  a name can be given), or *use the settings of USB-n (unplugged)* for an adapter that takes
  the place of another: it gets that port's name, settings, rights and log.
- **Then it is a port like the others**: web terminal, log, alerts, *Speed?*, break, hang-up (not on a device's own USB console, such as Cisco's), and SSH on TCP
  port 3200 + n (USB-1 is 3201; it can be changed; off at first if another port has that
  number). It starts at 9600 8N1 without flow control. `con-attach USB-1` opens it on the unit.
  Not every adapter's driver takes every speed: a setting it refuses is not saved, and
  the page says why. Some ignore RTS/CTS flow control without saying so (Cisco's USB console).
- **Users** are given USB consoles one by one, as the systems are: *all* ports are the serial
  ports only.
- **Unplugged**, the port stays, shown as *unplugged*, with all it has, also when the unit
  restarts. An open terminal says so and goes on when the adapter is back.
- **Which adapter is which port**: by its USB serial number, in any socket, where it has a
  usable one. Many cheap adapters have none, or all the same one: those are *recognized by
  socket*, so always plug them into the same one. The page says which it is.
- **The name belongs to the adapter, not to the device behind it.** With a cable, the
  name, the users' rights and the log go with the cable to whatever it is plugged into next.
- **Forget** (the same page; unplugged or turned off ports only) removes the port's settings and
  everybody's rights to it. Its log is set aside in the log storage as `port-201.removed-...`. Nothing is
  forgotten by itself; with 16 remembered, forget one before a new one can be set up.
- **An adapter that comes and goes** more than 4 times in a minute is opened only once it has
  stayed 30 seconds.
- **Backup and restore**: a settings backup has them, with who may use them, but a restore leaves the unit's as they are unless you
  choose otherwise (section 2, *Backup*): with a cable, another device may be behind the same adapter by now. After restoring them, check which adapter
  is plugged in where. A factory reset removes them all; a reset of the users, everybody's rights to them.
- **What this does not protect against**: a USB serial number can be forged. Whoever can plug something
  into the unit can pretend to be a known adapter, and see what is typed on that port. Keep
  the unit's USB sockets where you keep its serial ports: behind a locked door.
- **Mothership** is told nothing of USB consoles unless you allow it (section 6.1, *USB consoles on mothership*).

### 2.3 Screens (VNC and Remote Desktop)

A system can have a screen in place of a terminal: a machine with a VNC server, or a Windows with Remote
Desktop (RDP). Its picture is in
the web UI, and the keyboard and the mouse go to it. This needs a unit whose software has the viewer;
without it the choice is not offered. The SLC's image has VNC and Remote Desktop.

- **Set it up** in ⚙ Settings › Systems: Protocol "VNC", the address and the port (5900 if you
  give none). A system with a screen has no log of its output, no alerts and no SSH way.
- **First connection.** Nothing is accepted for a new device. In the system's settings an administrator presses
  *First connection*, and con-ng asks the device which logins it offers; no password is sent. The best one is proposed, and the page says in
  words what is weak about each. If the device has a certificate, compare its SHA-384 with the one
  at the device, then press Accept. con-ng never takes a weaker login than the one accepted.
- **A changed certificate**: the unit refuses to connect, for everybody, sends no password, and says so on the
  screen's page: *The device's certificate has changed*. The activity record and an alert have it. There is no
  question there. An administrator can look at the device again in Settings, Systems, compare the new certificate and
  accept it: only if you know why it changed (a device replaced or reinstalled). From then on the saved password goes on
  being used. The record says who accepted what.
- **Another login** is accepted in the same way. The form names the old one and the new one, and says if the new one is
  weaker. The saved password goes on being used with it; only where con-ng saves none for the new login it is removed, and the form
  says so before you accept.
- **The login goes to the device** and is not kept, unless an administrator saves the password with the system.
  One kind cannot be saved: a user name and password over an encrypted login without a certificate, as
  somebody who pretends to be the device would get them. **A VNC password has at most 8 characters**: use one
  that is used nowhere else.
- **"Too many security failures"** comes from the device: some VNC servers shut out for a while whoever came several
  times without a finished login, and a look at First connection counts as one. Wait a minute.
- **Rights:** watch sees the picture only, and the unit itself drops the keys and the mouse. Use may type.
  Manage may also accept another certificate and use the power buttons, if the device has them.
- **Who else is there** is in the bar. One person can have two screens open. If no place is
  free, the page shows who has them; an administrator can end one.
- **After the idle time** the screen ends, with a question a while before. Nothing on the device is lost, but
  whoever comes next finds its desktop as it was left: log out there.
- **Slow typing:** beside something that moves, such as a film, keys can show late, as the unit shares its time
  between the screens and the ports, and the ports go first. With several screens moving at once pictures come seldom (measured
  on the SLC16: four at once, one change in 2 to 10 seconds each), and the serial ports lose nothing.
- **Keys of the browser** (Ctrl+W, Ctrl+T, F11) stay with the browser. Full screen gives more of them to the device in
  some browsers; there is a button for Ctrl+Alt+Del, and the virtual keyboard has the rest.
- **Keyboard** (the button in the bar) opens an American keyboard below the picture, for a phone or a tablet, and for
  keys that your own computer keeps for itself, such as Alt+F4 or Windows+R. Press the button again to close it.
  - **Ctrl, Alt, AltGr, Shift and Win**: press one once and it counts for the next key only; twice, and it stays down until you
    press it a third time. For Alt+F4 press Alt, then F4. For the Start menu press Win three times.
  - A key that you hold comes again and again, as on a real keyboard.
  - Your own keyboard goes on working beside it.
  - It rests while a text is being pasted. People who may only watch have no such button.
- **How large the device's desktop may be**: 8192 x 4320 points in all, in whatever shape. One 8K monitor, four 4K
  monitors or two 5K monitors fit; three 5K monitors, or an 8K monitor and another one, do not. The screen
  is then ended.
- **Paste** (the button in the bar) types the text that you copied on your own computer into the screen, as if you typed
  it yourself. So it works at a login prompt too. Click first into the field at the device where the text belongs.
  - It goes in exactly as you copied it, without a question: every line end is Enter, a tab is Tab.
  - The browser may ask whether con-ng may read what you copied. If it does not give the text, a box opens: paste it there and
    press *Type it*.
  - About 60 characters go in a second. The button shows how far it is; press it again, or Esc, to stop. What was
    typed until then stays. Your own keys are not sent meanwhile. If the screen closes, it ends too.
    Keep the tab in front: browsers slow down hidden ones.
  - A character for which there is no key (control characters) cannot be sent; the page says how many there were. A VNC server
    may also not know a letter, such as one of another script, and leave it out: con-ng cannot see that.
  - The text is not kept, and no log has it. People who may only watch have no such button.
- **The other way does not work**: what somebody copies at the device stays there. Files and sound are not shared either.
- con-ng records who opened a screen, when, and how it ended; not what was on it.

**Remote Desktop (RDP)** differs in a few things. It was tried on an SLC16 with Windows 10 Pro (NLA), and with
FreeRDP's server. There the desktop came one to three seconds after the login was sent, and keys showed after about 0.1 seconds.

- **Set it up** with the protocol "Remote Desktop (RDP)", port 3389, a user name, and a domain if the user is one of a
  domain. *First connection* shows which login the server takes:
  - *NLA*: con-ng logs in before the screen opens. This is the usual one.
  - *NLA, an old server*: the same with a server that has not been updated since March 2018. It has a mark.
  - *no NLA*: people type their password on the screen of Windows itself. con-ng can save none.
- **Which Windows can be reached:** Vista, Server 2008 and newer. The oldest need "An old device" in the form. Server
  2003 only from SP1, with a certificate installed by hand and TLS switched on. Windows 2000 and XP cannot be reached:
  they have only the old Remote Desktop encryption, which anybody on the way can read. Nor can one that refuses NTLM
  logins: con-ng has no Kerberos, no smart cards and no Entra ID.
- **Windows makes a new certificate by itself**, once or twice a year, and the unit then refuses to connect until an
  administrator accepts it (above). From 45 days before the end the system's tile says so, and the activity record has
  a line, if the unit's clock is right. Give machines that you need in an outage a certificate with a long life.
- **One Remote Desktop at a time** can be open on a unit, and it cannot be only watched: people with *watch* get none.
- **The first opening in a browser takes about eight seconds longer**: it loads the viewer, about 0.6 MB, slowly on purpose, so that the
  serial ports lose nothing. The browser then keeps it, until an update of con-ng brings another one. A private window forgets it.
- The desktop has the size of the browser's tab when it is opened; later the picture is scaled. **1:1** shows
  each point as it is.
- **The keyboard's layout is the one of Windows.** The keys go there by their place on the keyboard. That holds for the virtual
  keyboard too: with a German Windows, its Y gives a Z.
- **Paste** does not depend on Windows' keyboard layout: each letter is sent as itself. A few servers do not take that. If
  the server says so, the page tells you; the test server of FreeRDP says that it does, and leaves the letters out.
- "This server sends you to another one": a farm's load balancer wants to pass you on. Define that machine as a system
  of its own.
- "The screen was ended: what the device sent kept the viewer busy for too long, or took too much memory": the
  viewer has limits, so that a bad server cannot stop your browser. Other screens and consoles go on.

**What a hostile device could do.** The picture is drawn in a locked part of the page. If a device
managed to take that part over, it would reach nothing of con-ng, of your login or of other
devices. Two things no browser prevents today:

- It could send out what it has already, by name look-ups: **its own picture and the keys typed
  into it**, so also a password that you type into its desktop.
- It could **put a text on your clipboard** after you clicked or typed in it. Look at what you paste into
  a console after you had a screen open that you do not trust.

con-ng never asks for its own password inside a screen. If a picture does, do not type it.

## 3. Users and roles

- **Administrators**: everything: ports, settings, network, users; a shell on the unit
  (its serial console, or SSH port 22); root through `doas` with their own password.
- **On the Opengear** there is no `doas`. `root` is an administrator with a password of its own, and the commands
  in section 6 are for `root`. Other administrators have everything in the web UI, and a shell on
  the unit without root's rights.
- **Users**: only the serial ports they are given (`1-4, 9`, or all), by web or SSH, and the
  systems (NET-A to NET-P, section 2.1) they are given one by one: *all* ports are the serial
  ports only; so are USB consoles (USB-1 to USB-16, section 2.2). No shell, no `doas`.
- A new or reset password must be changed at the next web login. Until then an
  administrator is not yet an administrator on the unit itself (no shell, no `doas`).
- SSH keys (ssh-ed25519, one a line) are set per user in the Users panel; they work for
  the device ports and, for administrators, for port 22.
- **SSH passwords** switch (on by default): passwords work for SSH to the device ports and,
  for administrators, for port 22. Off: keys only. Keys always work.

### 3.1 Password policy

**⚙ Users → Passwords** (or `doas con-users password-policy`) sets what the unit's own
passwords must be. Nothing is set at first: the web page then asks for 8 characters, as it
always did.

- **Shortest password** (8 to 64 characters) and **kinds of characters** (1 to 4 of: lower
  case, upper case, digits, others). A letter outside ASCII counts as more than one
  character, of the kind "others".
- **A password lasts** so many days (0: for ever). The days count from when the password was
  set, or from when expiry was turned on if that is later, so turning it on cuts nobody off.
  The unit's clock must be set first; a clock that is wrong for a while expires no good
  password, and if it was far ahead the days count from when it was put right. The page's header says so from two weeks before.
- **Not one of the last** so many passwords, the current one included (0 to 10). The unit
  keeps the former passwords as hashes, made like the current one's. Comparing takes about a
  second for each when a password is changed.

The policy is asked whenever a password is set: on the Password page, for a new user, for a
reset by an administrator, by `con-users passwd`. Passwords set before it go on working. It is
part of a settings backup, with the users: restoring a backup made before the policy was set
takes the policy away, so look at it after a restore. A system image from before the password
policy does not know it either: started on the same settings, it drops the policy, and the
former passwords' hashes, the next time it saves the users. Set it again after going back to
the newer one. Users checked by TACACS+ or RADIUS are that server's business: the
policy applies to them only when no server answers and the unit's own password is used.

**An expired password** still logs in to the web page, only to be changed. SSH, to port 22 and
to the device ports, refuses it (the activity record says why), also while
the unit's own service restarts (then to the day). SSH keys, sessions already open,
the serial console's login and `doas` go on working: an administrator can always get in.

### 3.2 Three ways to give someone access

| | Where the user is made | Works while mothership is not reached | What he may do |
|---|---|---|---|
| **a user of the unit** | on each unit, *⚙ Users* | yes | what the unit says, port by port |
| **through mothership** | on mothership; he works on mothership's pages | no | by his groups there, never more than the unit's policy (section 6.1) |
| **from mothership** (off by default) | on mothership; he logs in **on the unit itself** | yes | by his groups there, never more than the unit's policy (section 6.5) |

Keep at least one administrator of the unit's own in any case. The unit's own users always come first.

## 4. SSH

- **To a serial port**, from your PC (Linux, Mac or Windows): `ssh -p 3001 bob@con-ng.example.lan` is port 1, 3002 port 2 and so on, up
  to 3016 on 16 ports and 3048 on 48 (each port's TCP port can be changed in its settings); USB-1 is 3201. You land directly on the
  device. To leave: `~.` at the start of a line (OpenSSH's own escape). (`Ctrl-]` twice leaves only a session
  that `con-attach` was started for by hand.)
- **A break in an SSH session**: `~B` at the start of a line (Enter first; OpenSSH's own escape again, and
  PuTTY has *Special Command → Break*). What you type next comes after the break, so `~B` then `h` is SysRq
  help on a Linux box. A script should use the command below instead: what it sends in one go with `~B` can reach
  the device on the wrong side of the break. If the break cannot be sent, a line says why.
- **By command**, typed on your PC, for scripts or beside an open session:

  | command | what it sends |
  |---|---|
  | `ssh -p 3003 bob@con-ng.example.lan break` | a break |
  | `ssh -p 3003 bob@con-ng.example.lan sysrq LETTER` | a break, then the letter, with nobody's typing between (Linux's Magic SysRq) |
  | `ssh -p 3003 bob@con-ng.example.lan dtr` | hang up: DTR dropped for a second |

  The SysRq letters are the web page's: `h` help, `w` blocked tasks, `t` all tasks, `m` memory, `l` backtraces,
  `f` OOM killer, `s` sync, `u` remount read-only, `e` terminate all, `i` kill all, `b` reboot, `o` power off,
  `c` crash. **They do not ask first.** When it has been sent, standard error says what and where (*sent to port 3,
  core-switch: SysRq b*) and the exit status is 0; it is 1 with the reason when it could not be, and 2 with a short
  help for any other command; none of that goes to the device. A SysRq waits up to 10 seconds for what was typed before
  it; ended with Ctrl-C meanwhile, it is not sent later. Each command that was sent is in the activity record,
  with who and from where, and everybody at the port sees who sent a SysRq or hung up. Who may only watch a port
  cannot send any of them. A system reached by SSH has no break, and no system has DTR.
- **To the unit itself** (administrators), from your PC: `ssh admin@con-ng.example.lan` (port 22).
- The login notice (section 5) is shown before the password.
- **How many at once, to the ports**: 32 sessions on the SLC, 8 on the Opengear, all ports together. Many terminals
  opened at once from one computer log in a few at a time; the others wait for their turn by themselves.
- **How many may be logging in, on port 22**: a flood of connections that never log in must not use up the unit or
  keep you out. So at most 30 may be at it at once on the SLC, 4 from one address; on the Opengear 5, one from one
  address. An IPv6 network of /64 counts as one address. A script that opens many connections at the same moment may
  be refused: open them one after the other.
- **The time to log in** is 2 minutes on the SLC and 45 seconds on the Opengear.
- **When all these places are taken**, a new connection gets the place of one that has had 20 seconds and not
  logged in; at once, if somebody has logged in from your address since the SSH server last read its settings. So
  during a flood try again for a few minutes, and log in within 20 seconds (a key is quickest). From an address
  somebody has logged in from, you have the whole time to log in.
- **Somebody floods SSH** and you cannot get in: the web page (its terminals reach the ports
  too) and the unit's own serial console do not go through SSH.

## 5. Login notice and prompt

- The **login notice** is the legal text shown wherever someone logs in: on the web login
  page, by SSH before the password, and at the unit's serial console above the `login:` prompt. Set it in
  **⚙ Users → Login notice** (plain ASCII, at most 20 lines; empty for none). The unit
  starts with a general "authorized users only, activity recorded" text.
- The shell prompt names the user and the unit: `admin@con-ng:~$`. Above it, `Commands: con-help` says where the
  commands are.

## 6. Commands on the unit

**SLC**: as an administrator, prefix with `doas` (it asks for your own password).
**Opengear**: as `root`, without `doas`. Where this guide writes `doas COMMAND`, leave `doas` out.

`con-help` lists the unit's commands by task, and every command says how it is used with `help`, `-h` or `--help`;
neither needs a right. By task; *both* means both makes:

**Consoles**

| command | on | what it does |
|---|---|---|
| `con-attach` / `con-attach 3` | both | the ports you may open; a serial port's session, on the unit. `Ctrl-]` typed twice in a row leaves a session started so |
| `con-attach NET-A` | both | a defined system's session, on the unit (section 2.1) |
| `con-attach USB-1` | both | a USB console's session, on the unit (section 2.2) |

**Users and logins**

| command | on | what it does |
|---|---|---|
| `con-users` | both | the users: role, ports, number of SSH keys, and who must change the password |
| `con-users ports NAME all\|none\|1-4,9` | both | the serial ports an ordinary user may use; without a list, show them. A new user has all |
| `con-users passwd NAME` | both | make a user or set a password (asked twice) |
| `con-users password-policy [KEY NUMBER ...]` | both | show the password policy, or set `min-length`, `classes`, `max-age` (days), `history` (section 3.1) |
| `con-users keys NAME` / `keys NAME off` | both | set a user's SSH keys, typed or `< FILE`; remove them all |
| `con-users login-servers` / `login-servers off` | both | the login servers that decide the passwords; off: back to the unit's own passwords, for when they let nobody in |
| `con-users ssh-passwords on\|off` | both | whether SSH to the serial ports takes passwords as well as keys |
| `con-ldap gone` | both | those suddenly missing from the LDAP directory are really gone: their SSH keys go now, not after 24 hours |
| `con-users role NAME admin\|user` / `deluser NAME` | both | role, removal (the last administrator stays). A user marked "web UI only" on the Users page has the name of one of the unit's own accounts: make another user, then delete that one |
| `con-cert show` / `con-cert install` | both | the web certificate (section 8) |
| `con-crypto show` / `con-crypto default` | both | the algorithms offered; back to the defaults (section 2) |

**Network**

| command | on | what it does |
|---|---|---|
| `con-net show` | SLC | the network settings, and what a change would roll back to |
| `con-net show` | Opengear | the network settings, the addresses now, and whether a change waits to be confirmed |
| `con-net dhcp eth0` / `static eth0 ADDR/PREFIX [GW]` / `off eth1` | SLC | change a socket (with rollback) |
| `con-net dhcp eth0` / `both eth0 [ADDR/PREFIX]` / `static eth0 ADDR/PREFIX [GW]` / `off eth1` | Opengear | change a socket (with rollback): by DHCP, by DHCP and a fixed address, a fixed address, off. So the serial console alone is enough to give the unit an address and confirm it |
| `con-net route` / `route NETWORK GATEWAY eth0\|eth1` / `route NETWORK off` | both | the static routes; set one (in place of the one to that network), or remove one (with rollback; section 2, *Settings: Network*) |
| `con-net neighbours` | both | who is heard by LLDP and CDP on eth0 and eth1; with less than 128 MB of memory, what is sent |
| `con-net lldp eth0\|eth1 on\|off` / `cdp eth0\|eth1 on\|off` | both | announce the unit there by LLDP or CDP (kept at once; off unless set) |
| `con-net send-version on\|off` | both | and its exact software version (kept at once; off unless set) |
| `con-net ra eth0\|eth1 on\|off` | SLC | accept IPv6 router advertisements on a socket (with rollback; eth0 on, eth1 off unless set) |
| `con-net dhcp-server eth1 FIRST LAST` / `dhcp-server eth1 off` | SLC | hand out these addresses on eth1, which needs a fixed address (with rollback; off unless set; section 2) |
| `con-net listen eth0\|eth1 on\|off` | SLC | listen for neighbours by LLDP and CDP (with rollback; on unless set; listening sends nothing); refused with less than 128 MB of memory |
| `con-net dns IP...\|off` | SLC | the DNS servers (with rollback) |
| `con-net ntp SERVER...\|off` / `syslog HOST[:PORT]\|off` / `hostname NAME` | SLC | other settings (kept at once). The name of a setting alone shows it |
| `con-net bond off\|failover\|lacp` | ACM7004-2 | Ethernet bonding: eth0 and eth1 as one (with rollback; off unless set; section 2, *Settings: Network*) |
| `con-net learn-router [MAC]` | ACM7004-2 | bonded, and another device answers at the gateway's address: which, and by which socket; with its MAC address: it is the router from now on |
| `con-net rollback MINUTES` | SLC | the rollback time: 2, 4, 6, 8 or 10 minutes (kept at once; applies from the next change) |
| `con-net confirm` | both | keep the network change that is on trial, this or one of the web UI's (else it is rolled back after the rollback time). A change made a moment ago is waited for, up to 20 seconds, until it is applied; *not applied yet: try again* means that nothing was confirmed, *the change is undone, not confirmed* that it came too late |
| `tcpdump`, `traceroute`, `ethtool` | SLC | look at the network from the unit |

**Mothership**

| command | on | what it does |
|---|---|---|
| `con-mothership join ADDRESS NAME - FINGERPRINT [--internet]` / `internet on\|off` / `address HOST[:PORT]` / `leave` / `status [--json]` | both | join or leave a mothership, reached over the Internet or not; point the unit at a new mothership address (section 6.1) |
| `con-mothership policy` / `policy KEY VALUE` | both | what mothership may do on this unit (section 6.1) |

**Files for other devices (recovery store)**

| command | on | what it does |
|---|---|---|
| `con-tftp status` / `on` / `off` / `listen eth0\|eth1\|off` / `cap MIB` | both | the recovery store: state, on or off, sockets, size (section 7.1) |
| `con-tftp slow on\|off` / `upload on\|off` / `sftp on\|off` | both | slow clients; TFTP writes; the device account's scp and sftp |
| `con-tftp sftp-password` / `sftp-keys` / `sftp-keys off` | both | that account's password (asked twice) and SSH keys, typed or `< FILE` |
| `con-tftp list` / `rm NAME` / `add NAME < FILE` | both | the store's files |

**Restart, UPS, power supplies, panel**

| command | on | what it does |
|---|---|---|
| `con-power restart` / `con-power shutdown` | both | restart the unit, or shut it down so that it can be unplugged; both ask first, `-y` leaves the question out (section 9.2) |
| `con-ups` | both | what the UPSes say (section 9.2.1) |
| `con-power check` | both | whether either can be done now, or why not |
| `con-panel` / `con-panel factory-reset on\|off` | both | what the front panel (SLC) or the Erase button (Opengear) is allowed; the SLC has `reset-users` and `restart` too (sections 9 and 11.1) |
| `con-port1` / `console` / `device` | ACM7004-2 | serial port 1: what it is now and after the next restart; the unit's own console (asks first, `-y` leaves the question out), or a device port |
| `con-supply` | SLC | the power supplies: ok, failed, unstable, or *one supply, not monitored*; exit code 2 for a failed or unstable supply, 3 for not known (no `doas` needed; section 6.4) |

**Settings: copies, master key, reset**

| command | on | what it does |
|---|---|---|
| `con-key status` / `create` / `encrypt` | both | the unit's master key, which encrypts the logins stored for other devices (section 9.3) |
| `con-reset` | both | factory reset (section 9; the Opengear: section 11.1). The SLC also has `con-reset users` (the users only) and `--without-fpga` |
| `con-settings list\|backup\|restore FILE [CHOICE...]` | SLC | the settings' copies on the log card |
| `con-settings list` / `backup` / `restore NUMBER [CHOICE...]` | Opengear | the copies of the settings on the internal USB drive: what there is, a new one now, one back and the unit restarted (section 11.3) |
| `con-usb status` / `con-usb prepare` | Opengear | the internal USB drive; prepare **erases** it (section 11.3) |
| `con-usb settings` / `copy` / `copy-alone` / `settings-to-flash [NUMBER]` / `settings-drop` | Opengear | the copies of the settings on that drive (section 11.3); `copy-alone` makes a new one and erases the older ones |

**Update**

| command | on | what it does |
|---|---|---|
| `con-update status` | SLC | which bank runs, whether this start is confirmed, whether the other bank can be started, and the words to update with now (section 10) |
| `con-update kernel2\|rootfs2\|kernel1\|rootfs1 SHA256 < FILE` / `con-update boot 1\|2` | SLC | write bank 2 or bank 1 (the running bank is refused); choose the bank the next start runs (section 10) |
| `con-update no-way-back` / `no-way-back off` | SLC | let an update go on although nothing is kept to go back to, for an hour (section 10) |
| `con-update status` / `image SHA256 < FILE` / `boot` / `stay` | ACM7004-2 | the two copies of con-ng in its flash: which runs; write the other one; choose it for the next start; take that choice back (section 11.2) |
| `con-update factory` | ACM7004-2 | the next start runs Opengear's own system |
| `con-flash status` | Opengear | what the flash holds, what runs, where the settings are |
| `con-flash state` | Opengear | the same in short, a line each, for scripts |
| `con-flash install` | Opengear | con-ng to the flash, once ([install guide](../installer/opengear/README.md)) |
| `con-flash no-way-back` / `no-way-back off` | Opengear | let one update go on although nothing is kept to go back to, within an hour (section 11.2) |
| `con-flash update [--trial] [--sha256 SUM] FILE\|URL` / `update --staged` | Opengear | a new image to the flash, or tried once first (section 11.2); a URL needs the sum |
| `con-flash format-settings` | Opengear | the settings in the flash made new and empty, while they are not in use (else use `con-reset`) |
| `con-flash check FILE` / `con-flash stage FILE` | Opengear | look at an image; put it on the drive for `update --staged` |
| `con-flash second [FILE]` / `try-second` / `use-flash` | Opengear | the second image: make it, start it once, go back to the flash's (section 11.3) |
| `con-flash restore-stock FILE` | Opengear | the factory system back, from your own copy of the flash (install guide) |

**Log card**

| command | on | what it does |
|---|---|---|
| `con-logcard status\|format\|eject [bottom\|top]` | SLC | the log card (section 7); `U1` or `U2` on the USB models; `U1` to `U4` on the ACM7004-2, where it is a USB drive |

The rest of the Opengear's network settings, and a backup to your computer, are in its web UI.

(SLC) Until 0.1.0-test10 the project was called SLC-NG and these commands `slc-net`, `slc-users` and
so on; the old names still work, as links to the new ones, for a while. A unit installed
then is carried over at its first start as con-ng: the state and log card are relabelled
(`con-ng-state`, `con-ng-logs`), and the log card's settings copies move to `con-ng-settings`.

### 6.1 Linking the unit to a mothership

Both makes link to a mothership in the same way.

A mothership is a separate server that watches many units and their ports. The unit
reaches out to it (TLS 1.3, post-quantum key exchange, AES-256-GCM, ML-DSA-87
certificates); nothing of this runs until the unit is enrolled. How to install and upgrade
the mothership itself is in `mothership-install.md`.

Mothership's link certificate is issued to the mothership's ID (`con-ng:mothership:<id>`),
with no IP address or DNS name in it. `-name` is only the address units are told to link
to (and the host name of the web UI's certificate): it is not in the link certificate.
Units older than 0.1.0-test21 check the address in the certificate, so they cannot
validate it: update them to test21 or later first (directly, not through mothership).

- **Join**: on mothership, add the unit (*Devices*, *Add a unit*: section 6.2) and note its
  address, the one-use code (good for 24 hours) and the CA's fingerprint. Then, in the unit's web UI (an administrator),
  *Settings > Mothership*: fill in the four, tick *This unit reaches mothership
  over the Internet* if it does (below), and press *Join*; the answer is shown under the
  form. Or on the unit, as an administrator:
  `doas con-mothership join ADDRESS NAME - FINGERPRINT`, which asks for the code (or reads
  it from standard input); add `--internet` when the unit reaches mothership over the
  Internet. The code may stand in place of `-`, but then it is on the command line, which
  every account on the unit can see while the join runs; the web UI never puts it there,
  nor in the activity record. The unit checks the CA against the fingerprint before it
  trusts anything, and the link starts within seconds (root's half of the console service
  starts it when the enrolment appears, and stops it when it is gone). If the unit loses its
  power within seconds of a join, it may have forgotten the join when it starts again
  (*Network > Mothership* shows the join form): get a new join code for it on mothership, and
  join again.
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
  database sent again does not undo it. `con-mothership status` shows the address in the links, and the ID.
- **Over the Internet**: the unit's own setting, kept with its enrolment (mothership cannot
  change it): ticked at join (or `--internet`), or later the box on *Settings > Mothership*
  (saved at once) or `doas con-mothership internet on` (or `off`);
  the link is made again within 10 seconds, with the same key and certificate. The unit
  tells mothership in its hello: mothership's *Devices* list and the device's page mark it
  *via Internet*. On the unit, *Settings > Mothership* and the front panel's *mothership* screen
  (`linked`, `linked via Internet`, `not linked` or `not enrolled`) say so too. While it is
  ticked, the shell through mothership is off unless set on by hand (the policy, below).
  Which addresses the unit calls follows in a later version. The device's page on
  mothership also shows the address each unit's link comes from, and since when.
- **Leave**: *Leave* on *Settings > Mothership* (after a confirmation), or
  `doas con-mothership leave`, removes the address, the CA, the unit's key and certificate,
  and ends the link. If it says that the record cannot be removed (the settings cannot be
  written), the link comes back when the unit is restarted: leave again once they can be,
  or remove the unit on mothership. `status` shows the enrolment and each link, as JSON.
- **Settings > Mothership** (administrators): enrolled or not, *via Internet* when the unit
  reaches mothership over the Internet, each link with the address it calls (connected, or
  since when not and the last error), the CA's fingerprint, the certificate's expiry, and
  the version of the unit's database and of the tag database it holds, each with the first
  12 digits of its content hash (mothership's device page shows the same of what it would
  send, to compare); the join form while the unit is not enrolled, *Leave*
  and the *over the Internet* box while it is; the policy (below) either way. Joins, leaves
  and changes of the setting and of the policy are in the activity record (never the code).
- **The policy**: what mothership may do on this unit, whoever it acts for. It is set on the
  unit only (mothership cannot change it), by an administrator: *Settings > Mothership*,
  *What mothership may do on this unit* and *Save*, or
  `doas con-mothership policy KEY VALUE` (`doas con-mothership policy` shows it). It can be
  set before the unit joins (the page then shows the ports and the defined systems, under *Before you join*), is kept with the unit's other settings (and in their backup),
  and stays when the unit leaves.

  | setting | values | default |
  |---|---|---|
  | `ports` | `none`, `watch`, `use`, `manage` | `use` |
  | `shell` (a pipe to the unit's own SSH login) | `off`, `on` | `on`; `off` while the unit reaches mothership over the Internet |
  | `updates` from mothership | `off`, `on` | `off` |
  | `restore`: settings restore from mothership | `off`, `on` | `off` |
  | `admin`: administration from mothership (reboot) | `off`, `on` | `off` |
  | `systems`: the unit's defined systems (section 2.1) | `none`, `watch`, `use`, `manage` | `none` |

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
  these actions is in the unit's activity record as *NAME via mothership*; refusals are recorded at
  most once every 5 seconds, the next one saying how many more were refused, so that a
  mothership asking again and again cannot push the unit's own users out of the record. This version does not
  offer mothership the shell or restore yet: the policy is in place
  for the versions that do, and only the command sets these two. `admin` allows a restart, with a switch of its own (below).
- **The defined systems on mothership** (NET-A to NET-P, section 2.1): *Defined systems*
  on the same tab, or `doas con-mothership policy systems VALUE`. It is `none` until you change it, also
  after an update, and is kept in a file of its own, in the backup. If the systems could not be loaded, none is offered.

  | value | what mothership's people get, never more than their own rights on the unit's branch |
  |---|---|
  | `none` | nothing; mothership is not told that there are any |
  | `watch` | the systems are listed by name, and their terminals can be watched |
  | `use` | they can type as well |
  | `manage` | nothing more to do, but more to see: each system's address, the unit's activity lines about the systems in full (addresses and user names in them), and **the systems' alerts** |

  **From `watch` on, a person on mothership who opens a system makes this unit log in to it with the saved login.**
  Whoever may type there then has that login's rights on the device, without knowing the password. Mothership never
  gets the password or key. Settings, *Test connection* and a changed host key are dealt with on the unit alone. People from
  motherships can cause at most half of the connections to systems that may be open at once, so the others stay for
  people at the unit. Lowered to `watch`, an open terminal goes on watching; at `none` it ends, both within seconds.
- **A system's alerts** hold the device's own words, which may name addresses; so below `manage` they stay on
  the unit. On mothership the administrators of the unit's branch close them, there alone: the unit keeps no mark for them.
- **A restart from mothership**: only with *Mothership may restart this unit* ticked, which sets both the policy's
  `admin` and the switch for the mothership joined (by command: `doas con-mothership policy admin on`, then `doas con-mothership policy restart on`). Then the administrators of the unit's
  branch have *Restart the unit…* on the device's page (*Manage*, *Restart*; in its place stands why not, if the unit is
  offline or does not allow it); it says how many people are on the ports and asks once more. The
  unit refuses within 10 minutes of its start, while a UPS it follows is on battery (section 9.2.1), and while an update, a restore or a write to its flash or card is
  under way. The switch belongs to the mothership the unit has joined: it is off after a leave or a join. **There is no
  shutdown from mothership**: nobody there could turn the unit on again.
- **USB consoles on mothership** (units with USB): a switch of its own, *Show USB consoles on mothership*, or
  `doas con-mothership policy usb on` (or `off`). It is **off** on a unit that joined before the switch was there: its page asks once.
  A join asks too: in the form choose yes or no, on the command line add `--usb yes` or `--usb no` (left out, it is no).
  With it on, `ports` counts for the USB consoles as for the serial ports.
  - Mothership lists a USB console **only while it is plugged in and working**. Unplugged, turned off or in error it is gone there at
    once and an open terminal ends with *unplugged*; plugged in again it is back, with its name and tags. New adapters
    that are not set up are never shown.
  - Mothership knows a console by an ID that stays with the adapter. Another adapter that gets the port's settings
    gets a new ID: what mothership kept for the former one does not count for it.
  - Mothership is not told the adapter's maker, model, serial number or socket, nor its SSH port's
    changes; it cannot set up, assign or forget an adapter, nor turn one on that is off.
  - The unit knows an adapter by its serial number, which can be forged, or by its socket: another adapter of
    the same model without a serial number, in the same socket, is taken for the former one, on mothership too. Where strangers reach the
    unit's USB sockets, leave the switch off.
- **Updates of con-ng from mothership**: off on every unit until an administrator of the unit
  turns it on, and off again after a leave or a join. *Updates of con-ng* on the same page
  sets the two things that must be on: `updates` in the policy, and the switch for the mothership joined (by command:
  `doas con-mothership policy updates on`, then `doas con-mothership policy take-updates once|on`). **While it is on, whoever controls mothership can replace
  all software on the unit, and so gets everything on it: passwords, keys and all ports.** The
  image's SHA-256 finds damage on the way, not a hostile mothership: nothing is signed. **Leave
  it off, and choose `once` when an update is due**: that is one update with one image, and it
  is off again before the unit restarts into it. A restore of settings never raises it.
  **"Administrators" gives mothership just as much**: on a unit that takes users from mothership (if its con-ng
  can), and administrators among them, such an administrator can turn this switch on himself.
  On mothership, Root's administrators put the images on *Updates*, *Images* (compare the SHA-256
  shown there with the release's `SHA256SUMS`, and remove images that are not to be used any
  more: any administrator of a branch can choose every one that is there, the oldest too). An
  administrator of a branch starts an update on the page *Updates*: one unit first, and once it
  has run well for a while the others; restarts only in the window that was given, and with
  *Wait for people* not while somebody is on the unit's ports. The first failure stops it.
  The unit writes only the bank that is not running, and takes no update while its own running
  system is not confirmed. It goes back to the version before by itself if the new one does not
  start well; one that runs well but does not reach mothership stays, and is reported as failed.
  *Settings > Update* shows the update under way, its SHA-256 and who asked for it; it can be
  dropped there until the restart. The bank then still holds the image: if that is one that
  cannot read encrypted logins, the unit's saved logins are in clear until that bank gets one
  that can. An older con-ng than this one cannot be updated so: update it by hand once.
  *On the Opengear* (one image, `image.bin`) such an update needs the internal USB drive (section 11.3):
  the image is put on it beside the present one, and nothing else is changed yet. Then, when the window is
  open, the first Opengear of the update starts the new image once **from the drive** (the trial). Only if
  that start is confirmed is its flash written and the unit restarted into it; the others then write theirs
  at once. **The boot loader starts the flash's image alone:
  if the power goes while the flash is written, the unit needs the network recovery** (the Erase button held
  at power-on; section 11.2), which nobody can do from mothership. The flash is not written without a
  whole second image on the drive to go back to, and the way past that check (`con-flash no-way-back`) does
  not count for mothership.
  *On an ACM7004-2* (one image, `acm7000-flash.img`, for it alone) it goes as on the SLC: the unit writes the volume of its
  flash that does not run (section 11.2), and restarts into it in the window, without a trial. A unit that runs con-ng from RAM takes none.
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
  them on *⚙ Settings*, *Tags* (the link at the top, shown to them only), or with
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
  (*tags* beside the port; while the unit gives no list, a port's number under *Port tags*). On mothership's own server,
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

What the browser needs, and why the cookie alone opens nothing, is as on a unit (section 2; if the right password does not get you in, section 9.4). Mothership and
the units need not have the same version for this: their link does not use the web login.

- **The login notice**: the text shown on the login page before the name and the password
  (who may use the system, that its use is recorded). There is none until mothership's
  administrators (Root's admins) write one: *⚙ Settings*, *Login notice*, or on the server
  `mothership -state DIR setnotice < FILE` (`notice` shows it; a blank text removes it).
  The rules are the unit's (section 5): plain ASCII, at most 2048 bytes and 20 lines. A
  `reset` removes it with everything else.

- **The top bar**: *mothership* (the front page), **🌳 Branches ▾**, *Devices*, *Alerts*,
  *Constellations*, for a branch's admins *Updates* (with *Images* for Root's admins), and for mothership's
  administrators (Root's admins) *Users* (with *Groups*) and *⚙ Settings* (*Tags* and *Login notice*); then your
  name, *Password*, *SSH keys*, *TOTP* and *Log out*. While the link listener refuses many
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
  when it ended), ⚙ (the port's settings), ☆/★ and ✕ (close; closing ends the terminal). The label (the unit's page)
  and ⚙ open in a new tab, so the terminals stay. The footer has Break,
  *Watch*, a slow paste's progress (click it, or Esc, to stop), View (find, copy, download) and
  Keys (with *Paste slowly*, as on the unit's own page). A window starts
  watching (nothing you type is sent) until the unit says you may type: under *watch*
  (yours, or the unit's policy) it stays so. The windows are kept per browser tab: a reload
  brings them back; a new tab starts with none (a person has one terminal per port, so a
  new tab that opened them all would end those of the first). A link to a port,
  `/d/DEVICE/p/N`, leads to its window on the front page.
- **Devices**: the list of the units you may see, by name: model, version, bank, the link's
  state (*online*, *offline since …*, *not joined yet*, *via Internet*), the age of the
  last health report, its open alerts and the branch. A name opens the device's page: its link and alerts, its ports with
  their tags, for the admins of its branch *Manage* (*Restart*, *Rename*, *New join code*, *Remove* and a **Branch**
  pull-down that places the unit, and so its ports, in another branch they administer), and folded under *Details* the
  unit's hello and health in full, its policy for mothership, and the versions and
  hashes of the databases mothership would send it. **Add a unit** (for the admins of a
  branch) takes the unit's name and a **Branch** pull-down that starts at **Root** (or your
  first branch when you do not administer Root); the next page shows the join command and
  its one-use code, once.
- **Users** (Root's admins): people, their groups, passwords and SSH keys. A new password has at least **14 characters**; older,
  shorter ones go on working on mothership. *On units* says what a person can log in with on units that take mothership's
  users (section 6.5); units that wait for that are listed at the top, and a red number on *Users* counts them.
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
acknowledged, every line of its activity record (logins and refused logins, sessions on
ports, changes), its temperature crossing a limit, a power supply failing or coming back (as an alert), its link to mothership, and each start
of its console service (with the version and bank). The unit keeps its last 2000 events in
memory (the Opengear 512), never on the card; after a network outage it sends mothership what it missed, so
none are lost unless more than that happened meanwhile (mothership then says how many were
lost). A restart of the unit's console service (a reboot, a log card pulled or put in, a
settings restore) starts its numbering again, and mothership notes it.

**Temperature** (SLC; the Opengear shows none): the unit reads its board temperature every minute. Its limits are the
ones the sensor's driver gives, else 70 °C (*high*) and 85 °C (*critical*); an event is
made when the temperature goes over a limit and when it comes back 5 °C under it. Over the
critical limit is also an alert, in the unit's log (and so its syslog server) and the activity
record like any other; mothership closes it by itself once the board is back under
that limit. No other alert about a unit is closed by a temperature event. **Update mothership
before you rely on alerts about power supplies**: 0.1.0-preview1 and older close *every* open
alert a unit sent about itself at such an event, a failed supply's too (it stays in the
device's *Events*). The unit cannot prevent that.

On mothership:

- **Alerts** in the top bar shows the number of open alerts you may see (red when there
  are any). The **Alerts page** lists them, newest first, per port (*Device – Port name
  (N)*): the text, the time and how many; *open* (or *watch*) beside the port opens its window. **Acknowledge** closes a port's alerts; it is
  offered on ports you may *manage* (admin of the device's branch, and the unit's policy
  allows *manage*); alerts about the unit itself (offline, its temperature, a power supply) are closed by
  the admins of its branch, on mothership only. With the unit online, the unit's own mark goes too; with it offline,
  mothership closes them and the unit's mark stays until they are acknowledged on the unit.
  Alerts stay open on mothership across a restart of the unit until someone acknowledges
  them. At most 50 stay open per port; past that the oldest goes, and among the alerts about
  the unit itself the oldest that a later one repeats goes first. Ports with open alerts are marked red in the tree and the strip, and *Devices* shows
  each unit's number of open alerts, also while the unit is offline; the number leads to that unit's alerts alone.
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

### 6.4 Power supplies (SLC)

The Opengear does not tell the state of its power supplies: con-ng has nothing for it there. (On the ACM7004-2
`con-supply` says so: *this unit cannot tell their state*.)

> **Not tested on hardware.** What the signals mean, and which models have them, is read from
> the stock firmware's code. Nobody has yet pulled a cord on a unit with two supplies running
> con-ng. Until that is done, do not rely on this alone to notice a failed supply.

On the SLC models with two power supplies (AC or DC) the unit reads the state of each, and on
the SLB882 (model 97) that of its two AC inlets, primary and secondary. The state is in the
status line at the top of the web UI and in `con-supply`. A supply that fails, or loses its
input power, is an alert and a line in the activity record; so is its return, once it has
been good for a minute without a break. A state counts once three reads in a row, 5 seconds
apart, agree, so one bad read raises nothing. A failure that is there when the service starts
is reported once at each start; a return while the service was not running is not reported.

A supply whose reads change between good and bad again and again within two minutes, without
settling as failed, is reported as *unstable*. To keep a flapping supply from flooding the
record, each supply has 7 alerts to spend and gets one more every hour. A failure is always
reported as soon as there is one left: within about 15 seconds when the supply had been good
for the hour before, and never later than an hour. A failure is over
after a minute of good reads without a break, or after an hour in which the supply was good but
for single bad reads; until then it is not reported a second time. *Unstable* and *good again* leave one alert
for a failure, and may come later or, when the supply changes once more, not at all. One
supply raises at most 30 alerts in 24 hours, a unit at most 60, not counting restarts of the
service. The status line always shows the state as it is now: *ok*, *FAILED* or *UNSTABLE*
(good and bad by turns). `con-supply` looks for one second and knows nothing of the hours before.

A model with one supply, the SLC16 among them, has no such signal: it says *one supply, not
monitored* and never reports a failure. The model comes from the unit's product block; a unit
without a block that con-ng can use says nothing in the status line, and `con-supply` says
*not known on this unit*. The kernel's files are `supplies`, `supply_a_failed` and
`supply_b_failed` (1 = failed) in `/sys/firmware/x15`.

### 6.5 People from mothership log in on the unit itself

Mothership can give a unit its users. They then log in on the unit directly (web, SSH, serial console, and on the SLC
`doas`) with their name and password, or their SSH key, from mothership: **also when mothership or the network to it is
down**. This is off by default, on each unit. Both makes have it.

**Turn it on**, on a unit that has joined a mothership (section 6.1):

1. On the unit, *Settings > Mothership*, *People from mothership may log in on this unit*: choose a step.
   Compare the fingerprint of the CA with the one mothership shows, tick that they are the same, *Save*. Or
   `doas con-mothership policy users ordinary` (or `administrators`, or `off`; on the Opengear without `doas`).
2. The unit makes a key and shows its fingerprint. On mothership, one of Root's admins opens *Users*. Under *Units waiting
   for the users*, **compare the fingerprint with the one on the unit**, tick the unit and accept. Accept only units where
   you know that somebody turned this on: whoever has the key can read the password hashes of the people on that unit.
3. The users are on the unit within seconds. The unit's tab says how many, and of when the list is.

| Step | Who can log in |
|---|---|
| **Off** | the unit's own users only |
| **Ordinary users only** | viewers of the unit's branch watch the serial ports, operators use them, admins manage them. No shell, no settings |
| **Administrators too** | the same, and **the admins of the unit's branch are full administrators of the unit** |

- **The price of the third step:** whoever controls mothership then has full control of this unit. Each admin of the
  unit's branch can read the password hashes of all people in the unit's list, also those of Root's admins, whose
  rights hold everywhere. Give Root's admins long passwords and TOTP.
- **The policy still counts** for everybody who is not an administrator of the unit: `ports` and `systems` (section 6.1)
  are the most they get. With `ports` at `none` they can log in and see no port. They get no USB consoles.
- **"My password from mothership does not work here."** Look first whether the unit has a user of its own with that name:
  the unit's own user always wins, and nothing of mothership's is used, neither password nor rights. The unit's
  *Mothership* tab names them. If not, look at the column *On units* on mothership's *Users* page:
  - Only passwords of 14 characters or more are sent. One set by an older mothership is sent after the person has logged
    in on mothership once more, if it is long enough.
  - One that must still be changed on mothership is not sent.
  - Someone with a key and no such password can use SSH, not the web page, and has no `doas`.
- **SSH keys**: each person sets his own on mothership, *SSH keys* in the top bar, with his password. Prefer them.
- **No TOTP on units.** The unit asks for the password or the key alone, also where the person has TOTP on mothership. If
  you rely on TOTP, leave this off.
- **A login server of the unit** (RADIUS, TACACS+) is asked for these people as for the unit's own. Their rights come from mothership all the same.
- The password is changed on mothership only, and never expires on the unit.

**Changes, and units that are offline.** When a person is removed on mothership, or gets another password, key or group,
each linked unit follows within seconds; if two changes come close together, the second takes about 10 seconds more. What
he had open ends. **A unit that is offline does not know of it: there the old password still works, and a removed person
still gets in, until the unit links again.** Mothership names these units after the change. There is no time limit, on
purpose: it would lock everybody out in a long outage.

**Shut somebody out at once on a unit that is cut off:** on the unit itself, make a user of its own with that name and no
ports (it wins), or turn the switch off, which shuts out everybody from mothership.

**Removing an administrator on mothership does not remove what he set up on the unit.** With *Administrators too* he was
an administrator there: look at its local users and their SSH keys, and at what runs on it. The unit's activity record says who made or changed a local user, and marks him *(from mothership)*.

**After a break-in on a unit:** turn the switch off and on, compare and accept the new key. A list that somebody kept back is worthless then.

**After a theft of a unit or its card:** **first remove the unit on mothership.** Until then the thief can link as that unit
and gets each new list. Then change the passwords of the people it had: look them up *before* you remove it, on the
device's page under *Who can log in on the unit directly*. A stolen card does not show the hashes if the unit
encrypts them with a master key (section 9.3); a stolen whole unit does.

**Other cases**

- A leave, a join and (SLC) `con-reset users` turn the switch off. Turned on again, the unit has a new key, to be accepted again.
- A restore of the settings never turns it on; it may turn it off or lower it. The users from mothership are in no backup.
- *NOT STORED* on the unit's tab: its storage is full. The new list counts now, but after a restart the former one does.
- *THE LIST IS NOT KEPT UP TO DATE*: the unit has another mothership's certificate than the one its users come from. If it
  has joined another mothership, turn the switch off and on. If nobody did that, look into it.
- The IM4248 takes 200 users, other units 1000. With more, mothership leaves out those with the least rights and raises an alert.
- A version of con-ng without this, in the other bank, knows only the unit's own users.

## 7. The log card (port logs)

This section is about the SLC. **On the Opengear** the port logs are on the internal USB drive once it
is prepared (section 11.3), at most 3000 MB, the oldest days going first. Without the drive they
are in memory: a few last screens for each port, gone at a restart. Section 7.1 holds for both makes.

**On an ACM7004-2** this section holds, with a USB drive in the log card's place, called the **log drive**: nothing
is logged to the unit's own flash, so without the drive the ports are not logged.

- It goes into any of the four USB sockets, which `con-logcard` calls `U1` to `U4`, straight into the unit, one
  drive a socket. The other sockets can hold console adapters (section 2.2).
- **Prepare it once** (everything on it is lost; the drive is named, and you type `format`): `doas con-logcard
  format U3`; with one drive in, the socket may be left out. It must be a drive of 256 MB or more.
- It keeps the port logs, 3000 MB at most and no more than three quarters of the
  drive (the oldest days go first), the snapshots, the copies of the settings and the
  recovery store.
- A drive that con-logcard has not prepared is never mounted or written.
- Before pulling it: `doas con-logcard eject`. A factory reset does not wipe it.

- A PC card (ATA flash, or a CompactFlash card in a PC-card adapter) in either PC-card
  slot keeps the port logs: one file a day per port, 512 MiB in all at most (past that the
  oldest days go), read in each port's **Log** panel.
- The defined systems' logs have a share of their own, so that a system that sends without
  pause cannot push out the serial ports' logs: a quarter in all, 8 MiB a day for each system
  (less on a card smaller than 512 MiB). A day's file that would grow past that keeps its
  last lines, under one that says so; and once a system has sent 16 times that in a day
  (128 MiB), its log stops with a line until the next day (UTC), so that it does not wear the
  card out. They also stop while the card has less than 64 MiB
  free (an eighth of a card smaller than 512 MiB): that room is left for the serial ports'
  logs and the copies of the settings. Whoever may use a system can bring that about, so each
  stop is in the activity record, with whose sessions were open, and is an alert; the system
  says **log stopped** in Settings › Systems; and who comes and goes is still noted in its log.
- **Prepare a card once** (everything on it is lost; it asks you to type `format`):
  `doas con-logcard format top` (or `bottom`; with one card in, the slot may be left out).
  With no log card in use, the console service then starts again by itself within seconds and logs to it.
- **The models with USB ports** (49-97) use a USB drive in place of the PC card, for the port
  logs, the settings' copies and the recovery store alike; everything in this section holds
  for it, with `U1` and `U2` (the two USB ports) for `bottom` and `top`. Plug it straight
  into the unit, one drive a port. `format` names the drive (its maker's name, size and
  partitions) before it asks; the whole drive becomes the log storage. The ports are USB 1.1
  (about 1 MB/s). A drive without the `con-ng-logs` label is never mounted or written. The
  other models never use a USB drive. A USB socket not used for the drive can hold a console
  adapter (section 2.2).
- A ready card is mounted at every start (the bottom slot's first). A ready card put in
  while the unit runs is mounted within seconds: the console service starts again for it
  (web sessions reconnect), and the event is logged. A card that is not ready (no
  `con-ng-logs` label) is never mounted or written.
- **After a power cut the card is checked first** (`e2fsck`), which can take minutes. Neither
  the start nor the ports wait for it: the web UI and SSH work meanwhile, what each port
  sends is kept in memory (the last 256 KiB a port; the log says if older text is missing)
  and written to the card, with its own times, once the card is mounted. `con-logcard status`
  says `being checked`; a restart or an eject ends the check, and the next start does it again.
- **With no log card in use the ports are not logged**, and the unit says so: "port logs
  off" in the page's status line, and a line in the activity record. A card mounted later is used
  from then on, which the activity record says too.
- **Before pulling it**: `doas con-logcard eject`. The console service stops for a moment
  (web sessions reconnect), the card is flushed and unmounted, its slot is switched off,
  and it says which card may be pulled. On a USB model every drive on that port goes with it
  (behind a hub), so it refuses while another one there is mounted. A card pulled without eject is noticed within
  seconds: the unit lets it go (the console service starts again without it) and logs
  "the log card ... was removed without eject; released". Logs not yet flushed to the card
  can be lost that way, so eject is still the clean way.
- `con-logcard status` shows both slots. Without `doas` it cannot read a card's label: it
  still recognises the mounted log card, and says for any other card that the label cannot
  be read (`doas con-logcard status` tells whether it is ready).
- Once a week the unit trims (`fstrim`) the log card and its settings partition where the
  card supports TRIM, and says once in the system log where it does not.

### 7.1 Recovery store (TFTP, scp, sftp)

A place on the log card (on the Opengear: on the internal USB drive) for the devices on the unit's network: the images a device being
rescued loads (from its boot loader or its running system), and the configurations devices
save. It is managed in **⚙ Settings → Recovery (TFTP)** (administrators) or with `doas con-tftp`
(section 6). Everything is off until turned on, and what it offers widens in three steps:

1. **TFTP read.** Tick **Serve files by TFTP** and choose the sockets it listens on (eth0, the top
   one, or eth1; with neither chosen nothing listens, and the files are reached from the web
   UI and `con-tftp` only). Anyone who can reach that socket can then read any file in the
   store whose name they know.
   TFTP is answered by the socket it was asked on: a device behind a router on one network
   gets no answer when the unit's only default route is on the other.
2. **TFTP upload** (`upload on`): devices can also write. TFTP has no password: anyone who
   can reach it can write, and can **replace any file**, images included. Turn it on for as
   long as it is needed.
3. **scp and sftp** (`sftp on`): the device account `recovery`, with the password
   (8 to 128 characters) or the SSH keys (Ed25519 only) you give it. It can read, write and
   delete the store's files and nothing else: it is shut inside the store, with no shell and
   no forwarding, and is taken on the chosen sockets' addresses only. It exists only while
   scp and sftp are on. (A unit user already named `recovery` keeps it from being made: the
   system log says so.)

On a device (Cisco IOS; `UNIT` is the unit's address on that socket):

    copy tftp://UNIT/c2960.bin flash:
    copy running-config tftp://UNIT/router-confg
    copy running-config scp://recovery@UNIT/router-confg

The first needs step 1, the second step 2, the third step 3. A file sent with a name the
store already has replaces it, whichever way either of them came (TFTP, scp, sftp, the web
or `con-tftp`).

- **SSH's algorithms.** scp and sftp use the unit's own SSH server (port 22) with its strong
  set: by default ML-KEM or Curve25519 key exchange, AES-256, and an Ed25519 host key. An
  older Cisco IOS that has none of these may not connect; TFTP does not depend on them.
- **TFTP** uses 512-byte blocks and ignores options such as a larger block size. Images over
  32 MiB transfer. **Slow clients** (on unless turned off) paces the packets for old boot
  loaders that lose them; turning it off makes transfers faster. A device that never answers
  the first packet is sent it 5 times in all (4 with slow clients off): it may not be the one
  that asked. If it asks again, it is sent it at once, once a second at most. At most 16
  transfers run at once, 4 from one address; a request past that gets a "busy" error and can
  be tried again.
- **File names** are 1 to 128 of `A-Z a-z 0-9 . _ + -`, not starting with a dot, and there
  are no folders or links. TFTP, legacy scp, the web and `con-tftp` refuse other names. sftp
  cannot make folders or links, or rename a file (so a program that uploads under a
  temporary name and renames it does not work); a file it stores under another name is
  removed within seconds, and the activity record says so. A name starting with `.tmp-` is
  the exception: the store's own writers use such names for uploads under way, so a file
  named so is not listed, and is removed only 30 minutes after it last changed (it takes
  space until then, and for as long as something keeps changing it).
- **Files** can be listed, uploaded, downloaded and deleted in the tab *Recovery (TFTP)*. `con-tftp`
  lists, adds and removes them (`list`, `add NAME < FILE`, `rm NAME`) but does not download:
  use the web or sftp for that. A store holds about 1000 files at most (past that a write
  fails as "disk full"); one whose size was raised after it was made holds more, in
  proportion.
- **On the Opengear IM4200** the store is a partition of its own on the internal USB drive, so `con-usb prepare`
  comes first. It needs no room beside the port logs. The device account takes at most
  3 logins at once, 2 from one address. A factory reset deletes the store's files there. What
  is said below of the card, its room and its eject is the SLC's, and the ACM7004-2's: there the card is the
  log drive (section 7), and the port logs' limit 3000 MB.
- **The log card is required, and the store On.** The store is one file on the card,
  `con-ng-recovery.img`, mounted only while the store is on and the card is mounted: to
  list or preload files, turn it on first (with no socket chosen, nothing on the network
  reaches it).
- **Size.** 256 MiB unless set, 16 to 4096 (`cap MIB`). The card's space is taken only as
  files are written, so to make the store (or raise its size) the card must have the whole
  size free, and beside it room for the port logs to grow to their limit (512 MiB, less
  what they take now): the store cannot crowd out the port logs. Otherwise it is not made
  (or keeps its size), and the system log says why. A new size for a store in use takes
  effect when it is next mounted, and a store is not shrunk below what it holds. Replacing
  a file over TFTP, legacy scp, the web or `con-tftp` needs room for the old and the new
  copy. The space of deleted files is given back to the card right after they go, and once a
  day (`fstrim`).
- **Eject.** `con-logcard eject` lets the store go first; a transfer under way is cut off.
  Its files stay on the card.
- **Changes cut sessions.** Any change to the store's settings, turning sftp off or a new
  password or keys included, ends the device account's open sessions. Changing the sockets,
  upload or slow clients cuts TFTP transfers under way.
- **The activity record** has the settings changes, and the uploads and deletions by TFTP,
  the web and `con-tftp`. A TFTP upload is recorded with the sending device's address, at
  most 10 a minute: past that they are counted, and the count is one line (`N more uploads
  not listed`). What appears, changes or goes in the store by any way, scp and
  sftp included, is also recorded as `device or TFTP` a few seconds later, so a TFTP or web
  change shows twice. The unit sees this by looking at the store, so it does not say who,
  and a file added and removed within seconds can be missed. These lines too are at most 10
  a minute, then one `N more changes in the store not listed`.
- The settings are part of the unit's backup. A factory reset forgets them (the store is
  off again); the files stay on the card.

## 8. The web certificate (acme.sh)

- The unit's own certificate is self-signed. A real one is installed with
  `con-cert install` (private key and full chain, PEM, on standard input); it is checked
  first and used within seconds (the Opengear: about a minute), without a restart. Keys:
  the SLC takes ECDSA P-256 or P-384 (the strongest), or RSA 2048 and up; the Opengear ECDSA
  P-384, or RSA 3072 and up.
- **acme.sh runs on another machine** and sends each new and renewed certificate over SSH.
  Its deploy hook is on the unit at `/usr/share/con-ng/acme/conng.sh`; its first lines
  give the setup. In short:
  (On the Opengear there is no `doas`: give the key to `root` in step 2, set `DEPLOY_CONNG_USER=root`,
  and leave `doas` out in step 4.)
  Steps 1, 3, 4, 5 and 6 are typed on the acme.sh machine (Linux or Mac):
  1. `ssh-keygen -t ed25519 -N "" -f ~/.ssh/conng_acme`;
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
- A certificate or key that is missing or damaged does not stop the unit: it makes a new
  self-signed pair, says so in the activity record and keeps the old files (`.damaged`, `.damaged2`, ...);
  install your certificate again.
- A factory reset removes the certificate and the `acme` user: make the user again, and
  the next renewal (or `acme.sh --deploy ...` again) puts the certificate back.

### For audits: AES-256 only, P-384 or stronger only

As it comes, the web UI takes AES-256 and AES-128, and key exchange groups from P-256 and
ML-KEM-768 up. To narrow it, in **Settings > Crypto > Web UI (TLS)**, and save:

- **AES-256 only**: turn off AES-128-GCM. Browsers have AES-256, so nobody is shut out.
- **P-384 or stronger only**: turn off SecP256r1MLKEM768, X25519MLKEM768 and P-256. Leave
  SecP384r1MLKEM1024 and P-384 on (and P-521, if the audit allows it). Leave TLS 1.2 off.
  Browsers have P-384, so the unit takes the change from them.
  - **Browsers then use P-384 alone, which is not post-quantum.** Chrome, Edge and Firefox offer one
    post-quantum group for this, X25519MLKEM768 (December 2026), not SecP384r1MLKEM1024. So this
    gives up protection against recorded traffic being decrypted later by a quantum computer:
    ask whether the audit accepts X25519MLKEM768 before you turn it off.
  - **Connecting takes longer.** A new connection to the SLC16 takes about 6.5 s with P-384 or
    SecP384r1MLKEM1024, against 1 s with X25519MLKEM768; to the Opengear IM4248 about 1.4 s with
    SecP384r1MLKEM1024, against 0.4 s. Connections already open are as fast as before.
- **The certificate** is a point of its own. The one the SLC makes itself is ECDSA P-256, the
  Opengear's P-384. For P-384 on the SLC install your own with `con-cert install` (above; for
  acme.sh `--keylength ec-384`); both makes take P-384. `con-cert show` shows the one in use.
- **Is it in force?** `con-crypto show` prints the choice; also `NOT IN FORCE` and why,
  should SSH (or, on the Opengear, the web server) not have taken it. The Crypto panel says so too, and
  whether the unit goes on trying or the choice must be saved again. **If the settings' file is ever damaged, the unit goes back to the defaults, AES-128
  included**, so that nobody is locked out: at once on the Opengear, at the next start of the service
  on the SLC. `con-crypto show` then prints an error in place of the choice, and the log says that the
  crypto settings are damaged. Save the choice again to mend it.
- **SSH** (port 22 and the device ports) is AES-256 only as it comes, but has no P-384 key exchange:
  ML-KEM-768 with X25519, or X25519 alone, and an Ed25519 host key.

What follows this setting: the unit's web server, port 443 on IPv4 and IPv6, everything it serves
(the recovery files' up- and downloads too). It is the unit's only TLS server. The connections the
unit itself makes do not follow it: the link to mothership always has TLS 1.3 with AES-256 and
SecP384r1MLKEM1024; the outside password check over TLS has its own rules (section 2).

To check it **from a Linux PC** (OpenSSL 3.5 or later; a Mac needs the one from Homebrew, Windows a Linux under WSL), each of these must fail:

    openssl s_client -connect UNIT:443 -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 < /dev/null
    openssl s_client -connect UNIT:443 -tls1_2 -cipher AES128 < /dev/null
    openssl s_client -connect UNIT:443 -tls1_3 -groups X25519MLKEM768 < /dev/null

On the SLC a connection that was open before the change keeps its cipher until it ends; restart the
unit before a scan to be sure that none is left. The Opengear's web server is started again with
each change, which ends them.

## 9. Recovery

The Opengear has no front panel display: its Erase button and its two LEDs are in section 11.1. The
points marked SLC are the SLC's alone.

- **The front panel** (SLC; 2 lines, five keys): the arrow keys move through the host name and
  eth0's address, eth1, IPv6, version and uptime, mothership (section 6.1), **eth0 to DHCP?**, **eth1 to DHCP?**,
  **Restart?**, **Reset users?**, **Factory reset?**. On the last five, **hold SELECT for 5 seconds**
  (a countdown shows; letting go cancels). One of these five screens left alone goes back to
  the first screen after 30 seconds (the others after a minute), so that none waits armed:
  - *ethN to DHCP*: that socket takes its address by DHCP again, kept at once (no rollback);
    the other settings stay.
  - *Restart*: the unit restarts, with its settings as they are (section 9.2). *Not restarted now* means that
    something is being written; the log says what. There is no shutdown on the panel.
  - *Reset users*: every user goes; `admin`/`admin` comes back. An outside password check
    (TACACS+, RADIUS) stays set: while its server answers, that server says whether admin's
    password is right; `admin`/`admin` works when none answers.
  - *Factory reset*: users, port settings, network (eth0 by DHCP), the certificate, the
    activity record, the login notice (back to the default), root's password, the
    link to mothership with the unit's policy for it, the defined systems with their
    passwords and keys, the recovery store's settings (section 7.1), what the front
    panel is allowed and everything else on the settings partition go (only the FPGA design
    file stays: the serial ports need it). A master key is replaced by a new one (section 9.3). The unit
    restarts, with a new SSH host key.
    (No system bank is written: a bank holding a con-ng of before 2026-12-09 has the old
    key in its image, and makes its key anew only when that system next starts.) A power
    cut during the reset does no harm: the next start finishes it, and the activity
    record says so.
    **The log card is not wiped**: the port logs (`con-ng-logs/`), the copies of the settings
    (`con-ng-settings/`: up to 20, each with the users' password hashes and the unit's
    private keys) and the recovery store (`con-ng-recovery.img`) stay on it. Before a unit
    is handed on, take the card out, or make it empty: `/etc/init.d/S70console stop`,
    `umount /mnt`, `con-logcard format` (as root). What was on the unit's own card is
    deleted, not overwritten: someone who takes that card out may read parts of it back.
  No code is asked for: whoever holds the unit holds its keys.

  The restart and the two resets are also said beyond the display, so that someone away from the unit
  knows (the *ethN to DHCP* screens say nothing more than before):
  - on the unit's **serial console** (lines starting `panel:`): the hold begun, each second of
    the countdown (`Factory reset in 3 s`), a release (`Released: factory reset cancelled`;
    `reset users cancelled`), the start (`Factory reset: restarting with factory settings.
    Do not power off.` and what stays on the log card, or `Reset users: every user removed, admin / admin back. The service
    restarts.`) and the outcome (done, or failed: see the log);
  - in the **log** (tag `panel`, and so to the syslog server): the same, without the
    countdown's seconds;
  - in the **activity record** (from `panel`): the hold begun, its release, the reset
    started from the front panel, its outcome. A restart that goes ahead is recorded as
    `restart (the front panel)`, and if the unit still runs ten minutes later as `the restart did
    not come about`; a refused one with the reason; after three refused in a day the
    rest are counted (`refused restarts not kept one by one so far, in 1 h: 12, the last at the
    front panel`). A factory reset removes the record with the
    rest; the new record then starts with a line saying the reset came from the front panel;
  - in the **web UI**: a yellow bar for everyone logged in, while it happens and for a minute
    after. Once the reset runs the unit stops answering, and the bar stays, saying so: after a
    factory reset it ends with the restart; a reset of the users ends every session, so its
    outcome is seen only after logging in again as admin.

  The resets are those of `con-reset` (`con-reset -y`, `con-reset -y users`).
  An administrator may turn the restart or either reset off (⚙ Settings → Restart and reset → *Front panel*, or
  `doas con-panel factory-reset off` / `reset-users off` / `restart off`): its screen then says *disabled
  by the administrator*, SELECT held there does nothing, and the attempt is logged and
  recorded, once each hold. All are on unless turned off, and a factory reset (from
  `con-reset`) turns them on again. With *Reset users* off, and above all with both off, the
  panel is no longer the way back in when every password is lost: keep a backup, or root's
  SSH key.
  SELECT already held when the panel starts (a stuck key, or something resting on it) is
  logged once and ignored until it has been let go.
- **The serial console** is the port for the unit itself, not one of the ports for devices: 9600 8N1 on the SLC,
  115200 8N1 on the Opengear. Administrators log in there with their password and get a shell. On the SLC root never
  does; on the Opengear it does (below).
- **Logins at the serial console are in the activity record**, on both makes, like those over
  SSH: *password at the serial console accepted*, *... refused* and *logout at the serial
  console*, with the account. A name the unit does not know is recorded as `?` (it may be a
  password typed by mistake); an ordinary user's login there, which gets no shell, as refused.
  Only 5 refused logins an hour get a line each; the rest are counted in one line after that
  hour, so that noise on the line cannot fill the record. While the console service is not
  running, logging in works as ever and is noted in the system log only.
- **The serial console of the Opengear**:
  - Root logs in there with its own password, as do the other administrators. It asks the
    unit's own passwords only, never a RADIUS or TACACS+ server, so it works with the network
    down.
  - **`root`/`default` is refused there** (*Login incorrect*, as for any wrong password), also
    after a factory reset. Change the password first: log in to the web UI as `root` with
    `default`, on a new unit at `https://192.168.0.1` (eth0) or
    `https://192.168.250.1` (eth1), and it asks for a new one. A few seconds later the console
    takes it. The same goes for any password an administrator set for someone: it works at the
    console once its owner has changed it.
  - Should the unit's list of users be damaged, no password works at the console: use root's
    SSH key, or the Erase button.
  - Each wrong password costs about 5 seconds. There is no lockout, so choose a long one if
    others can reach the port.
  - **No address you can reach**: `con-net show` there says which the unit has, and `con-net static eth0 ADDR/PREFIX GW`,
    then `con-net confirm`, gives it one. `eth1` has `192.168.250.1/24` unless that was changed: a laptop with a fixed
    address such as `192.168.250.2/24` on that socket reaches the unit too.
  - Type `exit` when you are done: a shell left open there is open to whoever plugs in next.
- **Root** has a long random password nobody knows (not on an Opengear, where root is the
  first administrator). Administrators become root with `doas`. If someone changes root's password it is put back within seconds.
- **Every password lost** (SLC): front panel *Reset users* (unless an administrator turned it
  off), then `admin`/`admin` (with an outside password check set, once its servers cannot be
  reached, such as with the network cable out).
- **Settings lost or wrong**: restore a backup (⚙ Settings → Backup), or a copy the unit
  kept itself: on the SLC `doas con-settings restore FILE` from the log card, on the Opengear `con-settings restore NUMBER`
  (section 11.3).
- **The settings partition damaged** (SLC) past what the check at start repairs: the console
  service does not start (no web UI, no SSH to the ports); port 22 takes root's key, and
  the front panel works. A unit whose settings cannot be mounted answers with a temporary
  SSH host key, made at each start, until they are repaired: its own key is on them (the
  console says so at start; expect the SSH client's warning). The unit's copy of the FPGA
  design file is on the settings too, so the serial ports are down when it could not be
  read at that start (a development build carries its own copy in the system). *Factory
  reset* on the front panel, or `doas con-reset`, makes the settings partition again,
  empty: back to `admin`/`admin` and DHCP. It first recovers the design file: from the
  running system, else from the copy kept in memory when the design was loaded at this
  start, else from the damaged settings themselves (read out before they are made again,
  and used only if the file is whole), and puts it on the new settings. Only if all
  three fail does it stop, change nothing, and name `doas con-reset --without-fpga`, which
  goes on regardless: the serial ports then do not work until the design file is put back on
  the settings (`fpga/multi1_rev1.jam`).
- **Logins refused although nobody mistyped here**: over IPv6 all addresses of one /64 count as one source, so a neighbour's wrong passwords can lock you out for a while; use IPv4 or the serial console.
- **A network change locked you out**: wait for the rollback time, 2 minutes unless set (it undoes itself), or use the
  front panel's *eth0 to DHCP* (SLC). An Opengear always answers at its fixed address too, if eth0 has *DHCP and a
  fixed address*.
- **The unit restarts by itself** (SLC; the Opengear does so too, with its own hardware watchdog) rather than run on half broken, so that it is there when
  other equipment fails:
  - a kernel fault (an *oops*) or a kernel stuck for 20 s restarts the unit 10 s later; the
    trace is on the serial console first;
  - a watchdog (software: the unit has no watchdog chip) restarts it when a start hangs for
    5 minutes, when the system is so starved or short of memory that its feeder (the
    `watchdog` process) cannot run for 2 minutes, and when a shutdown hangs for 2 minutes.
    Stopping or killing `watchdog` therefore restarts the unit 2 minutes later; it cannot be
    disarmed. It does not see a single service that hangs (the web UI, SSH to the ports):
    restart that service, or the unit;
  - a start that fails four times in a row (before it reaches its SSH server) makes the
    boot loader start the other bank (section 10).
  The start says which clock the board has (`X15: clock: MAX6900 ...`, or `DS1337` on the
  newer SLB882 board).

### 9.1 Copies of the settings on a server

**⚙ Settings → Backup → Copies on a server** sends the settings backup to a server by SFTP or
SCP: every day or every week at a time by the unit's clock (UTC), and with **Send a copy now**.
It is about this unit's own settings, not the attached devices'.

1. Enter the server, port and user, and the folder (empty: where the login starts; it must be
   there already).
2. Give the unit a way to log in: a password, or **Make a key** and add the line shown to that
   user's `authorized_keys` on the server. Press **Fetch it** beside *Host key*, compare the fingerprint with the
   server's own and accept it: that saves the form too, with a password typed. Later changes: **Save**.
3. Press **Send a copy now** and see that it arrives; then choose the schedule.

- The files are named `con-ng-settings-HOST-DATE-TIME.tar.gz`. The newest so many (**Copies to
  keep**) that this unit sent stay; it removes only files it sent itself. Another server or
  folder starts a new count and leaves the files at the old one. A copy that arrived just as
  the connection broke, the unit restarted or its power went is counted with the next copy by SFTP. If you
  change to SCP right after that, it stays, perhaps as `NAME.part`, until a copy goes by SFTP again: SCP
  cannot tell what became of it, so if you stay with SCP, remove it yourself. On the Opengear, copies sent while it ran on a
  copy of its settings (a failover) stay until you remove them if no setting was changed meanwhile: the unit does not count them.
- A failure is an alert, and a line in the activity record with the reason. It is tried again
  at the next scheduled time. A time missed while the unit was off is made up once.
- The unit takes AES-256 and SHA-2 only, and server host keys of ECDSA P-384 or P-521, RSA
  (2048 bits and more) or Ed25519. If the server's host key changes, nothing is sent until an
  administrator fetches and accepts the new one; the alert says `the server's host key is not the
  accepted one`, and which types it now offers if the type is another one. What the server itself writes
  once the unit is logged in is told as `said after the login: ...`.
- **A copy leaves out**: the defined systems' passwords and the private halves of their keys;
  the password and key for this server; the enrolment with a mothership; the people from
  mothership who may log in on the unit, and the unit's key for their list; the unit's SSH host
  key and root's password; the activity record, port logs and the recovery store's
  files.
- **It does hold** the users' password hashes, the web certificate's private key and the
  secret shared with a TACACS+ or RADIUS server (encrypted if the unit has a master key in use, section 9.3;
  else readable). The file as a whole is not encrypted: use an account and folder that only you can read.
- The setting is part of the backup, its password and key are not: after a restore onto
  another unit, enter them again.
- **On the Opengear** the same, with one difference: it has little memory, and a copy needs an SSH
  client. If there is no room for one, a scheduled copy waits up to half an hour for it and then
  fails with an alert; one asked for fails at once. The serial ports are never slowed or closed
  for it. The password and key for the server are in the copies of the settings on its internal USB
  drive **only encrypted** with the unit's master key (section 9.3): then sending goes on after a failover,
  with nothing entered. If they are not encrypted, they are **not** in the copies. While the unit
  runs on such a copy, nothing is sent until you enter the
  password or make a new key: the status line asks for it, and a scheduled copy fails with an alert.
  Back on the flash's settings, the unit has its own password and key again, as they were before;
  what you entered meanwhile is dropped unless you wrote the settings to the flash with
  `con-usb settings-to-flash`.

### 9.2 Restart and safe shutdown

Both are in ⚙ Settings → **Restart and reset** (administrators), and as root on the unit: `con-power restart`, `con-power shutdown`
(on an SLC with `doas`). Before you agree, the page shows who is on which port. Every session ends, settings and logs are
saved, and the activity record says who asked. Port logs that are only in memory are lost.

On an Opengear, neither is done after a write to the flash that failed: the flash then holds nothing that starts, and the unit
would stay down. Write an image again (section 11.2). `con-power restart --without-system` does it all the same, after you
type the unit's name; the unit then needs the network recovery (Erase held at power-on). `reboot` does not look, and a power
cut has the same effect.

Neither is done while an update, the flash or the master key is being written, a card or drive is being prepared, or settings are being
restored: the unit says which. Try again when that has ended.

- **Restart**: the unit is back in a few minutes, and the page says so. Log in again. On an SLC the front panel can do it
  too (section 9).
- **Shut down**: for moving the unit or taking it out of use. **It does not come back by itself**: someone must unplug its
  power and plug it in again. So you type the unit's name first. This is never on the front panel.

**When to unplug.** The unit cannot switch its own power off. It stops everything and then says on its **serial console**,
and on an SLC's front panel, that it is safe to unplug, usually within two minutes. The web page cannot say it: the network is
off by then. Beside it the unit says whether **everything was saved** and, if not, what may be lost: settings that an Opengear
had only in memory or could not copy to its drive, port logs that were only in memory, the last lines of port logs that the
log card or drive did not take, or did not take in 10 seconds ("may not be saved"), or that waited for a log card still being
checked (it names the ports), the last lines of the activity record or of the USB consoles file (which
socket each is in) that the unit's own storage did not take, or the last changes of a service that did not end by itself. A unit
without a log card or drive has nothing to say about that. If a drive or the card could not be put away, it says NOT safely shut down instead, and why. Press Enter
on the serial console to see the message again.

**Starting it again without unplugging**: type `restart` and Enter on the serial console. No password is asked there: it only
starts the unit as usual, as pulling the plug would.

The buttons do nothing while the unit is shut down. On an Opengear, do not hold the Erase button when you plug the power in
again: that starts the boot loader's network recovery. Should the unit fail in this state, it restarts.

`halt` and `poweroff` are the same as `con-power shutdown`. (Before, a halted SLC stayed down, and an Opengear came back
by itself after a minute.) `reboot` restarts at once, and neither asks nor looks whether something is being written.

#### 9.2.1 A UPS over the network

con-ng can ask a **NUT server** how a UPS is: many NAS and Linux servers run one (`upsd`, TCP port 3493). A UPS plugged
into the unit's USB socket is not supported. Set it in ⚙ Settings → **UPS** (administrators): one or two UPSes, each with
its server, port and the UPS's name there. *Test* connects once, with the setting as it was saved, and says what came. The state is then in the page's
status line, and `con-ups` prints it on the unit.

- **The link.** Use *encrypted* if the server has it: *Test* shows the server's certificate, and you accept it once. Another
  certificate later is refused, and so is weak encryption: the unit then asks again only every 5 minutes, or at once when you
  change the setting. In clear, **anyone on the way can read and change what the UPS says**, and with the safe
  shutdown on can shut this unit down.
- **User and password** are not needed to read. They only make the server wait for this unit before it cuts the power, and are
  used only with the safe shutdown on. con-ng's shutdown takes up to 90 seconds: raise `HOSTSYNC` at the server (it waits
  15 seconds by default). The password is kept only encrypted with the unit's master key (section 9.3); without one it is
  not kept.
- **Alerts**, each with a switch: on battery, back on mains, battery low, battery to be replaced, overload, not answering,
  answering again. They go where the unit's other alerts go.
- **Safe shutdown at a low battery** is off unless you switch it on: the unit is there for the outage. It begins when every
  UPS that *feeds this unit* is on battery and its server says "low". A limit in percent or minutes can be added. The
  unit then waits (2 minutes unless you change it, 10 at the most); the page counts down, and an administrator can stop it. Mains back
  calls it off. In the first 10 minutes after the unit's start none begins.
  - If the server falls silent **after** it said "low", the shutdown goes on: "low" counts for 10 minutes after the server's
    last answer, with one UPS as with two. After that the contact counts as lost, and **lost contact never shuts the unit
    down**. If the server falls silent while the UPS is on
    battery but not low, the unit stays on.
  - **After it, the unit stays off until its power has been away once.** If mains comes back before the UPS is empty, someone
    must unplug the unit and plug it in again. *Start again after 30 minutes* avoids that: the console and the panel say when.
    It does so at most 3 times without seeing mains in between. **The power may then still end hard**: the UPS's server
    may be off by then, and no second safe shutdown comes.
- **On an Opengear IM4200** an encrypted link takes about 0.9 MB of memory while it is set: about one session fewer at the
  same time. When memory is short while people are logged in, the unit stops reading the UPS for a while and says so,
  but never with the safe shutdown on.
- **While a UPS says that it is on battery, mothership can bring no update and restart nothing**: the unit refuses with that
  reason. This is so for each UPS set here, whether it feeds this unit or not; a UPS that is only being tested, or
  does not answer, changes nothing. When the safe shutdown is due, an image that is still coming from
  mothership is given up, and can be sent again. An update from the unit's own page is not given up: the shutdown waits for its end.
  **On an Opengear IM4200 not yet**: while an image comes, it does not read the UPS. An outage that
  begins then shows only after the image has come, and the safe shutdown waits until then.
- A backup holds the setting without the password. Restored on another unit, the safe shutdown is off.

### 9.3 The master key: stored logins encrypted

con-ng must be able to read back some secrets, to log in elsewhere with them: the passwords and private
keys of the defined systems, those for the copies on a server, the SNMP secrets (SLC), and the secret and client
key for a TACACS+ or RADIUS server. With a **master key** they are stored encrypted (AES-256). The key is random,
different in each unit, and sits in the unit's board flash, **in no backup and no copy**. So a backup, a pulled
card or a pulled USB drive gives none of these logins away.

**A unit has no master key until you make one**: as administrator (Opengear: root), `con-key create`. It writes
two blocks of the board flash, tells what it will do, and asks for a typed `yes`. Do not switch the unit off meanwhile. Once
is enough; updates keep it.

- **`con-key status`** says whether there is a key, whether the stored logins are encrypted and, if not, why.
  The key itself is never shown.
- **What holds encryption back: an older image that the unit could still start.** It could not read the logins, and
  you would miss them in just the outage that makes the unit fall back to it. So the logins stay readable until every
  other con-ng image can read encrypted ones: on the SLC the other bank; on the Opengear the flash and the images on the
  internal USB drive (second, previous, staged). `con-key status` names the image. Put this version or a later one
  there, and the rest happens by itself, at the latest at the next start. `con-key encrypt` does it at once or says what is
  in the way; on the Opengear it offers to erase a *previous* image if only that one is, and the running system is confirmed.
  While the Opengear's internal USB drive is not in use (away, or never prepared), con-ng cannot look at its images and leaves the
  logins as they are.
- **Installing an older image** turns it round by itself: the logins are first stored readable again, and
  `con-update` or `con-flash` says so. If one of them cannot be read, nothing is installed, and it is named.
- **An image that gets there another way** (the SLC's card written in a reader, the Opengear's network recovery) finds the encrypted
  logins missing, and a TACACS+ or RADIUS check falls back to the unit's own passwords. Back on the newer image they are there
  again. On the Opengear, `con-flash install` or `restore-stock` run **by an image older than this feature erases the key**.
- **If the key is lost** (a defective chip, or the case above), or the settings come from another unit, the encrypted logins cannot
  be read by anyone. The unit says so (ALERT, `con-key status`, and beside each system or setting), sends nothing in
  their place, and asks you to **enter them again**. The consoles, the users and everything else work as before. `con-key create` makes a new key.
- **Restoring a backup** on the unit that made it brings the TACACS+ or RADIUS secret back. On another unit, or after a factory
  reset, that secret must be entered again. **An older con-ng refuses such a backup** (it cannot read the encrypted secret):
  to go back to one, make the backup after the older image is installed, when the logins are stored readable again.
- **A factory reset** makes a new key and destroys the old one. (An Opengear that runs from the network keeps it: the settings in its
  flash stay too.)
- **"Cannot be read" is not "lost".** If the flash chip or its driver does not answer, restart the unit and look at `con-key status` before you enter
  anything again. Until then a TACACS+ or RADIUS check that needs its secret refuses logins.
- **If the unit says "switch it off and on"** after `con-key create` (an SLC), do not restart it: use `con-power shutdown`, then unplug it and plug it in again.
- **An Opengear that was not unpacked whole at its start** (an ALERT says so) uses the key and the logins as they are, but changes
  neither: write a good image first.

What it does not protect against: whoever has the **whole unit** has the key too; so has root on the running unit. On the
Opengear a copy of the whole flash chip holds both the key and the settings. The users' password hashes, the
web certificate's key and the unit's SSH host key are not encrypted. And **what was stored readable before** may
still be found in old backups, in old settings copies on the log card, or in freed places of a card or
drive: to be sure, change those passwords once they are encrypted.

### 9.4 The right password, and still not in

A device's page can set cookies for the unit's whole address (section 2), also ones that last for months. The unit is
not broken then, and a restart does not help. You see one of these:

- `No answer. Trying again every few seconds.`, even after the right password: there are too many cookies;
- `431 Request Header Fields Too Large`, or no login page at all: the same;
- `The password was right, but this browser did not keep the login`: a page changed the login's cookie.

**The quickest way in is a private window** (Ctrl+Shift+N in Chrome and Edge, Ctrl+Shift+P in Firefox, *File*, *New
Private Window* in Safari), or another browser. SSH and the serial console are not touched by it.

To cure it, close the pages of devices, then remove the address's cookies: click the sign to the left of the address,
then *Cookies and site data* (Firefox: *Clear cookies and site data*; Safari: *Settings*, *Privacy*, *Manage Website
Data*). Log in again, and look at which device did it. The same goes for mothership.

## 10. The SLC's card and its two banks

The unit's internal CF card (245 MB) holds two copies of the system, bank 1 and bank 2,
and the settings, on a layout of this project's (2026-12-04):

| partition | what | size | format |
|---|---|---|---|
| 1 | bank 1 system (root filesystem) | 64 MB | SquashFS, read-only |
| 2 | settings and state: users, ports, network, certificate, notice, root's password hash, the unit's SSH host key, the FPGA design file | 80 MB | ext4 (with a journal) |
| 3 | bank 1 kernel | 16 MB | none: the kernel image itself |
| 5 | bank 2 system | 64 MB | SquashFS, read-only |
| 6 | bank 2 kernel | 16 MB | none: the kernel image itself |

**The formats** (since the release after 0.1.0-preview1; before that every filesystem was ext2). A system is
a SquashFS image: compressed (about 12 MB), and never written once it is on the card.
What belongs to one unit is therefore on the settings, not in a system: its SSH host key
and its copy of the FPGA design file. The settings are ext4 with a journal, so a power cut
during a write leaves them consistent; a settings filesystem of before gets its journal at
the first start of a system that has this (about 12 seconds longer, once; nothing on it
changes, and an older system on the other bank still reads it). The boot loader reads
neither: it reads the partition table and the kernel.

**Other media.** The unit can mount FAT (12/16/32), exFAT and NTFS (their drivers are
loaded when one is mounted: `mount -t vfat|exfat|ntfs3 DEVICE DIR`) as well as ext2, ext3
and ext4, and has the tools to make and check ext (`mke2fs`, `e2fsck`, `tune2fs`,
`resize2fs`), FAT (`mkfs.fat`, `fsck.fat`, `fatlabel`) and exFAT (`mkfs.exfat`,
`fsck.exfat`). There are none for NTFS: it is mounted, never made or repaired here. No
network filesystem is included. The log card is ext4 with a journal (ext2's features and
the journal only), as `con-logcard format` makes it; a card made before gets its journal
the first time it is mounted, its logs kept, and an older system still reads it.

The boot loader (Lantronix's, in the unit's flash, unchanged) starts the bank its record
names, bank 2 unless chosen otherwise (`con-update boot`, below); after four starts in a row
that do not complete, it starts the other one. Both banks use the same settings.
It keeps its record (the bank, the count of starts) on a small EEPROM chip; `cat
/sys/bus/i2c/devices/0-0057/spare` shows the chip's last 36 bytes (92–127), which the boot
loader does not use, as 72 hex digits. Nothing on the unit writes them.

- **When is a start good?** When the SSH server greets, the console service answers and the users' accounts are
  in place, all for one minute. Network, log card, login servers and clock do not count. Nor does an SSH server that is full
  (a flood of connections takes every place): it answers that it is, so it works.
- **A new system that does not start well** is given up by the unit itself: after 10 minutes it says on the
  serial console, in the activity record and on the web page (if it answers) what is missing, and restarts a minute later. After at
  most four restarts the boot loader is back on the other bank, and an alert there says what had been missing in the new one.
- **It does not restart by itself**
  - while someone is logged in on the serial console, an administrator over SSH, or the console service
    was stopped by hand. A program left running in the background of the serial console counts too: the unit names it;
  - while people are on device ports or systems, by the web page, SSH or mothership, also if they only watch, or have a remote screen open: for an hour
    at most in one start, so that a forgotten session does not keep a bad system for ever. Then the warning comes, and a minute later the restart;
  - for an hour after an administrator pressed **Do not restart for an hour** on the web page;
  - when a start of this system was good before: then a setting or the card is the cause, not the system;
  - when the other bank holds nothing that can be started, or after four restarts of the same system.

  It then stays as it is, says so once, and goes on looking. If both banks hold new systems and neither is good, the unit
  restarts at most ten times in all and then stays up.
- **Not covered:** if the systems of both banks hang before any program of con-ng runs, the unit restarts for ever, and only
  the boot loader's prompt on the serial console helps.
- **A system never seen good is not taken as good because you restart it.** Four restarts in a row by hand within its
  first minutes go to the other bank, as four power cuts do.

- **An update from the web UI**: **⚙ Settings → Update** (administrators). Choose the
  release's kernel and system files, paste each one's SHA-256 from the release's `manifest`
  (both, even to write one of the two again), and press **Write to bank N**: they go to the bank the unit is not running, are read back and
  compared, and the settings are not touched. Keep the page open meanwhile. When both of
  one release are written, **Restart into bank N** makes that bank the next start's and restarts the
  unit. A write that fails or is cut off leaves the running bank as it was; write again.
  The SHA-256 proves that the file is the one the manifest names; it does not prove who made
  it. The release's manifest is signed: check the signature on your own computer
  before you copy the sums ([how, on Linux, Mac and Windows](../installer/slc/README.md#verifying-a-release)).
- **Back to the former system**: while nothing has been written since the unit started, the same tab has **Go back: restart into bank N**,
  if that bank holds a kernel and a system that can be started; otherwise it says why not. By command: steps 2 and 3 below.
- **An update by command** (typed on the unit; first copy the two files there, from your PC: `ssh admin@UNIT "cat > /tmp/NAME" < FILE`) goes to the bank the unit is not running (`doas con-update status` says
  which runs, and the words to use now), in three steps:
  1. write that bank's kernel and system: for bank 2 `doas con-update kernel2 SHA256
     < uImage` and `doas con-update rootfs2 SHA256 < system.squashfs`, for bank 1 `kernel1`
     and `rootfs1` (from a Linux PC with this repository and the build VM, `tools/slc-push.sh` with the same
     names does it). The files and their SHA-256 are in the
     release's `manifest` (`kernel` and `system` lines);
  2. `doas con-update boot N`, N that bank's number: the next start runs it (it checks that
     the bank holds a kernel for this unit and a system, and refuses a bank without
     either, or whose system has no modules for that kernel's version; two releases with
     the same kernel version it cannot tell apart. It does not restart the unit);
  3. `doas con-power restart`.

  If the new system does not come up, the boot loader starts the old bank again by itself
  after four starts that nothing confirmed. Until the restart, `doas con-update boot` with
  the old bank's number undoes step 2; `bootsel N` at the boot loader's prompt on the
  serial console does the same.
- **When an update is refused.** The other bank is written only while the running system is known
  to work, as it may otherwise hold the only one that does.

  | The unit says | What to do |
  |---|---|
  | this start is not confirmed | wait a minute or two after a start. If it stays so, the serial console and the activity record say after 10 minutes what is missing |
  | the unit runs from its rescue copy in RAM | write the running bank's own system, **of the same release as its kernel**: `doas con-update rootfs2 SHA256 < FILE` for bank 2, `rootfs1` for bank 1. Then restart |
  | this rescue copy was asked for, and there is no other to go back to | restart: the bank's own system runs again. Write the other bank from there |
  | the unit runs from bank N | the kernel of the running bank is not written: write the other bank |
  | none of these helps, and someone is at the unit's serial console | `doas con-update no-way-back` |

  `no-way-back` allows the update all the same, from the web UI too, for one hour or until a kernel and a system
  are written. It asks for the unit's name, and the activity record keeps it. `con-update boot N` is not
  held back by any of this. It also starts the boot loader's four tries anew.
- **The restart after an update** is refused as in section 9.2, and then nothing has been switched: the next start is
  still the running bank's. Press the button again later.
- **From 0.1.0-preview1 or older** (once): its `con-update` takes only ext2 systems, so
  the release's own is used for this one update. It is published beside the images
  (`con-ng-VERSION-con-update`, the manifest's `update` line). On the unit, with B the
  release's address and the names and sums from its manifest, as one command (each
  line ends in `&&`, so a step runs only when the one before it succeeded):

      wget -O /tmp/con-update B/con-ng-VERSION-con-update &&
      [ "$(sha256sum < /tmp/con-update | cut -d' ' -f1)" = UPDATE-SHA256 ] &&
      wget -O - B/con-ng-VERSION-uImage | doas sh /tmp/con-update kernel1 KERNEL-SHA256 &&
      wget -O - B/con-ng-VERSION-system.squashfs | doas sh /tmp/con-update rootfs1 SYSTEM-SHA256 &&
      doas sh /tmp/con-update boot 1 &&
      doas reboot

  (bank 1 here, for a unit running bank 2; `kernel`, `rootfs` and `boot 2` for one
  running bank 1). The second line compares the script with the manifest's `update` line
  before it is run. **"written and verified" must appear twice**, once for the kernel
  and once for the system, before the unit restarts. If any step fails, the ones after it
  do not run: nothing has been switched, and the unit keeps running as it was, on the bank
  it runs now (start again from the first line once the cause is mended). The release's
  own script is used for `boot` too: it refuses a bank that has no system, which the old
  one does not look at. The old kernel cannot read SquashFS, so the new con-update says
  that it did not look inside the image; it still compares what it wrote with the sum.
  After the restart the unit's own `con-update` does the other bank the usual way. The
  unit keeps its settings, its SSH host key and its link to mothership.
- **Bank 1 is the "last known good" copy**, written only on purpose, once a version has
  proved itself: `tools/slc-push.sh kernel1` and `rootfs1` (or `con-update kernel1|rootfs1`
  on the unit). The partition the system runs from is never written.
- This system's kernel needs the 16 MB kernel partitions of this layout: a unit with the
  stock card layout is converted by writing it a whole card (`tools/make-card.sh` from the
  old card's image, then `tools/card-image-write.sh`), not by an update.
- On a Linux PC, `tools/make-card.sh` makes a whole card image with this layout from a build and an old
  card's image; `tools/card-image-write.sh` writes it to the card in a USB reader.

## 11. The Opengear: button, updates, drive

The unit's system is one file, `image.bin`, in its flash memory, and runs from memory. The settings are
beside it in the flash. The boot loader (Opengear's own) and the block with the unit's network addresses
are never written.

### 11.1 The Erase button and the LEDs

> **Not yet tried on hardware**: the button's reset and the LED patterns below are tested in software only.

**A factory reset while con-ng runs** takes two steps, so that nobody does it by accident:

1. Press the Erase button once and let go. Nothing is reset. The button is armed for 30 seconds.
2. Within them press it again, **hold it for 10 seconds**, and let go.

Letting go earlier cancels it. So does holding it for more than a minute: nothing is reset then. The
reset starts only when the button is let go. Each step is said at the serial console, in the log, in the
activity record and in the web UI.

- **It deletes** the users (back to `root` / `default`), the port settings, the network settings (back to
  section 1), the certificate, the SSH host key, the login notice, the activity record, the port
  logs, the systems with their passwords and keys, the USB consoles, the setting for copies on a server, the link
  to a mothership and the unit's policy for it, the copies of the settings on the internal USB drive, and the recovery
  store's settings and files. A master key is replaced by a new one (section 9.3). The system itself stays, and the
  unit restarts. By command: `con-reset`, as `root`.
- **To switch it off**: ⚙ Settings → Restart and reset → *Erase button*, or `con-panel factory-reset off`. A press is then
  logged and does nothing. A factory reset by command switches it on again. **With it off there is no way back
  in when every password is lost** but the boot loader's network recovery: keep a backup.
- **Held while the unit is switched on or restarts**, the same button does something else: the
  boot loader's own network recovery starts, which loads an image over the network
  ([install guide](../installer/opengear/README.md)). `con-panel` does not change that.

| LEDs (top, bottom) | meaning |
|---|---|
| both on | starting, being reset, or the flash is being written |
| top on, bottom blinks slowly | running |
| top on, bottom blinks fast | the Erase button is armed (step 1) |
| both blink in turn | the button is held (step 2) |
| both blink together | held long enough: let go |
| top blinks, bottom on | the console service does not run, or a reset failed |

The LEDs of the network sockets are the hardware's own.

**On an ACM7004-2** the button works the same way, but nothing is said at a serial console: all four sockets are device ports. The
steps are in the log, the activity record and the web UI, and its lights show them: *Power* is the top LED of the table, *Heartbeat* the
bottom one (running: Power on, Heartbeat beats). The other lights:

| Light | meaning |
|---|---|
| Serial | flashes while bytes go to or from a device port |
| Service | the link to a mothership: on while it is up, blinking while the unit has joined one and there is no link, off when it has not joined |
| signal (four) | off |

### 11.2 An update from the web page

The unit's flash holds one image, `image.bin`. A second one is on the internal USB drive, once that is
prepared (section 11.3). The boot loader can only start the flash's: that is why an update is sent and
checked whole before anything is written.

1. **⚙ Settings → Update** (administrators): choose `image.bin`, paste its SHA-256, press **Send and
   check**. Nobody's session ends, and the flash is not touched. The unit checks that the file is whole, that it
   is the one with that sum, and that it is an Opengear image and not the SLC's. It does not check who
   made it: take the file and its sum only from where you trust them.
2. **Restart into it once** (with the drive): a trial. The unit restarts into the new image from the drive;
   the start after that is the flash's again.
3. **Write to the flash and restart**: the page first says who is on the ports. Every session ends, and the
   web page is gone for about five minutes. **Do not cut the power**: a flash half written does not
   start, and then only the boot loader's network recovery (the Erase button held at power-on) helps.

- **With the drive**, the present image is kept on it as the second image when another is sent, if its start
  was confirmed: that is the way back. The port logs on the drive stay.
- **When an update is refused.** The flash is written only while the running system is known to work and
  is kept on the drive as the second image, read back whole.

  | The unit says | What to do |
  |---|---|
  | this start is not confirmed yet | wait a minute or two after a start. If it stays so, the serial console and the activity record say after 10 minutes what is missing |
  | the internal USB drive is not in use | `con-usb status` says why; `con-usb prepare` makes a drive ready |
  | there is no whole second image, and the flash has been written since the start | the last image sent has not run yet: `con-power restart`, then look at the page |
  | the second image runs, as the flash's system did not start well | `con-flash second` and `con-usb prepare` wait: write a good image to the flash first (`con-flash update`, or the page) |
  | this is an image of the drive on trial, and there is no whole second image | `con-power restart`: the flash's system runs again; update from there |
  | the image on the drive is not replaced (`con-flash second FILE`) | it may be the only one that works. Update the flash instead |
  | none of these helps, and someone is at the unit | `con-flash no-way-back` |

  `no-way-back`, as `root`, allows one update (or one `second FILE`) all the same, within an hour, from the page too. It asks for the unit's
  name, and the activity record keeps it.
- **If the unit cannot restart after the write** (a restore is going on, say), the page says so, and the new
  system runs from the next restart: `con-power restart`. Do not send the image again.
- **Without the drive** (and with the update allowed as above), the image is held in memory, for 15 minutes, and only if about 10 MB stay free beside
  it; if not, the page says so and nothing is changed. There is then no trial and no second image, and the port logs, which are in memory,
  are lost at the restart. `con-usb prepare` first is better.
- **The settings** and their copies on the drive are not touched.
- **"The last write to the flash did not come to its end"** on the page: do not restart the unit or
  switch it off. Write the image that is shown as ready again, or send one if none is. Without the drive the
  image in memory then stays until it is written; if there is no room for another beside it, another is
  refused.
- **"con-flash may still be at work"**: nothing more was heard of a write. Do not restart the unit;
  `con-flash status`, as root, says what the flash holds.
- The image sent last counts: one on the drive takes the place of an earlier one in memory.
- `con-usb prepare` does not start while an image is being sent, and none is taken while it runs. It waits up to
  30 s for the page to be done; an image whose sending ends in that time is refused, and has to be sent again.
- By command, as root: `con-flash stage FILE`, `con-flash update --staged`, `con-flash state`.

**On an ACM7004-2** the flash holds two copies of con-ng, in volumes 3 and 5, and an update is one file, `acm7000-flash.img`. It is
written to the volume that does not run, so a power cut meanwhile does no harm.

1. **⚙ Settings → Update**: choose the file, paste its SHA-256, press **Send and write to volume N**. Nobody's session ends, and the next
   start stays as it is. The unit takes only an image made for it, compares the SHA-256, and reads the volume back.
2. **Restart into volume N**: the page first says who is on the ports. Every session ends, and the page is gone for a few minutes.

- **If the new system does not start well**, the unit goes back to the other copy by itself after three starts that nothing confirmed.
- **Go back: restart into volume N** is there while nothing has been written since the unit started: the other volume then
  still holds the system before.
- **An update is refused** while the present start is not confirmed (a minute or two after a start), and while another system is chosen for
  the next start by command (`con-update stay` takes that back). There is no way past that on this unit.
- While con-ng runs from RAM the tab is not there: the installer puts con-ng on the flash first.
- By command, on the unit, with the file copied to it first: `doas con-update image SHA256 < acm7000-flash.img`, `doas con-update boot`, `doas con-power restart`;
  `doas con-update status` shows both volumes.
- The settings are not touched.

### 11.3 The internal USB drive

**Prepare it once**: as `root`, `con-usb prepare`. **Everything on the drive is erased**: the command shows what
is there and asks you to type `erase`. It then holds the second image, the copies of the settings
and the port logs.

An IM4200 has a USB drive inside. con-ng uses it for the port logs, for copies of the settings and
for a second system image. `con-usb status` shows how it is; the web UI's status says the same in
a line. The unit works without the drive: the port logs are then in memory only, and an ALERT
says so.

- **Copies of the settings** are made by themselves when something has changed; the last three
  stay (`con-usb settings`). They hold all that the unit needs to go on: the users with
  their passwords' hashes, the unit's own keys, and the stored passwords and private keys of the
  defined systems, so that these work after a failover too. The password and key for the copies on a
  server (section 9.1) are in them only when encrypted with the unit's master key (section 9.3).
  At a shutdown or restart a last copy is made if something has changed, but a drive that hangs is waited for about a minute only:
  then the last whole copy stays the one that counts, and a later change is only in the flash, or lost if the unit was running on a copy.
- **The copies are not encrypted. Without a master key in use (section 9.3), whoever takes the drive out of
  the unit can read those passwords and keys, with all the other settings**, and log in to your devices with them. With
  one, those logins cannot be read; the rest can. When the logins are first encrypted, the
  older copies are overwritten, except one that waits for your decision. Treat the
  drive like the unit. Before you give either away, do a factory reset, which overwrites and
  erases the copies.
- **`con-usb prepare` overwrites the whole partition that held the copies**, 512 MiB, before it makes
  the drive new: about a minute at 10 MB/s, nine at 1 MB/s; it shows how far it is. If it
  is cut off or fails, the old copies may still be readable, and it says so: run it again. The port logs
  and the recovery store's files are not overwritten: much of them can still be read from the drive afterwards.
- **What overwriting cannot promise:** a flash drive writes new data to other places inside than the old,
  and sets worn blocks aside. Old data can stay in such blocks, where no program on the unit reaches
  it but someone who opens the drive can. This is so for a factory reset and for `con-usb prepare`. To be
  sure, change the passwords and keys, or destroy the drive.
- **The flash's settings cannot be read**: the unit starts with the newest copy and says so
  (ALERT, web UI). It uses the newest copy on the drive, also one from another unit if somebody has
  put that unit's drive in. The defined systems' passwords and private keys, and those for the
  copies on a server, are used from this unit's own copies alone. From another unit's, or if the unit cannot tell whose the copy is,
  they are left out: an ALERT says so, the status line asks for them, and Settings › Systems marks
  the systems without a login. What you change then is kept on the drive. When the flash's settings
  can be read again the changes go there by themselves, if that is safe.
- **Putting an older copy back** (`con-settings restore NUMBER`, the same as `con-usb settings-to-flash NUMBER`) leaves the defined systems (with
  their stored passwords and keys) and the USB consoles as they are, with the rights to them. If you want the copy's, say which, after the
  number: `systems-settings`, `systems-rights`, `usb-settings`, `usb-rights`, the choices of a restore in the
  web UI. If the unit's own cannot be read, this unit's copy gives its own unasked. The USB
  consoles in another unit's copy are never used.
- **The link to a mothership** goes along: the copies hold the unit's enrolment, so after a
  failover it is the same unit to its mothership, with one link, as before. Two cases need a
  look. If the certificate was renewed after the copy in use was made, mothership refuses the
  older one: join again, with a new code. If the unit left its mothership since then, an older
  copy brings the link back: leave again, or remove the unit at the mothership, which ends it
  whatever a copy holds. With another unit's drive the
  link is left out and an ALERT says so: join this unit by itself if it needs one.
- **If the unit cannot tell whose copy it is** (its flash is so damaged that neither the settings nor its network
  address can be read), it starts with the copy, keeps the link to the mothership and leaves out the USB
  consoles with the rights to them; an ALERT says so. Set them up again, or repair the flash: its own come back with it.
- **If it is not certain which settings are the newer ones** (both were changed, or the drive with
  the changes is missing), the flash's are used and some logins are refused until you decide:
  - `con-usb settings` shows who is refused, and what waits;
  - `con-usb settings-to-flash` takes the copy's settings (with a copy in use: the ones in use);
  - `con-usb settings-drop` keeps the flash's; the changes made on the copy are gone.
  - If the flash's settings cannot be written at all, neither command ends it, and only root logs
    in after each start. A factory reset does (hold the Erase button, or `con-reset`): all settings
    are gone then, the copies on the drive too.
- **Root is never refused.** While the drive with the changes is missing, root's older password,
  the one from before the change, may be the one that counts. After you have decided, look at the
  users and set root's password again if in doubt.
- **The second image** starts when the first has failed to start three times, or when you choose
  it with `con-flash try-second`. Chosen so it runs once: the start after it is the flash's system again. After
  failed starts it goes on running until a good image is written to the flash, or `con-flash use-flash` goes back to
  the flash's from the next start on.
- **A new image that does not start well** (what counts is as on the SLC, section 10) is given up by the unit itself: it says
  what is missing, restarts, and after three such starts runs the second image. An image on trial gets one start. It does not
  restart by itself in the cases listed in section 10, nor when the drive has no other whole image, or is not in use.
  One exception: if neither the SSH server nor the console service answers, it restarts whatever ran before, as long
  as that can lead to another image.
  If something under way refuses the restart (a backup, a drive being prepared, `con-key`), it waits ten minutes, then
  restarts all the same: by then it more likely hangs than works. Only a write to the flash, and settings being put in
  place, are always waited for.
- **Whether an image was good before** is kept on the internal USB drive. If the drive comes into use late, the unit asks
  again; if it is not in use within an hour of a good start, the image counts as new at the next start.
- **After a factory reset**, copies from before it are erased from the drive, also when the drive was away and comes
  back later.

## Other SLC models

con-ng is written for the SLC16. From the stock firmware (which is the same for every model)
it also knows the other models' I/O boards: an SLC8 (one 8-port board), an SLC32 (two
16-port boards) and an SLC48 (three). It finds the boards at each start and numbers the
ports on from one board to the next (SLC48: ports 1-48); the web UI and SSH follow. **This is
tested on an SLC16 only.** On another model, check its CF card's layout and boot loader first
(they may differ), keep a copy of its card, and report what `slc-fpga id` and the boot line
`fpga: loaded ...` say.
The kernel also knows the newer board (model 97, the SLB882): its clock is a DS1337 rather
than a MAX6900, chosen by the model in the unit's product block, and its two AC inlet inputs
are shown as they read in `/sys/firmware/x15/ac_inlet1` (the secondary inlet) and `ac_inlet2`
(the primary): 1 means that the inlet has failed (from the stock firmware's code; not tested
on such a unit; section 6.4). On the models with USB ports (49-97) the log card is a USB drive (section 7).
