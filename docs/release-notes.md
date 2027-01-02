# Release notes

## 1.0.1-rc1

A release candidate with fixes, and a third kind of unit. A star in the [feature table](features.md) marks what is tested in
software only. Updating from 1.0.0-rc1 takes no special steps: the web UI or the usual commands.

### New: con-ng for the Opengear ACM7004-2

Tried on one ACM7004-2-LMV. It runs the SLC's software, with four serial ports for devices. The
[install guide](../installer/opengear/ACM7004-2.md) has the way back: the factory system stays in the unit's flash. That way back is not
yet tried on hardware. Particular to this unit:

- **Two copies of con-ng in the flash.** An update writes the one that does not run; after three bad starts in a row the unit goes back.
- **Port logs on a USB drive** (256 MB or more, in any of its four USB sockets), with the snapshots, the copies of the settings and
  the recovery store. `doas con-logcard format` makes one ready.
- **Ethernet bonding**: eth0 and eth1 as one, Failover or LACP. Off unless set.
- **Port 1 as the unit's own console**, if you set it. Otherwise all four ports are for devices.
- **The Erase button**: a factory reset in two steps. **The lights** show bytes on the ports and the link to a mothership.

### On every unit

- **Two line-end options for a port's terminal** (View menu, "Line ends (this port)"): *Implicit CR in
  every LF*, for a device whose lines run down the screen like stairs, and *Implicit LF in every CR*, for
  one whose lines overwrite each other. They change the screen only, not the device or the port's log.
- **Changed: time servers are set from the start.** A unit with no time servers of its own, and none from DHCP, now asks 0, 1 and
  2.pool.ntp.org. To stop that, turn the time servers off in the network settings.
- **Fixed: a system that hangs up once it has the password** is now held like one that refused the login, so that con-ng does not try
  again and again and get the account locked.

### On the SLC

- **Recovery store on a small log drive or card.** With a 1 GB drive the store's usual 256 MiB do not fit beside the port
  logs; it is then made as large as fits (16 MiB at least). When there is no store, `con-tftp` and the web page say why.
- **Port logs take three quarters of a small log card or drive at most.**
- **Fixed: a busy start no longer restarts the unit.** With a card in a PC card slot, the kernel could crash in the first
  minute or two if the processor was busy just then, for instance with someone already logged in; the unit then
  started again, several times in a row if it stayed busy.

### On the Opengear IM4200

- **Fixed: a socket whose link comes back** asks for its DHCP address again.
- **Fixed: a backup, a restore or a log that takes over a minute** is answered with its own words, not with those of a password check.

### mothership

- **Updates of an ACM7004-2** from mothership, as for the other units.
- **Fixed:** a unit that has no mothership pinned links only to the address it joined.

## 1.0.0-rc1

A release candidate: everything planned for 1.0 is in, and it is still being proven. It runs on one unit of each make. A star in the
[feature table](features.md) marks what is tested in software only.

### Security: update from 0.1.0-preview1

Two faults of 0.1.0-preview1 are fixed here. We know of nobody who used them.

- **A device behind the unit could take over your login.** Browsers send the unit's login cookie to every port of
  the same name. Whoever ran a web page on another port of the unit's name or address could get that cookie from a person who
  opened the page, and use the unit as that person. mothership was affected in the same way. Now the cookie alone opens nothing.
- **A user named `uplink` or `lighttpd` could lock everybody out.** con-ng uses these names itself. An administrator who
  made such a user stopped user changes from reaching SSH and the serial console, and after the next start no user could log in there.

**What to do:** update ([how](#before-you-update-an-slc-from-010-preview1)). Until then, log out of the unit when you are done, and do not
open other pages under its name or address in the same browser.

### New: con-ng for the Opengear IM4200

con-ng now also runs on the Opengear IM4200 series, tried on one IM4248-2-DAC-X2. The web UI, SSH to the ports,
users and rights are as on the SLC. Where the two differ is in the [feature table](features.md). The
[install guide](../installer/opengear/README.md) includes the way back to the factory system; that way is not yet
tried on hardware.

### New on both makes

- **Systems** NET-A to NET-P: devices on the network reached by SSH and shown as ports.
- **Telnet for systems** that have no SSH. Not encrypted between con-ng and the device, and marked so; nothing is
  saved for the login.
- **Systems with a screen (VNC and Remote Desktop)**: a VNC server's or a Windows computer's screen in the browser, on units
  with 96 MB or more, with Paste and a virtual keyboard. Remote Desktop was tried with Windows 10 Pro.
- **The systems' form**: the connection test is under the address, and login, host key and algorithms are in tabs.
- **USB consoles** USB-1 to USB-16: USB serial adapters as ports (on the SLC only models with USB
  sockets).
- **USB consoles on mothership**, only while they are plugged in. A switch on the unit, off unless set, and asked when
  the unit joins ([user guide](user-guide.md), section 6.1).
- **People from mothership can log in on the unit itself**, with their password or SSH key from mothership, also while
  mothership is not reached. Off unless set on the unit, and mothership's administrator accepts the unit's key first. The
  unit's own users always come first. [User guide](user-guide.md), section 6.5.
- **Mothership: new passwords have at least 14 characters.** Shorter ones that exist go on working there, but are not sent to units.
- **What happened at an alert**: when a device shows one of a port's alert texts, the unit keeps what it showed just before
  and after, and who was connected. *Show what happened* in the alert, or the port's log view, opens it. Nothing is sent
  to the device. On for every port with alert texts whose log is on; Settings, *Alerts*, *Snapshots* changes that. **It can hold
  passwords the device echoed, and is not removed by age.**
- **Recovery store**: the unit serves firmware files to the devices around it by TFTP, scp and sftp. Off unless set.
- **Password rules**: length, kinds of characters, age, earlier passwords.
- **Copies of the settings on a server**, after a change or daily.
- **Update from the web UI.**
- **Restart and safe shutdown** from the web UI and with `con-power`. After a shutdown the unit stays down until its power
  is unplugged and plugged in again, and its serial console says when it is safe to unplug, and which port logs could not be
  written to the end, or that the activity record or the USB consoles file could not. `halt` and `poweroff` now do this too.
- **A UPS over the network**: con-ng follows one or two UPSes at a NUT server (many NAS and Linux servers have one), with
  alerts for battery, low battery and more. If you switch it on, the unit shuts itself down safely at a low battery, and
  starts again after 30 minutes if you want that too. Off unless set. No UPS on USB.
- **A master key** can encrypt the logins that con-ng saves for other devices: the systems' passwords and keys, those for the
  copies on a server, the SNMP secrets, and the secret for a TACACS+ or RADIUS server. It lies in the unit's board flash, in no
  backup. A unit has none until you make one with `con-key create`.
  [User guide](user-guide.md), section 9.3.
- **An update keeps a way back.** The unit writes an update only while the running system is known to work and, on an
  Opengear, a copy of it is on the internal USB drive. `con-update no-way-back` (Opengear: `con-flash no-way-back`)
  allows it all the same.
- **Static routes**, IPv4 and IPv6, in the network settings and with `con-net route`.
- **Neighbours**: the switches heard by LLDP and CDP on eth0 and eth1, in the network settings and with
  `con-net neighbours`. The unit announces itself by either only where you turn it on. Units with less than 128 MB of
  memory (the Opengear IM4200, and some SLC models) only send: they have too little to listen.
- **DHCP server on eth1**, for a laptop plugged into the unit. Off unless set.
- **Restore** has four checkboxes: settings and rights of the USB consoles, and settings and rights of the systems. All are
  off unless you tick them.
- **AES-128 can be turned off** in the web UI's TLS, for audits, and `con-crypto` shows the algorithms or puts the
  defaults back.
- **The login notice** is shown at the serial console before the login.
- **The activity record** keeps logins and changes in a file of their own, and has the serial console's logins too.
- **A user can no longer have the name of any of the unit's own accounts**: `uplink` and `lighttpd` were missing from
  the list. With such a user, the unit stopped passing user changes on to SSH and the serial console, and after its next
  start let no user in there. A unit that has such a user (`root` too, on an SLC that took an Opengear's backup) now
  leaves out only that one, who still has the web UI, and says so on the Users page, in the log and after a restore.
  Make a user with another name, then delete that one.
- **A login's cookie is no longer enough.** Browsers send con-ng's cookie to every other port of the same name, so also to
  a device that has a port there. The pages now have a second secret, which stays in the browser's storage for con-ng's own address. The
  same on mothership. [User guide](user-guide.md), section 2. If a device's page spoils your login by its cookies, the page says so, and what helps (section 9.4).
- **A break over SSH**: `~B` in an SSH session on a port now reaches the device; until now it was lost, while the SSH
  client was told that it had been sent. For scripts, `ssh -p 3003 USER@UNIT break`, `sysrq LETTER` and `dtr`;
  each is in the activity record, and the people at the port are told of a SysRq and a hang-up.
- **Hang up**: DTR dropped for a second, from the terminal's Keys menu or by SSH, for devices that then log off.
- **Changed**: any other command given to a port's SSH (`ssh -p 3003 USER@UNIT WORDS`, `scp`) now ends with a short help and
  exit status 2. Until now it was ignored and the terminal opened, so a script that piped its input into
  such a call must leave the words out.
- **Limits on SSH connections that have not logged in**, so that a flood does not keep you out: when all places are taken, a newcomer gets
  the place of one that has not logged in.
- **While the unit's own service restarts**, SSH still refuses a password that has expired and holds off an address after
  five wrong ones, as it does otherwise.
- **SSH and the system log come back by themselves**: when the SSH server, the one of the device ports, the system log
  (kernel messages included) or the program that watches over these
  ends unasked, it is started again within half a minute.
- **The unit keeps its SSH host key** when a check of it fails once, for want of memory say. A key file that cannot be used
  is no longer overwritten: it is kept beside the new one, and the log and the activity record say so.
- **The DHCP server's leases** end in time whatever happens to the unit's clock.
- **What is typed as the name at the serial console** no longer reaches the system log when there is no such user: it may
  have been a password.
- **`con-mothership policy` is in the activity record**, as the same change on the web page is.
- **The version** is shown beside the build's commit on the Update page, by `con-update status`, on the front panel and on mothership.
- **A new system that does not start well is given up by the unit itself.** A start counts as good once the SSH server, the
  console service and the users' accounts have been there for a minute. If they are not after 10 minutes, the unit says what is
  missing and restarts, until the other system runs again. Never while someone is at work on it (people on device ports or systems: for an hour at most), never a system that
  had a good start before, and never without an end. An administrator can hold the restart on the web page.
- **A damaged list of set-aside logs** no longer lets a log of a former system or USB console be seen: all their logs are
  set aside, and the activity record says so.
- **Fixed: another device's last lines.** Give the settings of a USB console to another adapter, or a system another address or TCP
  port, and whoever opened it next was shown up to 64 KiB of what the former device had sent. That is forgotten now; the port's
  log stays, as before.
- **Fixed: `con-net confirm` right after a change.** Given within seconds, before the change was applied, it answered that nothing
  waits, and the change was rolled back. It now waits for the change, up to 20 seconds, and says so if it is not applied by then.
  A confirmation that comes as the change is rolled back says so, on the web page too, instead of *confirmed*. And a second
  network change made before the first one was applied no longer drops the first.
- **Fixed: a boot loader's prompt gives its alert.** An alert text on a line without an end (`rommon 1 >`, `switch:`,
  `grub rescue>`, a crash's last words) gave none until the line ended. It now comes after 2 seconds of silence, once. The same
  prompt seen again waits until nobody has typed for a minute.

### New on the SLC

- Rights from the login server (RADIUS, TACACS+).
- **Restart from the front panel**, which can be turned off.
- SNMPv3 traps; a port's output to a syslog server.
- Power supply state, on models with two supplies.
- Fixed: the alert of a critical board temperature is now in the unit's log, its syslog and the activity record too. Before,
  only mothership got it.
- The system is a compressed read-only image (SquashFS), the settings and the log card have a journal, and the unit
  restarts by itself when the system hangs.
- The unit can read cards and sticks with FAT, exFAT or NTFS. The log card itself stays ext4.
- The port logs take at most 512 MB of the log card, the oldest days going first.

- **A port that was never logged**: at a start, the folder of a port's log could be made without the right to enter it,
  and nothing was then written there. Such a folder is put right at the next start.

### New on mothership

- An installer, a login notice and a `version` command. How to install: [mothership-install.md](mothership-install.md).
- Limits on connections. Rights are checked again at the moment of each change.
- **A unit's defined systems through a mothership**, if the unit's own setting allows it. It is off until an administrator
  turns it on, on each unit, also after this update. Passwords and keys stay on the unit; but who opens a system on mothership
  is logged in to it. [User guide](user-guide.md), section 6.1.
- **A restart of a unit from mothership**, if the unit allows it (off by default). No shutdown.
- Alerts of a defined system can be closed on mothership.
- The device's page says when the unit joined.
- Updates of con-ng brought to units by mothership, off on every unit until its own
  administrator turns it on (section 6.1 of the user guide says what that gives away).

### Before you update an SLC from 0.1.0-preview1

1. **Make a backup** (⚙ Settings → Backup), and keep it off the unit.
2. **Update mothership first**, if you have one. An older mothership closes all of a unit's open alerts when the unit
   reports a temperature event.
3. **Use the new release's own `con-update` for this one update.** The one in 0.1.0-preview1 does not take the new system
   format. [The user guide](user-guide.md), section 10, has the steps. After that, the web UI can do it.
4. The release format has changed. An old installer package refuses a new release and changes nothing: use the one
   published with the release.

What behaves differently afterwards:

- eth1 no longer takes an address from IPv6 router advertisements unless you turn that on.
- A factory reset makes a new SSH host key, so SSH clients warn once. It does not erase the log card.
- A script that opens many SSH connections at the same moment may be refused some. Open them one after the other.
- Everybody logs in to the web UI again, as after every restart. The browser must run JavaScript and keep site data for the unit's
  address; the login page says so if it does not. `Save link as` on a download no longer works: click the link.
- **A script that uses the web UI's interface** gets `200` for a login that worked, not `303`, and must send the header
  `X-Con-Ng-Key` of that answer with the cookie. With the cookie alone it gets `401`.
- `PUT /api/crypto` must name the TLS ciphers (`tls_ciphers`), for those who use the web UI's interface in scripts.

### If you go back to an older version

The older version does not know the newer settings:

- The login's cookie is enough again.
- It offers AES-128 again, whatever you chose.
- It does not run the DHCP server on eth1.
- It runs without your static routes and without announcing the unit (LLDP, CDP), and a network change made there drops both.
- **Logins encrypted with the master key**: it cannot read them. `con-update` and `con-flash` store them readable again before they
  write an older version, and say so. An older version that gets on the unit another way finds them missing.
- It shows a system reached by Telnet as an SSH one, and does not connect to it. Leave it as it is.
- Its front panel has no restart, and it leaves that setting alone. It takes a backup made with it.
- It drops the password rules and the record of earlier passwords the next time it saves the users.
- It does not know rights from the login server. With rules for these that name a USB console or say `none`, it cannot
  read the login server's settings at all: **logins are then not checked with the server**. Remove such rules first.
- It refuses a backup that holds systems, SNMP settings, USB consoles or a secret encrypted with the master key. Keep a backup made by the old version.

### Not there

No time zone setting (all times are UTC) and no firewall in the unit. Keep the units on a management network.

## 0.1.0-preview1

The first public preview, for Lantronix SLC console servers with the X15 board.
