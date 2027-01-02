# What con-ng does on each make

For 1.0.1-rc1. The [release notes](release-notes.md) say what is new since 0.1.0-preview1. How to use each feature is in the [user guide](user-guide.md).

"N/A": the hardware does not have it. "No" and "not yet": con-ng does not do it on that make, and why. "Low-RAM version": the IM4200 has 64 MB of memory (con-ng can use 48 MB of it: the flash takes up part of the address range) and runs a version of con-ng of its own.
A star (*) marks what has been tested in software but **not yet tried on that make's hardware**.
The ACM7004-2 runs the SLC's software, so much of what is starred there has been tried on an SLC.

| | Lantronix SLC / SLB (X15 board; SLB untested) | Opengear IM4200 | Opengear ACM7004-2 |
|---|---|---|---|
| **PORTS** | | | |
| web terminal, several people on a port, watch only | yes | yes* (the web UI and a device on a USB console are tried, a device on a serial port is not) | yes* (the web UI is tried, and the ports without a device) |
| SSH to each port | 3001 and up | 3001 and up* | 3001 to 3004* |
| break, SysRq and hang-up (DTR), from the web and by SSH (`~B`, or a command) | yes* (a break from the web is tried) | yes* | yes* |
| port settings, port logs, search in the log | yes | yes* | yes* |
| Find speed | yes | yes* | yes* |
| alerts for texts a device sends | yes | yes* | yes* |
| what a port showed around an alert (snapshots) | yes* | yes* (without the USB drive: in memory, fewer and shorter) | yes* |
| everything a port shows, sent on to a syslog server | yes* | not yet (low-RAM version) | yes* |
| USB serial adapters as ports (USB-1 to USB-16) | models with USB sockets* | yes, tried with a Cisco's USB console | yes* |
| devices reached by SSH as ports (NET-A to NET-P) | yes | yes* | yes* |
| devices reached by Telnet as ports (not encrypted) | yes* | yes* | yes* |
| **USERS** | | | |
| administrators and users, rights for each port (watch, use, manage) | yes | yes | yes* |
| password rules | yes* | yes* | yes* |
| RADIUS and TACACS+ | yes* | yes* | yes* |
| rights from the login server | yes* | not yet (low-RAM version) | yes* |
| login notice (web, SSH, serial console) | yes | yes | yes* |
| a stolen login cookie opens nothing (also on mothership) | yes* | yes* | yes* |
| activity record | yes | yes | yes |
| `doas` for administrators | yes | No: the commands are for root | yes |
| **NETWORK** | | | |
| DHCP or a fixed address, IPv6, two sockets | yes | yes | yes* (DHCP on eth0 is tried) |
| DHCP and a fixed address at once on eth0 | not yet (one or the other) | yes | not yet (one or the other) |
| an unconfirmed change is undone | yes | yes | yes* |
| DHCP server on eth1 (off unless set) | yes* | yes* | yes* |
| static routes, IPv4 and IPv6 (up to 16) | yes* | yes* | yes* |
| Ethernet bonding: eth0 and eth1 as one, Failover or LACP (off unless set) | No: built, and not offered before a trial on the hardware | not yet (needs a check of its network switch) | yes* |
| systems with a screen: VNC and Remote Desktop (RDP) in the browser | yes, on units with 96 MB or more, with a virtual keyboard; one screen at a time tried on an SLC16, RDP with Windows 10 Pro | No (low RAM); through mothership later | yes* |
| neighbours (LLDP, CDP): the switches heard; announcing the unit, off unless set | yes* (SLC models with less than 128 MB: sends only) | sends only: too little memory to listen | yes* |
| time servers (up to 3, or from DHCP) | yes | yes | yes |
| time zone | No: all times are UTC | No: all times are UTC | No: all times are UTC |
| firewall | No (keep the unit on a management network, or behind your own) | No (the same) | No (the same) |
| syslog server for the unit's log | yes | yes | yes* |
| SNMPv3 traps | yes* | not yet (low-RAM version) | yes* |
| choice of TLS and SSH algorithms | yes | yes | yes* |
| **FILES AND SETTINGS** | | | |
| where the port logs are | log card | internal USB drive, else memory | a USB drive of 256 MB or more in one of its sockets; without one, none |
| recovery store: TFTP, scp, sftp | on the log card (scp and sftp*) | on the internal USB drive* | on that USB drive (scp and sftp*) |
| settings backup and restore in the web UI | yes | yes | yes* |
| copies of the settings on a server | yes* | yes* | yes* |
| copies of the settings kept in the unit | on the log card | on the internal USB drive | on that USB drive; and one in the flash, from which a start makes damaged settings anew* |
| saved logins for other devices encrypted with a master key of the unit (`con-key`; none until you make one) | yes | yes | yes |
| **SYSTEM** | | | |
| update from the web UI | yes* | yes* | yes* (by command it is tried) |
| a second system to fall back on | the other bank | an image on the internal USB drive | the other of two copies in its flash |
| an update is refused while there is no system to go back to | yes* | yes* | yes* |
| the original firmware is kept in the unit | No (replaced: con-ng takes both banks; keep the card or a copy) | No (replaced: the flash is too small for both; keep a copy) | yes, beside con-ng in the flash (starting it again*) |
| restart from the web UI and by command | yes (by command; from the web UI*) | yes (by command; from the web UI*) | yes (by command; from the web UI*) |
| restart at the unit | front panel* | No (its button is the factory reset) | No (its button is the factory reset) |
| safe shutdown (stays down until it is unplugged) | yes* | yes | yes |
| factory reset at the unit | front panel | Erase button* | Erase button* |
| a serial console of the unit's own | yes | yes | serial port 1, if you set it*; otherwise all four ports are for devices |
| front panel display and keys | yes | N/A | N/A |
| status LEDs | N/A | two* | four* (Power, Heartbeat, Serial, Service) |
| power supply state | yes* (with two supplies) | No: the unit cannot tell | No: the unit cannot tell |
| a UPS over the network (NUT): alerts, and a safe shutdown at its low battery if set | yes* | yes* (an encrypted link takes about 0.9 MB of memory while it is set) | yes* |
| temperature | yes | No (no sensor found) | yes |
| web certificate by acme.sh | yes | yes | yes* |
| link to a mothership | yes | yes | yes |
| mothership's users log in on the unit itself, also while mothership is not reached (off by default) | yes, up to 1000 (tried with a few) | yes, up to 200 (tried with a few) | yes, up to 1000* |
| defined systems through a mothership (off by default) | yes* | yes* | yes* |
| restart from a mothership (off by default; no shutdown) | yes* | yes* | yes* |
| USB consoles through a mothership (while plugged in; off unless set) | with USB sockets* | yes* | yes* |
| updates of con-ng brought by a mothership (off by default; one unit first, then the others) | yes* | with the internal USB drive* | yes* |
