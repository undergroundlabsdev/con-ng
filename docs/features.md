# What con-ng does on each make

For 1.0.0-rc1. The [release notes](release-notes.md) say what is new since 0.1.0-preview1. How to use each feature is in the [user guide](user-guide.md).

"N/A": the hardware does not have it. "No": con-ng does not do it on that make.
A star (*) marks what has been tested in software but **not yet tried on that make's hardware**.

| | Lantronix SLC / SLB (X15 board) | Opengear IM4200 |
|---|---|---|
| **Ports** | | |
| web terminal, several people on a port, watch only | yes | yes* (the web UI and a device on a USB console are tried, a device on a serial port is not) |
| SSH to each port | 3001 and up | 3001 and up* |
| break, SysRq and hang-up (DTR), from the web and by SSH (`~B`, or a command) | yes* (a break from the web is tried) | yes* |
| port settings, port logs, search in the log | yes | yes* |
| Find speed | yes | yes* |
| alerts for texts a device sends | yes | yes* |
| what a port showed around an alert (snapshots) | yes* | yes* (without the USB drive: in memory, fewer and shorter) |
| a port's output to a syslog server | yes* | No |
| USB serial adapters as ports (USB-1 to USB-16) | models with USB sockets* | yes, tried with a Cisco's USB console |
| devices reached by SSH as ports (NET-A to NET-P) | yes | yes* |
| devices reached by Telnet as ports (not encrypted) | yes* | yes* |
| **Users** | | |
| administrators and users, rights for each port (watch, use, manage) | yes | yes |
| password rules | yes* | yes* |
| RADIUS and TACACS+ | yes* | yes* |
| rights from the login server | yes* | No |
| login notice (web, SSH, serial console) | yes | yes |
| a stolen login cookie opens nothing (also on mothership) | yes* | yes* |
| activity record | yes | yes |
| `doas` for administrators | yes | No: the commands are for root |
| **Network** | | |
| DHCP or a fixed address, IPv6, two sockets | yes | yes |
| DHCP and a fixed address at once on eth0 | No | yes |
| an unconfirmed change is undone | yes | yes |
| DHCP server on eth1 (off unless set) | yes* | yes* |
| static routes, IPv4 and IPv6 (up to 16) | yes* | yes* |
| systems with a screen: VNC and Remote Desktop (RDP) in the browser | yes, on units with 96 MB or more, with a virtual keyboard; one screen at a time tried on an SLC16, RDP with Windows 10 Pro | no: too little memory; through mothership later |
| neighbours (LLDP, CDP): the switches heard; announcing the unit, off unless set | yes* (SLC models with less than 128 MB: sends only) | sends only: too little memory to listen |
| time servers (up to 3, or from DHCP) | yes | yes |
| time zone | No: all times are UTC | No: all times are UTC |
| firewall | No | No |
| syslog server for the unit's log | yes | yes |
| SNMPv3 traps | yes* | No |
| choice of TLS and SSH algorithms | yes | yes |
| **Files and settings** | | |
| where the port logs are | log card | internal USB drive, else memory |
| recovery store: TFTP, scp, sftp | on the log card (scp and sftp*) | on the internal USB drive* |
| settings backup and restore in the web UI | yes | yes |
| copies of the settings on a server | yes* | yes* |
| copies of the settings kept in the unit | on the log card | on the internal USB drive |
| saved logins for other devices encrypted with a master key of the unit (`con-key`; none until you make one) | yes | yes |
| **System** | | |
| update from the web UI | yes* | yes* |
| a second system to fall back on | the other bank | an image on the internal USB drive |
| an update is refused while there is no system to go back to | yes* | yes* |
| restart from the web UI and by command | yes (by command; from the web UI*) | yes (by command; from the web UI*) |
| restart at the unit | front panel* | No (its button is the factory reset) |
| safe shutdown (stays down until it is unplugged) | yes* | yes |
| factory reset at the unit | front panel | Erase button* |
| front panel display and keys | yes | N/A |
| status LEDs | N/A | two* |
| power supply state | yes* (with two supplies) | No |
| a UPS over the network (NUT): alerts, and a safe shutdown at its low battery if set | yes* | yes* (an encrypted link takes about 0.9 MB of memory while it is set) |
| temperature | yes | No |
| web certificate by acme.sh | yes | yes |
| link to a mothership | yes | yes |
| mothership's users log in on the unit itself, also while mothership is not reached (off by default) | yes, up to 1000 (tried with a few) | yes, up to 200 (tried with a few) |
| defined systems through a mothership (off by default) | yes* | yes* |
| restart from a mothership (off by default; no shutdown) | yes* | yes* |
| USB consoles through a mothership (while plugged in; off unless set) | with USB sockets* | yes* |
| updates of con-ng brought by a mothership (off by default; one unit first, then the others) | yes* | with the internal USB drive* |
