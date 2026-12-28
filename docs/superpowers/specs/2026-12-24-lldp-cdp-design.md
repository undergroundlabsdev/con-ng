# Neighbours: LLDP and CDP: design

2026-12-24. Owner's order: LLDP and CDP on the SLC and every other supported console server with 128 MB of
memory or more; one with less, such as the IM4248 (64 MB), only sends (below), and more such exclusions may come.

## What it does

- **Listens** for LLDP (802.1AB) and CDP on each Ethernet port, on unless turned off, and shows the
  neighbour on each port: name, port, port description, model, management addresses, VLAN,
  protocol, how long ago. Listening sends nothing.
- **Sends** LLDP, CDP or both, per port, only where an administrator turned it on. A frame says: the host
  name, the model, the software's name ("con-ng"), "station" as the only capability (CDP: "host"), and of the
  port it leaves by the name, the MAC address and the first IPv4 and IPv6 address. Never another port's address: that
  would tell one network of the other; a port without one says none. The version goes with it only by one
  more choice. The page and the user guide list the same.
- It never acts on what it hears: nothing but the page and the command reads it.

## Choice: an own small Go program, not lldpd

| | Buildroot's lldpd | own `con-neighbours` |
|---|---|---|
| Size | lldpd, lldpcli, liblldpctl, libevent (and libcap, readline by option) | one static program, 0.6 MB on the card |
| Language of the parsers | C, as is its privileged monitor process, which stays root | Go: a wrong length is a refused frame, not an overwrite |
| Processes | two, one of them root for as long as it runs | one, never root once its sockets are open |
| Scope | LLDP-MED, 802.3 power, EDP, FDP, SONMP, SNMP, a control socket | receive two protocols, send two short frames |
| Licence | ISC | the project's |
| Work for us | wrap its configuration, read its JSON, keep up with its CVEs | about 1000 lines and their tests |

lldpd is good software; but its size here is mostly things the unit does not want, and one process
stays root next to a parser of strangers' frames. Its privilege separation is careful, but no
privilege at all is simpler. The figures for the own program are measured (see "Cost").

A mode of con-consoled was refused: its start (FIPS self-tests, all its packages) costs far more memory
than the small program, and its code would be in the process that faces the network segment.

`con-neighbours` has nothing of the SLC in it: ports, model and version are arguments, byte order is
the machine's. Another board needs only a line in its package and the step in its console-sync.

## The program

As root, in this order: look at the memory; read each port's index and MAC from sysfs; for each port and
protocol a packet socket **without a protocol** (it receives nothing yet), the filter put on and locked
(`SO_LOCK_FILTER`), the group's address joined, then bound to the port and the frame type (0x88cc, or
802.2 for CDP; not "all frames", so that no other frame is even looked at). Then chroot into its own status
folder, groups, group and user given up, `no_new_privs`, limits on file size, processes and open files.

The filter passes only: LLDP to one of its three group addresses; CDP to 01:00:0c:cc:cc:cc with the
SNAP header 00000c/2000. Since it is locked, a taken-over process cannot make the sockets sniff
other traffic. It could still send frames with them, and open ordinary network connections as any
account can: that is the remaining power of the account. (A seccomp filter would take the second away; Go's
runtime needs many calls, so it was left for later.)

One loop (`poll`), one thread of work, no locks. Limits:

- each socket at most 20 frames a second; past that it is left out of the poll until the second is over, and
  the kernel drops what does not fit in its small buffer. A flood on one port or protocol does not
  silence the others;
- 16 neighbours a port; when full, a new one takes the place of one not heard for 3 minutes,
  else it is counted and not kept;
- texts: at most 128 characters (descriptions 256), 4 addresses; TTL at most an hour;
- every character but printable ASCII becomes `?` (spaces and line ends one space), so nothing can drive a terminal,
  hide text or change its direction. The web page writes it as text, never as HTML;
- a frame with any TLV past the frame's end, or without what the standard requires, is refused whole;
- the status file is written at most every 2 seconds, on a small filesystem of its own (256 KiB).

The account `con-neigh` (105) is in no other group. No new user can be given its name, on
either make. One who has it already (made before, or by a restored backup) is left out alone on an SLC: they keep the web
UI only, and everybody else's account is written out as before. Hence a name nobody has, not the plainer `lldp`. The settings are in a folder of the service's account
(0700) and outside the chroot; passwords are in files only root reads. What it needs to know it gets as
arguments: ports, model, version if chosen.

The console service (and `con-net neighbours`) reads the status file as a stranger's: size limit, no links, every
field checked, cleaned and cut again.

## Settings

In network.json, at the top, `neighbours`: per port `off` (do not listen), `send_lldp`, `send_cdp`; and
`send_version`. All false is the default: listen, send nothing. So:

- they are in the backup, the trial and the rollback like the other network settings, without a change
  to the backup's code;
- a file without them has the default; an older version, and the Opengear's C program, ignore the name;
- `PUT /api/network` without `neighbours` keeps what is set (scripts written before this).

`con-consoled network-files` writes them as the program's arguments (`net/neighbours`); console-sync's step
starts the program, starts it again when they change, when a port comes, goes or is made again (its index or its MAC address in
sysfs), or when it ended (not more often than every 30 seconds; logged when the reason is new). Told to end, it keeps its pid
file until it is gone and is killed a round later if it is not, so that two never run beside each other.

## Too little memory

`internal/lowram` is the one place: a unit whose MemTotal is under 96 MiB, or cannot be read, has too
little for the features that ask it. MemTotal is the memory less what the kernel keeps: 120 to 123 MB on
the SLC16's 128, at most 62 on a unit with 64. 96 is midway: no 128 MB unit falls under it whatever its
kernel reserves, and no 64 MB one reaches it.

It is asked at start because it is not known for every model: every SLC16 seen has 128 MB, nothing in our notes
says so for the SLC8, 32, 48 or the SLB, and the kernel falls back to 64 MB when the boot loader says
nothing. There, the unit only sends, as below.

## Units with too little memory only send (the owner, 2026-12-25)

The IM4248, every later board with the C service, and an SLC found with too little memory run
`con-announce` (`console-c/announce`) in place of `con-neighbours`. It sends one LLDP and one CDP frame on each chosen port and ends; console-sync starts it
every 60 seconds (`usr/lib/con-ng/announce`). Between, there is no process and no memory.

- The frames are those of `internal/neigh`, byte for byte: its test writes them to
  `console-c/tests/fixtures/neigh/frames.txt`, and the C test makes them again. LLDP's TTL is 240 s, four
  times the interval as the SLC's 120 s are of its 30, so two lost frames in a row do not matter; CDP's is
  180 s, as on the SLC, which sends CDP every 60 s too. The SLC's intervals are not changed.
- It cannot receive: its sockets have no protocol and are bound to none, so the kernel hands them nothing.
- Root only to look at the ports and open the sockets. Then an empty root directory, the account
  `con-neigh`, no capabilities, `no_new_privs`, no descriptor and no process to be had, and seccomp's strict
  mode, in which it can write to what it has open and end.
- The Opengear's eth0 has its fixed address first and then DHCP's. The fixed one, the same on every unit, is
  told only while the port has no other (`-spare`, which network-files writes for a port in mode `both`).
- A port that is switched off is said farewell to before its link goes; `con-neighbours` too is ended first then.
- It ends itself after 5 s (`alarm`); the loop does not wait for it, kills it after 10 s, and never has two: its process is named in
  `/run/con-ng/announce.pid`, so that the farewell of a stop, sent by another shell, ends a slow one first.
- When what is sent changes or ends, and in `S70console stop` (a restart, a shutdown, con-flash before it
  writes), a last frame with a TTL of 0 takes the unit out of the neighbours' lists.
- The service offers `neighbours-send`, not `neighbours`. The settings are the SLC's (`network.json`);
  `off`, about listening, is kept as it came, so that a backup goes back whole.
- The Opengear's image has `con-announce` alone. The SLC's is one for all models and has both programs:
  console-sync asks `con-neighbours memory` once a start of the unit and runs one of them, never both (without a clear answer `con-announce`, and it asks again every
  5 minutes); the Go service asks
  `internal/lowram`, the only place of the limit, for what it offers. The shell part
  (`usr/lib/con-ng/announce`) is the same file on both boards.
- On the SLC, `con-update` writes the other bank with the service running: both programs go on meanwhile.

## Who sees it

Administrators only (`GET /api/neighbours`; `con-net` with doas). The neighbours' names, addresses and
versions map the management network, which a person with rights on some serial ports has no need of. A
mothership is not told either.

## Cost

Measured 2026-12-24, no figure of them on a real unit yet:

- the program is 1.8 MB, and takes 0.6 MB of the system image (zstd, blocks of 128 KiB, as the image);
- on a MIPS32 kernel in emulation with 128 MB it holds 2.8 MB, of which 1.1 MB is its own; the rest is the
  program's pages, which on the unit the kernel can drop and read again from the card;
- after a flood of over a million frames a 32-bit build held 2.2 MB of its own (the collector is told to
  stay under 6 MB);
- the flood took 0.01 s of the build machine's processor in 6 s: past 20 frames a second the kernel drops them. The
  interrupts of a flood reach the unit's processor with or without this program.

lldpd was not built to compare: its size in the table is from its parts, not measured.

## Kernel

The SLC's kernel has CONFIG_PACKET (udhcpc and tcpdump use it) and classic BPF; au1000_eth has the
hash filter for multicast, which `PACKET_ADD_MEMBERSHIP` sets without CONFIG_IP_MULTICAST. Nothing to
add. The Opengear's kernel is not changed.

## Not trusted, and said so

LLDP and CDP have no authentication: anyone on the segment can claim any name, or remove a neighbour. The page
says that these are claims.
