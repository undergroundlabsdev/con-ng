# con-ng on the Opengear IM4248: design

Status: design, from the owner's decisions of 2026-12-12. Nothing here has run on the hardware yet.

## 1. Intent

con-ng gives old console servers a maintained system instead of the landfill. The second make after
the Lantronix SLC is the Opengear IM4248-2-DAC-X2 (48 ports, Cisco pinout, dual AC). Opengear no
longer offers firmware or source for the IM4200 family (end of support 2020-08-31). The owner wants
the box to run con-ng and to behave, for the person using it, like a con-ng SLC: the same ports by
SSH, the same web UI, and later the same mothership link.

"con-ng on the opengear will be a different animal" (owner): the hardware rules out the SLC build's
kernel and its Go software, so the Opengear build is its own system that shares the browser side,
the API and the behaviour.

## 2. Goals, non-goals, anti-goals

Goals of the first version (owner, 2026-12-12):
- **SSH**: TCP 3001-3048 lands on serial ports 1-48 (each port's TCP port can be changed); TCP 22
  reaches the unit for administrators; the login notice before the password.
- **Web UI**, the SLC unit's, for: login with a forced password change; users and per-port access
  (use, watch only, manage); the login notice; port tiles and terminals (views, Watch, paste slowly,
  who is on, disconnect); port settings (name, speed, data format, flow control, SSH port); network
  (DHCP or static); the SSH and TLS crypto settings; settings backup and restore; the activity log;
  **port logs** (kept on the internal flash).

After the first version, in this order unless the owner says otherwise: the mothership link (owner:
"then mothership after that"); then alerts, tags, Speed?, DNS and NTP settings, RADIUS/TACACS+/LDAP,
acme certificates.

Non-goals: a guaranteed way back to stock (owner: "don't worry about it"; we try to back up the
flash image before the first write, best effort); exFAT and NTFS ("not priority for the opengear build", owner); other Opengear models
(the design should not make them hard: the kernel's board file covers CM41xx/IM4004 too); FIPS
validation.

Anti-goals (a failure even if it works):
- A second copy of the browser code. One `console.js`/`ui.js`/`app.css` serve both makes.
- The two makes behaving differently where the same feature exists (escape keys, watch, access).
- Writing the unit's flash (16 MB NOR or the internal USB flash) before the owner says so; the
  first boots run from RAM.
- ChaCha20 anywhere; anything below the project's crypto rules where the SLC unit meets them.

## 3. The hardware (published sources; to be confirmed on the unit)

| | |
|---|---|
| CPU | Micrel KS8695P, ARM922T core, **ARMv4T**, 166 MHz, no FPU, no crypto engine |
| RAM | 64 MB SDRAM |
| Flash | 16 MB embedded (NOR, boot loader and stock system) + 16 GB internal USB flash |
| Serial | 48 x RS-232 RJ45 (Cisco pinout, "-X2") + DB9 local/modem port |
| Network | 2 x 10/100 (the KS8695's WAN and LAN MACs) |
| USB | 2 x USB 2.0 + 1 x USB 1.1 (host) |
| Other | internal V.92 modem (RJ11), watchdog, PCI bus (the "P" of KS8695P) |

The kernel's board file (`board-og.c`, `MACH_IM42xx`) brings PCI out of reset on a GPIO and maps
PCI interrupts to GPIO 0/1; the 48 UARTs, the USB 2.0 controller and probably the modem are PCI
devices. Unknown until the unit is read: the UART chips, the boot loader (its commands, its network
load), the NOR layout, how the internal USB flash is used by stock, the console port's speed.

## 4. Approaches considered and the choices made

### 4.1 Kernel

| Option | Trade-off |
|---|---|
| **SUSE SLE 15 SP3 5.3.18 (chosen)** | 5.3 is the last mainline release with KS8695 (removed in 5.4). SUSE's tree carries 58,373 backported patches (551 CVEs to 2022-12); newest public build 5.3.18-150300.59.106.1. Frozen since. |
| CIP 4.19 SLTS | maintained to 2029-01, has KS8695; older, no 64-bit time system calls (year 2038). |
| Forward port to 6.12/6.18 | maintained; KS8695 was a non-device-tree board file: a real porting job. Kept as a later step. |
| FreeBSD/NetBSD/RTOS | none supports the KS8695 (FreeBSD dropped ARMv4/v5; NetBSD never had the SoC). |

State (2026-12-12): the SUSE tree with five changes on top of its base commit builds a zImage for `MACH_IM42xx` with GCC 14
(local/opengear/suse-kernel/tree/linux-5.3, a git repository):
1. revert SUSE's "gpio: remove ks8695 driver" (the board file needs it);
2. `.section ... #alloc` -> `"a"` (as upstream 790756c7e022) for current binutils;
3. SUSE's release settings removed (owner: no SUSE build setting);
4. ks8695net's `ndo_tx_timeout` takes the queue argument (SUSE's backport missed this driver);
5. SUSE's module support feature removed (owner): the tree carries no SUSE-specific code;
The base commit is SUSE 5.3.18 with all its patches applied. Found: the tree does not build with
`CONFIG_SWAP=n` (a SUSE backport); swap stays on.

### 4.2 Language of the unit's software

Go does not support ARMv4T. gccgo was tested (owner asked): GCC 14's gccgo has no generics and a
Go 1.18-era library (no slices, cmp, crypto/mldsa, crypto/mlkem, crypto/fips140, crypto/ecdh), and
Debian's prebuilt libgo/glibc are ARMv5TE (SIGILL on an emulated ARMv4T). Rust's armv4t target is
tier 3. **Chosen: C** (owner). OpenSSH and OpenSSL are C already.

### 4.3 Web server

| Option | Trade-off |
|---|---|
| **lighttpd in front (chosen)** | TLS and static files in mature code configured from OpenSSL; our daemon behind it on a Unix socket via mod_proxy, for the API and the terminal WebSocket alike, the connection upgrade passed through (`proxy.header = ( "upgrade" => "enable" )`) so that con-consoled does the WebSocket framing (mod_wstunnel would end the WebSocket in lighttpd and lose the `break` frame, the message boundaries and the close reasons: contracts W §4.1); two processes. |
| CivetWeb/Mongoose in the daemon | one process; our daemon carries HTTP and TLS; Mongoose's CVE record. |
| libmicrohttpd | GnuTLS, whose post-quantum support lags the crypto rules. |

### 4.4 The console service

| Option | Trade-off |
|---|---|
| **Our own C daemon, a port of the SLC's Go service (chosen)** | same behaviour as the SLC by construction (the Go code and its tests are the specification); shared API; the mothership link later plugs into the same session engine; the most new code (estimate 8-12k lines of C for the first version). |
| conserver underneath | proven port handling, less code; its own model of attach, watch, escape and access; settings translated both ways; mothership awkward. |
| ser2net + OpenSSH | no shared sessions, watch or "who is on": cannot meet the goals. |

## 5. The system

### 5.1 Build

- Buildroot (the version the SLC build uses), its own defconfig `con_ng_opengear_defconfig` in the
  same br-external tree, `BR2_arm922t`, EABI, soft float. Libc: the builder confirms which of
  glibc/musl/uClibc-ng Buildroot allows for arm922t and that its output runs on `qemu-arm -cpu
  ti925t` (an ARMv4T model); Debian's armel libraries are ARMv5TE and are not a test of v4T.
- Kernel: the SUSE base and our changes must build from public sources whose hashes are checked:
  the SUSE source RPM (`kernel-source-5.3.18-150300.59.106.1.src.rpm`, SHA-256 checked against
  SUSE's signed repository index) and our changes as a patch series in the repository. How
  Buildroot gets the patched tree (a host step that unpacks the RPM and applies the series, or a
  published tarball of the patched tree with its hash) is the builder's call; the GPL source
  bundle of a release must contain it.
- Packages: OpenSSL (Buildroot's, 3.6.x: ML-KEM and ML-DSA), OpenSSH (the br-external
  `openssh-lean` package and its `sshd_config`, as on the SLC), lighttpd, Linux-PAM with the
  project's `pam_slc` module (C, already in `br-external/package/con-ng-pam`), BusyBox, e2fsprogs,
  a small JSON library in C (cJSON or similar: the builder chooses, MIT/BSD licence).
- The build runs on the existing build VM (slc16-build), output under `/srv/slc16/out-opengear`
  (never `/srv/slc16/out`, which SLC installs wipe). The VM has the ARM cross compilers and
  qemu-user.

### 5.2 Storage (first proposal; settled after the unit is read)

- Mirror the SLC's layout on the internal 16 GB USB flash: two system banks (SquashFS) so an update
  can fall back, a settings partition (ext4 with a journal), a port-log partition (ext4 with a
  journal). Which bank boots, and how the boot loader is told, depends on the boot loader.
- The 16 MB NOR keeps Opengear's boot loader untouched. Whether con-ng's kernel lives in NOR or on
  the USB flash depends on whether the boot loader can read USB.

### 5.3 Processes

```
 browser ──HTTPS──> lighttpd ──Unix socket (HTTP, WebSocket)──> con-consoled (C)
 ssh :3001-3048 ──> sshd ──ForceCommand──> con-attach (C) ──Unix socket──> con-consoled
 ssh :22 (admins) ──> sshd ──> shell
                                                    con-consoled ──> /dev/ttyS* (48 ports)
                                                                 └─> port logs, settings
```

- **con-consoled (C)**: one process owns all ports (open, termios, flow control, break), keeps
  each port's sessions (web and SSH; read-write or watch-only; who is on; disconnect), writes port
  logs, holds users and per-port access, the login notice, port and unit settings, the activity
  log, and answers the first-version API. It is the specification-by-port of the SLC's Go service
  (console/cmd/con-consoled, console/internal/{port,portops,portcfg,portlog,attach,auth,audit,
  notice,settings,netcfg,cryptocfg,web}): same file formats where they apply (users, settings,
  port logs), so the browser and the backup/restore see the same data.
- **con-attach (C)**: the SSH side of a port session, as the Go `con-attach`: sshd runs it on the
  port's TCP port; it asks con-consoled for the session (passing the authenticated user) and
  relays bytes; `~.` stays OpenSSH's own escape.
- **lighttpd**: HTTPS on 443 (HTTP on 80 redirects), static files (`/static/`) from the shared
  web assets, and every other path, the pages, the API and the terminal WebSocket
  (`/ws/port/N`) alike, passed to con-consoled through `mod_proxy` on the Unix socket
  `/run/con-ng/web/web.sock` (in a folder only lighttpd and the service may enter), the
  connection upgrade passed through, so that the frames reach con-consoled untouched (it does the
  RFC 6455 framing). Its TLS settings are the unit's crypto settings (the same choices the SLC
  unit's ⚙ Crypto offers) in OpenSSL's names, written by root's half into a fragment lighttpd.conf
  includes, checked with `lighttpd -tt` and taken by a restart (the network plan's ruling R4);
  without settings, the SLC's defaults (TLS 1.3, AES-GCM, no ChaCha20). The design's lighttpd facts and con-consoled's web
  contracts are `docs/opengear/con-consoled-web-contracts.md` (W).
- **sshd**: OpenSSH with the SLC's `sshd_config` choices (Ed25519 host key and
  `mlkem768x25519-sha256` today, AES-256-CTR, as the crypto rules evolve on the SLC); PAM for
  passwords; the per-port listeners and `ForceCommand` set from the port settings.

### 5.4 The API and the browser side

- One copy of the web assets in the repository (today `console/internal/web/static`), used by both
  makes. Where the Go server renders a template (`templates/*.html`), the C side serves the same
  page; the builder decides whether to make those pages static plus `/api/me` for both makes, or
  to render the few values in C, but the result must not fork the HTML/JS.
- The first-version routes and their JSON are those of the Go handlers (`console/internal/web`),
  their tests being the contract: login/logout/password, `/api/me`, ports (list, settings,
  sessions/disconnect, logs and log days), users, notice, network (with confirm/rollback),
  crypto, ssh, settings backup/restore, audit, status, and `/ws/port/{n}`. Routes of later
  features (alerts, tags, AAA, mothership, findspeed) answer 404, and the page hides their controls.
  Today the page does not learn what a unit offers (only the Tags tab looks at anything, and the
  status line assumes a bank, a temperature and a log card), so the shared front end changes:
  `/api/me` gains a list of what the unit offers, the SLC's Go service lists everything it has,
  and the page hides tabs, controls and status items a unit does not list (**planner's call**,
  section 8). The SLC must behave exactly as before (its web tests and a check on the unit), and
  the change ships in an SLC release.
- The forced password change: as on the SLC (and now on mothership): a user whose password is the
  default reaches only the password page until it is changed.

### 5.5 Factory defaults and recovery (owner, 2026-12-12: keep Opengear's)

- After a factory reset, and on a fresh install, the unit has Opengear's stock defaults: the user
  **root** with the password **default** (con-ng's rule applies: the first login forces a new
  password, web and SSH), and the network port at **192.168.0.1/24 with a DHCP client as well**, so
  it answers on both, as stock does (eth0, mode `both`, ruling R1 of the network plan). On a
  network whose router or DHCP server is itself at 192.168.0.1, the unit takes its own
  192.168.0.1 off as soon as it gets a lease there, logs it, and uses the lease alone; the fixed
  address comes back when that socket's settings next change or the unit restarts (rulings
  D-14, D-15).
  **Changed by the owner, 2026-12-22** (rulings R1 and R2, the DHCP server only): eth1's DHCP
  server is off by default; an admin may turn it on (suggested range .100-.199).
  **Also 2026-12-22**: taking IPv6 router advertisements is a setting of each port (`accept_ra`),
  on for eth0 and off for eth1 by default, whether or not the port runs a DHCP server (this
  replaces D-14's tie to the server).
- The second network port (eth1) is the **emergency management port** (owner, 2026-12-13): at
  **192.168.250.1/24** for a laptop plugged into it. It runs no DHCP server and takes no IPv6
  router advertisements by default, so a laptop sharing its connection there gives the unit no
  address or route (changed by the owner on 2026-12-22). An admin may turn the server on
  (BusyBox `udhcpd`, suggested range 192.168.250.100-199, a lease of an hour, no router and no
  name server offered, so the laptop keeps its own route); nothing is forwarded between the
  ports. Which physical socket Linux names eth0 and which eth1 on this board is
  not verified; until it is checked on the unit, first boots connect only a laptop or an
  isolated network, on either socket. Both ports can be changed in the
  web UI (network, with confirm and rollback); the defaults come back with a factory reset
  (`con-reset` removes the good network settings and any change on trial), and when the good
  settings cannot be applied (root's half then applies these factory settings and logs it).
- The factory reset is the rear **Erase** button, as on stock (pressed twice with a paper clip
  while the unit runs: to be confirmed for this model in phase 0, with the GPIO it is wired to).
  Whoever holds the unit can reset it, as on the SLC. If phase 0 cannot find the button's wiring,
  the planner brings the fallback to the owner (a key at the DB9 console during boot).
  As built: pressed once, the button is armed for 30 seconds; pressed again and held for 10
  seconds within them, then let go, the unit is reset (the release is waited for because
  U-Boot reads the button at every restart: pressed, it starts its network recovery). Letting
  go earlier cancels; held for over a minute, nothing is reset; a button already pressed at
  start, unreadable or unsteady never resets; `con-panel factory-reset off`, or the web UI's
  Settings › Backup, turns it off. Each step is on the console, in the log, in the activity
  record and in the web UI's banner, and the two system LEDs show it.
- A factory reset clears users, settings and port logs, keeps the system banks, and makes a new
  SSH host key, as on the SLC.

### 5.6 Limits

- Memory: 64 MB in all, no garbage-collected runtime. The worst case of each part, every bound
  reached at once (2026-12-13; **measured** means measured on the build VM under
  `qemu-arm -cpu ti925t`, as the ARM program's own memory (Pss_Dirty of the guest's mappings,
  transparent huge pages off), code pages not counted since they are shared on the unit;
  **computed** means from the bounds in the code; **estimate** means neither):

  | Part | Bound | Worst case | How known |
  |---|---|---|---|
  | Kernel, resident | code and read-only data (`_stext`..`__init_begin`) and data/bss (`_sdata`..`_end`); the init section (5.8 MiB, the compressed initramfs with it) is freed at boot | 5.9 MiB | measured (System.map of the build) |
  | Root filesystem in RAM | the initramfs, unpacked, never evicted (phase 1 has no flash) | 14.1 MiB (`rootfs.cpio`, 14 816 768 bytes, 2026-12-14; 12.2 MiB, 12 767 744 bytes, was measured before plan 2 added lighttpd, the web files and plan 3 zlib, udhcpd and ntpd) | measured |
  | Kernel at run time | page tables, slab, sockets, pipes, `mem_map` (0.5 MiB) | 4-6 MiB | estimate (to be measured on the unit, phase 1) |
  | Scrollback | 64 KiB a port (`HUB_SCROLLBACK`), made at the port's first byte | 48 × 64 KiB = 3.0 MiB | measured with the port-log rings: +6.0 MB for 128 KiB through each of 48 ports |
  | Device (typing) queues | under 8 KiB waiting (`HUB_DEVQ_MAX`) plus one write of at most 4 KiB from attach; the buffer doubles to 16 KiB | 48 × 16 KiB = 0.75 MiB | computed (needs a device that holds typing back); the web's writes (phase 4) must stay as small |
  | Hubs | about 1.2 KiB each, one shared 32 KiB read buffer | 0.1 MiB | measured (+88 to +96 kB for 48) |
  | Port-log rings | `PORTLOG_MEMORY(48)`: 48 × (64 KiB of bytes + 256 items × 48 B + 256) + 20 KiB | 3.6 MiB | measured with the scrollback, above |
  | Attach sessions | 16 in all (`ATTACH_MAX_SESSIONS`) × (queue up to 260 KiB, `HUB_QUEUE_MAX` + 4 KiB, + a 4.7 KiB session) | 4.2 MiB | measured: 16 sessions not reading, +4.2 MB (ARM) / +4.5 MB (x86-64), then the hub drops the slowest |
  | PAM queue | 16 waiting (`PAM_QUEUE_MAX`) + 1 being checked, 1.3 KiB a connection; one worker thread | under 0.1 MiB + a thread stack (128 KiB, musl) | computed |
  | con-consoled in all | the five lines above, the port-log writer's stack, libc's data | about 12.0 MiB | measured, at its worst, the typing queues included (earlier: 11.2 MB of anonymous memory on x86-64, glibc) |
  | sshd, device ports | 8 at once (ssh-gate), each through the real path: ssh-gate, sshd's processes, ports-shell, con-attach | 8 × about 0.75 MiB = 5.9 MiB | measured: 576 KiB a session, about 0.75 MiB with the kernel's share for each process (page tables, kernel stack, task structures: about 45 KiB a process) |
  | sshd, port 22, not logged in | 6 at once (`MaxStartups 3:50:6`, `LoginGraceTime 15`) | 6 × about 0.35 MiB = 2.0 MiB | measured: 252 KiB a connection held at the password prompt, about 0.35 MiB with the kernel's share |
  | sshd, port 22, logged in | not capped (root and administrators only) | more than a connection at the prompt (a shell besides) | not measured; not in the total |
  | Port logs in RAM | 2 MB of earlier days (`-logs-max 2`) plus today's files, which are never removed | 2 MB + today's | computed; phase 2 moves them to flash |
  | inetd, console-sync, syslogd, udhcpc, init | | 1-2 MB | estimate (udhcpc measured since: 0.4 to 0.6 MiB, as each BusyBox daemon below; the five may be nearer 2.5 MiB) |
  | Root's half of network and crypto (plan 3) | resident: `udhcpd` (the emergency port) and `ntpd` (a client); during a crypto change, one at a time: `lighttpd -tt` (the check of lighttpd's TLS fragment), `sshd -t`, con-consoled's commands (`network-files`, `crypto-*`) | 0.5 + 0.5 MiB resident, with the kernel's share; `lighttpd -tt` 3.7 MiB while it runs (`sshd -t` 1.2 MiB, `network-files` 1.2 MiB come before or after it, never beside it): 4.7 MiB | measured (`make opengear-e2e`: memory-daemons udhcpd 436 to 482 kB, ntpd 450 to 482 kB; memory-lighttpd-check 3709 kB at its most; memory-root-half), guest Pss_Dirty sampled every 2 ms |
  | Settings restore (plan 3) | one at a time (D-11), in the reader's place (R5), so never beside a port-log or activity-view read: the upload is held until the archive has been read (at most 1 MiB, counted with the request bodies below), then Prepare loads one kept file at a time (at most 256 KiB each: its JSON parse holds a node of 32 bytes and a text of 16 for every value, up to one value every 2 bytes), then the image's `openssl` checks the TLS pair (two runs, one after the other, each a process of its own) | 6.7 MiB at its most (a users file of 255 KiB of `[0,0,...]`, refused once parsed); a real backup with its TLS pair: the openssl run, 3.7 MiB (with the kernel's share), con-consoled's own about 0.1 MiB beside it: 3.8 MiB; reading the archive: 0.1 MiB beside the upload | measured (`make opengear-e2e` web-memory-restore: con-consoled +6884 kB for the parse, +1144 kB with a 1 MiB upload read whole; memory-openssl: `x509 -pubkey` 3726 kB, `pkey -pubout` 3742 kB at their most) |
  | lighttpd (phase 4) | 32 connections (`server.max-connections`, ruling C-26): the 16 requests con-consoled takes at once (R6), its 4 web terminals and 12 more; HTTP/1.1 only; request bodies of at most 64 KiB, passed on as they come, read from the browser only as fast as con-consoled takes them (`server.stream-request-body = 2`, ruling C-31: 16 KiB a read; con-consoled reads each body whole at once, and a 17th request is closed at accept, so lighttpd holds a body only in passing); answers streamed (`server.stream-response-body = 2`, C-23) | 5.4 MiB of its own idle, 6.0 MiB after traffic; each streaming web terminal 85 to 175 KiB (8 over six runs: +0.7 to +1.4 MiB; 4 over two runs: +0.4 to +0.6 MiB, 6.5 MiB in all at the most); each further connection 23 KiB idle (32 idle TLS connections: +704 to +744 kB); the bodies on their way to con-consoled, 16 KiB for each of its 16 requests: 6.0 + 4 × 0.17 + 28 × 23 KiB + 16 × 16 KiB = about 7.6 MiB at its connection bound (before C-31 lighttpd read each body whole first, up to 64 KiB for each of 28 connections: 9.1 MiB) | measured (`make opengear-e2e`, `make opengear-lighttpd` rss: guest Pss_Dirty under qemu-user, huge pages off); the bodies computed from lighttpd 1.4.84's source (`h1.c`: 16 KiB a read when streaming with back-pressure; `gw_backend.c`: at most about 60 KiB more queued for a backend that does not read, which con-consoled does not do), streaming seen by `make opengear-lighttpd` (**body-streamed**, W §10) |
  | Web terminals in con-consoled (phase 4) | 4 at once, all ports together (R6, lowered from 8 by ruling C-28, kept at 4 by C-31); each a client queue of up to 256 KiB (`HUB_QUEUE_MAX`), then dropped (`1008`), and a message from the browser of up to 64 KiB (`WS_READ_MAX`), held until the device has taken it | +1.1 MiB for 4 terminals not reading, at the drop (8: +2.5 MiB with C-28's 32 KiB socket buffers, +2.2 before), and 4 × 64 KiB of messages: about 1.4 MiB (8: 3.0 MiB) | the queues measured (6 MiB through each port, every terminal dropped); the messages computed (`wsproto.c`) |
  | Web sessions and requests in con-consoled (phase 4) | 64 sessions (R6, the least recently used ends; a few hundred bytes each); 16 connections from lighttpd at once (R6), each holding a request (head 8 KiB, body at most 64 KiB, lighttpd's cap) or a small answer (plan 3, D-11: one of the bodies may be the restore's upload, at most 1 MiB, and only one body over 64 KiB is held at a time: 1 MiB + 15 × 64 KiB + 16 × 8 KiB = 2.06 MiB; the restore's work is the row above, in the reader's place); one port-log or activity-view answer of at most 1 MiB (W §8; the activity view at most 512 KiB) alive at a time, held once (rulings C-25, C-26, C-29, C-31: both are read on the one reader thread, which keeps its place until lighttpd has taken the answer whole or its connection has ended, at most 30 s without progress and 5 minutes in all; the answer's buffer is handed to the reply, not copied); the reader at its peak, while it reads: a port-log read 1 MiB (read straight into the answer, C-31; before, a second 1 MiB beside it), a search 1.13 MiB (the answer, a line over, and two 64 KiB pieces), an activity-view read 1.22 MiB (its two files, 256 KiB each as the writer keeps them; the lines found, 8 bytes each, a line at least 25 bytes: about 165 KiB; a 64 KiB line buffer; the answer, at most 512 KiB); three threads of 64 KiB stacks (two password checks, the port-log reader) | 16 × 72 KiB + 1.22 MiB + 0.2 MiB = about 2.5 MiB, slow browsers or not | computed (`logread.h`; `test_portlog` `read_into_out_once`, `test_web_admin` `log_answers_one_at_a_time`, `test_webd` `plain_take`, `write_deadline_*`) |
  | Kernel buffers of the web (phase 4) | the browsers' TLS sockets (32): at most 64 KiB to send each (`net.ipv4.tcp_wmem`'s most, the image's sysctl.d, ruling C-28; the kernel would size it from RAM, about 350 KiB at 64 MB); their receive buffers (at most 64 KiB, `tcp_rmem`) fill only if lighttpd stops reading a browser, which it does only for a web terminal whose typing con-consoled is not reading (the next row; request bodies it passes on as con-consoled takes them, at once, C-31); con-consoled's Unix sockets to lighttpd (16 requests and 4 terminals), `SO_SNDBUF` 32 KiB each, 64 KiB as the kernel counts it (C-28) | 32 × 64 KiB + 20 × 64 KiB = 3.3 MiB | the Unix sockets' 64 KiB measured (`getsockopt` on the build VM, under qemu-user too); the TCP limits computed (they take effect on the unit's kernel); counted on its own, on top of the kernel's estimate above |
  | Typing waiting on its way to a web terminal (phase 4) | con-consoled stops reading a terminal's socket while its typing waits for the port (`HUB_DEVQ_MAX`, 8 KiB, counted above) or a pong waits to go (`web_term.c` `may_read`): then, for each of the 4 terminals, lighttpd's Unix send buffer toward con-consoled (64 KiB, `net.core.wmem_default` in the image's sysctl.d, ruling C-30), lighttpd's own upgrade buffer and the browser's TLS receive buffer (64 KiB, `tcp_rmem`) fill | 4 × (64 + 28 + 64) KiB = 0.6 MiB | lighttpd's share measured (W §10 **upgrade-inbound**: 8 MiB sent to a terminal whose backend reads nothing, lighttpd's own memory +12 to +28 kB in two runs); the socket buffers computed (they take effect on the unit's kernel) |

  **Every bound reached at once**, the estimates at their middle (kernel at run time 5 MiB,
  the small daemons 1.5 MiB) and at their top (6 and 2):

  | | middle | top |
  |---|---|---|
  | kernel resident, root filesystem, kernel at run time | 5.9 + 12.2 + 5 | 5.9 + 12.2 + 6 |
  | con-consoled (with attach sessions and typing queues) | 12.0 | 12.0 |
  | sshd: device ports, port 22 not logged in | 5.9 + 2.0 | 5.9 + 2.0 |
  | port logs in RAM (earlier days), inetd and the other small daemons | 2 + 1.5 | 2 + 2 |
  | lighttpd at its 32 connections (bodies streamed), the 4 web terminals in con-consoled (with their messages) | 7.6 + 1.4 | 7.6 + 1.4 |
  | web sessions and requests in con-consoled (the reader at its peak: an activity-view read) | 2.5 | 2.5 |
  | the web's kernel buffers (C-28's limits), the terminals' waiting typing (C-30) | 3.3 + 0.6 | 3.3 + 0.6 |
  | **total** (plan 2, 2026-12-13) | **61.9 MiB** | **63.4 MiB** |


  **Plan 2: it fits in 64 MB with the estimates at their middle, 2.1 MiB left; with them at their top,
  0.6 MiB left.** And that is before today's port-log files (never removed until the day
  ends), any port-22 session that is logged in, and whatever the kernel keeps back of the
  64 MB. It took ruling C-28's three steps: socket buffers bounded (a 32 KiB `SO_SNDBUF` on
  con-consoled's Unix sockets, TCP buffers of at most 64 KiB: 9.1 MiB at the kernel's own sizes,
  3.3 MiB now), and, because with 8 web terminals the middle case still came to 64.0 MiB
  (nothing left), the web terminals' cap lowered from 8 to 4. Ruling C-31 then counted what
  the table had left out (the reader's second 1 MiB, now gone, and its activity-view read;
  each terminal's 64 KiB message) and stopped lighttpd holding request bodies (9.1 MiB of
  lighttpd at its bound, now 7.6); before it the same table, so counted, came to about
  64.2 MiB at the middle. With that room the cap of web terminals was weighed again, the
  largest of 8, 6 and 4 that leaves at least 1 MiB at the middle: 8 would come to 64.9 MiB
  (lighttpd 8.2, terminals 3.0, kernel buffers 3.5, typing 1.2: 0.9 MiB over), 6 to 63.4 MiB
  (7.9, 2.2 with the queues at 1.8 between the measured 4 and 8, 3.4, 0.9: 0.6 MiB left), 4
  to 61.9 MiB: **the cap stays 4**. Slow browsers no longer grow
  lighttpd or con-consoled beyond the figures above: lighttpd streams answers (ruling C-23;
  W §10 **big-answer**, measured: a 1 MiB and an 8 MiB answer to a client that reads slowly
  arrive whole while lighttpd's own memory grows by at most 150 kB and its temporary files by
  80 kB, and of the 8 MiB the backend has written only 4.4 MiB while the client waits), and
  con-consoled keeps one port-log or activity-view answer, once (rulings C-25, C-26, C-29).
  The measured sshd figures (5.9 and 2.0 MiB, where 16 and 12 MB were estimated) are what
  brought the total down from the 77 MB of the first estimates. What gives more room is open for phases 1 and 2: the port logs
  on flash and swap on the internal flash (phase 2), the kernel's own figure measured on the
  unit (phase 1), and, if need be, fewer lighttpd connections, a smaller attach cap or port-22
  `MaxStartups`. (Plan 2's figures; the recount below supersedes them.)

  **Recount after the network, crypto and backup plan (2026-12-14).** Every bound reached at
  once again, the root filesystem as it is now, a restore at its peak in the reader's place
  (the larger of a restore and a log read, not both) and a crypto change being checked:

  | | middle | top |
  |---|---|---|
  | kernel resident, root filesystem (14.1, measured now), kernel at run time | 5.9 + 14.1 + 5 | 5.9 + 14.1 + 6 |
  | con-consoled (with attach sessions and typing queues) | 12.0 | 12.0 |
  | sshd: device ports, port 22 not logged in | 5.9 + 2.0 | 5.9 + 2.0 |
  | port logs in RAM (earlier days), inetd and the other small daemons | 2 + 1.5 | 2 + 2 |
  | lighttpd at its 32 connections (bodies streamed), the 4 web terminals in con-consoled (with their messages) | 7.6 + 1.4 | 7.6 + 1.4 |
  | web requests in con-consoled (bodies 2.06, D-11), the reader's place at its peak (a restore's parse, 6.7), the threads (0.2) | 9.0 | 9.0 |
  | the web's kernel buffers (C-28's limits), the terminals' waiting typing (C-30) | 3.3 + 0.6 | 3.3 + 0.6 |
  | root's half of plan 3: udhcpd and ntpd, `lighttpd -tt` | 1.0 + 3.7 | 1.0 + 3.7 |
  | **total** | **75.0 MiB** | **76.5 MiB** |

  **It does not fit.** At the middle estimate the worst case comes to 75.0 MiB, 11.0 MiB over
  64 MiB (12.0 MiB short of the rule's 1 MiB left); at the top, 76.5 MiB. With a real backup in
  place of the worst parse (the restore's peak is then its openssl run, 3.8 MiB) it is 72.0 and
  73.5 MiB; with neither a restore nor a crypto check (the reader's peak an activity-view read
  again), 65.8 and 67.3 MiB. What changed, from
  the 61.9 MiB above: the root filesystem as measured now (+1.9; the 12.2 MiB was measured before
  plan 2's lighttpd), the request bodies with the restore's upload (+0.9), the restore's peak in
  the reader's place (6.7 in place of 1.22: +5.5; a real backup +2.6), `lighttpd -tt` while a
  crypto change is checked (+3.7), udhcpd and ntpd (+1.0). Nothing was cut for it (the
  controller's instruction for this recount); open for the owner, with what gives room: the
  JSON parse of a restored file bounded (a node budget, or a parse that does not keep the whole
  tree: at most about 1.5 MiB for 256 KiB would bring the worst restore to the openssl run),
  the TLS pair checked inside con-consoled (libcrypto is in the image; a process of its own
  costs 3.7 MiB) or before the parse rather than beside other work, the crypto check
  (`lighttpd -tt`) not run while a restore is in hand, and the levers named above (the port
  logs on flash and swap, phase 2; the kernel's own figure, phase 1; fewer lighttpd connections,
  a smaller attach cap or port-22 `MaxStartups`).
- **At most 8 SSH sessions at once** (owner): the ninth SSH connection to a port is refused with a
  message saying so, before authentication costs memory (as the SLC's ssh-gate caps device-port
  SSH, at 32 there). Web terminals live inside con-consoled and lighttpd and are not counted in
  the 8 (planner's reading; the owner may extend the cap to them); they have a cap of their own,
  4 at once on all ports together (phase 4, ruling R6, lowered from 8 by C-28 for memory and
  kept at 4 by C-31: the fifth is closed `1013`). Swap on the internal flash stays
  on as a safety net (the kernel needs CONFIG_SWAP anyway).
- CPU: 48 ports at 115200 baud logging at once must not drop data; TLS and SSH handshakes with the
  crypto rules will take seconds at 166 MHz (to be measured; acceptable).
- Year 2038: the 5.1 time64 system calls are there; the C code uses 64-bit `time_t` (the libc's
  `_TIME_BITS=64` where needed).

- **Defined systems** (2026-12-23; specification `2026-12-13-defined-systems-design.md`): each open
  system is an OpenSSH client process (the SLC's own build, `package/openssh-outbound`, with
  its lowered limits; the unit's SSH servers are another build and keep theirs). Measured under
  `qemu-arm -cpu ti925t` as above: 1.0 to 1.1 MiB private a connected client (about ±15 %); with
  the kernel's share, the terminal and 64 KiB of scrollback, about **1.3 MiB an open system**.
  So **at most 4 are open at once** (8 on the SLC): 5.4 MiB. No client, key generator, key fetch
  or probe is started while `MemAvailable` is under 6 MiB: opening is refused in words. Each such
  process may have at most 8 MiB of data (`RLIMIT_DATA`) and is the kernel's first choice when
  memory runs out (`oom_score_adj` 1000), before the console service. The programs add about
  1.0 MiB to the root filesystem in RAM and 0.4 MB to the image. None of this is in the tables above; the
  figures are to be measured on the unit.

### 5.7 Trust: con-consoled is root-equivalent

con-consoled runs as its own account (consoled), but it is **root-equivalent by design**, and the
unit's trust boundary is drawn around it:

- It owns `users.json`, from which root's half (`console-sync`, `con-consoled accounts`) writes
  the system accounts: root's SSH keys (`/run/con-ng/accounts/keys/root`) and root's shadow hash
  come from the store's `root` (uid 0). Whoever can write `users.json` can log in as root.
- `pam_slc` asks it whether a port-22 password is right (its PAM socket): what it answers for
  root decides root's password login.

So a compromise of con-consoled is a compromise of root, and the design keeps it off the network:

- **The web UI (phase 4) must not put con-consoled on the network.** lighttpd terminates HTTPS
  and runs as its own account; it reaches con-consoled only through a Unix socket in a directory
  that account may enter, never a TCP port. con-consoled parses only what lighttpd forwards, and
  keeps its own checks of every request (it is the boundary, not lighttpd).
- The attach and PAM sockets stay local (0660 for the group console; 0600 and root only, by
  SO_PEERCRED).
- **Defence in depth (phase 2):** S70console `stop` and `con-reset` should end every con-consoled
  process (any process of the consoled account) before they touch the state, so that a process
  left behind cannot write `users.json` after a reset or between stop and start. Today `stop`
  ends the service it finds by its command line and waits up to 10 s, and `con-reset` goes on
  after that wait even if one is still there (a deferred item of Task 11).

## 6. Phases

The unit is not here yet (owner, 2026-12-12). Phases 3 and 4 do not need it and go first, built
with the Buildroot toolchain and tested on the build VM under `qemu-arm -cpu ti925t` (the daemon,
lighttpd and sshd as user-mode processes, the ports as pseudo-terminals). Phases 0-2 and 5 start
when the unit arrives; phase 3's hardware checks wait for it.

0. **Read the unit** (needs the owner and the box; read-only; the first step backs up the flash
   image, best effort): a serial capture of a stock boot;
   the boot loader's commands and network load; from the stock system: `/proc/cpuinfo`, `lspci`,
   `dmesg`, `/proc/mtd`, `/proc/partitions`, the boot environment. Output: a hardware note, and
   any change to sections 3 and 5.2.
1. **First boot from RAM**: Buildroot rootfs as an initramfs in the kernel, loaded through the boot
   loader's network path; nothing written to flash. Exit: serial console, both Ethernet ports, PCI
   UARTs enumerated as 48 ttys, USB storage seen, the watchdog, a clean restart; stock boots again.
   Which physical socket Linux names eth0 and which eth1 is not verified (eth1 ran a DHCP
   server by default until the owner's change of 2026-12-22): until it is checked on the unit, first boots connect only a laptop or an
   isolated network, on either socket.
   **The way in.** A factory-default image cannot be entered at all: root's password is
   `default` with `must_change`, which SSH refuses until it is changed, and phase 1 has no web
   UI to change it; the serial console does not take it either (root logs in there with its own password only, owner's
   decision of 2026-12-24, in place of ruling R23). So the builder
   supplies a root key for phase-1 images: their public key as
   `br-external/board/opengear-im42xx/rootfs-overlay/root/.ssh/authorized_keys`, in a local
   commit that is never published (`public-exclude.txt` lists the path, as for the SLC's
   development key; `tools/vm.sh` deploys committed trees only). Root's keys work while its
   password must still be changed; `post-build.sh` makes the file 0600. A new file in the
   overlay changes the build's inputs, so the build guard asks for a fresh output tree (keep
   `out-opengear/dl`). A public Opengear release must not carry the file (phase 5 adds the
   removal that the SLC's post-build has for `BR2_CON_NG_PUBLIC_RELEASE`).
2. **The system on the internal flash** (owner's word before the first write): the layout of 5.2,
   booting from it, an update to the other bank and back, recovery to stock documented and tested.
3. **con-consoled and con-attach**: ports, sessions, watch, disconnect, SSH 3001-3048, users and
   per-port access through PAM, notice, port settings, port logs, activity log; host unit tests
   (the Go tests' cases as the checklist) and tests under `qemu-arm -cpu ti925t`; then on the unit
   with a loopback plug and a real device.
4. **The web UI**, in two plans. The first (`docs/superpowers/plans/2026-12-13-opengear-web-core.md`,
   done 2026-12-13): lighttpd (HTTPS, the static files, `mod_proxy` to con-consoled's socket with
   the upgrade passed through), login and the forced password change, the ports page with live
   tiles, port settings, who is on and disconnect, the terminal WebSocket (read-write and
   watch-only, break, paste slowly), users and per-port access, the login notice, SSH passwords,
   the activity log, port logs and the status line; the shared front end learns what a unit
   offers and hides the rest (the Opengear offers none of the SLC-only parts yet). The second
   (`docs/superpowers/plans/2026-12-13-opengear-network-crypto-backup.md`, done 2026-12-14): network
   with confirm and rollback (eth0's fixed address plus DHCP, eth1 the emergency port with its DHCP
   server (off by default since 2026-12-22, the owner's change), root's half applying it on trial with BusyBox ip, udhcpc, udhcpd, ntpd and syslogd), the
   crypto settings (lighttpd's TLS from them, checked and restarted by root; sshd's lines), settings
   backup and restore (zlib, the TLS pair checked by the image's openssl, one restore at a time in
   the reader's place); the Opengear offers `backup crypto dhcp-server net-both network`, and
   `make opengear-e2e` runs it end to end (root's half for real in namespaces of the unit's own,
   eth0 and eth1 as veth pairs). Its differences from Go: W §11. **Open**: the memory recount
   (5.6) does not fit at the middle estimate; for the owner. Deferred: the SLC's link watcher (a
   new lease when a cable comes back); udhcpc killed but not waited for; lighttpd's restarts by
   root not serialised (two crypto changes within one restart), and a passing `lighttpd -tt`
   failure not tried again until the next change; the crypto pane's "This browser's connection:
   ?, ?" line on the Opengear; `start-reason` written but never read; a `.restore-*` folder left
   by a crash until the next restore; the openssl run's reap without a time limit after a poll
   error; a restore that finished after the 60 s backstop answers `500` though it was done; a
   second administrator's small restore read whole before its `429`; `POST /login` lets a peer not
   logged in send up to 64 KiB (within the bound); the decoders do not show Go's stale elements
   of a repeated array.
5. **Installer from stock** under `installer/opengear/` (how depends on phase 0), and the user
   guide's Opengear section.
6. Later: the mothership link, then the "later" features of section 2.

## 7. Decided by the owner (2026-12-12)

- Support the IM4248-2-DAC-X2; "-X2" is the Cisco pinout (wiring only).
- No guaranteed return to stock; back up the flash image, best effort.
- Factory defaults as Opengear's (root/default, 192.168.0.1/24 plus DHCP); reset with the Erase
  button.
- At most 8 SSH sessions at once.
- The unit is not here yet: software first, hardware phases when it arrives.
- Kernel: start from the old 5.3; the SUSE 5.3.18 tree, with no SUSE build setting and no SUSE
  support feature.
- exFAT and NTFS are not a priority.
- Software in C; lighttpd in front; our own C console daemon (not conserver).
- First version: SSH and the web UI as listed in section 2, with port logs; then mothership.
- The build VM slc16-build is reused.

## 8. The planner's calls, open to the owner

- Repository layout: `br-external/board/opengear-im42xx/` (kernel patches, config fragment, rootfs
  overlay, scripts), `br-external/configs/con_ng_opengear_defconfig`, the C sources under
  `console-c/` (con-consoled, con-attach, their tests), `installer/opengear/` later.
- The storage layout of 5.2 (two banks), pending phase 0.
- Same file formats as the SLC for users, settings and port logs, so a backup moves between makes
  where the settings mean the same.
- The shared front end may change (5.4): a capability list in `/api/me`, the page hiding what a
  unit does not offer; no fork of the HTML/JS.
- If phase 0 finds that the boot loader cannot load a kernel over the network or the serial line,
  phase 1 boots from a USB stick in an external USB port (not the unit's own flash), if the boot
  loader can read USB; otherwise phase 1 stops and asks the owner (a write to the unit's flash is
  the owner's decision, section 2).

## 9. Left to the builder

The JSON library; the libc (within 5.1's test); how the patched kernel tree reaches Buildroot
(within 5.1's rules); the C code's internal structure; the test harness for C; how the per-port SSH
listeners are generated; the exact lighttpd configuration.
