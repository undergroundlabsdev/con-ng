# con-ng recovery TFTP server — design

Status: draft for approval, 2026-12-22.

## Intent and why

A console server is cabled to the serial consoles of the devices around it (routers,
switches, the Opengear itself). When one of those devices loses or corrupts its firmware, the
usual fix is to netboot or reflash it over the network from a TFTP server. Today an operator
has to bring a laptop running a TFTP server to the rack. con-ng should **be** that TFTP
server: keep rescue images on the console server and serve them to an attached device over the
management network, so a dead router can be recovered in place, including remotely.

This also unblocks the project's own Opengear bring-up: the Opengear's 2012 boot loader
netboots unreliably from a TFTP server on a VM across a router; a TFTP server on the SLC, a
physical box on the same VLAN, removes the VM and the router hop from the path.

## Goals

- con-consoled serves read-only TFTP (RRQ/GET) on UDP/69, serving files from a directory on
  **removable media only** (a PC-card or, on USB models, a USB stick) — never the unit's
  internal flash.
- Off by default. An administrator turns it on, and only an administrator.
- The administrator chooses **which network interfaces** the server listens on (not always
  all) — settled from open question 2.
- Administrators manage the rescue images: **list, upload, delete**, and see free space, from
  both the web UI and the CLI.
- Upload paths: the web UI (primary); and **scp/sftp into the same store, usable both by
  administrators and by the attached devices themselves** — a Cisco or other device can
  `copy` a config or image to/from the console server (settled from open question 3). This
  makes the store read-write over an authenticated, confined channel, while TFTP stays
  read-only.
- The TFTP send side is paced/tunable, so cranky old boot loaders (the Opengear's included)
  receive the image reliably, not only modern clients.
- **TFTP upload (WRQ/PUT) as a separate admin-enabled option, off by default**, size-capped and
  confined to the store, so a device that only speaks TFTP (a Cisco doing
  `copy running-config tftp://…`) can save a config or file to the console server. Because TFTP
  has no authentication, this is a distinct toggle from read-only serving, defaults off, and is
  only ever reachable on the interfaces the admin chose.
- Visible and controllable the way con-ng's other services are: a web panel, a `con-tftp` CLI,
  a persisted setting, an audit-log line when it is turned on or off or a file changes, and the
  capability surfaced to mothership through the offers mechanism.

## Non-goals

- TFTP write enabled by default, or without the admin turning it on. Read serving and write
  are separate toggles; write is off until the admin enables it.
- Unauthenticated write to anywhere but the one store, or past the size cap. TFTP upload, when
  enabled, is confined and capped; authenticated writes use scp/sftp.
- A general file server, DHCP/BOOTP, or PXE menus. Operators set the boot filename on the
  device being recovered; con-ng just serves the file. (DHCP `next-server`/bootfile already
  exist as a separate network feature and are out of scope here.)
- Serving from the internal CF or any non-removable storage.
- Automatic image fetching, mirroring, or a catalogue of vendor firmware.
- Giving the device file-transfer account an interactive shell or any access outside the
  store.

## Anti-goals (would make this a failure even if it worked)

- The service reachable, or writable, when the administrator has not turned it on.
- Any path by which a TFTP client reads or writes outside the one served directory (path
  traversal, symlink escape, absolute paths, `..`).
- Rescue images filling the log card and stopping port logging.
- The service staying up, or holding the media, when the card is ejected (con-logcard eject
  must still work).

## Constraints

- **Removable media only**, discovered the way `con-logcard` already does it: a disk whose
  ancestor is driven by `pata_pcmcia` (PC-card, socket 0 bottom / 1 top), or on USB models
  (`/sys/firmware/x15/model` 49–97) a `usb-storage` disk. The internal CF (`pata_platform`) is
  never touched.
- con-ng is Go-first; con-consoled owns the services (ports, SSH gating, network, mothership
  link). This feature lives there too.
- The web UI is server-rendered Go with per-panel `rights` gating and a `data-needs`/offers
  mechanism that hides panels a unit does not support (`console/internal/web`).
- Settings live as JSON files in the console state dir `/var/lib/con-ng/console`
  (e.g. `ports.json`, `network.json`); `console-sync` (S70console) applies them at boot and on
  change. A new service follows that pattern.
- The root filesystem is read-only squashfs; only the state dir and the media are writable.
- Small box (~50–64 MB RAM, slow CPU). The server must stream from disk, not buffer whole
  images in RAM.

## Approaches considered

- **A — BusyBox `tftpd` under a dedicated inetd, managed by con-consoled.** Enable the applet
  (one BusyBox option) and have console-sync start/stop a small inetd for it from the setting,
  as it already does for the per-port SSH inetd. Lightest, no new package. Rejected as the
  primary: BusyBox tftpd has no send pacing or tuning, which is the one thing the recovery
  clients (old boot loaders) actually need; and the file list/upload/delete and on/off state
  would then be split between a web file-manager and a separate daemon to keep in sync.
- **B — add the `tftp-hpa` package**, managed similarly. More capable server (pacing,
  option-refusal). Rejected: a foreign daemon to carry and configure when con-consoled can do
  the job and already owns the web/CLI/mothership plumbing.
- **C — con-consoled serves TFTP itself (Go). Chosen.** One process owns the on/off state, the
  UDP listener, the file list/upload/delete, free space, logging, alerts and mothership
  visibility; and we control the send pacing for fragile clients. Most code, cleanest fit, and
  the most robust for the actual job. con-ng's whole design is "con-consoled owns the
  services," and this is one more.

## The design (approach C)

### Storage and media (settled: the log card, with a size cap)

- Rescue images live in a fixed subdirectory, `recovery/`, on the mounted **log card** (`/mnt`,
  which con-logcard already mounts, checks and powers). The served root is that subdirectory,
  so logs and images never share a namespace on the one card.
- A configurable **size cap** on `recovery/` (default e.g. 256 MiB, 0 = no cap) so images
  cannot crowd out the log journal. Upload (web and sftp) refuses past the cap; the panel shows
  used/free and the cap. The sftp side enforces the cap too (a device write that would exceed
  it fails) — see the device-transfer note for how.
- If the card is absent or not mounted, the service reports "no media" and does not listen or
  accept transfers; turning it on is remembered and takes effect when the card returns.
- `con-logcard eject` must still work: con-consoled releases the store (stops the listener and
  the sftp confinement's hold) when the card is being ejected, as it already stops the log
  writers.

### The server (in con-consoled)

- A new internal package, e.g. `console/internal/recovery`, implements a read-only TFTP server
  (RFC 1350 RRQ, octet mode, with blksize/tsize/windowsize option negotiation but the server
  free to refuse options — the behaviour we already found old U-Boot needs). It serves only
  from the configured directory, resolving every request against it and rejecting absolute
  paths, `..`, and symlinks that escape (open with O_NOFOLLOW per component or verify the
  resolved real path is within root).
- **Send pacing**: a configurable inter-block delay / lock-step ACK wait, exposed as one simple
  setting (e.g. "compatibility mode: slow clients" on/off), not a pile of knobs.
  - Honest note (correcting an earlier overstatement): in the 2026-12-22 Opengear bring-up,
    server-side pacing (tc netem delay, tftpd-hpa retransmit timers) and forcing speed/duplex
    did **not** reliably fix that unit's netboot; its 2012 U-Boot drops received frames in its
    own driver, and the thing that most improved reliability was putting the server on the
    **same VLAN** (no router hop) — which this feature does by living on the SLC. So pacing is
    a useful knob and a reason a Go server beats BusyBox (we can tune/window it), but it is
    **not** a proven cure for the worst clients. v1 ships a best-effort slow-client default and
    is validated against the Opengear as far as that unit allows; "recovers every fragile boot
    loader" is not promised. See open question A.
- Streams blocks from the file; never loads a whole image into RAM.
- **Upload (WRQ), only when the admin has enabled it** (separate `tftp_upload` toggle, default
  off): accepts a write into the store, streaming to a temp file and renaming into place,
  refusing once the size cap would be exceeded (mid-transfer abort if the client lies about
  size), rejecting traversal/absolute/`..` names the same way as reads. Overwrite policy: the
  plan decides whether a WRQ may replace an existing file or must use a fresh name (lean toward
  allowing overwrite, since `copy running-config tftp://` to a fixed name is the common case).
- Bound per the listen setting (see below). Started/stopped from the setting, via console-sync
  (see hosting note), with no listener at all while the service is off.

**Hosting the listener (builder's recommendation, adopted):** console-sync (S70console) is the
half that watches the state JSON and starts/stops managed daemons by pidfile — it already does
this for ntpd and syslogd. The TFTP listener follows that precedent: console-sync gains a
`tftp` round that starts/stops a `con-consoled … tftp-serve` process from `recovery.json`,
rather than adding in-process file-watching to the `:443` web process. console-sync runs as
root, so binding UDP/69 and the chosen interfaces is no privilege problem.

### Settings and state

- `recovery.json` in the console state dir: `{enabled, dir:"recovery", size_cap_mib, listen,
  slow_clients, tftp_upload, sftp_enabled}` (`tftp_upload` and `sftp_enabled` default off). `console-sync` applies it at boot and on change, as for other
  services; `con-consoled` owns reads/writes through a manager type like the others.
- `listen` (settled): the administrator picks **which interfaces** the TFTP server (and the
  device sftp access) bind to — a chosen set, e.g. `eth0`, `eth1`, or specific addresses, not
  implicitly all. Default: none selected until the admin chooses, so turning the service on
  also means choosing where it is reachable.

### Control surface

- **CLI**: `con-tftp` (a shell wrapper that `exec`s `con-consoled … tftp "$@"`, exactly like
  `con-net`), administrator via doas:
  - `con-tftp status` — on/off, interfaces, upload on/off, sftp on/off, used/free, file count.
  - `con-tftp on` / `con-tftp off`.
  - `con-tftp listen IFACE...` — choose the interfaces to serve on.
  - `con-tftp upload on|off` — allow/forbid TFTP WRQ writes (default off).
  - `con-tftp sftp on|off` — allow/forbid the device scp/sftp account (default off).
  - `con-tftp list` / `con-tftp rm NAME` / `con-tftp add NAME < FILE` (stdin, for scp-less hosts).
- **Web UI**: an admin panel under ⚙ Settings (`rights.Admin`): the on/off toggle, the
  interface checklist, the TFTP-upload and device-sftp toggles with the device account's
  credentials, the size cap, used/free, and a file table with upload and delete. Web upload is
  a size-limited multipart POST that streams to a temp file on the media and renames into
  place; delete removes one named file; both confined to `recovery/`. Hidden on units that do
  not offer the feature, via a new offer string (e.g. `recovery-tftp`) added to `AllOffers` and
  `data-needs`.
- **Device scp/sftp access (settled: supported).** Attached devices — a Cisco doing
  `copy running-config scp://…` or `copy scp://…/image flash:`, and others — read and write
  the recovery store directly over scp/sftp. This is a **confined, authenticated** path, not an
  admin shell:
  - A dedicated low-privilege account (e.g. `recovery`) whose only purpose is file transfer.
    OpenSSH `internal-sftp` with `ChrootDirectory` pins it to the store on the log card;
    `ForceCommand internal-sftp`, no shell, no port-forwarding, no PTY.
  - Credentials the admin sets (password and/or authorized keys), managed in the same panel;
    off when the service is off.
  - **scp feasibility**: Cisco IOS `copy scp:` speaks the old scp protocol, which needs either
    the `scp` helper inside the chroot or OpenSSH new enough to serve scp over the sftp
    subsystem. The build is openssh-lean; the plan must confirm the image includes
    `internal-sftp` and an scp path that Cisco accepts, and enable them if not (a change to the
    openssh-lean package and `sshd_config`). sftp itself (e.g. `copy sftp:`) rides
    `internal-sftp` directly. If a device only supports plain scp and the build can't serve it
    confined, that limitation is called out rather than widening access.
  - Writes from devices honour the size cap and stay inside the store (chroot guarantees
    confinement). This is the one read-write path; TFTP stays read-only.
  - Administrators can use the same account, or their own shell access, to copy files in.
- **Audit/alerts**: an audit-log line when the service is turned on or off, and when a file is
  uploaded or deleted (who, what). Consistent with con-consoled's existing audit log.
- **mothership**: the on/off state and file list are visible through the existing offers/web
  plumbing; no new link-protocol work beyond adding the offer.

### Security posture

- Off by default; only administrators turn it on, choose interfaces, enable upload/sftp, or
  manage files.
- Three widening steps, each a separate admin choice: (1) serve read-only TFTP; (2) allow TFTP
  **upload** — unauthenticated write, so capped and confined and off by default; (3) allow the
  **device scp/sftp** account — authenticated write, confined by chroot. The doc recommends
  sftp for writes where the device supports it; TFTP upload is for devices that only speak TFTP.
- Reachable only on the interfaces the admin selected, never implicitly all.
- Every write path (TFTP WRQ, web, sftp) is confined to `recovery/`, traversal-proof (tested
  with crafted names), and enforces the size cap.
- The device sftp account has no shell, no PTY, no forwarding; chrooted to the store.
- Never serves or writes internal storage.
- A clear indication (panel + status) whenever it is listening and which write paths are open,
  since it is an open network service on a security appliance. Turning it on, off, or changing
  a write toggle is in the audit log.

## What is left to the builder

- The TFTP option-negotiation details, the exact pacing default, and the WRQ overwrite policy
  (tune against the Opengear U-Boot, the hardest client we have).
- The interface-binding mechanism for `listen` (resolve chosen eth names/addresses at
  start/restart; no "management interface" concept exists to inherit).
- **openssh-lean feasibility for the device account**: confirm the image can provide
  `internal-sftp` and an scp path Cisco IOS accepts, confined by `ChrootDirectory`; enable them
  in the openssh-lean package and `sshd_config` if not. If plain scp can't be served confined,
  say so and lean on sftp.
- The web panel's exact layout and the upload size limit, within con-ng's existing panel style.
- The manager/state plumbing to match the existing `portcfg`/`netcfg` managers, and the
  console-sync `tftp` round (ntpd/syslogd are the precedent).
- Test coverage: host tests of the server (RRQ/GET, octet, option refuse, traversal attempts,
  missing file; WRQ when enabled: cap enforcement, traversal, refuse-when-disabled) and of the
  confinement; the sftp account's chroot confinement; a qemu/e2e check that the panel and CLI
  toggle the listener and the write paths; security tests as for the other services.

## Owner decisions settled (2026-12-22)

- Serve `recovery/` on the **log card**, with a configurable **size cap** (not a second volume).
- The admin **chooses which interfaces** the service binds to (per-socket: eth0/eth1/addresses,
  not implicitly all; no "management interface" concept is introduced).
- **scp/sftp supported for attached devices** (Cisco etc.), confined and authenticated.
- **TFTP upload** supported as a separate admin-enabled, off-by-default, size-capped toggle.
- **Robustness = best-effort.** v1 ships a best-effort slow-client mode, validated against
  whatever the Opengear manages; it does not promise to rescue every boot loader. The cure for
  the worst cases (the Opengear included) is flash boot / phase 2, not the server.
- **Mothership = capability offer only.** Advertise the `recovery-tftp` offer so mothership
  knows the unit has the feature; the unit's own web UI manages the toggles and files. No new
  link-protocol carriage for state or the file list in this version.
