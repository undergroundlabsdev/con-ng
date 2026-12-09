# SLC16 modernization: design

Date: 2026-12-01. Status: **approved by the owner 2026-12-01.**
Background and evidence: `docs/slc16-firmware-analysis.md`, `docs/handoffs/002-results/`.

## 1. Intent

Turn the owner's out-of-support Lantronix SLC16 into a secure, usable console server for a lab
of Cisco gear, so a new console server does not have to be bought. Today it runs a 2.6.34
kernel, OpenSSH 6.7 with SHA-1 host keys and SSHv1 enabled, and a 2003 web server limited to
TLS 1.0 with a certificate that expired in 2010. Nothing depends on the box at the moment: it
has been offline for years and its configuration need not be kept.

**Why this order:** the owner chose to do the kernel and serial driver first. A current kernel
lets everything above it be built with maintained tools (current Go, current OpenSSH), instead
of tools frozen at what 2.6.34 can run.

## 2. Goals

1. A maintained longterm Linux kernel boots on the SLC16 with console, both Ethernet ports,
   the internal CF, clock and sensors working.
2. All 16 serial ports work under that kernel, through a new open driver for the FPGA UARTs.
3. A small, current userland: modern OpenSSH with key logins, no legacy client flags needed.
4. A console service (designed separately, see section 9) giving: SSH to each port, an HTML5
   browser terminal over TLS 1.3, several people on one port at once, per-port logging, a
   record of who connected, and alerts when equipment prints errors.
5. The stock firmware stays bootable as a fallback throughout.
6. The whole system builds from source with one command on the dev VM.

## 3. Non-goals

- Recreating the Lantronix CLI or web UI feature set.
- Other models or boards: SLC8/32/48, 8-port boards, a second or third I/O board, AC power
  boards, SLP power strips, modems.
- Changing U-Boot, the NOR flash, the FPGA design, or the port pinout.
- The external PC-card slots, USB port, and front-panel LCD and keypad (stretch items, section 10).

## 4. Anti-goals (failure even if it "works")

- Anything that can brick the box: writing the NOR flash, the U-Boot environment, or the
  EEPROMs. *One exception, decided by the owner on 2026-12-02 (section 16): the new system
  clears the boot count in the boot loader's record, four bytes on the EEPROM at I2C
  address 0x57, and writes nothing else there.*
- Losing the stock fallback in bank 1.
- Serial ports that drop or corrupt data, or that stop after hours of use.
- A system that needs legacy options on the client (`+ssh-rsa`, old TLS).
- Any step that depends on the restricted U-Boot `admin` commands.

## 5. Constraints (all verified on the hardware or in the analysis)

| Area | Fact |
|---|---|
| Unit | Lantronix **SLC01612N-G2** (label on the unit, per the owner; U-Boot `showconf` reports model SLC01612N), 16 ports, one I/O board, single AC supply, S/N 0080A38953A5 |
| CPU / RAM | Au1500, MIPS32 R1 little-endian, 396 MHz, no FPU, 128 MB RAM |
| Storage | 256 MB CF, PC-card I/O mode through the 36-bit window at 0xF00000000, no IRQ (polled) |
| Bootloader | U-Boot 1.1.5.L10 in NOR flash. User prompt (`x15` during boot) offers only `boot`, `bootsel 1\|2`, `bootinfo`, `bootcheck`, `ide`, `usb`. No netboot, no memory access, no environment editing |
| Boot contract | U-Boot loads a legacy uImage from partition 3 (bank 1) or 6 (bank 2) to 0x81000000 and runs it. Stock kernels are uncompressed, load 0x80100000. U-Boot contains gzip support. Kernel partition for bank 2 is 8.3 MB. It passes `root=/dev/sda<N> console=ttyS1,9600` plus MAC addresses |
| CF layout | p1 rootfs bank 1 (70 MB), p2 `/www` shared (90 MB), p3 kernel bank 1, p5 rootfs bank 2 (70 MB), p6 kernel bank 2 |
| Console | Au1500 UART3 at 0x11400000, 9600 8N1 |
| FPGA | Cyclone EP1C12, volatile, loaded at every boot over JTAG bit-banged on GPIO2 pins 4-7. UARTs are **not** 16550-compatible; register map in `docs/handoffs/002-results/registers.csv`. Window at 0x0D000000, IRQ 40 level-low |
| Cards | Only the original SanDisk SDCFJ-256 is known to boot. A 1 GB card of another make failed at the bootloader |
| Backups | `inside-slc16.img` (sha256 08c83872...8401d) is a verified image of the original card, on the desktop and the VM |
| Working method | Claude's direct reads of the stock driver disassembly get stopped. Further reverse-engineering questions go to another AI through numbered handoffs (`docs/handoffs/HANDOFFS.md`) |

## 6. Approaches considered

**A. New userland on the stock kernel, kernel last.** Keep 2.6.34 and the Lantronix driver;
replace SSH, web and CLI. Fastest to a usable box and no driver work. But current Go, Rust and
glibc need Linux 3.2 or newer, so the console service would be stuck on Go 1.23 (no security
fixes) or C, and the old kernel's own bugs stay.

**B. SLC as a plain port box, a lab machine does the rest.** Current software with no
cross-compiling, but it needs a second always-on machine, and the SLC itself stays old.

**C. Hybrid.** Write the console service in current Go, run it on a lab machine first, move it
onto the SLC if the kernel work succeeds.

**D. Kernel and driver first, on the box (chosen by the owner).** Port a maintained kernel,
write the FPGA serial driver, then build the userland and console service on top with current
tools. Highest up-front risk, but the main unknown (the driver's hardware interface) is now
documented, and it is the only route that ends with a self-contained, fully current box.
If D stalls, A and C remain available: nothing in D changes bank 1.

## 7. Design

### 7.1 Boot and fallback

- **Bank 1 stays stock and is never written.** The new system lives entirely in bank 2:
  kernel in p6, root filesystem in p5.
- The new kernel is packaged as a legacy uImage, gzip-compressed so it fits 8.3 MB, with the
  same load address convention the stock kernel uses.
- Switching is done at the `lantronix>` prompt with the documented user commands:
  `bootsel 2` then `boot` for the new system, `bootsel 1` to return to stock. If a new kernel
  hangs, power-cycle, type `x15`, `bootsel 1`.
- p2 (`/www`) is shared with the stock system and must stay valid for it. The new system keeps
  its own state under one directory there (`/www/ng/`) and touches nothing else on p2. *(My
  call. Revisit if a larger card allows a dedicated partition.)*
- NOR flash is exposed read-only, or not at all. The EEPROMs are read-only, except for the
  boot count (section 16, owner's decision of 2026-12-02).
- **Card write rule.** On any card used in the SLC, only bank 2 is ever written: partition 5
  (rootfs) and partition 6 (kernel), plus the `ng/` directory on p2. Partitions 1, 2 (outside
  `ng/`) and 3, and the partition table, are never written. The one exception is restoring a
  whole card from `inside-slc16.img`. Writes on the desktop go through the USB reader, which
  shows every card as `/dev/sdb`: the owner runs them (Claude has no sudo there), targets
  `/dev/sdb5` or `/dev/sdb6` only, and checks the card's size with `lsblk` first.
- **Write as little as possible.** The card may be the only one that boots this box, so
  wearing it out is a real way to lose it. Phases 1-2 run with the root filesystem in RAM
  (built into the kernel image), so only p6 is written per attempt, and after networking works
  test kernels are started with `kexec` and the card is not written at all.

### 7.2 Development loop

- **Build VM** (Debian 13, 12 vCPUs, 12 GB RAM; a KVM guest on the workstation, reached
  as `CON_NG_VM`): toolchain, kernel tree and root filesystem build, under `/srv/slc16`.
- **A file server** on the same subnet as the SLC (TFTP/HTTP), which the SLC can reach,
  for the early boots.
- **First boots** (before networking works in the new kernel): write the kernel to p6 and the
  rootfs to p5 on the card in the desktop's reader, move the card to the SLC, watch the serial
  console with `tools/slcconsole.py`.
- **After networking works:** the new system updates its own p5/p6 over SSH from the VM, and
  uses `kexec` to try a new kernel from RAM without writing the card. Card swaps stop.
- Early kernels carry a built-in initramfs with a shell, so they do not depend on the CF
  driver working yet.

### 7.3 Kernel

- Pin the newest longterm kernel on kernel.org that still contains `arch/mips/alchemy`,
  `au1000_eth` and `pata_platform`. Confirm this in phase 0 before anything else; if the
  newest one has dropped a needed piece, step back one longterm release. Do not track mainline.
- Add an **X15 board file** (Alchemy uses C board files, not device tree) providing:
  UART3 console; both MACs with the ADM7001 PHY at address 0; `pata_platform` on the 36-bit
  PC-card window, polled; `i2c-gpio` on GPIO2 pins 1/2 with the max6900 clock, ad7414
  temperature sensor and 24c01 EEPROMs; IRQ 40 level-low for the FPGA; NOR flash read-only;
  power-off and restart hooks equivalent to the stock ones.
- The FPGA chip select is set up by U-Boot and inherited. Its register values are recorded
  from a running system for the record but are not reprogrammed.

### 7.4 FPGA loader

*Refined on 2026-12-02 by `2026-12-02-slc16-phase3-fpga-loader-design.md`: the loader is our
own and reads the design out of the stock `.jam`; it does not play the file. Result:
`docs/phase3-result.md`.*

- A userspace loader plays the stock `multi1_rev1.jam` unchanged, driving TDI/TCK/TMS/TDO on
  GPIO2 pins 5/6/7/4 through the kernel's GPIO interface.
- Success is checked by reading the board ID (expect 16-port type) and FPGA revision from the
  FPGA window before the serial driver is loaded.
- Runs once per boot, before the serial driver module is inserted.

### 7.5 Serial driver

*Refined on 2026-12-02 by `2026-12-02-slc16-phase4-serial-driver-design.md` (built in, brought
online by the FPGA loader; the exit test as run). Result: `docs/phase4-result.md`.*

- A new `serial_core` driver, loaded as a module after the FPGA is configured. It reads the
  board ID and revision itself, so the stock control ioctls are not reproduced.
- Implements the documented register map: 16-bit accesses, table-driven port offsets,
  indexed baud rates from 300 to 230400, 7/8 data bits, parity, stop bits, break, RTS/DTR out,
  CTS/DSR/DCD in, hardware flow control, and the per-board interrupt summary and receive gate.
- Device names `ttyM0` to `ttyM15`, matching the stock numbering and the front-panel labels.
- The open hardware questions are settled by experiment while writing it: how an interrupt is
  acknowledged, FIFO depth, the `0x40` command, modem bits 2-3. If interrupt behaviour cannot
  be made reliable, the fallback is a timer-polled mode.
- Receive errors (parity, framing, overrun) are not reported, because the hardware interface
  used by the stock driver exposes none. This is a documented limitation.

### 7.6 Base system

- Root filesystem built with **Buildroot**: mipsel, MIPS32, soft-float, musl. *(My call:
  small and enough for static Go binaries and OpenSSH. glibc is the fallback if a package
  needs it.)*
- Contents: BusyBox, current OpenSSH (keys only, no root over the network), time sync, the
  FPGA loader, the serial driver, and later the console service.
- **No firewall** (owner's decision, 2026-12-01): the kernel is built without packet
  filtering (`CONFIG_NETFILTER` off) to keep it small, and no firewall tool is installed.
  Exposure is limited by running only the services the box needs.
- Root mounted read-only; writable state only under `/www/ng/`.
- Host keys and the TLS key are generated on first boot (Ed25519 and ECDSA P-256).

## 8. Phases and exit criteria

| Phase | Work | Done when |
|---|---|---|
| 0 | Toolchain, pinned kernel, Buildroot skeleton on the VM; confirm kernel support; second CF card | A uImage and rootfs image build with one command |
| 1 | Board file, console | Kernel banner and an initramfs shell on the serial console, booted from bank 2 by stock U-Boot |
| 2 | CF, Ethernet, clock, sensors, rootfs on p5, SSH | SSH login over the network; self-update and `kexec` work |
| 3 | FPGA loader | Board ID and revision read back correctly after loading the stock `.jam` |
| 4 | Serial driver | All 16 ports at once pass a loopback test at 9600 for an hour with no data loss, and a real Cisco console session works. 115200 is tested per port, with and without flow control, and the result is written down; a shortfall there does not block completion |
| 5 | Hardening and packaging | A card restored from `inside-slc16.img` becomes a working system by a written procedure (on a second card if one boots, otherwise on the original); rollback to stock is documented and tested |
| 6 | Console service | Separate design (section 9) |

Each phase ends with a check that can be re-run from the VM, and a short written result.

## 9. Console service (separate design later)

This is its own project and gets its own design conversation, because how it looks and
behaves is the owner's to decide. Fixed so far:

- SSH to each port, a browser terminal over TLS 1.3, shared sessions where everyone sees the
  same output and anyone can type, per-port logs, a connection audit trail, pattern-based
  alerts.
- Written in current Go (`GOARCH=mipsle GOMIPS=softfloat`), one static binary, developed on
  x86 against simulated ports and cross-compiled for the SLC. It can therefore be designed and
  started in parallel with phases 1-4 if the owner wants.
- Budget on the box: under about 40 MB of RAM, a handful of simultaneous users.

## 10. Stretch items (not committed)

Front-panel LCD and keypad; external PC-card slots and USB storage for logs; larger internal
card with a dedicated data partition; both banks running the new system with A/B updates.

## 11. Risks

| Risk | Mitigation |
|---|---|
| Alchemy support in current kernels is rarely tested on real hardware | Pin a longterm kernel; expect to fix regressions; step back a release and bisect if needed |
| A new kernel prints nothing at all | Early console on UART3; start from the nearest supported Alchemy board configuration; compare with the stock boot log |
| Kernel too big for the 8.3 MB partition | gzip uImage, minimal config, modules in the rootfs |
| Interrupt acknowledge semantics unknown | Experiment in phase 4; polled fallback |
| Only one known-good CF card | See proposal 1 in section 12; the image restores the card if it is corrupted |
| More reverse-engineering questions arise | Numbered handoffs; each is a narrow, written question |
| 396 MHz CPU and TLS | Ed25519 and ECDSA P-256; AES in software, since the owner ruled out ChaCha20 (section 16); few concurrent users; handshake time measured in phase 2 |
| 128 MB of RAM | Budget below; measured at the end of phases 2 and 5; everything is cross-compiled on the VM, nothing is built on the box |

### Memory budget (128 MB, about 123 MB usable)

Estimates, to be replaced by measurements. Added 2026-12-01 after the owner asked whether it fits.

| Use | Budget |
|---|---|
| Kernel, drivers and network stack | 25 MB |
| Base system (init, SSH daemon and sessions, time sync) | 10 MB |
| Console service (Go, with `GOMEMLIMIT` set; 16 ports, web and SSH sessions, per-port scrollback of about 256 KB) | 40 MB |
| Headroom: file cache, log buffers, temporary files | about 45 MB |

- The installed system's root filesystem is on the CF, not in RAM. Only the early test kernels
  of phases 1-2 carry their root filesystem in RAM (a few MB).
- No swap file on the CF (it would wear the card). If memory gets tight, use compressed RAM
  swap (zram).
- Ruled out by this budget: Java (Guacamole), containers, a database server.

## 12. Proposed defaults for the owner to confirm or correct

These are Claude's proposals, not decisions the owner has made.

1. **Second CF card.** Try to get one or two SanDisk CF cards (512 MB to 2 GB) and develop on
   those. A new card may fail like the 1 GB one did, because that failure is not yet
   explained. **If no second card ever boots, the project continues on the original card**,
   written as rarely as possible (section 7.1), with the image as the backup of its contents.
2. **Phase 4 pass bar.** Lossless 9600 on all 16 ports at once is required, since that is what
   Cisco consoles use. 115200 is measured and documented but does not block completion.
3. **Power-cycling and card swaps.** Done by the owner by hand when asked. Test images are
   batched so each session needs few attempts. A network-switchable outlet would make bring-up
   mostly hands-off, and is welcome but not assumed.
4. **Loopback hardware for phase 4.** The owner measures one port's pinout (section 14) and
   provides rollover cables between port pairs, or loopback plugs. If that is not practical,
   testing falls back to real Cisco consoles only, which is manual and cannot measure data
   loss precisely.

## 13. Vendor source and further analysis

- **GPL source has not been requested from Lantronix yet.** The plan assumes it never arrives.
  A request will be drafted for the owner to send (U-Boot 1.1.5.L10 and Linux
  2.6.34LantronixSLC, firmware 6.2.0.0). If it does arrive, phases 1-2 become porting work and
  the stock interrupt handling can be read instead of probed.
- **Handoff 003 (done 2026-12-02):** `x15_power_off`, `x15_restart`, the `board_setup` writes, the CF platform
  data and the stock U-Boot's limits are decoded. Results: `docs/handoffs/003-results/`; summary in
  `docs/slc16-firmware-analysis.md`. What it changes here is in section 16.

## 14. Measuring the port pinout (needed before phase 4)

With the SLC running stock firmware and nothing plugged into a device port, measure DC volts
from each RJ45 pin to chassis ground. Driven outputs sit at about +/-5 to 12 V (transmit data
idles negative; RTS and DTR depend on port state). Inputs read near 0 V. Ground pins read 0 V
with near-zero resistance to chassis. Record all eight pins for one port. If the result is the
common symmetric layout (outputs on one side, inputs mirrored on the other, grounds in the
middle), a rollover cable between two ports connects each output to its matching input, and
eight such cables test all 16 ports in pairs.

Loopback plugs can be made without a crimper: cut an Ethernet patch cable in half, and on each
half twist together the wires for transmit and receive, RTS and CTS, and DTR and DSR, as
identified by the measurement. One patch cable gives two plugs. One or two plugs are enough to
develop the driver; the full set of 16 (or 8 port-to-port cables) is needed only for the final
all-ports test.

## 15. Left to the builder

Exact kernel version and configuration; board-file details; choice of Jam player
implementation; driver internals and its test programs; Buildroot package list; the layout of
build scripts under `/srv/slc16`.

## 16. Facts added after approval

These came from handoff 003 and from the owner after the design was approved. They refine the
sections named; nothing above is withdrawn.

- **7.1, the command line (2026-12-02).** U-Boot passes `console=ttyAU0,9600` and
  `root=/dev/hda5` for bank 2. The stock kernel rewrites both at boot. The X15 board file must
  set the console to `ttyS1` at 9600 itself and ignore `root=`, or the new kernel boots with
  no console.
- **7.1, `bootsel` (2026-12-02).** `bootsel` rewrites `bootcmd` and `bootargs` in the U-Boot
  environment when the bank changes. Section 4 rules out writing the environment; that rule is
  about what the new system does. Switching banks with the vendor's own `bootsel` command is
  the one accepted exception, and it stays the only way this project changes the environment.
- **7.1, image format (2026-12-02).** The stock U-Boot unpacks gzip images into an 8 MiB
  buffer and copies uncompressed images without a limit of its own. Both forms are usable.
  The working limit is 8,372,160 bytes unpacked.
- **7.3, power-off and restart (2026-12-02).** The stock kernel cannot switch power off: it
  halts in a `wait` loop. Restart ends in a jump to the reset vector. "Equivalent to the stock
  ones" therefore means a wait loop and that jump.
- **7.3, second Ethernet port (2026-12-02).** Its address comes from `eth1addr=` on the
  command line, which the upstream Alchemy code does not read. The board file reads it.
- **7.6, IPv6 (2026-12-02, owner's decision).** IPv6 is enabled in the kernel if it fits the
  size limit. It was removed in phase 0 only to make room.
- **7.6, Buildroot series (2026-12-02, owner's decision).** The userland is built with the
  Buildroot 2026.08 series, pinned at 2026.08.2, not the 2025.02 long-term series phase 0
  first used. 2026.08 is a three-month series; buildroot.org gives its end of life as
  December 2026. The series to follow is `BUILDROOT_SERIES` in the `Makefile` (`lts` selects
  the long-term series), and `make select-versions` prints the series' status and warns once
  it is no longer listed. The kernel is pinned separately and is not affected.
- **12, second CF card (2026-12-02, owner's decision).** No second card will be bought:
  the verified image `inside-slc16.img` is the backup. Development uses the original card
  under the card write rule in 7.1 (only partitions 5 and 6 and `ng/` on partition 2 are
  written; a whole-card restore from the image is the one exception). Proposal 1 in section
  12 and the "second CF card" item of phase 0 are closed, and phase 5's procedure is proven
  on the original card. What the image does not cover is the card itself failing: the 1 GB
  card showed that not every card works in this socket. "Write as little as possible" in
  7.1 stays in force for that reason.
- **7.3, the TLB at hand-over (2026-12-02, from the first boot).** U-Boot starts the kernel
  with its own mappings and 27 never-written entries in the TLB, and the Au1500 raises a
  machine check on a TLB write that matches any of them. The kernel's own clean-up in
  6.18.66 does such a write. The X15 board file therefore rewrites the whole TLB before the
  kernel's TLB setup runs. This is part of "the board file" in 7.3 and has to stay when the
  kernel version moves; build check A16 runs the pinned kernel's routine in simulation
  against the recorded states.
- **7.3, restart (2026-12-02, from the first boot).** "A jump to the reset vector" is not
  enough once a network interface has been up: U-Boot then hangs. The board file holds both
  Ethernet controllers in reset and empties the TLB before the jump. Nothing else of the
  stock restart sequence has been needed.
- **7.1 and 4, U-Boot's fallback to bank 1 (2026-12-02). The mechanism is known (handoff
  004, checked on the unit) and the owner has decided (next point).** After a `bootsel 2`, U-Boot
  starts bank 2 four times (the fourth time it reports
  `ERROR: Booting from bank 2 failed.` and passes `root=/dev/hda1`)
  and from the fifth boot starts the stock firmware from bank 1. It counts boots in its own
  record on the EEPROM at I2C address 0x57, and the stock firmware confirms each good boot
  by writing 0 to the count: four bytes at offset 60. That record is not the product
  information, which is in the NOR flash, and a damaged record makes the loader restore its
  defaults and start bank 1; it does not stop. Until the new system confirms its boots,
  the unit returns to stock after three good boots of bank 2. Details:
  "The boot loader's boot record" in `docs/slc16-firmware-analysis.md`.
- **4 and 7.1, the boot count may be written (owner's decision, 2026-12-02: yes).** After a
  good boot the new system sets the boot count to 0, as the stock firmware does: four zero
  bytes at offset 60 of the EEPROM at I2C address 0x57. The rules that go with it:
  - The write goes through a dedicated driver that can read the record and clear the
    count. It has no way to write any other byte of that chip, and the generic EEPROM
    driver is not attached to it.
  - Nothing reads bytes 20 to 51 of that chip (the boot loader's passwords).
  - The EEPROMs at 0x54, 0x55 and 0x56 stay read-only.
  - The count is cleared only once the system is really up, so that a kernel or root
    filesystem that does not get that far is still caught by the loader's fallback.
  - The bank word (offset 56) is not written by the new system. Banks are switched with
    `bootsel` at the console, as before.
- **7.1, `root=` from U-Boot (2026-12-02, from the first boot).** It is not always the
  booted bank's (see the fallback above). The root filesystem must not be chosen from
  `root=` alone.
- **7.3, Ethernet (2026-12-02, from the first boot).** The upstream `au1000_eth` driver and
  the generic PHY driver work on both ports as they are. The top socket is `eth0`.
- **New requirement: a way back in (owner, 2026-12-02).** The new system must have a
  password reset or a reset to factory defaults, or support the stock firmware's factory
  reset in some way. The front panel is a possible place for it. Not designed yet: it
  belongs with the accounts in phase 5, and its front-panel form depends on a display
  driver (the keypad is located, the display is not; see the front panel notes in
  `docs/slc16-firmware-analysis.md`). Already fixed: bank 1 keeps the stock firmware, and
  with it the stock reset. *Proposal for that design (mine, not agreed):*
  - The reset is for someone standing at the unit. Its base form works on the serial
    console with no network; the front panel is a second way once it has a driver.
  - A reset never leaves a known default password. It ends in a first-time set-up, or
    shows a one-time password on the console or the display.
  - Two levels: access only (users, passwords, keys), or everything the new system stores.
  - The new system starts in its factory state whenever its state directory `/www/ng/` is
    missing. That also covers a stock factory reset, if that clears `/www`.
  - *To find out:* what the stock reset does at the front panel, and what it deletes on
    partition 2. A question for the front panel handoff.
- **No ChaCha20 (owner's decision, 2026-12-02).** Neither SSH nor the web interface uses
  ChaCha20-Poly1305.
  - SSH: AES-256 in counter mode with an HMAC-SHA2-256 integrity check. (OpenSSH built
    without OpenSSL has no AES-GCM.)
  - Web interface (phase 6): Go's TLS 1.3 cipher list cannot be set through its normal
    configuration. Its FIPS 140 mode (`GODEBUG=fips140=on`) limits TLS 1.3 to the two
    AES-GCM suites; tried in emulation for this CPU on 2026-12-02. The console service's
    design has to use that, or another way that is tested to leave ChaCha20 out.
  - The cost: this CPU has no AES hardware, and AES in plain software is slower than
    ChaCha20 and built on table look-ups. The speed is measured in phase 2.
- **10, the front panel (handoff 005, 2026-12-02).** How to drive it is now documented: an
  HD44780-type display of 2 lines by 24 characters and five keys (up, down, left, right,
  select), on chip select 1. It can be planned as its own piece of work once phase 2 is
  done. Details: "The front panel and the stock factory reset" in
  `docs/slc16-firmware-analysis.md`.
- **Recovery and the stock factory reset (handoff 005, 2026-12-02).** The stock reset
  leaves the new system's `/www/ng` alone and does not touch the boot record. The proposal
  above ("the new system starts in its factory state when `/www/ng` is missing") therefore
  does not make a stock reset reset the new system. The new system needs its own reset,
  as the owner asked; whether a stock reset should also trigger it is a question for the
  phase 5 design.
- **Phase 2 done (2026-12-02).** Result: `docs/phase2-result.md`. What it settles here:
  the new system confirms its boots and no longer falls back to bank 1 (eleven starts
  after one `bootsel 2`); the root filesystem is on partition 5, read-only, with the
  kernel image's copy in RAM as the rescue system; kernels are tried with `kexec` and
  installed over SSH, with no card handling; the SSH server is OpenSSH without OpenSSL in
  both places (2.0 MB with one session); the kernel has the ext2 driver, not ext4; the
  clock chip holds UTC, is not set by the new system, and is 6 h 44 min fast.
  Rules added by the review of that phase, for every later phase that writes the card:
  the block that makes a partition usable (uImage header, filesystem superblock) is
  written last and is zeros until the rest is checked; a start counts as good only when
  the SSH server greets a connection; the kernel restarts after a panic so that the boot
  loader's count works with nobody at the unit.
- **7.4, a kernel driver for the JTAG bit loop (2026-12-02, owner's decision).** The load
  through the GPIO character device takes 54 s (`docs/phase3-result.md`). The bit loop moves
  into a small kernel driver; `slc16-fpga` keeps its commands. It is the first task of
  phase 4.
- **7.6, network settings (2026-12-02, owner's decision).** The address stays on DHCP for
  now. The finished system must let the owner set the network details as static, both at
  the command line and in the web UI (phases 5 and 6). Until then nothing is to assume a
  fixed address.
- **3, publication (2026-12-02, from the owner).** The project is likely to be published on
  GitHub. Before that: a licence and a README; no personal or site details in the tree (the
  owner's SSH public key is built into the image today and must become something the user
  provides; the unit's serial number and MAC addresses, the lab's addresses, the build VM's
  address and user name are in documents and in defaults of `tools/`); the commit history
  carries the owner's e-mail address; and the write-ups of the vendor firmware
  (`docs/handoffs/`, `docs/slc16-firmware-analysis.md`) need a deliberate decision on what
  is published. No vendor file is in the tree, and that stays a rule.
