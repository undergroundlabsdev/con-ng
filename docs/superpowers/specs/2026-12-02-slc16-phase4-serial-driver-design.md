# SLC16 phase 4: the serial driver (design)

Date: 2026-12-02. Parent design: `2026-12-01-slc16-modernization-design.md`, section 7.5 and
the phase table in section 8. Part 1 of this phase (the kernel JTAG driver) has its own
short design, `2026-12-02-slc16-phase4a-jtag-driver-design.md`, and is done. This document
refines 7.5; where the two differ, this one holds for phase 4.

**Approved by the owner on 2026-12-02** ("I'm going to trust you on the serial driver
design"). The owner had not chosen among the three ways to run the exit test when asked;
this design goes with the recommended one, which changes the parent design's wording: the
hour on all 16 ports at once is run with the FPGA's internal loopback, and each port's
connector and line driver is tested separately with one of the owner's three loopback
plugs (ports 1, 2 and 16 as placed; the others when the owner moves the plugs along). If
the owner later provides 16 plugs or 8 cables, the hour is run again through the
connectors.

## Intent

The 16 device ports are UARTs inside the FPGA, with a register layout of Lantronix's own.
The stock kernel drives them with a closed driver. The new system needs an open one, so
that everything after this phase (the console service, the owner's use of the box) can
treat the ports as ordinary Linux serial devices.

## Goals

- `/dev/ttyM0` to `/dev/ttyM15` (device ports 1 to 16 on the panel) work as ordinary tty
  devices: 300 to 230400 baud, 7 or 8 data bits, parity, 1 or 2 stop bits, break, RTS and
  DTR out, CTS and DSR in, hardware and software flow control.
- The parent design's exit test: all 16 ports at once pass a loopback test at 9600 for an
  hour with no data lost, and a real Cisco console session works. 115200 is tested per
  port, with and without flow control, and the result is written down; a shortfall there
  does not block completion.
- A running set of ports cannot be destroyed by accident: while the ports are in use the
  FPGA cannot be cleared or reloaded.
- `/dev/mem` goes out of the kernel again in this phase, not in phase 5.

## Non-goals

- The console service, port logging, access control (phase 6).
- A second or third I/O board.
- Reporting parity, framing and overrun errors: the hardware interface the stock driver
  uses shows none (parent design 7.5). This stays a documented limit unless the register
  trials below find the bits.
- RS-485, modem control beyond the four lines, custom baud rates.

## Anti-goals

- A port that silently loses or reorders data under load. A driver that is slow is
  acceptable; one that is wrong is not.
- A driver that only works when loaded in one particular order by hand.
- Guessing at registers on the strength of a 16550's layout. Every register use comes from
  the stock driver's analysis (`docs/handoffs/002-results/`) or from a trial on the unit
  that is written down.

## Facts this rests on

From handoff 002 (`driver-findings.md`, `registers.csv`), and from the unit on 2026-12-02:

- Window: physical `0x0D000000`, 16 KB, IRQ 40, level-low. All accesses are 16-bit; the
  value is the low byte.
- Board registers: `+0` id (1), `+2` revision, `+4`/`+6` interrupt summary low and high
  byte (one bit per port), `+8` receive gate (write 1, read the bytes, write 0).
- Ports sit at table offsets, 14 bytes apart in two banks: port 1 at `0x7e` with summary
  bit 8, port 2 at `0x0e` with bit 0, and so on (the table is in `driver-findings.md`,
  section 2).
- Port registers: `+0` data; `+2` read = status (bit 0 ready, bit 1 receive event, bit 2
  transmit event, bits 3 and 7 modem events), `+2` write = line control; `+4` write = baud
  command (`index | 0x80`, after a `0x40` command on a full reconfiguration); `+6` read =
  count of received bytes waiting, `+6` write = interrupt enables; `+8` = modem lines,
  active-low; `+10` write = a constant that goes with the baud index.
- From the register trials on the unit (`docs/handoffs/002-results/unit-trials-2026-12-02.md`):
  - Writing `0xff` to the summary registers lets the ports into the summary. A port's bit
    is set while it has an enabled event pending and drops by itself when the event is
    gone. There is nothing to acknowledge.
  - The receive buffer holds 256 bytes; the count is 8 bits, so "0 with the receive event
    set" means 256. Bytes arriving at a full buffer are dropped.
  - The transmit buffer took 200 bytes at once at every speed; status bit 2 is a low-water
    mark, bit 5 is "transmitter idle".
  - Hardware flow control is done by the FPGA when line-control bits 5:4 are 1.
  - **Internal loopback is line-control bit 6.** Every port can be tested without a plug.
  - Every speed from 300 to 230400, and 8N1, 7E1, 8O1, break and the four modem lines
    behaved as the analysis says.
  - Still open: what sets and clears status bits 3 and 7 (modem events), what line-control
    bits 5:4 = 3 do, and carrier detect.
- The owner's loopback plugs in device ports 1 and 2 are good (data, RTS to CTS, DTR to DSR).

## Approaches

For the shape of the driver:

1. **A `serial_core` driver built into the X15 kernel, brought online by the FPGA loader
   (my pick).** The kernel and the driver always match, which matters here because test
   kernels are started with `kexec` over whatever root filesystem is on the card. The ports
   appear when the loader says the design is in, and go away before the design is touched.
2. A loadable module inserted after the load (what the parent design said). It gives
   reload-without-restart during development, but a module on the card and a test kernel
   in RAM can disagree, and a wrong match fails in ways that look like driver bugs.
3. A bare `tty` driver without `serial_core`. More freedom for an odd UART, but it would
   re-implement what `serial_core` gives for nothing (termios handling, flow control
   bookkeeping, the circular buffer, `TIOCM*`, break timing).

The parent design chose `serial_core` and named a module; this design keeps `serial_core`
and changes "module" to "built in, brought online by the loader", for the reason in 1.

For finding out how the hardware behaves:

- **Trials on the unit first, with a throwaway probe (my pick; done on 2026-12-02 while
  this design was being written, since the plug was in and the probe is thrown away).** A small program pokes
  the registers through `/dev/mem` on the running bank 2 system, with the plug in port 1,
  and answers the open questions before the driver's interrupt and data paths are written.
  The probe is not kept; what it found is written into the register document.
- Writing the driver from the analysis alone and debugging it on the unit would mean
  finding the same things through a tty layer that hides them.

## Design

### Bringing the ports online

The kernel piece that owns the JTAG lines (`x15-jtag`) also holds the FPGA's state:

- `fpga_online` in its sysfs directory. Writing `1` makes the kernel read the board id
  from the window; if it is 1 it registers the serial device and the 16 ports appear.
  Writing `0` removes them (open ports are hung up first). Reading gives the state.
- `board_id` and `fpga_rev` there too, read from the window on demand. `slc16-fpga id`
  reads these, so the loader no longer needs `/dev/mem`, and `CONFIG_DEVMEM` is switched
  off.
- While the ports are online, opening `/dev/x15-jtag` is refused. So `slc16-fpga load` and
  `clear` cannot empty the chip under running ports; the person has to take the ports
  offline first, on purpose.
- `/usr/lib/slc16/fpga-load` (the start script's worker) becomes: offline, load, online,
  and reports the number of ports in its one line.

### The driver (`x15-serial`)

- `serial_core`, 16 `uart_port`s on one platform device, names `ttyM0` to `ttyM15`, one
  shared interrupt handler on IRQ 40. Its register work follows the facts above and the
  results of the trials.
- The parts that are pure calculation (the port table, the line-control word, the baud
  index and its constant, the modem line mapping, which ports a summary word names) are in
  a core file with no kernel interfaces, tested on the desktop against a model of the
  FPGA's UART registers written from `registers.csv` and corrected by the trials. This is
  the pattern already used for the boot record and the JTAG loop.
- Interrupts: the handler reads the summary, serves each named port (receive: count, gate,
  bytes; transmit: fill the buffer and keep the transmit event enabled only while there
  is more to send; modem events: read the lines), and repeats while the summary is
  non-zero, with a bound. If interrupts cannot be made reliable on the unit, the same
  service routine runs from a timer instead (the parent design's fallback), and the choice
  is recorded.
- Flow control: `CRTSCTS` is handed to the FPGA (line-control bits 5:4 = 1), and
  `serial_core` is told the hardware does it. `IXON`/`IXOFF` are done in software by the
  tty layer in the usual way, unless a trial shows the FPGA's own mode (bits 5:4 = 3) to
  be sound.
- Modem events: until status bits 3 and 7 are understood, changes of CTS and DSR are found
  by reading the modem register whenever the port is served, and from a slow timer while a
  port is open. Carrier is reported from DSR (the stock firmware's own status line calls
  it "DSR/CD").
- Internal loopback is offered through the standard `TIOCM_LOOP` modem bit, so the test
  program can use it on any port.

### A test program on the unit: `slc16-porttest`

One static program in the image: sends a known pattern out of a port and checks what comes
back on the same port (loopback plug or internal loopback) or on a partner port (a cable
between two ports); any number of ports at once; settable speed, format, flow control and
duration; counts bytes sent, received, wrong and missing, and exits non-zero on any error.
It is what the exit test runs, and it stays in the image as the owner's own port check.

### Order of work

1. Register trials on the unit (done; `docs/handoffs/002-results/unit-trials-2026-12-02.md`).
2. Online/offline in `x15-jtag`, `slc16-fpga id` through sysfs, `/dev/mem` off.
3. The driver's core and its model, then the driver: transmit and receive on port 1 with
   the plug, then interrupts, modem lines, break, flow control.
4. `slc16-porttest`; all speeds and formats on port 1; all 16 ports by internal loopback
   if the trials find it.
5. The exit test, which needs hardware from the owner (below), and the result document.

### Tests and checks

- Desktop: the core against the register model (every speed, format and modem line; the
  port table; summary decoding; receive counts at and beyond the buffer depth the trials
  find); `slc16-porttest` against pseudo-terminals, including a link that drops, repeats
  and corrupts bytes, to show it reports each.
- Build: the driver is in the kernel; `/dev/mem` is not; `slc16-porttest` is in the image.
- On the unit: `tools/check-phase4.sh`, which runs `slc16-porttest` over SSH and judges
  the result, in the form of the earlier phase checks.

## What is needed from the owner

- Now: nothing more. The plugs in ports 1 and 2 are enough to develop on.
- For the exit test: every port looped, either 16 plugs or 8 cables that join ports in
  pairs; and a Cisco (or any device with a serial console) on one port for the real
  session. The internal loopback covers the data path of all 16 ports early, but not the
  line drivers and connectors, so the plugs or cables are still needed for the final hour.
- The cold-start proof of the FPGA load (a power-off, then `x15`, `bootsel 2`, `boot`) is
  best done at the same visit.

## Risks

- **Interrupts have only been seen in the summary register, not at the CPU.** IRQ 40 as
  level-low is from the stock kernel's set-up; the first handler will show whether it
  fires and stops as the summary does. The bounded loop and the timer fallback limit the
  damage.
- **A full receive buffer drops data without a sign** that the driver can read. At 230400
  the buffer fills in 11 ms if nothing serves it; the handler has to keep up, and the test
  program is what shows whether it does.
- **Modem change events are not understood yet** (above); polling covers it meanwhile.
- **An open port when the ports go offline.** Handled by hanging up first; tested.

## Left to the builder

File names, the model's detail, the probe (throwaway), the test program's options, the
wording of the check, and which of the trials' findings need a change to this design
(those come back to the owner).
