# SLC16 phase 3: FPGA loader (design)

Date: 2026-12-02. Parent design: `2026-12-01-slc16-modernization-design.md`, section 7.4 and
the phase table in section 8. This document refines 7.4; where the two differ, this one holds
for phase 3.

## Intent

The 16 serial ports live in an FPGA (Altera Cyclone EP1C12) that forgets its design at power
off. The stock firmware loads it at every boot. The new system must do the same before any
serial driver (phase 4) can exist.

## Goals

- At every boot of the new system, the FPGA is configured with the stock design.
- A check that can be re-run from the VM shows it: the board ID and FPGA revision read back
  from the FPGA window after a load that started from a cleared chip.
- Nothing from Lantronix or Altera is added to the repository or to our images.

## Non-goals

- The serial driver, interrupts, and any register of the FPGA other than board ID and
  revision (phase 4).
- A second or third I/O board (`multi2_rev1.jam`, `multi3_rev1.jam`). This unit has one.
- A general STAPL player. Other `.jam` files are refused.

## Anti-goals

- Reporting success because the chip was still configured from the stock firmware's last run.
- Any write to partition 1, to the EEPROM, or to a GPIO line other than the three JTAG outputs.
- A failed load that stops the unit from booting or from being reached over SSH.

## Facts this rests on

- `bin/multi1_rev1.jam` on partition 1 (sha256 `03dc85e3...4c23fd`, 298,728 bytes) is a
  plain-text STAPL (JESD71) file written by Quartus II 4.1 for one EP1C12, IDCODE `020830DD`.
  The design is the array `A42`, 2,323,096 bits, stored in Altera's compressed text form.
- For this one device the file's CONFIGURE action comes down to a fixed sequence (10-bit
  instruction register; all scans end in IDLE unless stated):
  1. Reset the TAP, go to IDLE.
  2. Instruction `006` (IDCODE), wait, 3 clocks in IDLE, read 32 bits: must be `020830DD`.
  3. Instruction `002` (PROGRAM), 5 us in IRPAUSE, IDLE, 3 clocks.
  4. Shift the 2,323,096 design bits, `A42[0]` first.
  5. Instruction `004` (CHECK_STATUS), then read 774 bits: bit 286 (CONF_DONE) must be 1.
  6. Instruction `003` (STARTUP), then 256 clocks in IDLE.
  7. Read the IDCODE again: must match.
  8. Instruction `3FF` (BYPASS).
- Pins (handoff 002): GPIO2 line 4 = TDO (input), 5 = TDI, 6 = TCK, 7 = TMS (outputs).
- FPGA window: physical `0x0D000000`; 16-bit reads; `+0` board ID (1 = 16-port RS232 board),
  `+2` FPGA revision (the stock driver treats a value below 12 as "old").
- Partition 1 is ext2 without a journal, so a read-only mount writes nothing to it.

## Approaches

1. **A small loader of our own (chosen by the owner, 2026-12-02).** Reads the stock `.jam`
   unchanged, unpacks the design from it and runs the fixed sequence above. A few hundred
   lines of C, no third-party code, testable on the desktop against a model of the chip. It
   implements what the file says for this device and nothing else.
2. **Altera's Jam STAPL Player** (what the stock firmware uses). Runs the file as written.
   Its source could not be fetched (Intel's page is gone, Altera's refuses automated
   clients) and its licence could not be read. Kept as the fallback if approach 1 fails on
   the unit.
3. **A full STAPL interpreter of our own.** Faithful to any file, several times the work,
   for one file that never changes.

The kernel's own `altera-stapl` driver was dropped early: it plays only the byte-code form,
and the converter is a closed program.

## Design

### The loader: `slc16-fpga`

One static C program in the root filesystem (a Buildroot package in `br-external`), with
these commands:

- `slc16-fpga idcode`: reset the TAP, read and print the IDCODE. Changes nothing in the chip.
- `slc16-fpga load FILE`: check the file, run the sequence, then read the board ID and
  revision. Exit 0 only if every step passed.
- `slc16-fpga clear`: reset the TAP, give instruction `002`, reset the TAP again (it ends
  in Run-Test/Idle, like every command). The chip drops
  its design. Used by the check, not at boot.
- `slc16-fpga id`: read and print board ID and revision from the FPGA window.

File handling: the loader refuses a file whose SHA-256 is not the known one. It then parses
`A42` and its length, unpacks it, and checks the unpacked length. (The file's `CHECKSUM`
note is not the byte sum of the design, as a trial unpacking on 2026-12-02 showed, so it is
not used; the pinned hash and the length stand alone.) *(My call: the pinned hash makes most
parsing of constants pointless, so the sequence constants are fixed in the code and the
file supplies only the design.)*

Pin access *(my call)*: the kernel's GPIO character device, lines 4 to 7 of the
`alchemy-gpio2` chip, requested for the length of one command and released. If a full load
takes longer than 60 seconds that way, the bit loop moves into a small kernel driver; the
program's commands stay the same. The time is measured on the unit and written down.

Board ID *(my call)*: read through `/dev/mem` at `0x0D000000`. This needs `CONFIG_DEVMEM`.
Phase 4's driver reads these registers itself, and `/dev/mem` is to be turned off again in
phase 5.

### At boot

An init script, run before anything that will use the ports (it need not come before SSH):

1. Mount `/dev/sda1` read-only (`ro,noexec,nodev,nosuid`) on a directory under `/run`.
2. `slc16-fpga load .../bin/multi1_rev1.jam`.
3. Unmount.
4. Log one line with the result, the board ID, the revision and the time taken.

Any failure is logged and the boot goes on. When the root filesystem is the rescue one in
RAM, the script does the same; when there is no card driver, it logs that and skips.

### Tests and checks

- **Desktop unit tests** (`make unit`): the unpacker against small hand-made inputs; the
  TAP driver against a software model of the chip that follows the JTAG state machine,
  answers IDCODE, records what is shifted in under PROGRAM, and raises CONF_DONE only if
  that equals the design; refusal of a wrong hash, a short file, a wrong IDCODE and a
  missing CONF_DONE. The real `.jam` is not in the repository: tests that need it take it
  from `inside-slc16.img` when that file is present and are reported as skipped otherwise.
- **Emulated card** (A17): the boot script with no FPGA present must log a failure and
  still reach SSH.
- **On the unit** (`tools/check-phase3.sh`, run from the desktop over SSH):
  1. `idcode` gives `020830DD`.
  2. `clear`, then `id` does not give board ID 1.
  3. `load` exits 0; `id` gives board ID 1 and a revision of 12 or more.
  4. After a restart through U-Boot, the boot log line reports the same without help.
  5. I2C still works afterwards (the clock reads), since it shares the GPIO block.

### Order of work on the unit

Read-only first: `idcode` before anything else. If the IDCODE is wrong, stop and find out
why before driving PROGRAM.

## Risks

- **GPIO through the character device is slow** (about 4.6 million calls for one load).
  Measured early; the kernel driver is the answer if needed.
- **The chip needs a timing the file expresses and the summary above lost.** The sequence
  was read from the file's procedures for device type 32; the model test cannot prove the
  real chip agrees. If CONF_DONE does not rise on the unit, the fallback is approach 2.
- **`clear` does not clear** (the chip keeps its design until data arrives). Then check 2
  fails; the alternative proof is a design loaded after a power-off, which needs the owner
  at the unit once.

## Left to the builder

File layout, the unpacker's code, the model's detail, the script's name and number, and
where the measured times are recorded (`docs/phase3-result.md`).
