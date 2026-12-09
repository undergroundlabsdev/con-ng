# Switching the boot bank from the running system — design (short)

Owner, 2026-12-08: "Can we add the ability to switch banks?" — after learning that the stock
firmware's update makes the next start run the new bank, while con-ng's `con-update` only
writes the other bank and leaves the choice to `bootsel` at the boot loader's prompt.

## Intent

An update in one go, as stock does it: write the other bank, tell the boot loader to start it
next, restart. The boot loader's own fallback (four starts in a row that nothing confirmed →
the other bank) stays the safety net, so a bad update comes back by itself.

## Approaches

1. **Widen the x15-bootrec driver by one write** (chosen): the bank word and the count, bytes
   56–63 of the record, exactly what U-Boot's `bootsel` stores when the bank changes. Bytes
   20–51 (the boot loader's passwords) and their CRC are never read or written; the CRC covers
   only 20–51, so nothing needs recomputing.
2. A user-space I2C write (i2c-dev): would open the whole chip to root, the passwords with it.
   Rejected: the driver exists so that nothing else can touch the chip.
3. Booting the other bank once through a kexec or a RAM mark: does not change what the boot
   loader starts after a power cut. Rejected.

## Design

- **Driver** (`x15-bootrec-core.c`, `x15-bootrec.c`): `x15_bootrec_select(io, bank)`: reads
  the record as `x15_bootrec_read` does (bytes 0–19 and 56–63 only; EFORMAT unless known);
  refuses a bank other than 1 or 2; writes bytes 56–63 in one 8-byte write (bank, then count
  0, little-endian; one EEPROM page); reads 56–63 back and returns EVERIFY unless they hold
  what was written. A new write-only sysfs file `select`: "1" or "2". Logged like `confirm`.
  `bank` and `boot_count` stay read-only.
- **con-update**: `con-update boot 1|2` (as root): checks the card's layout as for writing;
  refuses a bank whose kernel partition (3 or 6) does not start with a uImage header for this
  machine (the boot loader would only fall back); on the old layout, bank 1 is the stock
  firmware, allowed with a note. Writes the bank to the driver's `select` and says what the
  next start will run and how to undo it ("con-update boot N" for the other, or `bootsel` at
  the console). It does not restart the unit. Shares con-update's lock.
- **Docs**: the user guide's update section becomes: write kernel and rootfs of the other
  bank, `con-update boot N`, `doas reboot`; if it does not come up, the boot loader returns
  to the old bank after four tries.

## Not now

The web UI and mothership (phase 7, fleet updates) will call the same command later.

## Testing

Unit tests of the core on the build host (`tests/test_x15_bootrec.c`): select writes only
56–63, the bytes written, refusal of bank 0/3 and of an unknown record (nothing written),
verify failure. Shell tests of `con-update boot` with fake sysfs and partitions. On the SLC16
with the serial console logged: write a build to the other bank, `con-update boot N`, restart
with no key pressed, see the new bank start and be confirmed; then back.
