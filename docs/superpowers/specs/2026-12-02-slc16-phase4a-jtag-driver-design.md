# SLC16 phase 4, part 1: a kernel driver for the JTAG bit loop (design)

Date: 2026-12-02. Follows `2026-12-02-slc16-phase3-fpga-loader-design.md` and
`docs/phase3-result.md`. Decided by the owner on 2026-12-02 (parent design, section 16).

## Intent

The FPGA load takes 54 s because the loader makes two system calls per bit through the GPIO
character device. It runs at every start and delays the boot confirmation. Moving the bit
loop into the kernel should bring the load to a few seconds.

## Goals, non-goals, anti-goals

- Goal: a load of at most 10 s on the unit, measured, with `slc16-fpga`'s commands, output
  and checks unchanged, and `tools/check-phase3.sh` still passing.
- Goal: the kernel, not a user program, owns the four JTAG lines; nothing else can ask for
  them.
- Non-goal: knowledge of the FPGA, the design file or the sequence in the kernel. The
  driver clocks bits. The sequence stays in `slc16-fpga`.
- Anti-goal: a second way to do the same thing. The GPIO character device path is removed
  from the loader. (`CONFIG_GPIO_CDEV` itself stays at the kernel's default, on: switching
  it off needs `CONFIG_EXPERT`. It cannot take a line that a driver holds.)

## Approaches

1. **A character device that runs clock cycles (chosen; the owner asked for a kernel
   driver and left its shape to me).** The loader writes a buffer of steps, one byte per
   TCK cycle, and reads back the TDO level of each. About 600 calls for a load instead of
   4.6 million.
2. The whole configuration in the kernel (firmware-loader style, like the kernel's FPGA
   manager drivers). Fastest, but it moves the sequence and the design file's handling
   into kernel code, where a mistake costs more and tests are harder.
3. `/dev/mem` from the loader. No kernel code, but it bypasses the kernel's ownership of
   the GPIO block that also carries the I2C bus, and `/dev/mem` is meant to go.

## Design

**Kernel** (in `linux-overlay/arch/mips/alchemy/`, built into the X15 kernel):

- `x15-jtag-core.c`: the loop, free of kernel interfaces so it is tested on the desktop
  (the pattern of `x15-bootrec-core.c`). One step is one byte: bit 0 = TDI, bit 1 = TMS;
  any other bit set makes the whole call fail before a line is driven. For each step:
  TCK low with TMS and TDI set; sample TDO; TCK high. After the last step TCK is put low.
- `x15-jtag.c`: a platform driver for the device `x15-jtag`, which `x15-devices.c`
  registers with GPIO2 lines 4 (TDO, input), 5 (TDI), 6 (TCK), 7 (TMS). It offers the
  misc device `/dev/x15-jtag` (root only):
  - `open`: one holder at a time; a second gets `EBUSY`.
  - `write(steps, n)`: `n` from 1 to 4096; runs the steps; returns `n`.
  - `read(buf, n)`: the TDO levels (one byte each, 0 or 1) of the last `write`, once.
  - Outputs are driven low when the driver starts and stay driven.

**Loader:**

- `struct jtag_pins` changes from single pin operations to
  `int (*cycles)(void *ctx, const uint8_t *steps, size_t n, uint8_t *tdo)` (`tdo` may be
  NULL) plus `delay_us`. `jtag.c` queues steps and flushes before a delay, before and after
  a captured scan, and when 4096 are queued. The sequence itself does not change.
- `pins_gpio.c` is replaced by `pins_x15jtag.c` (`/dev/x15-jtag`). `EBUSY` still reads
  `JTAG lines are in use`; a kernel without the driver gives `no /dev/x15-jtag`.
- The chip model in the tests gets the same `cycles` entry, built on the kernel core's
  loop, so the model's rule (TMS and TDI steady before TCK rises, TDO read after TCK
  falls) now tests the kernel's loop.

**Checks:** A19 wants the driver in the kernel. F6 in
`tools/check-phase3.sh` becomes "at most 10 s". On the unit: the phase 3 check, the
two-at-once and interrupted-load trials of phase 3 again, and the clock read afterwards.

## Risks

- TCK becomes much faster (two register writes per edge, on the order of a microsecond a
  cycle). The EP1C12's JTAG port takes 10 MHz, so there is margin, but the board's wiring
  is unknown. If the chip refuses the design at speed, the core gets a per-step delay and
  the time is measured again.
- The I2C bus is on the same GPIO block and is driven by the kernel too. Setting an output
  on this block is one register write that names the lines it changes, so a JTAG write
  cannot move an I2C line; direction changes (which the I2C driver makes all the time and
  this driver only at start) are made with interrupts off on this one-processor machine.
  The clock is read after a load as before.

## Left to the builder

Names inside the files, the queue's detail, and where the measured time is recorded
(an addendum to `docs/phase3-result.md`).
