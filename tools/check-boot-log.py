#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Judge a captured serial console log against the SLC16 phase 1 exit criterion:
the new kernel printed its banner and gave a root shell, booted by the stock U-Boot.

Usage: check-boot-log.py LOG KERNEL_RELEASE

  LOG             a log written by tools/slcconsole.py
  KERNEL_RELEASE  what `uname -r` must print, for example 6.18.66-con-ng

Prints "ok B<n>" or "FAIL B<n>: <reason>" for checks B1-B11, then "fact <name>=<value>"
lines for what the board reported, and exits 0 only if every check passed. Only the last
boot in the log is judged: the text from the last "## Booting image at" onward.
"""
import re
import sys

BOOT_MARK = "## Booting image at"
MEMORY_KB = 131072          # the SLC16 has 128 MB
BAD_WORDS = ("Kernel panic", "Oops", "BUG:", "Unhandled kernel")


def last_boot(text: str) -> str:
    """The part of the log that belongs to the last boot U-Boot started."""
    text = text.replace("\r", "")
    start = text.rfind(BOOT_MARK)
    return text[start:] if start >= 0 else text


def _line_with(lines, needle):
    return next((line for line in lines if needle in line), None)


def check_boot_log(text: str, kernel_release: str) -> list[tuple[str, bool, str]]:
    """Return (check id, passed, detail) for B1..B11."""
    boot = last_boot(text)
    lines = boot.split("\n")
    results = []

    def add(name, ok, detail):
        results.append((name, bool(ok), detail))

    mark = boot.find(BOOT_MARK + " 81000000")
    verified = mark >= 0 and "Verifying Checksum ... OK" in boot[mark:]
    add("B1", verified, "U-Boot did not report loading an image at 81000000 with a good checksum")

    add("B2", _line_with(lines, f"Linux version {kernel_release} "),
        f"no kernel banner for release {kernel_release}")
    add("B3", _line_with(lines, "Lantronix X15 board"), "the X15 board code did not announce itself")
    add("B4", _line_with(lines, "X15: firmware command line: "),
        "the board did not report the command line U-Boot passed")

    cmdline = _line_with(lines, "Kernel command line:")
    if cmdline is None:
        add("B5", False, "no 'Kernel command line:' line")
    else:
        args = cmdline.split("Kernel command line:", 1)[1]
        ok = "console=ttyS1,9600" in args.split() and "ttyAU0" not in args and "/dev/hd" not in args
        add("B5", ok, f"command line is not usable: {args.strip()}")

    memory = re.search(r"Memory:\s+\d+K/(\d+)K", boot)
    add("B6", memory and int(memory.group(1)) == MEMORY_KB,
        f"kernel does not report {MEMORY_KB}K of memory"
        + (f" (it reports {memory.group(1)}K)" if memory else " (no Memory: line)"))

    add("B7", _line_with(lines, "Run /init as init process"), "the kernel did not start /init")
    add("B8", _line_with(lines, "con-ng login:"), "no login prompt")
    add("B9", "con-ng-shell-ok" in lines, "no output from 'echo con-ng-shell-ok': no working shell")
    add("B10", kernel_release in lines, f"'uname -r' did not print {kernel_release}")

    bad = next((line for line in lines if any(word in line for word in BAD_WORDS)), None)
    add("B11", bad is None, f"kernel reported a fault: {bad.strip() if bad else ''}")
    return results


def boot_facts(text: str) -> dict[str, str]:
    """What the board code reported during the last boot."""
    boot = last_boot(text)
    facts = {}
    m = re.search(r"X15: firmware command line: (.*)", boot)
    if m:
        facts["firmware_cmdline"] = m.group(1).rstrip()
    m = re.search(r"Kernel command line: (.*)", boot)
    if m:
        facts["kernel_cmdline"] = m.group(1).rstrip()
    env = re.findall(r"X15: firmware env: (.*)", boot)
    if env:
        facts["firmware_env"] = " | ".join(e.rstrip() for e in env)
    m = re.search(r"X15: clocks: (.*)", boot)
    if m:
        facts["clocks"] = m.group(1).rstrip()
    m = re.search(r"X15: SYS_PINFUNC=([0-9a-f]{8})", boot)
    if m:
        facts["pinfunc"] = m.group(1)
    for m in re.finditer(
            r"X15: static bus CS(\d): STCFG=([0-9a-f]{8}) STTIME=([0-9a-f]{8}) STADDR=([0-9a-f]{8})", boot):
        n = m.group(1)
        facts[f"stcfg{n}"], facts[f"sttime{n}"], facts[f"staddr{n}"] = m.group(2), m.group(3), m.group(4)
    return facts


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8", errors="replace") as f:
        text = f.read()
    failed = False
    for name, ok, detail in check_boot_log(text, argv[2]):
        if ok:
            print(f"ok {name}")
        else:
            failed = True
            print(f"FAIL {name}: {detail}")
    for key, value in sorted(boot_facts(text).items()):
        print(f"fact {key}={value}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
