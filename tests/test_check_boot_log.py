#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Tests for tools/check-boot-log.py.

Run from the repository root: python3 -I tests/test_check_boot_log.py
"""
import importlib.util
import pathlib
import unittest

_path = pathlib.Path(__file__).resolve().parent.parent / "tools" / "check-boot-log.py"
_spec = importlib.util.spec_from_file_location("check_boot_log", _path)
cbl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cbl)

V = "6.18.66-con-ng"
MACS = "ethaddr=00:80:a3:00:00:01  eth1addr=00:80:a3:00:00:02"

UBOOT = (
    "Boot 1.1.5.L10 (Jun 24 2014 - 10:05:20)\r\n\r\nBoard: X15-0\r\nDRAM:  128 MB\r\n"
    "## Booting image at 81000000 ...\r\n   Verifying Checksum ... OK\r\nOK\r\n\r\nStarting k"
)


def kernel(version=V, memory="115200K/131072K"):
    return (
        f"[    0.000000] Linux version {version} (build@vm) (mipsel-buildroot-linux-musl-gcc.br_real 15.3.0) #1 PREEMPT\r\n"
        "[    0.000000] printk: legacy bootconsole [early0] enabled\r\n"
        "[    0.000000] Lantronix X15 board\r\n"
        f"[    0.000000] X15: firmware command line: root=/dev/hda root=/dev/hda5 console=ttyAU0,9600 {MACS}\r\n"
        "[    0.000000] X15: firmware env: memsize=134217728\r\n"
        "[    0.000000] X15: firmware env: flash_size=0x00400000\r\n"
        "[    0.000000] X15: SYS_PINFUNC=0000a5c3\r\n"
        "[    0.000000] X15: clocks: FREQCTRL0=00000001 FREQCTRL1=00000002 CLKSRC=00000003 CPUPLL=00000021 AUXPLL=00000008\r\n"
        "[    0.000000] X15: static bus CS0: STCFG=002d0043 STTIME=066181d7 STADDR=11803e40\r\n"
        "[    0.000000] X15: static bus CS1: STCFG=00000001 STTIME=00000002 STADDR=00000003\r\n"
        "[    0.000000] X15: static bus CS2: STCFG=00000004 STTIME=00000005 STADDR=00000006\r\n"
        "[    0.000000] X15: static bus CS3: STCFG=00000007 STTIME=00000008 STADDR=00000009\r\n"
        "[    0.000000] Kernel command line: console=ttyS1,9600 ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02\r\n"
        f"[    0.000000] Memory: {memory} available (5540K kernel code, 600K rwdata, 15872K reserved)\r\n"
        "[    1.210000] printk: legacy console [ttyS1] enabled\r\n"
        "[    2.480000] Run /init as init process\r\n"
    )


LOGIN = "Starting network: OK\r\n\r\ncon-ng\r\ncon-ng login: root\r\n"
SHELL = f"# echo con-ng-shell-ok\r\ncon-ng-shell-ok\r\n# uname -r\r\n{V}\r\n# \r\n"
GOOD = UBOOT + kernel() + LOGIN + SHELL

STOCK = (
    UBOOT
    + ".Linux version 2.6.34LantronixSLC (someone@host) (gcc version 3.3.2) #1 PREEMPT\r\n"
    "bootconsole [early0] enabled\r\n---x15board_setup()---\r\nLantronix X15 Board\r\n"
    f"Kernel command line: root=/dev/sda root=/dev/sda1 console=ttyS1 ,9600 {MACS}\r\n"
    "Memory: 123480k/131072k available (3952k kernel code, 7592k reserved)\r\n"
)


def failed(text, version=V):
    return sorted(name for name, ok, _ in cbl.check_boot_log(text, version) if not ok)


class CheckBootLog(unittest.TestCase):
    def test_good_boot_passes_every_check(self):
        results = cbl.check_boot_log(GOOD, V)
        self.assertEqual([name for name, _, _ in results], [f"B{n}" for n in range(1, 12)])
        self.assertEqual(failed(GOOD), [])

    def test_other_kernel_version(self):
        self.assertEqual(failed(GOOD, "6.18.67-con-ng"), ["B10", "B2"])

    def test_stock_kernel_is_not_ours(self):
        got = failed(STOCK)
        for name in ("B2", "B3", "B4", "B5"):
            self.assertIn(name, got)

    def test_banner_without_userspace_is_not_success(self):
        cut = GOOD[: GOOD.index("Run /init as init process") + len("Run /init as init process")]
        self.assertEqual(failed(cut), ["B10", "B8", "B9"])

    def test_echo_of_the_command_is_not_its_output(self):
        text = UBOOT + kernel() + LOGIN + f"# echo con-ng-shell-ok\r\n# uname -r\r\n{V}\r\n"
        self.assertEqual(failed(text), ["B9"])

    def test_panic(self):
        text = UBOOT + kernel() + "[    2.500000] Kernel panic - not syncing: No working init found.\r\n"
        self.assertIn("B11", failed(text))

    def test_only_the_last_boot_counts(self):
        earlier = UBOOT + kernel() + "[    2.500000] Kernel panic - not syncing: Attempted to kill init!\r\n"
        self.assertEqual(failed(earlier + "\r\n" + GOOD), [])
        self.assertIn("B11", failed(GOOD + "\r\n" + earlier))

    def test_memory_must_be_128_mb(self):
        text = UBOOT + kernel(memory="59000K/65536K") + LOGIN + SHELL
        self.assertEqual(failed(text), ["B6"])

    def test_old_console_or_disk_names_fail(self):
        for bad in ("console=ttyAU0,9600", "console=ttyS1,9600 root=/dev/hda5", "ethaddr=00:80:a3:00:00:01"):
            text = GOOD.replace(
                "Kernel command line: console=ttyS1,9600 ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02",
                "Kernel command line: " + bad)
            self.assertEqual(failed(text), ["B5"], bad)

    def test_no_uboot_checksum_line(self):
        text = GOOD.replace("   Verifying Checksum ... OK\r\n", "   Verifying Checksum ... Bad Data CRC\r\n")
        self.assertEqual(failed(text), ["B1"])

    def test_log_without_any_boot(self):
        self.assertEqual(len(failed("lantronix> bootinfo\r\n")), 10)   # only B11 (no panic) holds

    def test_facts(self):
        facts = cbl.boot_facts(GOOD)
        self.assertEqual(facts["pinfunc"], "0000a5c3")
        self.assertEqual(facts["stcfg0"], "002d0043")
        self.assertEqual(facts["sttime0"], "066181d7")
        self.assertEqual(facts["staddr3"], "00000009")
        self.assertEqual(facts["firmware_cmdline"], f"root=/dev/hda root=/dev/hda5 console=ttyAU0,9600 {MACS}")
        self.assertEqual(facts["firmware_env"], "memsize=134217728 | flash_size=0x00400000")
        self.assertEqual(facts["clocks"],
                         "FREQCTRL0=00000001 FREQCTRL1=00000002 CLKSRC=00000003 CPUPLL=00000021 AUXPLL=00000008")
        self.assertEqual(facts["kernel_cmdline"],
                         "console=ttyS1,9600 ethaddr=00:80:a3:00:00:01 eth1addr=00:80:a3:00:00:02")


if __name__ == "__main__":
    unittest.main()
