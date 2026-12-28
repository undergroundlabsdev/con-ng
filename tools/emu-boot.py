#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot a root filesystem under QEMU's Malta machine and log in as root on ttyS1.

Usage: emu-boot.py KERNEL ROOTFS_CPIO LOG [TIMEOUT_SECONDS]
           [--disk FILE] [--source FILE]... [--append TEXT] [--ssh-port N] [--forward HOST:PORT]...
           [--script FILE]
           [--user NAME]

Starts qemu-system-mipsel with a MIPS32 release 1 CPU (4Kc, no FPU), 128 MB and no network
card, and the kernel's console on the second serial port at 9600, as on the SLC16. Waits for
the login prompt, logs in as root, runs `echo con-ng-shell-ok` and `uname -r`, and stops the
machine. Everything the console printed goes to LOG; judge it with check-boot-log.py.

The Malta kernel prints its earliest messages on the first serial port and does not repeat
them on the console (on the SLC16 both are the same port). LOG therefore holds the first
port's output followed by the console's.

With --script the session is driven by a file instead (and the machine may restart):

  --disk FILE     first disk (sda), writable: a card image from tools/make-test-card.sh
  --source FILE   a further disk (sdb, sdc) to read from; writes to it are thrown away
  --append TEXT   added to the kernel command line
  --ssh-port N    host port N is forwarded to the machine's port 22
  --forward H:P   (with --ssh-port) host port H is forwarded to the machine's port P too
  --script FILE   one step per line:
                    !login       wait for the login prompt and log in as root
                    !reboot      type "reboot", then as !login
                    > COMMAND    type it at the shell and wait until it has finished
                    < TEXT       TEXT must be in the output since the last ">" or "!" step
                    ? TEXT       TEXT must be somewhere in everything printed so far
                    !host CMD    run CMD on the host with /bin/sh; it must succeed
                  A step that fails ends the run with exit status 1 and names the line.

Exit status: 0 if the shell answered both commands (or every script step passed), 1 if not
within the timeout (default 240 seconds), 2 for a usage or start-up error.
"""
import os
import select
import subprocess
import sys
import time


class Console:
    """The emulated machine's serial console: collect output, wait for text, type lines."""

    def __init__(self, proc, deadline):
        self.proc = proc
        self.deadline = deadline
        self.data = b""
        self.seen = 0          # everything before this offset has been matched already

    def wait_for(self, needle: bytes) -> bool:
        while True:
            at = self.data.find(needle, self.seen)
            if at >= 0:
                self.seen = at + len(needle)
                return True
            left = self.deadline - time.monotonic()
            if left <= 0:
                return False
            ready, _, _ = select.select([self.proc.stdout], [], [], min(left, 1.0))
            if ready:
                chunk = os.read(self.proc.stdout.fileno(), 4096)
                if not chunk:          # the emulator exited
                    return False
                self.data += chunk

    def send(self, line: str):
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()


def qemu_command(kernel, cpio, early_log, opts=None):
    append = "console=ttyS1,9600"
    cmd = ["qemu-system-mipsel", "-M", "malta", "-cpu", "4Kc", "-m", "128",
           "-kernel", kernel, "-initrd", cpio,
           "-display", "none", "-monitor", "none",
           "-serial", "file:" + early_log, "-serial", "stdio"]
    if opts is None:                # the plain boot check: no network, and stop at a restart
        return cmd + ["-append", append, "-nic", "none", "-no-reboot"]
    if opts.append:
        append += " " + opts.append
    cmd += ["-append", append]
    if opts.ssh_port:
        nic = f"user,model=pcnet,hostfwd=tcp:127.0.0.1:{opts.ssh_port}-:22"
        for host, port in opts.forward or []:
            nic += f",hostfwd=tcp:127.0.0.1:{host}-:{port}"
        cmd += ["-nic", nic]
    else:
        cmd += ["-nic", "none"]
    if opts.disk:
        cmd += ["-drive", f"file={opts.disk},format=raw,if=ide,index=0"]
    for i, source in enumerate(opts.source or []):
        cmd += ["-drive", f"file={source},format=raw,if=ide,index={i + 1},snapshot=on"]
    return cmd


USER = "root"  # who logs in on the console (--user): the images let root in nowhere since
               # 2026-12-03, so the checks use copies with an emu account (emu-login-images.sh)


def run_script(console, path):
    """Carry out the steps of a script file. Returns None, or a message for the first failure."""
    mark = 0                        # output before this offset belongs to earlier steps
    step = 0

    def login():
        if not console.wait_for(b"con-ng login:"):
            return False
        console.send(USER)
        return console.wait_for(b"# ")

    with open(path) as f:
        lines = [l.rstrip("\n") for l in f]
    for number, line in enumerate(lines, 1):
        where = f"{path}:{number}: {line}"
        if not line.strip() or line.startswith("#"):
            continue
        if line == "!login":
            mark = len(console.data)
            if not login():
                return where
        elif line == "!reboot":
            mark = len(console.data)
            console.send("reboot")
            if not login():
                return where
        elif line.startswith("!host "):
            done = subprocess.run(["/bin/sh", "-c", line[6:]], capture_output=True)
            if done.returncode != 0:
                tail = (done.stdout + done.stderr).decode(errors="replace")[-400:]
                return f"{where}\n  host command failed ({done.returncode}): {tail}"
        elif line.startswith("> "):
            step += 1
            marker = f"emu-step-{step}-done"
            mark = len(console.data)
            console.send(line[2:])
            # The marker's own output, on a line of its own, proves the command has finished.
            console.send(f"echo {marker}")
            if not console.wait_for(b"\n" + marker.encode() + b"\r\n"):
                return where
        elif line.startswith("< "):
            if line[2:].encode() not in console.data[mark:]:
                return where
        elif line.startswith("? "):
            if line[2:].encode() not in console.data:
                return where
        else:
            return f"{where}\n  not a script step"
    return None


def boot(kernel: str, cpio: str, early_log: str, timeout: float, opts=None) -> tuple[bool, bytes]:
    cmd = qemu_command(kernel, cpio, early_log, opts)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    console = Console(proc, time.monotonic() + timeout)
    try:
        if opts is not None:
            failed = run_script(console, opts.script)
            if failed:
                print(f"emu-boot: script step failed: {failed}", file=sys.stderr)
            return failed is None, console.data
        ok = console.wait_for(b"con-ng login:")
        if ok:
            console.send(USER)
            ok = console.wait_for(b"# ")
        if ok:
            console.send("echo con-ng-shell-ok")
            # The command's output on a line of its own, not the echo of what was typed.
            ok = console.wait_for(b"\ncon-ng-shell-ok\r\n")
        if ok:
            # Typed lines are echoed at once, so a prompt seen now may predate the answer.
            # A second marker's output proves that the command before it has finished.
            console.send("uname -r")
            console.send("echo con-ng-emu-done")
            ok = console.wait_for(b"\ncon-ng-emu-done\r\n")
        return ok, console.data
    finally:
        proc.kill()
        proc.wait()


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("kernel"); ap.add_argument("cpio"); ap.add_argument("log")
    ap.add_argument("timeout", nargs="?", type=float, default=240.0)
    ap.add_argument("--disk"); ap.add_argument("--source", action="append")
    ap.add_argument("--append"); ap.add_argument("--ssh-port", type=int); ap.add_argument("--script")
    ap.add_argument("--user", default="root")
    ap.add_argument("--forward", action="append", type=lambda v: tuple(int(x) for x in v.split(":", 1)))
    try:
        a = ap.parse_args(argv[1:])
    except SystemExit:
        print(__doc__, file=sys.stderr)
        return 2
    kernel, cpio, log, timeout = a.kernel, a.cpio, a.log, a.timeout
    global USER
    USER = a.user
    scripted = a if a.script else None
    if not a.script and (a.disk or a.source or a.append or a.ssh_port):
        print("emu-boot: --disk, --source, --append and --ssh-port need --script", file=sys.stderr)
        return 2
    if a.forward and not a.ssh_port or any(len(f) != 2 for f in a.forward or []):
        print("emu-boot: --forward is HOST:PORT, and needs --ssh-port", file=sys.stderr)
        return 2
    for path in [kernel, cpio] + [x for x in [a.script, a.disk] + (a.source or []) if x]:
        if not os.path.isfile(path):
            print(f"emu-boot: {path} not found", file=sys.stderr)
            return 2
    early_log = log + ".early"
    try:
        ok, data = boot(kernel, cpio, early_log, timeout, scripted)
    except FileNotFoundError:
        print("emu-boot: qemu-system-mipsel is not installed", file=sys.stderr)
        return 2
    early = b""
    if os.path.isfile(early_log):
        with open(early_log, "rb") as f:
            early = f.read()
        os.unlink(early_log)
    with open(log, "wb") as f:
        f.write(early + b"\n" + data)
    if not ok:
        what = "the script did not pass" if scripted else "no root shell"
        print(f"emu-boot: {what} within {timeout:.0f} seconds; console log in {log}", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
