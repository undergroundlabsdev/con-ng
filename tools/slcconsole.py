#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Serial console helper for the SLC16.

Logs everything the console prints to a file, takes commands from a FIFO,
and can interrupt U-Boot's autoboot countdown automatically.

FIFO lines:
  <text>        sent followed by CR
  !ctrl-c       send ^C
  !break        send a serial BREAK
  !raw <text>   send text with no CR
  !interrupt    re-arm the autoboot interrupt (for the next boot)
  !quit         exit

Usage: slcconsole.py --log FILE --fifo FIFO [--dev /dev/ttyUSB0] [--baud 9600] [--interrupt]
"""
import argparse
import os
import select
import sys
import termios
import time

BAUDS = {9600: termios.B9600, 19200: termios.B19200, 38400: termios.B38400,
         57600: termios.B57600, 115200: termios.B115200}
# Lantronix U-Boot uses a keyed autoboot: it prints "Lantronix" and waits bootdelay
# seconds for the stop string (default "x15"); no countdown is shown. Power-on noise
# can eat the first bytes of the banner, so match its tail ("Boot 1.1").
UBOOT_TRIGGERS = (b"Boot 1.1", b"Lantronix\r", b"Hit any key", b"autoboot")
# Stop sending: either we reached the prompt, or the kernel is already starting.
UBOOT_DONE = (b"lantronix> ", b"=> ", b"## Booting image", b"Starting k")


def open_tty(dev, baud):
    fd = os.open(dev, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    attrs = termios.tcgetattr(fd)
    iflag, oflag, cflag, lflag, ispeed, ospeed, cc = attrs
    iflag = 0                      # raw input: no CR/NL mangling, no XON/XOFF
    oflag = 0
    lflag = 0
    cflag = termios.CS8 | termios.CREAD | termios.CLOCAL  # 8N1, no RTS/CTS
    cc[termios.VMIN] = 0
    cc[termios.VTIME] = 0
    speed = BAUDS[baud]
    termios.tcsetattr(fd, termios.TCSANOW, [iflag, oflag, cflag, lflag, speed, speed, cc])
    termios.tcflush(fd, termios.TCIOFLUSH)
    return fd


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dev", default="/dev/ttyUSB0")
    ap.add_argument("--baud", type=int, default=9600, choices=sorted(BAUDS))
    ap.add_argument("--log", required=True)
    ap.add_argument("--fifo", required=True)
    ap.add_argument("--interrupt", action="store_true",
                    help="interrupt U-Boot autoboot on the next boot")
    ap.add_argument("--stopkey", default="x15",
                    help="string that stops the keyed autoboot (sent repeatedly)")
    a = ap.parse_args()
    stopkey = a.stopkey.encode()

    if not os.path.exists(a.fifo):
        os.mkfifo(a.fifo, 0o600)
    # O_RDWR keeps a writer open ourselves, so the FIFO never reports EOF.
    ffd = os.open(a.fifo, os.O_RDWR | os.O_NONBLOCK)
    tfd = open_tty(a.dev, a.baud)
    log = open(a.log, "ab", buffering=0)

    armed = a.interrupt
    sending_until = 0.0     # while now < this, keep sending spaces to stop autoboot
    tail = b""
    fbuf = b""
    print(f"slcconsole: {a.dev} {a.baud} 8N1, log={a.log}, fifo={a.fifo}, interrupt={armed}",
          flush=True)

    while True:
        timeout = 0.1 if sending_until else 1.0
        r, _, _ = select.select([tfd, ffd], [], [], timeout)
        now = time.monotonic()

        if tfd in r:
            try:
                data = os.read(tfd, 4096)
            except BlockingIOError:
                data = b""
            if data:
                log.write(data)
                tail = (tail + data)[-256:]
                if sending_until and any(t in tail for t in UBOOT_DONE):
                    sending_until = 0.0
                    armed = False
                    tail = b""
                    os.write(tfd, b"\x03")      # ^C: clear any extra stop-key chars
                    log.write(b"\n[slcconsole: prompt or kernel seen, stopped sending keys]\n")
                elif armed and any(t in tail for t in UBOOT_TRIGGERS):
                    tail = b""                  # don't match the same text twice
                    if not sending_until:
                        log.write(b"\n[slcconsole: autoboot trigger seen, sending keys]\n")
                    # Each banner/countdown line extends the window, so slow
                    # hardware init between banner and countdown is covered.
                    sending_until = now + 6.0

        if sending_until:
            if now < sending_until:
                os.write(tfd, stopkey)
            else:
                sending_until = 0.0
                armed = False
                os.write(tfd, b"\x03")          # ^C: clear the line of spaces
                log.write(b"\n[slcconsole: stopped sending keys]\n")

        if ffd in r:
            try:
                fbuf += os.read(ffd, 4096)
            except BlockingIOError:
                pass
            while b"\n" in fbuf:
                line, fbuf = fbuf.split(b"\n", 1)
                cmd = line.rstrip(b"\r")
                if cmd == b"!quit":
                    log.write(b"\n[slcconsole: quit]\n")
                    return 0
                elif cmd == b"!ctrl-c":
                    os.write(tfd, b"\x03")
                elif cmd == b"!break":
                    termios.tcsendbreak(tfd, 0)
                elif cmd == b"!interrupt":
                    armed = True
                    log.write(b"\n[slcconsole: autoboot interrupt armed]\n")
                elif cmd.startswith(b"!raw "):
                    os.write(tfd, cmd[5:])
                else:
                    os.write(tfd, cmd + b"\r")


if __name__ == "__main__":
    sys.exit(main())
