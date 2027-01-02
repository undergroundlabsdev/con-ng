#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# usblog.py FOLDER: the hands at the rehearsal's unit (usblog.sh), until it is stopped. What the unit's console asks for:
#   HOST pull N     the drive in socket UN is pulled, without a word to the unit (QEMU's monitor, usb.sock)
#   HOST put N      it is put in again
#   HOST send TEXT  the device on port 1 sends TEXT (port1.sock)
import os
import socket
import sys
import time

folder = sys.argv[1]
done = 0
port = None


def connect(name):
    s = socket.socket(socket.AF_UNIX)
    s.connect(os.path.join(folder, name))
    return s


def monitor(line):
    s = connect("usb.sock")
    s.settimeout(3)
    s.sendall(line.encode() + b"\n")
    said = b""
    try:
        while said.count(b"(qemu)") < 2:
            b = s.recv(4096)
            if not b:
                break
            said += b
    except socket.timeout:
        pass
    s.close()
    print(line, repr(said[-200:]), flush=True)


while True:
    time.sleep(0.5)
    try:
        lines = open(os.path.join(folder, "console.log"), "rb").read().decode(errors="replace").split("\n")[:-1]
    except OSError:
        continue
    asked = [x.strip()[5:] for x in lines if x.startswith("HOST ")]
    for what in asked[done:]:
        done += 1
        word, _, rest = what.partition(" ")
        if word == "pull":
            monitor("device_del s" + rest)
        elif word == "put":
            monitor(f"device_add usb-storage,bus=xb.0,port=1.{rest},drive=u{rest},id=s{rest}")
        elif word == "send":
            port = port or connect("port1.sock")
            port.sendall(rest.encode() + b"\r\n")
            print("sent", rest, flush=True)
