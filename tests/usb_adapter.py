# SPDX-License-Identifier: GPL-2.0-only
"""USB serial adapters for tests/test_mothership_e2e.sh: usb_adapter.py ROOT CTL.
Under ROOT it keeps a made-up sys/ and dev/ as the unit's kernel has them, each adapter a
pseudo-terminal with a device behind it that says "you typed: LINE" and appends all it receives
to CTL/got-SERIAL. It is told what to do by files moved into CTL:
  plug   "NODE PATH VENDOR PRODUCT SERIAL"   (ttyUSB0 1-1.4 0403 6001 AAAA)
  pull   "NODE"
and removes each when it is done."""
import os
import pty
import shutil
import sys
import threading
import time
import tty

root, ctl = os.path.abspath(sys.argv[1]), sys.argv[2]
sysfs, dev = os.path.join(root, "sys"), os.path.join(root, "dev")
os.makedirs(os.path.join(sysfs, "class/tty"), exist_ok=True)
os.makedirs(dev, exist_ok=True)
there = {}
count = 0


def put(path, text):
    with open(path, "w") as f:
        f.write(text + "\n")


def device(master, serial):
    line = b""
    try:
        while True:
            data = os.read(master, 4096)
            if not data:
                return
            with open(os.path.join(ctl, "got-" + serial), "ab") as f:
                f.write(data)
            line += data
            while b"\r" in line:
                word, _, line = line.partition(b"\r")
                os.write(master, b"you typed: " + word + b"\r\n")
    except OSError:
        pass


def plug(node, path, vendor, product, serial):
    global count
    count += 1
    # The other end stays open: its number is not given to another program meanwhile.
    master, slave = pty.openpty()
    tty.setraw(slave)
    os.chmod(os.ttyname(slave), 0o666)  # for a service with an account of its own
    os.symlink(os.ttyname(slave), os.path.join(dev, node))
    usb = os.path.join(sysfs, "devices/pci/usb1", path)
    iface = os.path.join(usb, path + ":1.00")
    own = os.path.join(iface, node)
    os.makedirs(os.path.join(own, "tty", node))
    for name, text in (("devnum", str(count)), ("idVendor", vendor), ("idProduct", product), ("serial", serial), ("product", "made-up adapter")):
        put(os.path.join(usb, name), text)
    put(os.path.join(iface, "bInterfaceNumber"), "00")
    os.symlink("../../../../../bus/usb/drivers/ftdi_sio", os.path.join(iface, "driver"))
    os.symlink(own, os.path.join(own, "tty", node, "device"))
    os.symlink(os.path.join(own, "tty", node), os.path.join(sysfs, "class/tty", node))
    there[node] = (master, slave, usb)
    threading.Thread(target=device, args=(master, serial), daemon=True).start()


def pull(node):
    _, _, usb = there.pop(node)
    os.remove(os.path.join(sysfs, "class/tty", node))
    os.remove(os.path.join(dev, node))
    shutil.rmtree(usb)


put(os.path.join(ctl, "ready"), "yes")
while True:
    for name, do in (("plug", plug), ("pull", pull)):
        order = os.path.join(ctl, name)
        if os.path.exists(order):
            with open(order) as f:
                do(*f.read().split())
            os.remove(order)
    time.sleep(0.1)
