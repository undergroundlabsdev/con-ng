# SPDX-License-Identifier: GPL-2.0-only
"""A device by Telnet for tests/test_mothership_e2e.sh: telnet_device.py HOST LOG PORTFILE.
It says "lab login: ", answers each line with "you typed: LINE" and appends all it receives to
LOG. The port it chose is in PORTFILE once it listens."""
import os
import re
import socket
import sys
import threading

host, log, portfile = sys.argv[1:4]
server = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
server.bind((host, 0))
server.listen(5)
with open(portfile + ".new", "w") as out:
    out.write(str(server.getsockname()[1]))
os.rename(portfile + ".new", portfile)


def serve(conn):
    try:
        conn.sendall(b"lab login: ")
        line = b""
        while True:
            data = conn.recv(4096)
            if not data:
                return
            with open(log, "ab") as f:
                f.write(data)
            line += re.sub(rb"\xff[\xfb-\xfe].|\xff[\xf1-\xf9]", b"", data, flags=re.S)
            while b"\r" in line:
                word, _, line = line.partition(b"\r")
                conn.sendall(b"you typed: " + word.strip(b"\n\0") + b"\r\n")
    except OSError:
        pass


while True:
    threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
