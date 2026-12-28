# SPDX-License-Identifier: GPL-2.0-only
"""login_pam.py USER PASSWORD TTY [SERVICE [ADDRESS]]: asks PAM as BusyBox login does at the serial console
(the service "login", /etc/pam.d/login), without a terminal; of another SERVICE only whether it
takes the password (from ADDRESS). Exit 0: let in; 1: refused."""
import ctypes
import sys

user, password, tty, service = (a.encode() for a in [*sys.argv[1:5], "login"][:4])
pam, libc = ctypes.CDLL("libpam.so.0"), ctypes.CDLL(None)
libc.calloc.restype = libc.strdup.restype = ctypes.c_void_p


class Message(ctypes.Structure):
    _fields_ = [("style", ctypes.c_int), ("text", ctypes.c_char_p)]


class Response(ctypes.Structure):
    _fields_ = [("text", ctypes.c_void_p), ("code", ctypes.c_int)]


CONV = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.POINTER(Message)), ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)


class Conversation(ctypes.Structure):
    _fields_ = [("f", CONV), ("arg", ctypes.c_void_p)]


@CONV
def answer(n, messages, out, _):
    r = libc.calloc(n, ctypes.sizeof(Response))
    for i, x in enumerate((Response * n).from_address(r)):
        if messages[i].contents.style == 1:  # what is typed is not shown: the password
            x.text = libc.strdup(password)
    out[0] = r
    return 0


h = ctypes.c_void_p()
c = Conversation(answer, None)
if pam.pam_start(service, user, ctypes.byref(c), ctypes.byref(h)):
    sys.exit("pam_start")
pam.pam_set_item(h, 3, ctypes.c_char_p(tty))  # PAM_TTY
if len(sys.argv) > 5:
    pam.pam_set_item(h, 4, ctypes.c_char_p(sys.argv[5].encode()))  # PAM_RHOST
sys.exit(0 if pam.pam_authenticate(h, 0) == 0 and (service != b"login" or pam.pam_acct_mgmt(h, 0) == 0) else 1)
