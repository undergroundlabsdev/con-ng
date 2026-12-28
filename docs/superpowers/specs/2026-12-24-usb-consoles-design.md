# USB consoles: USB serial adapters as ports

Approved by the owner on 2026-12-24 (this reverses "no USB serial adapters" of 2026-12-22). For the Opengear (C service)
and the SLC models with USB (Go service; the PC-card models have no USB and show nothing of this).

## What people get
- Devices with a USB console (Cisco, Palo Alto, Check Point and others) and ordinary USB serial cables are ports in a
  group of their own, "USB consoles", between the serial ports and the systems. Labels **USB-1, USB-2, ... USB-16**.
- As a serial port: web terminal, log, alerts, user rights (view, use, manage), its own SSH port (USB-n: 3200+n,
  changeable, checked against all others), con-attach by its label. Settings: name, speed, data bits, parity, stop bits,
  flow control, SSH. Default 9600 8N1, no flow control. No pinout. (Find speed if it comes for nothing.)
- A new adapter appears by itself as "new", and is **closed until an administrator sets it up**: nobody opens it, no log
  is written, no SSH listener.
- The first name is made from the driver and the likely device, and can be changed: Cisco's USB ID (05a6:0009) "Cisco
  console"; MCP2221 "MCP2221 (Palo Alto?)"; CP210x "CP210x (Check Point or Cisco?)"; FTDI, Prolific, CH34x "... cable";
  else the product text the adapter reports, cleaned (it is a stranger's text: length, characters), else "USB serial".
- Unplugged: the port stays, shown as "unplugged"; name, settings, rights, log and SSH port are kept, through restarts
  and in settings backups and copies. An open terminal stays, says so, and goes on when the adapter is back.
- The page says once, for a device powered by itself: when it loses power the port goes too, and its first boot
  messages can be missed; RJ45 is better where there is one.

## Which adapter is which port
1. Vendor, product and a USB serial number that is unique among those seen: the same port in any socket.
2. None, or one known to be the same in many (such as "0001"), or two adapters present with the same one: vendor, product
   and the socket (the USB path). The page says "recognized by socket".
3. **An adapter never gets settings, rights or a log of another by itself.** Unknown: "new", and an administrator
   chooses "set up as a new port" or "use the settings of USB-n (unplugged)", which keeps name, rights and log and is
   written to the activity record and as a line in the port's log.
4. For a cable (not a console chip built into a device) the page warns that name and rights go with the cable.
5. A USB serial number can be forged by whoever holds a socket: say so in the guide; no secrets rest on it.

## Forgetting
"Forget this port" (administrators, only when unplugged or closed): settings and rights go, the log is set aside as a
removed system's is, and the next port with that number begins with an empty one. Nothing expires. 16 are remembered;
with all in use a new adapter is shown but cannot be set up until one is forgotten.

## Limits and rules
- Drivers (modules, loaded only when an adapter is there): cdc-acm, usbserial with cp210x, ftdi_sio, pl2303, ch341; on
  the MCP2221 the serial half only. No others. Hubs as today. Kernel checks and the feature audits are changed with it.
- Memory on the Opengear (48 MB): nothing is spent while no adapter is there; log-room's rules hold for these logs too.
- The device nodes are the service's only; modem control lines as for a serial port at open and close (a Cisco must not
  be reset by them); a vanished tty is an ordinary event, never an error loop; plugging in and out quickly is limited.
- Every change is in the activity record with its kind and limit. **Nothing of USB consoles goes to a mothership yet**
  (as with the systems), not even their existence; that is a question for the owner later.
- factory reset, uninstall of a user: as for ports and systems. Backup: in it. Restore: settings and rights are each
  restored only if asked for (the owner's decision after the review; `2026-12-24-restore-choices-contract.md`).
- Port numbers inside the service: 201 to 216.
- No sector of the design weakens a rule of the project's crypto or of root's paths in others' folders (RULES.md).
