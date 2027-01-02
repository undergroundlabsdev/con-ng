# Testing the installer on a unit

What a hardware test of the patch and the installer takes, as learned on an SLC16 with stock
6.2 and with stock 5.4. Both installed con-ng end to end. Proven on hardware:
256 MB dual-bank cards only. 512 MB cards are tested on Lantronix's image in emulation only;
neither 512 MB card tried started in the SLC16's internal socket. One gave a blank IDE identity and an impossible size (probably
counterfeit); the other, a genuine SanDisk SDCFJ-512 with Lantronix's own image on it, hung the boot loader at "Bus 0:". The cause is not known.

## Stock firmware, the starting point

- **Factory images** (the archive's 5.4, 5.5e, 6.1): `sysadmin` / `PASS`. The first console
  login runs Quick Setup (address, gateway, host name, time zone, password): what is set
  there is what the installer carries over. The network starts by DHCP otherwise.
- **A unit's own card**: its own accounts and passwords. If they are lost, a bank whose
  settings hold an SSH key you have gets you into the CLI (`set localusers password ...`).
- **The bank that runs** is in the console's boot lines (`root=/dev/sda1`: bank 1, `sda5`:
  bank 2; 5.x says `hda`). Choosing a bank: at the boot loader prompt (`bootsel 1|2`, `boot`).

## Loading the patch

The stock web UI is too old for current browsers:

- **TLS**: 6.x speaks TLS 1.0 only (AES256-SHA, a 1024-bit RSA key); 5.4 also needs OpenSSL's
  legacy renegotiation. A local relay with a modern certificate in front of it works:
  `OPENSSL_CONF=legacy.cnf socat OPENSSL-LISTEN:8443,bind=127.0.0.1,fork,cert=relay.pem,verify=0
  OPENSSL:UNIT:443,verify=0,openssl-min-proto-version=TLS1,cipher=AES256-SHA:@SECLEVEL=0`,
  where `legacy.cnf` sets `Options = UnsafeLegacyServerConnect`.
- **Scripts**: the firmware page fills its fields with `XMLDocument.load()`, which browsers no
  longer have, so it submits blank values ("Low Temperature: required field"), and its upload
  pop-up does not work. Upload with `curl` (`upload.htm?dest=fwupdate`, field `upload`), then
  post `server.htm` with every field's current value from `xml/server.xml`, plus `update=on`,
  `loadvia=https`, `filename` and `key`.
- **One web login per administrator** by default ("User already logged into web"): log out
  first, or `set localusers multipleadminlogins enable`.
- The patch's report is in `fwupdate.txt` (Firmware Update Log). It ends with
  `con-ng: done: the next start runs the con-ng installer (bank N)`, or a `STOPPED` line that
  says why and that nothing was changed. Then restart the unit (`admin reboot`).

## The installer

The console (9600 baud) and the front panel show each step. It checks everything before it
writes: the card read whole, the FPGA design file by its SHA-256, the network settings, the
network, the signed manifest and each download. A failed check restarts the unit, and after
four starts the boot loader returns to the stock bank by itself. The unit must reach
`https://downloads.undergroundlabs.dev` (a gateway; DNS from stock, or 1.1.1.1 if it has none).

## Afterwards

con-ng starts with the stock network settings and host name. Log in to the web UI as
`admin` / `admin` and choose a password. Each install makes a new SSH host key.

## Faults found on hardware, and fixed

- The bank switch's `fsync` on 6.x's EEPROM file returns EINVAL (the write had gone through).
- On 5.4 (Linux 2.6.11) a C library's start-up crashes; the bank switch has none now.
- The SLC's boot loader cannot unpack a gzip kernel of con-ng's size: releases carry the
  uncompressed kernel, and both make-release and the installer refuse a compressed one.
- Bank 1 is read-only in con-ng's kernel: the host key step lifts that for its one write.
