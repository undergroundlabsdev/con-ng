# Installing and upgrading mothership

Mothership is the central server for con-ng units: one web UI (port 443) and the link the
units reach it by (port 7022). This page shows how to install it on a Linux server with one
script, `install.sh`, how to upgrade it, and how to remove it. How to use it is in
`user-guide.md`, sections 6.1 to 6.3.

**All commands on this page are typed on the server**, the Linux machine that runs mothership: at its own screen, or from your PC
(Linux, Mac or Windows) after `ssh USER@SERVER`. None of them runs on your PC itself, or on a con-ng unit.

## What you need

- A 64-bit x86 (amd64) Linux server with systemd. Debian 13 is tested. Other systems with
  systemd may work; they are not tested.
- Root. Run the script as root (or with sudo). The commands below use `sudo`; as root,
  leave it out. Some server installs have no `sudo`.
- OpenSSL 3.0 or later, `tar`, `gzip`, `sha256sum`, and `wget` (or `curl`).
- TCP ports 443 and 7022 free on the server, and open in your firewall if you have one.
  The script does not change the firewall. It refuses if something already listens on
  either port.

## Install

Fetch the script, then run it:

    wget -O install.sh https://downloads.undergroundlabs.dev/con-ng/mothership/install.sh
    sudo sh install.sh

It asks one question: the name or address that the units will use to reach this server.
Answer with a host name your units can resolve, or an address. An empty answer takes the
server's own host name, if it has one. The name is also the host name of the web UI's
certificate.

You can give the name on the command line instead:

    sudo sh install.sh --name HOST

You can also pipe the script to `sh`. It asks for the name on the terminal:

    wget -O- https://downloads.undergroundlabs.dev/con-ng/mothership/install.sh | sudo sh

With no terminal at all (a cron job, for example) you must give the name, because there is
nobody to ask:

    wget -O- https://downloads.undergroundlabs.dev/con-ng/mothership/install.sh | sudo sh -s -- --name HOST

Run on a server that already has mothership, a plain install is refused, and the script
tells you to use `--upgrade`. An upgrade never happens by accident.

### If the first install fails at the end

Once the program is in place, the script starts the service and checks that it keeps
running (10 seconds in a row, within 60 seconds). If that fails, or if `systemctl` itself
fails, or if you press Ctrl-C during the check, the script leaves what it installed as it
is, shows what `mothership init` printed (the CA fingerprint among it), and says how to go
on:

    install.sh: to go on: fix the cause (journalctl -u mothership), then systemctl restart mothership; or start over with install.sh --uninstall and rm -rf /var/lib/mothership

(When `systemctl daemon-reload` or `systemctl enable` was what failed, it says
`systemctl daemon-reload, then systemctl enable --now mothership` instead of the restart.)
Once the cause is fixed, `sudo sh install.sh --upgrade` also works: it installs the same
release again while mothership is not running.

### What it checks first

The script changes nothing on the server until it has checked the release:

- The release's manifest has a signature. The script checks it with the con-ng release key,
  the same key that signs the firmware. The key is inside the script.
- The manifest names the package, its size and its SHA-256. The script checks both.
- Nothing is changed if any check fails. You see a line that starts with `install.sh: `
  and the script stops with exit code 1.

If you cut a download short, nothing runs: the whole script is one function that is called
on its last line.

## The first login

The script makes one account: `admin`, with the password `admin`. The web UI makes you
choose a new password at the first login, and the password page is all that `admin` can
reach until you do.

**Log in at once.** Until you change the password, anyone who can reach port 443 on the
server can log in as `admin` with the password `admin`, change it, and so own the
mothership and every unit it manages. Do the first login right after the install, before
you open the ports to anyone else.

Open `https://HOST/` (the script prints the address), log in as `admin` with `admin`, and
choose a new password. The browser warns about the certificate, because mothership makes
its own.

## Options

| Option | Meaning |
|---|---|
| `--name HOST` | The name or address the units reach this server by. A first install only. |
| `--version VERSION` | Take release VERSION, not the latest. |
| `--upgrade` | Upgrade (below). |
| `--uninstall` | Remove (below). |
| `--help` | Print the usage text. |

`--upgrade` and `--uninstall` do not go together. `--name` is for a first install only.
`--version` is not for `--uninstall`. A wrong command line gives the usage line and exit
code 2.

To install a named release:

    sudo sh install.sh --version VERSION --name HOST

## Upgrade

    sudo sh install.sh --upgrade

The script checks the new release the same way as an install. Then it stops mothership,
copies the state, puts the new program in place and starts it.

- **The state is kept.** The CA, the units, the users and the settings stay as they are.
- **A copy of the state is made**, in `/var/backups/mothership`, in a directory only root
  can read (mode 0700), each copy mode 0600. The copy holds the CA's private key. Keep it
  private, and do not copy it anywhere that others can read. The three newest copies are
  kept.
- **The old program is kept** as `/usr/local/bin/mothership.previous`.
- **If the new one does not stay up**, the script puts the old program, the old service file
  and the copy of the state back, and starts the old one again. "Does not stay up" means
  it did not run 10 seconds in a row within 60 seconds. The script then checks that the old
  one keeps running, so a failed upgrade takes about 70 seconds; let it finish. It says what
  happened, exits with 1, and leaves the details to `journalctl -u mothership`.
- **An interrupted upgrade** (Ctrl-C, or an SSH session that drops) takes the same way back.
  Run the upgrade inside `screen` or `tmux` if your connection is poor.
- **The same release** is not installed again while mothership runs: the script says that
  mothership is already that version. If mothership is not running, `--upgrade` installs
  that release again, the same way as an upgrade (with the copy of the state and the way
  back).
- **The service file is replaced** by the release's at each upgrade. To change how the
  service runs, do not edit `/etc/systemd/system/mothership.service`; add a drop-in with
  `sudo systemctl edit mothership`. An upgrade leaves drop-ins alone.
- **An older release is refused.** Each release has a serial number. If the latest release
  has a lower serial than the one installed, `--upgrade` stops. To go back on purpose,
  name the release:

      sudo sh install.sh --upgrade --version VERSION

### When an upgrade refuses because of a leftover

If an upgrade is cut short in a way that stops even its way back (the power fails, for
example), a directory may be left beside the state: `/var/lib/mothership.restore` or
`/var/lib/mothership.failed`. The next `--upgrade` refuses, changes nothing, and says which
one it found. Do not delete it at once: it may hold the only good copy of the state.

1. Look at `/var/lib/mothership.restore` (the state before the upgrade, unpacked),
   `/var/lib/mothership.failed` (the state the new one left) and the copies in
   `/var/backups/mothership`.
2. Put the right state in place as `/var/lib/mothership`. Its owner is the user
   `mothership`, and its mode is 0700.
3. Move the leftover directory out of `/var/lib`.
4. Run `sudo sh install.sh --upgrade` again.

## Restoring a backup of the state

An older state brings back what was removed since: **people, units, units' accepted keys and old passwords.** So look before
anything can reach the server.

1. Take the server off the network (or block ports 443 and 7022 for everybody but yourself).
2. Stop mothership: `sudo systemctl stop mothership`. Move `/var/lib/mothership` aside, do not delete it.
3. Unpack the copy as `/var/lib/mothership`, with the user `mothership` as its owner and mode 0700. Start mothership.
4. Log in. On *Users*, remove who has left since the copy was made, and set changed passwords again. On *Devices*,
   **remove the units that were removed since**: a stolen one above all. Its accepted key is back too, and it would get the password hashes of its people.
5. Put the server on the network again.
6. Units that take mothership's users (`user-guide.md`, section 6.5) and had a newer list are **held**: they go on
   with the list they have, and an alert says so. When the users and units are right, open *Users*, *Units with a newer
   list*, tick them and press *Send*. Units that were offline appear there later. Keys that were accepted after the copy was made wait to be accepted again.

What the alert proves, and what not:

- Such a unit has a list that this database did not make. If nobody restored anything, find out why before you press *Send*.
- **No alert does not prove that all is well.** A unit that took no list since the copy was made has nothing to compare. That is why step 4 comes first.
- **A virtual machine put back to a snapshot with its memory** goes on without a start, and mothership may not notice.
  Restart it at once: `sudo systemctl restart mothership`. Then steps 4 and 6.
- The same is true if an older mothership that does not know these users ran on the restored state for a while: look at the users and units again.

## Uninstall

    sudo sh install.sh --uninstall

This stops and removes the service and the program. **It leaves** the state in
`/var/lib/mothership` (the CA and its key, the units, the users), the copies in
`/var/backups/mothership`, and the user `mothership`. The script prints the commands to
remove those too:

    rm -rf /var/lib/mothership /var/backups/mothership
    userdel mothership

Do that only when you are sure: without the state, the units must join again.

To install mothership again with the state that was kept:

    sudo sh install.sh --upgrade

## Where things are

| What | Where |
|---|---|
| Program | `/usr/local/bin/mothership` |
| Program before the last upgrade | `/usr/local/bin/mothership.previous` |
| Service file | `/etc/systemd/system/mothership.service` |
| State (the CA and its key, units, users) | `/var/lib/mothership` (mode 0700, owner `mothership`) |
| Copies of the state, made by `--upgrade` | `/var/backups/mothership` (mode 0700, root) |
| The verified manifest of what is installed | `/usr/local/share/mothership/manifest` |

The service runs as the user `mothership` (shell `/usr/sbin/nologin`). To see how it is
doing:

    systemctl status mothership
    journalctl -u mothership -n 20

## The mothership command

Most things are done in the web UI. The command `mothership`, on the server itself and as root, does some of
them too, and helps when nobody can log in:

    sudo mothership passwd NAME                a new password for a user
    sudo mothership totp-reset NAME            turn a user's TOTP off (a lost phone)
    sudo mothership users                      the users, their groups, who is an administrator
    sudo mothership devices                    the units and whether they are linked
    sudo mothership adddevice NAME -branch Lab/Rack1    a new unit, with its join code

`mothership help` lists all of them. They talk to the running service. Its state is in `/var/lib/mothership`;
a state in another place is named before the command:

    sudo mothership -state /var/lib/mothership passwd NAME

Releases before this one always need `-state /var/lib/mothership`. The service itself is always started with
`-state`: without it and without a command, `mothership` only prints how it is used.

## Adding the first unit

Link a unit to the new mothership as `user-guide.md`, section 6.1, describes. The unit
reaches it on port 7022 at the name you gave the script. *Devices*, *Add a unit* shows the line to
type on the unit; on an Opengear, log in as root and leave out `doas`.
