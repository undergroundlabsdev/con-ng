# Where to type the commands

Every command in con-ng's guides belongs to one of these places. The line above it says which.

| The guide says | Where that is | The prompt looks like |
|---|---|---|
| **On your PC** | your own desktop or laptop; Linux, Mac or Windows, as the line says | `$`, `%` or `C:\>` |
| **On the unit** | the console server that runs con-ng: log in first, with `ssh admin@ADDRESS` (IM4200: `ssh root@ADDRESS`) | `admin@con-ng:~$` |
| **At the unit's boot loader** | the unit's serial console, before con-ng or the factory system starts | `boot >`, `Marvell>>` or `lantronix>` |
| **On the server** | the Linux server that runs mothership | `$` or `#` |
| **On the build machine** | a Debian 13 Linux machine; con-ng is not built on a Mac or on Windows | `$` |

The commands for your PC were used on Linux. Those for a Mac and for Windows are written from those systems' own documentation and
are **not tried by this project yet**.

## Which window to use on your PC

- **Linux**: any terminal.
- **Mac**: the program *Terminal* (Applications, Utilities).
- **Windows 10 and 11**: the **Command Prompt** (press the Windows key, type `cmd`, Enter). **Not PowerShell** for commands with `<`, `>` or
  `|`: some versions of it refuse `<` and damage images sent through `>` and `|`. `ssh`, `scp`, `tar` and `curl` come with Windows.

## The same thing on each system

| What | Linux | Mac | Windows (Command Prompt) |
|---|---|---|---|
| Log in to the unit | `ssh admin@ADDRESS` | the same | the same |
| Download a file | `wget URL` | `curl -fLO URL` | `curl -fLO URL` |
| The SHA-256 sum of a file | `sha256sum FILE` | `shasum -a 256 FILE` | `certutil -hashfile FILE SHA256` |
| The MD5 sum of a file | `md5sum FILE` | `md5 FILE` | `certutil -hashfile FILE MD5` |
| The size of a file, in bytes | `wc -c FILE` | `wc -c FILE` | `dir FILE` |
| Unpack an archive | `tar -xf FILE.tar` | the same | the same |
| Send a file to the unit | `ssh admin@ADDRESS "cat > /tmp/NAME" < FILE` | the same | the same |
| Find the card reader's name | `lsblk` | `diskutil list` | *Disk Management* |
| A terminal on a serial cable, 115200 baud | `picocom -b 115200 /dev/ttyUSB0` | `screen /dev/tty.usbserial-NAME 115200` | PuTTY: *Serial*, `COM3` (see the Device Manager), 115200 |

Compare a sum by looking at its first and last characters at least; capital and small letters are the same.

## Copying a whole card (CF or USB) to a file, and back

**Be sure of the device's name.** Writing to the wrong one destroys what is on it.

**Linux**, with `sdX` as `lsblk` shows it (the whole card: no number after it):

    sudo dd if=/dev/sdX of=card.img bs=1M status=progress              # card to file
    sudo dd if=card.img of=/dev/sdX bs=1M conv=fsync status=progress   # file to card

**Mac**, with the number that `diskutil list` shows in place of `N`:

    diskutil unmountDisk /dev/diskN
    sudo dd if=/dev/rdiskN of=card.img bs=1m      # card to file
    sudo dd if=card.img of=/dev/rdiskN bs=1m      # file to card

If the Mac offers to initialise the card, choose *Ignore*.

**Windows** has no command for this. Use a program that can **read** a whole card to an image and write it back, such as Win32 Disk
Imager. Many such programs only write. If Windows offers to format the card, choose *Cancel*.
