# Restart and safe shutdown

Owner, 2026-12-24: a restart button, a restart from the front panel, and a safe shutdown, on all supported hardware.
A restart from mothership comes with the mothership round and is not part of this.

## 1. What there is

| | who | asks for | where |
|---|---|---|---|
| restart | administrators; root | yes | web (⚙ Settings → Power), `con-power restart` |
| restart at the unit | whoever holds the panel's keys | SELECT held 5 s | the SLC's panel, *Restart?*; an administrator can turn it off |
| safe shutdown | administrators; root | the unit's name, typed | web, `con-power shutdown`; never the panel, never mothership |

`reboot` stays as it is. Both makes run the same `con-power` and `con-hold` (package con-ng-pam, `src/power/`: it is in both
images already, and a package of its own would change both defconfigs, so make every output tree useless).

## 2. con-power, the one way to do either

Web, panel and command line all end in `con-power`, as root. It refuses, says why and records it, while

- the flash, a bank or the internal drive is being written or prepared (`con-flash.lock`; `/run/con-update.lock`),
- settings are being restored or put in place (`restore.lock`, `restart.lock`), or a factory reset runs,
- a card or drive is being formatted (a running `mke2fs`),
- another restart or shutdown is under way (`power.lock`).

The front panel's refused restarts are recorded by the panel, not by `con-power` (which leaves the reason in
`power.refused`): anyone standing there can bring one about every few seconds, so the first three of a day are kept and
the rest counted. An administrator's are recorded one by one.

The locks are the ones those programs hold already. con-power keeps them until the unit is down, so none of that can start
after the look. The web service itself refuses while it takes an upload or restores settings.

**Failed starts.** The SLC's boot loader counts starts nobody confirmed. con-power confirms this start first if that has not
happened yet and the SSH server answers. The Opengear does the same in S98bootconfirm's stop, for every shutdown. A power
cycle after a shutdown is one ordinary start.

**The web.** The service is not root. On `POST /api/power` it writes one line into its own folder
(`console/power.request`: id, action, uptime, user, address); console-sync, root's half, sees it within 2 s and runs
`con-power asked`, which answers in `/run/con-ng/power.answer` (`ID ok`, or `ID no WHY`). A request older than 60 s is
dropped: a late one must not restart a unit out of the blue. `GET /api/power` tells the page how it stands. The record
has its line before the request is written.

## 3. The shut-down state

Neither make can switch its power off. The IM4248's watchdog cannot be stopped and resets a halted unit after 60 s. So
the unit does not halt: BusyBox init is told to replace itself (`SIGQUIT`, its `::restart:` action). It runs the ordinary
shutdown (every service's stop, `umount -a -r`), ends every process, and then becomes `con-hold`, which is all that runs
from then on.

con-hold is a small C program, locked into memory (`mlockall`), so it never reads the card again. It

1. looks at what is still mounted, unmounts it or makes it read only, writes out, and takes the network down. A
   child does this, with 120 s: a drive that hangs cannot hold con-hold itself;
2. only then says on the serial console, and on the SLC's panel, that the unit can be unplugged; or that it cannot, and why;
3. feeds the watchdog, says it again when Enter is pressed and every 10 minutes, and does nothing else. Nothing is written
   to card, flash or drive.

**The services are told, not killed.** Each is stopped by its own script's `stop`, which init's `rcK` runs before any program gets a
TERM: the Opengear's last copy of the settings is made there. con-power signals init only, and catches no signal in a trap (it
ignores them, after its last `read`).

**What was saved is a second question.** Before it begins, con-power makes a file in `/run/con-ng/power-due` for each part that must save
something, saying what is lost without it. The part takes its file away when it has said that it saved: the console service by
`-ended FILE`, made at its clean end with its process number (S70console's stop takes only that of the service it told to end), con-usb after the last copy. If the last lines of some port logs, of the activity record or of the USB consoles' file could not be
written, or are not known to be (the logs' storage is written through at the end in one go, and gets 10 s at most, 20 s with all
that ends before it), the service's mark has a second line that says so, and S70console's stop puts that line in the service's file instead of
taking it away: only a line of that one form, as the mark lies where the service can write. Nobody takes away the file for
settings that are only in memory, or for port logs in memory. con-hold tells what is left. So a part that dies in silence never counts as saved,
and without the folder con-hold says that it cannot be told.

**When the stopping hangs.** `con-hold watch` runs beside it from before the first script. It takes the watchdog over when
its feeder has gone. After 240 s it ends every process by force, which lets init go on; the final message then says that
the last changes may be missing. If init still has not come to its end 60 s later, it says on the console and the panel
that the unit is NOT safely shut down.

**A crash** in this state (con-hold ends, the kernel panics, the feeding stops) restarts the unit. That is accepted: the
unit is then as it was before. If con-hold cannot be started at all, init halts: the SLC stays halted, the Opengear restarts.

**Keys.** On the serial console, `restart` and Enter start the unit again; anything else only repeats the message. No password:
whoever reaches that port can do no more than bring back a running unit with its login, and pulling the plug does the
same. A whole word is asked for because a device or console server on that line may send noise, or echo what we print; no line
that con-hold prints is that word. The panel's keys and the Erase button are read by nobody. (Erase held while the power
comes back is the boot loader's network recovery, as ever.)

## 4. poweroff and halt

Until now both ran the ordinary shutdown and then stopped the kernel. On the SLC that stayed stopped; on the
Opengear the watchdog restarted the unit after 60 s, though its owner had asked for the opposite. Both are now names of
`con-power shutdown`, with its question (`-y` to leave it out). BusyBox's own options (`-f`, `-n`) are refused.

## 5. The panel's setting

The restart's setting is in a file of its own, `front-panel-restart.json`, made when it is first turned off. In `front-panel.json` an
older con-ng would refuse a member it does not know, and then allow both resets. A backup has it as a line of its manifest,
since an older con-ng refuses a backup with a file it does not know. The Opengear has no use for it.
