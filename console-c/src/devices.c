/* SPDX-License-Identifier: GPL-2.0-only */
/* devices: see devices.h. The catalogue is console/internal/devices/devices.go's, in its order:
 * change both (test_devices.c compares them through Go's own JSON). */
#include "devices.h"

#include <stddef.h>
#include <string.h>

#define TEXTS_MAX 9 /* the most of a list, and a NULL */

struct devtype {
	const char *key, *label;
	const char *def[TEXTS_MAX]; /* mean trouble whenever they appear */
	const char *opt[TEXTS_MAX]; /* boot loader prompts, restarts: a reload prints them too */
};

static const struct devtype types[] = {
	{"cisco-ios", "Cisco IOS / IOS-XE",
	 {"*** System received a", "Unexpected exception to CPU",
	  "Exception to IOS Thread", "-EXT-SIGNAL:", "%PMAN-0-PROCFAILCRIT",
	  "Writing crashinfo", "%SYS-2-MALLOCFAIL", "%SYS-2-WATCHDOG"},
	 {"rommon ", "switch: ", "%SYS-3-CPUHOG", "-Traceback=",
	  "System Bootstrap"}},
	{"cisco-nxos", "Cisco NX-OS",
	 {"Kernel panic - not syncing", "%SYSMGR-2-SERVICE_CRASHED", "hap reset",
	  "%MODULE-2-MOD_DIAG_FAIL", "is not responding on EOBC"},
	 {"loader>", "switch(boot)#", "BUG: soft lockup"}},
	{"cisco-asa", "Cisco ASA / Firepower",
	 {"Thread Name:", "Traceback:", "Kernel panic - not syncing", "Oops:"},
	 {"rommon #"}},
	{"juniper", "Juniper Junos",
	 {"Fatal trap", "panic:", "Stopped at", "Message from syslogd@"},
	 {"db> ", "loader>", "Boot from [R]ecovery snapshot",
	  "CHASSISD_FPC_ASIC_ERROR", "FRU_OFFLINE"}},
	{"extreme", "Extreme EXOS / VOSS",
	 {"died with signal", "Software failure has been detected",
	  "Kernel panic - not syncing"},
	 {"BootRom >", "BootRom>", "SW EXCEPTION"}},
	{"alcatel", "Alcatel-Lucent / Nokia OmniSwitch",
	 {".pmd", "Kernel panic - not syncing", "Oops:"},
	 {"[Miniboot]", "Task:"}},
	{"dell", "Dell / Force10 FTOS, OS10",
	 {"DTLB exception", "Kernel panic - not syncing", "Oops:"},
	 {"db{", "BOOT_USER #", "ONIE:/ #", "grub rescue>"}},
	{"arista", "Arista EOS",
	 {"Kernel panic - not syncing", "BUG: soft lockup", "Oops:"},
	 {"Aboot#", "Press Control-C now to enter Aboot shell"}},
	{"aruba", "HPE Aruba / ProCurve",
	 {"Software exception", "Watchdog timer expired", "Memory system error",
	  "Kernel panic - not syncing"},
	 {"SVOS>"}},
	{"ruckus", "Ruckus / Brocade ICX",
	 {"Killing FastIron", "BUG: soft lockup",
	  "Crash dump information is available", "Kernel panic - not syncing"},
	 {"-Boot>"}},
	{"fortigate", "Fortinet FortiGate",
	 {"Kernel panic - not syncing", "kernel BUG at", "conserve mode"},
	 {"Press any key to display configuration menu"}},
	{"paloalto", "Palo Alto PAN-OS",
	 {"Kernel panic - not syncing", "Oops:", "Out of memory: Kill"},
	 {"maintenance mode"}},
	{"mikrotik", "MikroTik RouterOS",
	 {"Kernel panic"},
	 {"RouterBOOT"}},
	{"linux", "Linux (servers, Cumulus, SONiC, VyOS...)",
	 {"Kernel panic - not syncing", "Oops:", "BUG: unable to handle",
	  "BUG: soft lockup", "Watchdog detected hard LOCKUP",
	  "Out of memory: Kill", "blocked for more than", "detected stalls on CPU"},
	 {"Machine check events logged", "[Hardware Error]:", "Call Trace:",
	  "WARNING: CPU:", "grub rescue>"}},
	{"bootloader", "Boards with U-Boot or GRUB",
	 {"grub rescue>", "### ERROR ### Please RESET", "Bad Data CRC",
	  "Wrong Image Format", "Kernel panic - not syncing"},
	 {"U-Boot 20"}},
	{"other", "Other",
	 {NULL},
	 {NULL}},
};

static void list(struct buf *out, const char *const *s)
{
	buf_adds(out, "[");
	for (int i = 0; s[i] != NULL; i++) {
		if (i > 0)
			buf_adds(out, ",");
		gj_quote(out, s[i], strlen(s[i]));
	}
	buf_adds(out, "]");
}

void devices_json(struct buf *out)
{
	buf_adds(out, "[");
	for (size_t i = 0; i < sizeof types / sizeof types[0]; i++) {
		const struct devtype *t = &types[i];
		buf_addf(out, "%s{\"key\":", i > 0 ? "," : "");
		gj_quote(out, t->key, strlen(t->key));
		buf_adds(out, ",\"label\":");
		gj_quote(out, t->label, strlen(t->label));
		buf_adds(out, ",\"default\":");
		list(out, t->def);
		buf_adds(out, ",\"optional\":");
		list(out, t->opt);
		buf_adds(out, "}");
	}
	buf_adds(out, "]");
}
