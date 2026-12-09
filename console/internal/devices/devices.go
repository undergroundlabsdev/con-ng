// SPDX-License-Identifier: GPL-2.0-only

// Package devices is the catalog of device types a port can be set to, each with the texts
// that, on its console, mean it has crashed or is in trouble: offered as the port's alert
// texts in one click. Default texts mean trouble whenever they appear; Optional ones are
// boot loader prompts and "it restarted" lines, which a deliberate reload prints too, and
// texts not yet seen on real hardware of the type.
//
// The texts come from vendor documents and console captures (2026-12); each is matched as
// a substring of a line, case ignored (package alert).
package devices

// Type is one kind of device.
type Type struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Default  []string `json:"default"`
	Optional []string `json:"optional"`
}

// The Linux kernel's, shared by the many network systems built on Linux.
var linuxCrash = []string{"Kernel panic - not syncing", "Oops:", "BUG: unable to handle", "BUG: soft lockup",
	"Watchdog detected hard LOCKUP", "Out of memory: Kill", "blocked for more than", "detected stalls on CPU"}

// Types are the device types, in the order the port settings list them.
var Types = []Type{
	{Key: "cisco-ios", Label: "Cisco IOS / IOS-XE",
		Default: []string{"*** System received a", "Unexpected exception to CPU", "Exception to IOS Thread",
			"-EXT-SIGNAL:", "%PMAN-0-PROCFAILCRIT", "Writing crashinfo", "%SYS-2-MALLOCFAIL", "%SYS-2-WATCHDOG"},
		Optional: []string{"rommon ", "switch: ", "%SYS-3-CPUHOG", "-Traceback=", "System Bootstrap"}},
	{Key: "cisco-nxos", Label: "Cisco NX-OS",
		Default: []string{"Kernel panic - not syncing", "%SYSMGR-2-SERVICE_CRASHED", "hap reset",
			"%MODULE-2-MOD_DIAG_FAIL", "is not responding on EOBC"},
		Optional: []string{"loader>", "switch(boot)#", "BUG: soft lockup"}},
	{Key: "cisco-asa", Label: "Cisco ASA / Firepower",
		Default:  []string{"Thread Name:", "Traceback:", "Kernel panic - not syncing", "Oops:"},
		Optional: []string{"rommon #"}},
	{Key: "juniper", Label: "Juniper Junos",
		Default:  []string{"Fatal trap", "panic:", "Stopped at", "Message from syslogd@"},
		Optional: []string{"db> ", "loader>", "Boot from [R]ecovery snapshot", "CHASSISD_FPC_ASIC_ERROR", "FRU_OFFLINE"}},
	{Key: "extreme", Label: "Extreme EXOS / VOSS",
		Default:  []string{"died with signal", "Software failure has been detected", "Kernel panic - not syncing"},
		Optional: []string{"BootRom >", "BootRom>", "SW EXCEPTION"}},
	{Key: "alcatel", Label: "Alcatel-Lucent / Nokia OmniSwitch",
		Default:  []string{".pmd", "Kernel panic - not syncing", "Oops:"},
		Optional: []string{"[Miniboot]", "Task:"}},
	{Key: "dell", Label: "Dell / Force10 FTOS, OS10",
		Default:  []string{"DTLB exception", "Kernel panic - not syncing", "Oops:"},
		Optional: []string{"db{", "BOOT_USER #", "ONIE:/ #", "grub rescue>"}},
	{Key: "arista", Label: "Arista EOS",
		Default:  []string{"Kernel panic - not syncing", "BUG: soft lockup", "Oops:"},
		Optional: []string{"Aboot#", "Press Control-C now to enter Aboot shell"}},
	{Key: "aruba", Label: "HPE Aruba / ProCurve",
		Default:  []string{"Software exception", "Watchdog timer expired", "Memory system error", "Kernel panic - not syncing"},
		Optional: []string{"SVOS>"}},
	{Key: "ruckus", Label: "Ruckus / Brocade ICX",
		Default:  []string{"Killing FastIron", "BUG: soft lockup", "Crash dump information is available", "Kernel panic - not syncing"},
		Optional: []string{"-Boot>"}},
	{Key: "fortigate", Label: "Fortinet FortiGate",
		Default:  []string{"Kernel panic - not syncing", "kernel BUG at", "conserve mode"},
		Optional: []string{"Press any key to display configuration menu"}},
	{Key: "paloalto", Label: "Palo Alto PAN-OS",
		Default:  []string{"Kernel panic - not syncing", "Oops:", "Out of memory: Kill"},
		Optional: []string{"maintenance mode"}},
	{Key: "mikrotik", Label: "MikroTik RouterOS",
		Default:  []string{"Kernel panic"},
		Optional: []string{"RouterBOOT"}},
	{Key: "linux", Label: "Linux (servers, Cumulus, SONiC, VyOS...)",
		Default: linuxCrash,
		Optional: []string{"Machine check events logged", "[Hardware Error]:", "Call Trace:", "WARNING: CPU:",
			"grub rescue>"}},
	{Key: "bootloader", Label: "Boards with U-Boot or GRUB",
		Default:  []string{"grub rescue>", "### ERROR ### Please RESET", "Bad Data CRC", "Wrong Image Format", "Kernel panic - not syncing"},
		Optional: []string{"U-Boot 20"}},
	{Key: "other", Label: "Other", Default: []string{}, Optional: []string{}},
}

// Get returns the device type with key.
func Get(key string) (Type, bool) {
	for _, d := range Types {
		if d.Key == key {
			return d, true
		}
	}
	return Type{}, false
}

// Valid says whether key is a device type, or "" (none set).
func Valid(key string) bool {
	if key == "" {
		return true
	}
	_, ok := Get(key)
	return ok
}
