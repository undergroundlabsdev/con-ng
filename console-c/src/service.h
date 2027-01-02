/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * service: con-consoled run as the service (no command), as the Go service's run()
 * (console/cmd/con-consoled/main.go, contracts §1), less TLS (lighttpd's, W §0), the
 * mothership socket, the event ring and the simulated ports:
 *
 *   1. the state directory is checked (it exists, mode 0700 or stricter), -ports holds one
 *      "%d", the -user account is looked up;
 *   2. the users (STATE/users.json) are opened; with none at all the default administrator
 *      is made (root/default on the Opengear's store, must_change) and the log says so;
 *   3. the service becomes the -user account: its groups (setgroups), its group, its uid,
 *      then PR_SET_NO_NEW_PRIVS, before any thread is started (each new thread has them);
 *   4. the login notice: the default one if STATE/notice.txt is not there;
 *   5. the ports there are counted (the pattern with -first, -first + 1, ... until one is
 *      missing, at most 48) and their settings read (STATE/ports.json); each port gets its
 *      hub, opened in the loop's first round;
 *   6. the port logs, if -logs is a folder: each port is logged (portlog.h) unless its
 *      settings say log_off, the oldest days removed past -logs-max MB;
 *      The ports' alerts are watched for beside them, with or without storage (alerts.h):
 *      each is a log line "ALERT port N (LABEL): TEXT" and an activity record of its own;
 *   7. the attach socket (attachd.h; default STATE/attach.sock), then the activity log's
 *      line "- - the service started: N ports on PATTERN" (STATE/audit.log);
 *   8. the PAM module's socket (pamd.h; default STATE/pam.sock), with the login limiter;
 *   9. if -web-socket names one, the web UI (W, webd.h): its sessions, its own login
 *      limiter, the two password-check threads, the port logs' reader thread, the four
 *      templates read from WEB_FILES/templates (web_login.h web_open), then the socket
 *      lighttpd's mod_proxy reaches (0666; the folder it is in, consoled:lighttpd 0750, is
 *      what keeps others out: S70console makes it). The unit offers SERVICE_OFFERS (plan
 *      3's ruling R7: the settings backup, the network and crypto settings, the eth0 pair
 *      and eth1's DHCP server); the ports' settings are changed through portmgr.h, the
 *      network and crypto settings written for root's half to apply (web_net.h,
 *      web_crypto.h); a settings restore (web_settings.h) ends with the service stopping
 *      itself, its log line "settings restored: starting again" and STATE/start-reason
 *      written first, for S70console to start it again.
 *
 *  10. before the sockets, the defined systems (sysmgr.h): systems.json and its companions
 *      read, a port made for each (101 to 116), whose device is the outbound SSH client
 *      started when someone attaches; the clients' files are in the folder "systems" beside
 *      the attach socket. Files that cannot be used do not stop the service (its serial
 *      ports matter more): it runs with no systems, says why ("ALERT: the defined systems
 *      could not be loaded: ERR", the log and the activity log), and refuses every change
 *      until they are mended.
 *
 * No settings file is written on the event loop, where a flash that erases would hold every
 * port: one saver (saver.h) writes them all, the activity log's lines included, on a thread
 * of its own. At the end every save already asked for is finished first (S70console waits).
 *
 * Then the event loop runs until SIGTERM or SIGINT, when the web UI (web_close's order: the
 * threads joined, the web terminals closed, the socket removed), the PAM socket, the attach
 * socket (every session ended) and the port logs (everything queued written, each line in
 * progress ended) are closed, and service_run returns 0.
 *
 * With -proxy-dir the unit has the systems that are reached through a TCP port of it (web_proxy.h,
 * openings.h), and offers "proxy". While one is defined the file "proxied" is beside the attach
 * socket: root's half (console-sync) runs con-proxyd and con-proxydial as long as it is there.
 *
 * The log (stderr) is Go's log package's, "con-consoled: 2026/12/13 09:15:00 TEXT\n" in local
 * time, one write a line under a lock (the port logs' writer thread writes to it too):
 *
 *   no users: made the default administrator root/default, whose password must be changed at the first login
 *   the login notice could not be written: ERR
 *   port logs in DIR, at most N MB          |  no log storage at DIR: the ports are not logged
 *   port logs: removed the N oldest day files to stay under M MB
 *   attach socket PATH, PAM socket PATH, N ports on PATTERN     (Go's "web UI on ..." line;
 *   attach socket PATH, PAM socket PATH, web socket PATH, N ports on PATTERN   with the web)
 *
 * The texts are Go's, except where Go names what this program does not have:
 *   "say which ports: -ports PATTERN (the serial ports)"          (Go: "... or -sim ...")
 *   "-ports \"P\": the pattern needs one %d for the port number"  (Go: "..., 0 to 15")
 *   "no serial ports (none at DEV)"                (Go: "... : see /run/slc-fpga.status)")
 *   the line above with the sockets, in place of Go's "web UI on https://..." line;
 * and its own, of the web side: "the web UI: ERR" (web_open: a template missing or not one
 * the renderer takes, a thread not started), "the web socket: ERR" (webd_listen).
 */
#ifndef CONSOLE_C_SERVICE_H
#define CONSOLE_C_SERVICE_H

#include <stdbool.h>
#include <stddef.h>

#include "telnet.h"

/* The most serial ports looked for (three I/O boards of 16). */
#define SERVICE_MAX_PORTS 48
/* (mship-systems only with a store of the defined systems that could be loaded.)
 * What the Opengear offers of the page's capabilities (W §7; plan 3's ruling R7), the words
 * the page's data-needs name, sorted, split by one space. ntp-default: with no time server
 * set and none from DHCP, net-apply runs ntpd on 0, 1 and 2.pool.ntp.org (so do all units now: the page needs it no more). notes: the
 * status line's words from /run/con-ng/status-notes (which image runs, which settings, the
 * internal drive). */
#if TELNET_HERE
#define SERVICE_TELNET "telnet "
#else
#define SERVICE_TELNET ""
#endif
#ifdef CON_NG_NO_LDAP
#define SERVICE_LDAP ""
#else
#define SERVICE_LDAP "ldap "
#endif
#define SERVICE_OFFERS_WITH(proxy) \
	"aaa accept-ra alerts backup crypto devices dhcp-server erase-button findspeed " SERVICE_LDAP "mothership mship-systems neighbours-send net-both " \
	"network notes ntp-default offbox-backup panel password-policy power " proxy "recovery-tftp snapshots systems " SERVICE_TELNET "update-image ups usb-consoles"
#define SERVICE_OFFERS SERVICE_OFFERS_WITH("")
/* with -proxy-dir: the systems that are reached through a TCP port of the unit */
#define SERVICE_OFFERS_PROXY SERVICE_OFFERS_WITH("proxy ")
/* Where the image installs the shared web files (-web-files' default). */
#define SERVICE_WEB_FILES "/usr/share/con-ng/web"

struct service_cfg {
	const char *state;
	const char *ports;         /* e.g. /dev/ttyS%d */
	int first;                 /* the device number of port 1 */
	const char *attach_socket; /* "": STATE/attach.sock */
	const char *ended;         /* made, with the process number, once everything is written, at a clean end; "" or NULL: not */
	const char *pam_socket;    /* "": STATE/pam.sock */
	const char *mothership_socket; /* "": STATE/mothership.sock */
	const char *uplink_user;   /* con-uplink's account, the mothership socket's only client;
				    * "": this service's own (tests) */
	const char *uplink_state;  /* con-uplink's own directory; "": STATE (tests) */
	const char *pushed; /* the users that mothership gives, in clear (pushed.h); "": beside the attach socket, pushed/users.json */
	const char *uplink_status; /* the status file it keeps; "": WEB_MSHIP_STATUS */
	const char *usb_sys, *usb_dev; /* where the USB consoles' adapters are looked for; NULL: /sys, /dev (tests) */
	const char *web_socket;    /* "": no web UI */
	const char *proxy_dir;     /* of con-proxyd's and con-proxydial's sockets; "" or NULL: no systems reached through a port of the unit */
	const char *web_files;     /* the web files (its templates/ folder), SERVICE_WEB_FILES */
	const char *user;          /* "": stay as started */
	const char *logs;          /* "": no port logs */
	int logs_max;              /* MB */
	bool root_is_user;
	const char *refused; /* the file of refused logins (users.h store_opts), or NULL */
};

/* Serve until SIGTERM or SIGINT: 0, or -1 with the text in err (what failed before the
 * loop ran: con-consoled prints "con-consoled: ERR" and exits 1). */
int service_run(const struct service_cfg *c, char *err, size_t errlen);

/* Go's checkState: dir is there, a directory, and nobody else's to read. 0, or -1 with
 * Go's text in err. */
int service_check_state(const char *dir, char *err, size_t errlen);

/* fmt.Sprintf(pattern, n) for a pattern with one "%d": the "%d" replaced by n (nothing else
 * in the pattern is a format). */
void service_port_path(const char *pattern, long long n, char *out, size_t outlen);

/* Go's countPorts: the devices there, port 1 being first: until one is missing, at most
 * SERVICE_MAX_PORTS. */
int service_count_ports(const char *pattern, int first);

#endif
