/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * portcfg: what an administrator sets for each port (STATE/ports.json), the line settings,
 * and the list of the ports' SSH listeners, as the Go service's console/internal/portcfg,
 * console/internal/port (Settings) and listeners() of console/cmd/con-consoled (contracts
 * §§2-3), with their texts:
 *
 *   - ports.json is read whole and written whole: a temporary file ".ports-XXXXXX" beside
 *     it, mode 0600, written, flushed, renamed. The JSON is Go's json.MarshalIndent with two
 *     spaces and a newline: a file the Go service wrote is saved back byte for byte.
 *   - A file others can read, a symbolic link, a file that is not plain, one over 1 MiB, or
 *     one holding settings the ports cannot have is refused, never reset ("PATH: port 3:
 *     speed 9601 is not one the ports have", "PATH: invalid character ..." and so on).
 *   - Settings the file has for ports beyond those the unit found are kept, and written
 *     back with every change, for the start that finds those ports again.
 *
 * One difference from the Go code: a port number above PORTCFG_MAX_PORTS in the file is
 * refused as port 0 is ("PATH: port 49"). The Go code keeps it (and would write back every
 * port up to it); no unit has more than 48 ports, so only a hand-made file can hold one.
 *
 * Alerts and the device type are kept and checked here (the Go rules); alerts.h acts on them.
 * Every function that can fail returns -1 with Go's text in err (errlen bytes, NUL-
 * terminated when errlen > 0; err may be NULL).
 */
#ifndef CONSOLE_C_PORTCFG_H
#define CONSOLE_C_PORTCFG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

/* The most ports a unit has (three I/O boards of 16), and so the most ports.json holds. */
#define PORTCFG_MAX_PORTS 48
/* The most texts a port alerts on, and the longest (bytes). */
#define PORTCFG_MAX_ALERTS 16
#define PORTCFG_MAX_ALERT_LEN 64
/* The longest idle time a port can have: a day. */
#define PORTCFG_MAX_IDLE_MIN 1440
/* Device port n's SSH listens on 3000 + n unless set otherwise. */
#define PORTCFG_FIRST_SSH_PORT 3000
/* The most of ports.json that is read: a bigger file is refused (on a 64 MB unit, the
 * parsed form of a 16 MiB file would not fit). */
#define PORTCFG_READ_MAX ((size_t)1 << 20)

/* A port's line (Go's port.Settings). */
struct line {
	int baud;      /* 300 ... 230400 */
	int data_bits; /* 7 or 8 */
	char parity;   /* 'N', 'E', 'O' */
	int stop_bits; /* 1 or 2 */
	bool rtscts;
};

/* 9600 8N1, what a port has until it is told otherwise. */
extern const struct line line_default;

/* Whether the ports can do these settings: 0, or -1 with "speed %d is not one the ports
 * have", "data bits must be 7 or 8", "parity must be N, E or O", "stop bits must be 1 or 2"
 * (checked in that order). */
int line_validate(const struct line *l, char *err, size_t errlen);

/* The usual short form: "9600 8N1", and " RTS/CTS" after it when rtscts. */
void line_short(const struct line *l, char out[32]);

/* One port's settings (Go's portcfg.Config). */
struct portcfg {
	char name[33];     /* "": shown as "port N" */
	bool off;          /* turned off: not opened, nobody may attach */
	struct line line;
	bool ssh_off;      /* no SSH to the port */
	int ssh_port;      /* the TCP port of its SSH; 0: 3000 + the port's number */
	bool log_off;      /* not logged */
	int idle_min;      /* a session nobody types in for this long ends; 0: never */
	char device[33];   /* the kind of device on the port (Go's package devices), "" if not said */
	char *alerts[PORTCFG_MAX_ALERTS]; /* texts that raise an alert (malloc'd) */
	int nalerts;
};

/* A port nobody has set: on, 9600 8N1, no name, SSH on 3000 + n, logged, no alerts. */
void portcfg_default(struct portcfg *c);

/* Free the alert texts of n ports' settings (and leave them with none). */
void portcfg_free(struct portcfg *c, int n);

/* Whether the settings can be used: 0, or -1 with Go's text for the first thing wrong, in
 * the Go order: the name, the alerts, the device type, the idle time, the SSH port, the line. */
int portcfg_validate(const struct portcfg *c, char *err, size_t errlen);

/* Whether two of n ports would have SSH on one TCP port ("SSH to ports %d and %d would both
 * be on TCP port %d"), or the same name ("ports %d and %d are both named %q"); cfgs[i] is
 * port i + 1. */
int portcfg_check_unique(const struct portcfg *cfgs, int n, char *err, size_t errlen);

/* The TCP port SSH to device port n listens on: 3000 + n, or ssh_port if set; 0 when the
 * port's SSH is off. */
int ssh_at(const struct portcfg *c, int n);

/* Read the settings of nports ports (0 to PORTCFG_MAX_PORTS) from path into out, port i + 1
 * in out[i]. No file gives the defaults. Returns how many entries out now holds: nports, or
 * more when the file has settings for ports beyond nports, which follow (ports between
 * them that the file does not name have the defaults); save them all with portcfg_save so
 * that they are kept. What out held before is overwritten, not freed (portcfg_free it
 * first); on failure out is left as it was. */
int portcfg_load(const char *path, int nports, struct portcfg out[PORTCFG_MAX_PORTS],
		 char *err, size_t errlen);

/* For a file that holds more of a port than ports.json (usbdef.h): the settings among the
 * members of object v, checked as ports.json's (PATH, for the type errors, is v's place in the
 * document whose root Go calls root). 0 and *out (portcfg_free it), or -1 with the text. And the
 * settings as members of a compact JSON object, "name" first, without the braces; syslog: with
 * the field only the other make has. */
struct gj;
struct buf;
int portcfg_from_json(const struct gj *v, const char *root, const char *path, struct portcfg *out,
		      char *err, size_t errlen);
void portcfg_put_json(struct buf *b, const struct portcfg *c, bool syslog);
int portcfg_copy(struct portcfg *to, const struct portcfg *from); /* 0, -1: no memory */
bool portcfg_same(const struct portcfg *a, const struct portcfg *b);

/* What portcfg_decode says. */
#define PORTCFG_DECODE_BAD (-1)   /* not port settings: Go's json.Decoder's text */
#define PORTCFG_DECODE_INVALID (-2) /* settings the ports cannot have: Validate's text */

/* One port's new settings from a request's body (len bytes), as Go's portops.DecodeSettings
 * then Config.Validate: one JSON value read with json.Decoder (white space only: "EOF"; cut
 * short: "unexpected EOF"; what follows the value is not looked at), an object of Config's
 * fields and no other (DisallowUnknownFields: `json: unknown field "x"`; the type texts
 * name "Config", e.g. "json: cannot unmarshal string into Go struct field Config.line.baud of
 * type int"), absent fields zero (so a body without "line" is "speed 0 is not one the ports
 * have"). 0 and *out (its alert texts malloc'd: portcfg_free it), or PORTCFG_DECODE_BAD or
 * PORTCFG_DECODE_INVALID with the text in err and *out untouched. */
int portcfg_decode(const char *data, size_t len, struct portcfg *out, char *err,
		   size_t errlen);

/* Write n ports' settings to path whole (Go's Save): every entry, numbered from 1. */
int portcfg_save(const char *path, const struct portcfg *cfgs, int n, char *err,
		 size_t errlen);

/* The SSH listeners of nports ports (Go's listeners()): conf, BusyBox inetd's list, is a
 * header comment and one line per port whose SSH is on,
 *   "<tcp>\tstream\ttcp6\tnowait\troot\t/usr/lib/con-ng/ssh-gate\tssh-gate <n>\n",
 * and gateports the same TCP ports as "%04X\n" each (the form of /proc/net/tcp), for
 * ssh-gate. Each is written whole (temporary file ".new-XXXXXX", flushed, renamed), mode
 * 0644: gateports first, then conf. Root runs inetd.conf, so nothing is written if nports
 * is not 0..48 ("listeners: N ports, at most 48") or a port's TCP port (SSH on) is not 1..65535
 * or is 22 or 443 ("port N: TCP port P: a TCP port is 1 to 65535", "port N: TCP port 22 is
 * the unit's own SSH", "port N: TCP port 443 is the web UI"), even for settings that were
 * never validated (ruling R15; the Go code relies on portcfg.Load). */
struct sysdef;
/* write_listeners with the defined systems' too (ndefs of them, by number): a system whose
 * SSH would be on a TCP port already taken has none, and msg is told; the others are made. */
int write_listeners_systems(const char *conf, const char *gateports, const struct portcfg *cfgs,
			    int nports, const struct sysdef *defs, int ndefs, FILE *msg, char *err,
			    size_t errlen);
/* The same with the USB consoles' (nusb of them, by number), which come before the systems. */
struct usbdef;
int write_listeners_all(const char *conf, const char *gateports, const struct portcfg *cfgs,
			int nports, const struct usbdef *usb, int nusb, const struct sysdef *defs,
			int ndefs, FILE *msg, char *err, size_t errlen);
int write_listeners(const char *conf, const char *gateports, const struct portcfg *cfgs,
		    int nports, char *err, size_t errlen);

#endif
