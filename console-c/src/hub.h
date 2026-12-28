/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * hub: the shared session on one serial port, as the Go service's console/internal/hub
 * (contracts §4), with its texts, on the event loop (loop.h):
 *
 *   - the port is read whenever it has bytes, and they go to every client's queue and to
 *     the scrollback (the last HUB_SCROLLBACK bytes). Reading never waits for a client: a
 *     client whose queue would pass HUB_QUEUE_MAX is ended ("dropped: not reading the
 *     device's output fast enough") and the others go on;
 *   - someone who attaches gets the scrollback first, then everything the device sends
 *     from then on, nothing missing and nothing twice;
 *   - notices about the port ("\r\n[port error: EOF]\r\n") go to the clients and are not
 *     kept in the scrollback;
 *   - a port that fails is reopened every HUB_RETRY_MS ("port error: ..." once, then
 *     "port reopened"); its settings are given again at every open. Its device is closed
 *     on a thread of its own (serial_close_bg) and opened again only once that close is
 *     done;
 *   - every HUB_REAP_MS, the sessions nobody typed in for the port's idle time end
 *     ("disconnected: no typing for 10m0s").
 *
 * A client's output is taken by its owner (the attach server, the web) when the owner's own
 * descriptor can take it: the hub calls the client's notify function when the queue gets
 * bytes after being empty, when the client ends, and when the device can take typing
 * again after hub_write refused some; the owner then watches its descriptor for POLLOUT
 * and, when it is writable, takes bytes with client_peek and client_consumed until the
 * queue is empty.
 *
 * What a notify function may do. CLIENT_OUTPUT and CLIENT_ENDED are told while the hub may
 * be in the middle of its list of clients; there a notify function may only:
 *   - look at the client (client_*) and at the port (hub_list, hub_info, hub_name);
 *   - change what the loop watches;
 *   - hub_detach the client it is told about (on any notification, CLIENT_ENDED included):
 *     the client is freed when the notify function returns, so drop the pointer.
 * Anything else (hub_attach, hub_write, hub_disconnect, hub_configure, hub_break, hub_free,
 * hub_detach of another client) aborts the program. CLIENT_ROOM is told from a loop timer,
 * outside every such walk: there any hub function may be called (hub_write included),
 * except hub_free of the client's hub, which aborts.
 *
 * An ended client is out of the hub (it gets nothing more, and does not count towards
 * HUB_MAX_CLIENTS); its owner takes what is still queued, then shows client_reason as it
 * sees fit, then frees it with hub_detach.
 */
#ifndef CONSOLE_C_HUB_H
#define CONSOLE_C_HUB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "loop.h"
#include "portcfg.h"

/* Go's hub constants. */
#define HUB_SCROLLBACK 65536   /* the device's output kept, and shown on attaching */
#define HUB_QUEUE_MAX 262144   /* output that may wait for one client */
#define HUB_MAX_CLIENTS 8      /* people attached to one port */
#define HUB_RETRY_MS 5000      /* between attempts to reopen a failed port */
#define HUB_REAP_MS 15000      /* how often idle sessions are looked for */
/* Typing waiting for the device: hub_write takes a write whole while less than this waits
 * (and any write while nothing waits). */
#define HUB_DEVQ_MAX 8192

/* Go's errors' texts. */
#define HUB_ERR_TOO_SLOW "dropped: not reading the device's output fast enough"
#define HUB_ERR_CLOSED "detached"
#define HUB_ERR_FULL "the port already has 8 people attached"
#define HUB_ERR_NOT_OPEN "the port is not open"
#define HUB_ERR_NOT_SERIAL "a system has no break" /* sysport.go */
#define HUB_ERR_NO_DTR "there is no DTR line on this port"
#define HUB_ERR_HELD "the device does not take what is sent (flow control?)"
#define HUB_ERR_OFF "this port is turned off"
#define HUB_ERR_DISCONNECTED "disconnected"
#define HUB_ERR_IDLE "disconnected: idle"
#define HUB_ERR_NO_SESSION "no such session on the port (it may have ended)"
#define HUB_ERR_BUSY "the port's speed is being found already"

struct hub;
struct client;

/* What the hub tells the rest of the service. Every member may be NULL; none may block or
 * call back into the hub. port is the hub's port number (from 1). */
struct hub_hooks {
	void *arg;
	/* The device's bytes, as read (not the notices): the port log and its alert watch.
	 * data is valid during the call only. */
	void (*data)(void *arg, int port, const void *data, size_t len);
	/* An event for the port log: "attached: bob (ssh)", "left: bob (ssh)", the notices
	 * ("port error: EOF", "port settings: 115200 8N1, by bob"), "disconnected: ...",
	 * "idle: ...". */
	void (*event)(void *arg, int port, const char *text);
	/* What somebody types on the open port (Go's Typist): told before the device gets it, so
	 * before its echo. Not to be kept. */
	void (*typed)(void *arg, int port, const void *data, size_t len);
	/* The port has been opened (anew). */
	void (*opened)(void *arg, int port);
	/* A line for the activity log (who, what). The Go hub writes nothing there, and this
	 * hub calls it for nothing yet: the activity lines about sessions are their owners'
	 * (the attach server's, the web's). */
	void (*audit)(void *arg, const char *who, const char *what);
};

/* Why a client ended (client_end); CLIENT_LIVE while it has not. */
enum client_end {
	CLIENT_LIVE = 0,
	CLIENT_TOO_SLOW,     /* HUB_ERR_TOO_SLOW */
	CLIENT_OFF,          /* HUB_ERR_OFF, after the notice "port turned off by X" */
	CLIENT_DISCONNECTED, /* HUB_ERR_DISCONNECTED, after "disconnected by X" */
	CLIENT_IDLE,         /* HUB_ERR_IDLE, after "disconnected: no typing for D" */
	CLIENT_CLOSED,       /* HUB_ERR_CLOSED: the hub is being freed (hub_free) */
};

/* What a notify function is told (or'd together). */
#define CLIENT_OUTPUT 1 /* the queue has bytes (it was empty) */
#define CLIENT_ENDED 2  /* the client has ended */
#define CLIENT_ROOM 4   /* the device takes typing again (after hub_write returned 0) */

typedef void (*client_notify_fn)(struct client *c, int what, void *arg);

/* One person attached, for display (hub_list). */
struct hub_presence {
	unsigned id;      /* the session's, on this port, for hub_disconnect */
	const char *user; /* valid until the client is detached or ended */
	const char *via;  /* "web", "ssh", "ssh, watching" */
	time_t since;     /* when it attached (wall clock) */
	long long idle_s; /* since it last typed, or attached */
};

/* The port's state, for display. */
struct hub_info {
	const char *state; /* "not open yet", "open", "error: <err>", "off", a USB console's also
			      "unplugged", "unsteady" (valid until the
			      next call into the hub) */
	bool off;
	struct line line;   /* the settings the port has, or will have when it opens */
	bool cts, dsr;      /* the modem inputs; false while the port is not open */
	uint64_t bytes_in;  /* from the device, since start */
	uint64_t bytes_out; /* to the device, since start */
	struct timespec last_in; /* when the device last sent something; 0 if never */
	int attached;
	bool closing; /* the last device's close (on a thread of its own) has not finished:
			 the port is opened again only after it */
};

/* The session of port n (from 1), whose device is dev, with the settings cfg (its line,
 * off and idle_min are used; nothing of it is kept), on loop l. The port is opened in the
 * loop's next round (unless off). hooks is copied (NULL: none). NULL if memory runs out. */
struct hub *hub_new(struct loop *l, int n, const char *dev, const struct portcfg *cfg,
		    const struct hub_hooks *hooks);

/* The device of a hub that opens on demand: a defined system's, whose device is the outbound
 * SSH client on a pseudo-terminal (sysport.h). Called from the loop, never from a client's
 * notify function; none may call back into the hub, but close may be followed at any later
 * time by hub_device_ended. */
struct hub_device {
	void *arg;
	/* Open it: a descriptor (O_NONBLOCK, read and written by the hub, closed by the
	 * owner), or -1 with what the people attached are told, as it is, in err. */
	int (*open)(void *arg, char *err, size_t errlen);
	/* The hub no longer uses fd: the owner closes it. ended: the device ended by itself
	 * (a read or a write failed): the owner finds out why and calls hub_device_ended, and
	 * until then the port shows as open. Not ended: nobody attached any more, the port
	 * removed or the hub freed. */
	void (*close)(void *arg, int fd, bool ended);
	/* The device wrote something, before it is passed on (may be NULL). */
	void (*data)(void *arg);
	/* Send it a break: 0, or -1 with why not in err (NULL: it has none). */
	int (*brk)(void *arg, char *err, size_t errlen);
	/* What the people are told of the device now open (NULL, or NULL from it: nothing): everyone
	 * attached as it opens, before its first byte, and each who attaches while it is open, after
	 * the scrollback. Not logged. */
	const char *(*greeting)(void *arg);
	/* May what is typed go to the open device now (NULL: always)? It waits until then. */
	bool (*ready)(void *arg);
};

/* The session of a system (n: its number, name: "system-101"), as Go's Hub.OnDemand: its
 * device is opened only when someone wants it, at an attach or when someone attached types
 * while it is not open (what they typed is not sent), and closed close_idle_ms after the
 * last person left. One that fails to open, or ends, is opened again only when someone wants
 * it again, and never sooner than retry_ms; the people attached are told why each time. It
 * has no line settings, and a break only if its device takes one. The state is "not connected"
 * while nobody wanted it. */
struct hub *hub_new_demand(struct loop *l, int n, const char *name, const struct hub_device *device,
			   long close_idle_ms, long retry_ms, const struct hub_hooks *hooks);

/* The device given back with ended has ended for text ("connection closed: the login was
 * refused"). Nothing if the port was removed meanwhile. */
void hub_device_ended(struct hub *h, const char *text);

/* ---- a USB console's port: its tty is on a thread (ttyline.h), and it comes and goes ---- */

/* The hub of USB console n (name: "port-201"), unplugged until hub_usb_seen says otherwise.
 * NULL if memory runs out. */
struct hub *hub_new_usb(struct loop *l, int n, const char *name, const struct portcfg *cfg,
			const struct hub_hooks *hooks);

enum hub_usb {
	HUB_USB_AWAY, /* no adapter: closed, "unplugged" */
	HUB_USB_WAIT, /* there, but it comes and goes: closed, "unsteady" */
	HUB_USB_HERE, /* there, as dev: open, or tried again every HUB_RETRY_MS */
};

/* Which adapter it is: its node ("/dev/ttyUSB0"), and its key in the sysfs at sys (usbdef.h; key
 * NULL: not looked at again once the node is open). */
struct hub_adapter {
	const char *dev, *sys, *key;
};

/* What a look at the adapters, begun at look_ms (loop_now_ms), found of this port (a: for
 * HUB_USB_HERE); told after every look. A read, a write or an open that failed is told ("port error: ...") only when a look
 * begun HUB_USB_THERE_MS after it finds the adapter there still, at most HUB_USB_DOUBT_MS later: an adapter
 * pulled out is "USB-1 is unplugged: this goes on when it is plugged in again", then "USB-1 is
 * plugged in again", and no error. When the plug was another one meanwhile, say HUB_USB_AWAY
 * between. A node that is not there or not ours yet is waited for HUB_USB_QUIET_MS in silence. */
#define HUB_USB_THERE_MS 1000
#define HUB_USB_DOUBT_MS 10000
#define HUB_USB_QUIET_MS 10000
#define HUB_USB_NODE_MS 2000
void hub_usb_seen(struct hub *h, enum hub_usb what, const struct hub_adapter *a, int64_t look_ms);

/* Try line on the adapter, for hub_configure to keep: 0 when done will be called, once, from the
 * loop: err NULL when it has it (or is closed now: it gets the hub's line at the next open), else
 * the port's text (TTYLINE_NO_ANSWER when it was given up for that). 1: nothing to try (not open,
 * or it has that line). -1 with HUB_ERR_LINE_BUSY.
 * Then hub_configure, or hub_usb_line_back to give it the hub's own line again; that is for
 * whoever got the 0, and nobody else. */
#define HUB_ERR_LINE_BUSY "%s's settings are being changed: try again in a moment"
typedef void (*hub_line_fn)(void *arg, const char *err);
int hub_usb_line(struct hub *h, const struct line *line, hub_line_fn done, void *arg, char *err,
		 size_t errlen);
/* Also when whoever asked has gone: done is not called any more. */
void hub_usb_line_back(struct hub *h);
/* Whether that is still to be decided. */
bool hub_usb_trying(const struct hub *h);

/* Who last wanted the device open, "USER (VIA)"; "" for nobody. */
const char *hub_wanted_by(const struct hub *h);

/* Whether the port is wanted by people of a mothership alone: all who are attached are, or, with
 * nobody attached, who wanted it last (on demand). */
#define HUB_VIA_MOTHERSHIP "mothership" /* begins the via of each of their sessions */
bool hub_mothership(const struct hub *h);

/* The port is taken away: its device closed, and every session on it ended (CLIENT_OFF) after
 * text ("system NET-A was removed"). It refuses everything from now on. */
void hub_remove(struct hub *h, const char *text);

/* The idle time after which a session with no typing ends (minutes, 0: never). */
void hub_set_idle(struct hub *h, int idle_min);

/* Close the port (without waiting for the close) and free the hub. The clients still
 * attached end (CLIENT_CLOSED; their owners are told CLIENT_ENDED) and are left to their
 * owners, as every ended client: what was queued can still be taken, and each is freed by
 * its owner's hub_detach, in the notify function or after. Not from a notify function, nor
 * from a CLIENT_ROOM notification of this hub (both abort). */
void hub_free(struct hub *h);

/* The port is another device's from now on (Go's ForgetOutput): who attaches is no more shown what
 * the former one sent, nor its last words until the port is opened for the new one. */
void hub_forget_output(struct hub *h);

/* ---- positions in what the device sent, for the alert snapshots (snapshot.h; Go's hub/span.go) ----
 *
 * A position is a count of the device's bytes since the start; the scrollback is the last of them. */
#define HUB_GAPS 8

/* How many bytes the device has sent; in the data hook, where that piece begins. */
uint64_t hub_pos(const struct hub *h);
/* Whether the port's log is on in its settings (a new hub's is off), whether there is a storage for it
 * or not: where it is off nothing of the port's output is kept. */
void hub_logged(struct hub *h, bool on);

/* How things are with the port for a snapshot of what stands at a position. */
struct hub_span {
	bool kept;          /* the position may be kept, */
	uint64_t from, to;  /* and what is around it: nothing before from, nothing from to on */
	bool over;          /* to is where it ended (else: how far the device has come) */
	bool off, open;     /* the port is turned off, is open now */
	uint64_t opened_at; /* where it was opened last */
};
void hub_span(const struct hub *h, uint64_t at, struct hub_span *s);
/* What the device sent from at on, as far as the scrollback still has it: at most max bytes in out, after
 * *lost that are no more. */
size_t hub_read_at(const struct hub *h, void *out, size_t max, uint64_t at, uint64_t *lost);

/* Replace the hooks (NULL: none), as Go's SetLogger: from now on. */
void hub_set_hooks(struct hub *h, const struct hub_hooks *hooks);

/* "port-01". */
const char *hub_name(const struct hub *h);

/* Join the session as user, via ("web", "ssh", "ssh, watching"); watching: what the client
 * types is thrown away. The client's queue starts with the scrollback (take it once the
 * notify function is set). 0 and *out, or -1 with HUB_ERR_OFF or HUB_ERR_FULL in err. */
int hub_attach(struct hub *h, const char *user, const char *via, bool watching,
	       struct client **out, char *err, size_t errlen);

/* Leave the session (logged "left: user (via)" unless it had ended) and free the client;
 * what was still queued is thrown away. NULL: nothing. */
void hub_detach(struct client *c);

/* How many clients there are, on all hubs, until each is freed: people who have logged in, by SSH
 * or in a web terminal. From any thread. */
int hub_sessions(void);

/* Send what the client typed to the device, whole. Returns len when it is taken: sent or
 * queued, thrown away for a watching client, ignored while the port is not open (Go's
 * ErrNotOpen, which the owners ignore); 0 when the device has HUB_DEVQ_MAX waiting
 * already: write it again on CLIENT_ROOM; -1 if the client has ended. Typing (not a
 * watcher's) counts as activity for the idle time. */
long hub_write(struct client *c, const void *data, size_t len);

/* End session id on the port on behalf of by, who is named to the person ("disconnected
 * by bob"). 0, or -1 if there is no such session (HUB_ERR_NO_SESSION). */
int hub_disconnect(struct hub *h, unsigned id, const char *by);

/* Give the port the settings cfg on behalf of by (its line, off and idle_min). A line
 * change reaches an open port at once, without closing it; if the port refuses it the old
 * settings stay and -1 is returned with the port's text in err. Turning the port off closes
 * it (on a thread, not waited for) and ends every session ("port turned off by bob", then HUB_ERR_OFF); turning it on
 * opens it in the loop's next round. The people attached are told "port settings: <line>,
 * by <by>" when the line of a port that stays on changes; by NULL tells nobody (to put old
 * settings back). The idle time applies to the sessions there are at once. */
int hub_configure(struct hub *h, const struct portcfg *cfg, const char *by, char *err,
		  size_t errlen);

/* Send a break: the line is held in break SERIAL_BREAK_MS by a loop timer, and typing
 * waits meanwhile. A break asked for during one makes it last SERIAL_BREAK_MS from then.
 * 0, or -1 with HUB_ERR_NOT_OPEN or the port's text in err. */
int hub_break(struct hub *h, char *err, size_t errlen);

/* Drop the line's DTR for SERIAL_DTR_MS (a device that looks at it ends its session); typing
 * waits meanwhile. The people attached are told "DTR dropped by BY" (hub_notice; by NULL: not).
 * 0, or -1 with HUB_ERR_NOT_OPEN, HUB_ERR_NO_DTR or the port's text. */
int hub_dtr(struct hub *h, const char *by, char *err, size_t errlen);

/* Send a break and then letter, with nothing between: Linux takes the first byte after a break
 * as the SysRq key. The people attached are told "SysRq LETTER sent by BY", as by hub_dtr. 0; 1 while something typed before has not left the port, or a break or a
 * drop of DTR is on: ask again soon; or -1 with hub_break's errors or HUB_ERR_BUSY. */
int hub_sysrq(struct hub *h, char letter, const char *by, char *err, size_t errlen);

/* The hub's own number: no other hub has it, nor had it, whatever port it is. */
unsigned hub_id(const struct hub *h);

/* Whether a break or a drop of DTR is on. */
bool hub_signalling(const struct hub *h);

/* Tell the people attached something about the port itself, "\r\n[TEXT]\r\n": an event for the
 * port log, not kept in the scrollback (Go's notice). */
void hub_notice(struct hub *h, const char *text);

/* Trying speeds on the open port (hubspeed.h, its only user). While it is on, the device's
 * bytes go to the clients and to data only (not to the scrollback, the hooks or the counts),
 * and what the clients type is thrown away. */
struct hub_probe {
	void *arg;
	void (*data)(void *arg, const void *data, size_t len);
	void (*closing)(void *arg); /* the hub is being freed: call hub_probe_end */
	void (*line)(void *arg, const char *err); /* the end of a hub_probe_line that returned 1 */
};

/* Begin. 0, or -1 with HUB_ERR_NOT_OPEN or HUB_ERR_BUSY in err. */
int hub_probe_begin(struct hub *h, const struct hub_probe *p, char *err, size_t errlen);

/* Set the port's line for now: hub_info's stays the port's own. -1 with the port's text, or
 * HUB_ERR_NOT_OPEN when the port the trial began on has been closed since. 1: a USB adapter has
 * been asked, and the probe's line is told (err NULL: it has it). */
int hub_probe_line(struct hub *h, const struct line *l, char *err, size_t errlen);

/* Send bytes after what waits for the device already: 1 when they are taken (sent or
 * queued), 0 when too much waits (try later), -1 when that port is closed. */
int hub_probe_send(struct hub *h, const void *data, size_t len);

/* 1 when nothing waits for the device any more, 0 when something does, -1 as above. */
int hub_probe_sent(struct hub *h);

/* End, the port's own line given back to it if it is still open (a port closed meanwhile was
 * given it before the close). -1 with the port's text if it refused (a USB adapter's refusal is a
 * port error, later). */
int hub_probe_end(struct hub *h, char *err, size_t errlen);

/* Who is attached, in the order they came: up to HUB_MAX_CLIENTS in out; the count. */
int hub_list(struct hub *h, struct hub_presence out[HUB_MAX_CLIENTS]);

/* The port's state. */
void hub_info(struct hub *h, struct hub_info *out);

/* Whether the port is open. */
bool hub_is_open(const struct hub *h);

/* The open port's descriptor, -1 while it is not open (for tests and diagnostics), and always for
 * a USB console. */
int hub_device_fd(const struct hub *h);

/* Tell notify (with arg) about the client from now on (NULL: nobody). */
void client_set_notify(struct client *c, client_notify_fn notify, void *arg);

/* The bytes waiting for the client: their count, and *data pointing at them (valid until
 * the next call into the hub). */
size_t client_peek(struct client *c, const void **data);

/* The first n of the bytes client_peek showed have been sent. */
void client_consumed(struct client *c, size_t n);

/* Why the client ended, CLIENT_LIVE if it has not; and Go's text for it ("" if live). */
enum client_end client_end(const struct client *c);
const char *client_reason(const struct client *c);

/* The client's session number on its port. */
unsigned client_id(const struct client *c);

/* Go's time.Duration.String() of ns nanoseconds: "1m0s", "1.5s", "2ms", "0s". */
void go_duration(int64_t ns, char out[40]);

#endif
