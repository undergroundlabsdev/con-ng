/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysport: a defined system, open: the outbound SSH client (/usr/libexec/con-ng/ssh) on a
 * pseudo-terminal, as the Go service's console/internal/sysport (sysport.go, askserver.go).
 *
 * The client is told everything on its command line, from the system's definition, and
 * nothing from a configuration file. The host key is pinned: it is written, with the system's
 * own name for it, to the client's known hosts file, and any other key is refused. The
 * password reaches the client through the askpass helper (con-askpass) and a one-use socket;
 * the private key is a file only while the client runs. Both files and the socket are in the
 * run-time folder (0700, the service's), and removed when the client ends.
 *
 * For a system reached by Telnet the client is this program again (telnet.h), on the same
 * terminal and with the same limits, and none of those files and sockets is made.
 */
#ifndef CONSOLE_C_SYSPORT_H
#define CONSOLE_C_SYSPORT_H

#include "loop.h"
#include "sysalgo.h"
#include "systems.h"

#define SYSPORT_CLIENT "/usr/libexec/con-ng/ssh"
#define SYSPORT_ASKPASS "/usr/libexec/con-ng/con-askpass"
#define SYSPORT_KILL_AFTER_MS 2000

/* What the people attached are told. */
#define SYSPORT_OWN_OPTIONS "the unit's SSH client refused its own options: report this"
#define SYSPORT_KEY_CHANGED "the system's host key has changed: an administrator looks at the new key in Settings › Systems, Test connection"
#define SYSPORT_LOGIN_LOST \
	"the saved login of this system cannot be read on this unit: an administrator must enter it again in Settings \xe2\x80\xba Systems"
#define SYSPORT_KEY_NOT_HERE "the key this system logs in with is not on this unit"
#define SYSPORT_REFUSED "the login was refused"
#define SYSPORT_DROPPED "the login was refused, or the connection was lost just after the password was given"
#define SYSPORT_CLOSED "connection closed: "

/* What the client said on its standard error, looked at (Go's messages): only its own words
 * decide. Once a line brings the system's text, nothing after it is looked at. */
struct sysmsg {
	char last[301];  /* the line that says why it ended, "" for none */
	char own[301];   /* its first complaint about its own options */
	char fatal[301]; /* its first that ends it */
	char note[160];  /* added to what is said of a changed key whose type is another too: " (...)" */
	bool banner, verdict, key_type, server;
	bool login; /* the login is done: what comes now may be the system's, and decides nothing */
	bool after; /* last came after that */
};
void sysmsg_parse(struct sysmsg *m, const char *s, size_t len);
bool sysmsg_changed(const struct sysmsg *m); /* it refused a changed host key */
/* The cause a line says, in the service's own words: one fixed text per cause. */
const char *sysmsg_reason(const char *line);

/* How a connection ended, for the hold and the delay (sysmgr.h). */
enum sysport_end {
	SYSPORT_END_UNIT,      /* the unit ended it before it was made: nothing learnt */
	SYSPORT_END_CONNECTED, /* it was made: the system wrote to the terminal */
	SYSPORT_END_REFUSED,   /* the login was refused */
	SYSPORT_END_DROPPED,   /* it ended after the password was given, before the login was done */
	SYSPORT_END_CHANGED,   /* the host key is not the accepted one */
	SYSPORT_END_FAILED,    /* no answer, lost, nothing shared, the client's own options */
};

struct sysport;

struct sysport_spec {
	struct loop *l;
	const struct sysdef *def;
	const struct syscreds *creds;
	const char *run, *client, *askpass;
	const char *self; /* this program, for a system reached by Telnet (telnet.h) */
	void *arg;
	/* a line for the activity record */
	void (*event)(void *arg, const char *text, const struct sysmark *m);
	void (*log)(void *arg, const char *line);
	/* once: the client has ended and been waited for, its files are gone and its terminal
	 * is closed; text is what the people are told, NULL if the unit closed it
	 * (sysport_close). p is freed when this returns. Never from sysport_start. */
	void (*ended)(void *arg, enum sysport_end how, const char *text);
};

/* Start the client. *fd is its terminal (O_NONBLOCK): the sysport's, which the caller reads
 * and writes until it calls sysport_gone or sysport_close. NULL with errno, everything it
 * made undone. */
struct sysport *sysport_start(const struct sysport_spec *s, int *fd);
/* Whether what is typed may go to the terminal: the SSH client has it (it has made it raw, as the
 * session began), and has not given it back. Else the terminal would echo it, and Ctrl-C end the client. */
bool sysport_ready(const struct sysport *p);
/* The system has written to the terminal: the session has begun. Once is enough. */
void sysport_began(struct sysport *p);
bool sysport_connected(const struct sysport *p);
/* Whether the askpass helper was given the password. */
bool sysport_password_asked(const struct sysport *p);
/* The terminal failed or ended under the caller, who no longer uses it: ended follows. */
void sysport_gone(struct sysport *p);
/* The caller is done with it: the client is ended, and ended follows with text NULL. */
void sysport_close(struct sysport *p);
/* What the people are told as its connection opens, NULL for nothing: that Telnet is not encrypted. */
const char *sysport_greeting(const struct sysport *p);
/* Send Telnet's break. 0, or -1: the system has none, or is not connected. */
int sysport_break(struct sysport *p);
/* Have the unit end the connection: the people are told reason (the terminal ends). */
void sysport_end(struct sysport *p, const char *reason);
/* End it now, wait for it and free it; ended is not told (the service stopping). */
void sysport_destroy(struct sysport *p);

/* Write a new file only this account may read; one left there is replaced, never followed.
 * 0, or -1 with errno. */
int sysport_write_private(const char *path, const char *data);

#endif
