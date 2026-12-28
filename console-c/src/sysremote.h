/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysremote: the outbound SSH client run once, without a terminal, for a part of the service
 * that speaks with a server's command or subsystem itself (offbox.h), as the Go service's
 * console/internal/sysport/remote.go: the same pinned host key, algorithm lists and one-use
 * askpass socket as the systems' connections (sysport.h). The conversation is the caller's, on
 * the event loop: it is told what the server sent and when what it sent has gone out.
 */
#ifndef CONSOLE_C_SYSREMOTE_H
#define CONSOLE_C_SYSREMOTE_H

#include <stdbool.h>
#include <stddef.h>

#include "loop.h"
#include "sysdef.h"

#define SYSREMOTE_KEY_CHANGED "the server's host key is not the accepted one"
#define SYSREMOTE_TOO_LONG "it took too long, and was given up"
#define SYSREMOTE_ERR 400

struct sysremote;

struct sysremote_spec {
	struct loop *l;
	const struct sysdef *def;
	const char *password;       /* "" for none */
	const char *key, *key_type; /* its PEM and type, "" for none */
	const char *run, *client, *askpass;
	const char *what;           /* the subsystem's name, or a command for the server's shell */
	bool subsystem;
	long timeout_ms;            /* the client is ended after it */
	/* bytes from the server, until sysremote_done */
	void (*got)(void *arg, const char *p, size_t n);
	/* everything sent has been taken by the client; NULL: not told */
	void (*sent)(void *arg);
	/* the server's side has ended before sysremote_done was called: the conversation says what
	 * that means (sysremote_done from here, or never: then the client's own words decide) */
	void (*eof)(void *arg);
	/* once, the last: the client has ended and been waited for, its files are gone. err NULL,
	 * or why: the client's own last line when it said why it ended, else the
	 * conversation's error, else the command's status. Never from sysremote_start. */
	void (*ended)(void *arg, const char *err);
	void *arg;
};

/* NULL with the text: everything it made undone. (The caller asks sysproc_room first.) */
struct sysremote *sysremote_start(const struct sysremote_spec *s, char *err, size_t errlen);
/* Send bytes (kept until the client takes them). */
void sysremote_send(struct sysremote *r, const void *p, size_t n);
/* The conversation is over: err NULL, or why it failed (the client then has a second to say
 * more and is ended). Nothing more is told but ended. Once; later calls do nothing. */
void sysremote_done(struct sysremote *r, const char *err);
/* End it now, wait for it and free it; nothing is told (the service stopping). */
void sysremote_destroy(struct sysremote *r);

#endif
