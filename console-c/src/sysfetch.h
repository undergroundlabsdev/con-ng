/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sysfetch: asking a system, without logging in to it: its host key, as the outbound client
 * negotiates it (Go's sysport/fetch.go), and what it offers by its first message (probe.go).
 * Each is a program beside the loop: the client itself, and this program again
 * ("con-consoled probe HOST PORT"), since a name's lookup would hold the loop up.
 */
#ifndef CONSOLE_C_SYSFETCH_H
#define CONSOLE_C_SYSFETCH_H

#include "loop.h"
#include "sysalgo.h"

#define SYSFETCH_MS 10000
#define SYSPROBE_MS 8000
#define SYSFETCH_KEY_GONE "the system no longer offers the kind of host key accepted for it"

struct sysfetch;
/* line: the key, "TYPE BASE64", and err NULL; or line NULL and err why. Once, never from
 * sysfetch_start; the sysfetch is freed when it returns. */
typedef void (*sysfetch_fn)(void *arg, const char *line, const char *err);
struct sysfetch *sysfetch_start(struct loop *l, const struct sysdef *d, const char *client, const char *run,
				void (*log)(void *arg, const char *line), sysfetch_fn fn, void *arg, char *err,
				size_t errlen);
void sysfetch_destroy(struct sysfetch *f); /* ended, waited for, nothing told */

struct sysprobe;
/* o: what the system offers, and err NULL; or o NULL and err why. */
typedef void (*sysprobe_fn)(void *arg, const struct sysoffer *o, const char *err);
/* program: this program's path ("/proc/self/exe"). */
struct sysprobe *sysprobe_start(struct loop *l, const char *program, const char *host, int port, sysprobe_fn fn,
				void *arg, char *err, size_t errlen);
void sysprobe_destroy(struct sysprobe *p);

/* The probe itself, in the child: the offer as JSON on standard output and 0, or the error
 * there and 1. */
int sysprobe_main(const char *host, const char *port);

/* Connect to one address before until (CLOCK_MONOTONIC, ms). The descriptor (O_NONBLOCK), or
 * -1 with errno. It waits: for the programs that the service starts, not for its loop. */
struct addrinfo;
int sysfetch_dial(const struct addrinfo *a, int64_t until);
/* Its part once connected: what the server at fd offers, asked within ms. NULL, or why not. */
const char *sysprobe_ask(int fd, long ms, struct sysoffer *o);

#endif
