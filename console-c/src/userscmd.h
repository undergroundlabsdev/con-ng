/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * userscmd: con-users' commands that show the users and what they may do, as the Go program's
 * (console/cmd/con-consoled/users.go), with its texts:
 *
 *   list                      the unit's own users, one a line
 *   ports NAME [all|none|1-4,9]   the serial ports a user may use
 *   login-servers [off]       who decides a password; off: the unit's own passwords again
 *   ssh-passwords [on|off]    whether SSH to the serial ports takes passwords
 */
#ifndef CONSOLE_C_USERSCMD_H
#define CONSOLE_C_USERSCMD_H

#include <stdbool.h>
#include <stdio.h>

#include "users.h"

/* The command in argv over the state directory and its store. What was asked for goes to out, what
 * was done to msg. 0, 1 when nothing was changed, -1 with the text in err; -2: it is none of these. */
int userscmd(const char *state, struct store *s, int argc, char **argv, FILE *out, FILE *msg, char *err, size_t errlen);
/* Whether argv is one of them. */
bool userscmd_is(int argc, char **argv);

/* The ports in text ("1-4,9") into v (USERS_MAX_PORTS), sorted, each once: how many, -1: it is no such list. */
int userscmd_ports(const char *text, int v[USERS_MAX_PORTS]);

/* What somebody at a keyboard is told before keys are read, and when none was typed. */
void userscmd_ask_keys(FILE *msg, const char *whose, int have, const char *off);
#define USERSCMD_NO_KEY "no key typed: nothing was changed\n"

#endif
