/* SPDX-License-Identifier: GPL-2.0-only */
/* sandbox: a child that reads a device's bytes can use the connections it has, and nothing else. */
#ifndef CON_NG_PROXY_SANDBOX_H
#define CON_NG_PROXY_SANDBOX_H

/* At a child's start: nobody of the same account may look into it, it leaves no core. 0 or -1. */
int sandbox_private(void);

/* From here on: read, write and wait on what is open, memory (never to be run), the time, random
 * numbers, and the end. Any other call ends the process. 0, or -1 with errno. */
int sandbox_enter(void);

#endif
