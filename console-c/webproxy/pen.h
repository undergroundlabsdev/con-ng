/* SPDX-License-Identifier: GPL-2.0-only */
/* pen: what a child that reads a device's bytes may still do: use the connections it has, take
 * those that it is handed, and nothing else. */
#ifndef CON_NG_WEBPROXY_PEN_H
#define CON_NG_WEBPROXY_PEN_H

/* Nobody of the same account may look into this process, and it leaves no core. 0 or -1. */
int pen_private(void);
/* From here on: read, write, wait, take descriptors; memory (never to be run), the time, random
 * numbers, and the end. Any other call ends the process. 0, or -1 with errno. */
int pen_enter(void);

#endif
