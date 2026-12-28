/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * fence: a process gives up, for good, every call to the kernel but those for reading and
 * writing what it has open, waiting, the clock, random bytes, memory, and ending. It is then given a stranger's bytes to read (ldap.h): should a fault in the
 * reader let them take it over, it can open no file, make no connection, start no program and
 * signal nobody. Memory that may be executed is refused too, but the processors of the SLC16 and the
 * IM4248 cannot tell it from other memory: there the list of calls is what holds. Any other call ends it (SIGSYS).
 */
#ifndef CON_AAA_FENCE_H
#define CON_AAA_FENCE_H

/* 0, or -1 with errno: there is no fence (the caller then asks nothing). For the calling thread. */
int fence(void);

#endif
