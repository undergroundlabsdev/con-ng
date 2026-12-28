/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * limiter: the login limiter, as the Go service's auth.Limiter (contracts §6). Five failed
 * logins within a minute, for one name from one address or for one address whatever the
 * names, lock that key for 30 seconds. A name alone is never locked: anyone could otherwise
 * keep the administrator out by failing for it.
 *
 *   if (!limiter_try(lim, name, addr, now))      held off
 *   else if (password right)  limiter_success(lim, name, addr);
 *
 * limiter_try counts the try as failed before the slow password check, so that many tries
 * at once cannot all get past the limit; limiter_success clears what is held against the
 * name and the address.
 *
 * The keys are "p:" ADDR NUL NAME and "a:" ADDR (Go's), with ADDR as Go's srckey.Of names a
 * source: IPv4 as it is, also when mapped into IPv6; any other IPv6 address as its /64 (its
 * holder has all of it), a link-local one with its interface; anything else as given. At most LIMITER_KEYS are kept: when
 * a new key would pass that, the keys that no longer matter are dropped, then (a flood of
 * made-up names) every key not locked now, as Go's prune; if every key is locked (Go's map
 * would then grow), the one whose lock ends first gives way. The other key of the failure
 * being recorded is never dropped to make room (Go's can be): a newcomer is counted even
 * when the limiter is full of locks.
 *
 * now is in seconds on a clock that does not jump: the service passes its loop's monotonic
 * time (Go's time.Now carries a monotonic reading, so a wall clock set back by years, as on
 * a unit without a clock chip that learns the date at boot, never locks anyone out for
 * years).
 *
 * A struct limiter is used by one thread (the event loop's). A key that cannot be stored
 * for want of memory is not counted.
 */
#ifndef CONSOLE_C_LIMITER_H
#define CONSOLE_C_LIMITER_H

#include <stdbool.h>
#include <time.h>

/* Go's limitFails, limitWindow, limitLock, limitKeys. */
#define LIMITER_FAILS 5
#define LIMITER_WINDOW_S 60
#define LIMITER_LOCK_S 30
#define LIMITER_KEYS 4096

struct limiter;

/* An empty limiter; NULL if memory runs out. */
struct limiter *limiter_new(void);
void limiter_free(struct limiter *l);

/* Whether a login may be tried now for name from addr (neither key is locked). */
bool limiter_allow(struct limiter *l, const char *name, const char *addr, time_t now);

/* Record a failed login for name from addr: each key that reaches LIMITER_FAILS within
 * LIMITER_WINDOW_S is locked for LIMITER_LOCK_S, its count starting again. */
void limiter_fail(struct limiter *l, const char *name, const char *addr, time_t now);

/* limiter_allow, and if it allows, limiter_fail (Go's Try). */
bool limiter_try(struct limiter *l, const char *name, const char *addr, time_t now);

/* Clear what is held against name from addr and against addr. */
void limiter_success(struct limiter *l, const char *name, const char *addr);

/* The keys held (tests). */
int limiter_size(const struct limiter *l);

#endif
