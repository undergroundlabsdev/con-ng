/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * unixsock: the service's local sockets and who is at the other end of one, as the Go
 * service's console/internal/unixsock (contracts §1), with its texts:
 *
 *   - a path longer than a socket's name can be (107 bytes) is refused in words;
 *   - something at the path that is not a socket is never removed;
 *   - a live socket (one that takes a connection) is never taken over;
 *   - a socket file left by a service that died is replaced;
 *   - the socket has its mode from the start (the umask is set around bind(2): nothing else
 *     may create files meanwhile, which holds while the service starts).
 *
 * Unlike Go's one-second dial, the liveness test does not wait: a connection that is taken
 * or would wait (a full backlog: EAGAIN) both mean live.
 */
#ifndef CONSOLE_C_UNIXSOCK_H
#define CONSOLE_C_UNIXSOCK_H

#include <stddef.h>
#include <sys/types.h>

/* A socket's name has room for this many bytes (sun_path less its NUL). */
#define UNIXSOCK_PATH_MAX 107

/* Listen at path with the permission bits mode. Returns the listening descriptor
 * (non-blocking, close-on-exec), or -1 with Go's text in err:
 *   "the socket's path is too long (N bytes; a socket's name can have 107): PATH"
 *   "PATH exists and is not a socket"
 *   "PATH is in use: is the service already running?"
 *   "remove PATH: <errno text>"
 *   "listen unix PATH: bind: <errno text>" (and socket, listen likewise) */
int unixsock_listen(const char *path, mode_t mode, char *err, size_t errlen);

/* Close a listener that unixsock_listen made at path, and remove its file (as Go's
 * listener's Close). */
void unixsock_close(int fd, const char *path);

/* The user id of the process at the other end of a local socket, as the kernel reports it
 * (SO_PEERCRED): 0 and *uid, or -1 with errno. */
int unixsock_peer_uid(int fd, uid_t *uid);

#endif
