/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pamd: the PAM module's socket, as the Go service's aaa.PAMServer and ListenPAM (contracts
 * §6), on the event loop. The SSH server's PAM module (br-external/package/con-ng-pam,
 * pam_slc.so) asks one question a connection:
 *
 *   USER NUL PASSWORD NUL RHOST NUL      answered "OK\n" or "NO\n", then closed
 *
 *   - Only root (the SSH server's privileged part) is answered: the peer's uid comes from
 *     the kernel (SO_PEERCRED); any other peer is closed without a word.
 *   - The three fields have PAM_READ_MS to come. A connection that ends or times out before
 *     them is closed without an answer (Go's). A field over PAM_FIELD_MAX bytes (the
 *     module's own limit, which never sends one) is answered "NO" at once: no password is
 *     checked, the limiter is not asked and nothing is recorded.
 *   - The limiter (limiter.h) is asked first: a key held off is "NO" ("held off: too many
 *     wrong tries"). Else the try is counted, and the password is checked against the
 *     user's hash in the store; an unknown name is checked against a decoy hash of the same
 *     cost (rounds=2500), so that the time taken does not tell which names exist, and is
 *     "no such user". A user whose password must be changed is refused even with the right
 *     one ("the password must be changed in the web UI first"); a right password otherwise
 *     clears the limiter's count.
 *   - The answer has PAM_WRITE_MS to go out (Go's write deadline).
 *   - The activity log gets "<user|?> - SSH password from <rhost> accepted|refused (<how>)",
 *     the name "?" when the store has no such user (never what was typed).
 *
 * The serial console's login asks nobody here (pam_unix decides it): pam_con_console.so only
 * tells what happened, as a question without a user, "\0EVENT\0NAME\0" (console-accepted,
 * console-refused, console-logout), answered "OK\n" once recorded (Go's console.go). The log
 * gets "<user|?> - password at the serial console accepted|refused (<how>)" or
 * "<user|?> - logout at the serial console"; refused ones past CONSOLE_REFUSED_MAX an hour are
 * counted, in one line. The limiter is not asked.
 * "\0ldap-gone\0\0" (con-ldap gone): those whom the directory suddenly does not have any more are really
 * gone; answered "OK NAME NAME...\n", or "NO\n" without LDAP.
 *
 * The checks. SHA-512 crypt takes about a second on the unit, so the password is checked on
 * one worker thread, never on the loop: the loop looks the user up, copies the hash (and
 * must_change) and the password into the worker's slot, and the worker calls crypt6_check
 * alone (never the store, which is the loop's) and hands the result back through loop_wake.
 * The copies are cleared (explicit_bzero) once the result is in. Requests that come while
 * the worker is busy wait on the loop's side, in order, at most PAM_QUEUE_MAX of them: one
 * more is answered "NO" at once ("too many password checks waiting", a text of the C port's
 * own: Go checks every request at once on a goroutine of its own) without counting against
 * the limiter. A waiting request is looked up when its turn comes.
 *
 * The socket: mode 0600, made as Go's ListenPAM makes it: a socket left at the path (even a
 * live one) is replaced, anything else there is refused ("PATH exists and is not a
 * socket").
 *
 * The outside password check (TACACS+, RADIUS; aaa.h, ctx->aaa): when one is set, a server is
 * asked first, by a process of its own, and its yes or no is final; the worker's check is for
 * when none answers, or none is set. A name that is no user's is asked about too, and refused
 * whatever the server says. At most AAA_ROOM are asked about at once; more wait, in order,
 * within the same PAM_QUEUE_MAX, and PAM_ROOM_MS at most: then "NO" ("too many password
 * checks waiting").
 *
 * The times add up to less than 30 s (the module, pam_slc.c, waits 90: the SLC's), so that with
 * every server silent the unit's own password is still heard: PAM_ROOM_MS, a helper's
 * AAA_LOGIN_MS + AAA_SLACK_MS + AAA_GRACE_MS (4 + 23 = 27 s), and what is left for the hash
 * (test_pamd.c, times_add_up).
 * sshd's LoginGraceTime (45 s on the Opengear) holds that, the time to type, and the 10 s the
 * module waits at most for a service that is starting again (WAIT_MS in pam_slc.c).
 */
#ifndef CONSOLE_C_PAMD_H
#define CONSOLE_C_PAMD_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "audit.h"
#include "limiter.h"
#include "loop.h"
#include "users.h"

#define PAM_SOCKET "/var/lib/con-ng/console/pam.sock" /* the module's default */
#define PAM_MODE 0600
#define PAM_FIELD_MAX 400  /* bytes of each field, before its NUL (the module's MAX_FIELD) */
#define PAM_READ_MS 5000   /* for the three fields */
#define PAM_WRITE_MS 5000  /* for the answer */
#define PAM_ROOM_MS 4000   /* to wait for room to ask an outside server */
#define PAM_QUEUE_MAX 16   /* requests waiting for the worker (besides the one it checks) */

#define CONSOLE_FROM "serial console"    /* where a network login has its address */
#define CONSOLE_REFUSED_MAX 5            /* refused logins with a line of their own ... */
#define CONSOLE_HOUR_MS (3600L * 1000)   /* ... in this long from the first */

/* The <how> of the activity line: Go's (aaa.h has the outside check's), and the C port's
 * own. */
#define PAM_HOW_OWN "the unit's own password"
#define PAM_HOW_NO_USER "no such user"
#define PAM_HOW_HELD "held off: too many wrong tries"
#define PAM_HOW_MUST_CHANGE "the password must be changed in the web UI first"
#define PAM_HOW_LEFT_OUT "one of the unit's own accounts has this name: this user has the web UI only"
#define PAM_HOW_EXPIRED "the password has expired: it must be changed in the web UI first"
/* the recovery store's device account (recoverycfg.h): its own password, and nothing else,
 * while scp and sftp are on */
#define PAM_HOW_RECOVERY "the recovery account's password"
#define PAM_HOW_NO_RECOVERY "no recovery account"
#define PAM_HOW_BUSY "too many password checks waiting"

/* The peer's uid on fd: 0 and *uid, or -1. */
typedef int (*pam_peer_fn)(void *arg, int fd, uid_t *uid);
/* Whether pw is hash's password: 1 or 0. Runs on the worker thread. */
typedef int (*pam_check_fn)(void *arg, const char *pw, const char *hash);

struct aaa;
struct ldapside;
struct pamd;

/* What the server serves; the caller fills it and keeps it while the server runs. */
struct pam_ctx {
	struct store *store;
	struct limiter *limiter; /* NULL: no limit (Go's nil Limiter) */
	struct audit *audit;     /* NULL: not recorded */
	struct aaa *aaa;         /* the outside password check; NULL: none */
	struct ldapside *ldap;   /* LDAP's background; NULL: the unit has none */
	const char *recovery;    /* the recovery store's setting (its path); NULL: that account
				    takes no password */
	void (*say)(void *arg, const char *line); /* the service's log (arg NULL); NULL: none */
	/* Tests only. peer_uid NULL: unixsock_peer_uid (SO_PEERCRED); a test, not root, says
	 * which uid the peer has here. check NULL: crypt6_check. read_ms 0: PAM_READ_MS. */
	pam_peer_fn peer_uid;
	void *peer_arg;
	pam_check_fn check;
	void *check_arg;
	long read_ms;
	struct pamd *srv; /* the server's own; NULL before pamd_listen */
};

/* Listen at path (mode 0600) and serve on l, with the worker thread started. 0, or -1 with
 * the text in err ("PATH exists and is not a socket", "remove PATH: ...", unixsock_listen's
 * texts, or the worker's failure to start). */
int pamd_listen(struct loop *l, const char *path, struct pam_ctx *ctx, char *err,
		size_t errlen);

/* Stop: the worker finishes the check it is doing (at most one, which may take as long as a
 * check takes) and ends, every connection is closed unanswered, the socket is closed and
 * its file removed. From the loop's thread. */
void pamd_close(struct pam_ctx *ctx);

/* The connections open, in any state (tests, diagnostics). */
int pamd_connections(const struct pam_ctx *ctx);
/* Whether the worker has a check (tests). */
bool pamd_checking(const struct pam_ctx *ctx);
/* The requests waiting for the worker (tests). */
int pamd_waiting(const struct pam_ctx *ctx);

#endif
