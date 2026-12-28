/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tftp: the recovery store's TFTP server (RFC 1350, no options: 512-byte blocks, no OACK,
 * which old boot loaders get wrong), as the Go service's console/internal/recovery (tftp.go,
 * confirm.go), with its limits, texts and answers: one loop over poll, no threads, every
 * transfer in a fixed table, one packet a transfer and turn. Nothing is allocated for a
 * request. A finished upload is flushed to the disk by a forked child, so that a slow USB
 * drive holds up no other transfer.
 */
#ifndef CON_RECOVERY_TFTP_H
#define CON_RECOVERY_TFTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#include "rstore.h"

#define TFTP_RETRANSMIT_MS 1000
#define TFTP_SLOW_RETRANSMIT_MS 100
#define TFTP_SLOW_GAP_MS 2     /* before each DATA to slow clients */
#define TFTP_GIVE_UP_MS 15000  /* without progress */
#define TFTP_FIRST_TRIES 5     /* sends of a transfer's first packet: the request's source may be
				  forged. The wait doubles each time: 4 sends at 0, 1, 3 and 7 s
				  before TFTP_GIVE_UP_MS; slow clients 5, the last at 1.5 s, until 3.1 s */
#define TFTP_ASKED_AGAIN_MS 1000 /* a client that sends its request again gets it at once, beside those; so
				  far apart at least, so that forged requests get few large packets */
#define TFTP_MAX_TRANSFERS 16
#define TFTP_MAX_PER_CLIENT 4
#define TFTP_BLOCK 512
#define TFTP_LISTEN_MAX 16

enum { TFTP_RRQ = 1, TFTP_WRQ, TFTP_DATA, TFTP_ACK, TFTP_ERROR };

/* A request read: what to answer it with. */
struct tftp_req {
	int op; /* TFTP_RRQ, TFTP_WRQ */
	int code;         /* the ERROR to answer with, when error is not NULL */
	const char *error;
	char name[RSTORE_NAME_MAX + 1];
	char shown[280]; /* the name for the log: quoted when it is not one of the store's */
};

/* The packet p (len bytes) read as a request, with the checks in Go's order. false: it is
 * no request, and gets no answer. */
bool tftp_parse(const unsigned char *p, size_t len, bool upload, struct tftp_req *r);

struct tftp_cfg {
	int dir;           /* the store's files */
	bool upload, slow;
	void (*log)(void *arg, const char *line); /* one line a transfer that ended */
	void (*uploaded)(void *arg, const char *name, const char *host, int64_t size);
	void *arg;
	/* tests: 0, the values above */
	int give_up_ms, max_all, max_host;
	ssize_t (*confirm)(int fd, const void *p, size_t len, const struct sockaddr *to,
			   socklen_t tolen); /* NULL: sendto with MSG_CONFIRM */
};

struct tftp;
/* That the kernel says with each packet of fd by which network interface it came: the peer's
 * packets of a transfer are taken only by the one its request came by. For a listening socket,
 * before it is bound (requests that are not told of get no answer). 0, or -1 with errno. */
int tftp_want_iface(int fd, int family);
/* A server on the sockets (n of them, bound, taken over). NULL: no memory, too many. */
struct tftp *tftp_new(const struct tftp_cfg *cfg, const int *fds, int n);
/* Serve until stop_fd can be read. 0; -1 with errno (a listening socket failed). */
int tftp_run(struct tftp *t, int stop_fd);
void tftp_free(struct tftp *t); /* transfers under way dropped, sockets closed */

#endif
