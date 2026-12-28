/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * obtalk: the two ways a copy of the settings goes to a server, each over one run of the SSH
 * client (Go's console/internal/offbox/transfer.go, with its texts): SFTP (version 3, the few
 * requests needed here) and the older SCP protocol, for servers that have no SFTP.
 *
 * A state machine: bytes in (obtalk_got, obtalk_sent, obtalk_eof), bytes out (send). It holds
 * nothing of the server's but the first bytes of an answer, whatever its length says; the copy
 * goes out in pieces of 32 KiB, each when the one before it has been taken.
 */
#ifndef CONSOLE_C_OBTALK_H
#define CONSOLE_C_OBTALK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define OBTALK_PIECE (32 << 10)
#define OBTALK_PACKET_MAX (64 << 10) /* the longest answer taken */
#define OBTALK_HEAD 280              /* of it, what is looked at: a handle has 256 bytes at most */

struct obtalk;

struct obtalk_ops {
	void (*send)(void *arg, const void *p, size_t n);
	/* SFTP: the copy is whole on the server and is about to be given its name: once this has been
	 * noted, or could not be, obtalk_name asks for it (not from here). NULL: at once. */
	void (*naming)(void *arg);
	/* SFTP: the copy has its name. *names: what is to be removed now, in order (the caller's,
	 * whole paths, valid until the next call or done); returns how many. Called again when all of
	 * them have been told by removed, until it returns 0. */
	int (*arrived)(void *arg, char *const **names);
	/* SFTP: names[i] was not there: the name it may have got instead, a path, which is then looked for;
	 * NULL (or no such function): none. */
	const char *(*other_name)(void *arg, int i);
	/* SFTP: names[i] is gone (err NULL; named: it was not there, but other_name's is), or why not */
	void (*removed)(void *arg, int i, const char *err, bool named);
	/* once: it is over, err NULL or why it failed. (After arrived it never fails: what could
	 * not be removed was told by removed.) */
	void (*done)(void *arg, const char *err);
};

struct obtalk {
	const struct obtalk_ops *op;
	void *arg;
	bool scp;
	int state;
	const char *data; /* the copy: the caller's until done */
	size_t len, at;
	const char *part, *name; /* SFTP: the paths while it is sent and after; SCP: name, the file's own */
	uint32_t id;
	char handle[256];
	uint32_t hlen;
	char *const *rm;
	int nrm, rmi;
	/* the answer being read */
	unsigned char head[OBTALK_HEAD];
	size_t got;    /* its bytes so far, those not kept too */
	bool line;     /* SCP: the server's error text is being read */
	bool over;
	bool refused;  /* SFTP: the server has said no to the renaming */
};

/* Begin: t is the caller's, all its texts too. */
void obtalk_sftp(struct obtalk *t, const struct obtalk_ops *op, void *arg, const char *part, const char *name,
		 const char *data, size_t len);
void obtalk_scp(struct obtalk *t, const struct obtalk_ops *op, void *arg, const char *name, const char *data,
		size_t len);
void obtalk_got(struct obtalk *t, const char *p, size_t n);
void obtalk_sent(struct obtalk *t); /* everything sent has been taken */
void obtalk_eof(struct obtalk *t);  /* the server sends no more */

/* SFTP: go on after ops.naming. */
void obtalk_name(struct obtalk *t);

/* SFTP, after a failure: the renaming was asked for and the server did not say no, so the copy may
 * have its name all the same. */
bool obtalk_maybe_named(const struct obtalk *t);

/* A server's text as one short line (Go's printable), into out. */
void obtalk_printable(const char *s, size_t n, char *out, size_t outlen);

#endif
