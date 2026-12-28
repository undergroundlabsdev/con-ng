/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * msgs: the lines con-uplink writes, each as Go's json.Marshal writes it, without the
 * newline: to mothership (link.Msg), to the console service (msock.Request) and the status
 * file (uplink.Status, indented).
 */
#ifndef CON_UPLINK_MSGS_H
#define CON_UPLINK_MSGS_H

#include "enrol.h"
#include "gojson.h"
#include "jskim.h"
#include "mpolicy.h"
#include "unitinfo.h"

struct link_state {
	const char *mothership, *address, *error;
	bool connected;
	time_t since;
};

void msg_enrol(struct buf *b, const char *code, const char *name, const struct buf *csr);
/* The words of can that a switch of the unit's turns on, there only while it is (link.CanRestart, link.CanUSB, link.CanUpdate); CAN_USERS while the
 * console service knows the users that mothership gives (link.CanUsers), its switch on or off. */
enum { CAN_RESTART = 1, CAN_USB = 2, CAN_UPDATE = 4, CAN_USERS = 8 };
/* systems: the setting systems; NULL where mothership does not know it, or the console service offers none.
 * takes: the family of images that the unit takes from mothership, "" for none. */
void msg_hello(struct buf *b, const struct unit *u, const struct mpolicy *p, bool internet, const char *db_hash,
	       const char *tags_hash, unsigned words, const char *systems, const char *takes);
void msg_health(struct buf *b, const struct health *h, const struct link_state *links, int n);
void msg_policy(struct buf *b, const struct mpolicy *p, const char *systems);
void msg_can(struct buf *b, unsigned words);
/* update: where the unit is with one, the console service's words. */
void msg_update_state(struct buf *b, const char *update);
void msg_renew(struct buf *b, int id, const struct buf *csr);
/* tags: n ids (none: the port is to have no tags). */
void msg_set_tags(struct buf *b, int id, const char *user, int port, const uint16_t *tags, int n);
void msg_error(struct buf *b, int id, const char *op, const char *error);

/* The console service's answer to a port request, handed on: its payloads as they are. */
struct msg_answer {
	struct js ports, port, settings, found, usb_known, update;
};
void msg_answer(struct buf *b, int id, const char *op, const struct msg_answer *a);

/* A request to the console service; what is zero is left out, but user and level. */
struct msg_request {
	const char *op, *user, *level;
	int port;
	uint64_t id;
	int seen;
	struct js settings;
	const char *run;
	uint64_t from;
	const char *kind, *text;
	bool systems; /* ports, attach, events: the mothership knows systems */
	bool usb_ok;  /* it knows USB consoles */
	const char *usb; /* the id of the one that port is to be */
	struct js update;
};
void msg_request(struct buf *b, const struct msg_request *r);

struct status {
	bool configured, internet;
	const char *name, *id, *fingerprint;
	time_t expires;
	uint64_t db_version, db_generation;
	const char *db_hash;
	uint64_t tags_version;
	const char *tags_hash; /* NULL: none */
	const struct link_state *links;
	int nlinks;
	struct js raw_links; /* in place of links: an array as it stands */
};
void msg_status(struct buf *b, const struct status *s);
/* For people: joined or not, and each link (raw_links only). */
void msg_status_text(struct buf *b, const struct status *s);

#endif
