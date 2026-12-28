/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * pushed: the users that mothership gives the unit, as the Go service's console/internal/pushed
 * (Read) and console/internal/auth/pushed.go, with their texts. They are a second list behind the
 * unit's own users (users.h, store_set_pushed): the unit's own always wins, whole.
 *
 * pushed_read takes the list that con-uplink opened, and checks it although it is signed: an entry
 * that is wrong in any way is left out, so that it never keeps the others from being used, and so is
 * one with a field or a level that this version does not know (it may be a limit); a hash or a key of
 * a form that is not taken is left out by itself, and a field beside the users that is not known is
 * passed over (no limit is ever put there). pushed_write and pushed_load keep it in memory (PUSHED_FILE), for the
 * service's own next start and for root's half, which writes the accounts.
 *
 * A list is one table and one text: 200 users take about 32 KB, and as much again as their keys
 * have bytes when those are kept (pushed_copy leaves them out).
 */
#ifndef CONSOLE_C_PUSHED_H
#define CONSOLE_C_PUSHED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PUSHED_LENGTH "not a list of users: its length"
#define PUSHED_NOT_THIS "not a list of users that this version knows"
/* Where the service keeps the list, in memory only. */
#define PUSHED_FILE "/run/con-ng/pushed/users.json"
/* A user's number is added to this for the uid: above the unit's own users, and always the same
 * person's, on every unit. */
#define PUSHED_UID 10000
#define PUSHED_NUMBER_MAX 50000
#define PUSHED_KEYS 8       /* of one user */
#define PUSHED_KEY_MAX 1024 /* bytes of one key */
#define PUSHED_ID_LEN 32
#define PUSHED_HASH_LEN 96
/* What this unit takes (mothership is told, and keeps to it). */
#define PUSHED_USERS_MAX 200
#define PUSHED_BYTES_MAX ((size_t)128 << 10)
/* The file is written by the service itself, with longer escapes than the list had. */
#define PUSHED_FILE_MAX (2 * PUSHED_BYTES_MAX)

enum pushed_level { PUSHED_VIEWER, PUSHED_OPERATOR, PUSHED_MANAGER, PUSHED_ADMIN };

struct pushed_user {
	unsigned char id[PUSHED_ID_LEN / 2];
	uint32_t name, hash, keys; /* places in the text; the keys one after the other */
	uint16_t number;
	uint8_t level, nkeys;
};

/* Which list it is (Go's auth.PushedList): the key it was encrypted for (SHA-384 of the public half, "":
 * not told) and where it stands. stored: it is also in the flash, as it came. */
struct pushed_at {
	char key[PUSHED_HASH_LEN + 1], run[PUSHED_ID_LEN + 1];
	uint64_t generation, epoch, position;
	bool stored;
};

struct pushed_list {
	char *from;                     /* mothership's name, or "mothership" */
	char made[40];                  /* when the list was made, as it says */
	char hash[PUSHED_HASH_LEN + 1]; /* of its content */
	struct pushed_at at;
	bool admins;                    /* the unit's switch: its administrators are administrators here too */
	bool not_open;                  /* the switch is on, but the list is not open (yet) */
	struct pushed_user *u;
	int n;
	char *text; /* text[0] is a NUL: place 0 is "" */
	size_t len;
	/* The most that people of mothership get here on the serial ports and on the systems (enum
	 * level; the unit's settings), asked at each lookup. It must not use the store. NULL: nothing. */
	void (*most)(void *arg, int *ports, int *systems);
	void *most_arg;
};

/* Told of an entry, or the hash or a key of one, that is not used, and why. */
typedef void (*pushed_left_fn)(void *arg, const char *name, const char *why);

/* Go's Read: the list in data (len bytes), of at most users users and bytes bytes. 0; or -1 with the
 * text ("the list cannot be read", "the list has 201 users, this unit takes 200"), nothing to free. */
int pushed_read(struct pushed_list *l, const char *data, size_t len, int users, size_t bytes, pushed_left_fn left,
		void *arg, char *err, size_t errlen);
#define PUSHED_ERR_LIST "the list cannot be read"

/* Go's WritePushed: the list, keys and all, at path (0600, replaced whole). */
int pushed_write(const char *path, const struct pushed_list *l, char *err, size_t errlen);
/* Go's ReadPushed, each entry checked as pushed_read does. 1 and the list; 0: there is none; -1 with
 * the text. */
int pushed_load(struct pushed_list *l, const char *path, pushed_left_fn left, void *arg, char *err, size_t errlen);

/* A copy without the keys, which only the accounts need. 0, or -1: no memory. */
int pushed_copy(struct pushed_list *to, const struct pushed_list *from);
void pushed_free(struct pushed_list *l);

const char *pushed_name(const struct pushed_list *l, const struct pushed_user *u);
const char *pushed_hash(const struct pushed_list *l, const struct pushed_user *u); /* "": none */
const char *pushed_key(const struct pushed_list *l, const struct pushed_user *u, int i);
void pushed_id(const struct pushed_user *u, char out[PUSHED_ID_LEN + 1]);
/* The user called name, or NULL. */
const struct pushed_user *pushed_find(const struct pushed_list *l, const char *name);
/* The bytes a list holds (the tests of what it takes). */
size_t pushed_size(const struct pushed_list *l);

#endif
