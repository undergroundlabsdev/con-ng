/* SPDX-License-Identifier: GPL-2.0-only */
/* bootrec: see bootrec.h. */
#include "bootrec.h"

#include <string.h>

const unsigned char bootrec_header[8] = {'C', 'N', 'G', 'B', 'O', 'O', 'T', '1'};

bool bootrec_type_ok(int type)
{
	return type > 0 && strchr("SCTFHXNUV", type) != NULL;
}

void bootrec_entry(int type, int arg, unsigned char out[4])
{
	out[0] = (unsigned char)type;
	out[1] = (unsigned char)arg;
	out[2] = (unsigned char)~type;
	out[3] = (unsigned char)~arg;
}

static void apply(struct bootrec *r, int type, int arg)
{
	bool after_second = r->last_second;
	r->last_second = type == BOOTREC_SECOND && arg != 1;
	switch (type) {
	case BOOTREC_START:
		if (r->starts < 255)
			r->starts++;
		if (r->since < 255)
			r->since++;
		break;
	case BOOTREC_CONFIRM:
		r->starts = 0;
		r->since = 0;
		r->second_fails = 0;
		r->prefer = false;
		break;
	case BOOTREC_TRIAL:
		r->trial = true;
		r->trial_of = arg == BOOTREC_SECONDBIN ? BOOTREC_SECONDBIN : BOOTREC_NEXT;
		break;
	case BOOTREC_SECOND:
		r->trial = false;
		/* A trial says nothing about the second image a failover would start. */
		if (arg == 1)
			break;
		r->since = 0;
		if (r->second_fails < 255)
			r->second_fails++;
		break;
	case BOOTREC_HEALTHY:
		if (arg != 1) {
			r->second_fails = 0;
			r->prefer = true;
		}
		break;
	case BOOTREC_NOSECOND:
		r->trial = false;
		if (after_second && r->second_fails > 0)
			r->second_fails--;
		break;
	case BOOTREC_FLASH:
		r->starts = 0;
		r->since = 0;
		r->second_fails = 0;
		r->trial = false;
		r->prefer = false;
		break;
	case BOOTREC_CHANGED:
		r->changed = true;
		r->changed_n = arg;
		break;
	case BOOTREC_SETTLED:
		r->changed = false;
		break;
	}
}

static bool erased(const unsigned char *p, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (p[i] != 0xff)
			return false;
	return true;
}

void bootrec_read(const unsigned char *b, struct bootrec *r)
{
	memset(r, 0, sizeof *r);
	/* The end: after the last place that holds anything (a torn entry may read as erased
	 * words with others after it). */
	size_t end = BOOTREC_BLOCK;
	while (end > 0 && erased(b + end - 4, 4))
		end -= 4;
	if (end == 0) {
		r->blank = true;
		r->next = sizeof bootrec_header;
		return;
	}
	if (memcmp(b, bootrec_header, sizeof bootrec_header) != 0) {
		r->foreign = true;
		r->next = BOOTREC_BLOCK;
		return;
	}
	for (size_t i = sizeof bootrec_header; i < end; i += 4) {
		const unsigned char *e = b + i;
		if ((e[0] ^ e[2]) != 0xff || (e[1] ^ e[3]) != 0xff || !bootrec_type_ok(e[0])) {
			r->torn++;
			continue;
		}
		r->entries++;
		apply(r, e[0], e[1]);
	}
	r->next = end < sizeof bootrec_header ? sizeof bootrec_header : end;
}

bool bootrec_restart_helps(const struct bootrec *r)
{
	if (r->prefer)
		/* (starts: with the drive away or its image damaged no try is ever counted) */
		return r->second_fails < BOOTREC_MAX_PREFER && r->starts <= BOOTREC_MAX_PREFER;
	return r->starts <= BOOTREC_MAX_STARTS && r->second_fails < BOOTREC_MAX_SECOND;
}

enum bootrec_action bootrec_decide(const struct bootrec *r)
{
	if (r->trial)
		return BOOTREC_GO_TRIAL;
	if (!r->prefer && r->starts < BOOTREC_MAX_STARTS)
		return BOOTREC_GO_FLASH;
	if (r->second_fails < BOOTREC_MAX_SECOND ||
	    r->since >= (r->prefer ? BOOTREC_AGAIN_PREFER : BOOTREC_AGAIN))
		return BOOTREC_GO_SECOND;
	return BOOTREC_GO_FLASH;
}

static int least(int a, int b)
{
	return a < b ? a : b;
}

int bootrec_compact(const struct bootrec *r, unsigned char out[BOOTREC_COMPACT])
{
	int n = 0, since = least(r->since, BOOTREC_AGAIN);
	for (int i = least(r->starts, BOOTREC_MAX_STARTS) - since; i > 0; i--)
		bootrec_entry(BOOTREC_START, 0, out + 4 * n++);
	if (r->prefer)
		bootrec_entry(BOOTREC_HEALTHY, 0, out + 4 * n++);
	for (int i = least(r->second_fails, BOOTREC_MAX_PREFER); i > 0; i--)
		bootrec_entry(BOOTREC_SECOND, 0, out + 4 * n++);
	for (int i = 0; i < since; i++)
		bootrec_entry(BOOTREC_START, 0, out + 4 * n++);
	if (r->changed)
		bootrec_entry(BOOTREC_CHANGED, r->changed_n, out + 4 * n++);
	if (r->trial)
		bootrec_entry(BOOTREC_TRIAL, r->trial_of, out + 4 * n++);
	return n;
}
