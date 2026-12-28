/* SPDX-License-Identifier: GPL-2.0-only */
/* tpushed.h: a list of mothership's users for the tests of who uses the store. */
#ifndef CONSOLE_C_TESTS_TPUSHED_H
#define CONSOLE_C_TESTS_TPUSHED_H

#include "users.h"

T_FN void tpushed_most(void *arg, int *ports, int *systems)
{
	(void)arg;
	*ports = *systems = LEVEL_USE;
}

/* One user of mothership "central" into s: name, number n, the id all of the digit id, an operator
 * with that password hash ("": none). */
T_FN void tpushed_one(struct store *s, const char *name, int n, char id, const char *hash)
{
	char text[256], places[256];
	size_t len = 1 + strlen(name) + 1;
	text[0] = '\0';
	memcpy(text + 1, name, strlen(name) + 1);
	memcpy(text + len, hash, strlen(hash) + 1);
	struct pushed_user u = {.name = 1, .hash = *hash != '\0' ? (uint32_t)len : 0, .number = (uint16_t)n, .level = PUSHED_OPERATOR};
	memset(u.id, (id - '0') * 0x11, sizeof u.id);
	snprintf(places, sizeof places, "central");
	struct pushed_list l = {.from = places, .u = &u, .n = 1, .text = text, .len = sizeof text, .most = tpushed_most};
	CHECK_INT(store_set_pushed(s, &l), 0);
}

#endif
